"""The Android app's own response handling, ported to Python, run against real AccountingPlus responses.

The app (`vpnplus-android` at 20fc1a6) is strict about what it parses and silently drops what it does not recognise. This file
re-implements those rules from `Mapper.kt`, `AccountingClient.kt`, `AccountUsage.kt`, `OpenVpnConfigComposer.kt`, and
`ProtocolCatalog.kt`, so a response the app would reject, drop, or misread fails here. It uses the service values stored in production
(`docs/client/client-app-config.proposed.json`). It does not replace running the app's own JVM tests.
"""
import json
import re
from datetime import datetime
from pathlib import Path

import pytest

from tests.test_client_api import PSK, SERVICES as _SYNTHETIC, assert_contract
from tests.test_delivery import Delivery

CONFIG = json.loads((Path(__file__).resolve().parents[1] / "docs/client/client-app-config.proposed.json").read_text())

STATE_NAME = re.compile(r"^[A-Z][A-Z0-9_]{0,47}$")
SOURCE_NAME = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
SESSION_ID = re.compile(r"^[A-Za-z0-9-]{8,64}$")
REASON = re.compile(r"^[a-z][a-z0-9_]{0,47}$")
HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$|^[0-9A-Fa-f:]{2,45}$")
TOKEN = re.compile(r"^[\x21-\x7E]+$")
MAX_BYTES = 1 << 60
API_PROTOCOLS = {"l2tp", "sstp", "ikev2", "openvpn", "wireguard", "vless", "vmess", "trojan", "shadowsocks"}
INTENT_STATES = {"ALLOWED", "ACCOUNT_EXPIRED", "ACCOUNT_DISABLED", "ONLINE_LIMIT_REACHED", "SESSION_STATE_UNAVAILABLE",
                 "SERVICE_NOT_AVAILABLE", "SERVICE_NOT_READY", "PROFILE_REFRESH_REQUIRED"}
SAFE_DIRECTIVES = {
    "client", "tls-client", "dev", "nobind", "persist-key", "persist-tun", "remote-cert-tls", "verify-x509-name",
    "cipher", "data-ciphers", "data-ciphers-fallback", "auth", "auth-nocache", "auth-user-pass", "verb", "mute",
    "resolv-retry", "connect-timeout", "connect-retry", "connect-retry-max", "tls-version-min", "key-direction",
    "tun-mtu", "mssfix", "explicit-exit-notify", "redirect-gateway", "route", "route-ipv6", "dhcp-option", "pull", "float",
    "reneg-sec", "proto", "remote-random", "remote-random-hostname", "keepalive", "ping", "ping-restart", "comp-lzo", "compress",
}
INLINE_BLOCKS = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"}


class Bad(Exception):
    """The app's `bad_response` / UnsafeProfileException."""


def string(o, key):
    value = o.get(key)
    return value if isinstance(value, str) else None


def integer(o, key):
    value = o.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def instant(text):
    if not text or len(text) > 40:
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None            # a naive local time would have to be guessed


def map_tokens(root):
    access, refresh = string(root, "access_token"), string(root, "refresh_token")
    if not access or not refresh or string(root, "token_type") != "Bearer":
        raise Bad("tokens")
    session = string(root, "session_id")
    return {"expires_in": integer(root, "expires_in") or 600, "refresh_expires_in": integer(root, "refresh_expires_in"),
            "session_id": session if session and SESSION_ID.match(session) else None}


def map_sync(root):
    if string(root, "revision") is None:
        raise Bad("revision")
    if root.get("unchanged") is True:
        return None
    account, services = root.get("account"), root.get("services")
    if not isinstance(account, dict) or not isinstance(services, list):
        raise Bad("shape")
    if string(account, "username") is None:
        raise Bad("username")
    out = {"status": string(account, "status"), "expires_at": string(account, "expires_at"),
           "max_online": integer(account, "max_online") or 1, "available": string(account, "service_state") == "AVAILABLE",
           "classic_max_online": (integer(account, "classic_max_online") or 0) if (integer(account, "classic_max_online") or 0) >= 1 else None,
           "services": []}
    for item in services:
        if not isinstance(item, dict) or string(item, "id") is None or string(item, "protocol") is None:
            raise Bad("service")
        out["services"].append({"id": item["id"], "protocol": item["protocol"], "label": string(item, "label") or "",
                                "ready": string(item, "state") == "READY"})
    return out


def map_decision(root):
    names = lambda e: [n for n in (e or []) if isinstance(n, str) and SOURCE_NAME.match(n)][:8]
    state = root.get("state") if root.get("state") in INTENT_STATES else "UNKNOWN"
    return {"state": state, "intent_id": string(root, "intent_id"), "expires_at": string(root, "expires_at"),
            "missing": names(root.get("missing_sources")), "uncounted": names(root.get("uncounted_sources"))}


def usage_scopes(items):
    """AccountingClient.usageScopes: anything malformed becomes 'unknown' or is dropped, never a figure."""
    out = {}
    for item in (items or [])[:8]:
        if not isinstance(item, dict) or item.get("scope") not in {"proxy", "wireguard", "classic"}:
            continue

        def num(key):
            v = item.get(key)
            return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= MAX_BYTES else None
        quota = num("quota_bytes")
        quota_state = item.get("quota_state") if item.get("quota_state") in {"SET", "NONE", "UNKNOWN"} else "UNKNOWN"
        if quota_state == "SET" and quota is None:
            quota_state = "UNKNOWN"
        expiry = instant(string(item, "expires_at"))
        expiry_state = item.get("expiry_state") if item.get("expiry_state") in {"SET", "NONE", "UNKNOWN"} else "UNKNOWN"
        if expiry_state == "SET" and expiry is None:
            expiry_state = "UNKNOWN"
        policy, state = string(item, "policy"), string(item, "state")
        out.setdefault(item["scope"], {
            "used": num("used_bytes"), "quota": quota, "remaining": num("remaining_bytes"), "quota_state": quota_state,
            "expiry": expiry if expiry_state == "SET" else None, "expiry_state": expiry_state,
            "policy": policy if policy and STATE_NAME.match(policy) else None,
            "state": state if state and STATE_NAME.match(state) else None})
    return out


def map_profile(root, expected_service):
    if integer(root, "version") != 1 or string(root, "service_id") != expected_service:
        raise Bad("envelope")
    protocol = string(root, "protocol")
    if protocol not in API_PROTOCOLS:
        raise Bad("protocol")
    p = root.get("profile")
    if not isinstance(p, dict):
        raise Bad("profile")
    if protocol == "wireguard":
        if string(p, "format") != "wg-quick" or string(p, "config") is None:
            raise Bad("wireguard")
    elif protocol in {"vless", "vmess", "trojan", "shadowsocks"}:
        if string(p, "format") != "proxy-uri" or string(p, "protocol") != protocol or string(p, "uri") is None:
            raise Bad("proxy")
    elif protocol == "openvpn":
        template, endpoints = p.get("template"), p.get("endpoints")
        if not isinstance(template, dict) or not isinstance(endpoints, list):
            raise Bad("openvpn")
        compose_openvpn(p)
    elif protocol == "sstp":
        for key in ("hostname", "username", "password"):
            if string(p, key) is None:
                raise Bad(key)
        if integer(p, "port") is None:
            raise Bad("port")
        if not (1 <= p["port"] <= 65535) or not HOST.match(p["hostname"]):
            raise Bad("sstp endpoint")
        if p.get("auth", "").lower() not in {"mschapv2", "eap-mschapv2"}:
            raise Bad("unsupported SSTP authentication")
        if "BEGIN CERTIFICATE" not in p.get("ca_certificate", ""):
            raise Bad("no CA")
    elif protocol == "l2tp":
        for key in ("hostname", "username", "password"):
            if string(p, key) is None:
                raise Bad(key)
        if integer(p, "port") is None or not p.get("psk"):
            raise Bad("l2tp")
    return protocol, p


def compose_openvpn(profile):
    """OpenVpnConfigComposer.compose with embedCredentials = true."""
    needs_credentials = False
    for args in profile["template"]["directives"]:
        if not args or args[0] not in SAFE_DIRECTIVES:
            raise Bad("unsafe_openvpn_directive " + (args[0] if args else ""))
        for a in args:
            if not a or len(a) > 512 or any(c in a for c in "\n\r\0\"'\\") or not TOKEN.match(a):
                raise Bad("unsafe_openvpn_argument")
        if args == ["auth-user-pass"]:
            needs_credentials = True
    endpoints = sorted((e for e in profile["endpoints"] if e.get("enabled", True)), key=lambda e: e.get("priority", 0))
    if not endpoints:
        raise Bad("no_openvpn_endpoint")
    for e in endpoints:
        if not HOST.match(e["hostname"]) or not 1 <= e["port"] <= 65535 or e["transport"] not in {"udp", "tcp"}:
            raise Bad("invalid_openvpn_endpoint")
    for name, body in profile["template"]["inline"].items():
        if name not in INLINE_BLOCKS or "\0" in body or any(line.strip().startswith("<") for line in body.splitlines()):
            raise Bad("unsafe_openvpn_block")
    if not needs_credentials:
        raise Bad("the template has no bare auth-user-pass, so the customer's login would never reach the OpenVPN engine")
    if not profile["username"] or any(c in profile["username"] + profile["password"] for c in "\n\r\0"):
        raise Bad("invalid_openvpn_credentials")


# ----------------------------------------------------------------------------- the fixture: production-like service values


@pytest.fixture()
def d(tmp_path):
    world = Delivery(tmp_path)
    services = CONFIG["services"] + [{"id": "l2tp", "protocol": "l2tp", "label": "L2TP/IPsec", "hostname": "203.0.113.246",
                                      "port": 1701, "auth": "mschapv2"}]
    world.configure(services=services, psk=PSK, template=CONFIG["openvpn_template"])
    world.group = world.http.post("/api/groups", headers=world.admin, json={
        "reseller_id": world.reseller, "name": "Android", "session_cap": 1,
        "protocols": ["sstp", "openvpn", "l2tp", "vless", "shadowsocks", "wireguard"]}).json()["id"]
    world.customer("alice")
    return world


def login(world, **extra):
    response = world.login(**extra)
    assert response.status_code == 200, response.text
    return response.json()


def test_login_tokens_map_and_the_contract_field_limits_are_honoured(d):
    body = login(d, platform="android", app_version="v" * 64, device_name="d" * 100)
    mapped = map_tokens(body)
    assert mapped["expires_in"] == 600 and mapped["refresh_expires_in"] == 604800 and mapped["session_id"]
    # The app truncates to exactly these lengths. A longer-than-allowed field is never an error for it.
    too_long = d.http.post("/api/client/v1/login", json={"username": "alice", "password": "x" * 1024,
                                                         "platform": "android", "app_version": "v" * 64, "device_name": "d" * 100})
    assert too_long.status_code == 401 and too_long.json() == {"error": {"code": "INVALID_CREDENTIALS"}}   # not a 422
    refreshed = d.http.post("/api/client/v1/refresh", json={"refresh_token": body["refresh_token"]}).json()
    assert map_tokens(refreshed)["refresh_expires_in"] is None                  # a rotation carries no new deadline


def test_sync_maps_and_the_classic_cap_is_present(d):
    tokens = login(d)
    sync = d.http.get("/api/client/v1/sync", headers=d.auth(tokens)).json()
    mapped = map_sync(sync)
    assert mapped["status"] == "ACTIVE" and mapped["available"] and mapped["max_online"] == 1
    assert mapped["classic_max_online"] == 1            # the app admits classic services against this, not max_online
    assert sync["account"]["classic_cap_policy"] == "VPNPLUS_GROUP_CAP"
    assert {s["protocol"] for s in mapped["services"]} == {"sstp", "openvpn", "l2tp"} and all(s["ready"] for s in mapped["services"])
    assert map_sync({"unchanged": True, "revision": sync["revision"]}) is None


def test_intent_and_every_profile_pass_the_apps_validators(d):
    tokens = login(d)
    revision = d.services(tokens)["revision"]
    for service_id in ("sstp", "openvpn", "l2tp"):
        decision = map_decision(d.intent(tokens, service_id, revision))
        assert decision["state"] == "ALLOWED" and decision["intent_id"] and instant(decision["expires_at"])
        body = d.profile(tokens, service_id, decision["intent_id"], revision).json()
        protocol, profile = map_profile(body, service_id)
        assert profile["username"] == "alice" and profile["password"] == "Pa55-word"
    refused = map_decision(d.intent(tokens, "ikev2", revision))
    assert refused["state"] == "SERVICE_NOT_AVAILABLE"                           # an unconfigured service is a clean refusal


def test_the_stored_openvpn_template_hands_the_login_to_the_engine(d):
    tokens = login(d)
    revision = d.services(tokens)["revision"]
    intent = d.intent(tokens, "openvpn", revision)
    profile = d.profile(tokens, "openvpn", intent["intent_id"], revision).json()["profile"]
    assert ["auth-user-pass"] in profile["template"]["directives"]
    compose_openvpn(profile)
    assert profile["endpoints"][0]["transport"] == "tcp" and profile["template"]["inline"]["ca"].startswith("-----BEGIN CERTIFICATE-----")
    broken = json.loads(json.dumps(profile))
    broken["template"]["directives"] = [x for x in broken["template"]["directives"] if x != ["auth-user-pass"]]
    with pytest.raises(Bad):
        compose_openvpn(broken)                                                  # the check really catches the omission


def test_proxy_and_wireguard_profiles_map(d):
    cid = d.customer_row("alice").id
    d.assign(cid, "vless")
    d.wireguard(cid)
    tokens = login(d)
    listing = d.services(tokens)
    revision = listing["revision"]
    ids = {s["protocol"]: s["id"] for s in listing["services"]}
    for protocol in ("vless", "wireguard"):
        intent = d.intent(tokens, ids[protocol], revision)
        body = d.profile(tokens, ids[protocol], intent["intent_id"], revision).json()
        assert map_profile(body, ids[protocol])[0] == protocol


def test_usage_for_an_unlimited_customer_survives_the_apps_sanitising(d):
    tokens = login(d)
    view = d.http.get("/api/client/v1/sessions", headers=d.auth(tokens)).json()
    assert_contract("Sessions", view)
    classic = usage_scopes(view["usage"])["classic"]
    assert classic["quota_state"] == "NONE" and classic["quota"] is None and classic["used"] == 0
    assert classic["policy"] == "UNLIMITED" and classic["state"] == "ACTIVE" and classic["expiry_state"] == "NONE"
    assert "volume" not in view
    assert view["vpn_sessions"]["state"] == "READY" and STATE_NAME.match(view["vpn_sessions"]["state"])


def test_group_quota_usage_and_expiry_survive_the_apps_sanitising(d):
    cid = d.customer_row("alice").id
    group = d.http.post("/api/groups", headers=d.admin, json={
        "reseller_id": d.reseller, "name": "Capped", "session_cap": 2, "protocols": ["sstp", "openvpn", "l2tp"],
        "traffic_quota_bytes": 10_000_000}).json()["id"]
    d.update(cid, group_id=group, expires_at="2031-01-02T03:04:05+00:00")
    from ng.models import Customer
    with d.app.state.sessions() as db:
        db.get(Customer, cid).bytes_in = 4_000_000
        db.get(Customer, cid).bytes_out = 1_000_000
        db.commit()
    tokens = login(d)
    view = d.http.get("/api/client/v1/sessions", headers=d.auth(tokens)).json()
    assert_contract("Sessions", view)                                            # includes Volume.policy == "VOLUME_AND_EXPIRY"
    classic = usage_scopes(view["usage"])["classic"]
    assert (classic["used"], classic["quota"], classic["remaining"]) == (5_000_000, 10_000_000, 5_000_000)
    assert classic["quota_state"] == "SET" and classic["policy"] == "LIFETIME" and classic["state"] == "ACTIVE"
    assert classic["expiry_state"] == "SET" and classic["expiry"].year == 2031
    assert view["volume"]["policy"] == "VOLUME_AND_EXPIRY" and view["volume"]["remaining_bytes"] == 5_000_000
    sync = map_sync(d.http.get("/api/client/v1/sync", headers=d.auth(tokens)).json())
    assert sync["max_online"] == 2 and sync["classic_max_online"] == 2 and instant(sync["expires_at"]).year == 2031


def test_every_policy_token_the_server_can_send_is_accepted_by_the_app(d):
    from ng.clientapi.service import POLICY_TOKENS
    assert set(POLICY_TOKENS) == {"unlimited", "lifetime", "renewal", "periodic"}
    assert all(STATE_NAME.match(token) for token in POLICY_TOKENS.values())


def test_errors_and_the_probe_have_the_shape_the_app_reads(d):
    for response in (d.login("alice", "nope"), d.http.get("/api/client/v1/sync")):
        error = response.json()["error"]
        assert isinstance(error["code"], str) and len(error["code"]) <= 64
        assert error.get("reason") is None or REASON.match(error["reason"])
    assert d.http.get("/api/client/v1/sync").json() == {"error": {"code": "INVALID_TOKEN"}}   # an enabled API
    d.configure(enabled=False)
    probe = d.http.get("/api/client/v1/sync")
    assert probe.status_code == 503 and probe.json() == {"error": {"code": "CLIENT_API_DISABLED"}}  # the app's probe reads this
    assert probe.headers["cache-control"] == "no-store"


def test_session_list_and_revocation_use_identifiers_the_app_accepts(d):
    first, second = login(d), login(d)
    assert SESSION_ID.match(first["session_id"])
    view = d.http.get("/api/client/v1/sessions", headers=d.auth(first)).json()
    for item in view["client_sessions"]:
        assert SESSION_ID.match(item["id"]) and instant(item["created_at"]) and instant(item["last_seen_at"])
    assert d.http.delete(f"/api/client/v1/sessions/{second['session_id']}", headers=d.auth(first)).json() == {"ok": True}
