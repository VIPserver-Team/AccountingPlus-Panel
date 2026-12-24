"""Customer API v1: authentication, catalog, intent, and profile, checked against the Android contract."""
import json
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from ng.api.app import create_app
from ng.clientapi import service as client_service
from ng.models import (AuditEvent, ClientSession, Customer, CustomerCredential, Group, RadiusSession)
from ng.timeutil import utcnow

SPEC = json.loads((Path(__file__).resolve().parents[1] / "backend/ng/clientapi/openapi.json").read_text())
PEM = "-----BEGIN CERTIFICATE-----\nMIIBsynthetic\n-----END CERTIFICATE-----"
TEMPLATE = {"directives": [["client"], ["dev", "tun"]], "inline": {"ca": "synthetic-ca"}}
SERVICES = [
    {"id": "sstp-main", "protocol": "sstp", "label": "SSTP", "hostname": "vpn.example.test", "port": 8443,
     "auth": "mschapv2", "server_name": "vpn.example.test", "ca_certificate": PEM},
    {"id": "l2tp-main", "protocol": "l2tp", "label": "L2TP", "hostname": "vpn.example.test", "port": 1701,
     "auth": "mschapv2"},
    {"id": "ikev2-main", "protocol": "ikev2", "label": "IKEv2", "hostname": "vpn.example.test", "port": 500,
     "auth": "eap-mschapv2", "remote_id": "vpn.example.test", "ca_certificate": PEM},
    {"id": "ovpn-main", "protocol": "openvpn", "label": "OpenVPN", "endpoints": [
        {"id": "a", "hostname": "vpn.example.test", "port": 1194, "transport": "udp", "priority": 0, "label": "A"}]},
]
PSK = "synthetic-psk-value"


def contract_errors(schema, value, path="$"):
    """The subset of JSON Schema the contract uses: $ref, oneOf, const, enum, type, required, properties."""
    if "$ref" in schema:
        return contract_errors(SPEC["components"]["schemas"][schema["$ref"].split("/")[-1]], value, path)
    if "oneOf" in schema:
        results = [contract_errors(option, value, path) for option in schema["oneOf"]]
        return [] if any(not item for item in results) else [path + ": matches no option"]
    errors = []
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} not in enum")
    kind = schema.get("type")
    kinds = kind if isinstance(kind, list) else [kind] if kind else []
    names = {"string": str, "integer": int, "boolean": bool, "object": dict, "array": list, "null": type(None)}
    if kinds and not any(isinstance(value, names[k]) and not (k == "integer" and isinstance(value, bool)) for k in kinds):
        return errors + [f"{path}: wrong type {type(value).__name__}"]
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}: missing {key}")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            errors += [f"{path}: unexpected {key}" for key in value if key not in props]
        for key, item in value.items():
            if key in props:
                errors += contract_errors(props[key], item, f"{path}.{key}")
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            errors += contract_errors(schema["items"], item, f"{path}[{index}]")
    return errors


def assert_contract(name, value):
    problems = contract_errors({"$ref": "#/components/schemas/" + name}, value)
    assert not problems, problems


class Clock:
    def __init__(self):
        self.now = utcnow()

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


class World:
    def __init__(self, tmp_path, enabled=True, services=True, database_url="sqlite://"):
        self.clock = Clock()
        self.app = create_app(database_url, "radius-token", config_dir=tmp_path)
        self.http = TestClient(self.app, client=("127.0.0.1", 50000))        # the local proxy: only a request that comes from it is believed about the caller's address
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        self.admin = {"Authorization": "Bearer " + self.http.post("/api/login", json={
            "username": "owner", "password": "owner-password"}).json()["token"]}
        self.app.state.client.clock = self.clock
        self.reseller = self.http.post("/api/resellers", headers=self.admin, json={
            "name": "Lab", "max_session_cap": 4,
            "allowed_protocols": ["sstp", "l2tp", "ikev2", "openvpn"]}).json()["id"]
        self.group = self.http.post("/api/groups", headers=self.admin, json={
            "reseller_id": self.reseller, "name": "All", "session_cap": 1,
            "protocols": ["sstp", "l2tp", "ikev2", "openvpn"]}).json()["id"]
        if services:
            self.configure(enabled=enabled)

    def configure(self, enabled=True, services=None, psk=PSK, template=TEMPLATE):
        return self.http.put("/api/client-app/config", headers=self.admin, json={
            "enabled": enabled, "services": SERVICES if services is None else services,
            "l2tp_psk": psk, "openvpn_template": template, "restricted": False})

    def customer(self, name, password="Pa55-word", **extra):
        body = {"reseller_id": self.reseller, "group_id": self.group, "username": name, "password": password, **extra}
        response = self.http.post("/api/customers", headers=self.admin, json=body)
        assert response.status_code == 200, response.text
        return response.json()["id"]

    def login(self, name="alice", password="Pa55-word", **extra):
        return self.http.post("/api/client/v1/login", json={"username": name, "password": password, **extra})

    def tokens(self, name="alice", password="Pa55-word"):
        response = self.login(name, password)
        assert response.status_code == 200, response.text
        return response.json()

    def auth(self, tokens):
        return {"Authorization": "Bearer " + tokens["access_token"]}

    def services(self, tokens):
        return self.http.get("/api/client/v1/services", headers=self.auth(tokens)).json()

    def intent(self, tokens, service_id, revision=None):
        revision = revision or self.services(tokens)["revision"]
        return self.http.post("/api/client/v1/connect-intent", headers=self.auth(tokens),
                              json={"service_id": service_id, "revision": revision}).json()

    def profile(self, tokens, service_id, intent_id, revision=None):
        revision = revision or self.services(tokens)["revision"]
        return self.http.get(f"/api/client/v1/services/{service_id}/profile", params={"revision": revision},
                             headers={**self.auth(tokens), "X-Connect-Intent": intent_id})

    def customer_row(self, name):
        with self.app.state.sessions() as db:
            return db.scalar(select(Customer).where(Customer.username == name))

    def update(self, customer_id, **fields):
        return self.http.post(f"/api/customers/{customer_id}", headers=self.admin, json=fields)


@pytest.fixture()
def world(tmp_path):
    w = World(tmp_path)
    w.customer("alice")
    return w


# ----------------------------------------------------------------------------- configuration and gate


def test_a_new_install_starts_on_and_open_and_the_owners_off_switch_and_gate_survive_a_restart(tmp_path):
    """BUG-005 (Owner, 2026-12-13): a missing settings row means on and open to every eligible customer; the Owner's saved choice is never overwritten."""
    w = World(tmp_path, services=False)
    w.customer("alice")
    fresh = w.http.get("/api/client-app/config", headers=w.admin).json()
    assert fresh["enabled"] is True and fresh["restricted"] is False
    assert w.login().status_code == 200                                         # the password is still checked: see the tests below
    assert w.http.put("/api/client-app/config", headers=w.admin, json={"enabled": False, "services": fresh["services"], "restricted": True}).status_code == 200
    for call in (lambda: w.login(), lambda: w.http.post("/api/client/v1/refresh", json={"refresh_token": "cr_x"}),
                 lambda: w.http.get("/api/client/v1/sync", headers={"Authorization": "Bearer ca_x"})):
        response = call()
        assert response.status_code == 503 and response.json() == {"error": {"code": "CLIENT_API_DISABLED"}}
    assert w.http.get("/api/client/v1/openapi.json").status_code == 200       # the contract itself is public
    from ng.clientapi.service import ClientApi
    ClientApi(w.app.state.sessions, w.app.state.client.secrets, w.app.state.directory)          # what an API (re)start does
    kept = w.http.get("/api/client-app/config", headers=w.admin).json()
    assert kept["enabled"] is False and kept["restricted"] is True


def test_config_never_returns_secrets_and_rejects_bad_input(tmp_path):
    w = World(tmp_path, services=False)
    saved = w.configure()
    assert saved.status_code == 200 and PSK not in saved.text and "synthetic-ca" not in saved.text
    body = saved.json()
    assert body["l2tp_psk_set"] is True and body["openvpn_template_set"] is True and len(body["services"]) == 4
    assert PSK not in w.http.get("/api/client-app/config", headers=w.admin).text
    before = set(w.app.state.directory.secrets.names())
    w.configure(psk="another-psk")
    after = set(w.app.state.directory.secrets.names())
    assert len(after) == len(before)                                          # the old PSK secret was removed
    bad = [
        [{**SERVICES[0], "port": 70000}], [{**SERVICES[0], "protocol": "pptp"}], [SERVICES[0], SERVICES[0]],
        [{**SERVICES[0], "ca_certificate": "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----"}],
        [{**SERVICES[0], "hostname": "bad host!"}], [{**SERVICES[0], "auth": "pap"}],
        [{"id": "o", "protocol": "openvpn", "label": "x", "endpoints": []}],
    ]
    for services in bad:
        assert w.configure(services=services).status_code == 400, services
    assert w.configure(services=[]).status_code == 200                         # proxy and WireGuard services need no classic entry
    assert w.configure().status_code == 200
    assert w.http.put("/api/client-app/config", headers=w.admin, json={
        "enabled": False, "services": [], "openvpn_template": {"directives": "no"}}).status_code == 400


def test_only_global_administrators_with_the_permission_can_configure(tmp_path):
    w = World(tmp_path)
    w.app.state.directory.create_admin("scoped", "scoped-password", "reseller_admin", w.reseller)
    scoped = {"Authorization": "Bearer " + w.http.post("/api/login", json={
        "username": "scoped", "password": "scoped-password"}).json()["token"]}
    assert w.http.get("/api/client-app/config", headers=scoped).status_code == 403
    assert w.http.put("/api/client-app/config", headers=scoped, json={"enabled": False, "services": []}).status_code == 403
    assert w.http.get("/api/client-app/config").status_code == 401


# ----------------------------------------------------------------------------- sign in


def test_login_returns_contract_tokens_and_tokens_are_hashed_at_rest(world):
    response = world.login(platform="android", app_version="1.1.3", device_name="Pixel")
    assert response.status_code == 200
    body = response.json()
    assert_contract("Tokens", body)
    assert body["expires_in"] == 600 and body["refresh_expires_in"] == 604800
    assert response.headers["cache-control"] == "no-store"
    with world.app.state.sessions() as db:
        row = db.scalar(select(ClientSession))
        stored = json.dumps([row.access_hash, row.credential_version])
        assert body["access_token"] not in stored and body["refresh_token"] not in stored
        assert row.platform == "android" and row.device_name == "Pixel"


def test_wrong_password_and_unknown_name_look_identical(world):
    wrong = world.login("alice", "nope")
    unknown = world.login("ghost", "nope")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"error": {"code": "INVALID_CREDENTIALS"}}


def test_name_matching_is_forgiving_but_never_ambiguous(tmp_path):
    w = World(tmp_path)
    w.customer("Alice")
    assert w.login("alice").status_code == 200 and w.login("  ALICE ").status_code == 200
    w.customer("alicE")                                                        # two spellings now exist
    assert w.login("ALICE").status_code == 401                                 # case-insensitive match is ambiguous
    assert w.login("Alice").status_code == 200 and w.login("alicE").status_code == 200   # exact names still work


def test_archived_and_placeholder_password_customers_cannot_sign_in(world):
    cid = world.customer_row("alice").id
    world.http.post(f"/api/customers/{cid}/archive", headers=world.admin, json={"reason": "gone", "confirm": True})
    assert world.login().status_code == 401
    imported = world.customer("bob")
    with world.app.state.sessions() as db:
        db.get(Customer, imported).password_hash = "$6$salt$not-an-argon2-hash"   # an unusable imported encoding
        db.commit()
    assert world.login("bob").status_code == 401


def test_disabled_customer_signs_in_but_is_shown_disabled_and_cannot_connect(world):
    cid = world.customer_row("alice").id
    world.update(cid, status="disabled")
    tokens = world.tokens()
    sync = world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).json()
    assert sync["account"]["status"] == "DISABLED" and sync["account"]["service_state"] == "SERVICE_UNAVAILABLE"
    assert world.intent(tokens, "sstp-main")["state"] == "ACCOUNT_DISABLED"


def test_login_wrong_answers_are_limited_per_source_and_never_lock_the_customer_out(world, monkeypatch):
    monkeypatch.setenv("NG_TRUST_PROXY", "1")                                  # the proxy tells the address; the limits are then per source

    def attempt(password, address):
        return world.http.post("/api/client/v1/login", json={"username": "alice", "password": password}, headers={"x-real-ip": address})

    for _ in range(5):
        assert attempt("nope", "198.51.100.9").status_code == 401
    limited = attempt("Pa55-word", "198.51.100.9")                             # this source used up its wrong answers: refused even with the right one
    assert limited.status_code == 429 and limited.json() == {"error": {"code": "RATE_LIMITED"}}
    assert attempt("Pa55-word", "203.0.113.5").status_code == 200              # the customer, on another address, is not affected by a stranger
    world.clock.advance(seconds=700)                                           # the window passes
    assert attempt("Pa55-word", "198.51.100.9").status_code == 200


def test_invalid_login_bodies_use_the_contract_error_shape(world):
    response = world.http.post("/api/client/v1/login", json={"username": "alice"})
    assert response.status_code == 422 and response.json() == {"error": {"code": "INVALID_REQUEST"}}
    assert world.http.post("/api/login", json={"username": "x"}).json()["detail"]          # admin routes are unchanged


# ----------------------------------------------------------------------------- tokens


def test_refresh_rotates_and_a_replayed_refresh_ends_the_session(world):
    first = world.tokens()
    rotated = world.http.post("/api/client/v1/refresh", json={"refresh_token": first["refresh_token"]})
    assert rotated.status_code == 200 and "refresh_expires_in" not in rotated.json()
    assert_contract("Tokens", rotated.json())
    second = rotated.json()
    assert world.http.get("/api/client/v1/sync", headers=world.auth(first)).status_code == 401    # old access token is gone
    assert world.http.get("/api/client/v1/sync", headers=world.auth(second)).status_code == 200
    replay = world.http.post("/api/client/v1/refresh", json={"refresh_token": first["refresh_token"]})
    assert replay.status_code == 401 and replay.json()["error"]["code"] == "INVALID_TOKEN"
    assert world.http.get("/api/client/v1/sync", headers=world.auth(second)).status_code == 401  # the leak ended the session
    assert world.http.post("/api/client/v1/refresh", json={"refresh_token": second["refresh_token"]}).status_code == 401


def test_tokens_expire(world):
    tokens = world.tokens()
    world.clock.advance(seconds=601)
    assert world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).status_code == 401
    refreshed = world.http.post("/api/client/v1/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert refreshed.status_code == 200                                         # the refresh token outlives the access token
    world.clock.advance(days=8)
    assert world.http.post("/api/client/v1/refresh", json={"refresh_token": refreshed.json()["refresh_token"]}).status_code == 401


def test_changing_the_password_ends_every_app_session(world):
    tokens = world.tokens()
    cid = world.customer_row("alice").id
    assert world.http.post(f"/api/customers/{cid}/password", headers=world.admin, json={"password": "New-pass-9"}).status_code == 200
    assert world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).status_code == 401
    assert world.http.post("/api/client/v1/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401
    assert world.login("alice", "Pa55-word").status_code == 401 and world.login("alice", "New-pass-9").status_code == 200


def test_logout_revokes_and_namespaces_do_not_mix(world):
    tokens = world.tokens()
    assert world.http.get("/api/customers", headers=world.auth(tokens)).status_code == 401      # client token on the admin API
    assert world.http.get("/api/client/v1/sync", headers=world.admin).status_code == 401        # admin token on the client API
    assert world.http.post("/api/client/v1/logout", headers=world.auth(tokens)).json() == {"ok": True}
    assert world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).status_code == 401
    assert world.http.get("/api/client/v1/sync").status_code == 401


# ----------------------------------------------------------------------------- catalog


def test_sync_and_services_follow_the_contract_and_the_unchanged_shortcut(world):
    tokens = world.tokens()
    sync = world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).json()
    assert_contract("Sync", sync)
    assert sync["account"] == {"username": "alice", "status": "ACTIVE", "expires_at": None, "max_online": 1,
                               "service_state": "AVAILABLE", "classic_max_online": 1,
                               "classic_cap_policy": "VPNPLUS_GROUP_CAP"}
    assert [item["id"] for item in sync["services"]] == ["sstp-main", "l2tp-main", "ikev2-main", "ovpn-main"]
    listing = world.http.get("/api/client/v1/services", headers=world.auth(tokens)).json()
    assert_contract("Services", listing)
    assert listing["revision"] == sync["revision"]
    same = world.http.get("/api/client/v1/sync", params={"revision": sync["revision"]}, headers=world.auth(tokens)).json()
    assert same == {"unchanged": True, "revision": sync["revision"]}


def test_group_protocol_policy_decides_which_services_a_customer_sees(world):
    narrow = world.http.post("/api/groups", headers=world.admin, json={
        "reseller_id": world.reseller, "name": "Narrow", "session_cap": 2, "protocols": ["sstp"]}).json()["id"]
    cid = world.customer_row("alice").id
    world.update(cid, group_id=narrow)
    tokens = world.tokens()
    assert [item["protocol"] for item in world.services(tokens)["services"]] == ["sstp"]
    sync = world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).json()
    assert sync["account"]["max_online"] == 2                                   # the group's cap, as the RADIUS path uses


def test_a_service_is_pending_until_what_it_needs_exists(tmp_path):
    w = World(tmp_path, services=False)
    w.configure(psk="", template=None)                                          # no PSK and no OpenVPN template yet
    w.customer("alice")
    states = {item["protocol"]: item["state"] for item in w.services(w.tokens())["services"]}
    assert states == {"sstp": "READY", "l2tp": "PENDING", "ikev2": "READY", "openvpn": "PENDING"}
    intent = w.intent(w.tokens(), "l2tp-main")
    assert intent["state"] == "SERVICE_NOT_READY"
    with w.app.state.sessions() as db:
        db.get(CustomerCredential, w.customer_row("alice").id).availability = "unavailable"
        db.commit()
    assert {item["state"] for item in w.services(w.tokens())["services"]} == {"PENDING"}   # no recoverable password


def test_expiry_and_quota_map_to_the_contract_states(world):
    cid = world.customer_row("alice").id
    tokens = world.tokens()
    world.update(cid, expires_at=(world.clock.now + timedelta(days=1)).isoformat())
    tokens = world.tokens()
    assert world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).json()["account"]["status"] == "ACTIVE"
    world.clock.advance(days=2)
    tokens = world.tokens()
    sync = world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).json()
    assert sync["account"]["status"] == "EXPIRED" and world.intent(tokens, "sstp-main")["state"] == "ACCOUNT_EXPIRED"
    world.update(cid, clear_expiry=True, quota_mode="limited", traffic_quota_bytes=1000)
    with world.app.state.sessions() as db:
        db.get(Customer, cid).bytes_in = 2000
        db.commit()
    tokens = world.tokens()
    assert world.intent(tokens, "sstp-main")["state"] == "SERVICE_NOT_AVAILABLE"
    usage = world.http.get("/api/client/v1/sessions", headers=world.auth(tokens)).json()
    assert usage["usage"][0]["state"] == "EXHAUSTED" and usage["volume"]["state"] == "EXHAUSTED"


# ----------------------------------------------------------------------------- intent and profile


def test_intent_then_profile_for_every_protocol_matches_the_contract(world):
    tokens = world.tokens()
    revision = world.services(tokens)["revision"]
    for service_id in ("sstp-main", "l2tp-main", "ikev2-main", "ovpn-main"):
        intent = world.intent(tokens, service_id, revision)
        assert intent["state"] == "ALLOWED" and intent["revision"] == revision
        assert_contract("Decision", intent)
        response = world.profile(tokens, service_id, intent["intent_id"], revision)
        assert response.status_code == 200, response.text
        assert response.headers["cache-control"] == "no-store"
        body = response.json()
        assert_contract("Profile", body)
        assert body["profile"]["username"] == "alice" and body["profile"]["password"] == "Pa55-word"
    l2tp = world.profile(tokens, "l2tp-main", world.intent(tokens, "l2tp-main", revision)["intent_id"], revision).json()
    assert l2tp["profile"]["psk"] == PSK and l2tp["profile"]["auth"] == "mschapv2"
    ovpn = world.profile(tokens, "ovpn-main", world.intent(tokens, "ovpn-main", revision)["intent_id"], revision).json()
    assert ovpn["profile"]["template"] == TEMPLATE and ovpn["profile"]["endpoints"][0]["hostname"] == "vpn.example.test"


def test_a_profile_needs_a_fresh_single_use_intent_for_the_same_session_and_service(world):
    tokens = world.tokens()
    revision = world.services(tokens)["revision"]
    bare = world.http.get("/api/client/v1/services/sstp-main/profile", params={"revision": revision},
                          headers=world.auth(tokens))
    assert bare.status_code == 409 and bare.json()["error"]["code"] == "CONNECT_INTENT_REQUIRED"
    intent = world.intent(tokens, "sstp-main", revision)["intent_id"]
    assert world.profile(tokens, "ikev2-main", intent, revision).status_code == 409           # another service
    assert world.profile(tokens, "sstp-main", intent, revision).status_code == 200
    assert world.profile(tokens, "sstp-main", intent, revision).status_code == 409            # used once
    other = world.tokens()
    stolen = world.intent(tokens, "sstp-main", revision)["intent_id"]
    assert world.profile(other, "sstp-main", stolen, revision).status_code == 409              # another app session
    old = world.intent(tokens, "sstp-main", revision)["intent_id"]
    world.clock.advance(seconds=121)
    tokens = world.tokens()
    assert world.profile(tokens, "sstp-main", old, revision).status_code == 409                # expired


def test_a_config_change_forces_a_refresh_before_a_profile(world):
    tokens = world.tokens()
    revision = world.services(tokens)["revision"]
    intent = world.intent(tokens, "sstp-main", revision)["intent_id"]
    world.configure(services=[{**SERVICES[0], "label": "SSTP renamed"}, *SERVICES[1:]])
    stale = world.profile(tokens, "sstp-main", intent, revision)
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "PROFILE_REFRESH_REQUIRED"
    assert world.intent(tokens, "sstp-main", revision)["state"] == "PROFILE_REFRESH_REQUIRED"


def test_the_online_limit_comes_from_the_shared_admission_rules(world):
    tokens = world.tokens()
    with world.app.state.sessions() as db:
        db.add(RadiusSession(id="s1", customer_id=world.customer_row("alice").id, nas_id="n1", boot_id=1,
                             attempt_key="k1", state="open", started_at=world.clock.now))
        db.commit()
    assert world.intent(tokens, "sstp-main")["state"] == "ONLINE_LIMIT_REACHED"
    listing = world.http.get("/api/client/v1/sessions", headers=world.auth(tokens)).json()
    assert_contract("Sessions", listing)
    assert listing["vpn_sessions"]["online_count"] == 1
    assert world.intent(tokens, "nope")["state"] == "SERVICE_NOT_AVAILABLE"


def test_secrets_are_never_written_to_the_audit_log(world):
    tokens = world.tokens()
    revision = world.services(tokens)["revision"]
    intent = world.intent(tokens, "l2tp-main", revision)["intent_id"]
    assert world.profile(tokens, "l2tp-main", intent, revision).status_code == 200
    with world.app.state.sessions() as db:
        rows = db.scalars(select(AuditEvent)).all()
        text = " ".join(row.detail for row in rows)
        actions = {row.action for row in rows}
    assert {"client.login", "client.profile", "clientapp.configure"} <= actions
    for secret in (PSK, "Pa55-word", tokens["access_token"], tokens["refresh_token"]):
        assert secret not in text


# ----------------------------------------------------------------------------- app sessions


def test_app_sessions_can_be_listed_and_revoked_but_only_your_own(world):
    world.customer("bob", password="Bob-pass-1")
    first, second = world.tokens(), world.tokens()
    bob = world.tokens("bob", "Bob-pass-1")
    listing = world.http.get("/api/client/v1/sessions", headers=world.auth(first)).json()
    assert_contract("Sessions", listing)
    ids = {item["id"] for item in listing["client_sessions"]}
    assert first["session_id"] in ids and second["session_id"] in ids and bob["session_id"] not in ids
    assert world.http.delete(f"/api/client/v1/sessions/{bob['session_id']}", headers=world.auth(first)).status_code == 404
    assert world.http.get("/api/client/v1/sync", headers=world.auth(bob)).status_code == 200
    assert world.http.delete(f"/api/client/v1/sessions/{second['session_id']}", headers=world.auth(first)).json() == {"ok": True}
    assert world.http.get("/api/client/v1/sync", headers=world.auth(second)).status_code == 401


# ----------------------------------------------------------------------------- contract


def test_the_published_contract_is_served_and_every_route_is_in_it(world):
    served = world.http.get("/api/client/v1/openapi.json").json()
    assert served == SPEC
    implemented = {(method.lower(), route.path) for route in world.app.routes if route.path.startswith("/api/client/v1/")
                   for method in getattr(route, "methods", set()) if method in {"GET", "POST", "DELETE", "PUT"}}
    documented = {(method, path) for path, ops in SPEC["paths"].items() for method in ops}
    assert documented <= implemented
    assert {path for _method, path in implemented} - {path for _m, path in documented} == {"/api/client/v1/openapi.json"}
    # Every documented error status an endpoint can return uses the contract's Error shape.
    assert_contract("Error", world.login("alice", "nope").json())
