"""MikroTik WireGuard management over the RouterOS API-SSL, with no SSH. The router here is a local TLS imitation
(tests/routeros_fake.py): it proves the protocol, the pinning and the ownership rules, not a real router."""
import json
import socket

import pytest
from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.security import vault
from ng.wireguard import routeros_api
from tests.routeros_fake import Device, FakeRouterOs
from tests.test_wireguard import approve

PASSWORD = "correct-horse-battery"


@pytest.fixture
def rig(monkeypatch):
    fake = FakeRouterOs()
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    yield http, auth, fake, app
    fake.close()


def body(fake, **extra):
    return {"host": "127.0.0.1", "port": fake.port, "user": "acctplus-api", "password": PASSWORD, "cert_fp": fake.fingerprint, **extra}


def connect(http, auth, fake, **extra):
    return http.post("/api/wireguard/api-connection", headers=auth, json=body(fake, **extra))


def register(http, auth, fake, name="edge", **extra):
    made = connect(http, auth, fake, save=True, name=name, endpoint="203.0.113.7", interface_name="acctplus-wg", listen_port=51840, **extra)
    assert made.status_code == 200 and made.json()["status"] == "CONNECTED", made.text
    return made.json()["server_id"]


def test_the_wire_format_round_trips_every_length_class():
    for n in (0, 1, 0x7F, 0x80, 0x3FFF, 0x4000, 0x1FFFFF, 0x200000, 0xFFFFFFF, 0x10000000):
        raw = routeros_api.encode_length(n)
        position = {"i": 0}
        def read(count, raw=raw, position=position):
            chunk = raw[position["i"]:position["i"] + count]
            position["i"] += count
            return chunk
        assert routeros_api.read_length(read) == n
    sentence = routeros_api.encode_sentence(["/interface/wireguard/print", "?comment=x"])
    data = {"i": 0}
    def take(count):
        chunk = sentence[data["i"]:data["i"] + count]
        data["i"] += count
        return chunk
    assert routeros_api.read_sentence(take) == ["/interface/wireguard/print", "?comment=x"]


def test_the_certificate_is_shown_for_review_before_any_credential_is_sent(rig):
    http, auth, fake, _ = rig
    first = http.post("/api/wireguard/api-connection", headers=auth, json={**body(fake), "cert_fp": ""}).json()
    assert first["status"] == "CERT_REVIEW" and first["writes_done"] is False
    assert first["certificate"]["fingerprint"] == fake.fingerprint and first["certificate"]["self_signed"] is True
    assert fake.device.logins == [] and fake.device.log == []                      # no login, no command: nothing was sent
    changed = connect(http, auth, fake, cert_fp="ab" * 32).json()
    assert changed["status"] == "CERT_CHANGED" and fake.device.logins == []


def test_a_certificate_that_changes_after_review_stops_the_connection_before_the_password(rig):
    _, _, fake, _ = rig
    with pytest.raises(routeros_api.ApiError, match="tls_pin_mismatch"):
        routeros_api.open_session("127.0.0.1", fake.port, "acctplus-api", PASSWORD, "pin", "cd" * 32, 5, 0)
    assert fake.device.logins == []


def test_verify_mode_never_trusts_a_self_signed_certificate_silently(rig):
    http, auth, fake, _ = rig
    result = connect(http, auth, fake, tls_mode="verify", cert_fp="").json()
    assert result["status"] == "ERROR" and result["error"] == "tls_certificate_untrusted" and result["hint"]
    assert fake.device.logins == []


def test_a_test_connection_is_read_only_ssh_free_and_never_returns_the_password(rig):
    http, auth, fake, _ = rig
    response = connect(http, auth, fake)
    result = response.json()
    assert result["status"] == "CONNECTED" and result["identity"] == "lab-mikrotik" and result["routeros_version"].startswith("7.15")
    assert result["capability"]["wireguard"] is True and result["wireguard_available"] is True
    assert result["writes_done"] is False and result["ssh_used"] is False and result["credential_saved"] is False
    assert PASSWORD not in response.text
    assert fake.device.logins == [("acctplus-api", True)]
    assert all(cmd.endswith("/print") for cmd in fake.device.log), fake.device.log      # nothing was added, set or removed
    assert http.get("/api/wireguard/servers", headers=auth).json()["items"] == []        # a test saves nothing


def test_a_wrong_password_a_closed_port_and_an_old_router_are_reported_exactly(rig):
    http, auth, fake, _ = rig
    wrong = connect(http, auth, fake, password="not-the-password").json()
    assert wrong["status"] == "ERROR" and wrong["error"] == "api_login_failed" and "not-the-password" not in json.dumps(wrong)
    assert fake.device.logins[-1] == ("acctplus-api", False)
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        free = probe.getsockname()[1]
    closed = http.post("/api/wireguard/api-connection", headers=auth, json={**body(fake), "port": free}).json()
    assert closed["error"] in {"api_port_closed", "router_unreachable"}
    fake.device.version, fake.device.wireguard = "6.49.10 (long-term)", False
    old = connect(http, auth, fake).json()
    assert old["status"] == "CONNECTED_UNSUPPORTED" and old["capability"]["wireguard"] is False
    refused = connect(http, auth, fake, save=True, name="old", endpoint="203.0.113.9")
    assert refused.status_code == 400 and refused.json()["detail"] == "routeros_unsupported"


def test_saving_registers_a_router_with_no_ssh_and_seals_the_credential(rig):
    http, auth, fake, app = rig
    sid = register(http, auth, fake)
    server = http.get("/api/wireguard/servers", headers=auth).json()["items"][0]
    assert server["id"] == sid and server["transport"] == "api" and server["ssh_required"] is False
    assert server["management"] == f"acctplus-api@127.0.0.1:{fake.port}" and server["credential_set"] is True
    assert server["routeros_version"].startswith("7.15") and server["status"] == "online"
    assert PASSWORD not in json.dumps(server)
    secrets = app.state.wireguard.secrets
    from ng.models import WgServer
    with app.state.sessions() as db:
        ref = db.get(WgServer, sid).ssh_credential_ref
    stored = secrets.get(ref)
    assert stored.startswith(vault.MAGIC) and PASSWORD.encode() not in stored and b"acctplus-api" not in stored
    assert vault.open_json(app.state.wireguard.credential_key, stored)["password"] == PASSWORD
    with pytest.raises(ValueError, match="credential_unreadable"):
        vault.open_json(b"\x01" * 32, stored)
    tested = http.post(f"/api/wireguard/servers/{sid}/test", headers=auth).json()
    assert tested["ok"] is True and tested["identity"] == "lab-mikrotik"
    with app.state.sessions() as db:
        from sqlalchemy import text
        trail = " ".join(row[0] for row in db.execute(text("select detail from audit_events")).all())
    assert PASSWORD not in trail and "wireguard.server.api_connection" in " ".join(r[0] for r in app.state.sessions().execute(text("select action from audit_events")).all())


def test_only_the_owner_handles_router_credentials(rig):
    http, auth, fake, app = rig
    app.state.directory.create_admin("deputy", "deputy-password", "operator")
    deputy = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "deputy", "password": "deputy-password"}).json()["token"]}
    assert connect(http, deputy, fake).status_code == 403
    assert fake.device.logins == []


def test_a_validation_error_does_not_echo_the_password(rig):
    http, auth, fake, _ = rig
    response = http.post("/api/wireguard/api-connection", headers=auth, json={"host": "127.0.0.1", "password": PASSWORD})   # no user
    assert response.status_code == 422 and PASSWORD not in response.text
    bad = connect(http, auth, fake, port=70000)
    assert bad.status_code in {400, 422} and PASSWORD not in bad.text


def test_one_click_group_sync_readback_and_rollback_work_over_the_api_and_keep_the_ownership_rules(rig):
    http, auth, fake, app = rig
    sid = register(http, auth, fake)
    prepared = http.post(f"/api/wireguard/servers/{sid}/one-click", headers=auth, json={}).json()
    assert prepared["ok"] is True and prepared["writes_done"] is False
    assert fake.device.interfaces == [] and all(cmd.endswith("/print") for cmd in fake.device.log)      # the preview only read
    gid = prepared["group_id"]
    group = next(g for g in http.get("/api/wireguard/groups", headers=auth).json()["items"] if g["id"] == gid)
    assert group["subnet"].endswith("/18")
    http.post(f"/api/wireguard/groups/{gid}", headers=auth, json={"endpoint_domain": "wg.example.test"})
    peer = http.post("/api/wireguard/peers", headers=auth, json={"group_id": gid, "name": "alice"}).json()
    assert fake.device.interfaces == [] and peer["sync"]["servers"][0]["error"] == "write_not_approved"      # credentials are not permission
    approve(http, auth, {"id": sid, "name": "edge"})
    fake.device.foreign_peer = {".id": "*F00", "interface": "wg-other", "public-key": "A" * 43 + "=", "allowed-address": "192.0.2.9/32", "comment": "someone-elses"}
    fake.device.peers.append(dict(fake.device.foreign_peer))
    synced = http.post(f"/api/wireguard/groups/{gid}/sync", headers=auth).json()
    assert synced["servers"][0]["ok"] is True, synced
    assert len(fake.device.interfaces) == 1 and fake.device.interfaces[0]["comment"].startswith("acctplus-wg-if:")
    assert fake.device.interfaces[0]["public-key"] == group["public_key"] and fake.device.addresses[0]["address"].endswith("/32")
    owned = [p for p in fake.device.peers if p.get("comment", "").startswith("acctplus-wg:")]
    assert len(owned) == 1 and owned[0]["allowed-address"] == peer["tunnel_address"] + "/32"
    assert any(r.get("comment") == owned[0]["comment"] for r in fake.device.routes)
    again = http.post(f"/api/wireguard/groups/{gid}/sync", headers=auth).json()
    assert again["servers"][0]["ok"] is True and len(fake.device.interfaces) == 1 and len(fake.device.peers) == 2          # idempotent
    fake.device.leak_private_key = True
    state = app.state.wireguard.router_for(type("T", (), {"id": sid})()).read()
    assert all("private-key" not in row for row in state["interfaces"])                   # never read back into the application
    observed = http.post(f"/api/wireguard/servers/{sid}/observe", headers=auth).json()
    assert observed["drift"] == 0
    plan = http.post(f"/api/wireguard/groups/{gid}/rollback", headers=auth, json={"server_id": sid, "dry_run": True}).json()
    assert plan["writes_done"] is False and plan["peers"] == [owned[0]["comment"]]
    done = http.post(f"/api/wireguard/groups/{gid}/rollback", headers=auth, json={"server_id": sid, "dry_run": False}).json()
    assert done["ok"] is True
    assert [p["comment"] for p in fake.device.peers] == ["someone-elses"] and fake.device.interfaces == []        # only our own objects went


def test_an_interface_that_is_not_ours_is_never_touched(rig):
    http, auth, fake, _ = rig
    sid = register(http, auth, fake)
    fake.device.interfaces.append({".id": "*77", "name": "acctplus-wg", "listen-port": "51999", "comment": "customer-vpn"})
    prepared = http.post(f"/api/wireguard/servers/{sid}/one-click", headers=auth, json={}).json()
    approve(http, auth, {"id": sid, "name": "edge"})
    http.post(f"/api/wireguard/groups/{prepared['group_id']}", headers=auth, json={"endpoint_domain": "wg.example.test"})
    result = http.post(f"/api/wireguard/groups/{prepared['group_id']}/sync", headers=auth).json()["servers"][0]
    assert result["ok"] is False and result["error"] in {"interface_unowned", "interface_name_taken"}
    assert fake.device.interfaces == [{".id": "*77", "name": "acctplus-wg", "listen-port": "51999", "comment": "customer-vpn"}]
    assert not any(cmd.endswith(("/add", "/set", "/remove")) for cmd in fake.device.log)


def test_a_password_change_keeps_the_write_approval_but_a_different_router_ends_it(rig):
    http, auth, fake, _ = rig
    sid = register(http, auth, fake)
    approve(http, auth, {"id": sid, "name": "edge"})
    fake.device.users["acctplus-api"] = "a-new-long-password"
    rotated = http.post(f"/api/wireguard/servers/{sid}/api-connection", headers=auth,
                        json={**body(fake), "password": "a-new-long-password", "save": True}).json()
    assert rotated["credential_saved"] is True
    server = http.get("/api/wireguard/servers", headers=auth).json()["items"][0]
    assert server["write_approved"] is True
    fake.device.users["other"] = "another-long-password"
    moved = http.post(f"/api/wireguard/servers/{sid}/api-connection", headers=auth,
                      json={**body(fake), "user": "other", "password": "another-long-password", "save": True}).json()
    assert moved["credential_saved"] is True
    assert http.get("/api/wireguard/servers", headers=auth).json()["items"][0]["write_approved"] is False


def test_an_api_router_changes_its_management_only_through_its_api_connection(rig):
    http, auth, fake, _ = rig
    sid = register(http, auth, fake)
    blocked = http.post(f"/api/wireguard/servers/{sid}", headers=auth, json={"ssh_target": "admin@203.0.113.9"})
    assert blocked.status_code == 400 and blocked.json()["detail"] == "management_change_uses_api_connection"


def test_the_one_time_router_prerequisites_are_listed_and_ssh_is_not_one_of_them(rig):
    http, auth, _, _ = rig
    plan = http.get("/api/wireguard/api-prerequisites", headers=auth, params={"source": "192.0.2.10/32"}).json()
    assert plan["ssh_required"] is False and plan["plaintext_api"] == "not supported"
    text = json.dumps(plan)
    assert "api-ssl" in text and "192.0.2.10/32" in text and "/ip service set api disabled=yes" in text and "sensitive" in text
    assert "ssh" not in " ".join(c for step in plan["steps"] for c in step["commands"]).replace("!ssh", "")


def test_capacity_toggle_checks_ownership_and_only_changes_the_enabled_bit(rig):
    http, auth, fake, app = rig
    sid = register(http, auth, fake)
    router = app.state.wireguard.router_for(type("Target", (), {"id": sid})())
    spec = {"marker": "acctplus-wg:" + "a" * 32, "interface": "acctplus-wg",
            "public_key": "A" * 43 + "=", "allowed_address": "192.0.2.15/32"}
    original = {".id": "*101", "comment": spec["marker"], "interface": spec["interface"],
                "public-key": spec["public_key"], "allowed-address": spec["allowed_address"],
                "name": "disposable", "disabled": "no", "persistent-keepalive": "6s"}
    other = {**original, ".id": "*102", "comment": "unrelated", "allowed-address": "192.0.2.18/32"}
    fake.device.peers[:] = [dict(original), dict(other)]

    with pytest.raises(ValueError, match="scoped_peer_ownership_mismatch"):
        router.set_peer_enabled({**spec, "public_key": "B" * 43 + "="}, False)
    assert fake.device.peers == [original, other]
    assert router.set_peer_enabled(spec, False) is True
    assert router.set_peer_enabled(spec, False) is False
    assert fake.device.peers == [{**original, "disabled": "yes"}, other]
    assert router.set_peer_enabled(spec, True) is True
    assert fake.device.peers == [original, other]
    assert fake.device.log.count("/interface/wireguard/peers/set") == 2
