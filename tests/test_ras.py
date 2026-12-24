from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.wireguard.router import MemoryRouter, _ssh_argv


def test_credit_adjustment_is_refused_and_ras_lists_each_kind():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "root", "max_session_cap": 2, "allowed_protocols": ["sstp"],
    }).json()
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": "open", "session_cap": 1,
        "protocols": ["sstp"], "traffic_quota_bytes": None,
    }).json()
    customer = http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": "alice", "password": "alice-password-1",
    }).json()
    refused = http.post("/api/customers/" + customer["id"] + "/credit", headers=auth, json={"delta": 5, "reason": "adjustment"})
    assert refused.status_code == 410 and refused.json()["detail"] == "credit_retired"
    http.post("/api/nas", headers=auth, json={
        "name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10",
        "shared_secret": "nextgen-radius-secret",
    })
    routers = {}
    app.state.wireguard.router_for = lambda server: routers.setdefault(server.id, MemoryRouter())
    app.state.wireguard.keygen = lambda: ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=")
    http.post("/api/wireguard/servers", headers=auth, json={
        "name": "edge-wg", "ssh_target": "acctplus@203.0.113.10", "endpoint": "203.0.113.10",
    })
    http.post("/api/ras", headers=auth, json={"kind": "sanaei", "name": "panel", "endpoint": "203.0.113.20"})
    items = http.get("/api/ras", headers=auth).json()["items"]
    kinds = {row["kind"] for row in items}
    assert {"classic", "wireguard", "sanaei"} <= kinds
    sanaei = next(row for row in items if row["kind"] == "sanaei")
    tested = http.post("/api/ras/endpoint/" + sanaei["id"] + "/test", headers=auth)
    assert tested.json()["ok"] is False and tested.json()["status"] == "not_configured"
    wireguard = next(row for row in items if row["kind"] == "wireguard")
    assert wireguard["live_qualified"] is False and wireguard["operational"] is False
    opened = http.get("/api/ras/wireguard/" + wireguard["id"], headers=auth)
    assert opened.json()["live_qualified"] is False and opened.json()["operational"] is False
    checked = http.post("/api/ras/wireguard/" + wireguard["id"] + "/test", headers=auth)
    assert checked.json()["ok"] is True and checked.json()["identity"] == "memory"


def test_router_ssh_uses_the_service_key_when_configured(monkeypatch):
    monkeypatch.setenv("NG_ROUTER_SSH_KEY", "/var/lib/vpnplus-nextgen/secrets/router_ed25519")
    monkeypatch.setenv("NG_ROUTER_KNOWN_HOSTS", "/var/lib/vpnplus-nextgen/secrets/router_known_hosts")
    argv = _ssh_argv("acctplus@203.0.113.10")
    assert argv[argv.index("-i") + 1].endswith("router_ed25519")
    assert "StrictHostKeyChecking=yes" in argv
