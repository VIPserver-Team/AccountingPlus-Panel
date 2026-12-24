"""One customer, several backends. Remote calls use a fake panel only."""
import json
import time

from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.wireguard.router import MemoryRouter


class Panel:
    def __init__(self):
        self.inbounds = []
        self.down = False
        self.last_online = 0

    def __call__(self, method, path, form=None, json_body=None, headers=None, query=None):
        if self.down:
            return 500, {}, ""
        if path == "/":
            return 200, {}, '<meta name="csrf-token" content="tok">'
        if path == "/login":
            return 200, {"success": True}, ""
        if path == "/panel/api/server/status":
            return 200, {"success": True, "obj": {"panelVersion": "3.9.0"}}, ""
        if path == "/panel/api/inbounds/list":
            return 200, {"success": True, "obj": self.inbounds}, ""
        if path == "/panel/api/server/getNewVlessEnc":
            return 200, {"success": True, "obj": {"auths": [{
                "id": "x25519",
                "decryption": "mlkem768x25519plus.dec",
                "encryption": "mlkem768x25519plus.enc",
            }]}}, ""
        if path == "/panel/api/inbounds/add":
            self.inbounds.append(dict(json_body, id=len(self.inbounds) + 1))
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/clients/update/"):
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/clients/get/"):
            email = path.rsplit("/", 1)[-1]
            client = {"email": email, "enable": True, "expiryTime": 0}
            return 200, {"success": True, "obj": {"client": client}}, ""
        if path.startswith("/panel/api/clients/traffic/"):
            return 200, {"success": True, "obj": {"up": 10, "down": 20, "lastOnline": self.last_online}}, ""
        if path.startswith("/panel/api/clients/links/"):
            return 200, {"success": True, "obj": "vless://secret-link"}, ""
        if path.startswith("/panel/api/clients/del/") or path.startswith("/panel/api/inbounds/del/"):
            if path.startswith("/panel/api/inbounds/del/"):
                ident = path.rsplit("/", 1)[-1]
                self.inbounds = [row for row in self.inbounds if str(row.get("id")) != ident]
            return 200, {"success": True}, ""
        return 404, {"success": False}, ""


def _owner():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "Lab", "max_session_cap": 4, "allowed_protocols": ["sstp", "vless", "shadowsocks", "ssh"],
    }).json()["id"]
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller, "name": "Lab", "session_cap": 1,
        "protocols": ["sstp", "vless", "shadowsocks", "ssh"],
    }).json()["id"]
    customer = http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller, "group_id": group, "username": "alice", "password": "1",
    }).json()
    panels = {}

    def transport_for(endpoint):
        return panels.setdefault(endpoint.id, Panel())

    app.state.ras.transport_for = transport_for
    return http, auth, app, customer, panels


def _endpoint(http, auth, name, kind="sanaei"):
    response = http.post("/api/ras", headers=auth, json={
        "kind": kind, "name": name, "endpoint": "https://" + name + ".example",
        "username": "panel", "password": "panel-secret",
    })
    assert response.status_code == 200
    assert "panel-secret" not in json.dumps(response.json())
    return response.json()["id"]


def test_one_customer_syncs_to_two_mock_panels_and_their_traffic_is_one_shared_usage():
    http, auth, app, customer, panels = _owner()
    first = _endpoint(http, auth, "alpha")
    second = _endpoint(http, auth, "beta")
    for ident, protocol in ((first, "vless"), (second, "shadowsocks")):
        assigned = http.post("/api/ras/endpoint/" + ident + "/assignments", headers=auth, json={
            "customer_id": customer["id"], "protocol": protocol,
        })
        assert assigned.status_code == 200 and assigned.json()["customer_kept"] is True
    panels.setdefault(first, Panel()).last_online = int(time.time() * 1000)
    synced = http.post("/api/ras/endpoint/" + first + "/sync", headers=auth)
    assert synced.status_code == 200 and synced.json()["ok"] is True
    assert synced.json()["live_qualified"] is False
    again = http.post("/api/ras/endpoint/" + first + "/sync", headers=auth)
    assert again.json()["ok"] is True
    assert again.json()["results"][0]["detail"] == "updated"
    assert len(panels[first].inbounds) == 1
    http.post("/api/ras/endpoint/" + second + "/sync", headers=auth)
    services = http.get("/api/customers/" + customer["id"] + "/services", headers=auth).json()["items"]
    body = json.dumps(services)
    assert "vless://secret-link" not in body and "panel-secret" not in body
    by_protocol = {item["protocol"]: item for item in services}
    assert by_protocol["vless"]["bytes_in"] == 10 and by_protocol["vless"]["online_state"] == "online"
    assert by_protocol["shadowsocks"]["provisioning_state"] == "ready"
    revealed = http.post(
        "/api/customers/" + customer["id"] + "/services/" + by_protocol["vless"]["id"] + "/subscription",
        headers=auth,
    )
    assert revealed.status_code == 200 and revealed.json()["subscription"] == "vless://secret-link"
    record = http.get("/api/customers/" + customer["id"], headers=auth).json()
    assert record["bytes_in"] == 20 and record["bytes_out"] == 40      # one shared usage: each panel's reading (10 / 20) merged once, the repeated sync of the first panel added nothing
    listed = http.get("/api/customers", headers=auth).json()["items"]
    assert sum(1 for item in listed if item["username"] == "alice") == 1


def test_a_failed_panel_keeps_the_customer_and_can_be_retried():
    http, auth, _app, customer, panels = _owner()
    ident = _endpoint(http, auth, "gamma")
    http.post("/api/ras/endpoint/" + ident + "/assignments", headers=auth, json={
        "customer_id": customer["id"], "protocol": "vless",
    })
    panels.setdefault(ident, Panel()).down = True
    failed = http.post("/api/ras/endpoint/" + ident + "/sync", headers=auth)
    assert failed.json()["ok"] is False and failed.json()["detail"] == "provider_unreachable"
    assert any(item["username"] == "alice" for item in http.get("/api/customers", headers=auth).json()["items"])
    panels[ident].down = False
    retried = http.post("/api/ras/endpoint/" + ident + "/sync", headers=auth)
    assert retried.json()["ok"] is True
    removed = http.post("/api/ras/endpoint/" + ident + "/assignments/" + retried.json()["results"][0]["id"] + "/remove", headers=auth)
    assert removed.json()["customer_kept"] is True
    assert http.get("/api/customers/" + customer["id"], headers=auth).status_code == 200


def test_shahan_removal_needs_a_reachable_panel_and_auditor_access_stays_closed():
    http, auth, app, customer, _panels = _owner()
    ident = _endpoint(http, auth, "shahan-lab", kind="shahan")
    assigned = http.post("/api/ras/endpoint/" + ident + "/assignments", headers=auth, json={
        "customer_id": customer["id"], "protocol": "ssh",
    })
    assert assigned.status_code == 200
    removed = http.post(
        "/api/ras/endpoint/" + ident + "/assignments/" + assigned.json()["id"] + "/remove",
        headers=auth,
    )
    assert removed.status_code == 400
    assert removed.json()["detail"] == "provider_unreachable"                  # the fake here is a Sanaei panel: nothing is deleted
    assert http.get("/api/customers/" + customer["id"], headers=auth).status_code == 200
    made = http.post("/api/admins", headers=auth, json={
        "username": "audit", "password": "1", "role": "auditor", "status": "active",
    })
    assert made.status_code == 200
    token = http.post("/api/login", json={"username": "audit", "password": "1"}).json()["token"]
    denied = http.get("/api/ras", headers={"Authorization": "Bearer " + token})
    assert denied.status_code == 403


def test_wireguard_readback_stays_on_the_memory_router(monkeypatch):
    def explode(*_args, **_kwargs):
        raise AssertionError("router ssh")

    monkeypatch.setattr("ng.wireguard.router.subprocess.run", explode)
    http, auth, app, _customer, _panels = _owner()
    app.state.wireguard.router_for = lambda server: MemoryRouter()
    app.state.wireguard.keygen = lambda: ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa=", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb=")
    created = http.post("/api/wireguard/servers", headers=auth, json={
        "name": "fixture", "ssh_target": "acctplus@203.0.113.10", "endpoint": "203.0.113.10",
    })
    assert created.status_code == 200
    observed = http.post("/api/wireguard/servers/" + created.json()["id"] + "/observe", headers=auth)
    assert observed.status_code == 200 and observed.json()["drift"] == 0
