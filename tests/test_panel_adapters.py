import json

from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.ras.sanaei import CAPABILITIES as SANAEI
from ng.ras.sanaei import SanaeiClient
from ng.ras.shahan import CAPABILITIES as SHAHAN
from ng.ras.shahan import PanelError, ShahanClient


def _script(responses):
    pending = list(responses)
    calls = []

    def transport(method, path, form=None, json_body=None, headers=None, query=None):
        calls.append((method, path, json_body))
        return pending.pop(0)

    transport.calls = calls
    return transport


def test_sanaei_contract_uses_a_fake_panel_and_is_not_live_qualified():
    assert "traffic_quota_enforcement" in SANAEI["unavailable"]
    assert SANAEI["live_qualified"] is False
    transport = _script([
        (200, {}, '<meta name="csrf-token" content="tok">'),
        (200, {"success": True}, ""),
        (200, {"success": True, "obj": {"panelVersion": "3.8.5"}}, ""),
        (200, {"success": True, "obj": []}, ""),
        (200, {"success": True, "obj": {"auths": [{
            "id": "x25519", "decryption": "mlkem768x25519plus.dec", "encryption": "mlkem768x25519plus.enc",
        }]}}, ""),
        (200, {"success": True}, ""),
        (200, {"success": True, "obj": {"client": {"enable": True, "expiryTime": 1}}}, ""),
        (200, {"success": True, "obj": {"up": 1, "down": 2}}, ""),
    ])
    client = SanaeiClient(transport)
    client.login("panel", "secret")
    assert client.health()["panelVersion"] == "3.8.5"
    assert client.provision("account", "vless", True, 1, "alice") == "created"
    added = next(body for method, path, body in transport.calls if path == "/panel/api/inbounds/add")
    settings = json.loads(added["settings"])
    assert settings["decryption"].startswith("mlkem768x25519plus.")
    assert "method" not in settings["clients"][0]
    observed = client.observe("alice")
    assert observed["up"] == 1 and observed["live_qualified"] is False
    paths = [path for _method, path, _body in transport.calls]
    assert paths[:6] == [
        "/", "/login", "/panel/api/server/status", "/panel/api/inbounds/list",
        "/panel/api/server/getNewVlessEnc", "/panel/api/inbounds/add",
    ]


def test_shahan_native_operations_are_listed_but_not_live_qualified():
    for operation in ("suspend", "unsuspend", "delete", "edit", "converge", "subscription"):
        assert operation in SHAHAN["operations"]
    assert "traffic_quota" in SHAHAN["unavailable"] and "online_status" in SHAHAN["unavailable"]
    assert SHAHAN["auth"] == ["admin_password"] and SHAHAN["live_qualified"] is False


def test_shadowsocks_keeps_the_cipher_on_the_inbound():
    transport = _script([
        (200, {"success": True, "obj": []}, ""),
        (200, {"success": True}, ""),
    ])
    client = SanaeiClient(transport)
    assert client.provision("account", "shadowsocks", True, 1, "alice") == "created"
    added = next(body for _method, path, body in transport.calls if path == "/panel/api/inbounds/add")
    settings = json.loads(added["settings"])
    assert settings["method"] == "aes-256-gcm"
    assert "method" not in settings["clients"][0]


def test_assignments_do_not_call_a_panel_or_delete_the_customer():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    login = http.post("/api/login", json={"username": "owner", "password": "owner-password"})
    owner = {"Authorization": "Bearer " + login.json()["token"]}
    reseller = http.post("/api/resellers", json={
        "name": "Lab", "max_session_cap": 2, "allowed_protocols": ["ikev2", "vless"],
    }, headers=owner).json()["id"]
    group = http.post("/api/groups", json={
        "reseller_id": reseller, "name": "Lab", "protocols": ["ikev2", "vless"], "session_cap": 1,
    }, headers=owner).json()["id"]
    customer = http.post("/api/customers", json={
        "reseller_id": reseller, "group_id": group, "username": "alice", "password": "alice-pass-1",
    }, headers=owner).json()
    created = []
    for name in ("one", "two"):
        response = http.post("/api/ras", json={
            "kind": "sanaei", "name": name, "endpoint": "https://panel.example",
            "username": "panel", "password": "panel-secret",
        }, headers=owner)
        assert response.status_code == 200
        assert "panel-secret" not in json.dumps(response.json())
        created.append(response.json()["id"])
        assigned = http.post("/api/ras/endpoint/" + response.json()["id"] + "/assignments", json={
            "customer_id": customer["id"], "protocol": "vless",
        }, headers=owner)
        assert assigned.status_code == 200 and assigned.json()["customer_kept"] is True
    synced = http.post("/api/ras/endpoint/" + created[0] + "/sync", headers=owner)
    assert synced.json()["ok"] is False
    assert synced.json()["live_qualified"] is False
    assert synced.json()["detail"] == "provider_unreachable"                     # the real transport was used (no switch) and the test network refused it
    services = http.get("/api/customers/" + customer["id"] + "/services", headers=owner).json()["items"]
    assert len(services) == 2 and {item["protocol"] for item in services} == {"vless"}
    listed = http.get("/api/customers", headers=owner).json()["items"]
    assert any(item["username"] == "alice" for item in listed)
    blocked = http.delete("/api/ras/endpoint/" + created[0], headers=owner)
    assert blocked.status_code == 400 and blocked.json()["detail"] == "ras_in_use"
