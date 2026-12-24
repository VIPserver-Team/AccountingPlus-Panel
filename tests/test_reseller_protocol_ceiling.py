"""The Owner can raise an ISP's protocol ceiling (add only), within its parent's ceiling, and it is audited."""
import json

from fastapi.testclient import TestClient

from ng.api.app import create_app


def _world():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    app.state.directory.create_admin("op", "op-password", "operator")

    def login(user, password):
        token = http.post("/api/login", json={"username": user, "password": password}).json()["token"]
        return {"Authorization": "Bearer " + token}
    return http, login("owner", "owner-password"), login("op", "op-password")


def _isp(http, auth, name, protocols, parent=None):
    body = {"name": name, "max_session_cap": 4, "allowed_protocols": protocols}
    if parent:
        body["parent_id"] = parent
    return http.post("/api/resellers", headers=auth, json=body).json()["id"]


def _allowed(http, auth, ident):
    row = next(i for i in http.get("/api/resellers", headers=auth).json()["items"] if i["id"] == ident)
    raw = row["allowed_protocols"]
    return sorted(json.loads(raw) if isinstance(raw, str) else raw)


def test_the_owner_raises_a_ceiling_by_adding_and_a_group_can_then_use_the_protocol():
    http, auth, _op = _world()
    isp = _isp(http, auth, "main", ["sstp", "l2tp"])
    group = http.post("/api/groups", headers=auth, json={"reseller_id": isp, "name": "Test", "session_cap": 1, "protocols": ["sstp"]}).json()["id"]
    blocked = http.post("/api/groups/" + group, headers=auth, json={"protocols": ["sstp", "vless"]})
    assert blocked.status_code == 403 and blocked.json()["detail"] == "protocol_ceiling"
    done = http.post("/api/resellers/" + isp, headers=auth, json={"allow_protocols": ["vless"]})
    assert done.status_code == 200
    assert _allowed(http, auth, isp) == ["l2tp", "sstp", "vless"]                      # what was allowed stays allowed
    assert http.post("/api/groups/" + group, headers=auth, json={"protocols": ["sstp", "vless"]}).status_code == 200
    assert http.post("/api/resellers/" + isp, headers=auth, json={"allow_protocols": ["vless"]}).status_code == 200      # again: nothing changes
    assert http.post("/api/resellers/" + isp, headers=auth, json={"allow_protocols": []}).status_code == 200
    assert http.post("/api/resellers/" + isp, headers=auth, json={"allow_protocols": ["sstp"]}).status_code == 200      # never removes
    assert _allowed(http, auth, isp) == ["l2tp", "sstp", "vless"]
    trail = [a for a in http.get("/api/audit", headers=auth).json()["items"] if a["action"] == "reseller.update"]
    assert sum("protocols_added" in json.dumps(a) for a in trail) == 1                  # only the change that added something is marked


def test_only_the_owner_may_raise_a_ceiling_and_only_to_known_protocols_within_the_parent():
    http, auth, op = _world()
    parent = _isp(http, auth, "parent", ["sstp", "l2tp"])
    child = _isp(http, auth, "child", ["sstp"], parent)
    refused = http.post("/api/resellers/" + parent, headers=op, json={"allow_protocols": ["vless"]})
    assert refused.status_code == 403 and _allowed(http, auth, parent) == ["l2tp", "sstp"]
    assert http.post("/api/resellers/" + parent, headers=auth, json={"allow_protocols": ["nope"]}).json()["detail"] == "protocols_invalid"
    above = http.post("/api/resellers/" + child, headers=auth, json={"allow_protocols": ["vless"]})
    assert above.status_code == 403 and above.json()["detail"] == "protocol_ceiling"           # a child cannot exceed its parent
    assert http.post("/api/resellers/" + parent, headers=auth, json={"allow_protocols": ["vless"]}).status_code == 200
    assert http.post("/api/resellers/" + child, headers=auth, json={"allow_protocols": ["vless"]}).status_code == 200
    assert _allowed(http, auth, child) == ["sstp", "vless"]
