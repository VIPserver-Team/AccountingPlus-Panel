"""ISP and administrator trees reject cycles and out-of-scope parents."""
from fastapi.testclient import TestClient

from ng.api.app import create_app


def client():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    return http, {"Authorization": "Bearer " + token}


def isp(http, auth, name, parent=None):
    body = {"name": name, "max_session_cap": 4, "allowed_protocols": ["sstp", "l2tp"]}
    if parent:
        body["parent_id"] = parent
    response = http.post("/api/resellers", headers=auth, json=body)
    assert response.status_code == 200, response.text
    return response.json()["id"]


def test_isp_tree_counts_and_rejects_a_cycle():
    http, auth = client()
    root = isp(http, auth, "Main")
    child = isp(http, auth, "Branch", root)
    leaf = isp(http, auth, "Shop", child)
    listed = http.get("/api/resellers", headers=auth).json()["items"]
    by_name = {item["name"]: item for item in listed}
    assert by_name["Branch"]["parent_name"] == "Main"
    assert "Shop" in by_name["Branch"]["children"]
    assert by_name["Main"]["admin_count"] >= 0
    cycle = http.post("/api/resellers/" + root, headers=auth, json={"parent_id": leaf})
    assert cycle.status_code == 400
    assert cycle.json()["detail"] == "cycle"
    moved = http.post("/api/resellers/" + leaf, headers=auth, json={"parent_id": root})
    assert moved.status_code == 200
    again = {item["id"]: item for item in http.get("/api/resellers", headers=auth).json()["items"]}
    assert again[leaf]["parent_id"] == root


def test_admin_tree_does_not_copy_permissions_or_loop():
    http, auth = client()
    home = isp(http, auth, "Desk")
    parent = http.post("/api/admins", headers=auth, json={
        "username": "parent-op", "password": "1", "role": "operator",
        "reseller_id": home, "status": "disabled",
    })
    child = http.post("/api/admins", headers=auth, json={
        "username": "child-op", "password": "01", "role": "operator",
        "reseller_id": home, "status": "disabled",
    })
    assert parent.status_code == 200 and child.status_code == 200
    parent_id = parent.json()["id"]
    child_id = child.json()["id"]
    placed = http.post("/api/admins/" + child_id, headers=auth, json={"parent_admin_id": parent_id})
    assert placed.status_code == 200
    detail = http.get("/api/admins/" + parent_id, headers=auth).json()
    assert detail["child_admins"] == 1
    assert detail["children"][0]["username"] == "child-op"
    assert detail["children"][0]["status"] == "disabled"
    child_detail = http.get("/api/admins/" + child_id, headers=auth).json()
    assert child_detail["parent_username"] == "parent-op"
    assert child_detail["permissions"] == []
    loop = http.post("/api/admins/" + parent_id, headers=auth, json={"parent_admin_id": child_id})
    assert loop.status_code == 400
    assert loop.json()["detail"] == "cycle"
    created = http.post("/api/admins", headers=auth, json={
        "username": "nested-op", "password": "1", "role": "operator",
        "reseller_id": home, "status": "disabled", "parent_admin_id": parent_id,
    })
    assert created.status_code == 200
    nested = http.get("/api/admins/" + created.json()["id"], headers=auth).json()
    assert nested["parent_username"] == "parent-op"
    assert nested["permissions"] == []
    assert nested["status"] == "disabled"
    audit = http.get("/api/audit", headers=auth).json()["items"]
    assert any(row["actor"] == "owner" and row["target_id"] == created.json()["id"] for row in audit)


def test_operator_cannot_detach_an_isp_to_the_root():
    http, auth = client()
    root = isp(http, auth, "Root")
    child = isp(http, auth, "Leaf", root)
    made = http.post("/api/admins", headers=auth, json={
        "username": "ops", "password": "1", "role": "operator", "status": "active",
    })
    assert made.status_code == 200
    token = http.post("/api/login", json={"username": "ops", "password": "1"}).json()["token"]
    denied = http.post("/api/resellers/" + child, headers={"Authorization": "Bearer " + token}, json={"parent_id": None})
    assert denied.status_code == 403
