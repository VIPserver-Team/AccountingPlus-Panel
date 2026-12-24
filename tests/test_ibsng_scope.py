"""IBSng grants limit ISP, group, reveal, export, and direct id access."""
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.models import Admin, AdminGrant, GroupAttribute


def client():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app, client=("127.0.0.1", 50000))                  # the local proxy: only a request that comes from it is believed about the caller's address (X-Forwarded-For)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    return http, auth


def isp(http, auth, name):
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": name, "max_session_cap": 4, "allowed_protocols": ["sstp", "l2tp"],
    }).json()
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": name + "-pack", "session_cap": 1, "protocols": ["sstp"],
    }).json()
    customer = http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": name + "-user", "password": "1",
    }).json()
    return reseller, group, customer


def grant(http, username, rows):
    with http.app.state.sessions() as db:
        admin = db.scalar(select(Admin).where(Admin.username == username))
        for name, value in rows:
            db.add(AdminGrant(id=str(uuid.uuid4()), admin_id=admin.id, permission=name, perm_value=value))
        db.commit()


def test_login_address_limit_does_not_block_the_owner():
    http, auth = client()
    made = http.post("/api/admins", headers=auth, json={
        "username": "desk", "password": "1", "role": "operator", "status": "active",
    })
    assert made.status_code == 200
    grant(http, "desk", [("LIMIT LOGIN ADDR", "198.51.100.9")])
    blocked = http.post("/api/login", json={"username": "desk", "password": "1"},
                        headers={"x-forwarded-for": "203.0.113.5"})
    assert blocked.status_code == 401
    allowed = http.post("/api/login", json={"username": "desk", "password": "1"},
                        headers={"x-forwarded-for": "198.51.100.9"})
    assert allowed.status_code == 200
    owner = http.post("/api/login", json={"username": "owner", "password": "owner-password"},
                      headers={"x-forwarded-for": "203.0.113.5"})
    assert owner.status_code == 200


def test_scoped_admin_cannot_read_or_reveal_another_isp():
    http, auth = client()
    home, home_group, home_user = isp(http, auth, "alpha")
    _other, _other_group, foreign = isp(http, auth, "beta")
    made = http.post("/api/admins", headers=auth, json={
        "username": "alpha-admin", "password": "1", "role": "operator",
        "reseller_id": home["id"], "status": "active",
    })
    assert made.status_code == 200
    grant(http, "alpha-admin", [
        ("GET USER INFORMATION", ""),
        ("SEARCH USER", ""),
        ("GROUP ACCESS", home_group["id"]),
    ])
    token = http.post("/api/login", json={"username": "alpha-admin", "password": "1"}).json()["token"]
    scoped = {"Authorization": "Bearer " + token}
    found = http.get("/api/customers", headers=scoped)
    assert found.status_code == 200
    names = [item["username"] for item in found.json()["items"]]
    assert names == ["alpha-user"]
    assert http.get("/api/customers/" + foreign["id"], headers=scoped).status_code == 403
    assert http.get("/api/customers/" + home_user["id"], headers=scoped).status_code == 200
    denied = http.post("/api/customers/credentials", headers=scoped, json={"ids": [home_user["id"]]})
    assert denied.status_code == 403
    exported = http.get("/api/customers/export", headers=scoped).text
    assert "alpha-user" in exported and "beta-user" not in exported and "password" not in exported.splitlines()[0]
    blocked = http.post("/api/customers/" + foreign["id"], headers=scoped, json={"status": "active"})
    assert blocked.status_code == 403
    owner_found = http.get("/api/customers", headers=auth, params={"page_size": 10})
    assert {item["username"] for item in owner_found.json()["items"]} >= {"alpha-user", "beta-user"}


def test_reveal_refuses_a_mixed_batch_and_allows_the_home_password():
    http, auth = client()
    home, home_group, home_user = isp(http, auth, "alpha")
    _other, _other_group, foreign = isp(http, auth, "beta")
    http.post("/api/admins", headers=auth, json={
        "username": "alpha-see", "password": "7", "role": "operator",
        "reseller_id": home["id"], "status": "active",
    })
    grant(http, "alpha-see", [
        ("GET USER INFORMATION", ""),
        ("SEE SAVED USERNAME PASSWORDS", ""),
        ("GROUP ACCESS", "alpha-pack"),
    ])
    token = http.post("/api/login", json={"username": "alpha-see", "password": "7"}).json()["token"]
    scoped = {"Authorization": "Bearer " + token}
    mixed = http.post("/api/customers/credentials", headers=scoped, json={"ids": [home_user["id"], foreign["id"]]})
    assert mixed.status_code == 403 and "7" not in mixed.text and home_user["id"] not in mixed.text
    shown = http.post("/api/customers/credentials", headers=scoped, json={"ids": [home_user["id"]]})
    assert shown.status_code == 200 and shown.json()["items"][0]["password"] == "1"
    printed = http.post("/api/customers/credentials", headers=scoped, json={
        "ids": [foreign["id"]], "format": "csv",
    })
    assert printed.status_code == 403


def test_god_stays_inside_the_home_isp_and_a_disabled_admin_cannot_log_in():
    http, auth = client()
    home, _home_group, _home_user = isp(http, auth, "alpha")
    child = http.post("/api/resellers", headers=auth, json={
        "name": "alpha-child", "parent_id": home["id"], "max_session_cap": 2, "allowed_protocols": ["sstp"],
    }).json()
    child_group = http.post("/api/groups", headers=auth, json={
        "reseller_id": child["id"], "name": "child-pack", "session_cap": 1, "protocols": ["sstp"],
    }).json()
    isp(http, auth, "beta")
    http.post("/api/admins", headers=auth, json={
        "username": "alpha-god", "password": "1", "role": "operator",
        "reseller_id": home["id"], "status": "active",
    })
    grant(http, "alpha-god", [("GOD", "")])
    token = http.post("/api/login", json={"username": "alpha-god", "password": "1"}).json()["token"]
    scoped = {"Authorization": "Bearer " + token}
    groups = [item["name"] for item in http.get("/api/groups", headers=scoped).json()["items"]]
    assert "alpha-pack" in groups and "child-pack" in groups and "beta-pack" in groups
    assert child_group["id"]
    http.post("/api/admins", headers=auth, json={
        "username": "alpha-off", "password": "1", "role": "operator",
        "reseller_id": home["id"], "status": "disabled",
    })
    grant(http, "alpha-off", [("GOD", "")])
    assert http.post("/api/login", json={"username": "alpha-off", "password": "1"}).status_code == 401


def test_group_edit_clears_idle_and_keeps_unknown_attributes():
    http, auth = client()
    reseller, group, _customer = isp(http, auth, "alpha")
    with http.app.state.sessions() as db:
        db.add(GroupAttribute(id=str(uuid.uuid4()), group_id=group["id"], name="charge", value="11"))
        db.commit()
    saved = http.post("/api/groups/" + group["id"], headers=auth, json={
        "idle_timeout_seconds": 90, "rel_exp_date": "2592000",
    })
    assert saved.status_code == 200
    cleared = http.post("/api/groups/" + group["id"], headers=auth, json={"clear_idle_timeout": True})
    assert cleared.status_code == 200
    listed = http.get("/api/groups", headers=auth).json()["items"]
    row = next(item for item in listed if item["id"] == group["id"])
    attrs = {item["name"]: item["value"] for item in row["attributes"]}
    assert row["idle_timeout_seconds"] is None
    assert attrs["charge"] == "11" and attrs["rel_exp_date"] == "2592000"
    assert reseller["id"] == row["reseller_id"]
    empty = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": "alpha-empty", "session_cap": 1, "protocols": ["sstp"],
    })
    assert empty.status_code == 200
    assert http.post("/api/groups/" + empty.json()["id"] + "/delete", headers=auth).status_code == 200
    assert http.post("/api/customers/" + _customer["id"] + "/credit", headers=auth, json={
        "delta": 1, "reason": "no",
    }).status_code == 410


def test_parent_cannot_escalate_and_restricted_child_sees_only_owned_users():
    http, auth = client()
    home, home_group, home_user = isp(http, auth, "alpha")
    _other, _other_group, foreign = isp(http, auth, "beta")
    parent = http.post("/api/admins", headers=auth, json={
        "username": "parent-admin", "password": "1", "role": "operator",
        "reseller_id": home["id"], "status": "active",
        "grants": [
            {"name": "ADD NEW ADMIN", "value": ""},
            {"name": "SEE ADMIN INFO", "value": ""},
            {"name": "GET USER INFORMATION", "value": ""},
            {"name": "SEARCH USER", "value": ""},
            {"name": "ADD NEW USER", "value": ""},
            {"name": "SEE SAVED USERNAME PASSWORDS", "value": ""},
            {"name": "GROUP ACCESS", "value": home_group["id"]},
        ],
    })
    assert parent.status_code == 200
    token = http.post("/api/login", json={"username": "parent-admin", "password": "1"}).json()["token"]
    parent_auth = {"Authorization": "Bearer " + token}
    escalated = http.post("/api/admins", headers=parent_auth, json={
        "username": "child-admin", "password": "01", "role": "operator",
        "reseller_id": home["id"], "status": "active",
        "grants": [{"name": "GOD", "value": ""}, {"name": "SEE SAVED USERNAME PASSWORDS", "value": ""}],
    })
    assert escalated.status_code == 403
    foreign_home = http.post("/api/admins", headers=parent_auth, json={
        "username": "child-foreign", "password": "01", "role": "operator",
        "reseller_id": _other["id"], "status": "active",
        "grants": [{"name": "GET USER INFORMATION", "value": ""}],
    })
    assert foreign_home.status_code == 403
    child = http.post("/api/admins", headers=parent_auth, json={
        "username": "child-admin", "password": "01", "role": "operator",
        "reseller_id": home["id"], "status": "active",
        "grants": [
            {"name": "GET USER INFORMATION", "value": "Restricted"},
            {"name": "ADD NEW USER", "value": ""},
            {"name": "SEE SAVED USERNAME PASSWORDS", "value": "Restricted"},
            {"name": "GROUP ACCESS", "value": home_group["id"]},
        ],
    })
    assert child.status_code == 200
    child_token = http.post("/api/login", json={"username": "child-admin", "password": "01"}).json()["token"]
    child_auth = {"Authorization": "Bearer " + child_token}
    created = http.post("/api/customers", headers=child_auth, json={
        "reseller_id": home["id"], "group_id": home_group["id"], "username": "child-user", "password": "0",
    })
    assert created.status_code == 200
    found = http.get("/api/customers", headers=child_auth).json()["items"]
    assert [item["username"] for item in found] == ["child-user"]
    assert http.get("/api/customers/" + home_user["id"], headers=child_auth).status_code == 403
    assert http.get("/api/customers/" + foreign["id"], headers=child_auth).status_code == 403
    mixed = http.post("/api/customers/credentials", headers=child_auth, json={
        "ids": [created.json()["id"], home_user["id"]],
    })
    assert mixed.status_code == 403 and "password" not in mixed.text
    own = http.post("/api/customers/credentials", headers=child_auth, json={"ids": [created.json()["id"]]})
    assert own.status_code == 200 and own.json()["items"][0]["password"] == "0"
    detail = http.get("/api/admins/" + child.json()["id"], headers=parent_auth)
    assert detail.status_code == 200
    body = detail.json()
    assert body["parent_username"] == "parent-admin"
    assert any(item["name"] == "GET USER INFORMATION" and item["value"] == "Restricted" for item in body["permissions"])
    assert "customers.password.reveal" in body["operations"]
    assert body["restricted_users"] is True
    self_grant = http.post("/api/admins/" + parent.json()["id"] + "/grants", headers=parent_auth, json={
        "grants": [{"name": "GOD", "value": ""}],
    })
    assert self_grant.status_code == 403
