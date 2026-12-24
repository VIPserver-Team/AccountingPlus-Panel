"""Search, short passwords, batch ranges, reveal, and group isolation."""
from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.models import AuditEvent, Customer
from ng.security.mschap import nt_response
from ng.security.passwords import nt_password_hash

AUTH = bytes.fromhex("5B5D7C7D7B3F2F3E3C2C602132262628")
PEER = bytes.fromhex("21402324255E262A28295F2B3A337C7E")


def client():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "root", "max_session_cap": 4, "allowed_protocols": ["sstp", "l2tp"],
    }).json()
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": "pack", "session_cap": 1, "protocols": ["sstp"],
        "traffic_quota_bytes": 1000,
    }).json()
    http.post("/api/nas", headers=auth, json={
        "name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10",
        "shared_secret": "nextgen-radius-secret",
    })
    return http, auth, reseller, group


def test_short_numeric_passwords_authenticate_and_stay_out_of_lists():
    http, auth, reseller, group = client()
    created = http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": "pin.user", "password": "0012",
    })
    assert created.status_code == 200
    listed = http.get("/api/customers", headers=auth, params={"q": "pin.user", "match": "exact"})
    body = listed.json()
    assert body["total"] == 1
    assert body["items"][0]["password_available"] is True
    assert "password" not in body["items"][0]
    assert "0012" not in listed.text
    exported = http.get("/api/customers/export", headers=auth)
    assert "password" not in exported.text.splitlines()[0]
    assert "0012" not in exported.text
    revealed = http.post("/api/customers/credentials", headers=auth, json={"ids": [created.json()["id"]]})
    assert revealed.json()["items"][0]["password"] == "0012"
    with http.app.state.sessions() as db:
        details = " ".join(row.detail for row in db.scalars(select(AuditEvent)))
    assert "0012" not in details
    radius = {"X-NG-Radius-Token": "radius-token"}
    pap = http.post("/internal/radius/authorize", headers=radius, json={
        "username": "pin.user", "auth_type": "pap", "nas_ip": "203.0.113.10", "password": "0012",
        "acct_session_id": "p1", "calling_station_id": "198.51.100.5", "authenticator_hex": "aa", "protocol": "sstp",
    }).json()
    assert pap["decision"] == "accept"
    nt_hash = nt_password_hash("7")
    http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": "one.user", "password": "7",
    })
    response = nt_response(AUTH, PEER, "one.user", nt_hash)
    mschap = http.post("/internal/radius/authorize", headers=radius, json={
        "username": "one.user", "auth_type": "mschapv2", "nas_ip": "203.0.113.10", "acct_session_id": "m1",
        "calling_station_id": "198.51.100.6", "authenticator_hex": "ms", "protocol": "sstp",
        "mschap": {"auth_challenge_hex": AUTH.hex(), "peer_challenge_hex": PEER.hex(), "nt_response_hex": response.hex()},
    }).json()
    assert mschap["decision"] == "accept"
    app = http.app
    app.state.directory.create_admin("reader", "reader-password", "auditor", reseller["id"])
    reader = http.post("/api/login", json={"username": "reader", "password": "reader-password"}).json()["token"]
    hidden = http.post("/api/customers/credentials", headers={"Authorization": "Bearer " + reader}, json={"ids": [created.json()["id"]]})
    assert hidden.status_code == 403


def test_search_is_paged_and_range_creation_is_exact():
    http, auth, reseller, group = client()
    for name in ("ram001", "other"):
        http.post("/api/customers", headers=auth, json={
            "reseller_id": reseller["id"], "group_id": group["id"], "username": name, "password": "1",
        })
    page = http.get("/api/customers", headers=auth, params={"page_size": 1}).json()
    assert page["total"] == 2 and len(page["items"]) == 1
    exact = http.get("/api/customers", headers=auth, params={"q": "ram001", "match": "exact"}).json()
    partial = http.get("/api/customers", headers=auth, params={"q": "ram", "match": "partial"}).json()
    assert [item["username"] for item in exact["items"]] == ["ram001"]
    assert partial["total"] == 1
    grouped = http.get("/api/customers", headers=auth, params={"group_id": group["id"], "reseller_id": reseller["id"]}).json()
    assert grouped["total"] == 2
    preview = http.post("/api/customers/batch/preview", headers=auth, json={
        "expression": "ram{001-003}", "reseller_id": reseller["id"], "group_id": group["id"],
    }).json()
    assert preview["usernames"] == ["ram001", "ram002", "ram003"]
    assert preview["duplicates"] == ["ram001"] and preview["ready"] is False
    refused = http.post("/api/customers/batch", headers=auth, json={
        "expression": "ram{001-003}", "reseller_id": reseller["id"], "group_id": group["id"],
        "password": "5", "mode": "atomic",
    }).json()
    assert refused["written"] == 0
    created = http.post("/api/customers/batch", headers=auth, json={
        "deliver_credentials": True, "expression": "ram{002-003}", "reseller_id": reseller["id"], "group_id": group["id"],
        "password": "5", "mode": "atomic", "quota_mode": "inherit",
    }).json()
    assert created["written"] == 2
    assert [item["password"] for item in created["items"]] == ["5", "5"]
    assert [item["username"] for item in created["items"]] == ["ram002", "ram003"]
    with http.app.state.sessions() as db:
        details = " ".join(row.detail for row in db.scalars(select(AuditEvent).where(AuditEvent.action == "customer.batch")))
        modes = [row.quota_mode for row in db.scalars(select(Customer).where(Customer.username == "ram002"))]
    assert "5" not in details
    assert modes == [None]
    http.post("/api/groups/" + group["id"], headers=auth, json={"traffic_quota_bytes": 50, "idle_timeout_seconds": 30})
    with http.app.state.sessions() as db:
        row = db.scalar(select(Customer).where(Customer.username == "ram002"))
        assert row.quota_mode is None and row.traffic_quota_bytes is None


def test_admin_password_can_be_one_character_and_owner_stays():
    http, auth, reseller, _group = client()
    made = http.post("/api/admins", headers=auth, json={
        "username": "desk", "password": "1", "role": "operator", "status": "disabled",
        "reseller_id": reseller["id"],
    })
    assert made.status_code == 200
    listed = http.get("/api/admins", headers=auth).json()["items"]
    desk = next(item for item in listed if item["username"] == "desk")
    assert desk["status"] == "disabled" and desk["home_reseller_id"] == reseller["id"]
    owner = next(item for item in listed if item["username"] == "owner")
    assert owner["role"] == "owner" and owner["owner"] is True
    blocked = http.post("/api/login", json={"username": "desk", "password": "1"})
    assert blocked.status_code == 401
    http.post("/api/admins/" + desk["id"], headers=auth, json={"status": "active"})
    entered = http.post("/api/login", json={"username": "desk", "password": "1"})
    assert entered.status_code == 200
    protected = http.post("/api/admins/" + owner["id"], headers=auth, json={"status": "disabled"})
    assert protected.status_code == 400
    assert http.post("/api/admins/" + desk["id"] + "/delete", headers=auth).status_code == 200
