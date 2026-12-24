"""Pilot activation stays on disposable imported rows and requires confirmation."""
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.models import AuditEvent, Customer, Group, ImportBatch, ImportLink


def client():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "root", "max_session_cap": 2, "allowed_protocols": ["sstp"],
    }).json()
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": "pack", "session_cap": 1, "protocols": ["sstp"],
    }).json()
    created = http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": "pilot-user", "password": "0123",
    }).json()
    http.post("/api/customers/" + created["id"], headers=auth, json={"status": "disabled"})
    http.post("/api/nas", headers=auth, json={
        "name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10",
        "shared_secret": "nextgen-radius-secret",
    })
    with app.state.sessions() as db:
        db.get(Group, group["id"]).renewal_bytes = 1000
        batch = ImportBatch(id=uuid.uuid4().hex, fingerprint=uuid.uuid4().hex, source_format="test",
                            source_revision="150", status="applied", report="{}")
        db.add(batch)
        db.add(ImportLink(
            id=uuid.uuid4().hex, batch_id=batch.id, source_table="users", source_id="42",
            local_table="customers", local_id=created["id"],
        ))
        db.commit()
    return http, auth, created["id"]


def test_preview_does_not_activate_and_confirm_is_required():
    http, auth, customer_id = client()
    preview = http.post("/api/imports/pilot/preview", headers=auth, json={"customer_ids": [customer_id]})
    assert preview.status_code == 200
    item = preview.json()["items"][0]
    assert item["source_id"] == "42"
    assert item["credential_state"] == "available"
    assert item["leading_zero"] is True
    assert item["admission"]["deny_reason"] == "disabled"
    assert item["admission"]["quota_basis"] == "renewal"
    assert item["admission"]["allowance_bytes"] == 1000
    assert item["rollback_ready"] is True
    assert "quota_representation" not in item["blockers"]
    assert item["nas"]["active"][0]["name"] == "edge"
    assert preview.json()["changed"] is False
    with http.app.state.sessions() as db:
        assert db.get(Customer, customer_id).status == "disabled"
    missing = http.post("/api/imports/pilot/activate", headers=auth, json={"customer_ids": [customer_id]})
    assert missing.status_code == 400
    foreign = http.post("/api/imports/pilot/activate", headers=auth, json={
        "customer_ids": ["missing"], "confirm": True,
    })
    assert foreign.status_code == 400


def test_activate_and_rollback_leave_an_audit_without_the_password():
    http, auth, customer_id = client()
    opened = http.post("/api/imports/pilot/activate", headers=auth, json={
        "customer_ids": [customer_id], "confirm": True,
    })
    assert opened.status_code == 200 and opened.json()["count"] == 1
    listed = http.get("/api/customers?q=pilot-user&match=exact", headers=auth).json()["items"][0]
    assert listed["status"] == "active"
    assert listed["admission"]["allowance_bytes"] == 1000
    assert listed["admission"]["quota_basis"] == "renewal"
    accepted = http.post("/internal/radius/authorize", headers={"X-NG-Radius-Token": "radius-token"}, json={
        "username": "pilot-user", "auth_type": "pap", "nas_ip": "203.0.113.10", "password": "0123",
        "acct_session_id": "pilot", "calling_station_id": "pilot", "authenticator_hex": "p", "protocol": "sstp",
    }).json()
    assert accepted["decision"] == "accept"
    closed = http.post("/api/imports/pilot/rollback", headers=auth, json={
        "customer_ids": [customer_id], "confirm": True,
    })
    assert closed.status_code == 200
    with http.app.state.sessions() as db:
        assert db.get(Customer, customer_id).status == "disabled"
        details = " ".join(row.detail for row in db.scalars(select(AuditEvent)))
    assert "0123" not in details
    denied = http.post("/internal/radius/authorize", headers={"X-NG-Radius-Token": "radius-token"}, json={
        "username": "pilot-user", "auth_type": "pap", "nas_ip": "203.0.113.10", "password": "0123",
        "acct_session_id": "pilot2", "calling_station_id": "pilot2", "authenticator_hex": "p2", "protocol": "sstp",
    }).json()
    assert denied["reason"] == "disabled"


def test_double_represented_quota_blocks_activation():
    http, auth, customer_id = client()
    with http.app.state.sessions() as db:
        group = db.scalar(select(Group))
        group.renewal_bytes = None
        group.traffic_quota_bytes = 1000
        group.monthly_bytes = 1000
        db.commit()
    preview = http.post("/api/imports/pilot/preview", headers=auth, json={"customer_ids": [customer_id]})
    assert "quota_representation" in preview.json()["items"][0]["blockers"]
    opened = http.post("/api/imports/pilot/activate", headers=auth, json={
        "customer_ids": [customer_id], "confirm": True,
    })
    assert opened.status_code == 400
    with http.app.state.sessions() as db:
        assert db.get(Customer, customer_id).status == "disabled"
