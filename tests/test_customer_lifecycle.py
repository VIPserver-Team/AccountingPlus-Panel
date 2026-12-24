"""Archiving a customer keeps sessions and WireGuard peers."""
from datetime import datetime, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.models import Customer, Nas, RadiusSession, WgGroup, WgPeer


def _app():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "root", "max_session_cap": 4, "allowed_protocols": ["sstp"],
    }).json()
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": "shared", "session_cap": 1, "protocols": ["sstp"],
    }).json()
    customer = http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": "life-user", "password": "life-password-1",
    }).json()
    return app, http, auth, customer


def test_archive_keeps_history_and_peers():
    app, http, auth, customer = _app()
    with app.state.sessions() as db:
        nas = Nas(id="nas-1", name="edge", status="active", radius_source_address="203.0.113.10",
                  management_address="203.0.113.10", secret_ref="secret", boot_id=1, accounting_seen_boot=0,
                  created_at=datetime.now(timezone.utc))
        db.add(nas)
        db.add(RadiusSession(
            id="sess-1", customer_id=customer["id"], nas_id="nas-1", boot_id=1, acct_session_id="s1",
            attempt_key="nas-1|life-user|s1", state="closed", username="life-user",
        ))
        db.add(WgGroup(id="g1", name="wg", subnet="10.66.5.0/24", listen_port=51820,
                       public_key="pub", private_ref="ref", created_at=datetime.now(timezone.utc)))
        db.add(WgPeer(
            id="p1", name="life-user", group_id="g1", customer_id=customer["id"], public_key="peer",
            private_ref="pref", tunnel_address="10.66.5.2", marker="acctplus-wg:" + "a" * 32,
            created_at=datetime.now(timezone.utc),
        ))
        db.commit()
    archived = http.post("/api/customers/" + customer["id"] + "/archive", headers=auth, json={"confirm": True})
    assert archived.status_code == 200 and archived.json()["status"] == "archived"
    with app.state.sessions() as db:
        assert db.get(RadiusSession, "sess-1").state == "closed"
        assert db.get(WgPeer, "p1").customer_id == customer["id"]
        assert db.scalar(select(Customer).where(Customer.username == "life-user")).status == "archived"
    exported = http.get("/api/customers/export", headers=auth)
    assert exported.status_code == 200
    assert "life-user" in exported.text and "password" not in exported.text.splitlines()[0]


def test_empty_customer_can_be_purged_and_bulk_disable_needs_confirmation():
    app, http, auth, customer = _app()
    missing = http.post("/api/customers/bulk", headers=auth, json={
        "ids": [customer["id"]], "action": "disable", "confirm": False,
    })
    assert missing.status_code == 400
    done = http.post("/api/customers/bulk", headers=auth, json={
        "ids": [customer["id"]], "action": "disable", "confirm": True,
    })
    assert done.json()["updated"] == 1
    http.post("/api/customers/" + customer["id"], headers=auth, json={"status": "active"})
    purged = http.post("/api/customers/" + customer["id"] + "/purge", headers=auth, json={"confirm": True})
    assert purged.status_code == 200 and purged.json()["purged"] is True
    with app.state.sessions() as db:
        assert db.get(Customer, customer["id"]) is None
