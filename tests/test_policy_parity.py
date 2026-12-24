from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.domain.policy import AdmissionPolicy, monthly_deadline
from ng.models import AuditEvent, Customer, Group, QuotaBucket, Reseller
from ng.sessions.engine import admit, handle_accounting, note_silence
from ng.sessions.memory import MemoryStore
from ng.sessions.types import AcctPacket

NOW = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)


def client():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    owner = app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "root", "max_session_cap": 2, "allowed_protocols": ["openvpn", "sstp", "l2tp", "ikev2"],
    }).json()
    http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": "default", "session_cap": 1,
        "protocols": ["openvpn", "sstp"], "traffic_quota_bytes": 5000,
    })
    http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": _group_id(http), "username": "alice", "password": "alice-password",
    })
    http.post("/api/nas", headers=auth, json={
        "name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10",
        "shared_secret": "nextgen-radius-secret",
    })
    return http, auth, owner


def _group_id(http):
    with http.app.state.sessions() as db:
        return db.scalar(select(Group).where(Group.name == "default")).id


def test_unlimited_cap_allows_a_second_master_session_and_a_capped_parent_rejects_unlimited():
    http, auth, _owner = client()
    opened = http.post("/api/resellers", headers=auth, json={
        "name": "open", "max_session_cap": -1, "allowed_protocols": ["sstp"],
    })
    assert opened.status_code == 200
    parent = http.post("/api/resellers", headers=auth, json={
        "name": "capped", "max_session_cap": 1, "allowed_protocols": ["sstp"],
    }).json()
    denied = http.post("/api/resellers", headers=auth, json={
        "name": "too-open", "parent_id": parent["id"], "max_session_cap": -1, "allowed_protocols": ["sstp"],
    })
    assert denied.status_code == 403 and denied.json()["detail"] == "session_cap_above_parent:1:capped"       # the field and the ISP that decides it, never the bare word `ceiling`
    reseller = opened.json()
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": "open-group", "session_cap": -1, "protocols": ["sstp"],
    }).json()
    http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": "bob", "password": "bob-password",
    })
    radius = {"X-NG-Radius-Token": "radius-token"}
    first = _pap(http, radius, "bob", "bob-password", "b1", "b-auth-1")
    second = _pap(http, radius, "bob", "bob-password", "b2", "b-auth-2")
    assert first["decision"] == "accept" and second["decision"] == "accept"
    replay = _pap(http, radius, "bob", "bob-password", "b1", "b-auth-1")
    assert replay["class"] == first["class"]


def test_grant_adds_a_permission_the_role_does_not_have():
    http, auth, owner = client()
    other = http.post("/api/resellers", headers=auth, json={
        "name": "shop", "max_session_cap": 1, "allowed_protocols": ["sstp"],
    }).json()
    admin = http.app.state.directory.create_admin("shop-admin", "shop-password", "reseller_admin", other["id"])
    assert http.app.state.directory._permits(admin, "audit.read") is False
    http.app.state.directory.grant_permission(owner, admin.id, "audit.read")
    assert http.app.state.directory._permits(admin, "audit.read") is True


def test_temporary_extension_overrides_a_past_absolute_expiry():
    http, auth, _owner = client()
    moment = datetime.now(timezone.utc)
    _set_alice(http, expires_at=moment - timedelta(days=1), temp_extend_until=moment + timedelta(days=1))
    accepted = _pap(http, {"X-NG-Radius-Token": "radius-token"}, "alice", "alice-password", "ext1", "ext-auth")
    assert accepted["decision"] == "accept"


def test_daily_quota_resets_on_the_utc_window_and_credit_stays_separate():
    http, auth, owner = client()
    with http.app.state.sessions() as db:
        group = db.scalar(select(Group).where(Group.name == "default"))
        group.daily_bytes = 500
        reseller = db.get(Reseller, group.reseller_id)
        reseller.wallet_units = 40
        customer = db.scalar(select(Customer).where(Customer.username == "alice"))
        customer.credit_units = 9
        db.commit()
        group_id = group.id
    http.app.state.directory.add_charge_rule(owner, group_id, bytes_per_unit=500)
    radius = {"X-NG-Radius-Token": "radius-token"}
    accepted = _pap(http, radius, "alice", "alice-password", "q1", "q-auth")
    started = http.post("/internal/radius/accounting", headers=radius, json={
        "status": "Start", "username": "alice", "nas_ip": "203.0.113.10", "acct_session_id": "q1",
        "event_timestamp": NOW.isoformat(), "class_id": accepted["class"], "packet_id": 1, "authenticator_hex": "q-start",
    })
    assert started.json()["state"] == "open"
    interim = http.post("/internal/radius/accounting", headers=radius, json={
        "status": "Interim-Update", "username": "alice", "nas_ip": "203.0.113.10", "acct_session_id": "q1",
        "event_timestamp": (NOW + timedelta(seconds=10)).isoformat(), "class_id": accepted["class"],
        "input_octets": 1000, "packet_id": 4, "authenticator_hex": "q-interim",
    })
    assert interim.json()["ok"] is True
    stopped = http.post("/internal/radius/accounting", headers=radius, json={
        "status": "Stop", "username": "alice", "nas_ip": "203.0.113.10", "acct_session_id": "q1",
        "event_timestamp": (NOW + timedelta(seconds=20)).isoformat(), "class_id": accepted["class"],
        "input_octets": 1000, "packet_id": 5, "authenticator_hex": "q-stop",
    })
    assert stopped.json()["state"] == "closed"
    blocked = _pap(http, radius, "alice", "alice-password", "q2", "q-auth-2")
    assert blocked["decision"] == "reject" and blocked["reason"] == "quota_exhausted"
    with http.app.state.sessions() as db:
        customer = db.scalar(select(Customer).where(Customer.username == "alice"))
        reseller = db.scalar(select(Reseller).where(Reseller.name == "root"))
        bucket = db.scalar(select(QuotaBucket).where(QuotaBucket.customer_id == customer.id))
        assert customer.bytes_in == 1000
        assert customer.credit_units == 9
        assert reseller.wallet_units == 40
        bucket.next_reset_at = NOW - timedelta(days=1)
        db.commit()
    reopened = _pap(http, radius, "alice", "alice-password", "q3", "q-auth-3")
    assert reopened["decision"] == "accept"
    with http.app.state.sessions() as db:
        actions = [row.action for row in db.scalars(select(AuditEvent)).all()]
    assert "quota.reset" in actions


def test_uncertain_session_does_not_permanently_block_the_same_station():
    store = MemoryStore()
    first = admit(store, AdmissionPolicy("cust", True, None, session_cap=1), "nas", "alice", "a1", "s1", 1, NOW,
                  calling_station_id="sta-1").session
    handle_accounting(store, AcctPacket("Start", "nas", "alice", "s1", NOW, class_id=first.id,
                                        authenticator_hex="s", packet_id=1), AdmissionPolicy("cust", True, None))
    note_silence(store, first.id)
    blocked = admit(store, AdmissionPolicy("cust", True, None, session_cap=1), "nas", "alice", "a2", "s2", 1, NOW,
                    calling_station_id="sta-2")
    assert blocked.ok is False and blocked.reason == "session_cap"
    again = admit(store, AdmissionPolicy("cust", True, None, session_cap=1), "nas", "alice", "a3", "s3", 1,
                  NOW + timedelta(seconds=5), calling_station_id="sta-1")
    assert again.ok is True
    assert store.get(first.id).state == "closed"
    assert store.get(first.id).close_reason == "replaced_uncertain_session"
    assert store.count_holding("cust") == 1


def _pap(http, radius, username, password, session_id, authenticator):
    return http.post("/internal/radius/authorize", headers=radius, json={
        "username": username, "auth_type": "pap", "nas_ip": "203.0.113.10", "password": password,
        "acct_session_id": session_id, "calling_station_id": session_id, "authenticator_hex": authenticator,
        "protocol": "sstp",
    }).json()


def _set_alice(http, **fields):
    with http.app.state.sessions() as db:
        customer = db.scalar(select(Customer).where(Customer.username == "alice"))
        for key, value in fields.items():
            setattr(customer, key, value)
        db.commit()


def test_monthly_deadline_uses_utc_not_an_unverified_jalali_calendar():
    now = datetime(2026, 10, 30, 12, tzinfo=timezone.utc)
    assert monthly_deadline(now, 15) == datetime(2026, 11, 15, tzinfo=timezone.utc)
