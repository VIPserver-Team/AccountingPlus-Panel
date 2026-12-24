"""Disposable identities for the imported credential and quota shapes."""
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.security.mschap import nt_response
from ng.security.passwords import nt_password_hash

NOW = datetime(2026, 10, 31, 12, 0, tzinfo=timezone.utc)
AUTH = bytes.fromhex("5B5D7C7D7B3F2F3E3C2C602132262628")
PEER = bytes.fromhex("21402324255E262A28295F2B3A337C7E")


def world(session_cap=1, quota=None):
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "root", "max_session_cap": 4, "allowed_protocols": ["sstp", "l2tp", "openvpn", "ikev2"],
    }).json()
    body = {
        "reseller_id": reseller["id"], "name": "pack", "session_cap": session_cap,
        "protocols": ["sstp", "l2tp", "openvpn", "ikev2"],
    }
    if quota is not None:
        body["traffic_quota_bytes"] = quota
    group = http.post("/api/groups", headers=auth, json=body).json()
    http.post("/api/nas", headers=auth, json={
        "name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10",
        "shared_secret": "nextgen-radius-secret",
    })
    return http, auth, reseller, group


def add_user(http, auth, reseller, group, username, password, **extra):
    created = http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": username, "password": password, **extra,
    })
    assert created.status_code == 200
    return created.json()


def pap(http, username, password, session, authenticator="aa"):
    return http.post("/internal/radius/authorize", headers={"X-NG-Radius-Token": "radius-token"}, json={
        "username": username, "auth_type": "pap", "nas_ip": "203.0.113.10", "password": password,
        "acct_session_id": session, "calling_station_id": session, "authenticator_hex": authenticator,
        "protocol": "sstp",
    }).json()


def account(http, username, session, class_id, status, packet, authenticator, when, octets=0):
    return http.post("/internal/radius/accounting", headers={"X-NG-Radius-Token": "radius-token"}, json={
        "status": status, "username": username, "nas_ip": "203.0.113.10", "acct_session_id": session,
        "event_timestamp": when.isoformat(), "class_id": class_id, "packet_id": packet,
        "authenticator_hex": authenticator, "input_octets": octets, "output_octets": octets,
    }).json()


def test_numeric_pap_and_leading_zero_and_mschap_share_the_stored_secret():
    http, auth, reseller, group = world(session_cap=2)
    add_user(http, auth, reseller, group, "pin3", "123")
    add_user(http, auth, reseller, group, "pin4", "1234")
    add_user(http, auth, reseller, group, "pin0", "0123")
    assert pap(http, "pin3", "123", "p3")["decision"] == "accept"
    assert pap(http, "pin4", "1234", "p4")["decision"] == "accept"
    assert pap(http, "pin0", "0123", "p0")["decision"] == "accept"
    assert pap(http, "pin0", "123", "p0b", "ab")["reason"] == "bad_credentials"
    response = nt_response(AUTH, PEER, "pin4", nt_password_hash("1234"))
    mschap = http.post("/internal/radius/authorize", headers={"X-NG-Radius-Token": "radius-token"}, json={
        "username": "pin4", "auth_type": "mschapv2", "nas_ip": "203.0.113.10", "acct_session_id": "m4",
        "calling_station_id": "m4", "authenticator_hex": "ms", "protocol": "sstp",
        "mschap": {"auth_challenge_hex": AUTH.hex(), "peer_challenge_hex": PEER.hex(), "nt_response_hex": response.hex()},
    }).json()
    assert mschap["decision"] == "accept" and mschap["mschap2_success"].startswith("S=")
    listed = http.get("/api/customers?q=pin0&match=exact", headers=auth).json()["items"][0]
    assert listed["admission"]["traffic_quota_bytes"] is None
    assert listed["admission"]["deny_reason"] is None
    assert listed["effective_quota_bytes"] == listed["admission"]["traffic_quota_bytes"]
    report = http.get("/api/reports/usage", headers=auth).json()["items"]
    assert any(item["username"] == "pin0" and "admission" in item for item in report)


def test_unlimited_accepts_heavy_use_and_limited_blocks_after_stop():
    http, auth, reseller, group = world()
    add_user(http, auth, reseller, group, "open", "1234")
    limited = add_user(http, auth, reseller, group, "capped", "1234")
    http.post("/api/customers/" + limited["id"], headers=auth, json={"quota_mode": "unlimited"})
    http.post("/api/customers/" + _id(http, "open"), headers=auth, json={
        "quota_mode": "limited", "traffic_quota_bytes": 400,
    })
    with http.app.state.sessions() as db:
        from ng.models import Customer
        from sqlalchemy import select
        row = db.scalar(select(Customer).where(Customer.username == "capped"))
        row.bytes_in = 5000
        db.commit()
    assert pap(http, "capped", "1234", "u1")["decision"] == "accept"
    opened = pap(http, "open", "1234", "q1", "q1")
    assert opened["decision"] == "accept"
    assert account(http, "open", "q1", opened["class"], "Start", 1, "s", NOW)["state"] == "open"
    assert account(http, "open", "q1", opened["class"], "Interim-Update", 2, "i", NOW + timedelta(seconds=30), 100)["ok"] is True
    assert account(http, "open", "q1", opened["class"], "Stop", 3, "t", NOW + timedelta(seconds=60), 100)["state"] == "closed"
    again = pap(http, "open", "1234", "q2", "q2")
    assert again["decision"] == "accept"
    assert account(http, "open", "q2", again["class"], "Start", 4, "s2", NOW + timedelta(minutes=2))["state"] == "open"
    assert account(http, "open", "q2", again["class"], "Stop", 5, "t2", NOW + timedelta(minutes=3), 400)["state"] == "closed"
    blocked = pap(http, "open", "1234", "q3", "q3")
    assert blocked["decision"] == "reject" and blocked["reason"] == "quota_exhausted"
    searched = http.get("/api/customers?q=open&match=exact", headers=auth).json()["items"][0]
    assert searched["admission"]["deny_reason"] == "quota_exhausted"
    assert searched["admission"]["traffic_quota_bytes"] == 400


def test_expiry_and_session_caps():
    http, auth, reseller, group = world(session_cap=1)
    expired = add_user(http, auth, reseller, group, "old", "123")
    http.post("/api/customers/" + expired["id"], headers=auth, json={
        "expires_at": (NOW - timedelta(days=1)).isoformat(),
    })
    assert pap(http, "old", "123", "e1")["reason"] == "expired"
    pair = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": "two", "session_cap": 2,
        "protocols": ["sstp"],
    }).json()
    add_user(http, auth, reseller, pair, "duo", "1234")
    assert pap(http, "duo", "1234", "d1", "d1")["decision"] == "accept"
    assert pap(http, "duo", "1234", "d2", "d2")["decision"] == "accept"
    third = pap(http, "duo", "1234", "d3", "d3")
    assert third["reason"] == "session_cap"
    listed = http.get("/api/customers?q=duo&match=exact", headers=auth).json()["items"][0]
    assert listed["admission"]["session_cap"] == 2


def _id(http, username):
    from sqlalchemy import select
    from ng.models import Customer
    with http.app.state.sessions() as db:
        return db.scalar(select(Customer.id).where(Customer.username == username))
