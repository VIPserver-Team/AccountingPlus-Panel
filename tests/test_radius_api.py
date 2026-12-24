from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Event

from fastapi.testclient import TestClient
from sqlalchemy import event, func, select

from ng.api.app import create_app
from ng.models import AuditEvent, Customer, PacketReceipt
from ng.security.mschap import nt_response
from ng.security.passwords import hash_customer_password, nt_password_hash, verify_password

NOW = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)
AUTH = bytes.fromhex("5B5D7C7D7B3F2F3E3C2C602132262628")
PEER = bytes.fromhex("21402324255E262A28295F2B3A337C7E")


def client(database_url="sqlite://"):
    app = create_app(database_url, "radius-token")
    http = TestClient(app)
    owner = app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "root", "max_session_cap": 2, "allowed_protocols": ["openvpn", "sstp", "l2tp", "ikev2"],
    }).json()
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": "default", "session_cap": 1,
        "protocols": ["openvpn", "sstp"], "traffic_quota_bytes": 5000,
    }).json()
    http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": "alice", "password": "alice-password",
    })
    http.post("/api/nas", headers=auth, json={
        "name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10",
        "shared_secret": "nextgen-radius-secret",
    })
    return http, auth, owner


def test_malformed_mschap_fields_are_rejected_without_echoing_the_response():
    http = TestClient(create_app("sqlite://", "radius-token"))
    marker = "invalid-mschap-response"
    reply = http.post("/internal/radius/authorize", headers={"X-NG-Radius-Token": "radius-token"},
                      json={"auth_type": "mschapv2", "username": "alice", "nas_ip": "203.0.113.10",
                            "mschap": {"nt_response_hex": marker}})
    assert reply.status_code == 422
    assert marker not in reply.text


def test_slow_pap_does_not_block_accounting_and_a_password_change_wins(monkeypatch):
    http, _, _ = client()
    headers = {"X-NG-Radius-Token": "radius-token"}
    session = _accept(http, headers, "established", "initial-auth")
    assert session["decision"] == "accept"
    hashing = Event()
    release = Event()

    def slow_verify(password_hash, password):
        if not hashing.is_set():
            hashing.set()
            assert release.wait(10)
        return verify_password(password_hash, password)

    replacement = hash_customer_password("new-password")
    monkeypatch.setattr("ng.radius.service.verify_password", slow_verify)
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = pool.submit(_accept, http, headers, "pending", "second-auth")
        try:
            assert hashing.wait(5)
            start = pool.submit(
                http.post, "/internal/radius/accounting", headers=headers,
                json={"status": "Start", "username": "alice", "nas_ip": "203.0.113.10",
                      "acct_session_id": "established", "event_timestamp": NOW.isoformat(),
                      "class_id": session["class"], "packet_id": 1, "authenticator_hex": "established-start"},
            )
            assert start.result(timeout=5).json()["state"] == "open"
            with http.app.state.sessions() as db:
                db.scalar(select(Customer).where(Customer.username == "alice")).password_hash = replacement
                db.commit()
        finally:
            release.set()
        assert pending.result(timeout=5)["reason"] == "bad_credentials"


def test_pap_accounting_is_idempotent_and_audit_has_no_password():
    http, auth, _owner = client()
    radius = {"X-NG-Radius-Token": "radius-token"}
    accepted = http.post("/internal/radius/authorize", headers=radius, json={
        "username": "alice", "auth_type": "pap", "nas_ip": "203.0.113.10", "password": "alice-password",
        "acct_session_id": "s1", "calling_station_id": "198.51.100.5", "authenticator_hex": "aa", "protocol": "sstp",
    })
    assert accepted.status_code == 200 and accepted.json()["decision"] == "accept"
    body = {"status": "Start", "username": "alice", "nas_ip": "203.0.113.10", "acct_session_id": "s1",
            "event_timestamp": NOW.isoformat(), "class_id": accepted.json()["class"], "packet_id": 1,
            "authenticator_hex": "start"}
    assert http.post("/internal/radius/accounting", headers=radius, json=body).json()["state"] == "open"
    interim = dict(body, status="Interim-Update", input_octets=1000, packet_id=2, authenticator_hex="i1",
                   event_timestamp=(NOW + timedelta(seconds=30)).isoformat())
    assert http.post("/internal/radius/accounting", headers=radius, json=interim).json()["ok"] is True
    again = http.post("/internal/radius/accounting", headers=radius, json=interim).json()
    assert again["duplicate"] is True
    stopped = http.post("/internal/radius/accounting", headers=radius, json=dict(
        body, status="Stop", input_octets=1000, packet_id=3, authenticator_hex="stop",
        event_timestamp=(NOW + timedelta(seconds=60)).isoformat())).json()
    assert stopped["state"] == "closed"
    customer_id = http.get("/api/customers/" + _customer_id(http, auth), headers=auth).json()
    assert customer_id["bytes_in"] == 1000
    with http.app.state.sessions() as db:
        details = " ".join(row.detail for row in db.scalars(select_audit(db)))
    assert "alice-password" not in details


def test_interim_reuses_the_selected_session_row():
    http, _, _ = client()
    radius = {"X-NG-Radius-Token": "radius-token"}
    accepted = _accept(http, radius, "single-read", "initial-auth")
    body = {"status": "Start", "username": "alice", "nas_ip": "203.0.113.10",
            "acct_session_id": "single-read", "class_id": accepted["class"],
            "event_timestamp": NOW.isoformat(), "packet_id": 1, "authenticator_hex": "start"}
    endpoint = "/internal/radius/accounting"
    assert http.post(endpoint, headers=radius, json=body).json()["state"] == "open"

    reads = []
    engine = http.app.state.engine

    def track_session_lookup(conn, cursor, statement, parameters, context, executemany):
        sql = " ".join(statement.split())
        if sql.startswith("SELECT") and "FROM sessions WHERE sessions.id =" in sql:
            reads.append(sql)

    event.listen(engine, "before_cursor_execute", track_session_lookup)
    try:
        interim = dict(body, status="Interim-Update", input_octets=100, packet_id=2, authenticator_hex="interim",
                       event_timestamp=(NOW + timedelta(seconds=30)).isoformat())
        assert http.post(endpoint, headers=radius, json=interim).json()["ok"]
    finally:
        event.remove(engine, "before_cursor_execute", track_session_lookup)
    assert len(reads) == 1


def test_accounting_retry_with_changed_transport_after_reopening_database(tmp_path):
    database_url = f"sqlite:///{tmp_path / 'radius.sqlite3'}"
    http, _, _ = client(database_url)
    headers = {"X-NG-Radius-Token": "radius-token"}
    endpoint = "/internal/radius/accounting"
    accepted = _accept(http, headers, "restart-test", "auth")
    assert accepted["decision"] == "accept"
    start = {"status": "Start", "username": "alice", "nas_ip": "203.0.113.10",
             "acct_session_id": "restart-test", "class_id": accepted["class"],
             "event_timestamp": NOW.isoformat(), "event_timestamp_source": "nas",
             "packet_id": 1, "authenticator_hex": "start"}
    assert http.post(endpoint, headers=headers, json=start).json()["state"] == "open"
    interim = dict(start, status="Interim-Update", packet_id=2, authenticator_hex="first-interim",
                   event_timestamp=(NOW + timedelta(seconds=30)).isoformat(), input_octets=1000, output_octets=500)
    assert http.post(endpoint, headers=headers, json=interim).json()["state"] == "open"
    http.close()
    http.app.state.engine.dispose()

    app = create_app(database_url, "radius-token")
    try:
        with TestClient(app) as restarted:
            retry = dict(interim, packet_id=3, authenticator_hex="retried-interim")
            assert restarted.post(endpoint, headers=headers, json=retry).json()["duplicate"] is True
            stop = dict(interim, status="Stop", packet_id=4, authenticator_hex="stop",
                        event_timestamp=(NOW + timedelta(seconds=60)).isoformat())
            assert restarted.post(endpoint, headers=headers, json=stop).json()["state"] == "closed"
        with app.state.sessions() as db:
            customer = db.scalar(select(Customer).where(Customer.username == "alice"))
            assert (customer.bytes_in, customer.bytes_out, customer.online_seconds) == (1000, 500, 60)
            assert db.scalar(select(func.count()).select_from(PacketReceipt)) == 3
    finally:
        app.state.engine.dispose()


def test_second_session_is_rejected_and_chap_md5_is_unsupported():
    http, _auth, _owner = client()
    radius = {"X-NG-Radius-Token": "radius-token"}
    first = _accept(http, radius, "s1", "aa")
    assert first["decision"] == "accept"
    second = _accept(http, radius, "s2", "bb")
    assert second["decision"] == "reject" and second["reason"] == "session_cap"
    chap = http.post("/internal/radius/authorize", headers=radius, json={
        "username": "alice", "auth_type": "chap-md5", "nas_ip": "203.0.113.10", "authenticator_hex": "cc",
        "calling_station_id": "198.51.100.9",
    }).json()
    assert chap["decision"] == "reject" and chap["reason"] == "unsupported_auth"
    assert chap["reply"] == "access_denied"


def test_mschapv2_accepts_the_rfc_construction_for_a_customer():
    http, _auth, _owner = client()
    nt_hash = nt_password_hash("alice-password")
    response = nt_response(AUTH, PEER, "alice", nt_hash)
    result = http.post("/internal/radius/authorize", headers={"X-NG-Radius-Token": "radius-token"}, json={
        "username": "alice", "auth_type": "mschapv2", "nas_ip": "203.0.113.10", "acct_session_id": "m1",
        "calling_station_id": "198.51.100.8", "authenticator_hex": "ms", "protocol": "sstp",
        "mschap": {"auth_challenge_hex": AUTH.hex(), "peer_challenge_hex": PEER.hex(), "nt_response_hex": response.hex()},
    }).json()
    assert result["decision"] == "accept"
    assert result["mschap2_success"].startswith("S=")


def test_child_reseller_cannot_raise_the_ceiling_or_see_another_tree():
    http, auth, _owner = client()
    parent = http.post("/api/resellers", headers=auth, json={
        "name": "parent", "max_session_cap": 1, "allowed_protocols": ["sstp"],
    }).json()
    denied = http.post("/api/resellers", headers=auth, json={
        "name": "child", "parent_id": parent["id"], "max_session_cap": 5, "allowed_protocols": ["sstp"],
    })
    assert denied.status_code == 403 and denied.json()["detail"] == "session_cap_above_parent:1:parent"
    other = http.post("/api/resellers", headers=auth, json={
        "name": "other", "max_session_cap": 1, "allowed_protocols": ["sstp"],
    }).json()
    http.app.state.directory.create_admin("reseller", "reseller-password", "reseller_admin", other["id"])
    token = http.post("/api/login", json={"username": "reseller", "password": "reseller-password"}).json()["token"]
    customer_id = _customer_id(http, auth)
    hidden = http.get(f"/api/customers/{customer_id}", headers={"Authorization": f"Bearer {token}"})
    assert hidden.status_code == 403


def _accept(http, radius, session_id, authenticator):
    return http.post("/internal/radius/authorize", headers=radius, json={
        "username": "alice", "auth_type": "pap", "nas_ip": "203.0.113.10", "password": "alice-password",
        "acct_session_id": session_id, "calling_station_id": session_id, "authenticator_hex": authenticator,
        "protocol": "sstp",
    }).json()


def _customer_id(http, auth):
    with http.app.state.sessions() as db:
        return db.scalar(select(Customer).where(Customer.username == "alice")).id


def select_audit(db):
    return select(AuditEvent)


def test_overview_counts_real_customers_and_hides_other_trees():
    http, auth, _owner = client()
    me = http.get("/api/me", headers=auth)
    assert me.status_code == 200 and me.json()["role"] == "owner"
    overview = http.get("/api/overview", headers=auth).json()
    assert overview["customers"] >= 1
    assert overview["bytes_in"] >= 0
    other = http.post("/api/resellers", headers=auth, json={
        "name": "counter-branch", "max_session_cap": 1, "allowed_protocols": ["sstp"],
    }).json()
    http.app.state.directory.create_admin("counter", "counter-password", "reseller_admin", other["id"])
    token = http.post("/api/login", json={"username": "counter", "password": "counter-password"}).json()["token"]
    scoped = http.get("/api/overview", headers={"Authorization": f"Bearer {token}"}).json()
    assert scoped["customers"] == 0


def test_owner_can_list_and_renew_a_customer_inside_the_reseller_tree():
    http, auth, _owner = client()
    listed = http.get("/api/customers", headers=auth)
    assert listed.status_code == 200
    alice = next(item for item in listed.json()["items"] if item["username"] == "alice")
    renewed = http.post(f"/api/customers/{alice['id']}", headers=auth, json={"renew_seconds": 3600})
    assert renewed.status_code == 200 and renewed.json()["renew_seconds"] == 3600
    other = http.post("/api/resellers", headers=auth, json={
        "name": "elsewhere", "max_session_cap": 1, "allowed_protocols": ["sstp"],
    }).json()
    http.app.state.directory.create_admin("branch", "branch-password", "reseller_admin", other["id"])
    token = http.post("/api/login", json={"username": "branch", "password": "branch-password"}).json()["token"]
    hidden = http.get("/api/customers", headers={"Authorization": f"Bearer {token}"})
    assert hidden.status_code == 200
    assert all(item["username"] != "alice" for item in hidden.json()["items"])
    denied = http.get("/api/audit", headers={"Authorization": f"Bearer {token}"})
    assert denied.status_code == 403


def test_disconnect_ack_does_not_close_the_api_session():
    http, auth, _owner = client()
    radius = {"X-NG-Radius-Token": "radius-token"}
    accepted = _accept(http, radius, "s9", "zz")
    started = http.post("/internal/radius/accounting", headers=radius, json={
        "status": "Start", "username": "alice", "nas_ip": "203.0.113.10", "acct_session_id": "s9",
        "event_timestamp": NOW.isoformat(), "class_id": accepted["class"], "packet_id": 1, "authenticator_hex": "s",
    }).json()
    result = http.post("/internal/radius/disconnect-result", headers=radius, json={
        "session_id": started["session_id"], "result": "ack",
    }).json()
    assert result["state"] == "closing" and result["holds_slot"] is True
