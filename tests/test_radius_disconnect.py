"""The Disconnect button over RADIUS: the normal Kick, needing only the RAS's registered address and shared secret (no router login, no certificate, no API).

A Disconnect-Request goes to the selected RAS on UDP 3799 (or the port saved on the RAS) for exactly the selected session, identified by its RADIUS accounting identifiers
(User-Name and Acct-Session-Id). The router's ACK or NAK is believed only when it authenticates. An ACK is not termination: the session waits in "closing" and is closed only by
the router's Accounting-Stop. A NAK or silence changes nothing about the session. Every router here is a UDP listener in tests/radius_nas_fake.py; no real router is involved."""
import hashlib
import json
import time

import pytest
from sqlalchemy import select

from ng.models import AuditEvent, Customer, Nas, NasManagement, PacketReceipt, RadiusSession
from ng.radius.disconnect_packet import DisconnectReply, disconnect_request, exchange_disconnect, send_disconnect, verify_reply
from tests.radius_nas_fake import FakeRadiusNas, response
from tests.test_mikrotik_management import multi_user, session_pk, session_row
from tests.test_ras_edit_delete import make_nas, update
from tests.test_session_protocol_annotation import RADIUS, connect, interim, online, stop, world

SECRET = b"first-secret-0123456789"
ROUTER = "192.0.2.10"


# ============================================================================================================ the packet and the reply

def test_a_reply_is_believed_only_when_it_authenticates_against_this_request():
    request = disconnect_request(SECRET, "alice", "s1", "203.0.113.10", identifier=7)
    ack, nak = response(SECRET, request, 41), response(SECRET, request, 42, bytes((101, 6)) + (503).to_bytes(4, "big"))
    assert verify_reply(SECRET, request, ack) == DisconnectReply(41, None)
    assert verify_reply(SECRET, request, nak) == DisconnectReply(42, 503)
    assert verify_reply(b"another-secret", request, ack) is None                           # signed with another secret
    assert verify_reply(SECRET, disconnect_request(SECRET, "alice", "s1", "203.0.113.10", identifier=8), ack) is None     # an answer to a different request
    flipped = bytearray(ack)
    flipped[10] ^= 1
    assert verify_reply(SECRET, request, bytes(flipped)) is None                           # authenticator damaged
    assert verify_reply(SECRET, request, ack[:19]) is None and verify_reply(SECRET, request, b"") is None
    assert verify_reply(SECRET, request, bytes((40,)) + ack[1:]) is None                  # not an ACK or NAK
    padded = ack + b"\x00\x00\x00"
    assert verify_reply(SECRET, request, padded) == DisconnectReply(41, None)              # bytes after the declared length are not part of the packet
    broken = response(SECRET, request, 42, bytes((101, 9)) + bytes(4))                     # an attribute that runs past the packet
    assert verify_reply(SECRET, request, broken) is None
    head = bytes((41, 8, 0, 20))                                                           # a reply correctly signed for THIS request's authenticator but with another identifier
    resigned = head + hashlib.md5(head + request[4:20] + SECRET).digest()
    assert verify_reply(SECRET, request, resigned) is None


def test_the_exchange_ignores_forgeries_and_never_repeats_the_request():
    for mode in ("impostor", "wrong_id", "silent"):
        fake = FakeRadiusNas(mode=mode, sessions=[{"user": "alice", "sid": "s1"}])
        try:
            with pytest.raises(TimeoutError):
                exchange_disconnect(SECRET, "alice", "s1", "127.0.0.1", fake.port, timeout=0.4)
            time.sleep(0.3)                                                                  # a late duplicate would have arrived by now
            assert len(fake.received) == 1 and fake.received[0]["valid"]                    # one request, authenticated, and never repeated
        finally:
            fake.close()
    fake = FakeRadiusNas(sessions=[{"user": "alice", "sid": "s1"}])
    try:
        assert exchange_disconnect(SECRET, "alice", "s1", "127.0.0.1", fake.port, timeout=1.0) == DisconnectReply(41, None)
        assert fake.received[0]["user"] == "alice" and fake.received[0]["sid"] == "s1" and fake.received[0]["nas_ip"] == "127.0.0.1"
        assert send_disconnect(SECRET, "alice", "s1", "127.0.0.1", fake.port, 1.0) == 42            # the router no longer holds it
    finally:
        fake.close()


# ============================================================================================================ a RAS and the service around it

class Router:
    """A RAS's /radius incoming, wired in place of the real sender: records what the service asked for, then talks to the UDP listener."""

    def __init__(self, w, **kwargs):
        self.fake = FakeRadiusNas(**kwargs)
        self.calls = []
        self.timeout = 0.6
        svc = w.app.state.management
        svc.disconnect_sender = self.send
        svc.stop_wait, svc.sleep = 0.3, lambda seconds: None

    def send(self, secret, username, session_id, host, port):
        self.calls.append({"secret": secret, "user": username, "sid": session_id, "host": host, "port": port})
        return exchange_disconnect(secret, username, session_id, "127.0.0.1", self.fake.port, timeout=self.timeout)

    def holds(self, user, sid):
        self.fake.sessions.append({"user": user, "sid": sid})

    def close(self):
        self.fake.close()


@pytest.fixture
def rig():
    made = []
    def build(**kwargs):
        w = world()
        made.append(Router(w, **kwargs))
        return w, made[-1]
    yield build
    for item in made:
        item.close()


def kick(w, pk, auth=None):
    return w.http.post(f"/api/sessions/{pk}/disconnect", headers=auth or w.owner)


def states(w):
    with w.app.state.sessions() as db:
        return {row.acct_session_id: (row.state, row.disconnect_status) for row in db.scalars(select(RadiusSession)).all()}


def test_disconnect_needs_no_router_login_and_uses_the_registered_secret_on_port_3799(rig):
    w, router = rig()
    reply, _ = connect(w, "817001a9")
    router.holds("cust-a", "817001a9")
    w.app.state.management.opener = lambda *a, **k: (_ for _ in ()).throw(AssertionError("the router API was used"))
    answer = kick(w, session_pk(w, "817001a9"))
    assert answer.status_code == 200, answer.text
    call = router.calls[0]
    assert (call["secret"], call["user"], call["sid"], call["host"], call["port"]) == (SECRET, "cust-a", "817001a9", ROUTER, 3799)
    with w.app.state.sessions() as db:
        assert db.scalars(select(NasManagement)).all() == []                              # no management row, no credentials, no certificate


@pytest.mark.parametrize("failure, expected", [
    (KeyError("private-file"), "router_secret_missing"),
    (b"private-file\xff", "router_secret_invalid"),
    (PermissionError("private-file"), "router_secret_unavailable"),
])
def test_unusable_shared_secret_leaves_session_open_without_sending(rig, monkeypatch, failure, expected):
    w, router = rig()
    connect(w, "817001a9")
    store = w.app.state.directory.secrets
    with w.app.state.sessions() as db:
        nas_ref = db.scalar(select(Nas.secret_ref).where(Nas.radius_source_address == ROUTER))
    get = store.get

    def broken(ref):
        if ref != nas_ref:
            return get(ref)
        if isinstance(failure, Exception):
            raise failure
        return failure

    monkeypatch.setattr(store, "get", broken)
    outcome = kick(w, session_pk(w, "817001a9"))
    assert outcome.status_code == 409
    assert outcome.json() == {"detail": expected}
    assert not router.calls
    assert states(w)["817001a9"][0] == "open"
    with w.app.state.sessions() as db:
        audit = db.scalar(select(AuditEvent.detail).where(AuditEvent.action == "session.disconnect"))
        assert expected in audit and "private-file" not in audit


def test_missing_shared_secret_cannot_roll_back_automatic_disconnect_accounting(rig, monkeypatch):
    w, _router = rig()
    reply, _ = connect(w, "817001a9")
    store = w.app.state.directory.secrets
    with w.app.state.sessions() as db:
        nas = db.scalar(select(Nas).where(Nas.radius_source_address == ROUTER))
        nas.disconnect_port = 3799
        nas_ref = nas.secret_ref
        db.commit()
    store.delete(nas_ref)
    monkeypatch.setattr("ng.radius.service.exchange_disconnect", lambda *args: pytest.fail("sent without usable credentials"))
    with w.app.state.sessions() as db:
        db.scalar(select(Customer).where(Customer.username == "cust-a")).status = "disabled"
        db.commit()
    body = {"status": "Interim-Update", "username": "cust-a", "nas_ip": ROUTER, "acct_session_id": "817001a9",
            "event_timestamp": "2026-11-08T15:46:00+00:00", "class_id": reply["class"],
            "packet_id": 70, "authenticator_hex": "missing-secret-1", "input_octets": 10, "output_octets": 20}
    first = w.http.post("/internal/radius/accounting", headers=RADIUS, json=body)
    assert first.status_code == 200 and first.json()["disconnect_requested"]
    replay = w.http.post("/internal/radius/accounting", headers=RADIUS, json=body)
    assert replay.status_code == 200 and replay.json()["duplicate"]
    with w.app.state.sessions() as db:
        assert db.scalar(select(RadiusSession.disconnect_attempts)) == 0
        assert db.scalar(select(RadiusSession.billed_in)) == 10
        assert len(db.scalars(select(PacketReceipt)).all()) == 2
        audits = db.scalars(select(AuditEvent.detail).where(AuditEvent.action == "radius.disconnect_unavailable")).all()
        assert len(audits) == 1 and "router_secret_missing" in audits[0]


def test_automatic_disconnect_distinguishes_timeout_nak_and_send_failure(rig, monkeypatch):
    w, router = rig()
    sid = "817001a9"
    first, _ = connect(w, sid)
    connect(w, "817001b1", user="cust-b", password="pw-b")
    pk = session_pk(w, sid)
    with w.app.state.sessions() as db:
        db.scalar(select(Nas).where(Nas.radius_source_address == ROUTER)).disconnect_port = 3799
        db.scalar(select(Customer).where(Customer.username == "cust-a")).status = "disabled"
        db.commit()

    def exchange(secret, username, session_id, host, port):
        assert (secret, username, session_id, host, port) == (SECRET, "cust-a", sid, ROUTER, 3799)
        if len(router.calls) == 0:
            router.calls.append({"timeout": True})
            raise TimeoutError("no authenticated reply")
        if len(router.calls) == 2:
            router.calls.append({"send_failed": True})
            raise OSError("private transport detail")
        return router.send(secret, username, session_id, host, port)

    monkeypatch.setattr("ng.radius.service.exchange_disconnect", exchange)
    for attempt, status in enumerate(("timeout", "nak", "send_failed", "send_failed"), start=1):
        interim(w, sid, first, 10 * attempt, 20 * attempt)
        row = session_row(w, pk)
        assert (row.state, row.disconnect_status, row.disconnect_attempts) == ("open", status, min(attempt, 3))
    assert len(router.calls) == 3
    assert states(w)["817001b1"] == ("open", "none")
    with w.app.state.sessions() as db:
        audits = [json.loads(detail) for detail in db.scalars(
            select(AuditEvent.detail).where(AuditEvent.action == "radius.disconnect_result")
        )]
        assert {(item["session"], item["result"], item["error_cause"]) for item in audits} == {
            (pk, "timeout", None), (pk, "nak", 503), (pk, "send_failed", None),
        }
        assert len(audits) == 3
        assert db.get(RadiusSession, pk).billed_in == 40


def test_automatic_ack_keeps_the_seat_until_stop_without_retrying(rig, monkeypatch):
    w, router = rig()
    sid = "817001a9"
    first, _ = connect(w, sid)
    pk = session_pk(w, sid)
    with w.app.state.sessions() as db:
        db.scalar(select(Nas).where(Nas.radius_source_address == ROUTER)).disconnect_port = 3799
        db.scalar(select(Customer).where(Customer.username == "cust-a")).status = "disabled"
        db.commit()
    router.holds("cust-a", sid)
    monkeypatch.setattr("ng.radius.service.exchange_disconnect", router.send)
    interim(w, sid, first, 10, 20)
    interim(w, sid, first, 20, 40)
    assert len(router.calls) == 1
    assert states(w)[sid] == ("closing", "acked")
    assert session_row(w, pk).alarm == "disabled"
    assert [row["acct_session_id"] for row in online(w)] == [sid]
    stop(w, sid, first)
    assert states(w)[sid] == ("closed", "acked") and online(w) == []


def test_the_port_saved_on_the_ras_is_used_and_clearing_it_returns_to_3799(rig):
    w, router = rig()
    nas = next(iter(w.http.get("/api/nas", headers=w.owner).json()["items"]))["id"]
    assert update(w, nas, disconnect_port=1700).status_code == 200
    connect(w, "817001a1")
    router.holds("cust-a", "817001a1")
    assert kick(w, session_pk(w, "817001a1")).status_code == 200 and router.calls[-1]["port"] == 1700
    assert update(w, nas, disconnect_port=0).status_code == 200
    assert w.http.get(f"/api/ras/nas/{nas}", headers=w.owner).json()["fields"]["disconnect_port"] is None
    connect(w, "817001a2", user="cust-b", password="pw-b")
    router.holds("cust-b", "817001a2")
    assert kick(w, session_pk(w, "817001a2")).status_code == 200 and router.calls[-1]["port"] == 3799


def test_ack_then_the_routers_stop_closes_the_session_and_the_customer_reconnects(rig):
    w, router = rig()
    first, _ = connect(w, "817001a9")
    other, _ = connect(w, "817001b1", user="cust-b", password="pw-b")
    router.holds("cust-a", "817001a9")
    router.holds("cust-b", "817001b1")
    router.fake.on_removed = lambda found: stop(w, found["sid"], first)                    # the router terminates the PPP session and sends its Accounting-Stop
    pk = session_pk(w, "817001a9")
    answer = kick(w, pk).json()
    assert answer == {"ok": True, "result": "ack", "method": "radius", "closed": True, "pending_stop": False}
    assert router.fake.removed == [{"user": "cust-a", "sid": "817001a9"}] and [r["sid"] for r in router.fake.received] == ["817001a9"]     # only this session was named
    assert states(w) == {"817001a9": ("closed", "none"), "817001b1": ("open", "none")}    # closed by the Stop (a late ACK changes nothing); the other customer is untouched
    again, started = connect(w, "817001c1")                                                # reconnects: a new Acct-Session-Id, no stale-session refusal
    assert again["decision"] == "accept" and started.status_code == 200
    assert {s["acct_session_id"] for s in online(w)} == {"817001b1", "817001c1"}


def test_an_ack_without_the_stop_is_closing_not_closed_and_the_stop_closes_it(rig):
    w, router = rig()
    first, _ = connect(w, "817001a9")
    router.holds("cust-a", "817001a9")
    pk = session_pk(w, "817001a9")
    answer = kick(w, pk).json()
    assert answer["ok"] is True and answer["closed"] is False and answer["pending_stop"] is True
    row = session_row(w, pk)
    assert row.state == "closing" and row.disconnect_status == "acked" and row.alarm == "disconnect_ack_waiting_for_stop"
    assert [s["acct_session_id"] for s in online(w)] == ["817001a9"]                      # still listed: nothing says it is gone
    assert connect(w, "817001c1")[0]["decision"] == "reject"                              # its seat is held until RADIUS accounting says it ended
    stop(w, "817001a9", first)
    assert session_row(w, pk).state == "closed" and online(w) == []
    assert connect(w, "817001c1")[0]["decision"] == "accept"


def test_a_stop_that_arrives_while_the_server_waits_is_reported_as_closed(rig):
    w, router = rig()
    first, _ = connect(w, "817001a9")
    router.holds("cust-a", "817001a9")
    fired = []
    def stop_arrives(seconds):
        if not fired:
            fired.append(True)
            stop(w, "817001a9", first)
    w.app.state.management.sleep = stop_arrives
    answer = kick(w, session_pk(w, "817001a9")).json()
    assert answer["closed"] is True and answer["pending_stop"] is False


def test_a_customers_other_sessions_stay_connected(rig):
    w, router = rig()
    multi_user(w, "multi-u", "pw-m")
    replies = {sid: connect(w, sid, user="multi-u", password="pw-m", framed="192.168.191.%d" % n)[0] for n, sid in enumerate(("817001a1", "817001a2", "817001a3"), start=10)}
    for sid in replies:
        router.holds("multi-u", sid)
    assert kick(w, session_pk(w, "817001a2")).status_code == 200
    assert router.fake.removed == [{"user": "multi-u", "sid": "817001a2"}] and len(router.fake.sessions) == 2
    assert {sid: s[0] for sid, s in states(w).items()} == {"817001a1": "open", "817001a2": "closing", "817001a3": "open"}


def test_a_nak_is_reported_and_changes_nothing_so_it_can_be_tried_again(rig):
    w, router = rig()
    connect(w, "817001a9")                                                                # the router does not hold it (e.g. it restarted): Session-Context-Not-Found
    pk = session_pk(w, "817001a9")
    before = states(w)
    answer = kick(w, pk)
    assert answer.status_code == 200 and answer.json() == {"ok": False, "result": "nak", "method": "radius", "closed": False, "pending_stop": False, "error_cause": 503}
    assert states(w) == before == {"817001a9": ("open", "none")}                          # not closing, not closed, nothing deleted
    router.holds("cust-a", "817001a9")
    assert kick(w, pk).json()["ok"] is True                                                # the retry works once the router has it


@pytest.mark.parametrize("mode", ["silent", "impostor", "wrong_id"])
def test_no_valid_answer_is_reported_as_it_is_and_the_session_stays_online(rig, mode):
    w, router = rig(mode=mode)
    connect(w, "817001a9")
    router.holds("cust-a", "817001a9")
    pk = session_pk(w, "817001a9")
    router.timeout = 0.4
    answer = kick(w, pk)
    assert answer.status_code == 400 and answer.json()["detail"] == "disconnect_failed"
    assert states(w) == {"817001a9": ("open", "none")} and [s["acct_session_id"] for s in online(w)] == ["817001a9"]
    time.sleep(0.3)
    assert len(router.fake.received) == 1                                                  # asked once, never repeated


def test_a_router_with_another_shared_secret_drops_the_request_and_nothing_changes(rig):
    w, router = rig(secret=b"a-different-secret-on-the-router")
    connect(w, "817001a9")
    router.holds("cust-a", "817001a9")
    router.timeout = 0.4
    assert kick(w, session_pk(w, "817001a9")).json()["detail"] == "disconnect_failed"
    assert router.fake.received and not router.fake.received[0]["valid"] and router.fake.removed == []
    assert states(w) == {"817001a9": ("open", "none")}


def test_every_attempt_is_audited_without_the_secret(rig):
    w, router = rig()
    connect(w, "817001a9")
    pk = session_pk(w, "817001a9")
    kick(w, pk)                                                                            # NAK: the router does not hold it
    router.holds("cust-a", "817001a9")
    kick(w, pk)                                                                            # ACK
    with w.app.state.sessions() as db:
        events = [row for row in db.scalars(select(AuditEvent)).all() if row.action == "session.disconnect"]
    text = " ".join(str(row.detail) for row in events)
    assert len(events) == 2 and '"nak"' in text.replace("'", '"') and '"ack"' in text.replace("'", '"')
    assert "first-secret" not in text and "cust-a" in text and "radius" in text


def test_an_administrator_with_the_permission_may_disconnect_within_scope_and_nobody_else(rig):
    w, router = rig()
    connect(w, "817001a9")
    connect(w, "817001b1", user="cust-b", password="pw-b")
    router.holds("cust-a", "817001a9")
    router.holds("cust-b", "817001b1")
    _, support = w.admin("isp-support", "reseller_admin", w.a, grants=["sessions.disconnect", "sessions.read", "customers.read"])
    _, plain = w.admin("no-kick", "reseller_admin", w.a, grants=["sessions.read", "customers.read"])
    assert kick(w, session_pk(w, "817001a9"), plain).status_code == 403
    assert kick(w, session_pk(w, "817001b1"), support).status_code in {403, 400}          # a customer of another ISP
    assert router.fake.removed == []
    assert kick(w, session_pk(w, "817001a9"), support).status_code == 200                  # no Owner-only rule on the RADIUS route
    assert router.fake.removed == [{"user": "cust-a", "sid": "817001a9"}]
    assert w.http.post(f"/api/sessions/{session_pk(w, '817001b1')}/disconnect").status_code == 401


def test_a_session_that_is_closed_or_unknown_is_never_sent_to_the_router(rig):
    w, router = rig()
    reply, _ = connect(w, "817001a9")
    pk = session_pk(w, "817001a9")
    stop(w, "817001a9", reply)
    assert kick(w, pk).json()["detail"] == "session_missing" and kick(w, "no-such-session").json()["detail"] == "session_missing"
    assert router.calls == []


# ============================================================================================================ the port is an ordinary RAS field

def test_the_disconnect_port_is_saved_validated_and_shown_with_the_other_ras_fields():
    w = world()
    created = make_nas(w, name="mik-port", radius_source_address="192.0.2.31", disconnect_port=3799)
    assert w.http.get(f"/api/ras/nas/{created}", headers=w.owner).json()["fields"]["disconnect_port"] == 3799
    for bad in (0, 70000, -1):
        refused = w.post("/api/nas", {"name": "mik-bad", "radius_source_address": "192.0.2.32", "management_address": "192.0.2.32", "shared_secret": "x" * 16, "disconnect_port": bad})
        assert refused.status_code == 400 and refused.json()["detail"] == "disconnect_port_invalid", bad
    for bad in (-1, 70000):
        assert update(w, created, disconnect_port=bad).status_code == 400
    assert update(w, created, disconnect_port=1700).json()["changed"] == ["disconnect_port"]
    assert update(w, created, name="mik-port").json()["changed"] == [] and update(w, created, shared_secret="").status_code == 200
    assert w.http.get(f"/api/ras/nas/{created}", headers=w.owner).json()["fields"]["disconnect_port"] == 1700      # an edit that does not mention it keeps it
    assert update(w, created, disconnect_port=0).json()["changed"] == ["disconnect_port"]
    assert w.http.get(f"/api/ras/nas/{created}", headers=w.owner).json()["fields"]["disconnect_port"] is None
    plain = make_nas(w, name="mik-none", radius_source_address="192.0.2.33")
    assert w.http.get(f"/api/ras/nas/{plain}", headers=w.owner).json()["fields"]["disconnect_port"] is None          # blank stays blank: nothing is enabled behind the Owner's back


def test_the_ras_list_carries_the_ras_ip_and_the_saved_kick_port_for_the_compact_page():
    w = world()
    saved = make_nas(w, name="mik-listed", radius_source_address="192.0.2.41", disconnect_port=3799)
    rows = {row["id"]: row for row in w.http.get("/api/ras", headers=w.owner).json()["items"] if row["source"] == "nas"}
    assert rows[saved]["radius_source_address"] == "192.0.2.41" and rows[saved]["disconnect_port"] == 3799
    unset = next(row for row in rows.values() if row["name"] == "mik-one")
    assert unset["radius_source_address"] == "192.0.2.10" and unset["disconnect_port"] is None and unset["endpoint"] == "192.0.2.20"       # the older keys are unchanged
    assert "secret" not in str(rows[saved]).lower().replace("secret_set", "")
