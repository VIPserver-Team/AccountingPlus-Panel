"""Lease expiry: an Access-Accept that no Accounting-Start ever confirms gives its seat back, and nothing else does.

Engine rules on the in-memory store, then the same rules through the real RADIUS service on SQLite (HTTP, audit, the ops job, the migration).
The cross-process behaviour on PostgreSQL is in test_postgres_lease_expiry.py.
"""
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select, text

from ng.api.app import create_app
from ng.domain.policy import AdmissionPolicy
from ng.migrate import HEAD, migrate
from ng.models import AuditEvent, RadiusSession
from ng.sessions.engine import admit, expire_stale_leases, handle_accounting, reconcile
from ng.sessions.memory import MemoryStore
from ng.sessions.types import AcctPacket, ObservedSession

NOW = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)
TTL = timedelta(seconds=180)


def policy(cap=1, customer="cust"):
    return AdmissionPolicy(customer, True, None, session_cap=cap)


def new_store():
    store = MemoryStore()
    store.boots["nas"] = 1
    return store


def lease(store, when=NOW, attempt="k1", acct="s1", cap=1, customer="cust", user="alice"):
    return admit(store, policy(cap, customer), "nas", user, attempt, acct, 1, when, lease_ttl=TTL)


def packet(lease_row, when, pid, status="Start", octets=0, out=0, acct="s1", user="alice"):
    return AcctPacket(status, "nas", user, acct, when, octets, 0, out, 0, authenticator_hex=f"a{pid}", packet_id=pid, class_id=lease_row.id)


def deliver(store, lease_row, when, pid, status="Start", octets=0, out=0, acct="s1", cap=1, customer="cust", user="alice"):
    return handle_accounting(store, packet(lease_row, when, pid, status, octets, out, acct, user), policy(cap, customer))


def sweep(store, when):
    return expire_stale_leases(store, when, TTL)


# --------------------------------------------------------------------------------------------------------------------------------- normal connections

def test_a_confirmed_session_is_never_expired_by_age():
    store = new_store()
    granted = lease(store).session
    assert deliver(store, granted, NOW + timedelta(seconds=2), 1).session.state == "open"
    assert sweep(store, NOW + timedelta(hours=6)) == []
    assert store.sessions[granted.id].state == "open" and store.sessions[granted.id].close_reason is None
    blocked = lease(store, NOW + timedelta(hours=6), attempt="k2", acct="s2")             # the open session still holds the only seat
    assert not blocked.ok and blocked.reason == "session_cap" and blocked.expired == []


def test_a_lease_survives_until_exactly_the_ttl():
    store = new_store()
    granted = lease(store).session
    assert sweep(store, NOW + TTL - timedelta(seconds=1)) == []
    assert store.sessions[granted.id].state == "leased"
    closed = sweep(store, NOW + TTL)
    assert [s.id for s in closed] == [granted.id]
    row = store.sessions[granted.id]
    assert row.state == "closed" and row.close_reason == "lease_expired" and row.stopped_at == NOW + TTL
    assert row.billed_in == 0 and row.billed_out == 0 and store.count_holding("cust") == 0
    assert store.usage.get("cust") is None                   # nothing was ever billed to the customer


def test_a_start_just_before_the_sweep_wins():
    store = new_store()
    granted = lease(store).session
    deliver(store, granted, NOW + TTL - timedelta(seconds=1), 1, octets=500)
    assert sweep(store, NOW + TTL + timedelta(seconds=30)) == []
    assert store.sessions[granted.id].state == "open"


# --------------------------------------------------------------------------------------------------------------------------- abandoned authentication

def test_an_abandoned_lease_blocks_a_login_only_until_the_ttl_and_the_login_itself_frees_it():
    store = new_store()
    first = lease(store).session                              # the Accept never reached the router: no Start will come
    early = lease(store, NOW + timedelta(seconds=60), attempt="k2", acct="s2")
    assert not early.ok and early.reason == "session_cap"     # inside the TTL the seat is still held: the router may yet be connecting
    retry = lease(store, NOW + TTL, attempt="k3", acct="s3")  # no sweeper needed: admission expires it under the same lock
    assert retry.ok and [s.id for s in retry.expired] == [first.id]
    assert store.sessions[first.id].close_reason == "lease_expired"
    assert store.count_holding("cust") == 1 and store.sessions[retry.session.id].leased_at == NOW + TTL


def test_expiry_off_changes_nothing():
    store = new_store()
    first = lease(store).session
    later = admit(store, policy(), "nas", "alice", "k2", "s2", 1, NOW + timedelta(days=3))        # no lease_ttl given
    assert not later.ok and later.reason == "session_cap" and store.sessions[first.id].state == "leased"


def test_a_repeated_access_request_for_the_same_attempt_restarts_the_clock():
    store = new_store()
    first = lease(store).session
    again = lease(store, NOW + timedelta(seconds=170), attempt="k1")
    assert again.reason == "reused" and again.session.id == first.id
    assert sweep(store, NOW + timedelta(seconds=200)) == []                     # 30 s old, not 200 s
    assert [s.id for s in sweep(store, NOW + timedelta(seconds=170) + TTL)] == [first.id]


def test_the_sweep_is_bounded_and_picks_the_oldest_first():
    store = new_store()
    ids = [lease(store, NOW + timedelta(seconds=n), attempt=f"k{n}", acct=f"s{n}", cap=9, customer=f"c{n}", user=f"u{n}").session.id for n in range(5)]
    closed = expire_stale_leases(store, NOW + timedelta(hours=1), TTL, limit=2)
    assert [s.id for s in closed] == ids[:2]
    assert [s.id for s in expire_stale_leases(store, NOW + timedelta(hours=1), TTL, limit=10)] == ids[2:]


# ----------------------------------------------------------------------------------------------------- late packets, duplicates, reconnect races

def test_a_late_start_after_expiry_brings_the_session_back_and_is_billed_exactly_once():
    store = new_store()
    granted = lease(store).session
    sweep(store, NOW + timedelta(seconds=200))
    late = deliver(store, granted, NOW + timedelta(seconds=250), 1, octets=1000, out=500)
    assert late.ok and late.session.id == granted.id and late.session.state == "open"
    assert late.session.alarm == "late_start_after_lease_expiry" and not late.disconnect_requested
    assert late.session.close_reason is None and late.session.stopped_at is None and late.session.started_at == NOW + timedelta(seconds=250)
    assert store.usage["cust"][:2] == [1000, 500]
    replay = deliver(store, granted, NOW + timedelta(seconds=250), 1, octets=1000, out=500)
    assert replay.duplicate and store.usage["cust"][:2] == [1000, 500]          # the same packet again: nothing added
    deliver(store, granted, NOW + timedelta(seconds=270), 2, status="Interim-Update", octets=3000, out=900)
    stop = deliver(store, granted, NOW + timedelta(seconds=290), 3, status="Stop", octets=4000, out=1000)
    assert stop.session.state == "closed" and stop.session.close_reason == "accounting_stop"
    assert store.usage["cust"][:2] == [4000, 1000]                              # the counters, once, with nothing lost across the expiry
    assert deliver(store, granted, NOW + timedelta(seconds=300), 4, status="Stop", octets=4000, out=1000).session.state == "closed"
    assert store.usage["cust"][:2] == [4000, 1000]


def test_a_late_interim_or_stop_alone_also_revives_and_bills():
    store = new_store()
    one = lease(store).session
    two = lease(store, attempt="k9", acct="s9", cap=2, customer="c2", user="bob").session
    sweep(store, NOW + timedelta(seconds=200))
    interim = deliver(store, one, NOW + timedelta(seconds=250), 1, status="Interim-Update", octets=700, out=70)
    assert interim.session.state == "open" and interim.session.started_at == NOW + timedelta(seconds=250)
    stop = deliver(store, two, NOW + timedelta(seconds=260), 2, status="Stop", octets=900, out=90, acct="s9", cap=2, customer="c2", user="bob")
    assert stop.session.state == "closed" and stop.session.close_reason == "accounting_stop"
    assert store.usage["cust"][:2] == [700, 70] and store.usage["c2"][:2] == [900, 90]


def test_a_stale_start_never_touches_the_newer_session():
    store = new_store()
    old = lease(store).session
    newer = lease(store, NOW + timedelta(seconds=200), attempt="k2", acct="s2")
    assert newer.ok and [s.id for s in newer.expired] == [old.id]
    deliver(store, newer.session, NOW + timedelta(seconds=202), 1, octets=100, acct="s2")
    before = store.sessions[newer.session.id].__dict__.copy()
    late = deliver(store, old, NOW + timedelta(seconds=230), 2, octets=400, out=40)          # the router did connect the first attempt after all
    assert late.session.id == old.id and late.session.state == "open"
    assert late.session.alarm == "admission_exceeded" and late.disconnect_requested         # over the cap: the late one is the one to drop
    assert store.sessions[newer.session.id].__dict__ == before                                # the newer session is bit-for-bit untouched
    assert store.sessions[newer.session.id].alarm is None and store.sessions[newer.session.id].disconnect_status == "none"
    assert store.usage["cust"][:2] == [500, 40]


def test_only_an_expired_lease_comes_back_other_closed_sessions_stay_closed():
    store = new_store()
    done = lease(store).session
    deliver(store, done, NOW + timedelta(seconds=1), 1)
    deliver(store, done, NOW + timedelta(seconds=9), 2, status="Stop", octets=10)
    again = deliver(store, done, NOW + timedelta(seconds=20), 3, octets=99)
    assert again.reason == "ignored_closed" and store.sessions[done.id].state == "closed"
    gone = lease(store, attempt="k5", acct="s5").session
    reconcile(store, "nas", [ObservedSession("zz", "other")], True, lambda username: None)           # a router read-back that proves it absent closes it
    store.seen_boots.add(("nas", 1))
    reconcile(store, "nas", [], True, lambda username: None)
    assert store.sessions[gone.id].close_reason == "reconciled_absent"
    assert deliver(store, gone, NOW + timedelta(seconds=40), 5, acct="s5").reason == "ignored_closed"


def test_the_unbound_eap_lease_is_expired_and_revived_by_its_class():
    store = new_store()
    granted = lease(store, acct="").session                                    # an EAP login: no Acct-Session-Id at admission
    sweep(store, NOW + timedelta(seconds=200))
    late = handle_accounting(store, AcctPacket("Start", "nas", "alice", "late-id", NOW + timedelta(seconds=210), authenticator_hex="e1", packet_id=1,
                                               class_id=granted.id), policy())
    assert late.session.id == granted.id and late.session.state == "open" and late.session.acct_session_id == "late-id"


# ------------------------------------------------------------------------------------------------------------------------------------ concurrency

def test_concurrent_logins_with_a_stale_lease_admit_exactly_one():
    store = new_store()
    first = lease(store).session

    def attempt(index):
        return admit(store, policy(), "nas", "alice", f"x{index}", f"a{index}", 1, NOW + TTL + timedelta(seconds=5), lease_ttl=TTL)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))
    assert [r.ok for r in results].count(True) == 1
    assert sum(len(r.expired) for r in results) == 1 and store.sessions[first.id].close_reason == "lease_expired"
    assert store.count_holding("cust") == 1


def test_start_and_sweep_racing_for_many_leases_never_lose_or_double_a_byte():
    store = new_store()
    leases = [lease(store, attempt=f"k{n}", acct=f"s{n}", cap=1, customer=f"c{n}", user=f"u{n}").session for n in range(120)]
    barrier = threading.Barrier(5)
    late = NOW + TTL + timedelta(seconds=1)

    def deliver_all(chunk):
        barrier.wait()
        for n in chunk:
            deliver(store, leases[n], late, n + 1, octets=1000, out=100, acct=f"s{n}", customer=f"c{n}", user=f"u{n}")

    def sweeper():
        barrier.wait()
        for _ in range(6):
            sweep(store, late)

    threads = [threading.Thread(target=deliver_all, args=(range(0, 60),)), threading.Thread(target=deliver_all, args=(range(60, 120),)),
               threading.Thread(target=sweeper), threading.Thread(target=sweeper), threading.Thread(target=sweeper)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    for n, granted in enumerate(leases):
        row = store.sessions[granted.id]
        assert row.state == "open" and row.close_reason is None and row.stopped_at is None, (n, row)
        assert row.billed_in == 1000 and store.usage[f"c{n}"][:2] == [1000, 100]


# ----------------------------------------------------------------------------------------------------------------- the service on SQLite (HTTP)

def build():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    reseller = http.post("/api/resellers", headers=auth, json={"name": "root", "max_session_cap": 2, "allowed_protocols": ["openvpn", "sstp"]}).json()
    group = http.post("/api/groups", headers=auth, json={"reseller_id": reseller["id"], "name": "default", "session_cap": 1,
                                                        "protocols": ["openvpn", "sstp"], "traffic_quota_bytes": 10**9}).json()
    http.post("/api/customers", headers=auth, json={"reseller_id": reseller["id"], "group_id": group["id"], "username": "alice", "password": "alice-password"})
    http.post("/api/nas", headers=auth, json={"name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10",
                                              "shared_secret": "nextgen-radius-secret"})
    return app, http, auth


RADIUS = {"X-NG-Radius-Token": "radius-token"}


def login(http, n):
    return http.post("/internal/radius/authorize", headers=RADIUS, json={
        "username": "alice", "auth_type": "pap", "nas_ip": "203.0.113.10", "password": "alice-password", "acct_session_id": f"s{n}",
        "calling_station_id": "198.51.100.5", "authenticator_hex": f"au{n}", "protocol": "sstp"}).json()


def accounting(http, status, n, class_id, pid, octets=0, when=None):
    return http.post("/internal/radius/accounting", headers=RADIUS, json={
        "status": status, "username": "alice", "nas_ip": "203.0.113.10", "acct_session_id": f"s{n}", "event_timestamp": (when or datetime.now(timezone.utc)).isoformat(),
        "class_id": class_id, "packet_id": pid, "authenticator_hex": f"ac{n}-{pid}", "input_octets": octets}).json()


def age(app, minutes):
    """Move every lease's clock back, as if that much time had passed."""
    with app.state.sessions() as db:
        for row in db.scalars(select(RadiusSession).where(RadiusSession.state == "leased")).all():
            row.leased_at = row.leased_at - timedelta(minutes=minutes)
        db.commit()


def states(app):
    with app.state.sessions() as db:
        return sorted((row.acct_session_id, row.state, row.close_reason) for row in db.scalars(select(RadiusSession)).all())


def test_service_login_lease_is_stamped_and_a_normal_session_is_untouched():
    app, http, _auth = build()
    granted = login(http, 1)
    assert granted["decision"] == "accept"
    with app.state.sessions() as db:
        assert db.scalar(select(RadiusSession.leased_at)) is not None
    assert accounting(http, "Start", 1, granted["class"], 1)["state"] == "open"
    age(app, 600)
    assert app.state.policy.expire_stale_leases() == 0
    assert states(app) == [("s1", "open", None)]
    assert login(http, 2)["reason"] == "session_cap"


def test_service_abandoned_login_is_expired_by_the_next_login_and_audited():
    app, http, _auth = build()
    lost = login(http, 1)                                                     # the reply is lost on its way to the router
    assert login(http, 2)["reason"] == "session_cap"
    age(app, 10)
    retry = login(http, 3)
    assert retry["decision"] == "accept" and retry["class"] != lost["class"]
    assert states(app) == [("s1", "closed", "lease_expired"), ("s3", "leased", None)]
    with app.state.sessions() as db:
        events = db.scalars(select(AuditEvent).where(AuditEvent.action == "radius.lease_expired")).all()
        assert len(events) == 1 and "alice" in events[0].detail


def test_service_sweep_job_runs_by_itself_and_reports():
    app, http, auth = build()
    login(http, 1)
    age(app, 10)
    ran = app.state.ops.run_job("lease_sweep")
    assert ran["status"] == "ok" and ran["detail"]["expired"] == 1 and ran["detail"]["ttl_seconds"] == 180
    assert states(app) == [("s1", "closed", "lease_expired")]
    assert app.state.ops.run_job("lease_sweep")["detail"]["expired"] == 0
    jobs = {job["name"]: job for job in http.get("/api/ops/status", headers=auth).json()["jobs"]}
    assert jobs["lease_sweep"]["enabled"] and jobs["lease_sweep"]["interval_seconds"] == 30


def test_service_late_start_after_the_sweep_is_accounted_not_ignored():
    app, http, _auth = build()
    lost = login(http, 1)
    age(app, 10)
    assert app.state.policy.expire_stale_leases() == 1
    sent_at = datetime.now(timezone.utc)
    late = accounting(http, "Start", 1, lost["class"], 1, octets=777, when=sent_at)
    assert late["state"] == "open" and late["alarm"] == "late_start_after_lease_expiry"
    again = accounting(http, "Start", 1, lost["class"], 1, octets=777, when=sent_at)
    assert again["duplicate"] is True
    with app.state.sessions() as db:
        from ng.models import Customer
        assert db.scalar(select(Customer.bytes_in).where(Customer.username == "alice")) == 777
    assert states(app) == [("s1", "open", None)]


def test_service_the_session_class_lookup_ignores_an_abandoned_lease():
    app, http, _auth = build()
    login(http, 1)
    with app.state.sessions() as db:                                          # a second, fresh lease of the same user next to the stale one (another cap)
        stale = db.scalar(select(RadiusSession))
        db.add(RadiusSession(id="fresh-lease", customer_id=stale.customer_id, nas_id=stale.nas_id, boot_id=stale.boot_id, acct_session_id="s2",
                             attempt_key="other", state="leased", username="alice", leased_at=datetime.now(timezone.utc)))
        stale.leased_at = stale.leased_at - timedelta(minutes=30)
        db.commit()
    found = app.state.policy.current_class("alice", "203.0.113.10")
    assert found == {"ok": True, "class": "fresh-lease", "interim_seconds": app.state.policy.interim_seconds}


def test_service_ttl_is_configurable_and_bounded(monkeypatch):
    monkeypatch.setenv("NG_LEASE_TTL_SECONDS", "0")
    assert create_app("sqlite://", "t").state.policy.lease_ttl is None
    monkeypatch.setenv("NG_LEASE_TTL_SECONDS", "90")
    assert create_app("sqlite://", "t").state.policy.lease_ttl == timedelta(seconds=90)
    monkeypatch.setenv("NG_LEASE_TTL_SECONDS", "5")
    with pytest.raises(ValueError):
        create_app("sqlite://", "t")


# ---------------------------------------------------------------------------------------------------------------------------------- the migration

def test_migration_adds_the_clock_and_leaves_every_existing_lease_without_one(tmp_path):
    from sqlalchemy import create_engine
    app, http, _auth = build()
    login(http, 1)                                                              # a lease that exists before the upgrade
    engine = app.state.engine
    with engine.begin() as connection:                                          # put the database back to schema 33
        connection.execute(text("DROP INDEX ix_sessions_unconfirmed_lease"))
        connection.execute(text("ALTER TABLE sessions DROP COLUMN leased_at"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = 34"))
        connection.execute(text("UPDATE schema_meta SET value = '33' WHERE key = 'schema_version'"))
    assert "leased_at" not in {c["name"] for c in inspect(engine).get_columns("sessions")}
    ran = migrate(engine)
    assert ran == ["session_lease_clock"]
    with engine.connect() as connection:
        assert "leased_at" in {c["name"] for c in inspect(connection).get_columns("sessions")}
        assert connection.execute(text("SELECT value FROM schema_meta WHERE key = 'schema_version'")).scalar() == HEAD
        indexes = {row[1] for row in connection.execute(text("PRAGMA index_list('sessions')")).all()}
        assert "ix_sessions_unconfirmed_lease" in indexes
        # the existing lease is untouched: still leased, not closed, and with NO clock (its age is unknown, so no automatic expiry may ever close it)
        assert connection.execute(text("SELECT state, leased_at, close_reason FROM sessions")).one() == ("leased", None, None)
    assert migrate(engine) == []
    assert app.state.policy.expire_stale_leases() == 0                          # the sweep never closes a lease whose age is unknown
    assert states(app) == [("s1", "leased", None)]
