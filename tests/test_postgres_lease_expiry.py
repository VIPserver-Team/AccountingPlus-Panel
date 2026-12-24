"""Lease expiry across processes, against PostgreSQL.

Six separate processes hit the same customers at the same moment: sweepers, new logins, and the late Accounting-Start of the very lease that is being
swept. Whatever the interleaving, every customer must end with one billing of the late session's bytes, no session in an impossible state, and the
cap held. Set NG_DATABASE_URL to a disposable PostgreSQL database (an empty one: the test creates its own accounts).
"""
import os
import random
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta, timezone
from multiprocessing import get_context

import pytest
from sqlalchemy import select, text

from ng.db import create_schema, make_engine, make_sessions
from ng.domain.directory import Directory
from ng.models import AuditEvent, Customer, RadiusSession
from ng.radius.service import AuthRequest, RadiusPolicy
from ng.security.secrets import MemorySecretStore
from ng.sessions.sql import SqlStore
from ng.sessions.types import AcctPacket

pytestmark = pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")

NAS = "203.0.113.60"
USERS = 12
PASSWORD = "lease-password"
WHEN = datetime(2026, 11, 8, 12, 0, tzinfo=timezone.utc)


def _policy(url):
    engine = make_engine(url)
    return engine, RadiusPolicy(SqlStore(make_sessions(engine)), MemorySecretStore())


def _login(policy, user, n):
    return policy.authorize(AuthRequest(
        username=user, auth_type="pap", nas_ip=NAS, password=PASSWORD, acct_session_id=f"{user}-n{n}",
        calling_station_id=f"198.51.100.{n}", authenticator_hex=f"{user}-auth{n}", protocol="sstp"))


def _start(policy, user, class_id, status="Start", octets=1000, out=500, packet_id=1):
    return policy.accounting(AcctPacket(
        status, "", user, f"{user}-n0", WHEN, octets, 0, out, 0, authenticator_hex=f"{user}-{status}{packet_id}", packet_id=packet_id, class_id=class_id), NAS)


def _work(url, task):
    engine, policy = _policy(url)
    try:
        kind = task[0]
        if kind == "sweep":
            return kind, policy.expire_stale_leases()
        if kind == "login":
            reply = _login(policy, task[1], task[2])
            return kind, task[1], reply["decision"], reply.get("reason")
        if kind == "late_start":
            reply = _start(policy, task[1], task[2])
            return kind, task[1], reply["ok"], reply["state"], reply["duplicate"]
        raise ValueError(kind)
    finally:
        engine.dispose()


def _prepare(url):
    engine = make_engine(url)
    create_schema(engine)
    sessions = make_sessions(engine)
    directory = Directory(sessions, MemorySecretStore())
    owner = directory.create_admin("lease-owner", "owner-password", "owner")
    reseller = directory.create_reseller(owner, "lease-root", None, 1, ["sstp"])
    group = directory.create_group(owner, reseller.id, "lease-group", 1, ["sstp"], traffic_quota_bytes=10**12)
    for n in range(USERS):
        directory.create_customer(owner, reseller.id, group.id, f"lu{n}", PASSWORD)
    directory.register_nas(owner, "lease-nas", NAS, NAS, "nextgen-radius-secret")
    engine.dispose()


def _abandoned_leases(url, age_seconds):
    """One lease per user whose Accept 'never arrived', its clock set ``age_seconds`` back."""
    engine, policy = _policy(url)
    classes = {}
    for n in range(USERS):
        reply = _login(policy, f"lu{n}", 0)
        assert reply["decision"] == "accept"
        classes[f"lu{n}"] = reply["class"]
    with engine.begin() as connection:
        connection.execute(text("UPDATE sessions SET leased_at = now() - make_interval(secs => :s) WHERE state = 'leased'"), {"s": age_seconds})
    engine.dispose()
    return classes


def _storm(url, classes, seed):
    tasks = [("sweep",)] * (USERS // 2)
    for user, class_id in classes.items():
        tasks += [("login", user, 1), ("login", user, 2), ("late_start", user, class_id)]
    random.Random(seed).shuffle(tasks)
    with ProcessPoolExecutor(max_workers=6, mp_context=get_context("spawn")) as pool:
        results = list(pool.map(_work, [url] * len(tasks), tasks))             # an exception in any worker (deadlock, integrity error) fails the test here
        again = list(pool.map(_work, [url] * USERS, [("late_start", u, c) for u, c in classes.items()]))      # the very same packets once more
    return results, again


def _check(url, classes, results, again):
    engine = make_engine(url)
    with engine.connect() as connection:
        for user, class_id in classes.items():
            rows = connection.execute(select(RadiusSession).where(RadiusSession.username == user)).all()
            by_id = {row.id: row for row in rows}
            late = by_id[class_id]
            assert late.state == "open" and late.close_reason is None and late.stopped_at is None and late.started_at is not None, (user, late)
            assert (late.billed_in, late.billed_out) == (1000, 500), (user, late)                  # the late session's bytes, once, whatever happened around it
            for row in rows:
                assert not (row.state == "open" and (row.close_reason or row.stopped_at)), (user, row)
                assert not (row.state == "closed" and row.stopped_at is None), (user, row)
            holding = [row for row in rows if row.state in ("reserved", "leased", "open", "uncertain", "closing")]
            over = [row for row in holding if row.alarm == "admission_exceeded"]
            assert len(holding) - len(over) <= 1, (user, rows)                                      # one seat: any extra is a flagged late session, never an admission
            assert sum(1 for r in rows if r.state == "open" and r.id != class_id and r.alarm is None) == 0
            usage = connection.execute(select(Customer.bytes_in, Customer.bytes_out).where(Customer.username == user)).one()
            assert tuple(usage) == (1000, 500), (user, usage)
            expired = connection.execute(select(AuditEvent).where(AuditEvent.action == "radius.lease_expired", AuditEvent.detail.contains(f'"{user}"'))).all()
            assert len(expired) <= 1, (user, expired)
    engine.dispose()
    assert all(r[2] is True for r in again if r[0] == "late_start") and all(r[4] is True for r in again), again       # the replays were recognised as duplicates
    logins = [r for r in results if r[0] == "login"]
    assert {r[2] for r in logins} <= {"accept", "reject"} and all(r[3] in (None, "leased", "reused", "session_cap") for r in logins), logins


@pytest.fixture(scope="module")
def url():
    value = os.environ["NG_DATABASE_URL"]
    _prepare(value)
    return value


def _clean(value):
    engine = make_engine(value)
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM sessions WHERE username LIKE 'lu%'"))
        connection.execute(text("UPDATE customers SET bytes_in = 0, bytes_out = 0, online_seconds = 0 WHERE username LIKE 'lu%'"))
        connection.execute(text("DELETE FROM packet_receipts"))
        connection.execute(text("DELETE FROM auth_replies"))
        connection.execute(text("DELETE FROM audit_events WHERE action IN ('radius.lease_expired', 'radius.accept', 'radius.reject')"))
    engine.dispose()


def test_six_processes_sweep_login_and_start_long_abandoned_leases(url):
    _clean(url)
    classes = _abandoned_leases(url, 3600)
    results, again = _storm(url, classes, seed=1)
    _check(url, classes, results, again)


def test_six_processes_race_the_ttl_boundary(url):
    _clean(url)
    classes = _abandoned_leases(url, 180 - 1.5)           # the clock crosses the TTL while the processes are starting up
    results, again = _storm(url, classes, seed=2)
    _check(url, classes, results, again)


def test_a_session_confirmed_in_time_is_left_alone_by_concurrent_sweepers(url):
    _clean(url)
    classes = _abandoned_leases(url, 3600)
    engine, policy = _policy(url)
    for user, class_id in classes.items():
        assert _start(policy, user, class_id)["state"] == "open"        # confirmed, even though its lease is an hour old
    engine.dispose()
    with ProcessPoolExecutor(max_workers=6, mp_context=get_context("spawn")) as pool:
        swept = list(pool.map(_work, [url] * 12, [("sweep",)] * 12))
    assert sum(r[1] for r in swept) == 0
    engine = make_engine(url)
    with engine.connect() as connection:
        states = connection.execute(text("SELECT state, close_reason, count(*) FROM sessions WHERE username LIKE 'lu%' GROUP BY 1, 2")).all()
    engine.dispose()
    assert [tuple(r) for r in states] == [("open", None, USERS)]
