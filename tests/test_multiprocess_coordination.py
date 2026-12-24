"""What several API workers on one host share: the sliding windows, the restore flag, the leader, the liveness of a running job and the connection budget.

The first half runs anywhere (SQLite, temporary files, child processes). The second half needs PostgreSQL and runs when NG_DATABASE_URL points at a throw-away database.
"""
import multiprocessing
from collections import Counter
import os
import sqlite3
import stat
import threading
import time

import pytest
from sqlalchemy import create_engine, text

from ng.api import budget
from ng.coordination import HeldLock, Leadership, SharedMaintenance
from ng.db import create_schema, make_engine, make_sessions
from ng.domain.directory import Directory
from ng.models import RemoteJob
from ng.portal.service import Limiter
from ng.remote import JobService
from ng.security.secrets import MemorySecretStore
from ng.shared_state import SharedState
from ng.timeutil import utcnow


class Clock:
    def __init__(self):
        self.now = 1_000_000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


# ---- the sliding windows

def test_the_shared_window_counts_like_the_in_memory_one_for_the_same_sequence(tmp_path):
    clock = Clock()
    shared = Limiter(clock=clock, shared=SharedState(tmp_path / "s.sqlite", clock=clock))
    memory = Limiter(clock=clock)
    script = [("a", 3, 60, 0), ("a", 3, 60, 10), ("a", 3, 60, 10), ("a", 3, 60, 1), ("a", 3, 60, 49), ("a", 3, 60, 1), ("b", 3, 60, 0), ("a", 3, 60, 61), ("a", 3, 60, 0)]
    for key, limit, window, wait in script:
        clock.advance(wait)
        assert shared.hit(key, limit, window) is memory.hit(key, limit, window)
        assert shared.count(key, window) == memory.count(key, window)


def test_two_workers_see_one_window(tmp_path):
    one, two = SharedState(tmp_path / "s.sqlite"), SharedState(tmp_path / "s.sqlite")
    assert [one.hit("k", 4, 60), two.hit("k", 4, 60), one.hit("k", 4, 60), two.hit("k", 4, 60), one.hit("k", 4, 60)] == [True, True, True, True, False]
    assert two.count("k", 60) == 4
    one.clear("k")
    assert two.count("k", 60) == 0


def _hit_from_another_process(path, results):
    state = SharedState(path)
    results.put([state.hit("cross", 5, 60) for _ in range(4)])


def test_the_window_is_shared_with_another_process(tmp_path):
    path = tmp_path / "s.sqlite"
    SharedState(path)
    results = multiprocessing.get_context("spawn").Queue()
    children = [multiprocessing.get_context("spawn").Process(target=_hit_from_another_process, args=(path, results)) for _ in range(3)]
    for child in children:
        child.start()
    answers = [results.get(timeout=60) for _ in children]
    for child in children:
        child.join(timeout=30)
    assert sum(x.count(True) for x in answers) == 5          # twelve tries from three processes: exactly the five the limit allows



def _initialize_shared_state(path, start, results):
    start.wait(timeout=30)
    results.put(SharedState(path).hit("cold-start", 1, 60))


def test_shared_state_initializes_once_on_concurrent_cold_start(tmp_path):
    context = multiprocessing.get_context("spawn")
    start, results = context.Barrier(4), context.Queue()
    children = [context.Process(target=_initialize_shared_state, args=(tmp_path / "cold.sqlite", start, results)) for _ in range(4)]
    for child in children:
        child.start()
    try:
        assert sum(results.get(timeout=30) for _ in children) == 1
    finally:
        for child in children:
            child.join(timeout=5)
            if child.is_alive():
                child.terminate()
                child.join()
    assert all(child.exitcode == 0 for child in children)

def test_shared_state_database_and_sidecars_are_owner_only_under_service_umask(tmp_path):
    path = tmp_path / "private.sqlite"
    previous_umask = os.umask(0o022)
    try:
        state = SharedState(path)
        state.put("fixture", "test-state")
        files = [path, path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")]
        assert all(stat.S_IMODE(file.stat().st_mode) == 0o600 for file in files)
        for file in files:
            file.chmod(0o644)
        assert SharedState(path).get("fixture")[1] == "test-state"
        assert all(stat.S_IMODE(file.stat().st_mode) == 0o600 for file in files)
    finally:
        os.umask(previous_umask)


def test_facts_are_shared_and_expire_by_age(tmp_path):
    clock = Clock()
    one, two = SharedState(tmp_path / "s.sqlite", clock=clock), SharedState(tmp_path / "s.sqlite", clock=clock)
    one.put("router-evidence:n1", "{}")
    assert two.get("router-evidence:n1") == (clock(), "{}")
    one.drop("router-evidence:n1")
    assert two.get("router-evidence:n1") is None


# ---- state that was in a worker's memory

def _directory(tmp_path, shared):
    sessions = make_sessions(make_engine("sqlite:///" + str(tmp_path / "dir.sqlite")))
    create_schema(sessions.kw["bind"])
    directory = Directory(sessions, MemorySecretStore())
    directory.shared = shared
    return directory


def test_wrong_sign_ins_count_across_two_workers(tmp_path):
    path = tmp_path / "s.sqlite"
    a, b = _directory(tmp_path, SharedState(path)), Directory(make_sessions(make_engine("sqlite:///" + str(tmp_path / "dir.sqlite"))), MemorySecretStore())
    b.shared = SharedState(path)
    for _ in range(4):
        a._login_failed("mallory", "203.0.113.9")
    for _ in range(4):
        b._login_failed("mallory", "203.0.113.9")
    assert a._login_throttled("mallory", "203.0.113.9") and b._login_throttled("mallory", "203.0.113.9")        # 8 wrong answers in total: the pair limit holds on both
    assert not a._login_throttled("mallory", "198.51.100.7")                                                     # another address is not touched by the pair limit
    b._login_succeeded("mallory", "203.0.113.9")
    assert not a._login_throttled("mallory", "203.0.113.9")                                                      # a right answer on one worker clears it on the other


def test_the_fresh_password_window_and_its_failures_are_common_to_all_workers(tmp_path):
    from ng.batches.credential_exports import FreshAuthorization
    from ng.domain.rbac import Denied
    directory = _directory(tmp_path, None)
    admin = directory.create_admin("fresh-owner", "fresh-owner-password-1", "operator")       # the Administrator and GOD are never asked again (BUG-010); an operator is
    state = SharedState(tmp_path / "s.sqlite")
    sessions = directory._sessions
    a, b = FreshAuthorization(directory, sessions, shared=state), FreshAuthorization(directory, sessions, shared=SharedState(tmp_path / "s.sqlite"))
    with pytest.raises(Denied):
        b.require(admin)
    a.confirm(admin, "fresh-owner-password-1")
    b.require(admin)                                           # confirmed on one worker, accepted on the other
    b.forget(admin.id)
    with pytest.raises(Denied):
        a.require(admin)
    for index in range(5):
        with pytest.raises(Denied) as caught:
            (a if index % 2 else b).confirm(admin, "wrong-password-%d" % index)
        assert str(caught.value) == "bad_credentials"
    with pytest.raises(Denied) as locked:
        a.confirm(admin, "fresh-owner-password-1")             # five wrong answers split over two workers lock the right one out on both
    assert str(locked.value) == "rate_limited"


def test_the_router_evidence_a_worker_read_is_what_every_worker_vetoes_with(tmp_path):
    from ng.ras.management import ManagementService
    state = SharedState(tmp_path / "s.sqlite")
    leader, other = ManagementService(None, None, None), ManagementService(None, None, None)
    leader.shared, other.shared = state, SharedState(tmp_path / "s.sqlite")
    assert other.router_view("nas-1") is None
    import json
    now = utcnow()
    leader._cache["nas-1"] = {"at": now, "sessions": 2, "ids": {"sid-1": "alice"}, "names": frozenset({"alice"})}
    state.put("router-evidence:nas-1", json.dumps({"at": now.isoformat(), "sessions": 2, "ids": {"sid-1": "alice"}, "names": ["alice"]}))
    seen = other.router_view("nas-1")
    assert seen["ids"] == {"sid-1": "alice"} and seen["names"] == frozenset({"alice"})
    state.drop("router-evidence:nas-1")
    assert other.router_view("nas-1") is None


# ---- the restore flag

def test_the_maintenance_flag_is_one_flag_for_every_worker(tmp_path):
    changed = []
    restoring = SharedMaintenance(tmp_path / ".maintenance")
    watching = SharedMaintenance(tmp_path / ".maintenance", on_change=lambda: changed.append(1))
    assert not restoring.is_set() and not watching.is_set()
    restoring.set()
    assert restoring.is_set() and watching.is_set()
    restoring.clear()
    assert not watching.is_set() and changed == [1]            # the watcher saw the generation move: it drops its pooled connections
    assert not watching.is_set() and changed == [1]            # once, not on every request


def _hold_the_flag_and_die(path, ready):
    SharedMaintenance(path).set()
    ready.set()
    time.sleep(60)


def test_a_restore_that_dies_does_not_leave_the_api_in_maintenance(tmp_path):
    ready = multiprocessing.get_context("spawn").Event()
    child = multiprocessing.get_context("spawn").Process(target=_hold_the_flag_and_die, args=(tmp_path / ".maintenance", ready))
    child.start()
    try:
        assert ready.wait(60)
        assert SharedMaintenance(tmp_path / ".maintenance").is_set()
        child.kill()
        child.join(30)
        assert not SharedMaintenance(tmp_path / ".maintenance").is_set()
    finally:
        child.kill()


# ---- held locks, the leader and the liveness of a job (no PostgreSQL: the in-process fallback)

def test_a_held_lock_excludes_until_released():
    first, second = HeldLock(None, "unit:a"), HeldLock(None, "unit:a")
    assert first.acquire() and not second.acquire()
    first.release()
    assert second.acquire()
    second.release()
    with HeldLock(None, "unit:b", blocking=True, timeout=1):
        with pytest.raises(TimeoutError):
            with HeldLock(None, "unit:b", blocking=True, timeout=0.1):
                pass


def test_exactly_one_leader_and_the_next_takes_over():
    events = []
    first = Leadership(None, on_elected=lambda: events.append("first"), on_lost=lambda: events.append("first-lost"), interval=0.05)
    second = Leadership(None, on_elected=lambda: events.append("second"), on_lost=lambda: events.append("second-lost"), interval=0.05)
    first.start()
    second.start()
    try:
        assert first.is_leader and not second.is_leader and events == ["first"]
        first.stop()
        deadline = time.monotonic() + 5
        while not second.is_leader and time.monotonic() < deadline:
            time.sleep(0.05)
        assert second.is_leader and events == ["first", "first-lost", "second"]
    finally:
        first.stop()
        second.stop()


def test_a_worker_that_may_not_lead_never_does():
    events = []
    follower = Leadership(None, on_elected=lambda: events.append("elected"), on_lost=lambda: None, eligible=False, interval=0.05)
    follower.start()
    time.sleep(0.2)
    assert not follower.is_leader and events == []


def test_a_job_that_is_running_here_is_not_called_stale_but_a_dead_ones_is(tmp_path):
    engine = make_engine("sqlite:///" + str(tmp_path / "jobs.sqlite"))
    create_schema(engine)
    sessions = make_sessions(engine)
    jobs = JobService(sessions)
    release, started = threading.Event(), threading.Event()

    def work():
        started.set()
        release.wait(30)
        return {"ok": True}

    class Actor:
        username = "tester"
    live = jobs.start(Actor, "unit", "server", "s1", work)
    assert started.wait(10)
    with sessions() as db:                                   # a row nobody is running: its worker is gone
        db.add(RemoteJob(id="dead" + "0" * 28, kind="unit", target_type="server", target_id="s2", state="running", created_at=utcnow()))
        db.commit()
    assert jobs.interrupt_stale() == 1
    assert jobs.get(live["id"])["state"] == "running" and jobs.get("dead" + "0" * 28)["state"] == "interrupted"
    release.set()
    assert jobs.wait(live["id"])["state"] == "succeeded"
    with pytest.raises(ValueError):                          # one job per target at a time
        release.clear()
        started.clear()
        first = jobs.start(Actor, "unit", "server", "s3", work)
        try:
            jobs.start(Actor, "unit", "server", "s3", work)
        finally:
            release.set()
            jobs.wait(first["id"])


# ---- the connection budget

def test_one_and_two_workers_fit_the_default_pool_on_a_100_connection_server():
    one, two = budget.plan(1, 97), budget.plan(2, 97)
    assert (one.pool_size, one.max_overflow, two.pool_size, two.max_overflow) == (5, 10, 5, 10)
    assert one.total == 24 + 25 and two.total == 48 + 25 and two.headroom == 97 - 73


def test_four_workers_get_a_smaller_pool_so_that_all_of_them_fit():
    four = budget.plan(4, 97)
    assert four.total <= 97 and four.pool_size + four.max_overflow < 15 and four.pool_size + four.max_overflow >= budget.MIN_POOL_TOTAL
    assert four.workers * four.per_worker + four.other == four.total


def test_a_pool_set_by_hand_is_kept_or_refused_never_silently_shrunk():
    assert budget.plan(2, 97, pool_size=6, max_overflow=6).pool_size == 6
    with pytest.raises(budget.BudgetError, match="db_connection_budget_exceeded"):
        budget.plan(4, 97, pool_size=5, max_overflow=10)



@pytest.mark.parametrize("options", [{"pool_size": 0}, {"max_overflow": -1}, {"held": -1}, {"other": -1}])
def test_connection_budget_rejects_unbounded_or_negative_limits(options):
    with pytest.raises(budget.BudgetError, match="db_connection_budget_invalid"):
        budget.plan(2, 97, **options)


def test_too_many_workers_for_the_server_are_refused():
    with pytest.raises(budget.BudgetError, match="db_connection_budget_exceeded"):
        budget.plan(12, 97)


# ---- PostgreSQL

PG = os.environ.get("NG_DATABASE_URL", "")
needs_pg = pytest.mark.skipif(not PG.startswith("postgresql"), reason="NG_DATABASE_URL does not point at PostgreSQL")


def _terminate_held_lock_session(engine, key):
    with engine.connect() as admin:
        stopped = admin.execute(text("""
            SELECT pg_terminate_backend(pid, 5000) FROM pg_locks
            WHERE locktype = 'advisory' AND granted AND objsubid = 1
              AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
              AND (classid::bigint << 32 | objid::bigint) = hashtextextended(:key, 0)
        """), {"key": key}).scalar_one()
    assert stopped


@needs_pg
def test_postgres_held_lock_excludes_other_connections_and_dies_with_its_connection():
    engine = create_engine(PG)
    first, second = HeldLock(engine, "unit:pg"), HeldLock(engine, "unit:pg")
    assert first.acquire() and not second.acquire()
    _terminate_held_lock_session(engine, "unit:pg")
    assert not first.alive()                                  # a worker that loses its connection knows it lost the lock
    assert second.acquire()
    second.release()
    engine.dispose()


@needs_pg
def test_postgres_leader_failover_when_the_leaders_connection_dies():
    engine = create_engine(PG)
    events = []
    a = Leadership(engine, on_elected=lambda: events.append("a"), on_lost=lambda: events.append("a-lost"), interval=0.1)
    b = Leadership(engine, on_elected=lambda: events.append("b"), on_lost=lambda: events.append("b-lost"), interval=0.1)
    a.start()
    b.start()
    try:
        assert a.is_leader and not b.is_leader
        _terminate_held_lock_session(engine, "leader:3")
        deadline = time.monotonic() + 10
        while not b.is_leader and time.monotonic() < deadline:
            time.sleep(0.1)
        assert b.is_leader and not a.is_leader and events[:3] == ["a", "a-lost", "b"]
    finally:
        a.stop()
        b.stop()
        engine.dispose()


@needs_pg
def test_postgres_a_job_alive_in_one_worker_is_not_interrupted_by_another_and_is_when_that_worker_dies():
    engine = make_engine(PG)
    create_schema(engine)
    sessions = make_sessions(engine)
    one, two = JobService(sessions), JobService(sessions)
    release, started = threading.Event(), threading.Event()

    def work():
        started.set()
        release.wait(60)
        return {"ok": True}

    class Actor:
        username = "tester"
    job = one.start(Actor, "unit", "server", "pg-s1", work)
    assert started.wait(10)
    assert two.interrupt_stale() == 0 and two.get(job["id"])["state"] == "running"            # worker two starting up does not touch worker one's job
    _terminate_held_lock_session(engine, "remote-job:" + job["id"])
    time.sleep(0.3)
    assert two.interrupt_stale() == 1 and two.get(job["id"])["state"] == "interrupted"
    release.set()
    engine.dispose()


def test_the_hash_slots_are_shared_out_so_that_n_workers_keep_one_workers_memory_bound(monkeypatch):
    monkeypatch.setattr(os, "environ", dict(os.environ))          # apply_environment exports into the environment: keep that inside this test
    monkeypatch.setattr(budget, "server_capacity", lambda url: 97)
    for workers, slots in ((2, "3"), (4, "2")):
        for name in ("NG_HASH_SLOTS", "NG_DB_POOL_SIZE", "NG_DB_MAX_OVERFLOW"):
            os.environ.pop(name, None)
        budget.apply_environment("postgresql://x", workers)
        assert os.environ["NG_HASH_SLOTS"] == slots
    os.environ["NG_HASH_SLOTS"] = "5"
    budget.apply_environment("postgresql://x", 4)
    assert os.environ["NG_HASH_SLOTS"] == "5"                # an operator's choice is kept


# ---- start-up races between workers

def test_a_worker_that_loses_the_race_to_create_the_default_money_settings_just_goes_on(tmp_path):
    from ng.billing.wallet import WalletService
    from ng.models import MoneySettings
    engine = make_engine("sqlite:///" + str(tmp_path / "race.sqlite"))
    create_schema(engine)
    sessions = make_sessions(engine)
    directory = Directory(sessions, MemorySecretStore())
    raced = []

    def racing_clock():
        if not raced:                                          # called between this worker's read ("no row") and its insert: the other worker's insert lands first
            raced.append(1)
            with sessions() as other:
                other.add(MoneySettings(id="default", currency="", writes_enabled=0, charging_enabled=0, block_unpriced=1, updated_at=utcnow()))
                other.commit()
        return utcnow()
    WalletService(sessions, directory, clock=racing_clock)
    with sessions() as db:
        assert db.get(MoneySettings, "default") is not None and raced == [1]


def test_the_backup_key_is_created_once_even_when_two_workers_start_together(tmp_path):
    from ng.backup.archive import ensure_key
    path = tmp_path / "keys" / "backup.key"
    seen, barrier = [], threading.Barrier(6)

    def start():
        barrier.wait()
        seen.append(ensure_key(path))
    threads = [threading.Thread(target=start) for _ in range(6)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert len(seen) == 6 and len(set(seen)) == 1 and len(seen[0]) == 32


# ---- System Update: one queued or running job at a time, whichever process asks

def _update_try(directory, action, barrier, results):
    from ng.system_update import UpdateStore
    barrier.wait(60)
    store = UpdateStore(directory)
    try:
        if action == "claim":
            job = store.claim()
            results.put("claimed" if job else "none")
        else:
            store.enqueue("check", "rev-1", "actor")
            results.put("queued")
    except ValueError as exc:
        results.put(str(exc))


def test_system_update_accepts_and_claims_one_job_across_processes(tmp_path):
    from ng.system_update import UpdateStore
    UpdateStore(tmp_path).publish({"configured": True, "installed_revision": "rev-1", "release": {"revision": "rev-2"}})
    ctx = multiprocessing.get_context("spawn")
    for action, expected in (("enqueue", {"queued": 1, "update_busy": 5}), ("claim", {"claimed": 1, "none": 5})):
        barrier, results = ctx.Barrier(6), ctx.Queue()
        procs = [ctx.Process(target=_update_try, args=(tmp_path, action, barrier, results)) for _ in range(6)]
        [p.start() for p in procs]
        got = Counter(results.get(timeout=120) for _ in procs)
        [p.join(30) for p in procs]
        assert dict(got) == expected, (action, got)


# ---- scheduler job locks: one holder per job across processes

def _ops_try(url, barrier, results):
    from ng.db import make_engine, make_sessions
    from ng.ops.service import OpsService
    barrier.wait(60)
    service = OpsService(make_sessions(make_engine(url)), None)
    results.put(bool(service._acquire("job:unit-test")))


def test_a_scheduler_job_lock_has_one_holder_across_processes(tmp_path):
    url = "sqlite:///" + str(tmp_path / "ops.sqlite")
    engine = make_engine(url)
    create_schema(engine)
    engine.dispose()
    ctx = multiprocessing.get_context("spawn")
    barrier, results = ctx.Barrier(6), ctx.Queue()
    procs = [ctx.Process(target=_ops_try, args=(url, barrier, results)) for _ in range(6)]
    [p.start() for p in procs]
    got = Counter(results.get(timeout=120) for _ in procs)
    [p.join(30) for p in procs]
    assert dict(got) == {True: 1, False: 5}
