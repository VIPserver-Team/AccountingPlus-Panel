"""What several API worker processes on one host must agree on, without a new table.

One API process was the design: its background work, its maintenance flag and its in-memory counters were simply "the" ones. With N worker processes behind one
socket each of those becomes N copies. This module holds the small pieces that make them one:

* ``HeldLock``      a PostgreSQL session advisory lock on its own connection (outside the pool). It dies with the process or the connection, so a crashed worker never
                    leaves it behind. Without PostgreSQL (tests, SQLite) it falls back to a lock inside the process, which is all one process needs.
* ``Leadership``    exactly one worker holds ``LEADER_KEY`` and runs the singleton background work (scheduler, provisioning drain, bulk resume, stale-job sweep). Another
                    worker takes over within ``interval`` seconds of the leader's death.
* ``SharedMaintenance``  the flag a restore sets, visible to every worker through ``flock`` on a file; the kernel drops it when the holder dies.

Lock namespaces (the first key of the two-int advisory locks the code already uses): 1 migrations, 2 accounting (shared) and NAS-wide writers (exclusive), 3 the leader,
58 scoped enforcement. Text keys go through ``hashtextextended`` into the bigint space (``radius-session:`` is taken; these use ``remote-job:``/``provision:``/...).
"""

from __future__ import annotations

import errno
import fcntl
import logging
import os
import threading
import time
from pathlib import Path

from sqlalchemy.engine import Engine

log = logging.getLogger("ng.coordination")

LOCK_CLASS = 1670405744
LEADER_KEY = 3
MAX_HELD = int(os.environ.get("NG_HELD_LOCK_MAX", "8"))   # dedicated connections one worker may hold at once for held locks (the budget counts them: see ng.api.budget)

_local_locks: dict[str, threading.Lock] = {}
_local_guard = threading.Lock()


def _is_postgres(engine: Engine | None) -> bool:
    return engine is not None and engine.dialect.name == "postgresql"


def _direct_connection(engine: Engine):
    """A DBAPI connection that is not part of the pool: a held lock must not occupy a pooled connection, shrink the pool or be recycled."""
    args, kwargs = engine.dialect.create_connect_args(engine.url)
    kwargs = {**kwargs, "autocommit": True, "application_name": f"ng-lock-{os.getpid()}"}
    return engine.dialect.dbapi.connect(*args, **kwargs)


class HeldLock:
    """``with HeldLock(engine, "provision:" + id, blocking=True): ...`` or ``held = HeldLock(...); if held.acquire(): ...; held.release()``."""

    _slots = threading.BoundedSemaphore(MAX_HELD)

    def __init__(self, engine: Engine | None, key: str, *, blocking: bool = False, timeout: float | None = None, keep: bool = False):
        """``keep``: a try that does not get the lock leaves its connection open for the next try (a follower polling for the leader lock every few seconds must not open and close a
        PostgreSQL connection each time). Such a lock does not draw on the per-worker cap of held locks: the budget has its own connection for it."""
        self.engine, self.key, self.blocking, self.timeout, self.keep = engine, key, blocking, timeout, keep
        self._connection = None
        self._probe = None
        self._local = None
        self.held = False

    # PostgreSQL: pg_try_advisory_lock polled (so a timeout works and a waiting thread never sits inside the server) on a dedicated connection
    def acquire(self) -> bool:
        if self.held:
            return True
        if not _is_postgres(self.engine):
            with _local_guard:
                lock = _local_locks.setdefault(self.key, threading.Lock())
            self.held = lock.acquire(blocking=self.blocking, timeout=-1 if self.timeout is None else self.timeout) if self.blocking else lock.acquire(blocking=False)
            self._local = lock if self.held else None
            return self.held
        if not self.keep and not (self._slots.acquire(timeout=self.timeout) if self.blocking else self._slots.acquire(blocking=False)):
            return False                                     # too many held at once in this worker: the budget has no connection to spare, so this is "not now"
        connection, self._probe = self._probe, None          # the connection a previous unsuccessful try kept, if any
        try:
            if connection is None:
                connection = _direct_connection(self.engine)
            deadline = None if self.timeout is None else time.monotonic() + self.timeout
            while True:
                row = connection.execute("SELECT pg_try_advisory_lock(hashtextextended(%s, 0))", (self.key,)).fetchone()
                if row[0]:
                    self._connection, self.held = connection, True
                    return True
                if not self.blocking or (deadline is not None and time.monotonic() >= deadline):
                    break
                time.sleep(0.05)
            if self.keep:
                self._probe, connection = connection, None
        except Exception:                                    # noqa: BLE001 - the database is unreachable: nobody holds anything through it
            log.warning("held lock %s: database unreachable", self.key.split(":")[0])
        if connection is not None:
            try:
                connection.close()
            except Exception:                                # noqa: BLE001
                pass
        if not self.keep:
            self._slots.release()
        return False

    def alive(self) -> bool:
        """The lock is still ours: its connection answers. A lost connection means PostgreSQL already released the lock."""
        if not self.held:
            return False
        if self._connection is None:
            return True
        try:
            self._connection.execute("SELECT 1")
            return True
        except Exception:                                    # noqa: BLE001
            self._drop()
            return False

    def _drop(self) -> None:
        connection, self._connection, self.held = self._connection, None, False
        if connection is not None:
            try:
                connection.close()                           # closing the session releases its advisory locks
            except Exception:                                # noqa: BLE001
                pass
            if not self.keep:
                self._slots.release()

    def release(self) -> None:
        if self._local is not None:
            lock, self._local, self.held = self._local, None, False
            lock.release()
            return
        self._drop()
        probe, self._probe = self._probe, None
        if probe is not None:
            try:
                probe.close()
            except Exception:                                # noqa: BLE001
                pass

    def __enter__(self):
        if not self.acquire():
            raise TimeoutError("lock_unavailable")
        return self

    def __exit__(self, *_exc):
        self.release()


class Leadership:
    """One elected worker. ``on_elected()`` runs in the worker that wins, ``on_lost()`` when it stops being the leader (its connection died or ``stop`` was called),
    ``on_tick()`` every ``tick_seconds`` while it leads. A worker started with ``eligible=False`` never leads."""

    def __init__(self, engine: Engine | None, *, on_elected, on_lost, on_tick=None, eligible: bool = True, interval: float = 2.0, tick_seconds: float = 30.0):
        self.engine, self.on_elected, self.on_lost, self.on_tick = engine, on_elected, on_lost, on_tick
        self.eligible, self.interval, self.tick_seconds = eligible, interval, tick_seconds
        self._lock = HeldLock(engine, f"leader:{LEADER_KEY}", keep=True) if eligible else None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._leading = False

    @property
    def is_leader(self) -> bool:
        return self._leading

    def start(self) -> None:
        """Try once now (a single worker leads before the first request, exactly as before), then keep trying in the background."""
        if not self.eligible:
            return
        self._try()
        self._thread = threading.Thread(target=self._loop, name="api-leadership", daemon=True)
        self._thread.start()

    def _try(self) -> None:
        if self._leading:
            return
        if self._lock.acquire():
            self._leading = True
            log.info("api worker %s is now the leader", os.getpid())
            try:
                self.on_elected()
            except Exception:                                # noqa: BLE001 - a failing start must not strand the lock: give it up and let another worker try
                log.exception("leader start-up failed; giving up leadership")
                self._lose()

    def _lose(self) -> None:
        was, self._leading = self._leading, False
        self._lock.release()
        if was:
            try:
                self.on_lost()
            except Exception:                                # noqa: BLE001
                log.exception("leader hand-over failed")

    def _loop(self) -> None:
        last_tick = time.monotonic()
        while not self._stop.wait(self.interval):
            if self._leading:
                if not self._lock.alive():
                    log.warning("api worker %s lost the leader lock", os.getpid())
                    self._lose()
                    continue
                if self.on_tick is not None and time.monotonic() - last_tick >= self.tick_seconds:
                    last_tick = time.monotonic()
                    try:
                        self.on_tick()
                    except Exception:                        # noqa: BLE001
                        log.exception("leader tick failed")
            else:
                self._try()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=self.interval + 1)
        if self._lock is not None:
            self._lose()


class SharedMaintenance:
    """A ``threading.Event`` that every worker on this host sees. ``set()`` takes an exclusive ``flock`` on the file and holds it until ``clear()``; ``is_set()`` is true while
    any process holds it. The kernel releases it if the holder dies, so a crashed restore never leaves the API in maintenance for good. ``clear()`` also bumps a counter in the file:
    a worker that sees the counter changed calls ``on_change`` (the API disposes its connection pool), because a restore swaps the database under the same name and a pooled
    connection would otherwise keep talking to the one that was swapped out, even if this worker was idle and never saw the flag."""

    def __init__(self, path: Path, on_change=None):
        self.path, self.on_change = Path(path), on_change
        self._owner_fd: int | None = None
        self._probe_fd: int | None = None
        self._guard = threading.Lock()
        self._seen = self._generation()

    def _generation(self) -> int:
        try:
            data = os.pread(self._probe(), 8, 0)
        except OSError:
            return 0
        return int.from_bytes(data.ljust(8, b"\0"), "big")

    def _probe(self) -> int:
        if self._probe_fd is None:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._probe_fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        return self._probe_fd

    def set(self) -> None:
        with self._guard:
            if self._owner_fd is not None:
                return
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)               # a restore holds .restore.lock first, so this never waits behind another restore
            except BaseException:
                os.close(fd)
                raise
            self._owner_fd = fd

    def clear(self) -> None:
        with self._guard:
            fd, self._owner_fd = self._owner_fd, None
            if fd is None:
                return
            try:
                generation = int.from_bytes(os.pread(fd, 8, 0).ljust(8, b"\0"), "big") + 1
                os.pwrite(fd, generation.to_bytes(8, "big"), 0)
                self._seen = generation
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def is_set(self) -> bool:
        if self._owner_fd is not None:
            return True
        with self._guard:
            fd = self._probe()
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except OSError as exc:
                if exc.errno in (errno.EWOULDBLOCK, errno.EAGAIN, errno.EACCES):
                    return True
                raise
            try:
                generation = int.from_bytes(os.pread(fd, 8, 0).ljust(8, b"\0"), "big")
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
            if generation != self._seen:
                self._seen = generation
                if self.on_change is not None:
                    try:
                        self.on_change()
                    except Exception:                        # noqa: BLE001
                        log.exception("maintenance change hook failed")
            return False
