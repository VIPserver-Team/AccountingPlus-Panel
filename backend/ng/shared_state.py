"""Counters and short-lived facts that every API worker on this host must see, kept in one small SQLite file (WAL) next to the other runtime state.

What lived in a worker's memory and now lives here: the sliding windows of the portal limiter, the administrator sign-in failure counts, "type your password again" (its window
and its failure count) and the router's active-session evidence the lease veto reads. None of it is business data: it is not part of a backup and a restore leaves it alone, and
losing the file only resets the windows (the in-memory version forgot them on every restart). It never leaves the host; several hosts behind one balancer would need a table instead.
"""

from __future__ import annotations

import fcntl
import os
import sqlite3
import stat
import threading
import time
from pathlib import Path

PRUNE_EVERY = 500
KEEP_SECONDS = 86400


class SharedState:
    def __init__(self, path: Path, clock=time.time):
        self.path, self.clock = Path(path), clock
        self._local = threading.local()
        self._ops = 0
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Concurrent first opens can both try to convert a new database to WAL. SQLite may reject one without waiting.
        lock_path = self.path.with_name(f"{self.path.name}.init.lock")
        fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self._protect_files()
            with self._db() as db:
                if db.execute("PRAGMA journal_mode").fetchone()[0] != "wal":
                    db.execute("PRAGMA journal_mode=WAL")
                db.execute("CREATE TABLE IF NOT EXISTS hits (key TEXT NOT NULL, at REAL NOT NULL)")
                db.execute("CREATE INDEX IF NOT EXISTS hits_key_at ON hits (key, at)")
                db.execute("CREATE INDEX IF NOT EXISTS hits_at ON hits (at)")
                db.execute("CREATE TABLE IF NOT EXISTS facts (key TEXT PRIMARY KEY, at REAL NOT NULL, value TEXT NOT NULL)")
        finally:
            os.close(fd)

    def _protect_files(self) -> None:
        # SQLite inherits its journal and shared-memory modes from the main file. Repair existing sidecars too.
        for suffix in ("", "-wal", "-shm"):
            path = self.path.with_name(self.path.name + suffix)
            flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
            if not suffix:
                flags |= os.O_CREAT
            try:
                fd = os.open(path, flags, 0o600)
            except FileNotFoundError:
                if suffix:
                    continue
                raise
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise ValueError("shared_state_not_regular_file")
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)

    def _db(self) -> sqlite3.Connection:
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(self.path, timeout=5, isolation_level=None)      # autocommit: every write below opens its own BEGIN IMMEDIATE
            db.execute("PRAGMA synchronous=NORMAL")                            # a lost window after a power cut is the same as a restart: acceptable here, not for business data
            self._local.db = db
        return db

    def _prune(self, db) -> None:
        self._ops += 1
        if self._ops % PRUNE_EVERY == 0:
            cutoff = self.clock() - KEEP_SECONDS
            db.execute("DELETE FROM hits WHERE at < ?", (cutoff,))
            db.execute("DELETE FROM facts WHERE at < ?", (cutoff,))

    # ---- sliding windows
    def hit(self, key: str, limit: int, window: float) -> bool:
        """Record one use of ``key`` unless it already has ``limit`` in the last ``window`` seconds. True: allowed (and recorded). False: refused (nothing recorded)."""
        now, db = self.clock(), self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("DELETE FROM hits WHERE key = ? AND at < ?", (key, now - window))
            used = db.execute("SELECT COUNT(*) FROM hits WHERE key = ?", (key,)).fetchone()[0]
            allowed = used < limit
            if allowed:
                db.execute("INSERT INTO hits (key, at) VALUES (?, ?)", (key, now))
            self._prune(db)
            db.execute("COMMIT")
            return allowed
        except BaseException:
            db.execute("ROLLBACK")
            raise

    def count(self, key: str, window: float) -> int:
        return self._db().execute("SELECT COUNT(*) FROM hits WHERE key = ? AND at >= ?", (key, self.clock() - window)).fetchone()[0]

    def add(self, key: str) -> None:
        """Record a use unconditionally (a wrong answer is counted whether or not the window is already full)."""
        db = self._db()
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("INSERT INTO hits (key, at) VALUES (?, ?)", (key, self.clock()))
            self._prune(db)
            db.execute("COMMIT")
        except BaseException:
            db.execute("ROLLBACK")
            raise

    def clear(self, key: str) -> None:
        self._db().execute("DELETE FROM hits WHERE key = ?", (key,))

    # ---- facts
    def put(self, key: str, value: str) -> None:
        self._db().execute("INSERT INTO facts (key, at, value) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET at = excluded.at, value = excluded.value", (key, self.clock(), value))

    def get(self, key: str) -> tuple[float, str] | None:
        row = self._db().execute("SELECT at, value FROM facts WHERE key = ?", (key,)).fetchone()
        return (row[0], row[1]) if row else None

    def drop(self, key: str) -> None:
        self._db().execute("DELETE FROM facts WHERE key = ?", (key,))
