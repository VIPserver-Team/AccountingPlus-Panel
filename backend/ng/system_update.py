"""Durable communication between the Owner's panel and the authorized deployment worker."""

import json
import re
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import uuid4


REVISION = re.compile(r"[0-9a-f]{40}")
TAG = re.compile(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)")
CATALOG_TTL = 600
PREVIEW_TTL = 3600
PHASES = (
    "checking", "previewing", "backing_up", "staging", "rehearsing",
    "applying", "restarting", "verifying",
)


def installed_release(root: Path) -> dict:
    for filename in ("DEPLOYED_REVISION", "release.json"):
        try:
            item = json.loads((root / filename).read_text())
        except (OSError, ValueError):
            continue
        if not isinstance(item, dict):
            continue
        revision = item.get("commit") or item.get("application_commit")
        if isinstance(revision, str) and REVISION.fullmatch(revision):
            return {
                "revision": revision, "version": item.get("version"),
                "deployed_at": item.get("deployed_at"), "backup_id": item.get("backup_id"),
                "rollback_dir": item.get("rollback_dir"), "previous_revision": item.get("previous_commit"),
            }
    return {"revision": None, "version": None}


class UpdateStore:
    def __init__(self, directory: Path):
        self.directory = directory
        self.path = directory / "queue.sqlite"

    @contextmanager
    def _db(self, write=False):
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS catalog (id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS jobs (seq INTEGER PRIMARY KEY, id TEXT UNIQUE, payload TEXT NOT NULL)")
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def _catalog(db):
        row = db.execute("SELECT payload FROM catalog WHERE id=1").fetchone()
        return json.loads(row[0]) if row else {}

    @staticmethod
    def _jobs(db):
        return [json.loads(row[0]) for row in db.execute("SELECT payload FROM jobs ORDER BY seq DESC LIMIT 60")]

    def status(self, revision):
        if not self.path.exists():
            return {"configured": False, "available": False, "can_install": False, "jobs": [], "release": None}
        with self._db() as db:
            catalog, jobs = self._catalog(db), self._jobs(db)
        return self._status(revision, catalog, jobs)

    @staticmethod
    def _status(revision, catalog, jobs):
        fresh = time.time() - catalog.get("checked_at", 0) < CATALOG_TTL
        release = catalog.get("release")
        available = bool(fresh and release and revision and revision == catalog.get("installed_revision"))
        busy = any(job["state"] in {"queued", "running"} for job in jobs)
        preview = next((job for job in jobs if job["action"] == "preview"), None)
        recovery_required = any(job["state"] == "recovery_required" for job in jobs)
        can_install = bool(available and not busy and not recovery_required and preview and preview["state"] == "succeeded"
                           and preview.get("plan")
                           and preview["revision"] == release["revision"] and preview["base_revision"] == revision
                           and time.time() - preview["finished_at"] < PREVIEW_TTL)
        return {"configured": fresh and bool(catalog.get("configured")), "available": available,
                "can_install": can_install, "busy": busy, "release": release if available else None,
                "source": catalog.get("source"), "checked_at": catalog.get("checked_at"),
                "reason": catalog.get("reason"), "jobs": jobs}

    def publish(self, catalog):
        catalog = {**catalog, "checked_at": time.time()}
        with self._db(write=True) as db:
            db.execute("INSERT OR REPLACE INTO catalog VALUES (1, ?)", (json.dumps(catalog),))

    def enqueue(self, action, revision, actor_id):
        if action not in {"check", "preview", "install"}:
            raise ValueError("update_action_invalid")
        if not self.path.exists():
            raise ValueError("update_source_unconfigured")
        with self._db(write=True) as db:
            catalog, jobs = self._catalog(db), self._jobs(db)
            status = self._status(revision, catalog, jobs)
            if status["busy"]:
                raise ValueError("update_busy")
            if any(job["state"] == "recovery_required" for job in jobs) and action == "install":
                raise ValueError("update_recovery_required")
            if not status["configured"]:
                raise ValueError("update_source_unconfigured")
            if action != "check" and not status["available"]:
                raise ValueError("update_release_unavailable")
            if action == "install" and not status["can_install"]:
                raise ValueError("update_preview_required")
            job = {"id": uuid4().hex, "action": action, "state": "queued", "created_at": time.time(),
                   "base_revision": revision, "revision": (status["release"] or {}).get("revision"),
                   "actor_id": actor_id, "logs": []}
            if action == "install":
                job["plan"] = next(job["plan"] for job in jobs if job["action"] == "preview")
            db.execute("INSERT INTO jobs (id,payload) VALUES (?,?)", (job["id"], json.dumps(job)))
            return job

    def claim(self):
        with self._db(write=True) as db:
            jobs = self._jobs(db)
            # The worker is serialized. A running job left by a dead worker
            # requires inspection before another install can be accepted.
            for job in jobs:
                if job["state"] == "running":
                    return None
            job = next((job for job in jobs if job["state"] == "queued"), None)
            if job:
                job["state"] = "running"
                db.execute("UPDATE jobs SET payload=? WHERE id=?", (json.dumps(job), job["id"]))
            return job

    def interrupted(self):
        with self._db(write=True) as db:
            for job in self._jobs(db):
                if job["state"] == "running":
                    state = "recovery_required" if job["action"] == "install" else "failed"
                    job.update(state=state, finished_at=time.time())
                    db.execute("UPDATE jobs SET payload=? WHERE id=?", (json.dumps(job), job["id"]))

    def record(self, ident, *, phase=None, state=None, recovery=None, plan=None):
        with self._db(write=True) as db:
            row = db.execute("SELECT payload FROM jobs WHERE id=?", (ident,)).fetchone()
            if not row:
                raise ValueError("update_job_missing")
            job = json.loads(row[0])
            if job["state"] != "running":
                raise ValueError("update_job_inactive")
            if plan is not None:
                job["plan"] = plan
            if phase in PHASES:
                job["logs"].append({"phase": phase, "at": time.time()})
            if state in {"succeeded", "failed", "recovery_required"}:
                job.update(state=state, finished_at=time.time(), recovery=recovery)
            db.execute("UPDATE jobs SET payload=? WHERE id=?", (json.dumps(job), ident))
