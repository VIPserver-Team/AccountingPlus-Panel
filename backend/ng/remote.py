"""Background jobs for long remote operations.

There is no global switch for contacting servers: who may run an operation is decided by the role and permission checks of the
service that runs it, and writing to a server still needs that server's own approval.
A job runs the same service method the synchronous API uses, in a thread, and records the steps it reached; the web interface
polls it. A job never stores a secret, and one still running when the API restarts is marked interrupted, not resumed.
"""
import json
import threading
import uuid

from sqlalchemy import select

from ng import progress
from ng.domain.rbac import Denied
from ng.models import RemoteJob
from ng.timeutil import utcnow
from ng.coordination import HeldLock

MAX_STEPS = 200


class JobService:
    def __init__(self, sessions, inline: bool = False):
        self.sessions = sessions
        self.inline = inline                 # tests run the work in the caller's thread
        self._threads = {}

    @property
    def engine(self):
        return self.sessions.kw.get("bind")

    def interrupt_stale(self) -> int:
        """Whatever was running in a process that died. A running job holds a lock named after it (PostgreSQL releases it when the owning worker, or its connection, dies), so
        with several API workers a job whose worker is alive is left alone and only a dead one's is marked interrupted. Safe to call from any worker, at start-up or later."""
        with self.sessions() as db:
            ids = list(db.scalars(select(RemoteJob.id).where(RemoteJob.state.in_(("queued", "running")))).all())
        count = 0
        for ident in ids:
            probe = HeldLock(self.engine, "remote-job:" + ident)
            if not probe.acquire():
                continue                                       # alive: its worker holds the lock
            try:
                with self.sessions() as db:
                    row = db.get(RemoteJob, ident)
                    if row is not None and row.state in ("queued", "running"):
                        row.state, row.error, row.finished_at = "interrupted", "api_restarted", utcnow()
                        db.commit()
                        count += 1
            finally:
                probe.release()
        return count

    def start(self, actor, kind: str, target_type: str, target_id: str, work) -> dict:
        ident = uuid.uuid4().hex
        alive = HeldLock(self.engine, "remote-job:" + ident, blocking=True, timeout=5)       # taken before the row exists, so no sweep can see the row without the lock
        if not alive.acquire():
            raise ValueError("job_busy")
        try:
            # one start per target at a time, across workers: the check and the insert below are one step
            with HeldLock(self.engine, f"remote-target:{target_type}:{target_id}", blocking=True, timeout=10):
                with self.sessions() as db:
                    busy = db.scalar(select(RemoteJob.id).where(RemoteJob.target_type == target_type, RemoteJob.target_id == target_id,
                                                                RemoteJob.state.in_(("queued", "running"))))
                    if busy:
                        raise ValueError("job_busy")
                    db.add(RemoteJob(id=ident, kind=kind, target_type=target_type, target_id=target_id, state="queued",
                                     actor_name=actor.username[:64], created_at=utcnow()))
                    db.commit()
        except BaseException:
            alive.release()
            raise
        if self.inline:
            self._run(ident, work, alive)
        else:
            thread = threading.Thread(target=self._run, args=(ident, work, alive), name=f"job-{kind}", daemon=True)
            self._threads[ident] = thread
            thread.start()
        return self.get(ident)

    def wait(self, ident: str, timeout: float = 30) -> dict:
        thread = self._threads.get(ident)
        if thread is not None:
            thread.join(timeout)
        return self.get(ident)

    def get(self, ident: str) -> dict:
        with self.sessions() as db:
            row = db.get(RemoteJob, ident)
            if row is None:
                raise ValueError("job_missing")
            return _view(row)

    def list(self, target_id: str | None = None, limit: int = 30) -> list[dict]:
        with self.sessions() as db:
            query = select(RemoteJob).order_by(RemoteJob.created_at.desc()).limit(max(1, min(limit, 100)))
            if target_id:
                query = query.where(RemoteJob.target_id == target_id)
            return [_view(row) for row in db.scalars(query).all()]

    # -- internals

    def _update(self, ident: str, **fields) -> None:
        with self.sessions() as db:
            row = db.get(RemoteJob, ident)
            for key, value in fields.items():
                setattr(row, key, value)
            db.commit()

    def _record(self, ident: str):
        def record(step: str, status: str = "running", detail: str = "") -> None:
            with self.sessions() as db:
                row = db.get(RemoteJob, ident)
                steps = json.loads(row.steps or "[]")
                steps.append({"at": utcnow().isoformat(), "step": step[:60], "status": status[:12], "detail": detail[:200]})
                row.steps = json.dumps(steps[-MAX_STEPS:])
                db.commit()
        return record

    def _run(self, ident: str, work, alive=None) -> None:
        self._update(ident, state="running", started_at=utcnow())
        token = progress.bind(self._record(ident))
        try:
            result = work()
            ok = not (isinstance(result, dict) and result.get("ok") is False)
            self._update(ident, state="succeeded" if ok else "failed", result=json.dumps(result if isinstance(result, dict) else {}, default=str)[:20000],
                         error="" if ok else str((result or {}).get("reason") or (result or {}).get("detail") or "failed")[:200], finished_at=utcnow())
        except (ValueError, Denied) as exc:
            self._update(ident, state="failed", error=str(exc)[:200], finished_at=utcnow())
        except Exception as exc:                              # noqa: BLE001 - a job must always end in a recorded state
            self._update(ident, state="failed", error=("unexpected_" + type(exc).__name__)[:200], finished_at=utcnow())
        finally:
            progress.unbind(token)
            self._threads.pop(ident, None)
            if alive is not None:
                alive.release()


def _view(row) -> dict:
    try:
        steps, result = json.loads(row.steps or "[]"), (json.loads(row.result) if row.result else {})
    except ValueError:
        steps, result = [], {}
    return {"id": row.id, "kind": row.kind, "target_type": row.target_type, "target_id": row.target_id, "state": row.state,
            "steps": steps, "result": result, "error": row.error, "actor": row.actor_name,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "started_at": row.started_at.isoformat() if row.started_at else None,
            "finished_at": row.finished_at.isoformat() if row.finished_at else None}
