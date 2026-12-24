"""An IBSng `.dump` upload, a rehearsal and an apply as background jobs with a status the page can show.

Reading a large archive (inspect, restore only the needed tables into an isolated database, read them) takes minutes: far longer than a
browser or proxy waits for one request. The upload itself is streamed to disk by the route; this module then runs the rest in ONE worker
thread and records its progress in a small JSON file next to the upload (mode 0600), so the page can poll it and a restart of the API never
leaves a job that looks alive. Only one archive is processed at a time, because each restore is heavy.

With several API worker processes (NG_API_WORKERS) the poll, the next upload and the job itself are often served by different workers, so
"is a job running, and which" cannot live in one process's memory: a worker that did not start the job took it for dead, marked it
`import_interrupted` and dropped its databases WITH (FORCE) under it. The answer is a `flock` on `running.lock` in the jobs directory, held
by the worker that runs the job for the job's whole life, with that job's id written in it. Every worker sees the same lock, and the
kernel drops it the moment the holder dies, so a job is called interrupted only when it really is.
"""

import fcntl
import json
import logging
import os
import shutil
import threading
import uuid
from pathlib import Path

from ng.timeutil import utcnow

log = logging.getLogger("ng.imports")

STAGES = ("received", "inspecting", "restoring", "reading", "done", "failed")
TERMINAL = {"done", "failed"}
RESERVE_BYTES = 1024 ** 3                      # always leave this much free on the disk
EXPANSION = 4                                  # the restored tables take up to about this many times the archive's size


def free_bytes(path) -> int:
    return shutil.disk_usage(path).free


class UploadJobs:
    def __init__(self, directory: Path, service, *, run_inline: bool = False):
        self.directory = Path(directory)
        self.service = service
        self.run_inline = run_inline              # tests only: no thread
        self._lock = threading.Lock()            # orders this process's own threads; the workers agree through running.lock

    # -- records ---------------------------------------------------------------------------------------------------------------

    def _path(self, job_id: str) -> Path:
        if len(job_id) != 32 or any(c not in "0123456789abcdef" for c in job_id):
            raise ValueError("import_job_missing")
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        return self.directory / (job_id + ".json")

    def _write(self, record: dict) -> dict:
        record["updated_at"] = utcnow().isoformat()
        path = self._path(record["id"])
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(record))
        os.chmod(temp, 0o600)
        os.replace(temp, path)
        return record

    def _read(self, job_id: str) -> dict:
        path = self._path(job_id)
        if not path.is_file():
            raise ValueError("import_job_missing")
        return json.loads(path.read_text())

    # -- the one-job-at-a-time lock, shared by every API worker --------------------------------------------------------------------

    def _try_lock(self) -> int | None:
        """The open, exclusively flocked running.lock, or None when some worker (this one included) holds it."""
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(self.directory / "running.lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            return None
        return fd

    def _claim(self, job_id: str) -> int:
        """Take the lock for a new job and name the job in it, before its record exists (a reader that sees the record also sees the name)."""
        fd = self._try_lock()
        if fd is None:
            raise ValueError("import_busy")
        try:
            os.pwrite(fd, job_id.encode(), 0)
            os.ftruncate(fd, len(job_id))
            self._purge()                              # no job runs in any worker: a leftover disposable database is stale
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _holder(self) -> str | None:
        """The id of the job some worker is running now, or None when none is."""
        fd = self._try_lock()
        if fd is not None:
            os.close(fd)
            return None
        try:
            return (self.directory / "running.lock").read_text().strip()
        except OSError:
            return ""

    # -- the API ---------------------------------------------------------------------------------------------------------------

    def _purge(self) -> None:
        """No job is running here, so a leftover disposable database from a crashed one is stale."""
        purge = getattr(self.service, "purge_stale", None)
        if purge:
            names = []
            for path in self.directory.glob("*.json") if self.directory.is_dir() else []:
                try:
                    names.append(json.loads(path.read_text()).get("staging"))
                except (OSError, ValueError):
                    continue
            purge([name for name in names if name])

    def busy(self) -> bool:
        return self._holder() is not None

    def room_for(self, size: int) -> None:
        """Refuse before anything is stored when the disk could not hold the archive and its restored tables."""
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if free_bytes(self.directory) < size * (1 + EXPANSION) + RESERVE_BYTES:
            raise ValueError("disk_space_insufficient")

    def start(self, actor, path, filename: str, size: int) -> dict:
        with self._lock:
            job_id = uuid.uuid4().hex
            try:
                held = self._claim(job_id)
            except ValueError:
                Path(path).unlink(missing_ok=True)
                raise
            try:
                record = self._write({"id": job_id, "filename": os.path.basename(filename or "")[:120], "size_bytes": int(size), "stage": "received",
                                      "batch_id": None, "error": None, "started_at": utcnow().isoformat(), "finished_at": None,
                                      "path": str(path), "staging": None})
            except BaseException:
                os.close(held)
                raise
        self._launch(self._run, held, record["id"], "ibsng-import-", actor, record["id"], path, filename)
        return self.public(self._read(record["id"]))

    def get(self, actor, job_id: str) -> dict:
        self.service._owner(actor)
        record = self._read(job_id)
        if record["stage"] not in TERMINAL:
            self._interrupt_if_dead(job_id)
            record = self._read(job_id)
        return self.public(record)

    def _interrupt_if_dead(self, job_id: str) -> None:
        """A job that is not terminal but that no worker runs died with its worker (a restart, a crash). The job a worker holds is never touched."""
        fd = self._try_lock()
        if fd is None:
            if self._holder() == job_id:
                return                                # running in this or another worker
            # another job holds the lock, so this one is not running (one at a time); its own staging database is its own to drop
        try:
            record = self._read(job_id)               # read again: the holder may have finished it a moment ago
            if record["stage"] not in TERMINAL:
                self._interrupted(record)
        finally:
            if fd is not None:
                os.close(fd)

    def recent(self, actor, limit: int = 8) -> list[dict]:
        self.service._owner(actor)
        if not self.directory.is_dir():
            return []
        rows = []
        for path in sorted(self.directory.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:limit]:
            try:
                rows.append(self.get(actor, path.stem))
            except ValueError:
                continue
        return rows

    def start_task(self, actor, kind: str, label: str, work, batch_id: str | None = None) -> dict:
        """A rehearsal or an apply: `work(progress)` runs in the worker thread. Only one job at a time, whatever its kind."""
        with self._lock:
            job_id = uuid.uuid4().hex
            held = self._claim(job_id)
            try:
                record = self._write({"id": job_id, "kind": kind, "filename": label, "size_bytes": 0, "stage": "running", "batch_id": batch_id,
                                      "error": None, "started_at": utcnow().isoformat(), "finished_at": None, "path": None, "staging": None, "result": None,
                                      "done": None, "total": None})
            except BaseException:
                os.close(held)
                raise
        self._launch(self._run_task, held, record["id"], f"ibsng-{kind}-", actor, record["id"], work)
        return self.public(self._read(record["id"]))

    def _launch(self, target, held: int, job_id: str, name: str, *args) -> None:
        """Run the job here (tests) or in a worker thread; the lock is released only after the job wrote its last state."""
        def run():
            try:
                target(*args)
            finally:
                os.close(held)
        if self.run_inline:
            run()
            return
        try:
            threading.Thread(target=run, name=name + job_id[:8], daemon=True).start()
        except BaseException:
            os.close(held)
            raise

    def _run_task(self, actor, job_id: str, work) -> None:
        def progress(stage, **extra):
            self._step(job_id, "running", progress_stage=stage, **extra)
        try:
            result = work(progress)
            self._step(job_id, "done", result=result, finished_at=utcnow().isoformat())
        except Exception as exc:
            code = str(exc) if isinstance(exc, ValueError) else "import_failed"
            if not isinstance(exc, ValueError):
                log.exception("import job %s failed", job_id)
            self._step(job_id, "failed", error=code, error_type=type(exc).__name__, finished_at=utcnow().isoformat())

    @staticmethod
    def public(record: dict) -> dict:
        return {key: record.get(key) for key in ("id", "kind", "filename", "size_bytes", "stage", "progress_stage", "done", "total", "batch_id", "error", "error_type", "result",
                                                 "started_at", "updated_at", "finished_at")}

    # -- the worker ------------------------------------------------------------------------------------------------------------

    def _step(self, job_id: str, stage: str, **extra) -> None:
        record = self._read(job_id)
        record.update({"stage": stage, **extra})
        self._write(record)

    def _run(self, actor, job_id: str, path, filename: str) -> None:
        def progress(stage, **extra):
            self._step(job_id, stage, **extra)
        try:
            result = self.service.receive_dump(actor, str(path), filename, progress=progress)
            self._step(job_id, "done", batch_id=result["id"], finished_at=utcnow().isoformat())
        except Exception as exc:                      # a failed job reports a code the page can translate; the file is already removed by the service
            code = str(exc) if isinstance(exc, ValueError) else "import_failed"
            if not isinstance(exc, ValueError):
                log.exception("import upload job %s failed", job_id)           # the traceback stays in the server log; the page only gets the code
            self._step(job_id, "failed", error=code, error_type=type(exc).__name__, finished_at=utcnow().isoformat())
        finally:
            Path(path).unlink(missing_ok=True)

    def _interrupted(self, record: dict) -> None:
        if record.get("path"):
            Path(record["path"]).unlink(missing_ok=True)
        staging = record.get("staging")
        if staging:
            try:
                self.service.pg.drop_disposable(self.service.database_url, staging, self.service.pg.IBSNG_SOURCE)
            except Exception:
                pass
        record.update({"stage": "failed", "error": "import_interrupted", "finished_at": utcnow().isoformat()})
        self._write(record)
