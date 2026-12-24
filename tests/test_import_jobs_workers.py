"""IBSng import jobs with several API worker processes (NG_API_WORKERS=2 on TEST, Manual Acceptance Bug #001, 2026-12-12).

The upload, the page's progress polls and the next upload are served by whichever worker the socket hands them to. The job registry kept
"which job is running" in each process's memory, so the worker that had not started the job took it for dead: it marked it
`import_interrupted` ("the server restarted while reading the archive") and dropped its staging and rehearsal databases WITH (FORCE)
under the running job. Here two registries share one jobs directory, exactly like two workers do, and a real process holding the lock is
killed to show that a dead worker's job is still reported as interrupted.
"""

import fcntl
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from ng.imports.uploads import UploadJobs

STAGING = "vpnplus_ibsng_src_0123abcd"


def hold_lock(directory, job_id: str) -> int:
    """What another API worker running `job_id` holds. Close the returned descriptor to let it go."""
    Path(directory).mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(Path(directory) / "running.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    os.pwrite(fd, job_id.encode(), 0)
    os.ftruncate(fd, len(job_id))
    return fd


class FakePg:
    import re
    IBSNG_SOURCE = re.compile(r"vpnplus_ibsng_src_[0-9a-f]{8}")

    def __init__(self, log):
        self.log = log

    def drop_disposable(self, url, name, pattern):
        self.log.append(("drop", name))


class SlowImporter:
    """Restores into its staging database and waits until the test lets it finish, like a real restore of a large archive."""

    database_url = "postgresql://lab"

    def __init__(self, jobs_ref):
        self.log, self.release, self.started = [], threading.Event(), threading.Event()
        self.pg, self.jobs_ref = FakePg(self.log), jobs_ref

    def _owner(self, actor):
        return actor

    def purge_stale(self, names):
        self.log.append(("purge", tuple(sorted(names))))
        return []

    def receive_dump(self, actor, path, filename, progress):
        progress("restoring")
        jobs = self.jobs_ref[0]
        self.job_id = next(f.stem for f in jobs.directory.glob("*.json") if json.loads(f.read_text()).get("path") == str(path))
        jobs._write({**jobs._read(self.job_id), "staging": STAGING})
        self.started.set()
        assert self.release.wait(10)
        self.log.append(("finished", self.job_id))
        return {"id": "batch-1"}


def two_workers(tmp_path):
    ref = []
    service = SlowImporter(ref)
    a, b = UploadJobs(tmp_path / "jobs", service), UploadJobs(tmp_path / "jobs", service)   # the same directory, nothing else shared
    ref.append(a)
    return a, b, service


def test_a_job_running_in_one_worker_is_not_interrupted_or_purged_by_another(tmp_path):
    a, b, service = two_workers(tmp_path)
    upload = tmp_path / "upload.dump"
    upload.write_bytes(b"PGDMP" + b"x" * 64)
    started = a.start("owner", upload, "IBSng.dump", 69)                                     # worker A runs it
    assert service.started.wait(10) and service.job_id == started["id"]
    seen = b.get("owner", started["id"])                                                    # the page's poll lands on worker B
    assert seen["stage"] == "restoring" and seen["error"] is None
    assert ("drop", STAGING) not in service.log                                             # before the fix: B dropped it WITH (FORCE) under A
    assert b.busy() and a.busy()
    second = tmp_path / "second.dump"
    second.write_bytes(b"PGDMP" + b"y" * 64)
    try:
        b.start("owner", second, "again.dump", 69)                                         # the next upload lands on worker B
        raise AssertionError("a second import started while one was running")
    except ValueError as exc:
        assert str(exc) == "import_busy" and not second.exists()
    try:
        b.start_task("owner", "dry_run", "rehearsal", lambda progress: None)
        raise AssertionError("a rehearsal started while an upload was running")
    except ValueError as exc:
        assert str(exc) == "import_busy"
    assert [entry[0] for entry in service.log].count("purge") == 1                          # only A's own start swept; B never swept A's databases
    assert [row["id"] for row in b.recent("owner")] == [started["id"]] and b.recent("owner")[0]["stage"] == "restoring"
    service.release.set()
    for _ in range(200):
        if b.get("owner", started["id"])["stage"] == "done":
            break
        time.sleep(0.02)
    done = b.get("owner", started["id"])
    assert done["stage"] == "done" and done["error"] is None and done["batch_id"] == "batch-1"
    assert not b.busy() and ("drop", STAGING) not in service.log
    ran = b.start_task("owner", "dry_run", "rehearsal", lambda progress: {"ok": True})       # free again, in any worker
    for _ in range(200):
        if a.get("owner", ran["id"])["stage"] == "done":
            break
        time.sleep(0.02)
    assert a.get("owner", ran["id"])["result"] == {"ok": True}


def test_a_job_whose_worker_died_is_reported_as_interrupted_and_its_staging_dropped(tmp_path):
    a, b, service = two_workers(tmp_path)
    job_id = "e" * 32
    directory = tmp_path / "jobs"
    directory.mkdir(mode=0o700)
    holder = subprocess.Popen([sys.executable, "-c", (
        "import fcntl, os, sys, time\n"
        "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)\n"
        "fcntl.flock(fd, fcntl.LOCK_EX)\n"
        "os.pwrite(fd, sys.argv[2].encode(), 0); os.ftruncate(fd, len(sys.argv[2]))\n"
        "print('held', flush=True)\n"
        "time.sleep(60)\n"), str(directory / "running.lock"), job_id], stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held"                                  # another worker process runs job e…
        a._write({"id": job_id, "filename": "x.dump", "size_bytes": 1, "stage": "reading", "batch_id": None, "error": None,
                  "started_at": "2026-12-12T09:24:30+00:00", "finished_at": None, "path": None, "staging": STAGING})
        assert b.get("owner", job_id)["stage"] == "reading" and b.busy()                    # alive in that process: left alone
        assert ("drop", STAGING) not in service.log
        holder.kill()                                                                         # that worker dies (OOM, restart, crash)
        holder.wait(10)
        gone = b.get("owner", job_id)
        assert gone["stage"] == "failed" and gone["error"] == "import_interrupted"
        assert ("drop", STAGING) in service.log and not b.busy()
    finally:
        if holder.poll() is None:
            holder.kill()
        holder.stdout.close()


def test_a_stale_record_is_interrupted_even_while_another_job_holds_the_lock(tmp_path):
    a, b, service = two_workers(tmp_path)
    other = hold_lock(tmp_path / "jobs", "f" * 32)                                            # a different job is running somewhere
    try:
        a._write({"id": "a" * 32, "filename": "old.dump", "size_bytes": 1, "stage": "restoring", "batch_id": None, "error": None,
                  "started_at": "2026-12-12T09:00:00+00:00", "finished_at": None, "path": None, "staging": "vpnplus_ibsng_src_deadbeef"})
        stale = b.get("owner", "a" * 32)                                                      # only one job runs at a time, so a… is dead
        assert stale["stage"] == "failed" and stale["error"] == "import_interrupted" and ("drop", "vpnplus_ibsng_src_deadbeef") in service.log
        assert b.busy()                                                                       # and the running one still holds the lock
    finally:
        os.close(other)
    assert not b.busy()
