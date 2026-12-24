#!/usr/bin/env python3
"""Run on the authorized AccountingPlus deploy workstation, outside the web API."""

import argparse
import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import deploy

sys.path.insert(0, str(deploy.REPO / "backend"))
from ng.system_update import REVISION, TAG  # noqa: E402


BRIDGE = deploy.REMOTE_COMMON + r'''
from ng.system_update import UpdateStore, installed_release
from pathlib import Path
store = UpdateStore(Path("/var/lib/vpnplus-nextgen/system-update"))
action = d["action"]
if action == "installed":
    result = installed_release(Path(d["app_dir"]))
elif action == "claim":
    result = store.claim()
elif action == "publish":
    store.publish(d["catalog"])
    result = {}
elif action == "record":
    store.record(d["id"], **d["fields"])
    result = {}
elif action == "interrupted":
    store.interrupted()
    result = {}
else:
    raise ValueError("unknown worker operation")
print(json.dumps(result))
'''

STAGE_LINES = {
    "Step 1:": "staging", "Step 2:": "backing_up", "Step 3:": "rehearsing",
    "Step 4:": "applying", "Step 5:": "restarting", "Step 6:": "verifying",
}


class UpdateWorker:
    def __init__(self, config, remote):
        self.config = config
        self.remote = remote

    def bridge(self, action, **fields):
        root = self.remote.target.app_dir
        return self.remote.program(BRIDGE, {"action": action, "app_dir": root, **fields}, pythonpath=root + "/backend")

    def git(self, repo, *args, check=True):
        result = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=repo,
                                capture_output=True, text=True, timeout=300,
                                env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
        if check and result.returncode:
            raise deploy.Blocked("approved release Git operation failed")
        return result

    def fetch_release(self, repo, installed, installed_tag=None):
        repository = self.config["repository"]
        tag = max(self.config["approved"], key=lambda value: tuple(map(int, value[1:].split("."))))
        pin = self.config["approved"][tag]
        if installed_tag and TAG.fullmatch(installed_tag) and pin != installed:
            sequence = lambda value: tuple(map(int, value[1:].split(".")))
            if sequence(tag) <= sequence(installed_tag):
                raise deploy.Blocked("approved release is not newer than installed version")
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "AccountingPlus-Update-Worker"}
        if self.config.get("token"):
            headers["Authorization"] = "Bearer " + self.config["token"]
        request = urllib.request.Request(f"https://api.github.com/repos/{repository}/releases/tags/{tag}", headers=headers)
        # A token is scoped to GitHub's API and must never follow a redirect.
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None
        with urllib.request.build_opener(NoRedirect).open(request, timeout=15) as response:
            release = json.loads(response.read(1_000_000))
        if (release.get("tag_name") != tag or release.get("draft") or release.get("prerelease")
                or release.get("immutable") is not True):
            raise deploy.Blocked("release must be immutable, published and stable")
        if not isinstance(installed, str) or not REVISION.fullmatch(installed):
            raise deploy.Blocked("installed revision unavailable")
        if pin == installed:
            return None
        self.git(repo, "init", "--quiet")
        self.git(repo, "fetch", "--no-tags", f"https://github.com/{repository}.git", f"refs/tags/{tag}")
        actual = self.git(repo, "rev-parse", "FETCH_HEAD^{commit}").stdout.strip()
        if actual != pin or self.git(repo, "merge-base", "--is-ancestor", installed, pin, check=False).returncode:
            raise deploy.Blocked("approved revision pin or forward ancestry check failed")
        self.git(repo, "-c", "filter.lfs.smudge=", "-c", "filter.lfs.required=false", "checkout", "-q", "-b", "main", pin)
        return {"tag": tag, "revision": pin, "notes": str(release.get("body") or "")[:20000],
                "url": f"https://github.com/{repository}/releases/tag/{tag}"}

    def publish(self, installed, release=None, reason=None):
        self.bridge("publish", catalog={"configured": True, "installed_revision": installed,
                                       "release": release, "reason": reason,
                                       "source": self.config["repository"]})

    def process(self, job=None):
        deployed = self.bridge("installed")
        installed = deployed.get("revision")
        with tempfile.TemporaryDirectory(prefix="accountingplus-update-") as tmp:
            repo = Path(tmp) / "VPN-Plus-NextGen"
            repo.mkdir()
            if job:
                self.bridge("record", id=job["id"], fields={"phase": "checking"})
            try:
                release = self.fetch_release(repo, installed, deployed.get("version"))
            except (OSError, ValueError, deploy.Blocked, subprocess.TimeoutExpired):
                self.publish(installed, reason="update_release_unverified")
                if job:
                    self.bridge("record", id=job["id"], fields={"state": "failed"})
                return
            self.publish(installed, release, "update_current" if release is None else None)
            if not job:
                return
            if job["action"] == "check":
                self.bridge("record", id=job["id"], fields={"state": "succeeded"})
                return
            if (job["action"] not in {"preview", "install"} or not release
                    or job["revision"] != release["revision"] or job["base_revision"] != installed):
                self.bridge("record", id=job["id"], fields={"state": "failed"})
                return
            self.run_gate(job, repo, installed, release)

    def run_gate(self, job, repo, installed, release):
        owner = self
        applying = False

        class WorkerReport(deploy.Report):
            def line(self, text=""):
                nonlocal applying
                phase = next((value for prefix, value in STAGE_LINES.items() if text.startswith(prefix)), None)
                if phase:
                    applying |= phase == "applying"
                    owner.bridge("record", id=job["id"], fields={"phase": phase})
                # Publish only fixed phase labels. Detailed diagnostics stay on
                # the authorized deploy workstation with its protected logs.
                super().line(text)

        production = job["action"] == "install"
        if not production:
            self.bridge("record", id=job["id"], fields={"phase": "previewing"})
        probe = self.remote.probe({}, {})
        schema = (probe.get("db") or {}).get("schema_version")
        target_schema = deploy.parse_schema_head((repo / 'backend/ng/migrate.py').read_text())
        if not schema or (production and (
            job.get("plan", {}).get("from_schema") != schema or job["plan"].get("to_schema") != target_schema
        )):
            self.bridge("record", id=job["id"], fields={"state": "failed"})
            return
        args = SimpleNamespace(production=production, backend_only=False, with_tests=False,
                               allow_open_sessions=False, confirm_commit=release["revision"][:12],
                               expected_revision=installed, release_tag=release["tag"],
                               open_sessions_policy=self.config.get("open_sessions_policy", "ask"),
                               ack_migration=f"{schema}:{target_schema}")
        def local(argv, cwd, timeout=900):
            return subprocess.run(argv, cwd=cwd, timeout=timeout, capture_output=True, text=True,
                                  env={**os.environ, "PYTHONPATH": str(repo / "backend"),
                                       "PYTHONDONTWRITEBYTECODE": "1"})
        class UpdateDeployer(deploy.Deployer):
            def show_plan(self, plan, probe, archive_info):
                public_plan = {"from_schema": plan.schema_remote, "to_schema": plan.schema_local,
                               "runtime_files": len(plan.tree_changes), "panel_files": len(plan.dist_changes)}
                owner.bridge("record", id=job["id"], fields={"plan": public_plan})
                super().show_plan(plan, probe, archive_info)

        gate = UpdateDeployer(repo, args, self.remote, WorkerReport(), local=local, target=self.remote.target)
        recovery = None
        try:
            result = gate.production() if production else gate.dry_run()
            state = "succeeded" if result == 0 else "recovery_required" if applying else "failed"
        except (OSError, ValueError, deploy.Blocked, subprocess.TimeoutExpired):
            state = "recovery_required" if applying else "failed"
        if production:
            recovery = self.bridge("installed")
            if state == "succeeded" and recovery["revision"] != release["revision"]:
                state = "recovery_required" if applying else "failed"
        self.bridge("record", id=job["id"], fields={"state": state, "recovery": recovery})


def load_config(path):
    if not stat.S_ISREG(path.stat().st_mode) or path.stat().st_mode & 0o077:
        raise ValueError("configuration requires a regular file with mode 0600")
    config = json.loads(path.read_text())
    repository, pins = config["repository"], config["approved"]
    if (not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repository) or not pins
            or not all(TAG.fullmatch(tag) and REVISION.fullmatch(revision) for tag, revision in pins.items())):
        raise ValueError("invalid approved GitHub release configuration")
    return config


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--target-config", type=Path, required=True)
    args = parser.parse_args()
    config = load_config(args.config)
    target, config["open_sessions_policy"] = deploy.configured_target(args.target_config)
    remote = deploy.Remote(target)
    report = deploy.Report()
    deploy.Deployer(deploy.REPO, None, remote, report, target=target).check_ssh_config()
    if report.failed:
        raise SystemExit("The approved AccountingPlus SSH target could not be verified.")
    worker = UpdateWorker(config, remote)
    os.umask(0o077)
    with args.config.with_suffix(".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        worker.bridge("interrupted")
        next_refresh = 0
        while True:
            job = worker.bridge("claim")
            if job or time.monotonic() >= next_refresh:
                try:
                    worker.process(job)
                except deploy.Blocked:
                    # Record interrupted work on restart, including a lost SSH
                    # connection near the file swap.
                    raise SystemExit("Deployment worker lost its verified connection; inspect local logs.") from None
                next_refresh = time.monotonic() + 240
            time.sleep(4)


if __name__ == "__main__":
    main()
