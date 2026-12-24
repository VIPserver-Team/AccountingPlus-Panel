"""The deploy tool's decisions, with a fake server. No SSH connection is made."""
import argparse
import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location("deploy_tool", Path(__file__).resolve().parents[1] / "deploy/ubuntu/deploy.py")
deploy = importlib.util.module_from_spec(SPEC)
sys.modules["deploy_tool"] = deploy
SPEC.loader.exec_module(deploy)

PYPROJECT = (
    '[project]\nname = "x"\nrequires-python = ">=3.12"\n'
    'dependencies = [\n  "fastapi>=0.115,<1",\n  "sqlalchemy>=2.0,<2.1",\n]\n\n'
    '[project.optional-dependencies]\ntest = ["pytest>=8,<9"]\n'
)
SSH_G = "hostname 192.0.2.10\nuser deployer\nport 22\nidentityfile ~/.ssh/vpnplus_nextgen\nstricthostkeychecking true\n"
FILES = {
    "backend/ng/__init__.py": "",
    "backend/ng/app.py": "x = 1\n",
    "backend/ng/migrate.py": 'HEAD = "11"\n',
    "backend/ng/__pycache__/app.cpython-312.pyc": "junk",
    "backend/ng/._app.py": "apple",
    "tests/test_a.py": "def test_a():\n    pass\n",
    "docs/a.md": "# a\n",
    "README.md": "r\n",
    "AGENTS.md": "a\n",
    "pyproject.toml": PYPROJECT,
    "deploy/freeradius/ng": "never uploaded\n",
    "frontend/src/App.vue": "<template/>",
    "frontend/dist/index.html": '<script src="/assets/index-a.js"></script>',
    "frontend/dist/assets/index-a.js": "js",
}


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def make_repo(tmp_path: Path, files=None) -> Path:
    repo = tmp_path / "VPN-Plus-NextGen"
    for rel, text in (files or FILES).items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.test"]
    for args in (["init", "-q", "-b", "main"], ["add", "-f", "."], identity + ["commit", "-q", "-m", "init"]):
        subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)
    return repo


def local_runner(args, cwd=None, timeout=None):
    if args[:2] == ["ssh", "-G"]:
        return subprocess.CompletedProcess(args, 0, SSH_G, "")
    if args[1:3] == ["-m", "pytest"]:
        return subprocess.CompletedProcess(args, 0, "95 passed in 1s\n", "")
    return deploy.run_local(args, cwd=cwd)


def namespace(**kw):
    base = dict(production=False, confirm_commit=None, ack_migration=None, allow_open_sessions=False, with_tests=False, backend_only=False)
    return argparse.Namespace(**{**base, **kw})


class FakeRemote:
    """Records every call. Starts matching the server described by `tree`/`dist` hashes."""

    def __init__(self, repo, mismatched=(), schema="11", open_sessions=0, health="ok", rehearsal_ok=True,
                 backup_ok=True, remote_pyproject=PYPROJECT):
        git = deploy.make_git(repo)
        self.local_tree, self.local_dist = deploy.local_manifest(repo, git)
        self.tree = {rel: info.sha256 for rel, info in self.local_tree.items() if rel not in mismatched}
        self.dist = {rel: info.sha256 for rel, info in self.local_dist.items() if rel not in mismatched}
        self.schema, self.open_sessions, self.health = schema, open_sessions, health
        self.rehearsal_ok, self.backup_ok, self.remote_pyproject = rehearsal_ok, backup_ok, remote_pyproject
        self.calls, self.pid, self.applied_data = [], "100", None
        self.customers = 5902

    def probe(self, tree, dist, since=None):
        self.calls.append("probe")
        if self.applied_data is not None:
            self.tree = {rel: info.sha256 for rel, info in self.local_tree.items()}
            self.dist.update({rel: self.local_dist[rel].sha256 for rel in self.applied_data["dist"]})
        return {
            "host": "accountingplus", "user": "deployer", "os": "Ubuntu 24.04.5 LTS", "app_writable": True,
            "web_writable": True, "free_bytes": 30 * 1024**3,
            "services": {"vpnplus-nextgen-api": "active", "postgresql": "active", "freeradius": "active",
                         "nginx": "active"},
            "backup_timer": "active", "backup_service": "inactive", "service_pid": self.pid,
            "service_since": "x", "sudo_ok": True, "health": {"http": 200, "status": self.health},
            "tree": {rel: self.tree.get(rel) for rel in tree}, "dist": {rel: self.dist.get(rel) for rel in dist},
            "remote_only": [], "pyproject": self.remote_pyproject,
            "revision": ({"commit": self.applied_data["revision"]["commit"]} if self.applied_data else None),
            "journal_problems": 0,
            "db": {"schema_version": "11" if self.applied_data and self.schema == "10" else self.schema,
                   "counts": {t: self.customers if t == "customers" else 1 for t in deploy.COUNT_TABLES},
                   "open_sessions": self.open_sessions, "latest_backup": None},
        }

    def backup(self, *, stage_dir=None):
        self.calls.append("backup")
        self.backup_stage = stage_dir
        return {"ok": self.backup_ok, "id": "b" * 32, "schema_version": self.schema,
                "counts": {"customers": self.customers, "admins": 1},
                "ng_path": (stage_dir or "/live") + "/backend/ng",
                "dialect": "postgresql", "consistent_counts": True,
                "record": {"size_bytes": 3_600_000, "customer_count": self.customers}}

    def upload(self, archive, stage_dir):
        self.calls.append("upload")
        self.stage_dir = stage_dir

    def stage(self, data):
        self.calls.append("stage")
        return {"ok": True, "staged_runtime_files": len(data["expect_runtime"]), "schema_head": data["schema_local"]}

    def rehearse(self, stage_dir, backup_id):
        self.calls.append("rehearse")
        return {"ok": self.rehearsal_ok, "staging_dropped": True, "active_database_changed": False,
                "ng_path": stage_dir + "/backend/ng"}

    def apply(self, data):
        self.calls.append("apply")
        self.applied_data = data
        return {"ok": True, "tree_files": len(data["tree"]), "dist_files": len(data["dist"]),
                "rollback_dir": data["rollback_dir"], "new_files": 0}

    def restart_api(self):
        self.calls.append("restart")
        self.pid = "200"

    def cleanup(self, data):
        self.calls.append("cleanup")
        return {"ok": True}


def fetcher(repo, health=b'{"status":"ok"}'):
    def fetch(url, timeout=15):
        if url.endswith("/healthz"):
            return 200, health
        if url.endswith("/"):
            return 200, (repo / "frontend/dist/index.html").read_bytes()
        return 200, (repo / "frontend/dist" / url.split("panel.example.invalid/")[1]).read_bytes()
    return fetch


def deployer(repo, remote, **args):
    report = deploy.Report(io.StringIO())
    return deploy.Deployer(repo, namespace(**args), remote, report, local=local_runner,
                           fetch=fetcher(repo), sleep=lambda _s: None), report


MUTATIONS = {"backup", "upload", "stage", "rehearse", "apply", "restart", "cleanup"}


# ----------------------------------------------------------------------------- paths


@pytest.mark.parametrize("rel", ["backend/ng/api/app.py", "tests/test_a.py", "docs/x.md", "README.md", "frontend/dist/index.html"])
def test_safe_rel_accepts_application_paths(rel):
    assert deploy.safe_rel(rel) == rel


@pytest.mark.parametrize("rel", [
    "/etc/freeradius/3.0/sites-available/ng", "../etc/passwd", "backend/ng/../../x", "deploy/freeradius/ng",
    "deploy/systemd/vpnplus-nextgen-api.service", "backend/ng/.env", "docs/owner.password", "backend/ng/x.pem",
    "backend/ng/database.url", ".venv/bin/python", "frontend/src/App.vue", "", "backend/ng//x.py",
])
def test_safe_rel_rejects_everything_else(rel):
    with pytest.raises(deploy.Blocked):
        deploy.safe_rel(rel)


def test_manifest_uploads_only_tracked_application_files(tmp_path):
    repo = make_repo(tmp_path)
    tree, dist = deploy.local_manifest(repo, deploy.make_git(repo))
    assert sorted(tree) == ["AGENTS.md", "README.md", "backend/ng/__init__.py", "backend/ng/app.py",
                            "backend/ng/migrate.py", "docs/a.md", "pyproject.toml", "tests/test_a.py"]
    assert sorted(dist) == ["assets/index-a.js", "index.html"]
    assert not any(rel.startswith("deploy/") for rel in tree)


def test_manifest_keeps_executable_bit(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "backend/ng/app.py").chmod(0o755)
    tree, _ = deploy.local_manifest(repo, deploy.make_git(repo))
    assert tree["backend/ng/app.py"].mode == 0o755 and tree["docs/a.md"].mode == 0o644


# ----------------------------------------------------------------------------- plan


def plan_for(repo, remote, local_pyproject=PYPROJECT):
    tree, dist = remote.local_tree, remote.local_dist
    probe = remote.probe(tree, dist)
    remote.calls.clear()
    return deploy.build_plan(tree, dist, probe, "a" * 40, local_pyproject, "11"), probe


def test_identical_server_means_nothing_to_do(tmp_path):
    plan, _ = plan_for(None, FakeRemote(make_repo(tmp_path)))
    assert plan.nothing_to_do and not plan.restart_required and not plan.problems


def test_runtime_change_restarts_the_api(tmp_path):
    plan, _ = plan_for(None, FakeRemote(make_repo(tmp_path), mismatched={"backend/ng/app.py"}))
    assert plan.restart_required and plan.runtime_changes == ["backend/ng/app.py"]


def test_reference_and_panel_changes_do_not_restart(tmp_path):
    repo = make_repo(tmp_path)
    plan, _ = plan_for(None, FakeRemote(repo, mismatched={"docs/a.md", "tests/test_a.py", "index.html",
                                                          "assets/index-a.js"}))
    assert not plan.restart_required and len(plan.tree_changes) == 2 and len(plan.dist_changes) == 2


def test_missing_remote_file_is_new(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py"})
    plan, _ = plan_for(None, remote)
    assert plan.tree_changes["backend/ng/app.py"] == "new"


def test_pending_migration_is_detected(tmp_path):
    plan, _ = plan_for(None, FakeRemote(make_repo(tmp_path), schema="10", mismatched={"backend/ng/migrate.py"}))
    assert plan.migrations_pending and (plan.schema_remote, plan.schema_local) == ("10", "11")


def test_server_schema_newer_than_code_blocks(tmp_path):
    plan, _ = plan_for(None, FakeRemote(make_repo(tmp_path), schema="12"))
    assert any("newer than the code" in p for p in plan.problems)


def test_dependency_change_blocks_but_test_extras_do_not(tmp_path):
    repo = make_repo(tmp_path)
    changed = PYPROJECT.replace('"sqlalchemy>=2.0,<2.1"', '"sqlalchemy>=2.0,<2.1",\n  "newlib>=1"')
    plan, _ = plan_for(None, FakeRemote(repo), local_pyproject=changed)
    assert any("dependencies" in p for p in plan.problems)
    extras = PYPROJECT.replace('test = ["pytest>=8,<9"]', 'test = ["pytest>=8,<9", "httpx"]')
    plan, _ = plan_for(None, FakeRemote(repo), local_pyproject=extras)
    assert not plan.problems


def test_schema_head_is_read_from_migrate_source():
    assert deploy.parse_schema_head('x = 1\nHEAD = "12"\n') == "12"
    with pytest.raises(deploy.Blocked):
        deploy.parse_schema_head("nothing")


def test_archive_holds_only_changed_files_without_mac_metadata(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py", "assets/index-a.js"})
    plan, _ = plan_for(None, remote)
    path, digest, size = deploy.build_archive(repo, plan, remote.local_tree, remote.local_dist, tmp_path)
    assert digest == hashlib.sha256(path.read_bytes()).hexdigest() and size == path.stat().st_size
    with tarfile.open(path) as archive:
        names = sorted(archive.getnames())
        assert names == ["dist/assets/index-a.js", "tree/backend/ng/app.py"]
        assert archive.extractfile("tree/backend/ng/app.py").read() == b"x = 1\n"


# ----------------------------------------------------------------------------- dry-run


def test_dry_run_only_probes_and_prints_the_exact_command(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py"})
    d, report = deployer(repo, remote)
    assert d.dry_run() == 0
    assert remote.calls == ["probe"] and not MUTATIONS & set(remote.calls)
    text = report.out.getvalue()
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()
    assert "DRY-RUN" in text and f"--confirm-commit {head[:12]}" in text and "API restart: yes" in text
    assert "FreeRADIUS, nginx, PostgreSQL, MikroTik, IBSng: not touched" in text


def test_dry_run_reports_nothing_to_deploy(tmp_path):
    repo = make_repo(tmp_path)
    d, report = deployer(repo, FakeRemote(repo))
    assert d.dry_run() == 0 and "Nothing to deploy" in report.out.getvalue()


def test_dry_run_blocks_on_dirty_tree(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "docs/a.md").write_text("changed\n")
    remote = FakeRemote(repo)
    d, report = deployer(repo, remote)
    assert d.dry_run() == 1
    assert "[FAIL] working tree has uncommitted changes" in report.out.getvalue()
    assert remote.calls == ["probe"]


def test_dry_run_blocks_when_ssh_alias_points_elsewhere(tmp_path):
    repo = make_repo(tmp_path)

    def wrong(args, cwd=None, timeout=None):
        if args[:2] == ["ssh", "-G"]:
            return subprocess.CompletedProcess(args, 0, SSH_G.replace("192.0.2.10", "192.0.2.20"), "")
        return local_runner(args, cwd=cwd)

    report = deploy.Report(io.StringIO())
    d = deploy.Deployer(repo, namespace(), FakeRemote(repo), report, local=wrong, fetch=fetcher(repo))
    assert d.dry_run() == 1 and "[FAIL] ssh alias" in report.out.getvalue()


def test_dry_run_blocks_when_services_are_not_healthy(tmp_path):
    repo = make_repo(tmp_path)
    d, report = deployer(repo, FakeRemote(repo, health="error"))
    assert d.dry_run() == 1 and "[FAIL] API health" in report.out.getvalue()


def test_dry_run_blocks_on_stale_dist(tmp_path):
    repo = make_repo(tmp_path)
    (repo / "frontend/src/App.vue").write_text("<template>new</template>")
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@e.test", "commit", "-qam", "src only"],
                   cwd=repo, check=True, capture_output=True)
    d, report = deployer(repo, FakeRemote(repo))
    assert d.dry_run() == 1 and "[FAIL] frontend/dist is at least as new" in report.out.getvalue()


# ----------------------------------------------------------------------------- production


def head_of(repo):
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, capture_output=True, text=True).stdout.strip()


def test_production_needs_the_exact_commit_confirmation(tmp_path):
    repo = make_repo(tmp_path)
    for confirm in (None, "deadbeef0000"):
        remote = FakeRemote(repo, mismatched={"backend/ng/app.py"})
        d, report = deployer(repo, remote, production=True, confirm_commit=confirm)
        assert d.production() == 1
        assert not MUTATIONS & set(remote.calls)


def test_production_needs_migration_ack_and_open_session_flag(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "OPEN_SESSIONS_POLICY", "ask")                 # what the gate does once real customers are on the system
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, schema="10", mismatched={"backend/ng/migrate.py"}, open_sessions=2)
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12])
    assert d.production() == 1 and not MUTATIONS & set(remote.calls)
    text = report.out.getvalue()
    assert "--ack-migration 10:11" in text and "--allow-open-sessions" in text


def test_production_happy_path_order_and_single_restart(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py", "docs/a.md", "index.html"})
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12])
    assert d.production() == 0, report.out.getvalue()
    mutations = [c for c in remote.calls if c in MUTATIONS]
    assert mutations == ["upload", "stage", "backup", "rehearse", "apply", "restart", "cleanup"]
    assert remote.backup_stage == remote.stage_dir
    assert remote.applied_data["revision"]["commit"] == head_of(repo)
    assert set(remote.applied_data["tree"]) == {"backend/ng/app.py", "docs/a.md"}
    assert "DEPLOYED" in report.out.getvalue()


def test_schema_changing_update_uses_compatible_live_backup_code(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, schema="10", mismatched={"backend/ng/app.py"})
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12], ack_migration="10:11")
    assert d.production() == 0, report.out.getvalue()
    assert remote.backup_stage is None


def test_frontend_only_deploy_does_not_restart(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"index.html", "assets/index-a.js"})
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12])
    assert d.production() == 0, report.out.getvalue()
    assert "restart" not in remote.calls and remote.pid == "100"


def test_nothing_to_deploy_makes_no_changes(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo)
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12])
    assert d.production() == 0 and not MUTATIONS & set(remote.calls)


def test_failed_backup_removes_staging_and_stops_before_apply(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py"}, backup_ok=False)
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12])
    assert d.production() == 1
    assert [c for c in remote.calls if c in MUTATIONS] == ["upload", "stage", "backup", "cleanup"]


def test_failed_rehearsal_stops_before_any_file_is_written(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py"}, rehearsal_ok=False)
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12])
    assert d.production() == 1
    assert "apply" not in remote.calls and "restart" not in remote.calls
    assert "live code and files are unchanged" in report.out.getvalue()


def test_unhealthy_api_after_restart_reports_recovery_and_never_rolls_back(tmp_path):
    repo = make_repo(tmp_path)

    class Sick(FakeRemote):
        def probe(self, tree, dist, since=None):
            result = super().probe(tree, dist, since)
            if "restart" in self.calls:
                result["health"] = {"http": 0, "status": "error"}
            return result

    remote = Sick(repo, mismatched={"backend/ng/app.py"})
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12])
    assert d.production() == 3
    text = report.out.getvalue()
    assert "Nothing was rolled back automatically" in text and "previous-files.tgz" in text
    assert "database schema is NOT rolled back" in text
    assert remote.calls.count("restart") == 1 and "cleanup" not in remote.calls


def test_row_loss_after_deploy_fails_loudly(tmp_path):
    repo = make_repo(tmp_path)

    class Lossy(FakeRemote):
        def probe(self, tree, dist, since=None):
            result = super().probe(tree, dist, since)
            if self.applied_data is not None:
                result["db"]["counts"]["customers"] -= 1
            return result

    remote = Lossy(repo, mismatched={"docs/a.md"})
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12])
    assert d.production() == 3 and "tables lost rows: customers" in report.out.getvalue()


def test_backend_only_preserves_an_installed_panel_with_different_assets(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py", "assets/index-a.js"})
    remote.dist["assets/index-a.js"] = "older-panel-asset"
    before = remote.dist.copy()
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12], backend_only=True)
    assert d.production() == 0
    assert not remote.applied_data["dist"]
    assert remote.dist == before
    assert "panel file hashes match the pre-deployment snapshot" in report.out.getvalue()


def test_apply_payload_is_limited_to_the_allow_list(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py"})
    d, _ = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12])
    d.production()
    for rel in remote.applied_data["tree"]:
        deploy.safe_rel(rel)
    assert remote.applied_data["allowed_prefixes"] == list(deploy.ALLOWED_PREFIXES)
    assert not any(p.startswith(("/etc", "deploy/")) for p in remote.applied_data["tree"])


def test_open_test_sessions_do_not_block_a_testing_phase_deployment_and_the_log_says_so(tmp_path):
    """The Owner's standing authorization (2026-11-16): during the testing phase an open session is not a blocker. The API restart proceeds, nobody is disconnected first,
    the count and the authorization are logged, and every other safeguard still runs (backup, rehearsal, verification)."""
    assert deploy.OPEN_SESSIONS_POLICY == "testing-phase"
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py"}, open_sessions=3)
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12])
    assert d.production() == 0, report.out.getvalue()
    text = report.out.getvalue()
    assert "[NOTE] 3 open session(s) detected" in text and "standing authorization" in text
    assert "Open sessions at the start: 3, proceeded under" in text
    mutations = [c for c in remote.calls if c in MUTATIONS]
    assert mutations == ["upload", "stage", "backup", "rehearse", "apply", "restart", "cleanup"]


def test_the_dry_run_names_the_open_sessions_and_the_policy_instead_of_failing(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py"}, open_sessions=1)
    d, report = deployer(repo, remote)
    assert d.dry_run() == 0
    assert "open sessions: 1; the API restart proceeds under the Owner's standing authorization" in report.out.getvalue()


def test_an_explicit_flag_still_works_when_the_policy_is_ask(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "OPEN_SESSIONS_POLICY", "ask")
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py"}, open_sessions=1)
    d, report = deployer(repo, remote, production=True, confirm_commit=head_of(repo)[:12], allow_open_sessions=True)
    assert d.production() == 0, report.out.getvalue()


def test_the_telegram_worker_is_restarted_with_the_api_only_when_it_is_installed_and_running():
    """The worker is a second process of the same code: a deploy that restarts only the API would leave it on the old version. The command is a no-op when the unit is absent or stopped."""
    calls = []

    def runner(args, **kw):
        calls.append(args[-1])
        return subprocess.CompletedProcess(args, 0, "", "")
    deploy.Remote(runner=runner).restart_api()
    assert calls[0] == "sudo -n systemctl restart vpnplus-nextgen-api"
    assert calls[1] == ("if systemctl is-active --quiet vpnplus-nextgen-telegram; then sudo -n systemctl restart "
                        "vpnplus-nextgen-telegram && systemctl is-active --quiet vpnplus-nextgen-telegram; fi")
    assert not any(name in " ".join(calls) for name in ("freeradius", "postgresql", "nginx"))                       # nothing else is ever restarted


# ----------------------------------------------------------------------------- fast TEST deploys of a focused fix (Owner policy 2026-12-13)


def focused_deployer(repo, remote, seen, **args):
    def runner(command, cwd=None, timeout=None):
        if command[1:3] == ["-m", "pytest"]:
            seen.append(command[3:])
        return local_runner(command, cwd=cwd, timeout=timeout)
    report = deploy.Report(io.StringIO())
    return deploy.Deployer(repo, namespace(**args), remote, report, local=runner, fetch=fetcher(repo), sleep=lambda _s: None), report


def test_a_focused_test_deploy_runs_only_the_named_tests_and_keeps_every_other_safeguard(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py"})
    seen = []
    d, report = focused_deployer(repo, remote, seen, production=True, confirm_commit=head_of(repo)[:12], focused_tests=["tests/test_a.py"])
    assert d.production() == 0, report.out.getvalue()
    assert seen == [["-q", "-rf", "tests/test_a.py"]]
    assert "focused tests (fast TEST deploy; the full suite was NOT run) passes" in report.out.getvalue()
    assert [c for c in remote.calls if c in MUTATIONS] == ["upload", "stage", "backup", "rehearse", "apply", "restart", "cleanup"]
    assert remote.applied_data["revision"]["test_gate"] == "focused: tests/test_a.py"


def test_a_normal_deploy_still_runs_the_full_suite_and_says_so_in_the_revision(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, mismatched={"backend/ng/app.py"})
    seen = []
    d, report = focused_deployer(repo, remote, seen, production=True, confirm_commit=head_of(repo)[:12])
    assert d.production() == 0, report.out.getvalue()
    assert seen == [["-q", "-rf"]] and remote.applied_data["revision"]["test_gate"] == "full"


def test_a_schema_change_with_focused_tests_says_so_and_still_needs_the_migration_acknowledged(tmp_path):
    repo = make_repo(tmp_path)
    remote = FakeRemote(repo, schema="10", mismatched={"backend/ng/migrate.py"})
    d, report = focused_deployer(repo, remote, [], production=True, confirm_commit=head_of(repo)[:12], focused_tests=["tests/test_a.py"])
    assert d.production() == 1 and "--ack-migration 10:11" in report.out.getvalue()                 # the migration is still acknowledged explicitly
    assert not [c for c in remote.calls if c in MUTATIONS]
    remote = FakeRemote(repo, schema="10", mismatched={"backend/ng/migrate.py"})
    d, report = focused_deployer(repo, remote, [], production=True, confirm_commit=head_of(repo)[:12], ack_migration="10:11", focused_tests=["tests/test_a.py"])
    d.production()
    assert "with focused tests only (Owner 2026-12-15, TEST); the migration rehearsal still runs" in report.out.getvalue()


@pytest.mark.parametrize("bad", ["-k", "--lf", "../tests/test_a.py", "backend/ng/app.py", "tests/missing.py", "tests/../README.md"])
def test_a_focused_test_must_be_an_existing_file_under_tests(tmp_path, bad):
    repo = make_repo(tmp_path)
    d, report = focused_deployer(repo, FakeRemote(repo), [], production=True, confirm_commit=head_of(repo)[:12], focused_tests=[bad])
    with pytest.raises(deploy.Blocked):
        d.production()


def test_focused_tests_are_refused_for_a_target_that_is_not_in_its_testing_phase(tmp_path, monkeypatch):
    out = io.StringIO()
    monkeypatch.setattr(deploy.Report.__init__, "__defaults__", (out,))
    config = tmp_path / "target.json"
    config.write_text(json.dumps({"alias": "a", "hostname": "h", "user": "u", "port": "22", "identity": "k", "remote_hostname": "r", "app_dir": "/a", "web_root": "/w",
                                  "public_url": "https://x", "staging_root": "/s", "rollback_root": "/r", "lock_file": "/l", "open_sessions_policy": "ask"}))
    config.chmod(0o600)
    assert deploy.main(["--target-config", str(config), "--focused-tests", "tests/test_a.py"]) == 1
    assert "only for a TEST target in its testing phase" in out.getvalue()
