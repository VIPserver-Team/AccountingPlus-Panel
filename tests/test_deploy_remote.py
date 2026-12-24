"""The programs the deploy tool runs on the server, executed here against temporary directories.

A LocalRemote swaps ssh for a local Python process, so the probe, backup, stage, rehearsal, and apply code is
exercised for real. The server's PostgreSQL, systemd, and nginx are not available here, so a SQLite database
stands in and health, service state, and the process id are simulated.
"""
import fcntl
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from tests.test_deploy_plan import deploy, fetcher, namespace

REPO = Path(__file__).resolve().parents[1]


class LocalRemote(deploy.Remote):
    def __init__(self, target, paths, schema):
        super().__init__(target)
        self.paths, self.schema, self.restarts = paths, schema, 0

    def invoke(self, payload, pythonpath, timeout):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=pythonpath or "")
        return subprocess.run([sys.executable, "-c", deploy.REMOTE_LOADER], input=payload, capture_output=True,
                              text=True, env=env, timeout=timeout)

    def upload(self, archive, stage_dir):
        os.makedirs(stage_dir, mode=0o700)
        shutil.copyfile(archive, Path(stage_dir) / "upload.tgz")

    def probe(self, tree, dist, since=None):
        result = super().probe(tree, dist, since)
        result.update(
            host="accountingplus", user="deployer", os="Ubuntu 24.04.5 LTS", backup_timer="active",
            backup_service="inactive", sudo_ok=True, health={"http": 200, "status": "ok"},
            service_pid=str(100 + self.restarts),
            services={self.target.service: "active"},
            db={"schema_version": self.schema, "open_sessions": 0, "latest_backup": None,
                "counts": {t: 0 for t in deploy.COUNT_TABLES}},
        )
        return result

    def backup(self, paths=None, *, stage_dir=None):
        return super().backup(self.paths, stage_dir=stage_dir)

    def rehearse(self, stage_dir, backup_id, paths=None):
        return super().rehearse(stage_dir, backup_id, self.paths)

    def restart_api(self):
        self.restarts += 1


@pytest.fixture()
def server(tmp_path):
    app, web = tmp_path / "app", tmp_path / "web"
    shutil.copytree(REPO / "backend/ng", app / "backend/ng",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "._*"))
    shutil.copy(REPO / "pyproject.toml", app / "pyproject.toml")
    stamp = app / "backend/ng/timeutil.py"
    old_text = stamp.read_text() + "# previous deployed version\n"
    stamp.write_text(old_text)
    (web / "assets").mkdir(parents=True)
    (web / "index.html").write_text("old index")
    (web / "assets/old.js").write_text("old asset")
    config = tmp_path / "etc"
    config.mkdir()
    (config / "database.url").write_text("sqlite:///" + str(tmp_path / "live.sqlite"))
    paths = {"config_dir": str(config), "secret_dir": str(tmp_path / "secrets"),
             "backup_dir": str(tmp_path / "backups")}
    # A migrated database with the owner account, as on the server.
    code = (
        "import sys; sys.path.insert(0, %r)\n"
        "from pathlib import Path\n"
        "from ng.db import make_engine, make_sessions, create_schema\n"
        "from ng.domain.directory import Directory\n"
        "from ng.security.secrets import FileSecretStore\n"
        "e = make_engine(%r); create_schema(e); s = make_sessions(e)\n"
        "Directory(s, FileSecretStore(Path(%r))).create_admin('owner', 'test-only-password', 'owner')\n"
    ) % (str(REPO / "backend"), "sqlite:///" + str(tmp_path / "live.sqlite"), paths["secret_dir"])
    subprocess.run([sys.executable, "-c", code], check=True, capture_output=True)
    target = deploy.Target(app_dir=str(app), web_root=str(web), staging_root=str(tmp_path / "staging"),
                           rollback_root=str(tmp_path / "rollback"), lock_file=str(tmp_path / "deploy.lock"),
                           service="api-test", other_services=())
    schema = deploy.parse_schema_head((REPO / "backend/ng/migrate.py").read_text())
    return tmp_path, target, LocalRemote(target, paths, schema), old_text


def prepare(server):
    tmp_path, target, remote, _old = server
    git = deploy.make_git(REPO)
    tree, dist = deploy.local_manifest(REPO, git)
    probe = remote.probe(tree, dist)
    plan = deploy.build_plan(tree, dist, probe, "c" * 40, (REPO / "pyproject.toml").read_text(), remote.schema)
    archive = deploy.build_archive(REPO, plan, tree, dist, tmp_path)
    stage_dir = target.staging_root + "/run1"
    remote.upload(archive[0], stage_dir)
    local = {"head": "c" * 40, "tree": tree, "dist": dist, "schema": remote.schema}
    return local, probe, plan, archive, stage_dir


def stage_data(target, local, plan, archive, stage_dir):
    return {
        "stage_dir": stage_dir, "staging_root": target.staging_root, "app_dir": target.app_dir,
        "archive_sha256": archive[1], "schema_local": local["schema"],
        "expect_tree": {rel: local["tree"][rel].sha256 for rel in plan.tree_changes},
        "expect_dist": {rel: local["dist"][rel].sha256 for rel in plan.dist_changes},
        "runtime_changes": plan.runtime_changes,
        "expect_runtime": {rel: info.sha256 for rel, info in local["tree"].items() if info.runtime}}


def apply_data(target, local, plan, stage_dir, **override):
    data = {"stage_dir": stage_dir, "staging_root": target.staging_root, "app_dir": target.app_dir,
            "web_root": target.web_root, "rollback_dir": target.rollback_root + "/run1",
            "rollback_root": target.rollback_root, "lock_file": target.lock_file,
            "blocked": deploy.BLOCKED.pattern, "allowed_prefixes": list(deploy.ALLOWED_PREFIXES),
            "allowed_files": list(deploy.ALLOWED_FILES), "panel_files": list(deploy.PANEL_FILES), "panel_prefixes": list(deploy.PANEL_PREFIXES),
            "tree": {rel: local["tree"][rel].mode for rel in plan.tree_changes},
            "dist": sorted(plan.dist_changes), "revision": {"commit": local["head"]}}
    data.update(override)
    return data


def test_probe_hashes_files_and_lists_only_real_extras(server):
    tmp_path, target, remote, _ = server
    (Path(target.app_dir) / "backend/ng/stray.py").write_text("x = 1\n")
    (Path(target.app_dir) / "backend/ng/._stray.py").write_text("apple")
    (Path(target.app_dir) / "backend/ng/__pycache__").mkdir()
    (Path(target.app_dir) / "backend/ng/__pycache__/x.pyc").write_text("c")
    tree, dist = deploy.local_manifest(REPO, deploy.make_git(REPO))
    probe = remote.probe(tree, dist)
    assert probe["tree"]["backend/ng/timeutil.py"] != tree["backend/ng/timeutil.py"].sha256
    assert probe["tree"]["backend/ng/migrate.py"] == tree["backend/ng/migrate.py"].sha256
    assert probe["tree"]["docs/PRODUCT-MATRIX.md"] is None
    assert probe["dist"]["index.html"] not in (None, dist["index.html"].sha256)
    assert "backend/ng/stray.py" in probe["remote_only"]
    assert not any("._" in rel or "__pycache__" in rel for rel in probe["remote_only"])
    assert probe["pyproject"] == (REPO / "pyproject.toml").read_text()


def test_stage_and_apply_swap_files_and_save_the_previous_versions(server):
    tmp_path, target, remote, old_text = server
    local, probe, plan, archive, stage_dir = prepare(server)
    assert "backend/ng/timeutil.py" in plan.runtime_changes
    staged = remote.stage(stage_data(target, local, plan, archive, stage_dir))
    assert staged["ok"] and staged["schema_head"] == remote.schema
    applied = remote.apply(apply_data(target, local, plan, stage_dir))
    assert applied["ok"]
    app, web = Path(target.app_dir), Path(target.web_root)
    for rel in plan.tree_changes:
        assert deploy.sha256_file(app / rel) == local["tree"][rel].sha256
    assert (app / "backend/ng/timeutil.py").read_text() == (REPO / "backend/ng/timeutil.py").read_text()
    assert (web / "index.html").read_bytes() == (REPO / "frontend/dist/index.html").read_bytes()
    assert (web / "assets/old.js").read_text() == "old asset"           # earlier bundles are never removed
    assert not list(app.rglob("*.deploy-tmp"))
    revision = json.loads((app / "DEPLOYED_REVISION").read_text())
    assert revision["commit"] == "c" * 40 and "deployed_at" in revision
    rollback = Path(applied["rollback_dir"])
    with tarfile.open(rollback / "previous-files.tgz") as saved:
        assert saved.extractfile("previous/backend/ng/timeutil.py").read().decode() == old_text
        assert saved.extractfile("previous-web/index.html").read() == b"old index"
    assert "docs/PRODUCT-MATRIX.md" in (rollback / "new-files.txt").read_text().split()


def test_the_brand_icons_are_written_into_the_web_root_and_old_files_are_kept(server):
    tmp_path, target, remote, _ = server
    local, probe, plan, archive, stage_dir = prepare(server)
    assert {"favicon.svg", "apple-touch-icon.png", "brand/emblem-280.png", "brand/ap-mark.svg"} <= set(plan.dist_changes), "the build carries the brand icons"
    remote.stage(stage_data(target, local, plan, archive, stage_dir))
    assert remote.apply(apply_data(target, local, plan, stage_dir))["ok"]
    web = Path(target.web_root)
    for rel in ("favicon.svg", "favicon-32.png", "apple-touch-icon.png", "icon-512.png", "brand/emblem-280.png", "brand/ap-mark.svg"):
        assert (web / rel).read_bytes() == (REPO / "frontend/dist" / rel).read_bytes(), rel
    assert (web / "assets/old.js").read_text() == "old asset"


def test_a_file_the_page_does_not_link_is_still_refused_from_the_web_root(server):
    tmp_path, target, remote, _ = server
    local, probe, plan, archive, stage_dir = prepare(server)
    remote.stage(stage_data(target, local, plan, archive, stage_dir))
    for name in ("evil.php", "robots.txt", "config.json"):
        with pytest.raises(deploy.Blocked, match="outside the allow-list"):
            remote.apply(apply_data(target, local, plan, stage_dir, dist=sorted(plan.dist_changes) + [name]))
    with pytest.raises(deploy.Blocked, match="path escapes"):                      # a name that starts with brand/ but climbs out is stopped by the path check
        remote.apply(apply_data(target, local, plan, stage_dir, dist=sorted(plan.dist_changes) + ["brand/../../etc/passwd"]))
    assert set(deploy.PANEL_PREFIXES) == {"assets/", "brand/"} and "index.html" in deploy.PANEL_FILES


def test_nothing_outside_the_application_and_web_directories_is_touched(server):
    tmp_path, target, remote, _ = server
    before = {p.name for p in tmp_path.iterdir()}
    local, probe, plan, archive, stage_dir = prepare(server)
    remote.stage(stage_data(target, local, plan, archive, stage_dir))
    remote.apply(apply_data(target, local, plan, stage_dir))
    assert {p.name for p in tmp_path.iterdir()} - before <= {"staging", "rollback", "deploy.lock", "upload.tgz"}
    assert (tmp_path / "etc/database.url").read_text().startswith("sqlite:///")   # config untouched


def test_stage_rejects_a_tampered_archive_and_wrong_hashes(server):
    tmp_path, target, remote, _ = server
    local, probe, plan, archive, stage_dir = prepare(server)
    with open(Path(stage_dir) / "upload.tgz", "ab") as handle:
        handle.write(b"tamper")
    with pytest.raises(deploy.Blocked, match="archive hash mismatch"):
        remote.stage(stage_data(target, local, plan, archive, stage_dir))
    other = target.staging_root + "/run2"
    remote.upload(archive[0], other)
    data = stage_data(target, local, plan, archive, other)
    data["expect_tree"]["docs/PRODUCT-MATRIX.md"] = "0" * 64
    with pytest.raises(deploy.Blocked, match="differ from the manifest"):
        remote.stage(data)


def test_stage_refuses_a_schema_head_that_differs_from_the_code(server):
    tmp_path, target, remote, _ = server
    local, probe, plan, archive, stage_dir = prepare(server)
    data = stage_data(target, local, plan, archive, stage_dir)
    data["schema_local"] = "999"
    with pytest.raises(deploy.Blocked, match="staged schema head"):
        remote.stage(data)


def test_stage_refuses_code_with_a_syntax_error(server):
    tmp_path, target, remote, _ = server
    local, probe, plan, archive, stage_dir = prepare(server)
    broken = b"def broken(:\n"
    with tarfile.open(Path(stage_dir) / "upload.tgz", "w:gz") as bad:
        info = tarfile.TarInfo("tree/backend/ng/timeutil.py")
        info.size = len(broken)
        bad.addfile(info, io.BytesIO(broken))
    import hashlib
    digest = hashlib.sha256((Path(stage_dir) / "upload.tgz").read_bytes()).hexdigest()
    data = stage_data(target, local, plan, archive, stage_dir)
    data.update(archive_sha256=digest, expect_tree={"backend/ng/timeutil.py": hashlib.sha256(broken).hexdigest()},
                expect_dist={}, runtime_changes=["backend/ng/timeutil.py"],
                expect_runtime={"backend/ng/timeutil.py": hashlib.sha256(broken).hexdigest()})
    with pytest.raises(deploy.Blocked, match="invalid syntax|SyntaxError"):
        remote.stage(data)


def test_apply_refuses_paths_outside_the_allow_list(server):
    tmp_path, target, remote, _ = server
    local, probe, plan, archive, stage_dir = prepare(server)
    remote.stage(stage_data(target, local, plan, archive, stage_dir))
    for bad in ("deploy/freeradius/sites-available/ng", "../escape.py", "backend/ng/.env", "etc/passwd"):
        data = apply_data(target, local, plan, stage_dir, tree={bad: 0o644})
        with pytest.raises(deploy.Blocked, match="allow-list"):
            remote.apply(data)
    data = apply_data(target, local, plan, stage_dir, dist=["../index.html"])
    with pytest.raises(deploy.Blocked, match="allow-list"):
        remote.apply(data)
    data = apply_data(target, local, plan, stage_dir)
    data["stage_dir"] = str(tmp_path / "elsewhere")
    with pytest.raises(deploy.Blocked, match="outside staging root"):
        remote.apply(data)
    assert (Path(target.app_dir) / "backend/ng/timeutil.py").read_text().endswith("# previous deployed version\n")


def test_apply_refuses_to_run_while_another_deploy_holds_the_lock(server):
    tmp_path, target, remote, _ = server
    local, probe, plan, archive, stage_dir = prepare(server)
    remote.stage(stage_data(target, local, plan, archive, stage_dir))
    with open(target.lock_file, "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        with pytest.raises(deploy.Blocked, match="holds the lock"):
            remote.apply(apply_data(target, local, plan, stage_dir))
    assert not (Path(target.app_dir) / "DEPLOYED_REVISION").exists()


def test_backup_is_created_verified_and_rehearsed_with_the_staged_code(server):
    tmp_path, target, remote, _ = server
    local, probe, plan, archive, stage_dir = prepare(server)
    backup = remote.backup()
    assert backup["ok"] and len(backup["id"]) == 32 and backup["schema_version"] == remote.schema
    assert backup["ng_path"] == str(Path(target.app_dir) / "backend/ng")
    assert (tmp_path / "backups" / (backup["id"] + ".ngbak")).stat().st_mode & 0o777 == 0o600
    remote.stage(stage_data(target, local, plan, archive, stage_dir))
    rehearsal = remote.rehearse(stage_dir, backup["id"])
    assert rehearsal["ok"] and rehearsal["staging_dropped"] and rehearsal["active_database_changed"] is False
    assert rehearsal["ng_path"] == str(Path(stage_dir) / "backend/ng")     # the staged code ran, not the live code


def test_rehearsal_does_not_read_the_live_admins_table_with_the_staged_models(server):
    """A release that adds a column to `admins` must still be rehearsable: the live database is one schema behind the staged code."""
    import sqlite3
    tmp_path, target, remote, _ = server
    local, probe, plan, archive, stage_dir = prepare(server)
    backup = remote.backup()
    remote.stage(stage_data(target, local, plan, archive, stage_dir))
    with sqlite3.connect(tmp_path / "live.sqlite") as conn:
        conn.execute("ALTER TABLE admins DROP COLUMN permissions_mode")           # the live schema lacks what the staged models know
    rehearsal = remote.rehearse(stage_dir, backup["id"])
    assert rehearsal["ok"] and rehearsal["staging_dropped"] and rehearsal["active_database_changed"] is False


def test_backup_leaves_the_migration_history_alone(server):
    import sqlite3
    tmp_path, target, remote, _ = server

    def history():
        with sqlite3.connect(tmp_path / "live.sqlite") as conn:
            return (conn.execute("select version, checksum, applied_at from schema_migrations order by 1").fetchall(),
                    conn.execute("select value from schema_meta where key = 'schema_version'").fetchone())

    before = history()
    remote.backup()
    assert history() == before


def test_full_production_flow_against_a_local_stand_in(server):
    tmp_path, target, remote, old_text = server
    local, probe, plan, archive, stage_dir = prepare(server)
    shutil.rmtree(stage_dir)                                  # execute() uploads by itself
    report = deploy.Report(io.StringIO())
    d = deploy.Deployer(REPO, namespace(production=True), remote, report, fetch=fetcher(REPO),
                        sleep=lambda _s: None, target=target)
    code = d.execute(local, plan, probe, archive, stage_dir, target.rollback_root + "/run-full")
    text = report.out.getvalue()
    assert code == 0, text
    assert "DEPLOYED" in text and remote.restarts == 1
    assert not Path(stage_dir).exists()                       # staging removed after a verified deploy
    assert (Path(target.app_dir) / "backend/ng/timeutil.py").read_text() == (REPO / "backend/ng/timeutil.py").read_text()
    assert json.loads((Path(target.app_dir) / "DEPLOYED_REVISION").read_text())["backup_id"]
    assert (Path(target.rollback_root) / "run-full/previous-files.tgz").is_file()


def test_stage_accepts_new_non_python_runtime_files_such_as_a_bundled_font(server):
    """The first release that shipped a font and its licence under backend/ng failed staging because every changed runtime file was compiled as Python.
    Data files are hash-checked and copied like the rest, binary-safe, and only .py files are compiled."""
    tmp_path, target, remote, _ = server
    shutil.rmtree(Path(target.app_dir) / "backend/ng/batches/fonts")                 # as on the server before this release: the files are new
    local, probe, plan, archive, stage_dir = prepare(server)
    assert {"backend/ng/batches/fonts/OFL.txt", "backend/ng/batches/fonts/Vazirmatn-Regular.ttf"} <= set(plan.runtime_changes)
    staged = remote.stage(stage_data(target, local, plan, archive, stage_dir))
    assert staged["ok"] and staged["schema_head"] == remote.schema
    remote.apply(apply_data(target, local, plan, stage_dir))
    app = Path(target.app_dir)
    for rel in ("backend/ng/batches/fonts/OFL.txt", "backend/ng/batches/fonts/Vazirmatn-Regular.ttf"):
        assert (app / rel).read_bytes() == (REPO / rel).read_bytes()                  # byte-identical, including the binary font


def test_owner_approved_clean_root_transition_and_stale_revision_refusal(server, tmp_path):
    import hashlib
    from tests.test_deploy_plan import make_repo, head_of

    application, target, remote, old_text = server
    local, probe, plan, archive, stage_dir = prepare(server)
    root = make_repo(tmp_path / "root")
    new = head_of(root)
    old = "a" * 40
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"schema": remote.schema, "base_revision": old, "revision": new,
                                    "version": "v0.1.0", "lineage": "clean-baseline"}))
    receipt = tmp_path / "approval.json"
    receipt.write_text(json.dumps({"schema": remote.schema, "from_revision": old, "to_revision": new,
                                   "target": target.public_url, "confirmation": "approve-clean-baseline",
                                   "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()}))
    receipt.chmod(0o600)
    approval = deploy.baseline_approval(root, receipt, manifest)
    assert approval["to_revision"] == new
    marker = Path(target.app_dir) / "DEPLOYED_REVISION"
    marker.write_text(json.dumps({"commit": "b" * 40}))
    stale = remote.probe(local["tree"], local["dist"])
    gate = deploy.Deployer(REPO, namespace(production=True, expected_revision=old, baseline=approval,
                                           release_tag="v0.1.0"), remote, deploy.Report(io.StringIO()),
                           fetch=fetcher(REPO), sleep=lambda _: None, target=target)
    assert stale["revision"]["commit"] != old
    with pytest.raises(deploy.Blocked, match="installed revision changed"):
        remote.apply(apply_data(target, local, plan, stage_dir, expected_revision=old))
    assert not Path(target.rollback_root).exists()
    assert (Path(target.app_dir) / "backend/ng/timeutil.py").read_text() == old_text
    marker.write_text(json.dumps({"commit": old}))
    probe["revision"] = {"commit": old}
    local["head"] = new
    shutil.rmtree(stage_dir)
    code = gate.execute(local, plan, probe, archive, stage_dir, target.rollback_root + "/approved")
    assert code == 0, gate.report.out.getvalue()
    installed = json.loads(marker.read_text())
    assert installed["commit"] == new and installed["previous_commit"] == old
    assert installed["baseline_manifest_sha256"] == approval["manifest_sha256"]
    with tarfile.open(Path(installed["rollback_dir"]) / "previous-files.tgz") as saved:
        assert saved.extractfile("previous/backend/ng/timeutil.py").read().decode() == old_text
        assert json.load(saved.extractfile("previous/DEPLOYED_REVISION"))["commit"] == old
    assert remote.restarts == 1


def test_owner_receipt_binds_clean_descendant_and_rejects_wrong_root(tmp_path):
    import hashlib
    from tests.test_deploy_plan import make_repo

    repo = make_repo(tmp_path / "clean")
    git = deploy.make_git(repo)
    clean_root = git(["rev-parse", "HEAD"]).strip()
    git(["-c", "user.name=Test", "-c", "user.email=test@example.invalid",
         "commit", "--allow-empty", "-m", "Qualified descendant"])
    destination = git(["rev-parse", "HEAD"]).strip()
    old = "a" * 40
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps({"schema": "56", "base_revision": old, "revision": destination,
                                    "clean_root": clean_root, "version": "v0.1.2", "lineage": "clean-baseline"}))
    receipt = tmp_path / "approval.json"
    approval = {"schema": "56", "from_revision": old, "to_revision": destination, "clean_root": clean_root,
                "target": "https://panel.example.invalid", "confirmation": "approve-clean-baseline",
                "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()}
    receipt.write_text(json.dumps(approval))
    receipt.chmod(0o600)
    assert deploy.baseline_approval(repo, receipt, manifest)["version"] == "v0.1.2"

    receipt.write_text(json.dumps({**approval, "clean_root": "b" * 40}))
    with pytest.raises(deploy.Blocked, match="clean root differs"):
        deploy.baseline_approval(repo, receipt, manifest)

    release = json.loads(manifest.read_text())
    manifest.write_text(json.dumps({**release, "clean_root": destination}))
    receipt.write_text(json.dumps({**approval, "clean_root": destination,
                                   "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest()}))
    with pytest.raises(deploy.Blocked, match="exactly the approved clean root"):
        deploy.baseline_approval(repo, receipt, manifest)
