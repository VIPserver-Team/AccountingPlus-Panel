import io
import json
import subprocess
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.migrate import HEAD
from ng.system_update import UpdateStore

BASE = "a" * 40
CANDIDATE = "b" * 40
PLAN = {"from_schema": "56", "to_schema": "57", "runtime_files": 2, "panel_files": 1}


def catalog(revision=BASE):
    return {"configured": True, "installed_revision": revision, "source": "approved/project",
            "release": {"tag": "v1.2.3", "revision": CANDIDATE, "notes": "Approved notes"}}


def test_update_queue_survives_api_recreation_and_binds_install_to_preview(tmp_path):
    path = tmp_path / "system-update"
    updates = UpdateStore(path)
    assert not updates.status(BASE)["configured"]
    with pytest.raises(ValueError, match="update_source_unconfigured"):
        updates.enqueue("install", BASE, "owner")
    updates.publish(catalog())
    with pytest.raises(ValueError, match="update_preview_required"):
        updates.enqueue("install", BASE, "owner")
    preview = updates.enqueue("preview", BASE, "owner")
    restarted = UpdateStore(path)
    assert restarted.claim()["id"] == preview["id"]
    with pytest.raises(ValueError, match="update_busy"):
        restarted.enqueue("check", BASE, "owner")
    restarted.record(preview["id"], phase="previewing", plan=PLAN, state="succeeded")
    assert not restarted.status(CANDIDATE)["can_install"]
    install = restarted.enqueue("install", BASE, "owner")
    assert install["plan"] == PLAN
    assert restarted.claim()["id"] == install["id"]
    restarted.record(install["id"], phase="applying")
    UpdateStore(path).interrupted()
    assert not UpdateStore(path).status(BASE)["can_install"]
    with pytest.raises(ValueError, match="update_recovery_required"):
        restarted.enqueue("install", BASE, "owner")


def test_update_api_is_owner_only_and_accepts_no_browser_revision(tmp_path):
    backups = tmp_path / "backups"
    app = create_app("sqlite://", "radius", backup_dir=backups)
    directory = app.state.directory
    directory.create_admin("owner", "test-password", "owner")
    directory.create_admin("reader", "test-password", "operator")
    with TestClient(app) as client:
        def headers(user):
            response = client.post("/api/login", json={"username": user, "password": "test-password"})
            return {"Authorization": "Bearer " + response.json()["token"]}

        owner, reader = headers("owner"), headers("reader")
        path = "/api/system-update"
        assert client.get(path).status_code == 401
        assert client.get(path, headers=reader).status_code == 403
        assert client.post(path + "/install", headers=reader).status_code == 403
        assert client.get(path, headers=owner).json()["installed"]["schema"] == HEAD
        assert client.post(path + "/install", headers=owner, json={"revision": CANDIDATE}).json()["detail"] == "update_source_unconfigured"


def test_release_worker_requires_immutable_release_and_forward_git_history(tmp_path, monkeypatch):
    module = Path(__file__).resolve().parents[1] / "deploy" / "ubuntu"
    monkeypatch.syspath_prepend(str(module))
    from system_update_worker import UpdateWorker, deploy

    source = tmp_path / "origin"
    source.mkdir()
    def git(*args):
        return subprocess.check_output(["git", "-c", "user.email=test@example.invalid",
                                        "-c", "user.name=Test", *args], cwd=source, text=True).strip()
    git("init", "-q")
    git("commit", "--allow-empty", "-qm", "old")
    base = git("rev-parse", "HEAD")
    git("commit", "--allow-empty", "-qm", "new")
    candidate = git("rev-parse", "HEAD")
    git("tag", "v1.2.3")
    release = {"tag_name": "v1.2.3", "immutable": True, "body": "notes"}
    class Opener:
        def open(self, request, timeout):
            assert request.full_url == "https://api.github.com/repos/approved/project/releases/tags/v1.2.3"
            return io.BytesIO(json.dumps(release).encode())

    monkeypatch.setattr("urllib.request.build_opener", lambda _: Opener())
    worker = UpdateWorker({"repository": "approved/project", "approved": {"v1.2.3": candidate}}, None)
    original_git = worker.git
    def local_fetch(repo, *args, **kwargs):
        args = tuple(str(source) if arg == "https://github.com/approved/project.git" else arg for arg in args)
        return original_git(repo, *args, **kwargs)
    worker.git = local_fetch
    repo = tmp_path / "candidate"
    repo.mkdir()
    assert worker.fetch_release(repo, base)["revision"] == candidate
    assert worker.fetch_release(repo, candidate) is None
    with pytest.raises(deploy.Blocked, match="forward ancestry"):
        worker.fetch_release(repo, BASE)
    release["immutable"] = False
    with pytest.raises(deploy.Blocked, match="immutable"):
        worker.fetch_release(repo, base)
