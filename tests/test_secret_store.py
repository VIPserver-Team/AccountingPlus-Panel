"""Secret files stay private. A root writer leaves them owned by the directory owner."""
import os
import stat

from ng.security.secrets import FileSecretStore


def test_secret_file_is_private(tmp_path):
    store = FileSecretStore(tmp_path)
    ref = store.put(b"nt-hash")
    path = tmp_path / ref
    assert (path.stat().st_mode & 0o777) == 0o600
    assert store.get(ref) == b"nt-hash"
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700


def test_root_writer_assigns_the_directory_owner(tmp_path, monkeypatch):
    store = FileSecretStore(tmp_path)
    recorded = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "chown", lambda path, uid, gid: recorded.append((os.fspath(path), uid, gid)))
    ref = store.put(b"nt-hash")
    directory = tmp_path.stat()
    assert recorded == [(os.fspath(tmp_path / ref), directory.st_uid, directory.st_gid)]
    assert (os.stat(tmp_path / ref).st_mode & 0o777) == 0o600


def test_service_user_does_not_chown(tmp_path, monkeypatch):
    store = FileSecretStore(tmp_path)
    monkeypatch.setattr(os, "geteuid", lambda: 501)

    def refuse(path, uid, gid):
        raise AssertionError("chown")

    monkeypatch.setattr(os, "chown", refuse)
    store.put(b"nt-hash")
