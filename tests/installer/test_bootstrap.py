import io
import json
import tarfile
from pathlib import Path

import pytest


BASE = "a" * 40
CANDIDATE = "b" * 40


def test_bootstrap_rejects_traversal_and_release_identity_mismatch(tmp_path, monkeypatch):
    module = Path(__file__).resolve().parents[2] / "deploy" / "installer"
    monkeypatch.syspath_prepend(str(module))
    from bootstrap import Refused, unpack

    archive_path = tmp_path / "release.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        entry = tarfile.TarInfo("../outside")
        entry.size = 1
        archive.addfile(entry, io.BytesIO(b"-"))
    with pytest.raises(Refused, match="Unsafe"):
        unpack(archive_path, tmp_path / "payload", "v1.2.3", BASE)
    assert not (tmp_path / "outside").exists()
    with tarfile.open(archive_path, "w:gz") as archive:
        data = json.dumps({"version": "v1.2.3", "application_commit": BASE, "architectures": ["amd64"]}).encode()
        entry = tarfile.TarInfo("release.json")
        entry.size = len(data)
        archive.addfile(entry, io.BytesIO(data))
    with pytest.raises(Refused, match="identity"):
        unpack(archive_path, tmp_path / "payload", "v1.2.3", CANDIDATE)
