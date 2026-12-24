import gzip
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "deploy/release"


def test_secret_audit_finds_nested_database_without_disclosing_values(tmp_path):
    leak = tmp_path / "fixture.gz"
    leak.write_bytes(gzip.compress(b"SQLite format 3\x00synthetic-payload"))
    report = tmp_path / "report.json"
    proc = subprocess.run([sys.executable, SCRIPTS / "audit.py", "--artifact", leak, "--report", report],
                          capture_output=True, text=True)
    assert proc.returncode == 1
    assert "synthetic-payload" not in report.read_text() + proc.stdout + proc.stderr
    assert json.loads(report.read_text())["findings"] == [
        {"path": "fixture.gz!gzip", "rule": "database-or-backup-format"},
    ]


def test_release_settings_derive_both_consumers_from_one_verified_private_release(tmp_path):
    repo = "Example/AccountingPlus"
    commit, base, tag = "a" * 40, "b" * 40, "v1.2.3"
    archive = {"name": "accountingplus-test.tar.gz", "sha256": "c" * 64}
    bootstrap = {"name": "accountingplus-bootstrap.py", "sha256": "d" * 64}
    manifest = tmp_path / "accountingplus-release.json"
    manifest.write_text(json.dumps({"format": 1, "repository": repo, "version": tag, "revision": commit,
                                    "base_revision": base, "assets": {"archive": archive, "bootstrap": bootstrap}}))
    manifest_digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
    entries = (archive, bootstrap, {"name": manifest.name, "sha256": manifest_digest})
    sums = "".join(f"{entry['sha256']}  {entry['name']}\n" for entry in sorted(entries, key=lambda entry: entry["name"]))
    release = {
        "url": f"https://api.github.com/repos/{repo}/releases/1", "immutable": True, "draft": False,
        "prerelease": False, "tag_name": tag, "assets": [
            {"name": entry["name"], "id": i, "digest": "sha256:" + entry["sha256"], "state": "uploaded"}
            for i, entry in enumerate((*entries, {"name": "SHA256SUMS", "sha256": hashlib.sha256(sums.encode()).hexdigest()}), 1)
        ],
    }
    metadata, repository = tmp_path / "release.json", tmp_path / "repo.json"
    metadata.write_text(json.dumps(release))
    repository.write_text(json.dumps({"full_name": repo, "private": True}))
    command = [sys.executable, SCRIPTS / "bundle.py", "settings", "--manifest", manifest,
               "--manifest-sha256", manifest_digest, "--repository-metadata", repository,
               "--release-metadata", metadata, "--tag-commit", commit]
    result = json.loads(subprocess.check_output(command))
    assert result["system_update"] == {"repository": repo, "approved": {tag: commit}}
    assert result["installer"]["repository"] == repo and result["installer"]["revision"] == commit
    assert result["installer"]["asset_id"] == 1 and result["installer"]["sha256"] == archive["sha256"]
    for condition in ("immutable", "digest", "extra_asset"):
        broken = json.loads(json.dumps(release))
        if condition == "immutable":
            broken["immutable"] = False
        elif condition == "digest":
            broken["assets"][-1]["digest"] = "sha256:" + "e" * 64
        else:
            broken["assets"].append({"name": "unapproved", "state": "uploaded"})
        metadata.write_text(json.dumps(broken))
        assert subprocess.run(command, capture_output=True).returncode != 0
