"""The Android APK by direct download: only listed, intact files are served; the administrator sees version, build, date, size, SHA-256 and
signer; a release with a debuggable build or another package cannot be prepared."""
import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.clientapi import android_release


@pytest.fixture
def release(tmp_path, monkeypatch):
    monkeypatch.setenv("NG_ANDROID_RELEASE_DIR", str(tmp_path / "android"))
    src = tmp_path / "src"
    src.mkdir()
    blobs = {"VPN-Plus-Android-2.7.12.apk": b"PK universal apk", "VPN-Plus-Android-2.7.12-arm64-v8a.apk": b"PK arm64 apk"}
    files = []
    for name, blob in blobs.items():
        (src / name).write_bytes(blob)
        files.append({"name": name, "abi": "universal" if "arm64" not in name else "arm64-v8a", "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()})
    (src / "release.json").write_text(json.dumps({"package": "net.vipserver.vpnplus", "version_name": "2.7.12", "version_code": 41, "released_at": "2026-12-05",
                                                   "signer_sha256": "ab" * 32, "signer_dn": "CN=test", "files": files}))
    android_release.import_dir(str(src))
    return blobs


def test_the_listed_apk_downloads_without_sign_in_and_latest_is_the_universal_one(release):
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    latest = http.get("/api/download/android/latest", follow_redirects=False)
    assert latest.status_code == 302 and latest.headers["location"] == "/api/download/android/VPN-Plus-Android-2.7.12.apk"
    got = http.get("/api/download/android/VPN-Plus-Android-2.7.12.apk")
    assert got.status_code == 200 and got.content == release["VPN-Plus-Android-2.7.12.apk"]
    assert got.headers["content-type"] == "application/vnd.android.package-archive" and "attachment" in got.headers["content-disposition"]
    for bad in ("release.json", "..%2Frelease.json", "other.apk", "VPN-Plus-Android-2.7.12.apk.part"):
        assert http.get("/api/download/android/" + bad).status_code == 404


def test_a_changed_file_is_no_longer_served(release, tmp_path):
    (tmp_path / "android" / "VPN-Plus-Android-2.7.12.apk").write_bytes(b"PK tampered apk")
    http = TestClient(create_app("sqlite://", "radius-token"))
    assert http.get("/api/download/android/VPN-Plus-Android-2.7.12.apk").status_code == 404
    assert http.get("/api/download/android/latest", follow_redirects=False).headers["location"].endswith("arm64-v8a.apk")


def test_the_administrator_sees_the_release_facts_and_others_need_the_permission(release):
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    info = http.get("/api/client-app/android", headers={"Authorization": "Bearer " + token}).json()
    assert info["available"] and info["version_name"] == "2.7.12" and info["version_code"] == 41 and info["released_at"] == "2026-12-05"
    assert {f["name"]: f["url"] for f in info["files"]}["VPN-Plus-Android-2.7.12.apk"] == "/api/download/android/VPN-Plus-Android-2.7.12.apk"
    assert info["files"][0]["sha256"] and info["files"][0]["size"] and info["signer_sha256"] == "ab" * 32
    assert http.get("/api/client-app/android").status_code == 401


def test_prepare_refuses_a_debug_build_another_package_or_mixed_signers(tmp_path, monkeypatch):
    apks = [tmp_path / "a.apk", tmp_path / "b.apk"]
    for apk in apks:
        apk.write_bytes(b"PK")
    facts = {"a.apk": {"package": "net.vipserver.vpnplus", "version_code": 41, "version_name": "2.7.12", "debuggable": False, "signer_sha256": "1" * 64, "signer_dn": "", "abi": "universal"}}
    for change, message in (({"debuggable": True}, "not a customer release"), ({"package": "net.vipserver.vpnplus.dev"}, "not a customer release"),
                            ({"signer_sha256": "2" * 64}, "differ")):
        second = {**facts["a.apk"], **change}
        monkeypatch.setattr(android_release, "inspect", lambda apk, sdk: facts["a.apk"] if apk.name == "a.apk" else second)
        with pytest.raises(ValueError, match=message):
            android_release.prepare([str(a) for a in apks], str(tmp_path / "out"), str(tmp_path), "2026-12-05")
