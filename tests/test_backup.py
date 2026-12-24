import tempfile
from pathlib import Path

from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.backup.postgres import assert_staging_name


def client():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "root", "max_session_cap": 2, "allowed_protocols": ["openvpn", "sstp", "l2tp", "ikev2"],
    }).json()
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": "default", "session_cap": 1,
        "protocols": ["openvpn", "sstp"], "traffic_quota_bytes": 5000,
    }).json()
    http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": "alice", "password": "alice-password",
    })
    http.post("/api/nas", headers=auth, json={
        "name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10",
        "shared_secret": "nextgen-radius-secret",
    })
    return http, auth


def test_backup_round_trip_restores_a_copy_and_leaves_the_live_records():
    http, auth = client()
    config = Path(tempfile.mkdtemp(prefix="ng-config-"))
    (config / "radius.token").write_text("radius-canary-token")
    (config / "database.url").write_text("postgresql://user:super-secret-db-password@127.0.0.1/vpnplus_nextgen")
    http.app.state.backups.config_dir = config
    created = http.post("/api/backups", headers=auth)
    assert created.status_code == 200
    body = created.json()
    assert body["encrypted"] is True and body["customer_count"] == 1
    blob = (http.app.state.backups.directory / (body["id"] + ".ngbak")).read_bytes()
    assert blob.startswith(b"NGBAK1")
    assert b"nextgen-radius-secret" not in blob
    assert b"super-secret-db-password" not in blob
    assert b"radius-canary-token" not in blob
    assert b"alice-password" not in blob
    preview = http.post("/api/backups/" + body["id"] + "/preview", headers=auth)
    assert preview.status_code == 200
    report = preview.json()
    assert report["ok"] is True and report["active_database_changed"] is False
    assert report["staging_dropped"] is True
    assert report["staging_counts"]["customers"] == 1
    assert report["excluded"] == ["database_url", "tls_private_key", "letsencrypt_account", "backup_key"]
    assert http.get("/api/customers", headers=auth).json()["items"][0]["username"] == "alice"
    downloaded = http.get("/api/backups/" + body["id"] + "/download", headers=auth)
    assert downloaded.status_code == 200 and downloaded.content == blob
    http.app.state.directory.create_admin("ops", "ops-password", "operator")
    token = http.post("/api/login", json={"username": "ops", "password": "ops-password"}).json()["token"]
    assert http.post("/api/backups", headers={"Authorization": "Bearer " + token}).status_code == 403


def test_retention_keeps_the_newest_backups_and_a_tampered_file_fails():
    http, auth = client()
    assert http.post("/api/backups/schedule", headers=auth, json={
        "enabled": False, "interval_hours": 24, "retention": 2,
    }).json()["retention"] == 2
    first = http.post("/api/backups", headers=auth).json()["id"]
    second = http.post("/api/backups", headers=auth).json()["id"]
    third = http.post("/api/backups", headers=auth).json()["id"]
    kept = {item["id"] for item in http.get("/api/backups", headers=auth).json()["items"]}
    assert kept == {second, third} and first not in kept
    path = http.app.state.backups.directory / (third + ".ngbak")
    data = bytearray(path.read_bytes())
    data[-1] ^= 0x01
    path.write_bytes(data)
    assert http.post("/api/backups/" + third + "/verify", headers=auth).status_code == 400
    assert http.app.state.backups.run_scheduled() == {"ran": False, "reason": "disabled"}


def test_staging_restore_rejects_the_active_database_name():
    try:
        assert_staging_name("postgresql://user:secret@127.0.0.1/vpnplus_restore_0123456789abcdef",
                            "vpnplus_restore_0123456789abcdef")
    except ValueError as exc:
        assert str(exc) == "refuse_active_database"
    else:
        raise AssertionError("active database was accepted")
    try:
        assert_staging_name("postgresql://user:secret@127.0.0.1/vpnplus_nextgen", "vpnplus_nextgen")
    except ValueError as exc:
        assert str(exc) == "staging_name_rejected"
    else:
        raise AssertionError("arbitrary database name was accepted")


def test_a_row_the_scheduler_writes_between_counting_and_dumping_is_not_a_damaged_backup():
    """The deploy gate's rehearsal failed on ops_runs (1049 in the manifest, 1048 restored): a log row written in the seconds between the count and the dump. Business tables still match exactly."""
    from ng.backup.service import _counts_match
    manifest = {"customers": 6688, "sessions": 905, "ops_runs": 1049, "ops_locks": 3, "ops_alerts": 0, "schema_migrations": 35}
    assert _counts_match(manifest, {**manifest, "ops_runs": 1048, "ops_locks": 2, "ops_alerts": 1, "schema_migrations": 36})
    assert not _counts_match(manifest, {**manifest, "customers": 6687})
    assert not _counts_match(manifest, {**manifest, "sessions": 904})
    assert not _counts_match(manifest, {**manifest, "audit_events": 1})              # a table the manifest never had must be empty
