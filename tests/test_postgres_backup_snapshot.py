"""Use real PostgreSQL and pg_dump with a writer in the historical race window."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url

from ng.backup import postgres
from ng.backup import service as backup_service
from ng.backup.service import BackupService
from ng.backup.snapshot import postgres_table_counts, table_counts
from ng.db import create_schema, make_engine, make_sessions
from ng.domain.directory import Directory
from ng.security.secrets import FileSecretStore
from tests.test_deploy_plan import deploy

pytestmark = pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")


@pytest.fixture
def backup_env(tmp_path):
    base = os.environ["NG_DATABASE_URL"]
    name = "vpnplus_restore_" + uuid.uuid4().hex[:16]
    postgres.assert_staging_name(base, name)
    postgres._sql(base, f'CREATE DATABASE "{name}"')
    url = make_url(base).set(database=name).render_as_string(hide_password=False)
    engine = make_engine(url)
    try:
        create_schema(engine)
        sessions = make_sessions(engine)
        cfg = tmp_path / "config"
        cfg.mkdir()
        (cfg / "database.url").write_text(url)
        (cfg / "database.url").chmod(0o600)
        secret_dir = tmp_path / "secrets"
        secrets = FileSecretStore(secret_dir)
        directory = Directory(sessions, secrets)
        owner = directory.create_admin("snapshot-owner", "fixture-password", "owner")
        svc = BackupService(engine, sessions, secrets, tmp_path / "backups",
                            cfg / "backup.key", url, cfg, directory)
        with engine.begin() as conn:
            conn.execute(text("CREATE SCHEMA backup_fixture"))
            conn.execute(text("CREATE TABLE backup_fixture.parents (id int PRIMARY KEY)"))
            conn.execute(text("CREATE TABLE backup_fixture.children (id int REFERENCES backup_fixture.parents)"))
            conn.execute(text("INSERT INTO backup_fixture.parents VALUES (1)"))
            conn.execute(text("INSERT INTO backup_fixture.children VALUES (1)"))
        yield SimpleNamespace(engine=engine, url=url, owner=owner, svc=svc, paths={
            "config_dir": str(cfg), "secret_dir": str(secret_dir), "backup_dir": str(svc.directory),
        })
    finally:
        engine.dispose()
        postgres.drop_disposable(base, name)


def insert_audit(conn):
    conn.execute(text("""
        INSERT INTO audit_events (id, action, target_type, detail, created_at)
        VALUES (:id, 'backup.snapshot_fixture', 'test', '{}', CURRENT_TIMESTAMP)
    """), {"id": uuid.uuid4().hex})


def counts(engine):
    with engine.connect() as conn:
        return postgres_table_counts(conn)


def assert_no_transaction(engine):
    with engine.connect() as conn:
        assert conn.scalar(text("""
            SELECT count(*) FROM pg_stat_activity
            WHERE datname=current_database() AND state LIKE 'idle in transaction%'
        """)) == 0


class LocalUpdateRemote(deploy.Remote):
    """Run the actual System Update backup/rehearsal programs in the test process."""
    def program(self, source, data, pythonpath=None, timeout=180):
        with redirect_stdout(output := StringIO()):
            exec(compile(source, "system_update_remote", "exec"), {"DATA": json.dumps(data)})
        return json.loads(output.getvalue())


def test_original_independent_snapshots_can_disagree_by_one_audit_row(backup_env):
    env = backup_env
    before = table_counts(env.engine)
    with env.engine.begin() as writer:
        insert_audit(writer)
    with postgres.exported_snapshot(env.engine) as (_, snapshot):
        dump = postgres.dump_database(env.url, snapshot=snapshot)
    staging = "vpnplus_restore_" + uuid.uuid4().hex[:16]
    restored = make_engine(postgres.restore_disposable(env.url, dump, staging))
    try:
        assert table_counts(restored) == {**before, "audit_events": before["audit_events"] + 1}
    finally:
        restored.dispose()
        postgres.drop_disposable(env.url, staging)


@pytest.mark.parametrize("entry", ["scheduled", "system_update"])
def test_backup_and_rehearsal_agree_during_concurrent_commits(backup_env, monkeypatch, entry):
    env = backup_env
    if entry == "scheduled":
        env.svc.update_schedule(env.owner, enabled=True, interval_hours=24, retention=14)
    before = counts(env.engine)
    original_dump = postgres.dump_database

    def dump_after_concurrent_commit(url, *, snapshot):
        assert snapshot
        with env.engine.begin() as writer:
            writer.execute(text("SET LOCAL statement_timeout = '2s'"))
            assert writer.scalar(text("""
                SELECT count(*) FROM pg_stat_activity
                WHERE datname=current_database() AND state='idle in transaction'
            """)) == 1
            insert_audit(writer)
            writer.execute(text("INSERT INTO backup_fixture.parents VALUES (2)"))
            writer.execute(text("INSERT INTO backup_fixture.children VALUES (2)"))
        return original_dump(url, snapshot=snapshot)

    remote = LocalUpdateRemote()
    with monkeypatch.context() as hook:
        hook.setattr(postgres, "dump_database", dump_after_concurrent_commit)
        if entry == "scheduled":
            result = env.svc.run_scheduled()
            assert result["ran"]
        else:
            result = remote.backup(env.paths, stage_dir=str(Path(deploy.__file__).resolve().parents[2]))
            assert result["ok"] and result["consistent_counts"]
    assert_no_transaction(env.engine)
    def restore_while_writer_is_active(url, dump, staging):
        with env.engine.begin() as writer:
            insert_audit(writer)
            writer.execute(text("INSERT INTO backup_fixture.parents VALUES (3)"))
            writer.execute(text("INSERT INTO backup_fixture.children VALUES (3)"))
            return postgres.restore_disposable(url, dump, staging)

    with monkeypatch.context() as hook:
        hook.setattr(backup_service, "restore_disposable", restore_while_writer_is_active)
        if entry == "scheduled":
            report = env.svc.preview(env.owner, result["id"])
            assert report["staging_counts"] == report["counts"] == before
        else:
            assert result["counts"] == before
            report = remote.rehearse("/isolated/candidate", result["id"], env.paths)
            assert report["counts_match"] and report["differences"] == {}
    assert report["ok"] and report["staging_dropped"] and report["active_database_changed"] is False
    assert counts(env.engine)["audit_events"] == before["audit_events"] + 3  # two writers and backup audit
    with env.engine.connect() as conn:
        assert conn.execute(text("SELECT id FROM backup_fixture.children ORDER BY id")).scalars().all() == [1, 2, 3]
        assert not conn.scalar(text("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname=:name)"),
                               {"name": "vpnplus_restore_" + result["id"][:16]})
    assert_no_transaction(env.engine)


def test_new_rehearsal_rejects_a_mismatch_in_scheduler_tables(backup_env):
    env = backup_env
    backup = env.svc.create(env.owner)
    manifest, files = env.svc._open(backup["id"])
    manifest["counts"]["ops_runs"] += 1
    staging = "vpnplus_restore_" + uuid.uuid4().hex[:16]
    result = env.svc._preview_postgres(manifest, files, staging)
    assert not result["ok"] and result["staging_dropped"]
    assert result["staging_counts"]["ops_runs"] + 1 == result["counts"]["ops_runs"]


def test_staged_preinstall_backup_rejects_an_incompatible_live_migration_ledger(backup_env):
    env = backup_env
    with env.engine.begin() as conn:
        conn.execute(text("UPDATE schema_migrations SET checksum = 'mismatched' WHERE version = "
                          "(SELECT max(version) FROM schema_migrations)"))
    remote = LocalUpdateRemote()
    with pytest.raises(SystemExit, match="staged backup code does not match the live schema and migration ledger"):
        remote.backup(env.paths, stage_dir="/isolated/candidate")
    assert env.svc.list_records(env.owner) == []
    assert not list(env.svc.directory.iterdir())
    assert_no_transaction(env.engine)


@pytest.mark.parametrize("scheduled", [False, True])
def test_dump_timeout_closes_snapshot_and_leaves_no_failed_backup(backup_env, monkeypatch, scheduled):
    env = backup_env
    captured = []

    def simulate_timeout(argv, *, env, **kwargs):
        assert any(arg.startswith("--snapshot=") for arg in argv)
        captured.append(Path(env["PGPASSFILE"]))
        assert captured[-1].is_file()
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(postgres.subprocess, "run", simulate_timeout)
    if scheduled:
        env.svc.update_schedule(env.owner, enabled=True, interval_hours=24, retention=14)
    with pytest.raises(ValueError, match="pg_dump_timeout"):
        if scheduled:
            env.svc.run_scheduled()
        else:
            env.svc.create(env.owner)
    if scheduled:
        assert env.svc.schedule(env.owner)["last_error"] == "pg_dump_timeout"
    assert captured and not captured[0].exists()
    assert not list(env.svc.directory.iterdir())
    assert env.svc.list_records(env.owner) == []
    assert_no_transaction(env.engine)


def test_restore_failure_removes_only_the_disposable_database(backup_env):
    env = backup_env
    staging = "vpnplus_restore_" + uuid.uuid4().hex[:16]
    with pytest.raises(ValueError, match="pg_restore_failed"):
        postgres.restore_disposable(env.url, b"invalid PostgreSQL archive", staging)
    with env.engine.connect() as conn:
        assert not conn.scalar(text("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname=:name)"), {"name": staging})
