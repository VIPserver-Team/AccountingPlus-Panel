"""Backup inventory, schedule, and staging restore."""

import hashlib
import json
import os
import tempfile
import uuid
from datetime import timedelta
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from ng.backup.archive import COMPATIBLE, SCHEMA, ensure_key, open_seal, pack, seal, unpack
from ng.backup.postgres import drop_disposable, exported_snapshot, restore_disposable
from ng.backup.restore import DumpRestoreMixin, file_sha256
from ng.backup.snapshot import json_snapshot, postgres_table_counts, restore_json, table_counts
from ng.db import create_schema, make_engine
from ng.domain.rbac import Denied
from ng.models import AuditEvent, BackupRecord, BackupSchedule, SchemaMeta
from ng.timeutil import utcnow

PROTECTED = ("radius.token", "owner.password")


class BackupService(DumpRestoreMixin):
    def __init__(self, engine, sessions, secrets, directory: Path, key_path: Path, database_url: str,
                 config_dir: Path | None = None, directory_service=None, maintenance=None):
        self.maintenance = maintenance
        self.engine = engine
        self.sessions = sessions
        self.secrets = secrets
        self.directory_service = directory_service
        self.directory = directory
        self.key_path = key_path
        self.database_url = database_url
        self.config_dir = config_dir
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.directory, 0o700)

    def list_records(self, actor) -> list[dict]:
        self._permit(actor, "backups.read")
        with self.sessions() as db:
            rows = db.scalars(select(BackupRecord).order_by(BackupRecord.created_at.desc())).all()
            return [_view(row) for row in rows]

    def schedule(self, actor) -> dict:
        self._permit(actor, "backups.read")
        with self.sessions() as db:
            return _schedule_view(self._row(db))

    def update_schedule(self, actor, enabled: bool, interval_hours: int, retention: int) -> dict:
        self._permit(actor, "backups.write")
        if not 1 <= interval_hours <= 168 or not 1 <= retention <= 90:
            raise ValueError("schedule_invalid")
        with self.sessions() as db:
            row = self._row(db)
            row.enabled = 1 if enabled else 0
            row.interval_hours = interval_hours
            row.retention = retention
            self._audit(db, actor.id, "backup.schedule", {"enabled": enabled, "retention": retention})
            db.commit()
            return _schedule_view(row)

    def create(self, actor, kind: str = "manual") -> dict:
        self._permit(actor, "backups.write")
        if kind not in {"manual", "scheduled"}:
            raise ValueError("backup_kind")
        return self._create(kind, actor.id if actor is not None else None)

    def verify(self, actor, backup_id: str) -> dict:
        self._permit(actor, "backups.read")
        record, path = self._record_path(backup_id)
        if record.kind in {"dump", "pre_restore"}:
            self._owner(actor)
            return self.verify_dump(record, path)
        manifest, _files = self._open(backup_id)
        return {"ok": True, "id": backup_id, "schema_version": manifest["schema_version"],
                "dump_format": manifest["dump_format"], "counts": manifest["counts"],
                "excluded": manifest["excluded"], "consistent_counts": manifest.get("consistent_counts") is True}

    def download(self, actor, backup_id: str) -> Path:
        self._permit(actor, "backups.read")
        record, path = self._record_path(backup_id)
        if record.kind in {"dump", "pre_restore"}:
            self._owner(actor)                                   # a plain dump holds customer data and password hashes: the Owner only
        if file_sha256(path) != record.sha256:
            raise ValueError("backup_integrity_failed")
        return path

    def preview(self, actor, backup_id: str) -> dict:
        self._permit(actor, "backups.restore")
        if self._record_path(backup_id)[0].kind in {"dump", "pre_restore"}:
            raise ValueError("backup_use_restore")                # a .dump is previewed through the restore workflow
        manifest, files = self._open(backup_id)
        if manifest["schema_version"] not in COMPATIBLE:
            raise ValueError("backup_incompatible")
        secrets_match = self._secrets_match(files)
        staging = "vpnplus_restore_" + backup_id[:16]
        if self.engine.dialect.name == "postgresql":
            result = self._preview_postgres(manifest, files, staging)
        else:
            result = self._preview_json(manifest, files)
        result["secrets_match"] = secrets_match
        result["ok"] = result["compatible"] and secrets_match
        return result

    def run_scheduled(self) -> dict:
        with self.sessions() as db:
            row = self._row(db)
            enabled, interval, completed = row.enabled, row.interval_hours, row.last_completed_at
        if not enabled:
            return {"ran": False, "reason": "disabled"}
        if completed is not None and utcnow() - completed < timedelta(hours=interval):
            return {"ran": False, "reason": "not_due"}
        try:
            created = self._create("scheduled", None)
        except (OSError, ValueError) as exc:
            with self.sessions() as db:
                row = self._row(db)
                code = str(exc)
                row.last_error = code if code in {"pg_dump_failed", "pg_dump_timeout"} else type(exc).__name__
                db.commit()
            raise
        return {"ran": True, "id": created["id"]}

    def _create(self, kind: str, actor_id: str | None) -> dict:
        with self._lock():
            dump_format = "pg_custom" if self.engine.dialect.name == "postgresql" else "json_tables"
            if dump_format == "pg_custom":
                from ng.backup.postgres import dump_database
                with exported_snapshot(self.engine) as (connection, snapshot):
                    counts = postgres_table_counts(connection)
                    schema = self._schema_version(connection)
                    dump = dump_database(self.database_url, snapshot=snapshot)
            else:
                counts = table_counts(self.engine)
                schema = self._schema_version()
                dump = json_snapshot(self.engine)
            secrets = {name: self.secrets.get(name) for name in self.secrets.names()}
            payloads = {
                "database.dump": dump,
                "secrets.json": json.dumps({name: _b64(data) for name, data in secrets.items()}).encode(),
                "configuration.json": json.dumps({
                    "schema_version": schema,
                    "dump_format": dump_format,
                    "excluded": ["database_url", "tls_private_key", "letsencrypt_account", "backup_key"],
                    "protected": [name for name in PROTECTED if self.config_dir and (self.config_dir / name).is_file()],
                    "note": "A database dump is not a complete disaster-recovery copy without the backup key, TLS material, and the destination database credential.",
                }).encode(),
            }
            for name in PROTECTED:
                if self.config_dir and (self.config_dir / name).is_file():
                    data = (self.config_dir / name).read_bytes()
                    if len(data) > 1024 * 1024:
                        raise ValueError("protected_file_too_large")
                    payloads["protected/" + name] = data
            plaintext = pack(payloads, schema_version=schema, dump_format=dump_format, counts=counts,
                             consistent_counts=dump_format == "pg_custom")
            blob = seal(plaintext, ensure_key(self.key_path))
            ident = uuid.uuid4().hex
            filename = ident + ".ngbak"
            target = self.directory / filename
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(descriptor, blob)
            finally:
                os.close(descriptor)
            digest = hashlib.sha256(blob).hexdigest()
            with self.sessions() as db:
                row = BackupRecord(
                    id=ident, kind=kind, status="complete", filename=filename, sha256=digest,
                    size_bytes=len(blob), schema_version=schema, dump_format=dump_format,
                    customer_count=counts.get("customers", 0), session_count=counts.get("sessions", 0),
                    secret_count=len(secrets), created_at=utcnow(),
                )
                db.add(row)
                schedule = self._row(db)
                schedule.last_completed_at = utcnow()
                schedule.last_error = ""
                self._audit(db, actor_id, "backup.create", {"id": ident, "kind": kind, "customers": row.customer_count})
                db.commit()
                retention = schedule.retention
                view = _view(row)
            self._prune(retention)
            return view

    def _preview_json(self, manifest, files) -> dict:
        staging_path = Path(tempfile.mkdtemp(prefix="ng-restore-")) / "restore.sqlite"
        engine = make_engine("sqlite:///" + str(staging_path))
        try:
            create_schema(engine)
            restored = restore_json(engine, files["database.dump"])
            compatible = _counts_match(manifest["counts"], restored)
            return {
                "ok": compatible, "compatible": compatible, "secrets_match": False,
                "staging_database": staging_path.name, "staging_dropped": True,
                "active_database_changed": False, "counts": manifest["counts"], "staging_counts": restored,
                "excluded": manifest["excluded"], "dump_format": "json_tables",
            }
        finally:
            engine.dispose()
            staging_path.unlink(missing_ok=True)

    def _preview_postgres(self, manifest, files, staging: str) -> dict:
        url = restore_disposable(self.database_url, files["database.dump"], staging)
        engine = make_engine(url)
        try:
            from ng.migrate import migrate
            strict = manifest.get("consistent_counts") is True
            compatible = True
            if strict:
                with engine.connect() as connection:
                    restored = postgres_table_counts(connection)
                compatible = restored == manifest["counts"]
            if compatible:
                migrate(engine)
                if strict:
                    with engine.connect() as connection:
                        restored = postgres_table_counts(connection)
                        same_schema = self._schema_version(connection) == manifest["schema_version"]
                    compatible = (restored == manifest["counts"] if same_schema
                                  else _counts_match(manifest["counts"], restored))
                else:
                    restored = table_counts(engine)
                    compatible = _counts_match(manifest["counts"], restored)
            return {
                "ok": compatible, "compatible": compatible, "secrets_match": True,
                "staging_database": staging, "staging_dropped": True,
                "active_database_changed": False, "counts": manifest["counts"], "staging_counts": restored,
                "excluded": manifest["excluded"], "dump_format": "pg_custom",
            }
        finally:
            engine.dispose()
            drop_disposable(self.database_url, staging)

    def _open(self, backup_id: str):
        record, path = self._record_path(backup_id)
        blob = path.read_bytes()
        if hashlib.sha256(blob).hexdigest() != record.sha256:
            raise ValueError("backup_integrity_failed")
        return unpack(open_seal(blob, ensure_key(self.key_path)))

    def _record_path(self, backup_id: str):
        if len(backup_id) != 32 or any(char not in "0123456789abcdef" for char in backup_id):
            raise ValueError("backup_missing")
        with self.sessions() as db:
            record = db.get(BackupRecord, backup_id)
            if record is None:
                raise ValueError("backup_missing")
            path = self.directory / record.filename
            if not path.is_file():
                raise ValueError("backup_missing")
            db.expunge(record)
            return record, path

    def _schema_version(self, connection=None) -> str:
        if connection is not None:
            return connection.scalar(select(SchemaMeta.value).where(SchemaMeta.key == "schema_version")) or SCHEMA
        with self.sessions() as db:
            row = db.get(SchemaMeta, "schema_version")
            return row.value if row is not None else SCHEMA

    def _row(self, db: Session) -> BackupSchedule:
        row = db.get(BackupSchedule, "default")
        if row is None:
            row = BackupSchedule(id="default", enabled=0, interval_hours=24, retention=14, last_error="")
            db.add(row)
            db.flush()
        return row

    def _secrets_match(self, files) -> bool:
        encoded = json.loads(files["secrets.json"])
        if set(encoded) != set(self.secrets.names()):
            return False
        return all(_unb64(value) == self.secrets.get(name) for name, value in encoded.items())

    def _permit(self, actor, permission: str) -> None:
        """A backup holds the WHOLE database: every ISP's customers, password hashes and the secret store. It belongs to no ISP, so the permission alone is not enough: an administrator
        limited to one ISP never operates, lists, verifies or downloads one, whatever it was granted. The Owner (and a GOD administrator) always may; an administrator with no ISP
        limit may only with an explicit `backups.*` grant from the Owner."""
        if self.directory_service is None or actor is None:
            raise Denied("permission")
        self.directory_service._check(actor, permission, None)      # permission AND no ISP limit: the same rule every resource that belongs to no ISP already uses

    def _audit(self, db, actor_id, action, detail) -> None:
        db.add(AuditEvent(id=str(uuid.uuid4()), actor_id=actor_id, action=action, target_type="backup",
                          target_id=detail.get("id"), detail=json.dumps(detail), created_at=utcnow()))

    def _prune(self, retention: int) -> None:
        with self.sessions() as db:
            rows = db.scalars(select(BackupRecord).where(BackupRecord.kind.in_(("manual", "scheduled"))).order_by(BackupRecord.created_at.desc())).all()
            for row in rows[retention:]:
                path = self.directory / row.filename
                path.unlink(missing_ok=True)
                db.delete(row)
            db.commit()

    def _lock(self):
        return _Lock(self.directory / ".lock")


class _Lock:
    def __init__(self, path: Path):
        self.path = path
        self.descriptor = None

    def __enter__(self):
        try:
            self.descriptor = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise ValueError("backup_busy") from exc
        return self

    def __exit__(self, *_args):
        if self.descriptor is not None:
            os.close(self.descriptor)
        self.path.unlink(missing_ok=True)


# Legacy manifests were produced before shared snapshots. Keep their compatibility
# rules and the existing post-migration comparison. New dumps are checked table by
# table before migration, including these tables.
VOLATILE_TABLES = frozenset({"schema_migrations", "ops_runs", "ops_locks", "ops_alerts", "telegram_remote_commands", "telegram_webhook_updates"})


def _counts_match(manifest_counts: dict, restored: dict) -> bool:
    volatile = VOLATILE_TABLES
    for key, value in manifest_counts.items():
        if key in volatile:
            continue
        if restored.get(key) != value:
            return False
    for key, value in restored.items():
        if key in manifest_counts or key in volatile:
            continue
        if value != 0:
            return False
    return True


def _view(row: BackupRecord) -> dict:
    return {
        "id": row.id, "kind": row.kind, "status": row.status, "sha256": row.sha256,
        "size_bytes": row.size_bytes, "schema_version": row.schema_version, "dump_format": row.dump_format,
        "customer_count": row.customer_count, "session_count": row.session_count,
        "secret_count": row.secret_count, "encrypted": row.kind not in {"dump", "pre_restore"},
        "filename": row.filename if row.kind in {"dump", "pre_restore"} else None,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _schedule_view(row: BackupSchedule) -> dict:
    return {
        "enabled": bool(row.enabled), "interval_hours": row.interval_hours, "retention": row.retention,
        "last_completed_at": row.last_completed_at.isoformat() if row.last_completed_at else None,
        "last_error": row.last_error,
        "active_overwrite": False,
    }


def _b64(data: bytes) -> str:
    import base64
    return base64.b64encode(data).decode()


def _unb64(value: str) -> bytes:
    import base64
    return base64.b64decode(value)
