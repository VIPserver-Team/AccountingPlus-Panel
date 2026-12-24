"""Native AccountingPlus `.dump` backups (PostgreSQL custom format) and the Owner-only restore workflow.

Create:   `pg_dump -Fc` of the database only. The file name carries the UTC date and time and the schema version. A metadata record
          (no credentials) says what the file is. The file is not encrypted: it holds password hashes and customer data, so it is
          stored mode 0600, served only to the signed-in Owner, and does NOT contain the secret store (the encrypted `.ngbak`
          backup is the complete one).
Restore:  1. stage a file (uploaded or one of our own dumps) and inspect its table of contents - nothing is executed;
          2. preview: restore it into an ISOLATED database, bring it to the current schema, check counts, referential integrity,
             the single Owner and the secret references, then drop the isolated database;
          3. apply (explicit Owner confirmation bound to the file's checksum): verify again, enter maintenance, take a safety dump,
             then swap databases by rename so the previous database is kept for rollback; verify the new one and roll back by
             itself if anything is wrong.
An IBSng archive is never restored here: it is recognised and sent to the IBSng importer.
"""

import hashlib
import json
import os
import shutil
import time
import uuid
from datetime import timedelta
from pathlib import Path

from sqlalchemy import inspect as sa_inspect, select, text

from ng.backup import dumpfile, postgres as pgmod
from ng.backup.archive import COMPATIBLE
from ng.backup.snapshot import table_counts
from ng.db import make_engine
from ng.domain.rbac import Denied
from ng.models import AuditEvent, BackupRecord, Base
from ng.timeutil import utcnow

CONFIRM = "restore-production"
MAX_DUMP = 2 * 1024 ** 3
KEEP_DUMPS = 10
KEY_TABLES = ("customers", "resellers", "groups", "admins", "nas", "audit_events", "import_links")
APP_ROOT = Path(__file__).resolve().parents[3]


def app_revision() -> str:
    try:
        return str(json.loads((APP_ROOT / "DEPLOYED_REVISION").read_text()).get("commit", ""))[:12]
    except (OSError, ValueError, AttributeError):
        return ""


def file_sha256(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fk_problems(engine) -> list[str]:
    """Rows whose foreign key points at nothing, found from the schema itself (works on PostgreSQL and SQLite)."""
    problems = []
    inspector = sa_inspect(engine)
    with engine.connect() as connection:
        for table in inspector.get_table_names():
            for fk in inspector.get_foreign_keys(table):
                if not fk.get("referred_table") or len(fk["constrained_columns"]) != 1:
                    continue
                col, parent, pcol = fk["constrained_columns"][0], fk["referred_table"], fk["referred_columns"][0]
                count = connection.execute(text(
                    f'SELECT count(*) FROM "{table}" c WHERE c."{col}" IS NOT NULL AND NOT EXISTS (SELECT 1 FROM "{parent}" p WHERE p."{pcol}" = c."{col}")')).scalar()
                if count:
                    problems.append(f"{table}.{col}->{parent}:{count}")
    return problems


def secret_refs(engine) -> set[str]:
    refs = set()
    names = set(sa_inspect(engine).get_table_names())
    with engine.connect() as connection:
        for table in Base.metadata.sorted_tables:
            if table.name not in names:
                continue
            for column in table.columns:
                if column.name.endswith("_ref") and column.name not in {"inbound_ref"}:
                    refs |= {r[0] for r in connection.execute(text(f'SELECT DISTINCT "{column.name}" FROM "{table.name}" WHERE "{column.name}" IS NOT NULL')).all() if r[0]}
    return refs


class DumpRestoreMixin:
    pg = pgmod                      # replaceable in tests
    maintenance = None              # a threading.Event the API consults; set while a restore swaps databases

    # ---- plumbing

    def _owner(self, actor) -> None:
        if actor is None or getattr(actor, "role", "") != "owner":
            raise Denied("owner_only")

    def _postgres(self) -> bool:
        return self.engine.dialect.name == "postgresql" or self.pg is not pgmod

    def _restore_dir(self) -> Path:
        path = self.directory / "restore"
        path.mkdir(mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
        return path

    def _stage_paths(self, stage_id: str) -> tuple[Path, Path]:
        if len(stage_id) != 32 or any(c not in "0123456789abcdef" for c in stage_id):
            raise ValueError("restore_missing")
        base = self._restore_dir()
        return base / (stage_id + ".dump"), base / (stage_id + ".json")

    def _stage_meta(self, stage_id: str) -> tuple[dict, Path]:
        dump, meta = self._stage_paths(stage_id)
        if not dump.is_file() or not meta.is_file():
            raise ValueError("restore_missing")
        data = json.loads(meta.read_text())
        if file_sha256(dump) != data["sha256"]:
            raise ValueError("backup_integrity_failed")
        return data, dump

    def _write_meta(self, stage_id: str, data: dict) -> None:
        _, meta = self._stage_paths(stage_id)
        tmp = meta.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, sort_keys=True))
        os.chmod(tmp, 0o600)
        os.replace(tmp, meta)

    @staticmethod
    def _public(info: dict) -> dict:
        return {k: v for k, v in info.items() if not k.startswith("_")}

    # ---- the native dump

    def create_dump(self, actor, kind: str = "dump") -> dict:
        self._owner(actor)
        if not self._postgres():
            raise ValueError("dump_requires_postgresql")
        if kind not in {"dump", "pre_restore"}:
            raise ValueError("backup_kind")
        with self._lock():
            partial = None
            try:
                with self.pg.exported_snapshot(self.engine) as (connection, snapshot):
                    counts = table_counts(connection)
                    schema = self._schema_version(connection)
                    stamp = utcnow().strftime("%Y%m%d_%H%M%S")
                    name = f"accountingplus_{'prerestore_' if kind == 'pre_restore' else ''}{stamp}_s{schema}.dump"
                    target = self.directory / name
                    if target.exists():
                        name = name.replace(".dump", "_" + uuid.uuid4().hex[:4] + ".dump")
                        target = self.directory / name
                    partial = self.directory / (name + ".partial")
                    self.pg.dump_to_file(self.database_url, str(partial), snapshot=snapshot)
                info = dumpfile.inspect(partial, self.pg.list_archive)
                problems = dumpfile.native_problems(info)
                if problems:
                    raise ValueError(problems[0])
                os.chmod(partial, 0o600)
                os.replace(partial, target)
            finally:
                if partial is not None:
                    partial.unlink(missing_ok=True)
            digest, size = file_sha256(target), target.stat().st_size
            ident = uuid.uuid4().hex
            meta = {
                "product": "AccountingPlus", "filename": name, "created_at": utcnow().isoformat(), "kind": kind,
                "schema_version": schema, "app_revision": app_revision(), "dump_format": "pg_custom",
                "archive_version": info["archive_version"], "server_version": info["server_version"], "pg_dump_version": info["pg_dump_version"],
                "sha256": digest, "size_bytes": size, "tables": len(info["tables"]), "counts": {k: counts.get(k, 0) for k in KEY_TABLES},
                "contains": "database data and schema only", "excludes": ["secret store", "configuration", "TLS material", "database credentials"],
                "encrypted": False, "restore_with": "AccountingPlus Backup & Restore (Owner), or pg_restore into an empty database",
            }
            (self.directory / (name + ".json")).write_text(json.dumps(meta, indent=2, sort_keys=True))
            os.chmod(self.directory / (name + ".json"), 0o600)
            with self.sessions() as db:
                row = BackupRecord(id=ident, kind=kind, status="complete", filename=name, sha256=digest, size_bytes=size, schema_version=schema,
                                   dump_format="pg_custom", customer_count=counts.get("customers", 0), session_count=counts.get("sessions", 0),
                                   secret_count=0, created_at=utcnow())
                db.add(row)
                self._audit(db, actor.id, "backup.dump" if kind == "dump" else "backup.prerestore_dump", {"id": ident, "filename": name, "customers": row.customer_count})
                db.commit()
                view = self._dump_view(row, meta)
            self._prune_dumps()
            return view

    def _dump_view(self, row: BackupRecord, meta: dict | None = None) -> dict:
        from ng.backup.service import _view
        out = _view(row)
        out.update(filename=row.filename, encrypted=False, includes_secrets=False, download_name=row.filename)
        if meta:
            out["counts"] = meta.get("counts", {})
        return out

    def _prune_dumps(self) -> None:
        with self.sessions() as db:
            rows = db.scalars(select(BackupRecord).where(BackupRecord.kind == "dump").order_by(BackupRecord.created_at.desc())).all()
            for row in rows[KEEP_DUMPS:]:
                (self.directory / row.filename).unlink(missing_ok=True)
                (self.directory / (row.filename + ".json")).unlink(missing_ok=True)
                db.delete(row)
            db.commit()

    def dump_metadata(self, actor, backup_id: str) -> dict:
        self._owner(actor)
        record, path = self._record_path(backup_id)
        if record.kind not in {"dump", "pre_restore"}:
            raise ValueError("backup_not_dump")
        meta = json.loads((self.directory / (record.filename + ".json")).read_text())
        return {**meta, "id": record.id, "sha256_matches": file_sha256(path) == record.sha256}

    def verify_dump(self, record: BackupRecord, path: Path) -> dict:
        if file_sha256(path) != record.sha256:
            raise ValueError("backup_integrity_failed")
        info = dumpfile.inspect(path, self.pg.list_archive)
        problems = dumpfile.native_problems(info)
        if problems:
            raise ValueError(problems[0])
        meta_path = self.directory / (record.filename + ".json")
        meta = json.loads(meta_path.read_text()) if meta_path.is_file() else {}
        return {"ok": True, "id": record.id, "schema_version": record.schema_version, "dump_format": "pg_custom", "sha256": record.sha256,
                "archive_version": info["archive_version"], "tables": len(info["tables"]), "counts": meta.get("counts", {}), "excluded": meta.get("excludes", [])}

    # ---- staging and inspection

    def restore_stage(self, actor, source_path: str, filename: str, origin: str = "upload") -> dict:
        """Take a file that is already on this server (the upload was streamed into `source_path`) and decide whether it can be restored."""
        self._owner(actor)
        src = Path(source_path)
        try:
            if src.stat().st_size > MAX_DUMP or src.stat().st_size < 64:
                raise ValueError("dump_size_invalid")
            info = dumpfile.inspect(src, self.pg.list_archive)
            problems = dumpfile.native_problems(info)
            if problems:
                raise ValueError(problems[0])
            stage_id = uuid.uuid4().hex
            dump, _ = self._stage_paths(stage_id)
            shutil.move(str(src), str(dump))
            os.chmod(dump, 0o600)
        finally:
            src.unlink(missing_ok=True)
        data = {"id": stage_id, "filename": os.path.basename(filename or "backup.dump")[:120], "sha256": file_sha256(dump), "size_bytes": dump.stat().st_size,
                "staged_at": utcnow().isoformat(), "origin": origin, "inspection": self._public(info), "preview": None}
        self._write_meta(stage_id, data)
        with self.sessions() as db:
            self._audit(db, actor.id, "restore.stage", {"id": stage_id, "filename": data["filename"], "sha256": data["sha256"][:12]})
            db.commit()
        return self._stage_view(data)

    def restore_stage_from_backup(self, actor, backup_id: str) -> dict:
        self._owner(actor)
        record, path = self._record_path(backup_id)
        if record.kind not in {"dump", "pre_restore"}:
            raise ValueError("backup_not_dump")
        if file_sha256(path) != record.sha256:
            raise ValueError("backup_integrity_failed")
        copy = self._restore_dir() / ("copy-" + uuid.uuid4().hex)
        shutil.copyfile(path, copy)
        return self.restore_stage(actor, str(copy), record.filename, origin="backup:" + record.id)

    def restore_status(self, actor, stage_id: str) -> dict:
        self._owner(actor)
        data, _ = self._stage_meta(stage_id)
        return self._stage_view(data)

    def _stage_view(self, data: dict) -> dict:
        view = {k: data[k] for k in ("id", "filename", "sha256", "size_bytes", "staged_at", "origin", "inspection")}
        view["preview"] = data.get("preview")
        view["confirm"] = {"phrase": CONFIRM, "token": data["sha256"][:8]}
        view["ready_to_apply"] = bool(data.get("preview") and data["preview"].get("ok"))
        return view

    # ---- the isolated rehearsal

    def _examine(self, url: str, expect_counts: dict | None = None) -> dict:
        """Open the isolated copy, bring it to the current schema and look at it. Returns facts and the problems found."""
        from ng.migrate import HEAD, migrate
        engine = make_engine(url)
        try:
            with engine.connect() as connection:
                row = connection.execute(text("SELECT value FROM schema_meta WHERE key='schema_version'")).first()
            recorded = row[0] if row else ""
            problems = []
            if recorded not in COMPATIBLE:
                problems.append("backup_incompatible")
            elif int(recorded) > int(HEAD):
                problems.append("backup_newer_than_application")
            if problems:
                return {"schema_in_file": recorded, "schema_now": HEAD, "migrated": False, "problems": problems, "counts": {}}
            migrate(engine)                                          # forward only: the file is brought to the schema this application runs
            counts = table_counts(engine)
            with engine.connect() as connection:
                owners = connection.execute(text("SELECT count(*) FROM admins WHERE role='owner' AND status='active'")).scalar()
            orphans = fk_problems(engine)
            wanted = secret_refs(engine)
            missing = len(wanted - set(self.secrets.names()))
            if owners != 1:
                problems.append("owner_missing_or_ambiguous")
            if orphans:
                problems.append("referential_integrity")
            if expect_counts is not None and {k: counts.get(k) for k in KEY_TABLES} != {k: expect_counts.get(k) for k in KEY_TABLES}:
                problems.append("staging_changed_between_checks")
            return {"schema_in_file": recorded, "schema_now": HEAD, "migrated": True, "counts": counts, "owner_logins": owners,
                    "integrity_problems": orphans[:20], "secret_refs": len(wanted), "secret_refs_missing": missing, "problems": problems}
        finally:
            engine.dispose()

    def restore_preview(self, actor, stage_id: str) -> dict:
        self._owner(actor)
        if not self._postgres():
            raise ValueError("restore_requires_postgresql")
        data, dump = self._stage_meta(stage_id)
        staging = "vpnplus_restore_" + stage_id[:16]
        url = self.pg.restore_path(self.database_url, str(dump), staging)
        try:
            facts = self._examine(url)
        finally:
            self.pg.drop_disposable(self.database_url, staging)
        live = table_counts(self.engine)
        privileges = self.pg.can_replace(self.database_url) if self.pg is pgmod else {"create_database": True, "owns_database": True}
        problems = list(facts["problems"])
        if not (privileges["create_database"] and privileges["owns_database"]):
            problems.append("restore_privileges_missing")
        diff = {k: {"now": live.get(k, 0), "after": facts["counts"].get(k, 0)} for k in KEY_TABLES} if facts["counts"] else {}
        preview = {"ok": not problems, "problems": problems, "previewed_at": utcnow().isoformat(), "staging_database": staging, "staging_dropped": True,
                   "active_database_changed": False, "schema": {"in_file": facts["schema_in_file"], "now": facts["schema_now"], "migrated_forward": facts.get("migrated", False)},
                   "counts_after": {k: facts["counts"].get(k, 0) for k in KEY_TABLES} if facts["counts"] else {}, "diff": diff,
                   "owner_logins": facts.get("owner_logins"), "integrity_problems": facts.get("integrity_problems", []),
                   "secret_refs": facts.get("secret_refs"), "secret_refs_missing": facts.get("secret_refs_missing"),
                   "privileges": privileges, "will_end_sessions": "every signed-in session saved after this file was made",
                   "keeps_previous_database": True}
        data["preview"] = preview
        data["preview_counts"] = {k: facts["counts"].get(k) for k in KEY_TABLES} if facts["counts"] else {}
        self._write_meta(stage_id, data)
        with self.sessions() as db:
            self._audit(db, actor.id, "restore.preview", {"id": stage_id, "ok": preview["ok"], "problems": problems})
            db.commit()
        return self._stage_view(data)

    # ---- the production replacement

    def restore_apply(self, actor, stage_id: str, confirm: str, token: str, acknowledge_missing_secrets: bool = False) -> dict:
        self._owner(actor)
        if not self._postgres():
            raise ValueError("restore_requires_postgresql")
        data, dump = self._stage_meta(stage_id)
        preview = data.get("preview")
        if not preview or not preview.get("ok"):
            raise ValueError("restore_preview_required")
        if confirm != CONFIRM or token != data["sha256"][:8]:
            raise ValueError("restore_confirmation_mismatch")
        if preview.get("secret_refs_missing") and not acknowledge_missing_secrets:
            raise ValueError("restore_secrets_missing")
        started = time.monotonic()
        staging = "vpnplus_restore_" + stage_id[:16]
        retained = "vpnplus_prerestore_" + uuid.uuid4().hex[:16]
        with self._restore_lock():
            url = self.pg.restore_path(self.database_url, str(dump), staging)
            try:
                facts = self._examine(url, expect_counts=data.get("preview_counts"))
                if facts["problems"]:
                    raise ValueError(facts["problems"][0])
                expected = {k: facts["counts"].get(k) for k in KEY_TABLES}
                if self.maintenance is not None:
                    self.maintenance.set()
                try:
                    safety = self.create_dump(actor, kind="pre_restore")            # the offline copy of what is about to be replaced
                    self.engine.dispose()
                    self.pg.swap_databases(self.database_url, staging, retained)
                    staging = None
                    self.engine.dispose()
                    try:
                        check = make_engine(self.database_url)
                        try:
                            now = table_counts(check)
                            with check.connect() as connection:
                                version = connection.execute(text("SELECT value FROM schema_meta WHERE key='schema_version'")).scalar()
                        finally:
                            check.dispose()
                        if {k: now.get(k) for k in KEY_TABLES} != expected or version != facts["schema_now"]:
                            raise ValueError("restore_verification_failed")
                    except Exception:
                        self.pg.swap_databases(self.database_url, retained, "vpnplus_prerestore_" + uuid.uuid4().hex[:16])      # put the previous database back
                        self.engine.dispose()
                        raise
                    with self.sessions() as db:                                      # the safety dump is a file we made after the file's time: list it in the restored database
                        db.merge(BackupRecord(id=safety["id"], kind="pre_restore", status="complete", filename=safety["filename"], sha256=safety["sha256"],
                                              size_bytes=safety["size_bytes"], schema_version=safety["schema_version"], dump_format="pg_custom",
                                              customer_count=safety["customer_count"], session_count=safety["session_count"], secret_count=0, created_at=utcnow()))
                        self._audit(db, actor.id, "restore.apply", {"id": stage_id, "file": data["filename"], "sha256": data["sha256"][:12], "previous_database": retained,
                                                                      "safety_dump": safety["filename"], "counts": expected})
                        db.commit()
                finally:
                    if self.maintenance is not None:
                        self.maintenance.clear()
            finally:
                if staging:
                    try:
                        self.pg.drop_disposable(self.database_url, staging)
                    except ValueError:
                        pass
        return {"ok": True, "previous_database": retained, "safety_dump": safety["filename"], "safety_dump_id": safety["id"], "counts": expected,
                "schema_version": facts["schema_now"], "seconds": round(time.monotonic() - started, 1),
                "sessions_reset": True, "next": "Sign in again. The previous database is kept for rollback until you delete it."}

    def restore_rollback(self, actor, retained: str, confirm: str) -> dict:
        self._owner(actor)
        if not self._postgres():
            raise ValueError("restore_requires_postgresql")
        if confirm != CONFIRM:
            raise ValueError("restore_confirmation_mismatch")
        if retained not in self.pg.retained_databases(self.database_url):
            raise ValueError("retained_missing")
        again = "vpnplus_prerestore_" + uuid.uuid4().hex[:16]
        with self._restore_lock():
            if self.maintenance is not None:
                self.maintenance.set()
            try:
                self.engine.dispose()
                self.pg.swap_databases(self.database_url, retained, again)
                self.engine.dispose()
                with self.sessions() as db:
                    self._audit(db, actor.id, "restore.rollback", {"restored_database": retained, "replaced_database_kept_as": again})
                    db.commit()
            finally:
                if self.maintenance is not None:
                    self.maintenance.clear()
        return {"ok": True, "replaced_database_kept_as": again, "sessions_reset": True}

    def restore_retained(self, actor) -> list[str]:
        self._owner(actor)
        return self.pg.retained_databases(self.database_url) if self._postgres() else []

    def restore_discard(self, actor, retained: str, confirm: str) -> dict:
        self._owner(actor)
        if confirm != CONFIRM:
            raise ValueError("restore_confirmation_mismatch")
        if retained not in self.pg.retained_databases(self.database_url):
            raise ValueError("retained_missing")
        self.pg.drop_disposable(self.database_url, retained, pgmod.RETAINED)
        with self.sessions() as db:
            self._audit(db, actor.id, "restore.discard", {"database": retained})
            db.commit()
        return {"ok": True}

    def _restore_lock(self):
        from ng.backup.service import _Lock
        lock = _Lock(self.directory / ".restore.lock")
        return lock
