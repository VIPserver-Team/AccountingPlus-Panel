"""Native RADIUS data path: PostgreSQL functions FreeRADIUS calls directly (native.sql), plus what keeps them fed.

The management API is not on the per-packet path. It still owns the data: whatever changes a customer's NT hash also writes
`radius_credentials` in the same transaction (attach_credential_sync), the router monitor publishes its evidence to
`radius_router_evidence`, and API start-up publishes the interim and lease settings the functions read.
"""
import hashlib
import json
import logging
import time
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import event, inspect, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm.attributes import get_history

from ng.models import Customer, RadiusCredential, RadiusNativeSetting, RadiusRouterEvidence
from ng.timeutil import utcnow

log = logging.getLogger(__name__)

SQL_PATH = Path(__file__).with_name("native.sql")
ROLE = "freerad"          # the FreeRADIUS OS user: peer authentication over the local socket, no password to keep
# What the FreeRADIUS role may call. Everything else in schema ng_radius stays private to the owner.
ENTRY_POINTS = (
    "accounting(text, text, text, text, text, text, text, text, text, text, text, text, text, text, text, text, text, text, text, text)",
    "authorize(text, text, text, text, text)",
    "admit(text, text, text, text, text, text, text, text, text)",
    "reject(text, text, text, text, text)",
    "health()",
)


def sql_text(schema: str) -> str:
    return SQL_PATH.read_text().replace("@APP_SCHEMA@", schema)


def sql_digest() -> str:
    return hashlib.sha256(SQL_PATH.read_bytes()).hexdigest()


def install(connection) -> bool:
    """(Re)create schema ng_radius when native.sql changed. PostgreSQL only; the caller holds the schema-write lock. Returns True when it installed."""
    if connection.dialect.name != "postgresql":
        return False
    digest = sql_digest()
    # The installed digest is the schema's comment, not a row: a migration adds no rows (the deploy rehearsal compares row counts).
    current = connection.execute(text("SELECT obj_description(oid, 'pg_namespace') FROM pg_namespace WHERE nspname = 'ng_radius'")).scalar()
    present = connection.execute(text("SELECT to_regprocedure('ng_radius.version()') IS NOT NULL")).scalar()
    if current == digest and present:
        # unchanged code, but a restore made with --no-acl drops every grant: re-assert them on every start (idempotent, a few statements)
        connection.exec_driver_sql("REVOKE ALL ON SCHEMA ng_radius FROM PUBLIC")
        connection.exec_driver_sql("REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA ng_radius FROM PUBLIC")
        grant(connection)
        return False
    schema = connection.execute(text("SELECT quote_ident(current_schema())")).scalar()
    connection.exec_driver_sql("DROP SCHEMA IF EXISTS ng_radius CASCADE")
    raw = connection.connection.driver_connection
    with raw.cursor() as cursor:
        cursor.execute(sql_text(schema))
    connection.exec_driver_sql("REVOKE ALL ON SCHEMA ng_radius FROM PUBLIC")
    connection.exec_driver_sql("REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA ng_radius FROM PUBLIC")
    grant(connection)
    connection.exec_driver_sql(f"COMMENT ON SCHEMA ng_radius IS '{digest}'")          # hex digest: no quoting concern
    return True


def grant(connection) -> bool:
    """Let the FreeRADIUS login role call the entry points, nothing else. The role itself is created by the installer (it needs CREATEROLE)."""
    exists = connection.execute(text("SELECT 1 FROM pg_roles WHERE rolname = :role"), {"role": ROLE}).scalar()
    if not exists:
        return False
    connection.exec_driver_sql(f"GRANT USAGE ON SCHEMA ng_radius TO {ROLE}")
    for signature in ENTRY_POINTS:
        connection.exec_driver_sql(f"GRANT EXECUTE ON FUNCTION ng_radius.{signature} TO {ROLE}")
    return True


def _put(connection, key: str, value: str) -> None:
    if connection.dialect.name == "postgresql":
        connection.execute(pg_insert(RadiusNativeSetting.__table__).values(key=key, value=value)
                           .on_conflict_do_update(index_elements=["key"], set_={"value": value}))
        return
    connection.execute(text("DELETE FROM radius_native_settings WHERE key = :key"), {"key": key})
    connection.execute(text("INSERT INTO radius_native_settings (key, value) VALUES (:key, :value)"), {"key": key, "value": value})


def publish_settings(engine, *, interim_seconds: int, lease_ttl_seconds: int, receipt_retention_hours: int = 48) -> None:
    """The functions read these instead of a second configuration file: the API's NG_INTERIM_SECONDS and NG_LEASE_TTL_SECONDS stay the one source."""
    with engine.begin() as connection:
        if not inspect(connection).has_table("radius_native_settings"):
            return
        _put(connection, "interim_seconds", str(int(interim_seconds)))
        _put(connection, "lease_ttl_seconds", str(int(lease_ttl_seconds)))
        _put(connection, "receipt_retention_hours", str(int(receipt_retention_hours)))


# ---- credentials

def attach_credential_sync(session_factory, secrets) -> None:
    """Every flush that gives a customer a new NT hash reference writes the matching radius_credentials row in the same transaction,
    so FreeRADIUS never sees a password change later than the panel does. The agent's reconcile is only the safety net."""

    @event.listens_for(session_factory, "before_flush")
    def _sync(session, _context, _instances):
        changed = [obj for obj in list(session.new) + list(session.dirty)
                   if isinstance(obj, Customer) and obj.nt_hash_ref and (obj in session.new or get_history(obj, "nt_hash_ref").has_changes())]
        if not changed:
            return
        with session.no_autoflush:
            for customer in changed:
                try:
                    value = secrets.get(customer.nt_hash_ref)
                except KeyError:
                    continue
                if len(value) != 16:
                    continue
                row = session.get(RadiusCredential, customer.id)
                if row is None:
                    session.add(RadiusCredential(customer_id=customer.id, nt_hash_ref=customer.nt_hash_ref, nt_hash=bytes(value), updated_at=utcnow()))
                else:
                    row.nt_hash_ref, row.nt_hash, row.updated_at = customer.nt_hash_ref, bytes(value), utcnow()


def reconcile_credentials(sessions, secrets, limit: int = 5000) -> dict:
    """Write the credential of every customer whose row is missing or names another reference (a backfill, or anything that bypassed the ORM)."""
    with sessions() as db:
        rows = db.execute(
            select(Customer.id, Customer.nt_hash_ref)
            .outerjoin(RadiusCredential, RadiusCredential.customer_id == Customer.id)
            .where((RadiusCredential.customer_id.is_(None)) | (RadiusCredential.nt_hash_ref != Customer.nt_hash_ref))
            .limit(limit)).all()
    written = missing = 0
    for customer_id, ref in rows:
        try:
            value = secrets.get(ref)
        except KeyError:
            missing += 1
            continue
        if len(value) != 16:
            missing += 1
            continue
        with sessions() as db, db.begin():
            current = db.scalar(select(Customer.nt_hash_ref).where(Customer.id == customer_id).with_for_update())
            if current != ref:
                continue                                   # changed meanwhile; its own flush wrote the new row
            row = db.get(RadiusCredential, customer_id)
            if row is None:
                db.add(RadiusCredential(customer_id=customer_id, nt_hash_ref=ref, nt_hash=bytes(value), updated_at=utcnow()))
            else:
                row.nt_hash_ref, row.nt_hash, row.updated_at = ref, bytes(value), utcnow()
            written += 1
    return {"checked": len(rows), "written": written, "missing_secret": missing}


# ---- router evidence (the lease veto)

def publish_router_evidence(sessions, nas_id: str, evidence: dict) -> None:
    """The last good read of a router's active list, for ng_radius.router_lists (engine lease veto). Failure only costs the veto, never the read."""
    try:
        with sessions() as db, db.begin():
            row = db.get(RadiusRouterEvidence, nas_id)
            ids, names = json.dumps(dict(evidence["ids"])), json.dumps(sorted(evidence["names"]))
            if row is None:
                db.add(RadiusRouterEvidence(nas_id=nas_id, read_at=evidence["at"], ids=ids, names=names))
            else:
                row.read_at, row.ids, row.names = evidence["at"], ids, names
    except Exception:                                       # noqa: BLE001 - optional evidence
        log.exception("router evidence could not be published for the native RADIUS path")


def audit_credentials(sessions, secrets, argon_sample: int = 300) -> dict:
    """Read-only evidence for verifying PAP against the NT hash: for every customer whose original password is recoverable, the NT hash
    must be MD4 of that password, and (for a random sample, Argon2 is slow) the Argon2 hash must accept it too. Counts only; nothing printed
    or written that names a customer or a credential."""
    import random

    from ng.domain.credentials import read_password
    from ng.models import CustomerCredential
    from ng.security.md4 import md4
    from ng.security.passwords import verify_password

    out = {"customers": 0, "nt_missing": 0, "recoverable": 0, "nt_matches_password": 0, "nt_differs_from_password": 0,
           "argon_checked": 0, "argon_accepts": 0, "argon_refuses": 0, "unrecoverable": 0}
    with sessions() as db:
        rows = db.execute(select(Customer.id, Customer.nt_hash_ref, Customer.password_hash, CustomerCredential)
                          .outerjoin(CustomerCredential, CustomerCredential.customer_id == Customer.id)).all()
    picked = set(random.Random(7).sample(range(len(rows)), min(argon_sample, len(rows))))
    for index, (customer_id, ref, password_hash, credential) in enumerate(rows):
        out["customers"] += 1
        try:
            nt = secrets.get(ref)
        except KeyError:
            out["nt_missing"] += 1
            continue
        try:
            password = read_password(secrets, credential)
        except KeyError:
            password = None
        if password is None:
            out["unrecoverable"] += 1
            continue
        out["recoverable"] += 1
        if md4(password.encode("utf-16-le")) == nt:
            out["nt_matches_password"] += 1
        else:
            out["nt_differs_from_password"] += 1
        if index in picked:
            out["argon_checked"] += 1
            out["argon_accepts" if verify_password(password_hash, password) else "argon_refuses"] += 1
    return out


# ---- packet receipt retention

RETENTION_MARGIN = timedelta(hours=1)


def retention_hours(engine, default: int = 48) -> int:
    with engine.connect() as connection:
        value = connection.execute(text("SELECT value FROM radius_native_settings WHERE key = 'receipt_retention_hours'")).scalar()
    return int(value) if value else default


def prune_receipts(engine, hours: int, *, batch: int = 1000, max_seconds: float = 150.0, rate: float | None = 2000.0,
                   dry_run: bool = False, clock=utcnow) -> dict:
    """Delete packet receipts received more than `hours` + 1 h ago, oldest first, `batch` rows per short transaction, for at most
    `max_seconds` (the next run continues), at most `rate` rows a second: an unthrottled sweep of a two-million-row backlog wrote 620 MiB
    of WAL in two minutes and the checkpoint it forced stalled live accounting commits on the TEST host's disk. Steady state needs only
    the insert rate (about 250 rows/s at 5,000 sessions with a 20 s Interim); 2,000 rows/s also drains a backlog. Only receipts
    are deleted; usage, sessions and audit rows are never touched. The run is recorded in radius_native_settings.receipt_retention.

    First the watermark `receipts_swept_before` moves to the cutoff, under the exclusive side of the lock every accounting packet holds
    shared: packets already in flight finish with the old value, every later one sees the new value before any receipt is deleted.
    Both paths then acknowledge and ignore an event older than the watermark (it could be a duplicate whose receipt is gone)."""
    if hours < 24:
        raise ValueError("receipt_retention_hours")
    cutoff = clock() - timedelta(hours=hours) - RETENTION_MARGIN
    started, deleted, batches = time.monotonic(), 0, 0
    if dry_run:
        with engine.connect() as connection:
            due = connection.execute(text("SELECT count(*) FROM packet_receipts WHERE received_at < :cutoff"), {"cutoff": cutoff}).scalar()
        return {"dry_run": True, "cutoff": cutoff.isoformat(), "would_delete": int(due)}
    with engine.begin() as connection:
        if connection.dialect.name == "postgresql":
            connection.execute(text("SELECT pg_advisory_xact_lock(1670405744, 2)"))
        current = connection.execute(text("SELECT value FROM radius_native_settings WHERE key = 'receipts_swept_before'")).scalar()
        if current is None or datetime.fromisoformat(current) < cutoff:
            _put(connection, "receipts_swept_before", cutoff.isoformat())
    sweep = text("DELETE FROM packet_receipts WHERE fingerprint IN (SELECT fingerprint FROM packet_receipts WHERE received_at < :cutoff "
                 "ORDER BY received_at LIMIT :batch)")
    while True:
        began = time.monotonic()
        with engine.begin() as connection:
            count = connection.execute(sweep, {"cutoff": cutoff, "batch": batch}).rowcount
        deleted, batches = deleted + count, batches + 1
        if count < batch or time.monotonic() - started >= max_seconds:
            break
        if rate:
            time.sleep(max(0.0, count / rate - (time.monotonic() - began)))
    with engine.begin() as connection:
        oldest = connection.execute(text("SELECT min(received_at) FROM packet_receipts")).scalar()
        record = {"at": clock().isoformat(), "cutoff": cutoff.isoformat(), "deleted": deleted, "batches": batches,
                  "seconds": round(time.monotonic() - started, 2), "backlog_left": count == batch,
                  "oldest_left": oldest.isoformat() if hasattr(oldest, "isoformat") else oldest}
        _put(connection, "receipt_retention", json.dumps(record))
    return record
