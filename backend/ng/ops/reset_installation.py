"""Return an AccountingPlus installation to a fresh, empty state: every customer, ISP, group, NAS, session, panel, bot, backup record and
audit row goes; the schema, its migration ledger and the one owner account stay. For development and test servers (the Owner's directive
of 2026-12-10); the operator script deploy/ubuntu/reset-installation.sh runs it with the writers stopped.

What it does NOT do: contact anything. No Disconnect-Request, no router, panel, server, bot or IBSng call; remote users and peers are
left exactly as they are. The API re-creates its default settings and scheduled jobs when it starts again.

    python -m ng.ops.reset_installation plan                      counts that would be deleted, nothing written
    python -m ng.ops.reset_installation backup                    a verified backup (recovery point), printed as JSON
    python -m ng.ops.reset_installation run --confirm "RESET ALL ACCOUNTINGPLUS DATA"
    python -m ng.ops.reset_installation radius-clients            ask the RADIUS agent to apply the (now empty) NAS list to FreeRADIUS
    python -m ng.ops.reset_installation verify                    every business table empty, one owner named Administrator
    python -m ng.ops.reset_installation reset-password            set the Administrator's password (typed twice, never echoed); ends its sessions

Rows are deleted child tables first (the PostgreSQL foreign-key graph), in ONE transaction: either everything is gone or nothing is.
"""

import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

from sqlalchemy import select, text

from ng.db import make_engine, make_sessions
from ng.timeutil import utcnow

CONFIRM = "RESET ALL ACCOUNTINGPLUS DATA"
KEEP = {"schema_meta", "schema_migrations"}            # the schema version and the migration ledger: a fresh install has them too
PARTIAL = {"admins": "role = 'owner'"}                  # rows kept: the owner account
ADMINISTRATOR = "Administrator"
STORE_REF = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")    # FileSecretStore.put names entries str(uuid4())
WRITERS = ("vpnplus-nextgen-api", "vpnplus-nextgen-radius-agent", "vpnplus-nextgen-telegram")
STATE = Path(os.environ.get("NG_STATE_DIR", "/var/lib/vpnplus-nextgen"))
CONFIG = Path(os.environ.get("NG_CONFIG_DIR", "/etc/vpnplus-nextgen"))
STATE_FILES = ("shared-state.sqlite", "shared-state.sqlite-wal", "shared-state.sqlite-shm", "shared-state.sqlite.init.lock",
               "radius-sync/selection.json", "radius-sync/staged/bundle.json", "shahan-ramin-original.json")
STATE_DIRS = ("system-update",)                         # job records of the in-panel System Update


def _engine():
    url = os.environ.get("NG_DATABASE_URL") or (CONFIG / "database.url").read_text().strip()
    return make_engine(url)


def tables(connection) -> list[str]:
    """Every application table, children before parents (so each DELETE finds no row still pointing at it)."""
    names = [row[0] for row in connection.execute(text(
        "SELECT tablename FROM pg_tables WHERE schemaname = current_schema() ORDER BY tablename"))]
    edges = connection.execute(text("""
        SELECT child.relname, parent.relname FROM pg_constraint c
        JOIN pg_class child ON child.oid = c.conrelid JOIN pg_class parent ON parent.oid = c.confrelid
        JOIN pg_namespace n ON n.oid = child.relnamespace
        WHERE c.contype = 'f' AND n.nspname = current_schema() AND child.relname <> parent.relname""")).all()
    parents = {name: set() for name in names}
    for child, parent in edges:
        if child in parents and parent in parents:
            parents[child].add(parent)
    ordered, placed = [], set()
    while len(ordered) < len(names):
        # a table goes after every table that references it; with a cycle (none expected) the rest is taken in name order
        ready = [n for n in names if n not in placed and not any(n in parents[o] for o in names if o not in placed and o != n)]
        for name in ready or [n for n in names if n not in placed][:1]:
            ordered.append(name)
            placed.add(name)
    return ordered


def counts(connection) -> dict:
    return {name: connection.execute(text(f'SELECT count(*) FROM "{name}"')).scalar() for name in tables(connection)}


def plan() -> dict:
    engine = _engine()
    with engine.connect() as connection:
        found = counts(connection)
        owners = connection.execute(text("SELECT id, username FROM admins WHERE role = 'owner'")).all()
    engine.dispose()
    secrets = STATE / "secrets"
    return {"delete": {name: n for name, n in found.items() if name not in KEEP and n and name not in PARTIAL},
            "admins": {"total": found.get("admins", 0), "kept": len(owners)}, "owner_accounts": len(owners),
            "kept_tables": sorted(KEEP), "secret_files": sum(1 for _ in secrets.iterdir()) if secrets.is_dir() else 0,
            "state_files": [p for p in STATE_FILES if (STATE / p).exists()] + [d for d in STATE_DIRS if (STATE / d).is_dir()]}


def _writers_running() -> list[str]:
    running = []
    for unit in WRITERS:
        done = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, check=False)
        if done.stdout.strip() in {"active", "activating", "reloading"}:
            running.append(unit)
    return running


def _owner(sessions):
    from ng.models import Admin
    with sessions() as db:
        owners = db.scalars(select(Admin).where(Admin.role == "owner")).all()
        if len(owners) != 1 or owners[0].status != "active":
            raise SystemExit("exactly one active owner account is required")
        db.expunge(owners[0])
        return owners[0]


def backup() -> dict:
    """A backup made and verified by the application's own BackupService, as the deploy gate makes it."""
    from ng.backup.service import BackupService
    from ng.domain.directory import Directory
    from ng.security.secrets import FileSecretStore
    url = os.environ.get("NG_DATABASE_URL") or (CONFIG / "database.url").read_text().strip()
    engine = make_engine(url)
    sessions = make_sessions(engine)
    secrets = FileSecretStore(STATE / "secrets")
    service = BackupService(engine, sessions, secrets, STATE / "backups", CONFIG / "backup.key", url, CONFIG, Directory(sessions, secrets))
    owner = _owner(sessions)
    record = service.create(owner)
    verified = service.verify(owner, record["id"])
    engine.dispose()
    return {"ok": bool(verified.get("ok")), "id": record["id"], "schema_version": verified.get("schema_version"),
            "counts": verified.get("counts"), "consistent_counts": verified.get("consistent_counts")}


def run(confirm: str) -> dict:
    if confirm != CONFIRM:
        raise SystemExit(f'refused: pass --confirm "{CONFIRM}"')
    running = _writers_running()
    if running:
        raise SystemExit("refused: stop the writers first: " + ", ".join(running))
    engine = _engine()
    deleted = {}
    with engine.begin() as connection:
        owners = connection.execute(text("SELECT id FROM admins WHERE role = 'owner' AND status = 'active'")).all()
        if len(owners) != 1:
            raise SystemExit("refused: exactly one active owner account is required")
        owner_id = owners[0][0]
        for name in tables(connection):
            if name in KEEP:
                continue
            where = f" WHERE NOT ({PARTIAL[name]})" if name in PARTIAL else ""
            deleted[name] = connection.execute(text(f'DELETE FROM "{name}"{where}')).rowcount
        connection.execute(text("UPDATE admins SET username = :name WHERE id = :id"), {"name": ADMINISTRATOR, "id": owner_id})
        left = {name: n for name, n in counts(connection).items() if name not in KEEP and name not in PARTIAL and n}
        if left:
            raise SystemExit("refused: rows left after the reset (rolled back): " + json.dumps(left))
        connection.execute(text("INSERT INTO audit_events (id, actor_id, action, target_type, target_id, detail, created_at) "
                                "VALUES (:id, :actor, 'system.reset', 'installation', NULL, :detail, :at)"),
                           {"id": str(uuid.uuid4()), "actor": owner_id, "at": utcnow(),
                            "detail": json.dumps({"tables": len(deleted), "rows": sum(deleted.values()), "kept": "schema, migration ledger, the Administrator account"})})
    engine.dispose()
    removed = _clean_state()
    return {"ok": True, "rows_deleted": sum(deleted.values()), "tables": {k: v for k, v in deleted.items() if v}, **removed}


def _clean_state() -> dict:
    """The application's own files that only existed for the deleted rows. Secret store: every entry no remaining row refers to."""
    engine = _engine()
    with engine.connect() as connection:
        kept_values = set()
        for name in tables(connection):
            if connection.execute(text(f'SELECT count(*) FROM "{name}"')).scalar():
                for row in connection.execute(text(f'SELECT * FROM "{name}"')).mappings():
                    kept_values.update(str(v) for v in row.values() if isinstance(v, str))
    engine.dispose()
    secrets, removed_secrets, foreign = STATE / "secrets", 0, []
    if secrets.is_dir():
        for entry in secrets.iterdir():
            if not entry.is_file():
                continue
            if not STORE_REF.fullmatch(entry.name):          # not made by FileSecretStore.put (a file placed there by hand or by a unit): reported, kept
                foreign.append(entry.name)
            elif entry.name not in kept_values:
                entry.unlink()
                removed_secrets += 1
    removed_files = []
    for relative in STATE_FILES:
        path = STATE / relative
        if path.is_file():
            path.unlink()
            removed_files.append(relative)
    for relative in STATE_DIRS:
        for entry in (STATE / relative).glob("*") if (STATE / relative).is_dir() else []:
            if entry.is_file():
                entry.unlink()
                removed_files.append(f"{relative}/{entry.name}")
    return {"secrets_removed": removed_secrets, "secrets_left": sum(1 for _ in secrets.iterdir()) if secrets.is_dir() else 0, "secrets_not_from_the_store": sorted(foreign),
            "state_files_removed": removed_files}


def radius_clients() -> dict:
    """The product's own RADIUS activation: plan the NAS list (now empty: every client applied before becomes a removal) and request it."""
    from ng.domain.directory import Directory
    from ng.ras.radius_sync import RadiusSync
    from ng.security.secrets import FileSecretStore
    engine = _engine()
    sessions = make_sessions(engine)
    sync = RadiusSync(sessions, Directory(sessions, FileSecretStore(STATE / "secrets")), STATE / "radius-sync")
    owner = _owner(sessions)
    planned = sync.plan(owner)
    out = {"changes": [{"name": c["name"], "action": c["action"]} for c in planned["changes"]], "errors": planned["errors"]}
    if planned.get("bundle_id"):
        out["request"] = sync.apply(owner, planned["bundle_id"], planned["sha256"])
    engine.dispose()
    return out


def verify() -> dict:
    engine = _engine()
    with engine.connect() as connection:
        found = counts(connection)
        admins = connection.execute(text("SELECT username, role, status FROM admins")).all()
        schema = connection.execute(text("SELECT value FROM schema_meta WHERE key = 'schema_version'")).scalar()
    engine.dispose()
    business = ("customers", "resellers", "groups", "nas", "sessions", "ras_endpoints", "ras_assignments", "wg_servers", "wg_peers", "tunnel_servers",
                "tunnels", "telegram_bots", "backup_records", "import_batches", "customer_links", "packet_receipts", "radius_credentials", "quota_buckets")
    return {"schema": schema, "admins": [tuple(a) for a in admins], "business": {name: found.get(name) for name in business if name in found},
            "non_empty": {name: n for name, n in found.items() if n and name not in KEEP}}


def reset_password(password: str) -> dict:
    """The installer's `reset-password` for servers installed without the installer: one owner, a new Argon2 hash, every session ended, audited."""
    if len(password) < 12:
        raise SystemExit("refused: at least 12 characters")
    from ng.models import Admin, AdminToken
    from ng.security.passwords import hash_admin_password
    engine = _engine()
    sessions = make_sessions(engine)
    with sessions.begin() as db:
        owners = db.scalars(select(Admin).where(Admin.role == "owner").with_for_update()).all()
        if len(owners) != 1:
            raise SystemExit("refused: exactly one owner account is required")
        owners[0].password_hash = hash_admin_password(password)
        db.query(AdminToken).filter(AdminToken.admin_id == owners[0].id).delete()
        db.execute(text("INSERT INTO audit_events (id, actor_id, action, target_type, target_id, detail, created_at) "
                        "VALUES (:id, :a, 'admin.password.reset', 'admin', :a, '{\"via\": \"command line\"}', :at)"),
                   {"id": str(uuid.uuid4()), "a": owners[0].id, "at": utcnow()})
        name = owners[0].username
    engine.dispose()
    return {"ok": True, "username": name, "sessions_ended": True}


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    command = args[0] if args else "plan"
    if command == "plan":
        out = plan()
    elif command == "backup":
        out = backup()
    elif command == "run":
        out = run(args[2] if len(args) == 3 and args[1] == "--confirm" else "")
    elif command == "radius-clients":
        out = radius_clients()
    elif command == "verify":
        out = verify()
    elif command == "reset-password":
        import getpass
        first = getpass.getpass("New Administrator password: ")
        if first != getpass.getpass("Again: "):
            print("the two entries differ; nothing changed", file=sys.stderr)
            return 1
        out = reset_password(first)
    else:
        print(__doc__)
        return 2
    print(json.dumps(out, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
