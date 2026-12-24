"""PostgreSQL dump and disposable-database restore. The active database name is rejected."""

import os
import re
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.engine import make_url

from ng.db import make_engine

STAGING = re.compile(r"vpnplus_restore_[0-9a-f]{16}")
RETAINED = re.compile(r"vpnplus_prerestore_[0-9a-f]{16}")
IBSNG_SOURCE = re.compile(r"vpnplus_ibsng_src_[0-9a-f]{8}")
IMPORT_REHEARSAL = re.compile(r"vpnplus_import_[0-9a-f]{12}")
DISPOSABLE = (STAGING, RETAINED, IBSNG_SOURCE, IMPORT_REHEARSAL)
PG_BIN = Path("/usr/lib/postgresql/16/bin")


def _executable(name: str) -> str:
    candidate = PG_BIN / name
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return str(candidate)
    found = shutil.which(name)
    if found:
        return found
    raise ValueError(name + "_missing")


def _pgpass(url) -> tuple[dict, str]:
    parsed = make_url(url)
    descriptor, path = tempfile.mkstemp(prefix="ng-pgpass-")
    os.chmod(path, 0o600)
    line = f"{parsed.host or '127.0.0.1'}:{parsed.port or 5432}:*:{parsed.username}:{parsed.password}\n"
    os.write(descriptor, line.encode())
    os.close(descriptor)
    env = {key: value for key, value in os.environ.items() if not key.startswith("PG")}
    env["PGPASSFILE"] = path
    return env, path


@contextmanager
def exported_snapshot(engine):
    """Keep the repeatable-read exporter alive while pg_dump imports its snapshot."""
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        with connection.begin():
            connection.execute(text("SET TRANSACTION READ ONLY"))
            yield connection, connection.scalar(text("SELECT pg_export_snapshot()"))


def _dump(url: str, snapshot: str, output: list[str], timeout: int):
    env, pgpass = _pgpass(url)
    parsed = make_url(url)
    try:
        return subprocess.run(
            [_executable("pg_dump"), "-h", parsed.host or "127.0.0.1", "-p", str(parsed.port or 5432),
             "-U", parsed.username, "-d", parsed.database, "-w", "-Fc", "--no-owner", "--no-acl",
             f"--snapshot={snapshot}", *output],
            env=env, capture_output=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError("pg_dump_timeout") from exc
    finally:
        os.remove(pgpass)


def dump_database(url: str, *, snapshot: str) -> bytes:
    result = _dump(url, snapshot, [], 300)
    if result.returncode or not result.stdout:
        raise ValueError("pg_dump_failed")
    return result.stdout


def _sql(url: str, statement: str) -> None:
    engine = make_engine(url)
    try:
        with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
            connection.execute(text(statement))
    except Exception as exc:
        raise ValueError("staging_database_unavailable") from exc
    finally:
        engine.dispose()


def assert_staging_name(url: str, staging: str, pattern=STAGING) -> None:
    if not pattern.fullmatch(staging):
        raise ValueError("staging_name_rejected")
    if staging == make_url(url).database:
        raise ValueError("refuse_active_database")


def restore_path(url: str, dump_path: str, staging: str, list_text: str | None = None, pattern=STAGING) -> str:
    """Restore a custom-format archive FILE into a new, disposable database and return its URL. The active database is never a target.
    `list_text` restricts the restore to the listed TOC entries (pg_restore -L), so nothing else in the archive is ever executed."""
    assert_staging_name(url, staging, pattern)
    env, pgpass = _pgpass(url)
    parsed = make_url(url)
    list_path = None
    try:
        _sql(url, f'DROP DATABASE IF EXISTS "{staging}"')
        _sql(url, f'CREATE DATABASE "{staging}"')
        argv = [_executable("pg_restore"), "-h", parsed.host or "127.0.0.1", "-p", str(parsed.port or 5432),
                "-U", parsed.username, "-d", staging, "--no-owner", "--no-acl"]
        if list_text is not None:
            descriptor, list_path = tempfile.mkstemp(prefix="ng-restore-list-")
            os.write(descriptor, list_text.encode())
            os.close(descriptor)
            argv += ["-L", list_path]
        result = subprocess.run(argv + [dump_path], env=env, capture_output=True, timeout=1800, check=False)
        if result.returncode and b"FATAL" in result.stderr:
            drop_disposable(url, staging, pattern)
            raise ValueError("pg_restore_failed")
        return parsed.set(database=staging).render_as_string(hide_password=False)
    finally:
        os.remove(pgpass)
        if list_path:
            os.remove(list_path)


def list_archive(dump_path: str) -> str:
    """The archive's table of contents as text (`pg_restore --list`). Reads the archive; executes nothing and needs no database."""
    result = subprocess.run([_executable("pg_restore"), "--list", dump_path], capture_output=True, timeout=120, check=False)
    if result.returncode or not result.stdout:
        raise ValueError("dump_unreadable")
    return result.stdout.decode("utf-8", "replace")


def dump_to_file(url: str, path: str, *, snapshot: str) -> None:
    result = _dump(url, snapshot, ["-f", path], 1800)
    if result.returncode or not os.path.isfile(path) or not os.path.getsize(path):
        raise ValueError("pg_dump_failed")


def _admin_url(url: str) -> str:
    return make_url(url).set(database="postgres").render_as_string(hide_password=False)


def can_replace(url: str) -> dict:
    """Whether this role may rename its own database and create another: the two things a production replacement needs."""
    engine = make_engine(url)
    try:
        with engine.connect() as connection:
            row = connection.execute(text(
                "SELECT r.rolcreatedb, r.rolsuper, pg_get_userbyid(d.datdba) = current_user "
                "FROM pg_roles r, pg_database d WHERE r.rolname = current_user AND d.datname = current_database()")).one()
        return {"create_database": bool(row[0] or row[1]), "owns_database": bool(row[2] or row[1])}
    except Exception:
        return {"create_database": False, "owns_database": False}
    finally:
        engine.dispose()


def swap_databases(url: str, promote: str, retire_as: str) -> None:
    """The live name now points at the verified database `promote`, and the previous live database is kept as `retire_as` for rollback.
    Connections to the live database are ended and refused while this runs. If any step fails the previous database is put back."""
    live = make_url(url).database
    if not (STAGING.fullmatch(promote) or RETAINED.fullmatch(promote)) or not RETAINED.fullmatch(retire_as) or promote == live:
        raise ValueError("staging_name_rejected")
    admin = _admin_url(url)
    done = []
    try:
        _sql(admin, f'ALTER DATABASE "{live}" WITH ALLOW_CONNECTIONS false')
        done.append("lock")
        _sql(admin, f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('{live}', '{promote}') AND pid <> pg_backend_pid()")
        _sql(admin, f'ALTER DATABASE "{live}" RENAME TO "{retire_as}"')
        done.append("retired")
        _sql(admin, f'ALTER DATABASE "{promote}" RENAME TO "{live}"')
        done.append("promoted")
        _sql(admin, f'ALTER DATABASE "{live}" WITH ALLOW_CONNECTIONS true')
        _sql(admin, f'ALTER DATABASE "{retire_as}" WITH ALLOW_CONNECTIONS false')
    except Exception:
        try:
            if "promoted" in done:
                _sql(admin, f'ALTER DATABASE "{live}" RENAME TO "{promote}"')
            if "retired" in done:
                _sql(admin, f'ALTER DATABASE "{retire_as}" RENAME TO "{live}"')
            _sql(admin, f'ALTER DATABASE "{live}" WITH ALLOW_CONNECTIONS true')
        finally:
            raise ValueError("restore_swap_failed") from None


def retained_databases(url: str) -> list[str]:
    engine = make_engine(_admin_url(url))
    try:
        with engine.connect() as connection:
            return sorted(r[0] for r in connection.execute(text("SELECT datname FROM pg_database WHERE datname LIKE 'vpnplus_prerestore_%'")).all())
    finally:
        engine.dispose()


def restore_disposable(url: str, dump: bytes, staging: str) -> str:
    assert_staging_name(url, staging)
    env, pgpass = _pgpass(url)
    parsed = make_url(url)
    created = False
    try:
        with tempfile.NamedTemporaryFile(prefix="ng-restore-") as source:
            source.write(dump)
            source.flush()
            _sql(url, f'CREATE DATABASE "{staging}"')
            created = True
            result = subprocess.run(
                [_executable("pg_restore"), "-h", parsed.host or "127.0.0.1", "-p", str(parsed.port or 5432),
                 "-U", parsed.username, "-d", staging, "-w", "--no-owner", "--no-acl", "--exit-on-error", source.name],
                env=env, capture_output=True, timeout=300, check=False,
            )
        if result.returncode:
            raise ValueError("pg_restore_failed")
    except Exception as exc:
        if created:
            drop_disposable(url, staging)
        if isinstance(exc, subprocess.TimeoutExpired):
            raise ValueError("pg_restore_timeout") from exc
        raise
    finally:
        os.remove(pgpass)
    return parsed.set(database=staging).render_as_string(hide_password=False)


def stale_import_databases(url: str) -> list[str]:
    """Disposable databases an import left behind (a crash between creating and dropping one). Only the importer's two name shapes."""
    engine = make_engine(_admin_url(url))
    try:
        with engine.connect() as connection:
            rows = connection.execute(text("SELECT datname FROM pg_database WHERE datname LIKE 'vpnplus\\_ibsng\\_src\\_%' OR datname LIKE 'vpnplus\\_import\\_%'")).all()
        return sorted(row[0] for row in rows if IBSNG_SOURCE.fullmatch(row[0]) or IMPORT_REHEARSAL.fullmatch(row[0]))
    finally:
        engine.dispose()


def drop_disposable(url: str, staging: str, pattern=STAGING) -> None:
    """Drop a disposable database. A background worker (autovacuum) may be attached for a moment and can make PostgreSQL refuse to
    end that session, so the drop is retried briefly before it is reported."""
    assert_staging_name(url, staging, pattern)
    last = None
    for attempt in range(6):
        try:
            _sql(_admin_url(url), f'DROP DATABASE IF EXISTS "{staging}" WITH (FORCE)')
            return
        except ValueError as exc:
            last = exc
            time.sleep(1.0 + attempt)
    raise last
