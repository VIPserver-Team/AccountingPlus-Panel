"""Schema 59 -> 60 (Sanaei operations) on a database that already holds data: the new tables and the capabilities column appear, nothing existing is touched, a second run does nothing.
Runs on SQLite always and on PostgreSQL when NG_DATABASE_URL points at a disposable database (every PostgreSQL file of the suite needs its own)."""
import os

import pytest
from sqlalchemy import inspect, text

from ng.db import make_engine
from ng.migrate import HEAD, migrate

NEW_TABLES = ("sanaei_backups", "sanaei_jobs", "sanaei_job_items")


@pytest.fixture(params=["sqlite", "postgresql"])
def engine(request, tmp_path):
    if request.param == "sqlite":
        built = make_engine("sqlite:///" + str(tmp_path / "m60.db"))
    elif os.environ.get("NG_DATABASE_URL"):
        built = make_engine(os.environ["NG_DATABASE_URL"])
    else:
        pytest.skip("NG_DATABASE_URL is not set")
    yield built
    built.dispose()


def test_a_database_at_schema_59_with_servers_upgrades_to_60_without_losing_anything(engine):
    assert int(HEAD) >= 60
    migrate(engine)
    with engine.begin() as c:
        c.execute(text("INSERT INTO tunnel_servers (id, name, role, ssh_target, host, note, created_at) VALUES ('s1', 'kept-server', 'any', 'root@198.51.100.7', '198.51.100.7', '', CURRENT_TIMESTAMP)"))
        for table in reversed(NEW_TABLES):
            c.execute(text(f"DROP TABLE {table}"))
        c.execute(text("ALTER TABLE tunnel_servers DROP COLUMN capabilities"))
        c.execute(text("DELETE FROM schema_migrations WHERE version = 60"))
        c.execute(text("UPDATE schema_meta SET value = '59' WHERE key = 'schema_version'"))
    assert not any(inspect(engine).has_table(t) for t in NEW_TABLES)
    ran = migrate(engine)
    assert any("sanaei_operations" in name for name in ran), ran
    names = inspect(engine)
    assert all(names.has_table(t) for t in NEW_TABLES)
    assert "capabilities" in {col["name"] for col in names.get_columns("tunnel_servers")}
    with engine.connect() as c:
        row = c.execute(text("SELECT name, capabilities FROM tunnel_servers WHERE id = 's1'")).one()
        head = c.execute(text("SELECT value FROM schema_meta WHERE key = 'schema_version'")).scalar()
    assert row.name == "kept-server" and row.capabilities == "" and head == HEAD          # an old approval keeps its meaning: no list = every routine capability
    assert migrate(engine) == []


def test_the_new_tables_accept_the_rows_the_application_writes(engine):
    from sqlalchemy.orm import Session

    from ng.models import SanaeiBackup, SanaeiJob, SanaeiJobItem
    from ng.timeutil import utcnow

    migrate(engine)
    with Session(engine) as db:
        db.add(SanaeiJob(id="j1", kind="delete", state="preview", created_by="owner", created_at=utcnow(), updated_at=utcnow()))
        db.flush()
        db.add(SanaeiJobItem(id="i1", job_id="j1", assignment_id="a1", username="u1", protocol="vless", state="pending"))
        db.add(SanaeiBackup(id="b1", endpoint_id="e1", endpoint_name="panel", kind="daily", status="complete", taken_at=utcnow()))
        db.commit()
    with engine.connect() as c:
        assert c.execute(text("SELECT count(*) FROM sanaei_job_items WHERE job_id = 'j1'")).scalar() == 1
        assert c.execute(text("SELECT status FROM sanaei_backups WHERE id = 'b1'")).scalar() == "complete"
