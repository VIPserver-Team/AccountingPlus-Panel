"""The migration runner on a disposable PostgreSQL database."""
import os

import pytest
from sqlalchemy import inspect, text

from ng.db import make_engine
from ng.migrate import HEAD, migrate

pytestmark = pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")


def test_postgres_migration_repairs_columns_without_dropping_rows():
    engine = make_engine(os.environ["NG_DATABASE_URL"])
    migrate(engine)
    with engine.begin() as connection:
        connection.execute(text(
            "INSERT INTO resellers (id, name, status, max_session_cap, allowed_protocols, wallet_units, created_at) "
            "VALUES ('r1', 'root', 'active', 1, '[\"sstp\"]', 0, NOW())"
        ))
        connection.execute(text(
            "INSERT INTO groups (id, reseller_id, name, session_cap, protocols, created_at) "
            "VALUES ('g1', 'r1', 'shared', 1, '[\"sstp\"]', NOW())"
        ))
        connection.execute(text(
            "INSERT INTO customers (id, reseller_id, group_id, username, status, credit_units, password_hash, "
            "nt_hash_ref, bytes_in, bytes_out, online_seconds, created_at) "
            "VALUES ('c1', 'r1', 'g1', 'kept-user', 'active', 3, 'hash', 'nt', 0, 0, 0, NOW())"
        ))
        connection.execute(text("ALTER TABLE customers DROP COLUMN quota_mode"))
        connection.execute(text("ALTER TABLE customers DROP COLUMN traffic_quota_bytes"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = 2"))
        connection.execute(text("UPDATE schema_meta SET value = '2' WHERE key = 'schema_version'"))
    migrate(engine)
    names = {column["name"] for column in inspect(engine).get_columns("customers")}
    assert {"quota_mode", "traffic_quota_bytes", "credit_units"} <= names
    with engine.connect() as connection:
        row = connection.execute(text("SELECT username, credit_units FROM customers WHERE id = 'c1'")).one()
        head = connection.execute(text("SELECT value FROM schema_meta WHERE key = 'schema_version'")).scalar()
    assert row.username == "kept-user" and row.credit_units == 3 and head == HEAD
    engine.dispose()
