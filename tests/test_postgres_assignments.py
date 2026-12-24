"""Assignment columns on a disposable PostgreSQL database.

Set NG_DATABASE_URL to an empty database. Do not point it at the live
AccountingPlus database.
"""
import os

import pytest
from sqlalchemy import inspect, text

from ng.db import make_engine
from ng.migrate import HEAD, migrate

pytestmark = pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")


def test_postgres_assignment_columns_keep_existing_rows():
    engine = make_engine(os.environ["NG_DATABASE_URL"])
    migrate(engine)
    names = {column["name"] for column in inspect(engine).get_columns("ras_assignments")}
    assert {"remote_id", "provisioning_state", "online_state", "bytes_in", "bytes_out", "last_readback"} <= names
    with engine.connect() as connection:
        head = connection.execute(text("SELECT value FROM schema_meta WHERE key = 'schema_version'")).scalar()
        customers = connection.execute(text("SELECT COUNT(*) FROM customers")).scalar()
    assert head == HEAD
    assert customers == 0
