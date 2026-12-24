"""The Sanaei bulk / migration / backup / recovery / server-removal / capability tests, run against a disposable PostgreSQL database (NG_DATABASE_URL).

Same tests as on SQLite (imported, not copied), with the application pointed at PostgreSQL and the public schema emptied before each one: it proves the new queries, the job and
backup tables and the removal's deletes behave on the database production uses. Needs its own database, like every PostgreSQL file of this suite."""
import os

import pytest
from sqlalchemy import create_engine, text

import tests.test_tunnels_service as base
from tests.test_server_capabilities import *          # noqa: F401,F403
from tests.test_server_detach import *                # noqa: F401,F403
from tests.test_sanaei_bulk_migration import *        # noqa: F401,F403

pytestmark = pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")


@pytest.fixture(autouse=True)
def postgres(monkeypatch):
    url = os.environ["NG_DATABASE_URL"]
    engine = create_engine(url)
    with engine.begin() as connection:
        connection.execute(text("DROP SCHEMA public CASCADE"))
        connection.execute(text("CREATE SCHEMA public"))
    engine.dispose()
    real = base.create_app
    monkeypatch.setattr(base, "create_app", lambda _url, token, **kw: real(url, token, **kw))
    yield
