"""Concurrent startup on a disposable PostgreSQL schema."""
from concurrent.futures import ThreadPoolExecutor
import os
from threading import Barrier
import uuid

import pytest
from sqlalchemy import create_engine, text

from ng.clientapi.guides import SEEDED as GUIDES_SEEDED
from ng.db import create_schema
from ng.domain.config_grants import SEEDED as GRANTS_SEEDED
from ng.domain.group_catalog import SEEDED as ACCESS_SEEDED
from ng.migrate import HEAD, MIGRATIONS


@pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")
def test_concurrent_postgres_initializers_apply_schema_and_seeds_once():
    """Each worker has its own connection and sees a complete schema after startup."""
    url = os.environ["NG_DATABASE_URL"]
    namespace = "startup_" + uuid.uuid4().hex
    admin = create_engine(url)
    assert admin.dialect.name == "postgresql"
    with admin.begin() as conn:
        conn.execute(text(f"CREATE SCHEMA {namespace}"))
    engine = create_engine(url, connect_args={"options": f"-csearch_path={namespace}"})
    try:
        start = Barrier(6)

        def initialize():
            start.wait(timeout=15)
            create_schema(engine)

        with ThreadPoolExecutor(max_workers=6) as pool:
            futures = [pool.submit(initialize) for _ in range(6)]
            for future in futures:
                future.result()

        with engine.connect() as conn:
            applied = conn.execute(text("SELECT version, checksum FROM schema_migrations ORDER BY version")).all()
            assert applied == [(step.version, step.checksum) for step in MIGRATIONS]
            markers = dict(conn.execute(text("SELECT key, value FROM schema_meta")).all())
            assert markers["schema_version"] == HEAD
            assert all(markers[key] == "1" for key in (ACCESS_SEEDED, GRANTS_SEEDED, GUIDES_SEEDED))
    finally:
        engine.dispose()
        with admin.begin() as conn:
            conn.execute(text(f"DROP SCHEMA {namespace} CASCADE"))
        admin.dispose()
