"""Logical table snapshot used by SQLite tests and by backup previews."""

import base64
import json
from datetime import datetime

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from ng.models import Base


def _cell(value):
    if isinstance(value, datetime):
        return {"__dt": value.isoformat()}
    if isinstance(value, bytes):
        return {"__b64": base64.b64encode(value).decode()}
    return value


def _restore_cell(column, value):
    if isinstance(value, dict) and "__dt" in value:
        return datetime.fromisoformat(value["__dt"])
    if isinstance(value, dict) and "__b64" in value:
        return base64.b64decode(value["__b64"])
    return value


def table_counts(engine) -> dict[str, int]:
    counts = {}
    with Session(engine) as db:
        for table in Base.metadata.sorted_tables:
            counts[table.name] = db.scalar(select(func.count()).select_from(table))
    return counts


def postgres_table_counts(connection) -> dict[str, int]:
    """Count ordinary and partitioned tables using the caller's PostgreSQL snapshot."""
    tables = connection.execute(text("""
        SELECT n.nspname, c.relname
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'p')
          AND n.nspname !~ '^pg_' AND n.nspname != 'information_schema'
        ORDER BY n.nspname, c.relname
    """))
    quote = connection.dialect.identifier_preparer.quote_identifier
    return {
        table if schema == "public" else f"{quote(schema)}.{quote(table)}":
        connection.scalar(text(f"SELECT count(*) FROM ONLY {quote(schema)}.{quote(table)}"))
        for schema, table in tables
    }


def json_snapshot(engine) -> bytes:
    tables = {}
    with Session(engine) as db:
        for table in Base.metadata.sorted_tables:
            rows = []
            for row in db.execute(select(table)).mappings():
                rows.append({key: _cell(value) for key, value in row.items()})
            tables[table.name] = rows
    return json.dumps({"tables": tables}, sort_keys=True).encode()


def restore_json(engine, payload: bytes) -> dict[str, int]:
    body = json.loads(payload)
    with engine.begin() as connection:
        for table in reversed(Base.metadata.sorted_tables):
            connection.execute(table.delete())
        for table in Base.metadata.sorted_tables:
            rows = body["tables"].get(table.name, [])
            if not rows:
                continue
            prepared = []
            for row in rows:
                prepared.append({column.name: _restore_cell(column, row.get(column.name)) for column in table.columns})
            connection.execute(table.insert(), prepared)
    return table_counts(engine)
