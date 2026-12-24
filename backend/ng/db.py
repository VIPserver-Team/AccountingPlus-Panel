import os

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from ng.migrate import migrate


CONTENTION = {"40P01", "40001"}      # PostgreSQL deadlock_detected and serialization_failure: the loser may simply run again


def is_contention(exc: Exception) -> bool:
    return getattr(getattr(exc, "orig", None), "sqlstate", None) in CONTENTION


def make_engine(url: str):
    if url in {"sqlite://", "sqlite:///:memory:"}:
        return create_engine("sqlite://", future=True, connect_args={"check_same_thread": False}, poolclass=StaticPool)
    if url.startswith("postgresql"):
        # Validate a pooled PostgreSQL connection before serving a packet after a
        # restart. A failed checkout can reconnect without replaying a transaction.
        # The pool is sized from the environment so that N API workers together stay inside the server's connection limit (ng.api.budget computes the numbers
        # `serve.py` exports; the defaults are SQLAlchemy's own, 5 + 10, which is what one process always used).
        return create_engine(url, future=True, pool_pre_ping=True, connect_args={"application_name": f"ng-api-{os.getpid()}"},
                             pool_size=int(os.environ.get("NG_DB_POOL_SIZE", "5")), max_overflow=int(os.environ.get("NG_DB_MAX_OVERFLOW", "10")),
                             pool_timeout=float(os.environ.get("NG_DB_POOL_TIMEOUT", "30")))
    args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    return create_engine(url, future=True, connect_args=args)


def make_sessions(engine):
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)


def create_schema(engine) -> None:
    migrate(engine)
    from ng.domain.group_catalog import seed_access_once
    seed_access_once(engine)          # one-time, marker-guarded: schema 31 authorizes every assignment that exists (see group_catalog)
    from ng.domain.config_grants import seed_config_grants_once
    seed_config_grants_once(engine)   # one-time, marker-guarded: whoever could reveal passwords keeps seeing and downloading configurations (schema 44)
    from ng.clientapi.guides import seed_guides_once
    seed_guides_once(engine)          # one-time, marker-guarded: the verified help.vipserver.net / official-store app and tutorial links (schema 45)
