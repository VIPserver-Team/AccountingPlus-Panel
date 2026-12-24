"""How many PostgreSQL connections N API workers may use, and the check `serve.py` makes before it starts them.

One worker holds up to  pool_size + max_overflow  pooled connections, one more for the leader lock (any worker may have to lead after a failover) and up to  held  more for the
locks a running job or a provisioning holds (ng.coordination). Everything else that talks to the same server (the Telegram bot, a backup's pg_dump, an operator's psql, the
installer) is the `other` reserve. The server also keeps its administrative and role-reserved connections outside the API budget.

    workers x (pool_size + max_overflow + 1 + held) + other  <=  max_connections - superuser_reserved_connections

    python -m ng.api.budget --workers 4 --max-connections 100        # print the table for a planned deployment
"""

from __future__ import annotations

import argparse
import os
from dataclasses import dataclass

DEFAULT_POOL, DEFAULT_OVERFLOW = 5, 10          # SQLAlchemy's own, what one process always used
DEFAULT_HELD = 8
DEFAULT_OTHER = 25                              # Telegram bot (pool 5 + 10), a backup's pg_dump, psql, the root agents
DEFAULT_HASH_SLOTS = 6                           # ng.security.passwords: concurrent Argon2 verifications in one process
MIN_POOL_TOTAL = 4                              # fewer than this and a worker cannot serve one packet and a login at once


class BudgetError(RuntimeError):
    pass


@dataclass(frozen=True)
class Plan:
    workers: int
    pool_size: int
    max_overflow: int
    held: int
    other: int
    capacity: int                               # max_connections - superuser_reserved_connections

    @property
    def per_worker(self) -> int:
        return self.pool_size + self.max_overflow + 1 + self.held

    @property
    def total(self) -> int:
        return self.workers * self.per_worker + self.other

    @property
    def headroom(self) -> int:
        return self.capacity - self.total

    def table(self) -> str:
        return (f"workers={self.workers}  pool={self.pool_size}+{self.max_overflow}  leader=1  held<={self.held}  per worker={self.per_worker}\n"
                f"API total={self.workers * self.per_worker}  other reserve={self.other}  planned={self.total}  server capacity={self.capacity}  headroom={self.headroom}")


def plan(workers: int, capacity: int, *, pool_size: int | None = None, max_overflow: int | None = None, held: int = DEFAULT_HELD, other: int = DEFAULT_OTHER) -> Plan:
    """The plan for `workers` against a server that allows `capacity` non-reserved connections. A pool size given explicitly is kept and refused if it does not fit; without
    one the pool is the default when that fits and is shrunk (never below MIN_POOL_TOTAL per worker) when it does not."""
    if workers < 1:
        raise BudgetError("workers_invalid")
    if (pool_size is not None and pool_size < 1) or (max_overflow is not None and max_overflow < 0) or held < 0 or other < 0:
        raise BudgetError("db_connection_budget_invalid")
    if pool_size is not None or max_overflow is not None:
        chosen = Plan(workers, DEFAULT_POOL if pool_size is None else pool_size, DEFAULT_OVERFLOW if max_overflow is None else max_overflow, held, other, capacity)
        if chosen.headroom < 0:
            raise BudgetError(f"db_connection_budget_exceeded: {chosen.total} planned > {capacity} available\n{chosen.table()}")
        return chosen
    wanted = Plan(workers, DEFAULT_POOL, DEFAULT_OVERFLOW, held, other, capacity)
    if wanted.headroom >= 0:
        return wanted
    pool_total = (capacity - other) // workers - 1 - held
    if pool_total < MIN_POOL_TOTAL:
        raise BudgetError(f"db_connection_budget_exceeded: {workers} workers need at least {workers * (MIN_POOL_TOTAL + 1 + held) + other} connections, the server allows {capacity}\n"
                          f"{Plan(workers, 2, 2, held, other, capacity).table()}")
    pool = max(2, pool_total // 3)
    return Plan(workers, pool, pool_total - pool, held, other, capacity)


def server_capacity(url: str) -> int | None:
    """Return the ordinary client slots on this PostgreSQL server, or None for SQLite."""
    if not url.startswith("postgresql"):
        return None
    from sqlalchemy import create_engine, text
    engine = create_engine(url, future=True, poolclass=__import__("sqlalchemy.pool", fromlist=["NullPool"]).NullPool)
    try:
        with engine.connect() as connection:
            maximum = int(connection.execute(text("SHOW max_connections")).scalar_one())
            admin_reserved = int(connection.execute(text("SHOW superuser_reserved_connections")).scalar_one())
            role_reserved = int(connection.execute(text("SELECT current_setting('reserved_connections', true)")).scalar_one() or 0)
        return maximum - admin_reserved - role_reserved
    finally:
        engine.dispose()


def apply_environment(url: str, workers: int) -> Plan | None:
    """Called by the supervisor before it starts the workers: compute the plan, refuse an impossible one, and export the pool size the workers read in `make_engine`."""
    capacity = server_capacity(url)
    if capacity is None:
        return None
    explicit = "NG_DB_POOL_SIZE" in os.environ or "NG_DB_MAX_OVERFLOW" in os.environ
    chosen = plan(workers, capacity,
                  pool_size=int(os.environ["NG_DB_POOL_SIZE"]) if "NG_DB_POOL_SIZE" in os.environ else None,
                  max_overflow=int(os.environ["NG_DB_MAX_OVERFLOW"]) if "NG_DB_MAX_OVERFLOW" in os.environ else None,
                  held=int(os.environ.get("NG_HELD_LOCK_MAX", DEFAULT_HELD)), other=int(os.environ.get("NG_DB_OTHER_RESERVE", DEFAULT_OTHER)))
    if not explicit:
        os.environ["NG_DB_POOL_SIZE"], os.environ["NG_DB_MAX_OVERFLOW"] = str(chosen.pool_size), str(chosen.max_overflow)
    os.environ["NG_HELD_LOCK_MAX"] = str(chosen.held)
    # Argon2 verifications (64 MiB each) are bounded per process (NG_HASH_SLOTS, 6): N workers would multiply the memory bound by N. Share the same total unless the operator set it.
    os.environ.setdefault("NG_HASH_SLOTS", str(max(2, -(-DEFAULT_HASH_SLOTS // workers))))
    return chosen


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, required=True)
    parser.add_argument("--max-connections", type=int, default=100)
    parser.add_argument("--superuser-reserved", type=int, default=3)
    parser.add_argument("--role-reserved", type=int, default=0)
    parser.add_argument("--other", type=int, default=DEFAULT_OTHER)
    args = parser.parse_args()
    try:
        print(plan(args.workers, args.max_connections - args.superuser_reserved - args.role_reserved, other=args.other).table())
    except BudgetError as error:
        raise SystemExit(str(error))


if __name__ == "__main__":
    main()
