"""Packet receipt retention (schema 62): the sweep deletes only receipts older than the retention plus one hour, in batches, and no packet
can be applied twice after its receipt is gone, because accounting ignores events older than the retention. Set NG_DATABASE_URL to a
disposable PostgreSQL database whose role may create databases."""
import threading
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta, timezone
from multiprocessing import get_context

import psycopg
import pytest
from sqlalchemy import text

import test_native_radius_concurrency as conc
from native_radius_harness import database_url, epoch
from ng.db import make_engine
from ng.radius import native

pytestmark = pytest.mark.skipif(not database_url(), reason="NG_DATABASE_URL is not set")
database = conc.database                                                  # the same disposable database fixture (120 customers, one NAS)
T = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)


def _receipts(conninfo, ages_hours, now):
    with psycopg.connect(conninfo, autocommit=True) as connection:
        for index, age in enumerate(ages_hours):
            connection.execute("INSERT INTO packet_receipts (fingerprint, nas_id, received_at) VALUES (%s, 'n1', %s)",
                               (f"seeded-{index:06d}", now - timedelta(hours=age)))


def test_sweep_boundaries_batches_and_dry_run(database):
    conninfo, engine = conc._conninfo(database), make_engine(database)
    _receipts(conninfo, [100, 60, 49.5, 49.1, 48.9, 48.5, 10, 0.1] * 3, T)
    dry = native.prune_receipts(engine, 48, dry_run=True, clock=lambda: T)
    assert dry["would_delete"] == 12                                      # older than 48 h + 1 h margin: 100, 60, 49.5, 49.1 (x3)
    with engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM packet_receipts")).scalar() == 24
    done = native.prune_receipts(engine, 48, batch=5, rate=None, clock=lambda: T)
    assert done["deleted"] == 12 and done["batches"] == 3 and not done["backlog_left"]
    with engine.connect() as connection:
        ages = sorted(round((T - row[0]).total_seconds() / 3600, 1) for row in connection.execute(text("SELECT received_at FROM packet_receipts")))
        assert ages == [0.1] * 3 + [10.0] * 3 + [48.5] * 3 + [48.9] * 3
        assert connection.execute(text("SELECT value FROM radius_native_settings WHERE key = 'receipt_retention'")).scalar()
    with pytest.raises(ValueError):
        native.prune_receipts(engine, 12)                                 # below the 24 h floor the dashboard's 24 h counts need
    engine.dispose()



def test_seven_day_retention_keeps_a_week_and_a_late_week_old_packet_is_still_a_duplicate(database):
    """NG_RECEIPT_RETENTION_HOURS=168: receipts younger than 169 h stay; a NAS retransmitting a six-day-old packet is still recognised."""
    conninfo, engine = conc._conninfo(database), make_engine(database)
    _receipts(conninfo, [400, 170, 168.5, 160, 48, 1], T)
    done = native.prune_receipts(engine, 168, rate=None, clock=lambda: T)
    assert done["deleted"] == 2                                            # 400 and 170 h; 168.5 h is inside the 1 h margin
    with engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM packet_receipts")).scalar() == 4
        swept = connection.execute(text("SELECT value FROM radius_native_settings WHERE key = 'receipts_swept_before'")).scalar()
        assert swept.startswith((T - timedelta(hours=169)).isoformat()[:16])
    engine.dispose()

def test_a_replay_after_the_sweep_is_not_counted_twice(database):
    conninfo, engine = conc._conninfo(database), make_engine(database)
    with psycopg.connect(conninfo, autocommit=True) as connection:
        connection.execute("CREATE OR REPLACE FUNCTION ng_radius.now() RETURNS timestamptz LANGUAGE sql STABLE AS "
                           "$$ SELECT current_setting('ng.test_now')::timestamptz $$")

        def send(status, event, octets, now):
            connection.execute("SELECT set_config('ng.test_now', %s, false)", (now.isoformat(),))
            args = (status, conc.NAS, conc.NAS, b"u0".hex(), b"replay-1".hex(), str(epoch(event)), str(octets), "0",
                    "0x%032x" % octets, "", b"sstp".hex())
            return connection.execute(conc.ACCT, args).fetchone()[0]

        def billed():
            return connection.execute("SELECT bytes_in FROM customers WHERE id = 'c0'").fetchone()[0]

        assert send("Start", T, 0, T).startswith("ok:")
        assert send("Interim-Update", T + timedelta(seconds=20), 1_000_000, T + timedelta(seconds=20)) == "ok:open"
        assert billed() == 1_000_000
        later = T + timedelta(hours=50)
        assert native.prune_receipts(engine, 48, clock=lambda: later)["deleted"] == 2        # both receipts are gone
        assert send("Interim-Update", T + timedelta(seconds=20), 1_000_000, later) == "ok:ignored_too_old"
        assert send("Start", T, 0, later) == "ok:ignored_too_old"
        assert billed() == 1_000_000                                                         # nothing applied twice
        assert send("Interim-Update", later, 1_500_000, later) == "ok:open"
        assert billed() == 1_500_000                                                         # the session goes on as before
        connection.execute("CREATE OR REPLACE FUNCTION ng_radius.now() RETURNS timestamptz LANGUAGE sql STABLE AS $$ SELECT now() $$")
    engine.dispose()


def test_the_sweep_runs_beside_live_accounting(database):
    conninfo, engine = conc._conninfo(database), make_engine(database)
    # The sweep's clock is pinned one hour after the stream's fixed event times (conc.T0): its watermark (clock - 49 h) then stays before them
    # on any day. With the real clock the watermark passed T0 on 2026-12-11 and the product rightly ignored every streamed event as too old.
    pinned = conc.T0 + timedelta(hours=1)
    _receipts(conninfo, [100 + index / 1000 for index in range(20_000)], pinned)              # an old backlog to sweep meanwhile
    results = []
    sweeper = threading.Thread(target=lambda: results.append(native.prune_receipts(engine, 48, batch=500, max_seconds=600, rate=20_000, clock=lambda: pinned)))
    slices = [list(range(i, conc.CUSTOMERS, conc.WORKERS // 2)) for i in range(conc.WORKERS // 2)]
    jobs = slices + slices
    sweeper.start()
    with ProcessPoolExecutor(max_workers=conc.WORKERS, mp_context=get_context("spawn")) as pool:
        sent = sum(pool.map(conc._stream, [conninfo] * len(jobs), jobs, range(len(jobs))))
    sweeper.join()
    assert sent == conc.CUSTOMERS * 12 * 2 * 2 and results[0]["deleted"] == 20_000
    with psycopg.connect(conninfo) as connection:
        assert connection.execute("SELECT count(*) FROM packet_receipts").fetchone()[0] == conc.CUSTOMERS * 12      # every live receipt kept
        assert connection.execute("""SELECT count(*) FROM customers c LEFT JOIN (SELECT customer_id, sum(billed_in) b FROM sessions GROUP BY 1) s
                                     ON s.customer_id = c.id WHERE c.bytes_in <> coalesce(s.b, 0)""").fetchone()[0] == 0
    engine.dispose()
