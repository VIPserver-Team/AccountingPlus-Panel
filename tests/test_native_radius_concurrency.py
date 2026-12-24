"""The native RADIUS functions under real concurrency (separate processes, one PostgreSQL connection each, as FreeRADIUS's pool).

- The same Accounting packet arriving on several connections at once (NAS retransmissions) is applied once.
- Many customers' packets interleaved across connections: every customer's usage equals the sum of its sessions, no receipt twice.
- Simultaneous logins of one customer never exceed the session cap.
Set NG_DATABASE_URL to a disposable PostgreSQL database whose role may create databases.
"""
import os
import random
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta, timezone
from multiprocessing import get_context

import psycopg
import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url

from native_radius_harness import database_url, drop_databases, epoch, nt
from ng.db import create_schema, make_engine, make_sessions
from ng.models import Customer, Group, Nas, RadiusCredential, Reseller

pytestmark = pytest.mark.skipif(not database_url(), reason="NG_DATABASE_URL is not set")

NAS = "203.0.113.60"
CUSTOMERS = 120
WORKERS = 8
T0 = datetime(2026, 12, 9, 8, 0, tzinfo=timezone.utc)          # a constant: every spawned worker must send the same event times
ACCT = ("SELECT ng_radius.accounting(%s, %s, %s, %s, %s, %s, '', %s, '0', %s, '0', %s, %s, '', '', %s, '', '', 'Virtual', 'Framed-User')")


def _conninfo(url: str) -> str:
    return make_url(url).set(drivername="postgresql").render_as_string(hide_password=False)


@pytest.fixture
def database():
    base = database_url()
    url = make_url(base)
    name = f"{url.database}_native_conc"[:63]
    admin = make_engine(base).execution_options(isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        connection.execute(text(f'CREATE DATABASE "{name}"'))
    admin.dispose()
    target = url.set(database=name).render_as_string(hide_password=False)
    engine = make_engine(target)
    create_schema(engine)
    with make_sessions(engine)() as db, db.begin():
        db.add(Reseller(id="r1", name="r1", status="active", max_session_cap=-1, allowed_protocols='["sstp"]'))
        db.flush()
        db.add(Group(id="g1", reseller_id="r1", name="g1", session_cap=2, protocols='["sstp"]', daily_bytes=10 ** 15))
        db.add(Nas(id="n1", name="n1", radius_source_address=NAS, management_address=NAS, secret_ref="x", boot_id=1, accounting_seen_boot=0))
        db.flush()
        for index in range(CUSTOMERS):
            db.add(Customer(id=f"c{index}", reseller_id="r1", group_id="g1", username=f"u{index}", password_hash="x",
                            nt_hash_ref=f"ref{index}", bytes_in=0, bytes_out=0, online_seconds=0))
            db.flush()
            db.add(RadiusCredential(customer_id=f"c{index}", nt_hash_ref=f"ref{index}", nt_hash=nt(f"p{index}")))
    engine.dispose()
    yield target
    drop_databases(base, (target,))


def _stream(conninfo: str, customers: list[int], seed: int) -> int:
    """Start, Interims and Stop for each customer's session; every packet sent twice with different authenticators, half of them
    also by the neighbouring worker (the same customer list is handed to two workers)."""
    rng = random.Random(seed)
    sent = 0
    with psycopg.connect(conninfo, autocommit=True) as connection:
        for step in range(12):
            for index in customers:
                sid = f"s{index}"
                status = "Start" if step == 0 else ("Stop" if step == 11 else "Interim-Update")
                total = step * 1_000_000 + index
                args = (status, NAS, NAS, f"u{index}".encode().hex(), sid.encode().hex(), str(epoch(T0 + timedelta(seconds=20 * step))),
                        str(total), str(total // 2), None, "", b"sstp".hex())
                for _ in range(2):
                    auth = "0x%032x" % rng.getrandbits(128)
                    result = connection.execute(ACCT, (*args[:8], auth, *args[9:])).fetchone()[0]
                    assert result.startswith("ok:"), result
                    sent += 1
    return sent


def _login(conninfo: str, index: int) -> str:
    with psycopg.connect(conninfo, autocommit=True) as connection:
        user = "u0".encode().hex()
        verdict = connection.execute("SELECT ng_radius.authorize(%s, %s, %s, 'pap', NULL)", (user, NAS, NAS)).fetchone()[0]
        assert verdict.startswith("ok:"), verdict
        return connection.execute("SELECT ng_radius.admit(%s, %s, %s, %s, %s, %s, 'pap', NULL, 'master')",
                                  (user, NAS, NAS, f"login{index}".encode().hex(), f"st{index}".encode().hex(), f"0x{index:032x}")).fetchone()[0]


def test_concurrent_streams_bill_once(database):
    conninfo = _conninfo(database)
    slices = [list(range(i, CUSTOMERS, WORKERS // 2)) for i in range(WORKERS // 2)]
    jobs = slices + slices                                     # each slice streamed by two workers at the same time
    with ProcessPoolExecutor(max_workers=WORKERS, mp_context=get_context("spawn")) as pool:
        sent = sum(pool.map(_stream, [conninfo] * len(jobs), jobs, range(len(jobs))))
    assert sent == CUSTOMERS * 12 * 2 * 2
    with psycopg.connect(conninfo) as connection:
        mismatched = connection.execute("""
            SELECT c.id, c.bytes_in, c.bytes_out, coalesce(sum(s.billed_in), 0), coalesce(sum(s.billed_out), 0)
            FROM customers c LEFT JOIN sessions s ON s.customer_id = c.id GROUP BY c.id
            HAVING c.bytes_in <> coalesce(sum(s.billed_in), 0) OR c.bytes_out <> coalesce(sum(s.billed_out), 0)""").fetchall()
        assert mismatched == []
        expected_in = sum(11 * 1_000_000 + index for index in range(CUSTOMERS))
        assert connection.execute("SELECT sum(bytes_in) FROM customers").fetchone()[0] == expected_in
        sessions = connection.execute("SELECT count(*), count(*) FILTER (WHERE state = 'closed'), sum(online_seconds) FROM sessions, "
                                      "(SELECT sum(online_seconds) AS online_seconds FROM customers) c").fetchone()
        assert sessions[0] == CUSTOMERS and sessions[1] == CUSTOMERS
        assert connection.execute("SELECT sum(online_seconds) FROM customers").fetchone()[0] == CUSTOMERS * 220
        assert connection.execute("SELECT count(*) FROM packet_receipts").fetchone()[0] == CUSTOMERS * 12
        buckets = connection.execute("SELECT sum(used) FROM quota_buckets WHERE kind = 'traffic'").fetchone()[0]
        assert buckets == expected_in + sum((11 * 1_000_000 + index) // 2 for index in range(CUSTOMERS))


def test_simultaneous_logins_respect_the_cap(database):
    conninfo = _conninfo(database)
    with ProcessPoolExecutor(max_workers=WORKERS, mp_context=get_context("spawn")) as pool:
        answers = list(pool.map(_login, [conninfo] * 24, range(24)))
    accepted = [answer for answer in answers if answer.startswith("accept|")]
    assert len(accepted) == 2, answers                         # group session_cap = 2
    assert all(answer == "reject|session_cap" for answer in answers if not answer.startswith("accept|"))
    with psycopg.connect(conninfo) as connection:
        assert connection.execute("SELECT count(*) FROM sessions WHERE customer_id = 'c0' AND state = 'leased'").fetchone()[0] == 2



def test_simultaneous_logins_respect_the_multi_login_allowance(database):
    """Enforced Multi-Login with a live WireGuard peer: of 24 simultaneous logins exactly one gets the remaining place (cap 2 = peer + one seat)."""
    conninfo = _conninfo(database)
    from ng.models import ConcurrencySettings, WgPeer, WgPlacement
    engine = make_engine(database)
    with make_sessions(engine)() as db, db.begin():
        db.execute(text("SET LOCAL session_replication_role = replica"))         # the peer's group and server rows are not needed here
        db.add(WgPeer(id="p0", name="p0", group_id="g", customer_id="c0", public_key="k", private_ref="r", tunnel_address="10.0.0.2/32", enabled=1, marker="m"))
        db.flush()
        db.add(WgPlacement(id="pl0", peer_id="p0", server_id="s", actual_state="present", handshake_seconds=10, observed_at=datetime.now(timezone.utc)))
        db.add(ConcurrencySettings(id="default", mode="enforce", scope="all", exclusive_family=0))
    engine.dispose()
    with ProcessPoolExecutor(max_workers=WORKERS, mp_context=get_context("spawn")) as pool:
        answers = list(pool.map(_login, [conninfo] * 24, range(24)))
    accepted = [answer for answer in answers if answer.startswith("accept|")]
    assert len(accepted) == 1, answers
    assert all(answer == "reject|concurrency_limit_reached" for answer in answers if not answer.startswith("accept|"))
    with psycopg.connect(conninfo) as connection:
        assert connection.execute("SELECT count(*) FROM audit_events WHERE action = 'concurrency.denied'").fetchone()[0] == 23

def test_only_a_missing_credential_takes_the_python_path(database):
    """The native authorize answers every login itself, the Multi-Login rule included (ng_radius.concurrency_gate runs in admit); it hands a
    login to the Python path (FreeRADIUS runs the exec bridge to the API) only when the customer's NT hash row is missing."""
    conninfo = _conninfo(database)
    user = b"u1".hex()

    def verdict():
        with psycopg.connect(conninfo, autocommit=True) as connection:
            return connection.execute("SELECT ng_radius.authorize(%s, %s, %s, 'pap', NULL)", (user, NAS, NAS)).fetchone()[0]

    assert verdict().startswith("ok:0x")
    with psycopg.connect(conninfo, autocommit=True) as connection:
        connection.execute("INSERT INTO concurrency_settings (id, mode, scope, exclusive_family) VALUES ('default', 'enforce', 'all', 0)")
        assert verdict().startswith("ok:0x")
        connection.execute("UPDATE concurrency_settings SET mode = 'off'")
        connection.execute("DELETE FROM radius_credentials WHERE customer_id = 'c1'")
        assert verdict() == "fallback"                                          # no usable NT hash: never guess, let the API decide
