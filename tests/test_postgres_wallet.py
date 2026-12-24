"""Wallet and charging concurrency against PostgreSQL, where row locking and foreign keys are real.

Set NG_DATABASE_URL to a disposable PostgreSQL database before running it. SQLite proves the logic; this proves the
atomic balance update and the unique idempotency indexes under genuinely parallel connections. Each test builds its own
schema (search_path) and drops only that schema afterwards, so nothing else in the database is read or changed.
"""
import os
import threading
import uuid

import pytest
from sqlalchemy import create_engine, func, select, text

from ng.models import Customer, WalletLedger
from test_pricing import Shop

pytestmark = pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")


@pytest.fixture()
def schema():
    base = os.environ["NG_DATABASE_URL"]
    name = "ngtest_" + uuid.uuid4().hex[:12]
    boot = create_engine(base, isolation_level="AUTOCOMMIT")
    with boot.connect() as connection:
        connection.execute(text(f'CREATE SCHEMA "{name}"'))
    yield base + ("&" if "?" in base else "?") + "options=-csearch_path%3D" + name
    with boot.connect() as connection:
        connection.execute(text(f'DROP SCHEMA "{name}" CASCADE'))
    boot.dispose()


def shop_on(url):
    from test_wallet import World
    shop = Shop.__new__(Shop)
    World.__init__(shop, url, enable=False)
    shop.settings(currency="IRT", writes_enabled=True)
    shop.group = shop.make_group(shop.a, "basic")
    shop.group_b = shop.make_group(shop.b, "basic")
    shop.settings(charging_enabled=True)
    return shop


def run_all(count, target):
    threads = [threading.Thread(target=target, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()


def verified(shop):
    report = shop.http.get("/api/wallet/verify", headers=shop.auth).json()
    assert report["ok"] is True, report


def test_parallel_charged_creates_never_overdraw_and_each_charge_has_its_customer(schema):
    shop = shop_on(schema)
    shop.rule(10, reseller_id=shop.a)
    shop.adjust(shop.a, 50)
    results, lock = [], threading.Lock()

    def make(index):
        reply = shop.customer(f"par{index:03d}", k=f"parallel-create-{index:04d}")
        with lock:
            results.append(reply.status_code if reply.status_code == 200 else reply.json().get("detail"))

    run_all(14, make)
    assert results.count(200) == 5, results
    assert shop.balance() == 0
    with shop.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Customer)) == 5
        assert db.scalar(select(func.count()).select_from(WalletLedger).where(WalletLedger.kind == "charge")) == 5
    verified(shop)


def test_the_same_create_sent_in_parallel_charges_once(schema):
    shop = shop_on(schema)
    shop.rule(25, reseller_id=shop.a)
    shop.adjust(shop.a, 1000)
    seen, lock = [], threading.Lock()

    def same(_index):
        reply = shop.customer("only-one", k="parallel-same-0001")
        with lock:
            seen.append(reply.status_code)

    run_all(8, same)
    assert shop.balance() == 975 and len(shop.charges()) == 1
    with shop.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Customer)) == 1
    assert 200 in seen
    verified(shop)


def test_parallel_deposits_with_different_keys_all_land(schema):
    shop = shop_on(schema)
    codes, lock = [], threading.Lock()

    def deposit(index):
        reply = shop.adjust(shop.a, 10 + index, k=f"deposit-key-{index:04d}")
        with lock:
            codes.append(reply.status_code)

    run_all(16, deposit)
    assert codes == [200] * 16, codes
    assert shop.balance() == sum(10 + i for i in range(16))
    verified(shop)


def test_the_same_deposit_key_sent_in_parallel_posts_once(schema):
    shop = shop_on(schema)
    codes, lock = [], threading.Lock()

    def deposit(_index):
        reply = shop.adjust(shop.a, 500, k="same-deposit-0001")
        with lock:
            codes.append(reply.status_code)

    run_all(10, deposit)
    assert shop.balance() == 500, codes
    assert set(codes) <= {200, 409}, codes
    with shop.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(WalletLedger)) == 1
    verified(shop)


def test_parallel_downward_transfers_and_denied_reverse_transfers_preserve_money(schema):
    shop = shop_on(schema)
    shop.adjust(shop.a, 5000)
    shop.adjust(shop.a1, 5000)
    codes, lock = [], threading.Lock()

    def move(index):
        source, target = (shop.a, shop.a1) if index % 2 == 0 else (shop.a1, shop.a)
        reply = shop.http.post("/api/wallet/transfer", headers=shop.auth, json={
            "from_id": source, "to_id": target, "amount": 7, "key": f"swap-key-{index:05d}"})
        with lock:
            codes.append((index, reply.status_code, reply.json().get("detail")))

    run_all(24, move)
    assert sorted(codes) == [(i, 200 if i % 2 == 0 else 400, None if i % 2 == 0 else "transfer_not_in_tree") for i in range(24)]
    assert (shop.balance(shop.a), shop.balance(shop.a1)) == (5000 - 12 * 7, 5000 + 12 * 7)
    assert shop.balance(shop.a) + shop.balance(shop.a1) == 10000
    verified(shop)


def test_parallel_renewals_of_one_customer_with_one_key_charge_once(schema):
    shop = shop_on(schema)
    shop.rule(40, operation="create", reseller_id=shop.a)
    shop.rule(30, operation="renew", reseller_id=shop.a)
    shop.adjust(shop.a, 1000)
    created = shop.customer("renewer", k="renew-create-0001").json()
    before = shop.balance()
    codes, lock = [], threading.Lock()

    def renew(_index):
        reply = shop.renew(created["id"], k="renew-same-0001")
        with lock:
            codes.append(reply.status_code)

    run_all(8, renew)
    assert before - shop.balance() == 30, codes
    verified(shop)
