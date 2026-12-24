"""The funding boundary under genuinely parallel connections on PostgreSQL (audit finalisation, 2026-12-03).

Set NG_DATABASE_URL to a disposable PostgreSQL database. Each test builds its own schema and drops only that. Administrators here are NOT the Owner: they are the ISP administrators that
the boundary is about. The invariants after every parallel burst: the total of all wallets never exceeds what the Owner put in, no wallet passes its credit limit, every balance equals the
sum of its ledger (`/api/wallet/verify`), and an idempotency key takes effect once.
"""
import os
import threading
from collections import Counter

import pytest
from sqlalchemy import func, select

from ng.models import Reseller, WalletLedger
from test_postgres_wallet import run_all, schema                  # noqa: F401  (the schema fixture)
from test_wallet import World

pytestmark = pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")


def world_on(url):
    w = World(url, enable=False)
    w.settings(currency="IRT", writes_enabled=True)
    w.parent = w.admin("parent", "reseller_admin", w.a, grants=["wallet.read", "wallet.adjust", "wallet.transfer"])
    return w


def total(w):
    with w.app.state.sessions() as db:
        return int(db.scalar(select(func.coalesce(func.sum(Reseller.wallet_units), 0))))


def verified(w):
    report = w.http.get("/api/wallet/verify", headers=w.auth).json()
    assert report["ok"] is True, report


def test_parallel_attempts_to_add_money_or_credit_all_fail_and_nothing_changes(schema):          # noqa: F811
    w = world_on(schema)
    w.adjust(w.a, 1000)
    codes = []
    lock = threading.Lock()

    def attempt(i):
        if i % 3 == 0:
            r = w.adjust(w.a1, 900 + i, headers=w.parent, k=f"mint-key-{i:06d}")
        elif i % 3 == 1:
            r = w.http.post("/api/wallet/credit-limit", headers=w.parent, json={"reseller_id": w.a1, "credit_limit": 10_000 + i})
        else:
            r = w.adjust(w.a, 500 + i, headers=w.parent, k=f"self-key-{i:06d}")                  # its own wallet
        with lock:
            codes.append((r.status_code, r.json().get("detail")))

    run_all(48, attempt)
    assert set(codes) == {(403, "unbacked_credit"), (403, "credit_limit_owner_only"), (403, "own_wallet")}, Counter(codes)
    assert total(w) == 1000 and w.account(w.a1)["balance"] == 0
    verified(w)


def test_parallel_funding_transfers_conserve_money_and_never_overdraw(schema):                  # noqa: F811
    w = world_on(schema)
    w.adjust(w.a, 1000)
    results, lock = [], threading.Lock()

    def fund(i):
        r = w.http.post("/api/wallet/transfer", headers=w.parent, json={"from_id": w.a, "to_id": w.a1, "amount": 60, "key": f"fund-key-{i:06d}"})
        with lock:
            results.append((r.status_code, r.json().get("detail")))

    run_all(40, fund)
    ok = sum(1 for code, _ in results if code == 200)
    assert ok == 16 and sum(1 for code, d in results if (code, d) == (400, "insufficient_funds")) == 24, Counter(results)       # 16 x 60 = 960 <= 1000 < 17 x 60
    assert (w.account(w.a)["balance"], w.account(w.a1)["balance"], total(w)) == (1000 - 16 * 60, 16 * 60, 1000)
    verified(w)


def test_one_idempotency_key_sent_in_parallel_takes_effect_once(schema):                         # noqa: F811
    w = world_on(schema)
    w.adjust(w.a, 500)
    replays = []

    def same(i):
        r = w.http.post("/api/wallet/transfer", headers=w.parent, json={"from_id": w.a, "to_id": w.a1, "amount": 100, "key": "one-key-for-all-000001"})
        replays.append((r.status_code, r.json().get("replayed")))

    run_all(30, same)
    assert Counter(code for code, _ in replays) == {200: 30}
    assert (w.account(w.a)["balance"], w.account(w.a1)["balance"]) == (400, 100)                  # one effect
    verified(w)


def test_parallel_corrections_never_pass_the_credit_limit(schema):                               # noqa: F811
    w = world_on(schema)
    w.adjust(w.a1, 300)
    codes = []
    lock = threading.Lock()

    def cut(i):
        r = w.adjust(w.a1, -25, reason="correction", headers=w.parent, k=f"cut-key-{i:06d}")
        with lock:
            codes.append((r.status_code, r.json().get("detail")))

    run_all(30, cut)
    assert sum(1 for c, _ in codes if c == 200) == 12 and sum(1 for c in codes if c == (400, "insufficient_funds")) == 18, Counter(codes)    # 12 x 25 = 300
    assert w.account(w.a1)["balance"] == 0 and total(w) == 0
    verified(w)


def test_one_correction_reversed_in_parallel_is_reversed_once(schema):                           # noqa: F811
    w = world_on(schema)
    w.adjust(w.a1, 400)
    cut = w.adjust(w.a1, -150, reason="correction", headers=w.parent).json()
    codes = []
    lock = threading.Lock()

    def undo(i):
        r = w.http.post("/api/wallet/reverse", headers=w.parent, json={"ledger_id": cut["id"], "key": f"undo-key-{i:06d}"})
        with lock:
            codes.append((r.status_code, r.json().get("detail")))

    run_all(20, undo)
    with w.app.state.sessions() as db:
        n = db.scalar(select(func.count()).select_from(WalletLedger).where(WalletLedger.reverses_id == cut["id"]))
    assert n == 1, n                                                                              # one reversal row: on v0.1.6 twenty parallel reversals posted eleven
    assert Counter(c for c, _ in codes)[200] == 1 and all(d == "already_reversed" for c, d in codes if c != 200), Counter(codes)
    assert w.account(w.a1)["balance"] == 400 and total(w) == 400                                  # back to what the Owner put in, never above
    verified(w)


def test_a_mixed_parallel_storm_by_non_owners_never_lifts_the_total_above_the_owners_credit(schema):  # noqa: F811
    w = world_on(schema)
    w.adjust(w.a, 2000); w.adjust(w.a1, 500)
    ceiling = total(w)

    def storm(i):
        pick = i % 6
        if pick == 0:
            w.adjust(w.a1, 700, headers=w.parent, k=f"s-mint-{i:06d}")
        elif pick == 1:
            w.adjust(w.a1, -40, headers=w.parent, k=f"s-cut-{i:06d}")
        elif pick == 2:
            w.http.post("/api/wallet/transfer", headers=w.parent, json={"from_id": w.a, "to_id": w.a1, "amount": 50, "key": f"s-move-{i:06d}"})
        elif pick == 3:
            w.http.post("/api/wallet/credit-limit", headers=w.parent, json={"reseller_id": w.a1, "credit_limit": 5000})
        elif pick == 4:
            w.http.post("/api/wallet/transfer", headers=w.parent, json={"from_id": w.a1, "to_id": w.a, "amount": 50, "key": f"s-up-{i:06d}"})
        else:
            w.adjust(w.a, 800, headers=w.parent, k=f"s-self-{i:06d}")

    run_all(60, storm)
    assert total(w) <= ceiling
    with w.app.state.sessions() as db:
        assert all(int(r.wallet_units) >= -int(r.credit_limit or 0) for r in db.scalars(select(Reseller)).all())
        assert db.scalar(select(func.count()).select_from(WalletLedger).where(WalletLedger.delta > 0, WalletLedger.kind == "adjustment", WalletLedger.actor_name == "parent")) == 0
    verified(w)
