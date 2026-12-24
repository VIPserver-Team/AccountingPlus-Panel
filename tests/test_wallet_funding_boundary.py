"""The funding boundary (audit finalisation, 2026-12-03): money enters the system only by an explicit Owner or GOD act; nobody below can create it, for itself or for a descendant.

Rules proved here, on a disposable database with made-up amounts:
* an ISP administrator never adjusts, limits or reverses its OWN wallet (first audit pass);
* it may TAKE money away from a descendant (a correction) but cannot ADD it: funding a descendant is `transfer`, which debits the funder, so the total is conserved;
* it cannot raise a credit limit (spending power nobody paid for); it may lower one;
* the Owner and a GOD administrator keep the explicit administrative powers, each audited with who and why;
* a long random sequence of operations by non-Owner administrators can never make the total of all wallets grow.
"""
import random

import pytest
from sqlalchemy import func, select

from ng.models import AuditEvent, Reseller, WalletLedger
from test_wallet import World, key


@pytest.fixture()
def w():
    shop = World()
    shop.parent = shop.admin("parent", "reseller_admin", shop.a, grants=["wallet.read", "wallet.adjust", "wallet.transfer"])
    shop.child = shop.admin("child", "reseller_admin", shop.a1, grants=["wallet.read", "wallet.adjust", "wallet.transfer"])
    return shop


def total(w):
    with w.app.state.sessions() as db:
        return int(db.scalar(select(func.coalesce(func.sum(Reseller.wallet_units), 0))))


def limit_of(w, rid):
    with w.app.state.sessions() as db:
        return int(db.get(Reseller, rid).credit_limit or 0)


def detail(response):
    return response.json().get("detail")


def test_a_parent_cannot_add_money_to_a_descendant_but_the_owner_can(w):
    refused = w.adjust(w.a1, 500, headers=w.parent)
    assert refused.status_code == 403 and detail(refused) == "unbacked_credit"
    assert w.account(w.a1)["balance"] == 0 and total(w) == 0
    assert w.adjust(w.a1, 500).status_code == 200                                   # the Owner: explicit, audited administrative credit
    assert total(w) == 500


def test_a_parent_may_take_money_away_from_a_descendant_and_it_vanishes_instead_of_moving(w):
    w.adjust(w.a1, 500)
    taken = w.adjust(w.a1, -200, reason="correction", headers=w.parent)
    assert taken.status_code == 200
    assert w.account(w.a1)["balance"] == 300 and w.account(w.a)["balance"] == 0 and total(w) == 300       # not credited to the parent: value destroyed, never created


def test_funding_a_descendant_is_a_transfer_that_debits_the_funder(w):
    w.adjust(w.a, 1000)
    assert w.http.post("/api/wallet/transfer", headers=w.parent, json={"from_id": w.a, "to_id": w.a1, "amount": 400, "key": key()}).status_code == 200
    assert (w.account(w.a)["balance"], w.account(w.a1)["balance"], total(w)) == (600, 400, 1000)
    poor = w.http.post("/api/wallet/transfer", headers=w.parent, json={"from_id": w.a, "to_id": w.a1, "amount": 700, "key": key()})
    assert poor.status_code == 400 and detail(poor) == "insufficient_funds" and total(w) == 1000
    up = w.http.post("/api/wallet/transfer", headers=w.child, json={"from_id": w.a1, "to_id": w.a, "amount": 10, "key": key()})
    assert up.status_code == 403 and total(w) == 1000                                                          # money never moves up (the child has no reach over its parent)


def test_a_parent_cannot_raise_a_descendants_credit_limit_but_may_lower_it(w):
    assert w.http.post("/api/wallet/credit-limit", headers=w.auth, json={"reseller_id": w.a1, "credit_limit": 1000}).status_code == 200      # the Owner
    refused = w.http.post("/api/wallet/credit-limit", headers=w.parent, json={"reseller_id": w.a1, "credit_limit": 5000})
    assert refused.status_code == 403 and detail(refused) == "credit_limit_owner_only" and limit_of(w, w.a1) == 1000
    assert w.http.post("/api/wallet/credit-limit", headers=w.parent, json={"reseller_id": w.a1, "credit_limit": 200}).status_code == 200
    assert limit_of(w, w.a1) == 200
    own = w.http.post("/api/wallet/credit-limit", headers=w.parent, json={"reseller_id": w.a, "credit_limit": 5})
    assert own.status_code == 403 and detail(own) == "own_wallet"


def test_every_balance_change_has_a_ledger_row_with_the_acting_administrator_and_an_audit_event(w):
    w.adjust(w.a, 1000, reason="bank deposit INV-1", reference="INV-1")
    w.http.post("/api/wallet/transfer", headers=w.parent, json={"from_id": w.a, "to_id": w.a1, "amount": 100, "key": key()})
    w.adjust(w.a1, -30, reason="correction", headers=w.parent)
    with w.app.state.sessions() as db:
        rows = db.scalars(select(WalletLedger)).all()
        actions = [e.action for e in db.scalars(select(AuditEvent).where(AuditEvent.action.like("wallet.%"))).all()]
    assert len(rows) == 4 and all(r.actor_id and r.reason and r.created_at for r in rows)                 # deposit, transfer out, transfer in, correction
    assert sorted(actions) == ["wallet.adjust", "wallet.adjust", "wallet.transfer"]
    assert w.http.get("/api/wallet/verify", headers=w.auth).json()["ok"] is True                          # every balance equals the sum of its ledger


def test_non_owner_administrators_cannot_make_the_total_grow_whatever_they_try(w):
    rng = random.Random(20261203)
    w.adjust(w.a, 2000); w.adjust(w.a1, 1000); w.adjust(w.b, 500)
    actors = {"parent": (w.parent, [w.a1]), "child": (w.child, [])}                                      # what each may touch: its descendants (own is refused)
    everyone = [w.a, w.a1, w.b, w.root]
    ceiling, seen = total(w), []
    for step in range(300):
        name = rng.choice(list(actors))
        headers = actors[name][0]
        target = w.a1 if rng.random() < 0.5 else rng.choice(everyone)
        before, limits = total(w), {r: limit_of(w, r) for r in everyone}
        op = rng.choice(["adjust+", "adjust-", "transfer", "limit+", "limit-", "reverse"])
        if op == "adjust+":
            r = w.adjust(target, rng.randint(1, 900), headers=headers)
        elif op == "adjust-":
            r = w.adjust(target, -rng.randint(1, 300), headers=headers)
        elif op == "transfer":
            src, dst = (w.a, w.a1) if rng.random() < 0.6 else rng.sample(everyone, 2)                    # often the one legitimate direction, so that the property is not vacuous
            r = w.http.post("/api/wallet/transfer", headers=headers, json={"from_id": src, "to_id": dst, "amount": rng.randint(1, 400), "key": key()})
        elif op == "limit+":
            r = w.http.post("/api/wallet/credit-limit", headers=headers, json={"reseller_id": target, "credit_limit": limits[target] + rng.randint(1, 9000)})
        elif op == "limit-":
            r = w.http.post("/api/wallet/credit-limit", headers=headers, json={"reseller_id": target, "credit_limit": max(0, limits[target] - rng.randint(0, 50))})
        else:
            with w.app.state.sessions() as db:
                row = db.scalar(select(WalletLedger).order_by(func.random()).limit(1))
                entry = row.id if row is not None else "missing"
            r = w.http.post("/api/wallet/reverse", headers=headers, json={"ledger_id": entry, "key": key()})
        after = total(w)
        assert after <= ceiling, (step, name, op, r.status_code, r.text[:80], ceiling, after)             # nothing a non-Owner does lifts the total above what the Owner put in (it may destroy value and take back its own destruction)
        assert all(limit_of(w, rid) <= limits[rid] for rid in everyone), (step, name, op)                  # nor spending power
        with w.app.state.sessions() as db:
            assert all(int(x.wallet_units) >= -int(x.credit_limit or 0) for x in db.scalars(select(Reseller)).all()), (step, name, op)
        seen.append((op, r.status_code))
    assert any(op == "transfer" and code == 200 for op, code in seen) and any(op == "adjust-" and code == 200 for op, code in seen)      # the property was exercised, not vacuous
    assert w.http.get("/api/wallet/verify", headers=w.auth).json()["ok"] is True


def test_the_owner_keeps_its_explicit_administrative_powers(w):
    assert w.adjust(w.a, 700).status_code == 200
    assert w.http.post("/api/wallet/credit-limit", headers=w.auth, json={"reseller_id": w.a, "credit_limit": 300}).status_code == 200
    assert w.http.post("/api/wallet/admin-credit", headers=w.auth, json={"reseller_id": w.b, "amount": 50, "reason": "goodwill", "key": key()}).status_code == 200
    assert total(w) == 750


def test_an_isp_administrator_reverses_only_its_own_correction(w):
    owner_entry = w.adjust(w.a1, 500).json()                                                     # the Owner's credit
    cut = w.adjust(w.a1, -100, reason="correction", headers=w.parent).json()                      # the parent's own correction
    refused = w.http.post("/api/wallet/reverse", headers=w.parent, json={"ledger_id": owner_entry["id"], "key": key()})
    assert refused.status_code == 403 and detail(refused) == "reversal_owner_only" and w.account(w.a1)["balance"] == 400
    ok = w.http.post("/api/wallet/reverse", headers=w.parent, json={"ledger_id": cut["id"], "key": key()})
    assert ok.status_code == 200 and w.account(w.a1)["balance"] == 500 and total(w) == 500       # it undoes its own cut: the total returns, never exceeds, what the Owner put in
    again = w.http.post("/api/wallet/reverse", headers=w.parent, json={"ledger_id": cut["id"], "key": key()})
    assert again.status_code == 400 and detail(again) == "already_reversed"
    other = w.adjust(w.a1, -50, reason="owner penalty").json()                                    # an Owner debit: the parent cannot undo it
    assert detail(w.http.post("/api/wallet/reverse", headers=w.parent, json={"ledger_id": other["id"], "key": key()})) == "reversal_owner_only"
    assert w.http.post("/api/wallet/reverse", headers=w.auth, json={"ledger_id": other["id"], "key": key()}).status_code == 200      # the Owner can
