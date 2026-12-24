"""Tariffs, price previews, and charging customer operations through the wallet. Disposable databases, made-up prices."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from ng.api.app import create_app
from ng.models import BillingOperation, Customer, MoneySettings, WalletLedger
from test_wallet import World, key

DAY = 86400


class Shop(World):
    """A World with a group under reseller A and helpers for tariffs and charged customer operations."""

    def __init__(self, charging=True, currency="IRT", url="sqlite://"):
        super().__init__(url=url, enable=False)
        self.settings(currency=currency, writes_enabled=True)
        self.group = self.make_group(self.a, "basic")
        self.group_b = self.make_group(self.b, "basic")
        if charging:
            self.settings(charging_enabled=True)

    def make_group(self, rid, name, quota=None):
        return self.http.post("/api/groups", headers=self.auth, json={
            "reseller_id": rid, "name": name, "session_cap": 1, "protocols": ["sstp"],
            "traffic_quota_bytes": quota, "relative_seconds": 30 * DAY}).json()["id"]               # the GROUP defines the validity: 30 days

    def rule(self, amount, operation="create", activate=True, **dims):
        made = self.http.post("/api/pricing/rules", headers=self.auth, json={
            "operation": operation, "amount": amount, **dims})
        assert made.status_code == 200, made.text
        if activate:
            done = self.http.post(f"/api/pricing/rules/{made.json()['id']}/activate", headers=self.auth)
            assert done.status_code == 200, done.text
        return made.json()["id"]

    def customer(self, name, k=None, rid=None, group=None, headers=None, **extra):
        headers = dict(headers or self.auth)
        if k:
            headers["Idempotency-Key"] = k
        return self.http.post("/api/customers", headers=headers, json={
            "reseller_id": rid or self.a, "group_id": group or self.group, "username": name, "password": "pw-" + name, **extra})      # validity, traffic and Multi-Login come from the group

    def renew(self, ident, k=None, seconds=30 * DAY):
        headers = dict(self.auth)
        if k:
            headers["Idempotency-Key"] = k
        return self.http.post(f"/api/customers/{ident}", headers=headers, json={"renew_seconds": seconds})

    def bulk_renew(self, ids, k=None, seconds=30 * DAY):
        headers = dict(self.auth)
        if k:
            headers["Idempotency-Key"] = k
        return self.http.post("/api/customers/bulk", headers=headers, json={
            "ids": ids, "action": "renew", "renew_seconds": seconds, "confirm": True})

    def balance(self, rid=None):
        return self.account(rid or self.a)["balance"]

    def count(self, table):
        with self.app.state.sessions() as db:
            return db.scalar(select(func.count()).select_from(table))

    def charges(self):
        return [row for row in self.rows() if row.kind == "charge"]

    def quote(self, rid=None, **params):
        return self.http.get("/api/pricing/quote", headers=self.auth, params={
            "reseller_id": rid or self.a, "operation": "create", **params}).json()


@pytest.fixture()
def shop():
    return Shop()


# ----------------------------------------------------------------------------- tariff lifecycle


def test_a_tariff_needs_a_currency_and_a_new_rule_starts_as_an_inactive_draft():
    bare = World(enable=False)
    refused = bare.http.post("/api/pricing/rules", headers=bare.auth, json={"operation": "create", "amount": 100})
    assert refused.status_code == 400 and refused.json()["detail"] == "currency_required"
    shop = Shop(charging=False)
    draft = shop.http.post("/api/pricing/rules", headers=shop.auth, json={"operation": "create", "amount": 100}).json()
    assert (draft["status"], draft["version"], draft["currency"], draft["amount"]) == ("draft", 1, "IRT", 100)
    assert shop.quote()["problem"] == "price_not_configured"                    # a draft prices nothing


def test_prices_are_whole_numbers_inside_sane_bounds(shop):
    post = lambda **body: shop.http.post("/api/pricing/rules", headers=shop.auth, json={"operation": "create", **body})
    assert post(amount=-1).json()["detail"] == "amount_invalid"
    assert post(amount=10**30).json()["detail"] == "amount_invalid"
    assert post(amount=1.5).status_code == 422 and post(amount=True).status_code == 422
    assert post(amount=10, protocol="telnet").json()["detail"] == "price_protocol"
    assert post(amount=10, duration_days=0).json()["detail"] == "price_duration"
    assert post(amount=10, quota_bytes=0).json()["detail"] == "price_quota"
    assert shop.http.post("/api/pricing/rules", headers=shop.auth, json={"operation": "refund", "amount": 5}).json()["detail"] == "price_operation"
    assert post(amount=10, group_id="no-such-group").json()["detail"] == "price_group"   # a group price names a group that exists (a group default needs no ISP any more)


def test_only_the_owner_activates_and_retires_and_the_history_is_kept(shop):
    scoped = shop.admin("pricer", "reseller_admin", shop.a, grants=["pricing.read", "pricing.write"])
    mine = shop.http.post("/api/pricing/rules", headers=scoped, json={"operation": "create", "amount": 500, "reseller_id": shop.a})
    assert mine.status_code == 200 and mine.json()["status"] == "draft"
    assert shop.http.post(f"/api/pricing/rules/{mine.json()['id']}/activate", headers=scoped).status_code == 403
    assert shop.http.post("/api/pricing/rules", headers=scoped, json={"operation": "create", "amount": 5}).status_code == 403
    assert shop.http.post("/api/pricing/rules", headers=scoped, json={
        "operation": "create", "amount": 5, "reseller_id": shop.b}).status_code == 403            # not their ISP
    first = shop.http.post(f"/api/pricing/rules/{mine.json()['id']}/activate", headers=shop.auth).json()
    assert first["status"] == "active" and first["effective_from"]
    second = shop.http.post("/api/pricing/rules", headers=shop.auth, json={
        "operation": "create", "amount": 700, "reseller_id": shop.a, "supersedes_id": first["id"]}).json()
    assert second["version"] == 2
    shop.http.post(f"/api/pricing/rules/{second['id']}/activate", headers=shop.auth)
    chain = shop.http.get(f"/api/pricing/rules/{second['id']}/history", headers=scoped).json()["items"]
    assert [(r["version"], r["status"], r["amount"]) for r in chain] == [(2, "active", 700), (1, "retired", 500)]
    assert chain[1]["effective_to"] and chain[1]["effective_to"] <= chain[0]["effective_from"]
    assert shop.quote(group_id=None)["unit_amount"] == 700
    assert shop.http.post(f"/api/pricing/rules/{second['id']}/retire", headers=scoped).status_code == 403
    assert shop.http.post(f"/api/pricing/rules/{second['id']}/retire", headers=shop.auth).json()["status"] == "retired"
    assert shop.http.post(f"/api/pricing/rules/{second['id']}/retire", headers=shop.auth).json()["status"] == "retired"   # twice is fine
    assert shop.quote()["problem"] == "price_not_configured"


def test_the_same_scope_cannot_hold_two_active_rules_and_a_supersede_must_price_the_same_thing(shop):
    one = shop.rule(100, reseller_id=shop.a)
    twin = shop.http.post("/api/pricing/rules", headers=shop.auth, json={"operation": "create", "amount": 120, "reseller_id": shop.a}).json()
    clash = shop.http.post(f"/api/pricing/rules/{twin['id']}/activate", headers=shop.auth)
    assert clash.status_code == 400 and clash.json()["detail"] == "price_rule_overlap"
    other = shop.http.post("/api/pricing/rules", headers=shop.auth, json={
        "operation": "create", "amount": 1, "reseller_id": shop.a, "service_family": "classic_vpn", "supersedes_id": one})
    assert other.json()["detail"] == "price_supersede_dimensions"
    again = shop.http.post(f"/api/pricing/rules/{one}/activate", headers=shop.auth)
    assert again.json()["detail"] == "price_not_draft"


def test_the_currency_cannot_change_while_rules_exist(shop):
    shop.rule(100)
    locked = shop.settings(currency="IRR")
    assert locked.status_code == 400 and locked.json()["detail"] == "currency_locked"


# ----------------------------------------------------------------------------- which rule applies


def test_an_isp_uses_its_own_tariff_else_the_owners_base_and_never_another_isps(shop):
    everyone = shop.rule(1000)
    assert shop.quote()["unit_amount"] == 1000 and shop.quote()["rule"]["id"] == everyone and shop.quote()["source"] == "owner_base"
    parent = shop.rule(900, reseller_id=shop.root)
    assert shop.quote()["rule"]["id"] == everyone                                # a parent ISP's private tariff is not inherited
    sub = shop.rule(800, reseller_id=shop.a)
    assert shop.quote()["rule"]["id"] == sub and shop.quote()["source"] == "isp"    # the customer's own ISP wins over the base
    assert shop.quote(rid=shop.b)["rule"]["id"] == everyone                      # a sibling does not see or use A's rule
    assert shop.quote(rid=shop.a1)["rule"]["id"] == everyone                     # a sub-ISP does not silently take its parent's price
    assert parent != sub
    specific = shop.rule(700, reseller_id=shop.a, group_id=shop.group, duration_days=30)
    answer = shop.quote(group_id=shop.group, duration_days=30)
    assert answer["rule"]["id"] == specific and answer["source"] == "isp_group"      # a group exception is explicit
    assert shop.quote(group_id=shop.group, duration_days=60)["rule"]["id"] == specific  # the price of a group does not depend on a duration: the group already says what it gives
    assert shop.quote(group_id=shop.group)["rule"]["id"] == specific                     # (this was the "price not configured" bug: a customer with no duration never matched a 30-day line)


def test_two_equally_good_rules_are_an_error_never_a_guess(shop):
    shop.rule(100, reseller_id=shop.a, protocol="classic_vpn")
    shop.rule(120, reseller_id=shop.a, duration_days=30)
    answer = shop.quote(protocol="classic_vpn", duration_days=30)
    assert answer["priced"] is False and answer["problem"] == "price_ambiguous"
    assert shop.quote(duration_days=30)["unit_amount"] == 120                      # naming only one dimension is unambiguous
    assert shop.quote(protocol="classic_vpn")["unit_amount"] == 100
    shop.adjust(shop.a, 1000)
    refused = shop.customer("tied", k="create-tied-000001")                        # a 30-day customer matches both lines of the same weight
    assert refused.status_code == 400 and refused.json()["detail"] == "price_ambiguous"
    assert shop.count(Customer) == 0 and shop.balance() == 1000


def test_a_quote_shows_the_total_the_balance_and_whether_it_is_enough(shop):
    shop.rule(250, reseller_id=shop.a)
    shop.adjust(shop.a, 600)
    quote = shop.quote(quantity=3)
    assert (quote["unit_amount"], quote["total"], quote["available"], quote["sufficient"]) == (250, 750, 600, False)
    assert quote["problem"] == "insufficient_funds" and quote["currency"] == "IRT" and quote["charging_enabled"] is True
    assert shop.quote(quantity=2)["sufficient"] is True
    assert shop.http.get("/api/pricing/quote", headers=shop.auth, params={
        "reseller_id": shop.a, "operation": "create", "quantity": 0}).status_code == 400
    scoped = shop.admin("viewer", "reseller_admin", shop.b, grants=["pricing.read"])
    assert shop.http.get("/api/pricing/quote", headers=scoped, params={
        "reseller_id": shop.a, "operation": "create"}).status_code == 403


def test_a_retired_rule_prices_nothing_and_a_charge_made_under_it_keeps_its_amount(shop):
    rid = shop.rule(100, reseller_id=shop.a)
    shop.adjust(shop.a, 500)
    shop.customer("early", k="create-early-00001")
    shop.http.post(f"/api/pricing/rules/{rid}/retire", headers=shop.auth)
    assert shop.quote()["problem"] == "price_not_configured"
    assert shop.charges()[0].delta == -100 and shop.balance() == 400
    late = shop.customer("late", k="create-late-000001")                       # the Administrator is not stopped by the missing price (BUG-016) ...
    assert late.status_code == 200 and len(shop.charges()) == 1 and shop.balance() == 400       # ... and nothing is charged for it


# ----------------------------------------------------------------------------- charging customer operations


def test_nothing_is_charged_while_charging_is_off_even_with_rules_and_funds():
    shop = Shop(charging=False)
    shop.rule(100, reseller_id=shop.a)
    shop.adjust(shop.a, 1000)
    assert shop.customer("free-1").status_code == 200
    assert shop.balance() == 1000 and not shop.charges() and shop.count(BillingOperation) == 0


def test_creating_a_customer_debits_the_tariff_once_and_a_retry_with_the_same_key_does_not_charge_again(shop):
    shop.rule(250, reseller_id=shop.a)
    shop.adjust(shop.a, 1000)
    first = shop.customer("alice", k="create-alice-0001")
    assert first.status_code == 200
    assert shop.balance() == 750
    charge = shop.charges()[0]
    assert (charge.delta, charge.kind, charge.customer_name, charge.balance_after) == (-250, "charge", "alice", 750)
    again = shop.customer("alice", k="create-alice-0001")
    assert again.status_code == 200 and again.json()["id"] == first.json()["id"]
    assert shop.balance() == 750 and len(shop.charges()) == 1
    other = shop.customer("alice", k="create-alice-0002")                         # a new key with the same name is a duplicate username
    assert other.status_code >= 400 and shop.balance() == 750
    reuse = shop.customer("bob", k="create-alice-0001")                           # same key, different request
    assert reuse.status_code == 400 and reuse.json()["detail"] == "idempotency_conflict"
    assert shop.balance() == 750


def test_a_charged_create_without_a_client_key_still_charges_once_per_new_customer(shop):
    shop.rule(100, reseller_id=shop.a)
    shop.adjust(shop.a, 1000)
    assert shop.customer("carol").status_code == 200
    assert shop.balance() == 900 and len(shop.charges()) == 1


def test_insufficient_funds_creates_no_customer_and_no_charge(shop):
    shop.rule(300, reseller_id=shop.a)
    shop.adjust(shop.a, 100)
    refused = shop.customer("poor", k="create-poor-00001")
    assert refused.status_code == 400 and refused.json()["detail"] == "insufficient_funds"
    assert shop.count(Customer) == 0 and shop.balance() == 100 and not shop.charges() and shop.count(BillingOperation) == 0
    shop.adjust(shop.a, 200)
    assert shop.customer("poor", k="create-poor-00001").status_code == 200       # the same key works once funded
    assert shop.balance() == 0 and len(shop.charges()) == 1


def test_the_credit_limit_lets_a_reseller_go_into_agreed_debt_and_no_further(shop):
    shop.rule(300, reseller_id=shop.a)
    shop.http.post("/api/wallet/credit-limit", headers=shop.auth, json={"reseller_id": shop.a, "credit_limit": 500})
    assert shop.customer("d1", k="create-d1-000001").status_code == 200
    assert shop.balance() == -300
    assert shop.customer("d2", k="create-d2-000001").status_code == 400          # -600 is past the -500 limit
    assert shop.balance() == -300 and shop.count(Customer) == 1
    account = shop.account(shop.a)
    assert (account["debt"], account["available"]) == (300, 200)


def test_an_unpriced_operation_never_stops_the_administrator_and_charges_nothing(shop):
    """BUG-016 (Owner, 2026-12-13): the Administrator and GOD never need a price; nothing is priced, charged or written to a ledger for them."""
    made = shop.customer("nopricing", k="create-np-000001")
    assert made.status_code == 200 and shop.count(Customer) == 1
    assert not shop.charges() and shop.balance() == 0
    assert shop.customer("nopricing", k="create-np-000001").status_code == 200 and shop.count(Customer) == 1          # the same request again creates nothing


def test_a_free_tariff_creates_a_customer_and_records_a_zero_operation_without_a_ledger_row(shop):
    shop.rule(0, reseller_id=shop.a)
    assert shop.customer("gift", k="create-gift-00001").status_code == 200
    assert not shop.charges() and shop.count(BillingOperation) == 1


def test_a_batch_is_charged_per_customer_atomically_and_replays_cleanly(shop):
    shop.rule(100, reseller_id=shop.a)
    shop.adjust(shop.a, 1000)

    def batch(k, expression="u{1-4}"):
        headers = dict(shop.auth, **{"Idempotency-Key": k})
        return shop.http.post("/api/customers/batch", headers=headers, json={
            "expression": expression, "reseller_id": shop.a, "group_id": shop.group, "password_length": 6})

    done = batch("batch-first-0001")
    assert done.status_code == 200 and done.json()["written"] == 4
    assert shop.balance() == 600 and shop.charges()[0].delta == -400
    replay = batch("batch-first-0001")
    assert replay.status_code == 200 and replay.json().get("replayed") is True
    assert shop.balance() == 600 and shop.count(Customer) == 4
    shop.adjust(shop.a, -450, reason="correction")                                   # leave 150: not enough for five more
    big = batch("batch-second-001", "v{1-5}")
    assert big.status_code == 400 and big.json()["detail"] == "insufficient_funds"
    assert shop.count(Customer) == 4 and shop.balance() == 150 and len(shop.charges()) == 1


def test_a_partial_batch_charges_only_for_the_customers_it_actually_creates(shop):
    shop.rule(100, reseller_id=shop.a)
    shop.adjust(shop.a, 1000)
    shop.customer("p2", k="create-p2-0000001")
    assert shop.balance() == 900
    headers = dict(shop.auth, **{"Idempotency-Key": "batch-partial-001"})
    out = shop.http.post("/api/customers/batch", headers=headers, json={
        "expression": "p{1-3}", "reseller_id": shop.a, "group_id": shop.group, "password_length": 6, "mode": "partial"}).json()
    assert out["written"] == 2 and out["duplicates"] == ["p2"]
    assert shop.balance() == 700


def test_renewing_charges_the_renew_tariff_once_and_the_retry_changes_nothing(shop):
    shop.rule(0, operation="create", reseller_id=shop.a)
    shop.rule(400, operation="renew", reseller_id=shop.a, duration_days=30)
    shop.adjust(shop.a, 1000)
    ident = shop.customer("renewme", k="create-renew-0001").json()["id"]
    assert shop.balance() == 1000
    assert shop.renew(ident, k="renew-first-0001").status_code == 200
    assert shop.balance() == 600
    with shop.app.state.sessions() as db:
        stamp = db.get(Customer, ident).renewed_at
    assert shop.renew(ident, k="renew-first-0001").status_code == 200            # a replay
    with shop.app.state.sessions() as db:
        assert db.get(Customer, ident).renewed_at == stamp                       # the renewal itself was not applied twice
    assert shop.balance() == 600 and len(shop.charges()) == 1
    clash = shop.renew(ident, k="renew-first-0001", seconds=60 * DAY)
    assert clash.status_code == 400 and clash.json()["detail"] == "idempotency_conflict"


def test_a_renewal_needs_a_client_key_once_charging_is_on_and_none_before(shop):
    shop.rule(0, operation="create", reseller_id=shop.a)
    shop.rule(100, operation="renew", reseller_id=shop.a)
    shop.adjust(shop.a, 1000)
    ident = shop.customer("needskey", k="create-key-000001").json()["id"]
    missing = shop.renew(ident)
    assert missing.status_code == 400 and missing.json()["detail"] == "idempotency_key_required"
    assert shop.balance() == 1000
    shop.settings(charging_enabled=False)
    assert shop.renew(ident).status_code == 200 and shop.balance() == 1000       # off: no key needed, nothing charged


def test_disabling_money_survives_restart_and_renewal_keeps_ledger(tmp_path):
    url = f"sqlite:///{tmp_path / 'finance.sqlite3'}"
    shop = Shop(url=url)
    shop.rule(0, operation="create", reseller_id=shop.a)
    shop.rule(150, operation="renew", reseller_id=shop.a)
    shop.adjust(shop.a, 600).raise_for_status()
    customer = shop.customer("unbilled-renewal", k="seed-creation-0001").json()["id"]
    shop.renew(customer, k="billed-renewal-0001").raise_for_status()
    previous = [(row.id, row.kind, row.delta, row.balance_after) for row in shop.rows()]
    assert shop.balance() == 450 and len(shop.charges()) == 1
    shop.settings(writes_enabled=False, charging_enabled=False).raise_for_status()
    shop.http.app.state.engine.dispose()

    shop.app = create_app(url, "radius-token")
    shop.http = TestClient(shop.app)
    shop.auth = shop.login("owner", "owner-password")
    settings = shop.http.get("/api/money/settings", headers=shop.auth).json()
    assert (settings["currency"], settings["writes_enabled"], settings["charging_enabled"]) == ("IRT", False, False)
    with shop.app.state.sessions() as db:
        persisted = db.get(MoneySettings, "default")
        assert (persisted.currency, persisted.writes_enabled, persisted.charging_enabled) == ("IRT", 0, 0)
        before = db.get(Customer, customer).renewed_at
    shop.renew(customer).raise_for_status()
    with shop.app.state.sessions() as db:
        assert db.get(Customer, customer).renewed_at > before
    assert shop.adjust(shop.a, 10).json() == {"detail": "financial_writes_disabled"}
    assert shop.balance() == 450
    assert [(row.id, row.kind, row.delta, row.balance_after) for row in shop.rows()] == previous


def test_a_failed_renewal_applies_nothing(shop):
    shop.rule(0, operation="create", reseller_id=shop.a)
    shop.rule(900, operation="renew", reseller_id=shop.a)
    shop.adjust(shop.a, 100)
    ident = shop.customer("brokeren", k="create-broke-00001").json()["id"]
    refused = shop.renew(ident, k="renew-broke-00001")
    assert refused.status_code == 400 and refused.json()["detail"] == "insufficient_funds"
    with shop.app.state.sessions() as db:
        row = db.get(Customer, ident)
        assert row.renewed_at is None and row.renew_seconds is None
    assert shop.balance() == 100 and not shop.charges()


def test_bulk_renew_charges_each_customer_and_is_all_or_nothing(shop):
    shop.rule(0, operation="create", reseller_id=shop.a)
    shop.rule(300, operation="renew", reseller_id=shop.a)
    shop.adjust(shop.a, 1000)
    ids = [shop.customer(f"bulk{i}", k=f"create-bulk-{i:05d}").json()["id"] for i in range(4)]
    assert shop.bulk_renew(ids[:3], k="bulk-renew-00001").json()["updated"] == 3
    assert shop.balance() == 100 and len(shop.charges()) == 3
    replay = shop.bulk_renew(ids[:3], k="bulk-renew-00001")
    assert replay.status_code == 200 and replay.json()["updated"] == 0           # nothing is applied or charged twice
    assert shop.balance() == 100
    refused = shop.bulk_renew(ids, k="bulk-renew-00002")                          # three replay (skipped), the fourth costs 300
    assert refused.status_code == 400 and refused.json()["detail"] == "insufficient_funds"
    assert shop.balance() == 100 and len(shop.charges()) == 3
    missing = shop.bulk_renew(ids)
    assert missing.status_code == 400 and missing.json()["detail"] == "idempotency_key_required"


def test_each_isp_is_charged_to_its_own_wallet_and_not_its_parents(shop):
    shop.rule(100)                                                                  # the Owner's base price
    shop.adjust(shop.a, 500)
    shop.adjust(shop.root, 500)
    assert shop.customer("child-a", k="create-child-a-001").status_code == 200
    assert (shop.balance(shop.a), shop.balance(shop.root)) == (400, 500)
    mine = shop.customer("in-b", k="create-in-b-00001", rid=shop.b, group=shop.group_b)
    assert mine.status_code == 400 and mine.json()["detail"] == "insufficient_funds"   # B has no money; root is not touched
    assert shop.balance(shop.root) == 500


def test_the_ledger_and_operation_rows_agree_and_the_verifier_stays_clean(shop):
    shop.rule(120, reseller_id=shop.a)
    shop.rule(0, operation="renew", reseller_id=shop.a)
    shop.adjust(shop.a, 1000)
    for i in range(3):
        shop.customer(f"v{i}", k=f"create-v-{i:07d}")
    assert shop.balance() == 640
    with shop.app.state.sessions() as db:
        operations = db.scalars(select(BillingOperation)).all()
        assert sorted(o.amount for o in operations) == [120, 120, 120]
        assert {o.ledger_id for o in operations} == {row.id for row in shop.charges()}
    verdict = shop.http.get("/api/wallet/verify", headers=shop.auth).json()
    assert verdict["ok"] is True and not verdict["problems"]


def test_a_charge_can_be_reversed_by_an_authorized_admin_but_not_twice(shop):
    shop.rule(100, reseller_id=shop.a)
    shop.adjust(shop.a, 500)
    shop.customer("refunded", k="create-refund-0001")
    charge = shop.charges()[0]
    undone = shop.http.post("/api/wallet/reverse", headers=shop.auth, json={"ledger_id": charge.id, "key": key(), "memo": "mistake"})
    assert undone.status_code == 200 and shop.balance() == 500
    twice = shop.http.post("/api/wallet/reverse", headers=shop.auth, json={"ledger_id": charge.id, "key": key(), "memo": "again"})
    assert twice.status_code == 400 and shop.balance() == 500


def test_login_and_radius_traffic_never_touch_the_wallet(shop):
    shop.rule(100, reseller_id=shop.a)
    shop.adjust(shop.a, 500)
    shop.customer("rad", k="create-rad-0000001")
    before = len(shop.rows()), shop.balance()
    shop.http.post("/api/login", json={"username": "owner", "password": "owner-password"})
    assert (len(shop.rows()), shop.balance()) == before


def test_a_protocol_tariff_matches_a_single_protocol_group_and_never_a_mixed_one(shop):
    both = shop.http.post("/api/resellers", headers=shop.auth, json={
        "name": "Both", "max_session_cap": 4, "allowed_protocols": ["sstp", "openvpn"]}).json()["id"]
    mixed = shop.http.post("/api/groups", headers=shop.auth, json={
        "reseller_id": both, "name": "mixed", "session_cap": 1, "protocols": ["sstp", "openvpn"], "relative_seconds": 30 * DAY}).json()["id"]
    single = shop.http.post("/api/groups", headers=shop.auth, json={
        "reseller_id": both, "name": "single", "session_cap": 1, "protocols": ["sstp"], "relative_seconds": 30 * DAY}).json()["id"]
    shop.rule(500, reseller_id=both, protocol="classic_vpn")
    shop.rule(200, reseller_id=both)
    shop.adjust(both, 2000)
    assert shop.customer("single", k="create-single-0001", rid=both, group=single).status_code == 200
    assert shop.balance(both) == 1500                                                              # the sstp line
    assert shop.customer("multi", k="create-multi-00001", rid=both, group=mixed).status_code == 200
    assert shop.balance(both) == 1300                                                              # the general line


def test_charging_works_with_foreign_keys_enforced(shop):
    """SQLite skips foreign keys unless asked and PostgreSQL does not, so exercise every charged insert with them on."""
    with shop.app.state.engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=ON")
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
    shop.rule(100, reseller_id=shop.a)
    shop.rule(50, operation="renew", reseller_id=shop.a)
    shop.adjust(shop.a, 1000)
    ident = shop.customer("fk-one", k="create-fk-000001").json()["id"]
    assert shop.renew(ident, k="renew-fk-0000001").status_code == 200
    headers = dict(shop.auth, **{"Idempotency-Key": "batch-fk-000001"})
    assert shop.http.post("/api/customers/batch", headers=headers, json={
        "expression": "fk{1-3}", "reseller_id": shop.a, "group_id": shop.group, "password_length": 6}).status_code == 200
    assert shop.bulk_renew([ident], k="bulk-fk-0000001").status_code == 200
    assert shop.balance() == 1000 - 100 - 50 - 300 - 50
    assert shop.http.get("/api/wallet/verify", headers=shop.auth).json()["ok"] is True
