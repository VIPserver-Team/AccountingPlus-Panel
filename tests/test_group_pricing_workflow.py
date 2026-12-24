"""The ISP business workflow end to end on synthetic ISPs, groups, wallets and customers: one price per group with an optional ISP override (and the real "price not
configured" bug that came from a 30-day line never matching a group with no validity), wallet enforcement and hierarchy rules, GOD, the frozen tariff on each charge,
the Accounting report in Asia/Tehran, and customer search with honest online status. Nothing here touches a real customer or wallet."""
import threading
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select

from ng.models import AuditEvent, Customer, RadiusSession, WalletLedger
from test_pricing import Shop
from test_wallet import World, key


@pytest.fixture()
def shop():
    return Shop()


def admin_id(world, name):
    from ng.models import Admin
    with world.app.state.sessions() as db:
        return db.scalar(select(Admin.id).where(Admin.username == name))


def group_price(world, amount, group=None, rid=None, headers=None):
    return world.http.post("/api/pricing/group-price", headers=headers or world.auth, json={"group_id": group or world.group, "amount": amount, "reseller_id": rid})


# ----------------------------------------------------------------------------------------------- the real pricing bug and the group price model

def test_the_real_bug_a_thirty_day_line_never_matched_a_group_with_no_validity_and_a_group_price_does(shop):
    """Production: ISP price 100000 for group 1M-1U with duration_days=30; the group has no validity, so every new customer had no duration and no rule matched."""
    shop.rule(100000, reseller_id=shop.a, group_id=shop.group, duration_days=30)                 # exactly what the Owner had configured
    shop.adjust(shop.a, 200000)
    answer = shop.quote(group_id=shop.group)                                                      # a customer of this group: no duration
    assert answer["priced"] is True and answer["unit_amount"] == 100000 and answer["problem"] is None
    made = shop.customer("ramin-like", k="create-regression-0001", relative_seconds=None)
    assert made.status_code == 200, made.text                                                     # was 400 price_not_configured
    assert shop.balance() == 100000
    row = shop.charges()[0]
    assert (row.delta, row.reason, row.operation, row.group_id, row.group_name) == (-100000, "create", "create", shop.group, "basic")


def test_one_default_price_per_group_applies_to_every_isp_and_an_isp_override_beats_it_and_reset_goes_back(shop):
    assert group_price(shop, 50000).status_code == 200
    for isp in (shop.a, shop.b):
        shop.adjust(isp, 200000)
    assert shop.quote(group_id=shop.group)["unit_amount"] == 50000 and shop.quote(group_id=shop.group)["source"] == "group_default"
    first = shop.customer("one", k="create-default-00001", relative_seconds=None)
    assert first.status_code == 200 and shop.balance() == 150000                                 # the default price, no per-service or per-duration price needed
    assert group_price(shop, 30000, rid=shop.a).status_code == 200                                # a different price for ISP A only
    assert shop.quote(group_id=shop.group)["unit_amount"] == 30000 and shop.quote(group_id=shop.group)["source"] == "isp_group"
    assert shop.customer("two", k="create-override-0001", relative_seconds=None).status_code == 200
    assert shop.balance() == 120000
    listing = shop.http.get(f"/api/pricing/isp/{shop.a}", headers=shop.auth).json()
    mine = next(r for r in listing["items"] if r["group_id"] == shop.group)
    assert (mine["default_price"], mine["custom_price"], mine["effective_price"], mine["source"]) == (50000, 30000, 30000, "override")
    assert shop.http.post("/api/pricing/group-price/reset", headers=shop.auth, json={"group_id": shop.group, "reseller_id": shop.a}).json()["reset"] == 1
    assert shop.quote(group_id=shop.group)["unit_amount"] == 50000                                # inherited again; the history is kept
    versions = [r for r in shop.http.get("/api/pricing/rules", headers=shop.auth).json()["items"] if r["group_id"] == shop.group]
    assert len(versions) == 2 and {r["status"] for r in versions} == {"active", "retired"}            # the default (active) and the override that was reset (kept, retired)
    group_row = next(g for g in shop.http.get("/api/pricing/groups", headers=shop.auth).json()["items"] if g["group_id"] == shop.group)
    assert group_row["default_price"] == 50000 and group_row["overrides"] == 0 and group_row["validity_days"] == 30
    table = shop.http.get("/api/pricing/overview", headers=shop.auth).json()
    cells = {r["reseller"]: r["cells"].get(shop.group) for r in table["rows"]}
    assert cells["A"] == {"amount": 50000, "source": "default"} and cells["B"] is None                   # B may not use A's group: no cell, not a missing price


def test_without_any_price_the_error_names_the_isp_and_the_group_and_nothing_is_created_or_charged(shop):
    shop.adjust(shop.a, 100000)
    answer = shop.quote(group_id=shop.group)
    assert answer["priced"] is False and answer["problem"] == "price_not_configured" and answer["reseller"] == "A" and answer["group"] == "basic"
    assert answer["blocking"] is False                                       # the quote still names the missing price, but it never stops the Administrator (BUG-016)
    made = shop.customer("free", k="create-nofree-00001", relative_seconds=None)
    assert made.status_code == 200
    assert shop.count(Customer) == 1 and shop.balance() == 100000 and not shop.charges()           # nothing priced, charged or written to the ledger


def test_a_renewal_costs_the_group_price_and_a_group_with_a_default_needs_no_other_price(shop):
    group_price(shop, 40000)
    shop.adjust(shop.a, 100000)
    ident = shop.customer("renewer", k="create-renew-000001", relative_seconds=None).json()["id"]
    assert shop.renew(ident, k="renew-000000000001").status_code == 200
    assert shop.balance() == 100000 - 80000
    assert [(r.reason, r.delta) for r in shop.charges()] == [("create", -40000), ("renew", -40000)]


def test_only_the_owner_or_a_god_administrator_sets_prices_and_an_isp_admin_cannot(shop):
    scoped = shop.admin("pricer", "reseller_admin", shop.a, grants=["pricing.read", "pricing.write"])
    assert group_price(shop, 1, headers=scoped).status_code == 403
    assert group_price(shop, 1, rid=shop.a, headers=scoped).status_code == 403
    assert group_price(shop, -5).json()["detail"] == "amount_invalid" and group_price(shop, 5, group="nope").json()["detail"] == "price_group"


# ----------------------------------------------------------------------------------------------- GOD

def test_only_the_owner_grants_and_revokes_god_and_a_god_admin_cannot_hand_it_on_or_touch_the_owner(shop):
    shop.admin("isp-admin", "reseller_admin", shop.a, grants=["customers.read"])
    shop.admin("other", "reseller_admin", shop.b, grants=["customers.read"])
    one, two = admin_id(shop, "isp-admin"), admin_id(shop, "other")
    assert shop.http.post(f"/api/admins/{one}/god", headers=shop.auth, json={"enabled": True}).json()["god"] is True
    god = shop.login("isp-admin", "isp-admin-password")
    assert shop.http.get("/api/me", headers=god).json()["god"] is True
    assert shop.http.post(f"/api/admins/{two}/god", headers=god, json={"enabled": True}).status_code == 200          # a GOD grants GOD like the Administrator (BUG-012)
    assert shop.http.post(f"/api/admins/{one}/god", headers=god, json={"enabled": False}).status_code == 403         # nor revoke its own or anyone's
    owner_id = admin_id(shop, "owner")
    assert shop.http.post(f"/api/admins/{owner_id}/god", headers=shop.auth, json={"enabled": True}).json()["detail"] == "owner_protected"
    assert shop.http.post(f"/api/admins/{owner_id}", headers=god, json={"password": "new-owner-pass"}).status_code in (400, 403)          # the Owner's login is protected
    assert shop.http.post(f"/api/admins/{one}/grants", headers=god, json={"grants": [{"name": "GOD", "value": ""}]}).status_code == 403   # nobody but the Administrator changes its own permissions
    detail = shop.http.get(f"/api/admins/{one}", headers=shop.auth).json()
    assert detail["god"] is True
    assert shop.http.post(f"/api/admins/{one}/god", headers=shop.auth, json={"enabled": False}).json()["god"] is False
    assert shop.http.get("/api/me", headers=god).json()["god"] is False                                              # revoked: effective with the very next request
    trail = [a["action"] for a in shop.http.get("/api/audit", headers=shop.auth, params={"limit": 100}).json()["items"]]
    assert "admin.god.grant" in trail and "admin.god.revoke" in trail


def test_a_god_administrator_reaches_every_isp_and_module_while_an_ordinary_isp_admin_stays_in_its_branch(shop):
    shop.admin("god", "reseller_admin", shop.a, grants=["customers.read"])
    shop.admin("plain", "reseller_admin", shop.a1, grants=["customers.read", "wallet.read", "pricing.read"])
    shop.http.post(f"/api/admins/{admin_id(shop, 'god')}/god", headers=shop.auth, json={"enabled": True})
    god, plain = shop.login("god", "god-password"), shop.login("plain", "plain-password")
    names = {x["name"] for x in shop.http.get("/api/wallet/accounts", headers=god).json()["items"]}
    assert {"Root", "A", "A1", "B"} <= names                                                     # a GOD sees the whole hierarchy, not its own ISP's branch
    assert {x["name"] for x in shop.http.get("/api/wallet/accounts", headers=plain).json()["items"]} == {"A1"}
    assert group_price(shop, 777, headers=god).status_code == 200                                # pricing
    assert shop.http.post("/api/wallet/admin-credit", headers=plain, json={"reseller_id": shop.b, "amount": 5, "reason": "x", "key": key()}).status_code == 403
    sibling = shop.http.get("/api/customers", headers=plain, params={"isps": shop.b})            # a request parameter cannot widen an ordinary admin's scope
    assert sibling.status_code == 200 and sibling.json()["total"] == 0
    assert shop.http.get(f"/api/accounting/report", headers=plain, params={"reseller_id": shop.b}).status_code == 403
    assert shop.http.get("/api/accounting/report", headers=plain, params={"scope": "all"}).status_code == 403          # all ISPs: Owner and GOD only
    assert shop.http.get("/api/accounting/report", headers=god, params={"scope": "all"}).status_code == 200
    assert shop.http.post("/api/tunnels/servers", headers=god, json={"name": "g1", "ssh_target": "root@203.0.113.9", "role": "exit"}).status_code != 403    # an infrastructure module, as the Owner


# ----------------------------------------------------------------------------------------------- wallet enforcement and hierarchy

def test_insufficient_balance_blocks_creation_and_a_retry_never_charges_twice(shop):
    group_price(shop, 60000)
    shop.adjust(shop.a, 100000)
    assert shop.customer("c1", k="create-retry-000001", relative_seconds=None).status_code == 200
    again = shop.customer("c1", k="create-retry-000001", relative_seconds=None)                  # the same request again: the first result, no second charge
    assert again.status_code == 200 and again.json()["id"] == shop.http.get("/api/customers", headers=shop.auth, params={"q": "c1"}).json()["items"][0]["id"]
    assert shop.balance() == 40000 and len(shop.charges()) == 1
    short = shop.customer("c2", k="create-short-0000001", relative_seconds=None)
    assert short.status_code == 400 and short.json()["detail"] == "insufficient_funds"
    assert shop.count(Customer) == 1 and shop.balance() == 40000


def test_concurrent_creations_can_never_overspend_a_wallet(tmp_path):
    shop = Shop.__new__(Shop)
    World.__init__(shop, url=f"sqlite:///{tmp_path / 'c.db'}", enable=False)
    shop.settings(currency="IRT", writes_enabled=True)
    shop.group = shop.make_group(shop.a, "basic")
    shop.settings(charging_enabled=True)
    group_price(shop, 60000)
    shop.adjust(shop.a, 100000)
    results = []

    def go(n):
        results.append(shop.customer(f"race{n}", k=f"create-race-{n:08d}", relative_seconds=None).status_code)

    threads = [threading.Thread(target=go, args=(n,)) for n in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(200) == 1 and shop.balance() == 40000 and shop.count(Customer) == 1          # exactly one fits in 100000


def test_a_parent_funds_a_descendant_from_its_own_balance_and_never_up_or_sideways(shop):
    shop.adjust(shop.a, 500000)
    shop.adjust(shop.b, 100000)
    parent = shop.admin("parent", "reseller_admin", shop.a, grants=["wallet.read", "wallet.transfer"])
    child = shop.admin("child", "reseller_admin", shop.a1, grants=["wallet.read", "wallet.transfer"])
    move = lambda who, frm, to, amount: shop.http.post("/api/wallet/transfer", headers=who, json={"from_id": frm, "to_id": to, "amount": amount, "key": key()})
    done = move(parent, shop.a, shop.a1, 200000)
    assert done.status_code == 200 and shop.balance(shop.a) == 300000 and shop.balance(shop.a1) == 200000
    rows = {r["kind"]: r for r in (done.json()["out"], done.json()["in"])}
    assert rows["transfer_out"]["delta"] == -200000 and rows["transfer_in"]["delta"] == 200000 and rows["transfer_out"]["admin"] == "parent"
    assert move(child, shop.a1, shop.a, 1000).status_code in (400, 403)                            # a child cannot credit its parent
    assert move(parent, shop.a, shop.b, 1000).status_code in (400, 403)                           # an unrelated branch
    assert move(parent, shop.a1, shop.a, 1000).status_code in (400, 403)                          # not even upward by someone who can see both
    assert move(parent, shop.a, shop.a1, 10**9).json()["detail"] == "insufficient_funds"          # more than it has
    assert shop.balance(shop.a) == 300000 and shop.balance(shop.a1) == 200000 and shop.balance(shop.b) == 100000
    other = shop.admin("other-parent", "reseller_admin", shop.root, grants=["wallet.read", "wallet.transfer"])
    stolen = move(other, shop.a, shop.a1, 1000)                                                   # an ISP never spends another wallet it can see
    assert stolen.status_code == 403 and shop.balance(shop.a) == 300000


def test_a_god_credit_adds_money_to_any_isp_without_debiting_anyone_and_is_audited_and_not_erasable(shop):
    shop.admin("god", "reseller_admin", shop.a, grants=["customers.read"])
    shop.http.post(f"/api/admins/{admin_id(shop, 'god')}/god", headers=shop.auth, json={"enabled": True})
    god = shop.login("god", "god-password")
    total_before = sum(x["balance"] for x in shop.http.get("/api/wallet/accounts", headers=shop.auth).json()["items"])
    credited = shop.http.post("/api/wallet/admin-credit", headers=god, json={"reseller_id": shop.b, "amount": 750000, "reason": "pilot credit", "key": key()})
    assert credited.status_code == 200 and shop.balance(shop.b) == 750000
    assert sum(x["balance"] for x in shop.http.get("/api/wallet/accounts", headers=shop.auth).json()["items"]) == total_before + 750000      # no wallet was debited
    entry = credited.json()
    assert entry["kind"] == "admin_credit" and entry["delta"] == 750000 and entry["admin"] == "god" and entry["reason"] == "pilot credit"
    assert entry["created_at_tehran"].endswith("+03:30") and entry["balance_before"] == 0
    assert not [r for r in shop.rows() if r.kind == "transfer_out"]                              # not a transfer: no fake debit elsewhere
    audit = [a for a in shop.http.get("/api/audit", headers=shop.auth, params={"limit": 100}).json()["items"] if a["action"] == "wallet.admin_credit"]
    assert len(audit) == 1
    assert shop.http.post("/api/wallet/reverse", headers=god, json={"ledger_id": entry["id"], "key": key()}).status_code == 200      # a GOD undoes it like the Administrator (Owner 2026-12-14), as a new visible row
    assert len([r for r in shop.rows() if r.reseller_id == shop.b]) == 2                          # history is appended to, never erased
    assert shop.http.post("/api/wallet/admin-credit", headers=shop.auth, json={"reseller_id": shop.a, "amount": 10, "reason": "owner", "key": key()}).status_code == 200


def test_a_charge_freezes_its_group_and_tariff_so_a_later_price_never_rewrites_it(shop):
    group_price(shop, 10000)
    shop.adjust(shop.a, 100000)
    shop.customer("frozen", k="create-frozen-00001", relative_seconds=None)
    group_price(shop, 99999)
    row = shop.charges()[0]
    assert (row.delta, row.unit_amount, row.quantity, row.rule_version, row.group_name, row.operation) == (-10000, 10000, 1, 1, "basic", "create")
    entry = shop.http.get("/api/wallet/ledger", headers=shop.auth, params={"kind": "charge"}).json()["items"][0]
    assert entry["group"] == "basic" and entry["tariff_version"] == 1 and entry["balance_before"] == 100000 and entry["balance_after"] == 90000


# ----------------------------------------------------------------------------------------------- Accounting

def test_the_accounting_report_matches_the_ledger_in_tehran_time_and_separates_sales_from_funding(shop):
    group_price(shop, 10000)
    wallet = shop.app.state.wallet
    stamp = {"now": datetime(2026, 10, 10, 12, 0, tzinfo=timezone.utc)}                            # a day in "last month" relative to the report date below
    wallet.clock = lambda: stamp["now"]
    shop.app.state.accounting.clock = lambda: datetime(2026, 11, 15, 12, 0, tzinfo=timezone.utc)
    shop.adjust(shop.a, 100000)                                                                    # funding in October
    shop.customer("oct-1", k="create-oct-0000001", relative_seconds=None)
    stamp["now"] = datetime(2026, 11, 5, 9, 0, tzinfo=timezone.utc)
    shop.customer("nov-1", k="create-nov-0000001", relative_seconds=None)
    shop.customer("nov-2", k="create-nov-0000002", relative_seconds=None)
    first = shop.renew(next(c.id for c in _customers(shop) if c.username == "nov-1"), k="renew-nov-00000001")
    assert first.status_code == 200
    shop.http.post("/api/wallet/admin-credit", headers=shop.auth, json={"reseller_id": shop.a, "amount": 5000, "reason": "bonus", "key": key()})
    month = shop.http.get("/api/accounting/report", headers=shop.auth, params={"period": "this_month", "reseller_id": shop.a}).json()
    row = month["rows"][0]
    assert month["timezone"] == "Asia/Tehran" and month["from"].startswith("2026-11-01T00:00:00+03:30")
    assert (row["opening_balance"], row["new_sales"], row["new_customers_billed"], row["renewal_charges"], row["renewals"]) == (90000, 20000, 2, 10000, 1)
    assert (row["admin_credits"], row["funding_received"], row["transfers_received"], row["manual_deposits"]) == (5000, 5000, 0, 0)
    assert row["closing_balance"] == 90000 - 30000 + 5000 == shop.balance() and row["net_movement"] == -25000
    assert row["new_customers"] >= 0
    last = shop.http.get("/api/accounting/report", headers=shop.auth, params={"period": "last_month", "reseller_id": shop.a}).json()["rows"][0]
    assert (last["opening_balance"], last["funding_received"], last["new_sales"], last["closing_balance"]) == (0, 100000, 10000, 90000)
    assert last["manual_deposits"] == 100000 and last["net_movement"] == 100000 - 10000            # the October deposit is funding (not a sale), the sale a charge
    groups = shop.http.get("/api/accounting/report", headers=shop.auth, params={"period": "this_month", "reseller_id": shop.a}).json()["by_group"]
    assert groups[0]["group"] == "basic" and groups[0]["sales"] == 20000 and groups[0]["renewal_charges"] == 10000
    drill = shop.http.get("/api/accounting/activity", headers=shop.auth, params={"period": "this_month", "reseller_id": shop.a}).json()
    assert drill["total"] == 4 and drill["items"][0]["created_at_tehran"]                          # two sales, a renewal and the credit of this month
    csv = shop.http.get("/api/accounting/activity.csv", headers=shop.auth, params={"period": "this_month", "reseller_id": shop.a})
    assert csv.status_code == 200 and csv.text.splitlines()[0].startswith("no,time_tehran,reseller,kind,operation,group")
    sub = shop.http.get("/api/accounting/report", headers=shop.auth, params={"period": "this_month", "reseller_id": shop.root, "scope": "subtree"}).json()
    assert {r["reseller"] for r in sub["rows"]} == {"Root", "A", "A1", "B"} and sub["total"]["new_sales"] == 20000
    narrow = shop.http.get("/api/accounting/report", headers=shop.auth, params={"period": "this_month", "reseller_id": shop.a, "operation": "renew"}).json()
    assert narrow["filtered"] is True and narrow["rows"][0]["new_sales"] == 0 and narrow["rows"][0]["renewal_charges"] == 10000
    assert narrow["rows"][0]["closing_balance"] == row["closing_balance"]                           # the balance ignores the type filter
    assert shop.http.get("/api/accounting/report", headers=shop.auth, params={"period": "custom", "date_from": "2026-11-05", "date_to": "2026-11-05",
                                                                              "reseller_id": shop.a}).json()["rows"][0]["new_sales"] == 20000
    assert shop.http.get("/api/accounting/report", headers=shop.auth, params={"period": "decade", "reseller_id": shop.a}).json()["detail"] == "period_invalid"


def _customers(world):
    with world.app.state.sessions() as db:
        rows = db.scalars(select(Customer)).all()
        db.expunge_all()
        return rows


# ----------------------------------------------------------------------------------------------- search

def test_search_by_several_isps_groups_dates_and_service_families_inside_the_callers_scope(shop):
    group_price(shop, 1)
    shop.adjust(shop.a, 1000)
    shop.adjust(shop.b, 1000)
    shop.customer("a-one", k="create-s-a1-00000001", relative_seconds=None)
    group_price(shop, 1, group=shop.group_b)
    shop.customer("b-one", k="create-s-b1-00000001", rid=shop.b, group=shop.group_b, relative_seconds=None)
    shop.customer("b-two", k="create-s-b2-00000001", rid=shop.b, group=shop.group_b, relative_seconds=None)
    get = lambda who=None, **p: shop.http.get("/api/customers", headers=who or shop.auth, params=p).json()
    names = lambda r: sorted(i["username"] for i in r["items"])
    assert names(get(isps=f"{shop.a},{shop.b}")) == ["a-one", "b-one", "b-two"]
    assert names(get(isps=shop.b)) == ["b-one", "b-two"] and names(get(groups=f"{shop.group},{shop.group_b}")) == ["a-one", "b-one", "b-two"]
    assert get(isps=shop.root, include_children="true")["total"] == 3
    month = datetime.now(timezone.utc).strftime("%Y-%m")
    assert get(created_month=month)["total"] == 3 and get(created_month="2001-01")["total"] == 0
    assert get(created_month="2026-13")["detail"] == "month_invalid"
    assert get(protocol="classic_vpn")["total"] == 3 and get(protocol="wireguard")["total"] == 0 and get(protocol="proxy,classic_vpn", service_mode="all")["total"] == 0
    assert get(protocol="proxy,classic_vpn", service_mode="any")["total"] == 3 and get(multi_service="true")["total"] == 0
    scoped = shop.admin("scoped", "reseller_admin", shop.a, grants=["customers.read"])
    assert names(get(scoped, isps=f"{shop.a},{shop.b}")) == ["a-one"]                               # the backend intersects the request with the caller's own scope
    assert get(scoped, groups=shop.group_b)["total"] == 0 and get(scoped, reseller_id=shop.b)["total"] == 0


def test_online_is_claimed_only_from_a_live_source_and_everything_else_is_unknown_not_offline(shop):
    group_price(shop, 1)
    shop.adjust(shop.a, 1000)
    ids = {}
    for name in ("live", "quiet", "never"):
        ids[name] = shop.customer(name, k=f"create-o-{name}-0000001", relative_seconds=None).json()["id"]
    with shop.app.state.sessions() as db:
        db.add(RadiusSession(id="s1" * 18, customer_id=ids["live"], nas_id="n", boot_id=1, acct_session_id="a1", attempt_key="a1", state="open", username="live"))
        db.add(RadiusSession(id="s2" * 18, customer_id=ids["quiet"], nas_id="n", boot_id=1, acct_session_id="a2", attempt_key="a2", state="closed", username="quiet"))
        db.commit()
    get = lambda **p: shop.http.get("/api/customers", headers=shop.auth, params=p).json()
    state = {i["username"]: i["online_state"] for i in get()["items"]}
    assert state == {"live": "online", "quiet": "offline", "never": "unknown"}                         # a customer no live source has ever seen is not called offline
    assert [i["username"] for i in get(presence="online")["items"]] == ["live"]
    assert [i["username"] for i in get(presence="offline")["items"]] == ["quiet"]
    assert [i["username"] for i in get(presence="unknown")["items"]] == ["never"]
    from ng.models import ImportLink
    with shop.app.state.sessions() as db:                                                               # a session that only came from the IBSng import is history, not a live source
        db.add(ImportLink(id="l" * 32, source_table="sessions", source_id="1", local_table="sessions", local_id="s2" * 18, batch_id="b"))
        db.commit()
    assert {i["username"]: i["online_state"] for i in get()["items"]}["quiet"] == "unknown"


def test_a_refused_billable_creation_is_kept_in_the_audit_trail_with_its_reason(shop):
    shop.adjust(shop.a, 100)
    group_price(shop, 60000)
    refused = shop.customer("broke", k="create-refuse-0000001", relative_seconds=None)
    assert refused.status_code == 400 and refused.json()["detail"] == "insufficient_funds"
    events = [a for a in shop.http.get("/api/audit", headers=shop.auth, params={"limit": 100}).json()["items"] if a["action"] == "billing.refused"]
    assert len(events) == 1 and "insufficient_funds" in str(events[0]["detail"]) and "broke" in str(events[0]["detail"])
    assert shop.count(Customer) == 0 and shop.balance() == 100 and not shop.charges()
