"""Different selling prices for each ISP: the Owner's base list, ISP overrides, group exceptions, an explicit precedence, no silent
inheritance, a readable explanation, and tariff setup that works while financial writes and charging stay OFF."""
import pytest

from test_pricing import Shop

FAMILIES = ("classic_vpn", "proxy", "wireguard")


@pytest.fixture()
def shop():
    s = Shop(charging=False)
    s.settings(writes_enabled=False)                                    # production state: nothing can be charged or posted
    return s


def cell(shop, rid, family, operation="create"):
    rows = shop.http.get("/api/pricing/effective", headers=shop.auth, params={"operation": operation}).json()["rows"]
    return next(r for r in rows if r["reseller_id"] == rid)["families"][family]


def test_the_owner_sets_tariffs_while_writes_and_charging_are_off_and_nothing_is_charged(shop):
    settings = shop.http.get("/api/money/settings", headers=shop.auth).json()
    assert settings["writes_enabled"] is False and settings["charging_enabled"] is False and settings["currency"] == "IRT"
    shop.rule(40000, service_family="proxy")
    shop.rule(55000, reseller_id=shop.a, service_family="proxy")
    assert shop.charges() == [] and shop.count(__import__("ng.models", fromlist=["WalletLedger"]).WalletLedger) == 0
    assert shop.http.get("/api/money/settings", headers=shop.auth).json()["charging_enabled"] is False        # configuring prices never turns charging on


def test_two_isps_have_independent_prices_for_each_family_and_operation(shop):
    shop.rule(30000, service_family="classic_vpn")                      # base
    shop.rule(40000, service_family="proxy")
    shop.rule(50000, service_family="wireguard")
    shop.rule(45000, reseller_id=shop.a, service_family="proxy")        # ISP A pays more for proxy
    shop.rule(38000, reseller_id=shop.b, service_family="proxy")        # ISP B pays less
    shop.rule(25000, reseller_id=shop.b, service_family="wireguard")
    shop.rule(20000, operation="renew", reseller_id=shop.a, service_family="classic_vpn")
    assert cell(shop, shop.a, "proxy") | {"specific_rules": 0} == {"amount": 45000, "rule_id": cell(shop, shop.a, "proxy")["rule_id"], "source": "isp", "specific_rules": 0}
    assert cell(shop, shop.b, "proxy")["amount"] == 38000 and cell(shop, shop.a, "proxy")["amount"] == 45000
    assert cell(shop, shop.a, "classic_vpn")["amount"] == 30000 and cell(shop, shop.a, "classic_vpn")["source"] == "owner_base"
    assert cell(shop, shop.a, "wireguard")["amount"] == 50000 and cell(shop, shop.b, "wireguard")["amount"] == 25000
    assert cell(shop, shop.a, "classic_vpn", "renew")["amount"] == 20000 and cell(shop, shop.b, "classic_vpn", "renew")["amount"] is None
    assert shop.quote(rid=shop.a, service_family="proxy")["unit_amount"] == 45000
    assert shop.quote(rid=shop.b, service_family="proxy")["unit_amount"] == 38000


def test_no_base_and_no_own_price_means_unpriced_not_somebody_elses_price(shop):
    shop.rule(45000, reseller_id=shop.a, service_family="proxy")
    answer = shop.quote(rid=shop.b, service_family="proxy")
    assert answer["priced"] is False and answer["problem"] == "price_not_configured" and answer["unit_amount"] is None
    assert cell(shop, shop.b, "proxy")["amount"] is None and cell(shop, shop.b, "proxy")["source"] is None


def test_a_group_exception_is_its_own_explicit_rule_and_does_not_touch_the_isp_price(shop):
    shop.rule(45000, reseller_id=shop.a, service_family="proxy")
    exception = shop.rule(35000, reseller_id=shop.a, group_id=shop.group, service_family="proxy")
    in_group = shop.quote(rid=shop.a, group_id=shop.group, service_family="proxy")
    assert in_group["unit_amount"] == 35000 and in_group["rule"]["id"] == exception and in_group["source"] == "isp_group"
    other = shop.make_group(shop.a, "other")
    assert shop.quote(rid=shop.a, group_id=other, service_family="proxy")["unit_amount"] == 45000      # the ISP price stands elsewhere
    assert cell(shop, shop.a, "proxy")["amount"] == 45000 and cell(shop, shop.a, "proxy")["specific_rules"] == 1


def test_the_owner_sees_why_a_price_applies_and_an_isp_sees_only_its_own_line(shop):
    base = shop.rule(40000, service_family="proxy")
    own = shop.rule(45000, reseller_id=shop.a, service_family="proxy")
    answer = shop.quote(rid=shop.a, service_family="proxy")
    steps = {s["rule_id"]: s for s in answer["explanation"]}
    assert steps[own]["selected"] is True and steps[base]["selected"] is False and steps[base]["reason"] == "owner_base_not_used_when_isp_has_its_own"
    deputy = shop.admin("deputy", "reseller_admin", shop.a, grants=["pricing.read", "wallet.read", "resellers.read", "groups.read"])
    seen = shop.http.get("/api/pricing/quote", headers=deputy, params={"reseller_id": shop.a, "operation": "create", "service_family": "proxy"}).json()
    assert [s["rule_id"] for s in seen["explanation"]] == [own]                    # the Owner's base is not shown when the ISP's own applies


def test_an_isp_cannot_read_another_isps_tariff_or_the_effective_list_of_others(shop):
    shop.rule(45000, reseller_id=shop.a, service_family="proxy")
    shop.rule(38000, reseller_id=shop.b, service_family="proxy")
    deputy = shop.admin("deputy", "reseller_admin", shop.a, grants=["pricing.read", "wallet.read", "resellers.read", "groups.read"])
    rules = shop.http.get("/api/pricing/rules", headers=deputy).json()["items"]
    assert {r["reseller_id"] for r in rules} <= {shop.a, shop.a1, None}
    effective = shop.http.get("/api/pricing/effective", headers=deputy).json()["rows"]
    assert shop.b not in {r["reseller_id"] for r in effective}
    assert shop.http.get("/api/pricing/quote", headers=deputy, params={"reseller_id": shop.b, "operation": "create"}).status_code == 403


def test_only_the_owner_sets_the_base_list_and_copies_a_list_to_another_isp(shop):
    deputy = shop.admin("deputy", "reseller_admin", shop.a, grants=["pricing.read", "pricing.create", "wallet.read", "resellers.read", "groups.read"])
    refused = shop.http.post("/api/pricing/rules", headers=deputy, json={"operation": "create", "amount": 1, "service_family": "proxy"})
    assert refused.status_code == 403                                          # a tariff for every ISP is the Owner's alone
    assert shop.http.post("/api/pricing/copy", headers=deputy, json={"target_reseller_id": shop.a}).status_code == 403


def test_copying_a_list_makes_drafts_the_owner_must_activate_and_never_overwrites(shop):
    shop.rule(40000, service_family="proxy")
    shop.rule(30000, service_family="classic_vpn")
    shop.rule(99000, reseller_id=shop.a, group_id=shop.group, service_family="proxy")       # a group exception is never copied
    shop.rule(41000, reseller_id=shop.a, service_family="proxy")
    done = shop.http.post("/api/pricing/copy", headers=shop.auth, json={"source_reseller_id": shop.a, "target_reseller_id": shop.b}).json()
    assert done == {"drafts": 1, "skipped": 0}
    assert cell(shop, shop.b, "proxy")["amount"] == 40000                      # still the base: a draft prices nothing
    drafts = shop.http.get("/api/pricing/rules", headers=shop.auth, params={"status": "draft", "reseller_id": shop.b}).json()["items"]
    assert [d["amount"] for d in drafts] == [41000]
    again = shop.http.post("/api/pricing/copy", headers=shop.auth, json={"source_reseller_id": shop.a, "target_reseller_id": shop.b}).json()
    assert again == {"drafts": 0, "skipped": 1}
    base = shop.http.post("/api/pricing/copy", headers=shop.auth, json={"target_reseller_id": shop.b}).json()
    assert base["drafts"] == 1 and base["skipped"] == 1                        # the base list's classic_vpn is added; its proxy line is already drafted
    shop.http.post(f"/api/pricing/rules/{drafts[0]['id']}/activate", headers=shop.auth)
    assert cell(shop, shop.b, "proxy")["amount"] == 41000 and cell(shop, shop.b, "proxy")["source"] == "isp"
    assert shop.http.post("/api/pricing/copy", headers=shop.auth, json={"target_reseller_id": shop.a, "source_reseller_id": shop.a}).status_code == 400


def test_a_tariff_can_be_changed_later_as_a_new_version_and_the_history_is_kept(shop):
    first = shop.rule(45000, reseller_id=shop.a, service_family="proxy")
    revised = shop.http.post("/api/pricing/rules", headers=shop.auth, json={
        "operation": "create", "amount": 47000, "reseller_id": shop.a, "service_family": "proxy", "supersedes_id": first}).json()
    shop.http.post(f"/api/pricing/rules/{revised['id']}/activate", headers=shop.auth)
    assert cell(shop, shop.a, "proxy")["amount"] == 47000
    history = shop.http.get(f"/api/pricing/rules/{revised['id']}/history", headers=shop.auth).json()["items"]
    assert [h["amount"] for h in history] == [47000, 45000] and [h["status"] for h in history] == ["active", "retired"]


def test_amounts_are_toman_and_the_matrix_lists_exactly_three_families(shop):
    shop.rule(45000, reseller_id=shop.a, service_family="proxy")
    body = shop.http.get("/api/pricing/effective", headers=shop.auth).json()
    assert body["currency"] == "IRT" and body["families"] == list(FAMILIES) and body["charging_enabled"] is False
