"""Business contracts/security on disposable SQLite; no router, panel or production writes."""
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from ng.api.app import create_app
from ng.business.services import FAMILIES, effective_protocols
from ng.billing.pricing import currency_amounts
from ng.domain.admission import evaluate_customer
from ng.migrate import migrate
from ng.models import Admin, Customer, Group, WalletLedger
from ng.timeutil import utcnow


@pytest.fixture
def w():
    app = create_app("sqlite://", "radius-token")
    app.state.setup.provision_later = lambda *_: None
    app.state.setup.provision_group_later = lambda *_: None
    http = TestClient(app)
    app.state.directory.create_admin("owner", "password", "owner")
    def login(name="owner"):
        r = http.post("/api/login", json={"username": name, "password": "password"})
        assert r.status_code == 200, r.text
        return {"Authorization": "Bearer " + r.json()["token"]}
    auth = login()
    def post(path, data, headers=None, expected=200):
        r = http.post(path, headers=auth if headers is None else headers, json=data)
        assert r.status_code == expected, r.text
        return r.json()
    root = post("/api/resellers", {"name": "Root", "max_session_cap": 5, "services": list(FAMILIES)})["id"]
    child = post("/api/resellers", {"name": "Child", "parent_id": root, "max_session_cap": 4, "services": list(FAMILIES)})["id"]
    other = post("/api/resellers", {"name": "Other", "max_session_cap": 4, "services": list(FAMILIES)})["id"]
    group = post("/api/groups", {"name": "All", "reseller_id": child, "services": list(FAMILIES), "relative_seconds": 86400, "session_cap": 2})["id"]
    def customer(name="user", **extra):
        later = {key: extra.pop(key) for key in ("services", "session_cap_override", "quota_mode", "traffic_quota_bytes", "relative_seconds", "expires_at") if key in extra}     # set AFTER creation
        made = post("/api/customers", {"username": name, "password": "password", "reseller_id": child, "group_id": group, **extra})["id"]
        if later:
            post(f"/api/customers/{made}", later)
        return made
    def admin(name, grants, parent=None, role="reseller_admin", reseller=None):
        return post("/api/admins", {"username": name, "password": "password", "role": role,
                                   "reseller_id": reseller or child, "parent_admin_id": parent,
                                   "grants": [{"name": g} for g in grants]})["id"]
    return app, http, auth, post, login, root, child, other, group, customer, admin


def test_customer_narrowing_creation_edit_and_classic_admission(w):
    app, http, auth, post, _, _, child, _, group, customer, _ = w
    ident = customer(services=["proxy"], status="disabled", session_cap_override=1)
    with app.state.sessions() as db:
        row, grp = db.get(Customer, ident), db.get(Group, group)
        assert row.status == "disabled" and row.relative_seconds == 86400
        assert effective_protocols(db, row, grp) == set(FAMILIES["proxy"])
    post(f"/api/customers/{ident}", {"status": "active"})
    with app.state.sessions() as db:
        row, grp = db.get(Customer, ident), db.get(Group, group)
        assert evaluate_customer(db, row, grp, utcnow(), protocol="sstp").deny_reason == "protocol_denied"
    post(f"/api/customers/{ident}", {"services": ["classic_vpn"]})
    policy = http.get(f"/api/business/customers/{ident}/policy", headers=auth).json()
    assert policy["services"] == ["classic_vpn"]
    assert policy["effective_protocols"] == sorted(FAMILIES["classic_vpn"])
    post(f"/api/groups/{group}", {"services": ["proxy"]})
    post(f"/api/customers/{ident}", {"services": ["wireguard"]}, expected=403)
    post(f"/api/customers/{ident}", {"services": None})
    assert http.get(f"/api/business/customers/{ident}/policy", headers=auth).json()["services"] == ["proxy"]
    post(f"/api/customers/{ident}", {"services": ["vless"]}, expected=400)


def test_bulk_defaults_narrowing_atomic_duplicates_and_validation(w):
    app, http, auth, post, _, _, child, _, group, customer, _ = w
    base = {"expression": "batch{01-02}", "reseller_id": child, "group_id": group,
            "password": "password", "status": "disabled"}
    for field, value in (("services", ["wireguard"]), ("session_cap_override", 1), ("quota_mode", "limited"), ("relative_seconds", 100)):
        post("/api/customers/batch", {**base, field: value}, expected=400)             # every policy comes from the group: nothing is created
    result = post("/api/customers/batch", base)
    assert result["written"] == 2
    with app.state.sessions() as db:
        rows = db.scalars(select(Customer)).all()
        assert all(r.status == "disabled" and r.relative_seconds == 86400 and r.services is None and r.session_cap_override is None for r in rows)       # inherited from the group
    assert post("/api/customers/batch", {**base, "expression": "batch{01-03}"})["written"] == 0
    partial = post("/api/customers/batch", {**base, "expression": "batch{01-03}", "mode": "partial"})
    assert partial["written"] == 1 and partial["duplicates"] == ["batch01", "batch02"]
    post("/api/customers/batch", {**base, "expression": "bad{01-02}", "quota_mode": "limited"}, expected=400)
    assert http.get("/api/customers", headers=auth, params={"query": "bad"}).status_code == 200


def test_precise_permissions_and_parent_revocation(w):
    app, http, auth, post, login, _, child, other, group, customer, admin = w
    grants = ["customers.read", "customers.create", "groups.read", "resellers.read", "admins.read", "admins.create", "admins.permissions"]
    parent = admin("parent", grants)
    parent_auth = login("parent")
    made = post("/api/customers", {"username": "byparent", "password": "password", "reseller_id": child, "group_id": group}, parent_auth)["id"]
    post(f"/api/customers/{made}", {"status": "disabled"}, parent_auth, expected=403)
    post("/api/admins", {"username": "escape", "password": "password", "role": "operator",
                         "grants": [{"name": "customers.read"}]}, parent_auth, expected=403)
    post("/api/admins", {"username": "escalate", "password": "password", "role": "reseller_admin", "reseller_id": child,
                         "grants": [{"name": "customers.edit"}]}, parent_auth, expected=403)
    kid = post("/api/admins", {"username": "kid", "password": "password", "role": "reseller_admin", "reseller_id": child,
                              "grants": [{"name": "customers.read"}]}, parent_auth)["id"]
    kid_auth = login("kid")
    assert http.get("/api/customers", headers=kid_auth).status_code == 200
    post(f"/api/admins/{parent}/grants", {"grants": [{"name": "resellers.read"}]})
    assert http.get("/api/customers", headers=kid_auth).status_code in {401, 403}
    post(f"/api/admins/{parent}", {"status": "disabled"})
    assert http.get("/api/customers", headers=parent_auth).status_code == 401
    assert http.get("/api/customers", headers=kid_auth).status_code == 401
    assert http.post("/api/login", json={"username": "kid", "password": "password"}).status_code == 401


def test_tree_and_money_visibility_respect_scope(w):
    _, http, auth, post, login, _, child, other, group, customer, admin = w
    customer()
    admin("reader", ["customers.read", "resellers.read", "groups.read", "pricing.read"])
    scoped = login("reader")
    tree = http.get("/api/business/tree", headers=scoped).json()["items"]
    assert [n["id"] for n in tree] == [child]
    assert tree[0]["parent_id"] is None and tree[0]["customers"] == 1 and "wallet_units" not in tree[0]
    assert http.get(f"/api/business/nodes/{other}", headers=scoped).status_code == 403
    quote = http.get("/api/pricing/quote", headers=scoped, params={"reseller_id": child, "operation": "create", "service_family": "proxy"}).json()
    assert quote["balance"] is None and quote["available"] is None
    assert quote["problem"] == "currency_required" and not quote["charging_enabled"] and not quote["writes_enabled"]
    assert http.get("/api/wallet/accounts", headers=scoped).status_code == 403
    post(f"/api/resellers/{child}", {"status": "disabled"})
    assert http.get("/api/business/tree", headers=scoped).status_code == 401


def test_family_tariffs_exact_currency_and_group_isolation(w):
    app, http, auth, post, _, _, child, other, group, _, _ = w
    post("/api/money/settings", {"currency": "IRR"})  # local display unit only; write/charge switches stay OFF
    post("/api/pricing/rules", {"operation": "create", "amount": 11, "reseller_id": child, "protocol": "vless"}, expected=400)
    made = post("/api/pricing/rules", {"operation": "create", "amount": 11, "reseller_id": child, "group_id": group, "service_family": "proxy"})
    assert made["service_family"] == "proxy" and made["display_amounts"] == {"rial": 11, "toman": "1.1"}
    post(f"/api/pricing/rules/{made['id']}/activate", {})
    quote = http.get("/api/pricing/quote", headers=auth, params={"reseller_id": child, "group_id": group, "operation": "create", "service_family": "proxy"}).json()
    assert quote["priced"] and quote["unit"] and quote["total"] == 11 and not quote["charging_enabled"]
    assert http.get("/api/pricing/quote", headers=auth, params={"reseller_id": other, "group_id": group, "operation": "create"}).status_code == 200   # the Administrator quotes any group for any ISP (BUG-009)
    with app.state.sessions() as db:
        assert not db.scalars(select(WalletLedger)).all()
    assert currency_amounts(-11, "IRR") == {"rial": -11, "toman": "-1.1"}
    assert currency_amounts(11, "IRT") == {"rial": 110, "toman": "11"}


def test_group_ras_gate_does_not_touch_aaa_or_router(w):
    app, http, auth, post, _, _, child, _, group, customer, _ = w
    ident = customer(services=["classic_vpn"])
    nas = post("/api/nas", {"name": "local fake", "radius_source_address": "192.0.2.1", "management_address": "192.0.2.1", "shared_secret": "fake-only-secret-long"})["id"]
    post(f"/api/groups/{group}", {"permitted_ras": []})
    app.state.policy.authorize = lambda *_: pytest.fail("RAS denied must not enter AAA")
    rejected = http.post("/internal/radius/authorize", headers={"X-NG-Radius-Token": "radius-token"}, json={"username": "user", "auth_type": "pap", "nas_ip": "192.0.2.1", "password": "password"})
    assert rejected.status_code == 200 and rejected.json()["reason"] == "ras_denied"
    post(f"/api/groups/{group}", {"permitted_ras": ["nas:" + nas]})
    app.state.policy.authorize = lambda *_: {"decision": "accept", "reason": "local-gate-test"}
    assert http.post("/internal/radius/authorize", headers={"X-NG-Radius-Token": "radius-token"}, json={"username": "user", "auth_type": "pap", "nas_ip": "192.0.2.1", "password": "password"}).json()["decision"] == "accept"


def test_forward_migration_preserves_partial_users_passwords_and_status(w):
    app, http, auth, post, _, _, child, _, group, customer, _ = w
    post(f"/api/groups/{group}", {"protocols": ["vless"]})
    ident = customer(status="disabled")
    with app.state.sessions() as db:
        row = db.get(Customer, ident)
        original = (row.password_hash, row.nt_hash_ref, row.status, row.group_id)
    # Rehearse the actual 24 -> 25 delta on disposable resources, including absent columns.
    with app.state.engine.begin() as c:
        for table, columns in (("admins", ["permissions_mode"]), ("customers", ["services", "legacy_protocol_ceiling"]),
                               ("groups", ["permitted_ras", "proxy_endpoint_id", "wireguard_group_id", "relative_seconds"])):
            for column in columns:
                c.execute(text(f"ALTER TABLE {table} DROP COLUMN {column}"))
        c.execute(text("DELETE FROM schema_migrations WHERE version=25"))
        c.execute(text("UPDATE schema_meta SET value='24' WHERE key='schema_version'"))
    assert migrate(app.state.engine) == ["business_entitlements"]
    assert migrate(app.state.engine) == []
    post(f"/api/groups/{group}", {"services": ["proxy"]})
    with app.state.sessions() as db:
        row = db.get(Customer, ident)
        assert (row.password_hash, row.nt_hash_ref, row.status, row.group_id) == original
        assert effective_protocols(db, row, db.get(Group, group)) == {"vless"}
    post(f"/api/customers/{ident}", {"accept_family_defaults": True})
    with app.state.sessions() as db:
        row = db.get(Customer, ident)
        assert effective_protocols(db, row, db.get(Group, group)) == set(FAMILIES["proxy"])
        assert row.status == "disabled"


@pytest.mark.parametrize("batch", [False, True])
def test_failed_customer_creation_rolls_back_both_credentials(w, monkeypatch, batch):
    app, http, auth, post, _, _, child, _, group, customer, _ = w
    before = app.state.directory.secrets.names()
    original = app.state.directory._audit
    def fail(db, actor, action, *rest):
        if action in {"customer.create", "customer.batch"}:
            raise RuntimeError("injected-local-transaction-failure")
        return original(db, actor, action, *rest)
    monkeypatch.setattr(app.state.directory, "_audit", fail)
    with pytest.raises(RuntimeError, match="injected-local"):
        if batch:
            post("/api/customers/batch", {"expression": "rollback{01-02}", "reseller_id": child, "group_id": group, "password": "password"})
        else:
            customer()
    with app.state.sessions() as db:
        assert db.scalars(select(Customer)).all() == []
    assert app.state.directory.secrets.names() == before


def test_parent_customer_capacity_and_family_search(w):
    app, http, auth, post, _, root, child, _, group, customer, _ = w
    post(f"/api/resellers/{root}", {"max_customers": 1})
    customer(services=["proxy"])
    post("/api/customers/batch", {"expression": "over{01-02}", "reseller_id": child, "group_id": group, "password": "password"}, expected=403)
    assert http.get("/api/customers", headers=auth, params={"protocol": "classic_vpn"}).json()["total"] == 0
    assert http.get("/api/customers", headers=auth, params={"protocol": "proxy"}).json()["total"] == 1


def test_proxy_delivery_narrowing_keeps_existing_subscription_token(tmp_path):
    from tests.test_delivery import Delivery, issue
    d = Delivery(tmp_path)
    d.app.state.setup.provision_later = lambda *_: None
    d.customer("alice")
    cid = d.customer_row("alice").id
    d.assign(cid)
    link = issue(d, cid).json()["url"]
    assert d.http.get(link).status_code == 200
    response = d.http.post(f"/api/customers/{cid}", headers=d.admin, json={"services": ["classic_vpn"]})
    assert response.status_code == 200, response.text
    assert d.http.get(link).status_code == 404
    assert issue(d, cid).json()["url"] == link
    assert d.http.post(f"/api/ras/endpoint/{d.endpoint}/assignments", headers=d.admin,
                       json={"customer_id": cid, "protocol": "vless"}).status_code == 400
    d.http.post(f"/api/customers/{cid}", headers=d.admin, json={"services": None})
    assert d.http.get(link).status_code == 200


def test_proxy_backend_selection_blocks_other_panels_and_delivery(tmp_path):
    from tests.test_delivery import Delivery, issue
    d = Delivery(tmp_path)
    d.app.state.setup.provision_later = lambda *_: None
    d.app.state.setup.provision_group_later = lambda *_: None
    d.customer("alice")
    cid = d.customer_row("alice").id
    d.assign(cid)
    link = issue(d, cid).json()["url"]
    other = d.http.post("/api/ras", headers=d.admin, json={"kind": "sanaei", "name": "other", "endpoint": "https://other.example",
                                                        "username": "panel", "password": "panel-secret"}).json()["id"]
    saved = d.http.post(f"/api/groups/{d.group}", headers=d.admin, json={"proxy_endpoint_id": other})
    assert saved.status_code == 200, saved.text
    assert d.http.get(link).status_code == 404
    assert d.http.post(f"/api/ras/endpoint/{d.endpoint}/assignments", headers=d.admin,
                       json={"customer_id": cid, "protocol": "vless"}).status_code == 400
    d.http.post(f"/api/groups/{d.group}", headers=d.admin, json={"proxy_endpoint_id": None})
    assert d.http.get(link).status_code == 200


def test_legacy_engine_tariff_is_preserved_without_becoming_a_family_tariff(w):
    from ng.models import PriceRule
    app, http, auth, post, _, _, child, _, group, _, _ = w
    post("/api/money/settings", {"currency": "IRR"})
    made = post("/api/pricing/rules", {"operation": "create", "amount": 7, "reseller_id": child, "service_family": "proxy"})
    post(f"/api/pricing/rules/{made['id']}/activate", {})
    with app.state.sessions() as db:
        db.get(PriceRule, made["id"]).protocol = "vless"  # represents an existing historical engine tariff
        db.commit()
    listed = http.get("/api/pricing/rules", headers=auth).json()["items"]
    assert listed[0]["legacy_protocol_price"] and listed[0]["service_family"] is None and listed[0]["amount"] == 7
    quote = http.get("/api/pricing/quote", headers=auth, params={"reseller_id": child, "operation": "create", "service_family": "proxy"}).json()
    assert not quote["priced"] and quote["problem"] == "price_not_configured"
    with app.state.sessions() as db:
        assert app.state.pricing.resolve(db, child, group, "create", None, None, "vless").amount == 7
        assert not db.scalars(select(WalletLedger)).all()


def test_group_create_edit_delete_and_admin_role_scope_are_separate(w):
    app, http, auth, post, login, _, child, other, group, customer, admin = w
    ident = admin("groupmaker", ["groups.read", "groups.create", "resellers.read"], role="operator")
    scoped = login("groupmaker")
    made = post("/api/groups", {"reseller_id": child, "name": "Made", "services": ["proxy"]}, scoped)["id"]
    post(f"/api/groups/{made}", {"session_cap": 2}, scoped, expected=403)
    post(f"/api/groups/{made}/delete", {}, scoped, expected=403)
    post(f"/api/admins/{ident}", {"role": "reseller_admin"})
    assert http.get(f"/api/business/nodes/{other}", headers=scoped).status_code == 403
    post(f"/api/admins/{ident}/grants", {"grants": [{"name": "groups.read"}, {"name": "groups.delete"}]})
    post(f"/api/groups/{made}/delete", {}, scoped)


def test_overview_counts_respect_group_restrictions(w):
    app, http, auth, post, login, _, child, _, group, customer, admin = w
    customer()
    foreign_group = post("/api/groups", {"name": "Hidden", "reseller_id": child, "services": ["proxy"]})["id"]
    customer("hidden", group_id=foreign_group)
    ident = post("/api/admins", {"username": "stats", "password": "password", "role": "operator", "reseller_id": child,
                                "grants": [{"name": p} for p in ["customers.read", "groups.read", "resellers.read", "sessions.read"]]
                                          + [{"name": "GROUP ACCESS", "value": group}]})["id"]
    response = http.get("/api/overview", headers=login("stats"))
    assert response.status_code == 200, response.text
    assert response.json()["customers"] == 1
    assert response.json()["groups"] == 1
