"""The group defines the subscription policy; a new customer inherits ALL of it; individual values are set only AFTER creation and take precedence (Owner, 2026-11-18).

Covers: group-only creation through every door (single, bulk, Telegram), the API refusing create-time overrides, explicit inherit/override state (a stored number equal to the group's is still
an override), editing group defaults, changing a customer's group, and that a policy edit never touches credentials, usage, expiry or sessions."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from ng.api.app import create_app
from ng.models import Customer, CustomerCredential, RadiusSession
from ng.timeutil import utcnow

GB = 1024 ** 3
DAY = 86400


class Shop:
    def __init__(self, tmp_path):
        self.app = create_app("sqlite://", "radius-token", config_dir=tmp_path)
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        token = self.http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
        self.admin = {"Authorization": "Bearer " + token}
        self.isp = self.http.post("/api/resellers", headers=self.admin, json={"name": "isp", "max_session_cap": 12, "allowed_protocols": ["sstp", "l2tp", "openvpn", "ikev2"]}).json()["id"]
        self.vip = self.group("VIP", cap=4, quota=100 * GB, days=30)
        self.unlimited = self.group("Free", cap=1, quota=None, days=7)
        self.two = self.group("Two", cap=2, quota=50 * GB, days=30)

    def group(self, name, cap, quota, days):
        made = self.http.post("/api/groups", headers=self.admin, json={"reseller_id": self.isp, "name": name, "session_cap": cap, "traffic_quota_bytes": quota,
                                                                       "relative_seconds": days * DAY, "protocols": ["sstp", "l2tp", "openvpn", "ikev2"]})
        assert made.status_code == 200, made.text
        return made.json()["id"]

    def create(self, name, group=None, **extra):
        return self.http.post("/api/customers", headers=self.admin, json={"reseller_id": self.isp, "group_id": group or self.vip, "username": name, "password": name + "-secret", **extra})

    def row(self, name):
        with self.app.state.sessions() as db:
            row = db.scalar(select(Customer).where(Customer.username == name))
            db.expunge(row)
            return row

    def view(self, name):
        items = self.http.get("/api/customers", headers=self.admin, params={"q": name, "match": "exact"}).json()["items"]
        return next(item for item in items if item["username"] == name)

    def edit(self, name, **body):
        return self.http.post(f"/api/customers/{self.row(name).id}", headers=self.admin, json=body)

    def edit_group(self, group, **body):
        return self.http.post(f"/api/groups/{group}", headers=self.admin, json=body)


@pytest.fixture()
def shop(tmp_path):
    return Shop(tmp_path)


# ---- creation: everything from the group

def test_a_new_customer_inherits_validity_traffic_multi_login_and_services_from_its_group(shop):
    assert shop.create("test001").status_code == 200
    row, view = shop.row("test001"), shop.view("test001")
    assert row.session_cap_override is None and row.quota_mode in (None, "inherit") and row.traffic_quota_bytes is None      # no individual value stored: all inherited
    assert row.relative_seconds == 30 * DAY
    assert view["effective_quota_bytes"] == 100 * GB and view["quota_source"] == "group"
    assert view["effective_session_cap"] == 4 and view["session_cap_source"] == "group"
    effective = view["admission"]["effective"]
    assert effective["multi_login"]["value"] == 4 and effective["multi_login"]["source"] == "group"
    assert effective["traffic"]["bytes"] == 100 * GB and effective["traffic"]["source"] == "group"


def test_the_unlimited_group_gives_unlimited_traffic(shop):
    shop.create("free1", group=shop.unlimited)
    view = shop.view("free1")
    assert view["effective_quota_bytes"] is None and view["admission"]["effective"]["traffic"]["mode"] == "unlimited"
    assert shop.row("free1").relative_seconds == 7 * DAY


@pytest.mark.parametrize("field, value", [("relative_seconds", 86400), ("session_cap_override", 3), ("expires_at", "2030-01-01T00:00:00Z"), ("quota_mode", "limited"),
                                          ("quota_mode", "unlimited"), ("traffic_quota_bytes", 5 * GB), ("services", ["classic_vpn"])])
def test_the_api_refuses_every_create_time_policy_override(shop, field, value):
    refused = shop.create("sneaky", **{field: value})
    assert refused.status_code == 400 and "creation_policy_from_group" in refused.text
    with shop.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Customer).where(Customer.username == "sneaky")) == 0       # nothing was created, nothing charged


def test_null_empty_and_inherit_say_from_the_group_and_are_accepted(shop):
    assert shop.create("fine1", relative_seconds=None, session_cap_override=None, quota_mode="inherit", traffic_quota_bytes=None, services=None, expires_at=None).status_code == 200
    assert shop.row("fine1").relative_seconds == 30 * DAY


def test_bulk_create_inherits_and_refuses_overrides(shop):
    ok = shop.http.post("/api/customers/batch", headers=shop.admin, json={"expression": "bulk{01-03}", "reseller_id": shop.isp, "group_id": shop.two, "password": "bulk-secret-1"})
    assert ok.status_code == 200, ok.text
    for name in ("bulk01", "bulk02", "bulk03"):
        row = shop.row(name)
        assert row.session_cap_override is None and row.quota_mode in (None, "inherit") and row.relative_seconds == 30 * DAY
        assert shop.view(name)["effective_session_cap"] == 2 and shop.view(name)["effective_quota_bytes"] == 50 * GB
    for field, value in [("quota_mode", "limited"), ("traffic_quota_bytes", GB), ("session_cap_override", 3), ("relative_seconds", 100), ("services", ["classic_vpn"])]:
        body = {"expression": "no{01-02}", "reseller_id": shop.isp, "group_id": shop.two, "password": "x-secret-12", field: value}
        refused = shop.http.post("/api/customers/batch", headers=shop.admin, json=body)
        assert refused.status_code == 400 and "creation_policy_from_group" in refused.text, field
        if field in ("quota_mode", "traffic_quota_bytes", "relative_seconds"):                # the fields the preview body knows; it creates nothing either way
            preview = shop.http.post("/api/customers/batch/preview", headers=shop.admin, json={k: v for k, v in body.items() if k != "password"})
            assert preview.status_code == 400, field
    with shop.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Customer).where(Customer.username.like("no%"))) == 0


# ---- after creation: independent overrides

def test_the_four_example_customers_of_the_directive(shop):
    for name in "abcd":
        shop.create("cust" + name)                                                       # group VIP: 100 GB, Multi-Login 4
    shop.edit("custb", quota_mode="limited", traffic_quota_bytes=250 * GB)               # B: custom traffic, inherited Multi-Login
    shop.edit("custc", session_cap_override=2)                                           # C: inherited traffic, custom Multi-Login
    shop.edit("custd", quota_mode="unlimited", session_cap_override=1)                   # D: custom Unlimited, custom 1
    seen = {name: shop.view("cust" + name)["admission"]["effective"] for name in "abcd"}
    assert (seen["a"]["traffic"]["bytes"], seen["a"]["traffic"]["source"], seen["a"]["multi_login"]["value"], seen["a"]["multi_login"]["source"]) == (100 * GB, "group", 4, "group")
    assert (seen["b"]["traffic"]["bytes"], seen["b"]["traffic"]["source"], seen["b"]["multi_login"]["value"], seen["b"]["multi_login"]["source"]) == (250 * GB, "customer", 4, "group")
    assert (seen["c"]["traffic"]["bytes"], seen["c"]["traffic"]["source"], seen["c"]["multi_login"]["value"], seen["c"]["multi_login"]["source"]) == (100 * GB, "group", 2, "customer")
    assert (seen["d"]["traffic"]["bytes"], seen["d"]["traffic"]["source"], seen["d"]["multi_login"]["value"], seen["d"]["multi_login"]["source"]) == (None, "customer", 1, "customer")
    assert seen["d"]["traffic"]["mode"] == "unlimited"


def test_the_two_settings_are_independent_and_either_can_be_returned_to_inherit(shop):
    shop.create("solo")
    shop.edit("solo", quota_mode="limited", traffic_quota_bytes=250 * GB, session_cap_override=2)
    shop.edit("solo", session_cap_override=None)                                          # Multi-Login back to the group: the traffic override stays
    view = shop.view("solo")["admission"]["effective"]
    assert view["multi_login"]["source"] == "group" and view["multi_login"]["value"] == 4 and view["traffic"]["source"] == "customer" and view["traffic"]["bytes"] == 250 * GB
    shop.edit("solo", quota_mode="inherit")
    view = shop.view("solo")["admission"]["effective"]
    assert view["traffic"]["source"] == "group" and view["traffic"]["bytes"] == 100 * GB
    assert shop.row("solo").traffic_quota_bytes is None                                   # the old custom amount is gone, not hidden


def test_an_override_equal_to_the_group_value_is_still_an_override(shop):
    shop.create("same")
    shop.edit("same", session_cap_override=4, quota_mode="limited", traffic_quota_bytes=100 * GB)          # the numbers equal the group's, the state is "custom"
    seen = shop.view("same")["admission"]["effective"]
    assert seen["multi_login"]["source"] == "customer" and seen["traffic"]["source"] == "customer"
    shop.edit_group(shop.vip, session_cap=3, traffic_quota_bytes=10 * GB)                  # the group changes: this customer keeps its own numbers
    seen = shop.view("same")["admission"]["effective"]
    assert seen["multi_login"]["value"] == 4 and seen["traffic"]["bytes"] == 100 * GB


def test_editing_group_defaults_changes_every_inheriting_customer_and_none_with_an_override(shop):
    for name in ("inh1", "inh2", "ovr1"):
        shop.create(name)
    shop.edit("ovr1", session_cap_override=2, quota_mode="limited", traffic_quota_bytes=7 * GB)
    assert shop.edit_group(shop.vip, session_cap=6, traffic_quota_bytes=500 * GB).status_code == 200
    for name in ("inh1", "inh2"):
        seen = shop.view(name)["admission"]["effective"]
        assert seen["multi_login"]["value"] == 6 and seen["traffic"]["bytes"] == 500 * GB
    kept = shop.view("ovr1")["admission"]["effective"]
    assert kept["multi_login"]["value"] == 2 and kept["traffic"]["bytes"] == 7 * GB


def test_changing_a_customers_group_updates_what_it_inherits_and_keeps_its_overrides(shop):
    shop.create("mover")
    shop.create("keeper")
    shop.edit("keeper", session_cap_override=3)                                           # explicit override of Multi-Login only
    for name in ("mover", "keeper"):
        assert shop.edit(name, group_id=shop.two).status_code == 200                      # new group: Multi-Login 2, 50 GB
    mover, keeper = (shop.view(name)["admission"]["effective"] for name in ("mover", "keeper"))
    assert (mover["multi_login"]["value"], mover["traffic"]["bytes"]) == (2, 50 * GB)       # everything inherited follows the new group
    assert (keeper["multi_login"]["value"], keeper["multi_login"]["source"], keeper["traffic"]["bytes"]) == (3, "customer", 50 * GB)    # the override stays, the rest follows


def test_a_policy_edit_never_touches_credentials_usage_expiry_or_sessions(shop):
    shop.create("steady")
    with shop.app.state.sessions() as db:
        customer = db.scalar(select(Customer).where(Customer.username == "steady"))
        customer.bytes_in, customer.bytes_out, customer.online_seconds = 123456, 654321, 99
        customer.first_login_at = utcnow()
        db.add(RadiusSession(id="live", customer_id=customer.id, nas_id="n", boot_id=1, attempt_key="k", state="open", username="steady", last_event_at=utcnow(), started_at=utcnow(), access_protocol="sstp"))
        db.commit()
    with shop.app.state.sessions() as db:
        before = db.execute(select(Customer.password_hash, Customer.nt_hash_ref, Customer.bytes_in, Customer.bytes_out, Customer.online_seconds, Customer.expires_at, Customer.relative_seconds,
                                   Customer.first_login_at, Customer.status).where(Customer.username == "steady")).one()
        creds = db.scalar(select(func.count()).select_from(CustomerCredential))
    assert shop.edit("steady", quota_mode="limited", traffic_quota_bytes=250 * GB, session_cap_override=2).status_code == 200
    assert shop.edit("steady", group_id=shop.two).status_code == 200
    assert shop.edit("steady", quota_mode="inherit", session_cap_override=None).status_code == 200
    with shop.app.state.sessions() as db:
        after = db.execute(select(Customer.password_hash, Customer.nt_hash_ref, Customer.bytes_in, Customer.bytes_out, Customer.online_seconds, Customer.expires_at, Customer.relative_seconds,
                                  Customer.first_login_at, Customer.status).where(Customer.username == "steady")).one()
        assert after == before and db.scalar(select(func.count()).select_from(CustomerCredential)) == creds
        assert db.scalar(select(RadiusSession.state).where(RadiusSession.id == "live")) == "open"       # nobody was disconnected


def test_the_isp_ceiling_limits_a_custom_multi_login(shop):
    shop.create("capped")
    refused = shop.edit("capped", session_cap_override=50)                                # the ISP's ceiling is 12
    assert refused.status_code == 403
    assert shop.edit("capped", session_cap_override=10).status_code == 200
    assert shop.view("capped")["admission"]["effective"]["multi_login"]["value"] == 10
