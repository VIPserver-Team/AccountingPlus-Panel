"""Customers -> Advanced Search (Owner directive 2026-11-19): combinable filters answered by the database, username ranges, scope, columns, sorting and paging."""
import json
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from ng.api.app import create_app
from ng.domain import advanced_search as adv
from ng.models import Admin, Customer, Nas, RadiusSession, Reseller
from ng.timeutil import utcnow

GB = 1024 ** 3
DAY = 86400
TEHRAN = ZoneInfo("Asia/Tehran")
ENGINES = ["sstp", "l2tp", "openvpn", "ikev2"]


class Shop:
    def __init__(self, tmp_path):
        self.app = create_app("sqlite://", "radius-token", config_dir=tmp_path)
        self.app.state.bulk.inline = True
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        self.owner = self.login("owner", "owner-password")
        self.root = self.isp("Root")
        self.hossein = self.isp("Hossein", parent=self.root)
        self.sina = self.isp("Sina", parent=self.root)
        self.deep = self.isp("Deep", parent=self.hossein)
        self.alien = self.isp("Alien")
        self.vip = self.group("VIP", cap=4, quota=100 * GB, shared=[self.hossein, self.sina, self.deep, self.alien])
        self.basic = self.group("Basic", cap=1, quota=None, shared=[self.hossein, self.sina, self.deep, self.alien])
        self.private = self.group("Private", cap=2, quota=10 * GB, shared=[self.hossein])
        self._n = 0

    def login(self, name, password="password"):
        token = self.http.post("/api/login", json={"username": name, "password": password}).json()["token"]
        return {"Authorization": "Bearer " + token}

    def isp(self, name, parent=None, **extra):
        made = self.http.post("/api/resellers", headers=self.owner, json={"name": name, "parent_id": parent, "max_session_cap": 12, "allowed_protocols": ENGINES, **extra})
        assert made.status_code == 200, made.text
        return made.json()["id"]

    def group(self, name, cap, quota, shared):
        made = self.http.post("/api/groups", headers=self.owner, json={"reseller_id": self.root, "name": name, "session_cap": cap, "traffic_quota_bytes": quota,
                                                                       "relative_seconds": 30 * DAY, "protocols": ENGINES})
        assert made.status_code == 200, made.text
        gid = made.json()["id"]
        assert self.http.put(f"/api/groups/{gid}/access", headers=self.owner, json={"reseller_ids": [self.root, *shared]}).status_code == 200
        return gid

    def customer(self, name, isp=None, group=None, **later):
        made = self.http.post("/api/customers", headers=self.owner, json={"reseller_id": isp or self.hossein, "group_id": group or self.vip, "username": name, "password": name + "-pw"})
        assert made.status_code == 200, made.text
        ident = made.json()["id"]
        if later:
            assert self.http.post(f"/api/customers/{ident}", headers=self.owner, json=later).status_code == 200
        return ident

    def many(self, prefix, first, last, width=3, **kw):
        return [self.customer(f"{prefix}{str(i).zfill(width)}", **kw) for i in range(first, last + 1)]

    def admin(self, name, isp, grants, parent=None):
        made = self.http.post("/api/admins", headers=self.owner, json={"username": name, "password": "password", "role": "reseller_admin", "reseller_id": isp,
                                                                       "parent_admin_id": parent, "grants": [{"name": g} for g in grants]})
        assert made.status_code == 200, made.text
        return self.login(name)

    def search(self, *conditions, headers=None, **extra):
        body = {"conditions": list(conditions), **extra}
        return self.http.post("/api/customers/advanced/search", headers=headers or self.owner, json=body)

    def names(self, *conditions, headers=None, **extra):
        found = self.search(*conditions, headers=headers, **extra)
        assert found.status_code == 200, found.text
        return [row["username"] for row in found.json()["items"]]

    def db(self, fn):
        with self.app.state.sessions() as db:
            result = fn(db)
            db.commit()
            return result

    def set(self, name, **values):
        self.db(lambda db: db.execute(update(Customer).where(Customer.username == name).values(**values)))

    def session(self, name, state="open", protocol="sstp", started=None):
        def make(db):
            customer = db.scalar(select(Customer).where(Customer.username == name))
            nas = db.scalar(select(Nas)) or Nas(id="nas-1", name="NAS", radius_source_address="10.0.0.1", management_address="10.0.0.2", secret_ref="x", disconnect_port=3799, routeros_major=7)
            db.add(nas)
            db.flush()
            n = db.query(RadiusSession).count() + 1
            db.add(RadiusSession(id=f"s{n}-{name}", customer_id=customer.id, nas_id=nas.id, boot_id=1, acct_session_id=f"a{n}", attempt_key=f"k{n}-{name}", state=state, username=name,
                                 access_protocol=protocol, started_at=started or utcnow(), last_event_at=started or utcnow()))
        self.db(make)


@pytest.fixture()
def shop(tmp_path):
    return Shop(tmp_path)


def cond(field, op, value=None, value2=None, **extra):
    return {"field": field, "op": op, "value": value, "value2": value2, **extra}


# ---------------------------------------------------------------------------------------------------------------- username

def test_exact_partial_prefix_suffix_and_several_usernames(shop):
    shop.many("ram", 1, 12)
    shop.customer("parseh121")
    shop.customer("xram")
    assert shop.names(cond("username", "eq", "ram003")) == ["ram003"]
    assert shop.names(cond("username", "contains", "ram0")) == [f"ram{i:03d}" for i in range(1, 10)] + ["ram010", "ram011", "ram012"]
    assert shop.names(cond("username", "begins", "ram")) == [f"ram{i:03d}" for i in range(1, 13)]
    assert "xram" not in shop.names(cond("username", "begins", "ram"))
    assert shop.names(cond("username", "ends", "ram")) == ["xram"]
    assert shop.names(cond("username", "in", ["ram002", "parseh121", "nobody"])) == ["parseh121", "ram002"]
    assert shop.names(cond("username", "in", "ram001 ram002, ram003")) == ["ram001", "ram002", "ram003"]
    assert shop.names(cond("username", "ne", "ram001"), cond("username", "begins", "ram")) == [f"ram{i:03d}" for i in range(2, 13)]
    # a LIKE wildcard typed by the administrator is a plain character, never a pattern
    assert shop.names(cond("username", "contains", "ram%")) == []


def test_a_username_range_expands_to_exact_names_keeps_leading_zeros_and_reports_what_is_missing(shop):
    shop.many("ram", 1, 30)
    shop.many("parseh", 121, 140, width=3)
    shop.customer("ram0031")          # not part of ram{001-100} as a three digit name, but a longer one
    found = shop.search(cond("username", "pattern", "ram{001-100}"))
    body = found.json()
    assert found.status_code == 200
    assert body["total"] == 30 and body["items"][0]["username"] == "ram001" and body["items"][-1]["username"] == "ram030"
    report = body["pattern"]
    assert report["expanded"] == 100 and report["first"] == "ram001" and report["last"] == "ram100" and report["existing"] == 30 and report["missing"] == 70
    assert report["missing_sample"][0] == "ram031" and report["matched"] == 30
    assert shop.names(cond("username", "pattern", "parseh{121-140}")) == [f"parseh{i}" for i in range(121, 141)]
    # the whole expression is never one literal username, and a partial range only finds what exists
    assert shop.names(cond("username", "pattern", "ram{001-005}")) == [f"ram00{i}" for i in range(1, 6)]
    assert shop.names(cond("username", "pattern", "ram{1-5}")) == []                                  # no padding when the start has none: ram1..ram5 do not exist
    assert shop.names(cond("username", "pattern", "ram{001-003} parseh{121-122} nobody")) == ["parseh121", "parseh122", "ram001", "ram002", "ram003"]


def test_the_range_is_described_before_it_is_searched_and_bad_ranges_are_refused_by_code(shop):
    ok = shop.http.post("/api/customers/advanced/pattern", headers=shop.owner, json={"expression": "sibo{751-800}"}).json()
    assert ok["ok"] and ok["count"] == 50 and ok["expressions"][0]["first"] == "sibo751" and ok["expressions"][0]["last"] == "sibo800"
    padded = shop.http.post("/api/customers/advanced/pattern", headers=shop.owner, json={"expression": "ram{001-100}"}).json()
    assert padded["count"] == 100 and padded["expressions"][0]["first"] == "ram001"
    persian = shop.http.post("/api/customers/advanced/pattern", headers=shop.owner, json={"expression": "ram{۰۰۱-۰۱۰}"}).json()
    assert persian["ok"] and persian["count"] == 10 and persian["expressions"][0]["last"] == "ram010"
    assert shop.http.post("/api/customers/advanced/pattern", headers=shop.owner, json={"expression": "ram{100-001}"}).json()["error"] == "range_invalid"
    assert shop.http.post("/api/customers/advanced/pattern", headers=shop.owner, json={"expression": "ram{1-99999}"}).json()["error"] == "batch_too_large"
    assert shop.http.post("/api/customers/advanced/pattern", headers=shop.owner, json={"expression": ""}).json()["ok"] is False
    refused = shop.search(cond("username", "pattern", "ram{100-001}"))
    assert refused.status_code == 400 and refused.json()["detail"] == "range_invalid"
    assert shop.search(cond("username", "pattern", "ram{1-99999}")).json()["detail"] == "batch_too_large"


def test_a_large_range_is_one_bounded_query(shop):
    shop.many("big", 1, 5, width=5)
    names = adv.pattern_names("big{00001-09000}")
    assert len(names) == 9000 and names[0] == "big00001" and names[-1] == "big09000"
    assert shop.names(cond("username", "pattern", "big{00001-09000}")) == [f"big{i:05d}" for i in range(1, 6)]


# ---------------------------------------------------------------------------------------------------------------- validation

def test_unknown_fields_operators_and_values_are_refused_never_ignored(shop):
    shop.customer("a001")
    assert shop.search(cond("password", "eq", "x")).json()["detail"] == "filter_unknown_field"
    assert shop.search(cond("username", "regex", "x")).json()["detail"] == "filter_bad_operator"
    assert shop.search(cond("multi_login", "eq", "many")).json()["detail"] == "filter_bad_value"
    assert shop.search(cond("created_at", "eq", "yesterday-ish")).json()["detail"] == "filter_bad_date"
    assert shop.search(cond("status", "in", ["ghost"])).json()["detail"] == "filter_bad_value"
    assert shop.search(cond("username", "begins", "")).json()["detail"] == "filter_bad_value"
    assert shop.search(*[cond("username", "ne", f"x{i}") for i in range(41)]).json()["detail"] == "filter_too_many"
    assert shop.search(sort="password").json()["detail"] == "filter_bad_sort"
    assert shop.http.get("/api/customers/advanced/meta", headers=shop.owner).json()["fields"]["username"]["ops"].count("pattern") == 1


# ---------------------------------------------------------------------------------------------------------------- ISP, scope, groups

def test_isp_parent_and_descendant_filters_are_inside_the_scope(shop):
    shop.many("h", 1, 3, isp=shop.hossein)
    shop.many("s", 1, 2, isp=shop.sina)
    shop.many("d", 1, 2, isp=shop.deep)
    shop.many("a", 1, 2, isp=shop.alien)
    assert shop.names(cond("isp", "in", [shop.hossein])) == ["h001", "h002", "h003"]
    assert shop.names(cond("isp", "in", [shop.hossein], descendants=True)) == ["d001", "d002", "h001", "h002", "h003"]
    assert shop.names(cond("isp", "in", [shop.hossein, shop.sina])) == ["h001", "h002", "h003", "s001", "s002"]
    assert shop.names(cond("isp", "not_in", [shop.hossein, shop.sina, shop.deep])) == ["a001", "a002"]
    assert shop.names(cond("parent_isp", "in", [shop.root])) == ["h001", "h002", "h003", "s001", "s002"]
    assert shop.names(cond("parent_isp", "in", [shop.root], descendants=True)) == ["d001", "d002", "h001", "h002", "h003", "s001", "s002"]
    # an ISP administrator searches only inside their own branch, whatever they name
    boss = shop.admin("hossein-boss", shop.hossein, ["customers.read", "groups.read", "resellers.read"])
    assert shop.names(headers=boss) == ["d001", "d002", "h001", "h002", "h003"]
    assert shop.names(cond("isp", "in", [shop.sina, shop.alien], descendants=True), headers=boss) == []
    assert shop.names(cond("isp", "in", [shop.root], descendants=True), headers=boss) == ["d001", "d002", "h001", "h002", "h003"]        # naming the parent never widens what they may see
    assert shop.names(cond("isp", "in", [shop.sina, shop.deep]), headers=boss) == ["d001", "d002"]
    assert shop.search(headers=boss).json()["total"] == 5
    assert shop.names(cond("username", "begins", "a"), headers=boss) == []                      # the Alien ISP's customers do not exist for them
    assert shop.search(cond("username", "pattern", "a{001-002}"), headers=boss).json()["pattern"]["existing"] == 0


def test_groups_status_and_creator_filters(shop):
    shop.customer("v1", group=shop.vip)
    shop.customer("b1", group=shop.basic)
    shop.customer("p1", group=shop.private)
    shop.customer("off", group=shop.vip, status="disabled")
    assert shop.names(cond("group", "in", [shop.private])) == ["p1"]
    assert shop.names(cond("group", "in", [shop.basic, shop.private])) == ["b1", "p1"]
    assert shop.names(cond("group", "not_in", [shop.vip])) == ["b1", "p1"]
    assert shop.names(cond("status", "in", ["disabled"])) == ["off"]
    assert shop.names(cond("status", "in", ["active"]), cond("group", "in", [shop.vip])) == ["v1"]
    owner_id = shop.db(lambda db: db.scalar(select(Admin.id).where(Admin.username == "owner")))
    assert shop.names(cond("creator", "in", [owner_id])) == ["b1", "off", "p1", "v1"]
    assert shop.names(cond("creator", "empty")) == []
    assert shop.names(cond("creator", "not_in", [owner_id])) == []
    boss = shop.admin("hossein-boss", shop.hossein, ["customers.read"])
    assert shop.names(cond("creator", "in", [owner_id]), headers=boss) == []                       # the Owner is not an administrator they may name
    shop.set("v1", expires_at=utcnow() - timedelta(days=2))
    assert shop.names(cond("status", "in", ["expired"])) == ["v1"]
    assert shop.search(cond("status", "in", ["expired"])).json()["items"][0]["status"] == "expired"


# ---------------------------------------------------------------------------------------------------------------- dates

def test_creation_and_expiry_ranges_use_tehran_days_with_both_ends_included(shop):
    for name, day, hour in (("d1", "2026-11-01", 0), ("d2", "2026-11-01", 23), ("d3", "2026-11-15", 23), ("d4", "2026-11-16", 0), ("d5", "2026-10-31", 23)):
        shop.customer(name)
        local = datetime.fromisoformat(day).replace(hour=hour, minute=30, tzinfo=TEHRAN)
        shop.set(name, created_at=local.astimezone(timezone.utc), expires_at=local.astimezone(timezone.utc) + timedelta(days=10))
    # the first and the last day are whole Tehran days
    assert shop.names(cond("created_at", "between", "2026-11-01", "2026-11-15"), sort="username") == ["d1", "d2", "d3"]
    assert shop.names(cond("created_at", "eq", "2026-11-01"), sort="username") == ["d1", "d2"]
    assert shop.names(cond("created_at", "before", "2026-11-01")) == ["d5"]
    assert shop.names(cond("created_at", "after", "2026-11-15")) == ["d4"]
    assert shop.names(cond("created_at", "between", "2026-11-16")) == ["d4"]                      # open ended
    assert shop.names(cond("expires_at", "between", "2026-11-11", "2026-11-11")) == ["d1", "d2"]
    assert shop.names(cond("created_at", "between", "2026-11-01", "2026-11-15"), cond("expires_at", "after", "2026-11-24")) == ["d3"]
    assert shop.names(cond("expires_at", "empty")) == []
    shop.set("d5", expires_at=None)
    assert shop.names(cond("expires_at", "empty")) == ["d5"]
    assert shop.names(cond("expires_at", "not_empty"), cond("username", "begins", "d")) == ["d1", "d2", "d3", "d4"]


def test_first_login_last_login_renewal_and_relative_periods(shop):
    shop.customer("c1"), shop.customer("c2"), shop.customer("c3")
    now = utcnow()
    shop.set("c1", first_login_at=now - timedelta(days=40), renewed_at=now - timedelta(days=3))
    shop.set("c2", first_login_at=now - timedelta(days=2))
    shop.session("c1", state="closed", started=now - timedelta(days=5))
    # "today" is a Tehran day: an hour ago is yesterday for the first hour after Tehran midnight, so start the session halfway between that midnight and now
    tehran_midnight = now.astimezone(TEHRAN).replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)
    shop.session("c2", state="open", started=tehran_midnight + (now - tehran_midnight) / 2)
    assert shop.names(cond("first_login", "period", "last_30d")) == ["c2"]
    assert shop.names(cond("first_login", "before", (now - timedelta(days=30)).astimezone(TEHRAN).date().isoformat())) == ["c1"]
    assert shop.names(cond("first_login", "empty")) == ["c3"]
    assert shop.names(cond("last_login", "period", "last_7d")) == ["c1", "c2"]
    assert shop.names(cond("last_login", "period", "today")) == ["c2"]
    assert shop.names(cond("last_activity", "empty")) == ["c3"]
    assert shop.names(cond("last_renewal", "period", "last_7d")) == ["c1"]
    shop.set("c3", expires_at=now - timedelta(days=1))
    shop.set("c1", expires_at=now + timedelta(days=3))
    assert shop.names(cond("expires_at", "period", "expired")) == ["c3"]
    assert shop.names(cond("expires_at", "period", "next_7d")) == ["c1"]
    assert shop.search(cond("created_at", "period", "tomorrow")).json()["total"] == 0


# ---------------------------------------------------------------------------------------------------------------- quota, usage, multi-login

def test_quota_usage_and_remaining_filters_follow_the_binding_quota(shop):
    shop.customer("fix", group=shop.vip)                                              # group: 100 GB
    shop.customer("free", group=shop.basic)                                           # group: unlimited
    shop.customer("own", group=shop.basic, quota_mode="limited", traffic_quota_bytes=2 * GB)
    shop.customer("nolimit", group=shop.vip, quota_mode="unlimited")
    shop.set("fix", bytes_in=1 * GB, bytes_out=9 * GB)
    shop.set("own", bytes_in=1 * GB, bytes_out=1 * GB)
    shop.set("free", bytes_in=5 * GB, bytes_out=5 * GB)
    assert shop.names(cond("quota_type", "in", ["fixed"])) == ["fix", "own"]
    assert shop.names(cond("quota_type", "in", ["unlimited"])) == ["free", "nolimit"]
    assert shop.names(cond("quota_exhausted", "is", True)) == ["own"]
    assert shop.names(cond("quota_exhausted", "is", False)) == ["fix", "free", "nolimit"]
    assert shop.names(cond("remaining_bytes", "lt", 50 * GB)) == ["own"]
    assert shop.names(cond("remaining_bytes", "between", 80 * GB, 95 * GB)) == ["fix"]
    assert shop.names(cond("remaining_bytes", "empty")) == ["free", "nolimit"]
    assert shop.names(cond("traffic_allowance", "eq", 2 * GB)) == ["own"]
    assert shop.names(cond("used_bytes", "gte", 10 * GB)) == ["fix", "free"]
    assert shop.names(cond("uploaded_bytes", "gt", 2 * GB)) == ["free"]
    assert shop.names(cond("downloaded_bytes", "between", 5 * GB, 9 * GB)) == ["fix", "free"]
    row = next(r for r in shop.search(cond("username", "eq", "fix"), columns=["used_bytes", "remaining_bytes", "traffic_allowance", "quota_type", "uploaded_bytes", "downloaded_bytes"]).json()["items"])
    assert row["used_bytes"] == 10 * GB and row["remaining_bytes"] == 90 * GB and row["traffic_allowance"] == 100 * GB and row["quota_type"] == "fixed"
    assert row["uploaded_bytes"] == 1 * GB and row["downloaded_bytes"] == 9 * GB
    assert shop.names(cond("never_connected", "is", True), cond("username", "in", ["nolimit", "fix"])) == ["nolimit"]


def test_multi_login_filters_use_the_effective_value_and_policy_source(shop):
    shop.customer("g4", group=shop.vip)                                               # group 4
    shop.customer("g1", group=shop.basic)                                             # group 1
    shop.customer("g2", group=shop.private)                                           # group 2
    shop.customer("o3", group=shop.basic, session_cap_override=3)
    assert shop.names(cond("multi_login", "eq", 2)) == ["g2"]
    assert shop.names(cond("multi_login", "gt", 2)) == ["g4", "o3"]
    assert shop.names(cond("multi_login", "between", 2, 3)) == ["g2", "o3"]
    assert shop.names(cond("multi_login", "ne", 1)) == ["g2", "g4", "o3"]
    assert shop.names(cond("policy_source", "in", ["custom_multi_login"])) == ["o3"]
    assert shop.names(cond("policy_source", "in", ["inherited"])) == ["g1", "g2", "g4"]
    rows = {r["username"]: r for r in shop.search(sort="username", columns=["multi_login", "policy_source"]).json()["items"]}
    assert rows["o3"]["multi_login"] == 3 and rows["o3"]["policy_source"] == ["custom_multi_login"] and rows["g4"]["multi_login"] == 4


def test_hard_isp_ceiling_is_shared_by_detail_and_search(shop):
    inherited = shop.customer("cap-inherited", isp=shop.deep)
    overridden = shop.customer("cap-override", isp=shop.deep, session_cap_override=8)
    uncapped_isp = shop.isp("Uncapped", max_session_cap=-1)
    shop.http.put(f"/api/groups/{shop.vip}/access", headers=shop.owner,
                  json={"reseller_ids": [shop.root, shop.hossein, shop.deep, uncapped_isp]}).raise_for_status()
    uncapped = shop.customer("cap-none", isp=uncapped_isp)
    # Existing data can contain a higher child ceiling or override after the ancestor is tightened.
    shop.db(lambda db: db.execute(update(Reseller).where(Reseller.id == shop.hossein).values(max_session_cap=3)))
    access = shop.admin("cap-reader", shop.deep, ["customers.read"])
    for customer_id, ceiling, effective in ((inherited, 3, 3), (overridden, 3, 3), (uncapped, 0, 4)):
        detail = shop.http.get(f"/api/customers/{customer_id}", headers=shop.owner).json()
        assert detail["isp_max_session_cap"] == ceiling
        assert detail["admission"]["session_cap"] == effective
    rows = shop.http.get("/api/customers", headers=access, params={"q": "cap-"}).json()["items"]
    assert {r["id"]: r["isp_max_session_cap"] for r in rows} == {inherited: 3, overridden: 3}
    rows = shop.search(cond("username", "contains", "cap-"), headers=access).json()["items"]
    assert {r["id"]: r["isp_max_session_cap"] for r in rows} == {inherited: 3, overridden: 3}


# ---------------------------------------------------------------------------------------------------------------- presence, services, provisioning

def test_online_offline_protocol_sessions_and_never_connected(shop):
    for name in ("on1", "on2", "off1", "none1"):
        shop.customer(name)
    shop.session("on1", protocol="sstp")
    shop.session("on2", protocol="l2tp")
    shop.session("on2", protocol="l2tp")
    shop.session("off1", state="closed")
    assert shop.names(cond("online", "in", ["online"])) == ["on1", "on2"]
    assert shop.names(cond("online", "in", ["offline"])) == ["off1"]
    assert shop.names(cond("online", "in", ["unknown"])) == ["none1"]
    assert shop.names(cond("online_protocol", "in", ["sstp"])) == ["on1"]
    assert shop.names(cond("online_protocol", "in", ["classic_vpn"])) == ["on1", "on2"]
    assert shop.names(cond("active_sessions", "eq", 2)) == ["on2"]
    assert shop.names(cond("active_sessions", "eq", 0)) == ["none1", "off1"] or shop.names(cond("active_sessions", "eq", 0)) == ["none1", "off1"][::-1]
    assert shop.names(cond("never_connected", "is", True)) == ["none1"]
    rows = {r["username"]: r for r in shop.search(sort="username", columns=["active_sessions", "online"]).json()["items"]}
    assert rows["on2"]["active_sessions"] == 2 and rows["on1"]["online"] == "online" and rows["none1"]["online"] == "unknown" and rows["off1"]["online"] == "offline"
    nas = shop.db(lambda db: db.scalar(select(Nas.id)))
    assert shop.names(cond("nas", "in", [nas])) == ["on1", "on2"]


def test_service_multi_service_and_provisioning_filters(shop):
    shop.customer("c1")
    shop.customer("c2")
    shop.customer("c3")
    shop.set("c2", service_state=json.dumps({"proxy": {"state": "failed", "code": "provider_unreachable", "at": "2026-11-19T00:00:00+00:00"}}))
    shop.set("c3", service_state=json.dumps({"wireguard": {"state": "waiting", "code": "queued", "at": "2026-11-19T00:00:00+00:00"}}))
    assert shop.names(cond("provisioning", "in", ["failed"])) == ["c2"]
    assert shop.names(cond("provisioning", "in", ["pending"])) == ["c3"]
    assert shop.names(cond("provisioning", "in", ["ok"])) == ["c1"]
    assert shop.names(cond("provisioning", "not_in", ["ok"])) == ["c2", "c3"]
    assert shop.names(cond("service", "in", ["classic_vpn"])) == ["c1", "c2", "c3"]
    assert shop.names(cond("service", "in", ["sstp", "wireguard"])) == ["c1", "c2", "c3"]
    assert shop.names(cond("service", "in", ["wireguard"])) == []                         # the groups here allow classic engines only
    assert shop.names(cond("service", "all", ["sstp", "openvpn"])) == ["c1", "c2", "c3"]
    assert shop.names(cond("service", "not_in", ["classic_vpn"])) == []
    assert shop.names(cond("multi_service", "is", True)) == []
    rows = {r["username"]: r for r in shop.search(sort="username", columns=["classic", "wireguard", "proxy", "provisioning"]).json()["items"]}
    assert rows["c1"]["classic"] == "on" and rows["c1"]["wireguard"] == "off" and rows["c1"]["proxy"] == "off" and rows["c1"]["provisioning"] == "ok"
    listed = shop.search(sort="username", columns=["protocols"]).json()["items"][0]["protocols"]
    assert listed == ["ikev2", "l2tp", "openvpn", "sstp"]                                   # the engines this customer's group and ISP really allow


# ---------------------------------------------------------------------------------------------------------------- combination, sorting, paging, columns

def test_filters_combine_with_and_and_lists_are_the_only_or(shop):
    shop.many("h", 1, 4, isp=shop.hossein, group=shop.vip)
    shop.many("s", 1, 4, isp=shop.sina, group=shop.vip)
    shop.many("t", 1, 2, isp=shop.sina, group=shop.basic)
    shop.set("h002", status="disabled")
    shop.set("s003", session_cap_override=2)
    shop.set("s004", session_cap_override=2)
    assert shop.names(cond("isp", "in", [shop.hossein]), cond("group", "in", [shop.vip]), cond("status", "in", ["active"])) == ["h001", "h003", "h004"]
    assert shop.names(cond("isp", "in", [shop.sina]), cond("multi_login", "eq", 2), cond("username", "ends", "4")) == ["s004"]
    assert shop.names(cond("isp", "in", [shop.hossein, shop.sina]), cond("status", "in", ["disabled"])) == ["h002"]
    assert shop.names(cond("isp", "in", [shop.sina]), cond("group", "in", [shop.basic]), cond("username", "pattern", "t{001-009}")) == ["t001", "t002"]
    assert shop.search(cond("isp", "in", [shop.sina]), cond("group", "in", [shop.basic]), cond("multi_login", "gt", 3)).json()["total"] == 0


def test_sorting_paging_and_row_numbers_are_stable(shop):
    shop.many("u", 1, 7)
    shop.set("u003", bytes_out=5 * GB)
    shop.set("u005", bytes_out=2 * GB)
    first = shop.search(sort="-username", page=1, page_size=3).json()
    second = shop.search(sort="-username", page=2, page_size=3).json()
    third = shop.search(sort="-username", page=3, page_size=3).json()
    assert [r["username"] for r in first["items"]] == ["u007", "u006", "u005"] and [r["row"] for r in first["items"]] == [1, 2, 3]
    assert [r["username"] for r in second["items"]] == ["u004", "u003", "u002"] and [r["row"] for r in second["items"]] == [4, 5, 6]
    assert [r["username"] for r in third["items"]] == ["u001"] and third["items"][0]["row"] == 7 and third["total"] == 7
    by_use = shop.names(sort="-used_bytes", page_size=3)
    assert by_use[:2] == ["u003", "u005"]
    assert shop.names(sort="used_bytes", page_size=2)[-1] != "u003"
    assert shop.names(sort="isp") == shop.names(sort="isp")
    assert shop.search(page_size=999).json()["page_size"] == adv.PAGE_MAX
    for sort in ("created_at", "expires_at", "first_login", "last_login", "last_activity", "group", "status", "multi_login", "remaining_bytes", "traffic_allowance", "active_sessions"):
        assert shop.search(sort=sort).status_code == 200, sort
        assert shop.search(sort="-" + sort).status_code == 200, sort


def test_each_administrator_keeps_their_own_columns_and_username_is_always_there(shop):
    default = shop.http.get("/api/customers/advanced/columns", headers=shop.owner).json()
    assert default["default"] is True and default["columns"] == list(adv.DEFAULT_COLUMNS)
    saved = shop.http.put("/api/customers/advanced/columns", headers=shop.owner, json={"columns": ["isp", "expires_at", "used_bytes"], "page_size": 25}).json()
    assert saved["columns"] == ["username", "isp", "expires_at", "used_bytes"] and saved["page_size"] == 25
    boss = shop.admin("boss", shop.hossein, ["customers.read"])
    assert shop.http.get("/api/customers/advanced/columns", headers=boss).json()["columns"] == list(adv.DEFAULT_COLUMNS)
    assert shop.http.get("/api/customers/advanced/columns", headers=shop.owner).json()["columns"] == ["username", "isp", "expires_at", "used_bytes"]
    assert shop.http.put("/api/customers/advanced/columns", headers=boss, json={"columns": ["password"]}).json()["detail"] == "column_not_permitted"        # needs customers.password.reveal (B34/B36)
    assert shop.http.put("/api/customers/advanced/columns", headers=shop.owner, json={"columns": ["nope"]}).json()["detail"] == "columns_invalid"
    assert "password" in adv.COLUMNS and adv.COLUMN_PERMISSION == {"password": "customers.password.reveal"}                  # the only secret-bearing column, permission-gated, never filterable, sortable or exportable
    assert "password" not in adv.FIELDS and "password" not in adv.SORTS and "password" not in adv.DEFAULT_COLUMNS and "password" in adv.EXPORT_EXCLUDED
    shop.http.put("/api/customers/advanced/columns", headers=shop.owner, json={"columns": ["isp", "expires_at", "used_bytes"], "page_size": 25})
    shop.customer("k1")
    row = shop.search().json()["items"][0]
    assert "password" not in json.dumps(row).lower().replace("password_", "")


def test_a_search_needs_the_read_permission_and_a_login(shop):
    assert shop.http.post("/api/customers/advanced/search", json={}).status_code == 401
    nobody = shop.admin("nobody", shop.hossein, ["groups.read"])
    assert shop.http.post("/api/customers/advanced/search", headers=nobody, json={}).status_code == 403
