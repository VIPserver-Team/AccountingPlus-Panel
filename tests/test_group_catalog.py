"""ONE group definition, MANY ISPs: the catalog, the access mapping, ISP isolation, the folding of per-ISP copies an older import made, the next import,
and the additive schema step. Customer ownership never follows group sharing, and withdrawing access never touches a customer."""
import json
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from ng.api.app import create_app
from ng.business.services import describe, effective_protocols
from ng.domain import group_catalog
from ng.migrate import HEAD, migrate
from ng.models import Admin, Customer, Group, GroupAccess, GroupMerge, ImportBatch, ImportLink, Reseller
from ng.timeutil import utcnow
from tests.test_ibsng_import import approve, client as import_client
from tests.test_ibsng_owner_import import isp as source_isp, make, upload

ALL = ["classic_vpn", "proxy", "wireguard"]


class World:
    def __init__(self):
        self.app = create_app("sqlite://", "radius-token")
        self.http = TestClient(self.app)
        self.d = self.app.state.directory
        self.d.create_admin("owner", "owner-password", "owner")
        self.owner_h = self.login("owner", "owner-password")
        with self.app.state.sessions() as db:
            self.owner = db.scalar(select(Admin).where(Admin.username == "owner"))
            db.expunge(self.owner)

    def login(self, user, password):
        token = self.http.post("/api/login", json={"username": user, "password": password}).json()["token"]
        return {"Authorization": "Bearer " + token}

    def isp(self, name, parent=None, services=None):
        return self.d.create_reseller(self.owner, name, parent, 10, services=services or ALL)

    def admin_of(self, isp, name):
        self.d.create_admin(name, name + "-pw", "reseller_admin", isp.id)
        return self.login(name, name + "-pw")

    def catalog_group(self, name, **fields):
        return self.d.create_group(self.owner, "", name, fields.pop("session_cap", 2), services=fields.pop("services", ALL), catalog=True, **fields)

    def allow(self, group, *isps):
        return self.http.put(f"/api/groups/{group.id}/access", headers=self.owner_h, json={"reseller_ids": [i.id for i in isps]})

    def customer(self, isp, group, name, password="pw-123456"):
        made = self.d.create_customer(self.owner, isp.id, group.id, name, password)
        with self.app.state.sessions() as db:          # an existing ISP customer: none of the per-customer exceptions an Administrator create records (item 7)
            row = db.get(Customer, made.id)
            row.service_overrides = row.service_exceptions = None
            db.commit()
        return made

    def groups(self, headers=None):
        return self.http.get("/api/groups", headers=headers or self.owner_h).json()["items"]

    def row(self, username):
        with self.app.state.sessions() as db:
            row = db.scalar(select(Customer).where(Customer.username == username))
            db.expunge(row)
            return row


@pytest.fixture()
def w():
    return World()


def test_a_shared_group_is_one_row_with_the_isps_that_may_use_it(w):
    a, b = w.isp("A"), w.isp("B")
    g = w.catalog_group("1M-1U")
    assert w.allow(g, a, b).status_code == 200
    w.customer(a, g, "a1"), w.customer(b, g, "b1"), w.customer(b, g, "b2")
    rows = [item for item in w.groups() if item["name"] == "1M-1U"]
    assert len(rows) == 1                                                                   # defined ONCE, however many ISPs use it
    row = rows[0]
    assert row["catalog"] is True and row["reseller_name"] == "Administrator" and row["customers"] == 3
    assert row["isp_count"] == 2 and set(row["isp_ids"]) == {a.id, b.id} and sorted(row["isp_names"]) == ["A", "B"]
    view = w.http.get(f"/api/groups/{g.id}/access", headers=w.owner_h).json()
    per_isp = {item["name"]: (item["allowed"], item["customers"]) for item in view["isps"]}
    assert per_isp["A"] == (True, 1) and per_isp["B"] == (True, 2) and view["members_total"] == 3 and view["authorized"] == 2


def test_revoking_access_keeps_every_customer_and_only_blocks_new_assignments(w):
    a, b = w.isp("A"), w.isp("B")
    g, other = w.catalog_group("1M-1U"), w.catalog_group("3M-1U")
    w.allow(g, a, b), w.allow(other, a, b)
    w.customer(b, g, "keeper")
    before = w.row("keeper")
    changed = w.allow(g, a).json()                                                          # B loses the group
    assert changed["removed"] == [b.id] and changed["kept_customers"] == [{"id": b.id, "name": "B", "customers": 1}]
    after = w.row("keeper")
    assert (after.group_id, after.status, after.password_hash, after.created_at, after.expires_at) == (before.group_id, before.status, before.password_hash, before.created_at, before.expires_at)
    made = w.http.post("/api/customers", headers=w.owner_h, json={"reseller_id": b.id, "group_id": g.id, "username": "newcomer", "password": "pw-123456"})
    assert made.status_code == 200          # the Administrator still may (BUG-009); B's own administrators no longer see the group to assign it
    edited = w.http.post(f"/api/customers/{before.id}", headers=w.owner_h, json={"group_id": g.id, "session_cap_override": 1})
    assert edited.status_code == 200                                                        # an existing member may be edited; staying put is not an assignment
    moved = w.http.post(f"/api/customers/{before.id}", headers=w.owner_h, json={"group_id": other.id})
    assert moved.status_code == 200 and w.row("keeper").group_id == other.id
    back = w.http.post(f"/api/customers/{before.id}", headers=w.owner_h, json={"group_id": g.id})
    assert back.status_code == 200          # the Administrator may move it back anyway (BUG-009); B's own administrators cannot
    w.allow(g, a, b)
    assert w.http.post(f"/api/customers/{before.id}", headers=w.owner_h, json={"group_id": g.id}).status_code == 200      # granted again


def test_an_isp_administrator_sees_only_its_own_customers_and_isps_of_a_shared_group(w):
    a, b = w.isp("A"), w.isp("B")
    g = w.catalog_group("1M-1U")
    w.allow(g, a, b)
    w.customer(a, g, "a-one"), w.customer(b, g, "b-one"), w.customer(b, g, "b-two")
    ha, hb = w.admin_of(a, "a-admin"), w.admin_of(b, "b-admin")
    mine = [item for item in w.groups(ha) if item["id"] == g.id]
    assert len(mine) == 1 and mine[0]["customers"] == 1                                     # not 3: B's members are not counted for A
    assert mine[0]["isp_ids"] == [a.id] and mine[0]["isp_names"] == ["A"] and mine[0]["isp_count"] == 1       # B is not even named
    members = w.http.get(f"/api/groups/{g.id}/members", headers=ha).json()
    assert [item["username"] for item in members["items"]] == ["a-one"] and members["total"] == 1
    assert [item["username"] for item in w.http.get("/api/customers", headers=ha, params={"group_id": g.id}).json()["items"]] == ["a-one"]
    b_one = w.row("b-one")
    assert w.http.get(f"/api/customers/{b_one.id}", headers=ha).status_code == 403          # B's customer is out of A's scope although the group is shared
    assert w.http.post(f"/api/customers/{b_one.id}", headers=ha, json={"session_cap_override": 1}).status_code == 403
    assert w.http.get("/api/customers", headers=ha, params={"q": "b-one"}).json()["total"] == 0
    assert [item["username"] for item in w.http.get(f"/api/groups/{g.id}/members", headers=hb).json()["items"]] == ["b-one", "b-two"]
    assert w.http.get(f"/api/customers/{w.row('a-one').id}", headers=hb).status_code == 403
    assert w.http.get(f"/api/customers/{w.row('a-one').id}", headers=ha).status_code == 200             # an ISP still reaches its own customers through a shared group


def test_only_the_owner_changes_who_may_use_a_group_and_an_isp_admin_cannot_grant_itself_one(w):
    a = w.isp("A")
    g, private = w.catalog_group("1M-1U"), w.catalog_group("VIP")
    w.allow(g, a)
    ha = w.admin_of(a, "a-admin")
    assert w.http.put(f"/api/groups/{private.id}/access", headers=ha, json={"reseller_ids": [a.id]}).status_code == 403
    assert w.http.put(f"/api/resellers/{a.id}/groups", headers=ha, json={"group_ids": [g.id, private.id]}).status_code == 403
    assert w.http.get(f"/api/groups/{g.id}/access", headers=ha).status_code == 403
    assert w.http.get(f"/api/resellers/{a.id}/groups", headers=ha).status_code == 403
    assert w.http.post("/api/groups/consolidate", headers=ha).status_code == 403
    assert w.http.get("/api/groups/consolidation", headers=ha).status_code == 403
    assert w.http.post("/api/groups", headers=ha, json={"catalog": True, "name": "mine", "session_cap": 1}).status_code == 403
    assert [item["name"] for item in w.groups(ha)] == ["1M-1U"]                             # the group it was never given is not even listed
    with w.app.state.sessions() as db:
        assert not group_catalog.usable(db, private.id, a.id)


def test_the_group_and_the_isp_screens_edit_the_same_mapping(w):
    a, b = w.isp("A"), w.isp("B")
    g, h = w.catalog_group("1M-1U"), w.catalog_group("3M-1U")
    assert w.http.put(f"/api/resellers/{a.id}/groups", headers=w.owner_h, json={"group_ids": [g.id, h.id]}).status_code == 200
    assert w.http.put(f"/api/resellers/{b.id}/groups", headers=w.owner_h, json={"group_ids": [g.id]}).status_code == 200
    view = w.http.get(f"/api/groups/{g.id}/access", headers=w.owner_h).json()
    assert {item["name"] for item in view["isps"] if item["allowed"]} == {"A", "B"}
    assert w.allow(g, b).status_code == 200                                                 # now A loses g from the group screen...
    mine = {item["name"]: item["allowed"] for item in w.http.get(f"/api/resellers/{a.id}/groups", headers=w.owner_h).json()["groups"]}
    assert mine == {"1M-1U": False, "3M-1U": True}                                          # ...and the ISP screen shows it
    with w.app.state.sessions() as db:
        assert db.scalar(select(text("count(*)")).select_from(GroupAccess)) == 2             # one table, no second permission system
    assert w.http.put(f"/api/groups/{g.id}/access", headers=w.owner_h, json={"reseller_ids": ["nope"]}).status_code == 400
    assert w.http.get(f"/api/resellers/{a.id}/groups", headers=w.owner_h).json()["allowed"] == 1


def test_a_group_seen_through_a_sub_isp_is_not_usable_for_the_parent_isps_own_customers(w):
    parent = w.isp("Parent")
    child = w.isp("Child", parent.id)
    g = w.catalog_group("1M-1U")
    w.allow(g, child)
    hp = w.admin_of(parent, "p-admin")
    assert [item["id"] for item in w.groups(hp)] == [g.id]                                 # visible: an ISP in the parent's scope may use it
    own = w.http.post("/api/customers", headers=hp, json={"reseller_id": parent.id, "group_id": g.id, "username": "p-own", "password": "pw-123456"})
    assert own.status_code == 400 and own.json()["detail"] == "group_not_allowed"          # ...but not for the parent's own customers
    below = w.http.post("/api/customers", headers=hp, json={"reseller_id": child.id, "group_id": g.id, "username": "c-own", "password": "pw-123456"})
    assert below.status_code == 200
    assert w.http.put(f"/api/groups/{g.id}/access", headers=hp, json={"reseller_ids": [parent.id]}).status_code == 403
    assert w.http.post(f"/api/groups/{g.id}", headers=hp, json={"session_cap": 9}).status_code == 403           # the shared definition is the Owner's to edit


def test_what_a_customer_gets_is_its_groups_protocols_within_its_own_isps_ceiling(w):
    narrow, wide = w.isp("Narrow", services=["classic_vpn"]), w.isp("Wide")
    g = w.catalog_group("1M-1U")
    w.allow(g, narrow, wide)
    w.customer(narrow, g, "n1"), w.customer(wide, g, "w1")
    with w.app.state.sessions() as db:
        group = db.get(Group, g.id)
        got = {name: describe(effective_protocols(db, db.scalar(select(Customer).where(Customer.username == name)), group))["services"] for name in ("n1", "w1")}
    assert got["n1"] == ["classic_vpn"] and sorted(got["w1"]) == sorted(ALL)                # a shared group does not widen a narrower ISP
    found = w.http.get("/api/customers", headers=w.owner_h, params={"protocol": "proxy"}).json()["items"]
    assert [item["username"] for item in found] == ["w1"]                                   # the service filter follows the same rule


# ---- folding the copies an older import made ------------------------------------------------------------------------------------------------

def old_import_world(w, differing=False, solo=False):
    """What the previous importer left: one ISP-scoped copy per ISP of each source group, linked as `<source group>@<isp>`."""
    isps = [w.isp(name) for name in ("r1", "r2", "r3")]
    batch = ImportBatch(id=uuid.uuid4().hex, fingerprint="f" * 64, source_format="ibsng-postgres", source_revision="150", status="applied", report="{}", created_at=utcnow())
    links, customers = [], []
    with w.app.state.sessions() as db:
        db.add(batch)
        db.commit()
    for source, name in (("7", "1M-1U"), ("9", "VIP")):
        for index, isp in enumerate(isps[:3] if source == "7" else isps[:2]):
            cap = 5 if differing and source == "9" and index == 1 else 2
            copy = w.d.create_group(w.owner, isp.id, name, cap, services=ALL)
            links.append(ImportLink(id=uuid.uuid4().hex, batch_id=batch.id, source_table="groups", source_id=f"{source}@{isp.name}", local_table="groups", local_id=copy.id))
            for n in range(2):
                customers.append(w.customer(isp, copy, f"{name}-{isp.name}-{n}".lower()))
    if solo:                                                                                    # an imported group only one ISP used: one copy, homed at that ISP
        lone = w.d.create_group(w.owner, isps[0].id, "SOLO", 2, services=ALL)
        links.append(ImportLink(id=uuid.uuid4().hex, batch_id=batch.id, source_table="groups", source_id=f"11@{isps[0].name}", local_table="groups", local_id=lone.id))
        w.customer(isps[0], lone, "solo-customer")
    with w.app.state.sessions() as db:
        db.add_all(links)
        db.commit()
    return isps


def decisions(w):
    """What admission (RADIUS and the app share this function) says for every customer, and the policy values it hands out."""
    from datetime import datetime, timezone
    from ng.domain.admission import evaluate_customer, policy_fields
    now = datetime(2026, 11, 7, tzinfo=timezone.utc)
    with w.app.state.sessions() as db:
        out = {}
        for c in db.scalars(select(Customer)).all():
            g = db.get(Group, c.group_id)
            decision = evaluate_customer(db, c, g, now, interim_seconds=120, check_usage_unverified=False, check_online_cap=False, check_protocol=False)
            out[c.username] = (decision.deny_reason, json.dumps(policy_fields(decision, c, g), sort_keys=True, default=str), g.session_cap, g.protocols)
        return out


def customer_digests(w):
    columns = [c.name for c in Customer.__table__.columns if c.name != "group_id"]
    with w.app.state.sessions() as db:
        return {c.id: tuple(str(getattr(c, name)) for name in columns) for c in db.scalars(select(Customer)).all()}


def test_folding_identical_copies_into_one_group_changes_no_customer_and_keeps_every_isps_access(w):
    isps = old_import_world(w)
    before_digest, before_groups, before_decisions = customer_digests(w), len(w.groups()), decisions(w)
    assert before_groups == 5
    plan = w.http.get("/api/groups/consolidation", headers=w.owner_h).json()
    assert [s["name"] for s in plan["sets"]] == ["1M-1U", "VIP"] and plan["exceptions"] == [] and plan["folded_copies"] == 3 and plan["groups_after"] == 2
    done = w.http.post("/api/groups/consolidate", headers=w.owner_h)
    assert done.status_code == 200, done.text
    result = done.json()
    assert result["folded"] == 3 and result["verified"] is True and result["customers"] == 10 and result["groups_after"] == 2
    listed = {item["name"]: item for item in w.groups()}
    assert sorted(listed) == ["1M-1U", "VIP"] and all(item["catalog"] and item["reseller_name"] == "Administrator" for item in listed.values())
    assert listed["1M-1U"]["customers"] == 6 and listed["1M-1U"]["isp_count"] == 3 and listed["VIP"]["customers"] == 4 and listed["VIP"]["isp_count"] == 2
    assert customer_digests(w) == before_digest                                              # every column of every customer except its group is identical
    assert decisions(w) == before_decisions                                                  # admission (RADIUS, app) gives every customer exactly what it gave before
    with w.app.state.sessions() as db:
        canon = {g.name: g.id for g in db.scalars(select(Group)).all()}
        assert {c.group_id for c in db.scalars(select(Customer)).all()} == set(canon.values())
        owners = {c.username: db.get(Reseller, c.reseller_id).name for c in db.scalars(select(Customer)).all()}
        assert owners["1m-1u-r2-0"] == "r2" and owners["vip-r1-1"] == "r1"                    # ownership untouched
        assert {a.reseller_id for a in db.scalars(select(GroupAccess).where(GroupAccess.group_id == canon["1M-1U"])).all()} == {i.id for i in isps}
        keys = {(l.source_id, l.local_id) for l in db.scalars(select(ImportLink).where(ImportLink.source_table == "groups")).all()}
        assert {local for _key, local in keys} == set(canon.values()) and len(keys) == 5     # every old source key still resolves, to the canonical group
        merges = db.scalars(select(GroupMerge)).all()
        assert len(merges) == 3 and {m.canonical_group_id for m in merges} == set(canon.values()) and sum(m.customers_moved for m in merges) <= 10
    again = w.http.post("/api/groups/consolidate", headers=w.owner_h).json()
    assert again["folded"] == 0 and len(w.groups()) == 2 and customer_digests(w) == before_digest      # idempotent


def test_copies_that_really_differ_are_not_folded_and_the_difference_is_named(w):
    old_import_world(w, differing=True)
    plan = w.http.get("/api/groups/consolidation", headers=w.owner_h).json()
    assert [s["name"] for s in plan["sets"]] == ["1M-1U"]
    assert [(e["name"], [p["differs_in"] for p in e["problems"]]) for e in plan["exceptions"]] == [("VIP", [["session_cap"]])]
    w.http.post("/api/groups/consolidate", headers=w.owner_h)
    assert sorted(item["name"] for item in w.groups()) == ["1M-1U", "VIP", "VIP"]            # the two VIP copies stay, each with its own policy
    assert sorted(item["session_cap"] for item in w.groups() if item["name"] == "VIP") == [2, 5]


def test_a_failed_verification_rolls_everything_back(w, monkeypatch):
    old_import_world(w)
    before_digest, calls = customer_digests(w), {"n": 0}
    real = group_catalog._customer_state

    def tampered(db):
        calls["n"] += 1
        state = real(db)
        if calls["n"] == 2:
            first = next(iter(state))
            state[first] = ("changed",) + state[first][1:]
        return state
    monkeypatch.setattr(group_catalog, "_customer_state", tampered)
    refused = w.http.post("/api/groups/consolidate", headers=w.owner_h)
    assert refused.status_code == 400 and refused.json()["detail"].startswith("consolidation_failed")
    assert len(w.groups()) == 5 and customer_digests(w) == before_digest                     # nothing was folded
    with w.app.state.sessions() as db:
        assert db.scalar(select(text("count(*)")).select_from(GroupMerge)) == 0


# ---- the next import ---------------------------------------------------------------------------------------------------------------------------

def test_a_later_import_reuses_the_catalog_group_and_only_adds_access(w):
    http, auth, app = import_client()
    first = make([source_isp(0, "Main"), source_isp(3, "r1", 0)], [(1, "1M", 3)], [(10, 1, "u.one", "pw-one-123", 3)])
    assert approve(http, auth, upload(http, auth, first)).status_code == 200
    second = make([source_isp(0, "Main"), source_isp(3, "r1", 0), source_isp(4, "r2", 0)], [(1, "1M", 3)],
                  [(10, 1, "u.one", "pw-one-123", 3), (11, 1, "u.two", "pw-two-123", 4)])
    batch = upload(http, auth, second)
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    assert plan["groups"]["total"] == 1 and plan["groups"]["access_assignments"] == 2 and plan["groups"]["already_imported"] == 1
    assert approve(http, auth, batch).status_code == 200
    with app.state.sessions() as db:
        assert [g.name for g in db.scalars(select(Group)).all()] == ["1M"]                    # still ONE group, not one per ISP and not a second one
        names = {r.id: r.name for r in db.scalars(select(Reseller)).all()}
        assert {names[a.reseller_id] for a in db.scalars(select(GroupAccess)).all()} == {"r1", "r2"}
        owners = {c.username: names[c.reseller_id] for c in db.scalars(select(Customer)).all()}
        assert owners == {"u.one": "r1", "u.two": "r2"}                                       # ownership comes from users.isp_id


def test_an_import_after_an_older_per_isp_import_maps_to_the_folded_group(w):
    """The production case: the links `<source group>@<source isp>` an older import made, folded so that they all point at ONE catalog group.
    The next file must reuse that group for the same ISPs and for an ISP that is new to it, and must not make another."""
    http, auth, app = import_client()
    first = make([source_isp(0, "Main"), source_isp(3, "r1", 0), source_isp(4, "r2", 0)], [(1, "1M", 3)],
                 [(10, 1, "u.one", "pw-one-123", 3), (11, 1, "u.two", "pw-two-123", 4)])
    assert approve(http, auth, upload(http, auth, first)).status_code == 200
    with app.state.sessions() as db:
        link = db.scalar(select(ImportLink).where(ImportLink.source_table == "groups"))
        canonical = link.local_id
        link.source_id = "1@3"                                                                # the old key shape, and a second key for the other ISP's copy, both now folded
        db.add(ImportLink(id=uuid.uuid4().hex, batch_id=link.batch_id, source_table="groups", source_id="1@4", local_table="groups", local_id=canonical))
        db.commit()
    extra = make([source_isp(0, "Main"), source_isp(3, "r1", 0), source_isp(4, "r2", 0), source_isp(5, "r3", 0)], [(1, "1M", 3)],
                 [(10, 1, "u.one", "pw-one-123", 3), (11, 1, "u.two", "pw-two-123", 4), (12, 1, "u.three", "pw-three-123", 5)])
    batch = upload(http, auth, extra)
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    assert plan["groups"]["total"] == 1 and plan["groups"]["already_imported"] == 1 and "unresolved_owner" not in plan["blockers"]
    assert approve(http, auth, batch).status_code == 200
    with app.state.sessions() as db:
        assert [g.id for g in db.scalars(select(Group)).all()] == [canonical]                 # never a second group, and never one per ISP
        names = {r.id: r.name for r in db.scalars(select(Reseller)).all()}
        assert {names[a.reseller_id] for a in db.scalars(select(GroupAccess)).all()} == {"r1", "r2", "r3"}
        owners = {c.username: (names[c.reseller_id], c.group_id) for c in db.scalars(select(Customer)).all()}
        assert owners == {"u.one": ("r1", canonical), "u.two": ("r2", canonical), "u.three": ("r3", canonical)}


# ---- the schema step -----------------------------------------------------------------------------------------------------------------------------

def back_to_schema_30(engine):
    with engine.begin() as connection:
        connection.execute(text("DROP TABLE group_access"))
        connection.execute(text("DROP TABLE group_merges"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = 31"))
        connection.execute(text("DELETE FROM schema_meta WHERE key = 'group_access_seeded'"))
        connection.execute(text("UPDATE schema_meta SET value = '30' WHERE key = 'schema_version'"))


def test_schema_31_is_ddl_only_so_the_deploy_gate_accepts_it_and_the_one_time_seeding_authorizes_every_existing_assignment(w):
    from ng.backup.service import _counts_match
    from ng.backup.snapshot import table_counts
    from ng.db import create_schema
    from ng.models import Base
    a, b = w.isp("A"), w.isp("B")
    w.d.create_group(w.owner, a.id, "own", 1, services=ALL)
    other = w.d.create_group(w.owner, b.id, "other", 1, services=ALL)
    unused = w.d.create_group(w.owner, b.id, "unused", 1, services=ALL)
    w.customer(b, other, "b-one")
    engine = w.app.state.engine
    digest_before, groups_before = customer_digests(w), [(g["id"], g["reseller_id"], g["name"]) for g in w.groups()]
    back_to_schema_30(engine)
    new_tables = {"group_access", "group_merges"}
    with engine.connect() as connection:                                                      # what a schema-30 backup manifest records
        manifest = {table.name: connection.execute(text(f"SELECT count(*) FROM {table.name}")).scalar() for table in Base.metadata.sorted_tables if table.name not in new_tables}
    assert migrate(engine) == ["group_catalog"]
    counts = table_counts(engine)
    assert counts["group_access"] == 0 and counts["group_merges"] == 0                      # the migration adds NO row to a table the old schema did not have
    assert _counts_match(manifest, counts)                                                   # which is exactly what the deploy gate's rehearsal requires
    assert group_catalog.seed_access_once(engine) == 3                                       # one-time: the home ISP of every group (B's customer is in a group homed at B)
    with w.app.state.sessions() as db:
        rows = {(db.get(Group, r.group_id).name, db.get(Reseller, r.reseller_id).name, r.origin) for r in db.scalars(select(GroupAccess)).all()}
    assert rows == {("own", "A", "home"), ("other", "B", "home"), ("unused", "B", "home")}
    assert customer_digests(w) == digest_before and [(g["id"], g["reseller_id"], g["name"]) for g in w.groups()] == groups_before
    assert group_catalog.seed_access_once(engine) == 0 and migrate(engine) == []             # idempotent
    with engine.begin() as connection:                                                       # an Owner's later withdrawal is not undone by a restart
        connection.execute(text("DELETE FROM group_access WHERE group_id = :g"), {"g": unused.id})
    create_schema(engine)
    with w.app.state.sessions() as db:
        assert not group_catalog.access_ids(db, unused.id)


def test_seeding_after_the_step_leaves_a_customers_isp_with_the_right_to_the_group_it_is_in():
    from ng.db import create_schema
    app = create_app("sqlite://", "radius-token")
    d = app.state.directory
    d.create_admin("owner", "owner-password", "owner")
    with app.state.sessions() as db:
        owner = db.scalar(select(Admin))
        db.expunge(owner)
    isp = d.create_reseller(owner, "A", None, 10, services=ALL)
    group = d.create_group(owner, isp.id, "g", 1, services=ALL)
    d.create_customer(owner, isp.id, group.id, "cust", "pw-123456")
    back_to_schema_30(app.state.engine)
    create_schema(app.state.engine)                                                          # what the API does when it starts after the deploy
    with app.state.sessions() as db:
        assert group_catalog.usable(db, group.id, isp.id)
        assert {r.origin for r in db.scalars(select(GroupAccess)).all()} == {"home"}


def test_an_imported_group_only_one_isp_used_joins_the_catalog_without_changing_anyone(w):
    isps = old_import_world(w, solo=True)
    before_digest, before_decisions = customer_digests(w), decisions(w)
    plan = w.http.get("/api/groups/consolidation", headers=w.owner_h).json()
    assert [(item["name"], item["home"]) for item in plan["rehome"]] == [("SOLO", "r1")] and plan["groups_after"] == 3
    done = w.http.post("/api/groups/consolidate", headers=w.owner_h).json()
    assert done["folded"] == 3 and done["rehomed"] == 1 and done["rehomed_groups"] == ["SOLO"] and done["verified"] is True
    listed = {item["name"]: item for item in w.groups()}
    assert sorted(listed) == ["1M-1U", "SOLO", "VIP"] and all(item["catalog"] for item in listed.values())
    assert listed["SOLO"]["isp_ids"] == [isps[0].id] and listed["SOLO"]["customers"] == 1          # the ISP keeps its access and its customer
    assert customer_digests(w) == before_digest and decisions(w) == before_decisions
    again = w.http.post("/api/groups/consolidate", headers=w.owner_h).json()
    assert again["folded"] == 0 and again["rehomed"] == 0
    ha = w.admin_of(isps[0], "r1-admin")
    assert w.http.post(f"/api/groups/{listed['SOLO']['id']}", headers=ha, json={"session_cap": 9}).status_code == 403      # a catalog definition is the Owner's to edit


def test_a_second_fold_request_while_one_runs_is_refused_not_started(w):
    old_import_world(w)
    assert w.d._fold_lock.acquire(blocking=False)
    try:
        busy = w.http.post("/api/groups/consolidate", headers=w.owner_h)
        assert busy.status_code == 400 and busy.json()["detail"] == "consolidation_busy"
    finally:
        w.d._fold_lock.release()
    assert w.http.post("/api/groups/consolidate", headers=w.owner_h).status_code == 200
