"""The real-file failure: ISP ownership taken from the GROUP's ISP instead of the customer's own, 60 accounts silently unaccounted for, an integer first-login
read as a date, usage ignored. Fixtures have the shape of the real IBSng revision 150 tables (users.isp_id, shared groups, integer first_login)."""
import json
from datetime import datetime, timezone

import pytest
from sqlalchemy import select

from ng.imports import service as import_service
from ng.imports.pg_source import build_public
from ng.models import Customer, Group, GroupAccess, ImportBatch, Reseller
from tests.test_ibsng_import import approve, client
from tests.test_ibsng_owner_import import isp, make, names, rows_of, upload


def shared_group_file(extra_users=()):
    """Main (root) > r1 > (s1 > s2), r2 > (m1, m2). ONE group `1M` owned by s1 is used by everybody (as in the real file), a second `VIP` is owned by r1."""
    isps = [isp(0, "Main"), isp(3, "r1", 0), isp(4, "r2", 0), isp(2, "s1", 3), isp(5, "s2", 2), isp(6, "m1", 4), isp(7, "m2", 4)]
    groups = [(1, "1M", 2), (5, "VIP", 3)]
    users = [(10, 1, "own.main", "pw-own-1", 0), (11, 1, "r1.a", "pw-r1a-1", 3), (12, 1, "r1.b", "pw-r1b-1", 3), (13, 5, "r1.vip", "pw-r1v-1", 3),
             (14, 1, "s1.a", "pw-s1a-1", 2), (15, 1, "s2.a", "pw-s2a-1", 5), (16, 1, "s2.b", "pw-s2b-1", 5), (17, 5, "s2.vip", "pw-s2v-1", 5),
             (18, 1, "m1.a", "pw-m1a-1", 6), (19, 1, "m1.b", "pw-m1b-1", 6), (20, 1, "m1.c", "pw-m1c-1", 6), (21, 1, "r2.a", "pw-r2a-1", 4), *extra_users]
    return make(isps, groups, users)


def test_every_customer_belongs_to_the_isp_in_its_own_isp_id_not_to_its_groups_isp_and_each_gets_its_isps_own_copy_of_the_group():
    http, auth, app = client()
    batch = upload(http, auth, shared_group_file())
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    rows = {r["name"]: r for r in plan["isps"]}
    # s1 owns the shared group but only 1 customer directly (4 with s2 below it); r1 has 3 directly and 7 with everything below
    assert {n: (r["direct_customers"], r["subtree_customers"]) for n, r in rows.items() if r["visible"]} == {
        "r1": (3, 7), "r2": (1, 4), "s1": (1, 4), "s2": (3, 3), "m1": (3, 3), "m2": (0, 0)}
    assert rows["Main"]["direct_customers"] == 1 and rows["Main"]["state"] == "owner"
    assert plan["blockers"] == [] and plan["reconciliation"]["ok"] is True
    assert plan["groups"]["source_groups"] == 2 and plan["groups"]["total"] == 2          # ONE catalog group per source group...
    assert plan["groups"]["access_assignments"] == 8                                       # ...and 8 ISP accesses: 1M for (Owner, r1, r2, s1, s2, m1), VIP for (r1, s2)
    assert approve(http, auth, batch).status_code == 200
    with app.state.sessions() as db:
        isp_name = {r.id: r.name for r in db.scalars(select(Reseller)).all()}
        group_of = {g.id: g for g in db.scalars(select(Group)).all()}
        owners = {c.username: isp_name[c.reseller_id] for c in db.scalars(select(Customer)).all()}
        assert owners == {"own.main": "Administrator", "r1.a": "r1", "r1.b": "r1", "r1.vip": "r1", "s1.a": "s1", "s2.a": "s2", "s2.b": "s2", "s2.vip": "s2",
                          "m1.a": "m1", "m1.b": "m1", "m1.c": "m1", "r2.a": "r2"}
        assert sorted(g.name for g in group_of.values()) == ["1M", "VIP"] and {isp_name[g.reseller_id] for g in group_of.values()} == {"Administrator"}     # defined ONCE each
        usable = {(group_of[a.group_id].name, isp_name[a.reseller_id]) for a in db.scalars(select(GroupAccess)).all()}
        assert usable == {("1M", "Administrator"), ("1M", "r1"), ("1M", "r2"), ("1M", "s1"), ("1M", "s2"), ("1M", "m1"), ("VIP", "r1"), ("VIP", "s2")}
        for c in db.scalars(select(Customer)).all():
            assert (group_of[c.group_id].name, isp_name[c.reseller_id]) in usable                  # a customer's ISP may use its group (access), whoever the group is homed with
    assert names(app)["m1"] == "r2" and names(app)["s2"] == "s1" and names(app)["r1"] is None


def test_a_customer_with_no_owner_value_or_an_unknown_owner_blocks_the_import_and_no_default_isp_is_used():
    http, auth, app = client()
    for owner, kind in ((None, "no_owner_value"), (99, "unknown_owner")):
        batch = upload(http, auth, shared_group_file([(30, 1, "stray." + kind, "pw-stray-1", owner)]))
        plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
        assert "unresolved_owner" in plan["blockers"] and plan["customers"]["unresolved_owner"] == 1 and plan["reconciliation"]["unresolved_owner_count"] == 1
        assert plan["reconciliation"]["unresolved_owner"][0]["reason"] == kind and plan["reconciliation"]["fallback_owner_assignments"] == 0
        assert http.post(f"/api/imports/{batch}/dry-run", headers=auth, json={}).status_code == 200
        blocked = http.post(f"/api/imports/{batch}/apply", headers=auth, json={"confirm": True, "approval": "import-customers", "accept_skips": True})
        assert blocked.status_code == 400 and blocked.json()["detail"] == "import_blocked"          # an acknowledgement does not override an ownership failure
    assert http.get("/api/customers", headers=auth).json()["total"] == 0
    unknown_group = upload(http, auth, shared_group_file([(31, 77, "nogroup", "pw-ng-1", 3)]))
    assert "unresolved_group" in http.get(f"/api/imports/{unknown_group}/plan", headers=auth).json()["blockers"]


def test_accounts_without_a_username_are_excluded_by_id_with_the_reason_and_the_totals_still_reconcile():
    http, auth, app = client()
    ghosts = [(40 + i, 1, None, None, 6) for i in range(5)]                         # the real file has 60 of these, all under one ISP
    batch = upload(http, auth, shared_group_file(ghosts))
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    rec = plan["reconciliation"]
    assert rec["ui_total"] == 17 and rec["distinct_user_ids"] == 17 and rec["eligible"] == 12 and rec["projected_customers"] == 12
    assert rec["excluded"] == 5 and rec["unexplained"] == 0 and rec["ok"] is True and rec["problems"] == []
    reason = rec["excluded_reasons"][0]
    assert reason["reason"] == "no_username_row" and reason["user_ids"] == ["40", "41", "42", "43", "44"] and reason["exclusion_correct"] is True and reason["must_import"] is False
    assert plan["skips"]["by_reason"]["excluded_no_username"] == 5 and plan["skips"]["count"] == 5
    http.post(f"/api/imports/{batch}/dry-run", headers=auth, json={})
    assert http.post(f"/api/imports/{batch}/apply", headers=auth, json={"confirm": True, "approval": "import-customers"}).json()["detail"] == "import_skips_unacknowledged"
    assert http.post(f"/api/imports/{batch}/apply", headers=auth, json={"confirm": True, "approval": "import-customers", "accept_skips": True}).status_code == 200
    assert len(rows_of(app, Customer)) == 12                                          # no placeholder account was made for them


def test_the_source_counts_and_the_projection_are_compared_per_isp_and_a_difference_blocks(monkeypatch):
    http, auth, app = client()
    snapshot = lambda: {"isp": [{"isp_id": 0, "isp_name": "Main"}, {"isp_id": 3, "isp_name": "r1", "isp_parent_id": 0}, {"isp_id": 5, "isp_name": "s2", "isp_parent_id": 3}],
                        "groups": [{"group_id": 1, "group_name": "g", "isp_id": 3}], "group_attrs": [],
                        "users": [{"user_id": i, "isp_id": 5 if i > 2 else 3, "group_id": 1, "credits": "0", "creation_date": "2026-01-01 00:00:00", "first_login": None} for i in range(1, 6)],
                        "normal_users": [{"user_id": i, "normal_username": f"u{i}", "password_class": "missing"} for i in range(1, 6)],
                        "user_attrs": [], "ras": [], "connection_log": [], "admin": [], "admin_perms": [], "audit_kept": [], "voip_users": 0}
    good = snapshot()
    good["source_stats"] = {"users_total": 5, "users_distinct": 5, "users_named": 5, "users_without_username_row": [], "users_voip_only": [], "users_without_username_total": 0,
                            "per_isp": {"3": {"all": 2, "named": 2}, "5": {"all": 3, "named": 3}}, "subtree": {"0": {"all": 5, "named": 5}, "3": {"all": 5, "named": 5}, "5": {"all": 3, "named": 3}},
                            "normal_username_rows": 5, "normal_usernames_distinct": 5, "normal_usernames_distinct_ci": 5, "voip_table_present": True}
    bad = json.loads(json.dumps(good))
    bad["source_stats"]["per_isp"] = {"3": {"all": 4, "named": 4}, "5": {"all": 1, "named": 1}}          # the source says another split
    real_engine = import_service.make_engine
    monkeypatch.setattr(import_service, "make_engine", lambda url: real_engine("sqlite://") if "vpnplus_ibsng_src" in url else real_engine(url))
    with app.state.sessions() as db:
        owner = db.scalar(select(import_service.Admin).where(import_service.Admin.username == "owner"))
        db.expunge(owner)
    def read(data):
        built, secrets, policy = build_public(dict(data))
        monkeypatch.setattr(import_service, "read_database", lambda engine: (built, secrets, policy))
        return app.state.imports.receive_database(owner, "vpnplus_ibsng_src_0000000%d" % (1 if data is good else 2))["id"]
    ok = http.get(f"/api/imports/{read(good)}/plan", headers=auth).json()["reconciliation"]
    assert ok["independent_source_counts"] is True and ok["ok"] is True and ok["unexplained"] == 0
    assert {r["name"]: (r["source_direct"], r["preview_direct"], r["direct_difference"]) for r in ok["per_isp"]} == {"Main": (0, 0, 0), "r1": (2, 2, 0), "s2": (3, 3, 0)}
    assert {r["name"]: (r["source_subtree"], r["preview_subtree"], r["subtree_difference"]) for r in ok["per_isp"]} == {"Main": (5, 5, 0), "r1": (5, 5, 0), "s2": (3, 3, 0)}
    batch = read(bad)
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    assert "reconciliation_failed" in plan["blockers"] and {p["kind"] for p in plan["reconciliation"]["problems"]} == {"isp_count_mismatch"}
    assert http.post(f"/api/imports/{batch}/dry-run", headers=auth, json={}).status_code == 200
    assert http.post(f"/api/imports/{batch}/apply", headers=auth, json={"confirm": True, "approval": "import-customers", "accept_skips": True}).json()["detail"] == "import_blocked"


def test_the_excluded_ids_from_the_source_sql_and_from_the_importer_are_compared_as_the_same_ids(monkeypatch):
    http, auth, app = client()
    snapshot = {"isp": [{"isp_id": 0, "isp_name": "Main"}, {"isp_id": 3, "isp_name": "r1", "isp_parent_id": 0}], "groups": [{"group_id": 1, "group_name": "g", "isp_id": 3}], "group_attrs": [],
                "users": [{"user_id": i, "isp_id": 3, "group_id": 1, "credits": "0", "creation_date": "2026-01-01 00:00:00"} for i in (1, 2, 3)],
                "normal_users": [{"user_id": 1, "normal_username": "u1", "password_class": "missing"}, {"user_id": 2, "normal_username": "u2", "password_class": "missing"}],
                "user_attrs": [], "ras": [], "connection_log": [], "admin": [], "admin_perms": [], "audit_kept": [], "voip_users": 0,
                "source_stats": {"users_total": 3, "users_distinct": 3, "users_named": 2, "users_without_username_row": [3], "users_voip_only": [], "users_without_username_total": 1,
                                 "per_isp": {"3": {"all": 3, "named": 2}}, "subtree": {"0": {"all": 3, "named": 2}, "3": {"all": 3, "named": 2}},
                                 "normal_username_rows": 2, "normal_usernames_distinct": 2, "normal_usernames_distinct_ci": 2, "voip_table_present": True}}
    real_engine = import_service.make_engine
    monkeypatch.setattr(import_service, "make_engine", lambda url: real_engine("sqlite://") if "vpnplus_ibsng_src" in url else real_engine(url))
    built, secrets, policy = build_public(snapshot)
    monkeypatch.setattr(import_service, "read_database", lambda engine: (built, secrets, policy))
    with app.state.sessions() as db:
        owner = db.scalar(select(import_service.Admin).where(import_service.Admin.username == "owner"))
        db.expunge(owner)
    batch = app.state.imports.receive_database(owner, "vpnplus_ibsng_src_00000004")["id"]
    rec = http.get(f"/api/imports/{batch}/reconciliation", headers=auth).json()
    assert rec["ok"] is True and rec["problems"] == [] and rec["excluded"] == 1 and rec["excluded_reasons"][0]["user_ids"] == ["3"] and rec["unexplained"] == 0


def test_first_login_is_an_integer_epoch_and_used_traffic_and_a_lock_are_read_from_where_ibsng_keeps_them(monkeypatch):
    http, auth, app = client()
    login = int(datetime(2026, 9, 1, 19, 22, 46, tzinfo=timezone.utc).timestamp())
    snapshot = {
        "isp": [{"isp_id": 0, "isp_name": "Main"}, {"isp_id": 3, "isp_name": "r1", "isp_parent_id": 0}], "groups": [{"group_id": 2, "group_name": "3M", "isp_id": 3}],
        "group_attrs": [{"group_id": 2, "attr_name": "rel_exp_date", "attr_value": "7776000"}, {"group_id": 2, "attr_name": "charge", "attr_value": "1"}],
        "charges": [{"charge_id": 1, "charge_rule_id": 1, "charge_rule_description": "Unlimited", "charge_rule_priority": 5, "attr_name": None, "attr_value": None}],
        "users": [{"user_id": 1, "isp_id": 3, "group_id": 2, "credits": "0", "creation_date": "2026-02-18 15:24:28.646429", "first_login": str(login), "real_first_login": str(login - 86400),
                   "nearest_exp_date": "2026-11-30 22:52:46", "charge_rule_usages": json.dumps({"1": [0.0, 9778752, 998325251075]})},
                  {"user_id": 2, "isp_id": 3, "group_id": 2, "credits": "0", "creation_date": "2026-02-18 15:24:28", "first_login": None, "nearest_exp_date": None, "charge_rule_usages": None}],
        "normal_users": [{"user_id": 1, "normal_username": "used.one", "password_class": "plaintext", "normal_password": "pw-used-1"},
                         {"user_id": 2, "normal_username": "never.logged", "password_class": "plaintext", "normal_password": "pw-never-1"}],
        "user_attrs": [{"user_id": 2, "attr_name": "lock", "attr_value": ""}], "ras": [], "connection_log": [], "admin": [], "admin_perms": [], "audit_kept": [], "voip_users": 0,
        "column_types": {"first_login": "integer", "nearest_exp_date": "timestamp without time zone"},
    }
    real_engine = import_service.make_engine
    monkeypatch.setattr(import_service, "make_engine", lambda url: real_engine("sqlite://") if "vpnplus_ibsng_src" in url else real_engine(url))
    built, secrets, policy = build_public(snapshot)
    monkeypatch.setattr(import_service, "read_database", lambda engine: (built, secrets, policy))
    with app.state.sessions() as db:
        owner = db.scalar(select(import_service.Admin).where(import_service.Admin.username == "owner"))
        db.expunge(owner)
    batch = app.state.imports.receive_database(owner, "vpnplus_ibsng_src_00000003")["id"]
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    assert plan["accounts"]["with_first_login"] == 1 and plan["accounts"]["with_usage"] == 1 and plan["policy"]["source_disabled_overridden"] == 1       # an empty lock reason is still a lock
    assert http.post(f"/api/imports/{batch}/options", headers=auth, json={"source_timezone": "Asia/Tehran"}).status_code == 200
    assert approve(http, auth, batch).status_code == 200
    with app.state.sessions() as db:
        used = db.scalar(select(Customer).where(Customer.username == "used.one"))
        never = db.scalar(select(Customer).where(Customer.username == "never.logged"))
        assert used.first_login_at.replace(tzinfo=timezone.utc) == datetime(2026, 9, 1, 19, 22, 46, tzinfo=timezone.utc)          # exact: an epoch has no zone
        assert used.bytes_in + used.bytes_out == 998325251075 and used.bytes_in == 0                                              # IBSng's one combined counter
        assert used.created_at.replace(tzinfo=timezone.utc) == datetime(2026, 2, 18, 11, 54, 28, 646429, tzinfo=timezone.utc)      # Tehran 15:24:28 = 11:54:28 UTC
        assert never.first_login_at is None and never.expires_at is None and never.bytes_in + never.bytes_out == 0               # a missing value is not zero
        assert never.source_locked == 1 and never.status == "active"
        assert used.expires_at.replace(tzinfo=timezone.utc) == datetime(2026, 11, 30, 19, 22, 46, tzinfo=timezone.utc)            # first login + 90 days, = nearest_exp_date in Tehran


def test_the_zone_is_measured_from_the_file_itself_and_suggested():
    login = 1_788_000_000
    users = [{"user_id": i, "isp_id": 3, "group_id": 2, "first_login": str(login + i), "nearest_exp_date": datetime.fromtimestamp(login + i + 7776000 + 12600, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
              "credits": "0", "creation_date": "2026-01-01 00:00:00"} for i in range(40)]
    snapshot = {"isp": [{"isp_id": 3, "isp_name": "r1"}], "groups": [{"group_id": 2, "group_name": "g", "isp_id": 3}], "group_attrs": [{"group_id": 2, "attr_name": "rel_exp_date", "attr_value": "7776000"}],
                "users": users, "normal_users": [], "user_attrs": [], "ras": [], "connection_log": [], "admin": [], "admin_perms": [], "audit_kept": [], "voip_users": 0}
    _public, _secrets, policy = build_public(snapshot)
    assert policy["zone_evidence"] == {"samples": 40, "offset_seconds": 12600, "agree": 40, "share": 1.0}
    assert import_service._suggest_zone(policy["zone_evidence"]) == "Asia/Tehran"
    assert import_service._suggest_zone({"samples": 5, "offset_seconds": 12600, "agree": 5, "share": 1.0}) is None            # too little evidence
    assert import_service._suggest_zone({"samples": 40, "offset_seconds": 0, "agree": 40, "share": 1.0}) == "UTC"
    assert import_service._suggest_zone({"samples": 40, "offset_seconds": 12600, "agree": 20, "share": 0.5}) is None          # no agreement


def test_every_real_reseller_is_kept_with_no_customers_and_only_the_technical_system_node_is_hidden():
    http, auth, app = client()
    text = make([isp(0, "Main"), isp(1, "main", 0), isp(3, "busy", 0), isp(20, "idle-leaf", 3), isp(21, "idle-other", 3)], [(1, "g", 3)], [(10, 1, "u.one", "pw-one-1", 3)],
                admins=[{"admin_id": 0, "admin_username": "system", "admin_isp_id": 1, "admin_password": "x"},
                        {"admin_id": 9, "admin_username": "idle-admin", "admin_isp_id": 20, "admin_password": "$1$x$y"}])
    plan = http.get(f"/api/imports/{upload(http, auth, text)}/plan", headers=auth).json()
    states = {r["name"]: (r["state"], r["hidden_reason"]) for r in plan["isps"]}
    assert states == {"Main": ("owner", "owner_root"), "main": ("hidden", "technical_system_isp"), "busy": ("new", None), "idle-leaf": ("new", None), "idle-other": ("new", None)}
    assert plan["logins"]["new"] == 1 and plan["logins"]["not_imported_hidden_isp"] == 1                                     # idle-admin is imported, `system` is not


def test_a_preview_that_was_never_applied_can_be_discarded_and_an_applied_one_cannot():
    http, auth, app = client()
    one = upload(http, auth, shared_group_file())
    assert http.post(f"/api/imports/{one}/discard", headers=auth).json() == {"id": one, "discarded": True}
    assert http.get(f"/api/imports/{one}", headers=auth).status_code == 400
    two = upload(http, auth, shared_group_file())
    assert approve(http, auth, two).status_code == 200
    assert http.post(f"/api/imports/{two}/discard", headers=auth).json()["detail"] == "import_applied_cannot_discard"
    assert http.get("/api/imports", headers=auth).json()["items"][0]["status"] == "applied"
