"""The Owner-authorized IBSng import: the tree as AccountingPlus builds it, enabled-but-not-renewed customers, credentials that cannot be guessed,
the rehearsal / blocker / acknowledgement gate, repeat safety and the isolation of what an ISP administrator can reach.

Synthetic backups only. Nothing here contacts IBSng, and no name in these fixtures is built into the application: the application reads every
name and relationship from the file it is given (only the IBSng root's own name, `Main`, is a rule)."""
import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from ng.imports import service as import_service
from ng.imports.pg_source import build_public
from ng.models import AuditEvent, Customer, Group, GroupAccess, ImportLink, Reseller
from ng.security.mschap import MschapAttempt, nt_response, verify_attempt
from ng.security.passwords import verify_password
from ng.timeutil import aware
from tests.test_ibsng_import import approve, client

AUTH, PEER = bytes(range(16)), bytes(range(16, 32))


def isp(ident, name, parent=None, **extra):
    return {"isp_id": ident, "isp_name": name, "isp_parent_id": parent, "isp_locked": False, "isp_deposit": "0", **extra}


def make(isps, groups, users, admins=(), attrs=(), group_attrs=(), created="2021-03-04 05:06:07"):
    """users: (user_id, group_id, username, password[, owner isp id]) tuples. The owner defaults to the ISP that owns the group, as in a file where each
    ISP uses its own groups; pass the fifth element to put a customer under another ISP (the real shape: groups are shared)."""
    group_isp = {gid: isp_id for gid, _name, isp_id in groups}
    return json.dumps({"format": "ibsng-json", "revision": "150", "tables": {
        "isp": list(isps),
        "groups": [{"group_id": gid, "group_name": name, "isp_id": isp_id, "status": "ACTIVE"} for gid, name, isp_id in groups],
        "group_attrs": list(group_attrs),
        "users": [{"user_id": u[0], "isp_id": u[4] if len(u) > 4 else group_isp.get(u[1]), "group_id": u[1], "credit": "0", "creation_date": created, "status": 0}
                  for u in users],
        "normal_users": [{"user_id": u[0], "normal_username": u[2], "normal_password": u[3]} for u in users if u[2] is not None],
        "user_attrs": list(attrs), "ras": [], "connection_log": [], "user_audit_log": [], "voip_users": [],
        "admin": list(admins), "admin_perms": [],
    }})


def upload(http, auth, text):
    made = http.post("/api/imports", headers=auth, json={"source": text})
    assert made.status_code == 200, made.text
    return made.json()["id"]


def tree_file():
    """Main (the root) > a, empty `main`, b; a > a1 > a11; b > b1, b2. `main` holds nothing. Main itself holds one customer."""
    return make(
        [isp(1, "Main"), isp(2, "a", 1), isp(3, "main", 1), isp(4, "b", 1), isp(5, "a1", 2), isp(6, "a11", 5), isp(7, "b1", 4), isp(8, "b2", 4)],
        [(10, "g-main", 1), (11, "g-a", 2), (12, "g-a11", 6), (13, "g-b1", 7), (14, "g-b2", 8), (15, "g-empty", 3)],
        [(100, 10, "owner.direct", "pw-owner-1"), (101, 11, "a.one", "pw-a-1"), (102, 11, "a.two", "pw-a-2"), (103, 12, "deep.one", "pw-deep-1"),
         (104, 13, "b1.one", "pw-b1-1"), (105, 14, "b2.one", "pw-b2-1")],
        admins=[{"admin_id": 0, "admin_username": "system", "admin_isp_id": 3, "admin_password": "$1$x$y"},
                {"admin_id": 1, "admin_username": "rootadmin", "admin_isp_id": 1, "admin_password": "$1$x$y"},
                {"admin_id": 2, "admin_username": "a-admin", "admin_isp_id": 2, "admin_password": "$1$x$y"},
                {"admin_id": 3, "admin_username": "main-admin", "admin_isp_id": 3, "admin_password": "$1$x$y"},
                {"admin_id": 4, "admin_username": "b-admin", "admin_isp_id": 4, "admin_password": "$1$x$y"}])


def rows_of(app, model):
    with app.state.sessions() as db:
        rows = db.scalars(select(model)).all()
        for row in rows:
            db.expunge(row)
        return rows


def names(app):
    with app.state.sessions() as db:
        rows = db.scalars(select(Reseller)).all()
        by_id = {r.id: r for r in rows}
        return {r.name: (by_id[r.parent_id].name if r.parent_id else None) for r in rows}


# ---- the tree --------------------------------------------------------------------------------------------------------------

def test_the_tree_is_built_from_the_file_main_is_the_owner_and_an_empty_main_is_not_shown():
    http, auth, app = client()
    batch = upload(http, auth, tree_file())
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    by_name = {row["name"]: row for row in plan["isps"]}
    assert by_name["Main"]["state"] == "owner" and by_name["Main"]["owner_root"] is True
    assert by_name["main"]["state"] == "hidden" and by_name["main"]["hidden_reason"] == "technical_system_isp"      # `main` is not `Main`
    assert by_name["a"]["parent_source_id"] is None and by_name["a"]["subtree_customers"] == 3 and by_name["a"]["direct_customers"] == 2
    assert by_name["a11"]["parent_source_id"] == "5" and by_name["b"]["subtree_customers"] == 2
    assert plan["hierarchy"]["owner_root"] == "Main" and plan["hierarchy"]["owner_row_needed"] is True
    assert plan["blockers"] == [] and [item["name"] for item in plan["hierarchy"]["hidden"]] == ["main"]
    assert approve(http, auth, batch).status_code == 200
    tree = names(app)
    assert tree == {"Administrator": None, "a": None, "a1": "a", "a11": "a1", "b": None, "b1": "b", "b2": "b"}            # top-level ISPs sit under the Owner
    assert "Main" not in tree and "main" not in tree
    with app.state.sessions() as db:
        holder = db.scalar(select(Reseller).where(Reseller.owner_root == 1))
        assert holder.name == "Administrator" and holder.parent_id is None and holder.status == "active"
        customers = {c.username: db.get(Reseller, c.reseller_id).name for c in db.scalars(select(Customer)).all()}
        assert customers == {"owner.direct": "Administrator", "a.one": "a", "a.two": "a", "deep.one": "a11", "b1.one": "b1", "b2.one": "b2"}
        groups = {g.name: db.get(Reseller, g.reseller_id).name for g in db.scalars(select(Group)).all()}
        assert set(groups.values()) == {"Administrator"}                                  # every group is ONE catalog definition, homed at the Owner's own row
        usable = {(db.get(Group, a.group_id).name, db.get(Reseller, a.reseller_id).name) for a in db.scalars(select(GroupAccess)).all()}
        assert ("g-a11", "a11") in usable and ("g-main", "Administrator") in usable and "g-empty" in groups              # access follows the ISPs that use a group; an empty node's group is not lost
        for c in db.scalars(select(Customer)).all():
            assert (db.get(Group, c.group_id).name, db.get(Reseller, c.reseller_id).name) in usable
        links = {(link.source_table, link.source_id): link.local_table for link in db.scalars(select(ImportLink)).all()}
        assert links[("isp", "1")] == "owner" and links[("isp", "3")] == "owner" and links[("isp", "2")] == "resellers"   # the hidden source rows stay mapped


def test_there_is_exactly_one_owner_and_no_login_for_the_root_or_a_hidden_node():
    http, auth, app = client()
    batch = upload(http, auth, tree_file())
    assert approve(http, auth, batch).status_code == 200
    logins = {row["name"]: row["login"] for row in http.get("/api/isps", headers=auth).json()["items"]}
    assert set(logins) >= {"a", "b"} and logins["a"]["username"] == "a-admin" and logins["b"]["username"] == "b-admin"
    admins = http.get("/api/admins", headers=auth).json()["items"]
    assert sorted(row["username"] for row in admins) == ["a-admin", "b-admin", "owner"]                   # no `rootadmin`, no `main-admin`, one owner
    assert [row["username"] for row in admins if row.get("owner") or row["role"] == "owner"] == ["owner"]
    for row in admins:
        if row["username"] != "owner":
            assert row["status"] == "disabled" and row["role"] == "reseller_admin" and row.get("operations", []) == []
            assert http.post("/api/login", json={"username": row["username"], "password": "ibsng-reset-required"}).status_code in (400, 401, 403)
    result = http.get(f"/api/imports/{batch}", headers=auth).json()
    kinds = {item["reason"] for item in result["report"].get("unsupported", [])}
    assert {"owner_root_login_not_imported", "hidden_isp_login_not_imported"} <= kinds


def test_a_lowercase_main_is_not_the_owner_and_a_node_with_customers_below_it_is_never_hidden():
    http, auth, app = client()
    text = make([isp(1, "main"), isp(2, "kept-empty-parent", 1), isp(3, "leaf", 2)], [(1, "g", 3)], [(1, 1, "leaf.user", "pw-leaf-1")])
    batch = upload(http, auth, text)
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    states = {row["name"]: row["state"] for row in plan["isps"]}
    assert states == {"main": "new", "kept-empty-parent": "new", "leaf": "new"} and "no_root_named_main" in plan["warnings"]
    assert plan["hierarchy"]["owner_root"] is None and plan["hierarchy"]["owner_row_needed"] is True       # no `Main`, but the catalog group needs a home
    assert approve(http, auth, batch).status_code == 200
    assert names(app) == {"Administrator": None, "main": None, "kept-empty-parent": "main", "leaf": "kept-empty-parent"}
    assert len([r for r in rows_of(app, Reseller) if r.owner_root]) == 1                                  # the Owner's row homes the catalog; the root ISPs are not under it


def test_a_node_hidden_by_rule_can_be_kept_on_purpose_and_a_change_clears_the_rehearsal():
    http, auth, app = client()
    batch = upload(http, auth, tree_file())
    assert http.post(f"/api/imports/{batch}/dry-run", headers=auth, json={}).status_code == 200
    assert http.get(f"/api/imports/{batch}/plan", headers=auth).json()["rehearsal"]["current"] is True
    kept = http.post(f"/api/imports/{batch}/options", headers=auth, json={"keep_isps": ["3", "999"]}).json()
    assert kept["keep_isps"] == ["3"]                                                                       # an unknown id is ignored
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    assert plan["rehearsal"]["current"] is False and {row["name"]: row["state"] for row in plan["isps"]}["main"] == "new"
    refused = http.post(f"/api/imports/{batch}/apply", headers=auth, json={"confirm": True, "approval": "import-customers", "accept_skips": True})
    assert refused.status_code == 400 and refused.json()["detail"] == "import_dry_run_required"
    assert approve(http, auth, batch).status_code == 200
    assert names(app)["main"] is None and "g-empty" in {g.name for g in rows_of(app, Group)}
    assert [c.name for c in rows_of(app, Reseller) if c.name == "Administrator"] == ["Administrator"]


# ---- the gate --------------------------------------------------------------------------------------------------------------

def test_apply_needs_confirmation_a_rehearsal_of_these_options_and_no_blocker():
    http, auth, app = client()
    batch = upload(http, auth, tree_file())
    body = {"confirm": True, "approval": "import-customers"}
    assert http.post(f"/api/imports/{batch}/apply", headers=auth, json={**body, "approval": "yes"}).json()["detail"] == "import_approval"
    assert http.post(f"/api/imports/{batch}/apply", headers=auth, json={"approval": "import-customers"}).json()["detail"] == "import_approval"
    assert http.post(f"/api/imports/{batch}/apply", headers=auth, json=body).json()["detail"] == "import_dry_run_required"
    assert http.get("/api/customers", headers=auth).json()["total"] == 0                                    # nothing was written by any refusal
    rehearsal = http.post(f"/api/imports/{batch}/dry-run", headers=auth, json={}).json()
    assert rehearsal["active_customers_unchanged"] is True and rehearsal["created"]["customers"] == 6
    assert http.get("/api/customers", headers=auth).json()["total"] == 0 and "Administrator" not in names(app)       # the rehearsal used a throw-away database
    assert http.post(f"/api/imports/{batch}/apply", headers=auth, json=body).status_code == 200


def test_a_broken_tree_blocks_the_import_and_nothing_is_guessed():
    http, auth, app = client()
    loop = make([isp(1, "x", 2), isp(2, "y", 1)], [(1, "g", 1)], [(1, 1, "u1", "pw-loop-1")])
    missing = make([isp(1, "x", 99)], [(1, "g", 1)], [(1, 1, "u1", "pw-miss-1")])
    for text, code in ((loop, "isp_cycle"), (missing, "isp_parent_missing")):
        batch = upload(http, auth, text)
        plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
        assert code in plan["blockers"]
        assert http.post(f"/api/imports/{batch}/dry-run", headers=auth, json={}).status_code == 200      # a rehearsal is allowed; it is the apply that is blocked
        blocked = http.post(f"/api/imports/{batch}/apply", headers=auth, json={"confirm": True, "approval": "import-customers", "accept_skips": True})
        assert blocked.status_code == 400 and blocked.json()["detail"] == "import_blocked"
    assert http.get("/api/customers", headers=auth).json()["total"] == 0
    empty = upload(http, auth, make([], [], [(1, 1, "u", "pw-empty-1")]))
    assert "empty_file" in http.get(f"/api/imports/{empty}/plan", headers=auth).json()["blockers"]
    nothing = upload(http, auth, make([isp(1, "Main")], [], []))
    assert "no_customers" in http.get(f"/api/imports/{nothing}/plan", headers=auth).json()["blockers"]


def test_records_that_cannot_be_imported_are_listed_and_need_an_explicit_acknowledgement():
    http, auth, app = client()
    http.post("/api/resellers", headers=auth, json={"name": "mine", "allowed_protocols": ["sstp"], "max_session_cap": 2})
    text = make([isp(1, "Main"), isp(2, "a", 1)], [(1, "g", 2)],
                [(1, 1, "good.user", "pw-good-1"), (2, 1, "has space", "pw-bad-1"), (4, 1, "good.user", "pw-dup-1"), (5, 1, None, None)])
    # an unusable username, a repeated username, and an account with no username row at all (excluded, never invented)
    batch = upload(http, auth, text)
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    assert plan["customers"]["new"] == 1 and plan["customers"]["invalid_username"] == 1 and plan["customers"]["duplicate_in_file"] == 1
    assert plan["skips"]["count"] == 3 and plan["skips"]["by_reason"]["excluded_no_username"] == 1 and plan["blockers"] == []
    assert {i["kind"] for i in plan["owner_intervention"]} >= {"invalid_username", "duplicate_in_file", "excluded_no_username"}
    assert plan["updates"]["count"] == 0
    http.post(f"/api/imports/{batch}/dry-run", headers=auth, json={})
    refused = http.post(f"/api/imports/{batch}/apply", headers=auth, json={"confirm": True, "approval": "import-customers"})
    assert refused.json()["detail"] == "import_skips_unacknowledged"
    done = http.post(f"/api/imports/{batch}/apply", headers=auth, json={"confirm": True, "approval": "import-customers", "accept_skips": True})
    assert done.status_code == 200 and done.json()["created"]["customers"] == 1


def test_an_existing_account_with_the_same_name_is_never_overwritten_or_merged():
    http, auth, app = client()
    r = http.post("/api/resellers", headers=auth, json={"name": "local", "allowed_protocols": ["sstp"], "max_session_cap": 2}).json()["id"]
    g = http.post("/api/groups", headers=auth, json={"name": "local-g", "reseller_id": r, "protocols": ["sstp"], "session_cap": 1}).json()["id"]
    assert http.post("/api/customers", headers=auth, json={"username": "test", "password": "test", "reseller_id": r, "group_id": g}).status_code == 200
    with app.state.sessions() as db:
        before = db.scalar(select(Customer).where(Customer.username == "test"))
        snapshot = (before.id, before.password_hash, before.reseller_id, before.group_id, before.status, before.expires_at)
    batch = upload(http, auth, make([isp(1, "Main"), isp(2, "a", 1)], [(1, "g", 2)], [(1, 1, "test", "pw-source-1"), (2, 1, "other", "pw-other-1")]))
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    assert plan["customers"]["username_exists"] == 1 and plan["samples"]["username_exists"] == ["test"]
    assert approve(http, auth, batch).status_code == 200
    with app.state.sessions() as db:
        after = db.scalar(select(Customer).where(Customer.username == "test"))
        assert (after.id, after.password_hash, after.reseller_id, after.group_id, after.status, after.expires_at) == snapshot
        assert db.scalar(select(ImportLink).where(ImportLink.source_table == "users", ImportLink.source_id == "1")) is None
        assert db.scalar(select(Customer).where(Customer.username == "other")) is not None


# ---- what is preserved, and what "enabled" does not do ---------------------------------------------------------------------

def aged_file():
    past, future = int(datetime(2022, 5, 1, tzinfo=timezone.utc).timestamp()), int(datetime(2099, 1, 1, tzinfo=timezone.utc).timestamp())
    attrs = [
        {"user_id": 1, "attr_name": "abs_exp_date", "attr_value": str(past)},
        {"user_id": 1, "attr_name": "first_login", "attr_value": "1600000000"},
        {"user_id": 2, "attr_name": "abs_exp_date", "attr_value": str(future)},
        {"user_id": 2, "attr_name": "traffic_periodic_accounting_monthly_limit", "attr_value": "1000"},
        {"user_id": 2, "attr_name": "traffic_periodic_accounting_monthly_usage", "attr_value": "900,300"},
        {"user_id": 2, "attr_name": "multi_login", "attr_value": "3"},
        {"user_id": 3, "attr_name": "lock", "attr_value": "abuse"},
        {"user_id": 3, "attr_name": "abs_exp_date", "attr_value": str(future)},
        {"user_id": 3, "attr_name": "traffic_periodic_accounting_monthly_usage", "attr_value": "5000,5000"},
    ]
    return make([isp(1, "Main"), isp(2, "a", 1)], [(1, "g", 2)],
                [(1, 1, "expired.user", "pw-exp-1"), (2, 1, "exhausted.user", "pw-exh-1"), (3, 1, "locked.user", "pw-lock-1"), (4, 1, "plain.user", "pw-pl-1")],
                attrs=attrs, created="2019-02-03 04:05:06")


def test_every_imported_customer_is_enabled_but_expiry_usage_and_limits_are_the_files():
    http, auth, app = client()
    batch = upload(http, auth, aged_file())
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    assert plan["policy"]["enable_imported_customers"] is True and plan["policy"]["source_disabled_overridden"] == 1
    assert plan["accounts"]["enabled"] == 4 and plan["accounts"]["expired"] == 1 and plan["accounts"]["no_expiry"] == 1
    assert plan["accounts"]["exhausted"] == 1 and plan["accounts"]["unlimited_traffic"] == 3 and plan["accounts"]["with_first_login"] == 1
    done = approve(http, auth, batch)
    assert done.status_code == 200 and done.json()["customers_enabled"] is True
    rows = {r["username"]: r for r in http.get("/api/customers", headers=auth, params={"page_size": 100}).json()["items"]}
    assert {r["status"] for r in rows.values()} == {"active"}
    assert rows["expired.user"]["admission"]["deny_reason"] == "expired"                                    # enabled is not renewed
    assert rows["expired.user"]["expires_at"].startswith("2022-05-01") and rows["expired.user"]["first_login_at"].startswith("2020-09-13")
    assert rows["exhausted.user"]["admission"]["deny_reason"] == "quota_exhausted" and rows["exhausted.user"]["bytes_in"] == 900
    assert rows["exhausted.user"]["session_cap_override"] == 3
    assert rows["locked.user"]["admission"]["deny_reason"] is None and rows["locked.user"]["bytes_in"] == 5000      # heavy use but no cap in the file: unlimited stays unlimited
    assert rows["plain.user"]["admission"]["deny_reason"] is None and rows["plain.user"]["effective_quota_bytes"] is None     # unlimited stays unlimited
    assert rows["plain.user"]["created_at"].startswith("2019-02-03T04:05:06")                                # the file's creation date, not today
    with app.state.sessions() as db:
        locked = db.scalar(select(Customer).where(Customer.username == "locked.user"))
        assert locked.status == "active" and locked.source_locked == 1 and locked.source_status == "package"      # the source state is kept as metadata
        assert db.scalar(select(Customer).where(Customer.username == "plain.user")).source_locked == 0
        event = db.scalar(select(AuditEvent).where(AuditEvent.action == "import.enable_override"))
        assert json.loads(event.detail)["customers_enabled"] == 4 and json.loads(event.detail)["source_locked_overridden"] == 1


def test_a_naive_source_timestamp_is_read_in_the_zone_the_owner_confirmed_and_an_aware_one_is_exact(monkeypatch):
    snapshot = {
        "isp": [{"isp_id": 1, "isp_name": "a"}], "groups": [{"group_id": 1, "group_name": "g", "isp_id": 1}], "group_attrs": [],
        "users": [{"user_id": 1, "isp_id": 1, "group_id": 1, "credits": "0", "creation_date": "2020-01-01 00:00:00", "nearest_exp_date": "2030-01-01 00:00:00", "first_login": None},
                  {"user_id": 2, "isp_id": 1, "group_id": 1, "credits": "0", "creation_date": "2020-01-01 00:00:00+00:00", "nearest_exp_date": "2030-01-01 00:00:00+03:30", "first_login": None}],
        "normal_users": [{"user_id": 1, "normal_username": "naive", "password_class": "plaintext", "normal_password": "pw-naive-1"},
                         {"user_id": 2, "normal_username": "aware", "password_class": "plaintext", "normal_password": "pw-aware-1"}],
        "user_attrs": [], "ras": [], "connection_log": [], "admin": [], "admin_perms": [], "audit_kept": [], "voip_users": 0,
        "column_types": {"nearest_exp_date": "timestamp without time zone"},
    }
    http, auth, app = client()
    public, secrets, policy = build_public(snapshot)
    real_engine = import_service.make_engine
    monkeypatch.setattr(import_service, "read_database", lambda engine: (public, secrets, policy))
    monkeypatch.setattr(import_service, "make_engine", lambda url: real_engine("sqlite://") if "vpnplus_ibsng_src" in url else real_engine(url))
    with app.state.sessions() as db:
        owner = db.scalar(select(import_service.Admin).where(import_service.Admin.username == "owner"))
        db.expunge(owner)
    batch = app.state.imports.receive_database(owner, "vpnplus_ibsng_src_00000001")["id"]
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    assert plan["time"]["zone"] == "UTC" and plan["time"]["columns"] == {"nearest_exp_date": "timestamp without time zone"}
    assert http.post(f"/api/imports/{batch}/options", headers=auth, json={"source_timezone": "Not/AZone"}).json()["detail"] == "timezone_invalid"
    assert http.post(f"/api/imports/{batch}/options", headers=auth, json={"source_timezone": "Asia/Tehran"}).status_code == 200
    assert approve(http, auth, batch).status_code == 200
    with app.state.sessions() as db:
        naive = db.scalar(select(Customer).where(Customer.username == "naive"))
        aware_row = db.scalar(select(Customer).where(Customer.username == "aware"))
        tehran = datetime(2030, 1, 1, tzinfo=timezone(timedelta(hours=3, minutes=30)))
        assert aware(naive.expires_at) == tehran.astimezone(timezone.utc)               # the confirmed zone, DST-free in 2030 for Tehran
        assert aware(aware_row.expires_at) == tehran.astimezone(timezone.utc)               # its own offset, whatever zone was chosen
        assert aware(naive.created_at) == datetime(2019, 12, 31, 20, 30, tzinfo=timezone.utc)


# ---- credentials -----------------------------------------------------------------------------------------------------------

def test_credentials_are_counted_and_an_enabled_account_without_one_cannot_authenticate():
    http, auth, app = client()
    text = make([isp(1, "Main"), isp(2, "a", 1)], [(1, "g", 2)],
                [(1, 1, "usable", "correct-horse"), (2, 1, "hashed", "$1$abc$def"), (3, 1, "ntlm", "0123456789abcdef0123456789abcdef"),
                 (4, 1, "nothing", ""), (5, 1, "other-hash", "$$$sha512-looking"), (6, 1, "second.hashed", "1$1bcrypt-looking")])
    batch = upload(http, auth, text)
    credentials = http.get(f"/api/imports/{batch}/plan", headers=auth).json()["credentials"]
    assert (credentials["migrated"], credentials["migrated_mschap_only"], credentials["requiring_reset"], credentials["unavailable_or_incompatible"]) == (1, 1, 3, 1)
    assert credentials["by_class"]["plaintext"] == 1 and credentials["by_class"]["ntlm"] == 1
    assert "correct-horse" not in json.dumps(credentials)
    assert approve(http, auth, batch).status_code == 200
    with app.state.sessions() as db:
        rows = {c.username: c for c in db.scalars(select(Customer)).all()}
    assert verify_password(rows["usable"].password_hash, "correct-horse")
    hashes = []
    for name in ("hashed", "nothing", "other-hash", "second.hashed"):
        row = rows[name]
        assert row.status == "active" and row.password_hash == "ibsng-reset-required"
        assert not verify_password(row.password_hash, "ibsng-reset-required") and not verify_password(row.password_hash, "")
        stored = app.state.imports.secrets.get(row.nt_hash_ref)
        hashes.append(stored)
        assert len(stored) == 16 and stored != bytes(16)
        forged = MschapAttempt(AUTH, PEER, nt_response(AUTH, PEER, name, bytes(16)), name)               # the all-zero hash an attacker would try
        assert verify_attempt(forged, stored) is False
    assert len(set(hashes)) == 4                                                                           # unrelated random values, not one shared constant
    assert app.state.imports.secrets.get(rows["ntlm"].nt_hash_ref) == bytes.fromhex("0123456789abcdef0123456789abcdef")


# ---- repeat safety ---------------------------------------------------------------------------------------------------------

def test_the_same_backup_twice_and_a_corrected_backup_create_nothing_twice():
    http, auth, app = client()
    first = upload(http, auth, tree_file())
    assert upload(http, auth, tree_file()) == first                                                         # identical bytes: the same batch
    assert approve(http, auth, first).status_code == 200
    assert http.post(f"/api/imports/{first}/apply", headers=auth, json={"confirm": True, "approval": "import-customers", "accept_skips": True}).json()["detail"] == "import_duplicate"
    before = (len(names(app)), http.get("/api/customers", headers=auth).json()["total"])
    corrected = json.loads(tree_file())
    corrected["tables"]["user_attrs"] = [{"user_id": 101, "attr_name": "abs_exp_date", "attr_value": "4102444800"}]       # one value differs
    second = upload(http, auth, json.dumps(corrected))
    assert second != first                                                                                  # a corrected file is not mistaken for the old one
    plan = http.get(f"/api/imports/{second}/plan", headers=auth).json()
    assert plan["customers"]["new"] == 0 and plan["customers"]["already_imported"] == 6 and plan["updates"]["count"] == 0
    assert all(row["state"] in {"already_imported", "owner", "hidden"} for row in plan["isps"])
    assert approve(http, auth, second).status_code == 200
    assert (len(names(app)), http.get("/api/customers", headers=auth).json()["total"]) == before
    with app.state.sessions() as db:
        assert db.scalar(select(Customer).where(Customer.username == "a.one")).expires_at is None            # an import never rewrites what is already there
        assert len(db.scalars(select(Reseller).where(Reseller.owner_root == 1)).all()) == 1


def test_an_empty_database_previews_and_imports_without_prior_data():
    http, auth, app = client()
    assert http.get("/api/business/tree", headers=auth).json() == {"items": [], "root": {"name": "Administrator", "holder_id": None, "customers": 0, "subtree_customers": 0, "child_ids": []},
                                                                   "matches": {"customers": [], "truncated": False}}
    assert http.get("/api/imports", headers=auth).json() == {"items": []}
    batch = upload(http, auth, tree_file())
    assert http.get(f"/api/imports/{batch}/plan", headers=auth).json()["customers"]["new"] == 6


# ---- who can see what, and search ------------------------------------------------------------------------------------------

def imported(http, auth):
    batch = upload(http, auth, tree_file())
    assert approve(http, auth, batch).status_code == 200
    return {row["name"]: row for row in http.get("/api/isps", headers=auth).json()["items"]}


def sign_in(http, auth, isp_row, name, password="chosen-pass-1", grants=("customers.read", "groups.read", "resellers.read")):
    opened = http.post(f"/api/isps/{isp_row['id']}/login", headers=auth, json={"password": password, "status": "active", "grants": [{"name": g} for g in grants]})
    assert opened.status_code == 200, opened.text
    token = http.post("/api/login", json={"username": name, "password": password}).json()["token"]
    return {"Authorization": "Bearer " + token}


def test_an_isp_administrator_reaches_only_its_own_subtree_whatever_the_request_says():
    http, auth, app = client()
    isps = imported(http, auth)
    a = sign_in(http, auth, isps["a"], "a-admin")
    own = http.get("/api/customers", headers=a, params={"page_size": 100}).json()
    assert {r["username"] for r in own["items"]} == {"a.one", "a.two", "deep.one"}                         # its own ISP and the ISPs below it
    direct = http.get("/api/customers", headers=a, params={"reseller_id": isps["a"]["id"], "page_size": 100}).json()
    assert {r["username"] for r in direct["items"]} == {"a.one", "a.two"}                                  # this ISP alone
    deep = http.get("/api/customers", headers=a, params={"include_children": True, "reseller_id": isps["a"]["id"], "page_size": 100}).json()
    assert {r["username"] for r in deep["items"]} == {"a.one", "a.two", "deep.one"}                        # and its whole branch, on request
    for tampered in ({"reseller_id": isps["b"]["id"]}, {"reseller_id": isps["b"]["id"], "include_children": True}, {"q": "b1.one", "match": "exact"},
                     {"group_id": http.get("/api/groups", headers=auth).json()["items"][0]["id"], "reseller_id": isps["b1"]["id"]}):
        got = http.get("/api/customers", headers=a, params={**tampered, "page_size": 100}).json()
        assert not {r["username"] for r in got["items"]} & {"b1.one", "b2.one", "owner.direct"}
    assert http.get("/api/customers", headers=a, params={"q": "owner.direct", "match": "exact"}).json()["total"] == 0
    seen = http.get("/api/business/tree", headers=a).json()
    assert seen["root"] is None and {n["name"] for n in seen["items"]} == {"a", "a1", "a11"}                # no Owner, no sibling, no parent
    assert next(n for n in seen["items"] if n["name"] == "a")["subtree_customers"] == 3
    assert next(n for n in seen["items"] if n["name"] == "a")["parent_id"] is None
    lookup = http.get("/api/business/tree", headers=a, params={"q": "one"}).json()["matches"]
    assert {c["username"] for c in lookup["customers"]} == {"a.one", "deep.one"}                           # `b1.one` and `b2.one` exist but are not shown


def test_the_owner_tree_has_the_root_counts_and_finds_a_customer_by_username():
    http, auth, app = client()
    isps = imported(http, auth)
    body = http.get("/api/business/tree", headers=auth).json()
    assert body["root"]["name"] == "Administrator" and body["root"]["customers"] == 1 and body["root"]["subtree_customers"] == 6
    assert body["root"]["holder_id"] and {n["name"] for n in body["items"]} == {"a", "a1", "a11", "b", "b1", "b2"}      # the Owner row is the root, not a node
    top = {n["name"] for n in body["items"] if n["parent_id"] is None}
    assert top == {"a", "b"} and set(body["root"]["child_ids"]) == {isps["a"]["id"], isps["b"]["id"]}
    nodes = {n["name"]: n for n in body["items"]}
    assert nodes["a"]["customers"] == 2 and nodes["a"]["subtree_customers"] == 3 and nodes["b"]["subtree_customers"] == 2 and nodes["a11"]["subtree_customers"] == 1
    hit = http.get("/api/business/tree", headers=auth, params={"q": "deep"}).json()["matches"]
    assert hit["customers"][0]["username"] == "deep.one" and hit["customers"][0]["reseller_name"] == "a11"
    holder = body["root"]["holder_id"]
    assert http.post(f"/api/resellers/{holder}", headers=auth, json={"name": "Renamed"}).status_code == 400            # the Owner node keeps its place and name
    assert http.post(f"/api/resellers/{holder}", headers=auth, json={"parent_id": isps["a"]["id"]}).status_code == 400
    assert http.post(f"/api/isps/{holder}/delete", headers=auth, json={}).json()["detail"] == "owner_row_fixed"


def test_customer_search_filters_sorts_and_pages_over_the_imported_set():
    http, auth, app = client()
    isps = imported(http, auth)
    get = lambda **params: http.get("/api/customers", headers=auth, params=params).json()
    assert get(q="a.one", match="exact")["total"] == 1 and get(q="one", match="partial")["total"] == 4
    assert {r["username"] for r in get(reseller_id=isps["a"]["id"])["items"]} == {"a.one", "a.two"}
    assert get(reseller_id=isps["a"]["id"], include_children=True)["total"] == 3
    assert get(status="active")["total"] == 6 and get(status="disabled")["total"] == 0
    group = next(g for g in http.get("/api/groups", headers=auth).json()["items"] if g["name"] == "g-a")
    assert {r["username"] for r in get(group_id=group["id"])["items"]} == {"a.one", "a.two"}
    first = get(page=1, page_size=4, order="username")
    second = get(page=2, page_size=4, order="username")
    assert first["total"] == 6 and [r["username"] for r in first["items"]] + [r["username"] for r in second["items"]] == sorted(
        ["a.one", "a.two", "b1.one", "b2.one", "deep.one", "owner.direct"])
    assert [r["username"] for r in get(order="-username")["items"]][0] == "owner.direct"
    assert [r["reseller_name"] for r in get(order="isp")["items"]][0] == "Administrator"
    assert len({r["id"] for r in first["items"]} | {r["id"] for r in second["items"]}) == 6                # no duplicates across pages
    assert get(order="drop table customers; --")["total"] == 6                                              # an unknown order is ignored, never executed


def test_search_by_expiry_and_sort_by_expiry_and_creation():
    http, auth, app = client()
    batch = upload(http, auth, aged_file())
    assert approve(http, auth, batch).status_code == 200
    get = lambda **params: {r["username"] for r in http.get("/api/customers", headers=auth, params=params).json()["items"]}
    assert get(expiry="expired") == {"expired.user"} and get(expiry="never") == {"plain.user"}
    assert get(expiry="dated") == {"expired.user", "exhausted.user", "locked.user"} and get(expiry="soon30") == set()
    ordered = [r["username"] for r in http.get("/api/customers", headers=auth, params={"order": "expires"}).json()["items"]]
    assert ordered[0] == "expired.user" and ordered[-1] == "plain.user"                                    # no expiry sorts last


def test_a_rehearsal_and_an_apply_can_run_as_background_jobs_with_the_same_gates():
    http, auth, app = client()
    app.state.import_jobs.run_inline = True
    batch = upload(http, auth, tree_file())
    body = {"confirm": True, "approval": "import-customers", "accept_skips": True}
    early = http.post(f"/api/imports/{batch}/apply", headers=auth, params={"background": "true"}, json=body)
    assert early.status_code == 400 and early.json()["detail"] == "import_dry_run_required"                # refused at once, no job was started
    assert http.get("/api/imports/uploads", headers=auth).json()["items"] == []
    started = http.post(f"/api/imports/{batch}/dry-run", headers=auth, params={"background": "true"}, json={})
    assert started.status_code == 202 and started.json()["job"]["kind"] == "dry_run"
    job = http.get("/api/imports/uploads/" + started.json()["job"]["id"], headers=auth).json()
    assert job["stage"] == "done" and job["result"]["active_customers_unchanged"] is True and job["result"]["created"]["customers"] == 6
    assert http.get(f"/api/imports/{batch}/plan", headers=auth).json()["rehearsal"]["current"] is True
    jobs = app.state.import_jobs
    from test_import_jobs_workers import hold_lock
    other = hold_lock(jobs.directory, "c" * 32)                                                           # another job is running, in another API worker
    busy = http.post(f"/api/imports/{batch}/apply", headers=auth, params={"background": "true"}, json=body)
    assert busy.status_code == 409 or busy.status_code == 400 and busy.json()["detail"] == "import_busy"
    os.close(other)
    applied = http.post(f"/api/imports/{batch}/apply", headers=auth, params={"background": "true"}, json=body)
    assert applied.status_code == 202
    done = http.get("/api/imports/uploads/" + applied.json()["job"]["id"], headers=auth).json()
    assert done["stage"] == "done" and done["result"]["created"]["customers"] == 6 and done["result"]["customers_enabled"] is True
    assert http.get("/api/customers", headers=auth).json()["total"] == 6
    again = http.post(f"/api/imports/{batch}/apply", headers=auth, params={"background": "true"}, json=body)
    assert again.status_code == 400 and again.json()["detail"] == "import_duplicate"
    broken = jobs._write({"id": "d" * 32, "kind": "apply", "filename": "import", "size_bytes": 0, "stage": "running", "batch_id": batch, "error": None,
                          "started_at": "2026-11-06T00:00:00+00:00", "finished_at": None, "path": None, "staging": None, "result": None})
    assert http.get("/api/imports/uploads/" + "d" * 32, headers=auth).json()["error"] == "import_interrupted"


def test_a_failing_job_reports_a_code_and_leaves_the_batch_unapplied(monkeypatch):
    http, auth, app = client()
    app.state.import_jobs.run_inline = True
    batch = upload(http, auth, tree_file())
    assert http.post(f"/api/imports/{batch}/dry-run", headers=auth, json={}).status_code == 200
    def explode(*args, **kwargs):
        raise RuntimeError("database went away")
    monkeypatch.setattr(app.state.imports, "_apply", explode)
    job = http.post(f"/api/imports/{batch}/apply", headers=auth, params={"background": "true"}, json={"confirm": True, "approval": "import-customers", "accept_skips": True}).json()["job"]
    state = http.get("/api/imports/uploads/" + job["id"], headers=auth).json()
    assert state["stage"] == "failed" and state["error"] == "import_failed" and state["error_type"] == "RuntimeError"
    assert "database went away" not in json.dumps(state)                                                   # the page gets a code, the log gets the traceback
    assert http.get(f"/api/imports/{batch}", headers=auth).json()["status"] != "applied"
    assert http.get("/api/customers", headers=auth).json()["total"] == 0
