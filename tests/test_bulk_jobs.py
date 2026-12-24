"""Advanced Search selections and bulk jobs: preview, confirmation, per-customer results, ISP transfer rules, deletion safeguards, idempotency, resume (Owner directive 2026-11-19)."""
import json

import pytest
from sqlalchemy import func, select

from ng.domain import bulk_jobs
from ng.models import AuditEvent, Customer, CustomerBulkItem, CustomerBulkJob, CustomerSelection, RadiusSession, WalletLedger
from test_advanced_search import GB, Shop, cond


@pytest.fixture()
def shop(tmp_path):
    return Shop(tmp_path)


def selection(shop, headers=None, conditions=None, ids=None):
    body = {"conditions": conditions} if ids is None else {"ids": ids}
    return shop.http.post("/api/customers/advanced/selection", headers=headers or shop.owner, json=body)


def preview(shop, sel, action, headers=None, **params):
    return shop.http.post("/api/customers/advanced/bulk/preview", headers=headers or shop.owner, json={"selection_id": sel, "action": action, "params": params})


def job(shop, sel, action, headers=None, key=None, confirm=True, phrase=None, **params):
    extra = {"Idempotency-Key": key} if key else {}
    return shop.http.post("/api/customers/advanced/bulk/jobs", headers={**(headers or shop.owner), **extra},
                          json={"selection_id": sel, "action": action, "params": params, "confirm": confirm, "phrase": phrase})


def row(shop, name):
    return shop.db(lambda db: _detach(db, db.scalar(select(Customer).where(Customer.username == name))))


def _detach(db, obj):
    db.expunge(obj)
    return obj


def audit(shop, action):
    return shop.db(lambda db: db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.action == action)))


def confirm_password(shop):
    assert shop.http.post("/api/me/confirm-password", headers=shop.owner, json={"password": "owner-password"}).status_code == 200


def boss(shop, grants=("customers.read", "customers.group", "customers.status", "customers.transfer", "groups.read", "resellers.read"), isp=None, name="boss"):
    return shop.admin(name, isp or shop.hossein, list(grants))


# ---------------------------------------------------------------------------------------------------------------- selections

def test_a_selection_is_a_snapshot_inside_the_scope(shop):
    shop.many("ram", 1, 6)
    shop.many("alien", 1, 2, isp=shop.alien)
    made = selection(shop, conditions=[cond("username", "begins", "ram")]).json()
    assert made["total"] == 6 and made["kind"] == "filter"
    shop.customer("ram007")                                                                      # matches the filter, but only LATER
    plan = preview(shop, made["id"], "disable").json()
    assert plan["selected"] == 6 and plan["will_change"] == 6 and plan["phrase"] is None
    done = job(shop, made["id"], "disable").json()
    assert done["status"] == "completed" and done["succeeded"] == 6
    assert row(shop, "ram007").status == "active" and row(shop, "ram001").status == "disabled"
    # an id the administrator cannot see refuses the whole selection; it is never dropped quietly
    ids = shop.db(lambda db: list(db.scalars(select(Customer.id).where(Customer.username.in_(["ram001", "alien001"])))))
    b = boss(shop)
    refused = selection(shop, headers=b, ids=ids)
    assert refused.status_code == 403 and refused.json()["detail"] == "selection_out_of_scope"
    assert selection(shop, conditions=[cond("username", "eq", "nobody")]).json()["detail"] == "nothing_selected"
    assert selection(shop, ids=[]).json()["detail"] == "nothing_selected"
    # another administrator cannot use it
    own = selection(shop, headers=b, conditions=[cond("username", "begins", "ram")]).json()
    assert shop.http.post("/api/customers/advanced/bulk/preview", headers=shop.owner, json={"selection_id": own["id"], "action": "enable", "params": {}}).json()["detail"] == "selection_missing"
    assert preview(shop, "nope", "enable").json()["detail"] == "selection_missing"


def test_a_selection_expires_and_cannot_exceed_its_cap(shop, monkeypatch):
    shop.many("e", 1, 3)
    made = selection(shop, conditions=[cond("username", "begins", "e")]).json()
    from datetime import timedelta
    shop.db(lambda db: db.get(CustomerSelection, made["id"]).__setattr__("expires_at", db.get(CustomerSelection, made["id"]).created_at - timedelta(minutes=1)))
    assert preview(shop, made["id"], "enable").json()["detail"] == "selection_expired"
    monkeypatch.setattr("ng.domain.advanced_search.SELECTION_MAX", 2)
    big = selection(shop, conditions=[cond("username", "begins", "e")])
    assert big.status_code == 400 and big.json()["detail"] == "selection_too_large"


# ---------------------------------------------------------------------------------------------------------------- change group

def test_change_group_previews_effects_and_keeps_credentials_usage_and_overrides(shop):
    shop.many("g", 1, 5, group=shop.vip)
    shop.set("g001", bytes_in=1 * GB, bytes_out=2 * GB)
    shop.http.post(f"/api/customers/{row(shop, 'g002').id}", headers=shop.owner, json={"session_cap_override": 3, "quota_mode": "limited", "traffic_quota_bytes": 5 * GB})
    before = {n: row(shop, n) for n in ("g001", "g002")}
    sel = selection(shop, conditions=[cond("username", "begins", "g")]).json()["id"]
    plan = preview(shop, sel, "change_group", group_id=shop.basic).json()
    assert plan["selected"] == 5 and plan["will_change"] == 5 and plan["already"] == 0
    assert plan["distribution"]["group"] == {"VIP": 5} and plan["distribution"]["isp"] == {"Hossein": 5}
    assert plan["destination"]["name"] == "Basic" and plan["destination"]["multi_login"] == 1
    assert plan["overrides"] == {"multi_login": 1, "quota": 1, "services": 0}
    assert "password" in plan["preserved"] and "wallet_and_ledger" in plan["preserved"]
    done = job(shop, sel, "change_group", group_id=shop.basic).json()
    assert done["status"] == "completed" and done["succeeded"] == 5
    after = {n: row(shop, n) for n in ("g001", "g002")}
    for name in before:
        assert after[name].group_id == shop.basic and after[name].password_hash == before[name].password_hash
        assert (after[name].bytes_in, after[name].bytes_out) == (before[name].bytes_in, before[name].bytes_out)
        assert after[name].expires_at == before[name].expires_at and after[name].reseller_id == before[name].reseller_id
    assert after["g002"].session_cap_override == 3 and after["g002"].quota_mode == "limited" and after["g002"].traffic_quota_bytes == 5 * GB      # individual overrides stay
    again = preview(shop, sel, "change_group", group_id=shop.basic).json()
    assert again["already"] == 5 and again["will_change"] == 0 and again["confirmable"] is False
    assert job(shop, sel, "change_group", group_id=shop.basic).json()["detail"] == "nothing_to_do"


def test_change_group_names_the_customers_whose_isp_may_not_use_the_group(shop):
    shop.many("h", 1, 2, isp=shop.hossein, group=shop.vip)
    shop.many("s", 1, 3, isp=shop.sina, group=shop.vip)
    sel = selection(shop, conditions=[cond("username", "in", ["h001", "h002", "s001", "s002", "s003"])]).json()["id"]
    plan = preview(shop, sel, "change_group", group_id=shop.private).json()                    # Private is usable by Hossein only
    # BUG-009 (Owner, 2026-12-13): the Administrator (and GOD) changes the group even where the customer's ISP may not use it; an ISP administrator still may not
    assert plan["will_change"] == 5 and plan["blocked"] == {}
    done = job(shop, sel, "change_group", group_id=shop.private).json()
    assert done["status"] == "completed" and done["succeeded"] == 5
    assert row(shop, "h001").group_id == shop.private and row(shop, "s001").group_id == shop.private
    assert preview(shop, sel, "change_group", group_id="missing").status_code == 403


def test_a_group_the_administrator_cannot_see_is_refused(shop):
    shop.customer("x1", isp=shop.hossein, group=shop.vip)
    b = boss(shop)
    other = shop.group("Hidden", cap=1, quota=None, shared=[shop.sina])
    sel = selection(shop, headers=b, conditions=[cond("username", "eq", "x1")]).json()["id"]
    assert preview(shop, sel, "change_group", headers=b, group_id=other).status_code == 403
    nobody = boss(shop, grants=("customers.read", "groups.read"), name="plain")
    plain_sel = selection(shop, headers=nobody, conditions=[cond("username", "eq", "x1")]).json()["id"]
    assert preview(shop, plain_sel, "change_group", headers=nobody, group_id=shop.basic).status_code == 403


# ---------------------------------------------------------------------------------------------------------------- transfer between ISPs

def test_transfer_moves_customers_between_isps_and_preserves_everything_else(shop):
    shop.many("t", 1, 5, isp=shop.hossein, group=shop.vip)
    shop.set("t001", bytes_in=3 * GB, bytes_out=4 * GB)
    shop.session("t001")
    old = row(shop, "t001")
    ledger_before = shop.db(lambda db: db.scalar(select(func.count()).select_from(WalletLedger)))
    sel = selection(shop, conditions=[cond("isp", "in", [shop.hossein])]).json()["id"]
    plan = preview(shop, sel, "transfer_isp", reseller_id=shop.sina).json()
    assert plan["selected"] == 5 and plan["will_change"] == 5 and plan["blocked"] == {} and plan["transfer"]["to"] == "Sina" and plan["transfer"]["incoming"] == 5
    assert plan["distribution"]["isp"] == {"Hossein": 5} and "ledger_attribution" in plan["preserved"] and "password" in plan["preserved"]
    assert plan["online"] == 1                                                                   # the open session is reported, and is not touched
    done = job(shop, sel, "transfer_isp", reseller_id=shop.sina).json()
    assert done["status"] == "completed" and done["succeeded"] == 5
    new = row(shop, "t001")
    assert new.id == old.id and new.reseller_id == shop.sina and new.group_id == shop.vip                # the same canonical customer, in the new ISP
    assert (new.username, new.password_hash, new.nt_hash_ref) == (old.username, old.password_hash, old.nt_hash_ref)
    assert (new.bytes_in, new.bytes_out, new.expires_at, new.created_at, new.owner_admin_id) == (old.bytes_in, old.bytes_out, old.expires_at, old.created_at, old.owner_admin_id)
    assert all(row(shop, f"t00{i}").reseller_id == shop.sina for i in range(1, 6))
    assert shop.db(lambda db: db.scalar(select(func.count()).select_from(RadiusSession).where(RadiusSession.state == "open"))) == 1       # nobody was disconnected
    assert shop.db(lambda db: db.scalar(select(func.count()).select_from(WalletLedger))) == ledger_before
    assert audit(shop, "customer.transfer") == 5 and audit(shop, "customer.bulk_job") == 1 and audit(shop, "customer.bulk_job_finished") == 1
    event = shop.db(lambda db: json.loads(db.scalar(select(AuditEvent.detail).where(AuditEvent.action == "customer.transfer").limit(1))))
    assert event["from_isp"] == shop.hossein and event["to_isp"] == shop.sina and event["job"] == done["id"]
    assert preview(shop, sel, "transfer_isp", reseller_id=shop.sina).json()["will_change"] == 0                  # idempotent: nothing left to move
    # the customer still signs in with the same password (nothing about the credential changed)
    assert shop.http.get("/api/customers", headers=shop.owner, params={"q": "t001", "match": "exact"}).json()["items"][0]["reseller_id"] == shop.sina


def test_a_group_the_destination_cannot_use_needs_an_explicit_decision(shop):
    shop.many("p", 1, 3, isp=shop.hossein, group=shop.private)                                   # Private is usable by Hossein only
    shop.customer("v1", isp=shop.hossein, group=shop.vip)
    sel = selection(shop, conditions=[cond("isp", "in", [shop.hossein])]).json()["id"]
    plan = preview(shop, sel, "transfer_isp", reseller_id=shop.sina).json()
    # BUG-009: the Administrator moves customers with their own group even where the destination ISP may not use it (no decision needed); mapping still works
    assert plan["will_change"] == 4 and plan["blocked"] == {}
    assert {g["name"] for g in plan["destination"]["usable_groups"]} == {"VIP", "Basic"}
    assert preview(shop, sel, "transfer_isp", reseller_id=shop.sina, group_map={shop.private: shop.private}).json()["blocked"] == {}
    mapped = preview(shop, sel, "transfer_isp", reseller_id=shop.sina, group_map={shop.private: shop.basic}).json()
    assert mapped["will_change"] == 4 and mapped["blocked"] == {}
    done = job(shop, sel, "transfer_isp", reseller_id=shop.sina, group_map={shop.private: shop.basic}).json()
    assert done["status"] == "completed"
    assert row(shop, "p001").reseller_id == shop.sina and row(shop, "p001").group_id == shop.basic and row(shop, "v1").group_id == shop.vip
    # BUG-009: without a mapping the Administrator moves them with their own group (Private), which the destination ISP did not list
    shop.many("q", 1, 2, isp=shop.hossein, group=shop.private)
    sel2 = selection(shop, conditions=[cond("username", "begins", "q")]).json()["id"]
    moved = job(shop, sel2, "transfer_isp", reseller_id=shop.sina).json()
    assert moved["status"] == "completed" and row(shop, "q001").reseller_id == shop.sina and row(shop, "q001").group_id == shop.private


def test_transfer_respects_the_destination_capacity_ceilings_and_state(shop):
    small = shop.isp("Small", parent=shop.root, max_customers=2)
    shop.group_share = shop.http.put(f"/api/groups/{shop.vip}/access", headers=shop.owner, json={"reseller_ids": [shop.root, shop.hossein, shop.sina, shop.deep, shop.alien, small]})
    shop.many("c", 1, 4, isp=shop.hossein, group=shop.vip)
    shop.customer("in-small", isp=small, group=shop.vip)
    sel = selection(shop, conditions=[cond("username", "begins", "c")]).json()["id"]
    plan = preview(shop, sel, "transfer_isp", reseller_id=small).json()
    assert plan["will_change"] == 1 and plan["blocked"] == {"destination_full": 3} and plan["destination"]["room"] == 1
    done = job(shop, sel, "transfer_isp", reseller_id=small).json()
    assert done["succeeded"] == 1 and done["failed"] == 3 and shop.db(lambda db: db.scalar(select(func.count()).select_from(Customer).where(Customer.reseller_id == small))) == 2
    # a customer whose own multi-login exceeds the destination's ceiling stays where it is
    tight = shop.isp("Tight", parent=shop.root)
    shop.http.put(f"/api/groups/{shop.vip}/access", headers=shop.owner, json={"reseller_ids": [shop.root, shop.hossein, shop.sina, shop.deep, shop.alien, small, tight]})
    shop.http.post(f"/api/resellers/{tight}", headers=shop.owner, json={"max_session_cap": 2})
    shop.customer("hi", isp=shop.hossein, group=shop.vip, session_cap_override=4)
    sel2 = selection(shop, conditions=[cond("username", "eq", "hi")]).json()["id"]
    assert preview(shop, sel2, "transfer_isp", reseller_id=tight).json()["blocked"] == {"ceiling": 1}
    # an unknown ISP, and an archived or deleting customer
    assert preview(shop, sel2, "transfer_isp", reseller_id="nowhere").json()["detail"] == "reseller_missing"
    shop.set("hi", status="archived")
    assert preview(shop, sel2, "transfer_isp", reseller_id=shop.sina).json()["blocked"] == {"customer_archived": 1}


def test_an_isp_administrator_can_only_move_customers_inside_their_own_branch(shop):
    shop.many("m", 1, 3, isp=shop.hossein, group=shop.vip)
    shop.many("far", 1, 2, isp=shop.alien, group=shop.vip)
    b = boss(shop)
    sel = selection(shop, headers=b, conditions=[cond("username", "begins", "m")]).json()["id"]
    for destination in (shop.sina, shop.root, shop.alien):                                       # a sibling, the parent, an unrelated ISP
        refused = preview(shop, sel, "transfer_isp", headers=b, reseller_id=destination)
        assert refused.status_code == 403 and refused.json()["detail"] == "destination_out_of_scope", destination
        assert job(shop, sel, "transfer_isp", headers=b, reseller_id=destination).status_code == 403
    assert all(row(shop, f"m00{i}").reseller_id == shop.hossein for i in range(1, 4))
    ok = job(shop, sel, "transfer_isp", headers=b, reseller_id=shop.deep).json()                  # into their own child ISP
    assert ok["status"] == "completed" and row(shop, "m001").reseller_id == shop.deep
    # without the transfer permission nothing is possible, even inside the branch
    plain = boss(shop, grants=("customers.read", "customers.group", "groups.read", "resellers.read"), name="plain")
    plain_sel = selection(shop, headers=plain, conditions=[cond("username", "begins", "m")]).json()["id"]
    assert preview(shop, plain_sel, "transfer_isp", headers=plain, reseller_id=shop.deep).status_code == 403
    # the Owner (all permissions, every ISP) may move customers anywhere
    owner_sel = selection(shop, conditions=[cond("username", "begins", "far")]).json()["id"]
    assert job(shop, owner_sel, "transfer_isp", reseller_id=shop.sina).json()["status"] == "completed"


# ---------------------------------------------------------------------------------------------------------------- enable, disable, idempotency

def test_disable_and_enable_report_what_is_already_done_and_keep_sessions(shop):
    shop.many("a", 1, 4)
    shop.set("a002", status="disabled")
    shop.set("a003", status="archived")
    shop.session("a001")
    sel = selection(shop, conditions=[cond("username", "begins", "a")]).json()["id"]
    plan = preview(shop, sel, "disable").json()
    assert plan["already"] == 1 and plan["blocked"] == {"customer_archived": 1} and plan["will_change"] == 2
    assert plan["notice"] == "open_sessions_stay_connected" and plan["online_kept_connected"] == 1
    done = job(shop, sel, "disable").json()
    assert done["succeeded"] == 2 and done["skipped"] == 2 and done["failed"] == 0 and done["status"] == "completed"
    assert row(shop, "a001").status == "disabled" and row(shop, "a003").status == "archived"
    assert shop.db(lambda db: db.scalar(select(RadiusSession.state).where(RadiusSession.username == "a001"))) == "open"          # not disconnected
    back = job(shop, sel, "enable").json()
    assert back["status"] == "completed" and row(shop, "a003").status == "active" and row(shop, "a001").status == "active"


def test_the_same_idempotency_key_returns_the_same_job_and_never_does_the_work_twice(shop):
    shop.many("i", 1, 3)
    sel = selection(shop, conditions=[cond("username", "begins", "i")]).json()["id"]
    first = job(shop, sel, "disable", key="key-1").json()
    assert first["status"] == "completed"
    again = job(shop, sel, "disable", key="key-1").json()
    assert again["id"] == first["id"] and again["replayed"] is True
    assert shop.db(lambda db: db.scalar(select(func.count()).select_from(CustomerBulkJob))) == 1
    assert audit(shop, "customer.bulk_job") == 1
    clash = job(shop, sel, "enable", key="key-1")
    assert clash.status_code == 400 and clash.json()["detail"] == "idempotency_conflict"
    assert job(shop, sel, "disable", confirm=False).json()["detail"] == "confirm_required"
    assert job(shop, sel, "explode").json()["detail"] == "bulk_action"


def test_a_job_runs_in_bounded_chunks_and_resumes_after_a_restart_without_doing_anything_twice(shop, monkeypatch):
    from datetime import timedelta
    monkeypatch.setattr(bulk_jobs, "CHUNK", 2)
    shop.many("r", 1, 7)
    sel = selection(shop, conditions=[cond("username", "begins", "r")]).json()["id"]
    bulk = shop.app.state.bulk
    started = []
    monkeypatch.setattr(bulk, "start", lambda job_id: started.append(job_id))                  # no background thread: the test drives the runner itself
    made = job(shop, sel, "disable").json()
    assert made["status"] == "queued" and made["done"] == 0 and made["total"] == 7 and started == [made["id"]]
    partway = bulk.run(made["id"], budget=-1)                                                  # one chunk, then it reports that it is still running
    assert partway["status"] == "running" and partway["done"] == 2 and partway["succeeded"] == 2
    assert sum(row(shop, n).status == "disabled" for n in ("r001", "r002", "r003", "r004", "r005", "r006", "r007")) == 2
    assert bulk.run(made["id"])["status"] == "running"                                         # a live runner owns it: a second call does not start a second one
    shop.db(lambda db: setattr(db.get(CustomerBulkJob, made["id"]), "updated_at", db.get(CustomerBulkJob, made["id"]).updated_at - timedelta(minutes=5)))        # the runner died
    monkeypatch.undo()
    monkeypatch.setattr(bulk_jobs, "CHUNK", 2)
    bulk.inline = True
    assert bulk.resume() == 1
    final = shop.http.get(f"/api/customers/advanced/bulk/jobs/{made['id']}", headers=shop.owner).json()
    assert final["status"] == "completed" and final["done"] == 7 and final["succeeded"] == 7 and final["skipped"] == 0 and final["failed"] == 0
    assert all(row(shop, f"r00{i}").status == "disabled" for i in range(1, 8))
    assert audit(shop, "customer.bulk_job_finished") == 1
    assert bulk.resume() == 0


def test_failed_customers_are_recorded_with_a_code_and_can_be_retried(shop, monkeypatch):
    shop.many("f", 1, 4)
    sel = selection(shop, conditions=[cond("username", "begins", "f")]).json()["id"]
    real = shop.app.state.directory.update_customer

    def flaky(actor, ident, **kw):
        if ident == row(shop, "f003").id:
            raise ValueError("group_not_allowed")
        return real(actor, ident, **kw)
    monkeypatch.setattr(shop.app.state.directory, "update_customer", flaky)
    done = job(shop, sel, "disable").json()
    assert done["status"] == "partial" and done["succeeded"] == 3 and done["failed"] == 1
    detail = shop.http.get(f"/api/customers/advanced/bulk/jobs/{done['id']}", headers=shop.owner).json()
    assert detail["by_reason"] == {"group_not_allowed": 1} and [i["reason"] for i in detail["items"] if i["state"] == "failed"] == ["group_not_allowed"]
    csv_text = shop.http.get(f"/api/customers/advanced/bulk/jobs/{done['id']}/results.csv", headers=shop.owner).text
    assert csv_text.startswith("﻿position,username,state,reason,detail") and "f003,failed,group_not_allowed" in csv_text
    monkeypatch.setattr(shop.app.state.directory, "update_customer", real)
    retried = shop.http.post(f"/api/customers/advanced/bulk/jobs/{done['id']}/retry", headers=shop.owner).json()
    assert retried["status"] == "completed" and retried["succeeded"] == 4 and retried["failed"] == 0
    assert row(shop, "f003").status == "disabled"
    assert shop.http.post(f"/api/customers/advanced/bulk/jobs/{done['id']}/retry", headers=shop.owner).json()["detail"] == "nothing_to_retry"
    listed = shop.http.get("/api/customers/advanced/bulk/jobs", headers=shop.owner).json()["items"]
    assert listed[0]["id"] == done["id"]
    boss_h = boss(shop)
    assert shop.http.get(f"/api/customers/advanced/bulk/jobs/{done['id']}", headers=boss_h).json()["detail"] == "job_missing"        # someone else's job is invisible


# ---------------------------------------------------------------------------------------------------------------- archive and deletion

def test_archive_needs_the_typed_phrase_and_a_fresh_password_and_enable_restores_it(shop):
    shop.many("z", 1, 3)
    sel = selection(shop, conditions=[cond("username", "begins", "z")]).json()["id"]
    plan = preview(shop, sel, "archive").json()
    assert plan["phrase"] == "ARCHIVE 3" and plan["fresh_required"] is False and plan["reversible"] is True and plan["recovery"] == "enable_restores"   # the Administrator is not asked again (BUG-010)
    assert job(shop, sel, "archive").json()["detail"] == "phrase_mismatch"
    assert job(shop, sel, "archive", phrase="ARCHIVE 4").json()["detail"] == "phrase_mismatch"           # a confirmation for another number is no confirmation
    assert row(shop, "z001").status == "active"
    done = job(shop, sel, "archive", phrase="ARCHIVE 3").json()
    assert done["status"] == "completed" and row(shop, "z001").status == "archived" and row(shop, "z001").archived_at is not None
    restored = job(shop, sel, "enable").json()
    assert restored["status"] == "completed" and row(shop, "z001").status == "active" and row(shop, "z001").archived_at is None


def test_deletion_is_the_owners_alone_and_needs_phrase_fresh_password_and_a_verified_checkpoint(shop):
    shop.many("del", 1, 3)
    shop.customer("keep")
    sel = selection(shop, conditions=[cond("username", "begins", "del")]).json()["id"]
    b = boss(shop, grants=("customers.read", "customers.write", "customers.archive", "groups.read"), name="writer")
    own = selection(shop, headers=b, conditions=[cond("username", "begins", "del")]).json()["id"]
    refused = preview(shop, own, "delete", headers=b)
    assert refused.status_code == 403 and refused.json()["detail"] == "owner_only"
    plan = preview(shop, sel, "delete").json()
    assert plan["phrase"] == "DELETE 3" and plan["owner_only"] is True and plan["reversible"] is False and plan["recovery"] == "verified_backup_checkpoint"
    assert plan["effects"]["records_removed"] == 3 and "checkpoint" in plan
    assert job(shop, sel, "delete").json()["detail"] == "phrase_mismatch"
    assert shop.db(lambda db: db.scalar(select(func.count()).select_from(Customer).where(Customer.username.like("del%")))) == 3
    done = job(shop, sel, "delete", phrase="DELETE 3").json()                                   # the typed phrase and the checkpoint stay; no password again (BUG-010)
    assert done["status"] == "completed" and done["succeeded"] == 3, done
    assert done["checkpoint"]["verified"] is True and done["checkpoint"]["backup_id"]
    assert shop.db(lambda db: db.scalar(select(func.count()).select_from(Customer).where(Customer.username.like("del%")))) == 0
    assert row(shop, "keep").status == "active"                                                  # the customer that was not selected is untouched
    assert audit(shop, "customer.bulk_checkpoint") == 1 and audit(shop, "customer.delete") >= 1


def test_nothing_is_deleted_when_the_checkpoint_cannot_be_verified(shop, monkeypatch):
    shop.many("cp", 1, 2)
    sel = selection(shop, conditions=[cond("username", "begins", "cp")]).json()["id"]
    confirm_password(shop)
    monkeypatch.setattr(shop.app.state.backups, "verify", lambda actor, backup_id: {"ok": False})
    done = job(shop, sel, "delete", phrase="DELETE 2").json()
    assert done["status"] == "failed" and done["error"] == "checkpoint_failed" and done["succeeded"] == 0
    assert shop.db(lambda db: db.scalar(select(func.count()).select_from(Customer).where(Customer.username.like("cp%")))) == 2
    pending = shop.db(lambda db: db.scalar(select(func.count()).select_from(CustomerBulkItem).where(CustomerBulkItem.state == "pending")))
    assert pending == 2                                                                         # untouched, and the job can be retried later


# ---------------------------------------------------------------------------------------------------------------- export

def test_the_export_holds_the_chosen_columns_and_never_a_password(shop):
    shop.many("x", 1, 3)
    shop.set("x002", bytes_out=2 * GB)
    sel = selection(shop, conditions=[cond("username", "begins", "x")]).json()["id"]
    done = shop.http.post(f"/api/customers/advanced/selection/{sel}/export", headers=shop.owner, json={"columns": ["username", "isp", "used_bytes"], "labels": {"username": "User"}})
    assert done.status_code == 200 and done.headers["content-type"].startswith("text/csv")
    lines = done.text.lstrip("﻿").splitlines()
    assert lines[0] == "User,isp,used_bytes" and lines[2].startswith("x002,Hossein,") and str(2 * GB) in lines[2] and len(lines) == 4
    assert "pw" not in done.text and "password" not in done.text.lower()
    assert audit(shop, "customer.export_selection") == 1
    b = boss(shop)
    assert shop.http.post(f"/api/customers/advanced/selection/{sel}/export", headers=b, json={}).json()["detail"] == "selection_missing"


# ---------------------------------------------------------------------------------------------------------------- provisioned services are never orphaned

def test_an_administrator_moves_a_customer_with_a_wireguard_peer_to_an_isp_without_wireguard_and_the_service_stays(shop):
    from ng.models import WgGroup, WgPeer
    from ng.timeutil import utcnow
    shop.many("w", 1, 2, isp=shop.hossein, group=shop.vip)
    shop.many("n", 1, 2, isp=shop.hossein, group=shop.vip)

    def peer(db):
        db.add(WgGroup(id="wgg1", name="wg", subnet="10.9.0.0/24", listen_port=51820, public_key="k" * 44, private_ref="p"))
        db.flush()
        for number, name in enumerate(("w001", "w002")):
            customer = db.scalar(select(Customer).where(Customer.username == name))
            db.add(WgPeer(id="peer-" + name, name=name, group_id="wgg1", customer_id=customer.id, public_key="x" * 44, private_ref="r", tunnel_address=f"10.9.0.{2 + number}/32",
                          marker="m-" + name, created_at=utcnow()))
    shop.db(peer)
    sel = selection(shop, conditions=[cond("isp", "in", [shop.hossein])]).json()["id"]
    plan = preview(shop, sel, "transfer_isp", reseller_id=shop.sina).json()
    # Sina's ceiling has no WireGuard, but the Administrator moves everyone and every active service stays, as a per-customer exception (item 7, Owner 2026-12-14)
    assert plan["wireguard_peers"] == 2 and plan["blocked"] == {} and plan["will_change"] == 4
    done = job(shop, sel, "transfer_isp", reseller_id=shop.sina).json()
    moved = {n: row(shop, n).reseller_id for n in ("w001", "w002", "n001", "n002")}
    assert moved == {"w001": shop.sina, "w002": shop.sina, "n001": shop.sina, "n002": shop.sina}
    assert shop.db(lambda db: db.scalar(select(func.count()).select_from(WgPeer))) == 2                     # no peer was removed or recreated
    assert done["status"] == "completed" and done["succeeded"] == 4

def test_bulk_renew_preserves_fixed_expiry_until_explicitly_cleared(shop):
    customer_id = shop.customer("renew-fixed", expires_at="2020-01-01T00:00:00+00:00")
    sel = selection(shop, conditions=[cond("username", "begins", "renew-fixed")]).json()["id"]
    plan = preview(shop, sel, "renew", renew_seconds=86400).json()
    assert plan["past_fixed_expiry"] == 1 and plan["fixed_expiry_preserved"]
    assert row(shop, "renew-fixed").renew_seconds is None
    assert job(shop, sel, "renew", confirm=False, renew_seconds=86400).json()["detail"] == "confirm_required"
    assert job(shop, sel, "renew", renew_seconds=86400).json()["succeeded"] == 1
    path = f"/api/customers/{customer_id}"
    detail = shop.http.get(path, headers=shop.owner).json()
    assert detail["expiry_source"] == "fixed" and detail["admission"]["deny_reason"] == "expired"
    assert detail["effective_expires_at"].startswith("2020-01-01")
    assert job(shop, sel, "renew", renew_seconds=86400, clear_expiry=True).json()["succeeded"] == 1
    detail = shop.http.get(path, headers=shop.owner).json()
    assert detail["expiry_source"] == "renewal" and detail["admission"]["allowed"] is True
    assert shop.search(cond("username", "eq", "renew-fixed")).json()["items"][0]["expiry_source"] == "renewal"


def test_bulk_renew_retries_after_customer_transaction_without_restarting_clock(shop):
    customer_id = shop.customer("renew-interrupted")
    sel = selection(shop, ids=[customer_id]).json()["id"]
    bulk = shop.app.state.bulk
    bulk.inline = False
    bulk.start = lambda _job: None
    saved = job(shop, sel, "renew", renew_seconds=86400).json()
    actor = bulk._actor(shop.db(lambda db: db.get(CustomerBulkJob, saved["id"]).admin_id))
    args = actor, saved["id"], "renew", {"renew_seconds": 86400}, customer_id
    assert bulk._apply(*args)[0] == "ok"
    first = row(shop, "renew-interrupted").renewed_at
    assert bulk._apply(*args)[0] == "ok"
    assert row(shop, "renew-interrupted").renewed_at == first
    assert bulk.run(saved["id"])["succeeded"] == 1
