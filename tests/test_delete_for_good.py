"""Real removal of customers and whole ISPs: what goes, what is refused, what stays untouched, and that a later import can start again."""
import json

import pytest
from sqlalchemy import select

from ng.models import (
    Admin, Customer, CustomerCredential, Group, GroupAccess, ImportLink, RadiusSession, RasAssignment, Reseller, TelegramBot, WalletLedger, WgPeer,
)
from tests.test_ibsng_import import approve, client, source
from tests.test_ibsng_owner_import import rows_of, tree_file, upload


def imported(http, auth, text=None):
    batch = upload(http, auth, text or tree_file())
    assert approve(http, auth, batch).status_code == 200
    return batch


def ids_of(app, *names):
    return [c.id for c in rows_of(app, Customer) if c.username in names]


def usernames(app):
    return sorted(c.username for c in rows_of(app, Customer))


def test_customers_are_deleted_for_good_with_their_history_secrets_and_import_links():
    http, auth, app = client()
    imported(http, auth, source())                                      # includes a closed session for plain.user
    assert any(s.state == "closed" for s in rows_of(app, RadiusSession))
    victims = ids_of(app, "plain.user", "md5.user")
    refs = []
    with app.state.sessions() as db:
        for ident in victims:
            customer = db.get(Customer, ident)
            refs += [customer.nt_hash_ref]
            credential = db.get(CustomerCredential, ident)
            if credential and credential.secret_ref:
                refs.append(credential.secret_ref)
    out = http.post("/api/customers/delete", headers=auth, json={"ids": victims, "confirm": True})
    assert out.status_code == 200 and out.json()["deleted"] == 2 and out.json()["pending"] == []
    assert "plain.user" not in usernames(app) and "md5.user" not in usernames(app) and "short" in usernames(app)
    assert not [s for s in rows_of(app, RadiusSession)]                                     # its closed session went too
    assert not [l for l in rows_of(app, ImportLink) if l.local_table == "customers" and l.local_id in victims]
    assert all(ref not in app.state.imports.secrets.names() for ref in refs)
    audit = [r["action"] for r in http.get("/api/audit", headers=auth, params={"limit": 100}).json()["items"]]
    assert "customer.delete" in audit


def test_a_customer_with_a_peer_a_session_or_a_panel_record_no_longer_blocks_the_deletion():
    http, auth, app = client()
    imported(http, auth)
    peer, session, panel, free = ids_of(app, "a.one", "a.two", "b1.one", "b2.one")
    with app.state.sessions() as db:
        db.add(WgPeer(id="p" * 32, name="peer", group_id="g", customer_id=peer, public_key="k" * 44, private_ref="r", tunnel_address="10.0.0.2", marker="m1"))
        db.add(RadiusSession(id="s" * 36, customer_id=session, nas_id="n", boot_id=1, acct_session_id="x", attempt_key="x", state="open", username="a.two"))
        db.add(RasAssignment(id="r" * 32, endpoint_id="e" * 32, customer_id=panel, protocol="vless", remote_id="42"))
        db.commit()
    out = http.post("/api/customers/delete", headers=auth, json={"ids": [peer, session, panel, free], "confirm": True}).json()
    assert out["deleted"] == 4 and out["pending"] == []                                       # no peer, session or panel record is a reason to refuse
    assert not {"a.one", "a.two", "b1.one", "b2.one"} & set(usernames(app))
    assert not [p for p in rows_of(app, WgPeer)] and not [a for a in rows_of(app, RasAssignment)]


def test_only_the_owner_can_delete_and_it_needs_a_confirmation():
    http, auth, app = client()
    imported(http, auth)
    app.state.directory.create_admin("op", "op-password", "operator")
    op = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "op", "password": "op-password"}).json()["token"]}
    ids = ids_of(app, "a.one")
    assert http.post("/api/customers/delete", headers=op, json={"ids": ids, "confirm": True}).status_code == 403
    assert http.post("/api/customers/delete", headers=auth, json={"ids": ids}).json()["detail"] == "confirm_required"
    assert http.post("/api/customers/delete", headers=auth, json={"ids": [], "confirm": True}).json()["detail"] == "nothing_selected"
    assert "a.one" in usernames(app)
    isp = next(r for r in rows_of(app, Reseller) if r.name == "a")
    assert http.post(f"/api/isps/{isp.id}/delete-preview", headers=op).status_code == 403
    assert http.post(f"/api/isps/{isp.id}/delete", headers=op, json={"cascade": True, "confirm": True}).status_code == 403


def test_an_isp_is_deleted_with_its_whole_branch_and_nothing_beside_it_changes():
    http, auth, app = client()
    imported(http, auth)
    by = {r.name: r for r in rows_of(app, Reseller)}
    groups_before = sorted(g.name for g in rows_of(app, Group))
    plan = http.post(f"/api/isps/{by['a'].id}/delete-preview", headers=auth).json()
    # the groups are catalog groups (homed at the Owner's row): an ISP is never the owner of a shared definition, so none is removed with it
    assert plan["isp"]["name"] == "a" and sorted(plan["sub_isps"]) == ["a1", "a11"] and plan["customers"] == 3 and plan["groups"] == 0
    assert plan["logins"] == ["a-admin"] and plan["blockers"] == []
    assert http.post(f"/api/isps/{by['a'].id}/delete", headers=auth, json={"cascade": True}).json()["detail"] == "confirm_required"
    assert http.post(f"/api/isps/{by['a'].id}/delete", headers=auth).json()["detail"].startswith("reseller_not_empty")          # the old, strict way is unchanged
    gone = http.post(f"/api/isps/{by['a'].id}/delete", headers=auth, json={"cascade": True, "confirm": True})
    assert gone.status_code == 200 and gone.json() == {"id": by["a"].id, "deleted": True, "sub_isps": 2, "customers": 3, "groups": 0, "logins": 1}
    assert sorted(r.name for r in rows_of(app, Reseller)) == ["Administrator", "b", "b1", "b2"]
    assert usernames(app) == ["b1.one", "b2.one", "owner.direct"]
    assert sorted(g.name for g in rows_of(app, Group)) == groups_before                       # every catalog group is still there
    gone_ids = {by[n].id for n in ("a", "a1", "a11")}
    assert not [row for row in rows_of(app, GroupAccess) if row.reseller_id in gone_ids]       # the branch is no longer allowed to use any group; nobody else changed
    assert {row.reseller_id for row in rows_of(app, GroupAccess)} >= {by["b1"].id, by["b2"].id}
    assert sorted(a.username for a in rows_of(app, Admin)) == ["b-admin", "owner"]
    links = rows_of(app, ImportLink)
    assert not [l for l in links if l.local_id in {by[n].id for n in ("a", "a1", "a11")}] and not [l for l in links if l.source_table == "isp" and l.source_id in {"2", "5", "6"}]
    tree = http.get("/api/business/tree", headers=auth).json()
    assert {n["name"] for n in tree["items"]} == {"b", "b1", "b2"} and tree["root"]["subtree_customers"] == 3
    assert http.get("/api/customers", headers=auth, params={"q": "a.one"}).json()["total"] == 0


def test_an_isp_with_money_or_a_bot_or_a_live_service_is_refused_with_the_reasons():
    http, auth, app = client()
    imported(http, auth)
    by = {r.name: r for r in rows_of(app, Reseller)}
    login = next(a for a in rows_of(app, Admin) if a.username == "b-admin")
    with app.state.sessions() as db:
        db.add(WalletLedger(id="w" * 32, reseller_id=by["b1"].id, delta=5, balance_after=5, reason="test", idempotency_key="k1"))
        db.add(TelegramBot(id="t" * 32, name="bot", owner_admin_id=login.id))
        peer = next(c.id for c in db.scalars(select(Customer)).all() if c.username == "b2.one")
        db.add(WgPeer(id="p" * 32, name="peer", group_id="g", customer_id=peer, public_key="k" * 44, private_ref="r", tunnel_address="10.0.0.9", marker="m2"))
        db.commit()
    plan = http.post(f"/api/isps/{by['b'].id}/delete-preview", headers=auth).json()
    kinds = {b["kind"] for b in plan["blockers"]}
    assert kinds == {"isp_has_financial_history", "isp_has_telegram_bot", "customer_wireguard_peer"}
    refused = http.post(f"/api/isps/{by['b'].id}/delete", headers=auth, json={"cascade": True, "confirm": True})
    assert refused.status_code == 400 and refused.json()["detail"] == "isp_delete_blocked"
    assert {"b", "b1", "b2"} <= {r.name for r in rows_of(app, Reseller)} and "b1.one" in usernames(app)       # nothing was removed
    holder = next(r for r in rows_of(app, Reseller) if r.owner_root)
    assert [b["kind"] for b in http.post(f"/api/isps/{holder.id}/delete-preview", headers=auth).json()["blockers"]] == ["owner_row_fixed"]
    assert http.post(f"/api/isps/{holder.id}/delete", headers=auth, json={"cascade": True, "confirm": True}).status_code == 400


def test_the_single_deletes_leave_no_stale_import_link_and_a_file_can_be_imported_again_once_its_isps_and_customers_are_gone():
    http, auth, app = client()
    batch = imported(http, auth)
    by = {r.name: r for r in rows_of(app, Reseller)}
    for name in ("a", "b"):
        assert http.post(f"/api/isps/{by[name].id}/delete", headers=auth, json={"cascade": True, "confirm": True}).status_code == 200
    gone = http.post("/api/customers/delete", headers=auth, json={"ids": ids_of(app, "owner.direct"), "confirm": True})
    assert gone.json()["deleted"] == 1 and usernames(app) == []
    # a group is deleted on its own: its link goes with it
    group = next(g for g in rows_of(app, Group) if g.name == "g-empty")
    assert http.post(f"/api/groups/{group.id}/delete", headers=auth).status_code == 200
    assert not [l for l in rows_of(app, ImportLink) if l.local_table == "groups" and l.local_id == group.id]
    # the same file again: the old batch is replaced, what was left (the Owner node's group) is kept and mapped, everything else is created again
    again = upload(http, auth, tree_file())
    assert again != batch
    assert approve(http, auth, again).status_code == 200
    assert usernames(app) == ["a.one", "a.two", "b1.one", "b2.one", "deep.one", "owner.direct"]
    assert sorted(r.name for r in rows_of(app, Reseller)) == ["Administrator", "a", "a1", "a11", "b", "b1", "b2"]
    assert len([r for r in rows_of(app, Reseller) if r.owner_root]) == 1


def test_a_batch_that_still_has_its_customers_is_not_replaced():
    http, auth, app = client()
    batch = imported(http, auth)
    assert upload(http, auth, tree_file()) == batch
    assert http.post(f"/api/imports/{batch}/apply", headers=auth, json={"confirm": True, "approval": "import-customers", "accept_skips": True}).json()["detail"] == "import_duplicate"
