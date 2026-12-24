"""Customer Edit and Group Edit control the VPN services directly (Owner directive 2026-11-21).

The production shape of `ramin33` is the starting point (see `test_customer_service_overrides.Lab`): a catalog group that offers Classic VPN, Proxy and WireGuard, used by an ISP whose own ceiling is
Classic VPN only. The Owner / a GOD lifts that restriction for ONE customer from the customer's own screen (an explicit, audited, scoped exception), or for the whole ISP as a separate, previewed
decision; a group's default services never provision anything by themselves; a customer's own state always beats the group's; nothing is reported working until the backend says so.
Fakes only: two in-memory routers and a recording Sanaei setup."""
import json

import pytest
from sqlalchemy import func, select

from ng.business.services import capability_catalog, effective_protocols
from ng.clientapi import delivery
from ng.models import AuditEvent, Customer, CustomerConfig, Group, RasAssignment, Reseller, WalletLedger, WgPeer
from tests.test_customer_service_overrides import ALL, CLASSIC, Lab


@pytest.fixture
def lab(monkeypatch):
    return Lab()


def entitle(lab, customer, headers=None, **changes):
    body = {"changes": {k: v for k, v in changes.items() if k not in ("exceptions", "revoke", "note", "wg")}, "exceptions": changes.get("exceptions", []),
            "revoke_exceptions": changes.get("revoke", []), "note": changes.get("note", ""), "wireguard_group_id": changes.get("wg")}
    return lab.post(f"/api/business/customers/{customer.id}/entitlements", body, headers)


def god(lab, name="godly", isp=None):
    """A GOD like RaminTorkaman: an ordinary reseller_admin of its OWN ISP that the real Owner turned into a GOD."""
    headers = lab.login(name, isp or lab.home)
    admin_id = next(a["id"] for a in lab.http.get("/api/admins", headers=lab.auth).json()["items"] if a["username"] == name)
    assert lab.http.post(f"/api/admins/{admin_id}/god", headers=lab.auth, json={"enabled": True}).json()["god"] is True
    return headers


def snapshot(lab, customer):
    with lab.app.state.sessions() as db:
        c = db.get(Customer, customer.id)
        return (c.status, c.group_id, c.reseller_id, c.expires_at, c.relative_seconds, c.session_cap if hasattr(c, "session_cap") else None, c.traffic_quota_bytes if hasattr(c, "traffic_quota_bytes") else None,
                c.bytes_in, c.bytes_out, c.first_login_at)


def isp_allowed(lab, isp):
    with lab.app.state.sessions() as db:
        return db.get(Reseller, isp.id).allowed_protocols


# ------------------------------------------------------------------------------------------------------ A, B: one customer, one service, without moving groups

def test_A_B_the_owner_enables_proxy_for_one_customer_whose_group_has_it_disabled_and_the_backend_is_asked(lab):
    one, other = lab.customer("one", lab.full_isp, lab.basic), lab.customer("other", lab.full_isp, lab.basic)
    assert lab.services(one)["proxy"]["blocker"] == "group_excludes"                                  # the group does not offer Proxy
    before, ledger = snapshot(lab, one), lab.ledger()
    done = entitle(lab, one, proxy="enabled").json()
    row = {s["id"]: s for s in done["services"]}["proxy"]
    assert row["entitled"] and row["override"] == "enabled" and row["group_offers"] is False           # an explicit Enabled beats the group, no group move
    assert lab.setup.calls == [one.id] and row["state"] == "verified" and row["provisioning"] == "verified"
    assert lab.services(other)["proxy"]["entitled"] is False and lab.setup.calls == [one.id]            # the neighbour in the same group is untouched
    assert snapshot(lab, one) == before and lab.ledger() == ledger                                      # username, quota, expiry, usage, ISP, group, ledger: unchanged
    with lab.app.state.sessions() as db:
        assert db.get(Customer, one.id).group_id == lab.basic.id


# ------------------------------------------------------------------------------------------------------ C, D: the ISP restriction, lifted for ONE customer

def test_C_D_an_isp_restriction_is_lifted_for_one_customer_by_an_explicit_audited_exception_and_nobody_else_gains_it(lab):
    ramin33, neighbour = lab.customer("ramin33", lab.classic_isp, lab.vip), lab.customer("neighbour", lab.classic_isp, lab.vip)
    isp_before = isp_allowed(lab, lab.classic_isp)
    proxy = lab.services(ramin33)["proxy"]
    assert (proxy["blocker"], proxy["can_grant_exception"], proxy["can_grant_isp"]) == ("isp_not_authorized", True, True)
    refused = entitle(lab, ramin33, proxy="enabled")
    assert refused.status_code == 400 and refused.json()["detail"] == "isp_not_authorized"              # the old behaviour stays the default: no silent bypass
    assert lab.setup.calls == [] and lab.audits("customer.service_exception.grant") == 0
    done = entitle(lab, ramin33, proxy="enabled", exceptions=["proxy"], note="Owner test").json()
    row = {s["id"]: s for s in done["services"]}["proxy"]
    assert row["entitled"] and row["exception"]["by_name"] == "owner" and row["exception"]["note"] == "Owner test" and row["exception_in_use"] is True
    assert row["isp_allows"] is False and row["permission"] == "allowed"                                # the explanation still says the ISP does not offer it: the exception is what allows it
    assert lab.audits("customer.service_exception.grant") == 1
    # D: nothing else changed
    assert isp_allowed(lab, lab.classic_isp) == isp_before
    assert lab.services(neighbour)["proxy"]["entitled"] is False and lab.services(neighbour)["proxy"]["blocker"] == "isp_not_authorized"
    other_override = entitle(lab, neighbour, proxy="enabled")
    assert other_override.status_code == 400                                                            # an Enabled WITHOUT its own exception is still refused for the neighbour
    with lab.app.state.sessions() as db:
        assert effective_protocols(db, db.get(Customer, ramin33.id), db.get(Group, lab.vip.id)) >= {"vless", "vmess", "trojan", "shadowsocks"}
        assert not effective_protocols(db, db.get(Customer, neighbour.id), db.get(Group, lab.vip.id)) & {"vless", "wireguard"}


def test_an_exception_widens_only_an_explicit_enabled_and_can_be_revoked_with_the_service_following(lab):
    c = lab.customer("c1", lab.classic_isp, lab.vip)
    entitle(lab, c, proxy="enabled", exceptions=["proxy"])
    assert lab.services(c)["proxy"]["entitled"] and lab.setup.calls == [c.id]
    inherit = entitle(lab, c, proxy="inherit").json()                                                    # back to "follow the group": the ISP ceiling applies again
    row = {s["id"]: s for s in inherit["services"]}["proxy"]
    assert row["entitled"] is False and row["exception"] is not None and row["exception_in_use"] is False   # the exception is remembered but dormant
    entitle(lab, c, proxy="enabled")                                                                     # enabling again needs no second decision: the exception is still held
    assert lab.services(c)["proxy"]["entitled"]
    revoked = entitle(lab, c, revoke=["proxy"]).json()
    row = {s["id"]: s for s in revoked["services"]}["proxy"]
    assert row["entitled"] is False and row["exception"] is None and lab.audits("customer.service_exception.revoke") == 1
    with lab.app.state.sessions() as db:
        assert db.scalars(select(RasAssignment).where(RasAssignment.customer_id == c.id, RasAssignment.sync_state != "removed")).all() == []   # the customer's own account followed
    assert entitle(lab, c, exceptions=["classic_vpn"]).json()["detail"] == "exception_not_needed"       # the ISP already offers Classic VPN: nothing to lift
    entitle(lab, c, proxy="inherit")
    assert entitle(lab, c, exceptions=["proxy"]).json()["detail"] == "exception_needs_enabled"         # an exception is never granted on its own, only together with an explicit Enabled


# ------------------------------------------------------------------------------------------------------ E, F, M: only the backend can say "provisioned"; no URL is invented

def test_E_F_M_proxy_is_provisioned_by_the_backend_never_invented_and_failures_are_named(lab):
    c = lab.customer("px1", lab.classic_isp, lab.vip)
    lab.setup.fail = "inbound_missing"
    failed = entitle(lab, c, proxy="enabled", exceptions=["proxy"]).json()
    row = {s["id"]: s for s in failed["services"]}["proxy"]
    assert row["entitled"] is True and row["state"] != "verified" and row["provisioning"] == "failed" and "inbound_missing" in json.dumps(failed["results"])
    lab.setup.fail = None
    lab.setup.ready = False                                                                              # no eligible panel / inbound exists
    none_ready = lab.retry(c, "proxy").json()
    row = {s["id"]: s for s in none_ready["services"]}["proxy"]
    assert row["state"] != "verified" and row["provisioning"] != "verified"                              # a truthful pending / error state, never an Active label
    lab.setup.ready = True
    ready = lab.retry(c, "proxy").json()
    row = {s["id"]: s for s in ready["services"]}["proxy"]
    assert row["state"] == "verified" and row["availability"] == "ok"
    with lab.app.state.sessions() as db:
        customer, group = db.get(Customer, c.id), db.get(Group, lab.vip.id)
        allowed = effective_protocols(db, customer, group)
        items = delivery.proxy_items(db, lab.app.state.customer_configs.secrets, customer, allowed)
        assert items and all(i["state"] == "PENDING" and i["uri"] is None for i in items)               # the panel account exists but no real link was stored: nothing is made up
        assignment = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == c.id, RasAssignment.protocol == "vless")).first()
        assignment.subscription_ref = lab.app.state.customer_configs.secrets.put(b"vless://11111111-2222-3333-4444-555555555555@panel.example:443?security=tls&type=ws#px1")
        db.commit()
        items = delivery.proxy_items(db, lab.app.state.customer_configs.secrets, customer, allowed)
        ready_item = next(i for i in items if i["protocol"] == "vless")
        assert ready_item["state"] == "READY" and ready_item["uri"].startswith("vless://")               # the personal link / app list carry the backend's real link, only for the excepted customer


# ------------------------------------------------------------------------------------------------------ Proxy is "Verified" only when EVERY allowed engine read back (production: ramin33, 2026-11-21)

def test_proxy_with_one_failing_engine_is_partial_with_its_own_reason_never_verified_and_recovers_when_it_reads_back(lab):
    c = lab.customer("px2", lab.classic_isp, lab.vip)
    ready = {s["id"]: s for s in entitle(lab, c, proxy="enabled", exceptions=["proxy"]).json()["services"]}["proxy"]
    assert ready["state"] == "verified" and len(ready["targets"]) >= 2 and all(t["state"] == "enabled" for t in ready["targets"])
    with lab.app.state.sessions() as db:                                                                  # the panel refused ONE engine's account (the shape ramin33 had)
        trojan = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == c.id, RasAssignment.protocol == "trojan")).one()
        trojan.provisioning_state, trojan.sync_state, trojan.last_error = "error", "error", "client_identity_changed"
        db.commit()
    row = lab.services(c)["proxy"]
    assert row["state"] == "partial" and row["provisioning"] == "partial" and row["availability"] != "ok"
    assert row["detail"] == "client_identity_changed"                                                      # the failing engine's own code, not a generic word
    assert {t["protocol"]: t["state"] for t in row["targets"]}["trojan"] == "error"
    assert {t["protocol"]: t["state"] for t in row["targets"]}["vless"] == "enabled"                       # and the engines that did read back are still shown as such
    again = {s["id"]: s for s in lab.retry(c, "proxy").json()["services"]}["proxy"]                        # the retry re-checks: the account converges, nothing is duplicated
    with lab.app.state.sessions() as db:
        rows = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == c.id, RasAssignment.sync_state != "removed")).all()
        assert len(rows) == len({a.protocol for a in rows})
        for a in rows:
            a.provisioning_state, a.sync_state, a.last_error = "ready", "synced", ""
        db.commit()
    assert lab.services(c)["proxy"]["state"] == "verified" and again is not None


def test_the_reconcile_never_reports_proxy_verified_while_one_engine_has_not_read_back(lab):
    c = lab.customer("px3", lab.classic_isp, lab.vip)
    entitle(lab, c, proxy="enabled", exceptions=["proxy"])
    with lab.app.state.sessions() as db:
        trojan = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == c.id, RasAssignment.protocol == "trojan")).one()
        trojan.provisioning_state, trojan.sync_state = "provisioning", "pending"
        db.commit()
    result = lab.retry(c, "proxy").json()
    proxy = next(r for r in result["results"] if r["family"] == "proxy")
    assert proxy["ok"] is False and proxy["state"] != "verified"
    assert {s["id"]: s for s in result["services"]}["proxy"]["provisioning"] != "verified"


# ------------------------------------------------------------------------------------------------------ G, H: GOD and everybody else

def test_G_a_god_does_the_same_on_a_subordinate_isps_customer_and_an_ordinary_administrator_is_refused_H(lab):
    sub_customer = lab.customer("sub1", lab.classic_isp, lab.vip)
    boss = god(lab)
    done = entitle(lab, sub_customer, boss, proxy="enabled", wireguard="enabled", exceptions=["proxy", "wireguard"], note="GOD")
    assert done.status_code == 200, done.text
    rows = {s["id"]: s for s in done.json()["services"]}
    assert rows["proxy"]["entitled"] and rows["wireguard"]["entitled"] and rows["proxy"]["exception"]["by_name"] == "godly"
    ordinary = lab.login("ordinary", lab.classic_isp)
    mine = lab.customer("mine", lab.classic_isp, lab.vip)
    assert entitle(lab, mine, ordinary, proxy="enabled", exceptions=["proxy"]).status_code == 403     # H: an ISP administrator cannot lift an ISP restriction
    assert entitle(lab, mine, ordinary, proxy="enabled").json()["detail"] == "isp_not_authorized"
    assert lab.http.get(f"/api/business/isps/{lab.classic_isp.id}/services/preview", headers=ordinary, params={"family": "proxy"}).status_code == 403
    assert lab.post(f"/api/business/isps/{lab.classic_isp.id}/services/grant", {"family": "proxy", "confirm": True}, ordinary).status_code == 403
    outsider = lab.login("outsider", lab.full_isp)
    assert entitle(lab, sub_customer, outsider, proxy="disabled").status_code == 403                    # nor reach another ISP's customer at all
    assert lab.services(mine)["proxy"]["entitled"] is False and lab.audits("customer.service_exception.grant") == 2


# ------------------------------------------------------------------------------------------------------ I: WireGuard, truthfully

def test_I_wireguard_is_provisioned_with_real_peers_reports_an_unreachable_router_exactly_and_never_duplicates(lab):
    c = lab.customer("wg1", lab.classic_isp, lab.vip)
    assert lab.services(c)["wireguard"]["entitled"] is False and lab.peers(c) == []
    lab.routers[lab.servers[1]["id"]].down = True
    done = entitle(lab, c, wireguard="enabled", exceptions=["wireguard"]).json()
    row = {s["id"]: s for s in done["services"]}["wireguard"]
    assert row["entitled"] is True and row["state"] != "verified"                                       # one router answered, one did not
    assert row["availability"] in ("unavailable", "unknown") and row["provisioning"] != "verified"
    assert len(lab.peers(c)) == 1                                                                         # one peer identity, never a duplicate
    lab.routers[lab.servers[1]["id"]].down = False
    again = lab.retry(c, "wireguard").json()
    row = {s["id"]: s for s in again["services"]}["wireguard"]
    assert row["state"] == "verified" and row["availability"] == "ok" and [t["state"] for t in row["targets"]] == ["enabled", "enabled"]
    assert len(lab.peers(c)) == 1 and all(len(v) == 1 for v in lab.router_peers().values())               # still exactly one peer, now on every router of its group
    key = lab.peers(c)[0][2]
    lab.retry(c, "wireguard")
    assert lab.peers(c)[0][2] == key                                                                      # the established key is kept


# ------------------------------------------------------------------------------------------------------ J, K, L: groups

def test_J_a_group_change_never_provisions_by_itself_and_is_previewed_first(lab):
    members = [lab.customer(f"m{i}", lab.full_isp, lab.basic) for i in range(5)]
    blocked = lab.customer("m-blocked", lab.classic_isp, lab.basic)
    kept = lab.customer("m-off", lab.full_isp, lab.basic)
    entitle(lab, kept, proxy="disabled")
    lab.setup.calls.clear()
    preview = lab.post(f"/api/business/groups/{lab.basic.id}/services/preview", {"services": ALL}).json()
    rows = {r["family"]: r for r in preview["families"]}
    assert preview["members"] == 7 and preview["provisioning_runs_now"] is False
    assert rows["proxy"]["gain"] == 5 and rows["proxy"]["override_kept"] == 1 and rows["proxy"]["isp_blocked"] == 1 and rows["proxy"]["needs_provisioning"] == 5
    assert rows["wireguard"]["gain"] == 6 and rows["wireguard"]["lose"] == 0 and rows["classic_vpn"]["gain"] == 0                # the explicit "disabled" is only a proxy override
    assert lab.peers(members[0]) == [] and lab.setup.calls == []                                                                  # the preview wrote nothing
    changed = lab.post(f"/api/groups/{lab.basic.id}", {"services": ALL})
    assert changed.status_code == 200, changed.text
    assert lab.setup.calls == [] and all(lab.peers(m) == [] for m in members) and lab.router_peers() == {s["id"]: [] for s in lab.servers}   # entitlement changed, nothing was provisioned
    assert all(lab.services(m)["proxy"]["entitled"] and lab.services(m)["wireguard"]["entitled"] for m in members)
    listed = lab.post("/api/business/provisioning/repair", {"group_id": lab.basic.id, "families": ["proxy", "wireguard"], "limit": 500}).json()
    assert listed["confirmed"] is False and listed["queued"] == 0 and listed["matched"] >= 5                                       # without a confirmation the repair only LISTS what would be queued
    assert lab.setup.calls == [] and all(lab.peers(m) == [] for m in members)
    # the Owner then confirms for ONE controlled fixture only: that customer is provisioned, the other members are not
    one = lab.post("/api/business/provisioning/repair", {"customer_ids": [members[0].id], "families": ["wireguard"], "limit": 1, "confirm": True, "confirm_count": 1}).json()
    assert one["queued"] == 1 and one["confirmed"] is True
    lab.app.state.provisioning.drain()                                                                                              # the durable worker does what was queued, in small chunks
    assert len(lab.peers(members[0])) == 1 and all(lab.peers(m) == [] for m in members[1:])
    # ... and ONE confirmation for the whole group provisions every authorized member: no selecting customers in small batches
    whole = lab.post("/api/business/provisioning/repair", {"group_id": lab.basic.id, "families": ["proxy", "wireguard"]}).json()
    assert whole["limit"] is None and whole["matched"] >= 6
    done = lab.post("/api/business/provisioning/repair", {"group_id": lab.basic.id, "families": ["proxy", "wireguard"], "confirm": True, "confirm_count": whole["matched"]}).json()
    assert done["queued"] == whole["matched"]
    lab.app.state.provisioning.drain()
    assert all(len(lab.peers(m)) == 1 for m in members) and {s["id"]: s for s in lab.retry(members[1]).json()["services"]}["proxy"]["state"] == "verified"
    assert lab.peers(blocked) == [] and lab.services(blocked)["proxy"]["entitled"] is False                                       # the ISP-blocked member is never provisioned


def test_K_customer_overrides_survive_group_changes_and_L_nothing_else_moves(lab):
    off, on, follower = (lab.customer(n, lab.full_isp, lab.vip) for n in ("off", "on", "follower"))
    entitle(lab, off, proxy="disabled")
    on_only = lab.customer("on-only", lab.full_isp, lab.basic)
    entitle(lab, on_only, proxy="enabled")
    before = {c.id: snapshot(lab, c) for c in (off, on, follower, on_only)}
    ledger = lab.ledger()
    for services in (CLASSIC, ALL, ["proxy"], CLASSIC):                                                  # the group is changed again and again
        assert lab.post(f"/api/groups/{lab.vip.id}", {"services": services}).status_code == 200
        assert lab.post(f"/api/groups/{lab.basic.id}", {"services": services}).status_code == 200
    assert lab.services(off)["proxy"]["override"] == "disabled" and lab.services(on_only)["proxy"]["override"] == "enabled"
    assert lab.services(on_only)["proxy"]["entitled"] is True                                            # still Enabled although the group now offers Classic only
    assert lab.services(follower)["proxy"]["entitled"] is False                                          # a follower really follows
    assert {c.id: snapshot(lab, c) for c in (off, on, follower, on_only)} == before and lab.ledger() == ledger


# ------------------------------------------------------------------------------------------------------ the whole ISP: a separate, previewed decision

def test_the_whole_isp_can_be_allowed_only_after_a_preview_and_a_separate_confirmation_and_provisions_nothing(lab):
    a, b = lab.customer("i1", lab.classic_isp, lab.vip), lab.customer("i2", lab.classic_isp, lab.vip)
    basic_member = lab.customer("i3", lab.classic_isp, lab.basic)
    preview = lab.http.get(f"/api/business/isps/{lab.classic_isp.id}/services/preview", headers=lab.auth, params={"family": "proxy"}).json()
    assert preview["would_become_entitled"] == 2 and preview["by_group"] == {"VIP": 2} and preview["provisioning_runs_now"] is False and preview["blocked_by_ancestor"] is None
    assert lab.post(f"/api/business/isps/{lab.classic_isp.id}/services/grant", {"family": "proxy"}).json()["detail"] == "confirm_required"
    assert lab.services(a)["proxy"]["entitled"] is False                                                  # one customer's edit never widens the ISP
    granted = lab.post(f"/api/business/isps/{lab.classic_isp.id}/services/grant", {"family": "proxy", "confirm": True}).json()
    assert granted["granted"] is True and {"vless", "vmess", "trojan", "shadowsocks"} <= set(json.loads(isp_allowed(lab, lab.classic_isp)))
    assert lab.services(a)["proxy"]["entitled"] and lab.services(b)["proxy"]["entitled"] and lab.services(basic_member)["proxy"]["entitled"] is False   # only what the group offers
    assert lab.setup.calls == [] and lab.audits("isp.service.grant") == 1                                 # entitlement only: provisioning is a separate step
    assert lab.post(f"/api/business/isps/{lab.classic_isp.id}/services/grant", {"family": "proxy", "confirm": True}).json()["detail"] == "exception_not_needed"


# ------------------------------------------------------------------------------------------------------ SSH and the registry, N

def test_the_service_registry_offers_ssh_without_widening_an_isp_ceiling(lab):
    catalog = capability_catalog()
    assert [i["id"] for i in catalog["items"]] == ["classic_vpn", "proxy", "wireguard", "ssh"] and catalog["planned"] == []
    served = lab.http.get("/api/business/services", headers=lab.auth).json()
    assert [i["id"] for i in served["items"]] == ["classic_vpn", "proxy", "wireguard", "ssh"] and served["planned"] == []
    c = lab.customer("reg1", lab.full_isp, lab.vip)
    assert lab.services(c)["ssh"]["entitled"] is False
    assert lab.services(c)["ssh"]["isp_allows"] is False


def test_N_service_management_never_touches_attached_or_locally_imported_profiles(lab):
    c = lab.customer("keep1", lab.classic_isp, lab.vip)
    with lab.app.state.sessions() as db:
        before = db.scalar(select(func.count()).select_from(CustomerConfig))
    entitle(lab, c, proxy="enabled", exceptions=["proxy"])
    entitle(lab, c, proxy="inherit")
    with lab.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(CustomerConfig)) == before                  # the manual attachments (and the phone's local profiles, which never reach the server) are not part of this


def test_an_isp_exception_does_not_follow_a_customer_to_another_isp(lab):
    lab.setup.ready = False                                                                                # no panel account is ever created for these two, so they may be moved
    c = lab.customer("mover", lab.classic_isp, lab.vip)
    entitle(lab, c, proxy="enabled", exceptions=["proxy"])
    entitle(lab, c, proxy="inherit")
    moved = lab.post("/api/customers/bulk/reassign", {"ids": [c.id], "reseller_id": lab.full_isp.id, "group_id": lab.vip.id, "confirm": True}).json()
    assert moved["ok"] == 1, moved["results"]
    with lab.app.state.sessions() as db:
        row = db.get(Customer, c.id)
        assert row.reseller_id == lab.full_isp.id and row.service_exceptions is None
    assert lab.audits("customer.service_exception.cleared") == 1
    d = lab.customer("mover2", lab.classic_isp, lab.vip)
    entitle(lab, d, proxy="enabled", exceptions=["proxy"])
    entitle(lab, d, proxy="inherit")
    lab.app.state.bulk.inline = True                                                                       # the job runs in the request, like the bulk tests do
    selection = lab.post("/api/customers/advanced/selection", {"ids": [d.id]}).json()["id"]
    job = lab.post("/api/customers/advanced/bulk/jobs", {"selection_id": selection, "action": "transfer_isp", "params": {"reseller_id": lab.full_isp.id}, "confirm": True}).json()
    assert job["status"] == "completed" and job["succeeded"] == 1, job
    with lab.app.state.sessions() as db:
        assert db.get(Customer, d.id).service_exceptions is None
    assert lab.audits("customer.service_exception.cleared") == 2


def test_item7_the_administrator_and_a_god_create_and_move_customers_with_every_service_and_the_isp_gains_nothing(lab):
    """Item 7 (Owner, 2026-12-14): an Administrator/GOD create in an ISP that does not offer a group's family still gives the customer that family, as an audited
    exception for that one customer; an ISP move keeps every active family; the ISP's own ceiling and its other customers never change."""
    isp_before = isp_allowed(lab, lab.classic_isp)
    made = lab.post("/api/customers", {"reseller_id": lab.classic_isp.id, "group_id": lab.vip.id, "username": "item7a", "password": "pw-item7a"}).json()
    rows = {s["id"]: s for s in lab.http.get(f"/api/business/customers/{made['id']}/entitlements", headers=lab.auth).json()["services"]}
    assert rows["proxy"]["entitled"] and rows["wireguard"]["entitled"] and rows["proxy"]["exception_in_use"]
    assert isp_allowed(lab, lab.classic_isp) == isp_before and lab.audits("customer.service_exception.keep") == 1
    neighbour = lab.customer("item7n", lab.classic_isp, lab.vip)
    assert lab.services(neighbour)["proxy"]["blocker"] == "isp_not_authorized"                          # an ISP customer without its own exception gains nothing
    lab.setup.ready = False
    mover = lab.customer("item7m", lab.full_isp, lab.vip)
    moved = lab.post("/api/customers/bulk/reassign", {"ids": [mover.id], "reseller_id": lab.classic_isp.id, "group_id": lab.vip.id, "confirm": True}).json()
    assert moved["ok"] == 1, moved["results"]
    after = lab.services(mover)
    assert after["proxy"]["entitled"] and after["wireguard"]["entitled"] and after["classic_vpn"]["entitled"]
    assert isp_allowed(lab, lab.classic_isp) == isp_before


def test_item19_service_families_of_a_chunk_run_side_by_side_and_one_failure_never_stops_another(monkeypatch, tmp_path):
    """Item 19 (Owner, 2026-12-14): WireGuard and the proxy panels start together instead of one waiting for the other; each family keeps its own result, a failing
    family does not stop the others, and each customer still gets one audit row and one consistent service state."""
    import threading
    import time
    import tests.test_wireguard as twg
    real = twg.create_app
    monkeypatch.setattr(twg, "create_app", lambda url, *a, **k: real(f"sqlite:///{tmp_path / 'lanes.db'}", *a, **k))   # separate connections per thread
    lab = Lab()
    a, b = lab.customer("lane1", lab.full_isp, lab.vip), lab.customer("lane2", lab.full_isp, lab.vip)
    cs = lab.cs
    cs.parallel_families = True
    seen, guard = [], threading.Lock()

    def slow(name, ok=True):
        def run(system, customer_id, wg_choice, *rest):
            with guard:
                seen.append((name, "start", time.monotonic()))
            time.sleep(0.3)
            with guard:
                seen.append((name, "end", time.monotonic()))
            if not ok:
                raise OSError("panel_unreachable")
            return {"ok": True, "state": "verified"}
        return run
    monkeypatch.setattr(cs, "_proxy", slow("proxy", ok=False))
    monkeypatch.setattr(cs, "_wireguard", slow("wireguard"))
    monkeypatch.setattr(cs, "_classic", slow("classic_vpn"))
    before = lab.audits("customer.services.reconcile")
    started = time.monotonic()
    done = cs.reconcile_many(cs.setup._system_actor(), [a.id, b.id], {"proxy", "wireguard"}, auto=True)
    elapsed = time.monotonic() - started
    assert elapsed < 1.1, elapsed                                                     # sequential would be 4 x 0.3 s = 1.2 s or more
    starts = {}
    for name, kind, t in seen:
        if kind == "start":
            starts.setdefault(name, t)                                                 # each family's first start
    first_end = min(t for _n, kind, t in seen if kind == "end")
    assert starts["wireguard"] < first_end and starts["proxy"] < first_end             # both families started before either finished
    for ident in (a.id, b.id):
        results = {r["family"]: r for r in done[ident]}
        assert set(results) == {"proxy", "wireguard"} and results["wireguard"]["ok"] and not results["proxy"]["ok"]
        with lab.app.state.sessions() as db:
            state = json.loads(db.get(Customer, ident).service_state or "{}")
        assert "proxy" in state and "wireguard" not in state                         # the proxy failure is remembered, the WireGuard success is not lost
    assert lab.audits("customer.services.reconcile") == before + 2
