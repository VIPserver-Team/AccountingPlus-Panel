"""Automatic provisioning (Owner directive 2026-11-21): 100 new customers in a group with Classic VPN + Proxy + WireGuard are provisioned by AccountingPlus itself, with no manual
selection of customers in small batches; partial failures are visible per service and per Proxy engine; a retry touches only what failed; a group-wide change is previewed, then ONE
confirmation processes the whole authorized population; nothing happens to customers nobody asked for.

Synthetic only: the real Bulk Create / queue / progress endpoints, two in-memory routers and a recording Sanaei stand-in. This proves AccountingPlus's own orchestration; it does NOT prove
a real panel or router (those are checked separately on the dedicated test resources and reported as such)."""
import csv
import io
import json

import pytest
from sqlalchemy import select

from ng.models import Customer, RasAssignment, WgPeer
from tests.test_customer_service_overrides import ALL, lab  # noqa: F401  (the fixture)
from tests.test_provisioning_queue import batch, shop, states, usernames  # noqa: F401
from tests.test_service_management import god


def progress(lab, headers=None, **scope):
    return lab.http.get("/api/business/provisioning/progress", headers=headers or lab.auth, params=scope)


def listing(lab, headers=None, **query):
    return lab.http.get("/api/business/provisioning/progress/customers", headers=headers or lab.auth, params=query)


def assignment_ids(lab, customer_id, protocol=None):
    with lab.app.state.sessions() as db:
        query = select(RasAssignment).where(RasAssignment.customer_id == customer_id, RasAssignment.sync_state != "removed")
        return {a.protocol: a.id for a in db.scalars(query).all() if protocol in (None, a.protocol)}


def set_engine(lab, customer_id, protocol, *, ok, error=""):
    with lab.app.state.sessions() as db:
        row = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == customer_id, RasAssignment.protocol == protocol, RasAssignment.sync_state != "removed")).one()
        row.provisioning_state, row.sync_state, row.last_error = ("ready", "synced", "") if ok else ("error", "error", error)
        db.commit()


# ------------------------------------------------------------------------------------------------------ 100 customers, no manual steps

def test_ram001_to_ram100_are_created_and_every_eligible_service_is_provisioned_automatically(shop):
    lab = shop
    made = batch(lab, "ram{001-100}", key="ram-batch-0001")
    assert made.status_code == 200, made.text
    assert made.json()["written"] == 100
    batch_id = made.json()["batch_id"]
    ids = usernames(lab, "ram")
    assert sorted(ids) == [f"ram{i:03d}" for i in range(1, 101)]                                         # exactly 100, no duplicates
    with lab.app.state.sessions() as db:
        rows = db.scalars(select(Customer).where(Customer.username.like("ram%"))).all()
        assert len(rows) == 100 and {(c.reseller_id, c.group_id) for c in rows} == {(lab.full_isp.id, lab.vip.id)}     # the chosen ISP and group, canonical identities
    first = progress(lab, batch_id=batch_id).json()                                                         # the moment after Create: queued by the server, nobody selected anything
    assert first["customers"] == 100 and first["settled"] is False
    assert first["families"]["proxy"]["waiting"] == 100 and first["families"]["wireguard"]["waiting"] == 100
    charged = lab.ledger()
    lab.queue.drain()                                                                                         # the durable worker, internally in chunks of 12
    done = progress(lab, batch_id=batch_id).json()
    assert done["settled"] is True and done["retryable"] == 0
    for family in ("proxy", "wireguard"):
        assert done["families"][family]["entitled"] == 100 and done["families"][family]["verified"] == 100, done["families"][family]
    assert done["engines"]["vless"]["verified"] == 100 and set(done["engines"]) == {"vless", "vmess", "trojan", "shadowsocks"}
    with lab.app.state.sessions() as db:
        assert len(db.scalars(select(WgPeer.id).where(WgPeer.customer_id.in_(list(ids.values())))).all()) == 100      # exactly one peer per customer
    assert all(len(rows) == 100 for rows in lab.router_peers().values()) and len(lab.setup.calls) == 100
    assert lab.ledger() == charged                                                                            # provisioning never charges
    sample = states(lab, ids["ram057"])
    assert sample["classic_vpn"]["state"] == sample["proxy"]["state"] == sample["wireguard"]["state"] == "verified"
    # nothing is created twice: the same Create replayed, the queue asked again, a second drain
    assert batch(lab, "ram{001-100}", key="ram-batch-0001").status_code == 200
    lab.queue.request_new(list(ids.values()))
    lab.queue.drain()
    assert len(lab.setup.calls) == 100 and all(len(rows) == 100 for rows in lab.router_peers().values())
    assert usernames(lab, "ram") == ids
    # the customer's own page now offers the managed WireGuard service
    token = lab.http.post(f"/api/customers/{ids['ram001']}/portal-link", headers=lab.auth, json={}).json()["path"][3:]
    page = lab.http.post("/api/portal/open", json={"token": token, "code": None}).json()
    assert page["wireguard"]["servers"][0]["config"].startswith("[Interface]")                                 # the real generated WireGuard configuration (and QR) is published
    assert page["proxy"] is None and {p["family"] for p in page.get("preparing", [])} <= {"proxy"}            # the stand-in panel stored no subscription link: nothing is invented for Proxy


def test_ram_batch_with_a_down_router_keeps_every_customer_and_the_other_services_and_a_retry_touches_only_what_failed(shop):
    lab = shop
    batch_id = batch(lab, "ram{001-100}", key="ram-batch-0002").json()["batch_id"]
    ids = usernames(lab, "ram")
    for server in lab.servers:                                                                                # both WireGuard routers stop answering
        lab.routers.setdefault(server["id"], lab.routers.get(server["id"]))
        lab.routers[server["id"]].down = True
    lab.queue.drain()
    mid = progress(lab, batch_id=batch_id).json()
    assert mid["customers"] == 100                                                                            # the customers are never lost for a downstream failure
    assert mid["families"]["proxy"]["verified"] == 100                                                        # Proxy and Classic VPN keep their own independent states
    wg = mid["families"]["wireguard"]
    assert wg["verified"] == 0 and wg["waiting"] + wg["backend_unavailable"] + wg["failed"] + wg["partial"] == 100, wg
    assert mid["causes"] and all(c["family"] == "wireguard" for c in mid["causes"] if c["state"] != "verified")
    one = states(lab, ids["ram010"])
    assert one["classic_vpn"]["state"] == "verified" and one["proxy"]["state"] == "verified" and one["wireguard"]["state"] != "verified"
    peers_before = {n: lab.peers(lab.d.visible_customer(lab.owner, i)) for n, i in list(ids.items())[:5]}
    proxy_calls = len(lab.setup.calls)
    proxy_accounts = {i: assignment_ids(lab, i) for i in list(ids.values())[:10]}
    for server in lab.servers:
        lab.routers[server["id"]].down = False
    # ONE confirmation for the whole batch (the number it previewed), not ten at a time
    preview = lab.post("/api/business/provisioning/repair", {"batch_id": batch_id}).json()
    assert preview["matched"] == 100 and preview["limit"] is None and preview["queued"] == 0
    queued = lab.post("/api/business/provisioning/repair", {"batch_id": batch_id, "confirm": True, "confirm_count": preview["matched"]}).json()
    assert queued["queued"] == 100
    lab.queue.drain()
    final = progress(lab, batch_id=batch_id).json()
    assert final["settled"] is True and final["families"]["wireguard"]["verified"] == 100 and final["families"]["proxy"]["verified"] == 100
    assert len(lab.setup.calls) == proxy_calls                                                                # the verified Proxy accounts were NOT touched again
    assert {i: assignment_ids(lab, i) for i in proxy_accounts} == proxy_accounts                              # same panel accounts, same identities
    assert {n: lab.peers(lab.d.visible_customer(lab.owner, ids[n])) for n in peers_before} == peers_before    # same WireGuard peers and keys
    assert all(len(rows) == 100 for rows in lab.router_peers().values())


# ------------------------------------------------------------------------------------------------------ Proxy engines are judged one by one

def test_one_failing_proxy_engine_is_partial_named_and_retried_without_touching_the_others(shop):
    lab = shop
    batch_id = batch(lab, "pe{01-06}", key="pe-batch-0001").json()["batch_id"]
    ids = usernames(lab, "pe")
    lab.queue.drain()
    victims = [ids["pe02"], ids["pe05"]]
    others_before = {i: assignment_ids(lab, i) for i in ids.values()}
    for victim in victims:
        set_engine(lab, victim, "trojan", ok=False, error="client_identity_changed")
    seen = progress(lab, batch_id=batch_id).json()
    proxy = seen["families"]["proxy"]
    assert proxy["verified"] == 4 and proxy["partial"] == 2 and seen["engines"]["trojan"] == {"verified": 4, "failed": 2}
    assert {"family": "proxy", "state": "partial", "code": "client_identity_changed", "count": 2} in seen["causes"]
    bad = listing(lab, batch_id=batch_id, family="proxy", state="partial").json()
    assert bad["total"] == 2 and {r["username"] for r in bad["items"]} == {"pe02", "pe05"}
    engines = bad["items"][0]["services"]["proxy"]["engines"]
    assert engines["trojan"] == {"state": "failed", "code": "client_identity_changed"} and engines["vless"]["state"] == "verified"
    row = lab.services(lab.d.visible_customer(lab.owner, victims[0]))["proxy"]                                 # Customer Edit says the same, never "Verified"
    assert row["state"] == "partial" and row["provisioning"] == "partial" and row["detail"] == "client_identity_changed"
    assert any(t["protocol"] == "trojan" and t["error"] == "client_identity_changed" and "last_sync" in t for t in row["targets"])
    # the engine's account is repaired by the panel; the retry re-checks and the OTHER engines keep their identities
    for victim in victims:
        set_engine(lab, victim, "trojan", ok=True)
    assert lab.post("/api/business/provisioning/repair", {"batch_id": batch_id, "confirm": True, "confirm_count": 0}).json()["queued"] == 0
    healed = progress(lab, batch_id=batch_id).json()
    assert healed["families"]["proxy"]["verified"] == 6 and healed["families"]["proxy"]["partial"] == 0
    assert {i: assignment_ids(lab, i) for i in ids.values()} == others_before


def test_an_entitled_engine_with_no_panel_account_is_not_verified_and_is_listed_as_pending(shop):
    lab = shop
    ident = lab.d.create_customer(lab.owner, lab.full_isp.id, lab.vip.id, "gap1", "pw-gap1")
    lab.queue.request_new([ident.id])
    lab.queue.drain()
    assert lab.services(ident)["proxy"]["state"] == "verified"
    with lab.app.state.sessions() as db:                                                                      # the panel only ever held three of the four engines
        db.delete(db.scalars(select(RasAssignment).where(RasAssignment.customer_id == ident.id, RasAssignment.protocol == "shadowsocks")).one())
        db.commit()
    row = lab.services(ident)["proxy"]
    assert row["state"] == "partial" and {t["protocol"]: t["state"] for t in row["targets"]}["shadowsocks"] == "pending"


# ------------------------------------------------------------------------------------------------------ a group-wide change: preview, ONE confirmation, the whole population

def test_a_group_wide_service_change_is_previewed_then_one_confirmation_provisions_every_authorized_member(shop):
    lab = shop
    from ng.models import Group
    with lab.app.state.sessions() as db:
        db.get(Group, lab.basic.id).relative_seconds = 30 * 86400
        db.commit()
    lab.app.state.pricing.set_group_price(lab.owner, lab.basic.id, 10)
    for isp in (lab.classic_isp,):
        lab.app.state.wallet.admin_credit(lab.owner, isp.id, 100000, "lab", "synthetic-funding-0002")
    members = [lab.customer(f"gw{i:02d}", lab.full_isp, lab.basic) for i in range(40)]
    blocked = lab.customer("gw-blocked", lab.classic_isp, lab.basic)
    kept = lab.customer("gw-off", lab.full_isp, lab.basic)
    lab.post(f"/api/business/customers/{kept.id}/entitlements", {"changes": {"proxy": "disabled"}})
    lab.setup.calls.clear()                                                                                   # (that save reconciled the one customer it was about)
    assert lab.post(f"/api/groups/{lab.basic.id}", {"services": ALL}).status_code == 200                      # saving the group provisions NOTHING by itself
    assert lab.setup.calls == [] and all(lab.peers(m) == [] for m in members)
    preview = lab.post(f"/api/business/groups/{lab.basic.id}/services/preview", {"services": ALL}).json()
    rows = {r["family"]: r for r in preview["families"]}
    assert rows["proxy"]["entitled_after"] == 40 and rows["proxy"]["queue_size"] == 40 and rows["proxy"]["already_provisioned"] == 0
    assert rows["proxy"]["override_kept"] == 1 and rows["proxy"]["isp_blocked"] == 1                           # the explicit Disabled and the ISP-blocked member are counted, not provisioned
    assert rows["proxy"]["backend"]["ready"] is True and rows["wireguard"]["backend"]["ready"] is True
    scan = lab.post("/api/business/provisioning/repair", {"group_id": lab.basic.id, "families": ["proxy", "wireguard"]}).json()
    assert scan["matched"] == 41 and scan["limit"] is None                                                    # 40 members + the one whose WireGuard is still missing (its proxy is its own choice)
    wrong = lab.post("/api/business/provisioning/repair", {"group_id": lab.basic.id, "families": ["proxy", "wireguard"], "confirm": True, "confirm_count": 7})
    assert wrong.status_code == 400 and wrong.json()["detail"] == "repair_count_changed"
    assert lab.setup.calls == []                                                                              # a wrong confirmation did nothing
    ok = lab.post("/api/business/provisioning/repair", {"group_id": lab.basic.id, "families": ["proxy", "wireguard"], "confirm": True, "confirm_count": scan["matched"]}).json()
    assert ok["queued"] == 41
    mid = progress(lab, group_id=lab.basic.id).json()
    assert mid["settled"] is False and mid["families"]["wireguard"]["waiting"] == 41
    lab.queue.drain()
    end = progress(lab, group_id=lab.basic.id).json()
    assert end["settled"] is True and end["families"]["proxy"]["verified"] == 40 and end["families"]["wireguard"]["verified"] == 41
    assert lab.peers(blocked) == [] and lab.services(blocked)["proxy"]["entitled"] is False                    # never provisioned: the ISP does not allow it
    assert lab.services(kept)["proxy"]["state"] == "disabled"                                                  # the customer's own Disabled still wins
    assert lab.audits("customer.provisioning.repair") == 1


def test_an_existing_customer_is_never_provisioned_just_because_the_software_changed(shop):
    lab = shop
    old = [lab.d.create_customer(lab.owner, lab.full_isp.id, lab.vip.id, f"old{i}", f"pw{i}") for i in range(8)]       # like the 6,000+ existing customers
    assert lab.queue.drain()["processed"] == 0 and lab.queue.due(100) == [] and lab.setup.calls == []
    assert all(lab.peers(c) == [] for c in old)
    assert lab.http.get("/api/business/provisioning/report", headers=lab.auth).json()["affected_customers"] == 8      # visible, but queued only by an explicit scoped confirmation


# ------------------------------------------------------------------------------------------------------ one customer: creation and an authorized override

def test_a_single_new_customer_is_provisioned_without_visiting_customer_edit(shop):
    lab = shop
    made = lab.post("/api/customers", {"reseller_id": lab.full_isp.id, "group_id": lab.vip.id, "username": "solo1", "password": "pw-solo1"})
    assert made.status_code == 200, made.text
    ident = made.json()["id"]
    assert states(lab, ident)["wireguard"]["state"] == "waiting"
    lab.queue.drain()
    got = states(lab, ident)
    assert got["wireguard"]["state"] == got["proxy"]["state"] == got["classic_vpn"]["state"] == "verified"


def test_enabling_a_service_for_one_customer_schedules_the_real_backend_automatically(lab):
    c = lab.customer("one-off", lab.classic_isp, lab.vip)
    done = lab.post(f"/api/business/customers/{c.id}/entitlements", {"changes": {"wireguard": "enabled"}, "exceptions": ["wireguard"], "note": "owner"}).json()
    wg = {s["id"]: s for s in done["services"]}["wireguard"]
    assert wg["state"] == "verified" and len(lab.peers(c)) == 1                                               # created by the save itself: nothing pasted, nothing uploaded
    assert lab.setup.calls == [] or lab.setup.calls == [c.id]                                                  # the Proxy engine is asked at most to converge, never to add what is not entitled


# ------------------------------------------------------------------------------------------------------ progress is authorized, summarised and safe to download

def test_progress_authorization_and_the_csv_summary(shop):
    lab = shop
    batch_id = batch(lab, "au{01-05}", key="au-batch-0001").json()["batch_id"]
    ids = usernames(lab, "au")
    lab.queue.drain()
    set_engine(lab, ids["au03"], "vless", ok=False, error="inbound_missing")
    outsider = lab.login("outsider", lab.classic_isp)
    assert progress(lab, headers=outsider, batch_id=batch_id).status_code in (403, 404)                       # another ISP's administrator cannot see this batch
    assert progress(lab, headers=outsider, group_id=lab.vip.id).status_code == 403                             # a group scope is for the Owner / a GOD
    assert progress(lab).status_code == 400 and progress(lab, batch_id=batch_id, group_id=lab.vip.id).status_code == 400    # exactly one scope
    boss = god(lab)
    assert progress(lab, headers=boss, group_id=lab.vip.id).status_code == 200                                 # a GOD is not reduced by a subordinate's missing permissions
    assert progress(lab, headers=boss, batch_id=batch_id).json()["families"]["proxy"]["partial"] == 1
    csv_text = lab.http.get("/api/business/provisioning/progress/export", headers=lab.auth, params={"batch_id": batch_id, "state": "partial"})
    assert csv_text.status_code == 200 and csv_text.headers["content-type"].startswith("text/csv")
    table = list(csv.reader(io.StringIO(csv_text.text.lstrip("﻿"))))
    assert table[0] == ["username", "service", "state", "reason", "engines"] and len(table) == 2
    assert table[1][:4] == ["au03", "proxy", "partial", "inbound_missing"] and "vless=failed (inbound_missing)" in table[1][4]
    body = csv_text.text.lower()
    assert "pw-" not in body and "password" not in body.split("\n", 1)[1]                                      # no secret, no link, no key
    from ng.domain.provisioning import Provisioning
    assert Provisioning._cell("=HYPERLINK(1)") == "'=HYPERLINK(1)" and Provisioning._cell("+1") == "'+1" and Provisioning._cell("ram001") == "ram001"


def test_a_restricted_administrator_cannot_run_or_confirm_a_scoped_job(shop):
    lab = shop
    batch_id = batch(lab, "rs{01-03}", key="rs-batch-0001").json()["batch_id"]
    other = lab.login("ordinary", lab.classic_isp)
    assert lab.post("/api/business/provisioning/repair", {"batch_id": batch_id, "confirm": True, "confirm_count": 0}, other).status_code == 403
    assert lab.post("/api/business/provisioning/repair", {"group_id": lab.vip.id}, other).status_code == 403
    assert listing(lab, headers=other, group_id=lab.vip.id).status_code == 403
    assert lab.queue.due(10)                                                                                  # the queued follow-up of the three new customers is untouched


def test_a_god_previews_confirms_retries_and_inspects_a_group_wide_job_like_the_owner(shop):
    lab = shop
    for i in range(6):
        lab.d.create_customer(lab.owner, lab.full_isp.id, lab.vip.id, f"gd{i}", f"pw-gd{i}")                  # created outside Bulk Create: nothing is queued yet
    boss = god(lab)
    scan = lab.post("/api/business/provisioning/repair", {"group_id": lab.vip.id}, boss).json()
    assert scan["matched"] == 6 and scan["limit"] is None and scan["queued"] == 0                              # the preview needs no list of customers and no limit
    done = lab.post("/api/business/provisioning/repair", {"group_id": lab.vip.id, "confirm": True, "confirm_count": 6}, boss)
    assert done.status_code == 200 and done.json()["queued"] == 6
    lab.queue.drain()
    ok = progress(lab, headers=boss, group_id=lab.vip.id).json()
    assert ok["families"]["wireguard"]["verified"] == 6 and ok["families"]["proxy"]["verified"] == 6 and ok["settled"] is True
    with lab.app.state.sessions() as db:
        victim = db.scalars(select(Customer).where(Customer.username == "gd3")).one().id
    set_engine(lab, victim, "vmess", ok=False, error="inbound_missing")                                          # a backend-specific error the GOD can inspect and retry
    seen = listing(lab, headers=boss, group_id=lab.vip.id, family="proxy", state="partial").json()
    assert [r["username"] for r in seen["items"]] == ["gd3"] and seen["items"][0]["services"]["proxy"]["engines"]["vmess"] == {"state": "failed", "code": "inbound_missing"}
    retry = lab.post("/api/business/provisioning/repair", {"group_id": lab.vip.id, "families": ["proxy"], "confirm": True, "confirm_count": 1}, boss).json()
    assert retry["queued"] == 1 and lab.audits("customer.provisioning.repair") == 2
