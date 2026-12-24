"""Bulk Create must fully provision every service the customers are entitled to (production batch `titi001..040`: Classic VPN active, WireGuard and Proxy "pending").

The realistic lab: a group that authorizes Classic VPN + WireGuard + Proxy, an ISP whose ceiling allows all three, the REAL Bulk Create endpoint, two in-memory routers and a
recording Sanaei stand-in. The server-side queue does what the browser's follow-up used to do for ONE customer only. Nothing here touches a real router or panel."""
import json

import pytest
from sqlalchemy import func, select

from ng.models import Customer, WalletLedger, WgPeer, WgPlacement
from tests.test_customer_service_overrides import ALL, Lab, lab  # noqa: F401  (the fixture)


@pytest.fixture
def shop(lab):  # noqa: F811
    """The lab plus a priced group (VIP) and a funded ISP, so Bulk Create charges for real."""
    from ng.models import Group
    with lab.app.state.sessions() as db:
        group = db.get(Group, lab.vip.id)
        group.relative_seconds = 30 * 86400
        db.commit()
    lab.app.state.wallet.configure(lab.owner, currency="IRT", writes_enabled=True, charging_enabled=True)
    lab.app.state.pricing.set_group_price(lab.owner, lab.vip.id, 10)
    lab.app.state.wallet.admin_credit(lab.owner, lab.full_isp.id, 100000, "lab", "synthetic-funding-0001")
    lab.queue = lab.app.state.provisioning
    return lab


def batch(lab, expression="bt{001-012}", key="batch-key-0001", **extra):
    body = {"expression": expression, "reseller_id": lab.full_isp.id, "group_id": lab.vip.id, "password_policy": {"mode": "numeric", "length": 6}, **extra}
    return lab.http.post("/api/customers/batch", headers=lab.auth | {"Idempotency-Key": key}, json=body)


def states(lab, customer_id):
    body = lab.http.get(f"/api/business/customers/{customer_id}/entitlements", headers=lab.auth).json()
    return {s["id"]: s for s in body["services"]}


def usernames(lab, prefix="bt"):
    with lab.app.state.sessions() as db:
        return {c.username: c.id for c in db.scalars(select(Customer).where(Customer.username.like(prefix + "%"))).all()}


def test_bulk_create_queues_then_the_worker_provisions_every_entitled_service(shop):
    lab = shop
    done = batch(lab)
    assert done.status_code == 200, done.text
    assert done.json()["written"] == 12
    ids = usernames(lab)
    assert len(ids) == 12
    # right after Create nothing has run yet: every service says WHY it is not ready (queued), never a bare "pending"
    first = states(lab, next(iter(ids.values())))
    assert first["classic_vpn"]["state"] == "verified"
    assert first["wireguard"]["state"] == "waiting" and first["wireguard"]["detail"] == "queued"
    assert first["proxy"]["state"] == "waiting" and first["proxy"]["detail"] == "queued"
    charged = lab.ledger()
    lab.queue.drain()
    for username, ident in ids.items():
        got = states(lab, ident)
        assert got["wireguard"]["state"] == "verified" and got["proxy"]["state"] == "verified", (username, got)
        assert len(lab.peers(lab.d.visible_customer(lab.owner, ident))) == 1                      # exactly one peer per customer
    assert lab.ledger() == charged                                                                   # provisioning never charges
    # the routers hold the peers, each synced once for the whole chunk
    held = lab.router_peers()
    assert all(len(rows) == 12 for rows in held.values()) and len(held) == 2
    assert len(lab.setup.calls) == 12


def test_the_worker_syncs_each_wireguard_group_once_per_chunk_not_once_per_customer(shop, monkeypatch):
    lab = shop
    batch(lab)
    calls = []
    real = lab.wg_service.sync_group
    monkeypatch.setattr(lab.wg_service, "sync_group", lambda actor, group_id: calls.append(group_id) or real(actor, group_id))
    lab.queue.chunk = 12
    lab.queue.drain()
    assert len(calls) == 1


def test_a_router_that_is_down_is_retried_with_a_back_off_and_then_succeeds_without_duplicates(shop):
    lab = shop
    ident = lab.d.create_customer(lab.owner, lab.full_isp.id, lab.vip.id, "late", "pw-late")
    for router in lab.routers.values():
        router.down = True
    for server in lab.servers:
        lab.routers.setdefault(server["id"], lab.routers.get(server["id"]) or __import__("tests.test_customer_service_overrides", fromlist=["Flaky"]).Flaky())
        lab.routers[server["id"]].down = True
    lab.queue.request_new([ident.id])
    lab.queue.drain()
    got = states(lab, ident.id)["wireguard"]
    assert got["state"] in ("waiting", "backend_unavailable") and got["detail"], got                  # explained, never silent
    # the peer was created once even though the routers did not answer; nothing is rotated by the next attempts
    before = lab.peers(ident)
    assert len(before) == 1
    for router in lab.routers.values():
        router.down = False
    # a person presses Retry: it works now, the SAME peer and key come back
    out = lab.retry(ident, "wireguard").json()
    assert {s["id"]: s["state"] for s in out["services"]}["wireguard"] == "verified"
    assert lab.peers(ident) == before


def test_retry_without_a_family_touches_only_missing_or_failed_services(shop):
    lab = shop
    ident = lab.d.create_customer(lab.owner, lab.full_isp.id, lab.vip.id, "mixed", "pw-mixed")
    assert {r["family"]: r["ok"] for r in lab.retry(ident, "wireguard").json()["results"]} == {"wireguard": True}
    proxy_calls = len(lab.setup.calls)
    out = lab.retry(ident).json()                                                                       # no family: proxy is missing; WireGuard (verified) is left alone (Classic is a no-op)
    assert [r["family"] for r in out["results"]] == ["classic_vpn", "proxy"]
    assert len(lab.setup.calls) == proxy_calls + 1
    again = lab.retry(ident).json()                                                                      # everything verified: no backend is contacted at all
    assert [r["family"] for r in again["results"]] == ["classic_vpn"] and len(lab.setup.calls) == proxy_calls + 1


def test_a_permanent_failure_is_not_retried_by_the_worker_and_says_what_to_fix(shop):
    lab = shop
    loose = lab.d.create_group(lab.owner, "", "Loose", 2, services=ALL, catalog=True)          # no WireGuard group, and two exist -> a person must choose
    from tests.wireguard_fakes import legacy_group
    legacy_group(lab.http, {"name": "second", "subnet": "10.66.6.0/24", "listen_port": 51821, "server_ids": [lab.servers[0]["id"]]})
    lab.http.put(f"/api/groups/{loose.id}/access", headers=lab.auth, json={"reseller_ids": [lab.full_isp.id]})
    lab.app.state.pricing.set_group_price(lab.owner, loose.id, 10)
    ident = lab.d.create_customer(lab.owner, lab.full_isp.id, loose.id, "stuck", "pw-stuck")
    lab.queue.request_new([ident.id])
    lab.queue.drain()
    got = states(lab, ident.id)["wireguard"]
    assert got["state"] == "failed" and got["detail"] == "wireguard_group_choice"
    with lab.app.state.sessions() as db:
        memory = json.loads(db.get(Customer, ident.id).service_state)
    assert memory["wireguard"]["state"] != "waiting"                                                     # never queued again by itself
    assert lab.queue.due(10) == []


def test_the_owner_report_lists_affected_customers_by_cause_and_the_repair_is_scoped_and_confirmed(shop):
    lab = shop
    for n in range(5):                                                                                  # created outside Bulk Create: never queued (like the 6,689 existing customers)
        lab.d.create_customer(lab.owner, lab.full_isp.id, lab.vip.id, f"old{n}", f"pw{n}")
    report = lab.http.get("/api/business/provisioning/report", headers=lab.auth).json()
    assert report["affected_customers"] == 5 and report["families"]["wireguard"]["not_started"] == 5 and report["families"]["proxy"]["not_started"] == 5
    assert {c["state"] for c in report["causes"]} == {"not_started"} and report["causes"][0]["sample"]
    assert lab.queue.due(10) == []                                                                       # the report queued NOTHING
    no_scope = lab.post("/api/business/provisioning/repair", {"confirm": True})
    assert no_scope.status_code == 400 and no_scope.json()["detail"] == "repair_scope_required"
    dry = lab.post("/api/business/provisioning/repair", {"group_id": lab.vip.id, "limit": 3}).json()
    assert dry["matched"] == 3 and dry["queued"] == 0 and lab.queue.due(10) == []                       # without confirm it only lists
    unconfirmed = lab.post("/api/business/provisioning/repair", {"group_id": lab.vip.id, "limit": 3, "confirm": True})
    assert unconfirmed.status_code == 400 and unconfirmed.json()["detail"] == "repair_count_changed" and lab.queue.due(10) == []     # a confirmation must repeat the previewed number
    done = lab.post("/api/business/provisioning/repair", {"group_id": lab.vip.id, "limit": 3, "confirm": True, "confirm_count": 3}).json()
    assert done["queued"] == 3
    lab.queue.drain()
    after = lab.http.get("/api/business/provisioning/report", headers=lab.auth).json()
    assert after["affected_customers"] == 2                                                              # only the three scoped customers were repaired
    assert lab.audits("customer.provisioning.repair") == 1
    full = lab.post("/api/business/provisioning/repair", {"group_id": lab.vip.id}).json()                # no limit at all: the WHOLE scope is matched, never a manual batch
    assert full["matched"] == 2 and full["limit"] is None
    assert lab.post("/api/business/provisioning/repair", {"group_id": lab.vip.id, "confirm": True, "confirm_count": 99}).json()["detail"] == "repair_count_changed"
    assert lab.post("/api/business/provisioning/repair", {"group_id": lab.vip.id, "confirm": True, "confirm_count": 2}).json()["queued"] == 2
    lab.queue.drain()
    assert lab.http.get("/api/business/provisioning/report", headers=lab.auth).json()["affected_customers"] == 0


def test_the_report_and_repair_are_owner_only_and_the_batch_retry_respects_scope(shop):
    lab = shop
    batch(lab, "sc{01-04}")
    lab.queue.drain()
    other = lab.login("isp-admin", lab.classic_isp)
    assert lab.http.get("/api/business/provisioning/report", headers=other).status_code == 403
    assert lab.post("/api/business/provisioning/repair", {"group_id": lab.vip.id, "confirm": True, "confirm_count": 0}, other).status_code == 403
    batch_id = lab.http.get("/api/customers/batches", headers=lab.auth).json()["items"][0]["id"]
    assert lab.http.post(f"/api/customers/batches/{batch_id}/retry-provisioning", headers=other).status_code in (403, 404)
    mine = lab.http.post(f"/api/customers/batches/{batch_id}/retry-provisioning", headers=lab.auth).json()
    assert mine["customers"] == 4 and mine["queued"] == 0 and mine["skipped"] == 4                      # everything is already verified: nothing is touched


def test_a_replayed_batch_never_queues_or_charges_again_and_passwords_are_not_rotated(shop):
    lab = shop
    first = batch(lab, "rp{01-03}", "replay-key-0001", deliver_credentials=True).json()
    lab.queue.drain()
    ledger = lab.ledger()
    peers = {u: lab.peers(lab.d.visible_customer(lab.owner, i)) for u, i in usernames(lab, "rp").items()}
    again = batch(lab, "rp{01-03}", "replay-key-0001", deliver_credentials=True).json()
    assert again["replayed"] and again["items"] == []
    lab.queue.drain()
    assert lab.ledger() == ledger
    assert {u: lab.peers(lab.d.visible_customer(lab.owner, i)) for u, i in usernames(lab, "rp").items()} == peers
    assert first["written"] == 3


def test_a_stale_running_mark_is_queued_again_and_a_queued_customer_survives_a_restart(shop):
    lab = shop
    ident = lab.d.create_customer(lab.owner, lab.full_isp.id, lab.vip.id, "crash", "pw-crash")
    lab.queue.request_new([ident.id])
    lab.cs.mark(ident.id, ["wireguard"], "running")
    from datetime import timedelta
    from ng.timeutil import utcnow
    with lab.app.state.sessions() as db:
        row = db.get(Customer, ident.id)
        memory = json.loads(row.service_state)
        memory["wireguard"]["at"] = (utcnow() - timedelta(minutes=30)).isoformat()
        row.service_state = json.dumps(memory)
        db.commit()
    assert any(i == ident.id for i, _f in lab.queue.due(10))                                             # the dead worker's mark is picked up again
    lab.queue.drain()
    assert states(lab, ident.id)["wireguard"]["state"] == "verified"
    assert len([p for p in lab.peers(ident)]) == 1


def test_the_personal_page_says_what_is_being_prepared_and_never_claims_a_service_that_is_not_ready(shop):
    lab = shop
    batch(lab, "pp{01-02}", "page-key-0001")
    ident = usernames(lab, "pp")["pp01"]
    token = lab.http.post(f"/api/customers/{ident}/portal-link", headers=lab.auth, json={}).json()["path"][3:]

    def page():
        got = lab.http.post("/api/portal/open", json={"token": token, "code": None})
        assert got.status_code == 200
        return got.json()

    before = page()
    assert before["wireguard"] is None and before["proxy"] is None                                       # nothing is claimed ready
    assert {p["family"]: p["state"] for p in before["preparing"]} == {"wireguard": "preparing", "proxy": "preparing"}
    assert "queued" not in json.dumps(before) and "wireguard_group" not in json.dumps(before)             # customers never see internal codes
    lab.queue.drain()
    after = page()
    assert after["wireguard"] and after["wireguard"]["servers"][0]["config"].startswith("[Interface]") and after["wireguard"]["servers"][0]["qr_png_base64"]
    assert "wireguard" not in {p["family"] for p in after["preparing"]}                                  # the SAME link now shows the new service
    assert page()["wireguard"]["servers"][0]["config"] == after["wireguard"]["servers"][0]["config"]      # viewing never regenerates a key


def test_a_service_only_a_person_can_fix_reads_as_unavailable_on_the_customers_page_without_a_code(shop):
    lab = shop
    loose = lab.d.create_group(lab.owner, "", "Loose2", 2, services=ALL, catalog=True)
    from tests.wireguard_fakes import legacy_group
    legacy_group(lab.http, {"name": "other", "subnet": "10.66.7.0/24", "listen_port": 51822, "server_ids": [lab.servers[0]["id"]]})
    lab.http.put(f"/api/groups/{loose.id}/access", headers=lab.auth, json={"reseller_ids": [lab.full_isp.id]})
    lab.app.state.pricing.set_group_price(lab.owner, loose.id, 10)
    ident = lab.d.create_customer(lab.owner, lab.full_isp.id, loose.id, "needsfix", "pw-needsfix")
    lab.queue.request_new([ident.id])
    lab.queue.drain()
    token = lab.http.post(f"/api/customers/{ident.id}/portal-link", headers=lab.auth, json={}).json()["path"][3:]
    body = lab.http.post("/api/portal/open", json={"token": token, "code": None}).json()
    assert {p["family"]: p["state"] for p in body["preparing"]}["wireguard"] == "unavailable" and "wireguard_group_choice" not in json.dumps(body)


def test_a_wireguard_peer_the_routers_have_not_confirmed_is_not_offered_to_the_customer_yet(shop):
    """The queue creates a chunk's peers first and syncs the routers once: in between, a peer exists that no router holds. The page must say "being prepared", not hand out a
    configuration that would not connect."""
    lab = shop
    made = lab.d.create_customer(lab.owner, lab.full_isp.id, lab.vip.id, "midway", "pw-midway")
    lab.cs.mark(made.id, ["wireguard"], "running")
    lab.wg_service.add_peer(lab.cs.setup._system_actor(), lab.wg["id"], "midway", made.id, None, sync=False)        # created, not yet on any router
    token = lab.http.post(f"/api/customers/{made.id}/portal-link", headers=lab.auth, json={}).json()["path"][3:]

    def page():
        return lab.http.post("/api/portal/open", json={"token": token, "code": None}).json()

    midway = page()
    assert midway["wireguard"] is None and any(p["family"] == "wireguard" and p["state"] == "preparing" for p in midway["preparing"])
    lab.wg_service.sync_group(lab.cs.setup._system_actor(), lab.wg["id"])
    ready = page()
    assert ready["wireguard"] and all(s["state"] == "enabled" for s in ready["wireguard"]["servers"]) and ready["wireguard"]["servers"][0]["qr_png_base64"]
