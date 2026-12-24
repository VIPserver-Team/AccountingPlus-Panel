"""The read-only quota / expiry / status enforcement preview for Sanaei, Shahan and WireGuard (Owner request 2026-11-30): it reports what a sync WOULD switch off or on, from the same functions the sync
uses, changes nothing and talks to nothing. Synthetic customers, placements and peers; no panel, no router."""
import uuid
from datetime import timedelta

import pytest
from sqlalchemy import func, select, update

from ng.models import AuditEvent, Customer, OpsRun, RasAssignment, RasEndpoint, WgGroup, WgMember, WgPeer, WgPlacement, WgServer
from ng.timeutil import utcnow
from tests.test_service_model_security import World

GB = 1024 ** 3


class Lab(World):
    def __init__(self):
        super().__init__()
        self.isp = self.post("/api/resellers", {"name": "px-isp", "parent_id": self.main, "max_session_cap": 4, "max_customers": None, "allowed_protocols": ["sstp", "vless", "wireguard"]}).json()["id"]
        self.group = self.post("/api/groups", {"reseller_id": self.isp, "name": "px-group", "session_cap": 2, "traffic_quota_bytes": 10 * GB, "protocols": ["sstp", "vless", "wireguard"]}).json()["id"]
        self.customers = {}
        for name in ("fine", "expired", "over", "disabled"):
            made = self.post("/api/customers", {"reseller_id": self.isp, "group_id": self.group, "username": "px-" + name, "password": "pw-" + name})
            assert made.status_code == 200, made.text
            self.customers[name] = made.json()["id"]
        self.db(lambda db: db.execute(update(Customer).where(Customer.username == "px-expired").values(expires_at=utcnow() - timedelta(days=2))))
        self.db(lambda db: db.execute(update(Customer).where(Customer.username == "px-over").values(bytes_in=11 * GB)))
        self.db(lambda db: db.execute(update(Customer).where(Customer.username == "px-disabled").values(status="disabled")))
        self.panel = uuid.uuid4().hex
        wg_group, wg_server = uuid.uuid4().hex, uuid.uuid4().hex

        def seed(db):
            db.add(RasEndpoint(id=self.panel, kind="sanaei", name="px-panel", endpoint="https://8.8.8.8:2053/p/", status="unverified", qualification="unverified", created_at=utcnow()))
            db.add(WgGroup(id=wg_group, name="px-wg", subnet="10.77.0.0/24", listen_port=51820, public_key="k" * 44, private_ref="r", created_at=utcnow()))
            db.add(WgServer(id=wg_server, name="px-router", ssh_target="x@192.0.2.1", endpoint="192.0.2.1", status="ready", interface_name="wg-px", listen_port=51820, marker="m", created_at=utcnow()))
            db.add(WgMember(id=uuid.uuid4().hex, group_id=wg_group, server_id=wg_server, active=1))
            for n, (name, ident) in enumerate(self.customers.items(), 2):
                db.add(RasAssignment(id=uuid.uuid4().hex, endpoint_id=self.panel, customer_id=ident, protocol="vless", enabled=1, sync_state="ready", provisioning_state="ready", created_at=utcnow()))
                peer = uuid.uuid4().hex
                db.add(WgPeer(id=peer, name="peer-" + name, group_id=wg_group, customer_id=ident, public_key=f"pk{n}" * 10, private_ref="r", tunnel_address=f"10.77.0.{n}", enabled=1, marker="mk-" + name,
                              created_at=utcnow()))
                db.flush()
                db.add(WgPlacement(id=uuid.uuid4().hex, peer_id=peer, server_id=wg_server, actual_state="enabled", observed_at=utcnow() - timedelta(minutes=5)))
        self.db(seed)

    def db(self, fn):
        with self.app.state.sessions() as db:
            result = fn(db)
            db.commit()
            return result

    def get(self, path, auth=None):
        return self.http.get(path, headers=auth or self.owner)


@pytest.fixture()
def lab():
    return Lab()


def reasons(block):
    return {item["customer"]: item["reason"] for item in block["items"]}


def test_it_lists_who_a_run_would_switch_off_and_why_for_both_families(lab):
    got = lab.get("/api/ops/enforcement-preview")
    assert got.status_code == 200
    body = got.json()
    assert body["read_only"] is True
    assert reasons(body["proxy"]) == {"px-expired": "expired", "px-over": "quota_exhausted", "px-disabled": "disabled"}
    assert body["proxy"]["summary"]["total"] == 4 and body["proxy"]["summary"]["wanted_off"] == 3 and body["proxy"]["summary"]["reasons"] == {"expired": 1, "quota_exhausted": 1, "disabled": 1}
    assert reasons(body["wireguard"]) == {"px-expired": "expired", "px-over": "quota_exhausted", "px-disabled": "disabled"}
    wg = body["wireguard"]["summary"]
    assert wg["would_switch_off"] == 3 and wg["in_sync"] == 1 and wg["would_switch_on"] == 0 and wg["never_observed"] == 0
    assert {item["change"] for item in body["wireguard"]["items"]} == {"would_switch_off"} and all(item["present"] == "on" and not item["stale"] for item in body["wireguard"]["items"])
    assert "px-fine" not in reasons(body["proxy"]) and "px-fine" not in reasons(body["wireguard"])


def test_a_peer_already_off_or_never_seen_is_reported_as_such_and_a_wanted_on_peer_that_is_off_would_switch_on(lab):
    def tweak(db):
        for name, state, seen in (("peer-expired", "disabled", utcnow() - timedelta(hours=3)), ("peer-fine", "disabled", utcnow()), ("peer-over", "enabled", None)):
            peer = db.scalar(select(WgPeer).where(WgPeer.name == name))
            placement = db.scalar(select(WgPlacement).where(WgPlacement.peer_id == peer.id))
            placement.actual_state, placement.observed_at = state, seen
    lab.db(tweak)
    wg = lab.get("/api/ops/enforcement-preview").json()["wireguard"]
    by = {item["customer"]: item for item in wg["items"]}
    assert "px-expired" not in by                                                   # wanted off and already off: nothing to do
    assert by["px-fine"]["change"] == "would_switch_on" and by["px-fine"]["wanted"] == "on"
    assert by["px-over"]["present"] == "unknown" and by["px-over"]["change"] == "unknown"
    assert wg["summary"]["never_observed"] == 1
    assert by["px-disabled"]["change"] == "would_switch_off"


def test_it_uses_the_same_decision_as_the_sync(lab):
    ras, wireguard = lab.app.state.ras, lab.app.state.wireguard
    with lab.app.state.sessions() as db:
        for item in db.scalars(select(RasAssignment)).all():
            customer = db.get(Customer, item.customer_id)
            group = customer and db.get(__import__("ng.models", fromlist=["Group"]).Group, customer.group_id)
            wanted, expiry = ras.desired_state(db, customer, group, item)
            why_wanted, _, why = ras.desired_state_why(db, customer, group, item)
            assert wanted == why_wanted and (wanted == (why == ""))
        for peer in db.scalars(select(WgPeer)).all():
            assert wireguard._want_enabled(db, peer) == wireguard._want_why(db, peer)[0]


def test_it_changes_nothing_and_leaves_no_trace(lab):
    def counts(db):
        return [db.scalar(select(func.count()).select_from(table)) for table in (AuditEvent, OpsRun, RasAssignment, WgPlacement, WgPeer, Customer)]
    before = lab.db(counts)
    snap = lab.db(lambda db: [(r.id, r.sync_state, r.last_readback, r.sync_revision) for r in db.scalars(select(RasAssignment)).all()] +
                  [(p.id, p.actual_state, p.observed_at) for p in db.scalars(select(WgPlacement)).all()])
    for _ in range(3):
        assert lab.get("/api/ops/enforcement-preview?limit=2").status_code == 200
    assert lab.db(counts) == before
    assert lab.db(lambda db: [(r.id, r.sync_state, r.last_readback, r.sync_revision) for r in db.scalars(select(RasAssignment)).all()] +
                  [(p.id, p.actual_state, p.observed_at) for p in db.scalars(select(WgPlacement)).all()]) == snap


def test_it_is_the_owners_alone_and_says_what_is_switched_off(lab):
    _, isp_admin = lab.admin("ispadmin", "reseller_admin", lab.isp, grants=["customers.read", "ops.read", "ras.read", "servers.read"])
    assert lab.get("/api/ops/enforcement-preview", isp_admin).status_code == 403
    assert lab.http.get("/api/ops/enforcement-preview").status_code == 401
    body = lab.get("/api/ops/enforcement-preview").json()
    jobs = {job["name"]: job for job in body["jobs"]}
    assert jobs["ras_reconcile"]["enabled"] is False and jobs["wireguard_reconcile"]["enabled"] is False and jobs["ras_reconcile"]["last_status"] == "never"
    codes = {w["code"] for w in body["warnings"]}
    assert "enforcement_jobs_off" in codes and "many_off" not in codes                 # four items: below the size where a warning is meaningful
    lab.db(lambda db: db.execute(update(__import__("ng.models", fromlist=["OpsJob"]).OpsJob).where(__import__("ng.models", fromlist=["OpsJob"]).OpsJob.name == "ras_reconcile").values(enabled=1)))
    assert "enforcement_jobs_off" not in {w["code"] for w in lab.get("/api/ops/enforcement-preview").json()["warnings"]}


def test_the_item_list_is_bounded_but_the_counts_are_complete(lab):
    body = lab.get("/api/ops/enforcement-preview?limit=1").json()
    assert len(body["proxy"]["items"]) == 1 and body["proxy"]["summary"]["wanted_off"] == 3 and body["proxy"]["summary"]["shown"] == 1
    assert len(body["wireguard"]["items"]) == 1 and body["wireguard"]["summary"]["would_switch_off"] == 3
