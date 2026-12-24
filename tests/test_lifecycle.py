"""Lock / expiry on WireGuard and Proxy backends, one connection type at a time, cleanup 3 days after expiry, WireGuard + Proxy connection history. Disposable database, no remote."""
import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.domain.exclusive import login_refused, off_families, switched_off
from ng.models import Group, LifecycleState, Nas, PresenceEvent, RadiusSession, RasAssignment, RasEndpoint, Reseller, WgGroup, WgMember, WgPeer, WgPlacement, WgServer
from ng.ops.lifecycle import Lifecycle
from ng.timeutil import utcnow


w_ok = [True]


@pytest.fixture
def w():
    w_ok[0] = True
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    d = app.state.directory
    d.create_admin("owner", "owner-password", "owner")
    owner = d.actor(http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"])
    isp = d.create_reseller(owner, "A", None, 4, ["sstp", "vless"]).id
    group = d.create_group(owner, isp, "g", 1, ["sstp", "vless"]).id
    cust = d.create_customer(owner, isp, group, "life01", "Passw0rd!x", expires_at=utcnow() + timedelta(days=5))
    with app.state.sessions() as db:
        db.add(RasEndpoint(id="e1", kind="sanaei", name="panel"))
        db.add(RasAssignment(id="a1", endpoint_id="e1", customer_id=cust.id, protocol="vless", sync_state="synced", remote_id="r1"))
        db.commit()
    calls = []
    ops = app.state.ops
    ops.setup = type("S", (), {"provision_customer": lambda self, actor, cid: calls.append(("converge", cid))})()
    ops.wireguard = None
    ops.ras = type("R", (), {"tick_customer": lambda self, actor, endpoint, cid: calls.append(("converge", cid)) or {"ok": w_ok[0]}})()
    return app, owner, cust, ops, calls


def test_lock_and_expiry_reach_the_backends_once_and_cleanup_after_three_days(w, monkeypatch):
    app, owner, cust, ops, calls = w
    job = Lifecycle(ops)
    job.run(owner)
    assert calls == []                                            # first sight of an allowed customer: the last save already applied it
    job.run(owner)
    assert calls == []                                            # nothing changed: nothing done
    app.state.directory.update_customer(owner, cust.id, status="disabled")
    job.run(owner)
    assert calls == [("converge", cust.id)]                       # locked: converged (clients off)
    app.state.directory.update_customer(owner, cust.id, status="active")
    app.state.directory.update_customer(owner, cust.id, expires_at=utcnow() - timedelta(days=4))
    removed = []
    from ng.domain import customer_removal
    monkeypatch.setattr(customer_removal.CustomerRemoval, "_remove_peers", lambda self, a, cid: removed.append(("wg", cid)) or [])
    monkeypatch.setattr(customer_removal.CustomerRemoval, "_remove_panel_accounts", lambda self, a, cid: removed.append(("panel", cid)) or [])
    job.run(owner)
    assert removed == [("wg", cust.id), ("panel", cust.id)]
    with app.state.sessions() as db:
        assert db.get(LifecycleState, cust.id).cleaned_at is not None
        assert db.get(type(cust), cust.id) is not None             # the customer and his Classic credentials stay


def test_one_type_at_a_time_and_presence_history(w):
    app, owner, cust, ops, calls = w
    with app.state.sessions() as db:
        a = db.get(RasAssignment, "a1")
        a.online_state, a.last_readback = "online", utcnow()
        db.commit()
        assert switched_off(db, cust.id, "wireguard") and not switched_off(db, cust.id, "proxy")     # live on proxy: WireGuard goes off, proxy is never cut
        assert login_refused(db, cust.id)                                                             # and a Classic VPN login is refused
    Lifecycle(ops).run(owner)
    with app.state.sessions() as db:
        event = db.query(PresenceEvent).one()
        assert event.family == "proxy" and event.ended_at is None
        a = db.get(RasAssignment, "a1")
        a.online_state = "offline"
        db.commit()
    Lifecycle(ops).run(owner)
    with app.state.sessions() as db:
        assert db.query(PresenceEvent).one().ended_at is not None


def _classic(cust, started, last):
    return RadiusSession(id=uuid.uuid4().hex, customer_id=cust.id, nas_id="n1", boot_id=1, attempt_key=uuid.uuid4().hex, state="open", username=cust.username, started_at=started, last_event_at=last,
                         acct_session_id="s1")


def test_the_first_family_stays_and_only_a_proven_overlap_cuts_the_later_one(w):
    """Both got in during the presence delay. An old handshake of a connection the customer has just left must never cut the new one."""
    app, owner, cust, ops, calls = w
    now = utcnow()
    with app.state.sessions() as db:
        db.add(Nas(id="n1", name="n", radius_source_address="10.0.0.1", management_address="10.0.0.1", secret_ref="x", boot_id=1, accounting_seen_boot=0))
        a = db.get(RasAssignment, "a1")
        a.online_state, a.last_readback = "online", now - timedelta(seconds=5)
        db.add(PresenceEvent(id="p1", customer_id=cust.id, family="proxy", started_at=now - timedelta(minutes=20), last_seen=now))
        session = _classic(cust, now - timedelta(seconds=60), now)
        db.add(session)
        db.commit()
        assert off_families(db, cust.id, now) == {"wireguard"}                      # the panel's 90 s window may be from before the switch: nobody is cut
        session.started_at = now - timedelta(minutes=10)
        db.commit()
        assert off_families(db, cust.id, now) == {"wireguard", "classic_vpn"}       # proxy first, and in use after Classic started: Classic is the later one
        session.started_at = now - timedelta(minutes=40)
        db.commit()
        assert off_families(db, cust.id, now) == {"wireguard", "proxy"}             # Classic first: the proxy client goes off
        assert not login_refused(db, cust.id, now)                                  # a second Classic device is the session cap's question, not this rule's


def test_a_failed_router_or_panel_is_not_recorded_as_done_and_a_renewal_brings_backends_back(w, monkeypatch):
    app, owner, cust, ops, calls = w
    job = Lifecycle(ops)
    job.run(owner)
    app.state.directory.update_customer(owner, cust.id, status="disabled")
    w_ok[0] = False
    assert job.run(owner)["failures"] == 1 and job.run(owner)["failures"] == 1       # tried again every minute
    w_ok[0] = True
    assert job.run(owner)["converged"] == 1
    queued = []
    ops.provisioning = type("P", (), {"request_new": lambda self, ids: queued.extend(ids)})()
    with app.state.sessions() as db:
        db.get(LifecycleState, cust.id).cleaned_at = utcnow()
        db.get(RasAssignment, "a1").sync_state = "removed"
        db.commit()
    app.state.directory.update_customer(owner, cust.id, status="active")
    job.run(owner)
    assert queued == [cust.id]
    with app.state.sessions() as db:
        assert db.get(LifecycleState, cust.id).cleaned_at is None


def test_one_customers_peer_is_switched_with_one_write_per_router_not_a_group_sync(w):
    app, owner, cust, ops, calls = w
    service = app.state.wireguard
    with app.state.sessions() as db:
        customer = db.get(type(cust), cust.id)
        db.get(Reseller, customer.reseller_id).allowed_protocols = '["sstp", "vless", "wireguard"]'
        db.get(Group, customer.group_id).protocols = '["sstp", "vless", "wireguard"]'
        db.add(WgGroup(id="wg", name="wg", subnet="10.9.0.0/24", listen_port=51820, public_key="k", private_ref="r", enabled=1))
        for sid in ("s1", "s2"):
            db.add(WgServer(id=sid, name=sid, marker="m-" + sid, interface_name="wg-a", endpoint="e", listen_port=51820, ssh_target="t", status="ready", write_approved_at=utcnow()))
            db.add(WgMember(id="m" + sid, group_id="wg", server_id=sid))
            db.add(WgPlacement(id="p" + sid, peer_id="peer", server_id=sid, actual_state="enabled"))
        db.add(WgPeer(id="peer", name="life01", group_id="wg", customer_id=cust.id, public_key="K", private_ref="r", tunnel_address="10.9.0.2", enabled=1, marker="mk"))
        db.commit()
    writes = []

    class Router:
        def __init__(self, server): self.server = server
        def set_peer_enabled(self, spec, enabled):
            if self.server.id == broken[0]: raise ValueError("router_unreachable")
            writes.append((self.server.id, spec["marker"], enabled))
    broken = [None]
    service.router_for = Router
    assert service.switch_customer(owner, cust.id) and writes == [("s1", "mk", True), ("s2", "mk", True)]
    app.state.directory.update_customer(owner, cust.id, status="disabled")
    writes.clear()
    broken[0] = "s1"
    assert not service.switch_customer(owner, cust.id) and writes == [("s2", "mk", False)]          # the other router is still done; the failure is reported
    with app.state.sessions() as db:
        assert (db.get(WgPlacement, "ps1").actual_state, db.get(WgPlacement, "ps2").actual_state) == ("enabled", "disabled")
