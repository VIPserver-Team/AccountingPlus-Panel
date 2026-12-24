"""Admission control for the families the network cannot refuse (WireGuard peers, Sanaei panel clients): while a customer's allowance (effective Multi-Login) is used up by OTHER connections,
the normal sync leaves that customer's IDLE peers and clients switched off, so they cannot start one more; a live peer or client is never switched off, evidence that is too old frees the
place, and with the setting off nothing changes. SIMULATED: the decision is exercised on the database rows the observation jobs write and on the in-memory router; no router or panel is touched
and nothing here proves anything about a real WireGuard or Xray connection."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.domain import concurrency
from ng.models import ClientIntent, ClientSession, ConcurrencyScope, ConcurrencySettings, Customer, Group, RadiusSession, RasAssignment, RasEndpoint, WgGroup, WgPeer, WgPlacement
from ng.timeutil import utcnow

@pytest.fixture(autouse=True)
def _one_type_rule_off(monkeypatch):
    """These tests pin the Multi-Login controller alone; the one-connection-type rule (ng.domain.exclusive, tests/test_lifecycle.py) is switched off here."""
    import ng.domain.exclusive
    monkeypatch.setattr(ng.domain.exclusive, "enabled", lambda db: False)



class Shop:
    def __init__(self, cap=1):
        self.app = create_app("sqlite://", "radius-token")
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        token = self.http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
        self.admin = {"Authorization": "Bearer " + token}
        protocols = ["sstp", "l2tp", "openvpn", "ikev2", "wireguard", "vless", "vmess", "trojan", "shadowsocks"]
        self.isp = self.http.post("/api/resellers", headers=self.admin, json={"name": "isp", "max_session_cap": 12, "allowed_protocols": protocols}).json()["id"]
        self.group = self.http.post("/api/groups", headers=self.admin, json={"reseller_id": self.isp, "name": "g", "session_cap": cap, "protocols": protocols}).json()["id"]
        self.http.post("/api/customers", headers=self.admin, json={"reseller_id": self.isp, "group_id": self.group, "username": "alice", "password": "alice-secret"})
        with self.app.state.sessions() as db:
            self.cid = db.scalar(select(Customer.id).where(Customer.username == "alice"))
            db.add(WgGroup(id="wgg", name="wg", subnet="10.9.0.0/24", listen_port=51820, public_key="pub", private_ref="ref"))
            db.add(RasEndpoint(id="ep", kind="sanaei", name="panel"))
            db.commit()

    def policy(self, mode="enforce", peer_control="on", select_customer=True, **windows):
        with self.app.state.sessions() as db:
            row = db.get(ConcurrencySettings, "default") or ConcurrencySettings(id="default")
            row.mode, row.scope, row.peer_control = mode, "selected", peer_control
            for key, value in windows.items():
                setattr(row, key, value)
            db.merge(row)
            if select_customer:
                db.merge(ConcurrencyScope(customer_id=self.cid))
            db.commit()

    def peer(self, name="p1", live=False, address="10.9.0.2/32"):
        with self.app.state.sessions() as db:
            db.add(WgPeer(id=name, name=name, group_id="wgg", customer_id=self.cid, public_key="k" + name, private_ref="r", tunnel_address=address, enabled=1, marker="m" + name))
            db.flush()
            db.add(WgPlacement(id="pl" + name, peer_id=name, server_id="s", actual_state="present", handshake_seconds=8 if live else None, observed_at=utcnow() if live else None))
            db.commit()

    def client(self, name="a1", protocol="vless", online=False):
        with self.app.state.sessions() as db:
            db.add(RasAssignment(id=name, endpoint_id="ep", customer_id=self.cid, protocol=protocol, enabled=1, sync_state="ready", online_state="online" if online else "unknown",
                                 last_readback=utcnow()))
            db.commit()

    def radius(self, name="r1", age=5):
        with self.app.state.sessions() as db:
            db.add(RadiusSession(id=name, customer_id=self.cid, nas_id="n", boot_id=1, attempt_key=name, state="open", username="alice", last_event_at=utcnow() - timedelta(seconds=age),
                                 started_at=utcnow() - timedelta(seconds=age), access_protocol="sstp"))
            db.commit()

    def end(self, name="r1"):
        with self.app.state.sessions() as db:
            db.get(RadiusSession, name).state = "closed"
            db.commit()

    def wg_wanted(self, name="p1"):
        with self.app.state.sessions() as db:
            return self.app.state.wireguard._want_enabled(db, db.get(WgPeer, name))

    def panel_wanted(self, name="a1"):
        with self.app.state.sessions() as db:
            customer = db.get(Customer, self.cid)
            return self.app.state.ras.desired_state(db, customer, db.get(Group, customer.group_id), db.get(RasAssignment, name))[0]


@pytest.fixture()
def shop():
    return Shop(cap=1)


def test_with_the_setting_off_nothing_changes_even_when_the_allowance_is_full(shop):
    shop.policy(peer_control="off")
    shop.peer(); shop.client(); shop.radius()
    assert shop.wg_wanted() is True and shop.panel_wanted() is True


def test_with_the_policy_off_or_only_monitoring_nothing_changes(shop):
    shop.peer(); shop.client(); shop.radius()
    shop.policy(mode="off")
    assert shop.wg_wanted() is True and shop.panel_wanted() is True
    shop.policy(mode="monitor")
    assert shop.wg_wanted() is True and shop.panel_wanted() is True


def test_an_idle_client_is_left_off_while_the_allowance_is_full_and_a_wireguard_peer_keeps_its_own_policy(shop):
    shop.policy()
    shop.peer(); shop.client()
    shop.radius()                                                    # the one allowed connection is a Classic session
    assert shop.panel_wanted() is False                              # the panel client is controlled
    assert shop.wg_wanted() is True                                  # WireGuard is not controlled at this stage (it is still COUNTED as a used place)


def test_a_live_peer_or_client_is_never_switched_off_to_make_room(shop):
    shop.policy()
    shop.peer(live=True)
    assert shop.wg_wanted() is True                                  # it IS the connection that uses the allowance
    shop.client(online=True)                                         # a second one is live too (the race the sync cannot prevent): nothing live is kicked
    assert shop.wg_wanted() is True and shop.panel_wanted() is True


def test_an_idle_client_waits_while_a_peer_is_live(shop):
    shop.policy()
    shop.peer(live=True)
    shop.client()
    assert shop.panel_wanted() is False


def test_the_places_come_back_when_the_connection_ends(shop):
    shop.policy()
    shop.peer(); shop.client(); shop.radius()
    assert shop.panel_wanted() is False
    shop.end()
    assert shop.panel_wanted() is True


def test_room_in_a_larger_allowance_keeps_idle_peers_on():
    shop = Shop(cap=2)
    shop.policy()
    shop.peer(); shop.client(); shop.radius()                       # 1 of 2 used
    assert shop.wg_wanted() is True and shop.panel_wanted() is True
    shop.radius("r2")                                                # now 2 of 2
    assert shop.panel_wanted() is False


def test_missing_or_old_evidence_frees_the_place(shop):
    shop.policy(stale_seconds=120)
    shop.peer(); shop.client()
    shop.radius(age=3000)                                            # a session whose Stop never came: silent for 50 minutes
    assert shop.wg_wanted() is True and shop.panel_wanted() is True


def test_a_customer_outside_the_scope_is_not_controlled(shop):
    shop.policy(select_customer=False)
    shop.peer(); shop.client(); shop.radius()
    assert shop.wg_wanted() is True and shop.panel_wanted() is True


def test_a_failure_of_the_policy_never_switches_anything_off(shop, monkeypatch):
    shop.policy()
    shop.peer(); shop.radius()
    from ng.domain import concurrency
    monkeypatch.setattr(concurrency, "occupancy", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("down")))
    assert shop.wg_wanted() is True


def test_the_owner_sees_which_families_are_really_enforced():
    shop = Shop()
    view = shop.http.get("/api/concurrency", headers=shop.admin).json()
    by_id = {row["id"]: row for row in view["families"]}
    assert view["mode"] == "off" and view["peer_control"] == "off" and not any(row["enforced"] for row in by_id.values())
    shop.http.put("/api/concurrency", headers=shop.admin, json={"mode": "enforce", "scope": "selected"})
    by_id = {row["id"]: row for row in shop.http.get("/api/concurrency", headers=shop.admin).json()["families"]}
    assert by_id["classic"]["enforced"] is True and by_id["wireguard"]["enforced"] is False and by_id["proxy"]["enforced"] is False         # the panel is observed only until peer control is on
    shop.http.put("/api/concurrency", headers=shop.admin, json={"mode": "enforce", "scope": "selected", "peer_control": "on"})
    by_id = {row["id"]: row for row in shop.http.get("/api/concurrency", headers=shop.admin).json()["families"]}
    assert by_id["proxy"]["enforced"] is True and by_id["proxy"]["verified"] == "simulated_only"
    assert by_id["wireguard"]["enforced"] is False and by_id["wireguard"]["excluded"] is True and by_id["wireguard"]["method"] == "none"     # not part of the enforcement at this stage
    assert shop.http.put("/api/concurrency", headers=shop.admin, json={"mode": "enforce", "scope": "selected", "peer_control": "maybe"}).status_code == 400


def test_one_app_connection_counts_once_when_the_owner_or_the_controller_looks_without_the_apps_own_service_list(shop):
    """The app hands a panel profile out (an admission), the panel then shows the client online: ONE connection. The admin view and the controller have no app session to take the service list
    from, so the mapping must come from the database, or the admission stays unrecognised (and the connection counts twice) until its hold runs out. Seen on the real system 2026-11-18."""
    shop.policy(peer_control="on")
    shop.client(online=True)
    now = utcnow()
    with shop.app.state.sessions() as db:
        db.add(ClientSession(id="cs", customer_id=shop.cid, access_hash="h", access_until=now + timedelta(hours=1), refresh_until=now + timedelta(days=1), credential_version="v"))
        db.flush()
        db.add(ClientIntent(id="ci", session_id="cs", service_id="px-a1", revision="r", expires_at=now + timedelta(minutes=2), used_at=now - timedelta(seconds=20)))
        db.commit()
    with shop.app.state.sessions() as db:
        assert concurrency.current(db, shop.cid, 2, utcnow())["count"] == 1                    # the admin view: one connection, not two
        assert concurrency.service_protocols(db, shop.cid)["px-a1"] == "vless"
    shop.radius()                                                                              # a real Classic seat is a second connection and still counts
    with shop.app.state.sessions() as db:
        assert concurrency.current(db, shop.cid, 2, utcnow())["count"] == 2
