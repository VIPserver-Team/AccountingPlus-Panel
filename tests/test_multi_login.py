"""Global Multi-Login (ng.domain.concurrency): off by default, monitor writes what it would refuse, enforce refuses the EXTRA connection only and never kicks an existing one. The allowance
is the customer's effective Multi-Login (override, else group, tightened by the ISP ceiling) shared by every protocol: Classic RADIUS sessions, WireGuard peers, panel accounts and the app's
own admissions are counted together, each once, against 1 / 2 / 4 / 10.

Simulated here: RADIUS runs through the real admission path with a real SQL store; WireGuard and panel presence are the rows the observation jobs write (no router or panel is contacted);
nothing in this file proves anything about a real tunnel."""
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from ng.api.app import create_app
from ng.domain import concurrency
from ng.models import (AuditEvent, ClientIntent, ClientSession, ConcurrencyScope, ConcurrencySettings, Customer, RadiusSession, RasAssignment, RasEndpoint,
                       WgPeer, WgPlacement)
from ng.timeutil import utcnow


@pytest.fixture(autouse=True)
def _one_family_rule_off(monkeypatch):
    """These tests pin the Multi-Login count across families alone; the one-family rule has its own tests (test_lifecycle, test_native_radius_parity)."""
    import ng.domain.exclusive
    monkeypatch.setattr(ng.domain.exclusive, "enabled", lambda db: False)


RADIUS = {"X-NG-Radius-Token": "radius-token"}


class Site:
    """A one-reseller site with an ISP ceiling of 12; `make` gives a customer a group whose Multi-Login is the number asked for, so every refusal below is the effective cap's."""

    def __init__(self, default_cap=2):
        self.app = create_app("sqlite://", "radius-token")
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        token = self.http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
        self.admin = {"Authorization": "Bearer " + token}
        self.reseller = self.http.post("/api/resellers", headers=self.admin, json={"name": "root", "max_session_cap": 12, "allowed_protocols": ["openvpn", "sstp", "l2tp", "ikev2"]}).json()["id"]
        self.groups = {}
        for name in ("alice", "bob"):
            self.make(name, default_cap)
        self.http.post("/api/nas", headers=self.admin, json={"name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10", "shared_secret": "nextgen-radius-secret"})
        self.counter = 0

    def make(self, name, cap, override=None):
        if cap not in self.groups:
            self.groups[cap] = self.http.post("/api/groups", headers=self.admin, json={"reseller_id": self.reseller, "name": f"cap{cap}", "session_cap": cap,
                                                                                       "protocols": ["openvpn", "sstp", "l2tp", "ikev2"]}).json()["id"]
        made = self.http.post("/api/customers", headers=self.admin, json={"reseller_id": self.reseller, "group_id": self.groups[cap], "username": name, "password": name + "-password"})
        assert made.status_code == 200, made.text
        if override is not None:
            self.override(name, override)

    def override(self, name, value):
        with self.app.state.sessions() as db:
            db.scalar(select(Customer).where(Customer.username == name)).session_cap_override = value
            db.commit()

    def cid(self, name="alice"):
        with self.app.state.sessions() as db:
            return db.scalar(select(Customer.id).where(Customer.username == name))

    def policy(self, mode="off", scope="selected", **windows):
        with self.app.state.sessions() as db:
            row = db.get(ConcurrencySettings, "default") or ConcurrencySettings(id="default")
            row.mode, row.scope = mode, scope
            for key, value in windows.items():
                setattr(row, key, value)
            db.merge(row)
            db.commit()

    def select(self, *names):
        with self.app.state.sessions() as db:
            for name in names:
                db.merge(ConcurrencyScope(customer_id=self.cid(name)))
            db.commit()

    def login(self, name="alice", station=None, protocol="sstp"):
        self.counter += 1
        n = str(self.counter)
        return self.http.post("/internal/radius/authorize", headers=RADIUS, json={
            "username": name, "auth_type": "pap", "nas_ip": "203.0.113.10", "password": name + "-password", "acct_session_id": "s" + n,
            "calling_station_id": station or ("198.51.100." + n), "authenticator_hex": "a" + n, "protocol": protocol}).json()

    def start(self, reply, session_id, name="alice"):
        return self.http.post("/internal/radius/accounting", headers=RADIUS, json={
            "status": "Start", "username": name, "nas_ip": "203.0.113.10", "acct_session_id": session_id, "event_timestamp": utcnow().isoformat(),
            "class_id": reply["class"], "packet_id": 1, "authenticator_hex": "start" + session_id}).json()

    def stop(self, reply, session_id, name="alice"):
        return self.http.post("/internal/radius/accounting", headers=RADIUS, json={
            "status": "Stop", "username": name, "nas_ip": "203.0.113.10", "acct_session_id": session_id, "event_timestamp": utcnow().isoformat(),
            "class_id": reply["class"], "packet_id": 9, "authenticator_hex": "stop" + session_id}).json()

    def audit(self, action):
        with self.app.state.sessions() as db:
            return [row for row in db.scalars(select(AuditEvent).where(AuditEvent.action == action)).all()]

    _wg = 0

    def counter_wg(self):
        self._wg += 1
        return self._wg

    def wireguard(self, name="alice", handshake=20, observed_ago=5, enabled=1, index=0):
        key = f"{name}{index}"
        number = self.counter_wg()
        with self.app.state.sessions() as db:
            peer = WgPeer(id="p" + key, name=key, group_id="g" + str(index), customer_id=self.cid(name), public_key="k" + key, private_ref="r", tunnel_address=f"10.{number // 250}.0.{number % 250 + 2}/32", enabled=enabled, marker="m" + key)
            db.add(peer)
            db.flush()
            db.add(WgPlacement(id="pl" + key, peer_id=peer.id, server_id="s", actual_state="present", handshake_seconds=handshake, observed_at=utcnow() - timedelta(seconds=observed_ago)))
            db.commit()

    def panel(self, name="alice", state="online", read_ago=5, protocol="vless", index=0):
        key = f"{name}{index}"
        with self.app.state.sessions() as db:
            db.add(RasEndpoint(id="e" + key, kind="sanaei", name="panel-" + key))
            db.flush()
            db.add(RasAssignment(id="a" + key, endpoint_id="e" + key, customer_id=self.cid(name), protocol=protocol, online_state=state, sync_state="ready",
                                 last_readback=utcnow() - timedelta(seconds=read_ago)))
            db.commit()


@pytest.fixture()
def site():
    return Site()


PROXIES = ["vless", "vmess", "trojan", "shadowsocks"]


def accept(reply):
    return reply["decision"] == "accept"


# ---- off and monitor never refuse anybody

def test_it_is_off_by_default_and_changes_nothing(site):
    site.select("alice")
    site.wireguard()                                                          # one connection already in use elsewhere
    assert accept(site.login()) and accept(site.login())                      # cap 2: the RADIUS engine's own rule is all that applies
    assert site.audit("concurrency.would_deny") == [] and site.audit("concurrency.denied") == []


def test_monitor_admits_and_records_what_it_would_have_refused(site):
    site.policy("monitor")
    site.select("alice")
    site.wireguard()                                                          # 1 of 2 used by WireGuard
    first, second = site.login(), site.login()                                # the second one would be the third connection
    assert accept(first) and accept(second)
    events = site.audit("concurrency.would_deny")
    assert len(events) == 1 and '"channel": "radius"' in events[0].detail and '"mode": "monitor"' in events[0].detail and '"active": 2' in events[0].detail and '"maximum": 2' in events[0].detail
    assert site.audit("concurrency.denied") == []


# ---- the allowance is the effective Multi-Login, shared by every family

@pytest.mark.parametrize("cap", [1, 2, 4, 10])
def test_the_allowance_is_shared_across_every_family(site, cap):
    """Multi-Login 1 / 2 / 4 / 10: exactly `cap` connections of any mix are admitted, the next one is refused, and nothing already connected is touched."""
    name = f"user{cap}"
    site.make(name, cap)
    site.policy("enforce")
    site.select(name)
    wireguard = {1: 0, 2: 1, 4: 1, 10: 3}[cap]
    proxy = {1: 0, 2: 0, 4: 1, 10: 2}[cap]
    radius = cap - wireguard - proxy
    for index in range(wireguard):
        site.wireguard(name, index=index)
    for index in range(proxy):
        site.panel(name, protocol=PROXIES[index], index=index)
    replies = []
    for index in range(radius):
        reply = site.login(name)
        assert accept(reply), f"connection {index + 1} of {cap} must be admitted: {reply}"
        site.start(reply, "s" + str(site.counter), name)
        replies.append(reply)
    refused = site.login(name)
    assert refused["decision"] == "reject", f"the connection after {cap} must be refused"
    assert refused["reason"] == ("concurrency_limit_reached" if wireguard + proxy else "session_cap")        # with RADIUS alone the engine's own cap says it
    with site.app.state.sessions() as db:
        rows = db.scalars(select(RadiusSession).where(RadiusSession.customer_id == site.cid(name))).all()
        assert len(rows) == radius and all(row.state == "open" for row in rows)                            # nobody was kicked to make room
    if wireguard + proxy:
        denied = site.audit("concurrency.denied")
        assert len(denied) == 1 and f'"active": {cap}' in denied[0].detail and f'"maximum": {cap}' in denied[0].detail


def test_enforce_refuses_only_the_extra_connection_and_leaves_the_others_alone(site):
    site.policy("enforce")
    site.select("alice")
    site.wireguard()
    first = site.login(station="198.51.100.1")
    site.start(first, "s1")
    second = site.login(station="198.51.100.2")
    assert second["decision"] == "reject" and second["reason"] == "concurrency_limit_reached"
    with site.app.state.sessions() as db:
        rows = db.scalars(select(RadiusSession)).all()
        assert len(rows) == 1 and rows[0].state == "open"                                     # the first connection is exactly as it was
    assert len(site.audit("concurrency.denied")) == 1


def test_after_one_connection_ends_the_customer_connects_again(site):
    site.policy("enforce")
    site.select("alice")
    site.wireguard()
    first = site.login(station="198.51.100.1")
    site.start(first, "s1")
    assert site.login(station="198.51.100.2")["decision"] == "reject"
    site.stop(first, "s1")
    assert accept(site.login(station="198.51.100.3"))


def test_a_customer_override_replaces_the_group_value_and_clearing_it_restores_inheritance(site):
    site.make("carol", 4)
    site.policy("enforce")
    site.select("carol")
    site.wireguard("carol")
    site.panel("carol", protocol="trojan")
    assert accept(site.login("carol"))                                        # group 4: wg + panel + this = 3
    site.override("carol", 3)                                                 # an explicit override of 3 (here: the cap now already holds 3)
    assert site.login("carol")["decision"] == "reject"
    site.override("carol", None)                                              # back to the group's 4
    assert accept(site.login("carol"))


def test_two_unrelated_customers_connect_at_the_same_time(site):
    site.policy("enforce", scope="all")
    assert accept(site.login("alice")) and accept(site.login("bob"))


def test_only_the_selected_customers_are_held_to_the_policy(site):
    site.policy("enforce")                      # scope: selected
    site.select("alice")
    site.wireguard("alice"); site.wireguard("bob")
    assert accept(site.login("alice")) and site.login("alice")["decision"] == "reject"
    assert accept(site.login("bob")) and accept(site.login("bob"))            # not selected: the RADIUS cap (2) alone rules


def test_a_simultaneous_race_admits_exactly_the_allowance():
    """The policy runs INSIDE the admission transaction (`admit(extra_gate=...)`), under the same lock as the cap, so simultaneous logins cannot both take the last place. The engine's own
    store is used with a gate that applies the allowance to its seats (a real PostgreSQL race of the SQL path is in test_postgres_concurrency.py, which needs a PostgreSQL server)."""
    from datetime import datetime, timezone
    from ng.domain.policy import AdmissionPolicy
    from ng.sessions.engine import admit
    from ng.sessions.memory import MemoryStore
    now = datetime(2026, 11, 18, 12, 0, tzinfo=timezone.utc)
    store = MemoryStore()
    store.boots["nas"] = 1
    policy = AdmissionPolicy("cust", True, None, session_cap=10)                      # the engine's own cap would let ten through
    allowance, others = 3, 1                                                          # the effective Multi-Login is 3 and one WireGuard connection is already live

    def once(index):
        gate = lambda: "concurrency_limit_reached" if store.count_holding("cust") + others >= allowance else None
        return admit(store, policy, "nas", "alice", f"k{index}", str(index), 1, now, extra_gate=gate).ok

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(once, range(12)))
    assert results.count(True) == allowance - others and store.count_holding("cust") == allowance - others


# ---- one connection is never counted twice

def _admission(site, name, protocol_service, seconds_ago=10):
    """A profile the app handed out `seconds_ago` seconds ago (a connection about to appear)."""
    with site.app.state.sessions() as db:
        customer = site.cid(name)
        tag = f"{name}{protocol_service}{seconds_ago}"
        session = ClientSession(id="cs" + tag[:28], customer_id=customer, access_hash="h" + tag, access_until=utcnow() + timedelta(hours=1), refresh_until=utcnow() + timedelta(days=1),
                                credential_version="v1", platform="android", app_version="2", device_name="d", created_at=utcnow(), last_seen_at=utcnow())
        db.add(session)
        db.flush()
        db.add(ClientIntent(id=("ci" + tag)[:32], session_id=session.id, service_id=protocol_service, revision="r", expires_at=utcnow() + timedelta(minutes=1),
                            used_at=utcnow() - timedelta(seconds=seconds_ago)))
        db.commit()


def test_a_profile_and_the_session_it_produced_are_one_connection(site):
    """The app was given an SSTP profile 10 s ago and the phone connected: that is ONE connection, not a pending admission plus a RADIUS seat."""
    _admission(site, "alice", "sstp-main", 10)
    reply = site.login(protocol="sstp")                                       # the session the admission produced (it started AFTER the profile was handed out)
    site.start(reply, "s1")
    with site.app.state.sessions() as db:
        settings = concurrency.load(db)
        counted = concurrency.occupancy(db, site.cid("alice"), utcnow(), settings, channel="status", protocols_by_service={"sstp-main": "sstp"})
        assert len(counted) == 1 and counted[0].kind == "radius"


def test_an_admission_that_has_not_appeared_yet_still_holds_a_place(site):
    _admission(site, "alice", "sstp-main", 10)
    with site.app.state.sessions() as db:
        counted = concurrency.occupancy(db, site.cid("alice"), utcnow(), concurrency.load(db), channel="status", protocols_by_service={"sstp-main": "sstp"})
        assert [item.kind for item in counted] == ["app_admission"]


def test_two_phones_two_admissions_and_one_session_count_two(site):
    _admission(site, "alice", "sstp-main", 20)
    _admission(site, "alice", "ovpn-main", 15)
    reply = site.login(protocol="sstp")
    site.start(reply, "s1")
    with site.app.state.sessions() as db:
        counted = concurrency.occupancy(db, site.cid("alice"), utcnow(), concurrency.load(db), channel="status", protocols_by_service={"sstp-main": "sstp", "ovpn-main": "openvpn"})
        assert sorted(item.kind for item in counted) == ["app_admission", "radius"]


# ---- cross-protocol evidence

def test_a_live_wireguard_peer_uses_one_place(site):
    site.make("dora", 1)
    site.policy("enforce")
    site.select("dora")
    site.wireguard("dora", handshake=20, observed_ago=5)
    refused = site.login("dora")
    assert refused["decision"] == "reject"
    denied = site.audit("concurrency.denied")
    assert len(denied) == 1 and '"kind": "wireguard"' in denied[0].detail


def test_a_panel_account_that_is_online_uses_one_place(site):
    site.make("emil", 1)
    site.policy("enforce")
    site.select("emil")
    site.panel("emil", state="online", read_ago=5, protocol="trojan")
    assert site.login("emil")["decision"] == "reject"


def test_the_same_wireguard_peer_on_two_devices_is_one_connection(site):
    """A reused WireGuard configuration is one peer; nothing in the handshake tells two devices apart, so it is counted once (documented limitation: needs distinct peers per device)."""
    site.make("fred", 2)
    site.policy("enforce")
    site.select("fred")
    site.wireguard("fred", handshake=5)                                       # one peer, however many devices use its key
    assert accept(site.login("fred")) and site.login("fred")["decision"] == "reject"       # 1 (peer) + 1 (radius) = 2 of 2


def test_stale_or_unknown_evidence_is_not_evidence(site):
    site.make("gina", 1); site.make("hank", 1)
    site.policy("enforce")
    site.select("gina", "hank")
    site.wireguard("gina", handshake=900, observed_ago=5)                     # shook hands a quarter of an hour ago: gone
    site.panel("hank", state="idle_unproven", read_ago=5)                     # the panel only knows it was seen a while ago
    assert accept(site.login("gina"))
    assert accept(site.login("hank"))


def test_evidence_read_long_ago_is_not_used(site):
    site.make("ivan", 1)
    site.policy("enforce", evidence_seconds=120)
    site.select("ivan")
    site.wireguard("ivan", handshake=10, observed_ago=900)                    # the router was last read 15 minutes ago: nothing says the peer is in use now
    assert accept(site.login("ivan"))


def test_a_disabled_wireguard_peer_does_not_count(site):
    site.make("jade", 1)
    site.policy("enforce")
    site.select("jade")
    site.wireguard("jade", handshake=10, observed_ago=5, enabled=0)
    assert accept(site.login("jade"))


def test_a_session_whose_stop_never_came_stops_counting_after_the_stale_window(site):
    """Missing Accounting-Stop: the old record keeps its own RADIUS seat (the session engine never treats silence as a disconnection) but this policy does not call it live forever."""
    site.make("kira", 2)
    site.policy("enforce", stale_seconds=120)
    site.select("kira")
    site.wireguard("kira")
    first = site.login("kira")                                                # wg (1) + this (1) = 2 of 2 would be full
    site.start(first, "s1", "kira")
    with site.app.state.sessions() as db:
        db.scalar(select(RadiusSession)).last_event_at = utcnow() - timedelta(seconds=3000)
        db.commit()
    assert accept(site.login("kira"))                                         # the stale record is not counted: wg (1) + this = 2 < ... admitted


# ---- failure handling

def test_a_failure_of_the_policy_never_refuses_a_login(site, monkeypatch):
    site.make("lena", 1)
    site.policy("enforce")
    site.select("lena")
    site.wireguard("lena")

    def boom(*_args, **_kwargs):
        raise RuntimeError("evidence source exploded")
    monkeypatch.setattr(concurrency, "evaluate", boom)
    assert accept(site.login("lena"))


def test_nothing_about_the_customer_changes(site):
    site.policy("enforce")
    site.select("alice")
    site.wireguard()
    with site.app.state.sessions() as db:
        before = db.execute(select(Customer.password_hash, Customer.status, Customer.group_id, Customer.session_cap_override, Customer.bytes_in).where(Customer.username == "alice")).one()
    site.login()
    site.login()
    with site.app.state.sessions() as db:
        assert db.execute(select(Customer.password_hash, Customer.status, Customer.group_id, Customer.session_cap_override, Customer.bytes_in).where(Customer.username == "alice")).one() == before


# ---- recovery and reconnects

def test_the_policy_and_the_sessions_survive_a_restart(tmp_path):
    """A new process over the same database: the policy row, the open session and the WireGuard reading are what the next login meets."""
    url = "sqlite:///" + str(tmp_path / "ng.db")
    first = create_app(url, "radius-token", config_dir=tmp_path)
    http = TestClient(first)
    first.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    admin = {"Authorization": "Bearer " + token}
    reseller = http.post("/api/resellers", headers=admin, json={"name": "root", "max_session_cap": 4, "allowed_protocols": ["sstp"]}).json()
    group = http.post("/api/groups", headers=admin, json={"reseller_id": reseller["id"], "name": "two", "session_cap": 2, "protocols": ["sstp"]}).json()
    http.post("/api/customers", headers=admin, json={"reseller_id": reseller["id"], "group_id": group["id"], "username": "alice", "password": "alice-password"})
    http.post("/api/nas", headers=admin, json={"name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10", "shared_secret": "nextgen-radius-secret"})
    http.put("/api/concurrency", headers=admin, json={"mode": "enforce", "scope": "selected"})
    http.put("/api/concurrency/scope", headers=admin, json={"add": ["alice"], "remove": []})

    def login(client, n):
        return client.post("/internal/radius/authorize", headers=RADIUS, json={"username": "alice", "auth_type": "pap", "nas_ip": "203.0.113.10", "password": "alice-password",
                                                                                "acct_session_id": "s" + n, "calling_station_id": "198.51.100." + n, "authenticator_hex": "a" + n, "protocol": "sstp"}).json()
    accepted = login(http, "1")
    assert accepted["decision"] == "accept"
    http.post("/internal/radius/accounting", headers=RADIUS, json={"status": "Start", "username": "alice", "nas_ip": "203.0.113.10", "acct_session_id": "s1",
                                                                    "event_timestamp": utcnow().isoformat(), "class_id": accepted["class"], "packet_id": 1, "authenticator_hex": "st"})
    with first.state.sessions() as db:                                        # a second connection, over WireGuard, as the observation job left it
        customer = db.scalar(select(Customer).where(Customer.username == "alice"))
        peer = WgPeer(id="pw", name="w", group_id="g", customer_id=customer.id, public_key="k", private_ref="r", tunnel_address="10.0.0.2/32", enabled=1, marker="mw")
        db.add(peer)
        db.flush()
        db.add(WgPlacement(id="plw", peer_id=peer.id, server_id="s", actual_state="present", handshake_seconds=10, observed_at=utcnow()))
        db.commit()
    first.state.engine.dispose() if hasattr(first.state, "engine") else None
    second = create_app(url, "radius-token", config_dir=tmp_path)                       # "the backend restarted"
    again = login(TestClient(second), "2")
    assert again["decision"] == "reject" and again["reason"] == "concurrency_limit_reached"


def test_the_same_station_reconnecting_over_a_silent_session_is_not_refused(site):
    """A network handoff or a quick reconnect: the old seat went quiet (`uncertain`) and the same station comes back. The session engine replaces that seat; the policy does not count it."""
    site.make("mona", 1)
    site.policy("enforce")
    site.select("mona")
    first = site.login("mona", station="198.51.100.77")
    site.start(first, "s1", "mona")
    with site.app.state.sessions() as db:
        db.scalar(select(RadiusSession)).state = "uncertain"
        db.commit()
    assert accept(site.login("mona", station="198.51.100.77"))                           # same station: replaces its own quiet seat


def test_a_different_station_is_still_refused_while_the_silent_session_is_fresh(site):
    site.make("nora", 1)
    site.policy("enforce")
    site.select("nora")
    first = site.login("nora", station="198.51.100.77")
    site.start(first, "s1", "nora")
    with site.app.state.sessions() as db:
        db.scalar(select(RadiusSession)).state = "uncertain"
        db.commit()
    assert site.login("nora", station="198.51.100.88")["decision"] == "reject"          # a quiet session is not proof that it is gone


def test_scoped_remote_identity_is_revoked_when_classic_has_the_slot(site):
    from ng.models import OpsJob

    site.make("pilot", 1)
    assert site.login("pilot")["decision"] == "accept"  # Classic has a seat before either remote identity is observed.
    site.policy("enforce", peer_control="on")
    site.select("pilot", "bob")
    site.wireguard("pilot")
    site.panel("pilot")
    site.wireguard("bob")
    other_customer = site.cid("bob")
    with site.app.state.sessions() as db:
        peer = db.get(WgPeer, "ppilot0")
        peer.scoped_router_id = "router"
        scope = {"customer_ids": [peer.customer_id], "peer_ids": [peer.id], "panel_ids": ["epilot0"],
                 "router_ids": ["router"], "nas_ids": ["classic"]}
        job = db.get(OpsJob, "concurrency_control")
        job.enabled, job.scope_json = 1, json.dumps(scope)
        assert concurrency.capacity_denies(db, peer.customer_id, 1, utcnow(), "wireguard", peer.id)
        assert concurrency.capacity_denies(db, peer.customer_id, 1, utcnow(), "proxy", "epilot0:pilot")
        assert not concurrency.capacity_denies(db, other_customer, 1, utcnow(), "wireguard", "pbob0")

        # Restoring group allowance to two preserves the observed WireGuard client during a race.
        assert not concurrency.capacity_denies(db, peer.customer_id, 2, utcnow(), "wireguard", peer.id)
        assert concurrency.capacity_denies(db, peer.customer_id, 2, utcnow(), "proxy", "epilot0:pilot")

        # Disabled wireguard must not occupy the customer's slot even if RouterOS returns an old handshake.
        placement = db.get(WgPlacement, "plpilot0")
        placement.actual_state = "disabled"
        assert not concurrency.wireguard_evidence(db, peer.customer_id, utcnow(), 180)

        # A stale panel reading and a closed Classic session leave capacity for a reconnect.
        db.get(RasAssignment, "apilot0").last_readback = utcnow() - timedelta(seconds=181)
        session = db.scalar(select(RadiusSession).where(RadiusSession.customer_id == peer.customer_id))
        session.state = "closed"
        assert not concurrency.capacity_denies(db, peer.customer_id, 1, utcnow(), "wireguard", peer.id)
        assert not concurrency.capacity_denies(db, peer.customer_id, 1, utcnow(), "proxy", "epilot0:pilot")
