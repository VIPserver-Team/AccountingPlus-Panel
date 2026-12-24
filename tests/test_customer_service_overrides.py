"""Per-customer services (Classic VPN / WireGuard / Proxy) and the `protocol_excluded` bug of customer `ramin33`.

The production shape is reproduced exactly: a catalog group (VIP) that offers all three families and maps to a WireGuard group, used by an ISP whose OWN ceiling is
Classic VPN only. The group list says "WireGuard" (it is computed against the group's home ISP), the customer's real entitlement says no (it is computed against the
customer's ISP), and the WireGuard engine, correctly, refuses with `protocol_excluded`. Fixed here: ONE entitlement function for every consumer, an explicit
Inherit / Enabled / Disabled per family and a retry that finishes only what is missing. Fakes only: two in-memory routers and a recording Sanaei setup."""
import json

import pytest
from sqlalchemy import func, select

from ng.models import AuditEvent, Customer, WalletLedger, WgPeer, WgPlacement
from ng.wireguard.router import MemoryRouter
from tests.test_wireguard import approve, client
from tests.wireguard_fakes import legacy_group

ALL = ["classic_vpn", "proxy", "wireguard"]
CLASSIC = ["classic_vpn"]


class Flaky(MemoryRouter):
    """A router that can be unreachable."""

    down = False

    def identity(self):
        if self.down:
            raise ValueError("router_unreachable")
        return super().identity()


class FakeSetup:
    """A recording stand-in for the Sanaei provisioning: it keeps one ready panel account per entitled proxy engine (rows, no panel); the real engine is exercised by the
    managed-panel test at the end."""

    def __init__(self, real, sessions, endpoint_id):
        self.real, self.sessions, self.endpoint_id, self.calls, self.fail, self.ready = real, sessions, endpoint_id, [], None, True

    def _system_actor(self):
        return self.real._system_actor()

    def provision_customer(self, actor, customer_id):
        from ng.business.services import effective_protocols
        from ng.models import Group, RasAssignment
        import uuid
        self.calls.append(customer_id)
        if self.fail:
            return {"ok": False, "customer_id": customer_id, "servers": [{"endpoint": "p1", "added": [], "removed": [], "moved": [], "errors": [self.fail], "ok": False}]}
        added, removed = [], []
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            wanted = effective_protocols(db, customer, db.get(Group, customer.group_id)) & {"vless", "vmess", "trojan", "shadowsocks"} if self.ready else set()
            have = {a.protocol: a for a in db.scalars(select(RasAssignment).where(RasAssignment.customer_id == customer_id, RasAssignment.sync_state != "removed")).all()}
            for protocol in sorted(wanted - set(have)):
                db.add(RasAssignment(id=uuid.uuid4().hex, endpoint_id=self.endpoint_id, customer_id=customer_id, protocol=protocol, enabled=1, sync_state="synced",
                                     remote_email=customer.username, remote_id="", provisioning_state="ready", online_state="unknown", bytes_in=0, bytes_out=0,
                                     last_error="", sync_revision=0, inbound_ref="1"))
                added.append(protocol)
            for protocol in sorted(set(have) - wanted):
                have[protocol].sync_state, have[protocol].provisioning_state, have[protocol].enabled = "removed", "removed", 0
                removed.append(protocol)
            db.commit()
        return {"ok": True, "customer_id": customer_id, "servers": [{"endpoint": "p1", "added": added, "removed": removed, "moved": [], "errors": [], "ok": True}] if self.ready else []}


class Lab:
    def __init__(self):
        self.http, self.auth, self.routers = client()
        self.app = self.http.app
        self.d = self.app.state.directory
        self.cs = self.app.state.customer_services
        self.wg_service = self.app.state.wireguard
        self.wg_service.router_for = lambda server: self.routers.setdefault(server.id, Flaky())
        endpoint = self.post("/api/ras", {"kind": "sanaei", "name": "p1", "endpoint": "https://p1.example", "username": "panel", "password": "panel-secret"}).json()["id"]
        self.setup = FakeSetup(self.app.state.setup, self.app.state.sessions, endpoint)
        self.cs.setup = self.setup
        with self.app.state.sessions() as db:
            from ng.models import Admin
            self.owner = db.scalar(select(Admin).where(Admin.username == "owner"))
            db.expunge(self.owner)
        self.servers = [self.post("/api/wireguard/servers", {"name": n, "ssh_target": n + ".example", "endpoint": "203.0.113." + str(10 + i), "listen_port": 51820}).json()
                        for i, n in enumerate(("r1", "r2"))]
        for server in self.servers:
            approve(self.http, self.auth, server)
        self.wg = legacy_group(self.http, {"name": "main", "subnet": "10.66.5.0/24", "listen_port": 51820, "server_ids": [s["id"] for s in self.servers]})
        self.home = self.d.create_reseller(self.owner, "Home", None, 10, services=ALL)             # the group's home ISP: unrestricted
        self.classic_isp = self.d.create_reseller(self.owner, "RaminLike", None, 10, services=CLASSIC)
        self.full_isp = self.d.create_reseller(self.owner, "Full", None, 10, services=ALL)
        self.vip = self.d.create_group(self.owner, "", "VIP", 2, services=ALL, catalog=True, wireguard_group_id=self.wg["id"])
        self.basic = self.d.create_group(self.owner, "", "Basic", 2, services=CLASSIC, catalog=True, wireguard_group_id=self.wg["id"])
        self.wg_only = self.d.create_group(self.owner, "", "WGonly", 2, services=["wireguard"], catalog=True, wireguard_group_id=self.wg["id"])
        self.proxy_only = self.d.create_group(self.owner, "", "ProxyOnly", 2, services=["proxy"], catalog=True)
        for group in (self.vip, self.basic, self.wg_only, self.proxy_only):
            assert self.http.put(f"/api/groups/{group.id}/access", headers=self.auth, json={"reseller_ids": [self.home.id, self.classic_isp.id, self.full_isp.id]}).status_code == 200

    # -- helpers
    def post(self, path, body=None, headers=None):
        return self.http.post(path, headers=headers or self.auth, json=body or {})

    def customer(self, name, isp=None, group=None):
        made = self.d.create_customer(self.owner, (isp or self.full_isp).id, (group or self.vip).id, name, "pw-" + name)
        with self.app.state.sessions() as db:          # an existing ISP customer like the imported ramin33: none of the per-customer exceptions an Administrator create records (item 7 has its own test)
            row = db.get(Customer, made.id)
            row.service_overrides = row.service_exceptions = None
            db.commit()
        return made

    def entitlements(self, customer, headers=None):
        return self.http.get(f"/api/business/customers/{customer.id}/entitlements", headers=headers or self.auth)

    def apply(self, customer, headers=None, wireguard_group_id=None, **changes):
        return self.post(f"/api/business/customers/{customer.id}/entitlements", {"changes": changes, "wireguard_group_id": wireguard_group_id}, headers)

    def retry(self, customer, family=None, headers=None):
        return self.post(f"/api/business/customers/{customer.id}/entitlements/retry", {"family": family}, headers)

    def services(self, customer, headers=None):
        body = self.entitlements(customer, headers).json()
        return {s["id"]: s for s in body["services"]}

    def preview(self, isp, group):
        return self.http.get("/api/business/entitlements/preview", headers=self.auth, params={"reseller_id": isp.id, "group_id": group.id}).json()

    def peers(self, customer):
        with self.app.state.sessions() as db:
            return [(p.id, p.group_id, p.public_key, p.tunnel_address, p.policy_state, bool(p.enabled)) for p in db.scalars(select(WgPeer).where(WgPeer.customer_id == customer.id)).all()]

    def router_peers(self):
        return {sid: sorted((p["comment"], p["disabled"]) for p in r.peers) for sid, r in self.routers.items()}

    def row(self, customer):
        with self.app.state.sessions() as db:
            row = db.get(Customer, customer.id)
            return row.status, row.group_id, row.reseller_id, row.expires_at, row.service_overrides, row.service_state

    def ledger(self):
        with self.app.state.sessions() as db:
            return db.scalar(select(func.count()).select_from(WalletLedger))

    def audits(self, action):
        with self.app.state.sessions() as db:
            return len(db.scalars(select(AuditEvent).where(AuditEvent.action == action)).all())

    def login(self, name, isp, grants=()):
        self.d.create_admin(name, name + "-pw", "reseller_admin", isp.id)
        token = self.http.post("/api/login", json={"username": name, "password": name + "-pw"}).json()["token"]
        return {"Authorization": "Bearer " + token}


@pytest.fixture
def lab(monkeypatch):
    return Lab()


# ------------------------------------------------------------------------------------------------------ the exact production bug

def test_the_bug_is_reproduced_exactly_group_says_wireguard_the_customers_isp_does_not_and_the_engine_refuses(lab):
    ramin33 = lab.customer("ramin33", lab.classic_isp, lab.vip)
    listed = next(g for g in lab.http.get("/api/groups", headers=lab.auth).json()["items"] if g["name"] == "VIP")
    assert "wireguard" in listed["effective_services"]                                            # what the old form trusted: the group against its HOME ISP
    shown = lab.entitlements(ramin33).json()
    assert [s["id"] for s in shown["services"] if s["entitled"]] == ["classic_vpn"]               # the customer's real entitlement: against ITS ISP
    wg = {s["id"]: s for s in shown["services"]}["wireguard"]
    assert (wg["group_offers"], wg["isp_allows"], wg["entitled"], wg["blocker"]) == (True, False, False, "isp_not_authorized")
    refused = lab.post("/api/wireguard/peers", {"group_id": lab.wg["id"], "name": "ramin33", "customer_id": ramin33.id})
    assert refused.status_code == 400 and refused.json()["detail"] == "protocol_excluded"        # the exact message of production
    assert lab.peers(ramin33) == [] and lab.router_peers() == {s["id"]: [] for s in lab.servers}


def test_the_create_form_asks_the_same_function_as_the_engines_so_it_no_longer_offers_what_would_be_refused(lab):
    classic_side = lab.preview(lab.classic_isp, lab.vip)
    assert classic_side["services"] == ["classic_vpn"] and classic_side["group"] == "VIP" and classic_side["wireguard_group_id"] == lab.wg["id"]
    blocked = {f["id"]: f for f in classic_side["families"]}
    assert blocked["wireguard"]["blocker"] == "isp_not_authorized" and blocked["proxy"]["blocker"] == "isp_not_authorized"
    assert lab.preview(lab.full_isp, lab.vip)["services"] == ["classic_vpn", "proxy", "wireguard"]
    assert lab.preview(lab.full_isp, lab.basic)["services"] == ["classic_vpn"]
    assert {f["id"]: f["blocker"] for f in lab.preview(lab.full_isp, lab.basic)["families"]}["wireguard"] == "group_excludes"


# ------------------------------------------------------------------------------------------------------ creation with each service set

def test_classic_only_customer_gets_no_peer_and_no_panel_account(lab):
    c = lab.customer("classic-only", lab.full_isp, lab.basic)
    out = lab.retry(c).json()
    assert [r["family"] for r in out["results"]] == ["classic_vpn", "proxy", "wireguard"]
    states = {s["id"]: s["state"] for s in out["services"]}
    assert states == {"classic_vpn": "verified", "proxy": "disabled", "wireguard": "disabled", "ssh": "disabled"}
    assert lab.peers(c) == [] and lab.setup.calls == [c.id]                                       # the panel engine is asked to converge (it removes nothing here), never to add


def test_wireguard_only_customer_gets_one_peer_on_every_router_of_its_group(lab):
    c = lab.customer("wg-only", lab.full_isp, lab.wg_only)
    out = lab.retry(c).json()
    wg = {s["id"]: s for s in out["services"]}["wireguard"]
    assert wg["state"] == "verified" and [t["state"] for t in wg["targets"]] == ["enabled", "enabled"] and {t["name"] for t in wg["targets"]} == {"r1", "r2"}
    assert len(lab.peers(c)) == 1 and all(v == [("acctplus-wg:" + lab.peers(c)[0][0], "false")] for v in lab.router_peers().values())


def test_proxy_only_customer_is_provisioned_through_the_existing_panel_engine(lab):
    c = lab.customer("proxy-only", lab.full_isp, lab.proxy_only)
    out = lab.retry(c).json()
    proxy = next(r for r in out["results"] if r["family"] == "proxy")
    assert proxy["state"] == "verified"
    assert lab.setup.calls == [c.id] and lab.peers(c) == []


def test_a_customer_of_the_full_group_in_a_full_isp_gets_all_three(lab):
    c = lab.customer("all-three", lab.full_isp, lab.vip)
    out = lab.retry(c).json()
    assert {s["id"]: s["entitled"] for s in out["services"]} == {
        "classic_vpn": True, "proxy": True, "wireguard": True, "ssh": False,
    }
    assert next(s for s in out["services"] if s["id"] == "wireguard")["state"] == "verified" and len(lab.peers(c)) == 1


# ------------------------------------------------------------------------------------------------------ overrides: the group is the default, the customer wins

def test_customer_override_adds_wireguard_without_touching_the_group_or_other_customers(lab):
    std = lab.d.create_group(lab.owner, "", "Std", 2, services=["classic_vpn", "proxy"], catalog=True, wireguard_group_id=lab.wg["id"])
    lab.http.put(f"/api/groups/{std.id}/access", headers=lab.auth, json={"reseller_ids": [lab.full_isp.id]})
    ramin, other = lab.customer("ramin33", lab.full_isp, std), lab.customer("other", lab.full_isp, std)
    assert lab.services(ramin)["wireguard"]["entitled"] is False and lab.services(ramin)["wireguard"]["blocker"] == "group_excludes"
    out = lab.apply(ramin, wireguard="enabled", proxy="enabled")
    assert out.status_code == 200, out.text
    body = out.json()
    shown = {s["id"]: s for s in body["services"]}
    assert shown["wireguard"]["override"] == "enabled" and shown["wireguard"]["entitled"] and shown["wireguard"]["state"] == "verified"
    assert shown["classic_vpn"]["override"] == "inherit" and shown["proxy"]["override"] == "enabled"
    assert lab.services(other)["wireguard"]["entitled"] is False and lab.peers(other) == [] and lab.row(other)[4:] == (None, None)       # nobody else changed
    group_now = next(g for g in lab.http.get("/api/groups", headers=lab.auth).json()["items"] if g["name"] == "Std")
    assert "wireguard" not in group_now["effective_services"]                                    # the shared group was not modified
    with lab.app.state.sessions() as db:
        from ng.business.services import effective_protocols
        from ng.models import Group
        assert "wireguard" in effective_protocols(db, db.get(Customer, ramin.id), db.get(Group, std.id))     # the one function the engines use agrees


def test_group_exclusions_and_isp_ceilings_hold_when_there_is_no_authorized_override(lab):
    c = lab.customer("c1", lab.full_isp, lab.basic)
    refused = lab.post("/api/wireguard/peers", {"group_id": lab.wg["id"], "name": "c1", "customer_id": c.id})
    assert refused.status_code == 400 and refused.json()["detail"] == "protocol_excluded"      # the group does not offer it and nobody asked
    ramin = lab.customer("ramin33", lab.classic_isp, lab.vip)
    too_far = lab.apply(ramin, wireguard="enabled")
    assert too_far.status_code == 400 and too_far.json()["detail"] == "isp_not_authorized"       # even the Owner cannot override the ISP's own authorization
    assert lab.peers(ramin) == [] and lab.row(ramin)[4] is None


def test_after_the_owner_authorizes_the_isp_the_partial_customer_is_repaired_by_retry_alone(lab):
    """ramin33: created, charged nothing more, no peer. Raise the ISP's ceiling (the Owner's decision) and press Retry: only the peer is created."""
    ramin = lab.customer("ramin33", lab.classic_isp, lab.vip)
    before = lab.row(ramin)
    revealed = lab.http.post("/api/customers/credentials", headers=lab.auth, json={"ids": [ramin.id]}).json()
    assert lab.retry(ramin).json()["services"][2]["state"] == "not_authorized"                    # the precise blocker, nothing forced
    assert lab.http.post(f"/api/resellers/{lab.classic_isp.id}", headers=lab.auth, json={"services": ALL}).status_code == 200
    out = lab.retry(ramin).json()
    assert {s["id"]: s["state"] for s in out["services"]}["wireguard"] == "verified"
    assert len(lab.peers(ramin)) == 1
    after = lab.row(ramin)
    assert after[:4] == before[:4]                                                                 # status, group, ISP, expiry: untouched
    assert lab.http.post("/api/customers/credentials", headers=lab.auth, json={"ids": [ramin.id]}).json() == revealed       # the password is the same
    assert lab.d.create_customer.__name__ == "create_customer"
    again = lab.http.post("/api/customers", headers=lab.auth, json={"reseller_id": lab.classic_isp.id, "group_id": lab.vip.id, "username": "ramin33", "password": "x"})
    assert again.status_code in (400, 409)                                                         # the same username is never created a second time


# ------------------------------------------------------------------------------------------------------ idempotence and preservation

def test_retry_twice_creates_one_peer_with_the_same_keys_one_per_router_and_one_charge_in_total(lab):
    lab.http.post("/api/money/settings", headers=lab.auth, json={"currency": "IRT", "writes_enabled": True, "charging_enabled": True})
    lab.post("/api/pricing/group-price", {"group_id": lab.vip.id, "amount": 1000})
    lab.post("/api/wallet/adjust", {"reseller_id": lab.full_isp.id, "amount": 10000, "reason": "deposit", "key": "fund-0001-abcdefgh"})
    made = lab.http.post("/api/customers", headers={**lab.auth, "Idempotency-Key": "create-0001-abcdefgh"}, json={
        "reseller_id": lab.full_isp.id, "group_id": lab.vip.id, "username": "paid", "password": "pw-paid"})
    assert made.status_code == 200, made.text
    paid = type("C", (), {"id": made.json()["id"]})
    rows_after_create = lab.ledger()
    first, second, third = lab.retry(paid).json(), lab.retry(paid).json(), lab.apply(paid, wireguard="enabled").json()
    assert lab.ledger() == rows_after_create                                                       # nothing here ever charges
    peers = lab.peers(paid)
    assert len(peers) == 1 and all(len(v) == 1 for v in lab.router_peers().values())
    replay = lab.http.post("/api/customers", headers={**lab.auth, "Idempotency-Key": "create-0001-abcdefgh"}, json={
        "reseller_id": lab.full_isp.id, "group_id": lab.vip.id, "username": "paid", "password": "pw-paid"})
    assert replay.json()["id"] == made.json()["id"] and lab.ledger() == rows_after_create          # a repeated creation request is the same customer, charged once
    assert first["services"][2]["state"] == second["services"][2]["state"] == third["services"][2]["state"] == "verified"


def test_disabling_one_service_revokes_only_that_one_keeps_the_keys_and_restoring_inheritance_brings_the_same_peer_back(lab):
    c, bystander = lab.customer("alice", lab.full_isp, lab.vip), lab.customer("bob", lab.full_isp, lab.vip)
    lab.retry(c), lab.retry(bystander)
    key_before, bystander_before = lab.peers(c)[0], lab.peers(bystander)[0]
    off = lab.apply(c, wireguard="disabled").json()
    states = {s["id"]: s for s in off["services"]}
    assert states["wireguard"]["state"] == "disabled" and states["wireguard"]["override"] == "disabled"
    assert states["classic_vpn"]["state"] == "verified" and states["proxy"]["entitled"] is True and lab.row(c)[0] == "active"       # the customer and the other families stay
    held = lab.peers(c)[0]
    assert held[2:4] == key_before[2:4] and held[4] == "excluded"                                  # key and address kept, marked off
    assert dict(lab.router_peers()[lab.servers[0]["id"]]).get("acctplus-wg:" + key_before[0]) in (None, "true")             # off the router, or disabled on it
    assert lab.peers(bystander)[0] == bystander_before                                             # an unrelated customer is untouched
    back = lab.apply(c, wireguard="inherit").json()
    assert {s["id"]: s for s in back["services"]}["wireguard"]["state"] == "verified"
    restored = lab.peers(c)[0]
    assert restored[2:4] == key_before[2:4] and restored[4] == "" and len(lab.peers(c)) == 1       # the SAME peer: same key pair, same address, no duplicate
    assert dict(lab.router_peers()[lab.servers[0]["id"]])["acctplus-wg:" + key_before[0]] == "false"


def test_adding_wireguard_to_an_existing_classic_customer_and_proxy_to_an_existing_wireguard_customer(lab):
    classic = lab.customer("legacy", lab.full_isp, lab.basic)
    lab.retry(classic)
    assert lab.peers(classic) == []
    added = lab.apply(classic, wireguard="enabled").json()
    assert {s["id"]: s["state"] for s in added["services"]}["wireguard"] == "verified" and len(lab.peers(classic)) == 1
    wg = lab.customer("wireguard-first", lab.full_isp, lab.wg_only)
    lab.retry(wg)
    lab.setup.calls.clear()
    plus = lab.apply(wg, proxy="enabled").json()
    assert lab.setup.calls == [wg.id]                                                              # the panel engine converged this one customer
    shown = {s["id"]: s for s in plus["services"]}
    assert shown["proxy"]["entitled"] and shown["wireguard"]["state"] == "verified" and len(lab.peers(wg)) == 1 and lab.row(wg)[0] == "active"


def test_a_router_that_is_down_fails_only_wireguard_is_remembered_and_the_same_retry_finishes_it(lab):
    c = lab.customer("alice", lab.full_isp, lab.vip)
    lab.routers[lab.servers[1]["id"]] = Flaky()
    lab.routers[lab.servers[1]["id"]].down = True
    out = lab.retry(c).json()
    results = {r["family"]: r for r in out["results"]}
    assert results["wireguard"]["ok"] is False and results["wireguard"]["state"] == "failed" and results["wireguard"]["code"] == "router_unreachable"
    assert results["classic_vpn"]["ok"] is True and results["proxy"]["state"] != "failed"             # the other services are not touched by it
    shown = {s["id"]: s for s in out["services"]}
    assert shown["wireguard"]["state"] == "backend_unavailable" and shown["wireguard"]["detail"] == "router_unreachable" and shown["wireguard"]["failure"]["code"] == "router_unreachable"
    assert len(lab.peers(c)) == 1                                                                  # the peer exists; the router is what is missing
    with lab.app.state.sessions() as db:
        assert json.loads(db.get(Customer, c.id).service_state)["wireguard"]["code"] == "router_unreachable"
    key = lab.peers(c)[0]
    lab.routers[lab.servers[1]["id"]].down = False
    done = lab.retry(c, "wireguard").json()
    assert {s["id"]: s for s in done["services"]}["wireguard"]["state"] == "verified" and lab.peers(c) == [key]
    assert lab.row(c)[5] is None and all(len(v) == 1 for v in lab.router_peers().values())          # nothing duplicated, the failure record cleared


def test_a_panel_failure_is_named_and_does_not_stop_wireguard(lab):
    c = lab.customer("alice", lab.full_isp, lab.vip)
    lab.setup.fail = "vless:inbound_missing"
    out = lab.retry(c).json()
    results = {r["family"]: r for r in out["results"]}
    assert results["proxy"]["state"] == "failed" and results["proxy"]["code"] == "vless:inbound_missing" and results["wireguard"]["state"] == "verified"
    shown = {s["id"]: s for s in out["services"]}
    assert shown["proxy"]["state"] == "failed" and shown["proxy"]["detail"] == "vless:inbound_missing"
    lab.setup.fail = None
    assert {r["family"]: r["ok"] for r in lab.retry(c, "proxy").json()["results"]} == {"proxy": True}


def test_a_group_with_no_wireguard_group_and_several_to_choose_from_says_so_and_a_choice_finishes_it(lab):
    other = legacy_group(lab.http, {"name": "second", "subnet": "10.66.6.0/24", "listen_port": 51821, "server_ids": [lab.servers[0]["id"]]})
    loose = lab.d.create_group(lab.owner, "", "Loose", 2, services=ALL, catalog=True)
    lab.http.put(f"/api/groups/{loose.id}/access", headers=lab.auth, json={"reseller_ids": [lab.full_isp.id]})
    c = lab.customer("alice", lab.full_isp, loose)
    out = lab.retry(c).json()
    wg = next(r for r in out["results"] if r["family"] == "wireguard")
    assert wg["state"] == "pending" and wg["code"] == "wireguard_group_choice" and lab.peers(c) == []
    chosen = lab.http.post(f"/api/business/customers/{c.id}/entitlements/retry", headers=lab.auth, json={"family": "wireguard", "wireguard_group_id": lab.wg["id"]}).json()
    assert {s["id"]: s["state"] for s in chosen["services"]}["wireguard"] == "verified" and lab.peers(c)[0][1] == lab.wg["id"] and other["id"] != lab.wg["id"]


# ------------------------------------------------------------------------------------------------------ authority

def test_isp_administrators_need_the_permission_stay_inside_their_isp_and_the_isp_ceiling_and_a_god_is_no_exception(lab):
    mine = lab.customer("mine", lab.full_isp, lab.vip)
    foreign = lab.customer("foreign", lab.home, lab.vip)
    ceiling_customer = lab.customer("narrow", lab.classic_isp, lab.vip)
    isp_admin = lab.login("fulladmin", lab.full_isp)
    assert lab.entitlements(mine, isp_admin).status_code == 200 and lab.entitlements(foreign, isp_admin).status_code in (403, 404)
    assert lab.apply(foreign, isp_admin, wireguard="disabled").status_code in (403, 404)         # another ISP's customer: out of scope
    assert lab.row(foreign)[4] is None
    admin_id = lambda name: next(a["id"] for a in lab.http.get("/api/admins", headers=lab.auth).json()["items"] if a["username"] == name)       # noqa: E731
    stripped = lab.http.post(f"/api/admins/{admin_id('fulladmin')}/grants", headers=lab.auth, json={"grants": [{"name": "customers.read"}]})
    assert stripped.status_code == 200, stripped.text
    assert lab.entitlements(mine, isp_admin).status_code == 200                                    # it can still look
    no_right = lab.apply(mine, isp_admin, wireguard="disabled")
    assert no_right.status_code == 403 and lab.row(mine)[4] is None                                # reading is not enough to change services
    assert lab.retry(mine, headers=isp_admin).status_code == 403                                   # nor to reconcile
    god = lab.login("god-admin", lab.classic_isp)
    assert lab.http.post(f"/api/admins/{admin_id('god-admin')}/god", headers=lab.auth, json={"enabled": True}).status_code == 200
    refused = lab.apply(ceiling_customer, god, wireguard="enabled")
    assert refused.status_code == 400 and refused.json()["detail"] == "isp_not_authorized"


def test_an_isp_admin_cannot_grant_a_family_outside_its_own_authority(lab):
    narrow_admin = lab.login("narrowadmin", lab.classic_isp)
    inside = lab.customer("inside", lab.classic_isp, lab.vip)
    out = lab.apply(inside, narrow_admin, wireguard="enabled")
    assert out.status_code == 400 and out.json()["detail"] == "isp_not_authorized"
    assert lab.apply(inside, narrow_admin, classic_vpn="disabled").status_code == 200            # narrowing within its own authority is allowed
    assert lab.services(inside, narrow_admin)["classic_vpn"]["override"] == "disabled"
    assert lab.apply(inside, narrow_admin, classic_vpn="inherit").status_code == 200


def test_an_older_services_list_reads_as_the_same_disabled_families_and_is_carried_over_on_the_first_change(lab):
    c = lab.customer("narrowed", lab.full_isp, lab.vip)
    with lab.app.state.sessions() as db:
        db.get(Customer, c.id).services = json.dumps(["classic_vpn"])                            # an older customer: narrowed to Classic VPN by the previous editor
        db.commit()
    shown = lab.services(c)
    assert {k: (v["override"], v["entitled"]) for k, v in shown.items()} == {
        "classic_vpn": ("inherit", True), "proxy": ("disabled", False),
        "wireguard": ("disabled", False), "ssh": ("disabled", False),
    }
    lab.apply(c, wireguard="inherit")
    shown = lab.services(c)
    assert shown["wireguard"]["entitled"] is True and shown["proxy"]["override"] == "disabled"     # inheritance restored for one family; the rest of the older narrowing is kept
    with lab.app.state.sessions() as db:
        row = db.get(Customer, c.id)
        assert row.services is None and json.loads(row.service_overrides) == {"proxy": "disabled", "ssh": "disabled"}


def test_invalid_requests_are_refused_before_anything_changes(lab):
    c = lab.customer("alice", lab.full_isp, lab.vip)
    assert lab.apply(c, nonsense="enabled").status_code == 400
    assert lab.apply(c, wireguard="maybe").status_code == 400
    assert lab.retry(c, "nonsense").status_code == 400
    assert lab.row(c)[4:] == (None, None) and lab.peers(c) == []


def test_every_change_is_audited_without_secrets_and_passwords_and_group_stay(lab):
    c = lab.customer("alice", lab.full_isp, lab.vip)
    before = lab.row(c)
    lab.apply(c, wireguard="disabled", proxy="disabled")
    assert lab.audits("customer.services.update") == 1 and lab.audits("customer.services.reconcile") == 1
    with lab.app.state.sessions() as db:
        detail = " ".join(a.detail for a in db.scalars(select(AuditEvent).where(AuditEvent.action.like("customer.services.%"))).all())
    assert "pw-alice" not in detail and "private" not in detail.lower()
    assert lab.row(c)[:4] == before[:4]


# ------------------------------------------------------------------------------------------------------ the real Sanaei engine (managed panel, in-memory)

def test_the_real_panel_engine_adds_and_revokes_only_this_customers_account(monkeypatch):
    from tests.test_group_egress import ready_world
    from tests.test_server_domain import DOMAIN, trojan_customer  # noqa: F401
    from tests.test_server_setup import Hosted, assignments, new_customer
    h = Hosted()
    trojan_customer(h)
    assert h.run(domain=DOMAIN)["state"] == "succeeded"
    cs = h.app.state.customer_services
    bob, carol = new_customer(h, "bob"), new_customer(h, "carol")
    assert sorted(assignments(h, bob)) == ["trojan", "vless"] and sorted(assignments(h, carol)) == ["trojan", "vless"]
    auth = h.auth
    off = h.http.post(f"/api/business/customers/{bob}/entitlements", headers=auth, json={"changes": {"proxy": "disabled"}}).json()
    shown = {s["id"]: s for s in off["services"]}
    assert shown["proxy"]["state"] == "disabled" and assignments(h, bob) == {} and sorted(assignments(h, carol)) == ["trojan", "vless"]        # only bob lost his accounts
    assert "carol" in h.panel.clients and "bob" not in h.panel.clients and len(h.panel.inbounds) >= 2                                      # the shared inbounds stay
    again = h.http.post(f"/api/business/customers/{bob}/entitlements", headers=auth, json={"changes": {"proxy": "inherit"}}).json()
    assert {s["id"]: s for s in again["services"]}["proxy"]["state"] == "verified" and sorted(assignments(h, bob)) == ["trojan", "vless"]
    twice = h.http.post(f"/api/business/customers/{bob}/entitlements/retry", headers=auth, json={}).json()
    assert {s["id"]: s["state"] for s in twice["services"]}["proxy"] == "verified" and len(assignments(h, bob)) == 2 and cs is h.app.state.customer_services


def test_the_preview_follows_creation_rules_and_choosing_a_wireguard_group_by_hand_is_the_owners(lab):
    isp_admin = lab.login("fulladmin", lab.full_isp)
    own = lab.http.get("/api/business/entitlements/preview", headers=isp_admin, params={"reseller_id": lab.full_isp.id, "group_id": lab.vip.id})
    assert own.status_code == 200 and own.json()["services"] == ["classic_vpn", "proxy", "wireguard"]
    other_isp = lab.http.get("/api/business/entitlements/preview", headers=isp_admin, params={"reseller_id": lab.home.id, "group_id": lab.vip.id})
    assert other_isp.status_code == 403                                                            # another ISP is out of scope
    private = lab.d.create_group(lab.owner, lab.home.id, "home-private", 2, services=ALL)
    hidden = lab.http.get("/api/business/entitlements/preview", headers=isp_admin, params={"reseller_id": lab.full_isp.id, "group_id": private.id})
    assert hidden.status_code in (400, 403)                                                        # a group this ISP may neither see nor use says nothing about itself
    c = lab.customer("alice", lab.full_isp, lab.vip)
    assert lab.post(f"/api/business/customers/{c.id}/entitlements/retry", {"family": "wireguard", "wireguard_group_id": lab.wg["id"]}, isp_admin).status_code == 403
    assert lab.post(f"/api/business/customers/{c.id}/entitlements/retry", {"family": "wireguard", "wireguard_group_id": lab.wg["id"]}).status_code == 200
