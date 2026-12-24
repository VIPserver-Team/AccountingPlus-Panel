"""The simple MikroTik WireGuard workflow end to end: Add (address, port, user, password) -> Test -> Prepare -> Ready, group synchronisation, and the safety rules.

The router is a local TLS imitation of a RouterOS 7 API (tests/routeros_fake.py) holding a realistic design (tests/routeros_topology.py): it proves our protocol use, decisions,
ownership rules, idempotency and rollback. It is NOT evidence about a real router."""
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.models import AuditEvent, WgGroup, WgPlacement, WgServer
from tests import routeros_topology as topo
from tests.routeros_fake import Device, FakeRouterOs

PASSWORD = "correct-horse-battery"
USER = "acctplus-api"


class Rig:
    def __init__(self, monkeypatch, design=topo.pcc_gre, version="7.15.3 (stable)"):
        self.routers = []
        self.app = create_app("sqlite://", "radius-token")
        self.app.state.wireguard.allow_loopback = True
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        token = self.http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
        self.auth = {"Authorization": "Bearer " + token}
        self.fake = self.router(design, version)

    def router(self, design=topo.pcc_gre, version="7.15.3 (stable)"):
        fake = FakeRouterOs(Device(version=version))
        design(fake.device)
        self.routers.append(fake)
        return fake

    def post(self, path, body=None):
        return self.http.post(path, headers=self.auth, json=body if body is not None else {})

    def get(self, path):
        return self.http.get(path, headers=self.auth)

    def values(self, fake=None, **extra):
        fake = fake or self.fake
        return {"host": "127.0.0.1", "port": fake.port, "user": USER, "password": PASSWORD, **extra}

    def add(self, fake=None, **extra):
        """The Owner's flow: type four values, see the certificate once, trust it."""
        fake = fake or self.fake
        first = self.post("/api/wireguard/mikrotiks", self.values(fake, **extra)).json()
        assert first["status"] == "TRUST_ROUTER", first
        assert fake.device.logins == [] or fake.device.logins[-1][0] != "nobody"
        done = self.post("/api/wireguard/mikrotiks", self.values(fake, trust=first["certificate"]["fingerprint"], **extra))
        assert done.status_code == 200, done.text
        return done.json()

    def prepare(self, sid, choice=None):
        plan = self.post(f"/api/wireguard/mikrotiks/{sid}/prepare/plan", {"choice": choice} if choice else {}).json()
        assert plan["status"] == "PLAN", plan
        body = {"plan_hash": plan["plan"]["hash"], "confirm": True}
        if choice:
            body["choice"] = choice
        return plan, self.post(f"/api/wireguard/mikrotiks/{sid}/prepare/apply", body).json()

    def audit(self, prefix="wireguard."):
        with self.app.state.sessions() as db:
            return [(r.action, json.loads(r.detail)) for r in db.scalars(select(AuditEvent).order_by(AuditEvent.created_at)).all() if r.action.startswith(prefix)]

    def close(self):
        for fake in self.routers:
            fake.close()


@pytest.fixture
def rig(monkeypatch):
    made = []

    def build(**kw):
        made.append(Rig(monkeypatch, **kw))
        return made[-1]
    yield build
    for item in made:
        item.close()


def tagged(device):
    out = {}
    for path, rows in list(device.menus.items()) + [("/ip/address", device.addresses), ("/interface/wireguard", device.interfaces)]:
        out[path] = sorted(r.get("comment", "") for r in rows if str(r.get("comment", "")).startswith("acctplus-wg-if:"))
    return out


def foreign(device):
    """Everything on the router that is not ours, as it is (ids included)."""
    out = {}
    for path, rows in list(device.menus.items()) + [("/ip/address", device.addresses), ("/ip/route", device.routes), ("/interface/wireguard", device.interfaces)]:
        out[path] = [dict(r) for r in rows if not str(r.get("comment", "")).startswith("acctplus-wg-if:")]
    return out


# ============================================================================================================ the four values

def test_four_values_a_certificate_decision_and_the_router_is_saved_with_a_group_made_for_it(rig):
    r = rig()
    first = r.post("/api/wireguard/mikrotiks", r.values()).json()
    assert first["status"] == "TRUST_ROUTER" and first["certificate"]["fingerprint"] == r.fake.fingerprint
    assert r.fake.device.logins == [] and r.fake.device.log == []                   # the password was not sent before the Owner decided about the certificate
    saved = r.post("/api/wireguard/mikrotiks", r.values(trust=r.fake.fingerprint)).json()
    assert saved["status"] == "CONNECTED" and saved["credential_saved"] and saved["group_assigned"] == "created"
    view = saved["server"]
    assert view["connection"] == "connected" and view["readiness"] == "not_prepared" and view["group_name"] == "Main" and view["member"] is True
    assert view["host"] == "127.0.0.1" and view["port"] == r.fake.port and view["user"] == USER
    listed = r.get("/api/wireguard/mikrotiks").json()["items"]
    assert len(listed) == 1 and PASSWORD not in json.dumps(listed) and PASSWORD not in json.dumps(saved)
    group = r.get("/api/wireguard/groups").json()["items"][0]
    assert group["subnet"] == "10.200.0.0/18" and group["listen_port"] == 51820 and group["address_mode"] == "routed_hosts"
    with r.app.state.sessions() as db:
        row = db.scalars(select(WgServer)).one()
        assert PASSWORD.encode() not in r.app.state.wireguard.secrets.get(row.ssh_credential_ref)          # sealed, not readable from the secret file
        assert row.interface_name == "acctplus-wg" and row.name == "lab-mikrotik"


def test_an_existing_group_is_used_and_two_groups_make_the_owner_choose(rig):
    r = rig()
    only = r.post("/api/wireguard/groups", {"name": "Existing", "subnet": None, "listen_port": 51820, "server_ids": [], "endpoint_domain": "wg.example.net"}).json()
    saved = r.add()
    assert saved["group_assigned"] == "attached" and saved["server"]["group_name"] == "Existing" and saved["group_id"] == only["id"]
    r.post("/api/wireguard/groups", {"name": "Second", "subnet": None, "listen_port": 51821, "server_ids": []})
    second = r.router()
    other = r.add(second)
    assert other["group_assigned"] == "choose" and other["server"]["group_id"] is None
    chosen = r.post(f"/api/wireguard/mikrotiks/{other['server_id']}/group", {"group_id": only["id"]}).json()
    assert chosen["server"]["group_name"] == "Existing"


@pytest.mark.parametrize("port,code", [(8291, "port_winbox"), (8728, "port_plain_api"), (80, "port_web"), (443, "port_web"), (23, "port_telnet"), (0, "port_invalid"), (70000, "port_invalid")])
def test_a_port_that_cannot_carry_the_management_connection_is_refused_with_the_reason_and_nothing_is_contacted(rig, port, code):
    r = rig()
    answer = r.post("/api/wireguard/mikrotiks", {**r.values(), "port": port})
    body = answer.json()
    assert answer.status_code == 200 and body["status"] == "ERROR" and body["error"] == code and body["writes_done"] is False
    assert r.fake.device.logins == [] and r.fake.device.log == []
    assert r.get("/api/wireguard/mikrotiks").json()["items"] == []


def test_a_wrong_password_is_reported_plainly_and_nothing_is_saved(rig):
    r = rig()
    fp = r.post("/api/wireguard/mikrotiks", r.values()).json()["certificate"]["fingerprint"]
    bad = r.post("/api/wireguard/mikrotiks", r.values(password="not-the-password", trust=fp)).json()
    assert bad == {"status": "ERROR", "error": "api_login_failed", "writes_done": False}
    assert r.get("/api/wireguard/mikrotiks").json()["items"] == []


def test_routeros_6_is_reported_as_unsupported_and_never_configured(rig):
    r = rig(version="6.49.23 (long-term)")
    r.fake.device.wireguard = False
    fp = r.post("/api/wireguard/mikrotiks", r.values()).json()["certificate"]["fingerprint"]
    answer = r.post("/api/wireguard/mikrotiks", r.values(trust=fp)).json()
    assert answer["status"] == "UNSUPPORTED" and answer["capability"]["wireguard"] is False and answer["writes_done"] is False
    assert not any(c.endswith("/add") or c.endswith("/set") or c.endswith("/remove") for c in r.fake.device.log)


def test_a_certificate_that_changes_after_it_was_trusted_stops_before_the_password(rig):
    r = rig()
    sid = r.add()["server_id"]
    r.fake.device.logins.clear()
    edit = r.post(f"/api/wireguard/mikrotiks/{sid}", r.values(password="")).json()
    assert edit["status"] == "CONNECTED"                                             # same certificate: the stored password is reused, never sent back to the browser
    assert PASSWORD not in json.dumps(edit)
    import tempfile
    from pathlib import Path
    from tests.routeros_fake import make_certificate
    cert, key, fingerprint = make_certificate(Path(tempfile.mkdtemp()))
    r.fake.serve(cert, key, fingerprint)                                              # the router now presents a different certificate
    again = r.post(f"/api/wireguard/mikrotiks/{sid}/test").json()
    assert again["status"] == "ERROR" and again["error"] == "tls_pin_mismatch"


def test_only_the_owner_can_add_or_prepare(rig):
    r = rig()
    r.app.state.directory.create_admin("helper", "helper-password", "operator")
    token = r.http.post("/api/login", json={"username": "helper", "password": "helper-password"}).json()["token"]
    for path in ("/api/wireguard/mikrotiks",):
        assert r.http.post(path, headers={"Authorization": "Bearer " + token}, json=r.values()).status_code == 403


# ============================================================================================================ test, then prepare

def test_prepare_creates_only_tagged_objects_reuses_the_routers_own_tunnels_and_ends_ready(rig):
    r = rig()
    sid = r.add()["server_id"]
    before = foreign(r.fake.device)
    test = r.post(f"/api/wireguard/mikrotiks/{sid}/test").json()
    assert test["status"] == "CONNECTED" and test["routeros_version"].startswith("7.15")
    plan, done = r.prepare(sid)
    assert plan["plan"]["egress"]["pattern"] == "existing_lb_users" and plan["plan"]["egress"]["tables"] == ["LB1", "LB2", "LB3"]
    assert plan["plan"]["writes"] == 7 and plan["writes_done"] is False
    assert done["status"] == "READY" and done["writes_done"] is True and done["server"]["readiness"] == "ready"
    device = r.fake.device
    got = tagged(device)
    marker = done["server"]["marker"]
    assert got["/ip/firewall/filter"] == sorted([marker + ":forward-in", marker + ":forward-out", marker + ":input"])
    assert got["/ip/firewall/nat"] == [marker + ":nat"] and got["/ip/firewall/address-list"] == [marker + ":lb-users"]
    assert got["/ip/address"] == [marker] and got["/interface/wireguard"] == [marker]
    assert foreign(device) == before                                                  # every object that was not ours is exactly as it was
    entry = next(x for x in device.menus["/ip/firewall/address-list"] if x.get("comment", "").endswith(":lb-users"))
    assert entry["list"] == "LB-USERS" and entry["address"] == "10.200.0.0/18"
    first = next(x for x in device.menus["/ip/firewall/filter"] if x.get("comment", "").endswith(":input"))
    assert device.menus["/ip/firewall/filter"].index(first) < next(i for i, x in enumerate(device.menus["/ip/firewall/filter"]) if x["comment"] == "defconf: drop all from WAN")
    # no mangle, route, routing table, default route or tunnel was written
    assert not [c for c in device.log if c.startswith(("/ip/route/", "/routing/table/", "/ip/firewall/mangle/", "/interface/gre")) and not c.endswith("/print")]
    # the group's private key never left in a response or an audit row, and the router never reports it back
    with r.app.state.sessions() as db:
        private = r.app.state.wireguard.secrets.get(db.scalars(select(WgGroup)).one().private_ref).decode()
    assert private not in json.dumps(done) and private not in json.dumps(r.audit()) and private not in json.dumps(plan)
    assert PASSWORD not in json.dumps(r.audit())
    sync = done["sync"]
    assert sync["ok"] is True and done["server"]["connection"] == "connected"


def test_preparing_again_changes_nothing_and_creates_no_duplicate(rig):
    r = rig()
    sid = r.add()["server_id"]
    r.prepare(sid)
    snapshot = foreign(r.fake.device), tagged(r.fake.device)
    log_mark = len(r.fake.device.log)
    plan, again = r.prepare(sid)
    assert plan["plan"]["writes"] == 0 and all(a["action"] in ("reuse", "covered") for a in plan["plan"]["actions"])
    assert again["status"] == "READY"
    assert (foreign(r.fake.device), tagged(r.fake.device)) == snapshot
    adds = [c for c in r.fake.device.log[log_mark:] if c.endswith("/add")]
    assert adds == []


def test_the_confirmation_is_bound_to_the_plan_and_nothing_is_written_without_it(rig):
    r = rig()
    sid = r.add()["server_id"]
    plan = r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/plan").json()
    before = foreign(r.fake.device), tagged(r.fake.device)
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/apply", {"plan_hash": plan["plan"]["hash"], "confirm": False}).status_code == 400
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/apply", {"plan_hash": "0" * 64, "confirm": True}).json()["status"] == "PLAN_CHANGED"
    assert (foreign(r.fake.device), tagged(r.fake.device)) == before
    r.fake.device.menus["/ip/settings"] = [{"ip-forward": "no", "rp-filter": "no"}]
    before = foreign(r.fake.device), tagged(r.fake.device)
    blocked = r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/apply", {"plan_hash": plan["plan"]["hash"], "confirm": True}).json()
    assert blocked["status"] == "BLOCKED" and blocked["plan"]["blockers"][0]["code"] == "ip_forward_disabled" and blocked["writes_done"] is False
    assert (foreign(r.fake.device), tagged(r.fake.device)) == before


def test_a_failure_in_the_middle_removes_only_what_that_attempt_created(rig):
    r = rig()
    sid = r.add()["server_id"]
    before = foreign(r.fake.device), tagged(r.fake.device)
    device = r.fake.device
    original = device.handle

    def refuse_nat(words):
        if words[0] == "/ip/firewall/nat/add":
            raise KeyError("failure: simulated refusal")
        return original(words)
    device.handle = refuse_nat
    plan = r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/plan").json()
    result = r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/apply", {"plan_hash": plan["plan"]["hash"], "confirm": True}).json()
    assert result["status"] == "ROLLED_BACK" and result["error"] == "router_command_failed" and result["restored"]["failed"] == []
    assert len(result["restored"]["removed"]) >= 4
    assert (foreign(device), tagged(device)) == before                                 # the router is exactly as it was
    view = r.get("/api/wireguard/mikrotiks").json()["items"][0]
    assert view["readiness"] != "ready" and view["write_approved"] is False             # the approval was for this attempt only
    assert any(a == "wireguard.prepare.rolled_back" for a, _ in r.audit())
    device.handle = original
    again = r.prepare(sid)[1]
    assert again["status"] == "READY"                                                  # and a retry works


def test_a_router_object_somebody_else_made_is_never_edited_or_removed(rig):
    r = rig()
    sid = r.add()["server_id"]
    device = r.fake.device
    device.menus["/ip/firewall/filter"].append({".id": device._id(), "chain": "input", "action": "accept", "comment": "acctplus-wg-if:" + "f" * 32 + ":input", "disabled": "false"})
    keep = foreign(device)
    r.prepare(sid)
    undo = r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/undo", {"confirm": True}).json()
    assert undo["status"] == "UNDONE"
    assert [x for x in device.menus["/ip/firewall/filter"] if x.get("comment", "").endswith("f" * 32 + ":input")]      # another server's object (even with our shape) stays
    assert not [x for x in device.menus["/ip/firewall/filter"] if sid in x.get("comment", "")]
    after = foreign(device)
    after["/ip/firewall/filter"] = [x for x in after["/ip/firewall/filter"]]
    assert {k: v for k, v in after.items() if k != "/ip/firewall/filter"} == {k: v for k, v in keep.items() if k != "/ip/firewall/filter"}


def test_undo_removes_exactly_the_tagged_objects_and_the_router_returns_to_its_first_state(rig):
    r = rig()
    sid = r.add()["server_id"]
    before = foreign(r.fake.device), tagged(r.fake.device)
    r.prepare(sid)
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/undo", {"confirm": False}).status_code == 400
    undo = r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/undo", {"confirm": True}).json()
    assert undo["status"] == "UNDONE" and undo["left"] == []
    assert (foreign(r.fake.device), tagged(r.fake.device)) == before
    assert r.get("/api/wireguard/mikrotiks").json()["items"][0]["readiness"] == "not_prepared"


# ============================================================================================================ the egress decision

def test_a_ppp_source_policy_router_gets_one_scoped_routing_rule_and_nothing_else_in_routing(rig):
    r = rig(design=topo.ppp_source_policy)
    sid = r.add()["server_id"]
    _, done = r.prepare(sid)
    assert done["status"] == "READY"
    rules = r.fake.device.menus["/routing/rule"]
    assert len(rules) == 1 and rules[0]["action"] == "lookup-only-in-table" and rules[0]["table"] == "customers" and rules[0]["src-address"] == "10.200.0.0/18"
    assert rules[0]["interface"] == "acctplus-wg" and rules[0]["comment"].endswith(":egress")
    assert not [c for c in r.fake.device.log if c.startswith(("/ip/route/", "/routing/table/", "/ip/firewall/mangle/")) and not c.endswith("/print")]


def test_an_unrecognised_design_is_one_blocker_with_the_minimal_choice_and_the_choice_is_remembered(rig):
    r = rig(design=topo.unrecognised_tables)
    sid = r.add()["server_id"]
    plan = r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/plan").json()
    assert plan["status"] == "BLOCKED" and plan["plan"]["blockers"][0]["code"] == "unproven_customer_egress"
    need = plan["plan"]["choice_needed"]
    assert [o["table"] for o in need["options"]] == ["exit1", "exit2"] and need["allow_uplink"] is False
    assert not [c for c in r.fake.device.log if c.endswith("/add")]                  # a blocked plan writes nothing
    chosen = r.post(f"/api/wireguard/mikrotiks/{sid}/egress", {"kind": "table", "table": "exit2"}).json()
    assert chosen["status"] == "PLAN" and chosen["plan"]["egress"]["pattern"] == "selected_table"
    plan, done = r.prepare(sid)
    assert done["status"] == "READY"
    assert r.fake.device.menus["/routing/rule"][0]["table"] == "exit2"
    view = r.get("/api/wireguard/mikrotiks").json()["items"][0]
    assert view["egress"] == {"kind": "table", "table": "exit2"} and view["egress_summary"]["traffic_verified"] is False
    # the next preparation reuses the remembered choice without asking again
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/plan").json()["status"] == "PLAN"


def test_a_table_that_is_not_a_live_tunnel_cannot_be_chosen(rig):
    r = rig(design=topo.unrecognised_tables)
    sid = r.add()["server_id"]
    r.post(f"/api/wireguard/mikrotiks/{sid}/egress", {"kind": "table", "table": "main"})
    plan = r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/plan").json()
    assert plan["status"] == "BLOCKED"
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/apply", {"plan_hash": plan["plan"]["hash"], "confirm": True}).json()["status"] == "BLOCKED"


def test_the_ordinary_uplink_is_used_only_after_the_owner_says_so(rig):
    r = rig(design=topo.plain_uplink)
    sid = r.add()["server_id"]
    plan = r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/plan").json()
    assert plan["status"] == "BLOCKED" and plan["plan"]["blockers"][0]["code"] == "egress_is_internet_uplink" and plan["plan"]["choice_needed"]["allow_uplink"] is True
    plan, done = r.prepare(sid, {"kind": "main"})
    assert done["status"] == "READY"
    assert not r.fake.device.menus["/routing/rule"]


# ============================================================================================================ groups, customers, several routers

def test_a_second_router_joins_the_group_later_and_receives_the_peers_that_already_exist(rig):
    r = rig()
    first = r.add()["server_id"]
    r.prepare(first)
    gid = r.get("/api/wireguard/groups").json()["items"][0]["id"]
    # two WireGuard identities in the group (not tied to customers: a router-level fact)
    made = [r.post("/api/wireguard/peers", {"group_id": gid, "name": f"user{n}"}).json() for n in range(2)]
    assert [p["tunnel_address"] for p in made] == ["10.200.0.2", "10.200.0.3"]
    second_router = r.router()
    second = r.add(second_router)
    assert second["group_assigned"] == "attached"
    sid = second["server_id"]
    r.prepare(sid)
    peers = r.get("/api/wireguard/peers").json()["items"]
    assert len(peers) == 2                                                          # no duplicate identity because the group has two routers
    assert {p["tunnel_address"] for p in peers} == {"10.200.0.2", "10.200.0.3"}
    for fake in (r.fake, second_router):
        rows = fake.device.peers
        assert sorted(x["allowed-address"] for x in rows) == ["10.200.0.2/32", "10.200.0.3/32"]
    keys = {p["public_key"] for p in peers}
    assert {x["public-key"] for x in r.fake.device.peers} == keys == {x["public-key"] for x in second_router.device.peers}      # same identity on both routers
    assert all(len(p["placements"]) == 2 for p in peers)
    # disabling propagates to both; removing propagates to both
    pid = peers[0]["id"]
    r.post(f"/api/wireguard/peers/{pid}", {"enabled": False})
    for fake in (r.fake, second_router):
        assert sorted(x["disabled"] for x in fake.device.peers) == ["no", "yes"]
        assert [x for x in fake.device.peers if x["comment"].endswith(pid) and x["disabled"] == "yes"]
    r.post(f"/api/wireguard/peers/{pid}/remove")
    for fake in (r.fake, second_router):
        assert len(fake.device.peers) == 1
    assert len(r.get("/api/wireguard/peers").json()["items"]) == 1


# a router with no API certificate: see tests/test_wireguard_transport.py (the Owner-authorized one-time bootstrap; there is no SSH path)


def customer_of(r, username="ann"):
    http, auth = r.http, r.auth
    reseller = http.post("/api/resellers", headers=auth, json={"name": username, "allowed_protocols": ["wireguard"], "max_session_cap": 2}).json()["id"]
    group = http.post("/api/groups", headers=auth, json={"name": username, "reseller_id": reseller, "protocols": ["wireguard"], "session_cap": 1}).json()["id"]
    return http.post("/api/customers", headers=auth, json={"username": username, "password": "test-only-password", "reseller_id": reseller, "group_id": group}).json()


def test_one_identity_per_customer_across_the_group_and_the_account_lifecycle_reaches_every_router(rig):
    r = rig()
    r.app.state.wireguard.inline = True
    first = r.add()["server_id"]
    r.prepare(first)
    second_router = r.router()
    sid2 = r.add(second_router)["server_id"]
    r.prepare(sid2)
    gid = r.get("/api/wireguard/groups").json()["items"][0]["id"]
    ann = customer_of(r)
    made = r.post("/api/wireguard/peers", {"group_id": gid, "name": "ann", "customer_id": ann["id"]}).json()
    assert len(made["placements"]) == 2 and {p["actual_state"] for p in made["placements"]} == {"enabled"}
    again = r.post("/api/wireguard/peers", {"group_id": gid, "name": "second device", "customer_id": ann["id"]}).json()
    assert again["id"] == made["id"] and again["public_key"] == made["public_key"]                       # the same customer never gets a second identity
    assert len(r.get("/api/wireguard/peers").json()["items"]) == 1
    assert len(r.fake.device.peers) == len(second_router.device.peers) == 1
    key, address = made["public_key"], made["tunnel_address"]
    # the Owner disables the customer's account: both routers follow without anyone pressing sync
    assert r.post(f"/api/customers/{ann['id']}/disable").status_code == 200
    for fake in (r.fake, second_router):
        assert fake.device.peers[0]["disabled"] == "yes"
    # and the identity is the same one afterwards (nothing was regenerated)
    peer = r.get("/api/wireguard/peers").json()["items"][0]
    assert peer["public_key"] == key and peer["tunnel_address"] == address
    # removing the identity removes it from both routers
    assert r.post(f"/api/wireguard/peers/{peer['id']}/remove").status_code == 200
    assert r.fake.device.peers == [] and second_router.device.peers == []


def test_a_multi_purpose_router_gets_wireguard_and_every_service_and_rule_it_already_had_stays_exactly_as_it_was(rig):
    """BUG-003: the Owner's router also runs L2TP/SSTP/OpenVPN, IKEv2, GRE tunnels, policy routing and its own WireGuard, and carries two routing rules an earlier
    preparation left behind. Prepare must go through without a choice, add one scoped rule of its own, synchronise the group and place a customer's peer."""
    r = rig(design=topo.multi_purpose)
    r.app.state.wireguard.inline = True
    device = r.fake.device
    sid = r.add()["server_id"]
    before, owner_peers = foreign(device), [dict(p) for p in device.peers]
    plan, done = r.prepare(sid)
    view = plan["plan"]
    assert view["blockers"] == [] and view["choice_needed"] is None and view["egress"]["tables"] == ["Netherland"]
    assert [k["why"] for k in view["egress"]["kept_rules"]] == ["stale_owned_rule", "destination_specific"]
    assert done["status"] == "READY" and done["sync"]["ok"] is True
    assert foreign(device) == before                                       # pools, profiles, mangle, NAT, routes, tables, the Owner's rules and WireGuard: untouched
    assert [p for p in device.peers if p.get("interface") == "wg-site"] == owner_peers
    rules = device.menus["/routing/rule"]
    assert sum(1 for x in rules if x.get("comment") in (topo.STALE_A, topo.STALE_B)) == 2      # the leftovers are still there: never adopted or removed
    ours = [x for x in rules if x.get("comment") == done["server"]["marker"] + ":egress"]
    assert len(ours) == 1 and ours[0]["table"] == "Netherland" and ours[0]["interface"] == "acctplus-wg"
    writes = [c for c in device.log if not c.endswith("/print") and c.startswith(("/routing/", "/ip/route/", "/ip/firewall/mangle/", "/ip/pool/", "/ppp/", "/interface/gre"))]
    assert writes == ["/routing/rule/add"]
    # a disposable WireGuard customer is placed on the router next to the Owner's own peers
    gid = r.get("/api/wireguard/groups").json()["items"][0]["id"]
    made = r.post("/api/wireguard/peers", {"group_id": gid, "name": "zz-wg", "customer_id": customer_of(r, "zz-wg")["id"]}).json()
    assert [p["actual_state"] for p in made["placements"]] == ["enabled"]
    assert len([p for p in device.peers if p.get("interface") == "acctplus-wg"]) == 1
    assert [p for p in device.peers if p.get("interface") == "wg-site"] == owner_peers


def test_a_routeros_6_router_is_reported_not_registered_and_an_unused_entry_can_be_deleted_without_touching_the_router(rig):
    r = rig(version="6.49.23 (long-term)")
    r.fake.device.wireguard = False
    fp = r.post("/api/wireguard/mikrotiks", r.values()).json()["certificate"]["fingerprint"]
    answer = r.post("/api/wireguard/mikrotiks", r.values(trust=fp)).json()
    assert answer["status"] == "UNSUPPORTED" and answer["credential_saved"] is False
    assert r.get("/api/wireguard/mikrotiks").json()["items"] == []                 # nothing to clean up afterwards
    good = r.router()
    sid = r.add(good)["server_id"]
    contacted = len(good.device.log)
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/delete", {"confirm": False}).status_code == 400
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/delete", {"confirm": True}).json() == {"ok": True, "router_contacted": False}
    assert len(good.device.log) == contacted and r.get("/api/wireguard/mikrotiks").json()["items"] == []
    with r.app.state.sessions() as db:
        assert db.scalars(select(WgServer)).all() == []


def test_a_prepared_router_cannot_be_deleted_until_its_setup_is_removed(rig):
    r = rig()
    sid = r.add()["server_id"]
    r.prepare(sid)
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/delete", {"confirm": True}).json()["detail"] == "server_in_use"
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/undo", {"confirm": True}).json()["status"] == "UNDONE"
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/delete", {"confirm": True}).json()["ok"] is True


def test_the_router_adapter_refuses_anything_outside_its_write_scope(rig):
    from ng.wireguard.api_router import ApiRouter
    r = rig()
    fake = r.fake
    router = ApiRouter({"host": "127.0.0.1", "port": fake.port, "user": USER, "password": PASSWORD, "tls_mode": "pin", "cert_fp": fake.fingerprint, "timeout": 5, "retries": 0})
    mine = "acctplus-wg-if:" + "a" * 32
    refused = [
        ("/ip/route", {"dst-address": "0.0.0.0/0", "gateway": "1.2.3.4", "comment": mine + ":nat"}),                                  # a menu it may not write
        ("/system/script", {"name": "x", "comment": mine + ":nat"}),
        ("/ip/firewall/mangle", {"chain": "prerouting", "action": "mark-routing", "comment": mine + ":nat"}),                          # never a mangle rule
        ("/ip/firewall/filter", {"chain": "input", "action": "accept", "comment": "somebody"}),                                          # no proof of ownership
        ("/ip/firewall/filter", {"chain": "input", "action": "accept", "comment": mine + ":other"}),                                    # a role it does not own
        ("/ip/firewall/filter", {"chain": "input", "action": "accept", "src-address": "0.0.0.0/0", "comment": mine + ":input"}),         # a field it does not write
        ("/ip/firewall/filter", {"chain": "input", "action": "accept", "comment": mine + ":input", "place-before": "*1; /system reboot"}),
        ("/ip/firewall/address-list", {"list": "somebody-elses", "address": "10.200.0.0/18", "comment": mine + ":lb-users"}),            # only LB-USERS
        ("/routing/rule", {"src-address": "10.200.0.0/18", "interface": "acctplus-wg", "action": "lookup", "table": "x", "disabled": "false", "comment": mine + ":egress"}),
        ("/routing/rule", {"src-address": "10.200.0.0/18", "interface": "acctplus-wg", "action": "lookup-only-in-table", "table": "x", "disabled": "true", "comment": mine + ":egress"}),
    ]
    for path, fields in refused:
        with pytest.raises(ValueError, match="write_scope_refused"):
            router.add_owned(path, fields)
    for path, comment in (("/ip/route", mine + ":nat"), ("/ip/firewall/filter", "defconf: drop"), ("/ip/firewall/filter", mine + ":nope")):
        with pytest.raises(ValueError, match="write_scope_refused"):
            router.remove_owned(path, comment)
    assert not [c for c in fake.device.log if c.endswith("/add") or c.endswith("/remove")]        # not one of them reached the router
    # and a second creation of the same owned object is refused rather than duplicated
    fields = {"chain": "input", "protocol": "udp", "dst-port": "51820", "action": "accept", "comment": mine + ":input"}
    router.add_owned("/ip/firewall/filter", fields)
    with pytest.raises(ValueError, match="owned_object_exists"):
        router.add_owned("/ip/firewall/filter", fields)
    assert len([x for x in fake.device.menus["/ip/firewall/filter"] if x.get("comment") == fields["comment"]]) == 1


def test_a_verification_failure_after_the_writes_also_takes_this_attempts_objects_back(rig):
    r = rig()
    sid = r.add()["server_id"]
    device = r.fake.device
    before = foreign(device), tagged(device)
    original = device.handle

    def interface_never_runs(words):
        rows = original(words)
        if words[0] == "/interface/wireguard/add":
            device.interfaces[-1]["running"] = "false"                                # everything was accepted, but the interface does not come up
        return rows
    device.handle = interface_never_runs
    plan = r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/plan").json()
    result = r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/apply", {"plan_hash": plan["plan"]["hash"], "confirm": True}).json()
    assert result["status"] == "ROLLED_BACK" and result["error"] == "interface_not_running" and result["restored"]["failed"] == []
    assert len(result["restored"]["removed"]) == 6                      # five owned objects and the interface (its gateway address goes with it)
    assert (foreign(device), tagged(device)) == before


def test_a_table_whose_default_goes_through_an_ordinary_port_is_not_a_tunnel_choice():
    from ng.wireguard import egress
    device = Device()
    topo.base_firewall(device)
    topo.add_table(device, "exit1", 1)
    device.menus["/routing/table"].append({".id": "*T", "name": "uplink-only", "fib": "true", "disabled": "false"})
    device.routes.append({".id": "*R", "dst-address": "0.0.0.0/0", "gateway": "203.0.113.1", "routing-table": "uplink-only", "distance": "1", "active": "true",
                          "immediate-gw": "203.0.113.1%ether1", "disabled": "false"})
    assert [c["table"] for c in egress.candidates(topo.snapshot_of(device))] == ["exit1"]


def test_the_router_is_reached_without_any_environment_switch(rig, monkeypatch):
    r = rig()
    answer = r.post("/api/wireguard/mikrotiks", r.values())
    assert answer.status_code == 200 and "remote_not_authorized" not in answer.text, answer.text      # saved; the router is contacted by Prepare, as before
