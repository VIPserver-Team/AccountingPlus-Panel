"""One-Click leaves Sanaei fully configured: the panel's default outbound follows the Owner's tunnel group in Distance order, every inbound of ours inherits it, the
failover and failback happen by themselves, the panel is proven (not just logged in to) and a loss of the routing is healed without a manual step. Fakes only: in-memory
tunnel engines, a synthetic Sanaei panel and servers; the real traffic proof is the Owner's own run."""
import json

import pytest

from ng.models import AuditEvent, RasAssignment, RasEndpoint, RasInboundRoute, RasRoute, TunnelServer
from tests.test_one_click_page import FRANCE, GERMANY, Page
from tests.test_tunnel_pool import fakes  # noqa: F401  (the in-memory engines)


class World(Page):
    def rows(self):
        return [{"exit_id": self.france, "engine": "gost", "distance": 1}, {"exit_id": self.germany, "engine": "chisel", "distance": 2}]

    def install(self, **kw):
        job = self.go(rows=self.rows(), **kw).json()
        assert job["state"] == "succeeded", job
        result = job["result"]
        self.ids = [t["tunnel_id"] for t in result["tunnels"]]
        return result

    def endpoint_row(self):
        with self.app.state.sessions() as db:
            row = db.get(RasEndpoint, self.endpoint)
            return {"mode": row.route_mode, "tunnel": row.route_tunnel_id, "candidates": json.loads(row.route_candidates or "[]"), "qualification": row.qualification,
                    "verified_at": row.verified_at, "last_error": row.last_error}

    def inbound_routes(self):
        with self.app.state.sessions() as db:
            return {r.inbound_ref: (r.tunnel_id, r.state, json.loads(r.candidates or "[]"), r.managed_by)
                    for r in db.query(RasInboundRoute).filter(RasInboundRoute.endpoint_id == self.endpoint).all()}

    def device(self):
        items = self.http.get("/api/ras", headers=self.auth).json()["items"]
        return next(i for i in items if i["id"] == self.endpoint)

    def break_(self, engine, tunnel_id):
        self.fakes[engine].broken.add(tunnel_id)

    def repair(self, engine, tunnel_id):
        self.fakes[engine].broken.discard(tunnel_id)

    def test_panel(self):
        return self.post(f"/api/ras/endpoint/{self.endpoint}/test").json()


@pytest.fixture
def w(monkeypatch, fakes):
    world = World()
    world.fakes = fakes
    return world


# ----------------------------------------------------------------------------------------------- the install leaves nothing to finish

def test_one_click_alone_sets_the_panels_default_outbound_to_the_tunnel_group_attaches_every_inbound_and_proves_the_panel(w):
    result = w.install()
    assert result["state"] == "ready"
    first, second = w.ids
    row = w.endpoint_row()
    assert (row["mode"], row["tunnel"], row["candidates"]) == ("TUNNEL", first, [first, second])                 # no visit to the Sanaei page needed
    assert row["qualification"] == "verified" and row["verified_at"] is not None and row["last_error"] == ""
    routes = w.inbound_routes()
    assert len(routes) == 4 and all(r == (first, "applied", [first, second], "oneclick") for r in routes.values())     # every shared inbound follows the group, Distance 1 carries
    device = w.device()
    assert device["provisioning"] == "verified" and device["health_state"] == "ok"
    assert [(t["distance"], t["position"], t["ready"]) for t in device["tunnel_group"]] == [(1, 1, True), (2, 2, True)]
    assert device["carrying_id"] == first and device["on_backup"] is False
    assert {x["protocol"] for x in device["protocols_installed"]} == {"vless", "vmess", "trojan", "shadowsocks"}
    assert {x["state"] for x in device["protocols_installed"]} == {"verified"}
    steps = {s["step"]: s["status"] for s in w.view()["steps"]}
    assert steps["routes:default"] == "ok" and steps["routes"] == "ok" and steps["verify"] == "ok"


def test_the_routing_is_read_back_from_the_live_template_so_a_lost_rule_is_named_and_the_status_follows(w):
    w.install()
    template = w.panel.template
    template["routing"]["rules"] = [r for r in template["routing"]["rules"] if not str(r.get("outboundTag", "")).startswith("acctplus-route-")]        # the panel lost our rules
    proof = w.test_panel()
    assert proof["ok"] is True and proof["verified"] is False                                                   # logged in, but not proven
    assert proof["verification"]["state"] == "unverified" and proof["verification"]["reasons"][0].endswith("route_not_in_force")
    assert w.endpoint_row()["qualification"] == "unverified" and w.endpoint_row()["last_error"].endswith("route_not_in_force")
    assert w.device()["health_state"] == "unverified" and "route_not_in_force" in w.device()["health_reason"]
    w.passes(1)                                                                                                  # the failover pass re-applies every managed route by itself
    again = w.test_panel()
    assert again["verified"] is True and w.endpoint_row()["qualification"] == "verified" and w.device()["health_state"] == "ok"


def test_the_policy_is_in_the_database_so_a_new_service_object_finds_it_and_a_xray_template_reset_heals_itself(w):
    w.install()
    from ng.ras.server_setup import ServerSetupService
    fresh = ServerSetupService(w.app.state.ras)                                                                    # an API restart: nothing in memory
    fresh.inline = True
    assert w.endpoint_row()["candidates"] == w.ids
    w.panel.template["routing"]["rules"] = []                                                                    # an Xray/panel restart that lost the rules
    w.panel.template["outbounds"] = [o for o in w.panel.template["outbounds"] if not str(o.get("tag", "")).startswith("acctplus-route-")]
    result = fresh.egress_failover(fresh._system_actor())
    assert result["routes"] == 4 and result["policies"] == 1 and not result["errors"]
    assert len([r for r in w.panel.template["routing"]["rules"] if str(r.get("outboundTag", "")).startswith("acctplus-route-")]) == 4
    assert w.test_panel()["verified"] is True


# ----------------------------------------------------------------------------------------------- failover and failback

def test_the_primary_failing_moves_every_inbound_and_the_default_to_the_next_healthy_tunnel_and_it_comes_back_by_itself(w):
    w.install()
    first, second = w.ids
    w.break_("gost", first)
    w.passes(3)                                                                                                  # the failed-checks threshold
    assert all(r[0] == second and r[1] == "applied" for r in w.inbound_routes().values())
    assert w.endpoint_row()["tunnel"] == second                                                                  # the panel's default moved with them
    device = w.device()
    assert device["carrying_id"] == second and device["on_backup"] is True and device["health_state"] == "ok"
    kinds = [json.loads(a.detail or "{}")["kind"] for a in _failovers(w)]
    assert kinds.count("failover") == 5                                                                           # four inbounds and the panel default
    w.repair("gost", first)
    assert w.passes(9)["switched"] == 0 and w.endpoint_row()["tunnel"] == second                                  # recovering, but not yet the recovery threshold
    assert w.passes(1)["switched"] == 5
    assert w.endpoint_row()["tunnel"] == first and all(r[0] == first for r in w.inbound_routes().values())        # automatic failback to the lowest Distance
    assert [json.loads(a.detail or "{}")["kind"] for a in _failovers(w)].count("failback") == 5


def test_with_no_healthy_tunnel_nothing_falls_back_to_direct_and_inbounds_are_closed(w):
    w.install()
    first, second = w.ids
    w.break_("gost", first)
    w.break_("chisel", second)
    result = w.passes(3)
    assert result["switched"] == 0 and result["blocked"] == 5                                                      # four inbounds + the panel default: held, never direct
    assert w.endpoint_row()["mode"] == "TUNNEL" and w.endpoint_row()["tunnel"] == first
    with w.app.state.sessions() as db:
        assert {r.mode for r in db.query(RasInboundRoute).all()} == {"TUNNEL"}
    assert all(row["enable"] is False for row in w.panel.inbounds)                                                 # fail closed: the listeners are off, not direct
    assert w.device()["health_state"] == "degraded"
    w.repair("gost", first)
    w.passes(10)
    assert all(row["enable"] is True for row in w.panel.inbounds) and w.device()["health_state"] == "ok"


# ----------------------------------------------------------------------------------------------- everything new inherits the policy

def test_a_new_inbound_and_a_new_dedicated_customer_inherit_the_policy_without_a_visit_to_the_panel_page(w):
    w.install()
    first, second = w.ids
    made = w.post(f"/api/ras/endpoint/{w.endpoint}/inbounds", {"protocol": "vless", "port": 20444, "name": "extra", "network": "tcp"}).json()
    route = w.inbound_routes()[made["id"]]
    assert route == (first, "applied", [first, second], "oneclick")                                                  # attached at creation, same ordered list, applied
    rules = [r for r in w.panel.template["routing"]["rules"] if r.get("inboundTag") == [made["tag"]]]
    assert len(rules) == 1 and str(rules[0]["outboundTag"]).startswith("acctplus-route-")
    row = next(r for r in w.panel.inbounds if r["remark"] == "ap-extra")
    assert row["port"] == 20444 and row["enable"] is True                                                           # port untouched
    from tests.test_server_setup import new_customer
    bob = new_customer(w)
    from tests.test_server_setup import assignments
    w.post(f"/api/ras/endpoint/{w.endpoint}/assignments/{assignments(w, bob)['vless']['id']}/remove")                # the automatic account on the shared inbound goes ...
    w.post(f"/api/ras/endpoint/{w.endpoint}/assignments", {"customer_id": bob, "protocol": "vless"})                # ... and a dedicated one (no inbound chosen by hand) takes its place
    assert w.post(f"/api/ras/endpoint/{w.endpoint}/sync").json()["ok"] is True
    with w.app.state.sessions() as db:
        dedicated = db.query(RasRoute).join(RasAssignment, RasAssignment.id == RasRoute.assignment_id).filter(RasAssignment.customer_id == bob).one()
        assert (dedicated.mode, dedicated.tunnel_id, dedicated.state, dedicated.inherited) == ("TUNNEL", first, "applied", 1)
    w.break_("gost", first)
    w.passes(3)
    with w.app.state.sessions() as db:
        dedicated = db.query(RasRoute).join(RasAssignment, RasAssignment.id == RasRoute.assignment_id).filter(RasAssignment.customer_id == bob).one()
        assert (dedicated.tunnel_id, dedicated.state) == (second, "applied")                                           # the dedicated inbound followed the failover too
    assert w.inbound_routes()[made["id"]][0] == second


def test_an_inbound_made_by_hand_in_the_panel_is_attached_by_the_next_pass_and_a_group_inbound_keeps_its_own_route(w):
    w.install()
    first, second = w.ids
    w.panel.inbounds.append({"id": 99, "remark": "ap-manual", "protocol": "vless", "port": 20555, "enable": True, "tag": "inbound-20555",
                             "settings": json.dumps({"clients": []}), "streamSettings": json.dumps({"network": "tcp", "security": "none"}), "up": 0, "down": 0})
    assert "99" not in w.inbound_routes()
    w.passes(1)
    assert w.inbound_routes()["99"] == (first, "applied", [first, second], "oneclick")
    w.panel.inbounds.append({"id": 100, "remark": "other-owner", "protocol": "vless", "port": 20556, "enable": True, "tag": "inbound-20556",
                             "settings": json.dumps({"clients": []}), "streamSettings": json.dumps({"network": "tcp", "security": "none"}), "up": 0, "down": 0})
    w.passes(1)
    assert "100" not in w.inbound_routes()                                                                          # an inbound that is not ours is never touched


# ----------------------------------------------------------------------------------------------- partial setup, Owner override, reruns

def test_a_partial_install_is_unverified_with_the_reason_and_the_rerun_completes_it_without_duplicates(w):
    w.fakes["gost"].fail_install = True
    w.fakes["chisel"].fail_install = True
    first_try = w.go(rows=w.rows()).json()["result"]
    assert first_try["state"] in {"failed", "partial"}
    assert w.endpoint_row()["qualification"] == "unverified" and w.endpoint_row()["verified_at"] is None          # nothing was proven, so nothing says it was
    w.fakes["gost"].fail_install = False
    w.fakes["chisel"].fail_install = False
    done = w.install()
    assert done["state"] == "ready" and w.endpoint_row()["qualification"] == "verified"
    ports = [r["port"] for r in w.panel.inbounds]
    again = w.install()
    assert again["state"] == "ready" and [r["port"] for r in w.panel.inbounds] == ports and len(w.panel.inbounds) == 4         # no inbound is made twice
    assert w.endpoint_row()["candidates"] == w.ids


def test_a_single_default_route_the_owner_chose_by_hand_is_kept_and_the_rest_still_follows_the_group(w):
    p1 = w.post("/api/tunnels", {"name": "manual", "source_id": w.server_id, "exit_id": w.france})
    manual = p1.json()["id"] if p1.status_code == 200 else None
    if manual is None:
        pytest.skip("a manual tunnel could not be made in this fake world")
    assert w.post(f"/api/ras/endpoint/{w.endpoint}/default-route", {"mode": "TUNNEL", "tunnel_id": manual}).status_code == 200
    result = w.install()
    row = w.endpoint_row()
    assert row["tunnel"] == manual and row["candidates"] == []                                                       # the Owner's own choice stays theirs
    assert all(r[2] == w.ids for r in w.inbound_routes().values())


def _failovers(w):
    with w.app.state.sessions() as db:
        return db.query(AuditEvent).filter(AuditEvent.action == "ras.egress.failover").order_by(AuditEvent.created_at).all()


def test_a_verified_panel_whose_latest_contact_failed_is_degraded_not_healthy(w):
    w.install()
    assert w.device()["health_state"] == "ok"
    def mark(error):
        with w.app.state.sessions() as db:
            db.get(RasEndpoint, w.endpoint).last_error = error
            db.commit()
    mark("provider_unreachable")                                                                      # what the scheduler records when the panel does not answer
    device = w.device()
    assert device["health_state"] == "degraded" and device["health_reason"] == "provider_unreachable"
    mark("")
    assert w.device()["health_state"] == "ok" and w.device()["health_reason"] == ""


def test_a_panel_whose_server_was_last_seen_without_sanaei_or_with_the_service_stopped_is_degraded_with_the_reason(w):
    w.install()
    assert w.device()["health_state"] == "ok"

    def seen(facts):                                                                                  # what the last connection test of the server recorded
        with w.app.state.sessions() as db:
            db.get(TunnelServer, w.server_id).facts = json.dumps(facts)
            db.commit()
    seen({"sanaei": "ready:3.9.0", "xui_active": True})
    assert w.device()["health_state"] == "ok"
    seen({"sanaei": "ready:3.9.0", "xui_active": False})
    device = w.device()
    assert device["health_state"] == "degraded" and device["health_reason"] == "service_stopped" and device["service_active"] is False
    seen({"sanaei": "marker_only:ready:3.9.0", "xui_active": False})                                  # removed outside AccountingPlus: the marker outlived the installation
    device = w.device()
    assert device["health_state"] == "degraded" and device["health_reason"] == "sanaei_removed_outside"
    assert device["server_install_state"].startswith("marker_only:")
    seen({})                                                                                          # never tested: no signal, no guess
    assert w.device()["health_state"] == "ok"


def test_the_end_of_a_one_click_run_refreshes_what_the_servers_page_reads(w):
    w.install()
    with w.app.state.sessions() as db:
        tested = [e.created_at for e in db.query(AuditEvent).filter(AuditEvent.action == "tunnel.server.test").all()]
        setup = [e.created_at for e in db.query(AuditEvent).filter(AuditEvent.action == "server.setup").all()]
    assert tested and setup and max(tested) >= max(setup)                      # a connection test is recorded after the run's own result, not only before it
