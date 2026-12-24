"""Enable / Disable and Move Up / Down of one tunnel from the Tunnel Manager table: nothing is removed, stopped or restarted, a disabled tunnel never carries and is never
selected, the traffic moves off a disabled tunnel before the answer (or the Owner is warned and nothing goes direct), a changed Distance order is followed by the failover by
itself, and other server pairs are never touched. Synthetic servers and in-memory engines; the Owner's live tunnels are not involved."""
import json

import pytest

from ng.models import RasEndpoint, RasInboundRoute, Tunnel
from tests.test_one_click_page import Page
from tests.test_sanaei_policy import World as PolicyWorld
from tests.test_tunnel_pool import fakes  # noqa: F401  (the in-memory engines)


class Pair(PolicyWorld):
    """France: gost (1), chisel (2), rathole (3) - one server pair; Germany: backhaul (9) - another pair that must never be touched."""

    def rows(self):
        return [{"exit_id": self.france, "engine": "gost", "distance": 1}, {"exit_id": self.france, "engine": "chisel", "distance": 2},
                {"exit_id": self.france, "engine": "rathole", "distance": 3}, {"exit_id": self.germany, "engine": "backhaul", "distance": 9}]

    def install(self, **kw):
        result = super().install(**kw)
        by = {t["engine"]: t["tunnel_id"] for t in result["tunnels"]}
        self.g, self.c, self.r, self.b = by["gost"], by["chisel"], by["rathole"], by["backhaul"]
        return result

    def tunnel(self, ident):
        with self.app.state.sessions() as db:
            t = db.get(Tunnel, ident)
            return {"state": t.state, "distance": t.distance, "enabled": bool(t.enabled), "control": t.control_port, "proxy": t.proxy_port, "token": t.token_ref,
                    "revision": t.revision, "fail": t.fail_threshold, "recover": t.recover_threshold}

    def lists(self):
        with self.app.state.sessions() as db:
            routes = {tuple(json.loads(r.candidates)) for r in db.query(RasInboundRoute).filter(RasInboundRoute.candidates != "").all()}
            endpoint = tuple(json.loads(db.get(RasEndpoint, self.endpoint).route_candidates or "[]"))
            return routes, endpoint

    def carrying(self):
        with self.app.state.sessions() as db:
            return {r.tunnel_id for r in db.query(RasInboundRoute).filter(RasInboundRoute.endpoint_id == self.endpoint, RasInboundRoute.candidates != "").all()}

    def default(self):
        with self.app.state.sessions() as db:
            return db.get(RasEndpoint, self.endpoint).route_tunnel_id

    def enable(self, ident, enabled, force=False):
        return self.post(f"/api/tunnels/{ident}/enabled", {"enabled": enabled, "force": force})

    def move(self, ident, direction):
        return self.post(f"/api/tunnels/{ident}/move", {"direction": direction})

    def roles(self):
        traffic = self.http.get(f"/api/tunnels/servers/{self.server_id}/setup", headers=self.auth).json()["traffic"]
        return {t["id"]: t["role"] for t in traffic["tunnels"]}, traffic["active_id"]


@pytest.fixture
def w(monkeypatch, fakes):
    world = Pair()
    world.fakes = fakes
    world.install()
    return world


def test_disabling_a_standby_keeps_everything_and_only_takes_it_out_of_selection(w):
    before = w.tunnel(w.c)
    out = w.enable(w.c, False)
    assert out.status_code == 200 and out.json()["ok"] is True and out.json()["enabled"] is False and out.json()["switched"] == 0
    after = w.tunnel(w.c)
    assert after == {**before, "enabled": False}                                                    # state, ports, token, Distance, thresholds: all preserved
    roles, active = w.roles()
    assert roles[w.c] == "disabled" and active == w.g and w.carrying() == {w.g}
    assert w.http.get("/api/tunnels", headers=w.auth).json()["items"][0].get("enabled") is not None
    w.passes(3)
    assert w.carrying() == {w.g} and w.tunnel(w.c)["enabled"] is False                              # the failover pass does not bring it back, and does not touch its services


def test_disabling_the_active_tunnel_moves_traffic_to_the_next_enabled_healthy_one_before_it_answers(w):
    out = w.enable(w.g, False).json()
    assert out["ok"] is True and out["enabled"] is False and out["closed"] is False and out["switched"] >= 1
    assert w.carrying() == {w.c} and w.default() == w.c                                              # Distance 2 carries now: every inbound and the panel default
    with w.app.state.sessions() as db:
        rows = db.query(RasInboundRoute).filter(RasInboundRoute.candidates != "").all()
        assert {r.mode for r in rows} == {"TUNNEL"} and {r.state for r in rows} == {"applied"}
    assert all(row["enable"] is True for row in w.panel.inbounds)                                     # no listener was closed by the move
    roles, active = w.roles()
    assert roles[w.g] == "disabled" and active == w.c
    assert w.tunnel(w.g)["state"] == "ready"                                                          # installed and running, just not selected


def test_with_no_healthy_alternative_the_owner_is_warned_nothing_changes_and_a_forced_disable_closes_never_direct(w):
    w.break_("chisel", w.c)
    w.break_("rathole", w.r)
    w.break_("backhaul", w.b)
    w.passes(3)                                                                                      # only gost is in service
    refused = w.enable(w.g, False).json()
    assert refused["ok"] is False and refused["reason"] == "no_healthy_alternative" and refused["warning"] == "traffic_would_stop_never_direct"
    assert w.tunnel(w.g)["enabled"] is True and w.carrying() == {w.g}                                 # nothing changed
    forced = w.enable(w.g, False, force=True).json()
    assert forced["ok"] is True and forced["closed"] is True
    with w.app.state.sessions() as db:
        assert {r.mode for r in db.query(RasInboundRoute).all()} == {"TUNNEL"}                        # never direct
    assert all(row["enable"] is False for row in w.panel.inbounds)                                    # the inbounds are closed instead
    back = w.enable(w.g, True).json()
    assert back["ok"] is True and back["healthy"] is True
    w.passes(10)
    assert w.carrying() == {w.g} and all(row["enable"] is True for row in w.panel.inbounds)


def test_enabling_a_disabled_tunnel_checks_it_and_it_returns_to_the_priority_order(w):
    w.enable(w.g, False)
    assert w.carrying() == {w.c}
    out = w.enable(w.g, True).json()
    assert out["ok"] is True and out["enabled"] is True and out["healthy"] is True                    # a real check ran
    assert w.carrying() == {w.g} and w.default() == w.g                                                # Distance 1 again, by itself
    roles, active = w.roles()
    assert roles[w.g] == "active" and roles[w.c] == "standby"
    assert w.enable(w.g, True).json()["changed"] is False                                              # idempotent


def test_a_tunnel_whose_check_fails_when_enabled_is_not_selected(w):
    w.enable(w.g, False)
    w.break_("gost", w.g)
    out = w.enable(w.g, True).json()
    assert out["ok"] is True and out["healthy"] is False
    w.passes(3)
    assert w.carrying() == {w.c}                                                                        # it is enabled but out of service: traffic stays on the next one


def test_move_up_renumbers_the_pair_follows_the_new_order_and_leaves_the_other_pair_alone(w):
    germany_before = w.tunnel(w.b)
    assert w.move(w.r, "up").json()["moved"] is True
    assert (w.tunnel(w.g)["distance"], w.tunnel(w.r)["distance"], w.tunnel(w.c)["distance"]) == (1, 2, 3)      # rathole 2, chisel 3
    out = w.move(w.r, "up").json()
    assert out["moved"] is True and [x["id"] for x in out["order"]] == [w.r, w.g, w.c]
    assert (w.tunnel(w.r)["distance"], w.tunnel(w.g)["distance"], w.tunnel(w.c)["distance"]) == (1, 2, 3)
    assert w.tunnel(w.b) == germany_before                                                              # the other pair: Distance, ports, state untouched
    routes, endpoint = w.lists()
    assert all(list(l).index(w.r) < list(l).index(w.g) < list(l).index(w.c) for l in routes | {endpoint})   # what follows the order is sorted again
    assert w.carrying() == {w.r} and w.default() == w.r                                                # the healthy tunnel now at Distance 1 carries
    assert w.move(w.r, "up").json()["moved"] is False and w.move(w.c, "down").json()["moved"] is False   # the ends do nothing
    assert w.move(w.r, "sideways").status_code == 400


def test_a_changed_order_keeps_the_thresholds_and_failback_policy_and_never_recreates_a_tunnel(w):
    before = {i: w.tunnel(i) for i in (w.g, w.c, w.r)}
    w.move(w.c, "up")                                                                                    # chisel 1, gost 2
    after = {i: w.tunnel(i) for i in (w.g, w.c, w.r)}
    for ident in before:
        keep = {k: v for k, v in before[ident].items() if k != "distance"}
        assert {k: v for k, v in after[ident].items() if k != "distance"} == keep                       # ports, token, revision, thresholds: identical
    assert w.carrying() == {w.c}
    w.break_("chisel", w.c)
    w.passes(3)
    assert w.carrying() == {w.g}                                                                         # failover to the next Distance (gost, now 2)
    w.repair("chisel", w.c)
    assert w.passes(9)["switched"] == 0 and w.carrying() == {w.g}                                        # the recovery threshold still applies
    assert w.passes(1)["switched"] >= 1 and w.carrying() == {w.c}                                        # automatic failback to the new Distance 1


def test_the_flag_and_the_order_are_stored_so_a_new_service_object_keeps_them(w):
    w.enable(w.c, False)
    w.move(w.r, "up")
    w.move(w.r, "up")
    from ng.ras.server_setup import ServerSetupService
    fresh = ServerSetupService(w.app.state.ras)                                                         # an API restart: nothing in memory
    fresh.inline = True
    fresh.egress_failover(fresh._system_actor())
    assert w.tunnel(w.c)["enabled"] is False and w.tunnel(w.r)["distance"] < w.tunnel(w.g)["distance"]
    assert w.carrying() == {w.r}


def test_only_the_owner_can_disable_or_move_and_an_unknown_tunnel_is_refused(w):
    op = w.login("op", "op-password")
    assert w.post(f"/api/tunnels/{w.g}/enabled", {"enabled": False}, op).status_code == 403
    assert w.post(f"/api/tunnels/{w.g}/move", {"direction": "down"}, op).status_code == 403
    assert w.tunnel(w.g)["enabled"] is True and w.tunnel(w.g)["distance"] == 1
    assert w.enable("nope", False).status_code == 400 and w.move("nope", "up").status_code == 400
