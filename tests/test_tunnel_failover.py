"""Distance + Check Ping failover for Sanaei One-Click, the way a router does it (check-gateway=ping with route distance): every tunnel of the group stays installed and checked,
traffic uses the lowest Distance whose real path is in service, a tunnel leaves service only after its failure threshold and returns only after its recovery threshold, the
inbounds are never touched by a switch, and nothing ever falls back to the direct path. Synthetic servers (fake hosts that answer systemctl and the SOCKS fetch) and the real
service code; nothing here proves a live server."""
import json

import pytest

from ng.models import RasInboundRoute, Tunnel
from tests.test_group_egress import Egress
from tests.test_server_domain import DOMAIN
from tests.test_server_setup import statuses


class Three(Egress):
    """Three foreign exits and one FRP tunnel to each, Distance 1, 2 and 3."""

    def __init__(self):
        super().__init__()
        self.exit3 = self.net.add("exit3", "198.51.100.40")
        self.hosts["root@198.51.100.40"] = self.exit3

    def three_tunnels(self):
        a = self.with_tunnel()                                                           # france-1
        b = self.exit_tunnel("germany-1", "root@198.51.100.30", "egress-2")
        c = self.exit_tunnel("spain-1", "root@198.51.100.40", "egress-3")
        for tid, distance in ((a, 1), (b, 2), (c, 3)):
            assert self.post(f"/api/tunnels/{tid}/preference", {"distance": distance}).status_code == 200
        self.host_for = {a: self.exi, b: self.exit2, c: self.exit3}
        self.units = {tid: set(host.active) for tid, host in self.host_for.items()}
        return a, b, c

    def exit_tunnel(self, server, target, name):
        sid = self.server(server, target, "exit")
        made = self.post("/api/tunnels", {"name": name, "source_id": self.server_id, "exit_id": sid})
        assert made.status_code == 200, made.text
        assert self.apply(made.json()["id"], name).json()["tunnel"]["state"] == "ready"
        return made.json()["id"]

    def down(self, tid):
        self.host_for[tid].active.clear()

    def up(self, tid):
        self.host_for[tid].active.update(self.units[tid])

    def carrying(self):
        with self.app.state.sessions() as db:
            return {r.tunnel_id for r in db.query(RasInboundRoute).filter(RasInboundRoute.endpoint_id == self.endpoint, RasInboundRoute.candidates != "").all()}

    def route_rows(self):
        with self.app.state.sessions() as db:
            return [(r.tunnel_id, r.state, json.loads(r.candidates or "[]"), r.mode) for r in db.query(RasInboundRoute).filter(RasInboundRoute.endpoint_id == self.endpoint).all()]

    def tunnel_row(self, tid):
        with self.app.state.sessions() as db:
            row = db.get(Tunnel, tid)
            return {"state": row.state, "fail": row.fail_streak, "ok": row.ok_streak, "distance": row.distance}

    def traffic(self):
        return self.view()["traffic"]


@pytest.fixture
def t(monkeypatch):
    world = Three()
    a, b, c = world.three_tunnels()
    job = world.run(domain=DOMAIN, tunnel_ids=[c, a, b])                                   # given out of order on purpose: Distance decides the order
    assert job["result"]["state"] == "ready", job
    world.ids = (a, b, c)
    return world


def test_one_click_attaches_every_inbound_to_the_distance_ordered_group_and_the_lowest_distance_carries(t):
    a, b, c = t.ids
    rows = t.route_rows()
    assert len(rows) == 4 and all(r == (a, "applied", [a, b, c], "TUNNEL") for r in rows)       # all four inbounds follow the same ordered group, none of them direct
    traffic = t.traffic()
    assert traffic["mode"] == "tunnels" and traffic["active_id"] == a
    assert [(x["distance"], x["role"]) for x in traffic["tunnels"]] == [(1, "active"), (2, "standby"), (3, "standby")]
    assert all(t.host_for[tid].active for tid in t.ids)                                         # all three tunnel services are running, not only the carrier
    assert t.view()["protocol_states"] and {x["state"] for x in t.view()["protocol_states"]} == {"verified"}


def test_failure_walks_down_the_distances_and_recovery_walks_back_up_without_touching_an_inbound_or_a_customer(t):
    a, b, c = t.ids
    before = {r["remark"]: (r["id"], r["port"]) for r in t.panel.inbounds}
    t.panel.events.clear()
    t.down(a)
    assert t.passes(2)["switched"] == 0 and t.carrying() == {a}                                  # two failed checks are below the threshold of three
    assert t.tunnel_row(a)["state"] == "ready" and t.tunnel_row(a)["fail"] == 2
    assert t.passes(1)["switched"] == 5 and t.carrying() == {b}                                  # the third takes Distance 1 out; Distance 2 takes over (4 inbounds + the panel's own default outbound = 5 moves)
    t.down(b)
    assert t.passes(3)["switched"] == 5 and t.carrying() == {c}                                  # Distance 2 fails too: Distance 3
    assert [x["role"] for x in t.traffic()["tunnels"]] == ["down", "down", "active"]
    assert all(t.host_for[tid].active for tid in (c,)) and t.tunnel_row(c)["state"] == "ready"   # a failed tunnel never disabled the healthy one
    t.up(a)
    assert t.passes(9)["switched"] == 0 and t.carrying() == {c}                                  # Distance 1 is back, but not yet for ten checks in a row
    assert t.passes(1)["switched"] == 5 and t.carrying() == {a}                                  # stable: failback to the lowest Distance, by itself
    assert [x["role"] for x in t.traffic()["tunnels"]][0] == "active"
    t.up(b)
    t.passes(10)
    assert [x["role"] for x in t.traffic()["tunnels"]] == ["active", "standby", "standby"] and t.carrying() == {a}
    assert {r["remark"]: (r["id"], r["port"]) for r in t.panel.inbounds} == before             # no inbound was recreated, moved or renumbered
    assert not [e for e in t.panel.events if e[0] in {"add", "client_del", "client_add"}]         # and no customer was touched by any switch
    kinds = [json.loads(a["detail"]).get("kind") for a in t.http.get("/api/audit", headers=t.auth).json()["items"] if a["action"] == "ras.egress.failover"]
    assert kinds.count("failover") >= 8 and kinds.count("failback") >= 4


def test_a_flapping_primary_does_not_take_traffic_back_and_one_blip_changes_nothing(t):
    a, b, c = t.ids
    t.down(a)
    t.passes(3)
    assert t.carrying() == {b}
    for _ in range(4):                                                                           # up for a few checks, down again: the recovery count restarts every time
        t.up(a)
        t.passes(6)
        t.down(a)
        t.passes(1)
        assert t.carrying() == {b} and t.tunnel_row(a)["ok"] == 0
    t.up(a)
    t.passes(10)
    assert t.carrying() == {a}
    t.down(b)                                                                                   # a standby failing never moves the carrier
    assert t.passes(5)["switched"] == 0 and t.carrying() == {a}
    t.up(b)
    t.down(a)
    t.passes(1)
    t.up(a)
    assert t.passes(5)["switched"] == 0 and t.carrying() == {a} and t.tunnel_row(a)["fail"] == 0  # one failed check followed by a good one: nothing


def test_with_every_tunnel_out_of_service_the_inbounds_close_and_never_use_the_direct_path(t):
    a, b, c = t.ids
    for tid in t.ids:
        t.down(tid)
    result = t.passes(3)
    assert result["blocked"] == 5 and result["switched"] == 0
    assert all(mode == "TUNNEL" and state == "blocked" for _tid, state, _cands, mode in t.route_rows())      # still a tunnel route, marked blocked: never "direct"
    assert {r["remark"]: r["enable"] for r in t.panel.inbounds} == {"ap-vless": False, "ap-vmess": False, "ap-trojan": False, "ap-shadowsocks": False}
    assert t.traffic()["active_id"] is None and {x["role"] for x in t.traffic()["tunnels"]} == {"down"}
    t.up(b)
    assert t.passes(10)["switched"] == 5 and t.carrying() == {b}
    assert all(r["enable"] for r in t.panel.inbounds)                                            # reopened on the first tunnel that proved itself


def test_the_check_policy_is_per_tunnel_validated_and_decides_when_a_path_leaves_service(t):
    a, b, c = t.ids
    assert t.post(f"/api/tunnels/{a}/preference", {"fail_threshold": 0}).json()["detail"] == "invalid_fail_threshold"
    assert t.post(f"/api/tunnels/{a}/preference", {"recover_threshold": 101}).json()["detail"] == "invalid_recover_threshold"
    assert t.post(f"/api/tunnels/{a}/preference", {"check_interval": 5}).json()["detail"] == "invalid_check_interval"
    shown = t.post(f"/api/tunnels/{a}/preference", {"fail_threshold": 1, "recover_threshold": 2, "check_interval": 10}).json()
    assert (shown["fail_threshold"], shown["recover_threshold"], shown["check_interval"]) == (1, 2, 10)
    t.down(a)
    assert t.passes(1)["switched"] == 5 and t.carrying() == {b}                                  # a stricter policy takes it out after one failed check
    t.up(a)
    assert t.passes(1)["switched"] == 0 and t.passes(1)["switched"] == 5 and t.carrying() == {a}   # and brings it back after two good ones
    assert [x["distance"] for x in t.traffic()["tunnels"]] == [1, 2, 3]
    t.app.state.tunnels.check_path(t.app.state.setup._system_actor(), a)                              # inside its interval a check is skipped, unless forced
    assert t.app.state.tunnels.check_path(t.app.state.setup._system_actor(), a)["reason"] == "not_due"
    assert t.app.state.tunnels.check_path(t.app.state.setup._system_actor(), a, force=True)["checked"] is True


def test_a_rerun_of_one_click_keeps_the_route_on_the_tunnel_that_is_carrying_and_adds_a_new_tunnel_to_the_group(t):
    a, b, c = t.ids
    t.down(a)
    t.passes(3)
    assert t.carrying() == {b}
    again = t.run(tunnel_ids=[a, b, c])                                                          # the Owner re-runs setup while the primary is out
    assert again["result"]["state"] in {"ready", "partial"} and t.carrying() == {b}              # it does not drag traffic back to a path that is down
    assert all(cands == [a, b, c] for _tid, _state, cands, _mode in t.route_rows())
    t.up(a)
    t.passes(10)
    assert t.carrying() == {a}
    adds = [e for e in t.panel.events if e[0] == "add"]
    assert len(adds) == 4 and len(t.panel.inbounds) == 4                                         # setup was repeated twice and created nothing twice


def test_the_group_can_be_one_tunnel_or_none_and_direct_remains_an_explicit_choice(t):
    a, b, c = t.ids
    one = t.run(tunnel_ids=[b])
    assert one["result"]["state"] == "ready" and t.carrying() == {b} and all(c_ == [b] for _t, _s, c_, _m in t.route_rows())
    direct = t.run(tunnel_ids=[])
    assert direct["result"]["state"] == "ready" and t.view()["traffic"]["mode"] == "direct"
    plan = t.post(f"/api/tunnels/servers/{t.server_id}/setup/preview", {"tunnel_ids": [c, a]}).json()
    assert plan["traffic"] == "tunnels" and [x["distance"] for x in plan["tunnels"]] == [1, 3] and plan["blockers"] == []
