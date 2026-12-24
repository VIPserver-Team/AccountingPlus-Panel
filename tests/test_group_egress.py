"""A group's ordered tunnels: where its customers' accounts sit, how a failing primary moves them to a backup without touching a customer,
and that a route with no ready tunnel stays closed and never goes direct. Fakes only: two foreign exits, a panel, a server."""
import json
from datetime import timedelta

import pytest

from ng.models import RasInboundRoute, Tunnel, TunnelServer
from ng.timeutil import utcnow
from tests.test_server_domain import DOMAIN, trojan_customer
from tests.test_server_setup import Hosted, assignments, new_customer


class Egress(Hosted):
    def __init__(self):
        super().__init__()
        self.exit2 = self.net.add("exit2", "198.51.100.30")
        self.hosts["root@198.51.100.30"] = self.exit2

    def two_tunnels(self):
        first = self.with_tunnel()
        germany = self.server("germany-1", "root@198.51.100.30", "exit")
        made = self.post("/api/tunnels", {"name": "egress-2", "source_id": self.server_id, "exit_id": germany})
        assert made.status_code == 200, made.text
        second = made.json()["id"]
        assert self.apply(second, "egress-2").json()["tunnel"]["state"] == "ready"
        self.units = {first: set(self.exi.active), second: set(self.exit2.active)}
        return first, second

    def host_of(self, tunnel_id):
        return self.exi if tunnel_id in self.first_ids else self.exit2

    def break_tunnel(self, which):
        (self.exi if which == 1 else self.exit2).active.clear()

    def repair_tunnel(self, which):
        (self.exi if which == 1 else self.exit2).active.update(list(self.units.values())[which - 1])

    def egress(self, group_id, *ids):
        return self.post(f"/api/groups/{group_id}/egress", {"tunnel_ids": list(ids)})

    def failover(self):
        return self.app.state.setup.egress_failover(self.app.state.setup._system_actor())

    def passes(self, count):
        """`count` failover passes, each with every tunnel's check due (as if its interval had passed); the last pass's answer."""
        from ng.models import Tunnel
        result = None
        for _ in range(count):
            with self.app.state.sessions() as db:
                for tunnel in db.query(Tunnel).all():
                    tunnel.probed_at = None
                db.commit()
            result = self.failover()
        return result

    def routes(self):
        with self.app.state.sessions() as db:
            return {r.inbound_ref: (r.tunnel_id, r.state, json.loads(r.candidates or "[]")) for r in
                    db.query(RasInboundRoute).filter(RasInboundRoute.endpoint_id == self.endpoint).all()}

    def panel_inbounds(self):
        return {row["remark"]: row for row in self.panel.inbounds}


@pytest.fixture
def e(monkeypatch):
    return Egress()


def ready_world(e):
    t1, t2 = e.two_tunnels()
    trojan_customer(e)
    assert e.run(domain=DOMAIN, tunnel_id=t1)["result"]["state"] == "ready"
    return t1, t2


def key(*ids):
    from ng.ras.server_setup import ServerSetupService
    return ServerSetupService.policy_key(list(ids))


# ----------------------------------------------------------------------------- choosing the tunnels


def test_only_the_owner_sets_a_groups_tunnels_and_a_bad_list_is_refused(e):
    t1, t2 = e.two_tunnels()
    op = e.login("op", "op-password")
    assert e.post(f"/api/groups/{e.group_id}/egress", {"tunnel_ids": [t1]}, op).status_code == 403
    assert e.egress(e.group_id, t1, t1).json()["detail"] == "egress_invalid"
    assert e.egress(e.group_id, "nope").json()["detail"] == "tunnel_missing"
    assert e.egress("nope", t1).json()["detail"] == "group_missing"
    assert e.egress(e.group_id, t1, t2, t1, t2, t1).json()["detail"] == "egress_invalid"
    view = e.egress(e.group_id, t2, t1).json()
    assert [x["id"] for x in view["tunnels"]] == [t2, t1] and [x["position"] for x in view["tunnels"]] == [1, 2]
    assert all(x["state"] == "ready" for x in view["tunnels"]) and view["serving"] == []
    assert e.http.get(f"/api/groups/{e.group_id}/egress", headers=e.auth).json()["tunnel_ids"] == [t2, t1]
    assert e.http.get(f"/api/groups/{e.group_id}/egress", headers=op).status_code == 403
    audit = [a for a in e.http.get("/api/audit", headers=e.auth).json()["items"] if a["action"] == "group.egress"]
    assert len(audit) == 1                                                                         # refusals write nothing and audit nothing


def test_a_group_with_tunnels_gets_its_own_inbounds_routed_to_the_primary_and_the_default_ones_stay_as_they_were(e):
    t1, t2 = ready_world(e)
    bob = new_customer(e)
    before = assignments(e, bob)
    assert sorted(before) == ["trojan", "vless"]
    default_refs = {p: r["inbound_ref"] for p, r in before.items()}
    e.egress(e.group_id, t2, t1)                                                               # provisioning follows on its own
    rows = e.panel_inbounds()
    k = key(t2, t1)
    assert f"ap-vless-{k}" in rows and f"ap-trojan-{k}" in rows and "ap-vmess-" + k not in rows       # only the protocols the group uses
    assert json.loads(rows[f"ap-trojan-{k}"]["streamSettings"])["security"] == "tls"
    assert json.loads(rows[f"ap-vless-{k}"]["streamSettings"])["security"] == "none"
    routes = e.routes()
    for protocol in ("vless", "trojan"):
        ref = str(rows[f"ap-{protocol}-{k}"]["id"])
        assert routes[ref] == (t2, "applied", [t2, t1])                                          # the primary, with the order kept
    after = assignments(e, bob)
    assert sorted(after) == ["trojan", "vless"]
    assert all(after[p]["inbound_ref"] == str(rows[f"ap-{p}-{k}"]["id"]) and after[p]["provisioning_state"] == "ready" for p in after)
    assert all(after[p]["inbound_ref"] != default_refs[p] for p in after)                           # moved, not duplicated
    assert sorted(e.panel.clients) == ["alice", "bob"]                                             # both members of the group, one panel client each
    assert sorted(e.panel.clients["bob"]["inboundIds"]) == sorted(int(after[p]["inbound_ref"]) for p in after)
    default_routes = [routes[str(rows[name]["id"])] for name in ("ap-vless", "ap-vmess", "ap-trojan", "ap-shadowsocks")]
    assert all(r == (t1, "applied", [t1]) for r in default_routes)                               # the server's default routes follow One-Click's own group, not this one
    view = e.http.get(f"/api/groups/{e.group_id}/egress", headers=e.auth).json()
    assert len(view["serving"]) == 2 and all(s["tunnel"] == "egress-2" and s["on_backup"] is False for s in view["serving"])


def test_a_new_customer_in_the_group_goes_straight_to_the_group_inbounds(e):
    t1, t2 = ready_world(e)
    e.egress(e.group_id, t1)
    carol = new_customer(e, "carol")
    rows = e.panel_inbounds()
    k = key(t1)
    got = assignments(e, carol)
    assert sorted(got) == ["trojan", "vless"] and all(got[p]["inbound_ref"] == str(rows[f"ap-{p}-{k}"]["id"]) for p in got)
    adds = [row["remark"] for row in e.panel.inbounds]
    again = new_customer(e, "dave")
    assert [row["remark"] for row in e.panel.inbounds] == adds                                      # the inbounds were reused


def test_changing_or_clearing_the_tunnels_moves_the_customers_and_a_group_whose_tunnels_are_elsewhere_is_not_served_here(e):
    t1, t2 = ready_world(e)
    bob = new_customer(e)
    e.egress(e.group_id, t1)
    first = {p: r["inbound_ref"] for p, r in assignments(e, bob).items()}
    e.egress(e.group_id, t2)
    second = {p: r["inbound_ref"] for p, r in assignments(e, bob).items()}
    assert all(first[p] != second[p] for p in first) and sorted(second) == ["trojan", "vless"]
    e.egress(e.group_id)                                                                          # no tunnels: the server's default again
    rows = e.panel_inbounds()
    third = {p: r["inbound_ref"] for p, r in assignments(e, bob).items()}
    assert third == {"trojan": str(rows["ap-trojan"]["id"]), "vless": str(rows["ap-vless"]["id"])}
    other = e.server("other-1", "root@198.51.100.40", "source", approve=False)
    with e.app.state.sessions() as db:
        db.get(Tunnel, t2).source_id = other                                                      # a tunnel that does not start at this server
        db.commit()
    e.egress(e.group_id, t2)
    assert assignments(e, bob) == {}                                                              # this server is not an egress of the group
    assert "bob" not in e.panel.clients or e.panel.clients["bob"]["inboundIds"] == []


def test_a_group_protocol_change_changes_what_customers_may_use_and_provisioning_is_the_explicit_next_step(e):
    """Owner directive 2026-11-21: editing a group never provisions thousands of real customers by itself. The edit changes the ENTITLEMENT; bringing the panel accounts along is the separate, confirmed
    group provisioning (the same `provision_group` the `/api/groups/{id}/provision` job runs)."""
    ready_world(e)
    bob = new_customer(e)
    assert sorted(assignments(e, bob)) == ["trojan", "vless"]

    def provision_group():
        return e.app.state.setup.provision_group(e.app.state.setup._system_actor(), e.group_id)

    assert e.post(f"/api/groups/{e.group_id}", {"protocols": ["vless", "ssh"]}).status_code == 200
    assert sorted(assignments(e, bob)) == ["trojan", "vless"]                                     # the edit alone touched no panel account
    provision_group()
    assert sorted(assignments(e, bob)) == ["vless"]                                              # explicitly provisioned: the panel follows the group
    assert e.post(f"/api/groups/{e.group_id}", {"protocols": ["vless", "trojan", "ssh"]}).status_code == 200
    assert sorted(assignments(e, bob)) == ["vless"]                                              # again, nothing happens by itself
    provision_group()
    assert sorted(assignments(e, bob)) == ["trojan", "vless"]


# ----------------------------------------------------------------------------- failover, and never direct


def test_a_failed_primary_moves_the_route_to_the_backup_without_touching_a_customer_and_the_primary_takes_it_back_later(e):
    t1, t2 = ready_world(e)
    bob = new_customer(e)
    e.egress(e.group_id, t2, t1)
    rows = e.panel_inbounds()
    k = key(t2, t1)
    ref = str(rows[f"ap-vless-{k}"]["id"])
    held = assignments(e, bob)["vless"]["inbound_ref"]
    assert e.failover()["switched"] == 0                                                          # both healthy: nothing moves
    e.break_tunnel(2)
    assert e.passes(2)["switched"] == 0 and e.routes()[ref][0] == t2                           # two failed checks in a row are below the threshold: nothing moves
    result = e.passes(1)                                                                       # the third takes the path out of service
    assert result["switched"] == 2 and result["blocked"] == 0
    assert e.routes()[ref] == (t1, "applied", [t2, t1])
    assert assignments(e, bob)["vless"]["inbound_ref"] == held and e.panel_inbounds()[f"ap-vless-{k}"]["enable"] is True       # no customer was touched
    view = e.http.get(f"/api/groups/{e.group_id}/egress", headers=e.auth).json()
    assert all(s["tunnel"] == "egress-1" and s["on_backup"] is True for s in view["serving"])
    e.post("/api/ops/jobs/health/run")
    alerts = {a["kind"] for a in e.http.get("/api/ops/alerts", headers=e.auth).json()["items"]}
    assert "egress_backup" in alerts and "egress_blocked" not in alerts
    audit = [a for a in e.http.get("/api/audit", headers=e.auth).json()["items"] if a["action"] == "ras.egress.failover"]
    assert len(audit) == 2
    e.repair_tunnel(2)
    assert e.passes(9)["switched"] == 0 and e.routes()[ref][0] == t1                           # back, but not yet for the recovery threshold (10 good checks)
    assert e.passes(1)["switched"] == 2 and e.routes()[ref] == (t2, "applied", [t2, t1])        # stable: traffic returns to the lowest Distance by itself
    e.post("/api/ops/jobs/health/run")
    assert "egress_backup" not in {a["kind"] for a in e.http.get("/api/ops/alerts", headers=e.auth).json()["items"] if a["state"] == "open"}


def test_with_no_tunnel_ready_the_inbound_is_closed_never_direct_and_it_reopens_when_one_returns(e):
    t1, t2 = ready_world(e)
    bob = new_customer(e)
    e.egress(e.group_id, t2, t1)
    k = key(t2, t1)
    ref = str(e.panel_inbounds()[f"ap-trojan-{k}"]["id"])
    e.break_tunnel(1)
    e.break_tunnel(2)
    result = e.passes(3)
    assert result["blocked"] == 7 and result["switched"] == 0                                    # the four shared inbounds, the group's two and the panel's own default outbound
    mode, state = None, e.routes()[ref][1]
    assert state == "blocked" and e.routes()[ref][0] == t2                                        # still pointing at a tunnel, not at "direct"
    with e.app.state.sessions() as db:
        assert db.query(RasInboundRoute).filter(RasInboundRoute.inbound_ref == ref).one().mode == "TUNNEL"
    assert e.panel_inbounds()[f"ap-trojan-{k}"]["enable"] is False and e.panel_inbounds()[f"ap-vless-{k}"]["enable"] is False
    assert any(rule.get("outboundTag", "").startswith("acctplus") for rule in e.panel.route_rules())    # the rule that sends it to the tunnel is still there
    e.post("/api/ops/jobs/health/run")
    alerts = {a["kind"]: a for a in e.http.get("/api/ops/alerts", headers=e.auth).json()["items"]}
    assert alerts["egress_blocked"]["severity"] == "critical"
    e.repair_tunnel(1)
    assert e.passes(10)["switched"] == 2
    assert e.routes()[ref][:2] == (t1, "applied") and e.panel_inbounds()[f"ap-trojan-{k}"]["enable"] is True


def test_the_failover_job_does_nothing_until_a_route_follows_tunnels(e):
    t1, t2 = e.two_tunnels()
    skipped = e.post("/api/ops/jobs/egress_failover/run").json()
    assert skipped["status"] == "skipped" and skipped["detail"]["detail"] == "no_managed_routes"          # tunnels exist, but nothing follows them yet
    trojan_customer(e)
    assert e.run(domain=DOMAIN, tunnel_id=t1)["result"]["state"] == "ready"
    first = e.post("/api/ops/jobs/egress_failover/run").json()
    assert first["status"] == "ok" and first["detail"]["routes"] == 4                                      # One-Click's four shared inbounds follow their tunnel group
    new_customer(e)
    e.egress(e.group_id, t1, t2)
    ran = e.post("/api/ops/jobs/egress_failover/run").json()
    assert ran["status"] == "ok" and ran["detail"]["routes"] == 6
