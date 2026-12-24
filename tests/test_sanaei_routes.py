"""Per-assignment Sanaei routes through the unified RAS sync: DIRECT and TUNNEL, fail-closed, ordering, removal and preview."""
import json
from datetime import timedelta

import pytest

from ng.models import Tunnel
from ng.ras import sanaei_routing as routing
from ng.timeutil import utcnow
from tests.test_tunnels_service import EXI, SRC, World


def base_template():
    return {"outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "blocked", "protocol": "blackhole"}],
            "routing": {"rules": [{"type": "field", "outboundTag": "blocked", "ip": ["geoip:private"]}]}}


class RoutePanel:
    """A 3x-ui panel: inbounds with tags, the Xray template, and an ordered event log."""

    def __init__(self):
        self.inbounds, self.template, self.events, self.down = [], base_template(), [], False

    def __call__(self, method, path, form=None, json_body=None, headers=None, query=None, root=False):
        if self.down:
            return 500, {}, ""
        if path == "/":
            return 200, {}, '<meta name="csrf-token" content="tok">'
        if path == "/login":
            return 200, {"success": True}, ""
        if path == "/panel/api/inbounds/list":
            return 200, {"success": True, "obj": self.inbounds}, ""
        if path == "/panel/api/server/getNewVlessEnc":
            return 200, {"success": True, "obj": {"auths": [{"id": "x25519", "decryption": "mlkem768x25519plus.d", "encryption": "mlkem768x25519plus.e"}]}}, ""
        if path == "/panel/api/inbounds/add":
            row = dict(json_body, id=len(self.inbounds) + 1, tag=f"inbound-{json_body['port']}")
            self.inbounds.append(row)
            self.events.append(("add", bool(row["enable"])))
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/inbounds/setEnable/"):
            row = next(r for r in self.inbounds if str(r["id"]) == path.rsplit("/", 1)[-1])
            row["enable"] = json_body["enable"]
            self.events.append(("enable", row["enable"]))
            return 200, {"success": True}, ""
        if path == "/panel/api/xray/":
            return 200, {"success": True, "obj": {"xraySetting": self.template, "outboundTestUrl": ""}}, ""
        if path == "/panel/api/xray/update":
            self.template = json.loads(form["xraySetting"])
            self.events.append(("xray",))
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/clients/update/"):
            self.events.append(("client", bool(json_body["enable"])))
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/clients/get/"):
            return 200, {"success": True, "obj": {"client": {"email": path.rsplit("/", 1)[-1], "enable": True, "expiryTime": 0}}}, ""
        if path.startswith("/panel/api/clients/traffic/"):
            return 200, {"success": True, "obj": {"up": 1, "down": 2, "lastOnline": 0}}, ""
        if path.startswith("/panel/api/clients/links/"):
            return 200, {"success": True, "obj": "vless://link"}, ""
        if path.startswith("/panel/api/clients/del/"):
            return 200, {"success": True}, ""
        if path.startswith("/panel/api/inbounds/del/"):
            self.events.append(("inbound_del",))
            ident = path.rsplit("/", 1)[-1]
            self.inbounds = [r for r in self.inbounds if str(r["id"]) != ident]
            return 200, {"success": True}, ""
        return 404, {"success": False}, ""

    def route_rules(self):
        return [r for r in self.template["routing"]["rules"] if "inboundTag" in r]


class Setup(World):
    def __init__(self):
        super().__init__()
        r = self.post("/api/resellers", {"name": "Lab", "max_session_cap": 4, "allowed_protocols": ["vless", "ssh"]}).json()["id"]
        g = self.post("/api/groups", {"reseller_id": r, "name": "Lab", "session_cap": 1, "protocols": ["vless", "ssh"]}).json()["id"]
        self.reseller_id, self.group_id = r, g
        self.customer = self.post("/api/customers", {"reseller_id": r, "group_id": g, "username": "alice", "password": "pw-alice"}).json()
        self.panel = RoutePanel()
        self.app.state.ras.transport_for = lambda endpoint: self.panel
        self.endpoint = self.post("/api/ras", {"kind": "sanaei", "name": "sanaei-lab", "endpoint": "https://panel.test/",
                                               "username": "admin", "password": "secret"}).json()["id"]
        assigned = self.post(f"/api/ras/endpoint/{self.endpoint}/assignments", {"customer_id": self.customer["id"], "protocol": "vless"}).json()
        self.assignment = assigned["id"]

    def route(self, mode, tunnel_id=None):
        return self.post(f"/api/ras/endpoint/{self.endpoint}/assignments/{self.assignment}/route", {"mode": mode, "tunnel_id": tunnel_id})

    def sync(self):
        return self.post(f"/api/ras/endpoint/{self.endpoint}/sync").json()

    def ready_tunnel(self):
        tid, *_ = self.tunnel()
        assert self.apply(tid).json()["tunnel"]["state"] == "ready"
        return tid

    def tag(self):
        return self.panel.inbounds[0]["tag"]


@pytest.fixture
def s(monkeypatch):
    return Setup()


def test_a_direct_route_creates_the_inbound_off_writes_the_route_and_only_then_enables_it(s):
    assert s.route("DIRECT").json()["state"] == "pending"
    out = s.sync()
    assert out["ok"] is True and out["results"][0]["detail"] == "created", out
    kinds = [e[0] for e in s.panel.events]
    assert s.panel.events[0] == ("add", False)                                       # created switched off
    assert kinds.index("xray") < kinds.index("enable") and s.panel.events[-1] == ("enable", True) or ("enable", True) in s.panel.events
    assert s.panel.inbounds[0]["enable"] is True
    assert s.panel.route_rules() == [{"type": "field", "inboundTag": [s.tag()], "outboundTag": "direct"}]
    assert s.post(f"/api/ras/endpoint/{s.endpoint}/sync").json()["ok"] is True
    writes = [e for e in s.panel.events if e[0] == "xray"]
    assert len(writes) == 1, "a second sync must not rewrite an unchanged template"
    listed = s.http.get(f"/api/ras/endpoint/{s.endpoint}/routes", headers=s.auth).json()["items"]
    assert listed[0]["state"] == "applied" and listed[0]["mode"] == "DIRECT"


def test_a_tunnel_route_sends_the_inbound_through_the_loopback_socks_of_a_ready_tunnel(s):
    tid = s.ready_tunnel()
    proxy = s.http.get(f"/api/tunnels/{tid}", headers=s.auth).json()["proxy_port"]
    assert s.route("TUNNEL", tid).status_code == 200
    assert s.sync()["ok"] is True
    tag = routing.outbound_tag(s.assignment)
    assert [o for o in s.panel.template["outbounds"] if o["tag"] == tag] == [
        {"tag": tag, "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": proxy}]}}]
    assert s.panel.route_rules() == [{"type": "field", "inboundTag": [s.tag()], "outboundTag": tag}]
    assert s.panel.inbounds[0]["enable"] is True
    assert s.http.get(f"/api/tunnels/{tid}", headers=s.auth).json()["routes"] == 1


def test_a_tunnel_that_is_not_ready_fails_closed_and_never_falls_back_to_direct(s):
    tid, *_ = s.tunnel()                                                              # planned, never applied
    s.route("TUNNEL", tid)
    out = s.sync()
    assert out["ok"] is False and out["results"][0]["detail"] == "route_tunnel_not_ready"
    assert s.panel.inbounds == [] and s.panel.events == []                           # no inbound exists, so nothing can leave directly
    assert s.http.get(f"/api/ras/endpoint/{s.endpoint}/routes", headers=s.auth).json()["items"][0]["state"] == "blocked"


def test_a_tunnel_that_goes_down_switches_the_inbound_off_instead_of_routing_directly(s):
    tid = s.ready_tunnel()
    s.route("TUNNEL", tid)
    assert s.sync()["ok"] is True and s.panel.inbounds[0]["enable"] is True
    s.net.mismatch = True
    s.post(f"/api/tunnels/{tid}/health")                                              # now degraded
    out = s.sync()
    assert out["ok"] is False and out["results"][0]["detail"] == "route_tunnel_not_ready"
    assert s.panel.inbounds[0]["enable"] is False                                     # off, not direct
    assert any(r["outboundTag"] == routing.outbound_tag(s.assignment) for r in s.panel.route_rules())   # the route itself stays
    s.net.mismatch = False
    s.post(f"/api/tunnels/{tid}/health")
    assert s.sync()["ok"] is True and s.panel.inbounds[0]["enable"] is True


def test_a_stale_health_proof_blocks_the_route(s):
    tid = s.ready_tunnel()
    s.route("TUNNEL", tid)
    with s.app.state.sessions() as db:
        db.get(Tunnel, tid).health_at = utcnow() - timedelta(minutes=10)
        db.commit()
    assert s.sync()["results"][0]["detail"] == "route_tunnel_health_stale"


def test_changing_a_route_from_tunnel_to_direct_and_clearing_it_remove_what_we_added(s):
    tid = s.ready_tunnel()
    s.route("TUNNEL", tid)
    s.sync()
    s.route("DIRECT")
    assert s.sync()["ok"] is True
    assert all(o["tag"] != routing.outbound_tag(s.assignment) for o in s.panel.template["outbounds"])
    assert s.panel.route_rules()[0]["outboundTag"] == "direct"
    cleared = s.post(f"/api/ras/endpoint/{s.endpoint}/assignments/{s.assignment}/route/clear").json()
    assert cleared["outcome"] == "removal_pending"
    assert s.sync()["ok"] is True
    assert s.panel.template == base_template() and s.http.get(f"/api/ras/endpoint/{s.endpoint}/routes", headers=s.auth).json()["items"] == []
    assert s.http.get(f"/api/tunnels/{tid}", headers=s.auth).json()["routes"] == 0


def test_a_route_that_was_never_applied_is_simply_forgotten(s):
    s.route("DIRECT")
    assert s.post(f"/api/ras/endpoint/{s.endpoint}/assignments/{s.assignment}/route/clear").json()["outcome"] == "forgotten"
    assert s.panel.events == []


def test_a_foreign_rule_on_the_inbound_is_a_conflict_and_the_inbound_stays_off(s):
    s.panel.template["routing"]["rules"].append({"type": "field", "inboundTag": ["inbound-20000"], "network": "udp", "outboundTag": "direct"})
    before = json.dumps(s.panel.template, sort_keys=True)
    s.route("DIRECT")
    out = s.sync()
    assert out["ok"] is False and out["results"][0]["detail"] == "route_rule_ownership_conflict"
    assert json.dumps(s.panel.template, sort_keys=True) == before
    assert s.panel.inbounds[0]["enable"] is False


def test_removing_the_assignment_removes_the_route_before_the_inbound(s):
    tid = s.ready_tunnel()
    s.route("TUNNEL", tid)
    s.sync()
    s.panel.events.clear()
    removed = s.post(f"/api/ras/endpoint/{s.endpoint}/assignments/{s.assignment}/remove").json()
    assert removed["ok"] is True
    kinds = [e[0] for e in s.panel.events]
    assert kinds.index("xray") < kinds.index("inbound_del")
    assert s.panel.template == base_template()


def test_a_tunnel_in_use_by_a_route_cannot_be_removed(s):
    tid = s.ready_tunnel()
    s.route("TUNNEL", tid)
    assert s.post(f"/api/tunnels/{tid}/remove", {"confirm_name": "egress-1"}).json()["detail"] == "tunnel_in_use"


def test_route_choices_are_validated_and_owner_only(s):
    assert s.route("FIXED_OUTBOUND").json()["detail"] == "route_mode_invalid"
    assert s.route("TUNNEL", "nope").json()["detail"] == "tunnel_missing"
    tid, *_ = s.tunnel()
    assert s.route("DIRECT", tid).json()["detail"] == "route_mode_invalid"
    op = s.login("op", "op-password")
    assert s.post(f"/api/ras/endpoint/{s.endpoint}/assignments/{s.assignment}/route", {"mode": "DIRECT"}, op).status_code == 403
    other = s.post("/api/ras", {"kind": "shahan", "name": "sh", "endpoint": "https://sh.test/", "username": "a", "password": "b"}).json()["id"]
    assert s.post(f"/api/ras/endpoint/{other}/assignments/{s.assignment}/route", {"mode": "DIRECT"}).json()["detail"] == "route_unsupported"


def test_preview_describes_the_change_and_writes_nothing(s):
    tid = s.ready_tunnel()
    body = {"mode": "TUNNEL", "tunnel_id": tid}
    url = f"/api/ras/endpoint/{s.endpoint}/assignments/{s.assignment}/route/preview"
    early = s.post(url, body).json()
    assert early["previewable"] is False and early["reason"] == "inbound_not_created_yet" and early["tunnel_ready"] is True
    s.route("DIRECT")
    s.sync()
    s.panel.events.clear()
    shown = s.post(url, body).json()
    assert shown["previewable"] is True and shown["changes"] is True and shown["outbound"] == "added" and shown["writes_done"] is False
    assert s.panel.events == [] and s.panel.route_rules()[0]["outboundTag"] == "direct"
    fake, s.app.state.ras.transport_for = s.app.state.ras.transport_for, None                            # the real transport, no switch: the test network refuses it
    unreachable = s.post(url, body)
    assert "remote_not_authorized" not in unreachable.text and (unreachable.status_code != 200 or unreachable.json().get("previewable") is False)
    s.app.state.ras.transport_for = fake
    assert s.post(url, {"mode": "DIRECT"}).json()["fails_closed"] is False
    with s.app.state.sessions() as db:
        db.get(Tunnel, tid).state = "degraded"
        db.commit()
    assert s.post(url, body).json()["fails_closed"] is True                            # the preview says so before anything is applied


def test_clearing_a_blocked_route_switches_the_inbound_back_on_to_follow_the_customer(s):
    tid = s.ready_tunnel()
    s.route("TUNNEL", tid)
    s.sync()
    s.net.mismatch = True
    s.post(f"/api/tunnels/{tid}/health")
    s.sync()                                                                          # blocked: inbound off
    assert s.panel.inbounds[0]["enable"] is False
    assert s.post(f"/api/ras/endpoint/{s.endpoint}/assignments/{s.assignment}/route/clear").json()["outcome"] == "removal_pending"
    assert s.sync()["ok"] is True
    assert s.panel.inbounds[0]["enable"] is True and s.panel.template == base_template()


def test_a_client_on_several_inbounds_gets_the_link_of_the_protocol_it_is_assigned():
    """3x-ui 3.9 lists one link per inbound the client is on; each assignment must keep its own protocol's link."""
    from ng.ras.sanaei import SanaeiClient
    links = ["vless://u@h:20001?type=tcp#a", "vmess://Zm9v", "trojan://p@h:20003#t", "ss://YQ@h:20004#s"]

    def panel(method, path, **kw):
        return 200, {"success": True, "obj": list(links)}, ""
    client = SanaeiClient(panel)
    assert client.subscription("e", "vmess") == "vmess://Zm9v"
    assert client.subscription("e", "shadowsocks") == "ss://YQ@h:20004#s"
    assert client.subscription("e", "trojan") == "trojan://p@h:20003#t"
    assert client.subscription("e") == links[0]                                    # no protocol asked: the first link
    links[:] = ["vless://u@h:20001#a"]
    assert client.subscription("e", "trojan") == ""                                # never another protocol's link
