"""The one-page One-Click: source, destinations with a type and a Distance each, the Sanaei domain and protocols, ONE preview and ONE approval, then everything runs by itself:
permission for the listed servers, every tunnel installed and proven, Sanaei attached to the tunnels in Distance order. Tunnel engines are the pool tests' in-memory ones
(the chain and its gates are what is proven here, never a live data path); FRP, the panel, the certificate host and the servers are the same synthetic fakes the other
setup tests use."""
import json

import pytest

from ng.models import RasInboundRoute, Tunnel, TunnelServer
from tests.test_group_egress import Egress
from tests.test_server_domain import DOMAIN
from tests.test_tunnel_pool import fakes  # noqa: F401  (the in-memory engines)
from tests.test_tunnels_service import EXI

FRANCE, GERMANY = "root@198.51.100.20", "root@198.51.100.30"


def reads_only(log) -> bool:
    """The preview and a refused request may read the Sanaei server (certificate preflight and status); they never run anything that changes it."""
    return all(c.startswith((": preflight", ": cert-status")) for c in log)


class Page(Egress):
    def __init__(self):
        super().__init__()
        self.france = self.server("france-1", FRANCE, "exit", approve=False)
        self.germany = self.server("germany-1", GERMANY, "exit", approve=False)
        with self.app.state.sessions() as db:                                     # the source is registered too, but this page is where it is allowed
            db.get(TunnelServer, self.server_id).write_approved_at = None
            db.commit()

    def body(self, rows=None, **extra):
        rows = [{"exit_id": self.france, "engine": "frp_egress", "distance": 1}, {"exit_id": self.germany, "engine": "gost", "distance": 2}] if rows is None else rows
        return {"tunnels": rows, "domain": DOMAIN, **extra}

    def preview(self, **kw):
        return self.post(f"/api/tunnels/servers/{self.server_id}/one-click/preview", self.body(**kw)).json()

    def go(self, confirm=True, **kw):
        body = self.body(**kw)
        if confirm:
            body["confirm_servers"] = ["iran-1", "france-1", "germany-1"]
        return self.post(f"/api/tunnels/servers/{self.server_id}/one-click", body)

    def tunnels(self):
        with self.app.state.sessions() as db:
            return {t.name: (t.engine, t.state, t.distance, t.control_port, t.proxy_port) for t in db.query(Tunnel).filter(Tunnel.state != "removed").all()}

    def approved(self):
        with self.app.state.sessions() as db:
            return {s.name: s.write_approved_at is not None for s in db.query(TunnelServer).all()}


@pytest.fixture
def p(monkeypatch, fakes):
    page = Page()
    page.fakes = fakes
    return page


def test_the_preview_is_one_list_of_servers_tunnels_and_sanaei_and_it_changes_nothing(p):
    found = p.preview()
    assert found["needs_approval"] == ["iran-1", "france-1", "germany-1"] and found["writes_done"] is False and found["blockers"] == []
    assert [(r["exit"]["name"], r["engine"], r["distance"], r["action"]) for r in found["tunnels"]] == [("france-1", "frp_egress", 1, "create"), ("germany-1", "gost", 2, "create")]
    assert found["sanaei"]["domain"] == DOMAIN and found["sanaei"]["dns"]["ok"] is True and found["traffic"] == "tunnels"
    assert p.tunnels() == {} and p.approved() == {"iran-1": False, "france-1": False, "germany-1": False} and p.panel.inbounds == [] and reads_only(p.host.log)


def test_nothing_runs_without_the_one_approval_and_with_it_the_whole_setup_finishes_by_itself(p):
    refused = p.go(confirm=False)
    assert refused.status_code == 400 and refused.json()["detail"] == "approval_required"
    assert p.approved() == {"iran-1": False, "france-1": False, "germany-1": False} and p.tunnels() == {} and reads_only(p.host.log)
    job = p.go().json()
    assert job["state"] == "succeeded", job
    result = job["result"]
    assert result["state"] == "ready" and result["setup"]["state"] == "ready" and sorted(result["approved"]) == ["france-1", "germany-1", "iran-1"]
    assert [(t["destination"], t["engine"], t["distance"], t["ok"]) for t in result["tunnels"]] == [("france-1", "frp_egress", 1, True), ("germany-1", "gost", 2, True)]
    assert all(p.approved().values())
    rows = p.tunnels()
    assert {v[1] for v in rows.values()} == {"ready"} and sorted(v[2] for v in rows.values()) == [1, 2]
    ports = [port for v in rows.values() for port in v[3:]]
    assert len(ports) == len(set(ports))                                                    # control and proxy ports never collide between the tunnels
    first, second = (t["tunnel_id"] for t in result["tunnels"])
    with p.app.state.sessions() as db:
        routes = [(r.tunnel_id, json.loads(r.candidates), r.mode) for r in db.query(RasInboundRoute).filter(RasInboundRoute.endpoint_id == p.endpoint).all()]
    assert len(routes) == 4 and all(r == (first, [first, second], "TUNNEL") for r in routes)      # Sanaei follows the group: Distance 1 carries, Distance 2 stands by
    assert p.view()["traffic"]["active_id"] == first and {x["state"] for x in p.view()["protocol_states"]} == {"verified"}
    assert p.domain()["state"] == "active"


def test_a_destination_that_fails_leaves_the_other_tunnel_and_sanaei_working_and_the_report_is_partial(p):
    p.fakes["gost"].fail_install = True
    result = p.go().json()["result"]
    assert result["state"] == "partial" and result["setup"]["state"] == "ready"
    by = {t["engine"]: t for t in result["tunnels"]}
    assert by["frp_egress"]["ok"] is True and by["gost"]["ok"] is False and by["gost"]["reason"]
    assert p.tunnels()["iran-1-france-1-frp_egress"][1] == "ready"
    with p.app.state.sessions() as db:
        cands = {tuple(json.loads(r.candidates)) for r in db.query(RasInboundRoute).filter(RasInboundRoute.endpoint_id == p.endpoint).all()}
    assert cands == {(by["frp_egress"]["tunnel_id"],)}                                      # only the tunnel that proved itself is in the group
    p.fakes["gost"].fail_install = False                                                    # the Owner presses it again: only what was missing is done
    again = p.go().json()["result"]
    assert again["state"] == "ready" and len(p.tunnels()) == 2 and len(p.panel.inbounds) == 4
    assert [e for e in p.panel.events if e[0] == "add"].__len__() == 4


def test_if_no_tunnel_comes_up_sanaei_is_not_started_behind_the_policy_and_the_run_says_so(p):
    for fake in p.fakes.values():
        fake.fail_install = True
    # FRP is the real engine on the fake hosts: make its destination unusable too
    p.hosts[FRANCE].down = True
    result = p.go(rows=[{"exit_id": p.france, "engine": "frp_egress", "distance": 1}, {"exit_id": p.germany, "engine": "gost", "distance": 2}]).json()["result"]
    assert result["state"] == "failed" and result["setup"]["reason"] == "no_tunnel_ready" and not any(t["ok"] for t in result["tunnels"])
    assert p.panel.inbounds == [] and result["tunnels"][0]["reason"]                         # no inbound was made, and each failure carries its reason


def test_without_destinations_the_page_sets_up_sanaei_directly_and_says_so(p):
    found = p.preview(rows=[])
    assert found["traffic"] == "direct" and found["tunnels"] == [] and found["needs_approval"] == ["iran-1"]
    job = p.post(f"/api/tunnels/servers/{p.server_id}/one-click", p.body(rows=[], confirm_servers=["iran-1"])).json()
    assert job["result"]["state"] == "ready" and p.view()["traffic"]["mode"] == "direct" and p.tunnels() == {}


@pytest.mark.parametrize("rows, code", [
    ([{"exit_id": "missing", "engine": "gost"}], "server_missing"),
    ([{"exit_id": "SELF", "engine": "gost"}], "egress_requires_separate_hosts"),
    ([{"exit_id": "FRANCE", "engine": "nonsense"}], "engine_unsupported"),
    ([{"exit_id": "FRANCE", "engine": "wstunnel"}], "engine_unsupported"),
    ([{"exit_id": "FRANCE", "engine": "gost", "distance": 0}], "invalid_distance"),
    ([{"exit_id": "FRANCE", "engine": "gost", "distance": 1}, {"exit_id": "FRANCE", "engine": "gost", "distance": 2}], "entry_duplicate"),
])
def test_every_bad_row_is_refused_before_anything_is_queued_and_named(p, rows, code):
    swap = {"SELF": p.server_id, "FRANCE": p.france}
    rows = [dict(r, exit_id=swap.get(r["exit_id"], r["exit_id"])) for r in rows]
    answer = p.go(rows=rows)
    assert answer.status_code == 400 and answer.json()["detail"] == code, answer.text
    assert p.http.get("/api/jobs", headers=p.auth).json()["items"] == [] and p.tunnels() == {} and p.host.log == [] and p.approved()["france-1"] is False


def test_trojan_without_a_domain_is_refused_here_too_and_the_domain_is_part_of_the_one_request(p):
    answer = p.go(domain="")
    assert answer.status_code == 400 and answer.json()["detail"] == "domain_required_for_tls"
    assert p.preview(domain="")["blockers"][0]["code"] == "domain_required_for_tls"
    p.hosts[FRANCE].down = False
    without = p.go(rows=[], domain="", protocols=["vless"], confirm=False)
    assert without.status_code == 400 and without.json()["detail"] == "approval_required"


def test_the_same_page_can_be_run_again_with_another_tunnel_added_and_nothing_is_duplicated(p):
    first = p.go().json()["result"]
    assert first["state"] == "ready"
    third = p.server("spain-1", "root@198.51.100.40", "exit", approve=False)
    p.hosts["root@198.51.100.40"] = p.net.add("exit3", "198.51.100.40")
    again = p.post(f"/api/tunnels/servers/{p.server_id}/one-click", p.body(rows=[
        {"exit_id": p.france, "engine": "frp_egress", "distance": 1}, {"exit_id": p.germany, "engine": "gost", "distance": 2},
        {"exit_id": third, "engine": "rathole", "distance": 3}], confirm_servers=["spain-1"])).json()
    assert again["result"]["state"] == "ready" and len(p.tunnels()) == 3 and len(p.panel.inbounds) == 4
    ids = [t["tunnel_id"] for t in again["result"]["tunnels"]]
    with p.app.state.sessions() as db:
        assert {tuple(json.loads(r.candidates)) for r in db.query(RasInboundRoute).filter(RasInboundRoute.endpoint_id == p.endpoint).all()} == {tuple(ids)}
    assert [t["action"] for t in p.preview(rows=[{"exit_id": p.france, "engine": "frp_egress", "distance": 1}])["tunnels"]] == ["reuse"]


# ----------------------------------------------------------------------------- the page's own request, run under Node (the real code, not a copy)


import shutil
import subprocess
from pathlib import Path

NODE = shutil.which("node")
FRONTEND = Path(__file__).resolve().parents[1] / "frontend/src"


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_pages_request_keeps_every_complete_row_with_its_distance_and_the_domain_and_ignores_unfinished_rows():
    script = """
import { oneClickBody, oneClickKey, rowProblem } from "./sanaeiSetup.js"
const form = { domain: " Sanaei.Example.com ", email: "", protocols: ["vless", "trojan"] }
const rows = [{ exit_id: "a", engine: "gost", distance: "2" }, { exit_id: "b", engine: "frp_egress", distance: 1 }, { exit_id: "", engine: "", distance: 3 }]
const out = { body: oneClickBody(form, rows, ["TAD"]), key: oneClickKey(form, rows) }
rows[0].distance = 5
out.keyAfterDistance = oneClickKey(form, rows)
out.problems = [rowProblem({ exit_id: "a", engine: "gost", distance: 0 }, 0, [{ exit_id: "a", engine: "gost" }]), rowProblem({ exit_id: "a", engine: "gost", distance: 2 }, 1, [{ exit_id: "a", engine: "gost" }, { exit_id: "a", engine: "gost" }]),
  rowProblem({ exit_id: "", engine: "gost", distance: 2 }, 0, []), rowProblem({ exit_id: "a", engine: "gost", distance: 2 }, 0, [{ exit_id: "a", engine: "gost" }])]
out.noConfirm = "confirm_servers" in oneClickBody(form, rows)
console.log(JSON.stringify(out))
"""
    done = subprocess.run([NODE, "--input-type=module", "-e", script], capture_output=True, text=True, cwd=FRONTEND, timeout=60)
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout)
    assert out["body"] == {"protocols": ["vless", "trojan"], "tunnels": [{"exit_id": "a", "engine": "gost", "distance": 2}, {"exit_id": "b", "engine": "frp_egress", "distance": 1}],
                           "domain": "sanaei.example.com", "confirm_servers": ["TAD"]}
    assert out["key"] != out["keyAfterDistance"] and out["noConfirm"] is False
    assert out["problems"] == ["invalid_distance", "entry_duplicate", "m_entryIncomplete", ""]
