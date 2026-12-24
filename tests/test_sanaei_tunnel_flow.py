"""The Sanaei one-click panel can create its own tunnel. The panel chains EXISTING endpoints (no backend change): allow changes on each server right there, check both servers
(read-only), install what is missing and prove real traffic, select the tunnel, then the setup sends every inbound through it. Direct stays available. Engines are replaced by the pool
tests' in-memory ones: what is proven here is the chain and its gates, never a live data path."""
import json
import re
from pathlib import Path

import pytest

from tests.test_tunnel_pool import fakes  # noqa: F401  (the in-memory engines)
from tests.test_tunnels_service import EXI, SRC, World

SRC_DIR = Path(__file__).resolve().parents[1] / "frontend/src"
SERVERS = (SRC_DIR / "views/Servers.vue").read_text(encoding="utf-8")
STRINGS = (SRC_DIR / "i18nManage.js").read_text(encoding="utf-8")


def pair_of(key):
    found = re.search(r'\b%s: \[("(?:[^"\\]|\\.)*"),\s*("(?:[^"\\]|\\.)*")\]' % re.escape(key), STRINGS)
    assert found, key
    return json.loads(found.group(1)), json.loads(found.group(2))


@pytest.fixture
def w(monkeypatch, fakes):
    world = World()
    world.app.state.jobs.inline = True
    world.tad = world.server("TAD", SRC, "source", approve=False)           # registered and SSH-tested, but changes are not allowed yet: "Write confirmation: No"
    world.vds = world.server("VDS", EXI, "exit", approve=False)
    return world


def approve(w, sid, name, scope=None):
    return w.post(f"/api/tunnels/servers/{sid}/approve-writes", {"scope": scope or pair_of("m_scopeDefault")[0], "confirm_name": name})


def test_only_tunnel_types_the_project_really_supports_are_offered(w, fakes):
    by = {e["id"]: e["state"] for e in w.http.get("/api/tunnels/engines", headers=w.auth).json()["items"]}
    assert by["frp_egress"] == "available" and all(by[name] == "available" for name in fakes)
    assert by["wstunnel"] == "not_ported" and by["spoof_tunnel"] == "unsupported"              # listed, never offered: the panel filters on state == "available"


def test_nothing_is_installed_until_each_server_is_allowed_and_the_panels_default_approval_is_accepted(w):
    body = {"source_id": w.tad, "exit_id": w.vds, "engines": [{"engine": "gost", "distance": 1, "ping_check": True}]}
    assert w.post("/api/tunnels/pool/preflight", body).json()["detail"] == "write_not_approved"
    assert w.post("/api/tunnels/pool", body).json()["detail"] == "write_not_approved"
    assert w.http.get("/api/tunnels", headers=w.auth).json()["items"] == []
    assert approve(w, w.tad, "wrong-name").json()["detail"] == "confirmation_mismatch"           # the typed name is still the safety
    for scope in pair_of("m_scopeDefault"):                                                    # the sentence the panel sends, in both languages
        assert 8 <= len(scope) <= 200
    assert approve(w, w.tad, "TAD").status_code == 200 and approve(w, w.vds, "VDS").status_code == 200
    rows = {s["name"]: s for s in w.http.get("/api/tunnels/servers", headers=w.auth).json()["items"]}
    assert rows["TAD"]["write_approved"] is True and rows["VDS"]["write_approved"] is True


def test_check_install_prove_select_and_the_setup_routes_every_inbound_through_the_tunnel(w, fakes):
    approve(w, w.tad, "TAD")
    approve(w, w.vds, "VDS")
    body = {"source_id": w.tad, "exit_id": w.vds, "engines": [{"engine": "gost", "distance": 1, "ping_check": True}]}
    before = len(w.hosts[SRC].log) + len(w.hosts[EXI].log)
    report = w.post("/api/tunnels/pool/preflight", body).json()
    assert report["writes_done"] is False and report["engines"][0]["ok"] is True                    # the "Check servers" button: read-only, one read per server
    assert len(w.hosts[SRC].log) + len(w.hosts[EXI].log) == before + 2
    job = w.post("/api/tunnels/pool", body).json()                                                   # the "Install & configure tunnel" button
    assert job["state"] == "succeeded", job
    result = job["result"]["results"][0]
    assert result["ok"] is True and result["tunnel_id"] and result["observed_exit_ip"] == fakes["gost"].ip      # traffic proven before it can be selected
    # what the panel's dropdown is filled from
    items = [t for t in w.http.get("/api/tunnels", headers=w.auth).json()["items"] if t["source"]["id"] == w.tad and t["state"] != "removed"]
    assert [(t["exit"]["name"], t["state"]) for t in items] == [("VDS", "ready")]
    # the setup with that tunnel: every shared inbound leaves through it, failing closed; and with none, traffic stays direct (the option is kept)
    tunnelled = w.post(f"/api/tunnels/servers/{w.tad}/setup/preview", {"tunnel_id": result["tunnel_id"]}).json()
    assert tunnelled["server_write_approved"] is True and tunnelled["writes_done"] is False
    assert "fail closed" in next(s["detail"] for s in tunnelled["steps"] if s["step"] == "routes")
    direct = w.post(f"/api/tunnels/servers/{w.tad}/setup/preview", {"tunnel_id": ""}).json()
    assert "directly" in next(s["detail"] for s in direct["steps"] if s["step"] == "routes")
    # pressing install again reuses the tunnel: nothing is installed twice
    again = w.post("/api/tunnels/pool", body).json()
    assert again["state"] == "succeeded" and len(w.http.get("/api/tunnels", headers=w.auth).json()["items"]) == 1


def test_the_install_dialog_is_one_form_with_add_tunnel_selection_and_the_direct_option_and_the_per_tunnel_actions_live_in_the_tunnel_manager():
    ONE = (SRC_DIR / "components/OneClickSetup.vue").read_text(encoding="utf-8")
    for needle in ('data-field="source"', 'data-action="add-tunnel"', 'data-action="entry-remove"', 'data-field="tunnel-exit"', 'data-field="tunnel-engine"',
                   'data-field="tunnel-distance"', 'data-field="domain"', 's_domainExample', 'data-action="preview-setup"', 'data-action="run-setup"', 'data-field="allow-servers"',
                   "/one-click/preview", "/one-click", "ServerQuickAdd", 'data-list="status"', "<Modal"):
        assert needle in ONE, needle
    for gone in ('data-action="tunnel-install"', 'data-action="tunnel-edit"', 'data-action="tunnel-remove"', "runCleanup", "/rename", "/preference"):
        assert gone not in ONE, gone                                                                                       # not duplicated here: the Tunnel Manager owns them
    MANAGER = (SRC_DIR / "views/Tunnels.vue").read_text(encoding="utf-8") + (SRC_DIR / "components/TunnelFormModal.vue").read_text(encoding="utf-8")
    for needle in ('data-action="edit"', 'data-action="test"', 'data-action="delete"', 'data-action="add-tunnel"', "/jobs/health", "/rename", "/preference", "runCleanup", "/api/tunnels/pool"):
        assert needle in MANAGER, needle
    assert 'x.state === "available"' in ONE                                                                                 # only supported tunnel types
    assert "/approve-writes" not in ONE and "/api/tunnels/pool" not in ONE                                                   # no scattered steps: the one run does them
    assert 'use-tunnel' not in ONE and 'data-field="use-direct"' not in ONE                                                  # nothing to pick by hand: Distance and health decide
    assert "OneClickSetup" in SERVERS and 'data-form="oneclick"' not in SERVERS                                              # one copy of the form
    assert "balance" not in ONE.lower()                                                                                      # nothing is load-balanced
    used = set(re.findall(r"t\('(m_[A-Za-z0-9]+)'\)", ONE)) | {"m_scopeDefault", "m_entryIncomplete"}
    for key in sorted(used):
        en, fa = pair_of(key)
        assert en.strip() and fa.strip(), key


# ============================================================================================================ several tunnels for one source: the backend already supports them

def second_exit(w, name="VDS2", ip="198.51.100.30"):
    """Another registered foreign server, with its own in-memory host."""
    target = "root@" + ip
    w.hosts[target] = w.net.add("exit2", ip)
    return w.server(name, target, "exit", approve=False)


def pool(w, exit_id, engines):
    return w.post("/api/tunnels/pool", {"source_id": w.tad, "exit_id": exit_id, "engines": engines}).json()


def rows(w):
    return {t["name"]: t for t in w.http.get("/api/tunnels", headers=w.auth).json()["items"]}


def test_several_tunnels_for_one_source_to_different_destinations_and_types_each_with_its_own_ports(w, fakes):
    other = second_exit(w)
    for sid, name in ((w.tad, "TAD"), (w.vds, "VDS"), (other, "VDS2")):
        approve(w, sid, name)
    pool(w, w.vds, [{"engine": "gost", "distance": 100}, {"engine": "rathole", "distance": 100}])             # TAD -> VDS twice (two types)
    pool(w, other, [{"engine": "gost", "distance": 100}])                                                       # TAD -> another foreign server
    made = rows(w)
    assert sorted((t["exit"]["name"], t["engine"]) for t in made.values()) == [("VDS", "gost"), ("VDS", "rathole"), ("VDS2", "gost")]
    assert all(t["source"]["id"] == w.tad and t["state"] == "ready" for t in made.values())
    ports = [p for t in made.values() for p in (t["control_port"], t["proxy_port"])]
    assert len(ports) == len(set(ports)) == 6                                                                    # no two tunnels share a port, a name or an identifier
    assert len({t["id"] for t in made.values()}) == 3 and len(set(made)) == 3
    again = pool(w, w.vds, [{"engine": "gost", "distance": 100}])                                               # an existing tunnel is reused, not duplicated
    assert again["state"] == "succeeded" and len(rows(w)) == 3


def test_each_tunnel_has_its_own_lifecycle_and_a_failing_one_does_not_touch_the_others(w, fakes):
    other = second_exit(w)
    for sid, name in ((w.tad, "TAD"), (w.vds, "VDS"), (other, "VDS2")):
        approve(w, sid, name)
    pool(w, w.vds, [{"engine": "gost", "distance": 100}])
    fakes["rathole"].fail_install = True
    failed = pool(w, other, [{"engine": "rathole", "distance": 100}])
    assert failed["state"] == "failed"
    made = rows(w)
    good, bad = next(t for t in made.values() if t["engine"] == "gost"), next(t for t in made.values() if t["engine"] == "rathole")
    assert good["state"] == "ready" and bad["state"] == "failed"                                                 # the failure stayed on its own tunnel
    # disable and enable one tunnel; the other keeps running
    assert w.post(f"/api/tunnels/{good['id']}/jobs/stop").json()["state"] == "succeeded"
    assert rows(w)[good["name"]]["state"] == "stopped" and rows(w)[bad["name"]]["state"] == "failed"
    assert w.post(f"/api/tunnels/{good['id']}/jobs/start").json()["state"] == "succeeded" and rows(w)[good["name"]]["state"] == "ready"
    # edit (rename, preference) never touches the install; remove one tunnel, the other stays
    assert w.post(f"/api/tunnels/{good['id']}/rename", {"name": "TAD-main"}).status_code == 200
    assert w.post(f"/api/tunnels/{good['id']}/preference", {"distance": 7, "ping_check": False}).status_code == 200
    now = rows(w)["TAD-main"]
    assert (now["distance"], now["ping_check"], now["state"]) == (7, False, "ready")
    cleaned = w.post("/api/tunnels/cleanup", {"confirm": True, "tunnel_ids": [bad["id"]]})
    assert cleaned.status_code == 200
    assert [t["name"] for t in w.http.get("/api/tunnels", headers=w.auth).json()["items"] if t["state"] != "removed"] == ["TAD-main"]


def test_sanaei_uses_only_the_tunnel_selected_for_this_source_and_none_means_direct(w, fakes):
    other = second_exit(w)
    for sid, name in ((w.tad, "TAD"), (w.vds, "VDS"), (other, "VDS2")):
        approve(w, sid, name)
    pool(w, w.vds, [{"engine": "gost", "distance": 100}, {"engine": "rathole", "distance": 100}])
    ids = [t["id"] for t in rows(w).values()]
    for tid in ids:                                                                                              # either verified tunnel can be the one Sanaei uses
        plan = w.post(f"/api/tunnels/servers/{w.tad}/setup/preview", {"tunnel_id": tid}).json()
        assert "fail closed" in next(s["detail"] for s in plan["steps"] if s["step"] == "routes")
    codes = lambda answer: [b["code"] for b in answer.json()["blockers"]]
    assert "tunnel_missing" in codes(w.post(f"/api/tunnels/servers/{w.tad}/setup/preview", {"tunnel_id": "missing"}))          # the preview names it; a run refuses it
    assert w.post(f"/api/tunnels/servers/{w.tad}/setup", {"tunnel_id": "missing", "protocols": ["vless"]}).json()["detail"] == "tunnel_missing"
    elsewhere = w.server("TAD2", "root@203.0.113.50", "source", approve=False)
    assert "tunnel_not_for_server" in codes(w.post(f"/api/tunnels/servers/{elsewhere}/setup/preview", {"tunnel_id": ids[0]}))         # never another server's tunnel
    assert "directly" in next(s["detail"] for s in w.post(f"/api/tunnels/servers/{w.tad}/setup/preview", {"tunnel_id": ""}).json()["steps"] if s["step"] == "routes")
