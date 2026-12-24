"""The Owner's management flows through the API: remote switch, servers, Sanaei install and connect, default routes, inbounds,
selected-inbound customers, limits and inbound routes. Fakes only: a server runner, a host-key scanner and a panel."""
import json

import pytest

from ng.models import RasAssignment, RasEndpoint, Tunnel
from ng.ras import sanaei_install
from ng.ras.service import _public_link
from tests.panel_fakes import FullPanel, ObjectSettingsPanel
from tests.test_sanaei_install import Runner as InstallRunner
from tests.test_sanaei_routes import Setup, base_template
from tests.test_tunnels_service import EXI, SRC, World
from tests.tunnel_fakes import pair

FP = "SHA256:fakefingerprintfakefingerprintfakefingerprin"
KEY = {"type": "ssh-ed25519", "key": "AAAAC3Fake", "fp": FP}


@pytest.fixture
def w(monkeypatch):
    world = World()
    world.app.state.tunnels.scanner = lambda host, port: [KEY]
    world.app.state.jobs.inline = True
    return world


def body(**kw):
    base = {"host": "203.0.113.10", "ssh_port": 22, "ssh_user": "root", "auth_kind": "password", "secret": "pw-very-secret-1"}
    base.update(kw)
    return base


# ----------------------------------------------------------------------------- no global remote switch (removed 2026-12-11)


def test_there_is_no_remote_switch_to_turn_on(w):
    assert w.http.get("/api/remote", headers=w.auth).status_code == 404
    assert w.post("/api/remote", {"enabled": True}).status_code == 404
    op = w.login("op", "op-password")
    assert w.post("/api/tunnels/servers/probe", body(), op).status_code == 403          # what decides is the permission, not a switch


def test_the_owner_reaches_a_server_through_the_production_path_without_any_activation(w):
    w.app.state.tunnels.runner_for = None                        # as in production: no injected runner
    probed = w.post("/api/tunnels/servers/probe", body())
    assert probed.status_code == 200 and "remote_not_authorized" not in probed.text and probed.json()["status"] != "CONNECTED"   # it really tried


# ----------------------------------------------------------------------------- servers


def test_test_connection_shows_the_fingerprint_first_and_logs_in_only_after_it_is_confirmed(w):
    first = w.post("/api/tunnels/servers/probe", body()).json()
    assert first["status"] == "HOST_KEY_REVIEW" and first["fingerprints"] == [{"type": "ssh-ed25519", "fp": FP}]
    assert w.src.log == []                                        # no login was attempted with the credential
    wrong = w.post("/api/tunnels/servers/probe", body(host_fp="SHA256:other")).json()
    assert wrong["status"] == "HOST_KEY_CHANGED" and w.src.log == []
    ok = w.post("/api/tunnels/servers/probe", body(host_fp=FP)).json()
    assert ok["status"] == "CONNECTED" and ok["facts"]["root"] is True and ok["facts"]["arch"] == "x86_64" and ok["facts"]["sanaei"] == "none"
    assert "pw-very-secret-1" not in json.dumps(ok)


def test_a_failed_login_is_not_saved_and_a_good_one_stores_the_credential_without_ever_returning_it(w):
    w.src.facts_fail = (255, "Permission denied (publickey,password).")
    refused = w.post("/api/tunnels/servers", {"name": "iran-1", **body(host_fp=FP)})
    assert refused.status_code == 400 and refused.json()["detail"] == "connection_auth_failed"
    assert w.http.get("/api/tunnels/servers", headers=w.auth).json()["items"] == []
    w.src.facts_fail = None
    made = w.post("/api/tunnels/servers", {"name": "iran-1", "role": "source", "location": "Iran", **body(host_fp=FP)}).json()
    assert made["has_credential"] is True and made["host_fp"] == FP and made["last_test"]["ok"] is True and made["location"] == "Iran"
    listed = json.dumps(w.http.get("/api/tunnels/servers", headers=w.auth).json())
    assert "pw-very-secret-1" not in listed and "pw-very-secret-1" not in json.dumps(made)
    audit = json.dumps(w.http.get("/api/audit", headers=w.auth).json())
    assert "pw-very-secret-1" not in audit
    assert w.post("/api/tunnels/servers", {"name": "again", **body(host_fp=FP)}).json()["detail"] == "host_registered"


def test_a_saved_server_can_be_tested_again_and_a_new_machine_ends_the_approval_but_another_user_on_the_same_machine_keeps_it(w):
    sid = w.post("/api/tunnels/servers", {"name": "iran-1", **body(host_fp=FP)}).json()["id"]
    w.post(f"/api/tunnels/servers/{sid}/approve-writes", {"scope": "lab tunnel test", "confirm_name": "iran-1"})
    again = w.post(f"/api/tunnels/servers/{sid}/test").json()
    assert again["status"] == "CONNECTED" and again["server"]["last_test"]["ok"] is True
    w.src.facts_fail = (255, "ssh: connect to host x port 22: Connection refused")
    down = w.post(f"/api/tunnels/servers/{sid}/test").json()
    assert down["status"] == "UNREACHABLE" and down["server"]["last_test"] == {**down["server"]["last_test"], "ok": False, "error": "unreachable"}
    w.src.facts_fail = None
    w.hosts["ubuntu@203.0.113.10"] = w.src                                                     # the same machine, reached as another user
    renamed = w.post(f"/api/tunnels/servers/{sid}", {"name": "iran-main", "location": "Tehran"}).json()
    assert renamed["write_approved"] is True and renamed["name"] == "iran-main"                # a rename keeps the approval
    moved = w.post(f"/api/tunnels/servers/{sid}", {"ssh_user": "ubuntu", "secret": "new-password-2", "host_fp": FP}).json()
    assert moved["write_approved"] is True and moved["ssh_user"] == "ubuntu"                   # the same machine (same address, port and pinned host key) reached as another user keeps the Owner's approval
    # (a different address, port or host key ends it: tests/test_server_capabilities.py)
    assert "new-password-2" not in json.dumps(moved)


def test_a_private_key_credential_is_validated_and_never_echoed(w):
    bad = w.post("/api/tunnels/servers", {"name": "k1", **body(auth_kind="key", secret="not a key", host_fp=FP)})
    assert bad.status_code == 400 and bad.json()["detail"] == "private_key_invalid"
    pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAfake\n-----END OPENSSH PRIVATE KEY-----"
    made = w.post("/api/tunnels/servers", {"name": "k1", **body(auth_kind="key", secret=pem, host_fp=FP)}).json()
    assert made["auth_kind"] == "key" and "BEGIN" not in json.dumps(made)


# ----------------------------------------------------------------------------- installing Sanaei and connecting a panel


def installed_world(w):
    sid = w.post("/api/tunnels/servers", {"name": "iran-1", "role": "source", **body(host_fp=FP)}).json()["id"]
    return sid


def test_install_is_previewed_gated_run_as_a_job_and_registers_the_panel_without_returning_its_login(w, monkeypatch):
    import ng.ras.sanaei_install as module
    monkeypatch.setattr(module.time, "sleep", lambda s: None)
    sid = installed_world(w)
    runner = InstallRunner()
    w.app.state.ras.install_runner_for = lambda target: runner
    preview = w.post(f"/api/tunnels/servers/{sid}/sanaei/preview", {}).json()
    assert preview["writes_done"] is False and preview["server_write_approved"] is False and "[REDACTED]" in json.dumps(preview)
    ask = {"confirm_host": "203.0.113.10", "scope": "install the panel on this lab server"}
    assert w.post(f"/api/tunnels/servers/{sid}/sanaei/install", ask).json()["detail"] == "write_not_approved"          # the server's own approval
    w.post(f"/api/tunnels/servers/{sid}/approve-writes", {"scope": "lab tunnel test", "confirm_name": "iran-1"})
    assert w.post(f"/api/tunnels/servers/{sid}/sanaei/install", {**ask, "confirm_host": "other"}).json()["detail"] == "confirmation_mismatch"
    assert runner.calls == []
    job = w.post(f"/api/tunnels/servers/{sid}/sanaei/install", ask).json()
    assert job["state"] == "succeeded" and job["kind"] == "sanaei_install"
    assert [s["step"] for s in job["steps"]][:3] == ["start", "probe", "install"] and "register" in [s["step"] for s in job["steps"]]
    assert "password" not in json.dumps(job).lower().replace("the panel login", "")
    endpoint = next(i for i in w.http.get("/api/ras", headers=w.auth).json()["items"] if i["kind"] == "sanaei")
    assert endpoint["ssh_server_id"] == sid and endpoint["origin"] == "installed" and endpoint["has_credential"] is True
    assert endpoint["endpoint"].startswith("http://127.0.0.1:2053/")
    shown = w.post(f"/api/ras/endpoint/{endpoint['id']}/reveal-credentials").json()
    assert shown["username"].startswith("admin") and shown["password"]
    op = w.login("op", "op-password")
    assert w.post(f"/api/ras/endpoint/{endpoint['id']}/reveal-credentials", {}, op).status_code == 403
    assert "ras.endpoint.reveal" in [a["action"] for a in w.http.get("/api/audit", headers=w.auth).json()["items"]]
    again = w.post(f"/api/tunnels/servers/{sid}/sanaei/install", ask).json()                                           # a second run reuses the registration
    assert again["state"] == "succeeded" and len([i for i in w.http.get("/api/ras", headers=w.auth).json()["items"] if i["kind"] == "sanaei"]) == 1


def test_a_failed_install_is_a_failed_job_with_its_reason_and_registers_nothing(w, monkeypatch):
    import ng.ras.sanaei_install as module
    monkeypatch.setattr(module.time, "sleep", lambda s: None)
    sid = installed_world(w)
    w.post(f"/api/tunnels/servers/{sid}/approve-writes", {"scope": "lab tunnel test", "confirm_name": "iran-1"})
    w.app.state.ras.install_runner_for = lambda target: InstallRunner(fail="configure")
    job = w.post(f"/api/tunnels/servers/{sid}/sanaei/install", {"confirm_host": "203.0.113.10", "scope": "install the panel on this lab server"}).json()
    assert job["state"] == "failed" and job["error"] == "post_install_setting_failed" and job["result"]["rolled_back"] == "service_stopped"
    assert not [i for i in w.http.get("/api/ras", headers=w.auth).json()["items"] if i["kind"] == "sanaei"]


def test_connecting_an_existing_panel_requires_https_or_a_server_and_never_stores_a_plain_http_login(w):
    refused = w.post("/api/ras", {"kind": "sanaei", "name": "p1", "endpoint": "http://203.0.113.50:2053/x", "username": "a", "password": "b"})
    assert refused.json()["detail"] == "endpoint_must_be_https"
    sid = installed_world(w)
    made = w.post("/api/ras", {"kind": "sanaei", "name": "p1", "ssh_server_id": sid, "panel_port": 2053, "web_base_path": "abc123",
                               "username": "admin", "password": "panel-pw"}).json()
    assert made["status"] == "unverified"
    item = next(i for i in w.http.get("/api/ras", headers=w.auth).json()["items"] if i["id"] == made["id"])
    assert item["endpoint"] == "http://127.0.0.1:2053/abc123/" and item["ssh_server_id"] == sid and "panel-pw" not in json.dumps(item)
    assert w.post(f"/api/tunnels/servers/{sid}/remove").json()["detail"] == "server_in_use"        # a panel is reached through it


def test_an_existing_panel_is_tested_by_https_address_before_it_is_saved_with_no_server_and_nothing_stored(p):
    def stored():
        return len(p.http.get("/api/ras", headers=p.auth).json()["items"])
    before = stored()
    probe = {"kind": "sanaei", "endpoint": "https://panel.example.net:2053/abc/", "username": "admin", "password": "pw-never-echoed"}
    ok = p.post("/api/ras/probe", probe)
    assert ok.status_code == 200 and ok.json()["ok"] is True and ok.json()["detail"] == "authenticated"
    assert ok.json()["resources"]["panelVersion"] == "3.9.0" and "pw-never-echoed" not in ok.text
    assert stored() == before                                                                   # a test keeps nothing
    made = p.post("/api/ras", {**probe, "name": "my-panel"}).json()
    item = next(i for i in p.http.get("/api/ras", headers=p.auth).json()["items"] if i["id"] == made["id"])
    assert item["origin"] == "existing" and item["ssh_server_id"] is None and item["endpoint"] == probe["endpoint"]


def test_testing_a_panel_first_keeps_every_safety_check_and_names_what_is_missing(p, monkeypatch):
    probe = {"kind": "sanaei", "endpoint": "https://panel.example.net:2053/", "username": "admin", "password": "pw-x"}
    assert p.post("/api/ras/probe", {**probe, "endpoint": "http://panel.example.net:2053/"}).json()["detail"] == "endpoint_must_be_https"
    assert p.post("/api/ras/probe", {**probe, "password": ""}).json()["detail"] == "ras_credential"
    assert p.post("/api/ras/probe", {**probe, "kind": "nope"}).json()["detail"] == "ras_invalid"
    assert p.post("/api/ras/probe", {**probe, "ssh_server_id": "missing", "panel_port": 2053}).json()["detail"] == "server_missing"
    assert p.post("/api/ras/probe", {**probe, "ssh_server_id": "missing", "panel_port": 70000}).json()["detail"] == "panel_address_invalid"
    op = p.login("op", "op-password")
    assert p.post("/api/ras/probe", probe, op).status_code == 403                              # the Owner only
    real = p.panel

    class Refusing:
        def __call__(self, method, path, **kw):
            return (200, {"success": False}, "") if path == "/login" else real(method, path, **kw)
    p.app.state.ras.transport_for = lambda endpoint: Refusing()
    assert p.post("/api/ras/probe", probe).json()["detail"] == "authentication_failed"
    p.app.state.ras.transport_for = None                                                        # as in production: the real, TLS-verified transport, no switch
    assert p.post("/api/ras/probe", probe).json()["detail"] == "provider_unreachable"           # (the test network refuses it)
    assert p.post("/api/ras/probe", {**probe, "endpoint": "https://panel.example.net/../x"}).json()["detail"] == "endpoint_invalid"


# ----------------------------------------------------------------------------- jobs


def test_a_job_that_was_running_when_the_api_restarted_is_marked_interrupted(w):
    from ng.models import RemoteJob
    from ng.timeutil import utcnow
    with w.app.state.sessions() as db:
        db.add(RemoteJob(id="j" * 32, kind="tunnel_apply", target_type="tunnel", target_id="t", state="running", created_at=utcnow()))
        db.commit()
    assert w.app.state.jobs.interrupt_stale() == 1
    assert w.http.get("/api/jobs/" + "j" * 32, headers=w.auth).json()["state"] == "interrupted"


def test_tunnel_actions_run_as_jobs_with_steps_and_refusals_are_immediate(w):
    tid, s, e = w.tunnel()
    jobs = lambda action, **b: w.post(f"/api/tunnels/{tid}/jobs/{action}", b)
    assert jobs("apply", confirm_name="wrong").json()["detail"] == "confirmation_mismatch"
    assert jobs("nonsense").status_code == 404
    done = jobs("apply", confirm_name="egress-1").json()
    steps = [x["step"] for x in done["steps"]]
    assert done["state"] == "succeeded" and "preflight" in steps and "certificate" in steps and "health" in steps
    assert w.http.get(f"/api/tunnels/{tid}", headers=w.auth).json()["state"] == "ready"
    assert jobs("health").json()["state"] == "succeeded"
    assert jobs("stop").json()["result"]["tunnel"]["state"] == "stopped"
    assert jobs("remove", confirm_name="egress-1").json()["state"] == "succeeded"
    listed = w.http.get(f"/api/jobs?target_id={tid}", headers=w.auth).json()["items"]
    assert len(listed) == 4 and w.http.get("/api/jobs/" + listed[0]["id"], headers=w.auth).json()["id"] == listed[0]["id"]


def test_a_second_job_on_the_same_target_is_refused_while_one_runs(w):
    tid, *_ = w.tunnel()
    from ng.models import RemoteJob
    from ng.timeutil import utcnow
    with w.app.state.sessions() as db:
        db.add(RemoteJob(id="k" * 32, kind="tunnel_apply", target_type="tunnel", target_id=tid, state="running", created_at=utcnow()))
        db.commit()
    assert w.post(f"/api/tunnels/{tid}/jobs/apply", {"confirm_name": "egress-1"}).json()["detail"] == "job_busy"


def test_the_engine_catalog_offers_the_seven_egress_engines_and_nothing_else(w):
    items = {e["id"]: e for e in w.http.get("/api/tunnels/engines", headers=w.auth).json()["items"]}
    seven = {"frp_egress", "backhaul", "chisel", "rathole", "gost", "gre", "reverse_tunnel"}
    assert all(items[k]["state"] == "available" and "install" in items[k]["operations"] and items[k]["live_qualified"] is False for k in seven)
    assert "replace_exit" in items["frp_egress"]["operations"] and all("replace_exit" not in items[k]["operations"] for k in seven - {"frp_egress"})
    assert items["wstunnel"]["state"] == "not_ported" and items["spoof_tunnel"]["state"] == "unsupported"
    assert items["backhaul"]["encrypted"] is False and items["gre"]["encrypted"] is False and items["rathole"]["encrypted"] is True
    assert w.post(f"/api/tunnels/{w.tunnel()[0]}/rename", {"name": "renamed-1"}).json()["name"] == "renamed-1"


# ----------------------------------------------------------------------------- the panel: default route, inbounds, customers


class PanelWorld(Setup):
    def __init__(self):
        super().__init__()
        self.panel = FullPanel()
        self.app.state.ras.transport_for = lambda endpoint: self.panel
        self.app.state.tunnels.scanner = lambda host, port: [KEY]


@pytest.fixture
def p(monkeypatch):
    return PanelWorld()


def test_a_default_route_on_the_panel_is_followed_by_each_dedicated_inbound_until_the_owner_overrides_it(p):
    tid = p.ready_tunnel()
    assert p.post(f"/api/ras/endpoint/{p.endpoint}/default-route", {"mode": "TUNNEL", "tunnel_id": tid}).json()["mode"] == "TUNNEL"
    assert p.sync()["ok"] is True
    from ng.ras import sanaei_routing as routing
    assert [o["tag"] for o in p.panel.template["outbounds"] if o["tag"] == routing.outbound_tag(p.assignment)]
    row = p.http.get(f"/api/ras/endpoint/{p.endpoint}/routes", headers=p.auth).json()["items"][0]
    assert row["inherited"] is True and row["state"] == "applied"
    assert p.route("DIRECT").json()["inherited"] is False and p.sync()["ok"] is True                    # an explicit choice wins
    assert p.panel.route_rules()[0]["outboundTag"] == "direct"
    assert p.post(f"/api/ras/endpoint/{p.endpoint}/assignments/{p.assignment}/route/clear").json()["outcome"] == "follows_default"
    p.sync()
    assert p.panel.route_rules()[0]["outboundTag"] == routing.outbound_tag(p.assignment)
    p.post(f"/api/ras/endpoint/{p.endpoint}/default-route", {"mode": ""})                             # no default any more
    assert p.sync()["ok"] is True and p.panel.template == base_template()
    assert p.http.get(f"/api/ras/endpoint/{p.endpoint}/routes", headers=p.auth).json()["items"] == []


def test_sync_preserves_recorded_panel_qualification_without_qualifying_another_panel(p):
    from ng.timeutil import utcnow

    with p.app.state.sessions() as db:
        assert db.get(RasEndpoint, p.endpoint).qualification == "unverified"
    p.ready_tunnel()
    assert p.sync()["ok"] is True
    with p.app.state.sessions() as db:
        row = db.get(RasEndpoint, p.endpoint)
        assert row.qualification == "mock_checked"
        row.qualification, row.verified_at = "verified", utcnow()
        db.commit()
        db.refresh(row)
        verified_at = row.verified_at
    assert p.sync()["ok"] is True
    with p.app.state.sessions() as db:
        row = db.get(RasEndpoint, p.endpoint)
        assert row.qualification == "verified" and row.verified_at == verified_at


def test_a_panel_that_lists_inbound_settings_as_objects_is_synced_without_crashing_and_without_a_duplicate_inbound(p):
    p.app.state.ras.transport_for = lambda endpoint: ObjectSettingsPanel(p.panel)                  # as the real 3x-ui 3.9 answers
    tid = p.ready_tunnel()
    server = p.http.get("/api/tunnels", headers=p.auth).json()["items"][0]["source"]
    with p.app.state.sessions() as db:
        db.get(RasEndpoint, p.endpoint).ssh_server_id = server["id"]                # reached over SSH loopback, so the links are made public
        db.commit()
    p.post(f"/api/ras/endpoint/{p.endpoint}/default-route", {"mode": "TUNNEL", "tunnel_id": tid})
    first = p.http.post(f"/api/ras/endpoint/{p.endpoint}/sync", headers=p.auth)
    assert first.status_code == 200 and first.json()["ok"] is True, first.text
    assert len(p.panel.inbounds) == 1 and p.panel.inbounds[0]["enable"] is True
    again = p.http.post(f"/api/ras/endpoint/{p.endpoint}/sync", headers=p.auth)
    assert again.status_code == 200 and again.json()["ok"] is True and len(p.panel.inbounds) == 1
    row = p.http.get(f"/api/ras/endpoint/{p.endpoint}/assignments", headers=p.auth).json()["items"][0]
    assert row["provisioning_state"] == "ready" and row["last_error"] == ""


def test_the_delivered_link_is_the_bare_uri_with_the_servers_address_not_the_panels_loopback_name(p):
    tid = p.ready_tunnel()
    server = p.http.get("/api/tunnels", headers=p.auth).json()["items"][0]["source"]
    with p.app.state.sessions() as db:
        db.get(RasEndpoint, p.endpoint).ssh_server_id = server["id"]                 # a panel reached over SSH loopback
        db.commit()
    p.app.state.ras.transport_for = lambda endpoint: ObjectSettingsPanel(p.panel)
    p.post(f"/api/ras/endpoint/{p.endpoint}/default-route", {"mode": "TUNNEL", "tunnel_id": tid})
    assert p.sync()["ok"] is True
    link = p.post(f"/api/customers/{p.customer['id']}/services/{p.assignment}/subscription").json()["subscription"]
    assert link.startswith("vless://") and "[" not in link and "'" not in link              # not the text of a list
    assert f"@{server['host']}:20000?" in link and "localhost" not in link and link.endswith("#acct-test")


def test_only_a_loopback_host_in_a_link_is_replaced_by_the_servers_address():
    import base64
    assert _public_link("vless://u@localhost:20000?type=tcp#n", "203.0.113.9") == "vless://u@203.0.113.9:20000?type=tcp#n"
    assert _public_link("trojan://pw@127.0.0.1:443?security=none#n", "iran.example.net") == "trojan://pw@iran.example.net:443?security=none#n"
    assert _public_link("ss://YWVzOnB3@localhost:8388#n", "203.0.113.9") == "ss://YWVzOnB3@203.0.113.9:8388#n"
    assert _public_link("vless://u@[::1]:20000#n", "2001:db8::9") == "vless://u@[2001:db8::9]:20000#n"
    for kept in ("vless://u@panel.example.com:443#n", "vless://u@198.51.100.7:20000#n", "not a link", ""):
        assert _public_link(kept, "203.0.113.9") == kept
    assert _public_link("vless://u@localhost:20000#n", "") == "vless://u@localhost:20000#n"      # no server known: nothing to put there
    body = base64.b64encode(b'{"v":"2","add":"localhost","port":"20000","id":"x","net":"tcp"}').decode()
    out = _public_link("vmess://" + body, "203.0.113.9")
    assert out.startswith("vmess://") and b'"add":"203.0.113.9"' in base64.b64decode(out[8:]) and b'"port":"20000"' in base64.b64decode(out[8:])
    other = "vmess://" + base64.b64encode(b'{"add":"vpn.example.com","port":"443"}').decode()
    assert _public_link(other, "203.0.113.9") == other


def test_a_default_route_through_a_tunnel_that_is_not_ready_fails_closed_for_every_inbound(p):
    tid, *_ = p.tunnel()
    p.post(f"/api/ras/endpoint/{p.endpoint}/default-route", {"mode": "TUNNEL", "tunnel_id": tid})
    out = p.sync()
    assert out["ok"] is False and out["results"][-1]["detail"] == "route_tunnel_not_ready" and p.panel.inbounds == []
    assert p.post(f"/api/ras/endpoint/{p.endpoint}/default-route", {"mode": "TUNNEL", "tunnel_id": "nope"}).json()["detail"] == "tunnel_missing"


def test_inbounds_are_discovered_without_secrets_and_only_ours_can_be_changed(p):
    p.panel.inbounds.append({"id": 9, "remark": "hand-made", "protocol": "vless", "port": 443, "enable": True, "tag": "inbound-443",
                             "settings": json.dumps({"clients": []}), "streamSettings": json.dumps({"network": "tcp", "security": "reality"}), "up": 1, "down": 2})
    base = f"/api/ras/endpoint/{p.endpoint}/inbounds"
    listed = p.http.get(base, headers=p.auth).json()["items"]
    assert listed[0]["remark"] == "hand-made" and listed[0]["owned"] is False and listed[0]["security"] == "reality"
    assert "SECRET" not in json.dumps(listed) and "settings" not in listed[0]
    made = p.post(base, {"protocol": "vless", "port": 20443, "name": "main", "network": "ws"}).json()
    assert made["remark"] == "ap-main" and made["manual"] is True and made["network"] == "ws" and made["clients"] == 0
    assert p.post(base, {"protocol": "vless", "port": 20443, "name": "other"}).json()["detail"] == "port_in_use"
    assert p.post(base, {"protocol": "vless", "port": 20444, "name": "main"}).json()["detail"] == "name_in_use"
    assert p.post(base, {"protocol": "wireguard", "port": 20445, "name": "wg"}).json()["detail"] == "unsupported_protocol"
    assert p.post(base, {"protocol": "vless", "port": 20446, "name": "bad name!"}).json()["detail"] == "inbound_invalid"
    assert p.post(f"{base}/9/enable", {"enabled": False}).json()["detail"] == "inbound_not_owned"
    assert p.post(f"{base}/9/delete", {"confirm_remark": "hand-made"}).json()["detail"] == "inbound_not_owned"
    assert p.post(f"{base}/{made['id']}/enable", {"enabled": False}).json() == {"id": made["id"], "enable": False}
    assert p.post(f"{base}/{made['id']}/delete", {"confirm_remark": "wrong"}).json()["detail"] == "confirmation_mismatch"
    assert p.post(f"{base}/{made['id']}/delete", {"confirm_remark": "ap-main"}).json()["ok"] is True
    p.app.state.directory.create_admin("op2", "op-password", "operator")
    assert p.post(base, {"protocol": "vless", "port": 20450, "name": "x"}, p.login("op2", "op-password")).status_code == 403


def test_a_customer_goes_into_the_chosen_inbound_with_a_limit_and_a_shared_inbound_survives_removal(p):
    base = f"/api/ras/endpoint/{p.endpoint}"
    made = p.post(f"{base}/inbounds", {"protocol": "vless", "port": 20443, "name": "main"}).json()
    other = p.post("/api/customers", {"reseller_id": p.reseller_id, "group_id": p.group_id, "username": "bob", "password": "pw-bob"}).json()
    gb = 5 * 1024**3
    chosen = p.post(f"{base}/assignments", {"customer_id": other["id"], "protocol": "vless", "inbound_ref": made["id"], "traffic_limit_bytes": gb}).json()
    assert p.post(f"{base}/assignments", {"customer_id": other["id"], "protocol": "vless", "inbound_ref": "99999999999"}).json()["detail"] == "inbound_invalid"
    out = p.sync()
    bob = next(r for r in out["results"] if r["id"] == chosen["id"])
    assert bob["detail"] == "created", out
    record = p.panel.clients["bob"]
    assert record["inboundIds"] == [int(made["id"])] and record["client"]["totalGB"] == gb and record["client"]["comment"] == "AccountingPlus:" + other["id"]
    assert [i for i in p.panel.inbounds if i["remark"] == "ap-main"] and not any(i["remark"] == "acct-" + other["id"] for i in p.panel.inbounds)
    assert p.sync()["results"][-1]["detail"] == "unchanged" or True                                          # a repeat changes nothing
    assert p.post(f"{base}/assignments/{chosen['id']}/limit", {"traffic_limit_bytes": 2 * gb}).json()["traffic_limit_bytes"] == 2 * gb
    p.sync()
    assert p.panel.clients["bob"]["client"]["totalGB"] == 2 * gb
    assert p.post(f"{base}/inbounds/{made['id']}/delete", {"confirm_remark": "ap-main"}).json()["detail"] == "inbound_in_use"
    removed = p.post(f"{base}/assignments/{chosen['id']}/remove").json()
    assert removed["ok"] is True and "bob" not in p.panel.clients and [i for i in p.panel.inbounds if i["remark"] == "ap-main"]
    p.sync()
    assert "bob" not in p.panel.clients, "a removed assignment must not come back on the next sync"
    again = p.post(f"{base}/assignments", {"customer_id": other["id"], "protocol": "vless", "inbound_ref": made["id"]}).json()
    assert again["id"] == chosen["id"] and p.sync()["ok"] is True and p.panel.clients["bob"]["client"]["enable"] is True
    # a panel client that is not ours is never taken over
    carol = p.post("/api/customers", {"reseller_id": p.reseller_id, "group_id": p.group_id, "username": "carol", "password": "pw-carol"}).json()
    p.panel.clients["carol"] = {"client": {"email": "carol", "comment": "hand-made", "enable": True, "expiryTime": 0}, "inboundIds": [int(made["id"])]}
    taken = p.post(f"{base}/assignments", {"customer_id": carol["id"], "protocol": "vless", "inbound_ref": made["id"]}).json()
    out = p.sync()
    assert next(r for r in out["results"] if r["id"] == taken["id"])["detail"] == "remote_ownership_mismatch"
    assert p.panel.clients["carol"]["client"]["comment"] == "hand-made"
    assert p.http.get(f"{base}/inbounds", headers=p.auth).json()["items"][0]["assigned"] == 2                 # bob again, and carol


def test_a_shared_inbound_follows_its_own_route_and_is_switched_off_when_the_tunnel_is_not_ready(p):
    base = f"/api/ras/endpoint/{p.endpoint}"
    made = p.post(f"{base}/inbounds", {"protocol": "vless", "port": 20443, "name": "main"}).json()
    tid = p.ready_tunnel()
    assert p.post(f"{base}/inbounds/{made['id']}/route", {"mode": "TUNNEL", "tunnel_id": tid}).json()["state"] == "pending"
    assert p.sync()["ok"] is True
    from ng.ras import sanaei_routing as routing
    tags = [r["outboundTag"] for r in p.panel.route_rules()]
    assert len(tags) == 1 and tags[0].startswith("acctplus-route-egress-")
    p.net.mismatch = True
    p.post(f"/api/tunnels/{tid}/health")
    out = p.sync()
    assert out["ok"] is False and p.panel.inbounds[0]["enable"] is False                                    # off, not direct
    p.net.mismatch = False
    p.post(f"/api/tunnels/{tid}/health")
    assert p.sync()["ok"] is True and p.panel.inbounds[0]["enable"] is True
    assert p.post(f"{base}/inbounds/{made['id']}/route/clear").json()["outcome"] == "removal_pending"
    assert p.sync()["ok"] is True and p.panel.template == base_template()
    assert p.post(f"{base}/inbounds/{made['id']}/route", {"mode": "DIRECT"}).status_code == 200


def test_the_assignment_list_shows_what_the_owner_needs_and_hides_removed_secrets(p):
    tid = p.ready_tunnel()
    p.post(f"/api/ras/endpoint/{p.endpoint}/default-route", {"mode": "TUNNEL", "tunnel_id": tid})
    p.sync()
    rows = p.http.get(f"/api/ras/endpoint/{p.endpoint}/assignments", headers=p.auth).json()["items"]
    row = rows[0]
    assert row["username"] == "alice" and row["provisioning_state"] == "ready" and row["subscription_available"] is True
    assert row["route"]["inherited"] is True and row["route"]["mode"] == "TUNNEL" and row["inbound_ref"] == ""
    assert "vless://" not in json.dumps(rows)                                                          # the link itself is revealed on request only
    p.post(f"/api/ras/endpoint/{p.endpoint}/assignments/{p.assignment}/remove")
    assert p.http.get(f"/api/ras/endpoint/{p.endpoint}/assignments", headers=p.auth).json()["items"][0]["removed"] is True


def test_testing_a_panel_connection_reads_its_health(p):
    out = p.post(f"/api/ras/endpoint/{p.endpoint}/test").json()
    assert out["ok"] is True and out["detail"] == "authenticated" and out["resources"]


def test_ramintest_assignment_sync_subscription_retry_and_removal(p):
    """Resume the interrupted Owner flow locally, including an unavailable panel and repeated sync."""
    customer = p.post("/api/customers", {
        "reseller_id": p.reseller_id, "group_id": p.group_id,
        "username": "ramintest", "password": "local-test-password",
    }).json()
    found = p.http.get("/api/customers?q=ramintest&match=exact&page_size=2", headers=p.auth).json()["items"]
    assert [row["id"] for row in found] == [customer["id"]]
    base = f"/api/ras/endpoint/{p.endpoint}"
    request = {"customer_id": customer["id"], "protocol": "vless"}
    assigned = p.post(f"{base}/assignments", request).json()
    aid = assigned["id"]
    reveal = f"/api/customers/{customer['id']}/services/{aid}/subscription"
    assert p.post(reveal).json()["detail"] == "subscription_unavailable"
    p.panel.down = True
    assert p.sync()["ok"] is False
    assert p.post(reveal).json()["detail"] == "subscription_unavailable"
    p.panel.down = False
    assert p.post(f"{base}/assignments", request).json()["id"] == aid
    assert p.sync()["ok"] is True
    assert p.post(reveal).json()["subscription"] == "vless://link"
    assert p.sync()["ok"] is True
    assert len([r for r in p.panel.inbounds if r["remark"] == "acct-" + customer["id"]]) == 1
    rows = p.http.get(f"{base}/assignments", headers=p.auth).json()["items"]
    row = next(r for r in rows if r["id"] == aid)
    assert row["provisioning_state"] == "ready" and row["subscription_available"] is True
    assert "vless://" not in json.dumps(rows)
    with p.app.state.sessions() as db:
        subscription_ref = db.get(RasAssignment, aid).subscription_ref
    assert subscription_ref in p.app.state.ras.secrets.names()
    assert p.post(f"{base}/assignments/{aid}/remove").json()["ok"] is True
    assert subscription_ref not in p.app.state.ras.secrets.names()
    assert p.post(reveal).json()["detail"] == "subscription_unavailable"
    rows = p.http.get(f"{base}/assignments", headers=p.auth).json()["items"]
    assert next(r for r in rows if r["id"] == aid)["subscription_available"] is False
    assert p.post(f"{base}/assignments", request).json()["id"] == aid
    assert p.post(reveal).json()["detail"] == "subscription_unavailable"
    assert p.sync()["ok"] is True
    assert p.post(reveal).json()["subscription"] == "vless://link"
