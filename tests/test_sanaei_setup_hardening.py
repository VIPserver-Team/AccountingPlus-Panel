"""Sanaei One-Click Setup, end to end: the entered domain survives every stage, nothing runs with an incomplete plan, a retry converges without duplicates, and a protocol is
only called verified when it is really serving. Synthetic servers only (a fake host that plays certbot, ss and openssl; a fake panel); nothing here proves a live server."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from ng.models import ServerSetup, Tunnel
from ng.ras import sanaei
from tests.test_server_domain import DOMAIN
from tests.test_server_setup import Hosted, statuses
from tests.test_sanaei_tunnel_flow import second_exit

FRONTEND = Path(__file__).resolve().parents[1] / "frontend/src"
ALL = ["vless", "vmess", "trojan", "shadowsocks"]


@pytest.fixture
def h(monkeypatch):
    return Hosted()


def states(job_or_view):
    rows = (job_or_view.get("result") or job_or_view)["protocol_states"]
    return {r["protocol"]: (r["state"], r["reason"]) for r in rows}


def plan(h, **body):
    return h.post(f"/api/tunnels/servers/{h.server_id}/setup/preview", body).json()


def reads_only(log) -> bool:
    """The preview may read the server (its certificate preflight and certificate status); it never runs anything that changes it."""
    return all(c.startswith((": preflight", ": cert-status")) for c in log)


def refuse(h, **body):
    answer = h.post(f"/api/tunnels/servers/{h.server_id}/setup", body)
    assert answer.status_code == 400, answer.text
    return answer.json()["detail"]


def adds(h):
    return [e for e in h.panel.events if e[0] == "add"]


def writes(h):
    return [e for e in h.panel.events if e[0] in {"add", "inbound_update", "client_add", "client_del", "attach", "client"}]


def server_host(h, name):
    return next(s["host"] for s in h.http.get("/api/tunnels/servers", headers=h.auth).json()["items"] if s["name"] == name)


# ----------------------------------------------------------------------------- 1, 4, 8: the domain is required where TLS needs it, and is remembered


def test_trojan_without_any_domain_is_refused_before_a_job_exists_and_nothing_is_touched(h):
    assert refuse(h) == "domain_required_for_tls"                                      # the default protocols include Trojan
    assert refuse(h, protocols=["trojan"], domain="") == "domain_required_for_tls"       # an empty entry is not a domain
    assert h.http.get("/api/jobs", headers=h.auth).json()["items"] == [] and h.panel.inbounds == [] and h.host.log == [] and h.view()["configured"] is False
    only = h.run(protocols=["vless", "vmess", "shadowsocks"])                           # without Trojan no domain is needed and none is invented
    assert only["result"]["state"] == "ready" and only["result"]["domain"] == "" and statuses(only)["domain"] == "skipped"


def test_the_entered_domain_is_remembered_even_when_the_run_stops_before_the_domain_step(h, monkeypatch):
    real = h.app.state.ras.tunnels.test_server
    monkeypatch.setattr(h.app.state.ras.tunnels, "test_server", lambda actor, server_id: {"status": "UNREACHABLE", "facts": {}})     # the server cannot be reached
    failed = h.run(domain=DOMAIN)
    assert failed["result"]["state"] == "failed" and statuses(failed)["connect"] == "failed" and "domain" not in statuses(failed)
    assert h.view()["requested"]["domain"] == DOMAIN                                     # kept in the request ledger, not lost with the failed run
    assert plan(h)["domain"] == DOMAIN and plan(h)["domain_source"] == "remembered"      # a retry with nothing re-entered still carries it
    monkeypatch.setattr(h.app.state.ras.tunnels, "test_server", real)
    assert h.run()["result"]["state"] == "ready" and h.domain()["domain"] == DOMAIN


def test_the_domain_and_protocols_a_run_was_asked_for_are_what_the_result_reports(h):
    job = h.run(domain="  V4B.Example.Test ")
    assert job["result"]["state"] == "ready" and job["result"]["domain"] == "v4b.example.test"
    assert h.view()["requested"]["domain"] == "v4b.example.test" and h.domain()["domain"] == "v4b.example.test"
    assert plan(h, domain="other.example.test")["domain_source"] == "entered" and plan(h)["domain"] == "v4b.example.test"


# ----------------------------------------------------------------------------- 5, 6, 7, 9: DNS topology, certificates, retry


def test_a_domain_that_points_at_the_tunnels_foreign_exit_is_named_as_that_mistake_and_refused(h):
    tid = h.with_tunnel()
    h.host.log.clear()                                                                  # (the tunnel's own installation is not what is under test)
    h.dns = [server_host(h, "france-1")]
    found = plan(h, domain=DOMAIN, tunnel_id=tid)
    codes = {b["code"]: b for b in found["blockers"]}
    assert "dns_points_to_destination" in codes and codes["dns_points_to_destination"]["detail"]["other"] == "france-1"
    assert found["tls_endpoint"]["name"] == "iran-1" and found["tunnel"]["destination"]["name"] == "france-1"      # TLS ends where Sanaei runs, not at the exit
    assert refuse(h, domain=DOMAIN, tunnel_id=tid) == "dns_points_to_destination"
    h.dns = ["198.51.100.250"]
    assert "dns_points_elsewhere" in {b["code"] for b in plan(h, domain=DOMAIN)["blockers"]}
    h.dns = []
    assert "dns_resolution_failed" in {b["code"] for b in plan(h, domain=DOMAIN)["blockers"]}
    assert reads_only(h.host.log) and h.panel.inbounds == []                              # DNS is only ever read; the server, if asked at all, is only read


def test_a_valid_installed_certificate_is_reused_and_dns_is_then_only_a_warning(h):
    assert h.setup_domain()["result"]["ok"] is True and h.host.issued == 1
    reuse = plan(h, domain=DOMAIN)
    assert reuse["certificate"]["action"] == "reuse" and reuse["certificate"]["days_left"] > 21 and reuse["blockers"] == []
    h.dns = ["198.51.100.9"]                                                            # DNS moved, the certificate is still valid: warn, do not block
    moved = plan(h, domain=DOMAIN)
    assert moved["blockers"] == [] and "dns_points_elsewhere" in {w["code"] for w in moved["warnings"]}
    h.dns = ["203.0.113.10"]
    asked = sum("certbot certonly" in c for c in h.host.log)
    run = h.run(domain=DOMAIN)
    assert run["result"]["state"] == "ready" and h.host.issued == 1                      # nothing was requested again
    assert sum("certbot certonly" in c for c in h.host.log) == asked


def test_a_refused_certificate_blocks_only_trojan_and_a_retry_finishes_it_without_duplicates_or_new_asks_while_rate_limited(h):
    h.host.refuse = "too many certificates (5) already issued for this exact set of identifiers"
    job = h.run(domain=DOMAIN)
    assert job["result"]["state"] == "partial" and statuses(job)["domain"] == "blocked" and statuses(job)["inbound:trojan"] == "blocked"
    got = states(job)
    assert got["trojan"] == ("pending", "domain_certificate_required") and all(got[p][0] == "verified" for p in ("vless", "vmess", "shadowsocks"))
    assert sorted(h.inbounds()) == ["ap-shadowsocks", "ap-vless", "ap-vmess"] and h.domain()["last_error"] == "acme_rate_limited"
    asked = sum("certbot certonly" in c for c in h.host.log)
    again = h.run()                                                                     # inside the hour: certbot is not asked again
    assert statuses(again)["domain"] == "blocked" and sum("certbot certonly" in c for c in h.host.log) == asked
    h.host.refuse = ""
    with h.app.state.sessions() as db:
        from ng.models import ServerDomain
        from datetime import timedelta
        from ng.timeutil import utcnow
        db.get(ServerDomain, h.server_id).checked_at = utcnow() - timedelta(hours=2)
        db.commit()
    fixed = h.run()
    assert fixed["result"]["state"] == "ready" and all(v[0] == "verified" for v in states(fixed).values())
    assert len(adds(h)) == 4 and sorted(h.inbounds()) == ["ap-shadowsocks", "ap-trojan", "ap-vless", "ap-vmess"]       # each inbound made exactly once


# ----------------------------------------------------------------------------- 10, 11, 17: existing inbounds are adopted, never duplicated or disturbed


def seed_existing(h, protocol, port, name, with_client=True):
    client = sanaei.SanaeiClient(h.panel)
    client.login("a", "b")
    made = client.add_inbound(protocol, port, name, tls=None)
    if with_client:
        row = next(r for r in h.panel.inbounds if r["remark"] == made["remark"])
        settings = json.loads(row["settings"])
        settings["clients"] = [{"email": "keep-me", "id": "11111111-2222-3333-4444-555555555555"}]
        row["settings"] = json.dumps(settings)
    return made


def test_existing_inbounds_are_adopted_with_their_ports_and_clients_and_nothing_is_rewritten(h):
    for protocol, port in (("vless", 20001), ("vmess", 20002), ("shadowsocks", 20004)):
        seed_existing(h, protocol, port, protocol)
    before = {r["remark"]: json.dumps(r, sort_keys=True) for r in h.panel.inbounds}
    h.panel.events.clear()
    job = h.run(domain=DOMAIN)
    assert job["result"]["state"] == "ready"
    after = {r["remark"]: json.dumps(r, sort_keys=True) for r in h.panel.inbounds}
    assert all(after[name] == before[name] for name in before)                             # the three working inbounds are byte-for-byte what they were
    assert [e[0] for e in writes(h)] == ["add"] and len(h.panel.inbounds) == 4             # only the missing Trojan was created
    assert next(r for r in h.panel.inbounds if r["remark"] == "ap-vless")["port"] == 20001
    assert "keep-me" in json.dumps(next(r for r in h.panel.inbounds if r["remark"] == "ap-vless")["settings"])
    assert states(job)["trojan"] == ("verified", "") and {x["action"] for x in plan(h, domain=DOMAIN)["protocol_plan"]} == {"reuse"}


def test_a_port_held_by_anything_else_and_a_foreign_inbound_are_never_taken_or_touched(h):
    seed_existing(h, "vless", 20000, "someone-elses", with_client=True)                    # a panel inbound of the Owner's own on the first shared port
    h.host.listening = {20001}                                                              # and another service on the next
    foreign = json.dumps(h.panel.inbounds[0], sort_keys=True)
    job = h.run(protocols=["vless", "vmess"])
    assert job["result"]["state"] == "ready"
    assert {r["remark"]: r["port"] for r in h.panel.inbounds} == {"ap-someone-elses": 20000, "ap-vless": 20002, "ap-vmess": 20003}
    assert json.dumps(h.panel.inbounds[0], sort_keys=True) == foreign


def test_an_inbound_named_for_a_protocol_but_of_another_kind_is_reported_and_left_alone(h):
    seed_existing(h, "vmess", 20001, "vless", with_client=True)                            # ap-vless, but it is a VMess inbound
    found = plan(h, protocols=["vless"])
    assert [b["code"] for b in found["blockers"]] == ["inbound_protocol_mismatch"]
    h.panel.events.clear()
    job = h.run(protocols=["vless"])
    assert states(job)["vless"] == ("failed", "inbound_protocol_mismatch") and job["result"]["state"] != "ready" and writes(h) == []


# ----------------------------------------------------------------------------- 12, 13: several tunnels, one selected, a failed one harms nothing


def test_sanaei_follows_the_selected_tunnel_and_a_failed_tunnel_blocks_only_itself(h):
    first = h.with_tunnel()
    other = second_exit(h)
    assert h.post(f"/api/tunnels/servers/{other}/approve-writes", {"scope": "install the second tunnel destination", "confirm_name": "VDS2"}).status_code == 200
    made = h.post("/api/tunnels", {"name": "egress-2", "source_id": h.server_id, "exit_id": other})
    assert made.status_code == 200, made.text
    second = made.json()["id"]
    applied = h.apply(second, "egress-2")
    assert applied.json()["tunnel"]["state"] == "ready", applied.text
    one = h.run(domain=DOMAIN, tunnel_id=second)
    assert one["result"]["state"] == "ready" and {r["route"]["tunnel_id"] for r in h.inbounds().values()} == {second}
    with h.app.state.sessions() as db:
        db.get(Tunnel, first).state = "failed"                                             # the other tunnel breaks
        db.commit()
    assert "tunnel_not_ready" in {b["code"] for b in plan(h, tunnel_id=first)["blockers"]}
    assert refuse(h, tunnel_id=first) == "tunnel_not_ready"
    assert plan(h, tunnel_id=second)["blockers"] == []
    again = h.run(tunnel_id=second)
    assert again["result"]["state"] == "ready" and {r["route"]["tunnel_id"] for r in h.inbounds().values()} == {second}      # unaffected
    direct = h.run(tunnel_id="")
    assert direct["result"]["state"] == "ready" and h.view()["tunnel_id"] is None


# ----------------------------------------------------------------------------- 14: interrupted and failed runs recover


def test_a_run_that_was_cut_off_is_reported_as_interrupted_and_a_rerun_finishes_it_from_the_remembered_request(h):
    with h.app.state.sessions() as db:
        db.add(ServerSetup(server_id=h.server_id, state="new", protocols=json.dumps(ALL), steps=json.dumps([
            {"step": "request", "status": "running", "domain": DOMAIN, "email": "", "tunnel_id": None, "protocols": ALL, "detail": DOMAIN},
            {"step": "connect", "status": "ok", "detail": "Ubuntu 24.04"}])))
        db.commit()
    cut = h.view()
    assert cut["state"] == "interrupted" and cut["requested"]["domain"] == DOMAIN and cut["protocol_states"] == []
    done = h.run()                                                                          # nothing is re-entered
    assert done["result"]["state"] == "ready" and h.domain()["domain"] == DOMAIN
    assert h.view()["state"] == "ready" and h.view()["steps"][0]["status"] == "ok"


def test_an_unexpected_error_never_leaves_the_run_marked_as_running(h, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("disk exploded: /secret/path")
    monkeypatch.setattr(h.app.state.setup, "domain_setup", boom)
    job = h.run(domain=DOMAIN)
    step = next(s for s in job["result"]["steps"] if s["step"] == "error")
    assert step["detail"] == "unexpected_RuntimeError" and "secret" not in json.dumps(job)       # the type, never the message
    assert h.view()["state"] in {"failed", "partial"} and h.view()["steps"][0]["status"] == "ok"
    assert h.view()["requested"]["domain"] == DOMAIN


def test_a_second_run_while_one_is_in_progress_is_refused(h):
    h.app.state.setup._running.add(h.server_id)
    assert refuse(h, domain=DOMAIN) == "setup_already_running"
    assert h.view()["state"] in {"new"} or h.view()["configured"] is False
    h.app.state.setup._running.discard(h.server_id)


# ----------------------------------------------------------------------------- 15: a protocol is verified only when it is really serving


@pytest.mark.parametrize("break_it, reason", [
    (lambda h: setattr(h.host, "handshake_ok", False), "tls_handshake_failed"),
    (lambda h: setattr(h, "reachable", False), "unreachable_from_panel"),
    (lambda h: setattr(h.host, "served", lambda: set()), "not_listening"),
])
def test_a_protocol_that_is_configured_but_not_really_serving_is_never_reported_verified(h, break_it, reason):
    break_it(h)
    job = h.run(domain=DOMAIN)
    got = states(job)
    assert job["result"]["state"] == "partial" and job["state"] == "failed"
    weak = {p: v for p, v in got.items() if v[0] != "verified"}
    assert weak and all(v == ("configured", reason) for v in weak.values()) and reason in json.dumps(job["result"]["steps"])
    if reason == "tls_handshake_failed":
        assert set(weak) == {"trojan"} and got["vless"] == ("verified", "")                 # only the TLS protocol depends on the handshake
    assert h.view()["state"] == "partial" and "ready" not in {h.view()["state"]}


def test_a_disabled_inbound_is_reported_not_silently_re_enabled(h):
    seed_existing(h, "vless", 20001, "vless", with_client=False)
    h.panel.inbounds[0]["enable"] = False
    h.panel.events.clear()
    job = h.run(protocols=["vless"])
    assert states(job)["vless"] == ("configured", "disabled_in_panel") and job["result"]["state"] == "partial" and writes(h) == []


def test_full_success_is_verified_per_protocol_and_the_request_is_in_the_ledger(h):
    tid = h.with_tunnel()
    job = h.run(domain=DOMAIN, tunnel_id=tid)
    assert job["result"]["state"] == "ready" and states(job) == {p: ("verified", "") for p in ALL}
    view = h.view()
    assert view["state"] == "ready" and view["requested"]["domain"] == DOMAIN and states(view) == states(job)
    assert any("openssl s_client" in c for c in h.host.log)                                 # the handshake was really performed, for the TLS inbound only
    assert sum("openssl s_client" in c for c in h.host.log) == 1


# ----------------------------------------------------------------------------- 16: preview and check never write


def test_preview_and_check_write_nothing_to_the_panel_or_the_server_and_never_to_dns(h):
    seed_existing(h, "vless", 20001, "vless")
    h.panel.events.clear()
    h.host.log.clear()
    found = plan(h, domain=DOMAIN)
    assert found["writes_done"] is False and writes(h) == [] and reads_only(h.host.log)
    assert {x["protocol"]: x["action"] for x in found["protocol_plan"]} == {"vless": "reuse", "vmess": "create", "trojan": "create", "shadowsocks": "create"}
    checked = h.post(f"/api/tunnels/servers/{h.server_id}/domain/check", {"domain": DOMAIN}).json()
    assert checked["writes_done"] is False and not any(("certonly" in c or "cat >" in c or "apt-get install" in c or "enable --now" in c) for c in h.host.log)
    assert h.domain()["configured"] is False and writes(h) == []


def test_the_preview_lists_what_is_reused_what_is_created_and_what_blocks(h):
    found = plan(h, domain="10.0.0.1")
    assert [b["code"] for b in found["blockers"]][:1] == ["domain_is_an_address"] and found["source"]["name"] == "iran-1"
    clear = plan(h, domain=DOMAIN)
    assert clear["blockers"] == [] and clear["certificate"] == {"action": "issue", "domain": DOMAIN} and clear["dns"]["ok"] is True
    assert clear["traffic"] == "direct" and clear["destination"] is None and clear["panel"]["action"] == "adopt"
    assert [x["port"] for x in clear["protocol_plan"]] == [20000, 20001, 20002, 20003]


# ----------------------------------------------------------------------------- 2, 3: the form's own state, run under Node (the real code, not a copy)


NODE = shutil.which("node")


def node(script: str):
    out = subprocess.run([NODE, "--input-type=module", "-e", script], capture_output=True, text=True, cwd=FRONTEND, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_the_request_always_carries_the_typed_domain_through_every_state_change():
    result = node("""
import { setupBody, localProblems, planKey, domainProblem } from "./sanaeiSetup.js"
const form = { domain: "", email: "", protocols: ["vless", "vmess", "trojan", "shadowsocks"], tunnel_id: "" }
const out = {}
out.empty = setupBody(form)
out.emptyProblems = localProblems(form).map((p) => p.code)
form.domain = "  V4B.darkpv.top "
out.typed = setupBody(form)
out.keyTyped = planKey(form)
form.tunnel_id = "tunnel-1"                          // selecting a tunnel changes nothing else
out.afterTunnel = setupBody(form)
form.tunnel_id = ""                                  // and neither does going back to direct
out.afterDirect = setupBody(form)
form.protocols = form.protocols.filter((p) => p !== "vmess")    // nor does ticking a protocol off
out.afterProtocol = setupBody(form)
out.stale = planKey(form) !== out.keyTyped
out.bad = ["10.0.0.1", "nodot", "a_b.example.com", "-x.example.com", "ok.example.com", ""].map(domainProblem)
form.domain = ""; form.protocols = ["vless"]
out.noTlsNoDomain = localProblems(form).map((p) => p.code)
console.log(JSON.stringify(out))
""")
    assert "domain" not in result["empty"] and result["emptyProblems"] == ["domain_required_for_tls"]
    assert result["typed"]["domain"] == "v4b.darkpv.top" and result["afterTunnel"]["domain"] == "v4b.darkpv.top" and result["afterTunnel"]["tunnel_id"] == "tunnel-1"
    assert result["afterDirect"]["domain"] == "v4b.darkpv.top" and result["afterDirect"]["tunnel_id"] == "" and result["afterProtocol"]["domain"] == "v4b.darkpv.top"
    assert result["stale"] is True and result["bad"] == ["domain_is_an_address", "domain_invalid", "domain_invalid", "domain_invalid", "", ""]
    assert result["noTlsNoDomain"] == []


def test_the_form_builds_its_request_only_from_the_pure_module_and_never_shows_a_real_looking_placeholder():
    vue = (FRONTEND / "components/OneClickSetup.vue").read_text(encoding="utf-8")
    assert "oneClickBody(form, rows.value" in vue and "function oneClickBody" not in vue    # one builder, shared with the tests
    assert len(re.findall(r"form\.domain\s*=", vue)) == 1                                   # the only assignment is the load of what was remembered
    assert "darkpv" not in vue and ':placeholder="t(\'s_domainExample\')"' in vue
    assert "v4b.darkpv.top" not in (FRONTEND / "i18nSetup.js").read_text(encoding="utf-8")   # an example never looks like the Owner's own entry
    assert ':disabled="!canRun"' in vue and "canRun" in vue                                 # a run needs a preview of exactly this request with nothing in the way
    assert "export function oneClickBody" in (FRONTEND / "sanaeiSetup.js").read_text(encoding="utf-8")


# ----------------------------------------------------------------------------- Persian and English: every code the backend can answer has words in both


def table_keys():
    text = "".join((FRONTEND / name).read_text(encoding="utf-8") for name in ("i18n.js", "i18nManage.js", "i18nSetup.js"))
    return set(re.findall(r"\be_([A-Za-z0-9_]+):", text))


BACKEND_CODES = [
    "domain_required_for_tls", "no_protocol_selected", "unsupported_protocol_selected", "domain_invalid", "domain_is_an_address", "acme_email_invalid", "tunnel_missing",
    "tunnel_not_for_server", "tunnel_not_ready", "dns_points_elsewhere", "dns_points_to_destination", "dns_points_to_other_server", "dns_resolution_failed", "dns_a_record_missing",
    "write_not_approved", "setup_already_running", "inbound_protocol_mismatch", "no_free_port", "panel_not_readable", "domain_change", "domain_certificate_required",
    "acme_rate_limited", "acme_challenge_unreachable", "acme_challenge_failed", "dns_blocked", "port_80_in_use", "not_root", "run_stopped", "disabled_in_panel", "without_tls",
    "tls_domain_mismatch", "route_not_applied", "not_listening", "tls_handshake_failed", "unreachable_from_panel", "verification_unavailable", "unexpected_error", "tunnel_not_healthy",
    "existing_panel_needs_credentials", "certificate_expired", "certificate_domain_mismatch", "xray_error",
]


def test_every_blocker_and_reason_the_setup_can_report_has_words_in_both_languages():
    known = table_keys()
    assert [code for code in BACKEND_CODES if code not in known] == []
    pairs = re.findall(r"^\s*(s_\w+|e_\w+): \[\"((?:[^\"\\]|\\.)*)\",\s*\"((?:[^\"\\]|\\.)*)\"\]", (FRONTEND / "i18nSetup.js").read_text(encoding="utf-8"), re.M)
    assert len(pairs) > 80
    for key, en, fa in pairs:
        assert en.strip() and fa.strip() and (fa == en or re.search(r"[؀-ۿ]", fa)), key      # Persian really is Persian (a name such as "DNS" stays as it is)
        assert sorted(re.findall(r"\{\w+\}", en)) == sorted(re.findall(r"\{\w+\}", fa)), key   # the same placeholders in both languages


# ----------------------------------------------------------------------------- one username across services: the panel client carries it, and a hand-made client is never touched


def test_a_customers_panel_client_is_named_with_the_exact_username_through_its_whole_life_and_a_manual_client_is_untouched(h):
    from tests.test_server_domain import trojan_customer
    from tests.test_server_setup import new_customer
    trojan_customer(h)
    assert h.run(domain=DOMAIN)["result"]["state"] == "ready"
    manual = {"client": {"email": "manual-person", "comment": "added by hand in the panel", "enable": True}, "inboundIds": []}
    h.panel.clients["manual-person"] = {"client": dict(manual["client"]), "inboundIds": []}
    bob = new_customer(h, "bob.smith@x")
    assert sorted(h.panel.clients) == ["alice", "bob.smith@x", "manual-person"]             # the client's name IS the AccountingPlus username, no generated name (alice: queued before the panel existed, finished by the worker)
    assert h.panel.clients["bob.smith@x"]["client"]["email"] == "bob.smith@x"
    first_id = h.panel.clients["bob.smith@x"]["client"].get("id")
    assert h.post(f"/api/customers/{bob}/disable").status_code == 200
    h.app.state.setup.provision_customer(h.app.state.setup._system_actor(), bob)
    assert h.panel.clients["bob.smith@x"]["client"]["enable"] is False and h.panel.clients["bob.smith@x"]["client"].get("id") == first_id      # disabled, same name, same technical id
    assert h.post(f"/api/customers/{bob}", {"status": "active"}).status_code == 200
    assert h.panel.clients["bob.smith@x"]["client"]["enable"] is True and sorted(h.panel.clients) == ["alice", "bob.smith@x", "manual-person"]
    assert h.panel.clients["manual-person"] == manual or h.panel.clients["manual-person"]["client"] == manual["client"]          # never touched


def test_a_partial_sync_names_the_failing_engine_and_its_own_reason_not_a_generic_partial(h, monkeypatch):
    """Production 2026-11-21 (ramin33): the Owner's save said "SYNC - partial" while ONE engine (trojan) was refused with client_identity_changed. The reason now names the engine."""
    from sqlalchemy import select
    from ng.models import RasAssignment
    from tests.test_server_domain import trojan_customer
    from tests.test_server_setup import new_customer
    trojan_customer(h)
    assert h.run(domain=DOMAIN)["result"]["state"] == "ready"
    bob = new_customer(h, "bob.partial")
    with h.app.state.sessions() as db:
        victim = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == bob, RasAssignment.sync_state != "removed")).first()
        victim_id, victim_protocol = victim.id, victim.protocol
    real = h.app.state.ras.sync_endpoint

    def partial(actor, ident, customer_id=None):
        out = real(actor, ident, customer_id)
        return {**out, "ok": False, "detail": "partial", "failed": 1, "results": [{"id": victim_id, "ok": False, "detail": "client_identity_changed"}]}
    monkeypatch.setattr(h.app.state.ras, "sync_endpoint", partial)
    report = h.app.state.setup.provision_customer(h.app.state.setup._system_actor(), bob)
    errors = [e for s in report["servers"] for e in s["errors"]]
    assert f"{victim_protocol}:client_identity_changed" in errors and "sync:partial" not in errors
