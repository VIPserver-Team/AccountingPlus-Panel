"""Certificates that renew: the failure the real Tad2 install met, and the class of failure it belongs to.

On the real server, certbot issued the certificate and then `certbot renew --dry-run` was cut off three times by AccountingPlus's own 120-second bound: a non-interactive
`certbot renew` first sleeps a random 0-480 seconds (129, 407 and 274 in that server's log) and the check never reached the CA. Everything here proves one of two things:

* the SHELL, run for real against a stand-in certbot that behaves like the real one (its random pause, an older certbot that rejects the switch, a hang, the words of each
  failure): the renewal test, the challenge probe and the classification of what certbot says;
* the FLOW, through the API with the domain/One-Click worlds: what is recorded when the test fails, that Trojan waits for it, that a resume finishes only what is missing and
  duplicates nothing, that a blocker that can be known in advance stops the run before anything is installed.

No test here proves a live certificate authority; the Owner's own run on the real server is that proof."""
import hashlib
import json
import re
from pathlib import Path

import pytest

from ng.ras import certs
from tests.sandbox_tools import SandboxHost
from tests.test_one_click_page import Page, p, reads_only  # noqa: F401  (the One-Click world and its fixture)
from tests.test_server_domain import DOMAIN, CertHost, Domained, d  # noqa: F401
from tests.test_server_setup import Hosted, h, statuses  # noqa: F401
from tests.test_servers_page import has_both_languages
from tests.test_tunnel_pool import fakes  # noqa: F401  (the in-memory tunnel engines)

SRC = Path(__file__).resolve().parents[1] / "backend/ng/ras/certs.py"


@pytest.fixture
def box(tmp_path):
    return SandboxHost(tmp_path)


def nothing(_seconds):
    return None


# ============================================================================================================ the shell, run for real

def test_certbots_random_pause_cut_the_old_test_off_and_the_switch_removes_it(box, monkeypatch):
    box.write("run/certbot.delay", "30")
    bound = 8  # Leave room for the test host to start both Python-based tools.
    old = certs._bounded(f"certbot renew --cert-name {DOMAIN} --dry-run", bound)
    code, out = box(old, 30)
    assert code == 124 and f"stopped after {bound} seconds" in out
    monkeypatch.setattr(certs, "DRY_RUN_SECONDS", bound)
    test = certs.renewal_test(box, DOMAIN, sleep=nothing)
    assert test.ok and test.attempts == 1 and not test.unproven and test.reason == ""


def test_an_older_certbot_that_does_not_know_the_switch_is_run_as_it_is_with_room_for_its_own_pause(box, monkeypatch):
    box.write("run/certbot.old", "1")
    box.write("run/certbot.delay", "1")
    monkeypatch.setattr(certs, "DRY_RUN_SECONDS", 5)
    monkeypatch.setattr(certs, "DRY_RUN_LEGACY_SECONDS", 20)
    test = certs.renewal_test(box, DOMAIN, sleep=nothing)
    assert test.ok and test.attempts == 1                                               # the refusal of the switch did not count as an attempt


CONCLUSIVE_CASES = [
    ("Error: too many certificates (5) already issued for this exact set of identifiers", "renewal_test_rate_limited"),
    ("Detail: x: Fetching http://x/.well-known/acme-challenge/y: Timeout during connect (likely firewall problem)", "renewal_test_challenge_unreachable"),
    ("Could not bind TCP port 80 because it is already in use by another process", "renewal_test_port_80_in_use"),
    ("DNS problem: NXDOMAIN looking up A for x.example.test", "renewal_test_dns_not_visible"),
]


@pytest.mark.parametrize("say, reason", CONCLUSIVE_CASES)
def test_a_renewal_test_whose_cause_is_certain_is_named_and_not_repeated(box, say, reason):
    box.write("run/certbot.rc", "1")
    box.write("run/certbot.say", say)
    test = certs.renewal_test(box, DOMAIN, sleep=nothing)
    assert not test.ok and test.reason == reason and test.attempts == 1 and not test.unproven


@pytest.mark.parametrize("say, reason", [("Another instance of Certbot is already running.", "renewal_test_busy"), ("something nobody foresaw", "renewal_test_failed")])
def test_a_renewal_test_that_may_pass_next_time_is_repeated_before_it_is_called_failed(box, say, reason):
    box.write("run/certbot.rc", "1")
    box.write("run/certbot.say", say)
    slept = []
    test = certs.renewal_test(box, DOMAIN, sleep=slept.append)
    assert not test.ok and test.reason == reason and test.attempts == certs.DRY_RUN_ATTEMPTS and len(slept) == certs.DRY_RUN_ATTEMPTS - 1


def test_a_certbot_that_hangs_is_a_timeout_never_a_pass(box, monkeypatch):
    monkeypatch.setattr(certs, "DRY_RUN_SECONDS", 1)
    box.write("run/certbot.hang", "6")
    test = certs.renewal_test(box, DOMAIN, sleep=nothing)
    assert not test.ok and test.reason == "renewal_test_timeout" and test.attempts == certs.DRY_RUN_ATTEMPTS


def test_when_only_the_test_ca_is_out_of_reach_the_test_is_unproven_and_says_so_it_is_never_called_passed(box):
    box.write("run/certbot.rc", "1")
    box.write("run/curl.rc", "22")
    test = certs.renewal_test(box, DOMAIN, sleep=nothing)
    assert test.ok and test.unproven and test.reason == "renewal_test_unproven_staging_unreachable"


def test_the_challenge_probe_passes_fails_with_a_named_cause_times_out_or_is_skipped(box, monkeypatch):
    assert certs.challenge_probe(box, DOMAIN)["ok"] is True
    box.write("run/certbot.rc", "1")
    box.write("run/certbot.say", "Detail: x: Timeout during connect (likely firewall problem)")
    failed = certs.challenge_probe(box, DOMAIN)
    assert failed["ok"] is False and failed["reason"] == "acme_challenge_unreachable" and "firewall" in failed["tail"]
    box.write("run/certbot.say", "an error nobody can read")                              # not a verdict on this server (those are named above), and the test service is out of reach
    box.write("run/curl.rc", "22")
    skipped = certs.challenge_probe(box, DOMAIN)
    assert skipped["ok"] is True and skipped["skipped"] is True and skipped["reason"] == "challenge_probe_skipped_staging_unreachable"
    box.write("run/curl.rc", "0")
    monkeypatch.setattr(certs, "PROBE_SECONDS", 1)
    box.write("run/certbot.rc", "0")
    box.write("run/certbot.hang", "6")
    assert certs.challenge_probe(box, DOMAIN)["reason"] == "acme_probe_timeout"


def test_saved_renewal_settings_are_judged_by_what_certbot_replays_at_every_renewal():
    good = {"renewal_conf": "yes", "rc_authenticator": "standalone", "rc_pref_challs": "http-01,", "rc_server": certs.ACME_DIRECTORY, "rc_installer": ""}
    assert certs.conf_problems(good) == [] and certs.conf_problems({"renewal_conf": "no"}) == [] and certs.conf_problems({"renewal_conf": "yes"}) == []
    assert certs.conf_problems({**good, "rc_authenticator": "webroot", "rc_installer": "nginx"}) == ["authenticator", "installer"]
    assert certs.conf_problems({**good, "rc_authenticator": ""}) == ["authenticator"]            # no authenticator saved at all
    assert certs.conf_problems({**good, "rc_pref_challs": "tls-alpn-01,"}) == ["challenge"]
    assert certs.conf_problems({**good, "rc_server": certs.ACME_STAGING}) == ["server"]


def test_the_repair_touches_only_the_three_renewal_settings_and_keeps_a_copy_first():
    command = certs.repair_conf_command(DOMAIN)
    assert command.index("cp -p") < command.index("sed -i")                                  # the copy comes before any edit
    assert "authenticator = standalone" in command and "pref_challs = http-01," in command and "/^installer *=/d" in command
    assert "server" not in command.replace("renewalparams", "") and " rm " not in command and "certbot" not in command


def test_the_hook_is_judged_by_its_content_and_acts_only_on_lineages_this_deployment_manages():
    assert certs.HOOK_SHA == hashlib.sha256(certs.HOOK_BODY.encode()).hexdigest() and certs.HOOK_SHA in certs.status_command(DOMAIN)
    assert "systemctl try-restart x-ui" in certs.HOOK_BODY and "cert-domains" in certs.HOOK_BODY and "nginx" not in certs.HOOK_BODY      # no unrelated service is touched
    assert "is-enabled certbot.timer" in certs.status_command(DOMAIN)                       # enabled for the next boot, not merely running now


# ============================================================================================================ the flow: what the real server did, and what is recorded

def test_a_renewal_test_that_certbots_own_pause_would_cut_off_passes_because_the_pause_is_switched_off(d):
    d.host.jitter = 400
    job = d.setup_domain()
    assert job["result"]["ok"] is True and d.domain()["renewal"] == "scheduled" and d.domain()["state"] == "active"
    assert "--no-random-sleep-on-renew" in next(c for c in d.host.log if "certbot renew" in c)
    assert [s for s in job["steps"] if s["step"] == "cert_probe"] and d.host.probes == 1 and d.host.issued == 1      # tested against the test CA first, then issued once


def test_the_same_run_without_the_switch_fails_exactly_as_it_did_on_the_real_server_and_records_the_truth(d, monkeypatch):
    monkeypatch.setattr(certs, "NO_JITTER", "")                                          # the code as it was
    d.host.jitter = 400
    result = d.setup_domain()["result"]
    assert result["ok"] is False and result["reason"] == "renewal_test_timeout" and d.host.dry_runs == certs.DRY_RUN_ATTEMPTS
    view = d.domain()                                                                    # the certificate is real and recorded as such; renewal is NOT called working
    assert view["state"] == "failed" and view["renewal"] == "failed" and view["last_error"] == "renewal_test_timeout" and view["days_left"] in (88, 89)
    assert view["issuer"].startswith("C = US") and view["ready"] is False and result["certificate"]["days_left"] in (88, 89)


def test_a_failed_renewal_test_blocks_only_trojan_and_a_resume_finishes_it_with_nothing_duplicated(h):
    tid = h.with_tunnel()
    h.host.dry_run_failures = 99
    first = h.run(domain=DOMAIN, tunnel_id=tid)
    assert first["result"]["state"] == "partial" and first["result"]["ok"] is False        # never READY while a required renewal check has failed
    status = statuses(first)
    assert status["domain"] == "blocked" and status["inbound:trojan"] == "blocked" and all(status["inbound:" + x] == "ok" for x in ("vless", "vmess", "shadowsocks"))
    assert sorted(h.inbounds()) == ["ap-shadowsocks", "ap-vless", "ap-vmess"]              # Trojan was not created behind an unproven certificate
    assert {x["protocol"]: x["state"] for x in h.view()["protocol_states"]}["trojan"] == "pending"
    kept = {name: row["port"] for name, row in h.inbounds().items()}
    adds = [e for e in h.panel.events if e[0] == "add"]
    plan = h.post(f"/api/tunnels/servers/{h.server_id}/setup/preview", {"domain": DOMAIN, "tunnel_id": tid}).json()
    assert plan["certificate"]["action"] == "reuse" and plan["certificate"]["source"] == "server"       # the preview reads the real certificate, not the failed record
    h.host.dry_run_failures, h.host.dry_runs = 0, 0                                         # the cause is gone: the Owner presses Resume
    again = h.run(domain=DOMAIN, tunnel_id=tid)
    assert again["result"]["state"] == "ready" and h.view()["state"] == "ready" and h.domain()["renewal"] == "scheduled"
    rows = h.inbounds()
    assert sorted(rows) == ["ap-shadowsocks", "ap-trojan", "ap-vless", "ap-vmess"] and all(rows[n]["port"] == kept[n] for n in kept)      # the three kept their ports
    assert [e for e in h.panel.events if e[0] == "add"][:len(adds)] == adds and len([e for e in h.panel.events if e[0] == "add"]) == len(adds) + 1
    assert rows["ap-trojan"]["security"] == "tls" and rows["ap-trojan"]["tls_domain"] == DOMAIN
    assert h.host.issued == 1 and h.host.probes == 1                                        # no second certificate, no second challenge: the valid one was reused


def test_a_periodic_read_of_the_server_does_not_clear_a_failed_renewal_test(d, monkeypatch):
    monkeypatch.setattr(certs, "NO_JITTER", "")
    d.host.jitter = 400
    assert d.setup_domain()["result"]["reason"] == "renewal_test_timeout"
    view = d.post(f"/api/tunnels/servers/{d.server_id}/domain/refresh").json()                 # the health check's read: cert fine, wiring fine, test not run
    assert view["state"] == "failed" and view["renewal"] == "failed" and view["last_error"] == "renewal_test_timeout"
    monkeypatch.undo()
    assert d.setup_domain()["result"]["ok"] is True and d.domain()["state"] == "active" and d.domain()["renewal"] == "scheduled" and d.host.issued == 1


def test_a_record_left_by_the_old_code_is_not_promoted_by_a_read_either_the_certificate_is_shown_and_trojan_still_waits(d):
    from ng.models import ServerDomain
    d.host.lineages[DOMAIN], d.host.timer, d.host.hook = True, "enabled", certs.HOOK_BODY            # the certificate Tad2 really has
    d.host.managed.add(DOMAIN)
    with d.app.state.sessions() as db:                                                                  # what the old code recorded: failed, no certificate facts, no renewal state
        row = ServerDomain(server_id=d.server_id, domain=DOMAIN, state="failed", last_error="renewal_dry_run_failed", renewal="", issuer="")
        db.add(row)
        db.commit()
    view = d.post(f"/api/tunnels/servers/{d.server_id}/domain/refresh").json()
    assert view["state"] == "failed" and view["renewal"] == "failed" and view["last_error"] == "renewal_dry_run_failed"      # not promoted to active by a read
    assert view["issuer"].startswith("C = US") and view["days_left"] in (88, 89)                      # but the real certificate is now shown
    refused = d.inbound()
    assert refused.status_code == 400 and refused.json()["detail"] == "domain_certificate_required"       # Trojan still waits
    assert d.setup_domain()["result"]["ok"] is True and d.domain()["state"] == "active" and d.domain()["renewal"] == "scheduled"      # a passing test is what clears it


def test_a_working_certificate_whose_renewal_is_not_working_is_raised_by_the_health_check_before_it_can_expire(d, monkeypatch):
    from datetime import datetime, timezone
    from ng.ops import checks
    assert d.setup_domain()["result"]["ok"] is True
    with d.app.state.sessions() as db:
        assert checks._certificates(db, datetime.now(timezone.utc)) == []                        # tested and healthy: nothing to say
    monkeypatch.setattr(certs, "NO_JITTER", "")
    d.host.jitter = 400
    assert d.setup_domain()["result"]["reason"] == "renewal_test_timeout" and d.domain()["state"] == "active"       # the certificate itself is still fine and in use
    with d.app.state.sessions() as db:
        found = checks._certificates(db, datetime.now(timezone.utc))
    assert len(found) == 1 and found[0].severity == "warning" and "renewal is not working" in found[0].message and "renewal_test_timeout" in found[0].message


def test_a_run_the_resume_repeats_changes_nothing_the_second_time(d):
    assert d.setup_domain()["result"]["ok"] is True
    before = (d.host.issued, d.host.probes, d.host.repairs, d.host.hook)
    again = d.setup_domain()["result"]
    assert again["ok"] is True and again["reused"] is True and again["renewal_tested"] is True
    assert (d.host.issued, d.host.probes, d.host.repairs, d.host.hook) == before            # no second certificate, no second challenge, the same hook


# ============================================================================================================ blockers that can be known in advance

def test_a_challenge_failure_is_found_against_the_test_ca_so_production_is_never_asked(d):
    d.host.probe_error = "Detail: 203.0.113.10: Fetching http://v4b/.well-known/acme-challenge/x: Timeout during connect (likely firewall problem)"
    result = d.setup_domain()["result"]
    assert result["reason"] == "acme_challenge_unreachable" and d.host.probes == 1 and d.host.issued == 0        # nothing counted against the production limits
    assert d.domain()["state"] == "failed"


def test_an_interrupted_or_concurrent_certbot_is_named_not_mistaken_for_a_challenge_failure(d):
    d.host.probe_error = "Another instance of Certbot is already running."
    assert d.setup_domain()["result"]["reason"] == "certbot_busy" and d.host.issued == 0


def test_a_rate_limit_is_met_once_and_not_asked_again_within_the_hour(d):
    d.host.refuse = "too many certificates (5) already issued for this exact set of identifiers"
    assert d.setup_domain()["result"]["reason"] == "acme_rate_limited"
    assert d.host.probes == 1 and d.host.issued == 0
    asked = len(d.host.log)
    assert d.setup_domain()["result"]["reason"] == "acme_rate_limited" and len(d.host.log) == asked     # no new request reached the server


def test_wrong_dns_stops_before_the_server_is_touched(d):
    d.dns = ["198.51.100.9"]
    assert d.setup_domain()["result"]["reason"] == "dns_points_elsewhere" and d.host.log == [] and d.host.probes == 0


def test_a_certificate_for_another_name_or_an_expired_one_is_never_accepted_as_ready(d):
    assert d.setup_domain()["result"]["ok"] is True
    d.host.san = "other.example.test"
    assert d.post(f"/api/tunnels/servers/{d.server_id}/domain/refresh").json()["last_error"] == "certificate_domain_mismatch"
    assert d.setup_domain()["result"]["reason"] == "certificate_domain_mismatch" and d.domain()["ready"] is False
    d.host.san, d.host.days = None, -2
    assert d.post(f"/api/tunnels/servers/{d.server_id}/domain/refresh").json()["last_error"] == "certificate_expired"


def test_a_missing_or_altered_hook_is_found_by_its_content_and_put_right_without_touching_the_certificate(d):
    assert d.setup_domain()["result"]["ok"] is True
    d.host.hook_text = "#!/bin/sh\nexit 0\n"                                                # someone replaced it: it would never restart the panel
    refreshed = d.post(f"/api/tunnels/servers/{d.server_id}/domain/refresh").json()
    assert refreshed["renewal"] == "failed" and refreshed["state"] == "expiring"
    assert d.setup_domain()["result"]["ok"] is True and d.host.hook == certs.HOOK_BODY and d.host.issued == 1      # rewritten; the certificate was kept
    assert d.domain()["state"] == "active" and d.domain()["renewal"] == "scheduled"
    d.host.hook = ""                                                                         # removed altogether
    assert d.post(f"/api/tunnels/servers/{d.server_id}/domain/refresh").json()["renewal"] == "failed"


def test_an_existing_certificate_with_wrong_saved_renewal_settings_is_reused_and_only_the_settings_are_corrected(d):
    d.host.lineages[DOMAIN], d.host.timer, d.host.hook = True, "enabled", certs.HOOK_BODY
    d.host.managed.add(DOMAIN)
    d.host.conf = {"authenticator": "webroot", "installer": "nginx"}                          # issued some other way: a web server that is not there would be asked to answer
    result = d.setup_domain()["result"]
    assert result["ok"] is True and result["reused"] is True and result["repaired"] == ["authenticator", "installer"]
    assert d.host.repairs == 1 and d.host.issued == 0 and d.host.probes == 0 and d.domain()["renewal"] == "scheduled"      # no new certificate, no new challenge


def test_a_certificate_saved_against_the_test_ca_is_named_and_not_deleted_or_replaced_behind_the_owners_back(d):
    d.host.lineages[DOMAIN], d.host.timer, d.host.hook = True, "enabled", certs.HOOK_BODY
    d.host.managed.add(DOMAIN)
    d.host.conf = {"server": certs.ACME_STAGING}
    result = d.setup_domain()["result"]
    assert result["reason"] == "certificate_lineage_unusable" and d.host.repairs == 0 and d.host.issued == 0 and d.host.probes == 0


def test_the_renewal_timer_must_be_enabled_for_the_next_boot_not_merely_running(d):
    assert d.setup_domain()["result"]["ok"] is True and any("enable --now certbot.timer" in c for c in d.host.log)
    d.host.timer = "static"                                                                  # what a reboot leaves of a timer that was only started
    after = d.post(f"/api/tunnels/servers/{d.server_id}/domain/refresh").json()
    assert after["renewal"] == "failed" and after["state"] == "expiring"


def test_two_unrelated_servers_with_different_domains_keep_separate_certificates_and_settings():
    quiet = lambda command, timeout=60, stdin=None: (0, "")                                  # noqa: E731
    first, second = CertHost(quiet), CertHost(quiet)
    assert certs.issue(first, "a.example.test", sleep=nothing).ok and certs.issue(second, "b.example.test", sleep=nothing).ok
    assert set(first.lineages) == {"a.example.test"} and set(second.lineages) == {"b.example.test"}
    assert first.issued == second.issued == 1 and "b.example.test" not in " ".join(first.log) and "a.example.test" not in " ".join(second.log)


def test_nothing_in_the_certificate_code_names_a_server_a_domain_or_an_address():
    text = SRC.read_text(encoding="utf-8")
    assert not re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", text) and "darkpv" not in text and "tad2" not in text.lower() and "v5b" not in text


# ============================================================================================================ One-Click: fail early, resume, never READY on a broken renewal

def test_a_certificate_blocker_that_can_be_known_in_advance_stops_the_run_before_any_tunnel_is_installed_and_the_next_run_finishes_everything(p):
    p.host.probe_error = "Detail: x: Timeout during connect (likely firewall problem)"
    result = p.go().json()["result"]
    assert result["state"] == "failed" and result["tunnels"] == [] and result["setup"]["state"] == "failed"
    stage = next(s for s in result["setup"]["steps"] if s["step"] == "certificate")
    assert stage["status"] == "blocked" and stage["detail"] == "acme_challenge_unreachable"
    assert p.tunnels() == {} and p.panel.inbounds == [] and p.host.issued == 0 and p.host.probes == 1       # nothing was installed, nothing was issued
    assert p.view()["state"] == "failed" and p.view()["requested"]["domain"] == DOMAIN                       # the request is remembered: nothing was cleared
    p.host.probe_error = ""
    done = p.go().json()["result"]
    assert done["state"] == "ready" and len(p.tunnels()) == 2 and len(p.panel.inbounds) == 4


def test_port_80_held_by_another_service_is_a_named_blocker_in_the_preview_and_the_run_is_refused_before_anything_is_written(p):
    p.host.port80 = "busy:nginx"
    blocker = next(b for b in p.preview()["blockers"] if b["code"] == "port_80_in_use")
    assert blocker["detail"] == {"process": "nginx"}
    answer = p.go()
    assert answer.status_code == 400 and answer.json()["detail"] == "port_80_in_use"
    assert p.tunnels() == {} and p.approved()["iran-1"] is False and reads_only(p.host.log)


def test_with_a_certificate_in_place_a_busy_port_80_is_only_a_warning_the_renewal_will_need_it(p):
    assert p.go().json()["result"]["state"] == "ready"
    p.host.port80 = "busy:nginx"
    plan = p.preview()
    assert plan["blockers"] == [] and any(w["code"] == "port_80_in_use" and w["detail"] == {"process": "nginx"} for w in plan["warnings"])


def test_a_failed_renewal_test_leaves_the_tunnels_and_inbounds_alone_and_the_resume_keeps_them_exactly(p):
    p.host.dry_run_failures = 99
    first = p.go().json()["result"]
    assert first["state"] == "partial" and first["ok"] is False and first["setup"]["state"] == "partial"
    ids = [t["tunnel_id"] for t in first["tunnels"]]
    tunnels, adds = p.tunnels(), [e for e in p.panel.events if e[0] == "add"]
    assert all(t["ok"] for t in first["tunnels"]) and len(adds) == 3 and {x["protocol"]: x["state"] for x in first["setup"]["protocol_states"]}["trojan"] == "pending"
    p.host.dry_run_failures, p.host.dry_runs = 0, 0
    again = p.go().json()["result"]
    assert again["state"] == "ready" and [t["tunnel_id"] for t in again["tunnels"]] == ids and p.tunnels() == tunnels         # the same tunnels, ports, states, Distances
    assert len(p.panel.inbounds) == 4 and len([e for e in p.panel.events if e[0] == "add"]) == 4 and p.host.issued == 1


# ============================================================================================================ the words, in both languages

REASONS = ["renewal_test_timeout", "renewal_test_failed", "renewal_test_challenge_unreachable", "renewal_test_port_80_in_use", "renewal_test_rate_limited",
           "renewal_test_dns_not_visible", "renewal_test_busy", "renewal_test_unproven_staging_unreachable", "challenge_probe_skipped_staging_unreachable",
           "acme_probe_timeout", "certbot_busy", "certificate_lineage_unusable", "renewal_config_invalid", "server_not_read", "certificate_missing", "certificate_unreadable",
           "certbot_install_failed", "no_package_manager", "acme_unreachable", "not_root", "renewal_not_scheduled", "key_mismatch", "certificate_expired", "certificate_not_trusted",
           "certificate_domain_mismatch", "renewal_hook_failed", "renewal_timer_unavailable", "acme_challenge_failed", "dns_not_visible_to_acme"]


def test_every_reason_the_certificate_code_can_give_has_a_sentence_in_both_languages():
    source = SRC.read_text(encoding="utf-8")
    raised = set(re.findall(r'CertOutcome\(False, "([a-z_0-9]+)"', source)) | set(_ISSUE for _ISSUE in certs._ISSUE_CODE.values())
    raised |= {"renewal_test_" + tag for tag in ("rate_limited", "busy", "challenge_unreachable", "port_80_in_use", "dns_not_visible", "timeout", "failed")}
    missing = sorted(code for code in raised | set(REASONS) if not has_both_languages("e_" + code))
    assert not missing, f"reasons without text in both languages: {missing}"


def test_the_pages_show_the_certificate_the_failed_stage_the_exact_error_and_a_resume_without_retyping():
    frontend = Path(__file__).resolve().parents[1] / "frontend/src"
    page = (frontend / "components/OneClickSetup.vue").read_text(encoding="utf-8")
    assert 'data-step="certificate-state"' in page and 'data-field="cert-error"' in page and 'data-action="resume-setup"' in page
    assert "form.domain = (setup.requested && setup.requested.domain)" in page and "rows.value = current.length" in page            # the request is read back, not cleared
    assert "@click=\"preview\"" in page and "s_resumeLead" in page                                                              # Resume is the same Preview, then the one Confirm
    servers = (frontend / "views/Servers.vue").read_text(encoding="utf-8")
    assert "v_actResume" in servers and "v_sanPartial" in servers
    for key in ("s_certBlockTitle", "s_certRenewal", "s_resumeGo", "s_resumeLead", "v_actResume", "v_sanPartial", "m_renewUnproven", "s_st_certificate", "s_d_renewalTested"):
        assert has_both_languages(key), key
    assert json.dumps(sorted(REASONS)) and "oc-resume" in page
