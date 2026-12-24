"""The server-side agent that turns the panel's staged bundle into FreeRADIUS clients and firewall rules, run for real against a throwaway layout.

What must hold: an activation adds exactly the intended clients and nothing else; every client already in clients.conf and every baseline firewall rule is
untouched; the firewall chain only ever holds one-host UDP 1812/1813 ACCEPT rules; a failure at any step puts everything back; and a staged file that
is wrong, stale or hostile is refused before anything changes."""

import hashlib
import importlib.util
import json
import re
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from radius_sync_fakes import BASELINE, CHAIN, HEADER, Server  # noqa: E402
from ng.radius import clients as panel  # noqa: E402

HELPER = Path(__file__).resolve().parents[1] / "deploy" / "ubuntu" / "radius-sync" / "vpnplus-radius-sync"
SALT = b"s" * 32
HO3IN = {"id": "5d1c2f10-aaaa-bbbb-cccc-0123456789ab", "name": "MIK-Ho3in", "address": "203.0.113.247", "secret": "abc"}
OTHER = {"id": "9e8d7c6b-1111-2222-3333-444455556666", "name": "second", "address": "203.0.113.20", "secret": "a-longer-secret-0123456789"}
STRICT = re.compile(r"^-A %s -s (\d+\.\d+\.\d+\.\d+)/32 -p udp -m udp --dport (1812|1813) -j ACCEPT$" % CHAIN)


def agent():
    spec = importlib.util.spec_from_loader("rsagent", SourceFileLoader("rsagent", str(HELPER)))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def snapshot(server):
    return {"static": server.static_hash(), "input": [rule for rule in server.input_rules() if CHAIN not in rule], "chain": server.chain_rules(),
            "managed": (server.fr / "ng-clients.conf").read_text(), "restarts": server.fake()["restarts"]}


def test_an_activation_adds_exactly_the_intended_client_and_nothing_else():
    server = Server()
    server.stage([HO3IN])
    before = snapshot(server)
    done = server.run()
    assert done.returncode == 0, done.stderr
    result = server.result()
    assert result["status"] == "ok" and result["changed"]["added"] == [HO3IN["id"]] and result["restarted"] is True
    text = (server.fr / "ng-clients.conf").read_text()
    assert text == panel.render_file([HO3IN])                                   # the agent's own rendering equals the panel's
    assert text.count("client ") == 1 and "ipaddr = 203.0.113.247" in text and 'secret = "abc"' in text and "require_message_authenticator = yes" in text
    assert server.chain_rules() == ["-A %s -s 203.0.113.247/32 -p udp -m udp --dport %d -j ACCEPT" % (CHAIN, port) for port in (1812, 1813)]
    assert snapshot(server)["static"] == before["static"]                       # clients.conf is byte for byte what it was
    assert snapshot(server)["input"] == before["input"]                         # every baseline rule is still there, in order, apart from our one jump
    jump = [rule for rule in server.input_rules() if CHAIN in rule]
    assert jump == ["-A INPUT -p udp -m udp --dport 1812:1813 -j %s" % CHAIN]
    rules = server.input_rules()
    assert rules.index(jump[0]) < rules.index("-A INPUT -p udp -m udp --dport 1812 -j DROP")      # allowed before the DROP, never after it
    assert server.fake()["restarts"] == 1
    assert not (server.sync / "request.json").exists() and not (server.sync / "staged" / "bundle.json").exists()      # the request and its secrets are consumed


def test_the_existing_dedicated_client_and_its_firewall_rules_are_fully_preserved():
    server = Server()
    server.stage([HO3IN, OTHER])
    assert server.run().returncode == 0
    static = (server.fr / "clients.conf").read_text()
    assert "203.0.113.246" in static and "static-mikrotik-secret" in static and "accountingplus_mikrotik" in static
    assert "203.0.113.246" not in (server.fr / "ng-clients.conf").read_text()
    for rule in BASELINE:
        assert rule in server.input_rules()
    assert server.active()["static_addresses"] == ["127.0.0.1", "203.0.113.246"]
    assert sorted(c["address"] for c in server.active()["clients"]) == ["203.0.113.20", "203.0.113.247"]


def test_the_firewall_only_ever_receives_one_host_udp_1812_1813_accept_rules():
    server = Server()
    server.stage([HO3IN, OTHER])
    assert server.run().returncode == 0
    restores = [entry for entry in server.fake()["log"] if entry[0] == "iptables-restore"]
    assert restores and all(entry[1] == "--noflush" for entry in restores)
    for entry in restores:
        for line in entry[2].splitlines():
            assert line in {"*filter", ":%s - [0:0]" % CHAIN, "COMMIT"} or re.fullmatch(
                r"-A %s -s (\d+\.){3}\d+/32 -p udp --dport (1812|1813) -j ACCEPT" % CHAIN, line), line
    assert all(STRICT.match(rule) for rule in server.chain_rules()) and len(server.chain_rules()) == 4
    for call in server.calls("iptables"):                                        # nothing else was ever added to INPUT except the one jump
        if call[1:3] in (["-I", "INPUT"], ["-A", "INPUT"]):
            assert call[-2:] == ["-j", CHAIN] and "1812:1813" in call


def test_a_second_identical_activation_changes_nothing_and_does_not_restart_the_service():
    server = Server()
    server.stage([HO3IN])
    assert server.run().returncode == 0
    first = snapshot(server)
    server.stage([HO3IN], bundle_id="b" * 32)
    assert server.run().returncode == 0
    assert server.result()["status"] == "noop" and server.result()["restarted"] is False
    assert snapshot(server) == first


def test_replacing_a_secret_updates_the_client_and_the_digest_and_removal_takes_it_out_again():
    server = Server()
    server.stage([HO3IN])
    assert server.run().returncode == 0
    digest = server.active()["clients"][0]["digest"]
    assert digest == panel.client_digest(SALT, HO3IN)
    server.stage([dict(HO3IN, secret="a-new-secret-value")], bundle_id="c" * 32)
    assert server.run().returncode == 0
    assert server.result()["changed"]["updated"] == [HO3IN["id"]]
    assert server.active()["clients"][0]["digest"] != digest and 'secret = "a-new-secret-value"' in (server.fr / "ng-clients.conf").read_text()
    server.stage([], bundle_id="d" * 32)
    assert server.run().returncode == 0
    assert server.result()["changed"]["removed"] == [HO3IN["id"]]
    assert (server.fr / "ng-clients.conf").read_text() == HEADER and server.chain_rules() == []
    assert "static-mikrotik-secret" in (server.fr / "clients.conf").read_text()           # still untouched
    assert server.active()["clients"] == []


def test_an_invalid_freeradius_configuration_is_rolled_back_and_never_activated_and_no_secret_leaks():
    server = Server()
    server.stage([HO3IN])
    assert server.run().returncode == 0
    before = snapshot(server)
    server.set_fake(reject_config=True)
    server.stage([dict(HO3IN, secret="topsecret-value-123")], bundle_id="e" * 32)
    done = server.run()
    assert done.returncode == 2
    result = server.result()
    assert result["status"] == "rolled_back" and result["step"] == "validate" and result["code"] == "freeradius_config_invalid"
    assert snapshot(server) == before                                            # file, firewall and restart count exactly as before
    blob = json.dumps(result) + (server.sync / "active.json").read_text() + (server.state / "history.jsonl").read_text() + done.stdout + done.stderr
    assert "topsecret-value-123" not in blob


def test_a_failed_restart_restores_the_previous_file_and_firewall_and_restarts_again():
    server = Server()
    server.stage([OTHER])
    assert server.run().returncode == 0
    before = snapshot(server)
    server.set_fake(fail_restarts=1)
    server.stage([OTHER, HO3IN], bundle_id="f" * 32)
    assert server.run().returncode == 2
    result = server.result()
    assert result["status"] == "rolled_back" and result["step"] == "activate" and result["rollback_problems"] == []
    after = snapshot(server)
    assert after["managed"] == before["managed"] and after["chain"] == before["chain"] and after["static"] == before["static"]
    assert after["restarts"] == before["restarts"] + 2                           # the failed one and the one that put the old configuration back
    assert server.fake()["active"] is True


def test_a_failed_firewall_change_is_rolled_back_before_the_service_is_touched():
    server = Server()
    server.stage([OTHER])
    assert server.run().returncode == 0
    before = snapshot(server)
    server.set_fake(fail_restore=True)
    server.stage([OTHER, HO3IN], bundle_id="1" * 32)
    assert server.run().returncode == 2
    assert server.result()["status"] == "rolled_back" and server.result()["step"] == "firewall"
    after = snapshot(server)
    assert after["managed"] == before["managed"] and after["restarts"] == before["restarts"] and after["chain"] == before["chain"]


@pytest.mark.parametrize("address,code", [
    ("0.0.0.0", "address_invalid"), ("0.0.0.0/0", "address_invalid"), ("10.0.0.0/8", "address_invalid"), ("203.0.113.0/24", "address_invalid"),
    ("127.0.0.1", "address_invalid"), ("224.0.0.1", "address_invalid"), ("255.255.255.255", "address_invalid"), ("169.254.1.1", "address_invalid"),
    ("example.com", "address_invalid"), ("::1", "address_invalid"), ("01.2.3.4", "address_invalid"), (" 203.0.113.9", "address_invalid"),
    ("203.0.113.9\n-A INPUT -j ACCEPT", "address_invalid"), (None, "address_invalid"),
])
def test_a_hostile_address_is_refused_before_anything_changes(address, code):
    server = Server()
    before = snapshot(server)
    server.stage([dict(HO3IN, address=address)])
    assert server.run().returncode == 2
    assert server.result()["status"] == "failed" and server.result()["code"] == code
    assert snapshot(server) == before and server.calls("iptables-restore") == []


@pytest.mark.parametrize("secret,code", [
    ("", "secret_length"), ("x" * 129, "secret_length"), ("line\nbreak", "secret_characters"), ("tab\there", "secret_characters"),
    ("café", "secret_characters"), ("${HOME}", "secret_characters"), ("pre$ENV{HOME}post", "secret_characters"), (None, "secret_length"), (12345, "secret_length"),
])
def test_a_secret_outside_the_technical_limits_is_refused(secret, code):
    server = Server()
    before = snapshot(server)
    server.stage([dict(HO3IN, secret=secret)])
    assert server.run().returncode == 2 and server.result()["code"] == code
    assert snapshot(server) == before


def test_a_client_whose_address_the_static_configuration_already_serves_is_refused_not_duplicated():
    server = Server()
    before = snapshot(server)
    server.stage([dict(HO3IN, address="203.0.113.246")])
    assert server.run().returncode == 2
    assert server.result()["code"] == "static_client_exists" and "203.0.113.246" in server.result()["message"]
    assert snapshot(server) == before


def test_a_static_network_that_covers_the_address_is_also_a_conflict():
    server = Server()
    (server.fr / "clients.conf").write_text((server.fr / "clients.conf").read_text() + "client lan {\n\tipaddr = 198.51.100.0/24\n\tsecret = x\n}\n")
    server.stage([dict(HO3IN, address="198.51.100.7")])
    assert server.run().returncode == 2 and server.result()["code"] == "static_client_exists"


def test_a_tampered_stale_or_malformed_bundle_is_refused():
    cases = {
        "digest": dict(digest="0" * 64),
        "extra_key": dict(mutate=lambda body: body.update(extra=1)),
        "stale": dict(created_at="2020-01-01T00:00:00Z"),
        "future": dict(created_at="2099-01-01T00:00:00Z"),
        "dup_address": None,
        "too_many": None,
    }
    for name, options in cases.items():
        server = Server()
        before = snapshot(server)
        if name == "dup_address":
            server.stage([HO3IN, dict(OTHER, address=HO3IN["address"])])
        elif name == "too_many":
            server.stage([dict(OTHER, id="id-%d" % n, name="n%d" % n, address="203.0.113.%d" % (n + 1)) for n in range(65)])
        else:
            server.stage([HO3IN], **options)
        assert server.run().returncode == 2, name
        assert server.result()["status"] == "failed", name
        assert snapshot(server) == before, name
    server = Server()
    server.stage([HO3IN], mutate=lambda body: body["clients"][0].update(secret="swapped-after-approval"))
    assert server.run().returncode == 2 and server.result()["code"] == "bundle_digest_mismatch"


def test_the_agent_refuses_when_radiusd_conf_does_not_include_the_managed_file():
    server = Server(include=False)
    before = snapshot(server)
    server.stage([HO3IN])
    assert server.run().returncode == 2 and server.result()["code"] == "include_missing"
    assert snapshot(server) == before


def test_inspect_reports_drift_when_the_managed_file_or_the_firewall_was_changed_by_hand():
    server = Server()
    server.stage([HO3IN])
    assert server.run().returncode == 0
    (server.sync / "request.json").write_text(json.dumps({"version": 1, "action": "inspect"}))
    assert server.run().returncode == 0 and server.active()["drift"] == []
    (server.fr / "ng-clients.conf").write_text((server.fr / "ng-clients.conf").read_text() + "# edited by hand\n")
    assert server.run("inspect").returncode == 0 and "managed_file_changed" in server.active()["drift"]
    state = server.fake()
    state["chains"][CHAIN] = state["chains"][CHAIN][:1]
    server.set_fake(chains=state["chains"])
    assert server.run("inspect").returncode == 0 and set(server.active()["drift"]) - {"freeradius_not_reloaded"} == {"managed_file_changed", "firewall_differs"}      # on a slow machine the hand edit is also seconds newer than the running service


def test_boot_restore_puts_the_firewall_chain_back_from_the_last_applied_state():
    server = Server()
    server.stage([HO3IN])
    assert server.run().returncode == 0
    server.set_fake(chains={}, input=list(BASELINE))                            # a reboot: the baseline script ran, our chain is gone
    assert server.run("restore").returncode == 0
    assert server.chain_rules() == ["-A %s -s 203.0.113.247/32 -p udp -m udp --dport %d -j ACCEPT" % (CHAIN, port) for port in (1812, 1813)]
    assert any(CHAIN in rule for rule in server.input_rules())


def test_the_panel_and_the_agent_render_and_digest_identically_for_awkward_secrets():
    module = agent()
    awkward = ["abc", "123", "a b c", 'p"q', "p'q", "back\\slash", "trailing\\", "dollar$x", "%{User-Name}", "#hash", "  edge  ", "{}", "x" * 128, "mix'\"\\$#%{} ok"]
    for index, secret in enumerate(awkward):
        spec = {"id": "id%d-0000-0000" % index, "name": "name %d" % index, "address": "203.0.113.%d" % (index + 1), "secret": secret}
        assert module.render_client(spec) == panel.render_client(spec)
        assert module.client_digest(SALT, spec) == panel.client_digest(SALT, spec)
        assert module.label_of(spec["name"], spec["id"]) == panel.client_label(spec["name"], spec["id"])
        panel.validate_shared_secret(secret)
        assert module.checked_secret(secret) == secret
    assert module.render_file([spec]) == panel.render_file([spec])
    for bad in ("${HOME}", "$ENV{X}", "", "x" * 129, "a\nb", "café"):
        with pytest.raises(ValueError):
            panel.validate_shared_secret(bad)
        with pytest.raises(module.Failure):
            module.checked_secret(bad)
    for address in ("0.0.0.0", "127.0.0.1", "10.0.0.0/8", "224.0.0.1", "169.254.0.1", "abc", "1.2.3"):
        with pytest.raises(ValueError):
            panel.validate_client_address(address)
        with pytest.raises(module.Failure):
            module.host_address(address)
    assert panel.validate_client_address("203.0.113.247") == module.host_address("203.0.113.247") == "203.0.113.247"


def test_a_secret_is_never_written_outside_the_root_only_rollback_copy_and_the_managed_file():
    server = Server()
    server.stage([dict(HO3IN, secret="needle-secret-98765")])
    done = server.run()
    assert done.returncode == 0
    for path in list(server.sync.rglob("*")) + [server.state / "history.jsonl", server.state / "applied.json"]:
        if path.is_file():
            assert b"needle-secret-98765" not in path.read_bytes(), path
    assert b"needle-secret-98765" in (server.fr / "ng-clients.conf").read_bytes()
    assert (server.fr / "ng-clients.conf").stat().st_mode & 0o777 == 0o640
    assert all(p.stat().st_mode & 0o077 == 0 for p in (server.state / "rollback").rglob("*") if p.is_file())


def test_a_rule_in_our_chain_that_the_agent_did_not_write_stops_the_run_and_is_left_exactly_as_found():
    server = Server()
    foreign = {"rule": "-A %s -s 203.0.113.250/32 -j ACCEPT" % CHAIN, "pkts": 0, "bytes": 0}      # not the one permitted shape: someone added it by hand
    server.set_fake(chains={CHAIN: [foreign]}, input=BASELINE + ["-A INPUT -p udp -m udp --dport 1812:1813 -j %s" % CHAIN])
    before = snapshot(server)
    server.stage([HO3IN])
    assert server.run().returncode == 2
    result = server.result()
    assert result["status"] == "failed" and result["step"] == "firewall" and result["code"] == "chain_has_foreign_rule"       # refused: nothing was changed
    assert server.fake()["chains"][CHAIN] == [foreign]                                          # the foreign rule is still there: the agent did not "undo" it away
    assert snapshot(server) == before and server.calls("iptables-restore") == []
