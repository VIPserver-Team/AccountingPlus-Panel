"""The whole RAS lifecycle against FreeRADIUS, end to end, on an isolated layout (ISOLATED EMULATION, not real FreeRADIUS and not a real router).

What is real here: the panel service, the root agent script, the files it writes and the firewall and restart calls it makes (against stand-ins). What is emulated: FreeRADIUS itself and
the router. The "router" builds a genuine RFC 2865/2869 Access-Request whose Message-Authenticator is an HMAC-MD5 under the shared secret the Owner typed into the router; the "FreeRADIUS" finds the
client by source address in clients.conf and ng-clients.conf and checks that signature with the client's secret, exactly the check that produced `invalid Message-Authenticator / shared secret is
incorrect` in production. A secret is therefore never compared as text: an accepted request proves the two sides agree.

Scenarios: add, edit the address, rotate the secret, disable/enable, delete, delete and re-add the same router, reuse an address with other credentials, several routers with independent
secrets, taking over a fixed (static) client, drift and failed reloads, persistence across a restart, and that no secret ever reaches a response, an audit row or a state file."""
import hashlib
import hmac
import json
import os
import re
import struct

import pytest

from tests.radius_sync_fakes import CHAIN, Server
from tests.test_radius_sync_panel import HO3IN, activate, apply, choose, installed_world, managed, prepare, settle, state_of, status
from tests.test_ras_edit_delete import all_audit_text, make_nas, update

OLD_STATIC_SECRET = "static-mikrotik-secret"            # what tests/radius_sync_fakes.py puts in clients.conf for 203.0.113.246
DEDICATED = "203.0.113.246"


# ------------------------------------------------------------------------------------------------------- the router and FreeRADIUS, emulated

def access_request(secret: str, nas_ip: str, ident: int = 7) -> bytes:
    """An Access-Request as a MikroTik sends it: User-Name, NAS-IP-Address and a Message-Authenticator signed with the router's own shared secret (RFC 2869 5.14)."""
    attrs = b"\x01" + bytes([2 + 4]) + b"test" + b"\x04" + bytes([6]) + bytes(int(x) for x in nas_ip.split("."))
    zero = b"\x50\x12" + b"\x00" * 16
    head = struct.pack("!BBH", 1, ident, 20 + len(attrs) + len(zero)) + os.urandom(16)
    signature = hmac.new(secret.encode(), head + attrs + zero, hashlib.md5).digest()
    return head + attrs + b"\x50\x12" + signature


def unquote(raw: str) -> str:
    raw = raw.strip()
    if raw[:1] == '"':
        return re.sub(r"\\(.)", r"\1", raw[1:raw.rindex('"')])
    if raw[:1] == "'":
        return raw[1:raw.rindex("'")]
    return raw.split("#")[0].strip()


def freeradius_clients(server: Server) -> list[tuple[str, str, str]]:
    """(name, address, secret) of every client FreeRADIUS would load (comments ignored), from the files as they are now. Independent of the agent's own reader."""
    found = []
    for name in ("clients.conf", "ng-clients.conf"):
        path = server.fr / name
        if not path.exists():
            continue
        text = path.read_text()
        for match in re.finditer(r"(?m)^[ \t]*client[ \t]+(\S+)[ \t]*\{(.*?)^[ \t]*\}", text, re.S):
            body = match.group(2)
            address = re.search(r"(?m)^[ \t]*ipaddr[ \t]*=[ \t]*(\S+)", body)
            secret = re.search(r"(?m)^[ \t]*secret[ \t]*=[ \t]*(.+)$", body)
            if address and secret:
                found.append((match.group(1), address.group(1), unquote(secret.group(1))))
    return found


def verdict(server: Server, secret: str, nas_ip: str) -> str:
    """What FreeRADIUS does with a packet from `nas_ip` signed by `secret`: accepted, unknown client (silently dropped) or invalid Message-Authenticator."""
    packet = access_request(secret, nas_ip)
    for _name, address, client_secret in freeradius_clients(server):
        if address == nas_ip or (("/" in address) and _in_network(nas_ip, address)):
            zero = packet[:-16] + b"\x00" * 16
            expected = hmac.new(client_secret.encode(), zero, hashlib.md5).digest()
            return "accepted" if hmac.compare_digest(expected, packet[-16:]) else "invalid Message-Authenticator"
    return "unknown client"


def _in_network(ip: str, network: str) -> bool:
    import ipaddress
    return ipaddress.IPv4Address(ip) in ipaddress.IPv4Network(network, strict=False)


def synchronize(w, server, *, include=(), exclude=()):
    return activate(w, server, include, exclude)


def drop(server):
    """A fresh agent view of the world (what the panel reads): what an Ubuntu or FreeRADIUS restart plus the agent's inspect would publish."""
    assert server.run("inspect").returncode == 0
    return server.active()


# ------------------------------------------------------------------------------------------------------- the emulation itself is trustworthy

def test_the_emulated_router_and_freeradius_reproduce_the_production_failure_and_its_cure():
    w, server = installed_world()
    assert verdict(server, OLD_STATIC_SECRET, DEDICATED) == "accepted"                                  # the dedicated router with the secret in clients.conf
    assert verdict(server, "the secret typed into AccountingPlus", DEDICATED) == "invalid Message-Authenticator"     # what the log said
    assert verdict(server, "x", "203.0.113.9") == "unknown client"


# ------------------------------------------------------------------------------------------------------- 1-3: add, change the address, rotate the secret

def test_a_new_router_authenticates_only_after_activation_and_only_with_its_own_secret():
    w, server = installed_world()
    ident = make_nas(w, name="MIK-One", radius_source_address="198.51.100.21", management_address="198.51.100.21", shared_secret="router-one-secret")
    assert verdict(server, "router-one-secret", "198.51.100.21") == "unknown client"                    # saved in AccountingPlus is not yet served: the panel says so
    assert state_of(w, ident)["state"] == "saved"
    summary = status(w).json()["summary"]                                                                # BUG-002: an active router FreeRADIUS ignores is never "in sync"
    assert summary["state"] == "attention" and "active_not_registered" in summary["attention"]
    synchronize(w, server, include=[ident])
    assert verdict(server, "router-one-secret", "198.51.100.21") == "accepted"
    assert verdict(server, "another-secret", "198.51.100.21") == "invalid Message-Authenticator"
    assert state_of(w, ident)["state"] == "active" and status(w).json()["summary"]["state"] == "in_sync"


def test_changing_the_address_moves_the_client_and_leaves_no_credentials_at_the_old_one():
    w, server = installed_world()
    ident = make_nas(w, name="MIK-Move", radius_source_address="198.51.100.31", management_address="198.51.100.31", shared_secret="move-secret-1")
    synchronize(w, server, include=[ident])
    assert verdict(server, "move-secret-1", "198.51.100.31") == "accepted"
    assert update(w, ident, radius_source_address="198.51.100.32", endpoint="198.51.100.32").json()["radius_activation"]["requested"] is True
    summary = status(w).json()["summary"]
    assert summary["state"] == "pending" and state_of(w, ident)["change"] == "update"                    # until the agent ran, the panel knows the server is behind
    assert verdict(server, "move-secret-1", "198.51.100.32") == "unknown client"                         # and it really is
    settle(server)
    assert verdict(server, "move-secret-1", "198.51.100.32") == "accepted"
    assert verdict(server, "move-secret-1", "198.51.100.31") == "unknown client"                         # nothing stale at the old address
    assert server.chain_rules() == ["-A %s -s 198.51.100.32/32 -p udp -m udp --dport 1812 -j ACCEPT" % CHAIN, "-A %s -s 198.51.100.32/32 -p udp -m udp --dport 1813 -j ACCEPT" % CHAIN]


def test_rotating_the_secret_switches_the_server_in_one_activation_and_the_old_secret_stops_working():
    w, server = installed_world()
    ident = make_nas(w, name="MIK-Rotate", radius_source_address="198.51.100.41", management_address="198.51.100.41", shared_secret="old-secret-aaaa")
    synchronize(w, server, include=[ident])
    edited = update(w, ident, shared_secret="new-secret-bbbb")
    assert edited.status_code == 200 and edited.json()["secret_changed"] is True                         # the panel tells the Owner the router must be changed to match
    assert verdict(server, "new-secret-bbbb", "198.51.100.41") == "invalid Message-Authenticator"        # until the agent applied it, FreeRADIUS still holds the old one
    settle(server)
    assert verdict(server, "new-secret-bbbb", "198.51.100.41") == "accepted"
    assert verdict(server, "old-secret-aaaa", "198.51.100.41") == "invalid Message-Authenticator"


# ------------------------------------------------------------------------------------------------------- 4: disable / enable

def test_disabling_keeps_the_server_client_for_open_sessions_and_enabling_changes_nothing_in_freeradius():
    w, server = installed_world()
    ident = make_nas(w, name="MIK-Toggle", radius_source_address="198.51.100.51", management_address="198.51.100.51", shared_secret="toggle-secret-1")
    synchronize(w, server, include=[ident])
    assert update(w, ident, status="disabled").status_code == 200
    assert verdict(server, "toggle-secret-1", "198.51.100.51") == "accepted"                             # still served: sessions in progress must still send Interim and Stop
    plan = prepare(w)
    assert [c for c in plan["changes"] if c["action"] != "keep"] == []                                  # a status change alone is not a FreeRADIUS change
    assert any(x["code"] == "record_disabled" for x in plan["warnings"])
    assert update(w, ident, status="active").status_code == 200
    assert state_of(w, ident)["state"] == "active"


# ------------------------------------------------------------------------------------------------------- 5-7: delete, re-add, reuse an address

def test_deleting_a_router_is_reported_as_stale_until_removed_and_then_no_credential_remains():
    w, server = installed_world()
    ident = make_nas(w, name="MIK-Gone", radius_source_address="198.51.100.61", management_address="198.51.100.61", shared_secret="gone-secret-123")
    synchronize(w, server, include=[ident])
    assert w.http.delete(f"/api/ras/nas/{ident}", headers=w.owner).status_code == 200
    report = status(w).json()                                                                            # before the agent consumed the removal
    assert [o["address"] for o in report["orphans"]] == ["198.51.100.61"]
    assert report["summary"]["state"] == "attention" and "stale_clients" in report["summary"]["attention"]       # a removed device with live credentials is never "fine"
    assert verdict(server, "gone-secret-123", "198.51.100.61") == "accepted"                              # the truth the panel is reporting
    settle(server)
    assert verdict(server, "gone-secret-123", "198.51.100.61") == "unknown client"
    assert "gone-secret-123" not in managed(server) and status(w).json()["summary"]["state"] == "in_sync"


def test_deleting_and_re_adding_the_same_router_replaces_the_client_without_a_duplicate():
    w, server = installed_world()
    first = make_nas(w, name="MIK-Same", radius_source_address="198.51.100.71", management_address="198.51.100.71", shared_secret="first-secret-111")
    synchronize(w, server, include=[first])
    assert w.http.delete(f"/api/ras/nas/{first}", headers=w.owner).status_code == 200
    settle(server)                                                                                       # the delete took the old client away
    second = make_nas(w, name="MIK-Same", radius_source_address="198.51.100.71", management_address="198.51.100.71", shared_secret="second-secret-22", prepare_radius=True)
    assert second != first
    assert settle(server)["changed"]["added"] == [second]
    assert verdict(server, "second-secret-22", "198.51.100.71") == "accepted"
    assert verdict(server, "first-secret-111", "198.51.100.71") == "invalid Message-Authenticator"        # the old record's credential is not honoured any more
    assert sum(1 for _n, address, _s in freeradius_clients(server) if address == "198.51.100.71") == 1       # one client for the address, never two
    assert status(w).json()["summary"]["state"] == "in_sync"


def test_an_address_in_use_cannot_be_registered_twice_and_is_free_again_after_the_delete():
    w, server = installed_world()
    a = make_nas(w, name="MIK-A", radius_source_address="198.51.100.81", management_address="198.51.100.81", shared_secret="aaa-secret-aaaa1")
    refused = w.post("/api/nas", {"name": "MIK-B", "radius_source_address": "198.51.100.81", "management_address": "198.51.100.81", "shared_secret": "bbb-secret-bbbb1"})
    assert refused.status_code in (400, 409)
    assert w.http.delete(f"/api/ras/nas/{a}", headers=w.owner).status_code == 200
    b = make_nas(w, name="MIK-B", radius_source_address="198.51.100.81", management_address="198.51.100.81", shared_secret="bbb-secret-bbbb1")
    synchronize(w, server, include=[b])
    assert verdict(server, "bbb-secret-bbbb1", "198.51.100.81") == "accepted" and verdict(server, "aaa-secret-aaaa1", "198.51.100.81") == "invalid Message-Authenticator"


# ------------------------------------------------------------------------------------------------------- 8: several routers, independent secrets

def test_several_routers_each_authenticate_with_their_own_secret_and_with_no_other():
    w, server = installed_world()
    fleet = {f"198.51.100.{100 + n}": f"fleet-secret-{n:02d}-xyz" for n in range(1, 6)}
    ids = [make_nas(w, name=f"MIK-F{n}", radius_source_address=ip, management_address=ip, shared_secret=secret) for n, (ip, secret) in enumerate(fleet.items(), 1)]
    assert w.post("/api/radius-sync/select", {"all_eligible": True}).status_code == 200
    plan = prepare(w)
    assert len([c for c in plan["changes"] if c["action"] == "add"]) == 5
    assert apply(w, plan).status_code == 200 and server.run().returncode == 0
    for ip, secret in fleet.items():
        assert verdict(server, secret, ip) == "accepted"
        for other_ip, other_secret in fleet.items():
            if other_ip != ip:
                assert verdict(server, other_secret, ip) == "invalid Message-Authenticator"              # no router's secret works for another router
    assert all(state_of(w, i)["state"] == "active" for i in ids) and status(w).json()["summary"]["counts"]["active"] == 5
    assert update(w, ids[2], shared_secret="fleet-secret-03-rotated").status_code == 200                 # rotating one leaves the others untouched
    assert settle(server)["changed"]["updated"] == [ids[2]]
    assert verdict(server, "fleet-secret-03-rotated", "198.51.100.103") == "accepted" and verdict(server, "fleet-secret-01-xyz", "198.51.100.101") == "accepted"


# ------------------------------------------------------------------------------------------------------- the dedicated router: detect, then take over

def dedicated_record(w, secret="record-secret-typed-in-the-panel"):
    return make_nas(w, name="Server-ALI-Wireguard-02", radius_source_address=DEDICATED, management_address=DEDICATED, shared_secret=secret)


def test_a_static_client_whose_secret_differs_from_its_record_is_reported_as_a_mismatch_not_as_active():
    w, server = installed_world()
    ident = dedicated_record(w)
    drop(server)
    row = state_of(w, ident)
    assert row["state"] == "static_mismatch" and row["static"]["match"] is False and row["static"]["adoptable"] is True
    summary = status(w).json()["summary"]
    assert summary["state"] == "attention" and "secret_mismatch" in summary["attention"]
    assert verdict(server, "record-secret-typed-in-the-panel", DEDICATED) == "invalid Message-Authenticator"   # the router configured like the record is refused: the production symptom


def test_a_static_client_whose_secret_matches_its_record_is_reported_as_in_sync():
    w, server = installed_world()
    ident = dedicated_record(w, secret=OLD_STATIC_SECRET)
    drop(server)
    row = state_of(w, ident)
    assert row["state"] == "static" and row["static"]["match"] is True
    assert status(w).json()["summary"]["state"] == "in_sync"


def test_taking_over_the_dedicated_client_makes_accountingplus_authoritative_with_a_backup_and_no_other_change():
    w, server = installed_world()
    ident = dedicated_record(w)
    drop(server)
    before_static = (server.fr / "clients.conf").read_text()
    plan_choice = choose(w, include=[ident])
    assert plan_choice.status_code == 200, plan_choice.text
    plan = prepare(w)
    change = [c for c in plan["changes"] if c["action"] == "adopt"]
    assert change and change[0]["address"] == DEDICATED and change[0]["secret_matches"] is False and plan["router_must_match"] == ["Server-ALI-Wireguard-02"]
    assert plan["adopt"] == [DEDICATED] and plan["can_apply"]
    assert apply(w, plan).status_code == 200
    done = server.run()
    assert done.returncode == 0, done.stderr + json.dumps(server.result())
    assert server.result()["changed"]["adopted"] == [DEDICATED]
    assert isinstance(server.result()["changed"]["updated"], list)                                        # was the whole clients.conf once: a variable reused by mistake
    raw = (server.sync / "result.json").read_text()
    assert OLD_STATIC_SECRET not in raw and "localhost-secret-xyz" not in raw and "record-secret-typed-in-the-panel" not in raw and "client localhost" not in raw
    assert OLD_STATIC_SECRET not in json.dumps(status(w).json()["agent"]["last_result"])                  # and the panel never relays file text either
    assert verdict(server, "record-secret-typed-in-the-panel", DEDICATED) == "accepted"                   # the record is now the source of truth
    assert verdict(server, OLD_STATIC_SECRET, DEDICATED) == "invalid Message-Authenticator"               # the old static secret no longer works
    assert verdict(server, "localhost-secret-xyz", "127.0.0.1") == "accepted"                             # every other fixed client is untouched
    after_static = (server.fr / "clients.conf").read_text()
    assert after_static != before_static and after_static.count("# [adopted by AccountingPlus") >= 6      # the block is commented out, never deleted
    assert OLD_STATIC_SECRET in after_static and "client accountingplus_mikrotik" in after_static          # (still readable, as a comment, for the Owner)
    backups = [p for p in (server.state / "rollback").rglob("clients.conf")]
    assert backups and backups[0].read_text() == before_static                                          # the backup is the exact original
    assert sum(1 for _n, a, _s in freeradius_clients(server) if a == DEDICATED) == 1                      # exactly one live client for the address
    row = state_of(w, ident)
    assert row["state"] == "active" and status(w).json()["summary"]["state"] == "in_sync"


def test_the_panel_never_relays_file_text_or_a_secret_from_an_agent_result():
    w, server = installed_world()
    bad = {"action": "apply", "status": "ok", "step": "done", "code": "ok", "message": "", "restarted": True,
           "changed": {"added": ["id-1"], "updated": "client x {\n\tsecret = LEAKED-SECRET-123\n}\n", "removed": [], "adopted": [DEDICATED], "junk": ["z" * 500]},
           "dump": {"secret": "LEAKED-SECRET-123"}}
    (server.sync / "result.json").write_text(json.dumps(bad))
    shown = status(w).json()["agent"]["last_result"]
    assert "LEAKED-SECRET-123" not in json.dumps(shown) and shown["status"] == "ok"
    assert shown["changed"] == {"added": ["id-1"], "updated": [], "removed": [], "adopted": [DEDICATED], "junk": []}


def test_a_failed_takeover_restores_the_original_static_file_byte_for_byte_and_the_old_secret_works_again():
    w, server = installed_world()
    ident = dedicated_record(w)
    drop(server)
    original = (server.fr / "clients.conf").read_bytes()
    assert choose(w, include=[ident]).status_code == 200
    plan = prepare(w)
    assert apply(w, plan).status_code == 200
    server.set_fake(fail_restarts=1)                                                                    # FreeRADIUS does not come back after the restart
    done = server.run()
    assert done.returncode == 2
    assert server.result()["status"] == "rolled_back" and server.result()["code"] == "freeradius_not_active"
    assert (server.fr / "clients.conf").read_bytes() == original
    assert verdict(server, OLD_STATIC_SECRET, DEDICATED) == "accepted"
    assert status(w).json()["summary"]["state"] == "attention" and "last_apply_rolled_back" in status(w).json()["summary"]["attention"]


def test_an_invalid_configuration_after_a_takeover_is_rolled_back_before_any_restart():
    w, server = installed_world()
    ident = dedicated_record(w)
    drop(server)
    original = (server.fr / "clients.conf").read_bytes()
    choose(w, include=[ident])
    apply(w, prepare(w))
    server.set_fake(reject_config=True)
    assert server.run().returncode == 2
    assert server.result()["status"] == "rolled_back" and server.result()["code"] == "freeradius_config_invalid"
    assert (server.fr / "clients.conf").read_bytes() == original
    assert server.fake()["restarts"] == 0                                                                # an invalid file is never restarted into
    assert "record-secret-typed-in-the-panel" not in json.dumps(server.result())


def test_only_a_client_that_can_be_taken_over_unambiguously_is_taken_over():
    w, server = installed_world()
    (server.fr / "clients.conf").write_text((server.fr / "clients.conf").read_text() + "client lan {\n\tipaddr = 198.51.100.0/24\n\tsecret = \"lan-secret\"\n}\n")
    drop(server)
    inside = make_nas(w, name="MIK-Inside", radius_source_address="198.51.100.9", management_address="198.51.100.9", shared_secret="inside-secret-12")
    assert state_of(w, inside)["state"] == "static" and state_of(w, inside)["static"]["adoptable"] is False
    refused = choose(w, include=[inside])
    assert refused.status_code == 400 and refused.json()["detail"] == "static_client_exists"            # a network entry is never taken over


def test_the_agent_refuses_a_takeover_the_owner_did_not_approve_by_name_in_the_bundle():
    w, server = installed_world()
    ident = dedicated_record(w)
    drop(server)
    original = (server.fr / "clients.conf").read_bytes()
    body = {"id": ident, "name": "x", "address": DEDICATED, "secret": "record-secret-typed-in-the-panel"}
    server.stage([body])                                                                                  # a bundle that names the static address but carries no adopt entry
    assert server.run().returncode == 2 and server.result()["code"] == "static_client_exists"
    assert (server.fr / "clients.conf").read_bytes() == original


# ------------------------------------------------------------------------------------------------------- drift, stale, duplicate, failed reload

def test_a_hand_edit_of_the_managed_file_a_missed_reload_a_dead_service_and_duplicates_are_all_reported():
    w, server = installed_world()
    ident = make_nas(w, name="MIK-Drift", radius_source_address="198.51.100.91", management_address="198.51.100.91", shared_secret="drift-secret-123")
    synchronize(w, server, include=[ident])
    assert status(w).json()["summary"]["state"] == "in_sync"
    edited = server.fr / "ng-clients.conf"
    edited.write_text(managed(server).replace("drift-secret-123", "edited-by-hand-99"))
    later = edited.stat().st_mtime + 30                                                                  # the agent allows 2 s of slack between a reload and a write
    os.utime(edited, (later, later))
    drop(server)
    summary = status(w).json()["summary"]
    assert summary["state"] == "attention" and {"managed_file_changed", "freeradius_not_reloaded"} <= set(summary["attention"])
    assert state_of(w, ident)["drift"] is True                                                           # the row is not shown as simply "active"
    server.set_fake(active=False)
    drop(server)
    assert "freeradius_not_running" in status(w).json()["summary"]["attention"]
    server.set_fake(active=True)
    (server.fr / "clients.conf").write_text((server.fr / "clients.conf").read_text() + "client dup {\n\tipaddr = 198.51.100.91\n\tsecret = \"dup-secret\"\n}\n")
    drop(server)
    assert "duplicate_clients" in status(w).json()["summary"]["attention"] and status(w).json()["agent"]["duplicates"] == ["198.51.100.91"]


def test_activating_when_a_fixed_client_already_uses_the_address_is_refused_without_a_takeover_and_nothing_changes():
    w, server = installed_world()
    original = (server.fr / "clients.conf").read_bytes()
    ident = dedicated_record(w)
    server.stage([{"id": ident, "name": "Server-ALI-Wireguard-02", "address": DEDICATED, "secret": "record-secret-typed-in-the-panel"}])
    assert server.run().returncode == 2
    assert (server.fr / "clients.conf").read_bytes() == original and verdict(server, OLD_STATIC_SECRET, DEDICATED) == "accepted"


# ------------------------------------------------------------------------------------------------------- persistence and secrecy

def test_the_state_survives_a_restart_of_ubuntu_and_freeradius_and_the_firewall_chain_comes_back():
    w, server = installed_world()
    ident = make_nas(w, name="MIK-Persist", radius_source_address="198.51.100.121", management_address="198.51.100.121", shared_secret="persist-secret-1")
    synchronize(w, server, include=[ident])
    server.set_fake(chains={}, input=server.fake()["input"])                                              # the firewall chain is gone, as after a reboot
    assert server.chain_rules() == []
    assert server.run("restore").returncode == 0                                                          # the boot unit puts it back from the last applied state
    assert len(server.chain_rules()) == 2
    server.set_fake(active=False)
    assert server.run("restore").returncode == 0
    server.set_fake(active=True)
    after = drop(server)
    assert [c["address"] for c in after["clients"]] == ["198.51.100.121"] and verdict(server, "persist-secret-1", "198.51.100.121") == "accepted"
    assert state_of(w, ident)["state"] == "active"                                                        # the files are the persistent truth: nothing needs repeating


def test_no_secret_reaches_a_response_an_audit_row_the_agent_report_or_a_state_file_in_any_scenario():
    w, server = installed_world()
    secrets = ["record-secret-typed-in-the-panel", "life-secret-aaaaaaa", "life-secret-bbbbbbb"]
    a = dedicated_record(w, secrets[0])
    b = make_nas(w, name="MIK-Secrets", radius_source_address="198.51.100.131", management_address="198.51.100.131", shared_secret=secrets[1])
    drop(server)
    texts = [json.dumps(status(w).json())]
    choose(w, include=[a, b])
    plan = prepare(w)
    texts.append(json.dumps(plan))
    assert apply(w, plan).status_code == 200 and server.run().returncode == 0
    update(w, b, shared_secret=secrets[2])
    texts += [json.dumps(status(w).json()), json.dumps(prepare(w))]
    texts += [all_audit_text(w), json.dumps(server.active()), json.dumps(server.result())]
    texts += [p.read_text(errors="ignore") for p in (server.sync).glob("*.json") if p.name != "selection.json"]
    blob = "\n".join(texts)
    for secret in secrets:
        assert secret not in blob.replace(managed(server), ""), secret                                   # the only place a secret may live is the root-owned managed file
        assert secret not in json.dumps(status(w).json()) and secret not in all_audit_text(w) and secret not in json.dumps(server.active()) and secret not in json.dumps(server.result())


def test_a_takeover_and_a_failed_one_publish_nothing_of_the_fixed_clients_file_or_its_secrets():
    """The agent reads every fixed client's secret to compare it. A takeover once reported the whole clients.conf as a result field; none of it may reach what the agent prints,
    what the panel can read (the shared directory), the history, an audit row or any API response."""
    fixed = [OLD_STATIC_SECRET, "localhost-secret-xyz"]                                                    # the router's and the loopback client's, both in clients.conf
    for failing in (False, True):
        w, server = installed_world()
        ident = dedicated_record(w)
        drop(server)
        assert choose(w, include=[ident]).status_code == 200
        plan = prepare(w)
        assert apply(w, plan).status_code == 200
        if failing:
            server.set_fake(fail_restarts=1)                                                               # FreeRADIUS does not come back: the takeover is rolled back
        done = server.run()
        assert done.returncode == (2 if failing else 0)
        texts = [done.stdout, done.stderr, json.dumps(plan), json.dumps(status(w).json()), all_audit_text(w)]
        for base in (server.sync, server.state):
            for path in base.rglob("*"):
                if path.is_file() and "rollback" not in path.relative_to(base).parts and path.name != "selection.json":
                    texts.append(path.read_text(errors="ignore"))
        blob = "\n".join(texts)
        for secret in fixed:
            assert secret not in blob, (failing, secret)
        assert "client localhost" not in blob and "# [adopted by AccountingPlus" not in blob                                                 # no raw clients.conf text
        assert set(re.findall(r"secret = ([^\\\s]+)", blob)) <= {"<hidden>"}                                    # the plan's preview of the retired block hides its secret


def test_the_record_list_shows_other_administrators_a_fixed_client_without_its_name_or_secret_comparison():
    w, server = installed_world()
    ident = dedicated_record(w)
    drop(server)
    listed = [row for row in w.http.get("/api/ras", headers=w.owner).json()["items"] if row["id"] == ident][0]["radius"]
    assert listed["state"] == "static" and "static" not in listed                                         # the plain list: a fixed client exists, nothing more
    assert state_of(w, ident)["static"]["name"] == "accountingplus_mikrotik" and state_of(w, ident)["state"] == "static_mismatch"      # the Owner's FreeRADIUS view has the detail
