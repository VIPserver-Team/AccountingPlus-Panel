"""Adding a MikroTik RAS from the panel, choosing its own shared secret, and activating it in FreeRADIUS and the firewall without editing server files by hand.

Synthetic records only. The server side is the real agent script run against a throwaway directory layout (tests/radius_sync_fakes.py), so what the
panel stages is exactly what the agent has to accept. Nothing here contacts a router, IBSng, or a real FreeRADIUS."""
import json
import stat

import pytest
from sqlalchemy import select

from ng.models import AuditEvent, Nas
from ng.radius import clients as rc
from ng.ras import radius_sync as sync_module
from tests.radius_sync_fakes import CHAIN, HEADER, Server
from tests.test_ras_edit_delete import all_audit_text, make_nas, open_session, row, secret_of, stop_session, update
from tests.test_service_model_security import World

HO3IN = {"name": "MIK-Ho3in", "radius_source_address": "203.0.113.247", "management_address": "203.0.113.247", "shared_secret": "abc"}


def installed_world():
    """A panel whose sync directory is the agent's shared directory, with the agent having reported once (so it counts as installed)."""
    w = World()
    server = Server()
    w.app.state.radius_sync.dir = server.sync
    assert server.run("inspect").returncode == 0
    return w, server


def status(w, auth=None):
    return w.http.get("/api/radius-sync", headers=auth or w.owner)


def state_of(w, ident):
    return status(w).json()["items"][ident]


def choose(w, include=(), exclude=(), auth=None):
    return w.post("/api/radius-sync/select", {"include": list(include), "exclude": list(exclude)}, auth)


def prepare(w, auth=None):
    reply = w.post("/api/radius-sync/prepare", {}, auth)
    assert reply.status_code == 200, reply.text
    return reply.json()


def apply(w, plan, confirm=True, auth=None, **over):
    return w.post("/api/radius-sync/apply", {"bundle_id": plan["bundle_id"], "sha256": plan["sha256"], "confirm": confirm, **over}, auth)


def activate(w, server, include=(), exclude=()):
    assert choose(w, include, exclude).status_code == 200
    plan = prepare(w)
    assert plan["bundle_id"], plan
    assert apply(w, plan).status_code == 200
    done = server.run()
    assert done.returncode == 0, done.stderr + json.dumps(server.result())
    return server.result()


def managed(server):
    return (server.fr / "ng-clients.conf").read_text()


def settle(server):
    """Let the root agent consume the request an Owner's save left (what the path unit does on the server within a second)."""
    assert (server.sync / "request.json").exists(), "the save did not request an activation"
    done = server.run()
    assert done.returncode == 0, done.stderr + json.dumps(server.result())
    return server.result()


# ----------------------------------------------------------------------------------------------------------- the shared secret is the Owner's own value

@pytest.mark.parametrize("secret", ["abc", "123", "abc123", "Longer0alphanumeric9value" * 4, "a b c", 'q"uote', "it's", "back\\slash", "trail\\", "#hash %{x} {}", "x" * 128, "a"])
def test_any_shared_secret_within_the_technical_limits_is_accepted_and_kept_exactly(secret):
    w = World()
    made = w.post("/api/nas", {**HO3IN, "shared_secret": secret})
    assert made.status_code == 200, made.text
    ident = made.json()["id"]
    assert secret_of(w, ident) == secret                                          # exactly what was typed: not trimmed, not changed, not replaced
    assert made.json()["warnings"] == (["short_secret"] if len(secret) < 16 else []) + (["secret_edge_space"] if secret != secret.strip() else [])
    replacement = ("Z" + secret)[:128]                                                    # a different value that is still within the limit
    edited = update(w, ident, shared_secret=replacement)
    assert edited.status_code == 200 and secret_of(w, ident) == replacement
    if len(secret) >= 8:                                                                 # a 1-7 character value could appear in a response by chance
        assert secret not in made.text and secret not in edited.text and secret not in all_audit_text(w)


@pytest.mark.parametrize("secret,code", [("", "secret_length"), ("x" * 129, "secret_length"), ("café", "secret_characters"), ("tab\there", "secret_characters"),
                                         ("new\nline", "secret_characters"), ("a${HOME}b", "secret_characters"), ("$ENV{PATH}", "secret_characters")])
def test_only_genuine_technical_limits_refuse_a_shared_secret(secret, code):
    w = World()
    refused = w.post("/api/nas", {**HO3IN, "shared_secret": secret})
    assert refused.status_code == 400 and refused.json()["detail"] == code
    ident = make_nas(w)
    assert update(w, ident, shared_secret=secret or None).status_code == (200 if not secret else 400)       # blank on edit means "keep", never an error


def test_a_short_secret_is_warned_about_and_recommended_against_but_never_replaced_or_refused():
    w = World()
    short = w.post("/api/nas", {**HO3IN, "shared_secret": "abc"})
    assert short.status_code == 200 and short.json()["warnings"] == ["short_secret"]
    strong = w.post("/api/nas", {**HO3IN, "name": "other", "radius_source_address": "203.0.113.5", "shared_secret": "A-long-random-secret-0123456789"})
    assert strong.json()["warnings"] == []
    assert secret_of(w, short.json()["id"]) == "abc"
    kept = update(w, short.json()["id"], name="renamed")
    assert kept.json()["warnings"] == [] and secret_of(w, short.json()["id"]) == "abc"                           # no secret change, no warning, value untouched


def test_the_customer_password_rule_and_the_admin_password_rule_are_unchanged():
    from ng.security import passwords
    assert (passwords.CUSTOMER_MIN_LENGTH, passwords.CUSTOMER_MAX_LENGTH, passwords.MIN_LENGTH, passwords.MAX_LENGTH) == (1, 128, 1, 128)
    assert (rc.SECRET_MIN, rc.SECRET_MAX) == (1, 128)
    for name in ("validate_customer_password", "validate_password"):
        getattr(passwords, name)("x")
        with pytest.raises(ValueError):
            getattr(passwords, name)("x" * 129)
        with pytest.raises(ValueError):
            getattr(passwords, name)("")


def test_creating_or_editing_a_record_never_changes_any_other_existing_secret():
    w = World()
    ids = {name: make_nas(w, name=name, radius_source_address="203.0.113.%d" % n, shared_secret="existing-secret-%02d-abcdef" % n) for n, name in enumerate(("e1", "e2", "e3"), 10)}
    before = {name: secret_of(w, ident) for name, ident in ids.items()}
    w.post("/api/nas", HO3IN)
    update(w, ids["e1"], name="e1-renamed")
    assert {name: secret_of(w, ident) for name, ident in ids.items()} == before


# ------------------------------------------------------------------------------------------------------------- the source address is validated

@pytest.mark.parametrize("address", ["", "  ", "0.0.0.0", "10.0.0.0/8", "203.0.113.0/24", "224.0.0.1", "255.255.255.255", "example.com", "::1", "01.2.3.4", "1.2.3", "999.1.1.1"])
def test_a_source_address_that_is_not_one_ipv4_host_is_refused_on_add_and_on_edit(address):
    w = World()
    refused = w.post("/api/nas", {**HO3IN, "radius_source_address": address})
    assert refused.status_code == 400 and refused.json()["detail"] in {"address_invalid"}
    ident = make_nas(w)
    if address.strip():
        assert update(w, ident, radius_source_address=address).json()["detail"] == "address_invalid"
    assert row(w, ident).radius_source_address == "192.0.2.10"


def test_a_duplicate_address_or_name_is_refused_on_add_instead_of_failing_later():
    w = World()
    w.post("/api/nas", HO3IN)
    assert w.post("/api/nas", {**HO3IN, "name": "different"}).json()["detail"] == "address_taken"
    assert w.post("/api/nas", {**HO3IN, "radius_source_address": "203.0.113.9"}).json()["detail"] == "ras_name_taken"


# ------------------------------------------------------------------------------------------- not installed: review only, nothing staged, nothing applied

def test_without_the_agent_a_record_can_be_chosen_and_reviewed_but_nothing_is_staged_or_applied():
    w = World()
    ident = w.post("/api/nas", HO3IN).json()["id"]
    overview = status(w).json()
    assert overview["agent"]["installed"] is False and overview["items"][ident]["state"] == "saved"
    assert choose(w, [ident]).status_code == 200
    assert state_of(w, ident)["state"] == "pending" and state_of(w, ident)["change"] == "add"
    plan = prepare(w)
    assert plan["can_apply"] is False and plan["bundle_id"] is None and plan["agent_installed"] is False
    assert [c["action"] for c in plan["changes"]] == ["add"]
    assert not (w.app.state.radius_sync.dir / "staged" / "bundle.json").exists()                 # no secret is written to disk for an agent that is not there
    refused = w.post("/api/radius-sync/apply", {"bundle_id": "a" * 32, "sha256": "0" * 64, "confirm": True})
    assert refused.status_code == 400 and refused.json()["detail"] == "agent_not_installed"
    assert w.post("/api/radius-sync/refresh", {}).json()["detail"] == "agent_not_installed"


# ------------------------------------------------------------------- add, activate, the four states, and nothing else is touched

def test_adding_and_activating_a_mikrotik_ras_end_to_end_and_the_states_the_panel_shows():
    w, server = installed_world()
    others = [make_nas(w, name="other-%d" % n, radius_source_address="203.0.113.%d" % (100 + n), shared_secret="other-secret-%02d-0123456789" % n) for n in range(5)]
    made = w.post("/api/nas", {**HO3IN, "prepare_radius": False})
    ident = made.json()["id"]
    assert made.json()["radius"]["state"] == "saved"                                       # 1. saved in AccountingPlus
    selected = choose(w, [ident])
    assert selected.status_code == 200 and selected.json()["items"][ident]["state"] == "pending"      # 2. pending activation
    plan = prepare(w)
    assert plan["can_apply"] and [(c["name"], c["action"], c["address"]) for c in plan["changes"]] == [("MIK-Ho3in", "add", "203.0.113.247")]
    assert plan["firewall"] == [{"address": "203.0.113.247", "ports": [1812, 1813], "action": "allow"}]
    assert "203.0.113.247" in plan["config_preview"] and "<hidden>" in plan["config_preview"] and '"abc"' not in plan["config_preview"]
    assert plan["preserved"]["static_addresses"] == ["127.0.0.1", "203.0.113.246"]
    staged = w.app.state.radius_sync.dir / "staged" / "bundle.json"
    assert stat.S_IMODE(staged.stat().st_mode) == 0o600 and [c["address"] for c in json.loads(staged.read_text())["clients"]] == ["203.0.113.247"]
    assert apply(w, plan).status_code == 200
    assert state_of(w, ident)["state"] == "pending"                                         # requested, not yet done: still not "active"
    assert status(w).json()["agent"]["request_pending"] is True
    assert server.run().returncode == 0 and server.result()["status"] == "ok"
    after = state_of(w, ident)
    assert after["state"] == "active" and after["change"] is None and after["packets"] == {"1812": 0, "1813": 0}        # 3. active in FreeRADIUS
    assert status(w).json()["agent"]["request_pending"] is False and status(w).json()["agent"]["last_result"]["status"] == "ok"
    assert managed(server) == rc.render_file([{"id": ident, "name": "MIK-Ho3in", "address": "203.0.113.247", "secret": "abc"}])
    assert server.chain_rules() == ["-A %s -s 203.0.113.247/32 -p udp -m udp --dport %d -j ACCEPT" % (CHAIN, port) for port in (1812, 1813)]
    assert all(state_of(w, other)["state"] == "saved" for other in others)                    # nothing else was chosen, nothing else was activated
    assert "203.0.113.246" not in managed(server) and "static-mikrotik-secret" in (server.fr / "clients.conf").read_text()
    listed = {item["id"]: item for item in w.http.get("/api/ras", headers=w.owner).json()["items"]}
    assert listed[ident]["radius"]["state"] == "active" and listed[others[0]]["radius"]["state"] == "saved"
    actions = {e.action for e in _audit(w)}
    assert {"radius_sync.select", "radius_sync.prepare", "radius_sync.apply"} <= actions


def _audit(w):
    with w.app.state.sessions() as db:
        return db.scalars(select(AuditEvent)).all()


def test_an_owner_adding_an_active_ras_registers_it_in_freeradius_with_the_save():
    """BUG-002: a router saved in AccountingPlus but never activated was silently ignored by FreeRADIUS ("unknown client") while the panel said in sync."""
    w, server = installed_world()
    made = w.post("/api/nas", {**HO3IN, "prepare_radius": True})
    assert made.status_code == 200 and made.json()["radius_activation"] == {"requested": True, "changes": [{"name": "MIK-Ho3in", "action": "add"}]}
    assert made.json()["radius"]["state"] == "pending" and made.json()["radius"]["change"] == "add"      # requested; the agent applies it within a second
    result = settle(server)
    assert result["status"] == "ok" and result["changed"]["added"] == [made.json()["id"]]
    assert 'ipaddr = 203.0.113.247' in managed(server) and 'secret = "abc"' in managed(server)
    assert server.chain_rules() == ["-A %s -s 203.0.113.247/32 -p udp -m udp --dport %d -j ACCEPT" % (CHAIN, port) for port in (1812, 1813)]
    assert state_of(w, made.json()["id"])["state"] == "active" and status(w).json()["summary"]["state"] == "in_sync"


def test_a_disabled_ras_added_with_prepare_radius_is_only_chosen_not_registered():
    w, server = installed_world()
    made = w.post("/api/nas", {**HO3IN, "status": "disabled", "prepare_radius": True})
    assert made.status_code == 200 and made.json()["radius"]["state"] == "pending" and not (server.sync / "request.json").exists()
    assert managed(server) == HEADER and server.calls("iptables-restore") == []


def test_an_active_ras_that_freeradius_does_not_hold_is_never_reported_as_in_sync():
    w, server = installed_world()
    ident = w.post("/api/nas", HO3IN).json()["id"]                                       # saved without registering (an import, an API client, an old panel)
    assert state_of(w, ident)["state"] == "saved"
    summary = status(w).json()["summary"]
    assert summary["state"] == "attention" and "active_not_registered" in summary["attention"]
    assert update(w, ident, status="disabled").status_code == 200                            # a disabled record is allowed to stay out of FreeRADIUS
    assert status(w).json()["summary"]["state"] == "in_sync"


def test_a_second_review_with_nothing_to_do_stages_nothing_and_cleans_up_an_old_bundle():
    w, server = installed_world()
    ident = w.post("/api/nas", HO3IN).json()["id"]
    activate(w, server, [ident])
    plan = prepare(w)
    assert plan["changes"] == [] and plan["can_apply"] is False and plan["bundle_id"] is None
    assert not (server.sync / "staged" / "bundle.json").exists()


def test_a_static_client_address_is_shown_as_a_secret_mismatch_and_is_taken_over_only_when_the_agent_can():
    w, server = installed_world()
    ident = w.post("/api/nas", {**HO3IN, "name": "SRV-Wiregurad-002", "radius_source_address": "203.0.113.246"}).json()["id"]
    row = state_of(w, ident)
    assert row["state"] == "static_mismatch" and row["static"] == {"name": "accountingplus_mikrotik", "match": False, "adoptable": True}
    published = server.sync / "active.json"
    report = json.loads(published.read_text())
    report["capabilities"] = [c for c in report["capabilities"] if c != "adopt"]                    # an agent from before the takeover feature existed
    published.write_text(json.dumps(report))
    assert state_of(w, ident)["static"]["adoptable"] is False
    refused = choose(w, [ident])
    assert refused.status_code == 400 and refused.json()["detail"] == "static_client_exists"


# ---------------------------------------------------------------------------------------------------- editing the IP or the secret of an active RAS

def test_editing_the_secret_of_an_active_ras_updates_freeradius_with_the_save():
    w, server = installed_world()
    ident = w.post("/api/nas", HO3IN).json()["id"]
    activate(w, server, [ident])
    digest = server.active()["clients"][0]["digest"]
    rules = server.chain_rules()
    edited = update(w, ident, shared_secret="a-much-stronger-secret-123456")
    assert edited.status_code == 200 and edited.json()["radius_activation"] == {"requested": True, "changes": [{"name": "MIK-Ho3in", "action": "update"}]}
    assert 'secret = "abc"' in managed(server)                                              # until the agent has applied it, the server holds the old one
    assert settle(server)["changed"]["updated"] == [ident]
    assert server.active()["clients"][0]["digest"] != digest and 'secret = "a-much-stronger-secret-123456"' in managed(server)
    assert server.chain_rules() == rules                                                   # a secret change does not touch the firewall
    assert state_of(w, ident)["state"] == "active"


def test_changing_the_source_ip_of_an_active_ras_revokes_the_old_allowance_and_allows_only_the_new_one():
    w, server = installed_world()
    ident = w.post("/api/nas", HO3IN).json()["id"]
    activate(w, server, [ident])
    assert update(w, ident, radius_source_address="203.0.113.248").json()["radius_activation"]["requested"] is True
    settle(server)
    assert server.chain_rules() == ["-A %s -s 203.0.113.248/32 -p udp -m udp --dport %d -j ACCEPT" % (CHAIN, port) for port in (1812, 1813)]
    assert "203.0.113.247" not in managed(server) and state_of(w, ident)["state"] == "active"


def test_the_source_ip_of_an_active_ras_cannot_be_changed_while_customers_are_connected_through_it():
    w, server = installed_world()
    ident = w.post("/api/nas", {**HO3IN, "name": "mik-live", "radius_source_address": "192.0.2.10", "shared_secret": "first-secret-0123456789"}).json()["id"]
    activate(w, server, [ident])
    reply, session = open_session(w)
    assert update(w, ident, radius_source_address="192.0.2.99").json()["detail"] == "address_in_use"
    assert row(w, ident).radius_source_address == "192.0.2.10"
    stop_session(w, reply, session)


# ----------------------------------------------------------------------------------------------- disable, remove and delete never silently disrupt

def test_disabling_an_active_ras_keeps_its_freeradius_client_so_open_sessions_still_account():
    w, server = installed_world()
    ident = w.post("/api/nas", HO3IN).json()["id"]
    activate(w, server, [ident])
    assert update(w, ident, status="disabled").status_code == 200
    assert state_of(w, ident)["state"] == "active"                                         # authentication is refused by the policy; the client stays
    plan = prepare(w)
    assert plan["changes"] == [] and {"id": ident, "name": "MIK-Ho3in", "code": "record_disabled"} in plan["warnings"]
    assert "203.0.113.247" in managed(server)


def test_removing_a_ras_from_freeradius_is_blocked_while_customers_are_connected_through_it():
    w, server = installed_world()
    ident = w.post("/api/nas", {**HO3IN, "name": "mik-live", "radius_source_address": "192.0.2.10", "shared_secret": "first-secret-0123456789"}).json()["id"]
    activate(w, server, [ident])
    reply, session = open_session(w)
    choose(w, exclude=[ident])
    plan = prepare(w)
    assert plan["changes"] == [{"id": ident, "name": "mik-live", "address": "192.0.2.10", "action": "keep", "blocked": {"kind": "open_sessions", "count": 1}}]
    assert plan["can_apply"] is False and plan["bundle_id"] is None
    assert "192.0.2.10" in managed(server)                                                 # the client is still there: the connected customer keeps accounting
    stop_session(w, reply, session)
    plan = prepare(w)
    assert [c["action"] for c in plan["changes"]] == ["remove"] and plan["can_apply"]
    assert apply(w, plan).status_code == 200 and server.run().returncode == 0
    assert managed(server) == HEADER and server.chain_rules() == [] and state_of(w, ident)["state"] == "saved"


def test_deleting_an_active_ras_removes_its_client_and_firewall_rule_with_the_owners_delete():
    w, server = installed_world()
    ident = w.post("/api/nas", HO3IN).json()["id"]
    activate(w, server, [ident])
    plan = w.http.get(f"/api/ras/nas/{ident}/delete-plan", headers=w.owner).json()
    assert plan["radius"]["state"] == "active"
    deleted = w.http.delete(f"/api/ras/nas/{ident}", headers=w.owner).json()
    assert deleted["removed"] is True and deleted["radius_activation"] == {"requested": True, "changes": [{"name": "MIK-Ho3in", "action": "remove"}]}
    overview = status(w).json()                                                            # until the agent ran, the panel says the client is still there
    assert overview["orphans"] == [{"id": ident, "name": "MIK-Ho3in", "address": "203.0.113.247", "change": "remove"}]
    assert settle(server)["changed"]["removed"] == [ident]
    assert managed(server) == HEADER and server.chain_rules() == [] and status(w).json()["orphans"] == []


def test_a_record_that_cannot_be_activated_is_an_error_not_a_silent_skip():
    w, server = installed_world()
    ident = w.post("/api/nas", HO3IN).json()["id"]
    with w.app.state.sessions() as db:                                                      # a legacy record: a secret with a character the file cannot carry
        found = db.get(Nas, ident)
        found.secret_ref = w.app.state.directory.secrets.put("café".encode())
        db.commit()
    refused = choose(w, [ident])
    assert refused.status_code == 400 and refused.json()["detail"] == "secret_characters"
    with w.app.state.sessions() as db:                                                      # a legacy address that is not an IPv4 host
        found = db.get(Nas, ident)
        found.secret_ref = w.app.state.directory.secrets.put(b"fine-secret")
        found.radius_source_address = "mik.example.net"
        db.commit()
    assert choose(w, [ident]).json()["detail"] == "address_invalid"
    w.app.state.radius_sync._write(("selection.json",), {"ids": [ident]})                  # even if it was chosen before it went wrong
    assert state_of(w, ident) == {**state_of(w, ident), "state": "error", "errors": ["address_invalid"]}
    plan = prepare(w)
    assert plan["errors"] == [{"id": ident, "name": "MIK-Ho3in", "code": "address_invalid"}] and plan["can_apply"] is False and plan["bundle_id"] is None


# ------------------------------------------------------------------------------------------------- the apply gate: only what was reviewed, only the Owner

def test_apply_only_accepts_the_bundle_that_was_reviewed_and_only_with_an_explicit_confirmation():
    w, server = installed_world()
    ident = w.post("/api/nas", HO3IN).json()["id"]
    choose(w, [ident])
    plan = prepare(w)
    assert apply(w, plan, confirm=False).json()["detail"] == "confirmation_required"
    assert apply(w, plan, sha256="0" * 64).json()["detail"] == "bundle_mismatch"
    assert apply(w, plan, bundle_id="b" * 32).json()["detail"] == "bundle_mismatch"
    with w.app.state.sessions() as db:                                                    # another administrator renames it (no activation of its own)
        db.get(Nas, ident).name = "MIK-Ho3in-renamed"
        db.commit()
    assert apply(w, plan).json()["detail"] == "bundle_stale"                                # a record changed after the review: review again
    assert not (server.sync / "request.json").exists()
    fresh = prepare(w)
    assert apply(w, fresh).status_code == 200
    assert apply(w, fresh).json()["detail"] == "request_pending"                            # one activation at a time
    sync_module.STAGE_MAX_AGE, kept = -1, sync_module.STAGE_MAX_AGE
    try:
        (server.sync / "request.json").unlink()
        assert apply(w, fresh).json()["detail"] == "bundle_expired"
    finally:
        sync_module.STAGE_MAX_AGE = kept


def test_cancel_removes_the_staged_secrets_and_nothing_is_applied():
    w, server = installed_world()
    ident = w.post("/api/nas", HO3IN).json()["id"]
    choose(w, [ident])
    prepare(w)
    assert (server.sync / "staged" / "bundle.json").exists()
    assert w.post("/api/radius-sync/cancel", {}).status_code == 200
    assert not (server.sync / "staged" / "bundle.json").exists() and managed(server) == HEADER


def test_only_the_owner_can_see_choose_prepare_or_apply_radius_activation():
    w, server = installed_world()
    ident = w.post("/api/nas", HO3IN).json()["id"]
    _, admin = w.admin("netops", "reseller_admin", w.a, grants=["ras.read", "nas.create", "nas.edit"])
    for call in (lambda: status(w, admin), lambda: choose(w, [ident], auth=admin), lambda: w.post("/api/radius-sync/prepare", {}, admin),
                 lambda: w.post("/api/radius-sync/apply", {"bundle_id": "a" * 32, "sha256": "0" * 64, "confirm": True}, admin),
                 lambda: w.post("/api/radius-sync/cancel", {}, admin), lambda: w.post("/api/radius-sync/refresh", {}, admin)):
        assert call().status_code == 403
    refused = w.post("/api/nas", {**HO3IN, "name": "by-admin", "radius_source_address": "203.0.113.77", "prepare_radius": True}, admin)
    assert refused.status_code == 403
    assert server.calls("iptables-restore") == [] and managed(server) == HEADER


def test_no_response_and_no_audit_row_ever_carries_a_shared_secret_through_the_sync_workflow():
    w, server = installed_world()
    secret = "needle-in-a-haystack-77"
    ident = w.post("/api/nas", {**HO3IN, "shared_secret": secret}).json()["id"]
    texts = [choose(w, [ident]).text]
    plan = w.post("/api/radius-sync/prepare", {})
    texts += [plan.text, status(w).text, w.http.get("/api/ras", headers=w.owner).text, w.http.get(f"/api/ras/nas/{ident}", headers=w.owner).text]
    applied = apply(w, plan.json())
    texts.append(applied.text)
    assert server.run().returncode == 0
    texts += [status(w).text, (server.sync / "result.json").read_text(), (server.sync / "active.json").read_text(), all_audit_text(w)]
    for text in texts:
        assert secret not in text
    assert secret in managed(server)                                                        # it reaches exactly one place: the managed FreeRADIUS file
    assert not (server.sync / "staged" / "bundle.json").exists()                            # and the staged copy is gone once the agent has used it
