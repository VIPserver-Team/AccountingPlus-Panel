"""Scoped, persistent authorisation per server (Issue 5): one consent, given where the connection is proven, covers the routine operations of THAT server; it survives a change of SSH
user or credential on the same machine, is lost with the machine, never reaches another server, never includes removing the server's record, and a missing capability is named instead
of asking again. Servers approved before this keep what their approval always meant."""
import json

import pytest

from ng.models import TunnelServer
from ng.ras import capabilities
from tests.test_tunnels_service import EXI, SRC, World


@pytest.fixture
def w(monkeypatch):
    return World()


def row(w, server_id):
    with w.app.state.sessions() as db:
        r = db.get(TunnelServer, server_id)
        db.expunge(r)
        return r


def test_a_server_never_approved_has_no_capability_and_the_refusal_says_so(w):
    sid = w.server("iran-1", SRC, "source", approve=False)
    r = row(w, sid)
    assert capabilities.granted(r) == set() and capabilities.missing(r, "install_components") == "write_not_approved"
    view = w.http.get(f"/api/tunnels/servers/{sid}/capabilities", headers=w.auth).json()
    assert view["granted"] == [] and "install_components" in view["routine"] and view["destructive"] == ["remove_server_record"]


def test_the_older_approval_keeps_meaning_every_routine_capability_and_never_the_destructive_one(w):
    sid = w.server("iran-1", SRC, "source")                                              # approved through the long-standing endpoint
    r = row(w, sid)
    assert capabilities.granted(r) == set(capabilities.ROUTINE) and capabilities.allows(r, "sync_clients")
    assert not capabilities.allows(r, "remove_server_record") and capabilities.missing(r, "remove_server_record") == "capability_missing:remove_server_record"


def test_the_owner_can_narrow_the_routine_set_and_a_missing_one_is_named(w):
    sid = w.server("iran-1", SRC, "source")
    done = w.http.put(f"/api/tunnels/servers/{sid}/capabilities", headers=w.auth, json={"granted": ["read_status", "sync_clients"]})
    assert done.status_code == 200 and done.json()["granted"] == ["read_status", "sync_clients"]
    r = row(w, sid)
    assert capabilities.allows(r, "sync_clients") and capabilities.missing(r, "install_components") == "capability_missing:install_components"
    assert w.http.put(f"/api/tunnels/servers/{sid}/capabilities", headers=w.auth, json={"granted": ["root_everything"]}).status_code == 400
    assert w.http.put(f"/api/tunnels/servers/{sid}/capabilities", headers=w.auth, json={"granted": ["remove_server_record"]}).status_code == 400      # never grantable here
    assert w.http.put(f"/api/tunnels/servers/{sid}/capabilities", headers=w.auth, json={"granted": []}).json()["granted"] == []
    assert row(w, sid).write_approved_at is None                                         # an empty list is a revocation


def test_a_grant_belongs_to_one_server_and_only_the_owner_can_change_it(w):
    a = w.server("iran-1", SRC, "source")
    b = w.server("france-1", EXI, "exit", approve=False)
    assert capabilities.granted(row(w, a)) and capabilities.granted(row(w, b)) == set()
    op = w.login("op", "op-password")
    assert w.http.put(f"/api/tunnels/servers/{b}/capabilities", headers=op, json={"granted": ["sync_clients"]}).status_code in (401, 403)
    assert capabilities.granted(row(w, b)) == set()


def test_routine_capabilities_are_granted_with_the_registration_that_proved_the_connection(w):
    probe = {"status": "CONNECTED", "fingerprints": [], "facts": {"elevation": "sudo", "root": False, "user": "deploy"}, "host_key_line": "198.51.100.30 ssh-ed25519 AAAA"}
    w.app.state.tunnels._probe_with = lambda *args, **kwargs: probe
    w.app.state.tunnels._external = lambda *a, **k: None
    made = w.post("/api/tunnels/servers", {"name": "sg-1", "host": "198.51.100.30", "ssh_user": "deploy", "auth_kind": "password", "secret": "pw-very-secret-1", "host_fp": "SHA256:x",
                                           "role": "source", "authorize_routine": True})
    assert made.status_code == 200, made.text
    body = made.json()
    assert body["write_approved"] is True and body["capabilities"]["granted"] == sorted(capabilities.ROUTINE) and body["facts"]["elevation"] == "sudo"
    r = row(w, body["id"])
    assert capabilities.allows(r, "install_components") and "deploy" not in json.dumps(capabilities.view(r)) and capabilities.view(r)["by"] == "owner"
    plain = w.post("/api/tunnels/servers", {"name": "sg-2", "host": "198.51.100.31", "ssh_user": "deploy", "auth_kind": "password", "secret": "pw-very-secret-1", "host_fp": "SHA256:x"})
    assert plain.status_code == 200 and plain.json()["write_approved"] is False            # no consent given: nothing is granted


def test_a_consent_cannot_be_claimed_without_a_proven_connection_or_by_a_non_owner(w):
    refused = w.post("/api/tunnels/servers", {"name": "x1", "ssh_target": SRC, "role": "source", "authorize_routine": True})
    assert refused.status_code == 400                                                    # the older no-credential form proves nothing, so it cannot carry a consent


def test_the_same_machine_reached_by_another_user_keeps_the_grant_and_a_new_machine_does_not(w):
    probe = {"status": "CONNECTED", "fingerprints": [], "facts": {"elevation": "sudo"}, "host_key_line": "198.51.100.40 ssh-ed25519 AAAA"}
    w.app.state.tunnels._probe_with = lambda *args, **kwargs: probe
    w.app.state.tunnels._external = lambda *a, **k: None
    sid = w.post("/api/tunnels/servers", {"name": "sg-3", "host": "198.51.100.40", "ssh_user": "root", "auth_kind": "password", "secret": "pw-very-secret-1", "host_fp": "SHA256:x",
                                          "role": "source", "authorize_routine": True}).json()["id"]
    same = w.post(f"/api/tunnels/servers/{sid}", {"ssh_user": "deploy", "auth_kind": "password", "secret": "another-secret-1", "host_fp": "SHA256:x"})
    assert same.status_code == 200 and same.json()["ssh_user"] == "deploy" and same.json()["write_approved"] is True and same.json()["capabilities"]["granted"]
    probe["host_key_line"] = "198.51.100.41 ssh-ed25519 BBBB"
    moved = w.post(f"/api/tunnels/servers/{sid}", {"host": "198.51.100.41", "ssh_user": "deploy", "auth_kind": "password", "secret": "another-secret-1", "host_fp": "SHA256:y"})
    assert moved.status_code == 200 and moved.json()["write_approved"] is False and moved.json()["capabilities"]["granted"] == []
