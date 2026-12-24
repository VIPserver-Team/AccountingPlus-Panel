"""Tunnel servers, tunnels and Sanaei routes through the API, with fake hosts and a fake panel. Nothing here proves a live server."""
import json
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.models import Tunnel
from ng.timeutil import utcnow
from tests.tunnel_fakes import pair

SRC, EXI = "root@203.0.113.10", "root@198.51.100.20"


class World:
    def __init__(self):
        self.app = create_app("sqlite://", "radius-token")
        self.http = TestClient(self.app)
        d = self.app.state.directory
        d.create_admin("owner", "owner-password", "owner")
        d.create_admin("op", "op-password", "operator")
        self.auth = self.login("owner", "owner-password")
        self.net, self.src, self.exi = pair()
        self.hosts = {SRC: self.src, EXI: self.exi}
        self.app.state.tunnels.runner_for = lambda target: self.hosts[target]
        self.app.state.tunnels.sleep = lambda s: None

    def login(self, user, password):
        token = self.http.post("/api/login", json={"username": user, "password": password}).json()["token"]
        return {"Authorization": "Bearer " + token}

    def post(self, path, body=None, auth=None):
        return self.http.post(path, headers=auth or self.auth, json=body or {})

    def server(self, name, target, role="any", approve=True):
        made = self.post("/api/tunnels/servers", {"name": name, "ssh_target": target, "role": role})
        assert made.status_code == 200, made.text
        if approve:
            ok = self.post(f"/api/tunnels/servers/{made.json()['id']}/approve-writes", {"scope": "lab tunnel test", "confirm_name": name})
            assert ok.status_code == 200, ok.text
        return made.json()["id"]

    def tunnel(self, name="egress-1", approve=True):
        s = self.server("iran-1", SRC, "source", approve)
        e = self.server("france-1", EXI, "exit", approve)
        made = self.post("/api/tunnels", {"name": name, "source_id": s, "exit_id": e})
        assert made.status_code == 200, made.text
        return made.json()["id"], s, e

    def apply(self, tid, name="egress-1"):
        return self.post(f"/api/tunnels/{tid}/apply", {"confirm_name": name})


@pytest.fixture
def w(monkeypatch):
    return World()


def test_creating_a_tunnel_records_ports_and_a_token_but_contacts_no_server(w):
    tid, s, e = w.tunnel(approve=False)
    view = w.http.get(f"/api/tunnels/{tid}", headers=w.auth).json()
    assert view["state"] == "planned" and view["live_qualified"] is False
    assert 30000 <= view["control_port"] < 39000 and 40000 <= view["proxy_port"] < 49000
    assert w.src.log == [] and w.exi.log == []
    preview = w.http.get(f"/api/tunnels/{tid}/preview", headers=w.auth).json()
    assert preview["writes_done"] is False and [g["write_approved"] for g in preview["gates"]["servers"]] == [False, False]
    with w.app.state.sessions() as db:
        ref = db.get(Tunnel, tid).token_ref
    token = w.app.state.tunnels.secrets.get(ref).decode()
    assert "[REDACTED]" in json.dumps(preview) and token not in json.dumps(preview) and token not in json.dumps(view)


def test_only_the_owner_can_register_approve_or_apply_and_an_operator_cannot_even_read(w):
    op = w.login("op", "op-password")
    assert w.post("/api/tunnels/servers", {"name": "x1", "ssh_target": SRC}, op).status_code == 403
    tid, sid, _e = w.tunnel(approve=False)
    assert w.post(f"/api/tunnels/servers/{sid}/approve-writes", {"scope": "lab tunnel test", "confirm_name": "iran-1"}, op).status_code == 403
    assert w.http.get("/api/tunnels", headers=op).status_code == 403
    assert w.post(f"/api/tunnels/{tid}/apply", {"confirm_name": "egress-1"}, op).status_code == 403
    assert w.post(f"/api/tunnels/{tid}/remove", {"confirm_name": "egress-1"}, op).status_code == 403


def test_approval_needs_the_exact_name_a_real_scope_and_dies_with_a_change_of_target(w):
    sid = w.server("iran-1", SRC, approve=False)
    assert w.post(f"/api/tunnels/servers/{sid}/approve-writes", {"scope": "lab tunnel test", "confirm_name": "wrong"}).json()["detail"] == "confirmation_mismatch"
    assert w.post(f"/api/tunnels/servers/{sid}/approve-writes", {"scope": "short", "confirm_name": "iran-1"}).json()["detail"] == "scope_required"
    assert w.post(f"/api/tunnels/servers/{sid}/approve-writes", {"scope": "lab tunnel test", "confirm_name": "iran-1"}).json()["write_approved"] is True
    moved = w.post(f"/api/tunnels/servers/{sid}", {"ssh_target": "root@203.0.113.99"}).json()
    assert moved["write_approved"] is False and moved["host"] == "203.0.113.99"                   # a different machine needs its own approval
    revoked = w.post(f"/api/tunnels/servers/{sid}/revoke-writes").json()
    assert revoked["write_approved"] is False


def test_a_registered_router_or_nas_is_never_a_tunnel_server(w):
    registered = w.post("/api/wireguard/servers", {"name": "edge", "ssh_target": "admin@192.0.2.50", "endpoint": "192.0.2.50", "interface_name": "acctplus-edge", "listen_port": 51999})
    assert registered.status_code == 200, registered.text
    refused = w.post("/api/tunnels/servers", {"name": "edge-as-tunnel", "ssh_target": "admin@192.0.2.50"})
    assert refused.status_code == 400 and refused.json()["detail"] == "target_protected"
    dup = w.post("/api/tunnels/servers", {"name": "other", "ssh_target": "root@203.0.113.10"})
    assert dup.status_code == 200
    assert w.post("/api/tunnels/servers", {"name": "same-host", "ssh_target": "ops@203.0.113.10"}).json()["detail"] == "host_registered"


def test_apply_is_refused_without_approval_and_without_the_exact_name_and_needs_no_global_switch(w):
    tid, s, e = w.tunnel(approve=False)
    assert w.apply(tid).json()["detail"] == "write_not_approved" and w.src.log == [] and w.exi.log == []
    w.post(f"/api/tunnels/servers/{s}/approve-writes", {"scope": "lab tunnel test", "confirm_name": "iran-1"})
    assert w.apply(tid).json()["detail"] == "write_not_approved"                                   # one end approved is not enough
    w.post(f"/api/tunnels/servers/{e}/approve-writes", {"scope": "lab tunnel test", "confirm_name": "france-1"})
    assert w.apply(tid, "nope").json()["detail"] == "confirmation_mismatch"
    assert w.src.log == [] and w.exi.log == []
    w.app.state.tunnels.runner_for = None                                                          # no injected runner: the production SSH path runs
    assert "remote_not_authorized" not in w.apply(tid).text                                        # and the test network refuses it; no switch does


def test_apply_installs_proves_egress_and_only_then_the_tunnel_is_ready(w):
    tid, *_ = w.tunnel()
    done = w.apply(tid).json()
    assert done["ok"] is True and done["tunnel"]["state"] == "ready" and done["tunnel"]["observed_exit_ip"] == "198.51.100.20"
    assert done["tunnel"]["health_ok"] is True and done["checks"]["foreign_egress_verified"] is True
    assert w.apply(tid).json()["detail"] == "tunnel_state_invalid"                                 # already ready: not applied twice
    with w.app.state.sessions() as db:
        from sqlalchemy import select
        from ng.models import AuditEvent
        actions = [a.action for a in db.scalars(select(AuditEvent)).all()]
    assert "tunnel.apply" in actions and "tunnel.server.approve_writes" in actions


def test_a_failed_install_is_rolled_back_and_can_be_applied_again(w):
    tid, *_ = w.tunnel()
    w.exi.fail["enable"] = 1
    failed = w.apply(tid).json()
    assert failed["ok"] is False and failed["reason"] == "egress_service_failed" and sorted(failed["rolled_back"]) == ["exit", "source"]
    assert failed["tunnel"]["state"] == "failed" and not w.src.files and not w.exi.files
    w.exi.fail.clear()
    assert w.apply(tid).json()["tunnel"]["state"] == "ready"


def test_installed_but_not_proven_is_degraded_never_ready(w):
    tid, *_ = w.tunnel()
    w.net.mismatch = True
    out = w.apply(tid).json()
    assert out["ok"] is False and out["reason"] == "egress_public_identity_mismatch" and out["tunnel"]["state"] == "degraded"
    assert w.app.state.tunnels.route_target(tid)["ready"] is False
    w.net.mismatch = False
    assert w.post(f"/api/tunnels/{tid}/health").json()["tunnel"]["state"] == "ready"


def test_status_health_stop_start_restart(w):
    tid, *_ = w.tunnel()
    w.apply(tid)
    assert w.post(f"/api/tunnels/{tid}/status").json()["source_service_active"] is True
    stopped = w.post(f"/api/tunnels/{tid}/stop").json()
    assert stopped["ok"] and stopped["tunnel"]["state"] == "stopped" and w.app.state.tunnels.route_target(tid)["ready"] is False
    started = w.post(f"/api/tunnels/{tid}/start").json()
    assert started["ok"] and started["tunnel"]["state"] == "ready"
    assert w.post(f"/api/tunnels/{tid}/restart").json()["tunnel"]["state"] == "ready"


def test_health_older_than_five_minutes_cannot_carry_a_route(w):
    tid, *_ = w.tunnel()
    w.apply(tid)
    assert w.app.state.tunnels.route_target(tid)["ready"] is True
    with w.app.state.sessions() as db:
        db.get(Tunnel, tid).health_at = utcnow() - timedelta(minutes=6)
        db.commit()
    assert w.app.state.tunnels.route_target(tid) == {"ready": False, "proxy_port": w.http.get(f"/api/tunnels/{tid}", headers=w.auth).json()["proxy_port"],
                                                      "reason": "tunnel_health_stale"}


def test_remove_cleans_both_ends_forgets_the_token_and_frees_the_servers(w):
    tid, s, e = w.tunnel()
    w.apply(tid)
    assert w.post(f"/api/tunnels/servers/{s}/remove").json()["detail"] == "server_in_use"
    assert w.post(f"/api/tunnels/{tid}/remove", {"confirm_name": "wrong"}).json()["detail"] == "confirmation_mismatch"
    gone = w.post(f"/api/tunnels/{tid}/remove", {"confirm_name": "egress-1"}).json()
    assert gone["ok"] and gone["tunnel"]["state"] == "removed" and not w.src.files and not w.exi.files
    assert w.post(f"/api/tunnels/servers/{s}/remove").status_code == 200


def test_removing_a_tunnel_that_was_never_applied_contacts_no_server(w):
    tid, *_ = w.tunnel(approve=False)
    assert w.post(f"/api/tunnels/{tid}/remove", {"confirm_name": "egress-1"}).json()["ok"] is True
    assert w.src.log == [] and w.exi.log == []


def test_replacing_the_foreign_server_keeps_the_source_and_cleans_the_old_end(w):
    tid, s, e = w.tunnel()
    w.apply(tid)
    new_host = w.net.add("new", "198.51.100.77")
    w.hosts["root@198.51.100.77"] = new_host
    n = w.server("france-2", "root@198.51.100.77", "exit")
    out = w.post(f"/api/tunnels/{tid}/replace-exit", {"new_exit_id": n, "confirm_name": "egress-1"}).json()
    assert out["ok"] and out["tunnel"]["exit"]["name"] == "france-2" and out["tunnel"]["observed_exit_ip"] == "198.51.100.77"
    assert not w.exi.files and out["old_end_cleaned"] is True
    unapproved = w.server("france-3", "root@198.51.100.88", "exit", approve=False)
    w.hosts["root@198.51.100.88"] = w.net.add("third", "198.51.100.88")
    assert w.post(f"/api/tunnels/{tid}/replace-exit", {"new_exit_id": unapproved, "confirm_name": "egress-1"}).json()["detail"] == "write_not_approved"


def test_a_failed_replacement_leaves_the_tunnel_on_its_old_end(w):
    tid, s, e = w.tunnel()
    w.apply(tid)
    bad = w.net.add("bad", "198.51.100.77")
    bad.fail["enable"] = 1
    w.hosts["root@198.51.100.77"] = bad
    n = w.server("france-2", "root@198.51.100.77", "exit")
    out = w.post(f"/api/tunnels/{tid}/replace-exit", {"new_exit_id": n, "confirm_name": "egress-1"}).json()
    assert out["ok"] is False and out["tunnel"]["exit"]["name"] == "france-1" and not bad.files
    assert w.post(f"/api/tunnels/{tid}/health").json()["tunnel"]["state"] == "ready"


def test_two_tunnels_on_the_same_hosts_get_different_ports(w):
    tid, s, e = w.tunnel()
    second = w.post("/api/tunnels", {"name": "egress-2", "source_id": s, "exit_id": e}).json()
    first = w.http.get(f"/api/tunnels/{tid}", headers=w.auth).json()
    assert {first["control_port"], first["proxy_port"]}.isdisjoint({second["control_port"], second["proxy_port"]})
    assert w.post("/api/tunnels", {"name": "egress-2", "source_id": s, "exit_id": e}).json()["detail"] == "tunnel_name_taken"
    assert w.post("/api/tunnels", {"name": "loop", "source_id": s, "exit_id": s}).json()["detail"] == "egress_requires_separate_hosts"


def test_a_second_apply_while_one_is_running_is_refused_and_a_dead_claim_is_taken_over(w):
    tid, *_ = w.tunnel()
    with w.app.state.sessions() as db:
        row = db.get(Tunnel, tid)
        row.state, row.updated_at = "applying", utcnow()
        db.commit()
    assert w.apply(tid).json()["detail"] == "tunnel_busy" and w.src.log == []
    with w.app.state.sessions() as db:
        db.get(Tunnel, tid).updated_at = utcnow() - timedelta(minutes=20)
        db.commit()
    assert w.apply(tid).json()["tunnel"]["state"] == "ready"


def test_an_unexpected_error_marks_the_tunnel_failed_instead_of_leaving_it_applying(w):
    tid, *_ = w.tunnel()
    original = w.hosts[SRC]
    def boom(command, timeout=60, stdin=None):
        raise RuntimeError("ssh exploded")
    w.hosts[SRC] = boom
    with pytest.raises(RuntimeError):
        w.apply(tid)
    w.hosts[SRC] = original
    assert w.http.get(f"/api/tunnels/{tid}", headers=w.auth).json()["state"] == "failed"
    assert w.apply(tid).json()["tunnel"]["state"] == "ready"
