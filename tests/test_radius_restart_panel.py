"""The panel side of "Restart FreeRADIUS - All RAS": who may ask, what the Owner is shown first, the one small request that is written, the audit trail, protection against
double clicks and concurrent restarts, and the report of the agent's outcome. Nothing here restarts anything: the agent is replaced by files, and systemctl by a stand-in."""
import json
import os
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select

from ng.models import AuditEvent, RadiusSession
from tests.test_lease_expiry import accounting, build, login

UDP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"


def udp_row(port, state="07"):
    return "  20: 00000000:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000   112        0 200 2 0000000000000000 0\n" % (port, state)


class Rig:
    def __init__(self, tmp_path, installed=True, capable=True, active="active", listening=(1812, 1813)):
        self.app, self.http, self.auth = build()
        self.control = self.app.state.radius_control
        self.dir = self.control.dir
        self.proc = tmp_path / "proc"
        self.proc.mkdir()
        self.set_listening(*listening)
        self.state = {"active": active}
        self.control.proc_net = str(self.proc)
        self.control.run = lambda argv, **kw: subprocess.CompletedProcess(argv, 0 if self.state["active"] == "active" else 3, stdout=self.state["active"] + "\n", stderr="")
        self.agent(installed, capable)

    def set_listening(self, *ports):
        (self.proc / "udp").write_text(UDP_HEADER + "".join(udp_row(port) for port in ports))
        (self.proc / "udp6").write_text(UDP_HEADER)

    def agent(self, installed=True, capable=True):
        path = self.dir / "active.json"
        if installed:
            path.write_text(json.dumps({"helper_version": "2" if capable else "1", "capabilities": ["apply", "inspect", "restore", "restart"] if capable else []}))
        elif path.exists():
            path.unlink()

    def status(self, auth=None):
        return self.http.get("/api/radius-service", headers=auth or self.auth)

    def restart(self, auth=None, **body):
        return self.http.post("/api/radius-service/restart", headers=auth or self.auth, json={"confirm": True, **body})

    def audit(self, action):
        with self.app.state.sessions() as db:
            return [json.loads(e.detail) for e in db.scalars(select(AuditEvent).where(AuditEvent.action == action).order_by(AuditEvent.created_at)).all()]

    def consume(self):
        """What the agent does with the request when it is done."""
        (self.dir / "request.json").unlink()

    def report(self, request_id, **over):
        body = {"action": "restart", "status": "ok", "code": "ok", "step": "done", "message": "", "request_id": request_id, "requested_by": "owner",
                "active_before": True, "active_after": True, "listening": {"1812": True, "1813": True}, "finished_at": "2026-11-09T18:00:00Z", **over}
        (self.dir / "restart-result.json").write_text(json.dumps(body))


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def other_admin(rig):
    rig.app.state.directory.create_admin("ops", "ops-password", "reseller_admin", rig.http.get("/api/resellers", headers=rig.auth).json()["items"][0]["id"])
    token = rig.http.post("/api/login", json={"username": "ops", "password": "ops-password"}).json()["token"]
    return {"Authorization": f"Bearer {token}"}


# ============================================================================================================ who may ask, and what is shown first

def test_only_the_owner_can_see_the_service_or_ask_for_a_restart(rig):
    ops = other_admin(rig)
    assert rig.status(ops).status_code == 403 and rig.status(ops).json()["detail"] == "owner_only"
    assert rig.restart(ops).status_code == 403
    assert rig.http.get("/api/radius-service").status_code == 401 and rig.http.post("/api/radius-service/restart", json={"confirm": True}).status_code == 401
    assert not (rig.dir / "request.json").exists() and rig.audit("radius.restart.requested") == []


def test_the_owner_is_shown_the_service_status_the_ports_the_helper_and_the_open_sessions(rig):
    first = login(rig.http, 1)                                                                 # a lease: not an open session
    shown = rig.status().json()
    assert shown["service"] == {"active": True, "listening": {"1812": True, "1813": True}}
    assert shown["helper"] == {"installed": True, "version": "2", "restart_capable": True}
    assert shown["sessions"] == {"open": 0, "pending": 1}
    assert shown["restart"] == {"pending": None, "last": None, "wait_seconds": 0, "min_interval_seconds": 60}
    assert accounting(rig.http, "Start", 1, first["class"], 1)["state"] == "open"
    assert rig.status().json()["sessions"] == {"open": 1, "pending": 0}


def test_a_stopped_or_half_listening_service_is_shown_as_it_is(tmp_path):
    rig = Rig(tmp_path, active="inactive", listening=(1812,))
    assert rig.status().json()["service"] == {"active": False, "listening": {"1812": True, "1813": False}}


def test_a_server_that_cannot_answer_systemctl_shows_unknown_not_a_guess(tmp_path):
    rig = Rig(tmp_path)
    rig.control.run = lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("systemctl"))
    assert rig.status().json()["service"]["active"] is None


def test_a_connected_udp_socket_does_not_count_as_listening(tmp_path):
    rig = Rig(tmp_path, listening=())
    (rig.proc / "udp").write_text(UDP_HEADER + udp_row(1812) + udp_row(1813, state="01"))
    assert rig.status().json()["service"]["listening"] == {"1812": True, "1813": False}


# ============================================================================================================ the request

def test_a_restart_needs_confirmation_and_a_helper_that_can_do_it(tmp_path):
    rig = Rig(tmp_path)
    unconfirmed = rig.http.post("/api/radius-service/restart", headers=rig.auth, json={})
    assert unconfirmed.status_code == 400 and unconfirmed.json()["detail"] == "restart_not_confirmed"
    rig.agent(installed=False)
    assert rig.restart().json()["detail"] == "agent_not_installed"
    rig.agent(installed=True, capable=False)
    assert rig.restart().json()["detail"] == "agent_needs_update"
    assert not (rig.dir / "request.json").exists() and rig.audit("radius.restart.requested") == []


def test_the_request_is_one_small_file_with_no_command_and_is_audited_with_the_session_count(rig):
    first = login(rig.http, 1)
    accounting(rig.http, "Start", 1, first["class"], 1)
    before = sorted((r.acct_session_id, r.state) for r in rig.app.state.sessions().__enter__().scalars(select(RadiusSession)).all())
    done = rig.restart().json()
    assert done["requested"] is True and len(done["request_id"]) == 32 and done["sessions"] == {"open": 1, "pending": 0}
    request = json.loads((rig.dir / "request.json").read_text())
    assert set(request) == {"version", "action", "request_id", "requested_at", "requested_by"}                  # nothing that could be a command, path or unit
    assert request["action"] == "restart" and request["version"] == 1 and request["request_id"] == done["request_id"] and request["requested_by"] == "owner"
    assert (os.stat(rig.dir / "request.json").st_mode & 0o777) == 0o644
    event = rig.audit("radius.restart.requested")
    assert event == [{"open_sessions": 1, "pending_leases": 0, "freeradius_active_before": True, "listening_before": {"1812": True, "1813": True}, "by": "owner"}]
    after = sorted((r.acct_session_id, r.state) for r in rig.app.state.sessions().__enter__().scalars(select(RadiusSession)).all())
    assert after == before                                                                                  # asking changes no session


def test_a_second_request_cannot_be_queued_while_one_waits_and_not_within_a_minute_of_the_last(rig):
    first = rig.restart().json()
    again = rig.restart()
    assert again.status_code == 400 and again.json()["detail"] == "request_pending"
    assert json.loads((rig.dir / "request.json").read_text())["request_id"] == first["request_id"]
    rig.consume()
    soon = rig.restart()
    assert soon.status_code == 400 and soon.json()["detail"] == "restart_too_soon"
    assert 0 < rig.status().json()["restart"]["wait_seconds"] <= 60
    rig.control.clock = lambda: datetime.now(timezone.utc) + timedelta(seconds=61)
    assert rig.restart().json()["requested"] is True
    assert len(rig.audit("radius.restart.requested")) == 2


def test_an_activation_waiting_for_the_agent_blocks_a_restart_and_is_reported(rig):
    (rig.dir / "request.json").write_text(json.dumps({"version": 1, "action": "apply", "bundle_id": "a" * 32}))
    refused = rig.restart()
    assert refused.status_code == 400 and refused.json()["detail"] == "request_pending"
    pending = rig.status().json()["restart"]["pending"]
    assert pending["action"] == "apply" and pending["stale"] is False
    old = time.time() - 600
    os.utime(rig.dir / "request.json", (old, old))
    assert rig.status().json()["restart"]["pending"]["stale"] is True                                    # the agent is not picking requests up


def test_concurrent_restart_requests_queue_exactly_one(rig):
    """Eight Owners press the button at the same instant. The service is called directly (the HTTP layer's own authentication is not what is being tested)."""
    from ng.models import Admin
    with rig.app.state.sessions() as db:
        owner = db.scalar(select(Admin).where(Admin.username == "owner"))
        db.expunge(owner)
    outcomes = []
    gate = threading.Barrier(8)

    def press():
        gate.wait()
        try:
            outcomes.append(("ok", rig.control.restart(owner, {"confirm": True})["request_id"]))
        except ValueError as error:
            outcomes.append(("refused", str(error)))

    threads = [threading.Thread(target=press) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(kind for kind, _ in outcomes) == ["ok"] + ["refused"] * 7
    assert {detail for kind, detail in outcomes if kind == "refused"} <= {"request_pending", "restart_too_soon"}
    assert len(rig.audit("radius.restart.requested")) == 1
    assert json.loads((rig.dir / "request.json").read_text())["request_id"] == next(detail for kind, detail in outcomes if kind == "ok")
    assert [p.name for p in rig.dir.iterdir() if p.name.startswith(".tmp-")] == []                          # no temporary file is left behind


def test_a_request_that_appears_between_the_check_and_the_write_is_never_overwritten(rig):
    """The agent's own activation request (or another API process) can appear in the instant after the panel looked: the file is created exclusively, so it survives."""
    activation = json.dumps({"version": 1, "action": "apply", "bundle_id": "a" * 32})
    (rig.dir / "request.json").write_text(activation)
    rig.control._pending = lambda: None                                                                      # as if the file had not been there a moment ago
    with pytest.raises(ValueError, match="request_pending"):
        from ng.models import Admin
        with rig.app.state.sessions() as db:
            owner = db.scalar(select(Admin).where(Admin.username == "owner"))
            db.expunge(owner)
        rig.control.restart(owner, {"confirm": True})
    assert (rig.dir / "request.json").read_text() == activation and rig.audit("radius.restart.requested") == []


# ============================================================================================================ the agent's report

def test_the_outcome_is_reported_exactly_and_recorded_once(rig):
    done = rig.restart().json()
    rig.consume()
    rig.report(done["request_id"])
    for _ in range(3):
        last = rig.status().json()["restart"]["last"]
    assert last["request_id"] == done["request_id"] and last["status"] == "ok" and last["listening"] == {"1812": True, "1813": True}
    results = rig.audit("radius.restart.result")
    assert results == [{"status": "ok", "code": "ok", "step": "done", "active_before": True, "active_after": True, "listening": {"1812": True, "1813": True}, "by": "owner"}]


@pytest.mark.parametrize("status,code,message", [
    ("config_invalid", "config_invalid", "Error: unbalanced braces"),
    ("restart_failed", "systemctl_failed", "Job for freeradius.service failed"),
    ("not_listening", "not_listening", "FreeRADIUS is active but not listening on UDP 1813"),
    ("refused", "request_stale", "the restart request was refused before anything was done"),
])
def test_a_failure_is_reported_with_the_exact_reason(rig, status, code, message):
    done = rig.restart().json()
    rig.consume()
    rig.report(done["request_id"], status=status, code=code, step="check", message=message, active_after=False)
    last = rig.status().json()["restart"]["last"]
    assert (last["status"], last["code"], last["message"]) == (status, code, message)
    assert rig.audit("radius.restart.result")[0]["status"] == status


def test_a_malformed_report_is_ignored(rig):
    rig.restart()
    (rig.dir / "restart-result.json").write_text(json.dumps({"action": "restart", "status": "ok", "request_id": "../../etc/passwd"}))
    assert rig.status().json()["restart"]["last"] is None
    (rig.dir / "restart-result.json").write_text(json.dumps({"action": "restart", "status": "exploded", "request_id": "ab" * 16}))
    assert rig.status().json()["restart"]["last"] is None
    (rig.dir / "restart-result.json").write_text("not json")
    assert rig.status().json()["restart"]["last"] is None and rig.audit("radius.restart.result") == []


def test_a_restart_never_touches_the_database_sessions_or_the_other_services(rig):
    commands = []
    original = rig.control.run
    rig.control.run = lambda argv, **kw: (commands.append(list(argv)), original(argv, **kw))[1]
    first = login(rig.http, 1)
    accounting(rig.http, "Start", 1, first["class"], 1)
    rig.restart()
    rig.status()
    assert all(command == ["systemctl", "is-active", "freeradius"] for command in commands) and commands          # the panel only ever ASKS; it restarts nothing itself
    with rig.app.state.sessions() as db:
        assert [(r.state, r.close_reason) for r in db.scalars(select(RadiusSession)).all()] == [("open", None)]
