"""A non-root SSH user (Issue 2): every privileged operation goes through an explicitly validated, non-interactive sudo; root stays as it was; a missing permission is named exactly.

Proven here: the command wrapping and its quoting, how sudo's own refusals are told apart from a command's output, the probe's three answers, which servers get the elevated runner, that
the Sanaei set-up preview names the exact reason an account cannot elevate and runs everything through sudo when it can, that changing the SSH user on the same machine keeps tunnels
and approval, and that a new machine does not inherit them. Not proven: a real server with a real sudoers file (the host here is the in-process fake the suite already uses; the
sudo behaviour is simulated from sudo's documented messages). The real run on a disposable server is listed in the handoff."""
import json
import shlex

import pytest

from ng.models import TunnelServer
from ng.tunnels import privilege, ssh
from tests.test_server_domain import DOMAIN
from tests.test_server_setup import Hosted
from tests.test_tunnels_service import SRC


class SudoSim:
    """Plays a server for a non-root user: `sudo -n -- sh -c '<command>'` runs the command on the inner fake host as root; anything not wrapped is recorded as an unprivileged call."""

    def __init__(self, inner, mode="ok"):
        self.inner, self.mode, self.plain, self.wrapped = inner, mode, [], []

    def __call__(self, command, timeout=60, stdin=None):
        if not command.startswith("sudo -n -- sh -c "):
            self.plain.append(command)
            return self.inner(command, timeout, stdin) if stdin is not None else self.inner(command, timeout)
        inner_command = shlex.split(command)[-1]
        self.wrapped.append(inner_command)
        if self.mode == "password":
            return 1, "sudo: a password is required\n"
        if self.mode == "denied":
            return 1, "deploy is not in the sudoers file.  This incident will be reported.\n"
        return self.inner(inner_command, timeout, stdin) if stdin is not None else self.inner(inner_command, timeout)

    def __getattr__(self, name):
        return getattr(self.inner, name)


def test_a_command_is_wrapped_for_sudo_with_its_quotes_intact_and_stdin_passes_through():
    seen = []

    def run(command, timeout=60, stdin=None):
        seen.append((command, timeout, stdin))
        return 0, "ok"
    run_as_root = privilege.elevated(run)
    assert run_as_root("echo 'a b'; cat > /etc/x", 30, "payload") == (0, "ok")
    command = seen[0][0]
    assert command.startswith("sudo -n -- sh -c ") and shlex.split(command)[-1] == "echo 'a b'; cat > /etc/x" and seen[0][1:] == (30, "payload")
    assert run_as_root.elevated is True


@pytest.mark.parametrize("answer,code", [
    ("sudo: a password is required\n", "sudo_password_required"),
    ("sudo: a terminal is required to read the password; either use the -S option\n", "sudo_password_required"),
    ("deploy is not in the sudoers file.  This incident will be reported.\n", "sudo_not_permitted"),
    ("Sorry, user deploy is not allowed to execute '/bin/sh -c id' as root on host.\nsudo: command not allowed\n", "sudo_not_permitted"),
    ("sh: 1: sudo: not found\n", "sudo_not_installed"),
    ("Sorry, user deploy is not allowed to execute '/bin/sh -c id' as root on host.\n", "sudo_not_permitted"),          # one line, no "sudo" word (found by running the real shell text)
])
def test_sudos_own_refusals_stop_the_operation_with_the_exact_reason(answer, code):
    run = privilege.elevated(lambda command, timeout=60, stdin=None: (1, answer))
    with pytest.raises(privilege.PrivilegeError) as caught:
        run("systemctl restart x-ui")
    assert str(caught.value) == code and answer.strip().splitlines()[0][:20] in caught.value.detail


def test_a_commands_own_failure_or_output_is_never_mistaken_for_a_sudo_refusal():
    assert privilege.elevated(lambda c, t=60, s=None: (1, "grep: no match\n"))("grep x y") == (1, "grep: no match\n")
    assert privilege.elevated(lambda c, t=60, s=None: (0, "note: sudo: a password is required is only text here\n"))("echo")[0] == 0
    assert privilege.elevated(lambda c, t=60, s=None: (2, "systemctl: unit not found\n"))("systemctl status x")[0] == 2


def test_the_probe_reads_root_sudo_and_no_elevation_and_the_facts_carry_them():
    probe = ssh.parse_facts("uid=0\nelevation=root\nuser=root\n")
    assert (probe["elevation"], probe["root"], probe["user"]) == ("root", True, "root")
    probe = ssh.parse_facts("uid=1000\nelevation=sudo\nuser=deploy\n")
    assert (probe["elevation"], probe["root"], probe["reason"]) == ("sudo", False, "")
    probe = ssh.parse_facts("uid=1000\nelevation=none\nprivilege_reason=sudo_password_required\nuser=deploy\n")
    assert (probe["elevation"], probe["reason"]) == ("none", "sudo_password_required")
    assert ssh.parse_facts("uid=0\n")["elevation"] == "unknown" and "elevation=" in ssh.FACTS_COMMAND and "sudo -n" in ssh.FACTS_COMMAND


@pytest.fixture
def h(monkeypatch):
    return Hosted()


def as_user(h, user="deploy", elevation="sudo", reason="", mode="ok", inner=None):
    """The registered server now logs in as `user`; its recorded facts say what the connection test found; the fake host plays sudo."""
    with h.app.state.sessions() as db:
        row = db.get(TunnelServer, h.server_id)
        row.ssh_user = user
        row.facts = json.dumps({"os": "Ubuntu", "root": False, "elevation": elevation, "reason": reason, "user": user})
        db.commit()
    sim = SudoSim(inner or h.hosts[SRC], mode)
    h.hosts[SRC] = sim
    return sim


def test_the_runner_is_elevated_for_a_non_root_user_and_plain_for_root(h):
    tunnels = h.app.state.tunnels
    with h.app.state.sessions() as db:
        row = db.get(TunnelServer, h.server_id)
        assert not getattr(tunnels.make_runner(row), "elevated", False)                      # the registered user is root
    sim = as_user(h, inner=lambda command, timeout=60, stdin=None: (0, "ok"))
    with h.app.state.sessions() as db:
        runner = tunnels.make_runner(db.get(TunnelServer, h.server_id))
    assert runner.elevated is True and runner("echo hi")[0] == 0 and sim.wrapped == ["echo hi"] and sim.plain == []


def test_the_setup_preview_names_the_exact_missing_capability_and_does_not_run_anything_as_a_plain_user(h):
    sim = as_user(h, elevation="none", reason="sudo_password_required", mode="password")
    plan = h.post(f"/api/tunnels/servers/{h.server_id}/setup/preview", {"domain": DOMAIN}).json()
    codes = [b["code"] for b in plan["blockers"]]
    assert "sudo_password_required" in codes and plan["writes_done"] is False
    blocker = next(b for b in plan["blockers"] if b["code"] == "sudo_password_required")
    assert blocker["detail"] == {"server": "iran-1", "user": "deploy"}
    assert sim.plain == []                                                                  # nothing was attempted without sudo
    refusal = h.post(f"/api/tunnels/servers/{h.server_id}/setup", {"domain": DOMAIN})
    assert refusal.status_code == 400 and refusal.json()["detail"] == "sudo_password_required"


def test_with_a_working_sudo_the_preview_reads_the_server_only_through_sudo_and_has_no_privilege_blocker(h):
    sim = as_user(h, elevation="sudo")
    plan = h.post(f"/api/tunnels/servers/{h.server_id}/setup/preview", {"domain": DOMAIN}).json()
    assert not [b for b in plan["blockers"] if b["code"].startswith("sudo_")] and sim.wrapped and sim.plain == []
    assert all(c.startswith((": preflight", ": cert-status")) for c in sim.wrapped)          # still read-only, and still every command elevated


def test_changing_the_ssh_user_on_the_same_machine_keeps_the_tunnel_and_the_approval_but_a_new_address_does_not(h):
    tunnels = h.app.state.tunnels
    with h.app.state.sessions() as db:
        row = db.get(TunnelServer, h.server_id)
        assert row.write_approved_at is not None
    exit_id = h.server("france-1", "root@198.51.100.7:22", "exit")                           # a second server so a tunnel can exist on the first
    made = h.post("/api/tunnels", {"name": "egress-x", "source_id": h.server_id, "exit_id": exit_id})
    assert made.status_code == 200, made.text
    # same machine, another user, no new credential: refused only if the pinned key or address changed; here nothing about the machine changes
    done = h.post(f"/api/tunnels/servers/{h.server_id}", {"ssh_user": "deploy"})
    assert done.status_code == 200, done.text
    assert done.json()["ssh_user"] == "deploy" and done.json()["write_approved"] is True and done.json()["capabilities"]["granted"]
    moved = h.post(f"/api/tunnels/servers/{h.server_id}", {"host": "198.51.100.99"})
    assert moved.status_code == 400 and moved.json()["detail"] == "server_in_use"           # another machine: replace the tunnel's end instead
