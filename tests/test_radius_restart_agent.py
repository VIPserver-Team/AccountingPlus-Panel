"""The Owner's global FreeRADIUS restart, as the root agent performs it against a throwaway server.

What must hold: a restart request carries no command (anything beyond the few fixed fields is refused), the configuration is checked FIRST and an invalid one is never
restarted into, the one service ``freeradius`` is the only thing ever restarted, the outcome is verified (active, and listening on UDP 1812 and 1813) and reported
exactly, a stale or malformed request does nothing, and nothing else on the server (clients, firewall chain, activation result) changes."""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from radius_sync_fakes import BASELINE, Server  # noqa: E402
from test_radius_sync_agent import HO3IN, snapshot  # noqa: E402


def stamp(delta=timedelta()):
    return (datetime.now(timezone.utc) + delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def restart(server, **over):
    server.ask_restart(**over)
    return server.run()


def systemctl_calls(server):
    return [entry[1:] for entry in server.calls("systemctl")]


def test_a_confirmed_restart_checks_the_configuration_restarts_one_service_and_verifies_it():
    server = Server()
    server.stage([HO3IN])
    assert server.run().returncode == 0                                        # an activation first, so there is state to protect
    activation = server.result()
    before = snapshot(server)
    done = restart(server)
    assert done.returncode == 0, done.stderr
    result = server.restart_result()
    assert (result["status"], result["code"], result["step"], result["message"]) == ("ok", "ok", "done", "")
    assert result["request_id"] == "ab" * 16 and result["requested_by"] == "owner" and result["active_before"] is True and result["active_after"] is True
    assert result["listening"] == {"1812": True, "1813": True}
    log = server.fake()["log"]
    names = [entry[0] for entry in log]
    assert names.index("freeradius") < len(names) - 1 and ["systemctl", "restart", "freeradius"] in log
    check = max(i for i, entry in enumerate(log) if entry[0] == "freeradius")
    assert check < max(i for i, entry in enumerate(log) if entry[:3] == ["systemctl", "restart", "freeradius"])        # the configuration check came first
    assert server.fake()["restarts"] == before["restarts"] + 1
    after = snapshot(server)
    assert {k: after[k] for k in ("static", "input", "chain", "managed")} == {k: before[k] for k in ("static", "input", "chain", "managed")}      # nothing else changed
    assert server.result() == activation                                       # the activation result is not overwritten by the restart's own
    assert not (server.sync / "request.json").exists()
    active = server.active()
    assert active["helper_version"] == "3" and "restart" in active["capabilities"] and active["listening"] == {"1812": True, "1813": True} and active["freeradius_active"] is True


def test_only_the_freeradius_unit_is_ever_touched():
    server = Server()
    assert restart(server).returncode == 0
    allowed = [["restart", "freeradius"], ["is-active", "freeradius"]]
    assert systemctl_calls(server) and all(call in allowed or call[:2] == ["show", "freeradius"] for call in systemctl_calls(server))   # `show` is the read-only start-time query of that same unit
    assert not any(entry[0] == "iptables-restore" for entry in server.fake()["log"])                              # no firewall change either


def test_an_invalid_configuration_is_never_restarted_into():
    server = Server()
    server.set_fake(reject_config=True)
    done = restart(server)
    assert done.returncode == 2
    result = server.restart_result()
    assert result["status"] == "config_invalid" and result["step"] == "check" and "simulated parse failure" in result["message"]
    assert server.fake()["restarts"] == 0 and ["systemctl", "restart", "freeradius"] not in server.fake()["log"]
    assert result["active_before"] is True and result["active_after"] is True                                    # FreeRADIUS is left running as it was
    assert not (server.sync / "request.json").exists()


def test_a_failed_systemctl_restart_is_reported_exactly():
    server = Server()
    server.set_fake(fail_restarts=1)
    assert restart(server).returncode == 2
    result = server.restart_result()
    assert result["status"] == "restart_failed" and result["code"] == "systemctl_failed" and result["step"] == "restart"
    assert result["active_after"] is False and result["listening"] == {"1812": False, "1813": False}


def test_a_service_that_is_active_but_not_listening_on_both_ports_is_not_called_a_success():
    server = Server()
    server.set_fake(listen_after_restart=[1812])
    assert restart(server).returncode == 2
    result = server.restart_result()
    assert result["status"] == "not_listening" and result["active_after"] is True and result["listening"] == {"1812": True, "1813": False}
    assert result["message"] == "FreeRADIUS is active but not listening on UDP 1813"


def test_a_connected_udp_socket_is_not_a_listener():
    server = Server()
    server.set_fake(listen_after_restart=[1812], connected_ports=[1813])                # 1813 shows only as a connected socket (state 01), which is no listener
    assert restart(server).returncode == 2
    result = server.restart_result()
    assert result["status"] == "not_listening" and result["listening"] == {"1812": True, "1813": False}


@pytest.mark.parametrize("over", [
    {"command": "rm -rf /"},                                           # a request cannot carry a command, a path or an argument
    {"unit": "postgresql"},
    {"args": ["nginx"]},
    {"version": 2},
    {"version": None},
    {"request_id": "not-an-id"},
    {"request_id": "AB" * 16},
    {"request_id": None},
    {"requested_at": "yesterday"},
    {"requested_at": None},
])
def test_a_request_that_is_not_exactly_a_restart_request_is_refused_before_anything_is_done(over):
    server = Server()
    done = restart(server, **over)
    assert done.returncode == 2
    result = server.restart_result()
    assert result["status"] == "refused" and result["code"] == "request_invalid"
    assert server.fake()["restarts"] == 0 and server.calls("freeradius") == [] and not (server.sync / "request.json").exists()


def test_a_stale_or_future_dated_request_is_refused():
    for delta in (timedelta(minutes=-10), timedelta(minutes=10)):
        server = Server()
        assert restart(server, requested_at=stamp(delta)).returncode == 2
        result = server.restart_result()
        assert result["status"] == "refused" and result["code"] == "request_stale"
        assert server.fake()["restarts"] == 0 and server.calls("freeradius") == []


def test_the_requesting_name_is_bounded_and_never_used_as_anything_but_a_label():
    server = Server()
    assert restart(server, requested_by="x" * 500).returncode == 0
    assert server.restart_result()["requested_by"] == "x" * 64


def test_inspect_publishes_what_the_installed_agent_can_do_and_what_is_listening():
    server = Server()
    assert server.run("inspect").returncode == 0
    active = server.active()
    assert active["capabilities"] == ["apply", "inspect", "restore", "restart", "adopt"] and active["listening"] == {"1812": True, "1813": True}
    for rule in BASELINE:
        assert rule in server.input_rules()


def test_the_agent_waits_for_the_service_to_bind_both_ports_before_judging_the_restart(monkeypatch):
    """FreeRADIUS needs a moment after systemctl returns: the verdict is given when both ports are up, not at the first look."""
    import os
    from types import SimpleNamespace
    from test_radius_sync_agent import agent
    server = Server()
    monkeypatch.setenv("FAKE_STATE", str(server.fake_state))
    module = agent()
    env = module.Env(SimpleNamespace(sync_dir=str(server.sync), state_dir=str(server.state), fr_dir=str(server.fr), fr_group=server.group, freeradius=str(server.bin / "freeradius"),
                                     iptables=str(server.bin / "iptables"), iptables_restore=str(server.bin / "iptables-restore"), systemctl=str(server.bin / "systemctl"),
                                     settle=10.0, max_age=3600, proc_net=str(server.proc)))
    os.makedirs(env.private("rollback"), exist_ok=True)
    looks = {"n": 0}

    def coming_up(_env):
        looks["n"] += 1
        return {"1812": looks["n"] > 1, "1813": looks["n"] > 2}                 # 1812 binds first, 1813 a moment later

    monkeypatch.setattr(module, "listening", coming_up)
    request = server.ask_restart()
    assert module.do_restart(env, {k: v for k, v in request.items() if v is not None}) == 0
    result = server.restart_result()
    assert result["status"] == "ok" and result["listening"] == {"1812": True, "1813": True} and looks["n"] >= 3
