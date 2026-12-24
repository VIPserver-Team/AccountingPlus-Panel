"""Offline WireGuard planning, helper lifecycle, DNS and local connector tests."""
import base64
import json
import os
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest

from ng.security import vault
from ng.security.secrets import MemorySecretStore
from ng.telegram import vpn_helper as helper_module
from ng.telegram import vpn_plan as planner
from ng.telegram import vpn_profiles as profiles

KEY = bytes(range(32))


def key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


def wg_fields(**override):
    fields = dict(endpoint_host="203.0.113.7", endpoint_port=51820, private_key=key(), server_public_key=key(), tunnel_address="10.66.0.2/32",
                  allowed_ips="0.0.0.0/0", dns="10.66.0.1", mtu=1280, persistent_keepalive=25)
    fields.update(override)
    return fields


# ---- profiles

def test_a_valid_wireguard_profile_is_normalised_and_its_secrets_are_separated():
    fields = wg_fields(preshared_key=key())
    public, secret = profiles.validate_wireguard(fields)
    assert public["endpoint_host"] == "203.0.113.7" and public["allowed_ips"] == "0.0.0.0/0" and public["dns"] == "10.66.0.1" and public["has_preshared_key"]
    assert set(secret) == {"private_key", "preshared_key"}
    assert fields["private_key"] not in json.dumps(public) and fields["server_public_key"] in json.dumps(public)      # the server's PUBLIC key is public


@pytest.mark.parametrize("override,code", [
    ({"private_key": "short"}, "invalid_wireguard_private_key"),
    ({"private_key": "!" * 44}, "invalid_wireguard_private_key"),
    ({"server_public_key": "AAAA"}, "invalid_wireguard_server_public_key"),
    ({"endpoint_port": 0}, "invalid_wireguard_endpoint_port"),
    ({"endpoint_port": 70000}, "invalid_wireguard_endpoint_port"),
    ({"endpoint_port": "51820"}, "invalid_wireguard_endpoint_port"),
    ({"endpoint_host": "127.0.0.1"}, "invalid_wireguard_endpoint_host"),
    ({"endpoint_host": "0.0.0.0"}, "invalid_wireguard_endpoint_host"),
    ({"endpoint_host": "999.1.1.1"}, "invalid_wireguard_endpoint_host"),
    ({"endpoint_host": "vpn.example.com; reboot"}, "invalid_wireguard_endpoint_host"),
    ({"endpoint_host": "vpn.example.com\nPostUp=x"}, "invalid_wireguard_endpoint_host"),
    ({"tunnel_address": "not-an-ip"}, "invalid_wireguard_tunnel_address"),
    ({"allowed_ips": ""}, "invalid_wireguard_allowed_ips"),
    ({"allowed_ips": "10.0.0.0/8; rm -rf /"}, "invalid_wireguard_allowed_ips"),
    ({"dns": ""}, "invalid_dns"),
    ({"dns": "::1"}, "invalid_dns"),
    ({"dns": "127.0.0.1"}, "invalid_dns"),
    ({"dns": "dns.example.com"}, "invalid_dns"),
    ({"mtu": 100}, "invalid_wireguard_mtu"),
    ({"persistent_keepalive": 9999}, "invalid_wireguard_keepalive"),
])
def test_wireguard_values_that_could_break_a_config_or_a_command_are_refused(override, code):
    with pytest.raises(profiles.Invalid) as refused:
        profiles.validate_wireguard(wg_fields(**override))
    assert str(refused.value) == code


def test_wireguard_keys_must_differ_and_a_blank_secret_keeps_the_stored_one():
    shared = key()
    with pytest.raises(profiles.Invalid, match="wireguard_keys_must_differ"):
        profiles.validate_wireguard(wg_fields(private_key=shared, server_public_key=shared))
    stored = {"private_key": key(), "preshared_key": key()}
    public, secret = profiles.validate_wireguard(wg_fields(private_key=None), stored)
    assert secret == stored and public["has_preshared_key"]
    _, cleared = profiles.validate_wireguard(wg_fields(private_key="", clear_preshared_key=True), stored)
    assert cleared == {"private_key": stored["private_key"]}
    with pytest.raises(profiles.Invalid, match="wireguard_private_key_required"):
        profiles.validate_wireguard(wg_fields(private_key=None))


def test_the_policy_is_a_complete_ordered_list():
    assert profiles.validate_policy([{"id": "wireguard", "enabled": True}, {"id": "direct", "enabled": False}])[0]["id"] == "wireguard"
    for bad in ([], [{"id": "direct", "enabled": True}], [{"id": "direct", "enabled": True}] * 3, [{"id": "x", "enabled": True}] * 3,
                [{"id": "direct", "enabled": "yes"}, {"id": "wireguard", "enabled": False}], "direct"):
        with pytest.raises(profiles.Invalid):
            profiles.validate_policy(bad)


def test_public_view_never_contains_a_secret():
    public, secret = profiles.validate_wireguard(wg_fields(preshared_key=key()))
    shown = json.dumps(profiles.public_view(public, True))
    assert all(value not in shown for value in secret.values()) and "has_private_key" in shown


# ---- plans: contained, and free of secrets in any command line

def all_steps(plan):
    return [*plan.up, *plan.down]


def host_wide(step):
    """True when a step would change anything of the host namespace other than its own, named interfaces."""
    a = step.argv
    return a[0] in {"iptables", "ip6tables", "sysctl", "resolvectl", "systemctl", "route"} or a[:2] in (["ip", "route"], ["ip", "rule"], ["ip", "-6"], ["ip", "neigh"])


def test_a_wireguard_plan_is_confined_to_its_namespace_even_for_a_default_route_profile():
    public, secret = profiles.validate_wireguard(wg_fields(allowed_ips="0.0.0.0/0, ::/0, 10.0.0.0/8", tunnel_address="10.66.0.2/32, fd00::2/128"))
    plan = planner.wireguard_plan(public, secret, "203.0.113.7")
    assert planner.violations(plan) == []
    assert not any(host_wide(step) for step in all_steps(plan))
    routes = [s.argv for s in plan.up if "route" in s.argv]
    assert len(routes) == 3 and all(argv[:3] == ["ip", "-n", "tgvpn-wg"] for argv in routes)          # every route lives in the namespace
    assert ["ip", "link", "set", "tgwg0", "netns", "tgvpn-wg"] in [s.argv for s in plan.up]            # moved in: the UDP socket stays in the host namespace
    assert plan.down[0].argv == ["ip", "netns", "del", "tgvpn-wg"]
    secrets_text = json.dumps([s.argv for s in all_steps(plan)])
    assert all(value not in secrets_text for value in secret.values())                                 # no secret on any command line
    assert secret["private_key"] in plan.files["wg.conf"] and "@wg.conf" in " ".join(plan.up[3].argv)
    assert secret["private_key"] not in repr(plan)                                                    # a plan never prints its files


def test_the_containment_check_flags_anything_that_would_touch_the_host():
    public, secret = profiles.validate_wireguard(wg_fields())
    for bad in (["ip", "route", "replace", "default", "dev", "tgwg0"], ["ip", "rule", "add", "from", "all", "lookup", "100"], ["ip", "-n", "other-ns", "route", "add", "default", "dev", "x"],
                ["ip", "netns", "exec", "tgvpn-wg", "sh", "-c", "reboot"], ["iptables", "-t", "nat", "-F"], ["sysctl", "-w", "net.ipv4.ip_forward=1"], ["ip", "link", "set", "eth0", "down"],
                ["ip", "link", "del", "eth0"], ["ip", "addr", "add", "10.0.0.9/24", "dev", "eth0"], ["resolvectl", "dns", "eth0", "1.1.1.1"], ["nft", "flush", "ruleset"],
                ["ip", "netns", "del", "someone-elses"], ["ip", "-n", "tgvpn-wg", "netns", "add", "x"]):
        plan = planner.wireguard_plan(public, secret, "203.0.113.7")
        plan.up.append(planner.Step(bad))
        assert planner.violations(plan) == [" ".join(bad)], bad
    plan = planner.wireguard_plan(public, secret, "203.0.113.7")
    plan.up.append(planner.Step(["nft", "-f", "-"]))
    assert planner.violations(plan)


# ---- the helper's lifecycle against a recording host

class Proc:
    pid = 2 ** 30                                    # no such process: a kill attempt can only fail harmlessly

    def __init__(self, argv):
        self.argv, self.returncode = argv, None

    def poll(self):
        return self.returncode

    def terminate(self):
        self.returncode = -15

    def kill(self):
        self.returncode = -9


class Host:
    """Records every command and process the helper starts; nothing is executed."""

    def __init__(self):
        self.events, self.procs = [], []
        self.fail = lambda argv: False
        self.wg_conf, self.connector_socket = [], True

    def run(self, argv, timeout=20.0):
        self.events.append(("run", list(argv)))
        if "setconf" in argv:
            self.wg_conf.append(Path(argv[-1]).read_text())
        if self.fail(argv):
            return 1, "boom"
        line = " ".join(argv)
        if "latest-handshakes" in line:
            return 0, f"PUBLICKEY\t{int(time.time()) - 7}"
        return 0, ""

    def popen(self, argv, **kwargs):
        self.events.append(("popen", list(argv)))
        proc = Proc(list(argv))
        self.procs.append(proc)
        if "connector" in argv and self.connector_socket:
            Path(argv[argv.index("--socket") + 1]).write_text("")        # the real connector binds this path
        return proc

    def commands(self):
        return [argv for kind, argv in self.events if kind == "run"]


class Rig:
    def __init__(self, tmp):
        self.run_dir, self.spool = Path(tempfile.mkdtemp(prefix="tgh", dir="/tmp")), tmp / "spool"
        self.spool.mkdir()
        self.store = MemorySecretStore()
        self.host = Host()
        self.now = [1000.0]
        self.resolved = {}
        self.sleeps = []
        self.helper = helper_module.Helper(self.run_dir, self.spool, self.store, KEY, runner=self.host.run, popen=self.host.popen, clock=lambda: self.now[0],
                                           resolver=self.resolve, uid=-1, gid=-1, python="/venv/python", inline=True)
        self.helper.socket_wait = 1.0

    def resolve(self, host, port, family, kind):
        return [(family, kind, 6, "", (self.resolved[host], 0))] if host in self.resolved else []

    def desire(self, **methods):
        entries = {}
        for method, (public, secret, enabled) in methods.items():
            entries[method] = {"enabled": enabled, "public": public, "secret_ref": self.store.put(vault.seal_json(KEY, secret))}
        (self.spool / "desired.json").write_text(json.dumps({"version": 1, "methods": entries}))
        return entries

    def status(self):
        return json.loads((self.run_dir / "status.json").read_text())["methods"]

    def wg(self, enabled=True, **override):
        public, secret = profiles.validate_wireguard(wg_fields(**override))
        return public, secret, enabled


@pytest.fixture
def rig(tmp_path):
    return Rig(tmp_path)


def test_helper_ignores_retired_method_even_in_a_stale_desired_state(rig):
    rig.desire(l2tp=({"server": "retired.invalid"}, {"fixture": True}, True))
    rig.helper.reconcile()
    assert rig.host.events == []
    assert set(rig.status()) == {"wireguard"}
    assert rig.status()["wireguard"]["state"] == "disabled"


def test_enabling_wireguard_builds_the_namespace_moves_the_interface_wipes_the_key_and_starts_the_connector(rig):
    public, secret, _ = rig.wg()
    rig.desire(wireguard=(public, secret, True))
    rig.helper.reconcile()
    commands = rig.host.commands()
    names = [" ".join(c) for c in commands]
    order = [names.index(f"ip netns add tgvpn-wg"), names.index("ip link add tgwg0 type wireguard"), names.index("ip link set tgwg0 netns tgvpn-wg")]
    assert order == sorted(order)
    assert any(n.startswith("ip netns exec tgvpn-wg wg setconf tgwg0 ") and n.endswith("/wireguard-work/wg.conf") for n in names)
    assert "ip -n tgvpn-wg route add 0.0.0.0/0 dev tgwg0" in names
    assert not any(host_wide(planner.Step(c)) for c in commands)
    assert rig.host.wg_conf and secret["private_key"] in rig.host.wg_conf[0] and "Endpoint = 203.0.113.7:51820" in rig.host.wg_conf[0]
    assert not (rig.run_dir / "wireguard-work").exists()                                              # the key lives only in the kernel's interface now
    connector = [argv for kind, argv in rig.host.events if kind == "popen"][0]
    assert connector[:5] == ["ip", "netns", "exec", "tgvpn-wg", "/venv/python"] and "connector" in connector and "--dns" in connector and "10.66.0.1" in connector
    status = rig.status()
    assert status["wireguard"]["state"] == "up" and status["wireguard"]["handshake_age"] in range(5, 12)
    blob = json.dumps(rig.host.events) + (rig.run_dir / "status.json").read_text()
    assert secret["private_key"] not in blob.replace(rig.host.wg_conf[0], "")                         # on no command line, not in the status


def test_a_tunnel_is_up_only_when_the_connector_socket_exists_and_the_connector_is_alive(rig):
    rig.host.connector_socket = False                                                                 # the connector never binds its socket
    rig.helper.clock = lambda: (rig.now.__setitem__(0, rig.now[0] + 0.5), rig.now[0])[1]
    rig.desire(wireguard=rig.wg())
    rig.helper.reconcile()
    assert rig.status()["wireguard"]["state"] == "error" and rig.status()["wireguard"]["error"] == "connector_failed"
    assert ["ip", "netns", "del", "tgvpn-wg"] in rig.host.commands() and all(p.returncode is not None for p in rig.host.procs)     # and it is cleaned up
    died = rig.spool.parent / "died"
    died.mkdir()
    rig2 = Rig(died)
    rig2.host.connector_socket = False
    original = rig2.host.popen

    def dying(argv, **kwargs):
        proc = original(argv, **kwargs)
        if "connector" in argv:
            proc.returncode = 1                                                                       # the connector exits at once
        return proc
    rig2.helper._popen = dying
    rig2.desire(wireguard=rig2.wg())
    rig2.helper.reconcile()
    assert rig2.status()["wireguard"]["error"] == "connector_failed"


def test_disabling_or_changing_a_method_tears_it_down_and_changed_credentials_restart_it(rig):
    public, secret, _ = rig.wg()
    rig.desire(wireguard=(public, secret, True))
    rig.helper.reconcile()
    rig.helper.reconcile()                                                                            # unchanged: nothing more runs
    assert [c for c in rig.host.commands() if c[:3] == ["ip", "netns", "add"]] == [["ip", "netns", "add", "tgvpn-wg"]]
    rig.desire(wireguard=rig.wg(endpoint_port=443))                                                   # new settings and a new sealed credential reference
    rig.helper.reconcile()
    adds = [i for i, c in enumerate(rig.host.commands()) if c[:3] == ["ip", "netns", "add"]]
    dels = [i for i, c in enumerate(rig.host.commands()) if c[:3] == ["ip", "netns", "del"]]
    assert len(adds) == 2 and dels and dels[0] < adds[1]                                              # taken down before it came up again
    rig.desire(wireguard=(public, secret, False))
    rig.helper.reconcile()
    assert rig.status()["wireguard"]["state"] == "disabled" and all(p.returncode is not None for p in rig.host.procs)
    assert not (rig.run_dir / "wireguard.sock").exists()


def test_a_failed_setup_cleans_up_and_retries_only_after_the_backoff(rig):
    rig.desire(wireguard=rig.wg())
    rig.host.fail = lambda argv: "setconf" in argv
    rig.helper.reconcile()
    assert rig.status()["wireguard"] == {"state": "error", "error": "setup_failed", "since": rig.status()["wireguard"]["since"], "attempts": 1}
    assert rig.host.commands()[-1][:3] == ["ip", "link", "del"] or rig.host.commands()[-2][:3] == ["ip", "netns", "del"]       # the half-built namespace is removed
    assert not (rig.run_dir / "wireguard-work").exists()
    before = len(rig.host.events)
    rig.now[0] += 5
    rig.helper.reconcile()
    assert len(rig.host.events) == before                                                             # not hammering the system
    rig.host.fail = lambda argv: False
    rig.now[0] += 200
    rig.helper.reconcile()
    rig.helper.reconcile()
    assert rig.status()["wireguard"]["state"] == "up"


def test_a_name_that_resolves_to_a_blocked_address_is_not_used_and_nothing_is_built(rig):
    public, secret, _ = rig.wg(endpoint_host="vpn.example.org")
    rig.resolved["vpn.example.org"] = "10.10.34.36"
    rig.desire(wireguard=(public, secret, True))
    rig.helper.reconcile()
    assert rig.status()["wireguard"]["error"] == "endpoint_unresolved" and rig.host.commands() == []
    rig.resolved["vpn.example.org"] = "93.184.216.34"
    rig.now[0] += 500
    rig.helper.reconcile()
    rig.helper.reconcile()
    assert "Endpoint = 93.184.216.34:51820" in rig.host.wg_conf[0]                                    # resolved in the host namespace, handed over as an address


def test_an_unreadable_credential_or_a_tampered_profile_builds_nothing(rig):
    public, secret, _ = rig.wg()
    entries = rig.desire(wireguard=(public, secret, True))
    rig.store.delete(entries["wireguard"]["secret_ref"])
    rig.helper.reconcile()
    assert rig.status()["wireguard"]["error"] == "credential_unreadable" and rig.host.commands() == []
    second = rig.spool.parent / "second"
    second.mkdir()
    rig2 = Rig(second)                                                                               # a desired file edited by hand to inject a command
    entries = rig2.desire(wireguard=(public, secret, True))
    document = json.loads((rig2.spool / "desired.json").read_text())
    document["methods"]["wireguard"]["public"]["allowed_ips"] = "10.0.0.0/8; reboot"
    (rig2.spool / "desired.json").write_text(json.dumps(document))
    rig2.helper.reconcile()
    assert rig2.status()["wireguard"]["error"] == "profile_invalid" and rig2.host.commands() == []


def test_helper_expires_a_test_tunnel_without_the_api(rig, monkeypatch):
    deadline = time.time() + 60
    entries = rig.desire(wireguard=rig.wg())
    entries["wireguard"]["test_expires_at"] = deadline
    (rig.spool / "desired.json").write_text(json.dumps({"version": 1, "methods": entries}))
    rig.helper.reconcile()
    assert rig.status()["wireguard"]["state"] == "up"
    monkeypatch.setattr(helper_module.time, "time", lambda: deadline + 1)
    rig.helper.reconcile()
    assert rig.status()["wireguard"]["state"] == "disabled"


# ---- DNS and the connector, over real sockets

def dns_answer(query: bytes, ips: list[str]) -> bytes:
    header = query[:2] + b"\x81\x80\x00\x01" + len(ips).to_bytes(2, "big") + b"\x00\x00\x00\x00"
    answers = b"".join(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" + bytes(int(x) for x in ip.split(".")) for ip in ips)
    return header + query[12:] + answers


class Udp:
    def __init__(self, plan):
        self.plan, self.sent = plan, []

    def settimeout(self, _):
        pass

    def sendto(self, data, address):
        self.sent.append((data, address))

    def recvfrom(self, _):
        answer = self.plan.pop(0)
        if answer is None:
            raise socket.timeout()
        return dns_answer(self.sent[-1][0], answer), self.sent[-1][1]

    def close(self):
        pass


def test_the_dns_client_asks_the_tunnels_servers_in_order_and_parses_compressed_answers():
    sockets = [Udp([None]), Udp([["149.154.167.220", "149.154.167.99"]])]
    answers = helper_module.dns_a("api.telegram.org", ["10.66.0.1", "10.66.0.2"], make_socket=lambda *a: sockets.pop(0))
    assert answers == ["149.154.167.220", "149.154.167.99"]
    assert helper_module.dns_a("api.telegram.org", ["10.66.0.1"], make_socket=lambda *a: Udp([None])) == []


class Upstream:
    """A socket wrapper that records what crosses it, to prove the connector relays bytes without understanding them."""

    def __init__(self, sock, record):
        self.sock, self.record = sock, record

    def sendall(self, data):
        self.record.extend(data)
        self.sock.sendall(data)

    def __getattr__(self, name):
        return getattr(self.sock, name)


def ask(path_or_sock, line: bytes) -> bytes:
    sock = path_or_sock
    sock.sendall(line)
    reply = b""
    while not reply.endswith(b"\n"):
        reply += sock.recv(1)
    return reply


def test_the_connector_relays_only_api_telegram_org_443_and_rejects_everything_else():
    calls = []
    near, far = socket.socketpair()
    remote_a, remote_b = socket.socketpair()
    relayed = bytearray()
    thread = threading.Thread(target=helper_module.handle_client, args=(far, ["10.66.0.1"]),
                              kwargs={"resolve": lambda name, servers: calls.append((name, servers)) or ["149.154.167.220"],
                                      "connect": lambda address, timeout: calls.append(address) or Upstream(remote_a, relayed)}, daemon=True)
    thread.start()
    assert ask(near, b"CONNECT api.telegram.org 443\n") == b"OK 149.154.167.220\n"
    near.sendall(b"\x16\x03\x01encrypted-client-hello")
    assert remote_b.recv(100) == b"\x16\x03\x01encrypted-client-hello"
    remote_b.sendall(b"server-bytes")
    assert near.recv(100) == b"server-bytes"
    assert calls == [("api.telegram.org", ["10.66.0.1"]), ("149.154.167.220", 443)]                  # the NAME was resolved through the tunnel's DNS servers
    near.close(), remote_b.close()
    thread.join(timeout=5)
    for line in (b"CONNECT example.com 443\n", b"CONNECT api.telegram.org 80\n", b"CONNECT 127.0.0.1 5432\n", b"GET / HTTP/1.1\n", b"CONNECT api.telegram.org 443 extra\n"):
        near, far = socket.socketpair()
        handler = threading.Thread(target=helper_module.handle_client, args=(far, ["10.66.0.1"]),
                                   kwargs={"resolve": lambda *a: pytest.fail("must not resolve"), "connect": lambda *a, **k: pytest.fail("must not connect")}, daemon=True)
        handler.start()
        assert ask(near, line) == b"ERR destination_not_allowed\n"
        near.close()
        handler.join(timeout=5)


@pytest.mark.parametrize("answers,connect,expected", [
    ([], None, b"ERR dns_failed\n"),
    (["10.10.34.36"], None, b"ERR dns_poisoned\n"),
    (["127.0.0.1", "192.168.1.1"], None, b"ERR dns_poisoned\n"),
    (["149.154.167.220"], socket.timeout, b"ERR tcp_timeout\n"),
    (["149.154.167.220"], ConnectionRefusedError, b"ERR tcp_refused\n"),
    (["149.154.167.220"], OSError, b"ERR tcp_failed\n"),
])
def test_dns_and_connection_failures_are_reported_with_exact_codes_and_a_blocked_answer_is_never_connected_to(answers, connect, expected):
    near, far = socket.socketpair()

    def fail(*args, **kwargs):
        if connect is None:
            pytest.fail("must not connect")
        raise connect()
    handler = threading.Thread(target=helper_module.handle_client, args=(far, ["10.66.0.1"]), kwargs={"resolve": lambda *a: answers, "connect": fail}, daemon=True)
    handler.start()
    assert ask(near, b"CONNECT api.telegram.org 443\n") == expected
    near.close()
    handler.join(timeout=5)


def test_the_connector_serves_a_unix_socket_that_only_the_application_user_may_open():
    path = os.path.join(tempfile.mkdtemp(prefix="tgc", dir="/tmp"), "wireguard.sock")
    stop = threading.Event()
    thread = threading.Thread(target=helper_module.serve_connector, args=(path, ["10.66.0.1"], -1, -1, stop),
                              kwargs={"resolve": lambda *a: ["149.154.167.220"], "connect": lambda *a, **k: pytest.fail("not reached")}, daemon=True)
    thread.start()
    for _ in range(100):
        if os.path.exists(path):
            break
        time.sleep(0.02)
    # bind() creates the file and the connector's chmod follows a moment later on its own thread: wait for the final mode instead of reading it in between
    deadline = time.time() + 5
    while time.time() < deadline and (os.stat(path).st_mode & 0o777) != 0o660:
        time.sleep(0.01)
    assert oct(os.stat(path).st_mode & 0o777) == "0o660"                                              # no access for anyone but the owner and group
    client = socket.socket(socket.AF_UNIX)
    client.connect(path)
    assert ask(client, b"CONNECT example.com 443\n") == b"ERR destination_not_allowed\n"
    client.close()
    stop.set()
    thread.join(timeout=5)
    assert not os.path.exists(path)
