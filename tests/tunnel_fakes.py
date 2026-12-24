"""A small fake of the Linux hosts the tunnel engine drives, dispatching on the tag each command starts with.

It keeps files, directories, units and public addresses, so a test can assert what an install leaves behind, what a rollback
removes, and what a repeat run does. It proves the engine's logic and command shapes, not that real hosts accept them.
"""
import re
import shlex

OWNER_TEST = re.compile(r'"\$\(cat (\S+)/owner 2>/dev/null\)" = ([0-9a-f-]{36})')


class FakeNet:
    """The two public hosts and what connects them."""

    def __init__(self):
        self.hosts = {}
        self.control_open = True
        self.mismatch = False

    def add(self, name, public_ip, **kwargs):
        self.hosts[name] = FakeHost(self, name, public_ip, **kwargs)
        return self.hosts[name]


class FakeHost:
    def __init__(self, net, name, public_ip, listening=(), arch="x86_64"):
        self.net, self.name, self.public_ip, self.arch = net, name, public_ip, arch
        self.files, self.dirs, self.symlinks = {}, set(), set()
        self.active, self.enabled = set(), set()
        self.listening = set(listening)
        self.log, self.stdin_seen = [], []
        self.fail = {}                       # tag -> exit status to force
        self.offline = False                 # the host cannot reach the Internet
        self.down = False                    # the host does not answer at all
        self.facts_fail = None               # (status, output) the facts command answers with, to model a refused login
        self.sanaei_state = "none"

    # -- the runner

    def __call__(self, command, timeout=60, stdin=None):
        self.log.append(command)
        if stdin is not None:
            self.stdin_seen.append(stdin)
        if self.down:
            return 255, ""
        tag = command.split(";", 1)[0].removeprefix(": ").strip() if command.startswith(": ") else command.split()[0]
        if tag in self.fail:
            return self.fail[tag], ""
        handler = getattr(self, "do_" + tag.replace("-", "_"), None)
        if handler is None:
            if command.startswith("systemctl is-active"):
                return (0 if command.split()[-1] in self.active else 1), ""
            raise AssertionError("unexpected command: " + command[:120])
        return handler(command, stdin)

    # -- helpers

    def _dir(self, command):
        return re.search(r"(/opt/acctplus-egress/[0-9a-f-]{36})", command).group(1)

    def _unit(self, command):
        return re.search(r"(acctplus-egress-[0-9a-f-]{36})", command).group(1)

    def _owns(self, command):
        match = OWNER_TEST.search(command)
        return bool(match) and self.files.get(match.group(1) + "/owner") == match.group(2)

    def _under(self, directory):
        return [p for p in self.files if p.startswith(directory + "/")]

    # -- command handlers

    def do_firewall_ensure(self, command, stdin):
        return 0, "mode=none\napplied=0\nverified=0\norder=none\n"                       # a server with no active firewall: nothing to open

    def do_firewall_remove(self, command, stdin):
        return 0, "removed=0\nleft=0\n"

    def do_facts(self, command, stdin):
        if self.facts_fail is not None:
            return self.facts_fail
        return 0, (f"os=Ubuntu 24.04 LTS\narch={self.arch}\nuid=0\ntool_curl=yes\ntool_systemctl=yes\ntool_ss=yes\ntool_openssl=yes\n"
                   f"tool_tar=yes\ntool_sha256sum=yes\ntool_python3=yes\nsanaei={self.sanaei_state}\nxui_active={'active' if self.sanaei_state.startswith('ready:') else ''}\n")

    preflight = {"arch": "x86_64", "systemd": "yes", "curl": "yes", "python": "yes", "sshd": "yes", "ip": "yes", "disk_mb": "20000", "github": "yes",
                 "gre": "yes", "ports": "22,80,443"}

    def do_pool_preflight(self, command, stdin):
        return 0, "".join(f"{k}={v}\n" for k, v in self.preflight.items())

    def do_true(self, command, stdin):
        return 0, ""

    def do_ports(self, command, stdin):
        return 0, "\n".join(f"0.0.0.0:{p}" for p in sorted(self.listening))

    def do_state(self, command, stdin):
        directory = self._dir(command)
        if directory in self.symlinks:
            return 0, "symlink\n"
        if directory not in self.dirs and not self._under(directory):
            return 0, "absent\n"
        ident = re.search(r"= ([0-9a-f-]{36}) \]; then echo owned", command).group(1)
        return 0, ("owned\n" if self.files.get(directory + "/owner") == ident else "foreign\n")

    def do_read(self, command, stdin):
        path = re.search(r"cat (\S+) 2>/dev/null", command).group(1).strip("'")
        return (0, self.files[path]) if path in self.files else (1, "")

    def do_prepare(self, command, stdin):
        self.dirs.add(self._dir(command))
        return 0, ""

    def do_write(self, command, stdin):
        assert stdin is not None, "file content must arrive on stdin"
        path = re.search(r"cat > (\S+)\.new", command).group(1).strip("'")
        if path in self.files:
            self.files[path + ".rollback"] = self.files[path]
        self.files[path] = stdin
        return 0, ""

    def do_download(self, command, stdin):
        directory = self._dir(command)
        if "x86_64) A=amd64" not in command or self.arch not in {"x86_64", "aarch64"}:
            return 3, ""
        self.files[directory + "/frps"] = self.files[directory + "/frpc"] = "binary"
        return 0, ""

    def do_cert(self, command, stdin):
        directory = self._dir(command)
        if directory + "/server.key" not in self.files:
            self.files[directory + "/server.key"] = "KEY-" + self.name
            self.files[directory + "/server.crt"] = "CERT-" + self.name
        return 0, ""

    def do_verify(self, command, stdin):
        directory, config = self._dir(command), ("frps.toml" if "/frps verify" in command else "frpc.toml")
        return (0 if directory + "/" + config in self.files and directory + "/" + config.split(".")[0] in self.files else 1), ""

    def do_enable(self, command, stdin):
        unit = self._unit(command)
        if f"/etc/systemd/system/{unit}.service" not in self.files:
            return 1, ""
        self.enabled.add(unit)
        self.active.add(unit)
        return 0, ""

    def do_active(self, command, stdin):
        return (0 if self._unit(command) in self.active else 1), ""

    def _owned_action(self, command, action):
        if not self._owns(command):
            return 1, ""
        unit = self._unit(command)
        if f"/etc/systemd/system/{unit}.service" not in self.files:
            return 5, ""
        (self.active.add if action in {"start", "restart"} else self.active.discard)(unit)
        return 0, ""

    def do_stop(self, command, stdin):
        return self._owned_action(command, "stop")

    def do_start(self, command, stdin):
        return self._owned_action(command, "start")

    def do_restart(self, command, stdin):
        return self._owned_action(command, "restart")

    def do_remove(self, command, stdin):
        if not self._owns(command):
            return 1, ""
        directory, unit = self._dir(command), self._unit(command)
        for path in self._under(directory):
            del self.files[path]
        self.files.pop(f"/etc/systemd/system/{unit}.service", None)
        self.files.pop(f"/etc/systemd/system/{unit}.service.rollback", None)
        self.dirs.discard(directory)
        self.active.discard(unit)
        self.enabled.discard(unit)
        return 0, ""

    def do_control(self, command, stdin):
        return (0 if self.net.control_open else 1), ""

    def _client(self, port=None):
        """The other host whose frpc is configured and running (the exit, as seen from the source). With several tunnels, the one whose
        frpc config names the proxy port being probed."""
        found = [other for other in self.net.hosts.values()
                 if other is not self and not other.down and other.active and any(p.endswith("/frpc.toml") for p in other.files)]
        if port is not None:
            for other in found:
                if any(p.endswith("/frpc.toml") and str(port) in text for p, text in other.files.items() if isinstance(text, str)):
                    return other
        return found[0] if found else None

    def do_listen(self, command, stdin):
        port = re.search(r"grep -F :(\d+)", command).group(1)
        running = bool(self.active) and any(p.endswith("/frps.toml") for p in self.files)
        return 0, (f"LISTEN 127.0.0.1:{port}\n" if running and self._client() is not None else "")

    def do_ip_direct(self, command, stdin):
        return (7, "") if self.offline else (0, self.public_ip + "\n")

    def do_ip_socks(self, command, stdin):
        port = re.search(r"127\.0\.0\.1:(\d+)", command)
        client = self._client(port.group(1) if port else None)
        if client is None or client.offline:
            return 7, ""
        return 0, ("192.0.2.99" if self.net.mismatch else client.public_ip) + "\n"


def pair(source_ip="203.0.113.10", exit_ip="198.51.100.20"):
    net = FakeNet()
    return net, net.add("source", source_ip), net.add("exit", exit_ip)
