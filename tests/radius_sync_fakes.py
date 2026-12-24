"""Stand-ins for iptables, iptables-restore, systemctl and freeradius, and a throwaway server layout, so the sync agent runs for real against files in a
temporary directory.

Run as a script (``python radius_sync_fakes.py <tool> args...``) it behaves as that tool, keeping its state in the JSON file named by FAKE_STATE.
The iptables stand-in is strict on purpose: ``iptables-restore`` refuses any rule that is not exactly ``-A NG_RADIUS_CLIENTS -s <ip>/32 -p udp --dport
1812|1813 -j ACCEPT``, so a test cannot pass by accident if the agent ever wrote a broader rule.
"""

import grp
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

CHAIN = "NG_RADIUS_CLIENTS"
BASELINE = [
    "-A INPUT -i lo -p udp -m udp --dport 1813 -j ACCEPT",
    "-A INPUT -i lo -p udp -m udp --dport 1812 -j ACCEPT",
    "-A INPUT -s 127.0.0.1/32 -p udp -m udp --dport 1813 -j ACCEPT",
    "-A INPUT -s 127.0.0.1/32 -p udp -m udp --dport 1812 -j ACCEPT",
    "-A INPUT -s 203.0.113.246/32 -p udp -m udp --dport 1813 -j ACCEPT",
    "-A INPUT -s 203.0.113.246/32 -p udp -m udp --dport 1812 -j ACCEPT",
    "-A INPUT -p udp -m udp --dport 1812 -j DROP",
    "-A INPUT -p udp -m udp --dport 1813 -j DROP",
]
STRICT_RULE = re.compile(r"^-A %s -s (\d+\.\d+\.\d+\.\d+)/32 -p udp --dport (1812|1813) -j ACCEPT$" % CHAIN)


def _load(path):
    return json.loads(Path(path).read_text())


def _save(path, state):
    Path(path).write_text(json.dumps(state))


def _normal(parts):
    """The spelling `iptables -S` prints for a rule given on the command line."""
    text = " ".join(parts)
    text = re.sub(r"-p udp --dport", "-p udp -m udp --dport", text)
    return text


def tool_iptables(state, argv):
    state["log"].append(["iptables"] + argv)
    if argv[:1] == ["-S"] and argv[1:2] == [CHAIN]:
        if CHAIN not in state["chains"]:
            print("iptables: No chain/target/match by that name.", file=sys.stderr)
            return 1
        print("-N " + CHAIN)
        for rule in state["chains"][CHAIN]:
            print(rule["rule"])
        return 0
    if argv[:2] == ["-S", "INPUT"]:
        print("-P INPUT ACCEPT")
        for rule in state["input"]:
            print(rule)
        return 0
    if argv[:2] == ["-C", "INPUT"]:
        return 0 if ("-A " + _normal(argv[1:])) in state["input"] else 1
    if argv[:2] == ["-I", "INPUT"]:
        position = int(argv[2])
        state["input"].insert(position - 1, "-A " + _normal(["INPUT"] + argv[3:]))
        return 0
    if argv[:2] == ["-A", "INPUT"]:
        state["input"].append("-A " + _normal(["INPUT"] + argv[2:]))
        return 0
    if argv[:2] == ["-D", "INPUT"]:
        rule = "-A " + _normal(argv[1:])
        if rule in state["input"]:
            state["input"].remove(rule)
            return 0
        return 1
    if argv[:2] == ["-F", CHAIN]:
        state["chains"][CHAIN] = []
        return 0
    if argv[:2] == ["-X", CHAIN]:
        state["chains"].pop(CHAIN, None)
        return 0
    if argv[:1] == ["-L"] and argv[1:2] == [CHAIN]:
        if CHAIN not in state["chains"]:
            return 1
        print("Chain %s (1 references)" % CHAIN)
        print("    pkts      bytes target     prot opt in     out     source               destination")
        for rule in state["chains"][CHAIN]:
            match = STRICT_RULE.match(rule["rule"].replace(" -m udp", ""))
            if not match:
                print("%8d %10d ACCEPT     all  --  *      *       0.0.0.0/0            0.0.0.0/0" % (rule["pkts"], rule["bytes"]))
                continue
            print("%8d %10d ACCEPT     udp  --  *      *       %-20s 0.0.0.0/0            udp dpt:%s" % (rule["pkts"], rule["bytes"], match.group(1), match.group(2)))
        return 0
    print("fake iptables: unsupported call %r" % argv, file=sys.stderr)
    return 99


def tool_iptables_restore(state, argv):
    text = sys.stdin.read()
    state["log"].append(["iptables-restore"] + argv + [text])
    if state.get("fail_restore"):
        print("iptables-restore: simulated failure", file=sys.stderr)
        return 1
    lines = [line for line in text.splitlines() if line.strip()]
    if lines[:1] != ["*filter"] or lines[-1:] != ["COMMIT"] or ":%s - [0:0]" % CHAIN not in lines or argv != ["--noflush"]:
        print("iptables-restore: bad input", file=sys.stderr)
        return 1
    rules = []
    for line in lines[1:-1]:
        if line == ":%s - [0:0]" % CHAIN:
            continue
        if not STRICT_RULE.match(line):
            print("iptables-restore: refused rule %r" % line, file=sys.stderr)
            return 1
        rules.append({"rule": line.replace(" -p udp --dport", " -p udp -m udp --dport"), "pkts": 0, "bytes": 0})
    state["chains"][CHAIN] = rules
    return 0


UDP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"


def write_udp(state, ports, bound_but_connected=()):
    """What /proc/net/udp would show: one bound, unconnected socket (state 07) per listening port, plus noise."""
    path = state.get("proc_net")
    if not path:
        return
    rows = ["  12: 0100007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 111 2 0000000000000000 0"]
    for index, port in enumerate(ports):
        rows.append("  %d: 00000000:%04X 00000000:0000 07 00000000:00000000 00:00000000 00000000   112        0 %d 2 0000000000000000 0" % (20 + index, port, 200 + index))
    for port in bound_but_connected:
        rows.append("  40: 00000000:%04X 0A0A0A0A:1234 01 00000000:00000000 00:00000000 00000000   112        0 300 2 0000000000000000 0" % port)
    Path(path, "udp").write_text(UDP_HEADER + "\n".join(rows) + "\n")
    Path(path, "udp6").write_text(UDP_HEADER)


def tool_systemctl(state, argv):
    state["log"].append(["systemctl"] + argv)
    if argv == ["restart", "freeradius"]:
        state["restarts"] += 1
        if state.get("fail_restarts", 0) > 0:
            state["fail_restarts"] -= 1
            state["active"] = False
            write_udp(state, [])
            return 1
        state["active"] = True
        import time as _time
        state["started_at"] = _time.time()
        write_udp(state, state.get("listen_after_restart", [1812, 1813]), state.get("connected_ports", ()))
        return 0
    if argv[:1] in (["daemon-reload"], ["enable"], ["disable"]):
        return 0
    if argv[:2] == ["show", "freeradius"]:
        started = state.get("started_at")
        if started:
            print(started)
        return 0
    if argv == ["is-active", "freeradius"]:
        print("active" if state["active"] else "inactive")
        return 0 if state["active"] else 3
    return 99


def tool_freeradius(state, argv):
    state["log"].append(["freeradius"] + argv)
    directory = argv[argv.index("-d") + 1]
    managed = Path(directory, "ng-clients.conf")
    text = managed.read_text() if managed.exists() else ""
    if state.get("reject_config"):
        print("Error: simulated parse failure near the secret line:")
        for line in text.splitlines():
            if "secret" in line:
                print("ng-clients.conf: " + line)
        return 1
    if text.count("{") != text.count("}"):
        print("Error: unbalanced braces", file=sys.stderr)
        return 1
    seen = {}
    for name in ("clients.conf", "ng-clients.conf"):
        path = Path(directory, name)
        if not path.exists():
            continue
        for match in re.finditer(r"(?m)^[ \t]*client[ \t]+(\S+)[ \t]*\{(.*?)^[ \t]*\}", path.read_text(), re.S):
            found = re.search(r"(?m)^[ \t]*ipaddr[ \t]*=[ \t]*([0-9./]+)", match.group(2))
            if found:
                if found.group(1) in seen:
                    print("Error: Failed to add duplicate client %s" % match.group(1), file=sys.stderr)
                    return 1
                seen[found.group(1)] = match.group(1)
    print("Configuration appears to be OK")
    return 0


def main():
    tool, argv = sys.argv[1], sys.argv[2:]
    path = os.environ["FAKE_STATE"]
    state = _load(path)
    code = {"iptables": tool_iptables, "iptables-restore": tool_iptables_restore, "systemctl": tool_systemctl, "freeradius": tool_freeradius}[tool](state, argv)
    _save(path, state)
    return code


STATIC_CLIENTS = """# packaged clients
client localhost {
\tipaddr = 127.0.0.1
\tsecret = "localhost-secret-xyz"
\trequire_message_authenticator = yes
}
client accountingplus_mikrotik {
\tipaddr = 203.0.113.246
\tsecret = "static-mikrotik-secret"
\trequire_message_authenticator = yes
\tlimit_proxy_state = yes
\tnas_type = other
}
"""
RADIUSD = "prefix = /etc\n$INCLUDE proxy.conf\n$INCLUDE clients.conf\n$INCLUDE ng-clients.conf\n$INCLUDE sites-enabled/\n"
HEADER = "# Managed by AccountingPlus (RAS > RADIUS activation). Do not edit by hand: the next activation rewrites this file.\n" \
         "# Clients defined in clients.conf are not listed here and are never changed by it.\n"


class Server:
    """A throwaway server: FreeRADIUS directory, shared and private state directories, fake binaries, a baseline firewall."""

    def __init__(self, root=None, include=True):
        self.root = Path(root or tempfile.mkdtemp(prefix="ng-sync-test-"))
        self.fr = self.root / "freeradius"
        self.sync = self.root / "shared"
        self.state = self.root / "private"
        self.bin = self.root / "bin"
        for directory in (self.fr, self.sync / "staged", self.bin):
            directory.mkdir(parents=True, exist_ok=True)
        (self.fr / "clients.conf").write_text(STATIC_CLIENTS)
        (self.fr / "radiusd.conf").write_text(RADIUSD if include else RADIUSD.replace("$INCLUDE ng-clients.conf\n", ""))
        (self.fr / "ng-clients.conf").write_text(HEADER)
        (self.sync / "digest.salt").write_bytes(b"s" * 32)
        self.fake_state = self.root / "fake-state.json"
        self.proc = self.root / "proc-net"
        self.proc.mkdir(exist_ok=True)
        _save(self.fake_state, {"log": [], "input": list(BASELINE), "chains": {}, "restarts": 0, "active": True, "fail_restarts": 0, "fail_restore": False,
                                "reject_config": False, "proc_net": str(self.proc), "listen_after_restart": [1812, 1813]})
        write_udp(_load(self.fake_state), [1812, 1813])
        for tool in ("iptables", "iptables-restore", "systemctl", "freeradius"):
            wrapper = self.bin / tool
            wrapper.write_text('#!/bin/sh\nexec "%s" "%s" %s "$@"\n' % (sys.executable, Path(__file__).resolve(), tool))
            wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
        analyze = self.bin / "systemd-analyze"
        analyze.write_text("#!/bin/sh\nexit 0\n")
        analyze.chmod(analyze.stat().st_mode | stat.S_IXUSR)
        self.group = grp.getgrgid(os.getgid()).gr_name

    # -- the fakes' view
    def fake(self):
        return _load(self.fake_state)

    def set_fake(self, **values):
        state = self.fake()
        state.update(values)
        _save(self.fake_state, state)

    def input_rules(self):
        return list(self.fake()["input"])

    def chain_rules(self):
        return [rule["rule"] for rule in self.fake()["chains"].get(CHAIN, [])]

    def calls(self, tool):
        return [entry for entry in self.fake()["log"] if entry[0] == tool]

    def static_hash(self):
        import hashlib
        return hashlib.sha256((self.fr / "clients.conf").read_bytes()).hexdigest()

    # -- the staged files, as the panel writes them
    def stage(self, clients, *, bundle_id="a" * 32, created_at=None, mutate=None, digest=None):
        from datetime import datetime, timezone
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
        from ng.radius.clients import bundle_digest
        body = {"version": 1, "bundle_id": bundle_id, "created_at": created_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "requested_by": "owner", "clients": clients}
        sha = bundle_digest(body)
        if mutate:
            mutate(body)
        (self.sync / "staged" / "bundle.json").write_text(json.dumps(body))
        (self.sync / "request.json").write_text(json.dumps({"version": 1, "action": "apply", "bundle_id": bundle_id, "bundle_sha256": digest or sha}))
        return sha

    def run(self, action="apply", extra=()):
        import subprocess
        helper = Path(__file__).resolve().parents[1] / "deploy" / "ubuntu" / "radius-sync" / "vpnplus-radius-sync"
        env = dict(os.environ, FAKE_STATE=str(self.fake_state))
        return subprocess.run([
            sys.executable, str(helper), action, "--sync-dir", str(self.sync), "--state-dir", str(self.state), "--fr-dir", str(self.fr),
            "--fr-group", self.group, "--freeradius", str(self.bin / "freeradius"), "--iptables", str(self.bin / "iptables"),
            "--iptables-restore", str(self.bin / "iptables-restore"), "--systemctl", str(self.bin / "systemctl"), "--settle", "0", "--proc-net", str(self.proc), *extra,
        ], capture_output=True, text=True, env=env, timeout=60)

    def result(self):
        return json.loads((self.sync / "result.json").read_text())

    def active(self):
        return json.loads((self.sync / "active.json").read_text())

    def restart_result(self):
        return json.loads((self.sync / "restart-result.json").read_text())

    def ask_restart(self, **over):
        """The request the panel writes when the Owner confirms a restart."""
        from datetime import datetime, timezone
        body = {"version": 1, "action": "restart", "request_id": "ab" * 16, "requested_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "requested_by": "owner", **over}
        (self.sync / "request.json").write_text(json.dumps({k: v for k, v in body.items() if v is not None}))
        return body


if __name__ == "__main__":
    sys.exit(main())
