"""Opt-in loopback Xray pilot. One private local socket controls one disposable assignment."""
import argparse
import ctypes
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import time
from uuid import UUID

IDENT = re.compile(r"[0-9a-f-]{32,36}")
MAX_MESSAGE = 4096
MAX_APPROVAL_AGE_SECONDS = 75
EMAIL = "accountingplus-pilot@local.invalid"


def socket_path():
    value = os.environ.get("NG_ISOLATED_XRAY_SOCKET", "")
    return Path(value) if value.startswith("/") else None


def request(action, binding, **fields):
    """The caller cannot provide a socket address, process ID, executable or command."""
    path = socket_path()
    if path is None:
        raise ValueError("isolated_xray_not_configured")
    try:
        if not stat.S_ISSOCK(path.lstat().st_mode):
            raise ValueError("isolated_xray_not_configured")
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(8)
            conn.connect(str(path))
            conn.sendall(json.dumps({"action": action, "binding": binding, **fields}).encode() + b"\n")
            with conn.makefile("rb") as stream:
                raw = stream.readline(MAX_MESSAGE)
            result = json.loads(raw)
    except (OSError, ValueError):
        raise ValueError("isolated_xray_unreachable") from None
    if not isinstance(result, dict) or result.get("binding") != binding:
        raise ValueError("isolated_xray_ownership_mismatch")
    if result.get("ok") is not True:
        raise ValueError("isolated_xray_operation_failed")
    return result


def _write(path, value):
    pending = path.with_suffix(".pending")
    with pending.open("w") as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    pending.replace(path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _exit_with_parent(parent):
    # This helper stays single-threaded. On launcher death Linux terminates its Xray child.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        os._exit(125)


class Pilot:
    def __init__(self, directory, config):
        self.directory = directory
        self.binding = config["binding"]
        if set(self.binding) != {"panel_id", "customer_id", "assignment_id"} or not all(
                isinstance(value, str) and IDENT.fullmatch(value) for value in self.binding.values()):
            raise ValueError("isolated_xray_invalid_binding")
        self.executable = Path(config["binary"]).resolve(strict=True)
        self.port = int(config["port"])
        self.stats_port = int(config["stats_port"])
        if self.port == self.stats_port or not all(1024 <= p <= 65535 for p in (self.port, self.stats_port)):
            raise ValueError("isolated_xray_invalid_port")
        self.profile = directory / "xray.json"
        final_rules = config.get("lab_echo")
        if final_rules:
            target = int(final_rules)
            if not 1024 <= target <= 65535 or target in (self.port, self.stats_port):
                raise ValueError("isolated_xray_invalid_port")
            freedom = {"finalRules": [{"action": "allow", "ip": ["127.0.0.1/32"], "network": "tcp", "port": str(target)},
                                      {"action": "block", "blockDelay": "0"}]}
        else:
            freedom = {}
        # The profile is generated here and never accepts arbitrary inbounds or client lists.
        _write(self.profile, {
            "log": {"loglevel": "none"},
            "inbounds": [{"tag": "isolated", "listen": "127.0.0.1", "port": self.port, "protocol": "vless",
                          "settings": {"decryption": "none", "clients": [{"id": str(UUID(config["credential"])), "email": EMAIL}]}}],
            "api": {"tag": "stats", "listen": f"127.0.0.1:{self.stats_port}", "services": ["StatsService"]},
            "outbounds": [{"protocol": "freedom", "settings": freedom}], "stats": {},
            "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True, "statsUserOnline": True}}},
        })
        self.profile_bytes = self.profile.read_bytes()
        self.state_path = directory / "state.json"
        if self.state_path.exists():
            self.state = json.loads(self.state_path.read_bytes())
            if self.state.get("binding") != self.binding or not all(type(self.state.get(k)) is int and self.state[k] >= 0
                    for k in ("up", "down", "sample_up", "sample_down", "expiry_ms")):
                raise ValueError("isolated_xray_invalid_state")
        else:
            self.state = {"binding": self.binding, "up": 0, "down": 0, "sample_up": 0, "sample_down": 0, "expiry_ms": 0}
        # A launcher crash always requires a fresh policy decision before restoring.
        self.state.update(enabled=False, sample_up=0, sample_down=0)
        _write(self.state_path, self.state)
        self.child = None
        self.pidfd = None
        self.last_authenticated_traffic = None
        self.approved_until = 0

    def _owned(self):
        if self.child is None or self.child.poll() is not None:
            return False
        proc = Path("/proc") / str(self.child.pid)
        if ((proc / "exe").resolve(strict=True) != self.executable or
                (proc / "cmdline").read_bytes().split(b"\0")[:-1] != [os.fsencode(arg) for arg in self.child.args] or
                self.profile.read_bytes() != self.profile_bytes):
            raise ValueError("isolated_xray_ownership_mismatch")
        return True

    def _socket_ports(self, state):
        # Verify ownership using the child's socket inodes, never a source IP or a port alone.
        proc = Path("/proc") / str(self.child.pid)
        sockets = set()
        for fd in (proc / "fd").iterdir():
            try:
                match = re.fullmatch(r"socket:\[(\d+)\]", os.readlink(fd))
            except FileNotFoundError:
                continue
            if match:
                sockets.add(match[1])
        return {int(fields[1].split(":")[1], 16) for line in (proc / "net/tcp").read_text().splitlines()[1:]
                if (fields := line.split())[3] == state and fields[9] in sockets and fields[1].startswith("0100007F:")}

    def _observe(self):
        if not self._owned():
            return False, False
        if not {self.port, self.stats_port} <= self._socket_ports("0A"):
            raise ValueError("isolated_xray_listeners_unverified")
        api = f"--server=127.0.0.1:{self.stats_port}"
        data = subprocess.run([self.executable, "api", "statsquery", api, "-pattern", f"user>>>{EMAIL}>>>traffic>>>"],
                              capture_output=True, check=True, timeout=2)
        stats = {row["name"].rsplit(">>>", 1)[-1]: int(row.get("value", 0))
                 for row in json.loads(data.stdout).get("stat", [])}
        active_traffic = False
        for key, label in (("up", "uplink"), ("down", "downlink")):
            sample = stats.get(label, 0)
            previous = self.state["sample_" + key]
            if sample < previous:
                raise ValueError("isolated_xray_counter_invalid")
            active_traffic |= sample > previous
            self.state[key] += sample - previous
            self.state["sample_" + key] = sample
        _write(self.state_path, self.state)
        if active_traffic:
            self.last_authenticated_traffic = time.monotonic()
        elif self.port not in self._socket_ports("01"):
            self.last_authenticated_traffic = None
        # The stock online-IP counter omits localhost. User traffic increments are authenticated
        # evidence, combined with an established socket owned by this single-customer process.
        online = (self.last_authenticated_traffic is not None
                  and time.monotonic() - self.last_authenticated_traffic <= 20
                  and self.port in self._socket_ports("01"))
        return True, online

    def _stop(self):
        if not self._owned():
            return False
        signal.pidfd_send_signal(self.pidfd, signal.SIGTERM)
        try:
            self.child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
            self.child.wait(timeout=2)
        return True

    def _start(self):
        if self.pidfd is not None:
            os.close(self.pidfd)
        self.state.update(sample_up=0, sample_down=0)
        self.last_authenticated_traffic = None
        _write(self.state_path, self.state)
        parent = os.getpid()
        self.child = subprocess.Popen([self.executable, "run", "-c", self.profile], stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL, preexec_fn=lambda: _exit_with_parent(parent))
        self.pidfd = os.pidfd_open(self.child.pid)
        for _ in range(30):
            if not self._owned():
                break
            if {self.port, self.stats_port} <= self._socket_ports("0A"):
                return
            time.sleep(0.05)
        self._stop()
        raise ValueError("isolated_xray_start_failed")

    def handle(self, request_data):
        if request_data.get("binding") != self.binding:
            return {"ok": False}
        action = request_data.get("action")
        changed = False
        accounting_complete = True
        if action == "observe":
            running, online = self._observe()
        elif action == "reconcile":
            enabled, expiry = request_data.get("enabled"), request_data.get("expiry_ms")
            if type(enabled) is not bool or type(expiry) is not int or expiry < 0:
                raise ValueError("isolated_xray_invalid_policy")
            enabled = enabled and (expiry == 0 or expiry > int(time.time() * 1000))
            try:
                running, online = self._observe()
            except (OSError, ValueError, subprocess.SubprocessError):
                if enabled:
                    raise
                # A known policy block can still be applied when statistics are unavailable.
                # Revalidate ownership independently before any process action.
                running, online, accounting_complete = self._owned(), False, False
            self.state.update(enabled=enabled, expiry_ms=expiry)
            _write(self.state_path, self.state)
            self.approved_until = time.monotonic() + MAX_APPROVAL_AGE_SECONDS if enabled else 0
            if enabled and not running:
                self._start()
                running, online, changed = True, False, True
            elif not enabled and running:
                changed = self._stop()
                running, online = False, False
        else:
            raise ValueError("isolated_xray_invalid_action")
        return {"ok": True, "binding": self.binding, "enabled": running, "online": online, "changed": changed,
                "expiry_ms": self.state["expiry_ms"], "up": self.state["up"], "down": self.state["down"],
                "accounting_complete": accounting_complete}

    def enforce_deadlines(self):
        expiry = self.state["expiry_ms"]
        if not self.state["enabled"]:
            return
        if time.monotonic() < self.approved_until and (not expiry or expiry > int(time.time() * 1000)):
            return
        self.state["enabled"] = False
        _write(self.state_path, self.state)
        self._stop()


def serve(directory, config):
    directory = directory.resolve(strict=True)
    if directory.stat().st_uid != os.getuid() or stat.S_IMODE(directory.stat().st_mode) != 0o700:
        raise ValueError("isolated_xray_private_directory_required")
    with (directory / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        supervisor = Pilot(directory, config)
        path = directory / "control.sock"
        if path.exists():
            if not stat.S_ISSOCK(path.lstat().st_mode):
                raise ValueError("isolated_xray_invalid_socket")
            path.unlink()
        with socket.socket(socket.AF_UNIX) as listener:
            listener.bind(str(path))
            listener.listen(4)
            listener.settimeout(0.5)
            while True:
                supervisor.enforce_deadlines()
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                with conn:
                    conn.settimeout(2)
                    try:
                        with conn.makefile("rb") as stream:
                            message = json.loads(stream.readline(MAX_MESSAGE))
                        reply = supervisor.handle(message)
                    except (AttributeError, OSError, TypeError, ValueError, subprocess.SubprocessError):
                        reply = {"ok": False, "binding": supervisor.binding}
                    try:
                        conn.sendall(json.dumps(reply).encode() + b"\n")
                    except OSError:
                        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    config_path = args.directory / "binding.json"
    if stat.S_IMODE(config_path.stat().st_mode) != 0o600 or config_path.stat().st_uid != os.getuid():
        raise ValueError("isolated_xray_private_binding_required")
    serve(args.directory, json.loads(config_path.read_bytes()))


if __name__ == "__main__":
    main()
