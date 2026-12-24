"""The privileged helper of the Telegram emergency VPN, and the small programs that run inside its network namespaces.

  python -m ng.telegram.vpn_helper serve      (root, a systemd unit the Owner installs; see deploy/ubuntu/telegram-vpn/)
  python -m ng.telegram.vpn_helper connector  (started by the helper inside a namespace)

`serve` reads the DESIRED STATE the application writes to the spool (public settings plus references to sealed credentials), opens the
credentials with the same vault key, validates everything again, builds a contained plan (ng.telegram.vpn_plan) and brings each enabled
WireGuard up in its own network namespace. It exposes one Unix socket; that socket accepts exactly one request, "CONNECT
api.telegram.org 443", and relays the bytes. The helper never changes the host's default route, routing rules, DNS or firewall rules
and writes secrets only into a
root-only tmpfs directory that is wiped when the method stops.
"""
import argparse
import hashlib
import json
import os
import pwd
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from ng.telegram import vpn_plan as planner
from ng.telegram import vpn_profiles as profiles

TARGET = ("api.telegram.org", 443)
DEFAULT_RUN = "/run/vpnplus-nextgen-tgvpn"
DEFAULT_SPOOL = "/var/lib/vpnplus-nextgen/tgvpn"
SAFE_ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}
HELPER_ENV = {**SAFE_ENV, "PYTHONPATH": str(Path(__file__).resolve().parents[2])}
CONNECT_TIMEOUT = 8.0
RETRY_MIN, RETRY_MAX = 15.0, 120.0


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---- DNS inside the namespace: our own tiny A-record client, so the system resolver (and its configuration) is never involved

def _skip_name(data: bytes, offset: int) -> int:
    while True:
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1 + length


def dns_a(name: str, servers: list[str], timeout: float = 3.0, make_socket=socket.socket) -> list[str]:
    ident = os.urandom(2)
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00\x00\x01\x00\x01"
    query = ident + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + question
    for server in [s for _ in range(2) for s in servers]:             # two rounds: the first packet may be lost while a tunnel renegotiates
        sock = make_socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(query, (server, 53))
            data, _ = sock.recvfrom(2048)
        except OSError:
            continue
        finally:
            sock.close()
        try:
            if data[:2] != ident or data[3] & 0x0F != 0:
                continue
            offset = _skip_name(data, 12) + 4
            found = []
            for _ in range(int.from_bytes(data[6:8], "big")):
                offset = _skip_name(data, offset)
                rtype, rclass, _ttl, length = int.from_bytes(data[offset:offset + 2], "big"), int.from_bytes(data[offset + 2:offset + 4], "big"), 0, int.from_bytes(data[offset + 8:offset + 10], "big")
                offset += 10
                if rtype == 1 and rclass == 1 and length == 4:
                    found.append(".".join(str(b) for b in data[offset:offset + 4]))
                offset += length
        except IndexError:
            continue
        if found:
            return found
    return []


# ---- the connector: one allowlisted destination, DNS and TCP from inside the namespace

def _read_line(conn: socket.socket, limit=160) -> str:
    out = b""
    while len(out) < limit:
        byte = conn.recv(1)                           # byte by byte: nothing of the TLS stream that follows may be consumed here
        if not byte:
            break
        if byte == b"\n":
            return out.decode("ascii", "replace")
        out += byte
    raise ValueError("bad_request")


def _pump(a: socket.socket, b: socket.socket) -> None:
    def copy(src, dst):
        try:
            while True:
                data = src.recv(32768)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            try:
                dst.shutdown(socket.SHUT_WR)
            except OSError:
                pass
    thread = threading.Thread(target=copy, args=(b, a), daemon=True)
    thread.start()
    copy(a, b)
    thread.join(timeout=30)
    for sock in (a, b):
        try:
            sock.close()
        except OSError:
            pass


def handle_client(conn, dns_servers, resolve=dns_a, connect=socket.create_connection, generation=None) -> None:
    try:
        conn.settimeout(10)
        parts = _read_line(conn).split(" ")
        if parts[:3] != ["CONNECT", TARGET[0], str(TARGET[1])] or len(parts) not in (3, 4):
            conn.sendall(b"ERR destination_not_allowed\n")
            return
        if len(parts) == 4 and not re.fullmatch(r"[a-f0-9]{64}", parts[3]):
            conn.sendall(b"ERR destination_not_allowed\n")
            return
        if len(parts) == 4 and parts[3] != generation:
            conn.sendall(b"ERR profile_changed\n")
            return
        answers = resolve(TARGET[0], dns_servers)
        if not answers:
            conn.sendall(b"ERR dns_failed\n")
            return
        usable = [a for a in answers if profiles.public_address(a)]
        if not usable:
            conn.sendall(b"ERR dns_poisoned\n")
            return
        code, upstream = "tcp_failed", None
        for address in usable[:3]:
            try:
                upstream = connect((address, TARGET[1]), timeout=CONNECT_TIMEOUT)
                break
            except socket.timeout:
                code = "tcp_timeout"
            except ConnectionRefusedError:
                code = "tcp_refused"
            except OSError:
                code = "tcp_failed"
        if upstream is None:
            conn.sendall(f"ERR {code}\n".encode())
            return
        conn.sendall(f"OK {address}\n".encode())
        conn.settimeout(None)
        upstream.settimeout(None)
        _pump(conn, upstream)
    except (OSError, ValueError):
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


def serve_connector(path: str, dns_servers: list[str], uid: int, gid: int, stop: threading.Event, resolve=dns_a, connect=socket.create_connection, limit=32, generation=None) -> None:
    if os.path.exists(path):
        os.unlink(path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    os.chmod(path, 0o660)
    if uid >= 0:
        os.chown(path, uid, gid)
    server.listen(16)
    server.settimeout(1.0)
    slots = threading.BoundedSemaphore(limit)
    try:
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not slots.acquire(blocking=False):
                conn.close()
                continue

            def work(conn=conn):
                try:
                    handle_client(conn, dns_servers, resolve, connect, generation)
                finally:
                    slots.release()
            threading.Thread(target=work, daemon=True, name="tgvpn-connector").start()
    finally:
        server.close()
        try:
            os.unlink(path)
        except OSError:
            pass


# ---- the supervisor

class Tunnel:
    def __init__(self, method, fingerprint):
        self.method, self.fingerprint = method, fingerprint
        self.state, self.error, self.since = "starting", "", now_iso()
        self.plan = None
        self.generation = None
        self.connector = None
        self.attempts, self.retry_at = 0, 0.0
        self.thread = None


class Helper:
    def __init__(self, run_dir, spool, secrets, key, *, runner=None, popen=subprocess.Popen, resolver=socket.getaddrinfo, clock=time.monotonic,
                 uid=-1, gid=-1, python=sys.executable, inline=False):
        self.run_dir, self.spool, self.secrets, self.key = Path(run_dir), Path(spool), secrets, key
        self._run, self._popen, self._resolver, self.clock = runner or self._default_run, popen, resolver, clock
        self.uid, self.gid, self.python, self.inline = uid, gid, python, inline
        self.socket_wait = 10.0                          # seconds the connector may take to create its socket
        self.tunnels: dict[str, Tunnel] = {}
        self.failed: dict[str, dict] = {}                # method -> {fingerprint, error, retry_at, attempts}
        self.lock = threading.RLock()
        self.started_at = now_iso()
        self.stop = threading.Event()

    # -- plumbing

    @staticmethod
    def _default_run(argv, timeout=20.0):
        try:
            done = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, env=SAFE_ENV, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return 127, str(type(exc).__name__)
        return done.returncode, (done.stderr or done.stdout or "").strip()[-200:]

    def _workdir(self, method) -> Path:
        return self.run_dir / f"{method}-work"

    def _socket_path(self, method) -> Path:
        return self.run_dir / f"{method}.sock"

    def _write_private(self, path: Path, text: str) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as handle:
            handle.write(text)

    def _wipe(self, directory: Path) -> None:
        if not directory.is_dir():
            return
        for item in directory.iterdir():
            try:
                if item.is_file():
                    size = item.stat().st_size
                    with open(item, "r+b") as handle:
                        handle.write(b"\0" * size)
                    item.unlink()
            except OSError:
                pass
        try:
            directory.rmdir()
        except OSError:
            pass

    # -- desired state

    def load_desired(self) -> dict | None:
        try:
            data = json.loads((self.spool / "desired.json").read_text())
        except (OSError, ValueError):
            return None
        if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("methods"), dict):
            return None
        return data

    def reconcile(self) -> None:
        desired = self.load_desired() or {"methods": {}}
        for method in profiles.VPN_METHODS:
            entry = desired["methods"].get(method)
            tunnel = self.tunnels.get(method)
            expires = entry.get("test_expires_at", float("inf")) if isinstance(entry, dict) else 0
            if (not isinstance(entry, dict) or not entry.get("enabled") or not isinstance(entry.get("public"), dict)
                    or not entry.get("secret_ref") or not isinstance(expires, (float, int)) or not expires > time.time()):
                if tunnel is not None:
                    self.teardown(method)
                self.failed.pop(method, None)
                continue
            fingerprint = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
            if tunnel is not None and tunnel.fingerprint == fingerprint:
                self._supervise(tunnel)
                continue
            if tunnel is not None:
                self.teardown(method)
            failure = self.failed.get(method)
            if failure and failure["fingerprint"] == fingerprint and self.clock() < failure["retry_at"]:
                continue
            self.start(method, entry, fingerprint)
        self.write_status()

    def _supervise(self, tunnel: Tunnel) -> None:
        if tunnel.state == "up" and tunnel.connector is not None and tunnel.connector.poll() is not None:
            self._fail(tunnel, "connector_failed")
        if tunnel.state == "error" and self.clock() >= tunnel.retry_at:
            self.teardown(tunnel.method, keep_failure=True)

    def _fail(self, tunnel: Tunnel, code: str) -> None:
        tunnel.state, tunnel.error, tunnel.since = "error", code, now_iso()
        tunnel.attempts += 1
        tunnel.retry_at = self.clock() + min(RETRY_MAX, RETRY_MIN * 2 ** min(tunnel.attempts, 3))
        self.failed[tunnel.method] = {"fingerprint": tunnel.fingerprint, "retry_at": tunnel.retry_at, "attempts": tunnel.attempts, "error": code}

    # -- bring up / take down

    def start(self, method, entry, fingerprint) -> Tunnel:
        tunnel = Tunnel(method, fingerprint)
        tunnel.attempts = (self.failed.get(method) or {}).get("attempts", 0)
        self.tunnels[method] = tunnel
        if self.inline:
            self._bring_up(tunnel, entry)
        else:
            tunnel.thread = threading.Thread(target=self._bring_up, args=(tunnel, entry), daemon=True, name=f"tgvpn-{method}")
            tunnel.thread.start()
        return tunnel

    def _resolve_endpoint(self, host: str) -> str:
        import ipaddress
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            pass
        try:
            answers = [info[4][0] for info in self._resolver(host, None, socket.AF_INET, socket.SOCK_STREAM)]
        except OSError:
            answers = []
        for address in answers:
            if profiles.public_address(address):
                return address
        raise RuntimeError("endpoint_unresolved")

    def _open_secrets(self, entry) -> dict:
        from ng.security import vault
        try:
            return vault.open_json(self.key, self.secrets.get(entry["secret_ref"]))
        except Exception:
            raise RuntimeError("credential_unreadable") from None

    def _bring_up(self, tunnel: Tunnel, entry: dict) -> None:
        method = tunnel.method
        try:
            if entry.get("generation") is not None:
                tunnel.generation = entry["generation"]
            secrets = self._open_secrets(entry)
            try:
                public, secret = profiles.revalidate(method, entry["public"], secrets)
            except profiles.Invalid:
                raise RuntimeError("profile_invalid") from None
            workdir = self._workdir(method)
            self._wipe(workdir)
            workdir.mkdir(mode=0o700, parents=True, exist_ok=True)
            plan = planner.wireguard_plan(public, secret, self._resolve_endpoint(public["endpoint_host"]))
            if planner.violations(plan):
                raise RuntimeError("plan_not_contained")
            tunnel.plan = plan
            for name, text in plan.files.items():
                self._write_private(workdir / name, text)
            for step in plan.down:
                self._run(planner.resolve_argv(step.argv, str(workdir)), step.timeout)       # start from nothing
            for step in plan.up:
                code, detail = self._run(planner.resolve_argv(step.argv, str(workdir)), step.timeout)
                if code != 0 and not step.tolerate:
                    raise RuntimeError("setup_failed")
            self._wipe(workdir)  # The private key now lives in the interface.
            tunnel.connector = self._start_connector(plan, tunnel.generation)
            self._await_socket(tunnel, plan)
            tunnel.state, tunnel.error, tunnel.since = "up", "", now_iso()
            self.failed.pop(method, None)
        except RuntimeError as exc:
            self._fail(tunnel, str(exc))
            self._cleanup_partial(tunnel)
        except Exception:
            self._fail(tunnel, "helper_error")
            self._cleanup_partial(tunnel)

    def _start_connector(self, plan, generation):
        argv = ["ip", "netns", "exec", plan.netns, self.python, "-m", "ng.telegram.vpn_helper", "connector", "--socket", str(self._socket_path(plan.method)),
                "--dns", ",".join(plan.dns), "--uid", str(self.uid), "--gid", str(self.gid)]
        if generation:
            argv.extend(("--generation", generation))
        return self._popen(argv, env=HELPER_ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, start_new_session=True)

    def _await_socket(self, tunnel: Tunnel, plan) -> None:
        """"Up" means the application can actually connect: the connector's socket exists and the connector is still alive."""
        path = self._socket_path(plan.method)
        deadline = self.clock() + self.socket_wait
        while True:
            if tunnel.connector is not None and tunnel.connector.poll() is not None:
                raise RuntimeError("connector_failed")
            if path.exists():
                return
            if self.clock() >= deadline:
                raise RuntimeError("connector_failed")
            time.sleep(0.1)

    def _kill(self, process) -> None:
        if process is None or process.poll() is not None:
            return
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except (OSError, AttributeError):
            try:
                process.terminate()
            except OSError:
                pass
        deadline = self.clock() + 5
        while process.poll() is None and self.clock() < deadline:
            time.sleep(0.05)
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (OSError, AttributeError):
                process.kill()

    def _cleanup_partial(self, tunnel: Tunnel) -> None:
        self._release(tunnel)

    def _release(self, tunnel: Tunnel) -> None:
        self._kill(tunnel.connector)
        tunnel.connector = None
        workdir = self._workdir(tunnel.method)
        plan = tunnel.plan
        if plan is not None:
            for step in plan.down:
                self._run(planner.resolve_argv(step.argv, str(workdir)), step.timeout)
        self._wipe(workdir)
        try:
            self._socket_path(tunnel.method).unlink()
        except OSError:
            pass

    def teardown(self, method, keep_failure=False) -> None:
        tunnel = self.tunnels.pop(method, None)
        if tunnel is None:
            return
        self._release(tunnel)
        if not keep_failure:
            self.failed.pop(method, None)

    def shutdown(self) -> None:
        self.stop.set()
        for method in list(self.tunnels):
            self.teardown(method)
        self.write_status()

    # -- status (read by the application)

    def _handshake_age(self, tunnel: Tunnel):
        if tunnel.method != "wireguard" or tunnel.plan is None:
            return None
        code, text = self._run(["ip", "netns", "exec", tunnel.plan.netns, "wg", "show", planner.WG_IF, "latest-handshakes"], timeout=10)
        try:
            when = int(text.split()[-1]) if code == 0 and text.split() else 0
        except ValueError:
            when = 0
        return max(0, int(time.time()) - when) if when else None

    def write_status(self) -> None:
        methods = {}
        for method in profiles.VPN_METHODS:
            tunnel = self.tunnels.get(method)
            if tunnel is None:
                failure = self.failed.get(method)
                methods[method] = {"state": "error", "error": failure["error"]} if failure else {"state": "disabled"}
                continue
            row = {"state": tunnel.state, "error": tunnel.error, "since": tunnel.since, "attempts": tunnel.attempts}
            if tunnel.generation:
                row["generation"] = tunnel.generation
            if tunnel.state == "up":
                row["handshake_age"] = self._handshake_age(tunnel)
            methods[method] = row
        document = {"helper": {"pid": os.getpid(), "started_at": self.started_at, "at": now_iso(), "version": 1}, "methods": methods}
        target = self.run_dir / "status.json"
        temporary = self.run_dir / ".status.json.tmp"
        temporary.write_text(json.dumps(document))
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)

    def serve(self, interval=2.0) -> int:
        self.run_dir.mkdir(parents=True, exist_ok=True)
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, lambda *_: self.stop.set())
        while not self.stop.is_set():
            try:
                self.reconcile()
            except Exception:
                pass
            self.stop.wait(interval)
        self.shutdown()
        return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="ng.telegram.vpn_helper")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--app-user", required=True)
    serve.add_argument("--run-dir", default=os.environ.get("NG_TGVPN_RUN", DEFAULT_RUN))
    serve.add_argument("--spool", default=os.environ.get("NG_TGVPN_SPOOL", DEFAULT_SPOOL))
    serve.add_argument("--secret-dir", default=os.environ.get("NG_SECRET_DIR", "/var/lib/vpnplus-nextgen/secrets"))
    serve.add_argument("--key-file", default=os.environ.get("NG_BACKUP_KEY", "/etc/vpnplus-nextgen/backup.key"))
    connector = sub.add_parser("connector")
    connector.add_argument("--socket", required=True)
    connector.add_argument("--dns", required=True)
    connector.add_argument("--uid", type=int, default=-1)
    connector.add_argument("--gid", type=int, default=-1)
    connector.add_argument("--generation")
    args = parser.parse_args(argv)
    if args.command == "connector":
        stop = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        serve_connector(args.socket, [d for d in args.dns.split(",") if d], args.uid, args.gid, stop, generation=args.generation)
        return 0
    from ng.security.secrets import FileSecretStore
    from ng.security.vault import derive_key
    if os.geteuid() != 0:
        print("The Telegram VPN helper must run as root.")
        return 2
    user = pwd.getpwnam(args.app_user)
    key_file = Path(args.key_file)
    if not key_file.is_file():
        print("The credential key file is missing.")
        return 2
    helper = Helper(args.run_dir, args.spool, FileSecretStore(Path(args.secret_dir)), derive_key(key_file.read_bytes()), uid=user.pw_uid, gid=user.pw_gid)
    return helper.serve()


if __name__ == "__main__":
    sys.exit(main())
