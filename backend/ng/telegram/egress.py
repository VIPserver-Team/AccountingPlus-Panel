"""Telegram egress: how the bot worker reaches api.telegram.org.

An ORDERED POLICY of two methods, shared by every ISP bot in the process (tokens, operators and scopes stay per bot):

  direct      an ordinary connection, IPv4 first. Local DNS is not trusted: an answer in a private or reserved range (the national block
              page) is a failure and is never connected to.
  wireguard   a WireGuard tunnel inside its own network namespace (ng.telegram.vpn_plan / vpn_helper).

The Owner orders the methods and switches each on or off. A disabled method is NEVER used, so a policy without `direct` is
"emergency only": if no VPN method works, Telegram is simply unreachable and nothing falls back to the open network.

WireGuard uses the privileged helper's Unix socket, which
accepts exactly "CONNECT api.telegram.org 443" and relays the bytes from inside the method's namespace, where the name is resolved
by the tunnel's own DNS. TLS stays end to end with Telegram's certificate, checked for api.telegram.org, so a VPN provider relays
encrypted bytes and cannot read a bot token. The host's default route, DNS, firewall, PostgreSQL, RADIUS and tunnels are untouched.

Health is a real HTTPS answer from api.telegram.org through the method (never "the interface is up"). Selection is egress_select:
leave a method after two failed checks, return to a higher-priority one after two good checks and the minimum dwell time. A request
that cannot even connect on its method tries one other enabled method; a request that already reached Telegram is never replayed.
"""
import hashlib
import http.client
import io
import json
import socket
import ssl
import tempfile
import threading
import time
import urllib.error
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from ng.domain.rbac import Conflict, Denied
from ng.models import AuditEvent, TelegramEgress
from ng.security import vault
from ng.telegram import egress_select as select_module
from ng.telegram import vpn_profiles as profiles
from ng.telegram.vpn_profiles import public_address  # noqa: F401  (re-exported: the tests and the panel use it from here)
from ng.timeutil import utcnow

TARGET = ("api.telegram.org", 443)
CONNECT_TIMEOUT = 8.0
CHECK_EVERY = 30.0                             # seconds between background checks
MIN_DWELL = select_module.MIN_DWELL            # no voluntary switch within this long of the previous one
FRESH = 120.0                                  # a check this young still counts as "usable"
MAX_FAILURES = 20
HELPER_STALE = 20.0                            # the helper rewrites its status every ~2 s
TEST_WAIT = 75.0                               # how long the Owner's test waits for a tunnel that is not enabled yet to come up
PUBLIC_ERRORS = {"dns_poisoned", "dns_failed", "tcp_timeout", "tcp_refused", "tcp_failed", "tls_failed", "http_failed", "destination_not_allowed",
                 "link_down", "not_configured", "kill_switch", "helper_not_running", "helper_permission", "tunnel_down",
                 "tunnel_starting", "no_method_enabled", "method_disabled", "setup_failed", "endpoint_unresolved", "credential_unreadable",
                 "profile_invalid", "plan_not_contained", "connector_failed", "helper_error"}


class EgressError(Exception):
    def __init__(self, code: str, detail: dict | None = None):
        self.code, self.detail = code if code in PUBLIC_ERRORS else "link_down", detail or {}
        super().__init__(self.code)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _uuid() -> str:
    return str(uuid.uuid4())


# ---- the direct path

def direct_socket(timeout: float = CONNECT_TIMEOUT, resolver=socket.getaddrinfo, connector=socket.create_connection):
    """A TCP connection to Telegram using local DNS only to find public IPv4 addresses (IPv6 only if there is no IPv4 answer at all)."""
    answers: list[str] = []
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            answers = [info[4][0] for info in resolver(TARGET[0], TARGET[1], family, socket.SOCK_STREAM)]
        except OSError:
            answers = []
        if answers:
            break
    if not answers:
        raise EgressError("dns_failed")
    usable = [a for a in answers if public_address(a)]
    if not usable:
        raise EgressError("dns_poisoned", {"addresses": answers[:4]})
    last = "tcp_failed"
    for address in usable[:3]:
        try:
            return connector((address, TARGET[1]), timeout=timeout), {"addresses": usable[:3]}
        except socket.timeout:
            last = "tcp_timeout"
        except ConnectionRefusedError:
            last = "tcp_refused"
        except OSError:
            last = "tcp_failed"
    raise EgressError(last, {"addresses": usable[:3]})


# ---- the VPN methods: the privileged helper's sockets

class HelperLink:
    """The application's side of the privileged helper: its status file and one Unix socket per method."""

    def __init__(self, run_dir):
        self.run_dir = Path(run_dir)

    def status(self) -> dict:
        try:
            data = json.loads((self.run_dir / "status.json").read_text())
            at = datetime.fromisoformat(data["helper"]["at"])
            age = (datetime.now(timezone.utc) - at).total_seconds()
        except (OSError, ValueError, KeyError, TypeError):
            return {"running": False, "methods": {}}
        return {"running": age < HELPER_STALE, "age": round(age), "methods": data.get("methods", {}), "started_at": data["helper"].get("started_at")}

    def open_socket(self, method: str, timeout: float, generation: str | None = None):
        path = self.run_dir / f"{method}.sock"
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(str(path))
        except (FileNotFoundError, ConnectionRefusedError):
            sock.close()
            raise self._missing(method) from None
        except PermissionError:
            sock.close()
            raise EgressError("helper_permission") from None
        except OSError:
            sock.close()
            raise EgressError("link_down") from None
        try:
            suffix = " " + generation if generation else ""
            sock.sendall(f"CONNECT {TARGET[0]} {TARGET[1]}{suffix}\n".encode())
            line = b""
            while len(line) < 64:
                byte = sock.recv(1)                                       # byte by byte: the TLS stream that follows must stay unread
                if not byte or byte == b"\n":
                    break
                line += byte
        except socket.timeout:
            sock.close()
            raise EgressError("tcp_timeout") from None
        except OSError:
            sock.close()
            raise EgressError("link_down") from None
        text = line.decode("ascii", "replace")
        if text.startswith("OK"):
            return sock, {"via": method, "addresses": [text[3:].strip()] if len(text) > 3 else []}
        sock.close()
        code = text[4:].strip() if text.startswith("ERR ") else "link_down"
        raise EgressError(code)

    def _missing(self, method: str) -> EgressError:
        status = self.status()
        if not status["running"]:
            return EgressError("helper_not_running")
        row = status["methods"].get(method) or {}
        state = row.get("state")
        if state == "error":
            return EgressError(row.get("error") or "tunnel_down", {"helper_error": row.get("error", "")})
        if state == "starting":
            return EgressError("tunnel_starting")
        if state == "disabled" or state is None:
            return EgressError("method_disabled")
        return EgressError("tunnel_down")


# ---- one HTTPS request over a socket factory (shared by the probes and the Telegram client)

class _Connection(http.client.HTTPSConnection):
    def __init__(self, factory, timeout, context):
        super().__init__(TARGET[0], TARGET[1], timeout=timeout, context=context)
        self._factory = factory
        self.meta: dict = {}

    def connect(self):
        started = time.monotonic()
        raw = self._factory()
        sock, self.meta = raw if isinstance(raw, tuple) else (raw, {})
        self.meta["connect_ms"] = round((time.monotonic() - started) * 1000)
        sock.settimeout(self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=TARGET[0])
        except (ssl.SSLError, OSError):
            sock.close()
            raise EgressError("tls_failed") from None
        self.meta["tls"] = self.sock.version()


def https(factory, method, path, body, headers, timeout, context):
    connection = _Connection(factory, timeout, context)
    try:
        connection.request(method, path, body=body, headers={"Host": TARGET[0], "Connection": "close", **(headers or {})})
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read(), connection.meta
    finally:
        connection.close()


class _Response:
    def __init__(self, data: bytes):
        self._data = data

    def read(self):
        return self._data

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False


# ---- the controller

class Egress:
    """Chooses the method for every Telegram request, keeps the observed state, and offers the panel its operations."""

    def __init__(self, sessions, secrets, clock=time.monotonic, context=None, direct=direct_socket, kill_switch=lambda: False,
                 credential_key=None, run_dir="/run/vpnplus-nextgen-tgvpn", spool="/var/lib/vpnplus-nextgen/tgvpn", link=None, sleep=time.sleep):
        self.sessions, self.secrets, self.clock, self._sleep = sessions, secrets, clock, sleep
        self._context = context or ssl.create_default_context()
        self._direct, self._kill, self.credential_key = direct, kill_switch, credential_key
        self.link = link or HelperLink(run_dir)
        self.spool = Path(spool)
        self._lock = threading.RLock()
        self._cache = None
        self._cache_at = 0.0
        self._dirty = False
        self._saved_at = 0.0
        self._last_tick = 0.0
        self._switched_at = 0.0
        self._named_tests = {}
        self._test_until: dict[str, float] = {}
        self._publish_pending = False
        self.state: dict = {}

    # -- configuration and state

    def _row(self, db):
        return db.get(TelegramEgress, "default")

    def _load(self) -> tuple[list[dict], dict]:
        """(ordered policy, profiles) as the database holds them, cached for a few seconds; the observed state is refreshed with it."""
        if self._cache is not None and self.clock() - self._cache_at < 5:
            return self._cache
        with self.sessions() as db:
            row = self._row(db)
            if row is None:
                self._cache = (profiles.default_policy(), {})
            else:
                try:
                    policy = profiles.validate_policy(json.loads(row.policy_json or "[]"))
                except (profiles.Invalid, ValueError):
                    policy = profiles.default_policy()
                loaded = json.loads(row.profiles_json or "{}")
                self._cache = (policy, loaded if isinstance(loaded, dict) else {})
                if not self._dirty:
                    state = json.loads(row.state_json or "{}")
                    self.state = state if isinstance(state, dict) else {}
        self._cache_at = self.clock()
        return self._cache

    def policy(self) -> list[dict]:
        return self._load()[0]

    def profile(self, method: str) -> dict | None:
        return self._load()[1].get(method)

    def _usable_config(self, method: str) -> bool:
        return method == "direct" or bool((self.profile(method) or {}).get("secret_ref"))

    def enabled_order(self) -> list[str]:
        """The methods that may carry Telegram traffic, highest priority first. A VPN method without a stored profile never does."""
        policy, stored = self._load()
        order = [item["id"] for item in policy if item["enabled"] and self._usable_config(item["id"])]
        mode = stored.get("connection_mode") or {}
        if mode.get("automatic", True):
            return order
        preferred = mode.get("preferred")
        return [preferred] if preferred in order else []

    def _save(self, force=False) -> None:
        if not self._dirty or (not force and self.clock() - self._saved_at < 5):
            return
        with self.sessions() as db:
            row = self._row(db)
            if row is None:
                return                                              # nothing is recorded until the Owner has saved a setting
            row.state_json = json.dumps(self.state)
            db.commit()
        self._dirty, self._saved_at = False, self.clock()

    def _methods_state(self, method: str) -> dict:
        return self.state.setdefault("methods", {}).setdefault(method, {"ok_streak": 0, "fail_streak": 0})

    @staticmethod
    def _age(check: dict) -> float:
        try:
            return (datetime.now(timezone.utc) - datetime.fromisoformat(check["at"])).total_seconds()
        except (KeyError, ValueError):
            return 1e9

    def _usable(self, method: str) -> bool:
        check = self.state.get("checks", {}).get(method) or {}
        return bool(check.get("ok")) and self._age(check) < FRESH

    def active_path(self) -> str:
        """The method carrying traffic now (or "none"). Before anything has been observed it is the highest-priority enabled method."""
        order = self.enabled_order()
        if not order:
            return "none"
        active = self.state.get("active")
        if active in order:
            return active
        return "none" if active == "none" else order[0]

    def _record(self, method: str, ok: bool, error: str = "", detail: dict | None = None) -> None:
        entry = {"ok": ok, "at": _now(), "error": "" if ok else error, **(detail or {})}
        checks = self.state.setdefault("checks", {})
        before = checks.get(method) or {}
        checks[method] = entry
        streak = self._methods_state(method)
        if ok:
            streak["ok_streak"], streak["fail_streak"] = streak["ok_streak"] + 1, 0
            self.state["last_ok_at"], self.state["last_ok_path"] = entry["at"], method
        else:
            streak["ok_streak"], streak["fail_streak"] = 0, streak["fail_streak"] + 1
            failures = self.state.setdefault("failures", [])
            failures.append({"at": entry["at"], "path": method, "error": error})
            del failures[:-MAX_FAILURES]
        self._decide()
        if not (ok and before.get("ok") and self._age(before) < 60):
            self._dirty = True                                      # steady success is remembered in memory, not written every poll

    def _decide(self) -> None:
        order = self.enabled_order()
        previous = self.state.get("active")
        streaks = {m: self._methods_state(m) for m in order}
        dwell_ok = not self._switched_at or self.clock() - self._switched_at >= MIN_DWELL
        new, reason = select_module.decide(order, previous, streaks, {m: self._usable(m) for m in order}, dwell_ok)
        if previous is not None and new != previous:
            self._switch(previous, new, reason)
        self.state["active"] = new
        self._dirty = True

    def _switch(self, old: str, new: str, reason: str) -> None:
        self._switched_at = self.clock()
        self.state["last_switch"] = {"at": _now(), "from": old, "to": new, "reason": reason}
        self.state.setdefault("switches", []).append(self.state["last_switch"])
        del self.state["switches"][:-MAX_FAILURES]
        self._dirty = True

    # -- sockets

    def connect(self, method: str, timeout: float = CONNECT_TIMEOUT, generation: str | None = None):
        if self._kill():
            raise EgressError("kill_switch")
        if method == "direct":
            return self._direct(timeout)
        if method in profiles.VPN_METHODS:
            if not generation and not self._usable_config(method):
                raise EgressError("not_configured")
            if generation:
                return self.link.open_socket(method, timeout, generation)
            return self.link.open_socket(method, timeout)
        raise EgressError("not_configured")

    # -- probes

    def probe(self, method: str, timeout: float = CONNECT_TIMEOUT, generation: str | None = None) -> dict:
        """Layered, read-only: the method's own socket, TLS (certificate verified for api.telegram.org), then an HTTP answer from the real API host."""
        out = {"path": method, "ok": False, "stage": "dns" if method == "direct" else "link", "error": "", "at": _now(), "outbound_ip": None}
        started = time.monotonic()
        try:
            status, _headers, _body, meta = https(lambda: self.connect(method, timeout, generation) if generation else self.connect(method, timeout), "GET", "/", None, None, timeout, self._context)
        except EgressError as exc:
            out["error"], out["stage"] = exc.code, {"dns_poisoned": "dns", "dns_failed": "dns", "tls_failed": "tls"}.get(exc.code, "tcp" if method == "direct" else "link")
            out.update({k: v for k, v in exc.detail.items() if k in {"addresses", "helper_error"}})
            if exc.code == "dns_poisoned":
                out["dns"] = "the resolver answered with a private or reserved address (blocked)"
            return out
        except (OSError, http.client.HTTPException):
            out["error"], out["stage"] = "http_failed", "http"
            return out
        out.update(ok=True, stage="http", http_status=status, total_ms=round((time.monotonic() - started) * 1000), **{k: v for k, v in meta.items() if k in {"tls", "connect_ms", "addresses"}})
        out["dns"] = "resolved locally to a public address" if method == "direct" else "resolved through the tunnel's own DNS"
        return out

    def _check_result(self, method: str, result: dict) -> None:
        self._record(method, result["ok"], result["error"], {k: v for k, v in result.items() if k in {"stage", "tls", "connect_ms", "http_status", "addresses", "helper_error"}})

    def tick(self) -> dict | None:
        """Called by the worker. Every CHECK_EVERY seconds: check each enabled method, then decide. Cheap and idempotent."""
        if self._publish_pending:
            with self._lock:
                self._publish_settings()
        order = self.enabled_order()
        if self.clock() - self._last_tick < CHECK_EVERY or self._kill() or not order or order == ["direct"]:
            self._save()
            return None
        self._last_tick = self.clock()
        results = {}
        for method in order:
            results[method] = self.probe(method)
            with self._lock:
                self._check_result(method, results[method])
        self._save(force=True)
        return results

    # -- the Owner's test, and the helper's desired state

    @staticmethod
    def profile_generation(profile):
        return hashlib.sha256(profile["secret_ref"].encode()).hexdigest() if profile.get("catalog_id") else None

    def bot_paths(self, config):
        """Resolve an immutable per-call path list, with a generation pin for a named VPN."""
        mode = config.get("mode", "shared")
        if mode == "direct":
            return [("direct", None)]
        fallback = [(method, None) for method in self._attempts()
                    if method != "direct" or not config.get("fail_closed")]
        if mode == "shared":
            return fallback
        _, stored = self._load()
        item = (stored.get("catalog") or {}).get(config.get("profile_id"))
        method = item["method"] if item else None
        slot = stored.get(method, {})
        if method in self.enabled_order() and slot.get("catalog_id") == config.get("profile_id") and slot.get("secret_ref"):
            pinned = [(method, self.profile_generation(slot))]
        else:
            pinned = []
        if config.get("fail_closed"):
            return pinned
        return (pinned + [(route, None) for route, _ in fallback if route != method])[:2]

    def _publish(self) -> None:
        """Write the desired state the privileged helper reads: public settings and the reference to the sealed credentials, never a secret."""
        methods = {}
        now = self.clock()
        enabled = set(self.enabled_order())
        for method in profiles.VPN_METHODS:
            test = self._named_tests.get(method)
            if test and method not in enabled and test["test_expires_at"] > time.time():
                methods[method] = test
                continue
            stored = self.profile(method)
            if not stored or not stored.get("secret_ref"):
                continue
            remaining = self._test_until.get(method, 0) - now
            methods[method] = {"enabled": method in enabled or remaining > 0, "public": stored["public"], "secret_ref": stored["secret_ref"]}
            generation = self.profile_generation(stored)
            if generation:
                methods[method]["generation"] = generation
            if method not in enabled and remaining > 0:
                methods[method]["test_expires_at"] = time.time() + remaining
        self.spool.mkdir(parents=True, exist_ok=True, mode=0o700)
        document = {"version": 1, "written_at": _now(), "methods": methods}
        with tempfile.NamedTemporaryFile(mode="w", dir=self.spool, prefix=".desired-", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                json.dump(document, stream)
                stream.flush()
                temporary.replace(self.spool / "desired.json")
            finally:
                temporary.unlink(missing_ok=True)

    def _publish_settings(self) -> None:
        try:
            self._publish()
        except OSError:
            self._publish_pending = True
            self.state["note"] = "desired_state_write_failed"
        else:
            self._publish_pending = False

    def _wait_up(self, method: str, wait: float, generation=None) -> None:
        deadline = self.clock() + wait
        while True:
            status = self.link.status()
            if not status["running"]:
                return                                              # the probe will say why: helper_not_running
            details = status["methods"].get(method) or {}
            if details.get("state") in ("up", "error") and (not generation or details.get("generation") == generation):
                return
            if self.clock() >= deadline:
                return
            self._sleep(1.0)

    def test(self, method: str | None = None) -> dict:
        """The Owner's Test Connection. A configured method that is switched off is brought up just for the test and withdrawn afterwards.
        Records what it saw; the active method is decided by the normal rules."""
        if method is not None and method not in profiles.METHODS:
            raise ValueError("unknown_method")
        wanted = [method] if method else ["direct", *[m for m in profiles.VPN_METHODS if self._usable_config(m)]]
        leased = [m for m in wanted if m in profiles.VPN_METHODS and self._usable_config(m) and m not in self.enabled_order()]
        try:
            if leased:
                with self._lock:
                    for m in leased:
                        self._test_until[m] = self.clock() + TEST_WAIT + CONNECT_TIMEOUT * len(wanted)
                    self._publish_settings()
                for m in leased:
                    self._wait_up(m, TEST_WAIT)
            return self._run_tests(wanted)
        finally:
            if leased:
                with self._lock:
                    for m in leased:
                        self._test_until.pop(m, None)
                    self._publish_settings()

    def test_named_profile(self, actor, ident: str) -> dict:
        self._owner(actor)
        with self._lock:
            self._cache = None
            _, stored = self._load()
            item = (stored.get("catalog") or {}).get(ident)
            if item is None:
                raise ValueError("profile_missing")
            method = item["method"]
            slot = stored.get(method, {})
            if slot.get("catalog_id") == ident:
                selected = True
            elif method in self.enabled_order() or method in self._named_tests or method in self._test_until:
                raise Conflict("telegram_profile_slot_busy")
            else:
                selected = False
                generation = self.profile_generation({**item, "catalog_id": ident})
                self._named_tests[method] = {"enabled": True, "public": item["public"],
                    "secret_ref": item["secret_ref"], "generation": generation,
                    "test_expires_at": time.time() + TEST_WAIT + CONNECT_TIMEOUT}
                self._publish_settings()
        if selected:
            return {"results": self.test(method), "status": self.view()}
        try:
            self._wait_up(method, TEST_WAIT, generation)
            result = self.probe(method, generation=generation)
        finally:
            with self._lock:
                self._named_tests.pop(method, None)
                self._publish_settings()
        return {"results": {method: result}, "status": self.view()}

    def _run_tests(self, wanted: list[str]) -> dict:
        results = {}
        for m in wanted:
            if m != "direct" and not self._usable_config(m):
                results[m] = {"path": m, "ok": False, "stage": "link", "error": "not_configured", "at": _now()}
            else:
                results[m] = self.probe(m)
        with self._lock:
            for m, result in results.items():
                self.state.setdefault("tests", {})[m] = {k: v for k, v in result.items() if k in {"ok", "error", "at", "stage", "tls", "connect_ms", "http_status", "addresses", "helper_error"}}
                if m in self.enabled_order():
                    self._check_result(m, result)
            self._dirty = True
            self._save(force=True)
        return results

    # -- the Telegram client's opener (urllib-compatible)

    def _attempts(self) -> list[str]:
        """The active method first, then at most one other enabled method (preferring one that last worked)."""
        order = self.enabled_order()
        active = self.state.get("active")
        first = active if active in order else None
        rest = sorted((m for m in order if m != first), key=lambda m: (self._rank(m), order.index(m)))
        return [first, *rest[:1]] if first else rest[:2]

    def _rank(self, method: str) -> int:
        """0 = last check worked, 1 = never checked, 2 = last check failed: a method not yet tried goes before one known to be down."""
        if self._usable(method):
            return 0
        return 1 if method not in self.state.get("checks", {}) else 2

    def request(self, method, path, body, headers, timeout, routes=None, observed=None):
        attempts = [(route, None) for route in self._attempts()] if routes is None else routes
        if not attempts:
            raise urllib.error.URLError("no_method_enabled")           # nothing is enabled: never fall back to an unapproved path
        last: EgressError | None = None
        for route, generation in attempts:
            try:
                limit = min(timeout, CONNECT_TIMEOUT)
                status, response_headers, data, _meta = https(
                    lambda: self.connect(route, limit, generation) if generation else self.connect(route, limit),
                                                              method, path, body, headers, timeout, self._context)
            except EgressError as exc:
                # nothing of the Telegram request had been sent (no link, no TCP, no TLS): the other method may try it
                if routes is None:
                    with self._lock:
                        self._record(route, False, exc.code, {k: v for k, v in exc.detail.items() if k == "helper_error"})
                last = exc
                continue
            except (OSError, http.client.HTTPException):
                # the request may have reached Telegram: it is never replayed on another method
                if routes is None:
                    with self._lock:
                        self._record(route, False, "http_failed")
                raise urllib.error.URLError("telegram_unreachable") from None
            if routes is None:
                with self._lock:
                    self._record(route, True)
                    self._save()
            if observed is not None:
                observed.append(route)
            return status, response_headers, data
        raise urllib.error.URLError((last.code if last else "telegram_unreachable"))

    def opener(self, request, timeout=10, routes=None, observed=None):
        url = urlsplit(request.full_url)
        if url.scheme != "https" or (url.hostname, url.port or 443) != TARGET:
            raise urllib.error.URLError("destination_not_allowed")
        path = url.path + (("?" + url.query) if url.query else "")
        status, headers, data = self.request(request.get_method(), path, request.data, dict(request.header_items()), timeout, routes, observed)
        if status >= 400:
            raise urllib.error.HTTPError(request.full_url, status, "telegram_http_error", headers, io.BytesIO(data))
        return _Response(data)

    # -- the Owner's panel

    def _situation(self, order: list[str], active: str) -> str:
        if not order:
            return "nothing_enabled"
        if active == "none":
            return "nothing_reaches_telegram"
        if len(order) == 1:
            return "single_method"
        if active == order[0]:
            return "primary_ok"
        higher = order[:order.index(active)]
        return "recovering" if any(self._methods_state(m).get("ok_streak", 0) >= 1 for m in higher) else "failover_active"

    def view(self) -> dict:
        self._cache_at = 0.0
        policy, stored = self._load()
        status = self.link.status()
        order = self.enabled_order()
        active = self.active_path()
        checks = self.state.get("checks", {})
        methods = {}
        for method in profiles.METHODS:
            row = {"id": method, "label": profiles.LABELS[method], "enabled": next(i["enabled"] for i in policy if i["id"] == method),
                   "priority": [i["id"] for i in policy].index(method) + 1, "check": checks.get(method), "test": (self.state.get("tests") or {}).get(method),
                   "active": method == active}
            if method in profiles.VPN_METHODS:
                profile = stored.get(method)
                row["profile"] = profiles.public_view(profile["public"], bool(profile.get("secret_ref"))) if profile else None
                row["updated_at"] = profile.get("updated_at") if profile else None
                tunnel = status["methods"].get(method) or {"state": "disabled"}
                row["tunnel"] = {k: v for k, v in tunnel.items() if k in {"state", "error", "since", "handshake_age", "attempts"}} if status["running"] else {"state": "helper_not_running"}
            methods[method] = row
        with self.sessions() as db:
            updated = self._row(db)
        return {"policy": [{"id": i["id"], "enabled": i["enabled"]} for i in policy], "methods": methods, "active_path": active, "active_method": active,
                "connection_mode": stored.get("connection_mode") or {"automatic": True, "preferred": None}, "outbound_ip": None,
                "situation": self._situation(order, active), "checks": checks, "failures": self.state.get("failures", [])[-10:][::-1],
                "last_switch": self.state.get("last_switch"), "switches": self.state.get("switches", [])[-10:][::-1],
                "last_ok_at": self.state.get("last_ok_at"), "last_ok_path": self.state.get("last_ok_path"),
                "helper": {"running": status["running"], "started_at": status.get("started_at")},
                "kill_switch": bool(self._kill()),
                "updated_at": updated.updated_at.isoformat() if updated and updated.updated_at else None,
                "thresholds": {"failures_to_leave": select_module.FAIL_THRESHOLD, "good_checks_to_return": select_module.RECOVER_THRESHOLD,
                               "minimum_seconds_between_switches": int(MIN_DWELL), "check_every_seconds": int(CHECK_EVERY)}}

    # -- configuration (Owner only)

    @staticmethod
    def _owner(actor) -> None:
        if actor is None or getattr(actor, "role", "") != "owner":
            raise Denied("owner_only")

    def _seal(self, secret: dict) -> str:
        if not self.credential_key:
            raise ValueError("credential_vault_unavailable")
        return self.secrets.put(vault.seal_json(self.credential_key, secret))

    def _open(self, ref: str | None) -> dict:
        if not ref or not self.credential_key:
            return {}
        try:
            return vault.open_json(self.credential_key, self.secrets.get(ref))
        except (KeyError, OSError, ValueError):
            return {}

    def _store(self, actor, action: str, detail: dict, mutate) -> None:
        """Apply `mutate(policy, profiles)` and save: a changed setting starts the observed state afresh and is audited."""
        with self.sessions() as db:
            row = db.get(TelegramEgress, "default", with_for_update=True)
            if row is None:
                row = TelegramEgress(id="default", policy_json=json.dumps(profiles.default_policy()), profiles_json="{}", state_json="{}")
                db.add(row)
            policy = profiles.validate_policy(json.loads(row.policy_json or "[]")) if row.policy_json else profiles.default_policy()
            stored = json.loads(row.profiles_json or "{}")
            mutate(policy, stored)
            row.policy_json, row.profiles_json = json.dumps(policy), json.dumps(stored)
            row.updated_by, row.updated_at = actor.username[:64], utcnow()
            previous = json.loads(row.state_json or "{}")
            state = {"methods": {}, "checks": {}, "active": None, "note": "settings changed",
                     "switches": previous.get("switches", [])}
            row.state_json = json.dumps(state)
            self.state = state
            db.add(AuditEvent(id=_uuid(), actor_id=actor.id, action=action, target_type="telegram_egress", target_id="default", detail=json.dumps(detail), created_at=utcnow()))
            db.commit()
        with self._lock:
            self._cache, self._switched_at, self._dirty = None, 0.0, False
            self._load()
            self._publish_settings()

    def configure_mode(self, actor, automatic: bool, preferred: str | None) -> dict:
        self._owner(actor)
        if (preferred is not None and preferred not in profiles.METHODS) or (not automatic and preferred is None):
            raise ValueError("invalid_preferred_method")

        def mutate(policy, stored):
            if preferred and not any(item["id"] == preferred and item["enabled"] for item in policy):
                raise ValueError("preferred_method_disabled")
            stored["connection_mode"] = {"automatic": automatic, "preferred": preferred}
            if preferred and automatic:
                policy.sort(key=lambda item: item["id"] != preferred)

        self._store(actor, "telegram.egress.mode", {"automatic": automatic, "preferred": preferred}, mutate)
        return self.view()

    def list_named_profiles(self, actor) -> dict:
        self._owner(actor)
        self._cache = None
        _, stored = self._load()
        return {"items": [
            {"id": ident, "name": item["name"], "method": item["method"], "updated_at": item["updated_at"],
             "profile": profiles.public_view(item["public"], bool(item.get("secret_ref"))),
             "selected": (stored.get(item["method"]) or {}).get("catalog_id") == ident}
            for ident, item in sorted((stored.get("catalog") or {}).items(), key=lambda row: (row[1]["name"], row[0]))]}

    def save_named_profile(self, actor, method: str, name: str, fields: dict, ident: str | None = None) -> dict:
        self._owner(actor)
        name = name.strip()
        if method not in profiles.VPN_METHODS or not name or len(name) > 64:
            raise ValueError("invalid_profile")
        created_ref = old_ref = None
        profile_id = ident or _uuid()

        def mutate(policy, stored):
            nonlocal created_ref, old_ref
            catalog = stored.setdefault("catalog", {})
            old = catalog.get(profile_id)
            if ident and (old is None or old["method"] != method):
                raise ValueError("profile_missing")
            old_ref = old.get("secret_ref") if old else None
            public, secret = profiles.VALIDATORS[method](fields, self._open(old_ref))
            created_ref = self._seal(secret)
            catalog[profile_id] = {"name": name, "method": method, "public": public,
                                   "secret_ref": created_ref, "updated_at": _now()}

        try:
            self._store(actor, "telegram.egress.profile_saved", {"id": profile_id, "method": method}, mutate)
        except Exception:
            if created_ref:
                self.secrets.delete(created_ref)
            raise
        if old_ref:
            self.secrets.delete(old_ref)
        return next(item for item in self.list_named_profiles(actor)["items"] if item["id"] == profile_id)

    def select_named_profile(self, actor, ident: str, enabled: bool) -> dict:
        self._owner(actor)
        created_ref = old_ref = None

        def mutate(policy, stored):
            nonlocal created_ref, old_ref
            item = (stored.get("catalog") or {}).get(ident)
            if item is None:
                raise ValueError("profile_missing")
            method = item["method"]
            old_ref = (stored.get(method) or {}).get("secret_ref")
            secret = self._open(item["secret_ref"])
            if not secret:
                raise ValueError("credential_unreadable")
            created_ref = self._seal(secret)
            stored[method] = {"public": item["public"], "secret_ref": created_ref, "catalog_id": ident, "updated_at": _now()}
            next(entry for entry in policy if entry["id"] == method)["enabled"] = enabled

        try:
            self._store(actor, "telegram.egress.profile_selected", {"id": ident, "enabled": enabled}, mutate)
        except Exception:
            if created_ref:
                self.secrets.delete(created_ref)
            raise
        if old_ref:
            self.secrets.delete(old_ref)
        return self.view()

    def delete_named_profile(self, actor, ident: str) -> dict:
        self._owner(actor)
        removed = []

        def mutate(policy, stored):
            item = (stored.get("catalog") or {}).pop(ident, None)
            if item is None:
                raise ValueError("profile_missing")
            removed.append(item["secret_ref"])
            method = item["method"]
            if (stored.get(method) or {}).get("catalog_id") == ident:
                removed.append(stored.pop(method)["secret_ref"])
                next(entry for entry in policy if entry["id"] == method)["enabled"] = False

        self._store(actor, "telegram.egress.profile_deleted", {"id": ident}, mutate)
        for reference in removed:
            self.secrets.delete(reference)
        return self.list_named_profiles(actor)

    def configure_policy(self, actor, items) -> dict:
        self._owner(actor)
        new = profiles.validate_policy(items)

        def mutate(policy, stored):
            for item in new:
                if item["enabled"] and item["id"] in profiles.VPN_METHODS and not (stored.get(item["id"]) or {}).get("secret_ref"):
                    raise profiles.Invalid("method_not_configured")
            policy[:] = new
        self._store(actor, "telegram.egress.policy", {"order": [(i["id"], i["enabled"]) for i in new]}, mutate)
        return self.view()

    def save_profile(self, actor, method: str, fields: dict) -> dict:
        self._owner(actor)
        if method not in profiles.VPN_METHODS:
            raise ValueError("unknown_method")
        old = self.profile(method) or {}
        public, secret = profiles.VALIDATORS[method](fields, self._open(old.get("secret_ref")))
        ref = self._seal(secret)

        def mutate(policy, stored):
            stored[method] = {"public": public, "secret_ref": ref, "updated_at": _now()}
        try:
            self._store(actor, f"telegram.egress.{method}", {"method": method, "endpoint": public["endpoint_host"]}, mutate)
        except Exception:
            self.secrets.delete(ref)
            raise
        if old.get("secret_ref"):
            self.secrets.delete(old["secret_ref"])
        return self.view()

    def delete_profile(self, actor, method: str) -> dict:
        self._owner(actor)
        if method not in profiles.VPN_METHODS:
            raise ValueError("unknown_method")
        old = self.profile(method) or {}

        def mutate(policy, stored):
            stored.pop(method, None)
            for item in policy:
                if item["id"] == method:
                    item["enabled"] = False
        self._store(actor, f"telegram.egress.{method}.delete", {"method": method}, mutate)
        if old.get("secret_ref"):
            self.secrets.delete(old["secret_ref"])
        return self.view()
