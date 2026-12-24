"""Open Panel: a secure gateway to a Sanaei (3x-ui) panel's own web interface, for the Owner's Mac and phone.

A panel installed by AccountingPlus listens on its server's loopback address and its port is never opened (`tunnels/firewall.py`). The gateway carries the Owner's browser to
it THROUGH the SSH connection AccountingPlus already holds, so no management port is exposed and no server firewall changes.

Security, in layers (none is optional):
  1. Only the Owner opens a session, with a fresh "type your password again" (checked by the route), and the panel must be ours (installed or registered through a server).
  2. A session is a random capability token (256 bits), stored hashed, bound to one panel and one administrator, 30 minutes long (renewed by use, never past 4 hours), one
     per panel, closable at any time. The panel's OWN login (its username and password) is still required inside it: the gateway never logs in for the Owner.
  3. It only ever forwards to the panel's own base path, GET and POST, small text bodies, bounded responses, never a header that could carry a credential of AccountingPlus.
  4. It is meant for a DEDICATED host name (`NG_GATEWAY_BASE_URL`): the panel's pages need inline scripts and `eval`, which AccountingPlus' own origin must never allow, so
     a separate origin keeps them away from the Owner's AccountingPlus session. Without that setting the feature says exactly what is missing and opens nothing.

What this module cannot prove: that a real 3x-ui renders correctly behind the path rewrite below, and that the dedicated host, certificate and reverse-proxy rule exist.
Those are live checks (docs/ras/MANAGEMENT-GATEWAY.md).
"""
import base64
import hashlib
import json
import re
import secrets
import threading
import time
from urllib.parse import urlsplit

from ng.domain.rbac import Denied, owner_like
from ng.models import RasEndpoint, TunnelServer
from ng.ras.transport import _curl_quote

TTL = 1800                      # seconds, renewed by use
MAX_LIFE = 4 * 3600
MAX_REQUEST = 1024 * 1024
MAX_RESPONSE = 8 * 1024 * 1024
TIMEOUT = 40
CONCURRENT = 6                  # SSH connections one session may hold at once
TOKEN = re.compile(r"^[A-Za-z0-9_-]{32,64}$")
BASE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
FORWARD = ("content-type", "accept", "accept-language", "x-csrf-token", "x-requested-with", "cookie")
TEXT = ("text/html", "text/css", "application/javascript", "text/javascript", "application/x-javascript")
SEND_BODY = ("application/x-www-form-urlencoded", "application/json", "text/plain")
REQUIREMENTS = (          # codes: the screen words them (a dedicated host name with an A record; a certificate for it; a reverse-proxy rule passing /gw/ without AccountingPlus' own CSP; the API setting)
    "dedicated_host", "certificate", "proxy_rule", "base_url_setting",
)


class GatewayError(ValueError):
    pass


class MemoryStore:
    """One process (the single-worker default). With several API workers the app passes the shared store instead."""

    def __init__(self):
        self._data, self._lock = {}, threading.Lock()

    def put(self, key, value):
        with self._lock:
            self._data[key] = (time.time(), value)

    def get(self, key):
        with self._lock:
            return self._data.get(key)

    def drop(self, key):
        with self._lock:
            self._data.pop(key, None)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:40]


def _base_of(endpoint_url: str) -> str:
    return urlsplit(endpoint_url or "").path.strip("/")


class SshRawCurl:
    """One request to the panel's loopback, as curl over SSH, returning raw bytes: `(status, [(header, value)], body)`.

    The response travels base64-encoded so a binary asset survives the text channel. The request goes to curl as a config on stdin, so no cookie, token or body shows in a
    process list. `run(command, timeout, stdin)` is a server runner with a large output limit (see `GatewayRunner`)."""

    def __init__(self, run, loopback_url: str):
        parsed = urlsplit(loopback_url)
        if parsed.scheme not in {"http", "https"} or parsed.hostname not in {"127.0.0.1", "localhost"} or parsed.port is None:
            raise GatewayError("endpoint_invalid")
        self.run, self.scheme, self.port = run, parsed.scheme, parsed.port

    def __call__(self, method: str, path: str, headers: dict, body: bytes | None):
        lines = [f'url = "{self.scheme}://127.0.0.1:{self.port}{_curl_quote(path)}"', f'request = "{method}"', "silent", "show-error", "include",
                 f"max-time = {TIMEOUT}", f"max-filesize = {MAX_RESPONSE}"]
        if self.scheme == "https":
            lines.append("insecure")                                           # loopback to the panel's own certificate
        lines += [f'header = "{_curl_quote(k + ": " + v)}"' for k, v in headers.items()]
        if body:
            lines.append(f'data-binary = "{_curl_quote(body.decode("utf-8"))}"')
        script = 'o=$(mktemp); curl -K - >"$o"; s=$?; base64 -w0 <"$o"; echo; echo "rc=$s"; rm -f "$o"'
        status, out = self.run(script, TIMEOUT + 20, "\n".join(lines) + "\n")
        if status != 0:
            raise GatewayError("provider_unreachable")
        text = out.strip().splitlines()
        if len(text) < 2 or not text[-1].startswith("rc=") or text[-1] != "rc=0":
            raise GatewayError("provider_unreachable")
        raw = base64.b64decode(text[-2] or "")
        return _split(raw)


def _split(raw: bytes):
    """curl -i output: one header block per response (a 100-continue or a proxy tunnel adds blocks); the last one is the answer."""
    while raw.startswith(b"HTTP/"):
        head, sep, rest = raw.partition(b"\r\n\r\n")
        if not sep:
            head, sep, rest = raw.partition(b"\n\n")
        if rest.startswith(b"HTTP/"):
            raw = rest
            continue
        rows = head.decode("latin-1").replace("\r\n", "\n").split("\n")
        try:
            status = int(rows[0].split()[1])
        except (IndexError, ValueError):
            raise GatewayError("response_invalid") from None
        headers = []
        for line in rows[1:]:
            key, sep, value = line.partition(":")
            if sep:
                headers.append((key.strip(), value.strip()))
        return status, headers, rest
    raise GatewayError("response_invalid")


class PanelGateway:
    def __init__(self, ras, *, public_base: str = "", store=None, clock=time.time, raw_for=None):
        self.ras, self.store, self.clock, self.raw_for = ras, store or MemoryStore(), clock, raw_for
        self.public_base = (public_base or "").strip().rstrip("/")
        self._slots: dict[str, threading.Semaphore] = {}
        self._guard = threading.Lock()

    # -- what the Owner is told ------------------------------------------------------------------------------------------------------------------------------
    @property
    def configured(self) -> bool:
        parsed = urlsplit(self.public_base)
        return parsed.scheme == "https" and bool(parsed.hostname) and not parsed.path.strip("/") and not parsed.query

    def status(self, actor, endpoint_id: str) -> dict:
        row = self._panel(actor, endpoint_id)
        base = _base_of(row.endpoint)
        eligible, why = self._eligible(row, base)
        session = self._session_of(endpoint_id)
        return {"configured": self.configured, "public_host": urlsplit(self.public_base).hostname or "", "eligible": eligible, "reason": why,
                "requirements": [] if self.configured else list(REQUIREMENTS), "login_path": "/" + base + "/" if base else "",
                "session": {"expires_at": session["exp"], "started_at": session["t0"]} if session else None,
                "admin_username": str(self.ras._stored(row).get("username") or ""), "second_factor": "the panel's own login", "transport": "ssh_loopback" if row.ssh_server_id else "direct"}

    def open(self, actor, endpoint_id: str) -> dict:
        row = self._panel(actor, endpoint_id)
        base = _base_of(row.endpoint)
        eligible, why = self._eligible(row, base)
        if not self.configured:
            raise GatewayError("gateway_not_configured")
        if not eligible:
            raise GatewayError(why)
        self._forget(endpoint_id)                                                       # one session per panel: a new one ends the old
        token, now = secrets.token_urlsafe(32), self.clock()
        record = {"ep": endpoint_id, "adm": actor.id, "t0": now, "exp": now + TTL}
        self.store.put("gw:" + _hash(token), json.dumps(record))
        self.store.put("gwep:" + endpoint_id, _hash(token))
        self._audit(actor, "sanaei.gateway.open", row, {"minutes": TTL // 60})
        return {"url": f"{self.public_base}/{token}/{base}/", "expires_at": record["exp"], "login_path": "/" + base + "/"}

    def close(self, actor, endpoint_id: str) -> dict:
        row = self._panel(actor, endpoint_id)
        closed = self._forget(endpoint_id)
        self._audit(actor, "sanaei.gateway.close", row, {"was_open": closed})
        return {"closed": closed}

    # -- the proxy ---------------------------------------------------------------------------------------------------------------------------------------------
    def handle(self, token: str, method: str, rest: str, query: str, headers: dict, body: bytes):
        """`(status, [(header, value)], body)` for one browser request, or a GatewayError whose word is the HTTP-level reason."""
        record = self._valid(token)
        with self.ras.sessions() as db:
            row = db.get(RasEndpoint, record["ep"])
            if row is None or row.kind != "sanaei":
                raise GatewayError("panel_missing")
            endpoint, server_id = row.endpoint, row.ssh_server_id
            db.expunge(row)
        base = _base_of(endpoint)
        eligible, why = self._eligible(row, base)
        if not eligible:
            raise GatewayError(why)
        path = "/" + rest.lstrip("/")
        if (path != "/" + base and not path.startswith("/" + base + "/")) or ".." in path or "\\" in path or "//" in path.lstrip("/") or "://" in path:
            raise GatewayError("path_outside_panel")
        if method not in {"GET", "POST"}:
            raise GatewayError("method_forbidden")
        if body and len(body) > MAX_REQUEST:
            raise GatewayError("request_too_large")
        ctype = (headers.get("content-type") or "").split(";")[0].strip().lower()
        if body and ctype not in SEND_BODY:
            raise GatewayError("body_type_unsupported")
        send = {"Accept-Encoding": "identity", "User-Agent": "AccountingPlus-gateway"}
        send.update({k.title() if k != "x-csrf-token" else "X-CSRF-Token": v for k, v in headers.items() if k in FORWARD and "\n" not in v and "\r" not in v})
        target = path + ("?" + query if query else "")
        slot = self._slot(token)
        if not slot.acquire(timeout=TIMEOUT):
            raise GatewayError("gateway_busy")
        try:
            status, upstream, data = self._raw(row, server_id, endpoint)(method, target, send, body or None)
        finally:
            slot.release()
        self._renew(token, record)
        return self._answer(token, base, status, upstream, data)

    # -- internals ---------------------------------------------------------------------------------------------------------------------------------------------
    def _answer(self, token: str, base: str, status: int, upstream: list, data: bytes):
        mine, theirs = f"/{token}/{base}/", f"/{base}/"
        ctype = next((v for k, v in upstream if k.lower() == "content-type"), "")
        out = [("Referrer-Policy", "no-referrer"), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("X-Robots-Tag", "noindex")]
        for key, value in upstream:
            low = key.lower()
            if low == "content-type":
                out.append((key, value))
            elif low == "location":
                parsed = urlsplit(value)
                where = parsed.path + ("?" + parsed.query if parsed.query else "") if parsed.hostname in {"127.0.0.1", "localhost", None, ""} else ""
                if where.startswith(theirs) or where == "/" + base:
                    out.append(("Location", f"/{token}" + where))
                # a redirect anywhere else is dropped: the gateway never sends the browser to an address it was not asked for
            elif low == "set-cookie":
                cookie = re.sub(r"(?i);\s*domain=[^;]*", "", value)
                cookie = re.sub(r"(?i);\s*path=[^;]*", f"; Path=/{token}/{base}/", cookie)
                if not re.search(r"(?i);\s*secure", cookie):
                    cookie += "; Secure"
                if not re.search(r"(?i);\s*httponly", cookie):
                    cookie += "; HttpOnly"
                out.append(("Set-Cookie", cookie))
        if any(ctype.lower().startswith(t) for t in TEXT):
            data = data.replace(theirs.encode(), mine.encode())                           # the panel writes its own base path into its pages: keep the browser inside the gateway
        return status, out, data

    def _raw(self, row, server_id, endpoint):
        if self.raw_for is not None:
            return self.raw_for(row)
        from ng.ras.gateway_runner import GatewayRunner
        with self.ras.sessions() as db:
            server = db.get(TunnelServer, server_id)
            if server is None or self.ras.tunnels is None:
                raise GatewayError("server_missing")
            secret = self.ras.secrets.get(server.credential_ref).decode() if server.credential_ref else ""
            runner = GatewayRunner(host=server.host, port=server.ssh_port, user=server.ssh_user, auth_kind=server.auth_kind, secret=secret, host_key=server.host_key)
        return SshRawCurl(runner, endpoint)

    def _panel(self, actor, endpoint_id: str):
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        with self.ras.sessions() as db:
            row = db.get(RasEndpoint, endpoint_id)
            if row is None or row.kind != "sanaei":
                raise ValueError("ras_missing")
            db.expunge(row)
        return row

    @staticmethod
    def _eligible(row, base: str) -> tuple[bool, str]:
        if not row.ssh_server_id:
            return False, "gateway_needs_a_server"        # a panel registered by its own HTTPS address is opened at that address
        if not base or not BASE.fullmatch(base):
            return False, "gateway_needs_a_login_path"
        if urlsplit(row.endpoint).hostname not in {"127.0.0.1", "localhost"}:
            return False, "gateway_needs_a_loopback_panel"
        return True, ""

    def _session_of(self, endpoint_id: str):
        ref = self.store.get("gwep:" + endpoint_id)
        found = self.store.get("gw:" + ref[1]) if ref else None
        if not found:
            return None
        record = json.loads(found[1])
        return record if record["exp"] > self.clock() else None

    def _forget(self, endpoint_id: str) -> bool:
        ref = self.store.get("gwep:" + endpoint_id)
        if not ref:
            return False
        self.store.drop("gw:" + ref[1])
        self.store.drop("gwep:" + endpoint_id)
        return True

    def _valid(self, token: str) -> dict:
        if not TOKEN.fullmatch(token or ""):
            raise GatewayError("session_invalid")
        found = self.store.get("gw:" + _hash(token))
        if not found:
            raise GatewayError("session_invalid")
        record = json.loads(found[1])
        if record["exp"] <= self.clock():
            self.store.drop("gw:" + _hash(token))
            raise GatewayError("session_expired")
        return record

    def _renew(self, token: str, record: dict) -> None:
        now = self.clock()
        record["exp"] = min(now + TTL, record["t0"] + MAX_LIFE)
        self.store.put("gw:" + _hash(token), json.dumps(record))

    def _slot(self, token: str) -> threading.Semaphore:
        with self._guard:
            return self._slots.setdefault(_hash(token), threading.Semaphore(CONCURRENT))

    def _audit(self, actor, action: str, row, detail: dict) -> None:
        with self.ras.sessions() as db:
            self.ras.directory._audit(db, actor.id, action, "ras_endpoint", row.id, {"name": row.name, **detail})
            db.commit()
