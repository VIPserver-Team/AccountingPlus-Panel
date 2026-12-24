"""The Owner's explicitly authorized, ONE-TIME certificate bootstrap for a router whose api-ssl has no certificate. No SSH, no WinBox, no plaintext API.

Why it exists. MikroTik documents that api-ssl without a certificate serves only an ANONYMOUS Diffie-Hellman channel: the traffic is encrypted, but the router does not prove who
it is. A verifying client (AccountingPlus) correctly refuses it, so such a router cannot be managed until it has a certificate, and creating one needs a management connection.

What the Owner accepts by authorizing it (stated in the panel before the button works, never implied):
* during this one step the router's identity is NOT verified: someone able to intercept the traffic between this server and the router could pretend to be the router, capture the
  username and password sent, or hand us a fingerprint of their own;
* it is used once, for this router only, and never again: every later connection verifies the pinned certificate.
It is never started by a retry, a fallback or a timer, and nothing in the normal connection path can reach it.

The certificate recipe is the one PROVEN on the real MikroTik MIK-Ho3in (RouterOS 6.49.23, ng/ras/api_setup.py, commit c05dfc7), carried over the router's API instead of a shell:
its constants, its test for "genuinely signed", its identity and fingerprint cross-checks are IMPORTED from there, not rewritten. RouterOS answers ``failure: CA not found`` to a server
certificate signed without a CA, so (exactly as there) AccountingPlus makes a small CA of its own, signs it, waits until it is a signed CA that holds a private key, creates the server
certificate (common name and subject alternative name = the management address), signs it WITH that CA (``ca=<the CA's real name>``), waits until it is genuinely signed, and only then
assigns it to api-ssl. Names are never assumed: after each signing the certificate RouterOS really made is looked up by what it is, and that real name is used from then on.

Order of work (every step is checked by reading the router back; any failure before the assignment removes only what THIS attempt created, the server certificate first):
1. log in over the anonymous channel, read the RouterOS version (7 or newer: WireGuard does not exist before it) and the api-ssl service; write nothing;
2. refuse, writing nothing, unless api-ssl is enabled on the typed port and has NO certificate assigned;
3. CA, server certificate, assignment (the service restarts for a moment);
4. connect normally: the router must now present exactly the certificate it reported, for the management address, issued by that CA and not self-signed, and only then is the
   password sent again, over the pinned connection, to confirm the assignment.
It never touches any other certificate, service, firewall, route, user or VPN configuration.

Unverified on a real RouterOS 7: the exact reply shapes of ``/certificate/sign`` over the API. When a step fails, the router's own one-line reason, the step and the RouterOS version are
returned and audited (never the password), so the next attempt is diagnosed from facts.
"""
import re
import socket
import time

from ng.ras import routeros_ssh as recipe                                      # the proven constants and name patterns (no SSH is started here)
from ng.ras.api_setup import FINGERPRINT, ApiSetup, Creds, SetupFailed, _signed  # its signed-ness test, identity and fingerprint checks, reused as they are
from ng.timeutil import utcnow
from ng.wireguard import routeros_api as api

SIGN_WAIT = 120.0                                  # a small router can take a while to make an RSA key (the same bound the proven setup uses)


class BootstrapFailed(Exception):
    def __init__(self, code: str, detail: str = "", *, created=(), restored=True):
        super().__init__(code)
        self.code, self.detail, self.created, self.restored, self.version = code, detail, list(created), restored, ""


def _major(version: str) -> int:
    found = re.match(r"\s*(\d+)", version or "")
    return int(found.group(1)) if found else 0


def _is_ip(host: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))


def _note(text: str) -> str:
    """A router's one-line reason, made safe to show and audit (printable, short). It is a reply to a certificate command: it never contains the password."""
    return "".join(ch for ch in (text or "") if ch >= " ")[:140].strip()


class _Conn:
    """The anonymous session, re-opened when a long command (signing) outlives the socket."""

    def __init__(self, opener, host, port, user, password, timeout):
        self.opener, self.args, self.timeout = opener, (host, port, user, password), timeout
        self.session = opener(*self.args, timeout)

    def talk(self, words, wait=None):
        if wait:
            self.session.sock.settimeout(wait)
        try:
            return self.session.talk(words)
        finally:
            try:
                self.session.sock.settimeout(self.timeout)
            except OSError:
                pass

    def reopen(self):
        self.close()
        self.session = self.opener(*self.args, self.timeout)

    def close(self):
        try:
            self.session.close()
        except Exception:                          # noqa: BLE001
            pass


def _failure(exc: api.ApiError, step: str = "") -> BootstrapFailed:
    if getattr(exc, "permission", False):
        return BootstrapFailed("insufficient_permissions")
    reason = _note(getattr(exc, "router_text", ""))
    return BootstrapFailed(str(exc), f"{step}: {reason}" if step and reason else reason)


def _rows(conn, words, step=""):
    try:
        return conn.talk(words)
    except api.ApiError as exc:
        raise _failure(exc, step) from None
    except OSError:
        raise BootstrapFailed("router_unreachable") from None


def _certs(conn) -> list[dict]:
    """Every certificate in the shape the proven setup reads them (name, common name, fingerprint, expiry, private key, authority). A flag this RouterOS does not report reads
    as empty, which the proven test does not hold against a certificate."""
    out = []
    for r in _rows(conn, ["/certificate/print"], "certificate list"):
        out.append({"id": r.get(".id", ""), "name": r.get("name", ""), "common_name": r.get("common-name", ""), "fingerprint": (r.get("fingerprint", "") or "").lower(),
                    "invalid_after": r.get("invalid-after", ""), "private_key": (r.get("private-key", "") or "").lower(),
                    "authority": (r.get("authority", "") or r.get("ca", "") or "").lower()})
    return out


def _add(conn, step: str, words: list[str]) -> str:
    _rows(conn, ["/certificate/add"] + words, step)
    ident = conn.session.last_done.get("ret", "")
    if not ident:
        raise BootstrapFailed("bootstrap_certificate_not_created", step)
    return ident


def _sign(conn, step: str, name: str, ident: str, ca: str = "") -> None:
    """``/certificate sign`` of the proven recipe (the item by its NAME, as there; the id forms only if this release wants them), with ``ca=`` for the server certificate."""
    extra = ["=ca=" + ca] if ca else []
    reason = ""
    for target in ("=number=" + name, "=.id=" + ident, "=number=" + ident):
        try:
            conn.talk(["/certificate/sign", target] + extra, wait=SIGN_WAIT)
            return
        except api.ApiError as exc:
            if getattr(exc, "permission", False):
                raise BootstrapFailed("insufficient_permissions") from None
            reason = _note(getattr(exc, "router_text", "")) or reason
        except (socket.timeout, OSError):
            conn.reopen()                                                  # still running on the router: the caller waits by reading it back
            return
    raise BootstrapFailed("bootstrap_sign_failed", f"{step}: {reason}" if reason else step)


def _await_signed(conn, *, cn: str, expected: str, before: set, ca: bool, sleep, polls: int) -> dict:
    """Wait until the router really holds the signed certificate and return ITS row, with the name RouterOS gave it (found by what it is, never by an assumed name)."""
    pattern = recipe.OWNED_CA if ca else recipe.OWNED_SERVER
    seen = []
    for attempt in range(polls):
        try:
            rows = [r for r in _certs(conn) if r["common_name"] == cn and (r["name"] == expected or r["name"] not in before)]
        except BootstrapFailed:
            conn.reopen()
            rows = []
        ready = sorted((r for r in rows if _signed(r, utcnow(), ca=ca)), key=lambda r: r["name"] != expected)
        if ready:
            if not pattern.fullmatch(ready[0]["name"]):
                raise BootstrapFailed("bootstrap_unexpected_name", ready[0]["name"])
            return ready[0]
        seen = rows
        if attempt + 1 < polls:
            sleep(1)
    if any(FINGERPRINT.fullmatch(r["fingerprint"]) for r in seen):
        raise BootstrapFailed("bootstrap_ca_not_usable" if ca else "bootstrap_certificate_not_usable", "signed, but no private key" + (" or no authority flag" if ca else ""))
    raise BootstrapFailed("bootstrap_ca_not_ready" if ca else "bootstrap_certificate_not_ready")


def run(host: str, port: int, user: str, password: str, *, timeout: float = 10.0, sleep=time.sleep, polls: int = 30, open_anonymous=None, open_pinned=None, fetch=None) -> dict:
    """Carry out the bootstrap for one router. Raises BootstrapFailed(code) with what was undone; returns the pinned fingerprint on success."""
    open_anonymous = open_anonymous or api.open_anonymous_session
    fetch = fetch or api.fetch_certificate
    created: list[tuple[str, str]] = []                    # (id, name) of what THIS attempt made, in creation order
    bound, conn, version, server, ca = False, None, "", None, None
    try:
        try:
            conn = _Conn(open_anonymous, host, port, user, password, timeout)
        except api.ApiError as exc:
            raise BootstrapFailed(str(exc)) from None
        # 1. read only
        resource = _rows(conn, ["/system/resource/print"], "version")
        version = (resource[0].get("version") if resource else "") or ""
        if _major(version) < 7:
            raise BootstrapFailed("routeros_unsupported", version)
        services = _rows(conn, ["/ip/service/print", "?name=api-ssl"], "api-ssl service")
        service = services[0] if services else {}
        if not service.get(".id"):
            raise BootstrapFailed("bootstrap_service_missing")
        if str(service.get("port", "")) != str(port):
            raise BootstrapFailed("api_ssl_port_differs")
        if service.get("certificate", "none") not in ("", "none"):
            raise BootstrapFailed("bootstrap_certificate_present")          # a certificate is already assigned: nothing to bootstrap, nothing is replaced
        identity = (_rows(conn, ["/system/identity/print"], "identity") or [{}])[0].get("name", "")
        rows = _certs(conn)
        before = {r["name"] for r in rows}
        now = utcnow()
        ca = next((r for r in rows if recipe.OWNED_CA.fullmatch(r["name"]) and _signed(r, now, ca=True)), None)                 # an earlier usable CA of ours is reused, never duplicated
        server = next((r for r in rows if recipe.OWNED_SERVER.fullmatch(r["name"]) and _signed(r, now, ca=False)), None)
        # 2. the proven recipe: CA, then the server certificate signed WITH it
        if server is None:
            if ca is None:
                ca_name = ApiSetup._free("acctplus-api-ca", before)
                if ca_name is None:
                    raise BootstrapFailed("bootstrap_no_free_name")
                created.append((_add(conn, "create CA", ["=name=" + ca_name, "=common-name=" + ca_name, "=key-usage=" + recipe.KEY_USAGE_CA, f"=days-valid={recipe.DAYS_VALID_CA}"]), ca_name))
                _sign(conn, "sign CA", ca_name, created[-1][0])
                ca = _await_signed(conn, cn=ca_name, expected=ca_name, before=before, ca=True, sleep=sleep, polls=polls)
                created[-1] = (created[-1][0], ca["name"])
            server_name = ApiSetup._free("acctplus-api-ssl", before | {ca["name"]})
            if server_name is None:
                raise BootstrapFailed("bootstrap_no_free_name")
            alt = ("IP:" if _is_ip(host) else "DNS:") + host
            created.append((_add(conn, "create certificate", ["=name=" + server_name, "=common-name=" + host, "=subject-alt-name=" + alt, "=key-usage=" + recipe.KEY_USAGE,
                                                               f"=days-valid={recipe.DAYS_VALID}"]), server_name))
            _sign(conn, "sign certificate", server_name, created[-1][0], ca=ca["name"])
            server = _await_signed(conn, cn=host, expected=server_name, before=before | {ca["name"]}, ca=False, sleep=sleep, polls=polls)
            created[-1] = (created[-1][0], server["name"])
        # 3. assign it to api-ssl (the service restarts: the connection may drop, which is expected)
        try:
            conn.talk(["/ip/service/set", "=.id=" + service[".id"], "=certificate=" + server["name"]])
        except api.ApiError as exc:
            raise _failure(exc, "assign to api-ssl") from None
        except (socket.timeout, OSError):
            pass
        bound = True
    except BootstrapFailed as failure:
        failure.version = version
        failure.created, failure.restored = [name for _, name in created], True
        if created and not bound and conn is not None:
            failure.restored = _undo(conn, created)
            failure.created = [] if failure.restored else [name for _, name in created]
        raise
    finally:
        if conn is not None:
            conn.close()
    # 4. the router must now present exactly the certificate it reported, BEFORE the password is sent again
    router_fp = server["fingerprint"]
    presented = None
    for _ in range(polls):
        try:
            presented = fetch(host, port, timeout)
            break
        except api.ApiError:
            sleep(1.5)
    try:
        if presented is None:
            raise BootstrapFailed("bootstrap_service_not_back")
        ApiSetup._cross_check(router_fp, presented)                          # the presented certificate is the one the router reported (SHA-256 or SHA-1, as it reports)
        ApiSetup._identity(Creds(host, port, 0, user, ""), presented, (ca or {}).get("common_name", ""), strict=bool(created))     # for this address, issued by OUR CA, not self-signed
    except SetupFailed as failure:
        raise _carry(BootstrapFailed("bootstrap_identity_mismatch" if failure.code == "certificate_mismatch" else failure.code, failure.detail, created=[n for _, n in created], restored=False), version) from None
    except BootstrapFailed as failure:
        failure.created, failure.restored, failure.version = [n for _, n in created], False, version
        raise
    try:
        with api.session(host, port, user, password, "pin", presented["fingerprint"], timeout) as pinned:
            check = pinned.talk(["/ip/service/print", "?name=api-ssl"])
    except api.ApiError as exc:
        raise _carry(BootstrapFailed("bootstrap_verify_failed", str(exc), created=[n for _, n in created], restored=False), version) from None
    if not check or check[0].get("certificate") != server["name"]:
        raise _carry(BootstrapFailed("bootstrap_verify_failed", "assignment", created=[n for _, n in created], restored=False), version)
    return {"status": "BOOTSTRAPPED", "fingerprint": presented["fingerprint"], "certificate": server["name"], "identity": identity, "routeros_version": version,
            "fingerprint_display": api.display_fingerprint(presented["fingerprint"])}


def _carry(failure: BootstrapFailed, version: str) -> BootstrapFailed:
    failure.version = version
    return failure


def _undo(conn, created: list[tuple[str, str]]) -> bool:
    """Remove only the certificates THIS attempt made, the server certificate first and then its CA, over the session that is still open (or one more anonymous session)."""
    ok = True
    for ident, _name in reversed(created):
        for _ in range(2):
            try:
                conn.talk(["/certificate/remove", "=.id=" + ident])
                break
            except api.ApiError:
                ok = False
                break
            except OSError:
                try:
                    conn.reopen()
                except Exception:                                          # noqa: BLE001
                    ok = False
                    break
        else:
            ok = False
    return ok
