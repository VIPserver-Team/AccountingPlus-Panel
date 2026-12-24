"""RouterOS API-SSL client (TCP 8729 by default). No SSH, no WinBox, no plaintext API.

Security rules, all enforced here and never relaxed by a caller, with ONE explicit, separately named exception (see the end of this file):
- TLS 1.2 or newer is mandatory. The plaintext API port is not supported at all, so a password never crosses the network unencrypted.
- The router's certificate must be accepted BEFORE any credential is sent: either the Owner pinned its SHA-256 fingerprint ("pin"),
  or it chains to a trusted CA and matches the host name ("verify"). A mismatch closes the connection without sending the password.
- Reading a certificate for the Owner to review (`fetch_certificate`) sends no credential and uses no authentication at all.
- Failures cross this module only as stable codes. Router replies, passwords and private keys are never put into an exception.

The exception: a router whose api-ssl has no certificate can only be reached over an ANONYMOUS Diffie-Hellman channel (MikroTik's documented behaviour). That channel is
encrypted but does not identify the router, so a verifying client refuses it, as this module does. ``anonymous_tls_offered`` (no credential, no API word) tells whether a
router offers it, and ``open_anonymous_session`` exists ONLY for the Owner's explicitly authorized one-time certificate bootstrap (ng.wireguard.api_bootstrap). Nothing else may
call it; no connection ever falls back to it by itself.
"""

import hashlib
import hmac
import socket
import ssl
from contextlib import contextmanager

DEFAULT_PORT = 8729
MAX_WORD = 1024 * 1024
MAX_WORDS = 100_000
MAX_ROWS = 20_000


class ApiError(ValueError):
    """A stable error code (the message is the code)."""


def normalize_fingerprint(value: str) -> str:
    cleaned = (value or "").replace(":", "").replace(" ", "").strip().lower()
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise ApiError("tls_fingerprint_invalid")
    return cleaned


def display_fingerprint(hex_value: str) -> str:
    return ":".join(hex_value[i:i + 2] for i in range(0, 64, 2)).upper()


# ---- the wire format -------------------------------------------------------------------------------------------------

def encode_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return (n | 0x8000).to_bytes(2, "big")
    if n < 0x200000:
        return (n | 0xC00000).to_bytes(3, "big")
    if n < 0x10000000:
        return (n | 0xE0000000).to_bytes(4, "big")
    return b"\xf0" + n.to_bytes(4, "big")


def encode_sentence(words: list[str]) -> bytes:
    out = bytearray()
    for word in words:
        data = word.encode("utf-8")
        out += encode_length(len(data)) + data
    return bytes(out) + b"\x00"


def read_length(read) -> int:
    first = read(1)[0]
    if first < 0x80:
        return first
    if first < 0xC0:
        return ((first & 0x3F) << 8) | read(1)[0]
    if first < 0xE0:
        rest = read(2)
        return ((first & 0x1F) << 16) | (rest[0] << 8) | rest[1]
    if first < 0xF0:
        rest = read(3)
        return ((first & 0x0F) << 24) | (rest[0] << 16) | (rest[1] << 8) | rest[2]
    if first == 0xF0:
        return int.from_bytes(read(4), "big")
    raise ApiError("api_protocol_error")


def read_sentence(read) -> list[str]:
    words = []
    while True:
        length = read_length(read)
        if length == 0:
            return words
        if length > MAX_WORD or len(words) >= MAX_WORDS:
            raise ApiError("api_protocol_error")
        words.append(read(length).decode("utf-8", "replace"))


# ---- one authenticated session ---------------------------------------------------------------------------------------

class Session:
    def __init__(self, sock):
        self.sock = sock
        self.last_done: dict = {}                                  # the attributes of the last `!done` (a pre-6.43 login answers with `ret`)

    def _read(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ApiError("router_unreachable")
            buf += chunk
        return bytes(buf)

    def talk(self, words: list[str]) -> list[dict]:
        """Send one command, collect its `!re` rows. A `!trap` is a refusal by the router; the reason stays inside this module."""
        self.sock.sendall(encode_sentence(words))
        rows: list[dict] = []
        trapped = False
        trap_text = ""
        while True:
            sentence = read_sentence(self._read)
            if not sentence:
                continue
            kind = sentence[0]
            if kind == "!re":
                if len(rows) >= MAX_ROWS:
                    raise ApiError("api_protocol_error")
                rows.append(_attributes(sentence[1:]))
            elif kind == "!done":
                self.last_done = _attributes(sentence[1:])
                break
            elif kind == "!trap":
                trapped = True
                trap_text = _attributes(sentence[1:]).get("message", "").lower()
            elif kind == "!fatal":
                raise ApiError("router_command_failed")
        if trapped:
            # The router's own words stay in this function. Two facts leave it as flags, because callers need to tell "you may not" from "no such item".
            error = ApiError("router_command_failed")
            error.permission = "not enough permissions" in trap_text
            error.missing = "no such item" in trap_text or "invalid internal item number" in trap_text
            error.router_text = trap_text[:200]                    # the router's own one-line reason, for the certificate bootstrap's diagnosis only (never a login reply)
            raise error
        return rows

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _attributes(words: list[str]) -> dict:
    row = {}
    for word in words:
        if word.startswith("="):
            key, _, value = word[1:].partition("=")
            row[key] = value
    return row


# ---- connecting ------------------------------------------------------------------------------------------------------

def _tls_context(mode: str) -> ssl.SSLContext:
    if mode == "verify":
        context = ssl.create_default_context()                      # CA chain and host name are checked
    elif mode == "pin":
        # The certificate is checked against the Owner's pinned fingerprint right after the handshake and before any credential is
        # sent (see `_connect`). The chain is not checked because a RouterOS certificate is normally self-signed.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        raise ApiError("tls_mode_invalid")
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def _wrap(host: str, port: int, mode: str, timeout: float, context: ssl.SSLContext | None = None):
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except ConnectionRefusedError:
        raise ApiError("api_port_closed") from None
    except (socket.timeout, TimeoutError):
        raise ApiError("router_unreachable") from None
    except OSError:
        raise ApiError("router_unreachable") from None
    try:
        raw.settimeout(timeout)
        return (context or _tls_context(mode)).wrap_socket(raw, server_hostname=host if mode == "verify" else None)
    except ssl.SSLCertVerificationError:
        raw.close()
        raise ApiError("tls_certificate_untrusted") from None
    except ssl.SSLError:
        raw.close()
        raise ApiError("tls_handshake_failed") from None
    except (socket.timeout, TimeoutError, OSError):
        raw.close()
        raise ApiError("router_unreachable") from None


def certificate_fingerprint(sock) -> str:
    return hashlib.sha256(sock.getpeercert(binary_form=True) or b"").hexdigest()


def fetch_certificate(host: str, port: int = DEFAULT_PORT, timeout: float = 10.0) -> dict:
    """Read the certificate the router presents so the Owner can review it. No credential is sent and nothing is authenticated."""
    sock = _wrap(host, port, "pin", timeout)
    try:
        der = sock.getpeercert(binary_form=True) or b""
        protocol = sock.version()
    finally:
        sock.close()
    if not der:
        raise ApiError("tls_handshake_failed")
    fingerprint = hashlib.sha256(der).hexdigest()
    info = {"fingerprint": fingerprint, "fingerprint_display": display_fingerprint(fingerprint), "fingerprint_sha1": hashlib.sha1(der).hexdigest(), "tls_version": protocol or "",
            "subject": "", "issuer": "", "not_before": "", "not_after": "", "san": [], "self_signed": None, "expired": None}
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID, NameOID
        from datetime import datetime, timezone
        cert = x509.load_der_x509_certificate(der)
        common = lambda name: next((a.value for a in name.get_attributes_for_oid(NameOID.COMMON_NAME)), "")
        info.update(subject=common(cert.subject), issuer=common(cert.issuer), self_signed=cert.subject == cert.issuer,
                    not_before=cert.not_valid_before_utc.isoformat(), not_after=cert.not_valid_after_utc.isoformat(),
                    expired=cert.not_valid_after_utc < datetime.now(timezone.utc))
        try:
            san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
            info["san"] = [str(v.value) for v in san][:16]
        except x509.ExtensionNotFound:
            pass
    except Exception:                                                # descriptive fields are optional; the fingerprint is what is pinned
        pass
    return info


def open_session(host: str, port: int, user: str, password: str, mode: str = "pin", fingerprint: str = "",
                 timeout: float = 10.0, retries: int = 2, context: ssl.SSLContext | None = None) -> Session:
    """Connect, check the certificate, and only then log in. Transient connection failures are retried; a refusal never is."""
    wanted = normalize_fingerprint(fingerprint) if mode == "pin" else ""
    if mode == "pin" and not wanted:
        raise ApiError("tls_fingerprint_required")
    last: ApiError | None = None
    for attempt in range(max(1, retries) + 1):
        try:
            sock = _wrap(host, port, mode, timeout, context)
        except ApiError as exc:
            last = exc
            if str(exc) in {"router_unreachable"} and attempt < retries:
                continue
            raise
        if mode == "pin" and not hmac.compare_digest(certificate_fingerprint(sock), wanted):
            sock.close()
            raise ApiError("tls_pin_mismatch")              # nothing, least of all the password, has been sent
        session = Session(sock)
        try:
            session.talk(["/login", "=name=" + user, "=password=" + password])
        except ApiError:
            session.close()
            raise ApiError("api_login_failed") from None
        if session.last_done.get("ret"):
            # RouterOS before 6.43 answers a plain login with a challenge instead of logging in. That login is not supported here; say so rather than pretend.
            session.close()
            raise ApiError("api_login_unsupported")
        return session
    raise last or ApiError("router_unreachable")


@contextmanager
def session(*args, **kwargs):
    opened = open_session(*args, **kwargs)
    try:
        yield opened
    finally:
        opened.close()


# ---- the one explicit exception: anonymous TLS, only for the Owner-authorized bootstrap ------------------------------------

ANONYMOUS_CIPHERS = "ADH:@SECLEVEL=0"


def _anonymous_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE                           # there is no certificate to verify: that is the whole limitation
    context.maximum_version = ssl.TLSVersion.TLSv1_2              # anonymous suites do not exist in TLS 1.3
    context.set_ciphers(ANONYMOUS_CIPHERS)                        # ONLY anonymous suites: this context can never complete a certificate-based handshake
    return context


def anonymous_tls_offered(host: str, port: int = DEFAULT_PORT, timeout: float = 10.0) -> bool:
    """Diagnostic only: does this port complete an anonymous-DH handshake? Sends no credential and no API word, then closes. True means api-ssl has no certificate."""
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return False
    try:
        raw.settimeout(timeout)
        wrapped = _anonymous_context().wrap_socket(raw, server_hostname=None)
        return "ADH" in (wrapped.cipher() or ("",))[0] and not wrapped.getpeercert(binary_form=True)
    except (ssl.SSLError, OSError, ValueError):
        return False
    finally:
        try:
            raw.close()
        except OSError:
            pass


def open_anonymous_session(host: str, port: int, user: str, password: str, timeout: float = 10.0) -> Session:
    """Log in over the anonymous channel. The router is NOT authenticated here: only the Owner's explicit, one-time bootstrap may call this."""
    sock = _wrap(host, port, "anonymous", timeout, _anonymous_context())
    session = Session(sock)
    try:
        session.talk(["/login", "=name=" + user, "=password=" + password])
    except ApiError:
        session.close()
        raise ApiError("api_login_failed") from None
    if session.last_done.get("ret"):
        session.close()
        raise ApiError("api_login_unsupported")
    return session
