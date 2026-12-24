"""Owner-uploaded OpenVPN profile: parsing, validation and the pieces the customer app is given.

The Owner uploads a COMPLETE, existing `.ovpn` (nothing is generated here, no certificate is invented, no setting is changed). The file is read
exactly the way the Android app reads it, so a profile that is accepted here is a profile the app will also accept; a profile the app would refuse
is refused here, with the line number and the DIRECTIVE name, before any customer can receive it:

* the directive allow-list and the inline blocks are the Android composer's (`OpenVpnConfigComposer.SAFE_DIRECTIVES` / `INLINE_BLOCKS`);
  scripts, plugins, a management port, file references and credentials in the file are refused, never silently stripped;
* `remote` lines become the endpoints the app tries (the app's composer takes remotes from the endpoint list, not from the directive list);
* a bare `auth-user-pass` is required (the customer's own login is supplied at connection time), a `<ca>` block is required;
* the certificates and keys are parsed: an unreadable, expired or mismatched one is refused, an encrypted private key is refused (the app cannot ask
  for a passphrase). Public facts (fingerprints, expiry) are reported; key material is never part of any report, log line or error message.

An error names the line and the directive, never a value.
"""

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

MAX_BYTES = 512 * 1024
MAX_LINES = 20_000
MAX_REMOTES = 32
MAX_ISSUES = 40

# Mirrors net.vipserver.vpnplus.profile.OpenVpnConfigComposer (the Android app's contract).
SAFE_DIRECTIVES = frozenset({
    "client", "tls-client", "dev", "nobind", "persist-key", "persist-tun", "remote-cert-tls", "verify-x509-name",
    "cipher", "data-ciphers", "data-ciphers-fallback", "auth", "auth-nocache", "auth-user-pass", "verb", "mute",
    "resolv-retry", "connect-timeout", "connect-retry", "connect-retry-max", "tls-version-min", "key-direction",
    "tun-mtu", "mssfix", "explicit-exit-notify", "redirect-gateway", "route", "route-ipv6", "dhcp-option", "pull", "float",
    "reneg-sec", "proto", "remote-random", "remote-random-hostname", "keepalive", "ping", "ping-restart", "comp-lzo", "compress",
})
INLINE_BLOCKS = frozenset({"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"})

HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_BLOCK = re.compile(r"^<([A-Za-z0-9-]+)>$")
_ARG_BAD = set("\"'\\\n\r\x00")
_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
_PRIVATE_KEY = re.compile(r"-----BEGIN ((?:RSA |EC |DSA )?PRIVATE KEY|ENCRYPTED PRIVATE KEY)-----")
_STATIC_KEY = ("-----BEGIN OpenVPN Static key V1-----", "-----BEGIN OpenVPN tls-crypt-v2 client key-----")

# Text of each code is in the panel's translation table (`e_<code>`); `detail` carries the directive or block name where one applies.
EXPIRY_WARNING = timedelta(days=30)


@dataclass
class Issue:
    code: str
    line: int | None = None
    detail: str | None = None

    def as_dict(self) -> dict:
        return {"code": self.code, "line": self.line, "detail": self.detail}


class ProfileRejected(ValueError):
    """The upload was refused. `issues` lists everything wrong (bounded), each with a code, a line and a directive name, and no values."""

    def __init__(self, issues: list[Issue]):
        self.issues = issues
        super().__init__(issues[0].code if issues else "openvpn_profile_invalid")


@dataclass
class Parsed:
    directives: list[list[str]]
    inline: dict[str, str]
    remotes: list[dict]
    sha256: str
    size_bytes: int
    facts: dict = field(default_factory=dict)
    warnings: list[Issue] = field(default_factory=list)

    def template(self) -> dict:
        """The shape the customer-app profile endpoint already delivers (`{"directives", "inline"}`); remotes travel as endpoints."""
        return {"directives": self.directives, "inline": self.inline}

    def report(self) -> dict:
        """Everything the Owner may see: no inline block content, no value of any directive."""
        return {"ok": True, "remotes": self.remotes, "sha256": self.sha256, "size_bytes": self.size_bytes,
                "directives": sorted({row[0] for row in self.directives}), "blocks": sorted(self.inline),
                "facts": self.facts, "warnings": [w.as_dict() for w in self.warnings]}


def endpoint_id(host: str, port: int, transport: str) -> str:
    """Stable per endpoint, so a phone that remembers the endpoint that worked keeps it across a refresh and forgets it when the Owner removes it."""
    return "e" + hashlib.sha256(f"{transport}|{host}|{port}".encode()).hexdigest()[:12]


def endpoints_of(remotes: list[dict]) -> list[dict]:
    return [{"id": endpoint_id(r["hostname"], r["port"], r["transport"]), "hostname": r["hostname"], "port": r["port"],
             "transport": r["transport"], "priority": index, "enabled": True, "label": f'{r["hostname"]}:{r["port"]}'[:64]}
            for index, r in enumerate(remotes)]


def parse_profile(raw: bytes, now: datetime | None = None) -> Parsed:
    """Validate a complete `.ovpn`. Raises ProfileRejected with every problem found, or returns what to store and deliver."""
    now = now or datetime.now(timezone.utc)
    issues: list[Issue] = []

    def bad(code, line=None, detail=None):
        if len(issues) < MAX_ISSUES:
            issues.append(Issue(code, line, detail))

    if not isinstance(raw, (bytes, bytearray)) or not raw.strip():
        raise ProfileRejected([Issue("openvpn_profile_empty")])
    if len(raw) > MAX_BYTES:
        raise ProfileRejected([Issue("openvpn_profile_too_large")])
    if b"\x00" in raw:
        raise ProfileRejected([Issue("openvpn_profile_not_text")])
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ProfileRejected([Issue("openvpn_profile_not_text")]) from None
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    if len(lines) > MAX_LINES:
        raise ProfileRejected([Issue("openvpn_profile_too_many_lines")])

    directives: list[list[str]] = []
    inline: dict[str, str] = {}
    remote_lines: list[tuple[int, list[str]]] = []
    protos: list[str] = []
    default_transport = "udp"
    i = 0
    while i < len(lines):
        number = i + 1
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("<"):
            match = _BLOCK.match(line)
            if match is None:
                bad("openvpn_bad_block", number)
                continue
            name = match.group(1)
            allowed = name in INLINE_BLOCKS
            body, closed = [], False
            while i < len(lines):
                current = lines[i]
                i += 1
                if current.strip() == f"</{name}>":
                    closed = True
                    break
                if current.strip().startswith("<"):
                    bad("openvpn_bad_block", i, name)
                    break
                body.append(current.rstrip())
            if not closed:
                bad("openvpn_unterminated_block", number, name)
                continue
            if not allowed:
                bad("openvpn_block_not_allowed", number, name)      # includes an inline <auth-user-pass>: credentials never belong to the shared file
                continue
            if name in inline:
                bad("openvpn_duplicate_block", number, name)
                continue
            inline[name] = "\n".join(body).strip("\n")
            continue
        tokens = line.split()
        name = tokens[0]
        if name == "remote":
            remote_lines.append((number, tokens))
        elif name == "proto":
            if len(tokens) != 2 or not (tokens[1].startswith("tcp") or tokens[1].startswith("udp")):
                bad("openvpn_bad_directive", number, "proto")
            else:
                transport = "tcp" if tokens[1].startswith("tcp") else "udp"
                protos.append(transport)
                default_transport = transport
                directives.append(["proto", transport])
        elif name == "auth-user-pass":
            if len(tokens) != 1:
                bad("openvpn_auth_user_pass_file", number, name)      # a path would be a reference to a local file
            else:
                directives.append(["auth-user-pass"])
        elif name not in SAFE_DIRECTIVES:
            bad("openvpn_directive_not_allowed", number, name)
        else:
            if any(not arg or len(arg) > 512 or any(c in _ARG_BAD for c in arg) or not arg.isascii() or not arg.isprintable() for arg in tokens):
                bad("openvpn_unsafe_argument", number, name)          # the app's composer would refuse this at connection time
            else:
                directives.append(tokens)
    if len(set(protos)) > 1:
        bad("openvpn_conflicting_proto", None, "proto")

    remotes: list[dict] = []
    seen = set()
    for number, tokens in remote_lines:
        if len(tokens) < 2 or len(tokens) > 4:
            bad("openvpn_bad_directive", number, "remote")
            continue
        host = tokens[1]
        if not HOST.fullmatch(host):
            bad("openvpn_remote_host_invalid", number, "remote")      # IPv6 literals are not supported by the customer app's endpoint list
            continue
        try:
            port = int(tokens[2]) if len(tokens) >= 3 else 1194
        except ValueError:
            bad("openvpn_bad_directive", number, "remote")
            continue
        if not 1 <= port <= 65535:
            bad("openvpn_remote_port_invalid", number, "remote")
            continue
        if len(tokens) == 4:
            if not (tokens[3].startswith("tcp") or tokens[3].startswith("udp")):
                bad("openvpn_bad_directive", number, "remote")
                continue
            transport = "tcp" if tokens[3].startswith("tcp") else "udp"
        else:
            transport = default_transport
        key = (host.lower(), port, transport)
        if key in seen:
            continue                                                  # the same endpoint listed twice is one endpoint
        seen.add(key)
        remotes.append({"hostname": host.lower(), "port": port, "transport": transport})
    if not remote_lines:
        bad("no_openvpn_endpoint")
    if len(remotes) > MAX_REMOTES:
        bad("openvpn_too_many_remotes", None, str(MAX_REMOTES))
    if ["auth-user-pass"] not in directives:
        bad("openvpn_profile_without_auth_user_pass")
    if "ca" not in inline:
        bad("openvpn_profile_without_ca")

    facts, warnings = _inspect_blocks(inline, now, bad)
    if not any(row[0] in ("remote-cert-tls", "verify-x509-name") for row in directives):
        warnings.append(Issue("openvpn_warn_no_server_check", None, "remote-cert-tls"))
    if issues:
        raise ProfileRejected(issues)
    facts["directive_count"] = len(directives)
    facts["transports"] = sorted({r["transport"] for r in remotes})
    return Parsed(directives=directives, inline=inline, remotes=remotes, sha256=hashlib.sha256(bytes(raw)).hexdigest(),
                  size_bytes=len(raw), facts=facts, warnings=warnings)


def _inspect_blocks(inline: dict[str, str], now: datetime, bad) -> tuple[dict, list[Issue]]:
    """Parse the certificates and keys with a real X.509 / key parser. Reports public facts only."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    facts: dict = {}
    warnings: list[Issue] = []

    def certs(block: str, label: str):
        found = _PEM_CERT.findall(inline.get(block, ""))
        parsed = []
        for pem in found:
            try:
                parsed.append(x509.load_pem_x509_certificate(pem.encode()))
            except ValueError:
                bad("openvpn_certificate_unreadable", None, label)
        if inline.get(block) and not found:
            bad("openvpn_certificate_unreadable", None, label)
        return parsed

    def describe(cert) -> dict:
        return {"sha256": cert.fingerprint(hashes.SHA256()).hex(), "subject": _subject(cert),
                "not_after": _naive_utc(cert.not_valid_after_utc).isoformat() + "Z"}

    ca_list = certs("ca", "ca") if "ca" in inline else []
    if "ca" in inline and not ca_list:
        bad("openvpn_certificate_unreadable", None, "ca")
    live_ca = [c for c in ca_list if _active(c, now)]
    if ca_list and not live_ca:
        bad("openvpn_ca_expired", None, "ca")                       # nothing in the bundle can validate a server today
    elif len(live_ca) < len(ca_list):
        warnings.append(Issue("openvpn_warn_ca_partly_expired", None, "ca"))
    for c in live_ca:
        if _soon(c, now):
            warnings.append(Issue("openvpn_warn_ca_expires_soon", None, "ca"))
            break
    facts["ca"] = [describe(c) for c in ca_list]

    client = certs("cert", "cert") if "cert" in inline else []
    if bool(inline.get("cert")) != bool(inline.get("key")):
        bad("openvpn_cert_without_key" if inline.get("cert") else "openvpn_key_without_cert", None, "cert")
    if client:
        leaf = client[0]
        if not _active(leaf, now):
            bad("openvpn_client_certificate_expired", None, "cert")
        elif _soon(leaf, now):
            warnings.append(Issue("openvpn_warn_client_expires_soon", None, "cert"))
        facts["client_certificate"] = describe(leaf)
        if live_ca and not any(_issued_by(leaf, ca) for ca in ca_list):
            warnings.append(Issue("openvpn_warn_cert_not_from_ca", None, "cert"))
    key_text = inline.get("key", "")
    if key_text:
        match = _PRIVATE_KEY.search(key_text)
        if match is None:
            bad("openvpn_key_unreadable", None, "key")
        elif match.group(1) == "ENCRYPTED PRIVATE KEY" or "Proc-Type: 4,ENCRYPTED" in key_text:
            bad("openvpn_key_encrypted", None, "key")                # the app cannot ask the customer for a passphrase
        else:
            try:
                private = load_pem_private_key(key_text.encode(), password=None)
            except (ValueError, TypeError):
                bad("openvpn_key_unreadable", None, "key")
            else:
                if client:
                    pub = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                    if pub(private.public_key()) != pub(client[0].public_key()):
                        bad("openvpn_key_mismatch", None, "key")
    for block in ("tls-auth", "tls-crypt", "tls-crypt-v2"):
        if block in inline and not any(marker in inline[block] for marker in _STATIC_KEY):
            bad("openvpn_static_key_unreadable", None, block)
    facts["tls_auth"] = next((b for b in ("tls-crypt-v2", "tls-crypt", "tls-auth") if b in inline), None)
    return facts, warnings


def _subject(cert) -> str:
    from cryptography import x509
    names = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return (names[0].value if names else "")[:128]


def _naive_utc(value: datetime) -> datetime:
    return value.astimezone(timezone.utc).replace(tzinfo=None) if value.tzinfo else value


def _active(cert, now: datetime) -> bool:
    return cert.not_valid_before_utc <= now <= cert.not_valid_after_utc


def _soon(cert, now: datetime) -> bool:
    return cert.not_valid_after_utc - now < EXPIRY_WARNING


def _issued_by(cert, ca) -> bool:
    try:
        cert.verify_directly_issued_by(ca)
        return True
    except Exception:                                                  # wrong issuer, unsupported algorithm: either way not this CA
        return False
