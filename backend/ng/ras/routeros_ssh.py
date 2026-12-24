"""Password SSH to a RouterOS, used ONLY by the one-time secure API-SSL setup (ng.ras.api_setup). It uses the system OpenSSH client: no new dependency.

The rules, all enforced here:

* **The router's SSH identity is pinned before any password is sent.** ``probe_host_key`` learns the key the router presents WITHOUT authenticating (a private
  temporary known_hosts, no password, no key). The Owner confirms its fingerprint once. Every later connection writes exactly that key into a fresh known_hosts and runs
  with ``StrictHostKeyChecking=yes`` and ``HostKeyAlgorithms`` limited to that key's type, so any other key fails the connection before authentication.
* **The password never appears in a command line or a log.** It travels in the environment of the one ssh child, handed to ``SSH_ASKPASS`` (a static helper that prints it
  only for a password prompt). The child gets a minimal environment of its own.
* **Only these commands can be sent** (``check_command``): reads of the router version, identity, the api-ssl service and the certificate list; creating, signing and
  removing a certificate whose name starts with ``acctplus-api-ssl``; and binding or enabling the api-ssl service. There is no generic command door.
* **Legacy algorithms are opt-in per router.** RouterOS 6 may offer only ``ssh-rsa`` (SHA-1) and an older key exchange, which current OpenSSH refuses by default. They are
  tried only after the modern defaults fail with a negotiation error, and the key shown to the Owner carries ``legacy=True`` so the choice is visible.
* Failures leave this module as stable codes. Router output and stderr are cleaned of control characters, truncated, and never include the password.
"""

import base64
import hashlib
import ipaddress
import os
import re
import stat
import subprocess
import tempfile
from dataclasses import dataclass, field

DEFAULT_PORT = 22
# the only certificates this setup may create, sign or remove: its CA ("acctplus-api-ca") and its server certificate ("acctplus-api-ssl"), with the numbered or underscore suffix
# that a free-name search or RouterOS itself may add to a name
OWNED_CA = re.compile(r"^acctplus-api-ca(?:[-_][1-9][0-9]?)?$")
OWNED_SERVER = re.compile(r"^acctplus-api-ssl(?:[-_][1-9][0-9]?)?$")
OWNED_NAME = re.compile(r"^acctplus-api-(?:ca|ssl)(?:[-_][1-9][0-9]?)?$")
_SAFE_NAME = re.compile(r"^[A-Za-z0-9_.@ -]{1,64}$")                       # a certificate name read from the router (to bind it back)
_COMMON_NAME = re.compile(r"^[A-Za-z0-9.-]{1,64}$")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-_]")
_ERROR_MARKERS = ("failure:", "no such item", "bad command name", "expected end of command", "syntax error", "not enough permissions", "invalid value",
                  "invalid internal item number", "unknown parameter", "input does not match", "no such command")
API_SSL_PROPERTIES = ("disabled", "port", "certificate", "address", "tls-version")
KEY_USAGE = "digital-signature,key-encipherment,tls-server"
KEY_USAGE_CA = "key-cert-sign,crl-sign"
DAYS_VALID = 3650
DAYS_VALID_CA = 3660                                        # the CA outlives the server certificate it signs
LEGACY_OPTIONS = ("-o", "KexAlgorithms=+diffie-hellman-group14-sha1,diffie-hellman-group-exchange-sha1", "-o", "HostKeyAlgorithms=+ssh-rsa")      # an explicit HostKeyAlgorithms given earlier wins


class SshError(ValueError):
    """A stable code in the message; ``detail`` is a short cleaned note for the Owner (never the password)."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.detail = detail


@dataclass(frozen=True)
class HostKey:
    algorithm: str                 # ssh-rsa, ecdsa-sha2-nistp256, ssh-ed25519 ...
    blob: str                      # the base64 public key, as in known_hosts
    fingerprint: str               # SHA256:... as ssh-keygen -l prints it
    legacy: bool = False           # the router only negotiates with the older algorithms

    def known_hosts_line(self, host: str, port: int) -> str:
        label = host if port == DEFAULT_PORT else f"[{host}]:{port}"
        return f"{label} {self.algorithm} {self.blob}\n"

    def public(self) -> dict:
        return {"algorithm": self.algorithm, "fingerprint": self.fingerprint, "legacy": self.legacy}


def fingerprint_of(blob_b64: str) -> str:
    raw = base64.b64decode(blob_b64.encode(), validate=True)
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def clean(text: str, limit: int = 4000) -> str:
    text = _ANSI.sub("", text or "").replace("\r", "")
    return "".join(ch for ch in text if ch == "\n" or ch == "\t" or ch >= " ")[:limit]


# ---- the commands: built here, checked here, sent nowhere else -------------------------------------------------------------

def _name(value: str) -> str:
    if not _SAFE_NAME.fullmatch(value or ""):
        raise SshError("command_not_allowed")
    return value


def owned_name(value: str) -> str:
    if not OWNED_NAME.fullmatch(value or ""):
        raise SshError("command_not_allowed")
    return value


def cmd_version() -> str:
    return ":put [/system resource get version]"


def cmd_identity() -> str:
    return ":put [/system identity get name]"


def cmd_service(prop: str) -> str:
    if prop not in API_SSL_PROPERTIES:
        raise SshError("command_not_allowed")
    return f':put [/ip service get [find name="api-ssl"] {prop}]'


def _certificate_loop(prefix: str) -> str:
    fields = (("n", "name"), ("c", "common-name"), ("f", "fingerprint"), ("a", "invalid-after"), ("p", "private-key"), ("u", "authority"))
    locals_ = " ".join(f':local {v} ""; :do {{:set {v} [:tostr [/certificate get $i {p}]]}} on-error={{}};' for v, p in fields)
    return f':foreach i in=[/certificate find] do={{{locals_} :put ("{prefix}" . $n . "|" . $c . "|" . $f . "|" . $a . "|" . $p . "|" . $u)}}'


def cmd_certificates() -> str:
    """One line per certificate: name|common-name|fingerprint|invalid-after|private-key|authority. A property this RouterOS version does not have reads as empty instead of failing the listing."""
    return _certificate_loop("")


def cmd_inspect() -> str:
    """Everything the plan needs in ONE login: version, identity, the api-ssl service and the certificates, each value on a line of its own with a one-letter prefix.
    An optional property this RouterOS version lacks reads as empty; a missing api-ssl entry fails the whole command (reported as api_ssl_missing)."""
    service = '[/ip service get [find name="api-ssl"] {}]'
    parts = [':put ("V|" . [/system resource get version])', ':put ("I|" . [/system identity get name])',
             ':put ("D|" . [:tostr ' + service.format("disabled") + '])', ':put ("P|" . [:tostr ' + service.format("port") + '])', ':put ("C|" . [:tostr ' + service.format("certificate") + '])',
             ':local a ""', ':do {:set a [:tostr ' + service.format("address") + ']} on-error={}', ':put ("A|" . $a)',
             ':local t ""', ':do {:set t [:tostr ' + service.format("tls-version") + ']} on-error={}', ':put ("T|" . $t)',
             _certificate_loop("K|")]
    return "; ".join(parts)


def cmd_fingerprint(name: str) -> str:
    return f':put [/certificate get [find name="{_name(name)}"] fingerprint]'


def owned_ca_name(value: str) -> str:
    if not OWNED_CA.fullmatch(value or ""):
        raise SshError("command_not_allowed")
    return value


def owned_server_name(value: str) -> str:
    if not OWNED_SERVER.fullmatch(value or ""):
        raise SshError("command_not_allowed")
    return value


def cmd_add_ca(name: str) -> str:
    """The CA template: RouterOS 6 signs a server certificate only with a CA, so this setup makes its own (self-signed, never used for anything else)."""
    name = owned_ca_name(name)
    return f"/certificate add name={name} common-name={name} key-usage={KEY_USAGE_CA} days-valid={DAYS_VALID_CA}"


def cmd_sign_ca(name: str) -> str:
    return f"/certificate sign {owned_ca_name(name)}"


def cmd_add_certificate(name: str, host: str) -> str:
    """The server template for api-ssl, for this management IP (common name and subject alternative name)."""
    try:
        address = str(ipaddress.IPv4Address(host))
    except ValueError:
        raise SshError("command_not_allowed") from None
    if address != host:
        raise SshError("command_not_allowed")
    return f"/certificate add name={owned_server_name(name)} common-name={address} subject-alt-name=IP:{address} key-usage={KEY_USAGE} days-valid={DAYS_VALID}"


def cmd_sign_certificate(name: str, ca: str) -> str:
    """Sign the server certificate WITH the CA (RouterOS 6.49 answers `failure: CA not found` to a server certificate signed with no CA)."""
    return f"/certificate sign {owned_server_name(name)} ca={owned_ca_name(ca)}"


def cmd_bind(certificate: str) -> str:
    """Bind a certificate to api-ssl: ``none`` or a certificate name (a previous binding being restored may have any safe name)."""
    if certificate == "none":
        return "/ip service set api-ssl certificate=none"
    return f'/ip service set api-ssl certificate="{_name(certificate)}"'


def cmd_enable(enabled: bool) -> str:
    return f"/ip service set api-ssl disabled={'no' if enabled else 'yes'}"


def cmd_remove_certificate(name: str) -> str:
    return f'/certificate remove [find name="{owned_name(name)}"]'


_ALLOWED = (
    re.compile(r"^:put \[/system resource get version\]$"),
    re.compile(r"^:put \[/system identity get name\]$"),
    re.compile(r'^:put \[/ip service get \[find name="api-ssl"\] (?:disabled|port|certificate|address|tls-version)\]$'),
    re.compile(r"^" + re.escape(cmd_certificates()) + r"$"),
    re.compile(r"^" + re.escape(cmd_inspect()) + r"$"),
    re.compile(r'^:put \[/certificate get \[find name="[A-Za-z0-9_.@ -]{1,64}"\] fingerprint\]$'),
    re.compile(r"^/certificate add name=acctplus-api-ca(?:[-_][1-9][0-9]?)? common-name=acctplus-api-ca(?:[-_][1-9][0-9]?)? key-usage=" + re.escape(KEY_USAGE_CA) + r" days-valid=" + str(DAYS_VALID_CA) + r"$"),
    re.compile(r"^/certificate sign acctplus-api-ca(?:[-_][1-9][0-9]?)?$"),
    re.compile(r"^/certificate add name=acctplus-api-ssl(?:[-_][1-9][0-9]?)? common-name=(?:[0-9]{1,3}\.){3}[0-9]{1,3} subject-alt-name=IP:(?:[0-9]{1,3}\.){3}[0-9]{1,3} key-usage=" + re.escape(KEY_USAGE) + r" days-valid=" + str(DAYS_VALID) + r"$"),
    re.compile(r"^/certificate sign acctplus-api-ssl(?:[-_][1-9][0-9]?)? ca=acctplus-api-ca(?:[-_][1-9][0-9]?)?$"),
    re.compile(r'^/ip service set api-ssl certificate=(?:none|"[A-Za-z0-9_.@ -]{1,64}")$'),
    re.compile(r"^/ip service set api-ssl disabled=(?:no|yes)$"),
    re.compile(r'^/certificate remove \[find name="acctplus-api-(?:ca|ssl)(?:[-_][1-9][0-9]?)?"\]$'),
)


def check_command(command: str) -> None:
    if not isinstance(command, str) or "\n" in command or "\r" in command or not any(rule.fullmatch(command) for rule in _ALLOWED):
        raise SshError("command_not_allowed")


# ---- reading what the router said -------------------------------------------------------------------------------------------

def parse_certificates(output: str) -> list[dict]:
    """Rows of the certificate listing. The two flags (private key, authority) read "true", "false" or "" when this RouterOS does not say."""
    rows = []
    for line in clean(output).splitlines():
        parts = line.strip().split("|")
        if len(parts) in (4, 6) and parts[0]:
            flags = [value.strip().lower() for value in parts[4:6]] if len(parts) == 6 else ["", ""]
            rows.append({"name": parts[0], "common_name": parts[1], "fingerprint": parts[2].strip().lower(), "invalid_after": parts[3], "private_key": flags[0], "authority": flags[1]})
    return rows


def parse_inspect(output: str) -> dict:
    """The answer to cmd_inspect(): {"version", "identity", "service": {...}, "certificates": [...]}. Anything missing means the router did not answer as expected."""
    values, certs = {}, []
    for line in clean(output).splitlines():
        line = line.strip()
        if line.startswith("K|"):
            certs += parse_certificates(line[2:])
        elif len(line) > 1 and line[1] == "|" and line[0] in "VIDPCAT":
            values[line[0]] = line[2:].strip()
    if not all(key in values for key in "VIDPC"):
        raise SshError("router_command_failed", router_error(output) or "unexpected output")
    certificate = values["C"] if values["C"] not in {"", "nil"} else "none"
    return {"version": values["V"], "identity": values["I"], "certificates": certs,
            "service": {"disabled": values["D"], "port": values["P"], "certificate": certificate, "address": values.get("A", ""), "tls-version": values.get("T", "")}}


def first_value(output: str) -> str:
    lines = [line.strip() for line in clean(output).splitlines() if line.strip()]
    return lines[-1] if lines else ""


def router_error(output: str) -> str:
    """The first line of a RouterOS error message, or "" when the output is not one. Errors arrive in the output (the exit status is not reliable)."""
    for line in clean(output).splitlines():
        low = line.lower()
        if any(marker in low for marker in _ERROR_MARKERS):
            return line.strip()[:200]
    return ""


# ---- the ssh client -----------------------------------------------------------------------------------------------------------

_NEGOTIATION = ("no matching host key type", "no matching key exchange", "no matching cipher", "no matching mac", "unable to negotiate")


def classify(stderr: str) -> SshError:
    low = (stderr or "").lower()
    offer = re.search(r"their offer: ([^\n]+)", stderr or "", re.I)
    note = clean(offer.group(1))[:200] if offer else ""
    if "connection refused" in low:
        return SshError("ssh_port_closed")
    if any(text in low for text in ("timed out", "no route to host", "network is unreachable", "could not resolve")):
        return SshError("ssh_unreachable")
    if "host key verification failed" in low or "remote host identification has changed" in low or "host key for" in low and "changed" in low:
        return SshError("ssh_host_key_mismatch")
    if any(text in low for text in _NEGOTIATION):
        return SshError("ssh_algorithms", note)
    if "permission denied" in low:
        return SshError("ssh_auth_failed")
    if "connection closed" in low or "connection reset" in low or "broken pipe" in low:
        return SshError("ssh_closed")
    return SshError("ssh_failed", clean(stderr, 200).strip().splitlines()[-1] if (stderr or "").strip() else "")


_ASKPASS = """#!/bin/sh
# Prints the password for a password prompt only, and nothing else. The secret is not in this file: it is in the environment of the one ssh child.
case "$1" in
  *assword*) printf '%s\\n' "$ACCTPLUS_SSH_PASSWORD" ;;
  *) exit 1 ;;
esac
"""


@dataclass
class SshRunner:
    binary: str = "ssh"
    connect_timeout: int = 8
    timeout: float = 25.0
    calls: list = field(default_factory=list)            # (kind, argv without secrets) of every ssh started; for tests and diagnostics

    # -- common options
    def _base(self, host: str, port: int, known_hosts: str, strict: str, algorithms: str | None, legacy: bool) -> list[str]:
        argv = [self.binary, "-F", "/dev/null", "-p", str(port), "-T",
                "-o", f"StrictHostKeyChecking={strict}", "-o", f"UserKnownHostsFile={known_hosts}", "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "UpdateHostKeys=no", "-o", "HashKnownHosts=no", "-o", f"ConnectTimeout={self.connect_timeout}", "-o", "ServerAliveInterval=5",
                "-o", "ServerAliveCountMax=3", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "IdentitiesOnly=yes",
                "-o", "LogLevel=ERROR", "-o", "CanonicalizeHostname=no"]
        if algorithms:
            argv += ["-o", f"HostKeyAlgorithms={algorithms}"]
        if legacy:
            argv += list(LEGACY_OPTIONS)
        return argv

    def _spawn(self, argv: list[str], env: dict, timeout: float) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, env=env, start_new_session=True)
        except FileNotFoundError:
            raise SshError("ssh_client_missing") from None
        except subprocess.TimeoutExpired:
            raise SshError("ssh_timeout") from None

    @staticmethod
    def _env(extra: dict | None = None) -> dict:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/"), "LANG": "C", "LC_ALL": "C"}
        env.update(extra or {})
        return env

    # -- learning the router's identity: no credential of any kind is used
    def probe_host_key(self, host: str, port: int = DEFAULT_PORT) -> HostKey:
        last: SshError | None = None
        for legacy in (False, True):
            with tempfile.TemporaryDirectory(prefix="acctplus-ssh-") as workdir:
                known = os.path.join(workdir, "known_hosts")
                argv = self._base(host, port, known, "accept-new", None, legacy) + ["-o", "BatchMode=yes", "-o", "PasswordAuthentication=no", "-o", "PubkeyAuthentication=no",
                                                                                  "-o", "NumberOfPasswordPrompts=0", "acctplus-probe@" + host, "true"]
                self.calls.append(("probe", argv))
                done = self._spawn(argv, self._env(), self.timeout)
                key = self._read_key(known)
                if key is not None:
                    return HostKey(key[0], key[1], fingerprint_of(key[1]), legacy)
                last = classify(done.stderr)
                if last.args[0] not in {"ssh_algorithms", "ssh_closed", "ssh_failed"}:
                    raise last                  # unreachable, closed port, timeout, a key that changed: more algorithms would not help
        raise last or SshError("ssh_failed")

    @staticmethod
    def _read_key(path: str) -> tuple[str, str] | None:
        try:
            with open(path, encoding="utf-8") as handle:
                for line in handle:
                    parts = line.split()
                    if len(parts) >= 3 and not line.startswith("#"):
                        fingerprint_of(parts[2])                       # it must be a well-formed key
                        return parts[1], parts[2]
        except (OSError, ValueError):
            return None
        return None

    # -- one allowlisted command, over the confirmed identity, with the password in the environment of the child only
    def run(self, host: str, port: int, user: str, password: str, key: HostKey, command: str, timeout: float | None = None) -> str:
        check_command(command)
        if not user or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", user) or not password:
            raise SshError("ssh_credentials_invalid")
        with tempfile.TemporaryDirectory(prefix="acctplus-ssh-") as workdir:
            os.chmod(workdir, stat.S_IRWXU)
            known = os.path.join(workdir, "known_hosts")
            with open(known, "w", encoding="utf-8") as handle:
                handle.write(key.known_hosts_line(host, port))
            askpass = os.path.join(workdir, "askpass.sh")
            with open(askpass, "w", encoding="utf-8") as handle:
                handle.write(_ASKPASS)
            os.chmod(askpass, stat.S_IRWXU)
            argv = self._base(host, port, known, "yes", key.algorithm, key.legacy) + ["-o", "BatchMode=no", "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
                                                                                    "-o", "NumberOfPasswordPrompts=1", f"{user}@{host}", command]
            self.calls.append(("run", argv))
            env = self._env({"SSH_ASKPASS": askpass, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0", "ACCTPLUS_SSH_PASSWORD": password})
            done = self._spawn(argv, env, timeout or self.timeout)
        if done.returncode == 255 or (done.returncode != 0 and not (done.stdout or "").strip()):
            error = classify(done.stderr)
            error.detail = error.detail.replace(password, "***")
            # a connection that reset while hanging up AFTER the router had answered is not a failure of the command: its output arrived whole
            if not ((done.stdout or "").strip() and error.args[0] in {"ssh_closed", "ssh_failed"}):
                raise error
        return clean(done.stdout)
