"""A local RouterOS API-SSL imitation for unit tests: a real TLS server on 127.0.0.1 speaking the real wire format against an in-memory
device. It proves the protocol code, the certificate pinning and the ownership rules; it is NOT evidence about a real router."""
import datetime
import ipaddress
import socket
import ssl
import tempfile
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ng.wireguard.keys import public_from_private
from ng.wireguard.routeros_api import encode_sentence, read_sentence


_DH = {}


def adh_params():
    """Diffie-Hellman parameters for the fake's ANONYMOUS mode (a server with no certificate needs them). Made once per run with the openssl tool; tests that need the anonymous
    channel are skipped when it is missing."""
    import shutil
    import subprocess
    import pytest
    if "path" not in _DH:
        if shutil.which("openssl") is None:
            pytest.skip("openssl is not installed")
        path = Path(tempfile.mkdtemp(prefix="ros-dh-")) / "dh.pem"
        subprocess.run(["openssl", "dhparam", "-dsaparam", "-out", str(path), "2048"], check=True, capture_output=True, timeout=120)
        _DH["path"] = path
    return _DH["path"]


def make_certificate(directory: Path, common_name: str = "127.0.0.1", days: int = 30):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    import hashlib
    return cert_path, key_path, hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def make_ca_certificate(directory: Path, common_name: str, days: int = 30):
    """A self-signed CA (what `/certificate sign <ca template>` makes). Returns (cert_path, key_path, fingerprint, key, cert)."""
    import hashlib
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, hashes.SHA256()))
    cert_path, key_path = directory / "ca.pem", directory / "ca-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path, hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(), key, cert


def make_signed_certificate(directory: Path, common_name: str, ca_key, ca_cert, days: int = 30):
    """A server certificate issued by a CA (subject alternative name 127.0.0.1). Returns (cert_path, key_path, fingerprint)."""
    import hashlib
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])).issuer_name(ca_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path, hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


class Device:
    def __init__(self, user="acctplus-api", password="correct-horse-battery", version="7.15.3 (stable)"):
        self.users = {user: password}
        self.version = version
        self.identity = "lab-mikrotik"
        self.interfaces, self.peers, self.addresses, self.routes = [], [], [], []
        # the router's own design (firewall, routing, tunnels): menus a test fills with a realistic topology; WireGuard objects stay in the lists above
        self.menus = {"/ip/firewall/filter": [], "/ip/firewall/nat": [], "/ip/firewall/mangle": [], "/ip/firewall/raw": [], "/ip/firewall/address-list": [],
                      "/routing/rule": [], "/routing/table": [], "/ip/pool": [], "/ppp/profile": [], "/ip/dhcp-server/network": [],
                      "/ip/settings": [{"ip-forward": "yes", "rp-filter": "no"}], "/ip/firewall/connection/tracking": [{"enabled": "auto"}]}
        self.base_interfaces = [{"name": "ether1", "type": "ether", "running": "true", "disabled": "false"}]
        self.last_ret = ""
        self.log = []                        # every command word, in order
        self.logins = []                     # (user, accepted)
        self.counter = 0
        self.leak_private_key = False
        self.wireguard = True
        self.foreign_interface = False
        # certificates and services (the bootstrap): real certificates are made when one is signed, and binding one to api-ssl re-serves the router with it
        self.menus["/certificate"] = []
        self.menus["/ip/service"] = []
        self.cert_files = {}                 # certificate id -> (cert path, key path, sha256 fingerprint)
        self.bind_hook = None                # called with the certificate id when api-ssl gets one
        self.restart_pending = False         # the api-ssl listener restarts: the live connection is dropped after the reply
        self.deny_certificates = False       # the user lacks the rights to manage certificates
        self.sign_fails = False
        self.sign_wants_dot_id = False       # this release takes the item as .id, not as number
        self.sign_polls = 0                  # a fresh certificate shows no fingerprint for this many reads (signing takes a moment)
        self.sign_calls = []                 # the attributes of every /certificate/sign, in order
        self.sign_ignores_ca = False         # a router that signs the server certificate by itself even when asked to use the CA (to prove the issuer check)
        self.cas = {}                        # certificate id -> (key, cert) of the CAs this router signed
        self.services_removed = False

    def _id(self):
        self.counter += 1
        return f"*{self.counter:X}"

    def table(self, path):
        if path == "/interface":
            return self.base_interfaces + [{".id": i.get(".id", ""), "name": i.get("name"), "type": "wg", "running": i.get("running", "true"), "disabled": "false"}
                                          for i in self.interfaces]
        known = {"/interface/wireguard": self.interfaces, "/interface/wireguard/peers": self.peers, "/ip/address": self.addresses, "/ip/route": self.routes}
        return known.get(path, self.menus.get(path))

    def handle(self, words):
        command, args = words[0], words[1:]
        self.log.append(command)
        attrs = {w[1:].partition("=")[0]: w[1:].partition("=")[2] for w in args if w.startswith("=")}
        queries = [(w[1:].partition("=")[0], w[1:].partition("=")[2]) for w in args if w.startswith("?")]
        if command == "/system/identity/print":
            return [{"name": self.identity}]
        if command == "/system/resource/print":
            return [{"version": self.version, "board-name": "RB5009", "architecture-name": "arm64"}]
        path, _, verb = command.rpartition("/")
        if path.startswith("/interface/wireguard") and not self.wireguard:
            raise KeyError("no such command")
        if path == "/certificate" and self.deny_certificates and verb != "print":
            raise KeyError("not enough permissions (9)")
        rows = self.table(path)
        if rows is None:
            raise KeyError("no such command")
        if path == "/certificate" and verb == "sign":
            return self._sign(rows, attrs)
        if path == "/interface" and verb != "print":
            raise KeyError("this fake never edits the interface list")
        if verb == "print":
            hidden = set()
            if path == "/certificate":
                for r in rows:
                    if r.get("_pending", 0) > 0:                       # still signing: the router shows no fingerprint yet
                        r["_pending"] -= 1
                        hidden.add(r[".id"])
            out = [{k: v for k, v in r.items() if not k.startswith("_") and not (k == "fingerprint" and r.get(".id") in hidden)} for r in rows if all(r.get(k) == v for k, v in queries)]
            for row in out:
                if path == "/interface/wireguard" and not self.leak_private_key:
                    row.pop("private-key", None)
            return out
        if verb == "add":
            row = {".id": self._id(), **attrs}
            if path == "/interface/wireguard":
                if any(r.get("name") == attrs.get("name") for r in rows):
                    raise KeyError("already have interface with such name")
                row.setdefault("running", "true")
            if path == "/interface/wireguard/peers":
                row.update({"rx": "0", "tx": "0"})
            row.setdefault("disabled", "false")
            before = attrs.get("place-before")
            row.pop("place-before", None)
            if before:
                index = next((i for i, r in enumerate(rows) if r.get(".id") == before), None)
                if index is None:
                    raise KeyError("no such item")
                rows.insert(index, row)
            else:
                rows.append(row)
            self.last_ret = row[".id"]
            return []
        target = next((r for r in rows if r[".id"] == attrs.get(".id")), None)
        if target is None:
            raise KeyError("no such item")
        if verb == "set":
            target.update({k: v for k, v in attrs.items() if k != ".id"})
            if "private-key" in target:
                target["public-key"] = public_from_private(target["private-key"])
            if path == "/ip/service" and target.get("name") == "api-ssl" and attrs.get("certificate") not in (None, "", "none"):
                cert = next((r for r in self.menus["/certificate"] if r.get("name") == attrs["certificate"] or r[".id"] == attrs["certificate"]), None)
                if cert is None or cert[".id"] not in self.cert_files:
                    target["certificate"] = "none"
                    raise KeyError("input does not match any value of certificate")
                if self.bind_hook:
                    self.bind_hook(cert[".id"])
                    self.restart_pending = True
            return []
        if verb == "remove":
            rows.remove(target)
            return []
        raise KeyError("bad verb")

    def _sign(self, rows, attrs):
        """What RouterOS does (as proven on the real 6.49.23): a CA template signs itself; a server certificate needs `ca=<a signed CA>` and otherwise fails with `CA not found`."""
        self.sign_calls.append(dict(attrs))
        if self.sign_fails:
            raise KeyError("failure: could not sign the certificate")
        ident = attrs.get(".id") if self.sign_wants_dot_id else (attrs.get("number") or attrs.get(".id"))
        if self.sign_wants_dot_id and attrs.get("number") and not attrs.get(".id"):
            raise KeyError("input does not match any value of numbers")
        target = next((r for r in rows if r[".id"] == ident or r.get("name") == ident), None)
        if target is None:
            raise KeyError("no such item")
        days = int(target.get("days-valid", "365") or 365)
        directory = Path(tempfile.mkdtemp(prefix="ros-cert-"))
        if "key-cert-sign" in target.get("key-usage", ""):
            cert_path, key_path, fingerprint, key, cert = make_ca_certificate(directory, target.get("common-name", target.get("name", "ca")), days)
            self.cas[target[".id"]] = (key, cert)
            target["authority"] = "true"
        else:
            ca_row = next((r for r in rows if r.get("name") == attrs.get("ca") and r[".id"] in self.cas), None) if attrs.get("ca") else None
            if ca_row is None:
                raise KeyError("failure: ca not found")
            if self.sign_ignores_ca:
                cert_path, key_path, fingerprint = make_certificate(directory, common_name=target.get("common-name", "127.0.0.1"), days=days)
            else:
                cert_path, key_path, fingerprint = make_signed_certificate(directory, target.get("common-name", "127.0.0.1"), *self.cas[ca_row[".id"]], days=days)
            target["authority"] = "false"
        self.cert_files[target[".id"]] = (cert_path, key_path, fingerprint)
        target.update({"fingerprint": fingerprint, "private-key": "true", "trusted": "false", "invalid-after": "2036-01-01 00:00:00"})
        target["_pending"] = self.sign_polls
        return []


class FakeRouterOs:
    def __init__(self, device: Device | None = None, directory: Path | None = None, tls_version=None):
        self.device = device or Device()
        self.directory = directory or Path(tempfile.mkdtemp(prefix="ros-fake-"))
        self.cert_path, self.key_path, self.fingerprint = make_certificate(self.directory)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(self.cert_path, self.key_path)
        if tls_version:
            self.context.minimum_version = self.context.maximum_version = tls_version
        self.serving = True                  # False imitates api-ssl with no certificate: only anonymous ciphers, so a normal TLS client cannot connect
        self._anonymous = None
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        if "/ip/service" in getattr(self.device, "menus", {}):                   # (the PPP device of the RAS tests has no menus and no certificates)
            self.device.menus["/ip/service"][:] = [{".id": "*S1", "name": "api-ssl", "port": str(self.port), "certificate": "none", "disabled": "false"},
                                                   {".id": "*S2", "name": "api", "port": "8728", "certificate": "", "disabled": "true"}]
            self.device.bind_hook = self._bound
        self.stop = False
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def serve(self, cert_path, key_path, fingerprint):
        """Bind a certificate to api-ssl: from now on this one is presented."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        self.context, self.fingerprint, self.serving = context, fingerprint, True

    def unserve(self):
        adh_params()                         # (skips the test when openssl is missing) the anonymous mode needs Diffie-Hellman parameters
        self.serving = False

    def _bound(self, cert_id):
        cert_path, key_path, fingerprint = self.device.cert_files[cert_id]
        self.serve(cert_path, key_path, fingerprint)

    def _tls_context(self):
        if self.serving:
            return self.context
        if self._anonymous is None:
            try:                                                   # what RouterOS offers without a certificate: anonymous Diffie-Hellman only (TLS 1.2, like the real service)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.set_ciphers("ADH:aNULL:@SECLEVEL=0")
                context.maximum_version = ssl.TLSVersion.TLSv1_2
                context.load_dh_params(str(adh_params()))
                self._anonymous = context
            except ssl.SSLError:
                self._anonymous = False
        return self._anonymous or None

    def close(self):
        self.stop = True
        try:
            socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
        except OSError:
            pass
        self.sock.close()

    def _loop(self):
        while not self.stop:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(raw,), daemon=True).start()

    def _serve(self, raw):
        context = self._tls_context()
        if context is None:
            raw.close()
            return
        try:
            conn = context.wrap_socket(raw, server_side=True)
        except (ssl.SSLError, OSError):
            raw.close()
            return
        def read(n):
            buf = b""
            while len(buf) < n:
                chunk = conn.recv(n - len(buf))
                if not chunk:
                    raise EOFError
                buf += chunk
            return buf
        authed = False
        try:
            while True:
                words = read_sentence(read)
                if not words:
                    continue
                if words[0] == "/login":
                    attrs = {w[1:].partition("=")[0]: w[1:].partition("=")[2] for w in words[1:]}
                    ok = self.device.users.get(attrs.get("name")) == attrs.get("password") and attrs.get("password") is not None
                    self.device.logins.append((attrs.get("name"), ok))
                    authed = authed or ok
                    if ok and getattr(self.device, "legacy_login", False):
                        conn.sendall(encode_sentence(["!done", "=ret=0123456789abcdef0123456789abcdef"]))          # RouterOS before 6.43: a challenge, not a login
                        continue
                    conn.sendall(encode_sentence(["!done"]) if ok else encode_sentence(["!trap", "=message=invalid user name or password (6)"]) + encode_sentence(["!done"]))
                    continue
                if not authed:
                    conn.sendall(encode_sentence(["!trap", "=message=not logged in"]) + encode_sentence(["!done"]))
                    continue
                try:
                    rows = self.device.handle(words)
                except KeyError as exc:
                    conn.sendall(encode_sentence(["!trap", "=message=" + str(exc.args[0])]) + encode_sentence(["!done"]))
                    continue
                for row in rows:
                    conn.sendall(encode_sentence(["!re"] + [f"={k}={v}" for k, v in row.items()]))
                ret, self.device.last_ret = getattr(self.device, "last_ret", ""), ""      # (the PPP device of the RAS tests has no such attribute)
                conn.sendall(encode_sentence(["!done"] + ([f"=ret={ret}"] if ret else [])))
                if getattr(self.device, "restart_pending", False):
                    self.device.restart_pending = False
                    break                                                     # api-ssl restarted with its new certificate: the live connection ends
        except (EOFError, OSError, ssl.SSLError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
