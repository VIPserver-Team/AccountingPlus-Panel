"""A RouterOS imitation for the secure API-SSL setup tests: a real SSH server (paramiko) with password authentication and exec requests, in front of a small RouterOS console
(``RouterCli``) that understands exactly the commands ng.ras.routeros_ssh can send, in a RouterOS 6 or a 7 flavour. Binding a certificate changes what the synthetic API-SSL
listener (tests/routeros_fake.FakeRouterOs) presents, so the whole chain (SSH setup, certificate on the router, TLS handshake, pinned API login) runs for real over localhost.

The real OpenSSH client talks to this server, so host-key pinning, password authentication through SSH_ASKPASS and the legacy-algorithm retry are exercised by the real client.
It follows the MikroTik documentation (RouterOS 7) and general console grammar; it is NOT evidence about a real RouterOS 6.49."""
import base64
import datetime
import hashlib
import ipaddress
import re
import socket
import ssl
import tempfile
import threading
from pathlib import Path

import paramiko
from paramiko.common import MSG_CHANNEL_REQUEST
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from ng.ras import routeros_ssh as ssh
from tests.routeros_fake import make_certificate


def _write(directory: Path, cert, key):
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    der = cert.public_bytes(serialization.Encoding.DER)
    return str(cert_path), str(key_path), hashlib.sha256(der).hexdigest(), hashlib.sha1(der).hexdigest()


def _build(common_name, issuer_name, key, signing_key, san_ip, ca, days):
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])).issuer_name(issuer_name).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(days=days)))
    if ca:
        builder = builder.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    if san_ip:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(san_ip))]), critical=False)
    return builder.sign(signing_key, hashes.SHA256())


def make_ca(directory: Path, common_name: str, days: int = 3660):
    """A self-signed CA (as RouterOS makes when a CA template is signed): returns the certificate, its key and the four files data."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = _build(common_name, name, key, key, None, True, days)
    return cert, key, _write(directory, cert, key)


def make_issued(directory: Path, common_name: str, san_ip: str | None, ca_cert, ca_key, days: int = 3650):
    """A server certificate issued by the CA: its issuer is the CA's subject, it carries the subject alternative name it was asked for."""
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _build(common_name, ca_cert.subject, key, ca_key, san_ip, False, days)
    return _write(directory, cert, key)


class RouterCli:
    """The console of a RouterOS 6.49-like router (see the module note). Certificate behaviour it imitates:

    * a template made with ``/certificate add`` has no fingerprint, no private key and no authority flag until it is signed;
    * ``/certificate sign <template>`` with no ``ca=`` signs the template WITH ITSELF, which works only for a CA template (key-usage key-cert-sign); for a server template
      the router answers ``failure: CA not found`` (this is what the first real run on MIK-Ho3in, RouterOS 6.49.23, answered);
    * ``/certificate sign <server> ca=<ca>`` needs a signed CA that holds its private key, otherwise the same ``failure: CA not found``;
    * ``sign_naming`` says what the signed certificate is called: "keep" (the template's own name), "suffix" (the template is replaced by ``<name>_1``), "copy" (the template
      stays, unsigned, and a signed copy ``<name>_1`` is added) or "other" (replaced by a name that is not this setup's: ``signed-<name>``);
    * ``sign_polls``: the fingerprint of a certificate stays empty for that many listings after its signing (signing finishes in the background);
    * ``flags``: "reported" (private-key and authority are readable), "unreported" (this version cannot read them: the fields are empty).
    """

    def __init__(self, api, version="6.49.23 (long-term)", identity="MIK-Setup", fingerprint="sha256", sign_polls=0, port="8729", disabled=False, certificate="none",
                 address="", tls_version="any", certs=None, missing_properties=(), sign_naming="keep", flags="reported"):
        self.api = api                                     # the synthetic API-SSL listener this console configures
        self.version, self.identity, self.fingerprint_kind, self.sign_polls = version, identity, fingerprint, sign_polls
        self.service = {"disabled": disabled, "port": port, "certificate": certificate, "address": address, "tls-version": tls_version}
        self.missing_properties = set(missing_properties)  # properties this version does not have (reading one fails)
        self.sign_naming, self.flags = sign_naming, flags
        self.certs = {c["name"]: {"common_name": "", "fingerprint": "", "invalid_after": "", "key_usage": "", "san": "", "private_key": False, "authority": False, **c}
                      for c in (certs or [])}
        self.files: dict[str, tuple] = {}                  # certificate name -> (cert path, key path, sha256, sha1)
        self.material: dict[str, tuple] = {}               # CA name -> (certificate object, private key object)
        self.log: list[str] = []                           # every command received, in order
        self.unexpected: list[str] = []
        self.fail: set[str] = set()                        # "add", "sign", "sign_server", "add_server", "bind", "enable", "remove": that command answers with a RouterOS failure
        self.deny_write = False
        self.ignore_bind = False                           # a bind command that answers fine but changes nothing
        self.present_other = False                         # api-ssl presents another certificate than the one bound (a faulty router)
        self.ca_without_key = False                        # a CA that signs "fine" but reports no private key (and cannot sign anything)
        self.ignore_san = False                            # the signed server certificate carries no subject alternative name
        self.issue_self_signed = False                     # the router signs the server certificate with itself and ignores ca=
        self.hold_server = False                           # a signed server certificate never shows its fingerprint (signing never finishes)
        self.signed_with: dict[str, str] = {}              # server certificate name -> the CA name it was signed with
        self._polls: dict[str, int] = {}
        self.dirs = []

    # ---- helpers
    def _tempdir(self):
        directory = Path(tempfile.mkdtemp(prefix="ros-cert-"))
        self.dirs.append(directory)
        return directory

    def _flags(self, name):
        if self.flags != "reported":
            return "", ""
        row = self.certs[name]
        return ("true" if row["private_key"] else "false"), ("true" if row["authority"] else "false")

    def _row(self, name):
        row = self.certs[name]
        priv, auth = self._flags(name)
        return f"{name}|{row['common_name']}|{self._visible_fp(name)}|{row['invalid_after']}|{priv}|{auth}"

    def run(self, command: str) -> str:
        self.log.append(command)
        eol = "\r\n"
        if command == ":put [/system resource get version]":
            return self.version + eol
        if command == ":put [/system identity get name]":
            return self.identity + eol
        if command == ssh.cmd_inspect():
            for prop in ("disabled", "port", "certificate"):
                if prop in self.missing_properties:
                    return "no such item" + eol
            svc = self.service
            lines = [f"V|{self.version}", f"I|{self.identity}", f"D|{'true' if svc['disabled'] else 'false'}", f"P|{svc['port']}", f"C|{svc['certificate']}",
                     f"A|{'' if 'address' in self.missing_properties else svc['address']}", f"T|{'' if 'tls-version' in self.missing_properties else svc['tls-version']}"]
            lines += [f"K|{self._row(n)}" for n in list(self.certs)]
            return eol.join(lines) + eol
        found = re.fullmatch(r':put \[/ip service get \[find name="api-ssl"\] (\S+)\]', command)
        if found:
            prop = found.group(1)
            if prop in self.missing_properties:
                return "no such item" + eol
            value = self.service[prop]
            return ("true" if value is True else "false" if value is False else str(value)) + eol
        if command.startswith(":foreach i in=[/certificate find]"):
            return "".join(self._row(n) + eol for n in list(self.certs))
        found = re.fullmatch(r':put \[/certificate get \[find name="([^"]+)"\] fingerprint\]', command)
        if found:
            name = found.group(1)
            if name not in self.certs:
                return "invalid internal item number" + eol
            return self._visible_fp(name) + eol
        if self.deny_write and re.match(r"^/(certificate (add|sign|remove)|ip service set)", command):
            return "failure: not enough permissions (9)" + eol
        found = re.fullmatch(r"/certificate add name=(\S+) common-name=(\S+)(?: subject-alt-name=(\S+))? key-usage=(\S+) days-valid=(\d+)", command)
        if found:
            name, cn, san, usage = found.group(1), found.group(2), found.group(3) or "", found.group(4)
            if "add" in self.fail or ("add_server" in self.fail and "key-cert-sign" not in usage):
                return "failure: cannot create certificate" + eol
            if name in self.certs:
                return "failure: certificate with such name already exists" + eol
            self.certs[name] = {"common_name": cn, "fingerprint": "", "invalid_after": "", "pending": True, "key_usage": usage, "san": san, "private_key": False, "authority": False}
            return ""
        found = re.fullmatch(r"/certificate sign (\S+)(?: ca=(\S+))?", command)
        if found:
            return self._sign(found.group(1), found.group(2))
        found = re.fullmatch(r'/ip service set api-ssl certificate=(none|"([^"]+)")', command)
        if found:
            if "bind" in self.fail:
                return "failure: cannot set certificate" + eol
            name = found.group(2) or "none"
            if name != "none" and name not in self.certs:
                return "failure: no such certificate" + eol
            if self.ignore_bind:
                return ""
            self.service["certificate"] = name
            self._apply_binding()
            return ""
        found = re.fullmatch(r"/ip service set api-ssl disabled=(yes|no)", command)
        if found:
            if "enable" in self.fail:
                return "failure: cannot change service" + eol
            self.service["disabled"] = found.group(1) == "yes"
            self._apply_binding()
            return ""
        found = re.fullmatch(r'/certificate remove \[find name="([^"]+)"\]', command)
        if found:
            if "remove" in self.fail:
                return "failure: cannot remove" + eol
            self.certs.pop(found.group(1), None)
            self.files.pop(found.group(1), None)
            self.material.pop(found.group(1), None)
            return ""
        self.unexpected.append(command)
        return "bad command name " + command.split()[0] + " (line 1 column 1)" + eol

    def _sign(self, name, ca):
        eol = "\r\n"
        is_ca = "key-cert-sign" in self.certs.get(name, {}).get("key_usage", "")
        if "sign" in self.fail or ("sign_server" in self.fail and not is_ca):
            return "failure: signing failed (not enough entropy)" + eol
        if name not in self.certs:
            return "no such item" + eol
        row = self.certs[name]
        if not row.get("pending"):
            return "failure: certificate is already signed" + eol
        directory = self._tempdir()
        material = None
        if ca is None:
            if not is_ca:
                return "failure: CA not found" + eol                      # a server certificate signed with no CA: what RouterOS 6.49.23 answered on the first real run
            cert, key, files = make_ca(directory, row["common_name"])
            material = (cert, key)
        else:
            authority = self.material.get(ca)
            if ca not in self.certs or self.certs[ca].get("pending") or authority is None or not self.certs[ca]["authority"] or not self.certs[ca]["private_key"]:
                return "failure: CA not found" + eol
            san_ip = row["san"].removeprefix("IP:") if row["san"] and not self.ignore_san else None
            if self.issue_self_signed:
                files = make_certificate(directory, row["common_name"])
                der = ssl.PEM_cert_to_DER_cert(Path(files[0]).read_text())
                files = (str(files[0]), str(files[1]), files[2], hashlib.sha1(der).hexdigest())
            else:
                files = make_issued(directory, row["common_name"], san_ip, *authority)
            self.signed_with[name] = ca
        signed = {**row, "pending": False, "invalid_after": "nov/09/2036 11:00:00", "private_key": not (is_ca and self.ca_without_key), "authority": is_ca}
        if is_ca and self.ca_without_key:
            material = None
        target = name
        if self.sign_naming in {"suffix", "copy", "other"}:
            target = ("signed-" + name) if self.sign_naming == "other" else name + "_1"
            if self.sign_naming in {"suffix", "other"}:
                self.certs.pop(name, None)
        self.certs[target] = signed
        self.files[target] = files
        if material:
            self.material[target] = material
        if name in self.signed_with and target != name:
            self.signed_with[target] = self.signed_with[name]
        self._polls[target] = 0
        return ""

    def _visible_fp(self, name):
        """The fingerprint property: empty until the signing has finished (``sign_polls`` reads after it), then SHA-256 (v7, v6.4x+) or SHA-1."""
        row = self.certs[name]
        if name in self.files:
            self._polls[name] = self._polls.get(name, 0) + 1
            if self._polls[name] <= self.sign_polls or (self.hold_server and name in self.signed_with):
                return ""
            sha256, sha1 = self.files[name][2], self.files[name][3]
            return {"sha256": sha256, "sha1": sha1, "none": ""}[self.fingerprint_kind]
        return row["fingerprint"]

    def install(self, name, common_name="foreign", bind=False, expired=False, ca=False, signed_by=None, san=True, private_key=True):
        """A certificate that was already on the router (signed, with its key), optionally bound to api-ssl: the Owner's own, or one of this setup's from an earlier run.
        ``ca=True`` makes it a signed CA that can sign; ``signed_by`` issues it from an installed CA."""
        directory = self._tempdir()
        material = None
        if ca:
            cert, key, files = make_ca(directory, common_name)
            material = (cert, key)
        elif signed_by:
            files = make_issued(directory, common_name, "127.0.0.1" if san else None, *self.material[signed_by])
        else:
            cert_path, key_path, sha256 = make_certificate(directory, common_name)
            der = ssl.PEM_cert_to_DER_cert(Path(cert_path).read_text())
            files = (str(cert_path), str(key_path), sha256, hashlib.sha1(der).hexdigest())
        self.files[name] = files
        if material:
            self.material[name] = material
        self.certs[name] = {"common_name": common_name, "fingerprint": files[2], "invalid_after": "jan/01/2020 00:00:00" if expired else "nov/09/2036 11:00:00", "pending": False,
                            "key_usage": "key-cert-sign,crl-sign" if ca else "digital-signature,key-encipherment,tls-server", "san": "", "private_key": private_key, "authority": ca}
        self._polls[name] = 10**6
        if bind:
            self.service["certificate"] = name
            self._apply_binding()

    def template(self, name, common_name, ca=False):
        """An unsigned template left on the router (no fingerprint, no key): what an interrupted setup would leave."""
        self.certs[name] = {"common_name": common_name, "fingerprint": "", "invalid_after": "", "pending": True, "san": "", "private_key": False, "authority": False,
                            "key_usage": "key-cert-sign,crl-sign" if ca else "digital-signature,key-encipherment,tls-server"}

    def _apply_binding(self):
        name = self.service["certificate"]
        if self.service["disabled"] or name == "none" or name not in self.files:
            self.api.unserve()                             # no certificate (or no private key): only anonymous ciphers
            return
        files = self.files["acctplus-other"] if self.present_other and "acctplus-other" in self.files else self.files[name]
        self.api.serve(files[0], files[1], files[2])


def _all_kex():
    return list(paramiko.Transport._kex_info.keys())


class _Interface(paramiko.ServerInterface):
    def __init__(self, router):
        self.router, self.command, self.event = router, None, threading.Event()

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        ok = self.router.users.get(username) == password and password != ""
        self.router.auth_attempts.append((username, ok))
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_exec_request(self, channel, command):
        self.command = command.decode()
        return True


class FakeRouterSsh:
    """legacy=True imitates RouterOS 6 with default settings: an RSA host key signed only with SHA-1 and the SHA-1 Diffie-Hellman group 14 key exchange."""

    def __init__(self, cli: RouterCli, users=None, legacy=False, key_type="ecdsa"):
        self.cli, self.legacy = cli, legacy
        self.users = users or {"IBS": "ibs-password-1"}
        self.host_key = paramiko.RSAKey.generate(2048) if (legacy or key_type == "rsa") else paramiko.ECDSAKey.generate()
        self.connections = 0
        self.auth_attempts: list[tuple] = []               # (user, password accepted) for every password the server was offered
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    @property
    def fingerprint(self) -> str:
        return "SHA256:" + base64.b64encode(hashlib.sha256(self.host_key.asbytes()).digest()).decode().rstrip("=")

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
                conn, _ = self.sock.accept()
            except OSError:
                return
            if self.stop:
                conn.close()
                return
            self.connections += 1
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        disabled = {}
        if self.legacy:
            disabled = {"keys": ["rsa-sha2-256", "rsa-sha2-512"], "kex": [k for k in _all_kex() if k != "diffie-hellman-group14-sha1"]}
        transport = paramiko.Transport(conn, disabled_algorithms=disabled)
        transport.add_server_key(self.host_key)
        iface = _Interface(self)
        handlers = transport._channel_handler_table.copy()
        handle_request = handlers[MSG_CHANNEL_REQUEST]

        def acknowledge_then_run(channel, message):
            handle_request(channel, message)
            # OpenSSH must receive exec acknowledgement before the fixture sends output or closes.
            if iface.command is not None:
                iface.event.set()

        handlers[MSG_CHANNEL_REQUEST] = acknowledge_then_run
        transport._channel_handler_table = handlers
        try:
            transport.start_server(server=iface)
            channel = transport.accept(10)
            if channel is not None and iface.event.wait(10):
                output = self.cli.run(iface.command)
                channel.sendall(output.encode())
                channel.send_exit_status(0)
                channel.close()
                transport.join(2)                          # the client hangs up as soon as it has the output
        except (paramiko.SSHException, EOFError, OSError):
            pass
        finally:
            transport.close()
