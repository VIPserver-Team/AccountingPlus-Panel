"""The one-time secure API-SSL setup: a router whose api-ssl has no certificate gets one, over SSH, with the same management username and password, after the Owner confirms
the router's SSH identity and the exact changes.

Every router here is synthetic: a real SSH server (paramiko) with password authentication in front of a small RouterOS console (tests/ssh_routeros_fake.py), driving a real TLS
API-SSL listener, and the REAL OpenSSH client is what connects. That proves our commands, our checks, the host-key pinning, the password hygiene, the verification of every
step, the rollback, and the end-to-end result (the certificate the router really presents is pinned and the API account works). It is NOT evidence about a real RouterOS 6.49:
the commands follow the MikroTik documentation and the grammar RouterOS 6 and 7 share, and the first run on a real router is a separate, Owner-approved step."""
import hashlib
import json
import os
import subprocess
import time

import pytest
from sqlalchemy import select

from ng.models import AuditEvent
from ng.ras import routeros_ssh as ssh
from tests.routeros_fake import FakeRouterOs
from tests.routeros_ppp_fake import PppDevice
from tests.ssh_routeros_fake import FakeRouterSsh, RouterCli
from tests.test_session_protocol_annotation import world

PASSWORD = "ibs-password-1"
WRITES = ("/certificate add", "/certificate sign", "/certificate remove", "/ip service set")


class Rig:
    def __init__(self, version="6.49.23 (long-term)", legacy=False, serving=False, key_type="ecdsa", **cli):
        self.device = PppDevice(version=version, user="IBS", password=PASSWORD)
        self.device.add_session("cust-a", "l2tp", session_id="817001a9")
        self.api = FakeRouterOs(self.device)
        if not serving:
            self.api.unserve()                                  # api-ssl with no certificate: only anonymous ciphers
        self.cli = RouterCli(self.api, version=version, port=str(self.api.port), **cli)
        self.ssh = FakeRouterSsh(self.cli, users={"IBS": PASSWORD}, legacy=legacy, key_type=key_type)
        self.w = world()
        self.manage = self.w.app.state.management
        self.manage.host_check = lambda value: value
        self.setup = self.w.app.state.api_setup
        self.setup.sleep, self.setup.polls = lambda seconds: time.sleep(0.01), 8

    def body(self, **over):
        return {"host": "127.0.0.1", "api_port": self.api.port, "ssh_port": self.ssh.port, "username": "IBS", "password": PASSWORD, **over}

    def post(self, step, body=None, auth=None):
        return self.w.post(f"/api/management/ras/setup/{step}", body if body is not None else self.body(), auth)

    def identity(self):
        first = self.post("plan").json()
        assert first["step"] == "host_key", first
        return first["host_key"]["fingerprint"]

    def plan(self, **over):
        answer = self.post("plan", self.body(ssh_fingerprint=self.identity(), **over))
        assert answer.status_code == 200, answer.text
        return answer.json()

    def apply(self, plan, **over):
        return self.post("apply", self.body(ssh_fingerprint=plan["plan"]["ssh_fingerprint"], plan_hash=plan["plan"]["hash"], confirm=True, **over))

    def writes(self):
        return [c for c in self.cli.log if c.startswith(WRITES)]

    def audit(self):
        with self.w.app.state.sessions() as db:
            return [(row.action, json.loads(row.detail)) for row in db.scalars(select(AuditEvent).order_by(AuditEvent.created_at)).all() if row.action.startswith("ras.api_setup")]

    def close(self):
        self.ssh.close()
        self.api.close()


@pytest.fixture
def rig():
    made = []
    def build(**kwargs):
        made.append(Rig(**kwargs))
        return made[-1]
    yield build
    for item in made:
        item.close()


# ============================================================================================================ the commands and what is read back

@pytest.mark.parametrize("command", [
    "/system reboot", "/export", "/user add name=x group=full", "/ip firewall filter add chain=input action=accept", "/ppp secret add name=x", "/radius set 0 secret=x",
    "/certificate remove [find]", '/certificate remove [find name="Owner-SSTP"]', "/certificate remove [find name=acctplus-api-ssl]", "/certificate import file-name=x",
    "/certificate sign Owner-SSTP", "/certificate add name=Owner-cert common-name=x", "/certificate add name=acctplus-api-ssl common-name=x;/system reboot key-usage=digital-signature,key-encipherment,tls-server days-valid=3650",
    "/certificate add name=acctplus-api-ssl common-name=x key-usage=key-cert-sign days-valid=3650", "/ip service set ssh disabled=yes", "/ip service set api-ssl port=1", "/ip service set api-ssl address=1.2.3.4",
    "/ip service set api-ssl certificate=a;b", '/ip service set api-ssl certificate="a"; /system reboot', "/ip service set api-ssl disabled=maybe", ":put [/user get 0 password]",
    ':put [/ip service get [find name="ssh"] port]', ':put [/ip service get [find name="api-ssl"] max-sessions]', ":put [/certificate get 0 private-key-passphrase]", "/file print", "/tool fetch url=x",
    "/system script run x", ":foreach i in=[/ppp active find] do={/ppp active remove $i}", "", "/ip service set api-ssl disabled=no\n/system reboot", None,
    # the certificate sequence: a server certificate is never signed without the setup's own CA (the command that failed on the first real run), and nothing else is signed
    "/certificate sign acctplus-api-ssl", "/certificate sign acctplus-api-ssl-2", "/certificate sign acctplus-api-ssl ca=Owner-CA", "/certificate sign acctplus-api-ssl ca=acctplus-api-ssl",
    "/certificate sign acctplus-api-ca ca=acctplus-api-ca", "/certificate sign acctplus-api-ssl ca=acctplus-api-ca; /system reboot", "/certificate sign acctplus-api-ssl ca=acctplus-api-ca name=x",
    "/certificate sign acctplus-api-ca ca-crl-host=1.2.3.4", "/certificate sign acctplus-api-ssl ca=acctplus-api-ca\n", "/certificate sign acctplus-api-ca-100", "/certificate sign acctplus-api-ca_0",
    "/certificate add name=acctplus-api-ca common-name=Owner-CA key-usage=key-cert-sign,crl-sign days-valid=3660", "/certificate add name=acctplus-api-ca common-name=acctplus-api-ca key-usage=digital-signature days-valid=3660",
    "/certificate add name=acctplus-api-ca common-name=acctplus-api-ca key-usage=key-cert-sign,crl-sign days-valid=3660 ca-crl-host=1.2.3.4",
    "/certificate add name=acctplus-api-ssl common-name=vpn.example subject-alt-name=DNS:vpn.example key-usage=digital-signature,key-encipherment,tls-server days-valid=3650",
    "/certificate add name=acctplus-api-ssl common-name=1.2.3.4 key-usage=digital-signature,key-encipherment,tls-server days-valid=3650",
    "/certificate add name=acctplus-api-ssl common-name=1.2.3.4 subject-alt-name=IP:1.2.3.4 key-usage=key-cert-sign,crl-sign days-valid=3650",
    "/certificate remove [find name=acctplus-api-ca]", '/certificate remove [find name="acctplus-api-ca-100"]', '/certificate remove [find name="acctplus-api-cas"]',
])
def test_nothing_outside_the_setup_commands_can_be_sent(command):
    with pytest.raises(ssh.SshError, match="command_not_allowed"):
        ssh.check_command(command)


def test_the_builders_only_make_allowed_commands_and_refuse_foreign_names():
    for command in (ssh.cmd_version(), ssh.cmd_identity(), *(ssh.cmd_service(p) for p in ssh.API_SSL_PROPERTIES), ssh.cmd_certificates(), ssh.cmd_inspect(), ssh.cmd_fingerprint("Owner cert"),
                    ssh.cmd_add_ca("acctplus-api-ca"), ssh.cmd_add_ca("acctplus-api-ca-2"), ssh.cmd_sign_ca("acctplus-api-ca_1"),
                    ssh.cmd_add_certificate("acctplus-api-ssl", "203.0.113.247"), ssh.cmd_sign_certificate("acctplus-api-ssl-2", "acctplus-api-ca"),
                    ssh.cmd_sign_certificate("acctplus-api-ssl_1", "acctplus-api-ca_1"), ssh.cmd_bind("none"), ssh.cmd_bind("Owner SSTP.cert"),
                    ssh.cmd_enable(True), ssh.cmd_enable(False), ssh.cmd_remove_certificate("acctplus-api-ssl"), ssh.cmd_remove_certificate("acctplus-api-ca"),
                    ssh.cmd_remove_certificate("acctplus-api-ssl_1")):
        ssh.check_command(command)
    for call in (lambda: ssh.cmd_remove_certificate("Owner-SSTP"), lambda: ssh.cmd_add_certificate("mine", "x"), lambda: ssh.cmd_sign_certificate("acctplus-api-ssl-100", "acctplus-api-ca"),
                 lambda: ssh.cmd_sign_certificate("acctplus-api-ssl\n", "acctplus-api-ca"), lambda: ssh.cmd_sign_certificate("acctplus-api-ssl", "Owner-CA"),
                 lambda: ssh.cmd_sign_certificate("acctplus-api-ssl", "acctplus-api-ssl"), lambda: ssh.cmd_sign_certificate("acctplus-api-ca", "acctplus-api-ca"),
                 lambda: ssh.cmd_sign_ca("acctplus-api-ssl"), lambda: ssh.cmd_sign_ca("Owner-CA"), lambda: ssh.cmd_add_ca("Owner-CA"), lambda: ssh.cmd_add_ca("acctplus-api-ssl"),
                 lambda: ssh.cmd_add_certificate("acctplus-api-ca", "127.0.0.1"), lambda: ssh.cmd_add_certificate("acctplus-api-ssl", "vpn.example"),
                 lambda: ssh.cmd_add_certificate("acctplus-api-ssl", "127.000.0.1"), lambda: ssh.cmd_add_certificate("acctplus-api-ssl", "x y"),
                 lambda: ssh.cmd_bind('a"; /x'), lambda: ssh.cmd_service("port; /x"), lambda: ssh.cmd_fingerprint("a\nb")):
        with pytest.raises(ssh.SshError):
            call()


def test_the_certificate_sequence_the_setup_sends_is_ca_first_and_the_server_certificate_is_signed_with_it():
    assert ssh.cmd_add_ca("acctplus-api-ca") == "/certificate add name=acctplus-api-ca common-name=acctplus-api-ca key-usage=key-cert-sign,crl-sign days-valid=3660"
    assert ssh.cmd_sign_ca("acctplus-api-ca") == "/certificate sign acctplus-api-ca"
    assert ssh.cmd_add_certificate("acctplus-api-ssl", "203.0.113.247") == (
        "/certificate add name=acctplus-api-ssl common-name=203.0.113.247 subject-alt-name=IP:203.0.113.247 key-usage=digital-signature,key-encipherment,tls-server days-valid=3650")
    assert ssh.cmd_sign_certificate("acctplus-api-ssl", "acctplus-api-ca") == "/certificate sign acctplus-api-ssl ca=acctplus-api-ca"


def test_router_output_is_cleaned_and_read_without_trusting_its_shape():
    noisy = ("\x1b[32mnov/09/2026\x1b[0m\r\nSSTP-server|sstp|ABCDEF0123|nov/09/2030 10:00:00\r\nacctplus-api-ssl|1.2.3.4||\r\nbroken line\r\n"
             "acctplus-api-ca|acctplus-api-ca|" + "ab" * 32 + "|nov/09/2036 10:00:00|true|true\r\ntemplate|t|||false|false\r\n")
    assert ssh.parse_certificates(noisy) == [
        {"name": "SSTP-server", "common_name": "sstp", "fingerprint": "abcdef0123", "invalid_after": "nov/09/2030 10:00:00", "private_key": "", "authority": ""},      # an older listing has no flags
        {"name": "acctplus-api-ssl", "common_name": "1.2.3.4", "fingerprint": "", "invalid_after": "", "private_key": "", "authority": ""},
        {"name": "acctplus-api-ca", "common_name": "acctplus-api-ca", "fingerprint": "ab" * 32, "invalid_after": "nov/09/2036 10:00:00", "private_key": "true", "authority": "true"},
        {"name": "template", "common_name": "t", "fingerprint": "", "invalid_after": "", "private_key": "false", "authority": "false"}]
    assert ssh.first_value("\r\n\x1b[1m7.16 (stable)\x1b[0m\r\n") == "7.16 (stable)" and ssh.first_value("") == ""
    assert ssh.router_error("failure: not enough permissions (9)\r\n").startswith("failure")
    assert ssh.router_error("no such item") and ssh.router_error("bad command name x (line 1 column 1)") and ssh.router_error("7.16 (stable)") == ""


def test_the_host_key_fingerprint_is_the_one_ssh_keygen_prints(tmp_path):
    from ng.ras.routeros_ssh import HostKey, fingerprint_of
    import paramiko, base64
    key = paramiko.ECDSAKey.generate()
    blob = base64.b64encode(key.asbytes()).decode()
    line = HostKey("ecdsa-sha2-nistp256", blob, fingerprint_of(blob)).known_hosts_line("192.0.2.1", 22)
    known = tmp_path / "kh"
    known.write_text(line)
    shown = subprocess.run(["ssh-keygen", "-l", "-f", str(known)], capture_output=True, text=True).stdout
    assert fingerprint_of(blob) in shown and line.startswith("192.0.2.1 ecdsa-sha2-nistp256 ")
    assert HostKey("ssh-rsa", blob, "x").known_hosts_line("192.0.2.1", 2222).startswith("[192.0.2.1]:2222 ssh-rsa ")


# ============================================================================================================ the SSH client: identity first, password never exposed

def test_the_password_is_only_in_the_environment_of_the_ssh_child_and_the_helper_prints_it_for_a_password_prompt_only(rig):
    r = rig()
    runner = r.setup.ssh
    seen = []
    real = runner._spawn
    def spy(argv, env, timeout):
        seen.append((list(argv), dict(env), {path: open(path).read() for path in (env.get("SSH_ASKPASS"),) if path and os.path.exists(path)}, ))
        if env.get("SSH_ASKPASS"):                                              # what the helper does for each kind of prompt
            seen[-1] += ({p: subprocess.run([env["SSH_ASKPASS"], p], capture_output=True, text=True, env=env).stdout for p in ("alice@h's password: ", "Are you sure you want to continue connecting (yes/no)? ")},)
        return real(argv, env, timeout)
    runner._spawn = spy
    key = runner.probe_host_key("127.0.0.1", r.ssh.port)
    assert runner.run("127.0.0.1", r.ssh.port, "IBS", PASSWORD, key, ssh.cmd_version()).strip() == "6.49.23 (long-term)"
    probe, run = seen
    assert "ACCTPLUS_SSH_PASSWORD" not in probe[1] and "SSH_ASKPASS" not in probe[1] and r.ssh.auth_attempts == [("IBS", True)]        # the probe carried no credential at all
    assert all(PASSWORD not in part for part in run[0]) and run[1]["ACCTPLUS_SSH_PASSWORD"] == PASSWORD and all(PASSWORD not in text for text in run[2].values())
    assert run[3]["alice@h's password: "].strip() == PASSWORD and run[3]["Are you sure you want to continue connecting (yes/no)? "] == ""
    assert set(run[1]) <= {"PATH", "HOME", "LANG", "LC_ALL", "SSH_ASKPASS", "SSH_ASKPASS_REQUIRE", "DISPLAY", "ACCTPLUS_SSH_PASSWORD"}          # the child inherits nothing else
    assert "StrictHostKeyChecking=yes" in run[0] and "BatchMode=yes" in probe[0] and "StrictHostKeyChecking=accept-new" in probe[0]


def test_a_key_that_is_not_the_confirmed_one_is_refused_before_authentication(rig):
    r = rig()
    other = FakeRouterSsh(RouterCli(r.api), users={"IBS": PASSWORD})                # another device (or an impostor) answers where the confirmed router was
    try:
        key = r.setup.ssh.probe_host_key("127.0.0.1", r.ssh.port)
        with pytest.raises(ssh.SshError, match="ssh_host_key_mismatch"):
            r.setup.ssh.run("127.0.0.1", other.port, "IBS", PASSWORD, key, ssh.cmd_version())
        assert other.auth_attempts == []                                           # not even the password was offered
    finally:
        other.close()


def test_the_runner_itself_refuses_any_command_that_is_not_in_the_allowlist_before_it_starts_ssh(rig):
    r = rig()
    key = r.setup.ssh.probe_host_key("127.0.0.1", r.ssh.port)
    started = len(r.setup.ssh.calls)
    for command in ("/system reboot", "/user print", '/certificate remove [find name="Owner-SSTP"]', ":put [/system resource get version]; /system reboot"):
        with pytest.raises(ssh.SshError, match="command_not_allowed"):
            r.setup.ssh.run("127.0.0.1", r.ssh.port, "IBS", PASSWORD, key, command)
    assert len(r.setup.ssh.calls) == started and r.ssh.auth_attempts == []


def test_wrong_credentials_closed_ports_and_unreachable_routers_have_their_own_codes(rig):
    r = rig()
    key = r.setup.ssh.probe_host_key("127.0.0.1", r.ssh.port)
    with pytest.raises(ssh.SshError, match="ssh_auth_failed"):
        r.setup.ssh.run("127.0.0.1", r.ssh.port, "IBS", "not-the-password", key, ssh.cmd_version())
    with pytest.raises(ssh.SshError, match="ssh_credentials_invalid"):
        r.setup.ssh.run("127.0.0.1", r.ssh.port, "bad user;x", PASSWORD, key, ssh.cmd_version())
    with pytest.raises(ssh.SshError, match="ssh_port_closed"):
        r.setup.ssh.probe_host_key("127.0.0.1", 1)
    with pytest.raises(ssh.SshError, match="ssh_client_missing"):
        ssh.SshRunner(binary="/nonexistent/ssh").probe_host_key("127.0.0.1", r.ssh.port)


# ============================================================================================================ when no setup is needed, none is offered

def test_a_working_api_ssl_is_used_as_it_is_with_no_ssh_session_at_all(rig):
    r = rig(serving=True)
    r.cli.install("Owner-api", bind=True)
    answer = r.w.post("/api/management/ras/test", {"host": "127.0.0.1", "api_port": r.api.port, "username": "IBS", "password": PASSWORD, "tls_fingerprint": r.api.fingerprint}).json()
    assert answer["status"] == "connected" and answer["monitoring"] == "available" and answer["kick"] == "not_verified"
    assert r.ssh.connections == 0 and r.cli.log == []                                # the router was not touched and SSH was not even opened


def test_a_certificate_that_is_only_unpinned_goes_through_the_trust_step_not_the_setup(rig):
    r = rig(serving=True)
    answer = r.w.post("/api/management/ras/test", {"host": "127.0.0.1", "api_port": r.api.port, "username": "IBS", "password": PASSWORD}).json()
    assert answer["status"] == "certificate_unpinned" and answer["certificate"]["fingerprint"] == r.api.fingerprint and r.ssh.connections == 0


def test_without_a_certificate_the_test_reports_tls_unavailable_and_the_password_is_never_sent_to_api(rig):
    r = rig()
    answer = r.w.post("/api/management/ras/test", {"host": "127.0.0.1", "api_port": r.api.port, "username": "IBS", "password": PASSWORD, "tls_fingerprint": "ab" * 32}).json()
    assert answer["status"] == "tls_unavailable" and answer["steps"]["tls"] == "failed" and r.device.logins == [] and r.ssh.connections == 0


# ============================================================================================================ the plan: identity, then a read-only look

def test_the_first_call_learns_the_ssh_identity_and_uses_no_credential(rig):
    r = rig()
    answer = r.post("plan").json()
    assert answer["step"] == "host_key" and answer["host_key"]["fingerprint"] == r.ssh.fingerprint and answer["host_key"]["algorithm"] == "ecdsa-sha2-nistp256"
    assert answer["host_key"]["legacy"] is False and r.ssh.auth_attempts == [] and r.cli.log == []


def test_an_identity_the_owner_did_not_confirm_is_refused_before_the_password(rig):
    r = rig()
    answer = r.post("plan", r.body(ssh_fingerprint="SHA256:" + "A" * 43)).json()
    assert answer["step"] == "blocked" and answer["blocker"] == "ssh_host_key_changed" and r.ssh.auth_attempts == [] and r.cli.log == []


def test_the_plan_reads_the_router_and_changes_nothing(rig):
    r = rig(certs=[{"name": "Owner-SSTP", "common_name": "vpn.example", "fingerprint": "a" * 64, "invalid_after": "nov/09/2030 10:00:00"}])
    first, second = r.plan(), r.plan()
    plan = first["plan"]
    assert first["step"] == "plan" and plan["router"] == {"version": "6.49.23 (long-term)", "identity": "MIK-Setup"} and plan["service"]["certificate"] == "none"
    assert [a["kind"] for a in plan["actions"]] == ["create_ca", "sign_ca", "create_certificate", "sign_certificate", "bind_certificate"]
    assert [a["name"] for a in plan["actions"][:4]] == ["acctplus-api-ca", "acctplus-api-ca", "acctplus-api-ssl", "acctplus-api-ssl"] and plan["actions"][3]["ca"] == "acctplus-api-ca"
    assert plan["actions"][2]["san"] == "IP:127.0.0.1" and plan["actions"][2]["common_name"] == "127.0.0.1"
    assert plan["commands"] == [ssh.cmd_add_ca("acctplus-api-ca"), ssh.cmd_sign_ca("acctplus-api-ca"), ssh.cmd_add_certificate("acctplus-api-ssl", "127.0.0.1"),
                                ssh.cmd_sign_certificate("acctplus-api-ssl", "acctplus-api-ca"), ssh.cmd_bind("acctplus-api-ssl")]
    assert plan["other_certificates"] == ["Owner-SSTP"] and plan["hash"] == second["plan"]["hash"]                  # the same router gives the same plan
    assert r.writes() == [] and set(r.cli.certs) == {"Owner-SSTP"} and r.cli.service["certificate"] == "none" and r.cli.unexpected == []
    assert r.cli.log == [ssh.cmd_inspect()] * 2                                                                     # one read-only login per plan, nothing else


# ============================================================================================================ apply: certificate, binding, the certificate really presented, pin, API

@pytest.mark.parametrize("flavour", [
    {"version": "6.49.23 (long-term)", "fingerprint": "sha256"},
    {"version": "6.49.23 (long-term)", "fingerprint": "sha1"},
    {"version": "7.16 (stable)", "fingerprint": "sha256", "sign_polls": 3},
])
def test_the_setup_creates_binds_cross_checks_pins_and_connects(rig, flavour):
    version = flavour["version"]
    r = rig(version=version, fingerprint=flavour["fingerprint"], sign_polls=flavour.get("sign_polls", 0),
            certs=[{"name": "Owner-SSTP", "common_name": "vpn.example", "fingerprint": "b" * 64, "invalid_after": "nov/09/2030 10:00:00"}], address="192.0.2.10/32", tls_version="only-1.2")
    plan = r.plan()
    done = r.apply(plan)
    assert done.status_code == 200, done.text
    body = done.json()
    assert body["step"] == "done" and body["status"] == "connected" and body["cross_checked"] is True
    assert body["certificate"] == {"name": "acctplus-api-ssl", "created": True, "ca": "acctplus-api-ca", "ca_created": True}
    assert body["identity"] == {"subject": "127.0.0.1", "san": ["127.0.0.1"], "issuer": "acctplus-api-ca", "self_signed": False, "expires": body["identity"]["expires"]} and body["identity"]["expires"]
    assert body["fingerprint"] == r.api.fingerprint == r.cli.files["acctplus-api-ssl"][2] and body["fingerprint_display"].count(":") == 31
    assert r.cli.signed_with == {"acctplus-api-ssl": "acctplus-api-ca"}                                              # the server certificate was signed by the setup's own CA
    assert body["test"]["monitoring"] == "available" and body["test"]["kick"] == "not_verified" and body["test"]["sessions_seen"] == 1 and body["test"]["version"] == version
    assert r.writes() == plan["plan"]["commands"]                                                                    # exactly what the Owner confirmed, in that order
    assert r.cli.service == {"disabled": False, "port": str(r.api.port), "certificate": "acctplus-api-ssl", "address": "192.0.2.10/32", "tls-version": "only-1.2"}      # only the binding changed
    assert set(r.cli.certs) == {"Owner-SSTP", "acctplus-api-ca", "acctplus-api-ssl"} and r.cli.certs["Owner-SSTP"]["fingerprint"] == "b" * 64 and r.cli.unexpected == []
    assert [c for c, _ in r.audit()] == ["ras.api_setup.begin", "ras.api_setup.done"]
    assert r.device.removals() == [] or all(x.startswith("=.id=*FFFFFF") for x in r.device.removals())              # reading and checking never removed a session
    assert len(r.device.ppp) == 1


def test_a_router_with_only_the_legacy_ssh_algorithms_is_reached_and_the_owner_is_told(rig):
    r = rig(legacy=True)
    first = r.post("plan").json()
    assert first["step"] == "host_key" and first["host_key"]["legacy"] is True and first["host_key"]["algorithm"] == "ssh-rsa"
    plan = r.plan()
    assert plan["plan"]["ssh_legacy"] is True
    assert r.apply(plan).json()["status"] == "connected"
    assert any(kind == "run" and "KexAlgorithms=+diffie-hellman-group14-sha1" in " ".join(argv) for kind, argv in r.setup.ssh.calls)        # the older algorithms were asked for, for this router only


def test_the_result_can_be_saved_through_the_normal_form_and_supports_monitoring_and_kick(rig):
    r = rig()
    body = r.apply(r.plan()).json()
    nas = next(row for row in r.w.http.get("/api/nas", headers=r.w.owner).json()["items"])["id"]
    assert r.w.post(f"/api/ras/nas/{nas}", {"endpoint": "127.0.0.1"}).status_code == 200
    saved = r.w.post(f"/api/ras/nas/{nas}/management", {"api_port": r.api.port, "username": "IBS", "password": PASSWORD, "tls_fingerprint": body["fingerprint"],
                                                         "monitor_enabled": True, "kick_enabled": True, "disconnect_method": "api"})
    assert saved.status_code == 200, saved.text
    view = saved.json()
    assert view["status"] == "connected" and view["monitor_enabled"] and view["kick_enabled"] and view["tls_fingerprint"] == r.api.fingerprint and view["password_set"] and PASSWORD not in saved.text
    r.manage.stop_wait, r.manage.sleep = 0.1, lambda seconds: None
    assert r.manage.poll_all()["ok"] == 1                                                                           # the scheduled read of /ppp active works over the new certificate
    assert [row["name"] for row in r.device.ppp] == ["cust-a"] and not any(x for x in r.device.removals() if not x.startswith("=.id=*FFFFFF"))


# ============================================================================================================ repeating the setup, and what an earlier run left

def test_repeating_the_setup_creates_no_duplicate_certificate(rig):
    r = rig()
    plan = r.plan()
    assert r.apply(plan).json()["step"] == "done"
    again = r.plan()
    assert again["step"] == "nothing_to_do" and again["plan"]["actions"] == []
    stale = r.apply(plan).json()
    assert stale["step"] == "blocked" and stale["blocker"] == "setup_plan_changed"                                    # the old confirmation does not apply to the router as it is now
    assert sorted(n for n in r.cli.certs if n.startswith("acctplus")) == ["acctplus-api-ca", "acctplus-api-ssl"] and len([c for c in r.writes() if c.startswith("/certificate add")]) == 2


def test_a_signed_unbound_certificate_from_an_interrupted_run_is_reused_not_duplicated(rig):
    r = rig()
    r.cli.install("acctplus-api-ssl", common_name="127.0.0.1")
    plan = r.plan()
    assert [a["kind"] for a in plan["plan"]["actions"]] == ["bind_certificate"] and plan["plan"]["actions"][0]["reuse"] is True
    body = r.apply(plan).json()
    assert body["status"] == "connected" and body["certificate"]["created"] is False and body["cross_checked"] is True
    assert r.writes() == [ssh.cmd_bind("acctplus-api-ssl")] and list(r.cli.certs) == ["acctplus-api-ssl"]


def test_a_half_made_or_expired_certificate_is_not_reused_and_not_deleted(rig):
    r = rig(certs=[{"name": "acctplus-api-ssl", "common_name": "127.0.0.1", "fingerprint": "", "invalid_after": ""}])           # added, never signed
    r.cli.install("acctplus-api-ssl-2", expired=True)
    plan = r.plan()
    assert next(a for a in plan["plan"]["actions"] if a["kind"] == "create_certificate") == {"kind": "create_certificate", "name": "acctplus-api-ssl-3", "common_name": "127.0.0.1",
                                                                                          "san": "IP:127.0.0.1", "days_valid": 3650, "key_usage": ["digital-signature", "key-encipherment", "tls-server"]}
    assert r.apply(plan).json()["status"] == "connected"
    assert set(r.cli.certs) == {"acctplus-api-ssl", "acctplus-api-ssl-2", "acctplus-api-ssl-3", "acctplus-api-ca"}    # nothing the setup did not create was removed


# ============================================================================================================ what the setup refuses to touch

def test_a_certificate_the_owner_already_bound_is_never_replaced(rig):
    r = rig()
    r.cli.install("Owner-api", bind=True)
    r.api.unserve()                                                                                                  # bound, yet TLS 1.2 cannot be established (a faulty or unsuitable certificate)
    answer = r.plan()
    assert answer["step"] == "blocked" and answer["blocker"] == "api_ssl_certificate_present" and answer["detail"] == "Owner-api"
    assert r.writes() == [] and r.cli.service["certificate"] == "Owner-api"


def test_a_different_api_port_or_a_missing_service_is_reported_not_fixed(rig):
    r = rig()
    other = r.plan(api_port=8730)
    assert other["step"] == "blocked" and other["blocker"] == "api_ssl_port_differs" and "8730" in other["detail"] and r.writes() == []
    r.cli.missing_properties = {"disabled", "port", "certificate"}
    gone = r.plan()
    assert gone["step"] == "blocked" and gone["blocker"] == "api_ssl_missing" and r.writes() == []


def test_a_switched_off_service_is_switched_on_only_when_the_plan_says_so_and_switched_off_again_on_failure(rig):
    r = rig(disabled=True)
    plan = r.plan()
    assert plan["plan"]["actions"][0] == {"kind": "enable_service"} and plan["plan"]["commands"][0] == ssh.cmd_enable(True) and plan["plan"]["service"]["disabled"] is True
    r.cli.fail = {"sign"}
    failed = r.apply(plan).json()
    assert failed["step"] == "failed" and failed["rolled_back"] is True and failed["restored"]["service"] == "disabled_again" and r.cli.service["disabled"] is True
    r.cli.fail = set()
    ok = r.apply(r.plan()).json()
    assert ok["status"] == "connected" and r.cli.service["disabled"] is False


# ============================================================================================================ failures: only what the setup changed is undone

@pytest.mark.parametrize("failing", ["add", "sign", "add_server", "sign_server", "bind"])
def test_a_failed_step_undoes_only_the_setups_own_changes(rig, failing):
    r = rig(certs=[{"name": "Owner-SSTP", "common_name": "vpn.example", "fingerprint": "c" * 64, "invalid_after": "nov/09/2030 10:00:00"}], address="192.0.2.10/32")
    before = json.dumps(r.cli.service, sort_keys=True)
    plan = r.plan()
    r.cli.fail = {failing}
    body = r.apply(plan).json()
    assert body["step"] == "failed" and body["rolled_back"] is True and body["restored"]["errors"] == []
    assert not {"acctplus-api-ssl", "acctplus-api-ca"} & set(r.cli.certs) and "Owner-SSTP" in r.cli.certs and json.dumps(r.cli.service, sort_keys=True) == before
    assert r.cli.service["certificate"] == "none" and r.api.serving is False and r.cli.unexpected == []
    assert [c for c, _ in r.audit()] == ["ras.api_setup.begin", "ras.api_setup.rolled_back"]


def test_a_router_that_presents_another_certificate_than_it_created_is_rolled_back(rig):
    r = rig()
    r.cli.install("acctplus-other", common_name="other")
    r.cli.present_other = True
    plan = r.plan()
    body = r.apply(plan).json()
    assert body["step"] == "failed" and body["failure"] == "certificate_mismatch" and body["rolled_back"] is True
    assert r.cli.service["certificate"] == "none" and not {"acctplus-api-ssl", "acctplus-api-ca"} & set(r.cli.certs) and "acctplus-other" in r.cli.certs        # the foreign one is not ours to remove


def test_a_router_that_never_reports_the_new_certificate_is_not_trusted_and_is_undone(rig):
    r = rig(fingerprint="none")
    body = r.apply(r.plan()).json()
    assert body["step"] == "failed" and body["failure"] == "ca_not_ready" and body["rolled_back"] is True               # the CA is never reported as signed: the server certificate is not even created
    assert r.cli.service["certificate"] == "none" and r.cli.certs == {} and not any(c.startswith("/certificate sign acctplus-api-ssl") for c in r.cli.log)


def test_a_router_that_refuses_the_write_policy_is_reported_and_left_as_it_was(rig):
    r = rig()
    r.cli.deny_write = True
    body = r.apply(r.plan()).json()
    assert body["step"] == "failed" and body["failure"] == "router_command_failed" and "permissions" in body["detail"] and body["rolled_back"] is True
    assert r.cli.certs == {} and r.cli.service["certificate"] == "none"


# ============================================================================================================ the Owner's confirmation is exactly what is applied

def test_the_setup_needs_the_confirmation_of_the_plan_it_applies(rig):
    r = rig()
    plan = r.plan()
    for body in (r.body(ssh_fingerprint=plan["plan"]["ssh_fingerprint"], plan_hash=plan["plan"]["hash"]),                    # no confirm
                 r.body(ssh_fingerprint=plan["plan"]["ssh_fingerprint"], confirm=True),                                        # no plan
                 r.body(plan_hash=plan["plan"]["hash"], confirm=True)):                                                        # no identity
        refused = r.post("apply", body)
        assert refused.status_code == 400 and refused.json()["detail"] == "setup_not_confirmed"
    assert r.writes() == []
    r.cli.install("Owner-new")                                                                                      # the router changes after the Owner looked
    stale = r.apply(plan).json()
    assert stale["step"] == "blocked" and stale["blocker"] == "setup_plan_changed" and r.writes() == []
    wrong = r.post("apply", r.body(ssh_fingerprint="SHA256:" + "B" * 43, plan_hash=plan["plan"]["hash"], confirm=True)).json()
    assert wrong["blocker"] == "ssh_host_key_changed" and r.writes() == []


def test_invalid_credentials_or_a_closed_ssh_port_are_reported_precisely_and_nothing_is_pretended(rig):
    r = rig()
    fp = r.identity()
    bad = r.post("plan", r.body(password="wrong-password", ssh_fingerprint=fp)).json()
    assert bad["step"] == "blocked" and bad["blocker"] == "ssh_auth_failed" and r.cli.log == []
    closed = r.post("plan", r.body(ssh_port=1)).json()
    assert closed["step"] == "blocked" and closed["blocker"] == "ssh_port_closed"
    assert r.w.post("/api/management/ras/setup/plan", r.body(password=""), r.w.owner).json()["detail"] == "management_credentials_required"
    assert r.post("plan", r.body(ssh_port=70000)).json()["detail"] == "ssh_port_invalid"


# ============================================================================================================ rollback on request, and who may do any of this

def test_a_rollback_restores_only_what_the_setup_changed(rig):
    r = rig(certs=[{"name": "Owner-SSTP", "common_name": "vpn.example", "fingerprint": "d" * 64, "invalid_after": "nov/09/2030 10:00:00"}])
    assert r.apply(r.plan()).json()["status"] == "connected"
    r.cli.install("Owner-new", bind=True)                                                                           # the Owner later bound a certificate of their own
    fp = r.ssh.fingerprint
    refused = r.post("rollback", r.body(ssh_fingerprint=fp))
    assert refused.status_code == 400 and refused.json()["detail"] == "setup_not_confirmed"
    undone = r.post("rollback", r.body(ssh_fingerprint=fp, confirm=True)).json()
    assert undone["step"] == "rolled_back" and undone["restored"]["binding"] == "unchanged" and undone["restored"]["certificate"] == "removed"
    assert r.cli.service["certificate"] == "Owner-new" and set(r.cli.certs) == {"Owner-SSTP", "Owner-new"}                # their binding and certificates were not touched
    assert [c for c in r.cli.log if c.startswith("/certificate remove")] == [ssh.cmd_remove_certificate("acctplus-api-ssl"), ssh.cmd_remove_certificate("acctplus-api-ca")]      # the leaf before its CA
    again = r.post("rollback", r.body(ssh_fingerprint=fp, confirm=True)).json()
    assert again["step"] == "nothing_to_do"
    assert [c for c, _ in r.audit()] == ["ras.api_setup.begin", "ras.api_setup.done", "ras.api_setup.rolled_back"]


def test_a_rollback_puts_the_previous_binding_back_when_the_setup_is_still_the_one_bound(rig):
    r = rig()
    assert r.apply(r.plan()).json()["status"] == "connected"
    undone = r.post("rollback", r.body(ssh_fingerprint=r.ssh.fingerprint, confirm=True)).json()
    assert undone["restored"] == {"binding": "restored", "certificate": "removed", "service": "unchanged", "errors": []}
    assert r.cli.service["certificate"] == "none" and r.cli.certs == {} and r.api.serving is False


def test_a_certificate_that_is_still_bound_is_never_removed_by_a_rollback(rig):
    r = rig()
    assert r.apply(r.plan()).json()["status"] == "connected"
    r.cli.ignore_bind = True                                                                                        # the router will not take the binding back
    undone = r.post("rollback", r.body(ssh_fingerprint=r.ssh.fingerprint, confirm=True)).json()
    assert undone["restored"]["binding"] == "failed" and undone["restored"]["certificate"] == "kept"
    assert {"acctplus-api-ssl", "acctplus-api-ca"} <= set(r.cli.certs) and r.cli.service["certificate"] == "acctplus-api-ssl" and not any(c.startswith("/certificate remove") for c in r.cli.log)


def test_an_interrupted_setup_can_be_rolled_back_from_its_record(rig):
    r = rig()
    plan = r.plan()
    r.cli.run(ssh.cmd_add_certificate("acctplus-api-ssl", "127.0.0.1"))                                                      # the setup died after creating the certificate
    with r.w.app.state.sessions() as db:
        r.w.app.state.directory._audit(db, None, "ras.api_setup.begin", "router", "127.0.0.1", {"host": "127.0.0.1", "plan": plan["plan"]["hash"], "certificate": "acctplus-api-ssl",
                                       "creating": True, "previous_certificate": "none", "previous_disabled": False, "enabling": False})
        db.commit()
    undone = r.post("rollback", r.body(ssh_fingerprint=r.ssh.fingerprint, confirm=True)).json()
    assert undone["step"] == "rolled_back" and undone["restored"]["certificate"] == "removed" and r.cli.certs == {}


def test_only_the_owner_can_plan_apply_or_roll_back(rig):
    r = rig()
    _, admin = r.w.admin("netops", "reseller_admin", r.w.a, grants=["ras.read", "nas.edit"])
    for step in ("plan", "apply", "rollback"):
        refused = r.post(step, r.body(), admin)
        assert refused.status_code == 403 and refused.json()["detail"] == "owner_only"
    assert r.ssh.connections == 0 and r.cli.log == []
    assert r.w.http.post("/api/management/ras/setup/plan", json=r.body()).status_code == 401


def test_the_password_is_nowhere_in_the_audit_the_responses_or_the_ssh_argument_lists(rig):
    r = rig()
    plan = r.plan()
    texts = [json.dumps(plan), r.apply(plan).text, json.dumps(r.audit()), json.dumps([argv for _, argv in r.setup.ssh.calls])]
    r.post("rollback", r.body(ssh_fingerprint=r.ssh.fingerprint, confirm=True))
    texts.append(json.dumps(r.audit()))
    for text in texts:
        assert PASSWORD not in text
    assert r.w.http.get("/api/audit", headers=r.w.owner).text.count(PASSWORD) == 0


def test_an_unpinned_router_with_no_certificate_is_reported_as_having_none_not_as_unpinned(rig):
    r = rig()
    answer = r.w.post("/api/management/ras/test", {"host": "127.0.0.1", "api_port": r.api.port, "username": "IBS", "password": PASSWORD}).json()
    assert answer["status"] == "tls_unavailable" and answer["certificate"] is None and answer["steps"]["tls"] == "failed" and r.device.logins == []
    r.api.close()
    closed = r.w.post("/api/management/ras/test", {"host": "127.0.0.1", "api_port": r.api.port, "username": "IBS", "password": PASSWORD}).json()
    assert closed["status"] in {"port_unreachable", "router_offline"}


# ============================================================================================================ the RouterOS 6.49 certificate chain (the first real run failed with `CA not found`)

def test_the_failure_of_the_first_real_run_is_reproduced_by_the_router_imitation_and_the_setup_never_sends_that_command(rig):
    r = rig()
    r.cli.run(ssh.cmd_add_certificate("acctplus-api-ssl", "127.0.0.1"))
    assert r.cli.run("/certificate sign acctplus-api-ssl").strip() == "failure: CA not found"                    # a server certificate signed with no CA: what RouterOS 6.49.23 answered
    assert r.cli.run("/certificate sign acctplus-api-ssl ca=missing").strip() == "failure: CA not found"
    assert r.cli.certs["acctplus-api-ssl"]["pending"] is True                                                      # and nothing was signed
    r.cli.certs.clear()
    r.cli.log.clear()
    body = r.apply(r.plan()).json()
    assert body["status"] == "connected"
    assert not any(c in {"/certificate sign acctplus-api-ssl", "/certificate sign acctplus-api-ssl-2"} for c in r.cli.log)
    assert [c for c in r.cli.log if c.startswith("/certificate sign")] == ["/certificate sign acctplus-api-ca", "/certificate sign acctplus-api-ssl ca=acctplus-api-ca"]


def test_the_server_certificate_is_signed_only_after_the_ca_is_a_signed_ca_with_a_key(rig):
    r = rig(sign_polls=3)
    body = r.apply(r.plan()).json()
    assert body["status"] == "connected"
    log = r.cli.log
    sign_ca, add_server, sign_server = log.index(ssh.cmd_sign_ca("acctplus-api-ca")), log.index(ssh.cmd_add_certificate("acctplus-api-ssl", "127.0.0.1")), \
        log.index(ssh.cmd_sign_certificate("acctplus-api-ssl", "acctplus-api-ca"))
    assert log.index(ssh.cmd_add_ca("acctplus-api-ca")) < sign_ca < add_server < sign_server < log.index(ssh.cmd_bind("acctplus-api-ssl"))
    assert log[sign_ca + 1:add_server].count(ssh.cmd_certificates()) >= 4                                          # it kept reading until the CA showed a fingerprint (3 empty reads first)
    assert log[add_server + 1:sign_server].count(ssh.cmd_certificates()) == 0
    after_sign = log[sign_server + 1:log.index(ssh.cmd_bind("acctplus-api-ssl"))]
    assert after_sign.count(ssh.cmd_certificates()) >= 4                                                           # and kept reading until the server certificate was signed too


@pytest.mark.parametrize("naming", ["suffix", "copy"])
def test_the_certificate_names_routeros_returns_are_used_not_the_assumed_ones(rig, naming):
    r = rig(sign_naming=naming)
    plan = r.plan()
    body = r.apply(plan).json()
    assert body["step"] == "done" and body["certificate"] == {"name": "acctplus-api-ssl_1", "created": True, "ca": "acctplus-api-ca_1", "ca_created": True}
    assert r.cli.log[-1] != "" and ssh.cmd_sign_certificate("acctplus-api-ssl", "acctplus-api-ca_1") in r.cli.log and ssh.cmd_bind("acctplus-api-ssl_1") in r.cli.log
    assert r.cli.service["certificate"] == "acctplus-api-ssl_1" and r.cli.signed_with["acctplus-api-ssl_1"] == "acctplus-api-ca_1" and r.cli.unexpected == []
    assert r.plan()["step"] == "nothing_to_do"                                                                     # the next plan sees the signed, bound certificate: nothing to repeat
    undone = r.post("rollback", r.body(ssh_fingerprint=r.ssh.fingerprint, confirm=True)).json()
    assert undone["restored"] == {"binding": "restored", "certificate": "removed", "service": "unchanged", "errors": []}
    assert r.cli.certs == {} and r.cli.service["certificate"] == "none"                                            # templates and signed copies alike, and nothing else


def test_a_signed_certificate_under_a_name_that_is_not_the_setups_own_is_refused_and_never_touched(rig):
    r = rig(sign_naming="other", certs=[{"name": "Owner-SSTP", "common_name": "vpn.example", "fingerprint": "e" * 64, "invalid_after": "nov/09/2030 10:00:00"}])
    body = r.apply(r.plan()).json()
    assert body["step"] == "failed" and body["failure"] == "unexpected_certificate_name" and body["detail"] == "signed-acctplus-api-ca" and body["rolled_back"] is True
    assert r.cli.service["certificate"] == "none" and "Owner-SSTP" in r.cli.certs
    assert not any("signed-" in c for c in r.cli.log if c.startswith(("/certificate remove", "/certificate sign acctplus-api-ssl", "/ip service")))
    assert not any(c.startswith("/certificate add name=acctplus-api-ssl") for c in r.cli.log)                      # it stopped at the CA, before creating anything else


def test_a_router_that_does_not_report_the_key_flags_still_works_because_the_end_to_end_check_settles_it(rig):
    r = rig(flags="unreported")
    body = r.apply(r.plan()).json()
    assert body["step"] == "done" and body["status"] == "connected" and body["cross_checked"] is True


def test_a_ca_that_is_signed_but_holds_no_private_key_is_never_used_and_is_removed(rig):
    r = rig()
    r.cli.ca_without_key = True
    body = r.apply(r.plan()).json()
    assert body["step"] == "failed" and body["failure"] == "ca_not_usable" and body["rolled_back"] is True and body["restored"]["certificate"] == "removed"
    assert r.cli.certs == {} and r.cli.service["certificate"] == "none" and not any(c.startswith("/certificate sign acctplus-api-ssl") for c in r.cli.log)


def test_a_server_certificate_that_never_finishes_signing_is_not_bound_and_both_certificates_are_removed(rig):
    r = rig()
    r.cli.hold_server = True
    body = r.apply(r.plan()).json()
    assert body["step"] == "failed" and body["failure"] == "certificate_not_ready" and body["rolled_back"] is True and body["restored"]["certificate"] == "removed"
    assert r.cli.certs == {} and r.cli.service["certificate"] == "none" and not any(c.startswith("/ip service set api-ssl certificate=") for c in r.cli.log)


def test_a_certificate_without_the_management_ip_in_its_subject_alternative_name_is_rolled_back(rig):
    r = rig()
    r.cli.ignore_san = True
    body = r.apply(r.plan()).json()
    assert body["step"] == "failed" and body["failure"] == "certificate_identity_mismatch" and body["rolled_back"] is True
    assert r.cli.certs == {} and r.cli.service["certificate"] == "none" and r.api.serving is False


def test_a_certificate_that_is_not_issued_by_the_setups_ca_is_rolled_back(rig):
    r = rig()
    r.cli.issue_self_signed = True                                                                                  # the router ignores ca= and signs with itself
    body = r.apply(r.plan()).json()
    assert body["step"] == "failed" and body["failure"] == "certificate_issuer_mismatch" and "acctplus-api-ca" in body["detail"] and body["rolled_back"] is True
    assert r.cli.certs == {} and r.cli.service["certificate"] == "none"


def test_a_ca_from_an_earlier_run_is_reused_and_survives_a_failed_attempt_with_every_unrelated_certificate(rig):
    r = rig(certs=[{"name": "Owner-SSTP", "common_name": "vpn.example", "fingerprint": "f" * 64, "invalid_after": "nov/09/2030 10:00:00"}])
    r.cli.install("Owner-CA", common_name="Owner-CA", ca=True)
    r.cli.install("acctplus-api-ca", common_name="acctplus-api-ca", ca=True)                                        # this setup's own, signed, from an interrupted run
    plan = r.plan()
    assert [a["kind"] for a in plan["plan"]["actions"]] == ["create_certificate", "sign_certificate", "bind_certificate"] and plan["plan"]["actions"][1]["ca_reuse"] is True
    r.cli.fail = {"sign_server"}
    failed = r.apply(plan).json()
    assert failed["step"] == "failed" and failed["rolled_back"] is True and failed["restored"]["certificate"] == "removed"
    assert set(r.cli.certs) == {"Owner-SSTP", "Owner-CA", "acctplus-api-ca"} and not any(c.startswith("/certificate add name=acctplus-api-ca") for c in r.cli.log)
    r.cli.fail = set()
    ok = r.apply(r.plan()).json()                                                                                   # the retry signs with the CA that is already there
    assert ok["status"] == "connected" and ok["certificate"]["ca"] == "acctplus-api-ca" and ok["certificate"]["ca_created"] is False
    assert set(r.cli.certs) == {"Owner-SSTP", "Owner-CA", "acctplus-api-ca", "acctplus-api-ssl"}
    undone = r.post("rollback", r.body(ssh_fingerprint=r.ssh.fingerprint, confirm=True)).json()
    assert undone["restored"]["certificate"] == "removed" and set(r.cli.certs) == {"Owner-SSTP", "Owner-CA", "acctplus-api-ca"}      # a rollback leaves the CA it did not create


def test_retrying_after_a_failure_leaves_exactly_one_ca_and_one_server_certificate(rig):
    r = rig()
    r.cli.fail = {"sign_server"}
    assert r.apply(r.plan()).json()["step"] == "failed" and r.cli.certs == {}
    r.cli.fail = {"bind"}
    assert r.apply(r.plan()).json()["step"] == "failed" and r.cli.certs == {}
    r.cli.fail = set()
    assert r.apply(r.plan()).json()["status"] == "connected"
    assert sorted(r.cli.certs) == ["acctplus-api-ca", "acctplus-api-ssl"]                                           # the same names again: no -2, no leftovers, no duplicates
    assert r.plan()["step"] == "nothing_to_do"
    assert [c for c, _ in r.audit()] == ["ras.api_setup.begin", "ras.api_setup.rolled_back"] * 2 + ["ras.api_setup.begin", "ras.api_setup.done"]


def test_an_unexpected_error_after_a_change_still_rolls_the_router_back(rig):
    r = rig()
    plan = r.plan()
    def boom(*args, **kwargs):
        raise RuntimeError("unexpected")
    r.setup._cross_check = boom
    try:
        answer = r.apply(plan)
        assert answer.status_code == 500                                                                            # the error is not hidden ...
    except RuntimeError:
        pass
    assert r.cli.certs == {} and r.cli.service["certificate"] == "none"                                            # ... and the router is back as it was
    assert [c for c, _ in r.audit()] == ["ras.api_setup.begin", "ras.api_setup.rolled_back"] and r.audit()[-1][1]["reason"] == "setup_internal_error"


def test_a_rollback_from_the_record_of_a_setup_that_died_midway_removes_the_leaf_then_its_ca(rig):
    r = rig(certs=[{"name": "Owner-SSTP", "common_name": "vpn.example", "fingerprint": "a" * 64, "invalid_after": "nov/09/2030 10:00:00"}])
    plan = r.plan()
    for command in (ssh.cmd_add_ca("acctplus-api-ca"), ssh.cmd_sign_ca("acctplus-api-ca"), ssh.cmd_add_certificate("acctplus-api-ssl", "127.0.0.1")):        # the setup died here
        assert r.cli.run(command) == ""
    with r.w.app.state.sessions() as db:
        r.w.app.state.directory._audit(db, None, "ras.api_setup.begin", "router", "127.0.0.1", {"host": "127.0.0.1", "plan": plan["plan"]["hash"], "certificate": "acctplus-api-ssl",
                                       "creating": ["acctplus-api-ca", "acctplus-api-ssl"], "existing": [], "previous_certificate": "none", "previous_disabled": False, "enabling": False})
        db.commit()
    undone = r.post("rollback", r.body(ssh_fingerprint=r.ssh.fingerprint, confirm=True)).json()
    assert undone["step"] == "rolled_back" and undone["restored"]["certificate"] == "removed" and set(r.cli.certs) == {"Owner-SSTP"}
    assert [c for c in r.cli.log if c.startswith("/certificate remove")] == [ssh.cmd_remove_certificate("acctplus-api-ssl"), ssh.cmd_remove_certificate("acctplus-api-ca")]


def test_the_confirmed_plan_lists_the_ca_and_the_subject_alternative_name_before_anything_is_done(rig):
    r = rig()
    plan = r.plan()["plan"]
    assert [(a["kind"], a.get("name")) for a in plan["actions"]] == [("create_ca", "acctplus-api-ca"), ("sign_ca", "acctplus-api-ca"), ("create_certificate", "acctplus-api-ssl"),
                                                                     ("sign_certificate", "acctplus-api-ssl"), ("bind_certificate", None)]
    assert plan["actions"][0]["key_usage"] == ["key-cert-sign", "crl-sign"] and plan["actions"][2]["san"] == "IP:127.0.0.1" and r.writes() == []
