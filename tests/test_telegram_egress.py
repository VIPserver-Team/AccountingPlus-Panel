"""Offline Telegram egress tests with a local TLS server and WireGuard connector doubles."""
import base64
import datetime
import json
import os
import socket
import ssl
import tempfile
import threading
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.models import Admin, AuditEvent, TelegramEgress
from ng.security import vault
from ng.telegram import egress_select as select_module
from ng.telegram import transport as tg
from ng.telegram import vpn_helper
from ng.telegram.egress import Egress, EgressError, HelperLink, direct_socket, public_address


def _key(seed: int) -> str:
    return base64.b64encode(bytes([seed]) * 32).decode()


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class Lab:
    """The fake Telegram: a TLS server with a certificate for api.telegram.org, and a record of every request it received."""

    def __init__(self, tmp):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.telegram.org")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(days=2))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("api.telegram.org")]), critical=False).sign(key, hashes.SHA256()))
        self.cert_path, key_path = tmp / "tg.pem", tmp / "tg.key"
        self.cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server_ctx.load_cert_chain(self.cert_path, key_path)
        self.client_ctx = ssl.create_default_context(cafile=str(self.cert_path))
        self.requests = []
        self.stop = False
        self.tg_sock = socket.socket()
        self.tg_sock.bind(("127.0.0.1", 0))
        self.tg_sock.listen(16)
        self.tg_port = self.tg_sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def close(self):
        self.stop = True
        try:
            socket.create_connection(self.tg_sock.getsockname(), timeout=1).close()
        except OSError:
            pass
        self.tg_sock.close()

    def _loop(self):
        while not self.stop:
            try:
                raw, _ = self.tg_sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(raw,), daemon=True).start()

    def _serve(self, raw):
        try:
            conn = self.server_ctx.wrap_socket(raw, server_side=True)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            head, _, rest = data.partition(b"\r\n\r\n")
            lines = head.decode().split("\r\n")
            method, path, _ = lines[0].split(" ", 2)
            length = int(next((line.split(":")[1] for line in lines if line.lower().startswith("content-length")), "0"))
            while len(rest) < length:
                rest += conn.recv(4096)
            self.requests.append((method, path, rest.decode()))
            if "/botDROP/" in path:
                return                                              # the connection dies after the request arrived
            if path == "/":
                body, status = b"", "302 Found"
            elif path.endswith("/getUpdates"):
                body, status = b'{"ok":true,"result":[]}', "200 OK"
            elif "/botBAD/" in path:
                body, status = b'{"ok":false,"error_code":401,"description":"Unauthorized"}', "401 Unauthorized"
            else:
                body, status = b'{"ok":true,"result":{"id":1,"is_bot":true,"username":"lab_bot"}}', "200 OK"
            conn.sendall(f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n".encode() + body)
        except (ssl.SSLError, OSError):
            pass
        finally:
            try:
                raw.close()
            except OSError:
                pass


class Upstream:
    """Records what the connector relays toward Telegram: it must be TLS ciphertext, never a token."""

    def __init__(self, sock, record):
        self.sock, self.record = sock, record

    def sendall(self, data):
        self.record.extend(data)
        self.sock.sendall(data)

    def __getattr__(self, name):
        return getattr(self.sock, name)


class FakeHelper:
    """The privileged helper as the application sees it: a status file and one Unix socket per method, served by the REAL connector code."""

    def __init__(self, lab):
        self.lab = lab
        self.run_dir = Path(tempfile.mkdtemp(prefix="tge", dir="/tmp"))
        self.states: dict[str, tuple[str, str]] = {}
        self.listeners: dict[str, tuple[socket.socket, threading.Event]] = {}
        self.connections, self.resolved, self.relayed = Counter(), [], bytearray()
        self.running = True
        self.generations = {}
        self.publish()

    def resolve(self, name, servers):
        self.resolved.append((name, list(servers)))
        return ["149.154.167.220"]

    def connect(self, address, timeout):
        return Upstream(socket.create_connection(("127.0.0.1", self.lab.tg_port), timeout=timeout), self.relayed)

    def set(self, method, state="up", error=""):
        self.states[method] = (state, error)
        if state == "up":
            self._listen(method)
        else:
            self._unlisten(method)
        self.publish()

    def _listen(self, method):
        if method in self.listeners:
            return
        server = socket.socket(socket.AF_UNIX)
        server.bind(str(self.run_dir / f"{method}.sock"))
        server.listen(16)
        server.settimeout(0.2)
        stop = threading.Event()
        self.listeners[method] = (server, stop)

        def loop():
            while not stop.is_set():
                try:
                    conn, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                self.connections[method] += 1
                threading.Thread(target=vpn_helper.handle_client, args=(conn, ["10.66.0.1"]), kwargs={"resolve": self.resolve, "connect": self.connect,
                        "generation": self.generations.get(method)}, daemon=True).start()
        threading.Thread(target=loop, daemon=True).start()

    def _unlisten(self, method):
        entry = self.listeners.pop(method, None)
        if entry:
            entry[1].set()
            entry[0].close()
            try:
                os.unlink(self.run_dir / f"{method}.sock")
            except OSError:
                pass

    def publish(self):
        if not self.running:
            (self.run_dir / "status.json").unlink(missing_ok=True)
            return
        methods = {m: {"state": state, "error": error} for m, (state, error) in self.states.items()}
        (self.run_dir / "status.json").write_text(json.dumps({"helper": {"at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "pid": 1,
                                                                         "started_at": "2026-11-05T00:00:00+00:00"}, "methods": methods}))

    def stop_all(self):
        for method in list(self.listeners):
            self._unlisten(method)


@pytest.fixture
def lab(tmp_path):
    fixture = Lab(tmp_path)
    yield fixture
    fixture.close()


class Rig:
    def __init__(self, tmp, lab):
        self.tmp = tmp
        self.app = create_app("sqlite://", "radius-token", config_dir=tmp)
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-pass", "owner")
        self.owner = {"Authorization": "Bearer " + self.http.post("/api/login", json={"username": "owner", "password": "owner-pass"}).json()["token"]}
        self.lab, self.clock, self.helper = lab, Clock(), FakeHelper(lab)
        self.secrets = self.app.state.telegram.secrets
        self.direct_up, self.direct_calls = False, 0
        self.spool = tmp / "spool"
        self.egress = Egress(self.app.state.sessions, self.secrets, clock=self.clock, context=lab.client_ctx, direct=self.direct,
                             kill_switch=lambda: (tmp / "telegram.disabled").exists(), credential_key=self.app.state.telegram.credential_key,
                             run_dir=self.helper.run_dir, spool=self.spool, sleep=self.clock.advance)
        self.app.state.telegram.egress = self.egress
        self.actor = self.app.state.directory.actor(self.owner["Authorization"].split()[1])

    def direct(self, timeout):
        self.direct_calls += 1
        if not self.direct_up:
            raise EgressError("dns_poisoned", {"addresses": ["10.10.34.36"]})
        return socket.create_connection(("127.0.0.1", self.lab.tg_port), timeout=timeout), {"addresses": ["127.0.0.1"]}

    def wg(self, **override):
        fields = dict(endpoint_host="203.0.113.7", endpoint_port=51820, private_key=_key(1), server_public_key=_key(2), tunnel_address="10.66.0.2/32",
                      allowed_ips="0.0.0.0/0", dns="10.66.0.1")
        fields.update(override)
        return self.egress.save_profile(self.actor, "wireguard", fields)


    def policy(self, *enabled, order=("direct", "wireguard")):
        return self.egress.configure_policy(self.actor, [{"id": m, "enabled": m in enabled} for m in order])

    def get_me(self, token="123456789:" + "A" * 35):
        return tg.Transport(token, opener=self.egress.opener).get_me()

    def try_get_me(self):
        try:
            return self.get_me()
        except tg.TelegramApiError:
            return None


@pytest.fixture
def rig(tmp_path, lab):
    fixture = Rig(tmp_path, lab)
    yield fixture
    fixture.helper.stop_all()


# ---- the selector

def streaks(**values):
    return {m: {"ok_streak": values.get(m, (0, 0))[0], "fail_streak": values.get(m, (0, 0))[1]} for m in ("direct", "wireguard")}


def test_the_selector_leaves_a_method_after_two_failures_only_for_one_that_works_and_never_picks_a_disabled_one():
    order = ["direct", "wireguard"]
    usable = {"direct": False, "wireguard": True}
    assert select_module.decide(order, "direct", streaks(direct=(0, 1)), usable, True) == ("direct", "keep")                    # one failure is not an outage
    assert select_module.decide(order, "direct", streaks(direct=(0, 2)), usable, True) == ("wireguard", "active_failed")
    assert select_module.decide(order, "direct", streaks(direct=(0, 2)), {m: False for m in order}, True) == ("none", "nothing_reaches_telegram")
    # only the enabled methods are ever offered, so a disabled one cannot be chosen
    assert select_module.decide(["wireguard"], "wireguard", streaks(wireguard=(0, 5)), {"wireguard": False}, True) == ("none", "nothing_reaches_telegram")
    assert select_module.decide([], "direct", streaks(), {}, True) == ("none", "nothing_enabled")
    assert select_module.decide(order, None, streaks(), {m: False for m in order}, True) == ("direct", "assumed")             # nothing observed yet
    assert select_module.decide(order, "none", streaks(), usable, True) == ("wireguard", "recovered")


def test_the_selector_returns_to_a_higher_priority_method_only_after_stable_good_checks_and_the_dwell_time():
    order = ["wireguard", "direct"]
    usable = {"direct": True, "wireguard": True}
    assert select_module.decide(order, "direct", streaks(wireguard=(1, 0)), usable, True) == ("direct", "keep")
    assert select_module.decide(order, "direct", streaks(wireguard=(2, 0)), usable, True) == ("wireguard", "higher_priority_recovered")
    assert select_module.decide(order, "direct", streaks(wireguard=(2, 0)), usable, False) == ("direct", "keep")
    assert select_module.decide(order, "wireguard", streaks(direct=(9, 0)), usable, True) == ("wireguard", "keep")


def test_only_public_addresses_count_a_blocked_dns_answer_is_never_connected_to():
    assert not any(public_address(a) for a in ("10.10.34.36", "192.168.1.5", "127.0.0.1", "169.254.1.1", "0.0.0.0", "::1", "fd00::1", "not an ip"))
    assert public_address("149.154.167.220")
    with pytest.raises(EgressError) as poisoned:
        direct_socket(resolver=lambda *a, **k: [(2, 1, 6, "", ("10.10.34.36", 443))], connector=lambda *a, **k: pytest.fail("must not connect"))
    assert poisoned.value.code == "dns_poisoned" and poisoned.value.detail["addresses"] == ["10.10.34.36"]
    with pytest.raises(EgressError) as nothing:
        direct_socket(resolver=lambda *a, **k: [])
    assert nothing.value.code == "dns_failed"


# ---- the methods

def test_wireguard_reaches_telegram_through_the_helper_with_dns_done_inside_the_tunnel(rig, lab):
    rig.wg()
    rig.policy("wireguard")                                                  # emergency only: no direct at all
    rig.helper.set("wireguard")
    result = rig.egress.probe("wireguard")
    assert result["ok"] and result["http_status"] == 302 and result["tls"].startswith("TLS") and "tunnel" in result["dns"]
    assert rig.helper.resolved == [("api.telegram.org", ["10.66.0.1"])]     # the NAME went to the helper, which resolves it through the tunnel's DNS servers
    assert rig.direct_calls == 0                                             # and nothing was resolved or connected on this host's own path
    assert lab.requests[0][:2] == ("GET", "/")


def test_bots_share_wireguard_without_the_relay_seeing_tokens(rig, lab):
    rig.wg()
    rig.policy("wireguard")
    rig.helper.set("wireguard")
    tokens = ["111111111:" + "A" * 35, "222222222:" + "B" * 35]
    for token in tokens * 2:
        assert rig.get_me(token)["username"] == "lab_bot"
    assert rig.helper.connections["wireguard"] == 4
    assert [r[1] for r in lab.requests].count("/bot111111111:" + "A" * 35 + "/getMe") == 2
    relayed = bytes(rig.helper.relayed)
    assert relayed and b"111111111" not in relayed and b"AAAAAAAAAAAAAAAA" not in relayed and b"getMe" not in relayed      # the VPN relays ciphertext only


def test_only_api_telegram_org_443_can_be_requested_through_the_helper(rig, lab):
    rig.wg()
    rig.policy("wireguard")
    rig.helper.set("wireguard")
    for line in (b"CONNECT example.com 443\n", b"CONNECT api.telegram.org 80\n", b"CONNECT 127.0.0.1 5432\n", b"CONNECT 10.0.0.1 22\n"):
        sock = socket.socket(socket.AF_UNIX)
        sock.connect(str(rig.helper.run_dir / "wireguard.sock"))
        sock.sendall(line)
        assert sock.recv(100) == b"ERR destination_not_allowed\n"
        sock.close()
    for url in ("https://example.com/bot1:x/getMe", "http://api.telegram.org/bot1:x/getMe", "https://api.telegram.org:8443/bot1:x/getMe"):
        with pytest.raises(urllib.error.URLError):
            rig.egress.opener(urllib.request.Request(url, data=b"{}", method="POST"))
    assert lab.requests == [] and rig.helper.resolved == []


def test_a_missing_helper_a_failed_tunnel_and_a_starting_tunnel_are_reported_exactly(rig):
    rig.wg()
    rig.policy("wireguard")
    rig.helper.running = False
    rig.helper.publish()
    assert rig.egress.probe("wireguard")["error"] == "helper_not_running"
    rig.helper.running = True
    rig.helper.set("wireguard", "error", "setup_failed")
    result = rig.egress.probe("wireguard")
    assert not result["ok"] and result["error"] == "setup_failed" and result["helper_error"] == "setup_failed" and result["stage"] == "link"
    rig.helper.set("wireguard", "starting")
    assert rig.egress.probe("wireguard")["error"] == "tunnel_starting"
    rig.helper.set("wireguard")
    assert rig.egress.probe("wireguard")["ok"]


def test_a_method_without_a_stored_profile_cannot_be_enabled_or_connected(rig):
    with pytest.raises(ValueError, match="method_not_configured"):
        rig.policy("wireguard")

    assert rig.egress.probe("wireguard")["error"] == "not_configured"


def test_a_stale_helper_status_means_the_helper_is_not_running(rig):
    rig.helper.set("wireguard")
    status_file = rig.helper.run_dir / "status.json"
    document = json.loads(status_file.read_text())
    document["helper"]["at"] = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=120)).isoformat()
    status_file.write_text(json.dumps(document))
    assert HelperLink(rig.helper.run_dir).status()["running"] is False


# ---- ordered failover and failback

def test_failover_follows_the_owners_order_direct_then_wireguard(rig, lab):
    rig.wg()
    rig.policy("direct", "wireguard")
    rig.helper.set("wireguard")
    assert rig.get_me()["username"] == "lab_bot"                              # direct is blocked: this very request is saved by WireGuard
    assert rig.egress.active_path() == "direct"                               # one failure is not an outage
    assert rig.get_me()["username"] == "lab_bot"
    view = rig.egress.view()
    assert view["active_path"] == "wireguard" and view["situation"] == "failover_active"
    assert view["last_switch"]["from"] == "direct" and view["last_switch"]["to"] == "wireguard" and view["last_switch"]["reason"] == "active_failed"
    assert view["checks"]["direct"]["error"] == "dns_poisoned" and view["checks"]["wireguard"]["ok"] is True
    before = len(lab.requests)
    rig.get_me()
    assert len(lab.requests) == before + 1                                    # each request is sent once, on the active method


# ---- disabled methods are never used

def test_emergency_only_never_falls_back_to_direct_even_when_direct_works(rig, lab):
    rig.wg()
    rig.policy("wireguard")                                                  # direct is OFF
    rig.direct_up = True                                                     # the open network would work, but it is not approved
    rig.helper.set("wireguard", "error", "setup_failed")
    for _ in range(3):
        with pytest.raises(tg.TelegramApiError):
            rig.get_me()
    assert rig.direct_calls == 0 and lab.requests == []
    view = rig.egress.view()
    assert view["active_path"] == "none" and view["situation"] == "nothing_reaches_telegram" and view["methods"]["direct"]["enabled"] is False
    rig.helper.set("wireguard")
    assert rig.get_me()["username"] == "lab_bot" and rig.direct_calls == 0
    assert rig.egress.active_path() == "wireguard"


def test_a_configured_but_disabled_method_is_skipped_and_with_nothing_enabled_nothing_is_attempted(rig, lab):
    rig.wg()
    rig.policy("direct")
    rig.helper.set("wireguard")
    for _ in range(3):
        with pytest.raises(tg.TelegramApiError):
            rig.get_me()                                                     # direct is blocked and the working VPN methods are switched off
    assert rig.helper.connections["wireguard"] == 0
    rig.policy()
    with pytest.raises(urllib.error.URLError, match="no_method_enabled"):
        rig.egress.opener(urllib.request.Request("https://api.telegram.org/bot1:x/getMe", data=b"{}", method="POST"))
    assert rig.egress.view()["situation"] == "nothing_enabled" and rig.direct_calls == 3
    rig.egress.tick()
    assert rig.direct_calls == 3


def test_a_request_that_reached_telegram_is_never_replayed_on_another_method(rig, lab):
    rig.wg()
    rig.policy("wireguard", "direct", order=("wireguard", "direct"))
    rig.direct_up = True
    rig.helper.set("wireguard")
    request = urllib.request.Request("https://api.telegram.org/botDROP/getUpdates", data=b"{}", method="POST")
    with pytest.raises(urllib.error.URLError):
        rig.egress.opener(request)
    assert len([r for r in lab.requests if "/botDROP/" in r[1]]) == 1       # it arrived once and was not sent again through the other tunnel
    assert rig.direct_calls == 0


def test_telegram_http_errors_stay_http_errors_and_a_good_token_is_not_needed_to_probe(rig, lab):
    rig.wg()
    rig.policy("wireguard")
    rig.helper.set("wireguard")
    with pytest.raises(urllib.error.HTTPError) as unauthorized:
        rig.egress.opener(urllib.request.Request("https://api.telegram.org/botBAD/getMe", data=b"{}", method="POST"))
    assert unauthorized.value.code == 401
    assert rig.get_me()["username"] == "lab_bot"
    assert rig.egress.active_path() == "wireguard"


def test_the_kill_switch_stops_the_vpn_methods_and_no_global_switch_is_needed(rig, lab, tmp_path):
    rig.wg()
    rig.policy("wireguard")
    rig.helper.set("wireguard")
    assert rig.egress.probe("wireguard")["ok"]                                    # no remote-operations switch exists to turn on first
    assert "remote_switch" not in rig.egress.view()
    before = rig.helper.connections["wireguard"]
    (tmp_path / "telegram.disabled").write_text("stop")
    killed = rig.egress.probe("wireguard")
    assert not killed["ok"] and killed["error"] == "kill_switch" and rig.helper.connections["wireguard"] == before        # the kill switch still stops everything
    assert rig.egress.probe("direct")["error"] == "kill_switch"
    assert rig.egress.tick() is None
    (tmp_path / "telegram.disabled").unlink()
    assert rig.egress.probe("wireguard")["ok"]


# ---- configuration, secrets and the helper's desired state

def test_credentials_are_sealed_and_appear_nowhere_but_the_vault(rig):
    rig.wg(preshared_key=_key(3))
    rig.policy("wireguard")
    with rig.app.state.sessions() as db:
        row = db.get(TelegramEgress, "default")
        stored = json.loads(row.profiles_json)
        everything = row.profiles_json + row.policy_json + row.state_json + " ".join(a.detail for a in db.scalars(select(AuditEvent)).all())
    refs = {m: stored[m]["secret_ref"] for m in stored}
    for ref in refs.values():
        blob = rig.secrets.get(ref)
        assert blob[:6] == b"NGCRD1"                                         # the existing AES-GCM credential envelope
        assert all(secret.encode() not in blob for secret in (_key(1), _key(3)))
    desired = (rig.spool / "desired.json").read_text()
    shown = json.dumps(rig.egress.view())
    for text in (everything, desired, shown):
        assert not any(secret in text for secret in (_key(1), _key(3)))
    assert oct((rig.spool / "desired.json").stat().st_mode & 0o777) == "0o600"
    document = json.loads(desired)
    assert document["version"] == 1 and document["methods"]["wireguard"] == {"enabled": True, "public": document["methods"]["wireguard"]["public"], "secret_ref": refs["wireguard"]}


def test_replacing_or_deleting_a_profile_removes_the_old_sealed_secret_and_disables_the_method(rig):
    rig.wg()
    rig.policy("wireguard")
    first = rig.egress.profile("wireguard")["secret_ref"]
    rig.wg(endpoint_port=443, private_key=None)                              # a blank key keeps the stored one
    second = rig.egress.profile("wireguard")["secret_ref"]
    assert second != first and first not in rig.secrets.names() and second in rig.secrets.names()
    assert vault.open_json(rig.egress.credential_key, rig.secrets.get(second))["private_key"] == _key(1)
    rig.egress.delete_profile(rig.actor, "wireguard")
    assert second not in rig.secrets.names() and rig.egress.profile("wireguard") is None
    view = rig.egress.view()
    assert view["methods"]["wireguard"]["enabled"] is False and view["methods"]["wireguard"]["profile"] is None
    assert json.loads((rig.spool / "desired.json").read_text())["methods"] == {}


def test_the_desired_state_follows_the_policy_and_a_test_brings_a_disabled_method_up_only_for_the_test(rig):
    rig.wg()
    spool = rig.spool / "desired.json"
    assert json.loads(spool.read_text())["methods"]["wireguard"]["enabled"] is False
    seen = []
    original = rig.egress.link.status

    def watching():
        seen.append(json.loads(spool.read_text())["methods"]["wireguard"]["enabled"])
        return original()
    rig.egress.link.status = watching
    rig.helper.set("wireguard")
    results = rig.egress.test("wireguard")
    assert results["wireguard"]["ok"] and True in seen                       # the helper was asked to bring it up while the test ran
    assert json.loads(spool.read_text())["methods"]["wireguard"]["enabled"] is False        # and the request is withdrawn afterwards
    assert rig.egress.view()["methods"]["wireguard"]["test"]["ok"] is True
    rig.policy("wireguard")
    assert json.loads(spool.read_text())["methods"]["wireguard"]["enabled"] is True


def test_a_changed_setting_starts_the_observed_state_afresh(rig):
    rig.wg()
    rig.policy("direct", "wireguard")
    rig.helper.set("wireguard")
    rig.get_me()
    rig.get_me()
    assert rig.egress.view()["checks"] and rig.egress.view()["last_ok_at"]
    rig.policy("direct")
    cleared = rig.egress.view()
    assert cleared["checks"] == {} and cleared["failures"] == [] and cleared["last_switch"] is None


def test_the_worker_process_sees_the_owners_saved_policy_through_the_database(rig):
    rig.wg()
    rig.policy("wireguard")
    rig.helper.set("wireguard")
    worker = Egress(rig.app.state.sessions, rig.secrets, clock=rig.clock, context=rig.lab.client_ctx, credential_key=rig.egress.credential_key,
                    run_dir=rig.helper.run_dir, spool=rig.spool, direct=rig.direct)
    assert worker.enabled_order() == ["wireguard"]
    status, _headers, _data = worker.request("GET", "/", None, {}, 8)
    assert status == 302 and rig.direct_calls == 0


# ---- the panel API

def test_the_owner_manages_the_whole_egress_through_the_api_and_no_secret_is_ever_returned(rig, lab):
    http, owner = rig.http, rig.owner
    first = http.get("/api/telegram/egress", headers=owner).json()
    assert [p["id"] for p in first["policy"]] == ["direct", "wireguard"] and first["policy"][0]["enabled"] is True and first["active_path"] == "direct"
    assert first["helper"]["running"] is True
    assert first["methods"]["wireguard"]["profile"] is None
    wg = {"endpoint_host": "203.0.113.7", "endpoint_port": 51820, "private_key": _key(1), "server_public_key": _key(2), "tunnel_address": "10.66.0.2/32",
          "allowed_ips": "0.0.0.0/0", "dns": "10.66.0.1", "preshared_key": _key(3)}
    saved = http.post("/api/telegram/egress/wireguard", headers=owner, json=wg)
    assert saved.status_code == 200 and saved.json()["methods"]["wireguard"]["profile"]["has_private_key"] is True
    order = http.post("/api/telegram/egress/policy", headers=owner, json={"items": [{"id": "wireguard", "enabled": True}, {"id": "direct", "enabled": False}]})
    assert order.status_code == 200 and [(p["id"], p["enabled"]) for p in order.json()["policy"]] == [("wireguard", True), ("direct", False)]
    assert order.json()["methods"]["wireguard"]["priority"] == 1 and order.json()["methods"]["direct"]["priority"] == 2
    rig.helper.set("wireguard")
    tested = http.post("/api/telegram/egress/test", headers=owner, json={"method": "wireguard"}).json()
    assert list(tested["results"]) == ["wireguard"] and tested["results"]["wireguard"]["ok"] is True and tested["status"]["methods"]["wireguard"]["test"]["ok"] is True
    everything = (http.get("/api/telegram/egress", headers=owner).text + http.post("/api/telegram/egress/test", headers=owner).text + saved.text + order.text)
    assert not any(secret in everything for secret in (_key(1), _key(3))) and "secret_ref" not in everything and "credential" not in everything
    actions = [a["action"] for a in http.get("/api/audit", headers=owner).json()["items"]]
    assert {"telegram.egress.wireguard", "telegram.egress.policy"} <= set(actions)
    assert http.delete("/api/telegram/egress/wireguard", headers=owner).json()["methods"]["wireguard"]["profile"] is None


def test_named_profiles_select_without_sharing_secrets_and_manual_mode_publishes_one_path(rig):
    http, auth = rig.http, rig.owner
    base = "/api/telegram/egress"
    form = {"name": "First", "endpoint_host": "203.0.113.7", "endpoint_port": 51820,
            "private_key": _key(1), "server_public_key": _key(2),
            "tunnel_address": "10.66.0.2/32", "allowed_ips": "0.0.0.0/0", "dns": "1.1.1.1"}
    first = http.post(base + "/profiles/wireguard", headers=auth, json=form).json()
    second = http.post(base + "/profiles/wireguard", headers=auth, json={**form, "name": "Second"}).json()
    assert first["id"] != second["id"]
    selected = http.post(f"{base}/profiles/{first['id']}/select", headers=auth, json={"enabled": True})
    assert selected.status_code == 200
    mode = http.post(base + "/mode", headers=auth, json={"automatic": False, "preferred": "wireguard"})
    assert mode.json()["connection_mode"] == {"automatic": False, "preferred": "wireguard"}
    stored = http.get(base + "/profiles", headers=auth)
    assert [(item["name"], item["selected"]) for item in stored.json()["items"]] == [("First", True), ("Second", False)]
    assert not any(secret in stored.text + selected.text for secret in (_key(1), "secret_ref"))
    deleted = http.delete(f"{base}/profiles/{first['id']}", headers=auth)
    assert [item["id"] for item in deleted.json()["items"]] == [second["id"]]
    assert http.get(base, headers=auth).json()["methods"]["wireguard"]["enabled"] is False


def test_wireguard_import_and_managed_selection_share_validation_and_hide_keys(rig, monkeypatch):
    base, private = "/api/telegram/egress/profiles/wireguard", _key(1)
    configuration = (f"[Interface]\nPrivateKey = {private}\nAddress = 10.8.0.2/32\nDNS = 1.1.1.1\n"
                     f"[Peer]\nPublicKey = {_key(2)}\nEndpoint = vpn.example.org:51820\nAllowedIPs = 0.0.0.0/0\n")

    def post(path, **fields):
        response = rig.http.post(base + path, headers=rig.owner, json={"name": "Emergency", **fields})
        assert private not in response.text
        return response

    for path, fields in [("/import", {"configuration": configuration}), ("/managed", {"peer_id": "peer"})]:
        monkeypatch.setattr(rig.app.state.wireguard, "config", lambda *_: {"config": configuration, "profiles": []})
        response = post(path, **fields)
        assert response.status_code == 200 and response.json()["profile"]["endpoint_port"] == 51820
    invalid = post("/import", configuration=configuration.replace("[Peer]", "PostUp = unsafe\n[Peer]"))
    assert invalid.json() == {"detail": "invalid_wireguard_config"}
    invalid = post("/import", configuration={"private": private})
    assert invalid.status_code == 422


@pytest.mark.parametrize("path,body,code", [
    ("wireguard", {"endpoint_host": "127.0.0.1", "endpoint_port": 51820, "private_key": _key(1), "server_public_key": _key(2), "tunnel_address": "10.0.0.2/32", "allowed_ips": "0.0.0.0/0", "dns": "10.0.0.1"}, "invalid_wireguard_endpoint_host"),
    ("wireguard", {"endpoint_host": "203.0.113.7", "endpoint_port": 51820, "server_public_key": _key(2), "tunnel_address": "10.0.0.2/32", "allowed_ips": "0.0.0.0/0", "dns": "10.0.0.1"}, "wireguard_private_key_required"),
])
def test_invalid_profiles_are_refused_with_a_precise_code_and_nothing_is_stored(rig, path, body, code):
    before = sorted(rig.secrets.names())
    refused = rig.http.post(f"/api/telegram/egress/{path}", headers=rig.owner, json=body)
    assert refused.status_code == 400 and refused.json()["detail"] == code
    assert rig.egress.profile(path) is None and sorted(rig.secrets.names()) == before
    assert not (rig.spool / "desired.json").exists()


def test_policy_changes_are_validated(rig):
    for body in ({"items": []}, {"items": [{"id": "direct", "enabled": True}] * 3}, {"items": [{"id": "x", "enabled": True}, {"id": "y", "enabled": True}, {"id": "z", "enabled": True}]}):
        assert rig.http.post("/api/telegram/egress/policy", headers=rig.owner, json=body).status_code == 400
    enable = {"items": [{"id": "direct", "enabled": True}, {"id": "wireguard", "enabled": True}]}
    refused = rig.http.post("/api/telegram/egress/policy", headers=rig.owner, json=enable)
    assert refused.status_code == 400 and refused.json()["detail"] == "method_not_configured"
    assert rig.http.post("/api/telegram/egress/policy", headers=rig.owner, json={"items": [], "extra": 1}).status_code == 422
    assert rig.http.delete("/api/telegram/egress/ssh", headers=rig.owner).status_code == 400


def test_only_the_owner_sees_or_changes_the_egress(rig):
    http = rig.http
    rig.app.state.directory.create_admin("deputy", "deputy-pass", "operator")
    with rig.app.state.sessions() as db:
        ident = db.scalar(select(Admin.id).where(Admin.username == "deputy"))
    for grant in ("telegram.read", "telegram.write", "telegram.use"):
        rig.app.state.directory.grant_permission(rig.actor, ident, grant)
    deputy = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "deputy", "password": "deputy-pass"}).json()["token"]}
    assert http.get("/api/telegram/bots", headers=deputy).status_code == 200
    wg = {"endpoint_host": "203.0.113.7", "endpoint_port": 51820, "private_key": _key(1), "server_public_key": _key(2), "tunnel_address": "10.0.0.2/32", "allowed_ips": "0.0.0.0/0", "dns": "10.0.0.1"}
    calls = (("get", "/api/telegram/egress", None), ("post", "/api/telegram/egress/policy", {"items": []}), ("post", "/api/telegram/egress/test", None),
             ("post", "/api/telegram/egress/wireguard", wg),
             ("delete", "/api/telegram/egress/wireguard", None))
    for method, path, body in calls:
        kwargs = {"json": body} if body is not None else {}
        assert getattr(http, method)(path, headers=deputy, **kwargs).status_code == 403, (method, path)
        assert getattr(http, method)(path, **kwargs).status_code == 401, (method, path)
    assert rig.egress.profile("wireguard") is None


def test_nothing_changes_when_egress_is_left_alone_and_direct_only_never_falls_back_by_itself(rig, lab):
    assert rig.egress.view()["policy"][0] == {"id": "direct", "enabled": True} and rig.egress.view()["situation"] == "single_method"
    rig.direct_up = True
    assert rig.get_me()["username"] == "lab_bot"
    assert rig.egress.active_path() == "direct"
    rig.direct_up = False
    with pytest.raises(tg.TelegramApiError):
        rig.get_me()
    assert rig.helper.connections == Counter()


def test_retired_transport_cannot_be_saved_selected_or_tested(rig, monkeypatch):
    base = "/api/telegram/egress"
    http = rig.http
    monkeypatch.setattr(rig.egress, "probe", lambda *_args, **_kwargs: pytest.fail("A retired method reached the probe"))
    monkeypatch.setattr(rig.egress, "_publish", lambda: pytest.fail("A retired method reached desired state"))

    view = http.get(base, headers=rig.owner).json()
    assert set(view["methods"]) == {"direct", "wireguard"}
    for path in ("/l2tp", "/profiles/l2tp"):
        assert http.post(base + path, headers=rig.owner, json={}).status_code in (404, 405)
    for path, body, detail in (
        ("/policy", {"items": [*view["policy"], {"id": "l2tp", "enabled": True}]}, "invalid_policy"),
        ("/mode", {"automatic": False, "preferred": "l2tp"}, "invalid_preferred_method"),
        ("/test", {"method": "l2tp"}, "unknown_method"),
    ):
        response = http.post(base + path, headers=rig.owner, json=body)
        assert response.status_code == 400 and response.json()["detail"] == detail
    assert http.get(base + "/profiles", headers=rig.owner).json() == {"items": []}
    assert not (rig.spool / "desired.json").exists()


def test_ssh_is_no_longer_an_emergency_transport():
    import ng.telegram.egress as module
    source = Path(module.__file__).read_text()
    assert "paramiko" not in source and "direct-tcpip" not in source and "SshLink" not in source and "TunnelServer" not in source
    assert not hasattr(module, "paramiko_connect") and not hasattr(module, "SshLink")


def test_per_bot_routing_keeps_a_named_vpn_pinned_and_fail_closed(rig):
    from ng.telegram.run import Runner
    from tests.test_telegram_isps import World

    world = World(rig.tmp / "bots")
    rig.egress.sessions = world.app.state.sessions
    rig.egress.secrets = world.service.secrets
    rig.egress.credential_key = world.service.credential_key
    world.service.egress = rig.egress
    rig.direct_up = True
    base = "/api/telegram/egress"
    form = {"name": "First", "endpoint_host": "203.0.113.7", "endpoint_port": 51820,
            "private_key": _key(1), "server_public_key": _key(2),
            "tunnel_address": "10.66.0.2/32", "allowed_ips": "0.0.0.0/0", "dns": "1.1.1.1"}
    saved = world.post(base + "/profiles/wireguard", form)
    assert saved["profile"]["dns"] == "1.1.1.1"
    world.post(base + f"/profiles/{saved['id']}/select", {"enabled": True})
    rig.helper.generations["wireguard"] = rig.egress.profile_generation(rig.egress.profile("wireguard"))
    rig.helper.set("wireguard")
    first = f"/api/telegram/bots/{world.ba}/connectivity"
    second = f"/api/telegram/bots/{world.bb}/connectivity"
    emergency = {"mode": "emergency", "profile_id": saved["id"], "fail_closed": True}
    world.post(first, emergency, world.a["auth"], 403)
    world.post(first, emergency)
    world.post(second, {"mode": "direct"})
    world.service.transport_for = None
    world.service.environ = {"NG_TELEGRAM_REMOTE": "1"}

    results = Runner(world.service).poll_once()["bots"]
    assert results[world.ba]["state"] == results[world.bb]["state"] == "ok"
    assert rig.helper.connections["wireguard"] == 1 and rig.direct_calls == 1
    rig.helper.set("wireguard", "disabled")
    rig.helper.generations["wireguard"] = "0" * 64
    rig.helper.set("wireguard")
    results = Runner(world.service).poll_once()["bots"]
    assert results[world.ba]["state"] == "error" and results[world.bb]["state"] == "ok"
    assert rig.direct_calls == 2


def test_test_saved_profile_leases_an_inactive_slot_without_changing_selection(rig, monkeypatch):
    base = "/api/telegram/egress/profiles"
    fields = { "endpoint_host": "203.0.113.7", "endpoint_port": 51820,
            "private_key": _key(1), "server_public_key": _key(2),
            "tunnel_address": "10.66.0.2/32", "allowed_ips": "0.0.0.0/0", "dns": "1.1.1.1"}
    one = rig.http.post(base + "/wireguard", headers=rig.owner, json={"name": "First", **fields}).json()
    two = rig.http.post(base + "/wireguard", headers=rig.owner, json={"name": "Second", **fields}).json()
    rig.egress.select_named_profile(rig.actor, one["id"], enabled=False)
    monkeypatch.setattr(rig.egress, "_wait_up", lambda *_: None)

    def probe(method, *, generation):
        desired = json.loads((rig.spool / "desired.json").read_text())["methods"][method]
        assert desired["enabled"] and desired["generation"] == generation and desired["test_expires_at"]
        return {"ok": True}

    monkeypatch.setattr(rig.egress, "probe", probe)
    assert rig.http.post(base + f"/{two['id']}/test", headers=rig.owner).json()["results"]["wireguard"]["ok"]
    assert [item["id"] for item in rig.egress.list_named_profiles(rig.actor)["items"] if item["selected"]] == [one["id"]]
    assert not json.loads((rig.spool / "desired.json").read_text())["methods"]["wireguard"]["enabled"]
    rig.egress.select_named_profile(rig.actor, one["id"], enabled=True)
    assert rig.http.post(base + f"/{two['id']}/test", headers=rig.owner).status_code == 409
