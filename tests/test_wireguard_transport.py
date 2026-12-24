"""Management transports of the simple WireGuard workflow: the secure RouterOS API only. NO SSH (not as a bootstrap, not as a fallback), NO WinBox claim, never plaintext, never a
silent downgrade. A router whose api-ssl has no certificate offers only an anonymous channel (MikroTik's documented behaviour): nothing is sent over it unless the Owner explicitly
authorizes a one-time certificate bootstrap, after which every connection verifies the pinned certificate.

The routers are local imitations (tests/routeros_fake.py): they prove the logic, the ordering of what is sent, ownership and rollback. They say nothing about a real router."""
import json
import re
import socket
import threading
from pathlib import Path

import pytest
from sqlalchemy import select

from ng.models import WgMember, WgServer
from ng.wireguard import api_bootstrap, routeros_api
from tests.test_wireguard_prepare import PASSWORD, USER, foreign, rig  # noqa: F401  (the fixture and the router harness)

ROOT = Path(__file__).resolve().parents[1]


def fast(r):
    """The bootstrap's waits shortened for a test (the real ones are seconds long)."""
    r.app.state.wireguard.bootstrap_hooks = {"sleep": lambda seconds: None, "polls": 6}


def no_certificate_router(r):
    r.fake.unserve()                                                                  # api-ssl with no certificate: only the anonymous channel
    fast(r)
    return r.fake


def bootstrap(r, sid, acknowledge=True):
    return r.post(f"/api/wireguard/mikrotiks/{sid}/bootstrap", {"acknowledge": acknowledge})


class Listener:
    """A TCP server on loopback that greets like SSH, to prove an SSH port is refused whatever its number."""

    def __init__(self, banner=b"SSH-2.0-ROSSSH\r\n"):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port, self.banner, self.stop, self.open = self.sock.getsockname()[1], banner, False, []
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            conn.sendall(self.banner)
            self.open.append(conn)

    def close(self):
        self.stop = True
        self.sock.close()
        for conn in self.open:
            conn.close()


# ============================================================================================================ no SSH and no WinBox, by construction

WIREGUARD_FILES = ["prepare.py", "api_bootstrap.py", "routeros_api.py", "api_router.py", "provision.py", "egress.py", "routes.py"]


REUSED = ("from ng.ras import routeros_ssh as recipe", "from ng.ras.api_setup import FINGERPRINT, ApiSetup, Creds, SetupFailed, _signed")       # the proven RAS recipe, imported not rewritten


def test_the_wireguard_workflow_has_no_ssh_in_it(rig):
    for name in WIREGUARD_FILES:
        source = (ROOT / "backend/ng/wireguard" / name).read_text(encoding="utf-8")
        for forbidden in (r"^\s*import subprocess", r"paramiko", r"ng\.ras\.routeros_ssh", r"ng\.ras\.api_setup", r"ng\.tunnels\.ssh", r"asyncssh", r"\bssh_probe\b", r"secure_setup"):
            code = re.sub(r"^\s*(?:from ng\.ras[^\n]*|#[^\n]*)$", "", source, flags=re.M) if name == "api_bootstrap.py" else source
            code = re.sub(r'""".*?"""', "", code, count=1, flags=re.S) if name == "api_bootstrap.py" else code          # (the module docstring explains the reuse)
            assert not re.search(forbidden, code, re.M), f"{name} mentions {forbidden}"
    boot = (ROOT / "backend/ng/wireguard/api_bootstrap.py").read_text(encoding="utf-8")
    ras_imports = [re.sub(r"\s+#.*$", "", line) for line in re.findall(r"^from ng\.ras[^\n]*$", boot, re.M)]
    assert ras_imports == list(REUSED), ras_imports                                       # exactly the proven constants, the signed-ness test and the identity checks
    for never in ("SshRunner", "probe_host_key", "ApiSetup(", "HostKey", ".ssh.", "recipe.cmd_", "recipe.SshRunner"):
        assert never not in boot, never                                                   # nothing from the SSH side is ever started or called
    r = rig()
    assert not hasattr(r.app.state.wireguard, "secure_setup") and not hasattr(r.app.state.wireguard, "ssh_probe")
    paths = {route.path for route in r.app.routes}
    assert not [p for p in paths if "secure-setup" in p and "wireguard" in p]
    assert "/api/wireguard/mikrotiks/{sid}/bootstrap" in paths


@pytest.mark.parametrize("port,code", [(8291, "port_winbox"), (22, "port_ssh"), (8728, "port_plain_api"), (80, "port_web"), (443, "port_web"), (23, "port_telnet"), (21, "port_ftp")])
def test_winbox_ssh_and_the_other_non_api_ports_are_refused_before_any_connection(rig, port, code):
    r = rig()
    service = r.app.state.wireguard

    def never(*args, **kwargs):
        raise AssertionError("a refused port must not be contacted")
    service.port_probe, service.cert_fetcher, service.anon_probe = never, never, never
    answer = r.post("/api/wireguard/mikrotiks", {"host": "127.0.0.1", "port": port, "user": USER, "password": PASSWORD}).json()
    assert answer == {"status": "ERROR", "error": code, "writes_done": False}
    assert r.get("/api/wireguard/mikrotiks").json()["items"] == []                    # nothing was saved
    assert r.fake.device.logins == [] and r.fake.device.log == []


def test_choosing_winbox_is_answered_honestly_and_nothing_is_contacted(rig):
    """There is no verified WinBox implementation here, so the method is reported as unsupported: no API sentence is sent to a WinBox port and no other transport is invented."""
    r = rig()
    service = r.app.state.wireguard

    def never(*args, **kwargs):
        raise AssertionError("the winbox method must not contact anything")
    service.port_probe, service.cert_fetcher, service.anon_probe = never, never, never
    for port in (8291, 8729):
        answer = r.post("/api/wireguard/mikrotiks", {"host": "127.0.0.1", "port": port, "user": USER, "password": PASSWORD, "method": "winbox"}).json()
        assert answer == {"status": "ERROR", "error": "winbox_not_supported", "writes_done": False}
    assert r.post("/api/wireguard/mikrotiks", {"host": "127.0.0.1", "port": 8729, "user": USER, "password": PASSWORD, "method": "ssh"}).json()["error"] == "method_invalid"
    assert r.get("/api/wireguard/mikrotiks").json()["items"] == [] and r.fake.device.log == []


def test_a_port_that_greets_like_ssh_is_refused_whatever_its_number(rig):
    r = rig()
    listener = Listener()
    try:
        answer = r.post("/api/wireguard/mikrotiks", {"host": "127.0.0.1", "port": listener.port, "user": USER, "password": PASSWORD}).json()
        assert answer["error"] == "port_ssh" and r.get("/api/wireguard/mikrotiks").json()["items"] == []
    finally:
        listener.close()


# ============================================================================================================ a router with no certificate: detected without a credential, never silently bootstrapped

def test_no_certificate_means_saved_but_nothing_is_sent_over_the_anonymous_channel(rig):
    r = rig()
    no_certificate_router(r)
    answer = r.post("/api/wireguard/mikrotiks", {**r.values(), "name": "WG1"}).json()
    assert answer["status"] == "NEEDS_BOOTSTRAP" and answer["anonymous_tls"] is True and answer["credential_saved"] is True
    view = answer["server"]
    assert view["connection"] == "needs_setup" and view["explain"] == "needs_bootstrap" and view["name"] == "WG1" and view["member"] is True
    assert r.fake.device.logins == [] and r.fake.device.log == []                     # the detection sent no password and no API word
    assert PASSWORD not in json.dumps(answer)
    # nothing else the Owner does on this router starts the bootstrap by itself
    sid = answer["server_id"]
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/test").json()["status"] == "NEEDS_BOOTSTRAP"
    assert r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/plan").json()["status"] == "NEEDS_BOOTSTRAP"
    r.get("/api/wireguard/mikrotiks")
    assert r.fake.device.logins == [] and r.fake.device.log == []


def test_the_bootstrap_is_never_reached_by_adding_testing_preparing_or_editing(rig, monkeypatch):
    r = rig()
    no_certificate_router(r)

    def never(*args, **kwargs):
        raise AssertionError("the bootstrap must only run on the Owner's explicit authorization")
    monkeypatch.setattr(api_bootstrap, "run", never)
    sid = r.post("/api/wireguard/mikrotiks", r.values()).json()["server_id"]
    r.post(f"/api/wireguard/mikrotiks/{sid}/test")
    r.post(f"/api/wireguard/mikrotiks/{sid}/prepare/plan")
    assert r.post(f"/api/wireguard/mikrotiks/{sid}", r.values(name="again")).json()["status"] == "NEEDS_BOOTSTRAP"
    assert r.fake.device.logins == []


def test_a_router_that_is_not_anonymous_either_is_an_error_and_is_not_saved(rig):
    r = rig()
    r.fake.unserve()
    r.app.state.wireguard.anon_probe = lambda host, port, timeout: False             # the handshake fails for a reason other than "no certificate"
    answer = r.post("/api/wireguard/mikrotiks", r.values()).json()
    assert answer == {"status": "ERROR", "error": "tls_handshake_failed", "writes_done": False}
    assert r.get("/api/wireguard/mikrotiks").json()["items"] == [] and r.fake.device.logins == []


def test_the_normal_connection_can_never_use_the_anonymous_channel(rig):
    """Verification is never bypassed: a pinning client cannot complete a handshake with an anonymous router, and the anonymous check only reports whether one is offered."""
    r = rig()
    no_certificate_router(r)
    with pytest.raises(routeros_api.ApiError, match="tls_handshake_failed"):
        routeros_api.open_session("127.0.0.1", r.fake.port, USER, PASSWORD, "pin", "00" * 32)
    with pytest.raises(routeros_api.ApiError, match="tls_handshake_failed"):
        routeros_api.fetch_certificate("127.0.0.1", r.fake.port)
    assert routeros_api.anonymous_tls_offered("127.0.0.1", r.fake.port, 5) is True
    assert r.fake.device.logins == []
    with_certificate = r.router()
    assert routeros_api.anonymous_tls_offered("127.0.0.1", with_certificate.port, 5) is False       # a router that has a certificate is not anonymous
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    assert routeros_api.anonymous_tls_offered("127.0.0.1", port, 2) is False


# ============================================================================================================ the explicitly authorized bootstrap

READS = {"/system/resource/print", "/system/identity/print", "/ip/service/print", "/certificate/print", "/interface/wireguard/print"}       # (the last: the connection test)
WRITES = {"/certificate/add", "/certificate/sign", "/ip/service/set", "/certificate/remove"}
ALLOWED_WORDS = READS | WRITES


def test_the_bootstrap_needs_the_explicit_acknowledgement_and_sends_nothing_without_it(rig):
    r = rig()
    no_certificate_router(r)
    sid = r.post("/api/wireguard/mikrotiks", r.values()).json()["server_id"]
    refused = bootstrap(r, sid, acknowledge=False)
    assert refused.status_code == 400 and refused.json()["detail"] == "bootstrap_not_acknowledged"
    assert r.http.post(f"/api/wireguard/mikrotiks/{sid}/bootstrap", headers=r.auth, json={}).status_code == 400
    assert r.fake.device.logins == [] and r.fake.device.log == []


def test_the_authorized_bootstrap_creates_one_certificate_pins_it_and_the_router_becomes_usable(rig):
    r = rig()
    no_certificate_router(r)
    before = foreign(r.fake.device)
    first = r.post("/api/wireguard/mikrotiks", {**r.values(), "name": "WG1"}).json()
    sid, gid = first["server_id"], first["group_id"]
    done = bootstrap(r, sid).json()
    assert done["status"] == "BOOTSTRAPPED", done
    assert done["fingerprint"] == r.fake.fingerprint and done["tested"]["status"] == "CONNECTED" and PASSWORD not in json.dumps(done)
    device = r.fake.device
    # exactly one certificate of ours, signed and assigned to api-ssl; the other service and everything else on the router are untouched
    certificates = {c["name"]: c for c in device.menus["/certificate"]}
    assert sorted(certificates) == ["acctplus-api-ca", "acctplus-api-ssl"] and certificates["acctplus-api-ssl"]["common-name"] == "127.0.0.1"
    assert "key-cert-sign" in certificates["acctplus-api-ca"]["key-usage"] and "tls-server" in certificates["acctplus-api-ssl"]["key-usage"]
    service = {s["name"]: s for s in device.menus["/ip/service"]}
    assert service["api-ssl"]["certificate"] == "acctplus-api-ssl" and service["api"]["certificate"] == "" and service["api"]["disabled"] == "true"
    # the proven recipe's order: the CA signs itself, then the server certificate is signed WITH the CA (never without one)
    assert [call.get("number") for call in device.sign_calls] == ["acctplus-api-ca", "acctplus-api-ssl"] and device.sign_calls[0].get("ca") is None
    assert device.sign_calls[1]["ca"] == "acctplus-api-ca"
    assert {k: v for k, v in foreign(device).items() if k not in ("/certificate", "/ip/service")} == {k: v for k, v in before.items() if k not in ("/certificate", "/ip/service")}
    # only the documented commands were sent, and the password was accepted over the anonymous channel once, then over the pinned one
    assert set(device.log) <= ALLOWED_WORDS and {w for w in device.log if w not in READS} == {"/certificate/add", "/certificate/sign", "/ip/service/set"}
    assert device.log.count("/certificate/add") == 2 and device.log.count("/certificate/sign") == 2 and device.log.count("/ip/service/set") == 1
    assert [accepted for _, accepted in device.logins][:2] == [True, True]
    listed = r.get("/api/wireguard/mikrotiks").json()["items"][0]
    assert listed["id"] == sid and listed["group_id"] == gid and listed["connection"] == "connected" and listed["name"] == "WG1"
    events = r.audit("wireguard.server.bootstrap")
    assert [a for a, _ in events] == ["wireguard.server.bootstrap.begin", "wireguard.server.bootstrap.done"] and PASSWORD not in json.dumps(events)
    assert events[0][1]["acknowledged"] is True and events[0][1]["channel"] == "anonymous_tls" and events[1][1]["fingerprint"] == r.fake.fingerprint
    # and the normal workflow continues: review, confirm, READY
    _, prepared = r.prepare(sid)
    assert prepared["status"] == "READY"


def test_a_server_certificate_is_never_signed_without_a_ca_the_real_failure_of_wg1(rig):
    """WG1's real failure (both attempts, 0.42 s): the first version signed ONE self-signed server certificate. RouterOS answers `failure: CA not found` to that (proven on the real
    MIK-Ho3in). The imitation now does the same, so a regression to the single-certificate shortcut fails here."""
    r = rig()
    no_certificate_router(r)
    sid = r.post("/api/wireguard/mikrotiks", r.values()).json()["server_id"]
    done = bootstrap(r, sid).json()
    assert done["status"] == "BOOTSTRAPPED"
    assert all(call.get("ca") for call in r.fake.device.sign_calls if call.get("number") == "acctplus-api-ssl")


def test_a_failure_names_the_step_the_routers_own_reason_and_the_version_without_the_password(rig):
    r = rig(version="7.14.1 (stable)")
    no_certificate_router(r)
    sid = r.post("/api/wireguard/mikrotiks", r.values()).json()["server_id"]
    r.fake.device.sign_fails = True
    answer = bootstrap(r, sid).json()
    assert answer["error"] == "bootstrap_sign_failed" and answer["routeros_version"] == "7.14.1 (stable)"
    assert answer["detail"].startswith("sign CA: failure: could not sign") and PASSWORD not in json.dumps(answer)
    failed = [d for a, d in r.audit("wireguard.server.bootstrap") if a.endswith(".failed")][0]
    assert failed["detail"] == answer["detail"] and failed["routeros_version"] == "7.14.1 (stable)" and failed["created"] == [] and PASSWORD not in json.dumps(failed)


def test_a_router_that_signs_the_certificate_by_itself_instead_of_with_our_ca_is_not_trusted(rig):
    r = rig()
    no_certificate_router(r)
    r.fake.device.sign_ignores_ca = True
    sid = r.post("/api/wireguard/mikrotiks", r.values()).json()["server_id"]
    answer = bootstrap(r, sid).json()
    assert answer["status"] == "FAILED" and answer["error"] == "certificate_issuer_mismatch"
    assert r.get("/api/wireguard/mikrotiks").json()["items"][0]["connection"] == "needs_setup"           # nothing was pinned


def test_wg1_is_bootstrapped_on_the_same_record_and_group_after_an_edit(rig):
    """The Owner's WG1: saved with api-ssl but no certificate. Edit and retry keep the record and the group; the authorization then fixes it."""
    r = rig()
    no_certificate_router(r)
    saved = r.post("/api/wireguard/mikrotiks", {**r.values(), "name": "WG1"}).json()
    sid, gid = saved["server_id"], saved["group_id"]
    edited = r.post(f"/api/wireguard/mikrotiks/{sid}", {"host": "127.0.0.1", "port": r.fake.port, "user": USER, "name": "WG1"}).json()        # the saved password is kept
    assert edited["status"] == "NEEDS_BOOTSTRAP" and edited["server_id"] == sid and edited["server"]["group_id"] == gid
    assert bootstrap(r, sid).json()["status"] == "BOOTSTRAPPED"
    rows = r.get("/api/wireguard/mikrotiks").json()["items"]
    assert len(rows) == 1 and rows[0]["id"] == sid and rows[0]["group_id"] == gid and rows[0]["connection"] == "connected"
    with r.app.state.sessions() as db:
        assert db.scalar(select(WgMember.server_id).where(WgMember.group_id == gid)) == sid


@pytest.mark.parametrize("flag,code", [("sign_fails", "bootstrap_sign_failed"), ("deny_certificates", "insufficient_permissions")])
def test_a_failure_removes_what_the_attempt_made_and_leaves_the_router_as_it_was(rig, flag, code):
    r = rig()
    no_certificate_router(r)
    sid = r.post("/api/wireguard/mikrotiks", r.values()).json()["server_id"]
    setattr(r.fake.device, flag, True)
    answer = bootstrap(r, sid).json()
    assert answer["status"] == "ROLLED_BACK" and answer["error"] == code and answer["left_on_router"] == [] and PASSWORD not in json.dumps(answer)
    device = r.fake.device
    assert device.menus["/certificate"] == [] and {s["name"]: s["certificate"] for s in device.menus["/ip/service"]}["api-ssl"] == "none"
    row = r.get("/api/wireguard/mikrotiks").json()["items"][0]
    assert row["connection"] == "needs_setup"                                          # still not pinned: nothing was trusted
    assert [a for a, _ in r.audit("wireguard.server.bootstrap")] == ["wireguard.server.bootstrap.begin", "wireguard.server.bootstrap.failed"]


def test_routeros_6_is_refused_before_anything_is_written(rig):
    r = rig(version="6.49.13 (long-term)")
    no_certificate_router(r)
    sid = r.post("/api/wireguard/mikrotiks", r.values()).json()["server_id"]
    answer = bootstrap(r, sid).json()
    assert answer["error"] == "routeros_unsupported" and answer["status"] == "ROLLED_BACK"
    assert "/certificate/add" not in r.fake.device.log and r.fake.device.menus["/certificate"] == []


def test_an_already_assigned_certificate_or_a_different_port_stops_it_with_no_write(rig):
    r = rig()
    no_certificate_router(r)
    sid = r.post("/api/wireguard/mikrotiks", r.values()).json()["server_id"]
    r.fake.device.menus["/ip/service"][0]["certificate"] = "someone-elses"
    assert bootstrap(r, sid).json()["error"] == "bootstrap_certificate_present"
    r.fake.device.menus["/ip/service"][0].update(certificate="none", port="9999")
    assert bootstrap(r, sid).json()["error"] == "api_ssl_port_differs"
    assert "/certificate/add" not in r.fake.device.log and "/ip/service/set" not in r.fake.device.log


def test_signing_that_takes_a_moment_and_a_release_that_wants_dot_id_both_work(rig):
    r = rig()
    no_certificate_router(r)
    r.fake.device.sign_polls, r.fake.device.sign_wants_dot_id = 2, True
    sid = r.post("/api/wireguard/mikrotiks", r.values()).json()["server_id"]
    assert bootstrap(r, sid).json()["status"] == "BOOTSTRAPPED"


def test_if_the_router_presents_a_different_certificate_than_it_reported_nothing_more_is_sent(rig):
    r = rig()
    no_certificate_router(r)
    sid = r.post("/api/wireguard/mikrotiks", r.values()).json()["server_id"]
    r.app.state.wireguard.bootstrap_hooks = {"sleep": lambda s: None, "polls": 3, "fetch": lambda host, port, timeout: {"fingerprint": "ab" * 32}}
    answer = bootstrap(r, sid).json()
    assert answer["status"] == "FAILED" and answer["error"] == "bootstrap_identity_mismatch" and answer["left_on_router"]
    assert len(r.fake.device.logins) == 1                                              # only the single anonymous login: the password was not sent to whoever answered
    assert r.get("/api/wireguard/mikrotiks").json()["items"][0]["connection"] == "needs_setup"          # and nothing was pinned


def test_a_router_that_is_already_pinned_or_not_anonymous_is_not_bootstrapped(rig):
    r = rig()
    sid = r.add()["server_id"]                                                         # has a certificate, pinned
    assert bootstrap(r, sid).json() == {"status": "BLOCKED", "error": "bootstrap_not_needed", "writes_done": False}
    other = rig()
    no_certificate_router(other)
    osid = other.post("/api/wireguard/mikrotiks", other.values()).json()["server_id"]
    other.app.state.wireguard.anon_probe = lambda host, port, timeout: False
    assert bootstrap(other, osid).json()["error"] == "bootstrap_not_anonymous" and other.fake.device.logins == []


def test_only_the_owner_may_authorize_it(rig):
    r = rig()
    no_certificate_router(r)
    sid = r.post("/api/wireguard/mikrotiks", r.values()).json()["server_id"]
    anonymous = r.http.post(f"/api/wireguard/mikrotiks/{sid}/bootstrap", json={"acknowledge": True})
    assert anonymous.status_code in (401, 403) and r.fake.device.logins == []


# ============================================================================================================ edit in place and the unchanged rules

def test_an_entry_saved_by_the_old_form_is_repaired_in_place(rig):
    """The production WG1 began as an entry whose address field held 22: editing it fixes the record instead of replacing it."""
    from ng.timeutil import utcnow
    r = rig()
    with r.app.state.sessions() as db:
        db.add(WgServer(id="legacy1", name="203.0.113.245", ssh_target="22", endpoint="22", interface_name="acctplus-wg", listen_port=51820,
                        marker="acctplus-wg-if:legacy1", status="unreachable", last_error="router_readback_failed", created_at=utcnow(), transport="ssh"))
        db.commit()
    first = r.post("/api/wireguard/mikrotiks/legacy1", r.values(name="WG1")).json()
    assert first["status"] == "TRUST_ROUTER"
    saved = r.post("/api/wireguard/mikrotiks/legacy1", r.values(name="WG1", trust=first["certificate"]["fingerprint"])).json()
    assert saved["status"] == "CONNECTED" and saved["server_id"] == "legacy1"
    with r.app.state.sessions() as db:
        row = db.get(WgServer, "legacy1")
        assert row.name == "WG1" and row.endpoint == "127.0.0.1" and row.last_error == ""
    assert len(r.get("/api/wireguard/mikrotiks").json()["items"]) == 1


def test_an_unprepared_router_can_have_its_management_target_corrected_keeping_its_record_and_group(rig):
    r = rig()
    saved = r.add()
    sid, gid = saved["server_id"], saved["group_id"]
    other = r.router()
    first = r.post(f"/api/wireguard/mikrotiks/{sid}", r.values(other)).json()
    assert first["status"] == "TRUST_ROUTER"
    moved = r.post(f"/api/wireguard/mikrotiks/{sid}", r.values(other, trust=other.fingerprint)).json()
    assert moved["status"] == "CONNECTED" and moved["server_id"] == sid and moved["server"]["group_id"] == gid
    listed = r.get("/api/wireguard/mikrotiks").json()["items"]
    assert len(listed) == 1 and listed[0]["id"] == sid and listed[0]["port"] == other.port
    assert len(r.get("/api/wireguard/groups").json()["items"]) == 1


def test_a_router_that_already_carries_our_setup_still_needs_the_replacement_workflow(rig):
    r = rig()
    sid = r.add()["server_id"]
    _, prepared = r.prepare(sid)
    assert prepared["status"] == "READY"
    other = r.router()
    first = r.post(f"/api/wireguard/mikrotiks/{sid}", r.values(other)).json()
    assert first["status"] == "TRUST_ROUTER"
    refused = r.post(f"/api/wireguard/mikrotiks/{sid}", r.values(other, trust=other.fingerprint))
    assert refused.status_code == 400 and refused.json()["detail"] == "management_target_change_requires_replacement"
    assert r.get("/api/wireguard/mikrotiks").json()["items"][0]["port"] == r.fake.port


def test_a_router_with_a_certificate_connects_directly_and_never_touches_the_bootstrap(rig, monkeypatch):
    r = rig()

    def never(*args, **kwargs):
        raise AssertionError("a router with a working certificate needs no bootstrap")
    monkeypatch.setattr(api_bootstrap, "run", never)
    r.app.state.wireguard.anon_probe = never
    saved = r.add()
    assert saved["status"] == "CONNECTED" and saved["server"]["connection"] == "connected"
    _, prepared = r.prepare(saved["server_id"])
    assert prepared["status"] == "READY"
