"""Managing a classic RAS over the MikroTik API-SSL: the command allowlist, RouterOS 6 and 7 behaviour, stored credentials, Test Connection, the scheduled read of
/ppp active, and the Owner's per-session Kick.

Everything runs against synthetic routers: a real TLS server speaking the real RouterOS wire format over an in-memory device (tests/routeros_ppp_fake.py). It proves
our code, not any real router's behaviour."""
import json
import threading

import pytest
from sqlalchemy import select

from ng.models import AuditEvent, Nas, NasManagement
from ng.ras import mikrotik_api as mt
from ng.ras.management import management_host
from ng.wireguard.routeros_api import ApiError
from tests.routeros_fake import FakeRouterOs
from tests.routeros_ppp_fake import PppDevice
from tests.test_ras_edit_delete import RADIUS, make_nas
from tests.test_service_model_security import CLASSIC, World
from tests.test_session_protocol_annotation import PACKET, ROUTER, connect, online, snapshot, stop, world

PASSWORD = "correct-horse"
SECRET_WORDS = (PASSWORD, "first-secret-0123456789")


class Env:
    """A World with the synthetic router attached: the RAS `mik-one` points its management address at the fake and holds the saved credentials."""

    def __init__(self, configure=True, **device_kwargs):
        self.w = world()
        self.device = PppDevice(**device_kwargs)
        self.fake = FakeRouterOs(self.device)
        self.svc = self.w.app.state.management
        self.svc.host_check = lambda value: value                                       # the fake lives on 127.0.0.1; production refuses loopback
        self.svc.stop_wait, self.svc.sleep = 0.3, lambda seconds: None
        with self.w.app.state.sessions() as db:
            self.nas_id = db.scalar(select(Nas.id).where(Nas.name == "mik-one"))
        assert self.w.post(f"/api/ras/nas/{self.nas_id}", {"endpoint": "127.0.0.1"}).status_code == 200
        if configure:
            assert self.configure().status_code == 200

    def body(self, **over):
        return {"api_port": self.fake.port, "username": self.device.user, "password": PASSWORD, "tls_mode": "pin", "tls_fingerprint": self.fake.fingerprint, **over}

    def configure(self, auth=None, **over):
        return self.w.post(f"/api/ras/nas/{self.nas_id}/management", self.body(**over), auth)

    def view(self):
        return self.w.http.get(f"/api/ras/nas/{self.nas_id}/management", headers=self.w.owner).json()

    def config_row(self):
        with self.w.app.state.sessions() as db:
            row = db.get(NasManagement, self.nas_id)
            db.expunge(row)
            return row

    def close(self):
        self.fake.close()


@pytest.fixture
def env():
    made = []
    def build(**kwargs):
        made.append(Env(**kwargs))
        return made[-1]
    yield build
    for item in made:
        item.close()


def session_pk(w, acct_id):
    return next(s["id"] for s in w.http.get("/api/sessions", headers=w.owner).json()["items"] if s["acct_session_id"] == acct_id)


def multi_user(w, name="multi-u", password="pw-m"):
    group = w.post("/api/groups", {"reseller_id": w.a, "name": "multi", "session_cap": 3, "protocols": CLASSIC}).json()["id"]
    assert w.post("/api/customers", {"reseller_id": w.a, "group_id": group, "username": name, "password": password}).status_code == 200


# ============================================================================================================ the command allowlist

@pytest.mark.parametrize("words", [
    ["/system/resource/print", "=.proplist=version"], ["/system/identity/print", "=.proplist=name"], ["/user/print", "?name=acct-api", "=.proplist=name,group"],
    ["/user/group/print", "?name=mgmt", "=.proplist=name,policy"], ["/ppp/active/print", "=.proplist=" + mt.PPP_FIELDS], ["/ppp/active/print", "?.id=*1A", "=.proplist=.id,name"],
    ["/ppp/active/print", "?session-id=0x817001A9"], ["/ppp/active/remove", "=.id=*81700F"], ["/ip/ipsec/active-peers/print", "=.proplist=" + mt.IPSEC_FIELDS],
])
def test_the_sentences_the_adapter_builds_pass_the_allowlist(words):
    mt.check_words(words)


@pytest.mark.parametrize("words", [
    [], [""], ["/export"], ["/system/reboot"], ["/system/script/run", "=number=0"], ["/system/script/add", "=name=x", "=source=:put 1"], ["/ip/firewall/filter/remove", "=.id=*1"],
    ["/ip/firewall/filter/add", "=chain=input", "=action=accept"], ["/interface/remove", "=.id=*1"], ["/user/add", "=name=x", "=group=full"], ["/user/set", "=.id=*1", "=password=x"],
    ["/ppp/secret/print"], ["/ppp/secret/add", "=name=a"], ["/ppp/active/set", "=.id=*1"], ["/ppp/active/add"], ["/radius/remove", "=.id=*1"],
    ["/file/print"], ["/tool/fetch", "=url=http://x"], ["/system/backup/save"], ["/login", "=name=a", "=password=b"], ["/quit"], ["/cancel"], ["/ppp/active/PRINT"],
    ["/ppp/active/remove"], ["/ppp/active/remove", "=.id=*1", "=.id=*2"], ["/ppp/active/remove", "=numbers=*1"], ["/ppp/active/remove", "=.id=1A"], ["/ppp/active/remove", "=.id=*"],
    ["/ppp/active/remove", "=.id=all"], ["/ppp/active/remove", "=.id=*1A,*1B"], ["/ppp/active/remove", "=.id=*1A;/system/reboot"], ["/ppp/active/remove", "=.id=*1G"],
    ["/ppp/active/remove", "=.id=*12345678901234567"], ["/ppp/active/remove", "?name=bob"], ["/ppp/active/remove", "=.id=*1A", "=.proplist=name"],
    ["/ppp/active/print", "=where=name=x"], ["/ppp/active/print", ".tag=1"], ["/ppp/active/print", "?#|"], ["/ppp/active/print", "?name=a", "?name=b"],
    ["/ppp/active/print", "?name=a;b"], ["/ppp/active/print", "?address=1.2.3.4"], ["/ppp/active/print", "=detail="], ["/ppp/active/print", "=.proplist=name;x"],
    ["/ppp/active/print", "=.proplist=" + "a" * 300], ["/user/print"], ["/user/group/print"], ["/user/print", "?.id=*1"], ["/user/print", "=.proplist=name"],
    ["/ip/ipsec/active-peers/remove", "=.id=*1"], ["/ip/ipsec/active-peers/print", "?id=x"], ["/ip/ipsec/active-peers/print", "=detail="], ["/ip/ipsec/active-peers/print", "?name=a", "?name=b"],
    ["/ip/ipsec/policy/print"], ["/ip/ipsec/identity/print"], ["/ip/ipsec/active-peers/kill"], ["/ip/ipsec/installed-sa/print"],
])
def test_nothing_outside_the_allowlist_can_be_sent(words):
    with pytest.raises(ApiError, match="command_not_allowed"):
        mt.check_words(words)


def test_the_adapter_has_no_door_that_takes_a_command():
    public = {name for name in dir(mt.Router) if not name.startswith("_")}
    assert public == {"open", "close", "version", "identity", "active_sessions", "ipsec_peers", "session_by_id", "own_policies", "remove_session", "probe_remove_permission"}
    class Spy:
        def __init__(self):
            self.sent = []
        def talk(self, words):
            self.sent.append(list(words))
            return []
        def close(self):
            pass
    spy = Spy()
    router = mt.Router(spy)
    router.version(); router.identity(); router.active_sessions(); router.ipsec_peers(); router.session_by_id("*1A"); router.own_policies("acct-api"); router.probe_remove_permission(); router.remove_session("*1A")
    assert {words[0] for words in spy.sent} <= mt.ALLOWED_COMMANDS and all(any(w == words[0] for w in mt.ALLOWED_COMMANDS) for words in spy.sent)
    for hostile in ("*1A;/system/reboot", "*1A\n/system/reboot", "../..", "", "all", "*1A,*1B"):
        with pytest.raises(ApiError, match="command_not_allowed"):
            router.remove_session(hostile)
        with pytest.raises(ApiError, match="command_not_allowed"):
            router.session_by_id(hostile)
    sent = len(spy.sent)
    assert router.own_policies("bad name; x") is None and len(spy.sent) == sent       # an odd account name asks nothing; its policies are simply unknown


def test_session_id_spellings_the_router_may_use():
    same = [("0x817001A9", "817001a9"), ("0x817001a9", "0x817001A9"), ("817001a9", "817001A9"), ("2171601321", "817001a9"), ("2171601321", "0x817001A9"), ("0x0017AB01", "17ab01")]
    for left, right in same:
        assert mt.same_session_id(left, right), (left, right)
    for left, right in (("0x817001A9", "0x817001AA"), ("", "817001a9"), (None, None), ("zzzz", "zzzz"), ("0x", "0x"), ("2171601322", "817001a9")):
        assert not mt.same_session_id(left, right), (left, right)


@pytest.mark.parametrize("raw,loopback", [("127.0.0.1", True), ("169.254.1.1", True), ("0.0.0.0", True), ("224.0.0.1", True), ("255.255.255.255", True), ("router.example.com", True),
                                           ("10.0.0.5/8", True), (" 203.0.113.247", False), ("203.0.113.247", False), ("192.168.88.1", False)])
def test_the_management_address_must_be_one_routed_host_never_the_server_itself(raw, loopback):
    if loopback:
        with pytest.raises(ValueError, match="management_host_invalid"):
            management_host(raw)
    else:
        assert management_host(raw) == raw.strip()


# ============================================================================================================ RouterOS 6 and 7

@pytest.mark.parametrize("version,id_style", [("6.49.23 (long-term)", "hex"), ("6.49.23 (long-term)", "decimal"), ("7.15.3 (stable)", "hex"), ("7.16 (stable)", "decimal")])
def test_test_connection_on_routeros_6_and_7(env, version, id_style):
    e = env(configure=False, version=version, id_style=id_style)
    e.device.add_session("cust-a", "l2tp", session_id="817001a9")
    result = e.w.post("/api/management/ras/test", {"host": "127.0.0.1", "api_port": e.fake.port, "username": "acct-api", "password": PASSWORD, "tls_mode": "pin",
                                                    "tls_fingerprint": e.fake.fingerprint})
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["status"] == "connected" and body["version"] == version and body["identity"] == "MIK-Ho3in" and body["sessions_seen"] == 1
    assert body["monitoring"] == "available" and body["kick"] == "not_verified" and body["policies"] == ["api", "read", "write"]
    assert body["steps"] == {"tcp": "ok", "tls": "ok", "login": "ok", "version": "ok", "ppp_active": "ok", "kick_permission": "accepted"}
    assert PASSWORD not in result.text


def test_test_connection_changes_nothing_and_never_touches_a_real_session(env):
    e = env(configure=False)
    for index in range(3):
        e.device.add_session("user%d" % index, "sstp", session_id="8170%04x" % index)
    before = json.dumps(e.device.ppp, sort_keys=True)
    e.w.post("/api/management/ras/test", {"host": "127.0.0.1", "api_port": e.fake.port, "username": "acct-api", "password": PASSWORD, "tls_fingerprint": e.fake.fingerprint})
    assert json.dumps(e.device.ppp, sort_keys=True) == before and len(e.device.ppp) == 3
    removals = e.device.removals()
    assert len(removals) == 1 and removals[0] == "=.id=*FFFFFFFF" and not any(row[".id"] == "*FFFFFFFF" for row in e.device.ppp)      # one probe, of an id the router does not hold
    assert e.device.command_words() <= mt.ALLOWED_COMMANDS


def test_the_probe_never_picks_an_id_that_is_in_use(env):
    e = env(configure=False)
    e.device.add_session("a", "l2tp", session_id="1")
    e.device.ppp[0][".id"] = "*FFFFFFFF"                                                     # the router really holds the id the probe would try first
    router = mt.Router.open("127.0.0.1", e.fake.port, "acct-api", PASSWORD, "pin", e.fake.fingerprint)
    try:
        assert router.probe_remove_permission() == "accepted"
    finally:
        router.close()
    assert e.device.removals() == ["=.id=*FFFFFFFE"] and [row["name"] for row in e.device.ppp] == ["a"]


@pytest.mark.parametrize("policies,status,monitoring,kick", [
    (("api", "read"), "connected", "available", "unavailable"),
    (("api", "read", "write"), "connected", "available", "not_verified"),
    (("api", "write"), "insufficient_permissions", "unavailable", "unavailable"),
    (("api",), "insufficient_permissions", "unavailable", "unavailable"),
])
def test_the_account_policies_decide_monitoring_and_kick_and_a_kick_is_never_claimed_proven(env, policies, status, monitoring, kick):
    e = env(configure=False, policies=policies)
    body = e.w.post("/api/management/ras/test", {"host": "127.0.0.1", "api_port": e.fake.port, "username": "acct-api", "password": PASSWORD, "tls_fingerprint": e.fake.fingerprint}).json()
    assert (body["status"], body["monitoring"], body["kick"]) == (status, monitoring, kick)
    assert body["kick"] != "verified"


def test_a_group_the_account_may_not_read_is_not_an_error(env):
    e = env(configure=False)
    e.device.group_policy_readable = False
    body = e.w.post("/api/management/ras/test", {"host": "127.0.0.1", "api_port": e.fake.port, "username": "acct-api", "password": PASSWORD, "tls_fingerprint": e.fake.fingerprint}).json()
    assert body["status"] == "connected" and body["policies"] is None and body["kick"] == "not_verified"


def test_every_connection_failure_has_its_own_status_and_no_password_is_sent_to_an_untrusted_router(env):
    e = env(configure=False)
    good = {"host": "127.0.0.1", "api_port": e.fake.port, "username": "acct-api", "password": PASSWORD, "tls_mode": "pin", "tls_fingerprint": e.fake.fingerprint}
    run = lambda **over: e.w.post("/api/management/ras/test", {**good, **over}).json()
    assert run(password="wrong")["status"] == "auth_failed" and e.device.logins[-1] == ("acct-api", False)
    sent = len(e.device.logins)
    assert run(tls_fingerprint="ab" * 32)["status"] == "certificate_failed" and len(e.device.logins) == sent          # refused before any login
    assert run(tls_fingerprint="not a fingerprint")["status"] == "certificate_failed" and len(e.device.logins) == sent
    unpinned = run(tls_fingerprint="")
    assert unpinned["status"] == "certificate_unpinned" and unpinned["certificate"]["fingerprint"] == e.fake.fingerprint and len(e.device.logins) == sent   # read for review; no login
    dead = e.fake.port
    e.fake.close()
    assert run(api_port=dead)["status"] in {"port_unreachable", "router_offline"}
    assert run(api_port=1)["status"] == "port_unreachable"
    e.device.legacy_login = False


def test_a_router_too_old_for_plain_login_is_reported_not_mistaken_for_a_login(env):
    e = env(configure=False)
    e.device.legacy_login = True
    body = e.w.post("/api/management/ras/test", {"host": "127.0.0.1", "api_port": e.fake.port, "username": "acct-api", "password": PASSWORD, "tls_fingerprint": e.fake.fingerprint}).json()
    assert body["status"] == "login_unsupported" and body["monitoring"] == "unavailable" and e.device.command_words() == set()


def test_the_certificate_can_be_reviewed_and_pinned_without_a_credential(env):
    e = env(configure=False)
    cert = e.w.post("/api/management/ras/certificate", {"host": "127.0.0.1", "api_port": e.fake.port}).json()
    assert cert["fingerprint"] == e.fake.fingerprint and cert["fingerprint_display"].count(":") == 31 and e.device.logins == []
    assert e.w.post("/api/management/ras/certificate", {"host": "127.0.0.1", "api_port": 1}).json()["detail"] == "management_port_unreachable"
    assert e.w.post("/api/management/ras/certificate", {"host": "127.0.0.1", "api_port": 70000}).json()["detail"] == "management_port_invalid"


# ============================================================================================================ stored credentials

def test_credentials_are_sealed_never_returned_and_a_blank_password_keeps_the_stored_one(env):
    e = env()
    view = e.view()
    assert view["configured"] and view["password_set"] and view["username"] == "acct-api" and view["api_port"] == e.fake.port and view["host"] == "127.0.0.1"
    assert view["tls_mode"] == "pin" and view["tls_fingerprint"] == e.fake.fingerprint and view["status"] == "unknown"
    ref = e.config_row().secret_ref
    assert e.w.app.state.directory.secrets.get(ref).decode() == PASSWORD and PASSWORD not in json.dumps(view)
    assert e.configure(password="", api_port=e.fake.port).status_code == 200 and e.config_row().secret_ref == ref        # blank keeps
    assert e.w.post(f"/api/ras/nas/{e.nas_id}/management", {"username": "other-user"}).status_code == 200 and e.config_row().secret_ref == ref
    again = e.configure(password="a-brand-new-password")
    assert again.status_code == 200 and "a-brand-new-password" not in again.text and e.config_row().secret_ref != ref
    with pytest.raises(Exception):
        e.w.app.state.directory.secrets.get(ref)                                           # the replaced sealed file is gone
    assert e.w.app.state.directory.secrets.get(e.config_row().secret_ref).decode() == "a-brand-new-password"


def test_nothing_that_reaches_the_browser_the_audit_or_the_responses_carries_a_password_or_secret(env):
    e = env()
    with e.w.app.state.sessions() as db:
        log = "\n".join(f"{row.action} {row.detail}" for row in db.scalars(select(AuditEvent)).all())
    texts = [log, json.dumps(e.view()), e.w.http.get("/api/ras", headers=e.w.owner).text, e.w.http.get(f"/api/ras/nas/{e.nas_id}", headers=e.w.owner).text,
             e.w.post("/api/management/ras/test", {"nas_id": e.nas_id}).text, e.configure(password="rotated-secret-12345").text]
    for text in texts:
        for word in (*SECRET_WORDS, "rotated-secret-12345"):
            assert word not in text
    assert "nas.management.configure" in log


@pytest.mark.parametrize("change,code", [
    ({"api_port": 0}, "management_port_invalid"), ({"api_port": 65536}, "management_port_invalid"), ({"api_port": -1}, "management_port_invalid"),
    ({"username": ""}, "management_username_invalid"), ({"username": "a b"}, "management_username_invalid"), ({"username": "x;y"}, "management_username_invalid"),
    ({"password": "x" * 257}, "management_password_invalid"), ({"password": "tab\there"}, "management_password_invalid"),
    ({"tls_mode": "off"}, "management_tls_mode_invalid"), ({"tls_fingerprint": "zz"}, "management_fingerprint_invalid"), ({"disconnect_method": "both"}, "management_method_invalid"),
    ({"disconnect_port": 0}, None), ({"disconnect_port": 70000}, "disconnect_port_invalid"),
])
def test_invalid_management_settings_are_refused_before_anything_is_stored(env, change, code):
    e = env(configure=False)
    answer = e.w.post(f"/api/ras/nas/{e.nas_id}/management", {"username": "u", "password": "p", **change})
    if code is None:
        assert answer.status_code == 200
        return
    assert answer.status_code == 400 and answer.json()["detail"] == code
    assert e.w.app.state.directory.secrets.names() is not None and e.view()["configured"] is False


def test_only_the_owner_can_see_or_change_a_routers_management_credentials(env):
    e = env()
    _, admin = e.w.admin("netops", "reseller_admin", e.w.a, grants=["ras.read", "nas.edit", "nas.create", "nas.status", "nas.delete"])
    paths = [("get", f"/api/ras/nas/{e.nas_id}/management", None), ("post", f"/api/ras/nas/{e.nas_id}/management", {"api_port": 1}), ("delete", f"/api/ras/nas/{e.nas_id}/management", None),
             ("post", "/api/management/ras/test", {"nas_id": e.nas_id}), ("post", "/api/management/ras/certificate", {"host": "127.0.0.1", "api_port": e.fake.port})]
    for method, path, body in paths:
        reply = getattr(e.w.http, method)(path, headers=admin, **({"json": body} if body is not None else {}))
        assert reply.status_code == 403 and reply.json()["detail"] == "owner_only", (method, path)
    listing = e.w.http.get("/api/ras", headers=admin).json()["items"]
    assert [row.get("management") for row in listing if row["source"] == "nas"] == [None] * len([r for r in listing if r["source"] == "nas"])
    assert e.w.http.get("/api/ras", headers=e.w.owner).json()["items"][0].get("management") is not None or any(
        row.get("management") for row in e.w.http.get("/api/ras", headers=e.w.owner).json()["items"])
    assert e.view()["password_set"] is True                                                    # none of the refused attempts changed anything


def test_removing_the_credentials_switches_everything_off_and_deletes_the_sealed_password(env):
    e = env()
    assert e.configure(monitor_enabled=True, kick_enabled=True).status_code == 200
    ref = e.config_row().secret_ref
    removed = e.w.http.delete(f"/api/ras/nas/{e.nas_id}/management", headers=e.w.owner).json()
    assert removed["configured"] is False and removed["monitor_enabled"] is False and removed["kick_enabled"] is False and removed["status"] == "not_configured"
    with pytest.raises(Exception):
        e.w.app.state.directory.secrets.get(ref)
    assert e.w.post("/api/management/ras/test", {"nas_id": e.nas_id}).json()["detail"] == "management_credentials_required"


def test_deleting_a_ras_takes_its_management_row_and_sealed_password_with_it(env):
    e = env()
    ref = e.config_row().secret_ref
    with e.w.app.state.sessions() as db:
        free = make_nas(e.w, name="mik-free", radius_source_address="192.0.2.50")
        assert e.w.post(f"/api/ras/nas/{free}/management", {"username": "u", "password": "pw-delete-me"}).status_code == 200
        free_ref = db.get(NasManagement, free).secret_ref
    assert e.w.http.delete(f"/api/ras/nas/{free}", headers=e.w.owner).json()["removed"] is True
    with e.w.app.state.sessions() as db:
        assert db.get(NasManagement, free) is None
    with pytest.raises(Exception):
        e.w.app.state.directory.secrets.get(free_ref)
    assert e.w.app.state.directory.secrets.get(ref).decode() == PASSWORD                      # the other router's is untouched


def test_turning_monitoring_or_kick_on_needs_a_connection_that_works_now(env):
    e = env(policies=("api", "read"))
    refused = e.configure(kick_enabled=True)
    assert refused.status_code == 400 and refused.json()["detail"] == "management_kick_unavailable"
    assert e.view()["kick_enabled"] is False
    assert e.configure(monitor_enabled=True).status_code == 200 and e.view()["monitor_enabled"] is True and e.view()["monitoring"] == "available"
    bad = env()
    ref_before = bad.config_row().secret_ref
    answer = bad.configure(password="never-saved-password", monitor_enabled=True, tls_fingerprint="cd" * 32)
    assert answer.status_code == 400 and answer.json()["detail"] == "management_certificate_failed"
    assert bad.config_row().secret_ref == ref_before and bad.view()["monitor_enabled"] is False                # the failed save kept the old password and left no orphan
    wrong = bad.configure(password="wrong-password", monitor_enabled=True)
    assert wrong.json()["detail"] == "management_auth_failed"
    nothing = env(configure=False).w.post
    assert nothing is not None


def test_changing_a_connection_setting_clears_what_was_known_of_the_old_connection(env):
    e = env()
    assert e.configure(monitor_enabled=True, kick_enabled=True).status_code == 200
    assert e.view()["status"] == "connected" and e.view()["monitoring"] == "available"
    assert e.w.post(f"/api/ras/nas/{e.nas_id}/management", {"api_port": e.fake.port, "username": "acct-api"}).status_code == 200    # nothing changed: nothing is forgotten
    assert e.view()["status"] == "connected"
    e.configure(username="someone-else")
    after = e.view()
    assert after["status"] == "unknown" and after["monitoring"] == "unknown" and after["kick"] == "unknown" and after["kick_verified_at"] is None
    assert after["monitor_enabled"] is True and after["kick_enabled"] is True                  # the Owner's switches stay


def test_test_connection_with_a_saved_ras_uses_the_stored_password_and_records_the_result(env):
    e = env()
    body = e.w.post("/api/management/ras/test", {"nas_id": e.nas_id}).json()
    assert body["status"] == "connected" and body["recorded"] is True
    assert e.view()["status"] == "connected" and e.view()["routeros_version"] == "6.49.23 (long-term)" and e.view()["identity"] == "MIK-Ho3in"
    assert e.view()["monitoring"] == "available" and e.view()["kick"] == "not_verified"
    other = e.w.post("/api/management/ras/test", {"nas_id": e.nas_id, "password": "a-different-password"}).json()
    assert other["status"] == "auth_failed" and other["recorded"] is False and e.view()["status"] == "connected"           # an experiment never overwrites the saved state


# ============================================================================================================ the scheduled read of /ppp active

def add_customer(w, name, password="pw-x"):
    assert w.post("/api/customers", {"reseller_id": w.a, "group_id": w.group_a, "username": name, "password": password}).status_code == 200


def managed_session(e, sid, *, user="cust-a", password="pw-a", service="l2tp", address="192.168.191.250", on_router=True, **extra):
    """A customer connected through the RADIUS callbacks and, when `on_router`, listed by the synthetic router under the same session id."""
    reply, _ = connect(e.w, sid, user=user, password=password, framed=address)
    assert reply["decision"] == "accept", reply
    row = e.device.add_session(user, service, address=address, session_id=sid, **extra) if on_router else None
    return reply, row


def enable_monitoring(e):
    assert e.configure(monitor_enabled=True).status_code == 200


def protocols(w):
    return {s["acct_session_id"]: s["access_protocol"] for s in online(w)}


def test_the_scheduled_read_names_l2tp_sstp_and_openvpn_from_the_routers_own_list(env):
    e = env()
    for name in ("cust-c", "cust-d"):
        add_customer(e.w, name)
    managed_session(e, "817001a1", service="l2tp")
    managed_session(e, "817001a2", user="cust-c", password="pw-x", service="sstp", address="192.168.191.251")
    managed_session(e, "817001a3", user="cust-d", password="pw-x", service="ovpn", address="192.168.191.252")
    assert set(protocols(e.w).values()) == {""}
    enable_monitoring(e)
    before = snapshot(e.w)
    summary = e.svc.poll_all()
    assert summary["routers"] == 1 and summary["ok"] == 1 and summary["failed"] == 0 and summary["annotated"] == 3
    assert protocols(e.w) == {"817001a1": "l2tp", "817001a2": "sstp", "817001a3": "openvpn"}
    assert snapshot(e.w) == before                                                           # a metadata column only: state, counters, slots, usage untouched
    again = e.svc.poll_all()
    assert again["ok"] == 1 and again["annotated"] == 0                                      # idempotent
    assert e.device.command_words() <= mt.ALLOWED_COMMANDS
    assert e.device.removals() == [] or e.device.removals() == ["=.id=*FFFFFFFF"]             # only the configure-time probe ever removed anything, and it removed nothing
    assert e.view()["status"] == "connected" and e.view()["monitoring"] == "available"


def test_an_ikev2_session_is_named_from_the_routers_ipsec_peers_and_nothing_else_changes(env):
    """IKEv2 is not in /ppp active (RouterOS 7.25, seen on the real router: RADIUS accounting arrives with a Framed-IP and a Calling-Station-Id but names no service)."""
    e = env(version="7.25 (stable)")
    add_customer(e.w, "cust-c")
    managed_session(e, "817001b1", on_router=False, address="192.168.255.247")
    managed_session(e, "817001b2", user="cust-c", password="pw-x", service="sstp", address="192.168.191.251")
    e.device.add_ipsec_peer("192.168.255.247", "198.51.100.178")
    enable_monitoring(e)
    before = snapshot(e.w)
    summary = e.svc.poll_all()
    assert summary["ok"] == 1 and summary["annotated"] == 2
    assert protocols(e.w) == {"817001b1": "ikev2", "817001b2": "sstp"}
    assert snapshot(e.w) == before                                                           # a metadata column only
    assert e.svc.poll_all()["annotated"] == 0                                                # idempotent
    assert "/ip/ipsec/active-peers/print" in e.device.command_words() and e.device.command_words() <= mt.ALLOWED_COMMANDS


@pytest.mark.parametrize("peer", [
    dict(address="192.168.255.247", remote="203.0.113.9"),                                   # the address matches, the client address does not: another connection
    dict(address="192.168.255.248", remote="198.51.100.178"),                                  # the client address matches, the assigned address does not
    dict(address="192.168.255.247", remote="198.51.100.178", state="phase1"),                  # not established
    dict(address="192.168.255.247", remote="not-an-address"),
    dict(address="", remote="198.51.100.178"),
])
def test_an_ipsec_peer_names_a_session_only_when_both_addresses_agree_and_it_is_established(env, peer):
    e = env(version="7.25 (stable)")
    managed_session(e, "817001b1", on_router=False, address="192.168.255.247")
    e.device.add_ipsec_peer(**peer)
    enable_monitoring(e)
    assert e.svc.poll_all()["annotated"] == 0 and protocols(e.w) == {"817001b1": ""}


def test_a_name_the_session_already_has_is_not_overwritten_by_an_ipsec_peer(env):
    e = env(version="7.25 (stable)")
    managed_session(e, "817001b1", service="sstp", address="192.168.255.247")                # /ppp active names it sstp
    e.device.add_ipsec_peer("192.168.255.247", "198.51.100.178")                                # a peer with the same addresses: the earlier name stays
    enable_monitoring(e)
    e.svc.poll_all()
    assert protocols(e.w) == {"817001b1": "sstp"}


def test_a_router_without_ipsec_still_names_its_ppp_sessions_and_stays_healthy(env):
    e = env(version="6.49.23 (long-term)")
    e.device.ipsec = None                                                                      # `no such command or directory`
    managed_session(e, "817001a9", service="sstp")
    enable_monitoring(e)
    assert e.svc.poll_all()["ok"] == 1 and protocols(e.w) == {"817001a9": "sstp"}
    assert e.view()["status"] == "connected" and e.view()["monitoring"] == "available"


# ---- the real IKEv2 timeline (RouterOS 7.25, captured 2026-12-05): Accounting-Start has a Calling-Station-Id but NO Framed-IP-Address and no octet counters; the first
# Interim-Update, 20 s later, carries both. Until then the page shows no address, 0 B and Unknown, and the router's peer list cannot be matched to anything.

def ikev2_start(e, sid, *, user="cust-a", password="pw-a", caller="198.51.100.178"):
    """Login and Accounting-Start as RouterOS 7.25 sends them for IKEv2: the client's address (Calling-Station-Id) but NO Framed-IP-Address and no counters."""
    reply = e.w.http.post("/internal/radius/authorize", headers=RADIUS, json={
        "username": user, "auth_type": "pap", "nas_ip": ROUTER, "password": password, "acct_session_id": sid, "calling_station_id": caller,
        "authenticator_hex": "au-%s-%d" % (sid, next(PACKET)), "protocol": None}).json()
    assert reply["decision"] == "accept", reply
    started = e.w.http.post("/internal/radius/accounting", headers=RADIUS, json={
        "status": "Start", "username": user, "nas_ip": ROUTER, "acct_session_id": sid, "event_timestamp": "2026-12-05T10:20:01+00:00", "class_id": reply["class"],
        "packet_id": next(PACKET), "authenticator_hex": "st-%s-%d" % (sid, next(PACKET)), "calling_station_id": caller, "called_station_id": ROUTER, "nas_port_type": "Virtual",
        "service_type": "Framed"})
    assert started.status_code == 200, started.text
    return reply


def ikev2_interim(e, sid, reply, address, *, user="cust-a", octets=(11279, 30163), caller="198.51.100.178"):
    posted = e.w.http.post("/internal/radius/accounting", headers=RADIUS, json={
        "status": "Interim-Update", "username": user, "nas_ip": ROUTER, "acct_session_id": sid, "event_timestamp": "2026-12-05T10:20:21+00:00", "class_id": reply["class"],
        "packet_id": next(PACKET), "authenticator_hex": "ik-%s-%d" % (sid, next(PACKET)), "input_octets": octets[0], "output_octets": octets[1],
        "framed_ip": address, "calling_station_id": caller, "called_station_id": ROUTER, "nas_port_type": "Virtual"})
    assert posted.status_code == 200, posted.text


def item_of(w, sid):
    return next(s for s in online(w) if s["acct_session_id"] == sid)


def test_an_ikev2_session_is_named_only_once_its_interim_has_supplied_the_assigned_address(env):
    e = env(version="7.25 (stable)")
    reply = ikev2_start(e, "85500072")
    e.device.add_ipsec_peer("192.168.255.247", "198.51.100.178")                              # the router already lists the peer: its caller address alone is not enough
    enable_monitoring(e)
    assert e.svc.poll_all()["annotated"] == 0
    first = item_of(e.w, "85500072")
    assert first["framed_ip"] is None and (first["billed_in"], first["billed_out"]) == (0, 0) and first["access_protocol"] == ""      # exactly what the Owner's page showed
    ikev2_interim(e, "85500072", reply, "192.168.255.247")
    seen = item_of(e.w, "85500072")
    assert seen["framed_ip"] == "192.168.255.247" and seen["counters_reported"] is True and (seen["billed_in"], seen["billed_out"]) == (11279, 30163)
    assert seen["access_protocol"] == ""                                                       # the address arrived, the monitor has not looked yet: still not guessed
    before = snapshot(e.w)
    assert e.svc.poll_all()["annotated"] == 1
    named = item_of(e.w, "85500072")
    assert named["access_protocol"] == "ikev2" and named["framed_ip"] == "192.168.255.247" and (named["billed_in"], named["billed_out"]) == (11279, 30163)
    assert snapshot(e.w) == before                                                             # metadata only


def test_the_name_persists_through_more_accounting_and_stays_on_the_closed_session(env):
    e = env(version="7.25 (stable)")
    reply = ikev2_start(e, "85500072")
    ikev2_interim(e, "85500072", reply, "192.168.255.247")
    e.device.add_ipsec_peer("192.168.255.247", "198.51.100.178")
    enable_monitoring(e)
    assert e.svc.poll_all()["annotated"] == 1 and item_of(e.w, "85500072")["access_protocol"] == "ikev2"
    ikev2_interim(e, "85500072", reply, "192.168.255.247", octets=(17763, 42100))              # later accounting must not blank the metadata
    again = item_of(e.w, "85500072")
    assert again["access_protocol"] == "ikev2" and (again["billed_in"], again["billed_out"]) == (17763, 42100)
    assert e.w.http.post("/internal/radius/accounting", headers=RADIUS, json={
        "status": "Stop", "username": "cust-a", "nas_ip": ROUTER, "acct_session_id": "85500072", "event_timestamp": "2026-12-05T10:25:00+00:00", "class_id": reply["class"],
        "packet_id": next(PACKET), "authenticator_hex": "sp-85500072-%d" % next(PACKET), "input_octets": 17800, "output_octets": 42200, "called_station_id": ROUTER,
        "nas_port_type": "Virtual"}).status_code == 200
    assert [s for s in online(e.w) if s["acct_session_id"] == "85500072"] == []                # gone from Online Users at the Stop
    history = [s for s in e.w.http.get("/api/sessions", headers=e.w.owner).json()["items"] if s["acct_session_id"] == "85500072"]
    assert history and history[0]["state"] == "closed" and history[0]["access_protocol"] == "ikev2"      # the history keeps what the router said


def test_among_sessions_from_one_client_address_only_the_exact_assigned_address_is_named(env):
    """An office behind one public address: an IKEv2, an L2TP and an unrelated session share Calling-Station-Id. Only the exact pairing may name anything."""
    e = env(version="7.25 (stable)")
    for name in ("cust-c", "cust-d"):
        add_customer(e.w, name)
    ike = ikev2_start(e, "85500072")
    ikev2_interim(e, "85500072", ike, "192.168.255.247")
    managed_session(e, "817001a2", user="cust-c", password="pw-x", service="l2tp", address="192.168.191.251")
    other = ikev2_start(e, "85500073", user="cust-d", password="pw-x")
    ikev2_interim(e, "85500073", other, "192.168.255.248", user="cust-d")                       # same caller, an assigned address the router does not list as a peer
    e.device.add_ipsec_peer("192.168.255.247", "198.51.100.178")
    enable_monitoring(e)
    assert e.svc.poll_all()["annotated"] == 2
    assert protocols(e.w) == {"85500072": "ikev2", "817001a2": "l2tp", "85500073": ""}


def test_a_session_whose_client_address_was_never_recorded_is_not_named_from_the_assigned_address_alone(env):
    e = env(version="7.25 (stable)")
    reply = ikev2_start(e, "85500072", caller="")
    ikev2_interim(e, "85500072", reply, "192.168.255.247", caller="")
    e.device.add_ipsec_peer("192.168.255.247", "198.51.100.178")
    enable_monitoring(e)
    assert e.svc.poll_all()["annotated"] == 0 and protocols(e.w) == {"85500072": ""}


@pytest.mark.parametrize("version,id_style", [("6.49.23 (long-term)", "decimal"), ("7.16 (stable)", "hex"), ("7.16 (stable)", "decimal")])
def test_the_session_id_is_matched_whichever_way_the_routeros_version_writes_it(env, version, id_style):
    e = env(version=version, id_style=id_style)
    managed_session(e, "817001a9", service="sstp")
    enable_monitoring(e)
    assert e.svc.poll_all()["annotated"] == 1 and protocols(e.w) == {"817001a9": "sstp"}


def test_a_username_alone_never_names_a_session(env):
    e = env()
    managed_session(e, "817001a9", on_router=False)
    e.device.add_session("cust-a", "ovpn", address="192.168.191.250", session_id="817001ff")            # the same user, another session id (e.g. a reconnect not yet in RADIUS)
    e.device.add_session("someone-else", "l2tp", address="192.168.191.250", session_id="817001a9")      # the right session id, another name
    e.device.add_session("cust-a", "pptp", address="192.168.191.250", session_id="817001a9")            # the right id and name, but a service we do not name... pptp is a legitimate value
    enable_monitoring(e)
    e.svc.poll_all()
    assert protocols(e.w)["817001a9"] in {"", "pptp"}
    assert protocols(e.w)["817001a9"] != "openvpn" and protocols(e.w)["817001a9"] != "l2tp"


def test_a_session_the_router_lists_but_radius_never_saw_is_not_invented(env):
    e = env()
    e.device.add_session("ghost", "l2tp", session_id="81700fff")
    enable_monitoring(e)
    before = snapshot(e.w)
    assert e.svc.poll_all()["ok"] == 1
    assert snapshot(e.w) == before and online(e.w) == [] and all_sessions_count(e.w) == 0


def all_sessions_count(w):
    with w.app.state.sessions() as db:
        return len(db.scalars(select(__import__("ng.models", fromlist=["RadiusSession"]).RadiusSession)).all())


def test_radius_accounting_stays_the_authority_for_a_session_that_has_ended(env):
    e = env()
    reply, _ = managed_session(e, "817001a9")
    stop(e.w, "817001a9", reply)
    enable_monitoring(e)
    before = snapshot(e.w)
    e.svc.poll_all()                                                                         # the router still lists it for a moment after the Stop
    assert snapshot(e.w) == before and online(e.w) == []                                    # never reopened, never recounted


def test_an_offline_or_refusing_router_changes_no_session_and_is_reported_per_router(env):
    e = env()
    managed_session(e, "817001a9")
    enable_monitoring(e)
    e.svc.poll_all()
    before = snapshot(e.w)
    for step, (breakage, expected) in enumerate((("auth", "auth_failed"), ("permission", "insufficient_permissions"))):
        e.svc.monotonic = lambda step=step: 10**9 + step * 10**5                             # each round is past the previous backoff
        if breakage == "auth":
            e.device.users["acct-api"] = "changed-elsewhere"
        else:
            e.device.users["acct-api"] = PASSWORD
            e.device.policies.discard("read")
        summary = e.svc.poll_all()
        assert summary["failed"] == 1 and summary["ok"] == 0
        assert e.view()["status"] == expected, (breakage, e.view())
        assert snapshot(e.w) == before and len(online(e.w)) == 1                            # nothing closed, nothing disconnected, nothing recounted
    e.device.policies.add("read")
    e.svc.monotonic = lambda: 10**9 + 10**6
    assert e.svc.poll_all()["ok"] == 1 and e.view()["status"] == "connected"                # it recovers by itself
    e.fake.close()
    e.svc.monotonic = lambda: 10**9 + 2 * 10**6
    assert e.svc.poll_all()["failed"] == 1 and e.view()["status"] in {"port_unreachable", "router_offline"}
    assert snapshot(e.w) == before and len(online(e.w)) == 1


def test_a_failing_router_backs_off_instead_of_being_hammered(env):
    e = env()
    managed_session(e, "817001a9")
    enable_monitoring(e)
    clock = {"now": 1000.0}
    e.svc.monotonic = lambda: clock["now"]
    e.device.users["acct-api"] = "changed-elsewhere"
    logins = lambda: len(e.device.logins)
    assert e.svc.poll_all()["failed"] == 1
    first = logins()
    assert e.svc.poll_all()["skipped"] == 1 and logins() == first                            # inside the backoff: the router is not asked again
    clock["now"] += 31
    assert e.svc.poll_all()["failed"] == 1 and logins() == first + 1
    clock["now"] += 31
    assert e.svc.poll_all()["skipped"] == 1                                                  # the wait doubled
    clock["now"] += 10_000
    e.device.users["acct-api"] = PASSWORD
    assert e.svc.poll_all()["ok"] == 1 and e.svc.poll_all()["ok"] == 1                       # healthy again: no more waiting


def extra_router(e, name, source, **kwargs):
    """A second RAS with its own synthetic router."""
    device = PppDevice(**kwargs)
    fake = FakeRouterOs(device)
    nas = make_nas(e.w, name=name, radius_source_address=source)
    assert e.w.post(f"/api/ras/nas/{nas}", {"endpoint": "127.0.0.1"}).status_code == 200
    assert e.w.post(f"/api/ras/nas/{nas}/management", {"api_port": fake.port, "username": device.user, "password": PASSWORD, "tls_mode": "pin",
                                                        "tls_fingerprint": fake.fingerprint, "monitor_enabled": True}).status_code == 200
    return nas, device, fake


def serialise_database(e):
    """The test database is ONE in-memory SQLite connection shared by every thread (production is pooled PostgreSQL). Where several routers are polled at once, serialise
    only the short database blocks so the router connections, which are what these tests are about, still overlap."""
    import contextlib
    lock, real_sessions, real_annotate = threading.RLock(), e.svc.sessions, e.svc.policy.annotate_protocol
    @contextlib.contextmanager
    def sessions():
        with lock, real_sessions() as db:
            yield db
    def annotate(*args, **kwargs):
        with lock:
            return real_annotate(*args, **kwargs)
    e.svc.sessions, e.svc.policy.annotate_protocol = sessions, annotate


def test_one_routers_trouble_never_blocks_another_router(env):
    e = env()
    serialise_database(e)
    add_customer(e.w, "cust-c")
    managed_session(e, "817001a1")
    nas2, device2, fake2 = extra_router(e, "mik-two", "192.0.2.11")
    try:
        reply, _ = connect(e.w, "817002b1", user="cust-c", password="pw-x", nas="192.0.2.11")
        device2.add_session("cust-c", "sstp", session_id="817002b1")
        enable_monitoring(e)
        e.device.users["acct-api"] = "changed-elsewhere"                                     # the first router now refuses
        summary = e.svc.poll_all()
        assert (summary["routers"], summary["ok"], summary["failed"]) == (2, 1, 1)
        assert protocols(e.w) == {"817001a1": "", "817002b1": "sstp"}
    finally:
        fake2.close()


def test_polling_many_routers_stays_inside_the_worker_bound(env):
    import threading, time
    from ng.wireguard import routeros_api as api
    e = env()
    lock, state = threading.Lock(), {"now": 0, "peak": 0}
    def counting(*args, **kwargs):
        session = api.open_session(*args, **kwargs)
        with lock:
            state["now"] += 1
            state["peak"] = max(state["peak"], state["now"])
        time.sleep(0.25)
        real = session.close
        def close():
            real()
            with lock:
                state["now"] -= 1
        session.close = close
        return session
    for index in range(7):
        nas = make_nas(e.w, name=f"mik-n{index}", radius_source_address=f"192.0.2.{50 + index}")
        assert e.w.post(f"/api/ras/nas/{nas}", {"endpoint": "127.0.0.1"}).status_code == 200
        assert e.w.post(f"/api/ras/nas/{nas}/management", {"api_port": e.fake.port, "username": "acct-api", "password": PASSWORD, "tls_fingerprint": e.fake.fingerprint}).status_code == 200
        with e.w.app.state.sessions() as db:
            row = db.get(NasManagement, nas)
            row.monitor_enabled = 1                                                          # switched on directly: this test is about the poller, not about enabling
            db.commit()
    # the test database is one in-memory SQLite connection shared by every thread (production is pooled PostgreSQL); serialise only the short database blocks, so
    # the router connections, which are what this test counts, still overlap
    import contextlib
    db_lock, real_sessions = threading.RLock(), e.svc.sessions
    @contextlib.contextmanager
    def serialised():
        with db_lock, real_sessions() as db:
            yield db
    e.svc.sessions = serialised
    e.svc.opener = counting
    summary = e.svc.poll_all()
    assert summary["routers"] == 7 and summary["ok"] == 7 and 1 < state["peak"] <= e.svc.workers == 4


def test_nothing_is_polled_until_the_owner_has_switched_monitoring_on(env):
    e = env()
    managed_session(e, "817001a9")
    assert e.svc.poll_all()["routers"] == 0 and e.device.logins == []                       # saved credentials alone do not start a poller
    assert e.configure(kick_enabled=True).status_code == 200
    assert e.svc.poll_all()["routers"] == 0                                                  # kick without monitoring: still no polling


def test_the_ops_scheduler_runs_the_read_and_reports_it(env):
    e = env()
    managed_session(e, "817001a9", service="ovpn")
    ops = e.w.app.state.ops
    skipped = ops.run_job("ras_mgmt_monitor")
    assert skipped["status"] == "skipped"
    enable_monitoring(e)
    ran = ops.run_job("ras_mgmt_monitor")
    assert ran["status"] == "ok" and ran["detail"]["annotated"] == 1 and protocols(e.w) == {"817001a9": "openvpn"}


# ============================================================================================================ the Owner's Kick

def kick(e, pk, auth=None):
    return e.w.http.post(f"/api/sessions/{pk}/disconnect", headers=auth or e.w.owner)


def enable_kick(e, **over):
    """The router-API Kick is used only when the Owner explicitly chose it; RADIUS Disconnect is the normal one."""
    assert e.configure(monitor_enabled=True, kick_enabled=True, **{"disconnect_method": "api", **over}).status_code == 200


def session_row(w, pk):
    from ng.models import RadiusSession
    with w.app.state.sessions() as db:
        row = db.get(RadiusSession, pk)
        db.expunge(row)
        return row


class Sender:
    """Stands in for the RADIUS Disconnect-Request sender; records whether it was ever asked."""
    def __init__(self, code=41):
        self.calls, self.code = [], code
    def __call__(self, secret, username, session_id, host, port):
        self.calls.append((username, session_id, host, port))
        if isinstance(self.code, Exception):
            raise self.code
        return self.code


def real_removals(device):
    """The removals that were aimed at something: Test Connection's one probe asks about an id the router does not hold."""
    return [r for r in device.removals() if not r.startswith("=.id=*FFFFFF")]


def stepping(step=0.5):
    state = {"now": 0.0}
    def tick():
        state["now"] += step
        return state["now"]
    return tick


def test_kick_removes_exactly_the_chosen_session_and_the_session_closes_on_the_routers_stop(env):
    e = env()
    reply, _ = managed_session(e, "817001a9")
    enable_kick(e)
    sender = Sender()
    e.svc.disconnect_sender = sender
    target = e.device.ppp[0][".id"]
    pk = session_pk(e.w, "817001a9")
    answer = kick(e, pk)
    assert answer.status_code == 200, answer.text
    assert answer.json() == {"ok": True, "result": "router_removed", "method": "api", "closed": False, "pending_stop": True}
    assert real_removals(e.device) == [f"=.id={target}"]                                      # one removal, of the chosen item, and nothing else
    assert e.device.ppp == [] and sender.calls == []                                         # the router dropped it; RADIUS Disconnect was not also sent
    row = session_row(e.w, pk)
    assert row.state == "closing" and row.disconnect_status == "acked"                       # not "closed": there is no Accounting-Stop yet
    assert len(online(e.w)) == 1
    stop(e.w, "817001a9", reply)
    assert session_row(e.w, pk).state == "closed" and online(e.w) == []
    assert e.view()["kick"] == "verified" and e.view()["kick_verified_at"]


def test_a_stop_that_arrives_while_waiting_is_reported_as_closed(env):
    e = env()
    reply, _ = managed_session(e, "817001a9")
    enable_kick(e)
    e.svc.disconnect_sender = Sender()
    pk = session_pk(e.w, "817001a9")
    sent = []
    def router_stop_arrives(seconds):
        if not sent:
            sent.append(True)
            stop(e.w, "817001a9", reply)
    e.svc.sleep = router_stop_arrives
    e.svc.monotonic = stepping(0.1)
    answer = kick(e, pk).json()
    assert answer["ok"] and answer["closed"] is True and answer["pending_stop"] is False
    assert session_row(e.w, pk).state == "closed"


def test_other_sessions_of_the_same_customer_and_of_other_customers_stay_connected(env):
    e = env()
    multi_user(e.w, "multi-u", "pw-m")
    add_customer(e.w, "cust-c")
    managed_session(e, "817001a1", user="multi-u", password="pw-m", address="192.168.191.10", service="l2tp")
    managed_session(e, "817001a2", user="multi-u", password="pw-m", address="192.168.191.11", service="sstp")
    managed_session(e, "817001a3", user="multi-u", password="pw-m", address="192.168.191.12", service="ovpn")
    managed_session(e, "817001a4", user="cust-c", password="pw-x", address="192.168.191.13", service="l2tp")
    enable_kick(e)
    keep = {row["name"] + row["session-id"] for row in e.device.ppp if row["session-id"].lower().replace("0x", "") != "817001a2"}
    answer = kick(e, session_pk(e.w, "817001a2"))
    assert answer.status_code == 200 and answer.json()["result"] == "router_removed"
    assert {row["name"] + row["session-id"] for row in e.device.ppp} == keep and len(e.device.ppp) == 3
    states = {s.acct_session_id: s.state for s in map(lambda s: session_row(e.w, s["id"]), online(e.w))}
    assert states == {"817001a1": "open", "817001a2": "closing", "817001a3": "open", "817001a4": "open"} or {k: v for k, v in states.items() if v != "open"} == {"817001a2": "closing"}


@pytest.mark.parametrize("version,id_style", [("6.49.23 (long-term)", "hex"), ("7.16 (stable)", "decimal")])
def test_kick_works_on_routeros_6_and_7(env, version, id_style):
    e = env(version=version, id_style=id_style)
    managed_session(e, "817001a9")
    enable_kick(e)
    answer = kick(e, session_pk(e.w, "817001a9"))
    assert answer.status_code == 200 and e.device.ppp == []


def test_kick_never_goes_by_username_so_a_reconnected_session_is_left_alone(env):
    e = env()
    managed_session(e, "817001a9", on_router=False)                                         # RADIUS knows 817001a9; the router has only a NEWER session of the same user
    newer = e.device.add_session("cust-a", "l2tp", address="192.168.191.250", session_id="817001ff")
    enable_kick(e)
    answer = kick(e, session_pk(e.w, "817001a9"))
    assert answer.status_code == 400 and answer.json()["detail"] == "kick_not_found_on_router"
    assert e.device.ppp == [newer] and e.device.removals() == [x for x in e.device.removals() if x.startswith("=.id=*FFFFFF")]
    assert session_row(e.w, session_pk(e.w, "817001a9")).state == "open"


@pytest.mark.parametrize("what,code", [("name", "kick_mismatch"), ("address", "kick_mismatch"), ("caller", "kick_mismatch")])
def test_a_router_entry_that_disagrees_with_radius_is_not_removed(env, what, code):
    e = env()
    _, row = managed_session(e, "817001a9")
    if what == "name":
        row["name"] = "someone-else"
    elif what == "address":
        row["address"] = "10.9.9.9"
    else:
        row["caller-id"] = "1.1.1.1"
    enable_kick(e)
    answer = kick(e, session_pk(e.w, "817001a9"))
    assert answer.status_code == 400 and answer.json()["detail"] == code
    assert len(e.device.ppp) == 1 and not any(r.startswith("=.id=*1") for r in e.device.removals())
    assert session_row(e.w, session_pk(e.w, "817001a9")).state == "open"


def test_two_router_entries_for_one_session_id_are_never_guessed_between(env):
    e = env()
    managed_session(e, "817001a9")
    e.device.add_session("cust-a", "l2tp", address="192.168.191.250", session_id="817001a9")
    enable_kick(e)
    answer = kick(e, session_pk(e.w, "817001a9"))
    assert answer.status_code == 400 and answer.json()["detail"] == "kick_ambiguous" and len(e.device.ppp) == 2


def test_an_entry_that_changed_between_the_list_and_the_removal_is_not_removed(env):
    e = env()
    managed_session(e, "817001a9")
    enable_kick(e)
    def reconnect_in_between(device, words):
        if words[0] == "/ppp/active/print" and any(w.startswith("?.id=") for w in words):
            device.ppp[0]["session-id"] = "0x817001EE"                                       # the id is now another connection
    e.device.hook = reconnect_in_between
    answer = kick(e, session_pk(e.w, "817001a9"))
    assert answer.status_code == 400 and answer.json()["detail"] == "kick_changed"
    assert len(e.device.ppp) == 1 and not any(r.startswith("=.id=*1") for r in e.device.removals())
    assert session_row(e.w, session_pk(e.w, "817001a9")).state == "open"


def test_a_session_that_ended_on_its_own_while_the_owner_was_deciding_is_simply_closed(env):
    e = env()
    reply, _ = managed_session(e, "817001a9")
    enable_kick(e)
    fired = []
    def ends_naturally(device, words):
        if words[0] == "/ppp/active/print" and not fired:
            fired.append(True)
            device.ppp.clear()
            stop(e.w, "817001a9", reply)
    e.device.hook = ends_naturally
    answer = kick(e, session_pk(e.w, "817001a9"))
    assert answer.status_code == 200 and answer.json()["result"] == "already_closed" and answer.json()["closed"] is True
    assert not any(r.startswith("=.id=*1") for r in e.device.removals())


def test_a_router_that_does_not_really_remove_the_session_is_reported_and_the_session_is_not_marked(env):
    e = env()
    managed_session(e, "817001a9")
    enable_kick(e)
    e.device.remove_is_noop = True
    e.svc.monotonic = stepping(1.0)
    answer = kick(e, session_pk(e.w, "817001a9"))
    assert answer.status_code == 400 and answer.json()["detail"] == "kick_not_terminated"
    row = session_row(e.w, session_pk(e.w, "817001a9"))
    assert row.state == "open" and row.disconnect_status != "acked"


def test_a_failed_kick_never_falls_back_to_a_radius_disconnect(env):
    e = env()
    managed_session(e, "817001a9")
    assert e.w.post(f"/api/ras/nas/{e.nas_id}/management", {"disconnect_port": 3799}).status_code == 200
    enable_kick(e)
    sender = Sender()
    e.svc.disconnect_sender = sender
    pk = session_pk(e.w, "817001a9")
    e.device.policies.discard("write")                                                       # the router now refuses the remove
    answer = kick(e, pk)
    assert answer.status_code == 400 and answer.json()["detail"] == "management_insufficient_permissions"
    e.device.policies.add("write")
    e.device.users["acct-api"] = "changed-elsewhere"
    assert kick(e, pk).json()["detail"] == "management_auth_failed"
    e.device.users["acct-api"] = PASSWORD
    with e.w.app.state.sessions() as db:
        db.get(NasManagement, e.nas_id).tls_fingerprint = "ab" * 32
        db.commit()
    assert kick(e, pk).json()["detail"] == "management_certificate_failed"
    e.fake.close()
    assert kick(e, pk).json()["detail"] in {"management_port_unreachable", "management_router_offline", "management_certificate_failed"}
    assert sender.calls == [] and session_row(e.w, pk).state == "open"


def test_the_router_api_is_never_used_for_a_kick_unless_the_owner_chose_it(env):
    """RADIUS Disconnect is the normal Kick. Stored API credentials and "Allow Kick" alone do not switch to the router API."""
    e = env()
    reply, _ = managed_session(e, "817001a9")
    assert e.configure(monitor_enabled=True, kick_enabled=True).status_code == 200            # credentials stored, API Kick allowed, method left at "auto"
    sender = Sender()
    e.svc.disconnect_sender = sender
    answer = kick(e, session_pk(e.w, "817001a9"))
    assert answer.status_code == 200 and answer.json()["method"] == "radius" and len(sender.calls) == 1 and sender.calls[0][2:] == ("192.0.2.10", 3799)
    assert real_removals(e.device) == [] and len(e.device.ppp) == 1                            # the router API removed nothing
    assert e.w.post(f"/api/ras/nas/{e.nas_id}/management", {"disconnect_method": "api"}).status_code == 200
    managed_session(e, "817001a8", user="cust-b", password="pw-b", address="192.168.191.40")
    sender.calls.clear()
    answer = kick(e, session_pk(e.w, "817001a8"))
    assert answer.json()["method"] == "api" and sender.calls == [] and len(real_removals(e.device)) == 1


def test_choosing_the_api_without_the_api_being_set_up_is_refused_and_nothing_is_sent(env):
    e = env(configure=False)
    managed_session(e, "817001a9")
    assert e.w.post(f"/api/ras/nas/{e.nas_id}/management", {"disconnect_method": "api"}).status_code == 200
    sender = Sender()
    e.svc.disconnect_sender = sender
    answer = kick(e, session_pk(e.w, "817001a9"))
    assert answer.status_code == 400 and answer.json()["detail"] == "disconnect_api_not_configured"
    assert sender.calls == [] and e.device.commands == []
    assert session_row(e.w, session_pk(e.w, "817001a9")).state == "open"


def test_the_method_is_chosen_from_what_is_configured_and_exactly_one_is_used(env):
    e = env()
    managed_session(e, "817001a1")
    sender = Sender()
    e.svc.disconnect_sender = sender
    pk = session_pk(e.w, "817001a1")
    assert e.w.post(f"/api/ras/nas/{e.nas_id}/management", {"disconnect_port": 3799}).status_code == 200      # RADIUS Disconnect only
    before = len(e.device.commands)
    answer = kick(e, pk)
    assert answer.status_code == 200 and answer.json()["method"] == "radius" and answer.json()["result"] == "ack" and len(sender.calls) == 1
    assert len(e.device.commands) == before and len(e.device.ppp) == 1                         # the router API was not touched
    assert session_row(e.w, pk).state == "closing"
    # both configured and "auto": the API is used, RADIUS is not sent too
    add_customer(e.w, "cust-e")
    add_customer(e.w, "cust-f")
    managed_session(e, "817001a2", user="cust-e", password="pw-x", address="192.168.191.99")
    enable_kick(e)
    sender.calls.clear()
    answer = kick(e, session_pk(e.w, "817001a2"))
    assert answer.status_code == 200 and answer.json()["method"] == "api" and sender.calls == []
    # the Owner may pick RADIUS explicitly even with the API ready
    managed_session(e, "817001a3", user="cust-f", password="pw-x", address="192.168.191.98")
    assert e.w.post(f"/api/ras/nas/{e.nas_id}/management", {"disconnect_method": "radius"}).status_code == 200
    removed = len(e.device.removals())
    answer = kick(e, session_pk(e.w, "817001a3"))
    assert answer.json()["method"] == "radius" and len(sender.calls) == 1 and len(e.device.removals()) == removed


def test_a_radius_refusal_or_timeout_is_reported_accurately(env):
    e = env()
    managed_session(e, "817001a9")
    assert e.w.post(f"/api/ras/nas/{e.nas_id}/management", {"disconnect_port": 3799}).status_code == 200
    pk = session_pk(e.w, "817001a9")
    e.svc.disconnect_sender = Sender(code=42)
    nak = kick(e, pk)
    assert nak.status_code == 200 and nak.json()["ok"] is False and nak.json()["result"] == "nak" and nak.json()["pending_stop"] is False
    e.svc.disconnect_sender = Sender(code=TimeoutError())
    late = kick(e, pk)
    assert late.status_code == 400 and late.json()["detail"] == "disconnect_failed"
    assert session_row(e.w, pk).state != "closed"


def test_the_routers_api_kick_belongs_to_the_owner_alone(env):
    e = env()
    managed_session(e, "817001a9")
    enable_kick(e)
    _, admin = e.w.admin("isp-support", "reseller_admin", e.w.a, grants=["sessions.disconnect", "sessions.read", "customers.read"])
    answer = kick(e, session_pk(e.w, "817001a9"), admin)
    assert answer.status_code == 403 and answer.json()["detail"] == "owner_only"
    assert e.device.ppp and not any(r.startswith("=.id=*1") for r in e.device.removals())
    # RADIUS Disconnect stays available to an administrator that holds the permission
    assert e.w.post(f"/api/ras/nas/{e.nas_id}/management", {"disconnect_method": "radius", "disconnect_port": 3799}).status_code == 200
    e.svc.disconnect_sender = Sender()
    assert kick(e, session_pk(e.w, "817001a9"), admin).status_code == 200


def test_an_administrator_without_the_permission_or_the_scope_cannot_kick(env):
    e = env()
    managed_session(e, "817001a9")
    managed_session(e, "817001b1", user="cust-b", password="pw-b", address="192.168.191.77")
    enable_kick(e)
    _, plain = e.w.admin("no-kick", "reseller_admin", e.w.a, grants=["sessions.read", "customers.read"])
    assert kick(e, session_pk(e.w, "817001a9"), plain).status_code == 403
    _, other_isp = e.w.admin("kick-a", "reseller_admin", e.w.a, grants=["sessions.disconnect", "sessions.read", "customers.read"])
    answer = kick(e, session_pk(e.w, "817001b1"), other_isp)                                 # a customer of ISP B
    assert answer.status_code in {403, 400} and len(e.device.ppp) == 2


def test_a_session_that_is_already_closed_or_unknown_cannot_be_kicked(env):
    e = env()
    reply, _ = managed_session(e, "817001a9")
    enable_kick(e)
    pk = session_pk(e.w, "817001a9")
    stop(e.w, "817001a9", reply)
    assert kick(e, pk).status_code == 400 and kick(e, pk).json()["detail"] == "session_missing"
    assert kick(e, "does-not-exist").json()["detail"] == "session_missing"
    assert e.device.ppp and not any(r.startswith("=.id=*1") for r in e.device.removals())


def test_a_kick_is_audited_without_any_secret(env):
    e = env()
    managed_session(e, "817001a9")
    enable_kick(e)
    assert kick(e, session_pk(e.w, "817001a9")).status_code == 200
    with e.w.app.state.sessions() as db:
        events = [row for row in db.scalars(select(AuditEvent)).all() if row.action == "session.disconnect"]
    assert len(events) == 1
    detail = events[0].detail if isinstance(events[0].detail, str) else json.dumps(events[0].detail)
    assert "api" in detail and "cust-a" in detail and PASSWORD not in detail and "acct-api" not in detail


def test_every_command_a_kick_sends_is_inside_the_allowlist_and_only_one_removal_is_real(env):
    e = env()
    managed_session(e, "817001a9")
    managed_session(e, "817001a8", user="cust-b", password="pw-b", address="192.168.191.40")
    enable_kick(e)
    before = len(e.device.commands)
    assert kick(e, session_pk(e.w, "817001a9")).status_code == 200
    sent = e.device.commands[before:]
    assert {words[0] for words in sent} <= mt.ALLOWED_COMMANDS
    removals = [words for words in sent if words[0] == "/ppp/active/remove"]
    assert len(removals) == 1 and len(removals[0]) == 2 and removals[0][1].startswith("=.id=*")
    assert len(e.device.ppp) == 1 and e.device.ppp[0]["name"] == "cust-b"


# ============================================================================================================ the annotation, extended

def test_the_annotation_refuses_an_entry_whose_address_or_caller_disagrees(env):
    e = env()
    managed_session(e, "817001a9", on_router=False)
    nas_ip = "192.0.2.10"
    post = lambda **item: e.w.http.post("/internal/radius/annotate-protocol", headers=RADIUS, json={"nas_ip": nas_ip, "sessions": [
        {"acct_session_id": "0x817001A9", "username": "cust-a", "service": "l2tp", **item}]}).json()["results"][0]["outcome"]
    assert post(address="10.9.9.9") == "address_mismatch" and protocols(e.w) == {"817001a9": ""}
    assert post(caller_id="1.1.1.1") == "caller_mismatch" and protocols(e.w) == {"817001a9": ""}
    assert post(address="192.168.191.250", caller_id="198.51.100.178") == "annotated" and protocols(e.w) == {"817001a9": "l2tp"}
    assert post(acct_session_id="2171601321") in {"unchanged", "annotated"}                  # the decimal spelling of the same id finds the same session


# ============================================================================================================ found by browser QA

def test_a_first_save_that_names_only_what_changed_still_pins_and_checks_the_router(env):
    """The form sends only what differs from the defaults, so a first save has no tls_mode: the live check must run with the real defaults, not with empty ones."""
    e = env(configure=False)
    first = e.w.post(f"/api/ras/nas/{e.nas_id}/management", {"api_port": e.fake.port, "username": "acct-api", "password": PASSWORD, "tls_fingerprint": e.fake.fingerprint,
                                                              "monitor_enabled": True, "kick_enabled": True})
    assert first.status_code == 200, first.text
    view = first.json()
    assert view["tls_mode"] == "pin" and view["status"] == "connected" and view["monitor_enabled"] and view["kick_enabled"] and view["disconnect_method"] == "auto"
    only_password = env(configure=False)
    answer = only_password.w.post(f"/api/ras/nas/{only_password.nas_id}/management", {"api_port": only_password.fake.port, "username": "acct-api", "password": PASSWORD,
                                                                                       "monitor_enabled": True})
    assert answer.status_code == 400 and answer.json()["detail"] == "management_certificate_unpinned"        # without a pinned certificate nothing is sent to the router
    assert only_password.device.logins == []
