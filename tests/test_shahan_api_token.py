"""Shahan API-token mode: connect, prove, and manage customers through the panel's own apiV1.

The panel is a fake (tests/shahan_api_fake.py) that reproduces what was recorded on the installed panel. Nothing here proves a live panel: `live_qualified` stays false, customer writing stays
off until the disposable-user test has passed on that panel, and only accounts AccountingPlus created are ever managed.
"""
import json
import threading
from datetime import date, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.models import AuditEvent, RasAssignment, RasEndpoint
from ng.ras import shahan
from ng.ras.shahan import PanelError, ShahanApiClient, api_urls, marker_email
from ng.ras.transport import HttpsTransport
from ng.timeutil import utcnow
from shahan_api_fake import METRICS, PHP_FAULT, TOKEN, FakeShahanApi, reply

DAY = "2031-05-06"


def connected(panel=None, *, writes=True, panel_url="https://panel.test/", api_url="", quota=False):
    panel = panel or FakeShahanApi()
    client = ShahanApiClient(panel, panel_url, api_url)
    client.writes_enabled, client.quota_ok = writes, quota
    client.login_token(TOKEN)
    return client, panel


# ------------------------------------------------------------------------------------------------------------ connect and read


def test_serverinfo_proves_the_token_and_the_token_is_only_ever_in_the_query():
    client, panel = connected()
    assert client.health() == {"authenticated": True, "live_qualified": False, "apiUrl": "https://panel.test/apiV1/api.php", **METRICS}
    assert panel.methods() == ["serverinfo"]
    assert all(call["token_in_query"] and not call["token_in_body"] for call in panel.calls)


def test_the_blank_line_padding_and_an_appended_second_document_are_the_panels_normal_reply():
    panel = FakeShahanApi()
    panel.tail = True
    client, _ = connected(panel)
    assert client.health()["cpu"] == 7


def test_a_wrong_or_missing_token_is_refused_although_http_and_response_code_are_both_200():
    for sent, expected in (("another", "api_token_invalid"),):
        panel = FakeShahanApi(token=sent)
        with pytest.raises(PanelError, match=expected):
            ShahanApiClient(panel, "https://panel.test/").login_token(TOKEN)
    # the installed panel answers a token that is not in the query with "Token is empty"
    panel = FakeShahanApi()
    client = ShahanApiClient(panel, "https://panel.test/")
    with pytest.raises(PanelError, match="api_token_invalid"):
        client._serverinfo("https://panel.test/apiV1/api.php", "")


@pytest.mark.parametrize("answer", [
    (200, {}, "<html><body>Welcome</body></html>"),
    (200, {}, ""),
    (200, {}, reply(200, "server info", data="all good")),
    (200, {}, reply(200, "server info", data=[{"cpu": 1, "memory": 2}])),
    (200, {}, reply(200, "server info", data=[{"cpu": 1, "memory": 2, "disk": 101}])),
    (200, {}, reply(200, "server info", data=[{"cpu": True, "memory": 2, "disk": 3}])),
    (200, {}, reply(200, "ok", data=[METRICS, METRICS])),
    (200, {}, reply(500, "Internal error", data=None)),
    (200, {}, '{"data":[{"cpu":1,"memory":2,"disk":3}],"response_code":200,"extra":1}'),
])
def test_anything_that_is_not_the_exact_serverinfo_answer_fails_closed(answer):
    panel = FakeShahanApi()
    panel.override = answer
    with pytest.raises(PanelError) as err:
        ShahanApiClient(panel, "https://panel.test/").login_token(TOKEN)
    assert str(err.value) in {"api_response_unrecognized", "api_endpoint_not_found"} and TOKEN not in str(err.value)


def test_no_api_at_any_address_a_redirect_and_an_unknown_method_are_told_apart():
    with pytest.raises(PanelError, match="api_endpoint_not_found"):
        ShahanApiClient(FakeShahanApi(api_paths=()), "https://panel.test/").login_token(TOKEN)
    panel = FakeShahanApi()
    panel.override = (302, {}, "login.php")
    with pytest.raises(PanelError, match="api_endpoint_not_found"):
        ShahanApiClient(panel, "https://panel.test/").login_token(TOKEN)
    panel.override = (200, {}, reply(300, "Unknown method", data=False))
    with pytest.raises(PanelError, match="api_method_unsupported"):
        ShahanApiClient(panel, "https://panel.test/").login_token(TOKEN)

    def down(*_a, **_k):
        from ng.ras.transport import TransportError
        raise TransportError("provider_unreachable")
    with pytest.raises(PanelError, match="provider_unreachable"):
        ShahanApiClient(down, "https://panel.test/").login_token(TOKEN)


def test_the_address_is_detected_in_the_panels_own_folders_and_a_wrong_token_stops_the_search():
    panel = FakeShahanApi(api_paths=("/p/apiV1/api.php",))
    client, _ = connected(panel, panel_url="https://panel.test/p/")
    assert client.api_url == "https://panel.test/p/apiV1/api.php"
    assert [call["path"] for call in panel.calls] == ["/apiV1/api.php", "/p/apiV1/api.php"]
    wrong = FakeShahanApi(token="another", api_paths=("/apiV1/api.php", "/p/apiV1/api.php"))
    with pytest.raises(PanelError, match="api_token_invalid"):
        ShahanApiClient(wrong, "https://panel.test/p/").login_token(TOKEN)
    assert [call["path"] for call in wrong.calls] == ["/apiV1/api.php"]


def test_the_api_address_stays_on_the_panels_own_host_and_is_https():
    assert api_urls("https://Panel.test:8443/") == ["https://panel.test:8443/apiV1/api.php"]
    assert api_urls("https://panel.test/a/b/") == ["https://panel.test/apiV1/api.php", "https://panel.test/a/apiV1/api.php", "https://panel.test/a/b/apiV1/api.php"]
    assert api_urls("https://panel.test/", "https://panel.test/x/apiV1/api.php") == ["https://panel.test/x/apiV1/api.php"]
    for bad in ("https://elsewhere.test/apiV1/api.php", "http://panel.test/apiV1/api.php", "https://panel.test/apiV1/other.php",
                "https://panel.test/../apiV1/api.php", "https://panel.test/apiV1/api.php?x=1", "https://u:p@panel.test/apiV1/api.php", "https://panel.test:444/apiV1/api.php"):
        with pytest.raises(PanelError, match="api_url_invalid"):
            api_urls("https://panel.test/", bad)
    for bad in ("http://panel.test/", "ftp://panel.test/", "https://u:p@panel.test/", "https://panel.test/?q=1", "https://panel.test/a/../b"):
        with pytest.raises(PanelError, match="endpoint_invalid"):
            api_urls(bad)


def test_the_token_must_be_a_plain_pasted_token():
    for bad in ("", " ", "has space", "tab\there", "new\nline", "naïve", "x" * 513):
        with pytest.raises(PanelError, match="api_token_format"):
            ShahanApiClient(FakeShahanApi(), "https://panel.test/").login_token(bad)


def test_a_missing_user_reads_as_none_whichever_way_the_panel_says_it_and_a_present_one_is_parsed_strictly():
    client, panel = connected()
    assert client.read("ghost") is None and client.probe_read() is True
    for empty in ([], {}, ""):
        panel.override = (200, {}, reply(200, "user info retuned", empty))
        assert client.read("ghost") is None
    panel.override = None
    panel.seed("bob", password="pw", email="b@x.test", finishdate="2030-02-03", multiuser="2")
    user = client.read("bob")
    assert (user.name, user.ident, user.enabled, user.finishdate, user.multiuser) == ("bob", "1", True, "2030-02-03", "2")
    assert "pw" not in repr(user) and set(client.subscription_links(user)) == {f"ssh://bob:pw@panel.test:22#t", "npvt-ssh://abc", "server=panel.test&username=bob&password=pw"}
    for bad_row in ({"username": "bob", "id": "x", "enable": "true"}, {"username": "bob", "id": "1", "enable": "maybe"}, {"username": "Bob", "id": "1", "enable": "true"},
                    {"username": "bob", "id": "1", "enable": "true", "finishdate": "soon"}):
        panel.override = (200, {}, reply(200, "user info retuned", bad_row))
        with pytest.raises(PanelError, match="api_user_schema_incompatible|api_username_mismatch"):
            client.read("bob")
    with pytest.raises(PanelError, match="api_username_invalid"):
        client.read("a b")


def test_the_user_list_drops_passwords_and_online_names_are_read_once():
    client, panel = connected()
    panel.seed("bob", password="secret-bob")
    panel.seed("carol")
    panel.online_users = ["bob"]
    users = client.list_users()
    assert [user["username"] for user in users] == ["bob", "carol"] and "secret-bob" not in json.dumps(users) and all("password" not in user for user in users)
    assert client.online_names() == {"bob"} and client.online_names() == {"bob"} and panel.methods().count("online") == 1


# ------------------------------------------------------------------------------------------------- ownership and reconciliation


def reconcile(client, name="alice", *, remote_id="", marker="m1m1m1", password="pw-1", finish=DAY, devices=2, enabled=True, traffic=None, days=None):
    return client.reconcile(name, password, remote_id=remote_id, marker=marker, finishdate=finish, devices=devices, enabled=enabled, traffic_mb=traffic, days=days)


def test_a_new_user_is_created_with_the_marker_and_proved_by_reading_it_back_and_a_repeat_writes_nothing():
    client, panel = connected()
    user, outcome = reconcile(client)
    assert outcome == "created" and user.ident.isdigit()
    stored = panel.users["alice"]
    assert (stored["email"], stored["multiuser"], stored["finishdate"], stored["enable"], stored["password"]) == (marker_email("m1m1m1"), "2", DAY, "true", "pw-1")
    writes = len(panel.writes())
    again, outcome = reconcile(client, remote_id=user.ident)
    assert (outcome, again.ident, len(panel.writes())) == ("unchanged", user.ident, writes)


def test_an_account_that_was_already_on_the_panel_is_never_adopted_or_changed():
    client, panel = connected()
    panel.seed("alice", password="theirs", email="alice@real.test")
    for remote_id, marker in (("", "m1m1m1"), ("pending:m1m1m1", "m1m1m1"), ("", None)):
        with pytest.raises(PanelError, match="remote_username_unowned"):
            reconcile(client, remote_id=remote_id, marker=marker)
    assert panel.writes() == [] and panel.users["alice"]["password"] == "theirs"


def test_a_user_deleted_renamed_or_replaced_on_the_panel_is_reported_and_never_silently_recreated():
    client, panel = connected()
    user, _ = reconcile(client)
    panel.users["alice2"] = panel.users.pop("alice")                         # renamed by the panel's administrator
    with pytest.raises(PanelError, match="remote_user_renamed"):
        reconcile(client, remote_id=user.ident)
    del panel.users["alice2"]                                                # deleted
    with pytest.raises(PanelError, match="remote_user_missing"):
        reconcile(client, remote_id=user.ident)
    panel.seed("alice", password="someone-else")                             # the name now belongs to a different account (a new id)
    with pytest.raises(PanelError, match="remote_ownership_mismatch"):
        reconcile(client, remote_id=user.ident)
    assert panel.methods().count("adduser") == 1 and panel.users["alice"]["password"] == "someone-else"


def test_a_create_whose_answer_was_lost_is_recovered_by_its_marker_and_not_created_twice():
    client, panel = connected()
    panel.lose_answer["adduser"] = 1
    with pytest.raises(PanelError, match="provider_unreachable"):
        reconcile(client, remote_id="pending:m1m1m1")
    assert "alice" in panel.users                                            # the effect happened, the answer did not arrive
    user, outcome = reconcile(client, remote_id="pending:m1m1m1")
    assert outcome == "recovered" and user.ident == panel.users["alice"]["id"] and panel.methods().count("adduser") == 1
    # a pending create that never reached the panel is simply sent again with the same marker
    other_client, other = connected()
    user, outcome = reconcile(other_client, "bob", remote_id="pending:zzzz", marker="zzzz")
    assert outcome == "created" and other.users["bob"]["email"] == marker_email("zzzz")


def test_an_unconfirmed_create_never_matches_an_account_with_another_marker():
    client, panel = connected()
    panel.seed("alice", password="theirs", email=marker_email("someoneelse"))
    with pytest.raises(PanelError, match="remote_username_unowned"):
        reconcile(client, remote_id="pending:m1m1m1")
    assert panel.writes() == []


def test_changes_converge_each_with_the_right_method_and_the_whole_record_survives_an_edit():
    client, panel = connected()
    panel.edit_replaces = True                                               # the worst case: an edit blanks everything it is not sent
    panel.php_fault.add("changepassword")                                   # the installed panel's changepassword crashes: it must never be needed
    user, _ = reconcile(client)
    panel.users["alice"].update(mobile="0912", referral="ref-1", telegramid="777")
    later = (date(2031, 5, 6) + timedelta(days=30)).isoformat()
    after, outcome = reconcile(client, remote_id=user.ident, finish=later, devices=3, password="pw-2", enabled=False)
    stored = panel.users["alice"]
    assert outcome == "updated" and (stored["finishdate"], stored["multiuser"], stored["password"], stored["enable"]) == (later, "3", "pw-2", "false")
    assert (stored["email"], stored["mobile"], stored["referral"], stored["telegramid"]) == (marker_email("m1m1m1"), "0912", "ref-1", "777")
    assert {"edituser", "suspenduser"} <= set(panel.methods()) and "changepassword" not in panel.methods()
    reconcile(client, remote_id=user.ident, finish=later, devices=3, password="pw-2", enabled=True)
    assert panel.users["alice"]["enable"] == "true" and "unsuspenduser" in panel.methods()


def test_the_traffic_quota_is_sent_in_megabytes_only_when_asked():
    client, panel = connected(quota=True)
    user, _ = reconcile(client, traffic=2048)
    assert panel.users["alice"]["traffic"] == "2048"
    reconcile(client, remote_id=user.ident, traffic=4096)
    assert panel.users["alice"]["traffic"] == "4096"
    other, panel2 = connected()
    reconcile(other, "bob")
    assert panel2.users["bob"]["traffic"] == ""


def test_a_wrong_acknowledgement_or_a_rejection_is_an_error_and_a_lost_edit_is_caught_by_the_readback():
    client, panel = connected()
    panel.bad_ack["adduser"] = 1
    with pytest.raises(PanelError) as err:
        reconcile(client)
    assert str(err.value) == "api_write_unacknowledged"
    panel.users.clear()
    panel.reject["adduser"] = 1
    with pytest.raises(PanelError) as err:
        reconcile(client)
    assert str(err.value) == "api_write_rejected" and err.value.message == "Rejected by the panel"
    user, _ = reconcile(client)
    real_call = panel.__call__

    def ignoring(method, path, form=None, **kwargs):                        # an edit the panel acknowledges but does not apply
        if (form or {}).get("method") == "edituser":
            return 200, {}, reply(200, "User Edited Success", True)
        return real_call(method, path, form=form, **kwargs)
    client.transport = ignoring
    with pytest.raises(PanelError, match="api_readback_mismatch"):
        reconcile(client, remote_id=user.ident, devices=5)


def test_nothing_is_written_until_the_disposable_user_test_has_passed():
    client, panel = connected(writes=False)
    with pytest.raises(PanelError, match="api_write_unverified"):
        reconcile(client)
    assert panel.writes() == [] and panel.methods() == ["serverinfo", "userinfo"]
    panel.seed("alice")
    with pytest.raises(PanelError, match="api_write_unverified"):
        client.remove("alice", "1")
    assert "alice" in panel.users and panel.writes() == []


def test_malformed_input_is_refused_before_any_request():
    client, panel = connected()
    for bad in ({"name": "a b"}, {"name": "-bad"}, {"name": "x" * 33}, {"password": ""}, {"password": "a\nb"}, {"finish": "tomorrow"}, {"devices": 0}, {"devices": 101}, {"enabled": 1}):
        with pytest.raises(PanelError):
            reconcile(client, **bad)
    assert panel.methods() == ["serverinfo"]


def test_remove_deletes_only_what_was_created_by_id_or_unconfirmed_marker_and_is_repeatable():
    client, panel = connected()
    user, _ = reconcile(client)
    panel.seed("carol", password="theirs")
    with pytest.raises(PanelError, match="remote_ownership_mismatch"):
        client.remove("carol", user.ident)
    with pytest.raises(PanelError, match="remote_ownership_mismatch"):
        client.remove("carol", "")
    assert "carol" in panel.users
    assert client.remove("alice", user.ident) is True and "alice" not in panel.users
    assert client.remove("alice", user.ident) is False
    marked, _ = connected()[0], None
    other_client, other = connected()
    other.lose_answer["adduser"] = 1
    with pytest.raises(PanelError):
        reconcile(other_client, remote_id="pending:m9", marker="m9")
    assert other_client.remove("alice", "pending:m9") is True and other.users == {}


# ------------------------------------------------------------------------------------------------------ the disposable-user test


def canary(client):
    return client.canary("apcanary00112233", "abcabcabcabc", date(2031, 5, 6), "Canary-Pass-1x")


def test_the_disposable_user_test_runs_the_whole_life_cycle_and_leaves_nothing_behind():
    client, panel = connected(writes=False)
    result = canary(client)
    assert result["ok"] is True and result["marker"] is True and result["quota"] is True and result["cleaned"] is True
    assert all(value == "ok" for value in result["steps"].values()) and {"create", "duplicate_refused", "edit", "password_change", "suspend", "unsuspend", "delete"} <= set(result["steps"])
    assert panel.users == {} and result["details"] == {}
    assert {"adduser", "edituser", "suspenduser", "unsuspenduser", "deleteuser", "alluser", "online"} <= set(panel.methods()) and "changepassword" not in panel.methods()
    assert client.writes_enabled is False                                    # the test does not enable anything itself; the caller records the result
    with pytest.raises(PanelError, match="api_write_unverified"):
        reconcile(client)


def test_the_disposable_user_test_never_touches_an_existing_account():
    client, panel = connected(writes=False)
    panel.seed("apcanary00112233", password="theirs")                        # a pre-existing account with the test's name
    result = canary(client)
    assert result["ok"] is False and result["steps"]["preflight"].startswith("failed:") and panel.writes() == []
    assert panel.users["apcanary00112233"]["password"] == "theirs"


@pytest.mark.parametrize("switch, value, failing, expect_marker, expect_quota", [
    ("marker_stored", False, "create", False, True),
    ("duplicate", "overwrite", "duplicate_refused", True, True),
    ("traffic_unit", "bytes", None, True, False),
    ("duplicate", "ignore", None, True, True),
])
def test_the_disposable_user_test_names_what_the_panel_does_differently_and_still_cleans_up(switch, value, failing, expect_marker, expect_quota):
    client, panel = connected(writes=False)
    setattr(panel, switch, value)
    result = canary(client)
    assert result["marker"] is expect_marker and result["quota"] is expect_quota and result["cleaned"] is True and panel.users == {}
    if failing:
        assert result["ok"] is False and result["steps"][failing].startswith("failed:")
    else:
        assert result["ok"] is True


def test_the_disposable_user_test_stops_at_the_first_failed_step_and_removes_the_account():
    client, panel = connected(writes=False)
    panel.reject["suspenduser"] = 1
    result = canary(client)
    assert result["ok"] is False and result["steps"]["suspend"].startswith("failed:") and result["cleaned"] is True and panel.users == {}
    assert result["steps"]["unsuspend"] == "skipped" and result["steps"]["list_online"] == "skipped" and result["steps"]["delete"] == "ok"
    assert "unsuspenduser" not in panel.methods() and "alluser" not in panel.methods()                # nothing after the failure was sent, only the removal
    early, fake = connected(writes=False)
    fake.php_fault.add("edituser")
    result = canary(early)
    assert result["steps"]["edit"] == "failed:api_panel_fault" and "Fatal error" in result["details"]["edit"] and result["cleaned"] is True and fake.users == {}
    assert [result["steps"][name] for name in ("password_change", "suspend", "unsuspend", "list_online")] == ["skipped"] * 4 and fake.methods().count("edituser") == 1
    other_client, other = connected(writes=False)
    other.bad_ack["adduser"] = 1                                             # the create happened but its acknowledgement was wrong: the account is still found by its marker and removed
    result = canary(other_client)
    assert result["ok"] is False and result["steps"]["create"].startswith("failed:") and other.users == {} and result["cleaned"] is True and result["steps"]["delete"] == "ok"
    assert result["steps"]["duplicate_refused"] == "skipped"
    third_client, third = connected(writes=False)
    third.reject["deleteuser"] = 1
    result = canary(third_client)
    assert result["ok"] is False and result["cleaned"] is False and "apcanary00112233" in third.users and result["steps"]["delete"] == "failed:canary_cleanup_failed"


def test_a_fault_in_the_panels_own_php_is_described_in_words_and_never_carries_a_secret():
    client, panel = connected()
    panel.php_fault.add("adduser")
    with pytest.raises(PanelError) as err:
        reconcile(client, password="Secret-Pass-9")
    assert str(err.value) == "api_panel_fault" and "Fatal error" in err.value.message and "ArgumentCountError" in err.value.message and len(err.value.message) <= 160
    assert "Secret-Pass-9" not in err.value.message and TOKEN not in err.value.message and "<" not in err.value.message
    assert panel.users == {}
    for body, kind in ((("<html><body>Welcome</body></html>"), "a web page"), ("", "empty"), ("not json at all", "text that is not JSON")):
        panel.override = (200, {}, body)
        with pytest.raises(PanelError) as err:
            client.read("bob")
        assert str(err.value) == "api_response_unrecognized" and kind in err.value.message and "HTTP 200" in err.value.message
    assert PHP_FAULT.startswith("<br />")


def test_a_password_change_goes_through_edituser_and_is_proved_by_reading_it_back_not_by_the_acknowledgement():
    client, panel = connected()
    user, _ = reconcile(client, password="pw-1")
    after, outcome = reconcile(client, remote_id=user.ident, password="pw-2")
    assert outcome == "updated" and panel.users["alice"]["password"] == "pw-2" and after.fields["password"] == "pw-2"
    assert "changepassword" not in panel.methods() and "edituser" in panel.methods()
    panel.edit_ignores_password = True                                       # the panel says "User Edited Success" but keeps the old password
    with pytest.raises(PanelError, match="api_readback_mismatch"):
        reconcile(client, remote_id=user.ident, password="pw-3")
    assert panel.users["alice"]["password"] == "pw-2"


def test_the_canary_proves_the_password_change_by_a_strict_readback_and_by_an_optional_login_check():
    client, panel = connected(writes=False)
    panel.edit_ignores_password = True
    result = canary(client)
    assert result["ok"] is False and result["steps"]["password_change"] == "failed:password_not_changed" and result["cleaned"] is True and panel.users == {}
    assert result["steps"]["suspend"] == "skipped"
    seen = []

    def login(name, password):
        seen.append(password)
        return {"Canary-Pass-1x": True, "Canary-Pass-1xA1": True}.get(password)
    client, panel = connected(writes=False)
    assert client.canary("apcanary00112233", "abcabcabcabc", date(2031, 5, 6), "Canary-Pass-1x", login)["ok"] is False          # the old password still "works" after the change
    assert seen == ["Canary-Pass-1x", "Canary-Pass-1xA1", "Canary-Pass-1x"]

    def honest(name, password):
        return password == "Canary-Pass-1xA1" or password == "Canary-Pass-1x" and panel2.users[name]["password"] == "Canary-Pass-1x"
    client, panel2 = connected(writes=False)
    result = client.canary("apcanary00112233", "abcabcabcabc", date(2031, 5, 6), "Canary-Pass-1x", honest)
    assert result["ok"] is True and panel2.users == {}
    client, panel3 = connected(writes=False)
    result = client.canary("apcanary00112233", "abcabcabcabc", date(2031, 5, 6), "Canary-Pass-1x", lambda name, password: False)
    assert result["ok"] is False and result["steps"]["create"] == "failed:login_not_effective" and result["cleaned"] is True and panel3.users == {}
    client, panel4 = connected(writes=False)
    assert client.canary("apcanary00112233", "abcabcabcabc", date(2031, 5, 6), "Canary-Pass-1x", lambda name, password: None)["ok"] is True      # "cannot tell" is not a failure


# ----------------------------------------------------------------------------------------------- the real transport on loopback


class Handler(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        Handler.seen.append((self.path, self.headers.get("Content-Type", ""), body))
        good = "token=" + TOKEN in self.path and body == "method=serverinfo"
        payload = (reply(200, "server info", [METRICS], tail=True) if good else reply(200, "Token is not valid", "Token is not valid")).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


def test_the_real_transport_carries_the_token_in_the_query_and_the_method_in_the_form():
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Handler.seen.clear()
    try:
        port = server.server_address[1]
        transport = HttpsTransport(f"http://127.0.0.1:{port}/", loopback_http=True)
        client = ShahanApiClient(transport, f"https://127.0.0.1:{port}/")
        client.login_token(TOKEN)
        assert client.health()["disk"] == 63
        assert Handler.seen == [("/apiV1/api.php?token=" + TOKEN, "application/x-www-form-urlencoded", "method=serverinfo")]
        with pytest.raises(PanelError, match="api_token_invalid"):
            ShahanApiClient(transport, f"https://127.0.0.1:{port}/").login_token("wrong")
    finally:
        server.shutdown()
        server.server_close()


# ----------------------------------------------------------------------------------------------- through the unified RAS service


class World:
    def __init__(self):
        self.app = create_app("sqlite://", "radius-token")
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        self.auth = {"Authorization": "Bearer " + self.http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]}
        self.panel = FakeShahanApi()
        self.app.state.ras.transport_for = lambda endpoint: self.panel
        self.isp = self.post("/api/resellers", {"name": "Lab", "max_session_cap": 4, "services": ["ssh", "classic_vpn"]}).json()["id"]
        self.group = self.post("/api/groups", {"reseller_id": self.isp, "name": "Lab", "session_cap": 2, "services": ["ssh", "classic_vpn"]}).json()["id"]
        made = self.post("/api/ras", {"kind": "shahan", "name": "shahan-api", "endpoint": "https://panel.test/", "auth": "api_token", "token": TOKEN})
        assert made.status_code == 200, made.text
        self.pid = made.json()["id"]

    def post(self, path, body=None, headers=None):
        return self.http.post(path, headers=headers or self.auth, json=body or {})

    def get(self, path):
        return self.http.get(path, headers=self.auth)

    def customer(self, name, password="pw-alice", isp=None, group=None):
        made = self.post("/api/customers", {"reseller_id": isp or self.isp, "group_id": group or self.group, "username": name, "password": password})
        assert made.status_code == 200, made.text
        return made.json()["id"]

    def test(self):
        return self.post(f"/api/ras/endpoint/{self.pid}/test").json()

    def canary(self, confirm="shahan-api"):
        return self.post(f"/api/ras/endpoint/{self.pid}/api-canary", {"confirm": confirm})

    def qualify(self):
        assert self.test()["ok"] is True
        out = self.canary()
        assert out.status_code == 200 and out.json()["ok"] is True, out.text
        self.panel.calls.clear()

    def assign(self, customer_id, headers=None):
        return self.post(f"/api/ras/endpoint/{self.pid}/assignments", {"customer_id": customer_id, "protocol": "ssh"}, headers)

    def sync(self, customer_id=None):
        return self.post(f"/api/ras/endpoint/{self.pid}/sync" + (f"?customer_id={customer_id}" if customer_id else "")).json()

    def item(self):
        return next(item for item in self.get("/api/ras").json()["items"] if item["id"] == self.pid)

    def assignments(self):
        return self.get(f"/api/ras/endpoint/{self.pid}/assignments").json()["items"]

    def row(self, ident=None):
        with self.app.state.ras.sessions() as db:
            return db.get(RasEndpoint, ident or self.pid)

    def stored_assignment(self, username):
        with self.app.state.ras.sessions() as db:
            from ng.models import Customer
            customer = db.scalar(select(Customer).where(Customer.username == username))
            return db.scalar(select(RasAssignment).where(RasAssignment.customer_id == customer.id))

    def audit_actions(self):
        with self.app.state.ras.sessions() as db:
            return [row.action for row in db.scalars(select(AuditEvent)).all()]


def sealed(w, ident=None):
    with w.app.state.ras.sessions() as db:
        return w.app.state.ras._stored(db.get(RasEndpoint, ident or w.pid))


def test_a_panel_is_registered_with_a_token_sealed_and_never_returned():
    w = World()
    assert sealed(w) == {"auth": "api_token", "token": TOKEN, "api_url": ""}
    item = w.item()
    assert (item["auth"], item["has_credential"], item["live_qualified"], item["api_verified"]) == ("api_token", True, False, False)
    assert item["api"]["ready"] == {"api": False, "health": False, "customer_read": False, "customer_write": False, "sync": False, "provisioning": False}
    detail = w.get(f"/api/ras/endpoint/{w.pid}").json()
    assert detail["fields"]["auth"] == "api_token" and detail["fields"]["credentials_set"] is True
    audits = json.dumps([row.detail for row in w.app.state.ras.sessions().__enter__().scalars(select(AuditEvent)).all()])
    for text in (json.dumps(item), json.dumps(detail), audits):
        assert TOKEN not in text
    assert w.panel.calls == []


def test_a_test_proves_authentication_health_and_customer_read_and_nothing_about_writing():
    w = World()
    out = w.test()
    assert out["ok"] is True and out["live_qualified"] is False and out["resources"]["cpu"] == 7
    ready = w.item()["api"]["ready"]
    assert ready == {"api": True, "health": True, "customer_read": True, "customer_write": False, "sync": False, "provisioning": False}
    assert set(w.panel.methods()) == {"serverinfo", "userinfo"} and w.panel.users == {}           # read only: the customer read is a lookup of a name that cannot exist
    assert w.item()["provisioning"] == "api_only" and TOKEN not in json.dumps(out)
    w.panel.token = "rotated"
    failed = w.test()
    assert failed["ok"] is False and failed["detail"] == "api_token_invalid"
    assert w.item()["api"]["ready"]["api"] is False and w.item()["api"]["ready"]["customer_read"] is False
    assert w.item()["last_error"] == "api_token_invalid"


def test_customers_cannot_be_placed_before_the_disposable_user_test_has_passed():
    w = World()
    alice = w.customer("alice")
    assert w.test()["ok"] is True
    refused = w.assign(alice)
    assert (refused.status_code, refused.json()["detail"]) == (400, "api_write_unverified")
    assert w.panel.writes() == []


def test_the_disposable_user_test_is_the_owners_to_start_and_names_the_panel():
    w = World()
    assert w.test()["ok"]
    assert w.canary(confirm="wrong").json()["detail"] == "confirm_mismatch" and w.panel.writes() == []
    isp_admin = w.app.state.directory.create_admin("isp-op", "isp-pass", "reseller_admin", w.isp)
    other = {"Authorization": "Bearer " + w.http.post("/api/login", json={"username": "isp-op", "password": "isp-pass"}).json()["token"]}
    assert w.post(f"/api/ras/endpoint/{w.pid}/api-canary", {"confirm": "shahan-api"}, other).status_code == 403
    assert w.get(f"/api/ras/endpoint/{w.pid}/panel-users").status_code == 200
    assert w.http.get(f"/api/ras/endpoint/{w.pid}/panel-users", headers=other).status_code == 403
    assert w.panel.writes() == []
    out = w.canary()
    body = out.json()
    assert out.status_code == 200 and body["ok"] is True and body["detail"] == "canary_passed" and body["marker"] and body["quota"] and body["cleaned"] and w.panel.users == {}
    assert body["api"]["ready"] == {"api": True, "health": True, "customer_read": True, "customer_write": True, "sync": True, "provisioning": True}
    assert "ras.api.canary" in w.audit_actions() and TOKEN not in json.dumps(body)
    with w.app.state.ras.sessions() as db:
        detail = json.loads(db.scalars(select(AuditEvent).where(AuditEvent.action == "ras.api.canary")).one().detail)
    assert detail["steps"]["password_change"] == "ok" and detail["ok"] is True                         # a step named "password" would have been redacted by the audit sanitiser


def test_a_failed_disposable_user_test_enables_nothing():
    w = World()
    w.panel.marker_stored = False
    assert w.test()["ok"]
    body = w.canary().json()
    assert body["ok"] is False and body["detail"] == "canary_failed" and body["cleaned"] is True and w.panel.users == {}
    assert w.item()["api"]["ready"]["customer_write"] is False and w.item()["api"]["ready"]["provisioning"] is False
    assert w.assign(w.customer("alice")).json()["detail"] == "api_write_unverified"


def test_after_the_test_a_customer_is_created_through_the_api_with_its_ownership_recorded_and_a_repeat_changes_nothing():
    w = World()
    w.qualify()
    alice = w.customer("alice", password="pw-alice")
    assert w.assign(alice).status_code == 200
    out = w.sync()
    assert out["ok"] is True and out["results"][0]["detail"] == "created", out
    stored = w.panel.users["alice"]
    assert (stored["password"], stored["multiuser"], stored["enable"], stored["finishdate"]) == ("pw-alice", "2", "true", shahan.UNLIMITED_DATE)
    assert stored["email"].startswith("ap-") and stored["email"].endswith("@accountingplus.invalid")
    item = w.assignments()[0]
    assert item["sync_state"] == "ready" and item["subscription_available"] is True and item["online_state"] == "offline"
    assert w.stored_assignment("alice").remote_id == stored["id"]
    writes = len(w.panel.writes())
    assert w.sync()["ok"] is True and len(w.panel.writes()) == writes
    assert "ras.api.user_created" in w.audit_actions()
    w.panel.online_users = ["alice"]
    w.sync()
    assert w.assignments()[0]["online_state"] == "online"


def test_a_pre_existing_panel_account_with_the_customers_name_is_refused_audited_and_untouched():
    w = World()
    w.qualify()
    w.panel.seed("alice", password="theirs", email="alice@real.test")
    assert w.assign(w.customer("alice")).status_code == 200
    out = w.sync()
    assert out["ok"] is False and out["results"][0]["detail"] == "remote_username_unowned"
    assert w.panel.users["alice"]["password"] == "theirs" and w.panel.writes() == []
    assert "ras.api.ownership_refused" in w.audit_actions()
    assert w.assignments()[0]["last_error"] == "remote_username_unowned"


def test_a_create_whose_answer_was_lost_is_recovered_at_the_next_sync_without_a_second_account():
    w = World()
    w.qualify()
    alice = w.customer("alice")
    w.assign(alice)
    w.panel.lose_answer["adduser"] = 1
    failed = w.sync()
    assert failed["ok"] is False and "alice" in w.panel.users
    pending = w.stored_assignment("alice").remote_id
    assert pending.startswith("pending:") and w.panel.users["alice"]["email"] == marker_email(pending[8:])          # saved BEFORE the create was sent
    assert w.sync()["ok"] is True
    assert w.stored_assignment("alice").remote_id == w.panel.users["alice"]["id"] and w.panel.methods().count("adduser") == 1
    assert "ras.api.user_recovered" in w.audit_actions()


def test_the_customers_lifecycle_follows_through_the_api_renewal_password_disable_and_quota():
    w = World()
    w.qualify()
    alice = w.customer("alice", password="pw-alice")
    w.assign(alice)
    w.sync()
    soon = utcnow() + timedelta(days=9)
    assert w.post(f"/api/customers/{alice}", {"expires_at": soon.isoformat()}).status_code == 200
    w.sync()
    assert w.panel.users["alice"]["finishdate"] == soon.date().isoformat()
    assert w.post(f"/api/customers/{alice}/password", {"password": "pw-new"}).status_code == 200
    w.sync()
    assert w.panel.users["alice"]["password"] == "pw-new" and "changepassword" not in w.panel.methods()
    assert w.post(f"/api/customers/{alice}", {"status": "disabled"}).status_code == 200
    w.sync()
    assert w.panel.users["alice"]["enable"] == "false" and "alice" in w.panel.users                  # switched off, never deleted
    assert w.post(f"/api/customers/{alice}", {"status": "active"}).status_code == 200
    w.sync()
    assert w.panel.users["alice"]["enable"] == "true"
    limited = w.customer("bobby")
    made = w.post(f"/api/ras/endpoint/{w.pid}/assignments", {"customer_id": limited, "protocol": "ssh", "traffic_limit_bytes": 3 * 1024 * 1024 * 1024 + 1})
    assert made.status_code == 200
    w.sync(limited)
    assert w.panel.users["bobby"]["traffic"] == "3073"                                               # megabytes, rounded up


def test_a_user_deleted_or_renamed_on_the_panel_is_an_error_and_removing_the_placement_then_works():
    w = World()
    w.qualify()
    alice = w.customer("alice")
    w.assign(alice)
    w.sync()
    del w.panel.users["alice"]
    out = w.sync()
    assert out["ok"] is False and out["results"][0]["detail"] == "remote_user_missing" and "alice" not in w.panel.users
    placement = w.assignments()[0]["id"]
    removed = w.post(f"/api/ras/endpoint/{w.pid}/assignments/{placement}/remove")
    assert removed.status_code == 200 and removed.json()["detail"] == "removed" and w.panel.methods().count("deleteuser") == 0
    assert w.get(f"/api/customers/{alice}").status_code == 200                                      # the customer is kept


def test_removing_a_placement_deletes_only_the_account_that_was_created_and_never_one_that_was_there():
    w = World()
    w.qualify()
    alice, bob = w.customer("alice"), w.customer("bobby")
    w.assign(alice)
    w.sync()
    placement = w.assignments()[0]["id"]
    assert w.post(f"/api/ras/endpoint/{w.pid}/assignments/{placement}/remove").status_code == 200
    assert "alice" not in w.panel.users and w.panel.methods().count("deleteuser") == 1
    w.assign(bob)                                                                                   # never provisioned: nothing on the panel to remove
    w.panel.seed("bobby", password="theirs")
    placement = next(item["id"] for item in w.assignments() if item["username"] == "bobby")
    assert w.post(f"/api/ras/endpoint/{w.pid}/assignments/{placement}/remove").status_code == 200
    assert w.panel.users["bobby"]["password"] == "theirs"


def test_placements_are_isolated_per_isp_and_one_namespace_is_kept_per_panel():
    w = World()
    w.qualify()
    other_isp = w.post("/api/resellers", {"name": "Other", "max_session_cap": 4, "services": ["ssh", "classic_vpn"]}).json()["id"]
    other_group = w.post("/api/groups", {"reseller_id": other_isp, "name": "Other", "session_cap": 2, "services": ["ssh", "classic_vpn"]}).json()["id"]
    foreign = w.customer("zed", isp=other_isp, group=other_group)
    w.app.state.directory.create_admin("lab-op", "lab-pass", "reseller_admin", w.isp)
    lab = {"Authorization": "Bearer " + w.http.post("/api/login", json={"username": "lab-op", "password": "lab-pass"}).json()["token"]}
    denied = w.assign(foreign, lab)
    assert denied.status_code in {400, 403, 404} and not [a for a in w.assignments() if a["username"] == "zed"]
    first = w.customer("Pasha")
    assert w.assign(first).status_code == 200
    clash = w.customer("pasha")
    collided = w.assign(clash)
    assert (collided.status_code, collided.json()["detail"]) == (400, "remote_username_collision")
    too_long = w.customer("x" * 40)
    assert w.assign(too_long).json()["detail"] == "api_username_invalid"


def test_a_new_token_or_address_proves_nothing_until_tested_and_the_write_test_is_done_again():
    w = World()
    w.qualify()
    alice = w.customer("alice")
    w.assign(alice)
    assert w.sync()["ok"] is True
    assert w.post(f"/api/ras/endpoint/{w.pid}", {"token": "new-token-value"}).json()["credentials_changed"] is True
    assert w.row().api_state == "" and w.item()["api"]["ready"]["customer_write"] is False
    w.panel.token = "new-token-value"
    again = w.customer("carol")
    assert w.assign(again).json()["detail"] == "api_write_unverified"
    out = w.sync()
    assert out["ok"] is False and all(item["detail"] == "api_write_unverified" for item in out["results"] if not item["ok"] is True) or out["ok"] is True
    assert w.test()["ok"] is True and w.canary().json()["ok"] is True


def test_the_authentication_method_cannot_be_switched_while_customers_are_placed_on_the_panel():
    w = World()
    w.qualify()
    w.assign(w.customer("alice"))
    blocked = w.post(f"/api/ras/endpoint/{w.pid}", {"username": "admin", "password": "secret"})
    assert (blocked.status_code, blocked.json()["detail"]) == (400, "auth_switch_blocked")
    assert sealed(w)["auth"] == "api_token"
    plain = w.post("/api/ras", {"kind": "shahan", "name": "login-panel", "endpoint": "https://panel.test/", "username": "admin", "password": "secret"}).json()["id"]
    w.panel.calls.clear()
    ok = w.post(f"/api/ras/endpoint/{plain}", {"auth": "api_token", "token": TOKEN})
    assert ok.status_code == 200 and sealed(w, plain)["auth"] == "api_token"


def test_the_panel_user_list_marks_managed_accounts_and_never_returns_a_password():
    w = World()
    w.qualify()
    w.panel.seed("foreign", password="never-shown")
    w.assign(w.customer("alice"))
    w.sync()
    out = w.get(f"/api/ras/endpoint/{w.pid}/panel-users").json()
    assert out["total"] == 2 and out["managed"] == 1 and {(u["username"], u["managed"]) for u in out["items"]} == {("alice", True), ("foreign", False)}
    assert "never-shown" not in json.dumps(out) and "pw-alice" not in json.dumps(out) and all("password" not in user for user in out["items"])
    assert [u["username"] for u in w.get(f"/api/ras/endpoint/{w.pid}/panel-users?q=FOR").json()["items"]] == ["foreign"]
    plain = w.post("/api/ras", {"kind": "shahan", "name": "login-panel", "endpoint": "https://panel.test/", "username": "admin", "password": "secret"}).json()["id"]
    assert w.get(f"/api/ras/endpoint/{plain}/panel-users").status_code == 400


def test_an_administrator_login_panel_is_unchanged():
    w = World()
    out = w.post("/api/ras", {"kind": "shahan", "name": "classic-login", "endpoint": "https://panel.test/", "username": "admin", "password": "secret"})
    assert out.status_code == 200 and out.json()["auth"] == "admin_password"
    ident = out.json()["id"]
    assert sealed(w, ident) == {"username": "admin", "password": "secret"}
    item = next(i for i in w.get("/api/ras").json()["items"] if i["id"] == ident)
    assert item["auth"] == "admin_password" and item["capabilities"] == shahan.CAPABILITIES["operations"] and item["provisioning"] == "unverified" and "api" not in item
    assert w.post(f"/api/ras/endpoint/{ident}", {"name": "renamed"}).json()["credentials_changed"] is False
    assert w.get(f"/api/ras/endpoint/{ident}").json()["fields"]["username"] == "admin"
    assert w.post(f"/api/ras/endpoint/{ident}/api-canary", {"confirm": "renamed"}).status_code == 400


def test_without_a_test_transport_the_real_one_is_used_and_no_switch_stands_in_front(monkeypatch):
    w = World()
    w.app.state.ras.transport_for = None
    for answer in (w.post(f"/api/ras/endpoint/{w.pid}/test"), w.canary(), w.http.get(f"/api/ras/endpoint/{w.pid}/panel-users", headers=w.auth)):
        assert "remote_not_authorized" not in answer.text                                                       # the real transport ran; the test network refused it
    assert w.panel.calls == []


def test_what_is_refused_when_registering_or_probing():
    w = World()
    base = {"kind": "shahan", "endpoint": "https://panel.test/", "auth": "api_token", "token": TOKEN}
    cases = [({"name": "a-1", "endpoint": "http://panel.test/"}, "endpoint_must_be_https"), ({"name": "a-2", "token": ""}, "api_token_format"),
             ({"name": "a-3", "token": "has space"}, "api_token_format"), ({"name": "a-4", "username": "admin", "password": "pw"}, "ras_invalid"),
             ({"name": "a-5", "kind": "sanaei"}, "ras_invalid"), ({"name": "a-6", "api_url": "https://elsewhere.test/apiV1/api.php"}, "api_url_invalid"),
             ({"name": "a-7", "auth": "magic"}, "ras_invalid"), ({"name": "a-8", "ssh_server_id": "x"}, "ras_invalid")]
    for extra, code in cases:
        out = w.post("/api/ras", {**base, **extra})
        assert (out.status_code, out.json()["detail"]) == (400, code), (extra, out.text)
    probe = w.post("/api/ras/probe", {"kind": "shahan", "endpoint": "https://panel.test/", "auth": "api_token", "token": TOKEN})
    assert probe.status_code == 200 and probe.json()["resources"]["cpu"] == 7
    bad = w.post("/api/ras/probe", {"kind": "shahan", "endpoint": "https://panel.test/", "auth": "api_token", "token": "wrong-token"})
    assert bad.status_code == 400 and bad.json()["detail"] == "api_token_invalid" and "wrong-token" not in bad.text


def test_editing_a_token_panel_keeps_a_blank_token_and_a_moved_panel_forgets_its_pinned_address_and_its_proof():
    w = World()
    w.qualify()
    path = f"/api/ras/endpoint/{w.pid}"
    assert w.post(path, {"name": "renamed"}).json()["credentials_changed"] is False and w.item()["api"]["ready"]["customer_write"] is True
    assert w.post(path, {"token": ""}).json()["credentials_changed"] is False and sealed(w)["token"] == TOKEN
    pinned = w.post(path, {"api_url": "https://panel.test/x/apiV1/api.php"})
    assert pinned.status_code == 200 and sealed(w)["api_url"] == "https://panel.test/x/apiV1/api.php" and w.row().api_state == ""
    assert w.get(path).json()["fields"]["api_url"] == "https://panel.test/x/apiV1/api.php"
    assert w.post(path, {"api_url": "https://elsewhere.test/apiV1/api.php"}).json()["detail"] == "api_url_invalid"
    assert w.post(path, {"endpoint": "https://new-panel.test/"}).status_code == 200 and sealed(w)["api_url"] == ""
    assert w.post(path, {"endpoint": "http://new-panel.test/"}).json()["detail"] == "endpoint_must_be_https"
    assert w.post(path, {"username": "admin", "password": "x", "token": "t-1"}).json()["detail"] == "ras_invalid"



# ------------------------------------------------------------------ first-connection mode (proved on the installed panel, 2026-11-29)
# `adduser finishdate=2100-01-01 days=3` left startdate empty; the first time the panel saw the account online it set startdate = that day and finishdate = that day + 3.

from datetime import date as _date, datetime as _datetime, timezone as _tz  # noqa: E402

from ng.ras.shahan import UNLIMITED_DATE, UNLIMITED_DAYS, first_connection_terms  # noqa: E402

START = _date(2026, 11, 29)


def sent_fields(panel, method="adduser"):
    return [call["fields"] for call in panel.writes() if call["method"] == method][-1]


def test_the_mapping_a_real_date_is_plain_no_deadline_is_the_first_connection_mode_and_a_relative_plan_keeps_its_duration():
    ms = int(_datetime(2031, 5, 6, 12, tzinfo=_tz.utc).timestamp() * 1000)
    assert first_connection_terms(ms, None) == ("2031-05-06", None)
    assert first_connection_terms(ms, 7 * 86400) == ("2031-05-06", None)                  # a real deadline wins: nothing is counted by the panel
    assert first_connection_terms(0, None) == (UNLIMITED_DATE, UNLIMITED_DAYS)             # unlimited
    assert first_connection_terms(0, 0) == (UNLIMITED_DATE, UNLIMITED_DAYS)
    assert first_connection_terms(0, 30 * 86400) == (UNLIMITED_DATE, 30)                  # 30 days from the first use
    assert first_connection_terms(0, 30 * 86400 + 1) == (UNLIMITED_DATE, 31)              # rounded up
    assert first_connection_terms(0, 60) == (UNLIMITED_DATE, 1)                           # at least one day
    assert first_connection_terms(0, 10 ** 12) == (UNLIMITED_DATE, UNLIMITED_DAYS)        # never above the maximum


def test_a_new_first_connection_account_is_sent_with_the_marker_date_and_days_and_read_back_waiting():
    client, panel = connected()
    user, outcome = reconcile(client, finish=UNLIMITED_DATE, days=3)
    assert outcome == "created" and "days" in sent_fields(panel)
    stored = panel.users["alice"]
    assert (stored["finishdate"], stored["days"], stored["startdate"]) == (UNLIMITED_DATE, "3", "")
    assert (user.days, user.startdate, user.finishdate) == ("3", "", UNLIMITED_DATE)


def test_the_panel_starting_the_account_is_never_fought_or_rewritten():
    client, panel = connected()
    user, _ = reconcile(client, finish=UNLIMITED_DATE, days=3)
    panel.activate("alice", START)
    assert (panel.users["alice"]["startdate"], panel.users["alice"]["finishdate"]) == ("2026-11-29", "2026-12-02")
    writes = len(panel.writes())
    again, outcome = reconcile(client, remote_id=user.ident, finish=UNLIMITED_DATE, days=3)
    assert (outcome, len(panel.writes()), again.finishdate) == ("unchanged", writes, "2026-12-02")
    reconcile(client, remote_id=user.ident, finish=UNLIMITED_DATE, days=3, devices=4)           # an unrelated edit goes back with days and the panel's own date
    assert (panel.users["alice"]["days"], panel.users["alice"]["finishdate"], panel.users["alice"]["multiuser"]) == ("3", "2026-12-02", "4")


def test_a_changed_duration_cannot_change_days_so_it_is_applied_through_finishdate_after_the_start_and_never_fails_the_sync():
    client, panel = connected()
    user, _ = reconcile(client, finish=UNLIMITED_DATE, days=3)
    writes = len(panel.writes())
    again, outcome = reconcile(client, remote_id=user.ident, finish=UNLIMITED_DATE, days=7)  # still waiting: the panel's edituser ignores days, so nothing can be applied (and nothing fails)
    assert (outcome, len(panel.writes()), panel.users["alice"]["days"], panel.users["alice"]["finishdate"]) == ("unchanged", writes, "3", UNLIMITED_DATE)
    panel.activate("alice", START)
    assert panel.users["alice"]["finishdate"] == "2026-12-02"
    reconcile(client, remote_id=user.ident, finish=UNLIMITED_DATE, days=10)                  # started: ends 10 days after its start; days stays what it was
    assert (panel.users["alice"]["days"], panel.users["alice"]["finishdate"]) == ("3", "2026-12-09")
    writes = len(panel.writes())
    reconcile(client, remote_id=user.ident, finish=UNLIMITED_DATE, days=10)                  # and it is stable: no write loop although days still says 3
    assert len(panel.writes()) == writes


def test_an_account_without_days_like_ramin_is_left_exactly_as_it_is():
    client, panel = connected()
    panel.seed("ramin", email=marker_email("mm"), finishdate=UNLIMITED_DATE, multiuser="2", startdate="2026-11-29", password="pw-1")
    ident = panel.users["ramin"]["id"]
    writes = len(panel.writes())
    user, outcome = reconcile(client, "ramin", remote_id=ident, finish=UNLIMITED_DATE, days=UNLIMITED_DAYS, devices=2)
    assert (outcome, len(panel.writes()), panel.users["ramin"]["days"]) == ("unchanged", writes, "")


def test_a_started_account_without_days_that_was_given_a_far_date_stays_unlimited_and_is_never_put_back_to_the_marker():
    client, panel = connected()
    panel.seed("ramin", email=marker_email("mm"), finishdate="2099-12-31", multiuser="2", startdate="2026-11-29", password="pw-1")           # ramin after the Owner's fix
    ident = panel.users["ramin"]["id"]
    writes = len(panel.writes())
    user, outcome = reconcile(client, "ramin", remote_id=ident, finish=UNLIMITED_DATE, days=UNLIMITED_DAYS, devices=2)
    assert (outcome, len(panel.writes()), panel.users["ramin"]["finishdate"]) == ("unchanged", writes, "2099-12-31")
    reconcile(client, "ramin", remote_id=ident, finish=DAY, devices=2)                                       # a real deadline still applies
    assert panel.users["ramin"]["finishdate"] == DAY
    reconcile(client, "ramin", remote_id=ident, finish=UNLIMITED_DATE, days=UNLIMITED_DAYS, devices=2)       # ... and removing it goes back to the marker (the old behaviour for a legacy account)
    assert panel.users["ramin"]["finishdate"] == UNLIMITED_DATE


def test_an_account_without_days_that_loses_its_date_keeps_the_old_behaviour_and_never_gets_days():
    client, panel = connected()
    user, _ = reconcile(client)                                                             # a real date, made the old way
    reconcile(client, remote_id=user.ident, finish=UNLIMITED_DATE, days=UNLIMITED_DAYS)
    assert (panel.users["alice"]["finishdate"], panel.users["alice"]["days"]) == (UNLIMITED_DATE, "")
    assert "days" not in sent_fields(panel, "edituser")


def test_a_real_date_never_carries_days_and_days_never_goes_with_a_real_date():
    client, panel = connected()
    reconcile(client)
    assert "days" not in sent_fields(panel) and panel.users["alice"]["days"] == ""
    for bad in ({"finish": DAY, "days": 3}, {"finish": UNLIMITED_DATE, "days": 0}, {"finish": UNLIMITED_DATE, "days": UNLIMITED_DAYS + 1}, {"finish": UNLIMITED_DATE, "days": True},
                {"finish": UNLIMITED_DATE, "days": "3"}):
        with pytest.raises(PanelError, match="api_request_invalid"):
            reconcile(client, "bob", marker="b2b2b2", **bad)
    assert "bob" not in panel.users


def test_a_panel_that_drops_days_is_not_accepted_for_a_first_connection_account():
    client, panel = connected()
    panel.keeps_days = False
    with pytest.raises(PanelError, match="api_readback_mismatch"):
        reconcile(client, finish=UNLIMITED_DATE, days=3)


def test_a_real_date_replaces_the_first_connection_terms_and_removing_it_restores_them_waiting_or_started():
    client, panel = connected()
    user, _ = reconcile(client, finish=UNLIMITED_DATE, days=UNLIMITED_DAYS)
    reconcile(client, remote_id=user.ident, finish=DAY)                                      # the customer got an expiry before ever connecting: a plain date, days stay in the record
    assert (panel.users["alice"]["finishdate"], panel.users["alice"]["days"]) == (DAY, str(UNLIMITED_DAYS))
    reconcile(client, remote_id=user.ident, finish=UNLIMITED_DATE, days=UNLIMITED_DAYS)       # ... and lost it again: back to waiting for the first connection
    assert panel.users["alice"]["finishdate"] == UNLIMITED_DATE
    panel.activate("alice", START)
    started_end = panel.users["alice"]["finishdate"]
    reconcile(client, remote_id=user.ident, finish=DAY)                                      # started: a real date applies
    assert panel.users["alice"]["finishdate"] == DAY
    reconcile(client, remote_id=user.ident, finish=UNLIMITED_DATE, days=UNLIMITED_DAYS)       # started and the date removed: start + days again, the panel's own value
    assert panel.users["alice"]["finishdate"] == started_end == "2126-11-05"
