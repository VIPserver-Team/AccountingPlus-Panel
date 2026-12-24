"""The Telegram administration bot with a mock transport. Nothing here contacts Telegram."""
import json
import urllib.error
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from ng.api.app import create_app
from ng.models import (Admin, AuditEvent, Customer, OpsAlert, RasEndpoint, TelegramBinding, TelegramBot,
                       TelegramPending)
from ng.telegram import transport as tg
from ng.telegram.dispatcher import Dispatcher
from ng.telegram.run import Runner
from ng.timeutil import utcnow

TOKEN = "123456789:AAH_synthetic_test_token_0123456789abcd"


class Clock:
    def __init__(self):
        self.now = utcnow()

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


def message(uid, user, text, kind="private"):
    return {"update_id": uid, "message": {"chat": {"id": user, "type": kind},
                                          "from": {"id": user, "username": f"user{user}"}, "text": text}}


def press(uid, user, data, chat=None):
    return {"update_id": uid, "callback_query": {
        "id": f"cb{uid}", "from": {"id": user}, "data": data,
        "message": {"chat": {"id": chat or user, "type": "private"}}}}


class World:
    def __init__(self, tmp_path, open_gate=True):
        self.clock = Clock()
        self.app = create_app("sqlite://", "radius-token", config_dir=tmp_path)
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        self.auth = self.login("owner", "owner-password")
        self.service = self.app.state.telegram
        self.service.clock = self.clock
        self.config_dir = tmp_path
        self.mock = tg.MockTransport(TOKEN)
        if open_gate:
            self.service.transport_for = lambda row: self.mock
        self.dispatcher = Dispatcher(self.service, self.mock, self.app.state.ops, self.app.state.wallet)
        self.owner = self.app.state.directory.actor(self.auth["Authorization"].split()[1])
        self.uid = 0

    def login(self, name, password):
        token = self.http.post("/api/login", json={"username": name, "password": password}).json()["token"]
        return {"Authorization": "Bearer " + token}

    def configure(self, enable=True):
        assert self.http.post("/api/telegram/bot", headers=self.auth, json={"token": TOKEN, "name": "Ops"}).status_code == 200
        if self.service.transport_for is not None:
            self.service.verify_bot(self.owner)
        self.service.set_pref(self.owner, "alerts", True)
        self.service.set_pref(self.owner, "expiring", True)
        if enable:
            self.http.post("/api/telegram/enable", headers=self.auth, json={"enabled": True})

    def pair(self, admin_actor, user):
        code = self.service.new_pairing(self.owner, admin_actor.id)["code"]
        self.send(user, "/start " + code)
        return code

    def send(self, user, text, kind="private"):
        self.uid += 1
        self.dispatcher.handle_update(message(self.uid, user, text, kind))
        return self.mock.sent[-1]["text"] if self.mock.sent else ""

    def tap(self, user, data):
        self.uid += 1
        self.dispatcher.handle_update(press(self.uid, user, data))
        return self.mock.answered[-1]["text"] if self.mock.answered else None

    def customer(self, name, reseller=None, group=None, **extra):
        if reseller is None:
            reseller = self.http.post("/api/resellers", headers=self.auth, json={
                "name": "Lab", "max_session_cap": 4, "allowed_protocols": ["sstp", "vless"]}).json()["id"]
            group = self.http.post("/api/groups", headers=self.auth, json={
                "reseller_id": reseller, "name": "Lab", "session_cap": 1, "protocols": ["sstp"]}).json()["id"]
            self.reseller, self.group = reseller, group
        later = {key: extra.pop(key) for key in ("expires_at", "relative_seconds", "session_cap_override", "quota_mode", "traffic_quota_bytes") if key in extra}       # per-customer values are set AFTER creation
        body = {"reseller_id": reseller, "group_id": group, "username": name, "password": "s3cret-pass", **extra}
        made = self.http.post("/api/customers", headers=self.auth, json=body).json()["id"]
        if later:
            assert self.http.post("/api/customers/" + made, headers=self.auth, json=later).status_code == 200
        return made


@pytest.fixture()
def world(tmp_path):
    w = World(tmp_path)
    w.configure()
    return w


def audit_actions(w):
    with w.app.state.sessions() as db:
        return [row.action for row in db.scalars(select(AuditEvent)).all()]


# ----------------------------------------------------------------------------- gates and token handling


def test_bot_is_off_until_token_enabled_switch_and_kill_switch_agree(tmp_path):
    w = World(tmp_path, open_gate=False)
    assert w.service.may_contact_telegram() is False
    w.configure(enable=False)
    assert w.service.may_contact_telegram() is False                       # token but not enabled
    w.http.post("/api/telegram/enable", headers=w.auth, json={"enabled": True})
    assert w.service.may_contact_telegram() is False                       # enabled but no environment switch
    w.service.environ = {"NG_TELEGRAM_REMOTE": "1"}
    w.service.transport_for = lambda _: w.mock
    w.service.verify_bot(w.owner)
    w.service.set_enabled(w.owner, True)
    assert w.service.may_contact_telegram() is True
    (tmp_path / "telegram.disabled").write_text("")
    assert w.service.may_contact_telegram() is False                       # kill switch wins
    with pytest.raises(Exception, match="telegram_not_authorized"):
        w.service.transport()


def test_the_panel_reads_the_runners_switch_from_its_fresh_poll_without_opening_the_api(tmp_path):
    w = World(tmp_path, open_gate=False)
    w.configure(enable=False)
    w.service.environ = {"NG_TELEGRAM_REMOTE": "1"}
    w.service.transport_for = lambda _: w.mock
    w.service.verify_bot(w.owner)
    w.service.set_enabled(w.owner, True)
    w.service.environ, w.service.transport_for = {}, None                  # the API process: NG_TELEGRAM_REMOTE=0, only the runner's unit has 1
    view = lambda: w.service._status()["bot"]
    assert view()["runtime_allowed"] is False and view()["gates"]["switch"] is False   # the runner never polled
    with w.app.state.sessions() as db:
        db.get(TelegramBot, w.service.bot_id).last_poll_at = w.service.clock() - timedelta(seconds=5)
        db.commit()
    assert view()["runtime_allowed"] is True and view()["gates"]["switch"] is True
    assert w.service.may_contact_telegram() is False                       # the API itself still never talks to Telegram
    with w.app.state.sessions() as db:
        db.get(TelegramBot, w.service.bot_id).last_poll_at = w.service.clock() - timedelta(seconds=600)
        db.commit()
    assert view()["runtime_allowed"] is False                              # a stopped runner shows as blocked again


def test_token_is_stored_in_the_secret_store_and_never_returned_or_audited(tmp_path):
    w = World(tmp_path)
    response = w.http.post("/api/telegram/bot", headers=w.auth, json={"token": TOKEN, "name": "Ops"})
    assert response.status_code == 200 and TOKEN not in response.text
    assert TOKEN not in w.http.get("/api/telegram/status", headers=w.auth).text
    with w.app.state.sessions() as db:
        row = db.get(TelegramBot, "main")
        assert row.token_ref and TOKEN not in json.dumps([row.token_ref, row.last_error, row.name])
        details = " ".join(item.detail for item in db.scalars(select(AuditEvent)).all())
    assert TOKEN not in details and w.service._open_token(row.token_ref) == TOKEN and TOKEN.encode() not in w.service.secrets.get(row.token_ref)
    assert w.http.post("/api/telegram/bot", headers=w.auth, json={"token": "nope"}).status_code == 400
    w.service.verify_bot(w.owner)
    assert w.http.post("/api/telegram/enable", headers=w.auth, json={"enabled": True}).json()["bot"]["enabled"] is True
    old = row.token_ref
    w.http.post("/api/telegram/bot", headers=w.auth, json={"token": "987654321:" + "B" * 35})
    assert w.service.secrets.names() and old not in w.service.secrets.names()    # old secret removed on replacement
    assert w.http.get("/api/telegram/status", headers=w.auth).json()["bot"]["enabled"] is False  # new token starts disabled


def test_telegram_errors_are_stored_without_the_token(world):
    world.mock.fail = "getUpdates"
    result = Runner(world.service, world.app.state.ops).poll_once()
    assert result == {"state": "error", "reason": "telegram"}
    with world.app.state.sessions() as db:
        row = db.get(TelegramBot, "main")
    assert row.status == "error" and "<token>" in row.last_error and TOKEN not in row.last_error
    assert TOKEN.split(":")[1] not in row.last_error


def test_real_transport_builds_one_json_request_and_maps_failures():
    seen = {}

    class Response:
        status = 200

        def __init__(self, body):
            self.body = body

        def read(self):
            return json.dumps(self.body).encode()

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def opener(request, timeout):
        seen["url"], seen["data"], seen["method"], seen["timeout"] = request.full_url, request.data, request.get_method(), timeout
        return Response({"ok": True, "result": [{"update_id": 5}]})

    client = tg.Transport(TOKEN, timeout=7, opener=opener)
    assert client.get_updates(offset=4, timeout=0) == [{"update_id": 5}]
    assert seen["url"] == f"https://api.telegram.org/bot{TOKEN}/getUpdates" and seen["method"] == "POST" and seen["timeout"] == 7
    assert json.loads(seen["data"])["offset"] == 4

    def refused(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 401, "Unauthorized", {}, None)

    with pytest.raises(tg.TelegramApiError) as caught:
        tg.Transport(TOKEN, opener=refused).get_me()
    assert caught.value.reason == "http_401" and TOKEN not in str(caught.value)

    def down(request, timeout):
        raise urllib.error.URLError("dns " + request.full_url)

    with pytest.raises(tg.TelegramApiError) as caught:
        tg.Transport(TOKEN, opener=down).get_me()
    assert caught.value.reason == "telegram_unreachable"
    with pytest.raises(ValueError):
        tg.Transport("not-a-token")


# ----------------------------------------------------------------------------- pairing


def test_pairing_code_works_once_and_expires(world):
    code = world.service.new_pairing(world.owner)["code"]
    assert "معتبر نیست" in world.send(7, "/start WRONGCODE")
    assert "به حساب owner متصل شد" in world.send(7, "/start " + code)
    assert "معتبر نیست" in world.send(8, "/start " + code)                  # second use fails
    expired = world.service.new_pairing(world.owner)["code"]
    world.clock.advance(seconds=601)
    assert "معتبر نیست" in world.send(9, "/start " + expired)
    with world.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(TelegramBinding)) == 1
    assert "telegram.bound" in audit_actions(world)


def test_unpaired_chat_learns_nothing_and_guessing_is_throttled(world):
    assert "متصل نیست" in world.send(50, "/find alice")
    for _ in range(5):
        world.send(50, "/start AAAAAAAA")
    before = len(world.mock.sent)
    world.send(50, "/start AAAAAAAA")
    world.send(50, "/find alice")
    assert len(world.mock.sent) == before                                  # throttled: no replies at all
    code = world.service.new_pairing(world.owner)["code"]
    assert "معتبر نیست" in world.send(50, "/start " + code)                 # even a good code is refused while throttled


def test_group_chats_are_ignored_and_stale_updates_do_nothing(world):
    world.pair(world.owner, 1)
    before = len(world.mock.sent)
    world.send(1, "/whoami", kind="group")
    assert len(world.mock.sent) == before
    world.dispatcher.handle_update(message(1, 1, "/whoami"))               # update id 1 was already used
    assert len(world.mock.sent) == before
    world.dispatcher.handle_update(message(500, 1, "/whoami"))
    world.dispatcher.handle_update(message(500, 1, "/whoami"))             # replay of the same id
    assert len(world.mock.sent) == before + 1


# ----------------------------------------------------------------------------- commands


def test_find_user_online_and_expiring(world):
    soon = (utcnow() + timedelta(days=2)).isoformat()
    world.customer("alice", expires_at=soon)
    world.customer("bob", reseller=world.reseller, group=world.group)
    world.pair(world.owner, 1)
    assert "owner (مالک مرکزی)" in world.send(1, "/whoami") and "2 کاربر" in world.send(1, "/whoami")
    reply = world.send(1, "/find ali")
    assert "1 کاربر پیدا شد" in reply
    buttons = world.mock.sent[-1]["reply_markup"]["inline_keyboard"]
    assert buttons[0][0]["text"] == "alice (فعال)" and buttons[0][0]["callback_data"].startswith("u:")
    card = world.send(1, "/user alice")
    assert "alice — فعال" in card and "گروه: Lab" in card and "اتصال تأییدشده‌ای دیده نمی‌شود" in card
    assert "s3cret-pass" not in json.dumps(world.mock.sent)                # passwords are never sent
    assert "alice" in world.send(1, "/expiring 7") and "bob" not in world.send(1, "/expiring 7")
    assert "0 نشست" in world.send(1, "/online")
    assert "کاربری پیدا نشد" in world.send(1, "/find zzzz")
    assert "دست‌کم دو نویسه" in world.send(1, "/find a")
    assert "دستور ناشناخته است" in world.send(1, "/drop")


def test_a_scoped_administrator_sees_only_their_own_isp(world):
    world.customer("alice")
    other = world.http.post("/api/resellers", headers=world.auth, json={
        "name": "Other", "max_session_cap": 2, "allowed_protocols": ["sstp"]}).json()["id"]
    other_group = world.http.post("/api/groups", headers=world.auth, json={
        "reseller_id": other, "name": "G2", "session_cap": 1, "protocols": ["sstp"]}).json()["id"]
    world.customer("carol", reseller=other, group=other_group)
    world.app.state.directory.create_admin("scoped", "scoped-password", "reseller_admin", other)
    with world.app.state.sessions() as db:
        scoped = db.scalar(select(Admin).where(Admin.username == "scoped"))
        db.expunge(scoped)
    world.app.state.directory.grant_permission(world.owner, scoped.id, "telegram.use")
    world.pair(scoped, 2)
    assert "1 کاربر پیدا شد" in world.send(2, "/find ca") and "alice" not in json.dumps(world.mock.sent[-1])
    assert "کاربر در دامنهٔ دسترسی شما پیدا نشد" in world.send(2, "/user alice")
    assert "carol — فعال" in world.send(2, "/user carol")
    assert "اجازهٔ انجام" in world.send(2, "/alerts")                       # global alerts are not for ISP admins
    assert "اجازهٔ انجام" in world.send(2, "/disable alice") or "کاربر در دامنهٔ دسترسی شما پیدا نشد" in world.mock.sent[-1]["text"]


def test_disable_needs_a_confirmation_that_only_the_same_admin_can_use_once(world):
    cid = world.customer("alice")
    world.pair(world.owner, 1)
    world.app.state.directory.create_admin("second", "second-password", "operator")
    with world.app.state.sessions() as db:
        second = db.scalar(select(Admin).where(Admin.username == "second"))
        db.expunge(second)
    world.app.state.directory.grant_permission(world.owner, second.id, "telegram.use")
    world.pair(second, 2)
    world.send(1, "/disable alice")
    prompt = world.mock.sent[-1]["reply_markup"]["inline_keyboard"][0]
    confirm, cancel = prompt[0]["callback_data"], prompt[1]["callback_data"]
    assert confirm.startswith("ok:") and len(confirm) <= 64
    with world.app.state.sessions() as db:
        assert db.get(Customer, cid).status == "active"
    assert world.tap(2, confirm) == "زمان تأیید این درخواست به پایان رسیده است."                # another administrator cannot use it
    assert world.tap(1, confirm) == "انجام شد."                               # a foreign attempt cannot consume the Owner nonce
    world.send(1, "/disable alice")
    confirm = world.mock.sent[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    assert world.tap(1, confirm) == "انجام شد."
    with world.app.state.sessions() as db:
        assert db.get(Customer, cid).status == "disabled"
    assert world.tap(1, confirm) == "زمان تأیید این درخواست به پایان رسیده است."                # single use
    assert {"customer.update", "telegram.customer_disable"} & set(audit_actions(world))
    world.send(1, "/enable alice")
    confirm = world.mock.sent[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    world.tap(1, confirm)
    with world.app.state.sessions() as db:
        assert db.get(Customer, cid).status == "active"


def test_cancel_and_expiry_change_nothing(world):
    cid = world.customer("alice")
    world.pair(world.owner, 1)
    world.send(1, "/disable alice")
    cancel = world.mock.sent[-1]["reply_markup"]["inline_keyboard"][0][1]["callback_data"]
    assert world.tap(1, cancel) == "لغو شد."
    world.send(1, "/disable alice")
    confirm = world.mock.sent[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    world.clock.advance(seconds=301)
    assert world.tap(1, confirm) == "زمان تأیید این درخواست به پایان رسیده است."
    with world.app.state.sessions() as db:
        assert db.get(Customer, cid).status == "active"
        assert db.scalar(select(func.count()).select_from(TelegramPending)) == 0


def test_a_button_can_never_act_outside_the_admins_scope(world):
    cid = world.customer("alice")
    other = world.http.post("/api/resellers", headers=world.auth, json={
        "name": "Other", "max_session_cap": 2, "allowed_protocols": ["sstp"]}).json()["id"]
    world.app.state.directory.create_admin("scoped", "scoped-password", "reseller_admin", other)
    with world.app.state.sessions() as db:
        scoped = db.scalar(select(Admin).where(Admin.username == "scoped"))
        db.expunge(scoped)
    world.app.state.directory.grant_permission(world.owner, scoped.id, "telegram.use")
    world.pair(scoped, 2)
    assert world.tap(2, "d:" + cid) == "اجازهٔ انجام این عملیات را ندارید."                      # forged callback data for a foreign customer
    assert world.tap(2, "u:" + cid) == "اجازهٔ انجام این عملیات را ندارید."
    with world.app.state.sessions() as db:
        assert db.get(Customer, cid).status == "active"


def test_a_disabled_administrator_loses_the_bot_at_once(world):
    world.pair(world.owner, 1)
    world.app.state.directory.create_admin("temp", "temp-password", "operator")
    with world.app.state.sessions() as db:
        temp = db.scalar(select(Admin).where(Admin.username == "temp"))
        db.expunge(temp)
    world.app.state.directory.grant_permission(world.owner, temp.id, "telegram.use")
    world.pair(temp, 3)
    assert "temp (operator)" in world.send(3, "/whoami")
    with world.app.state.sessions() as db:
        db.get(Admin, temp.id).status = "disabled"
        db.commit()
    assert "غیرفعال" in world.send(3, "/whoami")
    assert world.tap(3, "u:anything") == "این گزینه در دسترس نیست."


def test_alert_commands(world):
    with world.app.state.sessions() as db:
        db.add(RasEndpoint(id="e1", kind="sanaei", name="alpha", endpoint="", status="unverified",
                           last_error="provider_unreachable", qualification="unverified"))
        db.commit()
    world.app.state.ops.run_job("health")
    world.pair(world.owner, 1)
    listing = world.send(1, "/alerts")
    assert "alpha: provider_unreachable" in listing
    ident = listing.split()[0]
    assert "بررسی هشدار ثبت شد" in world.send(1, "/ack " + ident)
    assert "(بررسی شد)" in world.send(1, "/alerts")
    assert "شناسهٔ هشدار" in world.send(1, "/ack 12")
    assert "هشداری با این شناسهٔ یکتا پیدا نشد" in world.send(1, "/ack ffffff")


def test_notification_preferences(world):
    world.pair(world.owner, 1)
    assert "هشدارها روشن، نزدیک انقضا روشن" in world.send(1, "/notify")
    assert "هشدارها خاموش" in world.send(1, "/notify alerts off")
    assert world.service.prefs_for(world.owner.id) == {"alerts": False, "expiring": True, "expired": False}


# ----------------------------------------------------------------------------- notifications


def make_alert(world, error="provider_unreachable"):
    with world.app.state.sessions() as db:
        row = db.get(RasEndpoint, "e1")
        if row is None:
            db.add(RasEndpoint(id="e1", kind="sanaei", name="alpha", endpoint="", status="unverified",
                               last_error=error, qualification="unverified"))
        else:
            row.last_error = error
        db.commit()
    world.app.state.ops.run_job("health")


def test_alert_is_sent_once_then_recovery_once(world):
    world.pair(world.owner, 1)
    make_alert(world)
    sent_before = len(world.mock.sent)
    assert world.service.notify_once(world.mock)["alerts"] == 1
    assert world.mock.sent[-1]["text"] == "هشدار: alpha: provider_unreachable"
    assert world.service.notify_once(world.mock)["alerts"] == 0
    assert len(world.mock.sent) == sent_before + 1
    make_alert(world, error="")
    assert world.service.notify_once(world.mock)["recovered"] == 1
    assert world.mock.sent[-1]["text"].startswith("رفع شد: alpha")
    assert world.service.notify_once(world.mock)["recovered"] == 0


def test_alerts_wait_for_a_recipient_and_respect_ack_and_prefs(world):
    make_alert(world)
    assert world.service.notify_once(world.mock) == {"alerts": 0, "recovered": 0, "expiring": 0, "expired": 0}
    with world.app.state.sessions() as db:
        assert db.scalar(select(OpsAlert.notified_at)) is None              # nobody was paired, so nothing is lost
    world.pair(world.owner, 1)
    world.http.post("/api/telegram/prefs", headers=world.auth, json={"kind": "alerts", "enabled": False})
    assert world.service.notify_once(world.mock)["alerts"] == 0
    world.http.post("/api/telegram/prefs", headers=world.auth, json={"kind": "alerts", "enabled": True})
    alert = world.app.state.ops.alerts(world.owner)[0]
    world.app.state.ops.acknowledge(world.owner, alert["id"])
    assert world.service.notify_once(world.mock)["alerts"] == 0             # acknowledged alerts stay quiet


def test_expiring_digest_is_sent_once_per_cooldown(world):
    world.customer("alice", expires_at=(utcnow() + timedelta(days=2)).isoformat())
    world.pair(world.owner, 1)
    assert world.service.notify_once(world.mock)["expiring"] == 1
    assert "1 حساب تا 3 روز دیگر منقضی می‌شود: alice" in world.mock.sent[-1]["text"]
    assert world.service.notify_once(world.mock)["expiring"] == 0
    world.clock.advance(hours=25)
    assert world.service.notify_once(world.mock)["expiring"] == 1


def test_scoped_admin_gets_no_global_alerts(world):
    other = world.http.post("/api/resellers", headers=world.auth, json={
        "name": "Other", "max_session_cap": 2, "allowed_protocols": ["sstp"]}).json()["id"]
    world.app.state.directory.create_admin("scoped", "scoped-password", "reseller_admin", other)
    with world.app.state.sessions() as db:
        scoped = db.scalar(select(Admin).where(Admin.username == "scoped"))
        db.expunge(scoped)
    world.app.state.directory.grant_permission(world.owner, scoped.id, "telegram.use")
    world.app.state.directory.grant_permission(world.owner, scoped.id, "ops.read")
    world.pair(scoped, 2)
    make_alert(world)
    assert world.service.notify_once(world.mock)["alerts"] == 0


# ----------------------------------------------------------------------------- runner


def test_runner_does_nothing_and_builds_no_transport_while_blocked(tmp_path):
    w = World(tmp_path, open_gate=False)
    w.configure()
    built = []
    w.service.environ = {}

    class Boom:
        def __call__(self, row):
            built.append(row)

    w.service.transport_for = None
    runner = Runner(w.service, w.app.state.ops)
    result = runner.poll_once()
    assert result["state"] == "blocked" and result["gates"]["switch"] is False and built == []
    assert runner.notify_once() == {"state": "blocked"}


def test_runner_polls_advances_the_offset_and_survives_a_bad_update(world):
    world.pair(world.owner, 1)
    world.mock.updates = [message(900, 1, "/whoami"), {"update_id": 901, "message": "garbage"}, message(902, 1, "/help")]
    runner = Runner(world.service, world.app.state.ops)
    result = runner.poll_once()
    assert result["state"] == "ok" and result["updates"] == 3 and result["failed"] == 1
    assert world.service.bot().last_update_id == 902 and world.service.bot().status == "degraded"
    assert world.mock.offsets[0] == 2                                       # pairing used update 1
    runner.poll_once()
    assert world.mock.offsets[-1] == 903                                    # next poll asks for newer updates only


# ----------------------------------------------------------------------------- API permissions


def test_api_permissions(tmp_path):
    w = World(tmp_path)
    reseller = w.http.post("/api/resellers", headers=w.auth, json={
        "name": "Lab", "max_session_cap": 4, "allowed_protocols": ["sstp"]}).json()["id"]
    w.app.state.directory.create_admin("scoped", "scoped-password", "reseller_admin", reseller)
    w.app.state.directory.create_admin("watcher", "watcher-password", "operator")
    scoped, watcher = w.login("scoped", "scoped-password"), w.login("watcher", "watcher-password")
    assert w.http.get("/api/telegram/status").status_code == 401
    for headers in (scoped, watcher):
        assert w.http.get("/api/telegram/status", headers=headers).status_code == 403
        assert w.http.post("/api/telegram/bot", headers=headers, json={"token": TOKEN}).status_code == 403
        assert w.http.post("/api/telegram/pairing", headers=headers).status_code == 403
    assert w.http.post("/api/telegram/pairing", headers=w.auth).status_code == 400    # no bot yet
    w.configure(enable=False)
    with w.app.state.sessions() as db:
        ids = {row.username: row.id for row in db.scalars(select(Admin)).all()}
    w.app.state.directory.grant_permission(w.owner, ids["watcher"], "telegram.use")
    w.app.state.directory.grant_permission(w.owner, ids["watcher"], "telegram.write")
    assert w.http.post("/api/telegram/enable", headers=watcher, json={"enabled": True}).status_code == 403
    w.app.state.directory.grant_permission(w.owner, ids["scoped"], "telegram.write")
    assert w.http.post("/api/telegram/bot", headers=scoped, json={"token": TOKEN}).status_code == 403  # ISP admins cannot configure
    code = w.http.post("/api/telegram/pairing", headers=w.auth).json()
    assert len(code["code"]) == 12 and code["expires_in"] == 600
    assert w.http.get("/api/telegram/bindings", headers=w.auth).json() == {"items": []}
    assert w.http.post("/api/telegram/prefs", headers=w.auth, json={"kind": "nope", "enabled": True}).status_code == 400
    assert w.http.post("/api/telegram/token/remove", headers=w.auth).json()["gates"]["configured"] is False
    with w.app.state.sessions() as db:
        assert db.get(TelegramBot, "main").enabled == 0


# ----------------------------------------------------------------------------- wallet inquiry


def test_wallet_command_needs_wallet_access_and_stays_inside_the_admins_scope(world):
    mine = world.http.post("/api/resellers", headers=world.auth, json={
        "name": "Mine", "max_session_cap": 2, "allowed_protocols": ["sstp"]}).json()["id"]
    other = world.http.post("/api/resellers", headers=world.auth, json={
        "name": "Other", "max_session_cap": 2, "allowed_protocols": ["sstp"]}).json()["id"]
    world.pair(world.owner, 1)
    assert "پیکربندی نشده" in world.send(1, "/wallet")                          # the Owner has not chosen a currency
    world.http.post("/api/money/settings", headers=world.auth, json={"currency": "IRT", "writes_enabled": True})
    for rid, amount in ((mine, 5_000_000), (other, 700)):
        assert world.http.post("/api/wallet/adjust", headers=world.auth, json={
            "reseller_id": rid, "amount": amount, "reason": "deposit", "key": f"tg-seed-{amount:09d}"}).status_code == 200
    listing = world.send(1, "/wallet")
    assert "Mine: 5000000 تومان" in listing and "Other: 700 تومان" in listing
    assert "Other: 700" in world.send(1, "/wallet oth") and "Mine" not in world.mock.sent[-1]["text"]
    assert "کیف پولی در دامنهٔ دسترسی" in world.send(1, "/wallet zzz")
    world.app.state.directory.create_admin("scoped", "scoped-password", "reseller_admin", mine)
    with world.app.state.sessions() as db:
        scoped = db.scalar(select(Admin).where(Admin.username == "scoped"))
        db.expunge(scoped)
    world.app.state.directory.grant_permission(world.owner, scoped.id, "telegram.use")
    world.pair(scoped, 2)
    assert "اجازهٔ انجام" in world.send(2, "/wallet")                         # no wallet.read yet
    world.app.state.directory.grant_permission(world.owner, scoped.id, "wallet.read")
    text = world.send(2, "/wallet")
    assert "Mine: 5000000 تومان" in text and "Other" not in text             # their own ISP only
    assert "منو" in world.send(2, "/help")
    assert "💳 کیف پول" in str(world.mock.sent[-2]["reply_markup"])


def test_real_transport_uploads_a_file_as_one_multipart_request():
    seen = []

    class Reply:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self): return b'{"ok": true, "result": {"message_id": 1}}'

    def opener(request, timeout):
        seen.append(request)
        return Reply()

    tg.Transport(TOKEN, opener=opener).send_file("sendDocument", "document", 42, "a.conf", b"[Interface]\n", "caption")
    request = seen[0]
    body = request.data
    assert request.full_url.endswith("/sendDocument") and request.get_header("Content-type").startswith("multipart/form-data; boundary=")
    assert b'name="chat_id"\r\n\r\n42' in body and b'name="document"; filename="a.conf"' in body and b"[Interface]\n" in body and b'name="caption"\r\n\r\ncaption' in body
