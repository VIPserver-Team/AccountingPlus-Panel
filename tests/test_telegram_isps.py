"""Disposable AccountingPlus databases and mock Telegram only; no live acceptance."""
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from ng.api.app import create_app
from ng.models import (Admin, AuditEvent, Customer, MoneySettings, TelegramBinding, TelegramBot,
                       TelegramPending, WalletLedger)
from ng.telegram.dispatcher import Dispatcher
from ng.telegram.run import Runner
from ng.telegram.scope import DEFAULT_FEATURES
from ng.telegram.transport import MockTransport
from tests.test_telegram_bot import message, press


class World:
    def __init__(self, tmp_path, database_url="sqlite://"):
        self.app = create_app(database_url, "fake-radius-token", config_dir=tmp_path)
        self.app.state.setup.provision_later = lambda *_: None
        self.app.state.setup.provision_group_later = lambda *_: None
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-test", "owner")
        self.owner_auth = self.login("owner", "owner-test")
        self.service = self.app.state.telegram
        self.transports, self.dispatchers, self.offsets = {}, {}, {}
        self.service.transport_for = self.transport
        self.owner = self.app.state.directory.actor(self.owner_auth["Authorization"].split()[1])
        self.a = self.isp("ISP-A")
        self.b = self.isp("ISP-B")
        self.ba = self.bot(self.a, 111111111)
        self.bb = self.bot(self.b, 222222222)

    def login(self, user, password):
        response = self.http.post("/api/login", json={"username": user, "password": password})
        assert response.status_code == 200, response.text
        return {"Authorization": "Bearer " + response.json()["token"]}

    def post(self, path, data=None, auth=None, status=200):
        response = self.http.post(path, json=data if data is not None else {}, headers=auth or self.owner_auth)
        assert response.status_code == status, response.text
        return response.json()

    def isp(self, name):
        permissions = sorted(set(DEFAULT_FEATURES) | {"telegram.use", "telegram.read", "telegram.write", "resellers.read", "customers.password.change"})
        isp = self.post("/api/isps", {"name": name, "max_session_cap": 3, "services": ["classic_vpn", "proxy", "wireguard"],
            "login": {"username": name, "password": "test-isp", "grants": [{"name": p} for p in permissions]}})
        group = self.post("/api/groups", {"reseller_id": isp["id"], "name": name + " group", "services": ["classic_vpn", "proxy", "wireguard"],
                                          "relative_seconds": 86400, "session_cap": 1})["id"]
        return {"id": isp["id"], "admin_id": isp["login"]["id"], "group": group, "name": name, "auth": self.login(name, "test-isp")}

    def token(self, number):
        return f"{number}:" + "A" * 35

    def bot(self, isp, number):
        bot = self.post("/api/telegram/bots", {"owner_admin_id": isp["admin_id"], "name": isp["name"]})
        assert not bot["configured"] and not bot["verified"] and not bot["username"]
        ident = bot["id"]
        self.post(f"/api/telegram/bots/{ident}/token", {"token": self.token(number)})
        self.post(f"/api/telegram/bots/{ident}/verify", {"expected_username": "synthetic_test_bot"})
        self.post(f"/api/telegram/bots/{ident}", {"enabled": True})
        return ident

    def transport(self, row):
        key = (row.id, row.generation)
        if key not in self.transports:
            self.transports[key] = MockTransport(self.service._open_token(row.token_ref))
        return self.transports[key]

    def mock(self, bot):
        return self.transport(self.service.for_bot(bot).bot())

    def dispatch(self, bot):
        row = self.service.for_bot(bot).bot()
        key = (bot, row.generation)
        if key not in self.dispatchers:
            self.dispatchers[key] = Dispatcher(self.service.for_bot(bot), self.mock(bot))
        return self.dispatchers[key]

    def update(self, bot, user, text=None, data=None, chat=None):
        self.offsets[bot] = self.offsets.get(bot, 0) + 1
        update = message(self.offsets[bot], user, text) if text is not None else press(self.offsets[bot], user, data, chat)
        self.dispatch(bot).handle_update(update)
        return update

    def pair(self, bot, isp, user):
        code = self.post(f"/api/telegram/bots/{bot}/pairing", {"admin_id": isp["admin_id"]})["code"]
        self.update(bot, user, "/start " + code)
        assert "متصل شد" in self.mock(bot).sent[-1]["text"]
        return code

    def customer(self, isp, name, **extra):
        later = {key: extra.pop(key) for key in ("services", "session_cap_override", "quota_mode", "traffic_quota_bytes", "relative_seconds", "expires_at") if key in extra}      # set AFTER creation
        made = self.post("/api/customers", {"reseller_id": isp["id"], "group_id": isp["group"], "username": name, "password": "test-pass", **extra})["id"]
        if later:
            self.post("/api/customers/" + made, later)
        return made

    def pending(self, bot, user, command):
        self.update(bot, user, command)
        return self.mock(bot).sent[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def test_registry_isolation_tokens_owner_assignment_and_setup(w):
    listed = w.http.get("/api/telegram/bots", headers=w.a["auth"]).json()["items"]
    assert [r["id"] for r in listed] == [w.ba]
    assert w.http.get(f"/api/telegram/bots/{w.bb}", headers=w.a["auth"]).status_code == 403
    w.post(f"/api/telegram/bots/{w.bb}", {"enabled": False}, w.a["auth"], 403)
    w.post("/api/telegram/bots", {"owner_admin_id": w.b["admin_id"]}, w.a["auth"], 403)
    w.post("/api/telegram/bots", {"owner_admin_id": w.a["admin_id"]}, status=409)
    detail = w.http.get(f"/api/telegram/bots/{w.ba}", headers=w.owner_auth).text
    assert "token_ref" not in detail and "token_digest" not in detail and w.token(111111111) not in detail
    w.post(f"/api/telegram/bots/{w.bb}/token", {"token": w.token(111111111)}, status=409)
    assert w.service.for_bot(w.bb).bot().enabled == 1
    w.post(f"/api/telegram/bots/{w.bb}/verify", {"expected_username": "wrong"}, status=400)
    with w.app.state.sessions() as db:
        audit = " ".join(a.detail for a in db.scalars(select(AuditEvent)).all())
        assert w.token(111111111) not in audit and w.token(222222222) not in audit


def test_thirty_two_independent_isp_bots_and_an_optional_owner_bot(tmp_path):
    w = World(tmp_path, "sqlite:///" + str(tmp_path / "bot-fleet.db"))
    bots = {w.ba, w.bb}
    for index in range(30):
        isp = w.isp(f"extra-{index}")
        bot = w.bot(isp, 300000000 + index)
        bots.add(bot)
        mine = w.http.get("/api/telegram/bots", headers=isp["auth"])
        assert [row["id"] for row in mine.json()["items"]] == [bot]
        assert w.http.get(f"/api/telegram/bots/{w.ba}", headers=isp["auth"]).status_code == 403

    owner_bot = w.post("/api/telegram/bots", {"owner_admin_id": w.owner.id})
    assert owner_bot["isp_id"] is None
    assert len(bots) == 32
    listed = w.http.get("/api/telegram/bots", headers=w.owner_auth).json()["items"]
    assert {row["id"] for row in listed} == bots | {owner_bot["id"]}
    w.post("/api/telegram/bots", {"owner_admin_id": w.a["admin_id"]}, status=409)
    w.mock(w.ba).fail = "getUpdates"
    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = Runner(w.service).poll_once(executor=pool)["bots"]
    assert outcomes[w.ba]["state"] == "error"
    assert outcomes[owner_bot["id"]]["state"] == "blocked"
    for bot in bots - {w.ba}:
        assert outcomes[bot]["state"] == "ok"
        assert w.mock(bot).offsets == [1]


def test_pairing_approved_single_use_bot_scope_and_multiple_operators(w):
    code = w.post(f"/api/telegram/bots/{w.ba}/pairing", {"admin_id": w.a["admin_id"]})["code"]
    w.update(w.bb, 10, "/start " + code)
    assert "معتبر نیست" in w.mock(w.bb).sent[-1]["text"]
    w.update(w.ba, 10, "/start " + code)
    w.update(w.ba, 11, "/start " + code)
    assert "معتبر نیست" in w.mock(w.ba).sent[-1]["text"]
    w.pair(w.ba, w.a, 11)
    w.pair(w.bb, w.b, 10)  # same Telegram identity may have independent approved bindings
    with w.app.state.sessions() as db:
        bindings = db.scalars(select(TelegramBinding)).all()
        assert len(bindings) == 3
    w.post(f"/api/telegram/bots/{w.ba}/pairing", {"admin_id": w.b["admin_id"]}, status=403)
    w.customer(w.b, "foreign")
    w.update(w.ba, 10, "/find foreign")
    assert "کاربری پیدا نشد" in w.mock(w.ba).sent[-1]["text"]


def test_creation_takes_everything_from_the_group_and_a_services_argument_is_refused(w):
    w.pair(w.ba, w.a, 10)
    w.update(w.ba, 10, f"/create {w.a['group']} refused refused-secret proxy")                              # a services list is not accepted: a new customer follows its group
    with w.app.state.sessions() as db:
        assert db.scalars(select(TelegramPending)).all() == [] and db.scalars(select(Customer)).all() == []
    confirm = w.pending(w.ba, 10, f"/create {w.a['group']} newuser new-secret")
    with w.app.state.sessions() as db:
        pending = db.scalars(select(TelegramPending)).all()
        assert "new-secret" not in str([p.payload_json for p in pending])
        assert db.scalars(select(Customer)).all() == []
    replay = w.update(w.ba, 10, data=confirm)
    w.dispatch(w.ba).handle_update(replay)
    w.update(w.ba, 10, data=confirm)
    with w.app.state.sessions() as db:
        rows = db.scalars(select(Customer)).all()
        assert len(rows) == 1 and rows[0].reseller_id == w.a["id"] and rows[0].relative_seconds == 86400
        assert rows[0].services is None and rows[0].session_cap_override is None and rows[0].quota_mode in (None, "inherit")                  # everything inherited from the group
        assert not db.scalars(select(WalletLedger)).all()
        audit = " ".join(a.detail for a in db.scalars(select(AuditEvent)).all())
        assert "new-secret" not in audit
    w.update(w.ba, 10, f"/create {w.b['group']} escaped password")
    assert "اجازهٔ انجام" in w.mock(w.ba).sent[-1]["text"]
    w.update(w.ba, 10, "/user newuser")
    assert "پروکسی" in w.mock(w.ba).sent[-1]["text"] and "VLESS" not in w.mock(w.ba).sent[-1]["text"]


def test_interactive_legacy_create_and_atomic_batch(w):
    w.pair(w.ba, w.a, 10)
    w.update(w.ba, 10, "➕ ساخت کاربر")
    w.update(w.ba, 10, data="cgroup:" + w.a["group"])
    w.update(w.ba, 10, "ram{001-003}")
    w.update(w.ba, 10, "private-password")
    confirm = w.mock(w.ba).sent[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    w.update(w.ba, 10, data=confirm)
    with w.app.state.sessions() as db:
        assert sorted(r.username for r in db.scalars(select(Customer)).all()) == ["ram001", "ram002", "ram003"]
    w.update(w.ba, 10, f"/create {w.a['group']} ram{{001-004}} password")
    assert "عملیات انجام نشد" in w.mock(w.ba).sent[-1]["text"]
    with w.app.state.sessions() as db:
        assert len(db.scalars(select(Customer)).all()) == 3
    w.update(w.ba, 10, f"/create {w.a['group']} big{{001-101}} password")
    assert "عملیات انجام نشد" in w.mock(w.ba).sent[-1]["text"]


def test_permissions_are_live_for_callbacks_and_customer_edits(w):
    cid = w.customer(w.a, "alice")
    foreign = w.customer(w.b, "other")
    w.pair(w.ba, w.a, 10)
    for command in ["/renew alice 30", "/traffic alice 2", f"/group alice {w.a['group']}", "/expiry alice 2030-01-01"]:
        confirm = w.pending(w.ba, 10, command)
        w.update(w.ba, 10, data=confirm)
        assert w.mock(w.ba).answered[-1]["text"] == "انجام شد."
    with w.app.state.sessions() as db:
        customer = db.get(Customer, cid)
        assert customer.traffic_quota_bytes == 2*1024**3 and customer.renew_seconds == 30*86400
    w.update(w.ba, 10, data="d:" + foreign)
    assert w.mock(w.ba).answered[-1]["text"] == "اجازهٔ انجام این عملیات را ندارید."
    confirm = w.pending(w.ba, 10, "/disable alice")
    w.post(f"/api/telegram/bots/{w.ba}", {"features": ["customers.read", "groups.read"]})
    w.update(w.ba, 10, data=confirm)
    assert w.mock(w.ba).answered[-1]["text"] == "اجازهٔ انجام این عملیات را ندارید."
    w.post(f"/api/telegram/bots/{w.ba}", {"features": ["customers.status"]}, w.a["auth"], 403)
    with w.app.state.sessions() as db:
        assert db.get(Customer, cid).status == "active"


def test_disable_rotation_and_operator_revocation_invalidate_context(w):
    cid = w.customer(w.a, "alice")
    w.pair(w.ba, w.a, 10)
    confirm = w.pending(w.ba, 10, "/disable alice")
    old_dispatcher = w.dispatch(w.ba)
    w.post(f"/api/telegram/bots/{w.ba}/token", {"token": w.token(333333333)})
    assert not w.service.for_bot(w.ba).may_contact_telegram()
    w.post(f"/api/telegram/bots/{w.ba}/verify", {})
    w.post(f"/api/telegram/bots/{w.ba}", {"enabled": True})
    old_dispatcher.handle_update(press(9999, 10, confirm))
    with w.app.state.sessions() as db:
        assert db.get(TelegramBot, w.ba).last_update_id == 0
        assert db.get(Customer, cid).status == "active"
        assert not db.scalars(select(TelegramBinding).where(TelegramBinding.bot_id == w.ba)).all()
    w.pair(w.ba, w.a, 10)
    bindings = w.http.get(f"/api/telegram/bots/{w.ba}", headers=w.owner_auth).json()["operators"]
    w.post(f"/api/telegram/bots/{w.ba}/operators/{bindings[0]['id']}/revoke")
    before = len(w.mock(w.ba).sent)
    w.update(w.ba, 10, "/user alice")
    assert "متصل نیست" in w.mock(w.ba).sent[-1]["text"]
    w.post(f"/api/telegram/bots/{w.ba}", {"enabled": False})
    before = len(w.mock(w.ba).sent)
    w.update(w.ba, 10, "/help")
    assert len(w.mock(w.ba).sent) == before
    w.post(f"/api/telegram/bots/{w.ba}/revoke")
    assert not w.service.for_bot(w.ba).bot().token_ref
    assert w.http.delete(f"/api/telegram/bots/{w.ba}", headers=w.owner_auth).status_code == 200
    assert w.http.get(f"/api/telegram/bots/{w.ba}", headers=w.owner_auth).status_code == 400


def test_isp_disabled_or_permission_revoked_stops_bot_immediately(w):
    w.pair(w.ba, w.a, 10)
    cid = w.customer(w.a, "alice")
    confirm = w.pending(w.ba, 10, "/disable alice")
    w.post(f"/api/admins/{w.a['admin_id']}/grants", {"grants": [{"name": p} for p in ["telegram.use", "customers.read", "groups.read"]]})
    w.update(w.ba, 10, data=confirm)
    assert w.mock(w.ba).answered[-1]["text"] == "اجازهٔ انجام این عملیات را ندارید."
    w.post(f"/api/resellers/{w.a['id']}", {"status": "disabled"})
    assert not w.service.for_bot(w.ba).may_contact_telegram()
    with w.app.state.sessions() as db:
        assert db.get(Customer, cid).status == "active"


def test_polling_failures_leases_offsets_restart_and_isolation(w):
    w.pair(w.ba, w.a, 10)
    w.pair(w.bb, w.b, 20)
    w.mock(w.ba).fail = "getUpdates"
    w.mock(w.bb).updates = [message(100, 20, "/whoami")]
    runner = Runner(w.service)
    result = runner.poll_once()
    assert result["bots"][w.ba]["state"] == "error" and result["bots"][w.bb]["state"] == "ok"
    assert w.service.for_bot(w.bb).bot().last_update_id == 100
    Runner(w.service).poll_once()
    assert w.mock(w.bb).offsets[-1] == 101
    assert w.service.for_bot(w.bb).acquire_lease("another-worker")
    assert runner.poll_once()["bots"][w.bb]["state"] == "busy"
    w.service.for_bot(w.bb).release_lease("another-worker")
    with w.app.state.sessions() as db:
        assert w.token(111111111) not in db.get(TelegramBot, w.ba).last_error


def test_notifications_opt_in_and_isp_scoped(w):
    w.pair(w.ba, w.a, 10)
    w.pair(w.bb, w.b, 20)
    expiry = (w.service.clock() + timedelta(days=1)).isoformat()
    w.customer(w.a, "alpha", expires_at=expiry)
    w.customer(w.b, "beta", expires_at=expiry)
    runner = Runner(w.service)
    before = len(w.mock(w.ba).sent)
    runner.notify_once()
    assert len(w.mock(w.ba).sent) == before
    w.update(w.ba, 10, "/notify expiring on")
    runner.notify_once()
    assert "alpha" in w.mock(w.ba).sent[-1]["text"] and "beta" not in w.mock(w.ba).sent[-1]["text"]
    before = len(w.mock(w.ba).sent)
    runner.notify_once()
    assert len(w.mock(w.ba).sent) == before


def test_prices_and_wallet_are_exact_toman_and_never_move_money(w):
    w.pair(w.ba, w.a, 10)
    w.pair(w.bb, w.b, 20)
    w.post("/api/money/settings", {"currency": "IRR"})  # display only on disposable DB
    made = w.post("/api/pricing/rules", {"operation": "create", "amount": 11, "reseller_id": w.a["id"], "service_family": "proxy"})
    w.post(f"/api/pricing/rules/{made['id']}/activate")
    w.update(w.ba, 10, "/prices")
    assert "1.1 تومان" in w.mock(w.ba).sent[-1]["text"]
    w.update(w.bb, 20, "/prices")
    assert "1.1 تومان" not in w.mock(w.bb).sent[-1]["text"] and "ISP-A" not in w.mock(w.bb).sent[-1]["text"]
    w.update(w.ba, 10, "/wallet")
    assert "تومان" in w.mock(w.ba).sent[-1]["text"] and "ISP-B" not in w.mock(w.ba).sent[-1]["text"]
    w.update(w.ba, 10, "/transfer 100")
    with w.app.state.sessions() as db:
        settings = db.get(MoneySettings, "default")
        assert not settings.charging_enabled and not settings.writes_enabled
        assert not db.scalars(select(WalletLedger)).all()


def test_forwarded_public_or_manipulated_chat_messages_cannot_manage(w):
    cid = w.customer(w.a, "alice")
    w.pair(w.ba, w.a, 10)
    dispatcher = w.dispatch(w.ba)
    forwarded = message(100, 10, "/disable alice")
    forwarded["message"]["forward_origin"] = {"type": "user"}
    dispatcher.handle_update(forwarded)
    dispatcher.handle_update(message(101, 10, "/disable alice", "group"))
    forged = message(102, 10, "/disable alice")
    forged["message"]["chat"]["id"] = 11
    dispatcher.handle_update(forged)
    with w.app.state.sessions() as db:
        assert not db.scalars(select(TelegramPending)).all()
        assert db.get(Customer, cid).status == "active"


def test_rotation_during_poll_never_records_an_old_token(w):
    from ng.telegram.transport import TelegramApiError
    old_token = w.token(111111111)
    def rotate_and_fail(*args, **kwargs):
        w.post(f"/api/telegram/bots/{w.ba}/token", {"token": w.token(444444444)})
        raise TelegramApiError("failure " + old_token)
    w.mock(w.ba).get_updates = rotate_and_fail
    Runner(w.service).poll_once()
    row = w.service.for_bot(w.ba).bot()
    assert old_token not in row.last_error and row.status == "not_verified"


def test_password_reset_is_opt_in_permission_checked_and_secret_store_only(w):
    from ng.security.passwords import verify_password
    cid = w.customer(w.a, "alice")
    w.pair(w.ba, w.a, 10)
    w.update(w.ba, 10, "/password alice replacement-secret")
    assert "اجازهٔ انجام" in w.mock(w.ba).sent[-1]["text"]
    w.post(f"/api/telegram/bots/{w.ba}", {"features": DEFAULT_FEATURES + ["customers.password.change"]})
    confirm = w.pending(w.ba, 10, "/password alice replacement-secret")
    w.update(w.ba, 10, data=confirm)
    with w.app.state.sessions() as db:
        assert verify_password(db.get(Customer, cid).password_hash, "replacement-secret")
        assert "replacement-secret" not in " ".join(r.detail for r in db.scalars(select(AuditEvent)).all())
        assert "replacement-secret" not in " ".join(r.payload_json or "" for r in db.scalars(select(TelegramPending)).all())


def test_existing_subscription_read_preserves_delivery_identity(w):
    from ng.models import ClientSubscription
    cid = w.customer(w.a, "alice")
    w.pair(w.ba, w.a, 10)
    link = w.app.state.subscriptions.issue(w.owner, cid)["path"]
    w.post(f"/api/telegram/bots/{w.ba}", {"features": DEFAULT_FEATURES + ["customers.password.reveal"],
                                        "public_origin": "https://accounting.example.test"})
    # Reveal still needs the ISP's actual web permission, not just the bot feature flag.
    w.update(w.ba, 10, "/subscription alice")
    assert "اجازهٔ انجام" in w.mock(w.ba).sent[-1]["text"]
    w.app.state.directory.grant_permission(w.owner, w.a["admin_id"], "customers.password.reveal")
    with w.app.state.sessions() as db:
        original = db.get(ClientSubscription, cid).token_hash
    w.update(w.ba, 10, "/subscription alice")
    assert w.mock(w.ba).sent[-1]["text"] == "https://accounting.example.test" + link
    with w.app.state.sessions() as db:
        assert db.get(ClientSubscription, cid).token_hash == original
    w.customer(w.b, "foreign")
    w.update(w.ba, 10, "/subscription foreign")
    assert "اجازهٔ انجام" in w.mock(w.ba).sent[-1]["text"]


def test_forward_28_migration_from_27_preserves_old_bindings_and_requires_verification():
    from ng.db import make_engine
    from ng.migrate import MIGRATIONS, migrate
    engine = make_engine("sqlite://")
    with engine.begin() as c:
        c.execute(text("CREATE TABLE admins (id VARCHAR(36) PRIMARY KEY)"))
        c.execute(text("INSERT INTO admins VALUES ('old-admin')"))
        c.execute(text("CREATE TABLE resellers (id VARCHAR(36) PRIMARY KEY)"))             # later steps (owner_root) add a column to it
        c.execute(text("CREATE TABLE telegram_bots (id VARCHAR(32) PRIMARY KEY, name VARCHAR(64), token_ref VARCHAR(36), "
                       "enabled INTEGER, status VARCHAR(24), last_error VARCHAR(200), last_update_id BIGINT, username VARCHAR(64), "
                       "created_at TIMESTAMP, updated_at TIMESTAMP)"))
        c.execute(text("INSERT INTO telegram_bots VALUES ('main','Old','opaque-secret-ref',1,'running','',44,'old_bot','2026-01-01','2026-01-01')"))
        c.execute(text("CREATE TABLE telegram_bindings (id VARCHAR(32) PRIMARY KEY, bot_id VARCHAR(32), admin_id VARCHAR(36), "
                       "telegram_user_id VARCHAR(32), chat_id VARCHAR(32), telegram_username VARCHAR(64), bound_at TIMESTAMP, "
                       "UNIQUE(bot_id,admin_id), UNIQUE(bot_id,telegram_user_id))"))
        c.execute(text("INSERT INTO telegram_bindings VALUES ('old-binding','main','old-admin','10','10','person','2026-01-01')"))
        c.execute(text("CREATE TABLE telegram_pending (id VARCHAR(32) PRIMARY KEY, admin_id VARCHAR(36), chat_id VARCHAR(32), "
                       "action VARCHAR(24), target_id VARCHAR(36), expires_at TIMESTAMP)"))
        c.execute(text("CREATE TABLE schema_meta (key VARCHAR(64) PRIMARY KEY, value VARCHAR(128))"))
        c.execute(text("INSERT INTO schema_meta VALUES ('schema_version','27')"))
        c.execute(text("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name VARCHAR(64), checksum VARCHAR(64), applied_at VARCHAR(40))"))
        for step in MIGRATIONS:
            if step.version <= 27:
                c.execute(text("INSERT INTO schema_migrations VALUES (:v,:n,:s,'2026-01-01')"), {"v": step.version,"n": step.name,"s": step.checksum})
    assert migrate(engine) == ["telegram_isp_bots", "telegram_egress", "owner_root", "group_catalog", "openvpn_profiles", "nas_management", "session_lease_clock", "wireguard_server_prepare", "tunnel_failover_policy", "panel_route_policy", "tunnel_enabled", "ledger_context", "service_overrides", "dashboard_preferences", "batch_receipts", "telegram_commerce", "customer_links", "portal_servers_guides", "client_devices", "concurrency_policy", "concurrency_peer_control", "shared_usage", "customer_search_bulk", "advanced_unlock", "service_exceptions", "telegram_panel_settings", "telegram_customer_bindings", "telegram_wireguard_only", "panel_api_state", "server_assignments", "scoped_enforcement", "presence_reset", "sanaei_operations", "native_radius", "receipt_retention", "audit_target_index", "customer_wallet", "agency", "agency_phone_orders", "agency_extras", "lifecycle"]
    assert migrate(engine) == []
    with engine.begin() as c:
        assert c.execute(text("SELECT token_ref,enabled,owner_admin_id,verified_at FROM telegram_bots")).one() == ("opaque-secret-ref",0,None,None)
        assert c.execute(text("SELECT telegram_user_id FROM telegram_bindings")).scalar() == "10"
        c.execute(text("INSERT INTO telegram_bindings (id,bot_id,admin_id,telegram_user_id,chat_id,telegram_username,bound_at) VALUES ('second','main','old-admin','11','11','person2','2026-01-01')"))
        assert c.execute(text("SELECT COUNT(*) FROM telegram_bindings")).scalar() == 2


def test_expiry_uses_central_relative_expiry_and_notifications_are_opt_in(w):
    now = w.service.clock()
    cid = w.customer(w.a, "relative", relative_seconds=86400)
    with w.app.state.sessions() as db:
        db.get(Customer, cid).first_login_at = now - timedelta(days=2)
        db.commit()
    w.pair(w.ba, w.a, 10)
    w.update(w.ba, 10, "/expired")
    assert "relative" in w.mock(w.ba).sent[-1]["text"]
    w.update(w.ba, 10, "/notify expired on")
    Runner(w.service).notify_once()
    assert "relative" in w.mock(w.ba).sent[-1]["text"]


def test_restart_recovers_group_selection_and_queues_existing_provisioning(w):
    w.pair(w.ba, w.a, 10)
    w.update(w.ba, 10, "/create")
    w.update(w.ba, 10, data="cgroup:" + w.a["group"])
    # Replacing the dispatcher simulates its restart; the conversation is in the DB.
    w.dispatchers.clear()
    w.update(w.ba, 10, "restarted")
    w.update(w.ba, 10, "secret-after-restart")
    callback = w.mock(w.ba).sent[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    scheduled = []
    w.app.state.provisioning.request_new = lambda ids: scheduled.extend(ids)              # a bot-made customer is queued for the server-side follow-up
    w.update(w.ba, 10, data=callback)
    with w.app.state.sessions() as db:
        row = db.scalar(select(Customer).where(Customer.username == "restarted"))
        assert row is not None and scheduled == [row.id]


def test_transaction_guard_uses_native_billing_and_never_bypasses_insufficient_funds(w):
    from ng.telegram.scope import BotDirectory
    w.app.state.wallet.configure(w.owner,currency="IRT",writes_enabled=True,charging_enabled=True)
    w.app.state.pricing.set_group_price(w.owner,w.a["group"],25)
    with w.app.state.sessions() as db:
        actor=db.get(Admin,w.a["admin_id"]);db.expunge(actor)
    scoped=BotDirectory(w.app.state.directory,w.ba)
    with pytest.raises(ValueError,match="insufficient_funds"):
        scoped.create_customer(actor,w.a["id"],w.a["group"],"nocharge","password",idempotency_key="telegram-financial-guard-0001")
    with w.app.state.sessions() as db:
        assert not db.scalars(select(Customer)).all()
        assert not db.scalars(select(WalletLedger)).all()


def test_week_idle_cursor_recovers_randomized_lower_update_id(w):
    w.pair(w.ba, w.a, 10)
    with w.app.state.sessions() as db:
        row = db.get(TelegramBot, w.ba)
        row.last_update_id = 10000
        row.last_received_at = w.service.clock() - timedelta(days=8)
        db.commit()
    w.mock(w.ba).updates = [message(7, 10, "/whoami")]
    Runner(w.service).poll_once()
    assert w.service.for_bot(w.ba).bot().last_update_id == 7
    assert w.mock(w.ba).offsets[-1] == 1


def test_active_webhook_is_reported_without_automatic_remote_changes(w):
    w.post(f"/api/telegram/bots/{w.ba}/token", {"token": w.token(555555555)})
    w.mock(w.ba).get_webhook_info = lambda: {"url": "https://old.example.test/hook"}
    result = w.post(f"/api/telegram/bots/{w.ba}/verify", {}, status=400)
    assert result["detail"] == "telegram_webhook_active"
    assert not w.service.for_bot(w.ba).bot().enabled


def test_two_workers_cannot_poll_the_same_bot_concurrently(tmp_path):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    w = World(tmp_path, "sqlite:///" + str(tmp_path / "leases.db"))
    entered, release = threading.Event(), threading.Event()
    def blocked_updates(**kwargs):
        entered.set()
        assert release.wait(5)
        return []
    w.mock(w.ba).get_updates = blocked_updates
    first, second = Runner(w.service), Runner(w.service)
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = pool.submit(first._poll_bot, w.service.for_bot(w.ba))
        assert entered.wait(5)
        assert second._poll_bot(w.service.for_bot(w.ba))["state"] == "busy"
        release.set()
        assert pending.result()["state"] == "ok"


def test_parallel_multi_bot_polling_uses_independent_database_sessions(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    w = World(tmp_path, "sqlite:///" + str(tmp_path / "parallel.db"))
    w.pair(w.ba, w.a, 10)
    w.pair(w.bb, w.b, 20)
    w.mock(w.ba).updates = [message(100, 10, "/whoami")]
    w.mock(w.bb).updates = [message(200, 20, "/whoami")]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = Runner(w.service).poll_once(executor=pool)["bots"]
    assert results[w.ba]["state"] == results[w.bb]["state"] == "ok"
    assert w.service.for_bot(w.ba).bot().last_update_id == 100
    assert w.service.for_bot(w.bb).bot().last_update_id == 200


def test_panel_preferences_are_opt_in_and_do_not_cross_isp(w):
    path = f"/api/telegram/bots/{w.ba}/preferences"
    initial = w.http.get(path, headers=w.a["auth"]).json()
    assert initial == {"alerts": False, "expiring": False, "expired": False}
    assert w.post(path, {"kind": "expiring", "enabled": True}, auth=w.a["auth"])["expiring"]
    w.post(path, {"kind": "expired", "enabled": True, "admin_id": w.b["admin_id"]}, status=403)
    w.post(f"/api/telegram/bots/{w.bb}/preferences", {"kind": "expired", "enabled": True}, auth=w.a["auth"], status=403)


def test_shutdown_stops_new_polls_and_notification_recipients(w):
    import threading
    w.pair(w.ba, w.a, 10)
    w.pair(w.ba, w.a, 11)
    w.customer(w.a, "near", expires_at=(w.service.clock() + timedelta(days=1)).isoformat())
    w.update(w.ba, 10, "/notify expiring on")
    stop = threading.Event()
    transport = w.mock(w.ba)
    original = transport.send_message
    def send_then_stop(*args, **kwargs):
        result = original(*args, **kwargs)
        stop.set()
        return result
    transport.send_message = send_then_stop
    before = len(transport.sent)
    w.service.for_bot(w.ba).notify_once(transport, stop=stop)
    assert len(transport.sent) == before + 1
    runner = Runner(w.service)
    runner.stop = stop
    before_offsets = list(transport.offsets)
    assert runner._poll_bot(w.service.for_bot(w.ba))["state"] == "stopping"
    assert transport.offsets == before_offsets
