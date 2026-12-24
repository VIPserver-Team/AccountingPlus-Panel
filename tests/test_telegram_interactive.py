import json

import pytest
from sqlalchemy import select

from ng.domain.rbac import Denied
from ng.models import AuditEvent, Customer
from ng.telegram import customer, panel
from tests.test_telegram_isps import World


def test_saved_reply_menu_runs_workflow_and_isolated_template(tmp_path):
    w = World(tmp_path)
    w.pair(w.ba, w.a, 10)
    w.pair(w.bb, w.b, 20)
    query = f"?bot_id={w.ba}"
    menu = "/api/telegram/menus/isp"
    button = {"action_id": "find", "label": "Search my ISP", "emoji": "", "visible": True}
    assert w.http.put(menu + query, json={"rows": [[button]]}, headers=w.owner_auth).status_code == 200
    assert w.http.put("/api/telegram/templates/menu" + query, json={"body": "Bot A"}, headers=w.owner_auth).status_code == 200
    w.customer(w.a, "look-visible")
    w.customer(w.b, "look-hidden")
    w.update(w.ba, 10, "/start")
    assert w.mock(w.ba).sent[-1] == {"chat_id": 10, "text": "Bot A",
        "reply_markup": {"keyboard": [["Search my ISP"]], "resize_keyboard": True}}
    w.update(w.bb, 20, "/start")
    assert w.mock(w.bb).sent[-1]["text"] != "Bot A"
    w.update(w.ba, 10, "Search my ISP")
    repeated = w.update(w.ba, 10, "look")
    output = w.mock(w.ba).sent[-1]
    assert "look-visible" in str(output) and "look-hidden" not in str(output)
    count = len(w.mock(w.ba).sent)
    w.dispatch(w.ba).handle_update(repeated)
    assert len(w.mock(w.ba).sent) == count
    w.update(w.ba, 10, data=output["reply_markup"]["inline_keyboard"][0][0]["callback_data"])
    assert "look-visible" in w.mock(w.ba).sent[-1]["text"]
    assert w.http.delete(menu + query, headers=w.owner_auth).status_code == 200


def test_create_and_renew_in_separate_prompts_with_finance_off(tmp_path):
    w = World(tmp_path)
    w.pair(w.ba, w.a, 10)
    w.update(w.ba, 10, "/create")
    w.update(w.ba, 10, data="cgroup:" + w.a["group"])
    w.update(w.ba, 10, "interactive-new")
    w.update(w.ba, 10, data="cnav:back")
    w.update(w.ba, 10, "interactive-new")
    w.update(w.ba, 10, "fixture-password")
    buttons = w.mock(w.ba).sent[-1]["reply_markup"]["inline_keyboard"][0]
    assert "fixture-password" not in str(w.mock(w.ba).sent)
    w.update(w.ba, 10, data=buttons[0]["callback_data"])
    with w.app.state.sessions() as db:
        row = db.scalar(select(Customer).where(Customer.username == "interactive-new"))
        assert row.reseller_id == w.a["id"] and row.group_id == w.a["group"]
    w.update(w.ba, 10, "/renew")
    w.update(w.ba, 10, "interactive-new")
    w.update(w.ba, 10, "35")
    confirm = w.mock(w.ba).sent[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    w.update(w.ba, 10, data=confirm)
    with w.app.state.sessions() as db:
        assert db.scalar(select(Customer.renew_seconds).where(Customer.username == "interactive-new")) == 35 * 86400


def test_customer_pairing_is_one_use_and_never_enters_admin_dispatch(tmp_path):
    w = World(tmp_path)
    own = w.customer(w.a, "self-only")
    foreign = w.customer(w.b, "outside-isp")
    service = w.service.for_bot(w.ba)
    with pytest.raises(Denied):
        customer.issue(service, foreign)
    code = customer.issue(service, own)["start_parameter"]
    w.update(w.bb, 71, "/start " + code)
    assert "معتبر نیست" in w.mock(w.bb).sent[-1]["text"]
    w.update(w.ba, 71, "/start " + code)
    w.update(w.ba, 72, "/start " + code)
    assert "معتبر نیست" in w.mock(w.ba).sent[-1]["text"]
    w.update(w.ba, 71, customer.LABELS["account"])
    assert "self-only" in w.mock(w.ba).sent[-1]["text"]
    w.update(w.ba, 71, "/find outside")
    assert "outside-isp" not in w.mock(w.ba).sent[-1]["text"]
    w.update(w.ba, 71, data="u:" + foreign)
    assert "این گزینه در دسترس نیست" in str(w.mock(w.ba).answered[-1])
    customer.revoke(service, own)
    w.update(w.ba, 71, "/start")
    assert "متصل نیست" in w.mock(w.ba).sent[-1]["text"]


def test_notice_is_scoped_and_deduplicated(tmp_path):
    w = World(tmp_path)
    w.pair(w.ba, w.a, 10)
    service = w.service.for_bot(w.ba)
    panel.save_template(w.service, w.owner, "created", "Created {username}", w.ba)
    w.post(f"/api/telegram/bots/{w.ba}/preferences", {"kind": "created", "enabled": True})
    w.customer(w.a, "own-notice")
    w.customer(w.b, "foreign-notice")
    assert service.notify_once(w.mock(w.ba))["created"] == 1
    assert w.mock(w.ba).sent[-1]["text"] == "Created own-notice"
    assert service.notify_once(w.mock(w.ba)).get("created", 0) == 0


def test_bot_scoped_long_infrastructure_preference_round_trips(tmp_path):
    w = World(tmp_path)
    prefs = f"/api/telegram/bots/{w.ba}/preferences"
    result = w.post(prefs, {"kind": "backend_unhealthy", "enabled": True, "threshold": 15})
    assert result["backend_unhealthy"] is True
    assert result["thresholds"]["backend_unhealthy"] == 15
    other = w.http.get(f"/api/telegram/bots/{w.bb}/preferences?details=true", headers=w.owner_auth).json()
    assert other["backend_unhealthy"] is False


def test_nested_layout_refresh_restore_and_stale_callbacks(tmp_path):
    w = World(tmp_path)
    w.pair(w.ba, w.a, 10)
    w.pair(w.bb, w.b, 20)
    base = "/api/telegram/menus/isp"
    endpoint = f"{base}?bot_id={w.ba}"
    initial = w.http.get(endpoint, headers=w.owner_auth).json()
    assert initial["rows"][0][0]["label"] == "➕ ساخت کاربر"
    assert not {"alerts", "recharge"}.intersection(action["action_id"] for action in initial["catalog"])

    rows = [[{"action_id": "submenu", "label": "مدیریت", "emoji": "📂", "submenu_id": "manage"},
             {"action_id": "whoami", "label": "حساب آزمایشی"}]]
    pages = {"manage": {"title": "سطح اول", "rows": [[
        {"action_id": "submenu", "label": "تأیید", "submenu_id": "detail"}]]},
        "detail": {"title": "سطح دوم", "rows": [[{"action_id": "find", "label": "جستجو"},
                                              {"action_id": "create", "label": "ساخت", "visible": False}]]}}
    body = {"rows": rows, "submenus": pages, "expected_revision": initial["revision"]}
    saved = w.http.put(endpoint, headers=w.owner_auth, json=body)
    assert saved.status_code == 200
    with w.app.state.sessions() as db:
        audit = db.scalar(select(AuditEvent).where(AuditEvent.action == "telegram.panel_settings"))
        assert audit.target_id == w.ba
        assert json.loads(audit.detail) == {"key": f"bot:{w.ba}:menu:isp", "revision": 1}
    assert w.http.put(endpoint, headers=w.owner_auth, json=body).status_code == 409
    w.update(w.ba, 10, "/menu")
    assert w.mock(w.ba).sent[-1]["reply_markup"]["keyboard"] == [["📂 مدیریت", "حساب آزمایشی"]]
    w.update(w.bb, 20, "/start")
    assert w.mock(w.bb).sent[-1]["reply_markup"]["keyboard"][0][0] == "➕ ساخت کاربر"
    w.update(w.ba, 10, "📂 مدیریت")
    assert w.mock(w.ba).sent[-1]["text"] == "سطح اول"
    w.dispatchers.clear()
    w.update(w.ba, 10, data="nav:detail")
    view = w.mock(w.ba).sent[-1]["reply_markup"]["inline_keyboard"]
    assert view[0] == [{"text": "جستجو", "callback_data": "menu:find"}]
    assert view[-1][0]["callback_data"] == "nav:manage"
    w.update(w.ba, 10, data="menu:create")
    assert w.mock(w.ba).answered[-1]["text"] == "اجازهٔ انجام این عملیات را ندارید."
    w.update(w.ba, 10, data="menu:find")
    assert "نام کاربری" in w.mock(w.ba).sent[-1]["text"]
    default = w.http.post(f"{base}/restore-default?bot_id={w.ba}", headers=w.owner_auth).json()
    assert default["rows"] == initial["rows"]
    w.update(w.ba, 10, data="nav:detail")
    assert w.mock(w.ba).answered[-1]["text"] == "اجازهٔ انجام این عملیات را ندارید."
    restored = w.http.post(f"{base}/restore-previous?bot_id={w.ba}", headers=w.owner_auth).json()
    assert restored["revision"] == default["revision"] + 1
    assert restored["submenus"] == saved.json()["submenus"]
    w.update(w.ba, 10, "/start")
    assert w.mock(w.ba).sent[-1]["reply_markup"]["keyboard"] == [["📂 مدیریت", "حساب آزمایشی"]]


def test_invalid_layout_and_template_preview_do_not_apply(tmp_path):
    w = World(tmp_path)
    path = f"/api/telegram/menus/customer?bot_id={w.ba}"
    headers = w.owner_auth
    link = {"action_id": "submenu", "label": "پیوند", "submenu_id": "loop"}
    for rows, pages in (
        ([[{"action_id": "create", "label": "ساخت"}]], {}),
        ([[link]], {}),
        ([[link]], {"loop": {"title": "چرخه", "rows": [[link]]}}),
        ([[{"action_id": "help", "label": "راهنما"}, {"action_id": "customer_help", "label": "کمک"}]], {}),
    ):
        assert w.http.put(path, headers=headers, json={"rows": rows, "submenus": pages}).status_code == 400
    assert w.http.get(path, headers=headers).json()["revision"] == 0
    template = f"/api/telegram/templates/error/preview?bot_id={w.ba}"
    body = {"body": "خطا: {reason}", "values": {"reason": "آزمایش"}}
    assert w.http.post(template, headers=headers, json=body).json()["text"] == "خطا: آزمایش"
    assert w.http.post(template, headers=w.a["auth"], json=body).status_code == 403
    assert w.http.post(template, headers=headers, json={**body, "values": {}}).status_code == 400
    assert panel.render(w.service.for_bot(w.ba), "error", reason="آزمایش") != "خطا: آزمایش"


def test_customer_submenu_is_private_and_authorized_after_refresh(tmp_path):
    w = World(tmp_path)
    ident = w.customer(w.a, "paired-customer")
    path = f"/api/telegram/menus/customer?bot_id={w.ba}"
    rows = [[{"action_id": "submenu", "label": "حساب کاربری", "submenu_id": "self"}]]
    pages = {"self": {"title": "حساب خصوصی", "rows": [[{"action_id": "account", "label": "مشاهده حساب"}]]}}
    assert w.http.put(path, headers=w.owner_auth, json={"rows": rows, "submenus": pages}).status_code == 200
    code = customer.issue(w.service.for_bot(w.ba), ident)["start_parameter"]
    w.update(w.ba, 71, "/start " + code)
    w.update(w.ba, 71, "حساب کاربری")
    assert w.mock(w.ba).sent[-1]["text"] == "حساب خصوصی"
    w.update(w.ba, 71, data="menu:account")
    assert "paired-customer" in w.mock(w.ba).sent[-1]["text"]
    for user, action in ((71, "menu:create"), (72, "menu:account")):
        w.update(w.ba, user, data=action)
        assert w.mock(w.ba).answered[-1]["text"] == "این گزینه در دسترس نیست."
    w.http.post(f"/api/telegram/menus/customer/restore-default?bot_id={w.ba}", headers=w.owner_auth)
    w.update(w.ba, 71, data="nav:self")
    assert w.mock(w.ba).answered[-1]["text"] == "این گزینه در دسترس نیست."


def test_group_selection_checks_isp_and_cancel_revokes_approval(tmp_path):
    w = World(tmp_path)
    w.pair(w.ba, w.a, 10)
    customer_id = w.customer(w.a, "change-group")
    group = w.post("/api/groups", {"reseller_id": w.a["id"], "name": "Other A group",
                                   "services": ["classic_vpn"], "session_cap": 1})["id"]
    w.update(w.ba, 10, data="group:" + customer_id)
    keyboard = w.mock(w.ba).sent[-1]["reply_markup"]["inline_keyboard"]
    assert any(button["callback_data"] == "chggrp:" + group for row in keyboard for button in row)
    w.update(w.ba, 10, data="chggrp:" + w.b["group"])
    assert "اجازهٔ انجام" in w.mock(w.ba).answered[-1]["text"]
    w.update(w.ba, 10, data="chggrp:" + group)
    confirm = w.mock(w.ba).sent[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    w.update(w.ba, 10, "/cancel")
    w.update(w.ba, 10, data=confirm)
    assert "به پایان رسیده" in w.mock(w.ba).answered[-1]["text"]
    with w.app.state.sessions() as db:
        assert db.get(Customer, customer_id).group_id == w.a["group"]
    w.update(w.ba, 10, data="group:" + customer_id)
    w.update(w.ba, 10, data="chggrp:" + group)
    w.update(w.ba, 10, data=w.mock(w.ba).sent[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"])
    with w.app.state.sessions() as db:
        assert db.get(Customer, customer_id).group_id == group


def test_customer_notices_require_current_binding_and_per_bot_opt_in(tmp_path):
    from datetime import timedelta

    w = World(tmp_path)
    expiry = (w.service.clock() + timedelta(days=2)).isoformat()
    own = w.customer(w.a, "customer-notice", expires_at=expiry)
    other = w.customer(w.b, "other-notice", expires_at=expiry)
    for bot, user, ident in ((w.ba, 71, own), (w.bb, 72, other)):
        scoped = w.service.for_bot(bot)
        code = customer.issue(scoped, ident)["start_parameter"]
        w.update(bot, user, "/start " + code)
        assert scoped.notify_once(w.mock(bot)).get("customer_expiring", 0) == 0
    w.post(f"/api/telegram/bots/{w.ba}/preferences", {"kind": "customer_expiring", "enabled": True, "threshold": 3})
    scoped = w.service.for_bot(w.ba)
    assert scoped.notify_once(w.mock(w.ba))["customer_expiring"] == 1
    assert w.mock(w.ba).sent[-1]["chat_id"] == "71"
    assert "customer-notice" in w.mock(w.ba).sent[-1]["text"]
    assert "other-notice" not in w.mock(w.ba).sent[-1]["text"]
    assert scoped.notify_once(w.mock(w.ba)).get("customer_expiring", 0) == 0
    customer.revoke(scoped, own)
    assert scoped.notify_once(w.mock(w.ba)).get("customer_expiring", 0) == 0
    assert w.service.for_bot(w.bb).notify_once(w.mock(w.bb)).get("customer_expiring", 0) == 0


def test_customer_buys_and_chats_with_their_reseller_who_replies_and_invites(tmp_path):
    from ng.telegram.menu_registry import ACTIONS
    w = World(tmp_path)
    own = w.customer(w.a, "buyer")
    w.pair(w.ba, w.a, 10)
    code = customer.issue(w.service.for_bot(w.ba), own)["start_parameter"]
    w.update(w.ba, 71, "/start " + code)
    sent = w.mock(w.ba).sent
    w.update(w.ba, 71, "salam, charge mikhastam")
    to_admin = [m for m in sent if m["chat_id"] in (10, "10")]
    assert "buyer" in to_admin[-1]["text"] and "charge mikhastam" in to_admin[-1]["text"] and "فرستاده شد" in sent[-1]["text"]
    w.update(w.ba, 71, ACTIONS["buy"].label)
    assert any("درخواست خرید" in m["text"] for m in sent if m["chat_id"] in (10, "10"))
    w.update(w.ba, 10, data="rp:" + own)
    w.update(w.ba, 10, "sharj shod")
    assert any(m["chat_id"] in (71, "71") and "sharj shod" in m["text"] for m in sent)            # the reply reaches the customer's own chat
    w.update(w.ba, 10, data="inv:" + own)
    assert "https://t.me/" in sent[-1]["text"] and "?start=customer_" in sent[-1]["text"]
    foreign = w.customer(w.b, "outsider")
    before = len(sent)
    w.update(w.ba, 10, data="rp:" + foreign)                                                       # another ISP's customer: refused
    assert not any("outsider" in m["text"] for m in sent[before:])


def test_reseller_shop_wallet_receipt_and_purchase(tmp_path):
    from ng.telegram import shop
    from ng.telegram.menu_registry import ACTIONS
    from tests.test_telegram_bot import message
    w = World(tmp_path)
    buyer = w.customer(w.a, "shopper")
    w.pair(w.ba, w.a, 10)
    saved = w.post(f"/api/telegram/bots/{w.ba}/shop", {"welcome": "خوش آمدید به فروشگاه A", "card_number": "6037-9911 1234 5678", "card_holder": "Reseller A",
                   "products": [{"title": "یک‌ماهه", "group_id": w.a["group"], "days": 30, "price": 120000}]}, auth=w.a["auth"])
    assert saved["card_number"] == "6037991112345678" and saved["products"][0]["id"] and [g["id"] for g in saved["groups"]] == [w.a["group"]]
    w.post(f"/api/telegram/bots/{w.ba}/shop", {"products": [{"title": "x", "group_id": w.b["group"], "days": 30, "price": 1}]}, auth=w.a["auth"], status=400)   # another ISP's group
    product = saved["products"][0]["id"]
    w.update(w.ba, 71, "/start " + customer.issue(w.service.for_bot(w.ba), buyer)["start_parameter"])
    sent = w.mock(w.ba).sent
    assert "خوش آمدید به فروشگاه A" in sent[-1]["text"]
    w.update(w.ba, 71, ACTIONS["topup"].label)
    assert "6037 9911 1234 5678" in sent[-1]["text"] and "0 تومان" in sent[-1]["text"]
    w.offsets[w.ba] += 1
    photo = message(w.offsets[w.ba], 71, None)
    photo["message"].pop("text", None)
    photo["message"].update(photo=[{"file_id": "small"}, {"file_id": "receipt-file"}], caption="۲۰۰٬۰۰۰")
    w.dispatch(w.ba).handle_update(photo)
    forwarded = [m for m in sent if m.get("method") == "sendPhoto"]
    assert forwarded and forwarded[-1]["chat_id"] in (10, "10") and forwarded[-1]["photo"] == "receipt-file"
    topup = forwarded[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    w.update(w.ba, 10, data=topup)
    w.update(w.ba, 10, data=topup)                                                                  # a second press credits nothing more
    with w.app.state.sessions() as db:
        assert shop.balance(db, buyer) == 200000
    w.update(w.ba, 71, ACTIONS["buy"].label)
    assert sent[-1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"] == "sp:" + product
    w.update(w.ba, 71, data="sb:" + product, chat=71)
    assert "خرید انجام شد" in " ".join(m["text"] for m in sent[-3:])
    with w.app.state.sessions() as db:
        assert shop.balance(db, buyer) == 80000
    w.update(w.ba, 71, data="sb:" + product, chat=71)                                             # 80,000 < 120,000: refused, nothing taken
    with w.app.state.sessions() as db:
        assert shop.balance(db, buyer) == 80000
    w.update(w.ba, 71, ACTIONS["customer_help"].label)
    import re
    assert "آموزش اتصال" in sent[-1]["text"] and not re.search(r"[a-z0-9-]+\.[a-z]{2,}", sent[-1]["text"].replace("help.vipserver.net", ""), re.I)        # no VPN host is named, only the public help site


def test_buttons_carry_telegram_colours():
    from ng.telegram.transport import styled
    out = styled({"inline_keyboard": [[{"text": "✅ خرید با کیف پول", "callback_data": "x"}, {"text": "❌ رد", "callback_data": "y"}, {"text": "⬅️ بازگشت", "callback_data": "z"}]],
                  "keyboard": [["🛒 خرید / تمدید", "👤 حساب من"]]})
    assert [b.get("style") for b in out["inline_keyboard"][0]] == ["success", "danger", None]
    assert [b.get("style") for b in out["keyboard"][0]] == ["success", None]          # only the main actions are coloured
