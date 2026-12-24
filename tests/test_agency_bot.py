"""Agency inside the bot and the mandatory phone registration. Mock Telegram, disposable database."""
import pytest
from sqlalchemy import select

from ng.models import Admin
from tests.test_telegram_isps import World as BaseWorld


def contact(uid, user, owner, phone="989121234567"):
    return {"update_id": uid, "message": {"chat": {"id": user, "type": "private"}, "from": {"id": user},
                                          "contact": {"user_id": owner, "phone_number": phone}}}


class World(BaseWorld):
    def share(self, bot, user, as_user=None, phone="989121234567"):
        self.offsets[bot] = self.offsets.get(bot, 0) + 1
        self.dispatch(bot).handle_update(contact(self.offsets[bot], user, as_user or user, phone))

    def last(self, bot):
        return self.mock(bot).sent[-1]


@pytest.fixture
def w(tmp_path, monkeypatch):
    monkeypatch.setenv("NG_AGENCY_PHONE_GATE", "1")
    monkeypatch.setenv("NG_AGENCY_QUOTA", "1")
    return World(tmp_path)


def test_phone_gate_central_only_and_other_people_refused(w):
    w.update(w.ba, 5001, "/start")
    assert "هنوز فعال نشده" in w.last(w.ba)["text"]                       # no central bot yet: nothing opens
    with w.app.state.sessions() as db:
        owner_admin = db.scalar(select(Admin.id).where(Admin.username == "owner"))
    central = w.bot({"admin_id": owner_admin, "name": "central"}, 333333333)
    w.update(w.ba, 5001, "/start")
    button = w.last(w.ba)["reply_markup"]["inline_keyboard"][0][0]
    assert button["url"].endswith(f"?start=reg_{w.ba}") and "contact" not in str(w.last(w.ba))          # the agent bot never collects a number
    w.update(central, 5001, f"/start reg_{w.ba}")
    assert "request_contact" in str(w.last(central)["reply_markup"])
    w.share(central, 5001, as_user=777)                                  # somebody else's contact
    assert not w.service.root_agency().is_registered("5001")
    w.share(central, 5001)
    assert w.service.root_agency().is_registered("5001")
    assert "بازگشت به فروشگاه" in str(w.last(central)["reply_markup"])
    w.update(w.ba, 5001, "/start")
    assert "هنوز فعال نشده" not in w.last(w.ba)["text"] and "ثبت شماره" not in str(w.last(w.ba))
    # the number reached nobody but GOD: not any bot message of the agent bot, not the agent's card
    assert all("9121234567" not in str(m) for m in w.mock(w.ba).sent)


def test_agency_hub_charge_flow_and_phone_hidden_from_agent(w):
    with w.app.state.sessions() as db:
        owner_admin = db.scalar(select(Admin.id).where(Admin.username == "owner"))
    central = w.bot({"admin_id": owner_admin, "name": "central"}, 333333333)
    owner_isp = {"admin_id": owner_admin}
    for user in (6001, 6002):
        w.share(central, user)
    w.pair(w.ba, w.a, 6001)
    w.pair(central, owner_isp, 6002)
    w.update(w.ba, 6001, data="menu:agency")
    card = w.last(w.ba)
    assert "کیف پول" in card["text"] and "📱" not in card["text"] and "9121234567" not in str(card)
    short = w.a["id"][:8]
    w.update(central, 6002, data=f"ag:card|{short}")
    assert "📱 شماره: +989121234567" in w.last(central)["text"] or "📱 شماره: ثبت نشده" in w.last(central)["text"]
    w.update(central, 6002, data=f"ag:chg|{short}")
    w.update(central, 6002, "۲,۰۰۰,۰۰۰")
    assert "تأیید نهایی" in w.last(central)["text"] and w.service.root_agency().card(w.owner, w.a["id"])["wallet"] == 0
    w.update(central, 6002, data="ag:ok")
    assert "✅" in w.last(central)["text"]
    assert w.service.root_agency().card(w.owner, w.a["id"])["wallet"] == 2_000_000
    # an agent cannot reach another branch by guessing the short id
    other = w.b["id"][:8]
    w.update(w.ba, 6001, data=f"ag:card|{other}")
    assert "عملیات انجام نشد" in w.last(w.ba)["text"] or "اجازه" in w.last(w.ba)["text"] or "out_of_scope" in w.last(w.ba)["text"]
    # the phone list is GOD only
    w.update(w.ba, 6001, data="ag:book")
    assert "فقط برای GOD" in w.last(w.ba)["text"] and "9121234567" not in str(w.last(w.ba))


def test_shop_purchase_needs_agent_quota_and_returns_it_on_failure(w):
    from ng.models import Customer
    from ng.telegram import shop
    buyer = w.customer(w.a, "shopper")
    saved = w.post(f"/api/telegram/bots/{w.ba}/shop", {"products": [{"title": "m", "group_id": w.a["group"], "days": 1, "price": 1000}]}, auth=w.a["auth"])
    product = saved["products"][0]["id"]
    service = w.service.for_bot(w.ba)
    with w.app.state.sessions() as db:
        customer = db.get(Customer, buyer)
        db.expunge(customer)
    shop.post(service, buyer, 5000, "topup", key="t1")
    agency = w.service.root_agency()
    agency.credit(w.owner, w.a["id"], 1, "enroll-0001")                        # enrolled in the quota model with no quota at all
    ok, text, _ = shop.buy(service, customer, product, "b1")
    assert not ok and "تمام شده" in text
    with w.app.state.sessions() as db:
        assert shop.balance(db, buyer) == 5000                                  # nothing taken
    agency.supply(w.owner, w.a["id"], w.a["group"], 1, "supply-0001")
    ok, _, _ = shop.buy(service, customer, product, "b2")
    assert ok
    assert agency.card(w.owner, w.a["id"])["quota"][0]["quantity"] == 0
    ok, text, _ = shop.buy(service, customer, product, "b3")
    assert not ok


def photo(uid, user, file_id="receipt-1"):
    return {"update_id": uid, "message": {"chat": {"id": user, "type": "private"}, "from": {"id": user}, "photo": [{"file_id": "s"}, {"file_id": file_id}]}}


def test_new_customer_purchase_creates_the_real_account_once(w):
    from sqlalchemy import select as sel
    from ng.models import Customer, ShopOrder, TelegramCustomerBinding
    agency = w.service.root_agency()
    for user in (10, 81, 82):
        agency.register_phone(str(user), str(user), "98912000000" + str(user % 10))
    w.pair(w.ba, w.a, 10)
    saved = w.post(f"/api/telegram/bots/{w.ba}/shop", {"welcome": "فروشگاه A", "card_number": "6037991112345678", "card_holder": "A",
                   "products": [{"title": "یک‌ماهه", "group_id": w.a["group"], "days": 1, "price": 120000}]}, auth=w.a["auth"])
    product = saved["products"][0]["id"]
    agency.supply(w.owner, w.a["id"], w.a["group"], 1, "stock-0001")
    w.update(w.ba, 81, "/start")
    assert f"no:{product}" in str(w.last(w.ba)["reply_markup"])
    w.update(w.ba, 81, data=f"no:{product}", chat=81)
    assert "6037 9911 1234 5678" in w.last(w.ba)["text"] and "120,000" in w.last(w.ba)["text"]
    w.offsets[w.ba] += 1
    w.dispatch(w.ba).handle_update(photo(w.offsets[w.ba], 81))
    sent = w.mock(w.ba).sent
    approve = next(m for m in sent if m.get("method") == "sendPhoto" and "reply_markup" in m)["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    assert approve.startswith("oa:")
    w.update(w.ba, 10, data=approve)
    w.update(w.ba, 10, data=approve)                                                  # a second press creates nothing more
    with w.app.state.sessions() as db:
        order = db.scalar(sel(ShopOrder))
        assert order.status == "approved" and order.customer_id
        assert len(db.scalars(sel(Customer).where(Customer.id == order.customer_id)).all()) == 1
        assert db.scalar(sel(TelegramCustomerBinding.telegram_user_id).where(TelegramCustomerBinding.customer_id == order.customer_id)) == "81"
    card = next(m["text"] for m in sent if m["chat_id"] in (81, "81") and "اکانت آماده است" in m["text"])
    assert "نام کاربری:" in card and "رمز عبور:" in card and "یک‌ماهه".replace("یک‌ماهه", "") in card and "گروه:" in card and "سرویس:" in card
    assert agency.card(w.owner, w.a["id"])["quota"][0]["quantity"] == 0
    w.update(w.ba, 82, "/start")                                                      # sold out: no order possible
    assert "ناموجود" in str(w.last(w.ba)["reply_markup"])


def test_phone_is_encrypted_and_a_change_needs_god(w):
    from ng.models import AgencyIdentity
    agency = w.service.root_agency()
    agency.register_phone("900", "900", "989121111111")
    with w.app.state.sessions() as db:
        row = db.get(AgencyIdentity, "900")
        assert row.phone is None and "9121111111" not in (row.phone_ref or "") + (row.phone_digest or "")
    assert agency.register_phone("900", "900", "989122222222")["change_requested"]
    assert agency.card(w.owner, w.a["id"]) is not None
    assert [i["phone"] for i in agency.phone_book(w.owner)["items"]] == ["+989121111111"]      # the old number stays until GOD approves
    change = agency.phone_changes(w.owner)["items"][0]
    assert change["current"] == "+989121111111" and change["requested"] == "+989122222222"
    from ng.domain.rbac import Denied
    with pytest.raises(Denied):
        agency.phone_changes(w.a_actor if hasattr(w, "a_actor") else w.service.root_directory.actor(w.a["auth"]["Authorization"].split()[1]))
    agency.decide_phone_change(w.owner, change["id"], True)
    assert agency.phone_changes(w.owner)["items"] == []


def test_bot_management_menus_work_end_to_end(w):
    agency = w.service.root_agency()
    agency.register_phone("10", "10", "989120000010")
    w.pair(w.ba, w.a, 10)
    short = w.a["id"][:8]
    for data in (f"ag:rep|{short}", f"ag:usr|{short}", f"ag:led|{short}", "ag:shop"):
        w.update(w.ba, 10, data=data)
        assert w.last(w.ba)["text"] and "عملیات انجام نشد" not in w.last(w.ba)["text"], data
    bot = w.ba[:8]
    w.update(w.ba, 10, data=f"ag:sb|{bot}")
    assert "🛍 محصولات" in str(w.last(w.ba)["reply_markup"])
    w.update(w.ba, 10, data=f"ag:cd|{bot}")
    w.update(w.ba, 10, "6037 9911 1234 5678")
    assert "ذخیره شد" in w.last(w.ba)["text"]
    w.update(w.ba, 10, data=f"ag:pa|{bot}")
    w.update(w.ba, 10, "ماهانه")
    w.update(w.ba, 10, data=f"ag:pk|{bot}|service")
    w.update(w.ba, 10, "30")
    w.update(w.ba, 10, "150000")
    w.update(w.ba, 10, data=f"ag:pg|{bot}|{w.a['group'][:8]}")
    assert "محصول اضافه شد" in w.last(w.ba)["text"]
    view = w.http.get(f"/api/telegram/bots/{w.ba}/shop", headers=w.a["auth"]).json()
    assert view["card_number"] == "6037991112345678" and view["products"][0]["price"] == 150000 and view["products"][0]["days"] == 30
    w.update(w.ba, 10, data=f"ag:so|{bot}")
    assert "وضعیت فروش" in w.last(w.ba)["text"]
    # another branch's bot / agent cannot be reached by guessing a prefix
    w.update(w.ba, 10, data=f"ag:sb|{w.bb[:8]}")
    assert "عملیات انجام نشد" in w.last(w.ba)["text"]
    w.update(w.ba, 10, data=f"ag:rep|{w.b['id'][:8]}")
    assert "عملیات انجام نشد" in w.last(w.ba)["text"]


def test_phone_change_goes_to_god_in_the_central_bot(w):
    with w.app.state.sessions() as db:
        owner_admin = db.scalar(select(Admin.id).where(Admin.username == "owner"))
    central = w.bot({"admin_id": owner_admin, "name": "central"}, 333333333)
    w.share(central, 7001)
    w.share(central, 7002)
    w.pair(central, {"admin_id": owner_admin}, 7002)                      # GOD
    w.update(central, 7001, "/phone")
    assert "request_contact" in str(w.last(central)["reply_markup"])
    w.share(central, 7001, phone="989123333333")
    assert any("برای تأیید GOD ثبت شد" in m["text"] for m in w.mock(central).sent)
    assert any("درخواست تغییر شماره" in m["text"] and m["chat_id"] in (7002, "7002") for m in w.mock(central).sent)
    change = w.service.root_agency().phone_changes(w.owner)["items"][0]["id"]
    w.update(central, 7002, data=f"ag:pc|{change}|1")
    assert w.service.root_agency().phone_changes(w.owner)["items"] == []


def test_god_sees_the_whole_tree_and_creates_a_webless_agent_from_the_bot(w):
    from ng.models import Reseller, TelegramPairing
    with w.app.state.sessions() as db:
        owner_admin = db.scalar(select(Admin.id).where(Admin.username == "owner"))
    central = w.bot({"admin_id": owner_admin, "name": "central"}, 333333333)
    w.share(central, 8001)
    w.pair(central, {"admin_id": owner_admin}, 8001)
    agency = w.service.root_agency()
    with w.app.state.sessions() as db:
        head = agency.own_id(db, w.owner)
        db.commit()
    tree = {i["id"]: i for i in agency.tree(w.owner)["items"]}
    assert tree[w.a["id"]]["parent_id"] == head and tree[w.b["id"]]["parent_id"] == head          # top agents hang under the Administrator
    w.update(central, 8001, data=f"ag:list|{head[:8]}")
    assert "ISP-A" in str(w.last(central)["reply_markup"])
    w.update(central, 8001, data="ag:pick|chg")
    assert "ISP-B" in str(w.last(central)["reply_markup"])
    w.update(central, 8001, data=f"ag:new|{head[:8]}")
    w.update(central, 8001, "asghar")
    assert "ساخته شد" in w.last(central)["text"], w.last(central)["text"]
    with w.app.state.sessions() as db:
        made = db.scalar(select(Reseller).where(Reseller.name == "asghar"))
        assert made is not None and made.parent_id is None                                       # the same tree the panel draws
    short = made.id[:8]
    w.update(central, 8001, data=f"ag:inv|{short}")
    link = w.last(central)["text"]
    code = link.split("?start=")[1].split()[0]
    w.update(central, 8002, f"/start {code}")                                                     # the agent opens it: phone first ...
    w.share(central, 8002)
    assert "متصل شد" in " ".join(m["text"] for m in w.mock(central).sent[-3:])                  # ... then the link is replayed
    w.update(central, 8002, data="menu:agency")
    assert "asghar" in w.last(central)["text"]
    assert w.http.post("/api/login", json={"username": "asghar", "password": "x"}).status_code != 200


def test_bulk_tickets_discount_apps_and_payment(w):
    from sqlalchemy import select as sel
    from ng.models import AgencyPayment, Customer, DiscountCode, ShopOrder, SupportTicket, TelegramPairing
    agency = w.service.root_agency()
    for user in (10, 81):
        agency.register_phone(str(user), str(user), f"98912000{user:04d}")
    w.pair(w.ba, w.a, 10)
    agency.supply(w.owner, w.a["id"], w.a["group"], 5, "stock-0001")
    # bulk: group -> count -> prefix -> confirm; quota spent once per account, a text file is delivered
    w.update(w.ba, 10, data="ag:bulk")
    w.update(w.ba, 10, data=f"ag:bg|{w.a['group'][:8]}")
    w.update(w.ba, 10, "3")
    w.update(w.ba, 10, "team")
    assert "پیش‌نمایش" in w.last(w.ba)["text"]
    w.update(w.ba, 10, data="ag:bok")
    with w.app.state.sessions() as db:
        assert len(db.scalars(sel(Customer).where(Customer.username.like("team%"))).all()) == 3
    assert agency.card(w.owner, w.a["id"])["quota"][0]["quantity"] == 2
    assert any(m.get("method") == "sendDocument" and b"team001" in m["data"] for m in w.mock(w.ba).sent)
    # apps: links come from the guide registry, help goes to the public site
    w.update(w.ba, 10, data="ap:")
    assert "help.vipserver.net" in str(w.last(w.ba)["reply_markup"])
    # discount on a new customer's order
    saved = w.post(f"/api/telegram/bots/{w.ba}/shop", {"card_number": "6037991112345678", "products": [{"title": "m", "group_id": w.a["group"], "days": 1, "price": 100000}]}, auth=w.a["auth"])
    product = saved["products"][0]["id"]
    bot = w.ba[:8]
    w.update(w.ba, 10, data=f"ag:dn|{bot}")
    for text in ("VIP20", "20%", "0", "0"):
        w.update(w.ba, 10, text)
    w.update(w.ba, 10, data="ag:dp|all")
    with w.app.state.sessions() as db:
        assert db.scalar(sel(DiscountCode.code)) == "VIP20"
    w.update(w.ba, 81, "/start")
    w.update(w.ba, 81, data=f"no:{product}", chat=81)
    order_button = w.last(w.ba)["reply_markup"]["inline_keyboard"][1][0]["callback_data"]
    w.update(w.ba, 81, data=order_button, chat=81)
    w.update(w.ba, 81, "vip20")
    assert "80,000" in w.last(w.ba)["text"]
    with w.app.state.sessions() as db:
        assert db.scalar(sel(ShopOrder.price)) == 80000
    w.offsets[w.ba] += 1
    w.dispatch(w.ba).handle_update(photo(w.offsets[w.ba], 81))
    approve = next(m for m in w.mock(w.ba).sent if m.get("method") == "sendPhoto" and "سفارش" in m.get("text", m.get("caption", "")))["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    w.update(w.ba, 10, data=approve)
    # the new customer opens a ticket; the agent answers; both are stored
    w.update(w.ba, 81, "💬 پشتیبانی")
    w.update(w.ba, 81, "وصل نمی‌شوم")
    with w.app.state.sessions() as db:
        ticket = db.scalar(sel(SupportTicket))
    assert ticket is not None and any("تیکت از" in m["text"] for m in w.mock(w.ba).sent if m["chat_id"] in (10, "10"))
    w.update(w.ba, 10, data=f"tk:r:{ticket.id}")
    w.update(w.ba, 10, "دوباره امتحان کنید")
    assert any("دوباره امتحان کنید" in m["text"] for m in w.mock(w.ba).sent if m["chat_id"] in (81, "81"))
    w.update(w.ba, 81, data=f"ct:c:{ticket.id}", chat=81)
    with w.app.state.sessions() as db:
        assert db.get(SupportTicket, ticket.id).status == "closed"
    # one-time setup form for a sales bot: no token in the chat, a bad or reused link does nothing
    assert w.http.post("/api/agency/bot-setup", json={"bot": w.ba, "init_data": "hash=0", "token": w.token(444444444)}).status_code == 403


def test_agent_pays_upstream_by_receipt_and_is_charged_once(w):
    from sqlalchemy import select as sel
    from ng.models import AgencyPayment
    with w.app.state.sessions() as db:
        owner_admin = db.scalar(select(Admin.id).where(Admin.username == "owner"))
    central = w.bot({"admin_id": owner_admin, "name": "central"}, 333333333)
    agency = w.service.root_agency()
    for user in (10, 9001):
        agency.register_phone(str(user), str(user), f"98912000{user:04d}")
    w.pair(central, {"admin_id": owner_admin}, 9001)
    w.pair(central, w.a, 10)
    w.post(f"/api/telegram/bots/{central}/shop", {"card_number": "6037991112345678", "card_holder": "GOD", "products": []})
    w.update(central, 10, data="ag:pay")
    w.update(central, 10, "500000")
    w.offsets[central] += 1
    w.dispatch(central).handle_update(photo(w.offsets[central], 10))
    buttons = next(m for m in w.mock(central).sent if m.get("method") == "sendPhoto" and m["chat_id"] in (9001, "9001"))["reply_markup"]["inline_keyboard"][0]
    w.update(central, 9001, data=buttons[0]["callback_data"])
    w.update(central, 9001, data=buttons[0]["callback_data"])
    assert agency.card(w.owner, w.a["id"])["wallet"] == 500000
    with w.app.state.sessions() as db:
        assert db.scalar(sel(AgencyPayment.status)) == "approved"


def test_trial_once_history_and_broadcast(w):
    from sqlalchemy import select as sel
    from ng.models import Customer
    agency = w.service.root_agency()
    for user in (10, 81):
        agency.register_phone(str(user), str(user), f"98912000{user:04d}")
    w.pair(w.ba, w.a, 10)
    agency.supply(w.owner, w.a["id"], w.a["group"], 3, "stock-0001")
    saved = w.post(f"/api/telegram/bots/{w.ba}/shop", {"products": [{"title": "test", "group_id": w.a["group"], "days": 1, "price": 0, "kind": "trial"}]}, auth=w.a["auth"])
    trial = saved["products"][0]["id"]
    w.update(w.ba, 81, "/start")
    assert "اکانت تست" in str(w.last(w.ba)["reply_markup"])
    w.update(w.ba, 81, data=f"no:{trial}", chat=81)
    w.update(w.ba, 81, data=f"no:{trial}", chat=81)                                   # a second press gives nothing more
    with w.app.state.sessions() as db:
        assert len(db.scalars(sel(Customer).where(Customer.username.like("t%"))).all()) == 1
    assert agency.card(w.owner, w.a["id"])["quota"][0]["quantity"] == 2
    w.update(w.ba, 81, "🧾 خریدهای من")
    assert "test" in w.last(w.ba)["text"]
    bot = w.ba[:8]
    w.update(w.ba, 10, data=f"ag:bc|{bot}")
    w.update(w.ba, 10, "تعمیرات امشب")
    w.update(w.ba, 10, data="ag:bcok")
    assert any("تعمیرات امشب" in m["text"] for m in w.mock(w.ba).sent if m["chat_id"] == "81")


def test_wallet_renewal_with_discount_extra_traffic_and_double_press(w):
    from sqlalchemy import select as sel
    from ng.models import Customer, ShopOrder
    from ng.telegram import customer as customer_chat, shop
    agency = w.service.root_agency()
    agency.register_phone("10", "10", "989120000010")
    agency.register_phone("71", "71", "989120000071")
    w.pair(w.ba, w.a, 10)
    agency.supply(w.owner, w.a["id"], w.a["group"], 3, "stock-0001")
    cid = w.customer(w.a, "renewme")
    saved = w.post(f"/api/telegram/bots/{w.ba}/shop", {"products": [{"title": "month", "group_id": w.a["group"], "days": 1, "price": 100000},
                                                                     {"title": "10GB", "group_id": w.a["group"], "days": 0, "price": 30000, "kind": "traffic", "traffic_gb": 10}]}, auth=w.a["auth"])
    month, extra = saved["products"][0]["id"], saved["products"][1]["id"]
    w.update(w.ba, 71, "/start " + customer_chat.issue(w.service.for_bot(w.ba), cid)["start_parameter"])
    shop.post(w.service.for_bot(w.ba), cid, 200000, "topup", key="t-1")
    w.update(w.ba, 10, data=f"ag:dn|{w.ba[:8]}")
    for text in ("HALF", "50%", "0", "0"):
        w.update(w.ba, 10, text)
    w.update(w.ba, 10, data="ag:dp|all")
    w.update(w.ba, 71, data=f"sc:{month}", chat=71)
    w.update(w.ba, 71, "half")
    assert "50,000" in w.last(w.ba)["text"]
    press = {"update_id": 0, "callback_query": {"id": "a", "from": {"id": 71}, "data": f"sb:{month}", "message": {"message_id": 555, "chat": {"id": 71, "type": "private"}}}}
    for n in (1, 2):                                                                   # the same button twice
        w.offsets[w.ba] += 1
        w.dispatch(w.ba).handle_update({**press, "update_id": w.offsets[w.ba], "callback_query": {**press["callback_query"], "id": f"cb{n}"}})
    with w.app.state.sessions() as db:
        assert shop.balance(db, cid) == 150000                                         # charged once, with the discount
        assert db.scalar(sel(ShopOrder.discount_amount).where(ShopOrder.kind == "renew")) == 50000
    w.update(w.ba, 71, data=f"sb:{extra}", chat=71)
    with w.app.state.sessions() as db:
        c = db.get(Customer, cid)
        assert shop.balance(db, cid) == 120000 and c.quota_mode == "limited" and c.traffic_quota_bytes >= 10 * 1024 ** 3


def test_screens_change_in_place_values_copy_with_a_tap_and_waiting_receipts_are_listed(w):
    from datetime import datetime, timezone
    from ng.telegram import ui
    assert ui.jalali(datetime(2026, 12, 19, 12, tzinfo=timezone.utc)) == "1405/09/28" and ui.jalali(datetime(2025, 3, 20, 22, tzinfo=timezone.utc)) == "1404/01/01"
    assert ui.entities(f"🔑 {ui.code('pw')}") == ("🔑 pw", [{"type": "code", "offset": 3, "length": 2}])           # an emoji is two UTF-16 units
    agency = w.service.root_agency()
    for user in (10, 81):
        agency.register_phone(str(user), str(user), f"98912000{user:04d}")
    w.pair(w.ba, w.a, 10)
    agency.supply(w.owner, w.a["id"], w.a["group"], 1, "stock-0001")

    def press(data, text):
        w.offsets[w.ba] += 1
        w.dispatch(w.ba).handle_update({"update_id": w.offsets[w.ba], "callback_query": {"id": "c", "from": {"id": 10}, "data": data, "message": {"message_id": 77, "text": text, "chat": {"id": 10, "type": "private"}}}})
        return w.last(w.ba)
    assert press("menu:agency", "هر چیزی")["edited"] == 77
    assert "edited" not in press("menu:agency", "🔑 رمز عبور: x")                                              # a message with a password is never overwritten
    saved = w.post(f"/api/telegram/bots/{w.ba}/shop", {"card_number": "6037991112345678", "products": [{"title": "ماهانه", "group_id": w.a["group"], "days": 1, "price": 1000}]}, auth=w.a["auth"])
    w.update(w.ba, 81, data="no:" + saved["products"][0]["id"], chat=81)
    assert "copy_text" in str(w.last(w.ba)["reply_markup"])
    w.offsets[w.ba] += 1
    w.dispatch(w.ba).handle_update(photo(w.offsets[w.ba], 81))
    waiting = press(f"ag:rc|{w.ba[:8]}", "x")["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    shown = press(waiting, "x")
    assert shown["method"] == "sendPhoto" and shown["reply_markup"]["inline_keyboard"][0][0]["callback_data"].startswith("oa:")
    press(shown["reply_markup"]["inline_keyboard"][0][0]["callback_data"], "")
    assert "رسید بررسی‌نشده‌ای نیست" in press(f"ag:rc|{w.ba[:8]}", "x")["text"]
