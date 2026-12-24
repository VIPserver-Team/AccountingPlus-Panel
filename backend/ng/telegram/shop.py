"""The reseller's shop in the reseller's own bot: a welcome text, a card number for card-to-card payments, the reseller's own products and prices,
and each customer's wallet (toman) with that reseller.

* Products are the reseller's: a group the bot's ISP may sell, a number of days and the reseller's own price. A customer sees only these.
* A customer tops the wallet up by sending the card-to-card receipt (a photo, the amount in its caption); the reseller approves or rejects it.
* A purchase debits the wallet first and then renews (and, when the product is another group, moves) the customer as the bot's owner, exactly as
  the reseller's own Renew would; if that fails the debit is reversed by a refund row. The ledger is append-only.
"""
import re
import uuid

from sqlalchemy import func, select

from ng.domain.rbac import Denied
from ng.models import Admin, Customer, CustomerTopup, CustomerWalletEntry, ShopOrder, TelegramBot, TelegramCustomerBinding
from ng.telegram import panel, ui
from ng.telegram.legacy import _inline

DEFAULT = {"welcome": "", "card_number": "", "card_holder": "", "products": []}
MAX_PRODUCTS = 50
MAX_AMOUNT = 1_000_000_000
PERSIAN = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")

CUSTOMER_HELP = ("📚 آموزش اتصال\n\n"
                 "۱. برنامهٔ VPN-Plus را نصب کنید و از «🔗 اشتراک» یا لینکی که نماینده می‌دهد وارد شوید؛ فهرست سرویس‌ها خودکار می‌آید.\n"
                 "۲. WireGuard: فایل کانفیگ را از نماینده بگیرید و در برنامهٔ WireGuard «Import from file» را بزنید.\n"
                 "۳. پروکسی (V2Ray): لینک اشتراک را کپی کنید و در v2rayNG یا Streisand «Import from clipboard» را بزنید.\n"
                 "۴. VPN کلاسیک: در برنامهٔ VPN-Plus سرویس را انتخاب و «اتصال» را بزنید.\n\n"
                 "📘 راهنمای کامل: https://help.vipserver.net\n\n"
                 "اگر وصل نشد، از «💬 پشتیبانی» به نماینده پیام دهید.")       # no host or subdomain is ever printed here, so a tutorial cannot get them filtered


def settings(service, bot_id=None) -> dict:
    return {**DEFAULT, **panel.read(service, panel.setting_key("shop", bot_id or service.bot_id), {})}


def clean(body: dict, groups: dict) -> dict:
    """The validated shop settings from the panel. `groups`: id -> name of the groups this bot's ISP may sell."""
    welcome = str(body.get("welcome") or "").strip()
    if len(welcome) > 1000:
        raise ValueError("shop_welcome_too_long")
    card = re.sub(r"[\s-]", "", str(body.get("card_number") or "").translate(PERSIAN)).upper()
    if card and not (re.fullmatch(r"\d{16}", card) or re.fullmatch(r"IR\d{24}", card)):
        raise ValueError("shop_card_number")
    holder = str(body.get("card_holder") or "").strip()
    if len(holder) > 64:
        raise ValueError("shop_card_holder")
    products = []
    for item in (body.get("products") or [])[:MAX_PRODUCTS + 1]:
        title, group, days, price = str(item.get("title") or "").strip(), str(item.get("group_id") or ""), int(item.get("days") or 0), int(item.get("price") or 0)
        if not 1 <= len(title) <= 64 or group not in groups or not 0 <= days <= 3650 or not 0 <= price <= MAX_AMOUNT or (days == 0 and item.get("kind") != "traffic"):
            raise ValueError("shop_product")
        kind, gb = str(item.get("kind") or "service"), int(item.get("traffic_gb") or 0)
        if kind not in {"service", "traffic", "time", "trial"} or (kind == "trial" and price != 0) or (kind == "traffic" and not 1 <= gb <= 100000):
            raise ValueError("shop_product")
        products.append({"id": str(item.get("id") or uuid.uuid4().hex[:8])[:8], "title": title, "group_id": group, "days": days, "price": price,
                         "kind": kind, "traffic_gb": gb if kind == "traffic" else 0})
    if len(products) > MAX_PRODUCTS:
        raise ValueError("shop_too_many_products")
    return {"welcome": welcome, "card_number": card, "card_holder": holder, "products": products}


# -- the customer's wallet ------------------------------------------------------------------------------------------------------------

def balance(db, customer_id) -> int:
    return int(db.scalar(select(func.coalesce(func.sum(CustomerWalletEntry.delta), 0)).where(CustomerWalletEntry.customer_id == customer_id)) or 0)


def post(service, customer_id, delta, kind, *, memo="", key=None, actor_id=None) -> int:
    """One ledger row; the new balance. A repeated key changes nothing. A debit never takes the balance below zero."""
    with service.sessions() as db:
        db.get(Customer, customer_id, with_for_update=True)                  # one writer per customer wallet
        if key and db.scalar(select(CustomerWalletEntry.id).where(CustomerWalletEntry.customer_id == customer_id, CustomerWalletEntry.idempotency_key == key)):
            return balance(db, customer_id)
        after = balance(db, customer_id) + int(delta)
        if after < 0:
            raise ValueError("insufficient_funds")
        db.add(CustomerWalletEntry(id=str(uuid.uuid4()), customer_id=customer_id, delta=int(delta), balance_after=after, kind=kind,
                                   memo=memo[:200], idempotency_key=key, actor_id=actor_id, created_at=service.clock()))
        db.commit()
        return after


def toman(value) -> str:
    return f"{int(value):,} تومان"


# -- customer side ---------------------------------------------------------------------------------------------------------------------

def paired_customer(service, user):
    from ng.telegram.customer import _current
    with service.sessions() as db:
        row = db.scalar(select(TelegramCustomerBinding).where(TelegramCustomerBinding.bot_id == service.bot_id,
                                                             TelegramCustomerBinding.telegram_user_id == str(user)))
        customer = _current(service, db, row, db.get(TelegramBot, service.bot_id))
        if customer is not None:
            db.expunge(customer)
        return customer


def _products(service, customer):
    """The reseller's products this customer may buy: groups the bot's ISP still sells (a trial is only for someone with no account yet)."""
    owner = _owner(service)
    with service.sessions() as db:
        bot = db.get(TelegramBot, service.bot_id)
        isp = bot.isp_id or customer.reseller_id
    allowed = {g["id"] for g in service.directory.list_groups(owner) if not isp or isp in g["isp_ids"]}
    return [p for p in settings(service)["products"] if p["group_id"] in allowed and p.get("kind") != "trial"]


def _owner(service):
    with service.sessions() as db:
        bot = db.get(TelegramBot, service.bot_id)
        owner = db.get(Admin, bot.owner_admin_id)
        if owner is None or not service.root_directory._admin_enabled(db, owner):
            raise Denied("telegram_owner_inactive")
        owner.is_god = service.root_directory._holds_god(db, owner)
        db.expunge(owner)
        return owner


def shop_menu(service, customer):
    """(text, markup) for 🛒: the products with prices, or None when the reseller has not set any (the caller then sends a plain request)."""
    products = _products(service, customer)
    if not products:
        return None
    with service.sessions() as db:
        money = balance(db, customer.id)
    rows = [[{"text": f"📦 {p['title']} — {toman(p['price'])}", "callback_data": "sp:" + p["id"]}] for p in products]
    rows.append([{"text": "💳 شارژ کیف پول", "callback_data": "sw:"}])
    return f"🛒 محصولات\nموجودی کیف پول شما: {toman(money)}\nیکی را انتخاب کنید:", _inline(rows)


def wallet_text(service, customer) -> str:
    shop = settings(service)
    with service.sessions() as db:
        money = balance(db, customer.id)
    if not shop["card_number"]:
        return f"💳 موجودی کیف پول: {toman(money)}\nنماینده هنوز شماره کارت ثبت نکرده است؛ از «💬 پشتیبانی» بپرسید."
    card = " ".join(shop["card_number"][i:i + 4] for i in range(0, len(shop["card_number"]), 4))
    return (f"💳 کیف پول\n{ui.LINE}\n💰 موجودی: {toman(money)}\n\nبرای شارژ، مبلغ را کارت‌به‌کارت کنید به:\n{ui.code(card)}\n"
            + (f"به نام: {shop['card_holder']}\n" if shop["card_holder"] else "")
            + "\nسپس عکس رسید را همین‌جا بفرستید و مبلغ (تومان) را در توضیح عکس بنویسید. پس از تأیید نماینده، کیف پول شما شارژ می‌شود.")


def await_code(service, user, product_id):
    panel.write(service, panel.setting_key(f"code:{user}", service.bot_id), {"product": product_id, "await": True})


def pending_code(service, user, product_id):
    value = panel.read(service, panel.setting_key(f"code:{user}", service.bot_id), {})
    return value.get("code") if value.get("product") == product_id and not value.get("await") else None


def take_code(service, user, text) -> str | None:
    """A paired customer typed a discount code for a renewal / extra product: check it now and remember it for that product. None = nothing was awaited."""
    key = panel.setting_key(f"code:{user}", service.bot_id)
    value = panel.read(service, key, {})
    if not value.get("await"):
        return None
    customer = paired_customer(service, user)
    product = next((p for p in _products(service, customer) if p["id"] == value.get("product")), None) if customer else None
    if product is None:
        panel.write(service, key, {})
        return "این محصول دیگر در دسترس نیست."
    from ng.agency import extras
    with service.sessions() as db:
        bot = db.get(TelegramBot, service.bot_id)
        try:
            _row, off = extras.apply_code(db, bot.isp_id or customer.reseller_id, text, product["id"], str(user), int(product["price"]), service.clock())
        except ValueError:
            panel.write(service, key, {})
            return "کد تخفیف معتبر نیست."
    panel.write(service, key, {"product": product["id"], "code": text.strip().upper()})
    return f"✅ کد اعمال شد. قیمت: {toman(product['price'])} ← {toman(product['price'] - off)}\nحالا «خرید با کیف پول» را بزنید."


def wallet_buttons(service):
    card = settings(service)["card_number"]
    return _inline(([[{"text": "📋 کپی شماره کارت", "copy_text": {"text": card}}]] if card else []) + [[{"text": "🛒 فروشگاه", "callback_data": "sh:"}]])


def product_view(service, customer, product_id):
    product = next((p for p in _products(service, customer) if p["id"] == product_id), None)
    if product is None:
        return "این محصول دیگر در دسترس نیست.", None
    with service.sessions() as db:
        money = balance(db, customer.id)
    gives = f"📶 حجم: {product['traffic_gb']} گیگابایت اضافه" if product.get("kind") == "traffic" else f"⏳ مدت: {product['days']} روز"
    text = f"📦 {product['title']}\n{ui.LINE}\n{gives}\n💰 قیمت: {toman(product['price'])}\n💳 موجودی شما: {toman(money)}"
    if money >= product["price"]:
        return text, _inline([[{"text": "✅ خرید با کیف پول", "callback_data": "sb:" + product["id"]}], [{"text": "🎟 کد تخفیف", "callback_data": "sc:" + product["id"]}],
                              [{"text": "⬅️ بازگشت", "callback_data": "sh:"}]])
    return text + "\n\nموجودی کافی نیست.", _inline([[{"text": "💳 شارژ کیف پول", "callback_data": "sw:"}], [{"text": "⬅️ بازگشت", "callback_data": "sh:"}]])


def buy(service, customer, product_id, key, code=None) -> tuple[bool, str, dict | None]:
    """A wallet purchase by a paired customer: renewal (moving the group when the product is another one), extra traffic or extra time, as the bot's owner; a failure refunds.
    A discount code (the seller's own) lowers what THIS customer pays; the agent's quota and wholesale prices are untouched. Each purchase leaves a shop_orders row."""
    product = next((p for p in _products(service, customer) if p["id"] == product_id), None)
    if product is None:
        return False, "این محصول دیگر در دسترس نیست.", None
    product, discount_id, off = dict(product), None, 0
    if code:
        from ng.agency import extras
        with service.sessions() as db:
            bot = db.get(TelegramBot, service.bot_id)
            try:
                row, off = extras.apply_code(db, bot.isp_id or customer.reseller_id, code, product["id"], str(customer_chat(service, customer.id) or ""), int(product["price"]), service.clock())
                discount_id = row.id
            except ValueError:
                return False, "کد تخفیف دیگر معتبر نیست.", product
        product["price"] = int(product["price"]) - off
    with service.sessions() as db:                                              # one press, one purchase
        posted = set(db.scalars(select(CustomerWalletEntry.idempotency_key).where(CustomerWalletEntry.customer_id == customer.id, CustomerWalletEntry.idempotency_key.is_not(None))).all())
        base, attempt = key, 0
        while "refund:" + key in posted:                                        # that attempt failed and was refunded: pressing again is a new, paid attempt
            attempt += 1
            key = f"{base}:r{attempt}"
        if "buy:" + key in posted and db.get(ShopOrder, _order_id(service, key)) is not None:
            return False, "این خرید قبلاً انجام شده است. برای خرید دوباره، محصول را از فروشگاه انتخاب کنید.", product
    ok, text, product = (_buy_extra if product.get("kind", "service") in {"traffic", "time"} else _buy)(service, customer, product, key)
    if ok:
        _record(service, customer, product, key, discount_id, off)
        panel.write(service, panel.setting_key(f"code:{customer_chat(service, customer.id)}", service.bot_id), {})
    return ok, text, product


def _order_id(service, key) -> str:
    return uuid.uuid5(uuid.NAMESPACE_OID, f"wallet:{service.bot_id}:{key}").hex


def _record(service, customer, product, key, discount_id, off):
    from sqlalchemy.exc import IntegrityError
    with service.sessions() as db:
        bot = db.get(TelegramBot, service.bot_id)
        kind = product.get("kind", "service")
        db.add(ShopOrder(id=_order_id(service, key), bot_id=service.bot_id, telegram_user_id=str(customer_chat(service, customer.id) or ""),
                         customer_id=customer.id, seller_id=bot.isp_id or customer.reseller_id, kind="renew" if kind == "service" else kind, product_id=product["id"],
                         title=product["title"], group_id=product["group_id"], days=product.get("days", 0), traffic_gb=product.get("traffic_gb", 0), price=int(product["price"]),
                         status="approved", discount_id=discount_id, discount_amount=off, created_at=service.clock(), decided_at=service.clock()))
        try:
            db.commit()
        except IntegrityError:                           # the same purchase replayed: already recorded
            db.rollback()


def _buy(service, customer, product, key):
    try:
        post(service, customer.id, -product["price"], "purchase", memo=product["title"], key="buy:" + key)
    except ValueError:
        return False, "موجودی کیف پول کافی نیست.", product
    owner = _owner(service)
    try:
        service.directory.update_customer(owner, customer.id, renew_seconds=product["days"] * 86400, idempotency_key="shop:" + key,           # one change: the move and the renewal together
                                          group_id=product["group_id"] if product["group_id"] != customer.group_id else None)
    except Exception as exc:     # the renewal did not happen (the agent's quota is spent inside it, so nothing is left to return): the money goes back
        post(service, customer.id, product["price"], "refund", memo=product["title"], key="refund:" + key)
        if str(exc) == "insufficient_quota":
            return False, "موجودی اکانت این گروه نزد نماینده تمام شده است؛ مبلغ به کیف پول شما برگشت.", product
        return False, "خرید انجام نشد و مبلغ به کیف پول شما برگشت. از «💬 پشتیبانی» بپرسید.", product
    with service.sessions() as db:
        money = balance(db, customer.id)
    return True, f"✅ خرید انجام شد: {product['title']} ({product['days']} روز).\nموجودی کیف پول: {toman(money)}", product


def receipt(service, customer, file_id, caption):
    """A card-to-card receipt: (text for the customer, topup id or None)."""
    digits = re.sub(r"[^\d]", "", (caption or "").translate(PERSIAN))
    amount = int(digits) if digits else 0
    if not 1000 <= amount <= MAX_AMOUNT:
        return "مبلغ واریزی (تومان) را در توضیح همان عکس رسید بنویسید و دوباره بفرستید.", None
    ident = uuid.uuid4().hex
    with service.sessions() as db:
        db.add(CustomerTopup(id=ident, bot_id=service.bot_id, customer_id=customer.id, amount=amount, file_id=file_id[:256], created_at=service.clock()))
        db.commit()
    return f"🧾 رسید {toman(amount)} برای نماینده فرستاده شد. پس از تأیید، کیف پول شما شارژ می‌شود.", ident


# -- reseller side ---------------------------------------------------------------------------------------------------------------------

def decide(service, actor, topup_id, approve) -> tuple[dict, int | None]:
    """Approve (credit) or reject one pending receipt, inside the administrator's scope. (topup as dict, new balance or None)."""
    service.directory._require(actor, "customers.renew")
    with service.sessions() as db:
        row = db.get(CustomerTopup, topup_id, with_for_update=True)
        if row is None or row.bot_id != service.bot_id:
            raise ValueError("topup_missing")
        service.directory.customer_record(actor, row.customer_id)          # scope, or Denied
        unpaid = row.status == "approved" and db.scalar(select(CustomerWalletEntry.id).where(CustomerWalletEntry.customer_id == row.customer_id,
                                                                                            CustomerWalletEntry.idempotency_key == "topup:" + topup_id)) is None
        if row.status != "pending" and not (approve and unpaid):                 # approved but interrupted before the wallet moved: approving again finishes it
            raise ValueError("topup_already_decided")
        row.status, row.decided_by, row.decided_at = ("approved" if approve else "rejected"), actor.id, service.clock()
        data = {"id": row.id, "customer_id": row.customer_id, "amount": int(row.amount), "status": row.status}
        db.commit()
    after = post(service, data["customer_id"], data["amount"], "topup", memo="card receipt", key="topup:" + topup_id, actor_id=actor.id) if approve else None
    return data, after


def credit(service, actor, customer_id, amount) -> int:
    """A reseller's own credit of a customer's wallet (cash, a payment outside the bot)."""
    service.directory._require(actor, "customers.renew")
    service.directory.customer_record(actor, customer_id)
    if not 1000 <= amount <= MAX_AMOUNT:
        raise ValueError("amount_invalid")
    return post(service, customer_id, amount, "adjust", memo="reseller credit", key=None, actor_id=actor.id)


def customer_chat(service, customer_id):
    with service.sessions() as db:
        row = db.get(TelegramCustomerBinding, (service.bot_id, customer_id))
        return row.telegram_user_id if row is not None else None


def _buy_extra(service, customer, product, key):  # noqa: D401
    """Extra traffic or extra time for an existing customer, paid from the customer wallet (no new account, so no quota is spent). A failure refunds."""
    try:
        post(service, customer.id, -product["price"], "purchase", memo=product["title"], key="buy:" + key)
    except ValueError:
        return False, "موجودی کیف پول کافی نیست.", product
    owner = _owner(service)
    try:
        if product["kind"] == "traffic":
            record = service.directory.customer_record(owner, customer.id)
            current = int(record.get("effective_quota_bytes") or record.get("traffic_quota_bytes") or 0)
            service.directory.update_customer(owner, customer.id, quota_mode="limited", traffic_quota_bytes=current + product["traffic_gb"] * 1024 ** 3, idempotency_key="shop:" + key,
                                              paid_volume=True)
        else:
            service.directory.update_customer(owner, customer.id, renew_seconds=product["days"] * 86400, idempotency_key="shop:" + key)
    except Exception:            # nothing changed (the agent's quota is spent in the same transaction): the money goes back
        post(service, customer.id, product["price"], "refund", memo=product["title"], key="refund:" + key)
        return False, "خرید انجام نشد و مبلغ به کیف پول شما برگشت.", product
    with service.sessions() as db:
        money = balance(db, customer.id)
    return True, f"✅ خرید انجام شد: {product['title']}.\nموجودی کیف پول: {toman(money)}", product
