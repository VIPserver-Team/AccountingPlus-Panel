"""Private customer self-service with deliberate, one-time account pairing."""
from datetime import timedelta
from secrets import token_urlsafe
from urllib.parse import urlsplit

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from ng.business.services import effective_protocols
from ng.clientapi.service import digest
from ng.domain.admission import evaluate_customer, policy_fields
from ng.domain.rbac import Denied
from ng.models import Admin, ClientSubscription, Customer, Group, TelegramBinding, TelegramBot, TelegramCustomerBinding
from ng.telegram import panel, shop, ui
from ng.telegram.legacy import _inline, _reply_keyboard, button_text
from ng.telegram.menu_registry import action_for
from ng.timeutil import aware

LABELS = {"account": "👤 حساب من", "services": "📦 سرویس‌های من", "subscription": "🔗 اشتراک", "help": "📚 راهنمای اتصال"}


def in_scope(service, db, bot, customer):
    if customer is None or customer.status in {"archived", "deleting"} or bot is None or not bot.enabled or not bot.verified_at:
        return False
    owner = db.get(Admin, bot.owner_admin_id)
    if owner is None or not service.root_directory._admin_enabled(db, owner):
        return False
    try:
        service.directory._demand_customer(db, owner, customer, "customers.read")
    except Denied:
        return False
    return True


def issue(service, customer_id, minutes=10):
    code = token_urlsafe(24)
    expires = service.clock() + timedelta(minutes=minutes)
    try:
        with service.sessions() as db:
            bot = db.get(TelegramBot, service.bot_id)
            customer = db.get(Customer, customer_id, with_for_update=True)
            if not in_scope(service, db, bot, customer):
                raise Denied("out_of_scope")
            row = db.get(TelegramCustomerBinding, (bot.id, customer_id), with_for_update=True)
            if row is None:
                row = TelegramCustomerBinding(bot_id=bot.id, customer_id=customer_id)
                db.add(row)
            version = digest(customer.password_hash)
            if row.credential_version != version:
                row.telegram_user_id = row.bound_until = None
            row.credential_version = version
            row.code_hash, row.code_until = digest(code), expires
            username = bot.username
            db.commit()
    except IntegrityError:
        raise ValueError("telegram_pairing_retry") from None
    return {"bot_username": username, "start_parameter": "customer_" + code, "expires_at": expires.isoformat()}


def consume(service, code, user):
    try:
        with service.sessions() as db:
            row = db.scalar(select(TelegramCustomerBinding).where(
                TelegramCustomerBinding.bot_id == service.bot_id, TelegramCustomerBinding.code_hash == digest(code)
            ).with_for_update())
            if row is None or row.code_until is None or aware(row.code_until) <= service.clock():
                return False
            bot = db.get(TelegramBot, service.bot_id)
            customer = db.get(Customer, row.customer_id)
            if not in_scope(service, db, bot, customer) or row.credential_version != digest(customer.password_hash):
                return False
            claimed = db.execute(update(TelegramCustomerBinding).where(
                TelegramCustomerBinding.bot_id == service.bot_id,
                TelegramCustomerBinding.customer_id == row.customer_id,
                TelegramCustomerBinding.code_hash == digest(code),
            ).values(code_hash=None, code_until=None, telegram_user_id=user,
                     bound_until=service.clock() + timedelta(days=30))).rowcount
            if claimed != 1:
                return False
            db.commit()
    except IntegrityError:
        return False
    return True


def revoke(service, customer_id):
    with service.sessions() as db:
        db.execute(delete(TelegramCustomerBinding).where(
            TelegramCustomerBinding.bot_id == service.bot_id, TelegramCustomerBinding.customer_id == customer_id))
        db.commit()


def _current(service, db, row, bot):
    if row is None or row.bound_until is None or aware(row.bound_until) <= service.clock():
        return None
    customer = db.get(Customer, row.customer_id)
    if in_scope(service, db, bot, customer) and row.credential_version == digest(customer.password_hash):
        return customer
    return None


def _admission(service, db, customer, group):
    if group is None:
        return None, None
    policy = evaluate_customer(db, customer, group, service.clock(), check_online_cap=False,
                               check_protocol=False, check_usage_unverified=False)
    fields = policy_fields(policy, customer, group, db)
    allowance = fields["allowance_bytes"]
    return policy.expires_at, max(0, allowance - fields["used_bytes"]) if allowance is not None else None


def notifications(service, transport, bot, prefs, now):
    """Deliver only account status notices to current customer bindings."""
    enabled = {kind for kind in ("customer_expiring", "customer_expired", "customer_low_quota") if prefs[kind]}
    if not enabled:
        return {}
    cursor = ""
    counts = {}
    while not service._notification_stopping() and service.operational():
        with service.sessions() as db:
            ids = list(db.scalars(select(TelegramCustomerBinding.customer_id).where(
                TelegramCustomerBinding.bot_id == bot.id, TelegramCustomerBinding.bound_until > now,
                TelegramCustomerBinding.customer_id > cursor,
            ).order_by(TelegramCustomerBinding.customer_id).limit(100)))
        if not ids:
            break
        for ident in ids:
            if service._notification_stopping() or not service.operational():
                return counts
            with service.sessions() as db:
                bound = db.get(TelegramCustomerBinding, (bot.id, ident))
                customer = _current(service, db, bound, db.get(TelegramBot, bot.id))
                if customer is None or customer.status != "active":
                    continue
                chat_id = bound.telegram_user_id
                # An operator chat is never repurposed as a customer recipient.
                if db.scalar(select(TelegramBinding.id).where(TelegramBinding.bot_id == bot.id,
                        TelegramBinding.telegram_user_id == chat_id)) is not None:
                    continue
                expiry, remaining = _admission(service, db, customer, db.get(Group, customer.group_id))
                username, version = customer.username, bound.credential_version
            days = prefs["thresholds"]["customer_expiring"]
            threshold = prefs["thresholds"]["customer_low_quota"]
            notices = {}
            if expiry and expiry <= now:
                notices["customer_expired"] = ("expired", {"names": username})
            elif expiry and expiry <= now + timedelta(days=days):
                notices["customer_expiring"] = ("expiring", {"count": 1, "days": days, "names": username, "more": ""})
            if remaining is not None and remaining <= threshold * (1 << 20):
                notices["customer_low_quota"] = ("low_quota", {"username": username, "remaining_mb": remaining // (1 << 20)})
            for kind, (template, values) in notices.items():
                if kind not in enabled:
                    continue
                service._notification_chat = chat_id
                body = panel.render(service, template, **values)
                if service._deliver_notice(transport, chat_id, body, (bot.owner_admin_id, kind, ident + version), now):
                    counts[kind] = counts.get(kind, 0) + 1
        cursor = ids[-1]
    return counts


def answer(service, user, text, *, callback=False, relay=None):
    with service.sessions() as db:
        row = db.scalar(select(TelegramCustomerBinding).where(
            TelegramCustomerBinding.bot_id == service.bot_id, TelegramCustomerBinding.telegram_user_id == user))
        bot = db.get(TelegramBot, service.bot_id)
        customer = _current(service, db, row, bot)
        if customer is None:
            return None
        group = db.get(Group, customer.group_id)
        expiry, remaining = _admission(service, db, customer, group)
        protocols = sorted(effective_protocols(db, customer, group)) if group else []
        subscription = db.get(ClientSubscription, customer.id)
        origin = urlsplit(bot.public_origin or "")
        subscription_ref = (subscription.secret_ref if subscription and subscription.revoked_at is None
                            and customer.status == "active" and (expiry is None or expiry > service.clock())
                            and origin.scheme == "https" and origin.hostname else None)
        data = customer.username, customer.status, customer.bytes_in + customer.bytes_out, ", ".join(protocols)
        customer_id = customer.id
    role = "customer"
    layout = panel.menu(service, role, bot_id=service.bot_id)
    pages = panel.accessible_pages(layout, lambda key: action_for(role, key) is not None)

    def visible_rows(rows):
        return [[item for item in row if item["visible"] and action_for(role, item["action_id"])]
                for row in rows]

    root = visible_rows(layout["rows"])
    command = text if callback else next((panel.button_callback(item) for row in root for item in row
                                          if button_text(item) == text), "")
    kind, _, key = command.partition(":")
    if kind == "nav":
        page = key or None
        if page not in pages:
            return None
        parent, rows = pages[page]
        if page is not None:
            buttons = [[{"text": button_text(item), "callback_data": panel.button_callback(item)}
                        for item in row] for row in visible_rows(rows) if row]
            buttons.append([{"text": "⬅️ بازگشت", "callback_data": "nav:" + (parent or "")},
                            {"text": "🏠 منوی اصلی", "callback_data": "nav:"}])
            return layout["submenus"][page]["title"], _inline(buttons)
    elif callback and (kind != "menu" or not panel.callback_visible(pages, key) or not action_for(role, key)):
        return None
    action = action_for(role, key) if kind == "menu" else None
    handler = action.handler if action else None
    username, status, used, services = data
    status = {"active": "فعال", "disabled": "غیرفعال", "expired": "منقضی"}.get(status, status)
    if handler in {"account", "services"}:
        from ng.telegram.account_card import account_text, service_buttons
        return account_text(service, customer_id), service_buttons()
    elif handler == "subscription":
        body = "اشتراک در دسترس نیست."
        if subscription_ref:
            try:
                credential = service.secrets.get(subscription_ref).decode()
            except (KeyError, UnicodeError):
                pass
            else:
                link = origin.geturl().rstrip("/") + "/api/sub/" + credential
                return f"🔗 لینک اشتراک شما\n{ui.code(link)}\n\nفقط روی دستگاه خودتان استفاده کنید؛ هر کس این لینک را داشته باشد به سرویس شما دسترسی دارد.", _inline([[{"text": "📋 کپی لینک", "copy_text": {"text": link}}]])
    elif handler == "help":
        body = shop.CUSTOMER_HELP
    elif handler == "wallet":
        return shop.wallet_text(service, shop.paired_customer(service, user)), shop.wallet_buttons(service)
    elif handler == "support":
        body = panel.render(service, "support") + "\n\nپیام خود را همین‌جا بنویسید؛ برای نماینده فرستاده می‌شود و پاسخ او همین‌جا می‌آید."
    elif handler == "buy" and (menu := shop.shop_menu(service, shop.paired_customer(service, user))):
        return menu
    elif handler == "buy":
        sent = relay(customer_id, username, "buy") if relay else False
        body = "🛒 درخواست خرید / تمدید شما برای نماینده فرستاده شد. پس از پرداخت، نماینده حساب شما را شارژ می‌کند." if sent else "نماینده‌ای به این ربات متصل نیست."
    elif not callback and kind == "" and text and not text.startswith("/") and relay:
        body = "💬 پیام شما برای نماینده فرستاده شد." if relay(customer_id, username, "chat", text) else "نماینده‌ای به این ربات متصل نیست."
    else:
        body = shop.settings(service)["welcome"] or panel.render(service, "customer_welcome")
    keyboard = [[button_text(item) for item in row] for row in root if row]
    return body, _reply_keyboard(keyboard) if keyboard else {"remove_keyboard": True}
