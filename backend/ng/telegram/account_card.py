"""The account card: what a person sees right after an account is created (by an administrator in the bot, or by a customer's purchase), and again on demand.
Built from the same records as the panel; the password only where the creator knows it; configs through the same builder as the panel's service popup."""
from ng.business.services import FAMILIES, effective_protocols
from ng.models import ClientSubscription, Customer, Group, TelegramBot
from ng.domain.admission import evaluate_customer, policy_fields
from ng.telegram import ui
from ng.telegram.legacy import _inline
from ng.telegram.shop import CUSTOMER_HELP

ENGINES = {"sstp": "SSTP", "l2tp": "L2TP", "openvpn": "OpenVPN", "ikev2": "IKEv2", "ssh": "SSH", "vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks"}
NAMES = {"classic_vpn": "VPN کلاسیک", "proxy": "پروکسی", "wireguard": "WireGuard", "ssh": "SSH"}
STATES = {"disabled": "⛔ قفل", "reseller_disabled": "⛔ غیرفعال", "expired": "⌛ زمان تمام شده", "quota_exhausted": "🚫 حجم تمام شده"}


def services_line(allowed) -> str:
    """Only what this customer really has; Classic VPN names its protocols (the customer picks one), a proxy does not (the link carries them)."""
    out = []
    for family, protocols in FAMILIES.items():
        mine = [ENGINES[p] for p in sorted(protocols & set(allowed)) if p in ENGINES]
        if protocols & set(allowed):
            out.append(NAMES.get(family, family) + (f" ({'، '.join(mine)})" if mine and family == "classic_vpn" else ""))
    return "، ".join(out) or "—"


def account_text(service, customer_id, password=None) -> str:
    now = service.clock()
    with service.sessions() as db:
        customer = db.get(Customer, customer_id)
        group = db.get(Group, customer.group_id)
        decision = evaluate_customer(db, customer, group, now, check_online_cap=False, check_protocol=False, check_usage_unverified=False)
        fields = policy_fields(decision, customer, group, db)
        quota, used = fields["allowance_bytes"], int(fields["used_bytes"] or 0)
        sub = db.get(ClientSubscription, customer_id)
        bot = db.get(TelegramBot, service.bot_id)
        link = None
        if sub is not None and sub.revoked_at is None and bot.public_origin:
            link = bot.public_origin.rstrip("/") + "/api/sub/" + service.secrets.get(sub.secret_ref).decode()
        lines = ["✅ اکانت آماده است" if password else "🛡 سرویس شما", ui.LINE, f"👤 نام کاربری: {ui.code(customer.username)}"]
        if password:
            lines.append(f"🔑 رمز عبور: {ui.code(password)}")
        lines += [f"{STATES.get(decision.deny_reason, '🟢 فعال') if not password else '🟢 فعال'}", "", f"📦 گروه: {group.name}", f"🌐 سرویس: {services_line(effective_protocols(db, customer, group))}",
                  f"📱 اتصال هم‌زمان: {ui.connections(decision.session_cap)}", ""]
        days = round((customer.relative_seconds or group.relative_seconds or 0) / 86400)
        if decision.expires_at:
            lines.append(f"⏳ باقی‌مانده: {ui.remaining(decision.expires_at, now)} (تا {ui.jalali(decision.expires_at)})")
        else:
            lines.append(f"⏳ اعتبار: {days} روز از اولین اتصال" if days else "⏳ اعتبار: بدون محدودیت زمانی")
        if quota:
            lines += [f"📊 مصرف: {ui.size(used)} از {ui.size(quota)}", ui.bar(used, quota)]
        else:
            lines.append("📊 حجم: نامحدود" + (f" (مصرف: {ui.size(used)})" if used else ""))
        if link:
            lines += ["", "🔗 لینک اشتراک:", ui.code(link)]
        return "\n".join(lines)


def service_buttons():
    return _inline([[{"text": "🔄 تمدید / حجم اضافه", "callback_data": "sh:"}, {"text": "📦 دریافت کانفیگ", "callback_data": "sv:cfg"}],
                    [{"text": "📲 دانلود برنامه‌ها", "callback_data": "ap:"}, {"text": "📘 آموزش اتصال", "url": "https://help.vipserver.net"}]])


class AccountCard:
    def _account_text(self, customer_id, password=None) -> str:
        return account_text(self.service, customer_id, password)

    def _username(self, customer_id) -> str:
        with self.service.sessions() as db:
            return db.get(Customer, customer_id).username

    def _account_card(self, actor, chat_id, customer_id, password=None, *, delivery=False):
        """Send the card, then the ready configs. `delivery`: the recipient is the customer himself (the bot owner builds it for his chat)."""
        if not delivery and password and not self.service.directory._permits(actor, "customers.password.reveal"):
            password = None                    # an administrator without the reveal permission gets no password back, even one he typed himself
        view, cfg = ("sv:view", "sv:cfg") if delivery else ("u:" + customer_id, "cfg:" + customer_id)
        rows = [[{"text": "📲 مشاهده سرویس", "callback_data": view}, {"text": "📦 دریافت کانفیگ", "callback_data": cfg}],
                [{"text": "📋 کپی نام کاربری", "copy_text": {"text": self._username(customer_id)}}] + ([{"text": "📋 کپی رمز", "copy_text": {"text": password}}] if password else []),
                [{"text": "📲 دانلود برنامه‌ها", "callback_data": "ap:"}, {"text": "📘 آموزش اتصال", "url": "https://help.vipserver.net"}]]
        self._say(chat_id, self._account_text(customer_id, password), _inline(rows))
        try:
            self._send_configs(actor, chat_id, customer_id, delivery=delivery)
        except Exception:                      # the card already carries the essentials; configs stay one button away
            pass

    def _customer_account_callback(self, chat_id, user, kind, value):
        from ng.telegram import shop
        customer = shop.paired_customer(self.service, user)
        if customer is None:
            return False
        if kind == "hp":
            self._say(chat_id, CUSTOMER_HELP, _inline([[{"text": "📘 سایت راهنما", "url": "https://help.vipserver.net"}]]))
        elif value == "cfg":
            self._send_configs(shop._owner(self.service), chat_id, customer.id, delivery=True)
        else:
            self._say(chat_id, self._account_text(customer.id), service_buttons())
        return True
