"""Routes Telegram updates to administrator commands.

Every command runs through `Directory` as the paired administrator, so scope, ISP ownership, and permissions are
exactly the panel's. Passwords are never sent. A change (enable or disable) needs a confirm button, and the button
carries only a one-time id that the service ties to the same administrator and chat.
"""

from pathlib import Path

from sqlalchemy.exc import IntegrityError
from ng.billing.pricing import currency_amounts
from ng.billing.wallet import WalletService
from ng.telegram.agency_bot import AgencyBot
from ng.telegram.account_card import AccountCard, account_text
from ng.telegram.orders import Orders
from ng.telegram.agency_manage import AgencyManage
from ng.telegram.extras_bot import Extras
from ng.telegram.workflows import Workflows, FAMILY_LABELS

from ng.domain.rbac import Denied
from ng.telegram.service import KINDS
from ng.telegram import customer as customer_chat, panel, shop, ui
from ng.telegram.transport import TelegramApiError

STATUS_LABELS = {"active": "فعال", "disabled": "غیرفعال", "expired": "منقضی", "archived": "بایگانی"}
ROLE_LABELS = {"owner": "مالک مرکزی", "reseller_admin": "مدیر نماینده", "admin": "مدیر"}
PREFERENCE_LABELS = {"alerts": "هشدارها", "expiring": "نزدیک انقضا", "expired": "منقضی"}


class Dispatcher(Workflows, AgencyBot, AgencyManage, AccountCard, Orders, Extras):
    def __init__(self, service, transport, ops=None, wallet=None):
        self.service = service.for_bot(service.bot_id)
        self.generation = None
        self.transport = transport
        from ng.ops.service import OpsService
        self._screen = None
        self.ops = OpsService(self.service.sessions, self.service.directory) if ops is not None else None
        self.wallet = wallet

    def handle_update(self, update: dict) -> None:
        update_id = update.get("update_id")
        if not isinstance(update_id, int) or isinstance(update_id, bool) or update_id < 1:
            return
        bot = self.service.bot()
        if bot is None:
            return
        if self.generation is None:
            self.generation = bot.generation
        if not self.service.claim_update(update_id, self.generation):
            return
        try:
            if "message" in update:
                self._message(update["message"])
            elif "callback_query" in update:
                self._open_screen(update["callback_query"], (update["callback_query"].get("data") or "").partition(":")[0])
                self._callback(update["callback_query"])
        except Exception:
            self.service.record_status("degraded", "telegram_dispatch_failed", generation=self.generation)
            raise
        finally:
            self._screen = None

    # -- messages

    def _message(self, message: dict) -> None:
        chat = message.get("chat") or {}
        sender = message.get("from") or {}
        if chat.get("type") != "private" or not sender.get("id"):
            return                                                   # groups and channels are ignored
        text = (message.get("text") or "").strip()
        chat_id, user = chat["id"], str(sender["id"])
        if str(chat_id) != user or any(k in message for k in ("forward_origin", "forward_from", "forward_from_chat", "via_bot")):
            return
        if not self.service.rate_allowed(user):
            return
        if self._phone_blocked(chat_id, user, message):
            return                                                   # no menu, no pairing, nothing until the phone is registered (central bot only collects it)
        command, _, argument = text.partition(" ")
        command = command.split("@", 1)[0].lower()
        argument = argument.strip()
        binding = self.service.binding_for(user)
        if binding is None and self._customer_input(chat_id, user, message):
            return
        if binding is not None and message.get("photo"):
            waiting = self.service.actor_for(binding)
            if waiting is not None and self._payment_photo(waiting, chat_id, message):
                return
        if binding is None and message.get("photo"):
            customer = shop.paired_customer(self.service, user)
            if customer is not None:
                return self._customer_receipt(chat_id, customer, message)
            if self._order_receipt(chat_id, user, message):
                return
        if command == "/start" and argument.startswith("customer_"):
            if binding is not None or not customer_chat.consume(self.service, argument.removeprefix("customer_"), user):
                return self._say(chat_id, "کد اتصال حساب مشتری معتبر نیست.")
            text = ""
        elif command == "/start" and argument:
            return self._pair(chat_id, user, sender, argument)
        if binding is None:
            if command == "/start":
                self._brand(chat_id)
            result = customer_chat.answer(self.service, user, text, relay=self._relay_to_isp)
            if result is not None:
                return self._say(chat_id, *result)
            if self._prospect_menu(chat_id, user):
                return
            if not self.service.throttled(user):
                self._say(chat_id, "این گفتگو متصل نیست. در AccountingPlus کد اتصال بسازید و به شکل ‎/start <code>‎ ارسال کنید.")
            return
        actor = self.service.actor_for(binding)
        if actor is None:
            return self._say(chat_id, "این حساب غیرفعال است.")
        if command == "/cancel":
            self._cancel_flow(actor, chat_id, pending=True)
            return self.menu(actor, chat_id)
        try:
            if not text.startswith("/"):
                action = self._menu_text(actor, text)
                if action:
                    kind, _, value = action.partition(":")
                    if kind == "nav":
                        return self._navigate_menu(actor, chat_id, value)
                    return self._run_menu(actor, chat_id, value)
                if self._continue_flow(actor, chat_id, text):
                    return
        except (Denied, ValueError, IntegrityError, KeyError) as exc:
            return self._say(chat_id, self._failure_text(exc))
        if command == "/find" and not argument:
            if not self.service.directory._permits(actor, "customers.read"):
                return self._say(chat_id, "اجازهٔ انجام این عملیات را ندارید.")
            self._save_flow(actor, chat_id, {"flow": "find", "step": "query"})
            return self._say(chat_id, "نام کاربری را جستجو کنید:")
        handler = {
            "/start": self._main_menu, "/menu": self._main_menu, "/help": self._help, "/whoami": self._whoami,
            "/find": self._find, "/user": self._user, "/online": self._online, "/expiring": self._expiring,
            "/alerts": self._alerts, "/ack": self._ack, "/notify": self._notify, "/wallet": self._wallet,
            "/users": self._users, "/groups": self._groups, "/create": self._create, "/expired": self._expired,
            "/prices": self._prices, "/subscription": self._subscription, "/link": self._config_link,
            "/recharge": self._recharge, "/transfer": lambda a,c,arg: self._recharge(a,c,arg,"transfer"),
            "/credit": lambda a,c,arg: self._recharge(a,c,arg,"admin_credit"), "/reports": self._reports,
            "/kick": self._ask_kick,
            "/block": lambda a,c,arg: self._ask_change(a,c,arg,"disable"),
            "/unblock": lambda a,c,arg: self._ask_change(a,c,arg,"enable"),
            **{"/" + action: (lambda a, c, arg, action=action: self._edit(a, c, arg, action))
               for action in ("renew", "expiry", "traffic", "group", "password")},
            "/disable": lambda a, c, arg: self._ask_change(a, c, arg, "disable"),
            "/enable": lambda a, c, arg: self._ask_change(a, c, arg, "enable"),
        }.get(command)
        if handler is None:
            return self._say(chat_id, "دستور ناشناخته است. برای نمایش گزینه‌ها ‎/menu‎ را ارسال کنید.")
        try:
            handler(actor, chat_id, argument)
            self._audit_command(actor, command, "ok")
        except Denied:
            self._audit_command(actor, command, "denied")
            self._say(chat_id, "اجازهٔ انجام این عملیات را ندارید.")
        except (ValueError, IntegrityError, KeyError) as exc:
            self._audit_command(actor, command, "failed")
            self._say(chat_id, self._failure_text(exc))

    def _brand(self, chat_id) -> None:
        """The VIPServer mark opens a customer's conversation (once per /start); the bot works the same without it."""
        picture = Path(__file__).with_name("brand.png")
        try:
            self._file(chat_id, "sendPhoto", "photo", "vipserver.png", picture.read_bytes(), "")
        except (OSError, TelegramApiError):
            pass

    def _pair(self, chat_id, user, sender, code) -> None:
        if self.service.throttled(user):
            return                                                   # too many wrong codes: no reply, no attempt
        try:
            admin = self.service.consume_pairing(code, user, chat_id, sender.get("username", ""))
        except ValueError:
            return self._say(chat_id, "کد اتصال معتبر نیست.")
        self.menu(admin, chat_id, text=panel.render(self.service, "paired", username=admin.username))

    def _main_menu(self, actor, chat_id, _argument) -> None:
        self._cancel_flow(actor, chat_id)
        self.menu(actor, chat_id)

    def _help(self, actor, chat_id, _argument) -> None:
        self.menu(actor, chat_id, inline=True)
        self._help_text(actor, chat_id, _argument)

    def _help_text(self, actor, chat_id, _argument) -> None:
        self._say(chat_id, panel.render(self.service, "help"), {"inline_keyboard": [[{"text": "📘 راهنما و آموزش اتصال", "url": "https://help.vipserver.net"}]]})

    def _whoami(self, actor, chat_id, _argument) -> None:
        try:
            overview = self.service.directory.overview(actor)
            from ng.dashboard.service import DashboardService
            counts=DashboardService(self.service.sessions,self.service.directory,self.service.clock).online(actor)
            extra = f"\n{overview['customers']} کاربر در دامنهٔ شما، {counts['session_count']} نشست آنلاین تأییدشدهٔ VPN کلاسیک."
        except Denied:
            extra = ""
        self._say(chat_id, f"{actor.username} ({ROLE_LABELS.get(actor.role, actor.role)}){extra}")

    def _find(self, actor, chat_id, argument) -> None:
        if len(argument) < 2:
            return self._say(chat_id, "برای جستجو دست‌کم دو نویسه از نام کاربری را بفرستید.")
        found = self.service.directory.search_customers(actor, username=argument, match="partial", page=1, page_size=8)
        if not found["items"]:
            return self._say(chat_id, "کاربری پیدا نشد.")
        rows = [[{"text": f"{item['username']} ({STATUS_LABELS.get(item['status'], item['status'])})", "callback_data": "u:" + item["id"]}]
                for item in found["items"]]
        more = f"\n{found['total'] - len(rows)} نتیجهٔ دیگر نمایش داده نشد." if found["total"] > len(rows) else ""
        self._say(chat_id, f"{found['total']} کاربر پیدا شد.{more}", {"inline_keyboard": rows + [[{"text": "🏠 منوی اصلی", "callback_data": "nav:"}]]})

    def _user(self, actor, chat_id, argument) -> None:
        customer = self._customer_by_name(actor, argument)
        if customer is None:
            return self._say(chat_id, "کاربر در دامنهٔ دسترسی شما پیدا نشد.")
        self._show_customer(actor, chat_id, customer["id"])

    def _show_customer(self, actor, chat_id, customer_id) -> None:
        record = self.service.directory.customer_record(actor, customer_id)
        verified = [row for row in record["online_sessions"] if row["state"] == "open"]
        with self.service.sessions() as db:
            from ng.domain.exclusive import live_families
            live = live_families(db, customer_id, self.service.clock())
        names = {"classic_vpn": "VPN کلاسیک", "wireguard": "WireGuard", "proxy": "پروکسی"}
        details = account_text(self.service, customer_id).split("\n")[3:]
        lines = [f"👤 {ui.code(record['username'])} — {STATUS_LABELS.get(record['status'], record['status'])}", *(details if details[0] != "🟢 فعال" else details[1:]),
                 "", f"🏢 نماینده: {record.get('reseller_name', '') or '—'}", f"💳 کیف پول: {shop.toman(self._wallet_of(customer_id))}",
                 "📡 اکنون: " + ("🟢 " + "، ".join(names[f] for f in sorted(live)) + (f" ({len(verified)} نشست)" if verified else "") if live else "⚪ اتصال تأییدشده‌ای دیده نمی‌شود")]
        if not self.service.directory._permits(actor, "customers.password.reveal"):
            lines = [line for line in lines if "/api/sub/" not in line and "لینک اشتراک" not in line]          # the subscription link is a credential
        verb = "enable" if record["status"] in {"disabled", "archived"} else "disable"
        button = {"text": "🔓 باز کردن قفل" if verb == "enable" else "⛔ قفل کاربر", "callback_data": f"{verb[0]}:{customer_id}"}
        buttons = [[button]] if self.service.directory._permits(actor, "customers.status") else []
        if self.service.directory._permits(actor, "sessions.disconnect"):
            for row in verified[:5]:                      # one Kick per verified open VPN session (RADIUS); Proxy / WireGuard have none to cut, the lock covers them
                buttons.append([{"text": f"❌ قطع اتصال (Kick) {row.get('framed_ip') or ''}".strip(), "callback_data": "kick:" + row["id"]}])
        links = []
        if self.service.directory._permits(actor, "customers.config.share"):
            links.append({"text": "ارسال پیوند تنظیمات", "callback_data": "l:" + customer_id})
            links.append({"text": "کانفیگ‌ها", "callback_data": "cfg:" + customer_id})
            links.append({"text": "📲 دعوت به ربات", "callback_data": "inv:" + customer_id})
        if self.service.directory._permits(actor, "customers.renew"):
            buttons.append([{"text": "💳 شارژ کیف پول", "callback_data": "cw:" + customer_id}])
        if self.service.directory._permits(actor, "customers.password.reveal"):
            links.append({"text": "پیوند اشتراک", "callback_data": "sub:" + customer_id})
        if links:
            buttons.append(links)
        updates = [{"text": label, "callback_data": f"{key}:{customer_id}"}
                   for key, label, permission in (("renew", "تمدید", "customers.renew"),
                       ("expiry", "انقضا", "customers.expiry"), ("traffic", "حجم", "customers.quota"),
                       ("group", "گروه", "customers.group"), ("password", "رمز عبور", "customers.password.change"))
                   if self.service.directory._permits(actor, permission)]
        if updates:
            buttons.append(updates)
        buttons.append([{"text": "⬅️ بازگشت", "callback_data": "nav:"}])
        self._say(chat_id, "\n".join(lines), {"inline_keyboard": buttons})

    def _online(self, actor, chat_id, _argument) -> None:
        from ng.timeutil import aware
        from datetime import datetime
        sessions = [row for row in self.service.directory.list_sessions(actor, open_only=True) if row["state"] == "open"]
        if _argument: sessions = [row for row in sessions if _argument.casefold() in row["username"].casefold()]
        names = {item["username"] for item in sessions}
        if not _argument:
            from ng.dashboard.service import DashboardService
            counts=DashboardService(self.service.sessions,self.service.directory,self.service.clock).online(actor)
            lines=[f"{counts['session_count']} نشست تأییدشده، {counts['total']} کاربر آنلاین."]
        else:
            lines=[f"{len(sessions)} نشست مطابق در میان آخرین ۵۰۰۰ رکورد تأییدشده."]
        lines.append("نمایش حداکثر ۱۰ نشست؛ جستجو با /online username")
        buttons = []
        for row in sessions[:10]:
            age = max(0, int((self.service.clock()-aware(datetime.fromisoformat(row["started_at"]))).total_seconds())) if row.get("started_at") else "نامشخص"
            lines.append(f"{row['username']} / {row.get('reseller_name','')} / {row.get('nas_name','')} / {row.get('access_protocol') or 'نامشخص'} / {age} ثانیه / {row.get('framed_ip') or '—'}")
            if self.service.directory._permits(actor,"sessions.disconnect") and self.service.management is not None:
                buttons.append([{"text":"قطع " + row["username"],"callback_data":"kick:"+row["id"]}])
        lines.append("WireGuard / Proxy: آنلاین تأییدشده در این منبع در دسترس نیست.")
        self._say(chat_id,"\n".join(lines), {"inline_keyboard":buttons} if buttons else None)

    def _expiring(self, actor, chat_id, argument) -> None:
        days = int(argument) if argument.isdigit() else 7
        days = max(1, min(days, 60))
        items = self.service.expiry_items(actor, "expiring", days, limit=20)
        if not items:
            return self._say(chat_id, f"در {days} روز آینده حسابی منقضی نمی‌شود.")
        self._say(chat_id, f"{len(items)} حساب تا {days} روز دیگر منقضی می‌شود.\n" + "\n".join(
            f"{item['username']} {(item.get('admission', {}).get('expires_at') or '')[:10]}" for item in items))

    def _alerts(self, actor, chat_id, _argument) -> None:
        self.service.directory._require(actor, "ops.read")
        items = self._ops().alerts(actor, "open")
        if not items:
            return self._say(chat_id, "هشدار بازی وجود ندارد.")
        lines = [f"{item['id'][:8]} [{item['severity']}] {item['message']}"
                 + (" (بررسی شد)" if item["acknowledged"] else "") for item in items[:10]]
        self._say(chat_id, "\n".join(lines) + "\nبرای ثبت بررسی، شناسه را با ‎/ack‎ بفرستید.")

    def _ack(self, actor, chat_id, argument) -> None:
        if len(argument) < 6:
            return self._say(chat_id, "شناسهٔ هشدار را با ‎/ack‎ بفرستید.")
        self.service.directory._require(actor, "ops.read")
        matches = [item for item in self._ops().alerts(actor, "open") if item["id"].startswith(argument.lower())]
        if len(matches) != 1:
            return self._say(chat_id, "هشداری با این شناسهٔ یکتا پیدا نشد.")
        self._ops().acknowledge(actor, matches[0]["id"])
        self._say(chat_id, "بررسی هشدار ثبت شد.")

    def _wallet(self, actor, chat_id, argument) -> None:
        wallet = WalletService(self.service.sessions, self.service.directory)
        settings = wallet.settings(actor)
        if not settings["currency"]:
            return self._say(chat_id, "کیف پول هنوز پیکربندی نشده است.")
        accounts = wallet.accounts(actor)
        if argument.strip():
            accounts = [a for a in accounts if argument.strip().lower() in a["name"].lower()]
        lines = [f"{row['name']}: {currency_amounts(row['balance'], settings['currency'])['toman']} تومان" for row in accounts[:15]]
        self._say(chat_id, "\n".join(lines) or "کیف پولی در دامنهٔ دسترسی شما پیدا نشد.")

    def _notify(self, actor, chat_id, argument) -> None:
        parts = argument.lower().split()
        if len(parts) == 2 and parts[0] in KINDS and parts[1] in {"on", "off"}:
            self.service.set_pref(actor, parts[0], parts[1] == "on")
        prefs = self.service.prefs_for(actor.id)
        self._say(chat_id, "اعلان‌ها: " + "، ".join(
            f"{PREFERENCE_LABELS.get(kind, kind)} {'روشن' if on else 'خاموش'}" for kind, on in prefs.items()))

    # -- changes that need a confirmation

    def _ask_change(self, actor, chat_id, argument, action) -> None:
        customer = self._customer_by_name(actor, argument)
        if customer is None:
            return self._say(chat_id, "کاربر در دامنهٔ دسترسی شما پیدا نشد.")
        self._confirm(actor, chat_id, action, customer["id"], customer["username"])

    def _confirm(self, actor, chat_id, action, customer_id, username) -> None:
        self.service.directory._require(actor, "customers.status")
        pending = self.service.new_pending(actor.id, chat_id, action, customer_id)
        buttons = [[{"text": "تأیید", "callback_data": "ok:" + pending},
                    {"text": "لغو", "callback_data": "no:" + pending}]]
        label = "فعال‌سازی" if action == "enable" else "غیرفعال‌سازی"
        self._say(chat_id, f"{label} حساب {username} تأیید شود؟", {"inline_keyboard": buttons})

    # -- buttons

    def _callback(self, callback: dict) -> None:
        sender = callback.get("from") or {}
        message = callback.get("message") or {}
        chat = message.get("chat") or {}
        data = callback.get("data") or ""
        if chat.get("type") != "private" or not sender.get("id"):
            return
        chat_id = chat["id"]
        if str(chat_id) != str(sender["id"]) or not self.service.rate_allowed(sender["id"]):
            return
        if self._gate_on() and not self.service.root_agency().is_registered(str(sender["id"])):
            return self._answer(callback, "ابتدا شماره موبایل خود را ثبت کنید (/start).")
        binding = self.service.binding_for(str(sender["id"]))
        actor = self.service.actor_for(binding) if binding is not None else None
        kind, _, value = data.partition(":")
        if actor is None:
            if binding is None and kind == "ct":
                self._ticket_customer(chat_id, str(sender["id"]), value)
                return self._answer(callback)
            if binding is None and kind == "dc":
                self._order_code_prompt(chat_id, str(sender["id"]), value)
                return self._answer(callback)
            if binding is None and kind == "ap":
                self._apps(chat_id)
                return self._answer(callback)
            if binding is None and kind in {"no", "ns", "oc"}:
                if kind == "no":
                    self._order_start(chat_id, str(sender["id"]), value)
                elif kind == "oc":
                    self._order_cancel(chat_id, str(sender["id"]), value)
                else:
                    self._say(chat_id, "موجودی این سرویس تمام شده است.")
                return self._answer(callback)
            if binding is None and kind in {"sv", "hp"}:
                self._customer_account_callback(chat_id, str(sender["id"]), kind, value)
                return self._answer(callback)
            if binding is None and kind in {"sp", "sb", "sw", "sh", "sc"}:
                return self._customer_shop(callback, chat_id, str(sender["id"]), kind, value)
            if binding is None and kind in {"nav", "menu"}:
                result = customer_chat.answer(self.service, str(sender["id"]), data, callback=True, relay=self._relay_to_isp)
                if result is not None:
                    self._say(chat_id, *result)
                    return self._answer(callback)
            return self._answer(callback, "این گزینه در دسترس نیست.")
        try:
            if kind == "nav":
                self._navigate_menu(actor, chat_id, value)
                return self._answer(callback)
            if kind == "menu":
                self._run_menu(actor, chat_id, value)
                return self._answer(callback)
            if kind in {"oa", "or"}:
                self._order_decide(actor, chat_id, value, kind == "oa")
                return self._answer(callback)
            if kind == "tk":
                self._ticket_admin(actor, chat_id, value)
                return self._answer(callback)
            if kind == "ap":
                self._apps(chat_id)
                return self._answer(callback)
            if kind == "hp":
                self._help_text(actor, chat_id, "")
                return self._answer(callback)
            if kind == "ag":
                self._agency_callback(actor, chat_id, value)
                return self._answer(callback)
            if self._flow_callback(actor, chat_id, kind, value):
                return self._answer(callback)
            if kind == "u":
                self._show_customer(actor, chat_id, value)
            elif kind == "l":
                self._send_link(actor, chat_id, value)
            elif kind == "cfg":
                self._send_configs(actor, chat_id, value)
            elif kind == "inv":
                self._invite_customer(actor, chat_id, value)
            elif kind in {"ta", "tr"}:
                self._decide_topup(actor, chat_id, value, kind == "ta")
            elif kind == "cw":
                record = self.service.directory.customer_record(actor, value)
                self._save_flow(actor, chat_id, {"flow": "wallet", "customer_id": value})
                self._say(chat_id, f"مبلغ شارژ کیف پول {record['username']} (تومان) را بفرستید (‎/cancel برای انصراف).")
            elif kind == "rp":
                record = self.service.directory.customer_record(actor, value)          # inside this administrator's scope, or Denied
                self._save_flow(actor, chat_id, {"flow": "reply", "customer_id": value})
                self._say(chat_id, f"پاسخ خود به {record['username']} را بنویسید (‎/cancel برای انصراف).")
            elif kind == "sub":
                self._send_subscription(actor, chat_id, value)
            elif kind in {"d", "e"}:
                record = self.service.directory.customer_record(actor, value)
                self._confirm(actor, chat_id, "disable" if kind == "d" else "enable", value, record["username"])
            elif kind in {"ok", "no"}:
                return self._finish(callback, actor, chat_id, kind == "ok", value)
        except Denied:
            self._audit_command(actor, "callback:" + kind[:12], "denied")
            return self._answer(callback, "اجازهٔ انجام این عملیات را ندارید.")
        except (ValueError, IntegrityError, KeyError) as exc:
            if str(exc) == "public_origin_missing":
                return self._answer(callback, "نشانی پنل برای لینک‌های این ربات تنظیم نشده است (صفحهٔ ربات‌های تلگرام، مدیریت).")
            if str(exc) == "conversation_expired":
                self.menu(actor, chat_id)
                return self._answer(callback, "زمان این گفتگو به پایان رسیده است.")
            return self._answer(callback, "عملیات انجام نشد.")
        self._answer(callback)

    def _finish(self, callback, actor, chat_id, approved, pending_id) -> None:
        pending = self.service.take_pending(pending_id, actor.id, chat_id)
        if pending is None or pending["action"] == "conversation":
            return self._answer(callback, "زمان تأیید این درخواست به پایان رسیده است.")
        ref = pending["payload"].get("password_ref")
        made_password = self.service.secrets.get(ref).decode() if ref and pending["action"] == "create" else None
        try:
            if not approved:
                return self._answer(callback, "لغو شد.")
            if not self.service.operational(self.generation):
                raise Denied("permission")
            changed = self._execute(actor, pending)
            self.service.after_change(changed)
            with self.service.sessions() as db:
                self.service.root_directory._audit(db, actor.id, "telegram.operation", "telegram_bot", self.service.bot_id,
                    {"action": pending["action"], "target_id": pending["target_id"]})
                db.commit()
            self._answer(callback, "انجام شد.")
            self._say(chat_id, "عملیات انجام شد." + ("\n" + self.result_summary if getattr(self,"result_summary",None) else ""))
            if pending["action"] == "create":
                for customer_id in (changed or [])[:3]:                 # the real service details, not only "done"
                    self._account_card(actor, chat_id, customer_id, made_password)
        except (Denied, ValueError, IntegrityError, KeyError) as exc:
            self._audit_command(actor, "confirm:" + pending["action"], "denied" if isinstance(exc,Denied) else "failed")
            self._answer(callback, "اجازهٔ انجام این عملیات را ندارید.")
            if not isinstance(exc,Denied): self._say(chat_id,self._failure_text(exc))
        finally:
            if ref:
                self.service.secrets.delete(ref)

    # -- helpers

    def _failure_text(self, exc):
        reasons={"insufficient_quota":"موجودی اکانت این گروه کافی نیست؛ ابتدا از بالادست سهمیه بخرید.","upgrade_by_purchase_only":"گروه بهتر یا اتصال بیشتر فقط با تمدید در گروه جدید ممکن است.","group_duration_missing":"مدت این گروه هنوز تعیین نشده است؛ Administrator باید در پنل (گروه‌ها) مدت آن را مشخص کند.","volume_by_purchase_only":"افزایش حجم فقط با خرید (تمدید یا حجم اضافه) ممکن است.","extend_by_renewal_only":"افزایش اعتبار فقط از طریق «تمدید» ممکن است.","insufficient_funds":"موجودی کافی نیست.","price_not_configured":"قیمت گروه تعیین نشده است.",
            "price_changed_confirm_again":"قیمت یا تنظیمات مالی تغییر کرده است؛ دوباره قیمت را بررسی و تأیید کنید.",
            "wallet_writes_disabled":"عملیات مالی طبق تنظیمات وب غیرفعال است.","disconnect_unavailable":"قطع این نشست در دسترس نیست.",
            "existing_subscription_or_origin_missing":"پیوند اشتراک فعال در دسترس نیست.", "public_origin_missing":"نشانی پنل برای لینک‌های این ربات تنظیم نشده است.",
            "disconnect_failed":"پاسخ قطع دریافت نشد؛ وضعیت نشست تغییر نکرده است.","amount_invalid":"مبلغ معتبر به تومان وارد کنید."}
        return panel.render(self.service, "error", reason=reasons.get(str(exc), "اطلاعات را بررسی کنید و دوباره تلاش کنید."))

    def _customer_by_name(self, actor, username):
        if not username:
            return None
        found = self.service.directory.search_customers(actor, username=username, match="exact", page=1, page_size=2)
        return found["items"][0] if found["items"] else None

    def _ops(self):
        if self.ops is None or not self.service.owner_bot():
            raise Denied("permission")
        return self.ops             # OpsService itself requires a global role and the ops permission

    def _audit_command(self, actor, command, result):
        with self.service.sessions() as db:
            self.service.root_directory._audit(db, actor.id, "telegram.command", "telegram_bot", self.service.bot_id,
                {"command": command[:32], "result": result})
            db.commit()

    def _say(self, chat_id, text, markup=None) -> None:
        if not self.service.operational(self.generation):
            return
        screen, self._screen = self._screen, None                  # only the first answer to a press replaces the pressed screen
        if screen and screen[0] == str(chat_id) and (markup is None or "inline_keyboard" in markup):
            try:
                self.transport.edit_message(chat_id, screen[1], text, markup)
                return
            except TelegramApiError:
                pass                                               # too old, deleted or a photo: a new message then
        self.transport.send_message(chat_id, text, markup)

    # Screens that only show or ask something are replaced in place. A message worth keeping (credentials, links, receipts, tickets, notices) is never overwritten.
    SCREENS = frozenset({"nav", "menu", "ag", "u", "sh", "sp", "sw", "cnav", "no", "bg"})
    KEEP = ("🔑", "🔗", "🧾", "🎫", "🛟", "⏰", "📣", "🔐", "/api/sub/", "https://t.me/")

    def _open_screen(self, callback, kind):
        message = callback.get("message") or {}
        text = message.get("text") or ""
        self._screen = (str((message.get("chat") or {}).get("id")), message["message_id"]) if (
            kind in self.SCREENS and message.get("message_id") and text and not any(mark in text for mark in self.KEEP)) else None

    def _answer(self, callback, text=None) -> None:
        self.transport.answer_callback(callback["id"], text)


def _size(value) -> str:
    value = float(value or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return "0 B"
