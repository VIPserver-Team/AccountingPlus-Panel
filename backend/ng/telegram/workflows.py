"""Legacy Persian menus and group -> username -> credential -> confirmation flow.

The legacy Dispatcher depended on the retired panel/finance schema. These small
handlers adapt its interaction pattern to Directory/Pricing/Delivery, which are
the same business functions the current web API calls. No provisioning engine.
"""
import json
import shlex
from datetime import datetime, timezone

from sqlalchemy import delete, select

from ng.billing.pricing import PricingService, days_of
from ng.billing.wallet import WalletService
from ng.business.services import FAMILIES
from ng.clientapi.delivery import SubscriptionDelivery
from ng.domain.batch import expand_usernames
from ng.domain.rbac import Denied
from ng.models import ClientSubscription, Group, TelegramBot, TelegramPending
from ng.telegram.commerce import Commerce, quote_identity
from ng.telegram import panel
from ng.telegram.menu_registry import action_for
from ng.telegram.legacy import _inline, _nav_row, _reply_keyboard, button_text

FAMILY_LABELS = {"classic_vpn": "VPN کلاسیک", "proxy": "پراکسی", "wireguard": "WireGuard", "ssh": "SSH"}


class Workflows(Commerce):
    def _isp(self, actor, group):
        """The ISP a bot's customers belong to is the ISP of the administrator using the bot, never where the group is homed (a catalog group is
        homed at the Owner's own row). A global role names no ISP, so it can only use a group that is private to one."""
        isp = actor.reseller_id or actor.home_reseller_id
        if isp:
            return isp
        if group.get("catalog"):
            raise Denied("out_of_scope")
        return group["reseller_id"]

    def _creatable(self, actor, reseller_id=None):
        """The groups this administrator's own ISP may put new customers in (a shared group an ISP below may use is visible, but not usable here)."""
        groups = self.service.directory.list_groups(actor)
        isp = reseller_id or actor.reseller_id or actor.home_reseller_id
        return groups if not isp else [g for g in groups if isp in g["isp_ids"]]

    def _menu_role(self, actor):
        return "owner" if actor.role == "owner" and self.service.owner_bot() else "isp"

    def _menu_state(self, actor):
        role = self._menu_role(actor)
        with self.service.sessions() as db:
            access = self.service.directory._access(db, actor)

        def available(key):
            action = action_for(role, key)
            return (action is not None and (key != "alerts" or self.ops is not None)
                    and access.allows("telegram.use") and access.reseller_ids != set()
                    and (action.permission is None or access.allows(action.permission)))

        return role, panel.menu(self.service, role, bot_id=self.service.bot_id), available

    def _menu_entry(self, actor, chat_id, *, page=None, text=None, inline=False):
        _, layout, available = self._menu_state(actor)
        pages = panel.accessible_pages(layout, available)
        if page not in pages:
            raise Denied("permission")
        parent, rows = pages[page]
        rows = [[item for item in row if item["visible"] and available(item["action_id"])]
                for row in rows]
        rows = [row for row in rows if row]
        if inline or page:
            keyboard = [[{"text": button_text(item), "callback_data": panel.button_callback(item)}
                         for item in row] for row in rows]
            if page:
                keyboard.append([{"text": "⬅️ بازگشت", "callback_data": "nav:" + (parent or "")},
                                 {"text": "🏠 منوی اصلی", "callback_data": "nav:"}])
            markup = _inline(keyboard) if keyboard else None
        else:
            markup = _reply_keyboard([[button_text(item) for item in row] for row in rows]) if rows else {"remove_keyboard": True}
        body = layout["submenus"][page]["title"] if page else panel.render(self.service, "menu")
        self._say(chat_id, text if text is not None else body, markup)

    def menu(self, actor, chat_id, *, text=None, inline=False):
        self._menu_entry(actor, chat_id, text=text, inline=inline)

    def _menu_text(self, actor, text):
        _, layout, available = self._menu_state(actor)
        return next((panel.button_callback(item) for row in layout["rows"] for item in row
                     if item["visible"] and button_text(item) == text
                     and available(item["action_id"])), None)

    def _run_menu(self, actor, chat_id, key):
        role, layout, available = self._menu_state(actor)
        pages = panel.accessible_pages(layout, available)
        if key == "users" and key in pages:  # old inline key
            return self._navigate_menu(actor, chat_id, key)
        if not available(key) or not panel.callback_visible(pages, key):
            raise Denied("permission")
        action = action_for(role, key)
        self._cancel_flow(actor, chat_id)
        getattr(self, action.handler)(actor, chat_id, "")

    def _navigate_menu(self, actor, chat_id, page):
        self._menu_entry(actor, chat_id, page=page or None)
        self._cancel_flow(actor, chat_id)

    def _menu_find(self, actor, chat_id, _argument):
        self._save_search(actor, chat_id)

    def _edit_renew(self, actor, chat_id, _argument):
        self._edit(actor, chat_id, "", "renew")

    def _users_menu(self, actor, chat_id, _argument=""):
        self._navigate_menu(actor, chat_id, "users")

    def _resellers(self, actor, chat_id, _argument=""):
        rows = self.service.directory.list_resellers(actor)
        self._say(chat_id, "\n".join(row["name"] for row in rows[:30]) or "نماینده‌ای در دسترس نیست.")

    def _groups(self, actor, chat_id, _argument=""):
        """One readable card per group, read live from AccountingPlus; no internal id is ever shown."""
        groups = self.service.directory.list_groups(actor)
        agency = self.service.root_agency()
        with self.service.sessions() as db:
            own = agency.own_id(db, actor)
        card = agency.card(actor, own)
        stock = {q["group_id"]: q["quantity"] for q in card["quota"]}
        price = {p["group_id"]: p["price"] for p in card["buy_prices"]}
        blocks = []
        for g in groups[:20]:
            with self.service.sessions() as db:
                row = db.get(Group, g["id"])
                days = round((row.relative_seconds or 0) / 86400)
            quota = g.get("traffic_quota_bytes")
            lines = [f"📦 {g['name']}", "🌐 " + ("، ".join(FAMILY_LABELS[s] for s in g.get("effective_services", g.get("services", []))) or "—"),
                     f"⏳ {days} روز" if days else "⚠️ مدت تعیین نشده است؛ تا تعیین مدت در پنل، نماینده نمی‌تواند از این گروه بفروشد", "📊 " + (f"{quota / 1024 ** 3:g} گیگابایت" if quota else "حجم نامحدود"), f"🔗 {g['session_cap']} اتصال هم‌زمان"]
            if g["id"] in price:
                lines.append(f"💰 {price[g['id']]:,} تومان")
            if not card["is_god_row"]:
                lines.append(f"🧮 موجودی سهمیه: {stock.get(g['id'], 0)}")
            blocks.append("\n".join(lines))
        self._say(chat_id, "\n━━━━━━━━━━━━━━\n".join(blocks) or "گروهی در دسترس نیست.")

    def _users(self, actor, chat_id, argument=""):
        found = self.service.directory.search_customers(actor, page=1, page_size=10)
        self._say(chat_id, "\n".join(f"{r['username']} — {r['status']}" for r in found["items"]) or "کاربری یافت نشد.")

    def _expired(self, actor, chat_id, _argument=""):
        items = self.service.expiry_items(actor, "expired", limit=20)
        self._say(chat_id, "\n".join(r["username"] for r in items) or "کاربر منقضی یافت نشد.")

    def _create(self, actor, chat_id, argument=""):
        self.service.directory._require(actor, "customers.create")
        groups = self._creatable(actor)
        if argument:
            parts = shlex.split(argument)
            if len(parts) not in {3, 4}:
                raise ValueError("create_arguments")
            group = next((g for g in groups if g["id"] == parts[0]), None)
            if group is None:
                raise Denied("out_of_scope")
            return self._prepare_create(actor, chat_id, group, parts[1], parts[2], parts[3].split(",") if len(parts) == 4 else None)
        if not groups:
            return self._say(chat_id, "گروهی در دسترس نیست.")
        isps = self._allowed_isps(actor)
        if len(isps) == 1: return self._create_groups(actor, chat_id, isps[0]["id"])
        self._save_flow(actor, chat_id, {"flow": "create", "step": "isp"})
        self._say(chat_id, "نماینده را انتخاب کنید:", _inline(
            [[{"text": r["name"], "callback_data": "cisp:" + r["id"]}] for r in isps[:50]] + [_nav_row(False)]))

    def _save_flow(self, actor, chat_id, payload):
        with self.service.sessions() as db:
            db.execute(delete(TelegramPending).where(TelegramPending.bot_id == self.service.bot_id,
                TelegramPending.admin_id == actor.id, TelegramPending.chat_id == str(chat_id), TelegramPending.action == "conversation"))
            db.commit()
        self.service.new_pending(actor.id, chat_id, "conversation", "", payload)

    def _flow(self, actor, chat_id):
        with self.service.sessions() as db:
            row = db.scalar(select(TelegramPending).where(TelegramPending.bot_id == self.service.bot_id,
                TelegramPending.admin_id == actor.id, TelegramPending.chat_id == str(chat_id),
                TelegramPending.action == "conversation", TelegramPending.expires_at >= self.service.clock()))
            return json.loads(row.payload_json) if row else None

    def _cancel_flow(self, actor, chat_id, *, pending=False):
        with self.service.sessions() as db:
            query = delete(TelegramPending).where(
                TelegramPending.bot_id == self.service.bot_id,
                TelegramPending.admin_id == actor.id, TelegramPending.chat_id == str(chat_id))
            if not pending:
                query = query.where(TelegramPending.action == "conversation")
            for payload in db.execute(query.returning(TelegramPending.payload_json)).scalars():
                if ref := json.loads(payload or "{}").get("password_ref"):
                    self.service._delete_after_commit(db, ref)
            db.commit()

    def _continue_flow(self, actor, chat_id, text):
        flow = self._flow(actor, chat_id)
        if flow is None:
            return False
        if flow["flow"].startswith("ag_"):
            return self._agency_flow(actor, chat_id, text, flow)
        if self._commerce_flow(actor, chat_id, text, flow): return True
        if flow["flow"] == "find":
            self._cancel_flow(actor, chat_id)
            self._find(actor, chat_id, text)
        elif flow["flow"] == "wallet":
            from ng.telegram import shop
            self._cancel_flow(actor, chat_id)
            digits = "".join(ch for ch in text.translate(shop.PERSIAN) if ch.isdigit())
            after = shop.credit(self.service, actor, flow["customer_id"], int(digits) if digits else 0)
            self._audit_command(actor, "wallet_credit", "ok")
            self._say(chat_id, f"کیف پول شارژ شد. موجودی: {shop.toman(after)}")
            if user := shop.customer_chat(self.service, flow["customer_id"]):
                self._say(user, f"💳 کیف پول شما شارژ شد. موجودی: {shop.toman(after)}")
        elif flow["flow"] == "reply":
            self._cancel_flow(actor, chat_id)
            self._reply_customer(actor, chat_id, flow["customer_id"], text)
        elif flow["flow"] == "renew" and flow["step"] == "username":
            customer = self._customer_by_name(actor, text)
            if customer is None:
                raise Denied("out_of_scope")
            self._prompt_edit(actor, chat_id, "renew", customer["id"])
        elif flow["flow"] == "edit":
            action = flow["action"]
            if action == "group":
                self._prompt_edit(actor, chat_id, action, flow["customer_id"], query=text)
                return True
            self._prepare_edit(actor, chat_id, self.service.directory.customer_record(actor, flow["customer_id"]), text, action)
            self._cancel_flow(actor, chat_id)
        elif flow["flow"] == "create":
            self.service.directory._require(actor, "customers.create")
            if flow["step"] == "username":
                names = expand_usernames(text)
                if len(names) > 100:
                    raise ValueError("telegram_batch_limit")
                flow.update(username=text, step="password")
                self._save_flow(actor, chat_id, flow)
                self._say(chat_id, "رمز عبور جدید را در همین گفتگوی خصوصی ارسال کنید.", _inline([_nav_row(True)]))
            elif flow["step"] == "password":
                groups = self._creatable(actor, flow.get("reseller_id"))
                group = next((g for g in groups if g["id"] == flow["group_id"]), None)
                if group is None:
                    raise Denied("out_of_scope")
                self._cancel_flow(actor, chat_id)
                self._prepare_create(actor, chat_id, group, flow["username"], text, reseller_id=flow.get("reseller_id"))
        return True

    def _flow_callback(self, actor, chat_id, kind, value):
        if self._commerce_callback(actor, chat_id, kind, value): return True
        if kind == "cnav":
            flow = self._flow(actor, chat_id)
            self._cancel_flow(actor, chat_id, pending=value == "cancel")
            if value == "back" and flow and flow.get("flow") == "edit":
                self._show_customer(actor, chat_id, flow["customer_id"])
            elif value == "back" and flow and flow.get("flow") == "create":
                if flow["step"] == "password":
                    self._flow_callback_restart_username(actor, chat_id, flow)
                elif flow["step"] == "username" and flow.get("reseller_id"):
                    self._create_groups(actor, chat_id, flow["reseller_id"])
                else:
                    self._create(actor, chat_id)
            else:
                self.menu(actor, chat_id)
            return True
        if kind in {"renew", "expiry", "traffic", "group", "password"}:
            self._prompt_edit(actor, chat_id, kind, value)
            return True
        if kind == "chggrp":
            flow = self._flow(actor, chat_id)
            if not flow or flow.get("flow") != "edit" or flow.get("action") != "group":
                raise ValueError("conversation_expired")
            customer = self.service.directory.customer_record(actor, flow["customer_id"])
            self._prepare_edit(actor, chat_id, customer, value, "group")
            self._cancel_flow(actor, chat_id)
            return True
        if kind != "cgroup":
            return False
        flow = self._flow(actor, chat_id)
        if flow is None or flow.get("flow") != "create" or flow.get("step") != "group":
            raise ValueError("conversation_expired")
        self.service.directory._require(actor, "customers.create")
        if value not in {g["id"] for g in self._creatable(actor, flow.get("reseller_id"))}:
            raise Denied("out_of_scope")
        self._save_flow(actor, chat_id, {"flow": "create", "step": "username", "group_id": value, "reseller_id": flow.get("reseller_id")})
        self._say(chat_id, "نام کاربری جدید را ارسال کنید (یا ram{001-100}، حداکثر ۱۰۰ کاربر):", _inline([_nav_row(True)]))
        return True

    def _flow_callback_restart_username(self, actor, chat_id, flow):
        self.service.directory._require(actor, "customers.create")
        flow.pop("username", None)
        flow["step"] = "username"
        self._save_flow(actor, chat_id, flow)
        self._say(chat_id, "نام کاربری جدید را ارسال کنید:", _inline([_nav_row(True)]))

    def _prepare_create(self, actor, chat_id, group, username, password, services=None, reseller_id=None):
        names = expand_usernames(username)
        if len(names) > 100 or not password or len(password) > 128:
            raise ValueError("telegram_create_invalid")
        if services is not None:
            raise ValueError("creation_policy_from_group")                  # a new customer gets everything from the group; services are changed on the customer afterwards
        isp = reseller_id or self._isp(actor, group)
        preview = self.service.directory.preview_batch(actor, username, isp, group["id"])
        if preview["duplicates"]: raise ValueError("duplicate_customers")
        quote = self._quote(actor, isp, group["id"], "create", quantity=len(names))
        ref = self.service.secrets.put(password.encode())
        try:
            pending = self.service.new_pending(actor.id, chat_id, "create", group["id"],
                {"username": username, "password_ref": ref, "services": services, "reseller_id": isp, "quote": quote_identity(quote)})
        except Exception:
            self.service.secrets.delete(ref)
            raise
        self._say(chat_id, f"ساخت {len(names)} کاربر در ISP {quote['reseller']} / گروه {group['name']}؟ رمز عبور نمایش داده نمی‌شود.\n" + self._quote_text(quote),
                  _inline([[{"text": "تأیید", "callback_data": "ok:" + pending}, {"text": "لغو", "callback_data": "no:" + pending}]]))

    def _edit(self, actor, chat_id, argument, action):
        if not argument and action == "renew":
            self.service.directory._require(actor, "customers.renew")
            self._save_flow(actor, chat_id, {"flow": "renew", "step": "username"})
            return self._say(chat_id, "نام کاربری را برای تمدید ارسال کنید:", _inline([_nav_row(True)]))
        parts = shlex.split(argument)
        if len(parts) != 2:
            raise ValueError("arguments")
        customer = self._customer_by_name(actor, parts[0])
        if customer is None:
            raise Denied("out_of_scope")
        return self._prepare_edit(actor, chat_id, customer, parts[1], action)

    def _edit_permission(self, actor, action):
        permission = {"renew": "customers.renew", "expiry": "customers.expiry", "traffic": "customers.quota",
                      "group": "customers.group", "password": "customers.password.change"}[action]
        self.service.directory._require(actor, permission)

    def _prompt_edit(self, actor, chat_id, action, customer_id, *, query=""):
        self._edit_permission(actor, action)
        customer = self.service.directory.customer_record(actor, customer_id)
        prompts = {"renew": "تعداد روز تمدید را ارسال کنید:", "expiry": "تاریخ YYYY-MM-DD یا never را ارسال کنید:",
                   "traffic": "حجم را به گیگابایت یا unlimited یا inherit ارسال کنید:",
                   "password": "رمز تازه را در همین گفتگوی خصوصی ارسال کنید."}
        self._save_flow(actor, chat_id, {"flow": "edit", "action": action, "customer_id": customer_id})
        if action == "group":
            groups = [group for group in self._creatable(actor, customer["reseller_id"])
                      if query.casefold() in group["name"].casefold()]
            rows = [[{"text": group["name"], "callback_data": "chggrp:" + group["id"]}] for group in groups[:50]]
            title = "گروه جدید را انتخاب کنید یا بخشی از نام گروه را بفرستید."
            if not rows:
                title = "گروهی پیدا نشد. بخش دیگری از نام گروه را بفرستید."
            return self._say(chat_id, title, _inline(rows + [_nav_row(True)]))
        self._say(chat_id, f"{customer['username']} — {prompts[action]}", _inline([_nav_row(True)]))

    def _prepare_edit(self, actor, chat_id, customer, value, action):
        self._edit_permission(actor, action)
        if action != "renew": self.service.require_money_off()
        if action == "expiry" and value != "never":
            datetime.strptime(value, "%Y-%m-%d")
        if action == "traffic" and value not in {"inherit", "unlimited"} and not 1 <= int(value) <= 100000:
            raise ValueError("traffic_gib")
        payload = {"value": value}
        group = None
        if action == "group":
            group = next((group for group in self._creatable(actor, customer["reseller_id"])
                          if group["id"] == value), None)
            if group is None:
                raise Denied("out_of_scope")
        quote = None
        if action == "renew":
            days = int(value)
            if not 1 <= days <= 3650: raise ValueError("renew_days")
            quote = self._quote(actor, customer["reseller_id"], customer["group_id"], "renew", seconds=days*86400, customer_id=customer["id"])
            payload.update(reseller_id=customer["reseller_id"], group_id=customer["group_id"], quote=quote_identity(quote))
        if action == "password":
            payload = {"password_ref": self.service.secrets.put(value.encode())}
        pending = self.service.new_pending(actor.id, chat_id, action, customer["id"], payload)
        label = {"renew": "تمدید", "expiry": "تغییر انقضا", "traffic": "تغییر سهمیهٔ حجم",
                 "group": "تغییر گروه", "password": "تغییر رمز عبور"}[action]
        detail = self._quote_text(quote) if quote else group["name"] if group else value if action != "password" else ""
        self._say(chat_id, f"{label} برای {customer['username']} تأیید شود؟\n{detail}", _inline(
            [[{"text": "تأیید", "callback_data": "ok:" + pending}, {"text": "لغو", "callback_data": "no:" + pending}]]))

    def _execute(self, actor, pending):
        action, target, payload = pending["action"], pending["target_id"], pending["payload"]
        self.result_summary = None
        special = self._execute_commerce(actor, pending)
        if special is not None: return special
        directory = self.service.directory
        if action == "create":
            directory._require(actor, "customers.create")
            group = next((g for g in self._creatable(actor, payload.get("reseller_id")) if g["id"] == target), None)
            if group is None:
                raise Denied("out_of_scope")
            isp = payload.get("reseller_id") or self._isp(actor, group)
            self._assert_quote(actor, payload, target, "create", quantity=len(expand_usernames(payload["username"])))
            password = self.service.secrets.get(payload["password_ref"]).decode()
            names = expand_usernames(payload["username"])
            if len(names) > 100:
                raise ValueError("telegram_batch_limit")
            if len(names) > 1:
                made = directory.create_batch(actor, payload["username"], isp, target, password,
                    mode="atomic", idempotency_key="telegram:" + pending["id"], source="telegram")       # the services, validity, traffic and Multi-Login come from the group
                self._billing_receipt(actor, isp, pending["id"])
                if made["written"] != len(names):
                    raise ValueError("duplicate_customers")
                return [item["id"] for item in made["items"]]
            else:
                row = directory.create_customer(actor, isp, target, names[0], password,
                    idempotency_key="telegram:" + pending["id"])                              # everything comes from the group, like every other way of creating a customer
                self._billing_receipt(actor, isp, pending["id"])
                return [row.id]
        value = payload.get("value", "")
        if action == "renew":
            days = int(value)
            if not 1 <= days <= 3650:
                raise ValueError("renew_days")
            self._assert_quote(actor, payload, payload["group_id"], "renew", seconds=days*86400, customer_id=target)
            directory.update_customer(actor, target, renew_seconds=days * 86400, idempotency_key="telegram:" + pending["id"])
            self._billing_receipt(actor, payload["reseller_id"], pending["id"], kind="renew")
        elif action == "expiry":
            directory.update_customer(actor, target, clear_expiry=value == "never",
                expires_at=datetime.fromisoformat(value).replace(tzinfo=timezone.utc) if value != "never" else None)
        elif action == "traffic":
            if value in {"inherit", "unlimited"}:
                directory.update_customer(actor, target, quota_mode=value)
            else:
                amount = int(value)
                if amount < 1 or amount > 100000:
                    raise ValueError("traffic_gib")
                directory.update_customer(actor, target, quota_mode="limited", traffic_quota_bytes=amount * 1024**3)
        elif action == "group":
            directory._require(actor, "groups.read")
            customer = directory.customer_record(actor, target)
            if value not in {g["id"] for g in self._creatable(actor, customer["reseller_id"])}:
                raise Denied("out_of_scope")
            directory.update_customer(actor, target, group_id=value)
        elif action == "password":
            directory.set_password(actor, target, self.service.secrets.get(payload["password_ref"]).decode())
        elif action in {"enable", "disable"}:
            directory.update_customer(actor, target, status="active" if action == "enable" else "disabled")
        else:
            raise ValueError("action_invalid")
        return [target]

    def _prices(self, actor, chat_id, argument):
        groups = self._creatable(actor)
        if argument:
            groups = [g for g in groups if g["id"] == argument]
        lines = []
        for group in groups[:5]:
            for operation, label in (("create", "ساخت"), ("renew", "تمدید")):
                quote=self._quote(actor,self._isp(actor,group),group['id'],operation,enforce=False)
                amount=quote.get('display_amounts',{}).get('toman') if quote.get('priced') else None
                lines.append(f"{group['name']} / {label}: " + (amount + " تومان" if amount is not None else "قیمت حساب تعیین نشده"))
                if not quote.get('priced'):
                    # Retain the legacy family tariff browser, clearly distinguished from
                    # the effective account price used by Directory's billing gate.
                    for family in group.get('effective_services',group.get('services',[])):
                        tariff=self._quote(actor,self._isp(actor,group),group['id'],operation,enforce=False,family=family)
                        if tariff.get('priced'):
                            lines.append(f"{group['name']} / {FAMILY_LABELS[family]} / {label} تعرفه خانواده: " + tariff['display_amounts']['toman'] + " تومان — قیمت حساب در تأیید")
        if len(lines)>20:lines=lines[:20]+['حداکثر ۲۰ ردیف؛ /prices group-id']
        self._say(chat_id, "\n".join(lines) or "قیمت مجازی در دسترس نیست.")

    def _subscription(self, actor, chat_id, username):
        customer = self._customer_by_name(actor, username)
        if customer is None:
            raise Denied("out_of_scope")
        self._send_subscription(actor, chat_id, customer["id"])

    def _send_subscription(self, actor, chat_id, customer_id):
        delivery = SubscriptionDelivery(self.service.sessions, self.service.secrets, self.service.directory, lambda *_: None)
        delivery._may_reveal(actor, customer_id)
        with self.service.sessions() as db:
            row = db.get(ClientSubscription, customer_id)
            bot = db.get(TelegramBot, self.service.bot_id)
            if row is None or row.revoked_at is not None or not bot.public_origin:
                raise ValueError("existing_subscription_or_origin_missing")
            token = self.service.secrets.get(row.secret_ref).decode()
            origin = bot.public_origin
        self._say(chat_id, origin + "/api/sub/" + token)

    def _config_link(self, actor, chat_id, username):
        customer = self._customer_by_name(actor, username)               # inside this administrator's ISP scope, through the bot's narrowed access: another ISP's customer is simply not found
        if customer is None:
            raise Denied("out_of_scope")
        self._send_link(actor, chat_id, customer["id"])

    def _send_configs(self, actor, chat_id, customer_id, delivery=False):
        """The customer's ready configurations, to the paired administrator's own chat only: Classic servers with the username (the password only with
        `customers.password.reveal`), each Proxy link with its QR, each WireGuard file with its QR. The same builder as the panel's service popup; nothing is generated."""
        import base64
        from ng.business.services import effective_protocols
        from ng.domain.service_details import ServiceDetails
        from ng.models import Customer
        from ng.wireguard.service import WireGuardService
        directory = self.service.directory
        if not delivery and not directory._permits(actor, "customers.config.share"):
            raise Denied("permission")
        record = directory.customer_record(actor, customer_id)              # inside this administrator's scope, or Denied
        reveal = delivery or directory._permits(actor, "customers.password.reveal")      # delivery: the customer's own chat
        details = ServiceDetails(self.service.sessions, directory, WireGuardService(self.service.sessions, self.service.secrets, directory), None, self.service.secrets)
        with self.service.sessions() as db:
            customer = db.get(Customer, customer_id)
            group = db.get(Group, customer.group_id)
            allowed = effective_protocols(db, customer, group)
            classic = details.snapshot(db, customer, group, allowed, "classic_vpn", include_secret=reveal)
            wireguard = details.snapshot(db, customer, group, allowed, "wireguard")
            proxy = details.snapshot(db, customer, group, allowed, "proxy")
            origin = (db.get(TelegramBot, self.service.bot_id).public_origin or "").rstrip("/")
            self.service.root_directory._audit(db, actor.id, "telegram.configs_sent", "customer", customer.id, {"username": customer.username})
            db.commit()                                                          # the customer's stable L2TP / SSTP server choice, as the panel popup stores it
        name = customer.username
        sent = 0
        if classic["items"]:
            lines = [f"{name} — VPN کلاسیک", f"نام کاربری: {classic['username']}",
                     "رمز عبور: " + (classic["password"] if classic["password"] else "(برای این ربات نمایش داده نمی‌شود)")]
            for item in classic["items"]:
                hosts = [a["host"] for a in (item.get("assigned") or item["addresses"]) if a.get("host")]
                if hosts:
                    lines.append(f"{item['label'] or item['protocol'].upper()}: " + "، ".join(hosts))
            self._say(chat_id, "\n".join(lines)); sent += 1
        for item in proxy["items"]:
            if item["link"] and item["ready"]:
                self._file(chat_id, "sendPhoto", "photo", "qr.png", base64.b64decode(item["qr_png_base64"]), f"{name} — {item['protocol']} ({item['panel']})")
                self._say(chat_id, item["link"]); sent += 1
        if proxy.get("subscription_path") and origin:
            self._say(chat_id, f"{name} — پیوند اشتراک:\n{origin}{proxy['subscription_path']}")
        for peer in wireguard["items"]:
            if peer["status"] != "ok" or not peer["enabled"]:
                continue
            for index, profile in enumerate(peer["profiles"]):
                if profile["state"] != "enabled":
                    continue
                caption = f"{name} — WireGuard {profile['name']}"
                self._file(chat_id, "sendDocument", "document", f"{name}-{index + 1}.conf", profile["config"].encode(), caption)
                if profile.get("qr_png_base64"):
                    self._file(chat_id, "sendPhoto", "photo", "wg.png", base64.b64decode(profile["qr_png_base64"]), caption)
                sent += 1
        if not sent:
            self._say(chat_id, f"{name}: هنوز کانفیگ آماده‌ای ندارد.")

    def _file(self, chat_id, method, field, filename, data, caption) -> None:
        if self.service.operational(self.generation):
            self.transport.send_file(method, field, chat_id, filename, data, caption)

    # -- the reseller's own customers in the reseller's bot: purchase requests and support chat (no new tables: the customer's pairing is the address)

    def _operator_chats(self):
        from datetime import timedelta
        from ng.models import TelegramBinding
        from ng.timeutil import aware
        with self.service.sessions() as db:
            rows = db.scalars(select(TelegramBinding).where(TelegramBinding.bot_id == self.service.bot_id)).all()
            return [row.chat_id for row in rows if aware(row.expires_at or row.bound_at + timedelta(days=30)) > self.service.clock()]

    def _relay_to_isp(self, customer_id, username, kind, text=""):
        if kind != "buy":
            return self._ticket_message(customer_id, username, text)
        """A paired customer's purchase request or message, to every administrator paired with this (the customer's reseller's) bot, with Reply / Renew / Details."""
        chats = self._operator_chats()
        head = f"🛒 درخواست خرید / تمدید از {username}" if kind == "buy" else f"💬 پیام از {username}:\n{text[:3000]}"
        buttons = _inline([[{"text": "💬 پاسخ", "callback_data": "rp:" + customer_id}, {"text": "🔄 تمدید", "callback_data": "renew:" + customer_id},
                            {"text": "👤 مشخصات", "callback_data": "u:" + customer_id}]])
        for chat in chats:
            self._say(chat, head, buttons)
        return bool(chats)

    def _reply_customer(self, actor, chat_id, customer_id, text):
        from ng.models import TelegramCustomerBinding
        record = self.service.directory.customer_record(actor, customer_id)            # scope, or Denied
        with self.service.sessions() as db:
            row = db.get(TelegramCustomerBinding, (self.service.bot_id, customer_id))
            user = row.telegram_user_id if row is not None else None
        if not user:
            return self._say(chat_id, f"{record['username']} به این ربات وصل نیست؛ با «📲 دعوت به ربات» برایش لینک بسازید.")
        self._say(user, f"💬 پاسخ نماینده:\n{text[:3500]}")
        self._audit_command(actor, "reply", "sent")
        self._say(chat_id, f"پاسخ برای {record['username']} فرستاده شد.")

    # -- the shop (ng.telegram.shop): receipts, decisions and the customer's buttons

    def _wallet_of(self, customer_id):
        from ng.telegram import shop
        with self.service.sessions() as db:
            return shop.balance(db, customer_id)

    def _customer_receipt(self, chat_id, customer, message):
        from ng.telegram import shop
        file_id = message["photo"][-1]["file_id"]
        text, ident = shop.receipt(self.service, customer, file_id, message.get("caption", ""))
        self._say(chat_id, text)
        if ident:
            amount = shop.toman(int("".join(ch for ch in (message.get("caption") or "").translate(shop.PERSIAN) if ch.isdigit())))
            buttons = _inline([[{"text": "✅ تأیید و شارژ", "callback_data": "ta:" + ident}, {"text": "❌ رد", "callback_data": "tr:" + ident}],
                               [{"text": "👤 مشخصات", "callback_data": "u:" + customer.id}]])
            for chat in self._operator_chats():
                if self.service.operational(self.generation):
                    self.transport.send_photo(chat, file_id, f"🧾 رسید کارت‌به‌کارت از {customer.username}\nمبلغ: {amount}", buttons)

    def _decide_topup(self, actor, chat_id, topup_id, approve):
        from ng.telegram import shop
        data, after = shop.decide(self.service, actor, topup_id, approve)
        self._audit_command(actor, "topup_" + data["status"], "ok")
        user = shop.customer_chat(self.service, data["customer_id"])
        if approve:
            self._say(chat_id, f"✅ {shop.toman(data['amount'])} تأیید و به کیف پول اضافه شد. موجودی: {shop.toman(after)}")
            if user: self._say(user, f"✅ رسید شما تأیید شد و {shop.toman(data['amount'])} به کیف پول اضافه شد.\nموجودی: {shop.toman(after)}")
        else:
            if user:
                self._say(user, "❌ رسید شما تأیید نشد.")
                self._save_flow(actor, chat_id, {"flow": "ag_reject", "user": user})
                self._say(chat_id, "رسید رد شد. دلیل رد را بنویسید (برای مشتری فرستاده می‌شود):", _inline([[{"text": "❌ بدون دلیل", "callback_data": "cnav:cancel"}]]))
            else:
                self._say(chat_id, "رسید رد شد.")

    def _customer_shop(self, callback, chat_id, user, kind, value):
        from ng.telegram import shop
        customer = shop.paired_customer(self.service, user)
        if customer is None:
            return self._answer(callback, "این گزینه در دسترس نیست.")
        if kind == "sh":
            menu = shop.shop_menu(self.service, customer)
            if menu: self._say(chat_id, *menu)
        elif kind == "sw":
            self._say(chat_id, shop.wallet_text(self.service, customer), shop.wallet_buttons(self.service))
        elif kind == "sp":
            text, markup = shop.product_view(self.service, customer, value)
            self._say(chat_id, text, markup)
        elif kind == "sc":
            shop.await_code(self.service, user, value)
            self._say(chat_id, "🎟 کد تخفیف را بفرستید:")
        elif kind == "sb":
            message_id = (callback.get("message") or {}).get("message_id")
            key = f"{customer.id[:8]}:{value}:{message_id}" if message_id else (callback.get("id") or value)        # the same button pressed twice is one purchase
            ok, text, product = shop.buy(self.service, customer, value, key, code=shop.pending_code(self.service, user, value))
            self._say(chat_id, text)
            if ok:
                for chat in self._operator_chats():
                    self._say(chat, f"🛒 {customer.username} خرید کرد: {product['title']} — {shop.toman(product['price'])} (از کیف پول)")
        return self._answer(callback)

    def _invite_customer(self, actor, chat_id, customer_id):
        """A one-day, one-time link that pairs the customer's own Telegram with this bot (the same pairing the customer's app makes)."""
        from ng.telegram import customer as customer_chat
        record = self.service.directory.customer_record(actor, customer_id)
        made = customer_chat.issue(self.service, customer_id, minutes=24 * 60)
        self._audit_command(actor, "invite", "issued")
        self._say(chat_id, f"لینک ورود {record['username']} به ربات (یک‌بار مصرف، ۲۴ ساعت). آن را فقط برای همین کاربر بفرستید:\n"
                           f"https://t.me/{made['bot_username']}?start={made['start_parameter']}")

    def _send_link(self, actor, chat_id, customer_id):
        """The customer's personal configuration link, to the paired administrator's own chat only. The same mechanism and permission (`customers.config.share`, which the bot
        must also carry as a capability) as the panel's Personal link dialog: an existing link is repeated, otherwise one is created with the default lifetime and no password
        display. Never a password; the token is never audited or logged."""
        from ng.portal.service import CustomerPortal
        with self.service.sessions() as db:
            origin = db.get(TelegramBot, self.service.bot_id).public_origin
        if not origin:
            raise ValueError("public_origin_missing")
        portal = CustomerPortal(self.service.sessions, self.service.directory, None, self.service.secrets)
        issued = portal.issue(actor, customer_id)
        when = (issued["expires_at"] or "")[:10] or "نامحدود"
        self._say(chat_id, f"{issued['customer']['username']} — پیوند شخصی تنظیمات، اعتبار: {when}. پیوند را فقط به همین کاربر بدهید.\n{origin.rstrip('/')}{issued['path']}")
