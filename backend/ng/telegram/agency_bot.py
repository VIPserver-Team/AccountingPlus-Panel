"""Agency management inside the Telegram bot, plus the mandatory phone registration.

Everything here calls AgencyService / Directory; the bot keeps no money, stock or price of its own and decides no access: scope and GOD-only rules are the
service's. A phone number is collected ONLY by a GOD-owned bot (request_contact, contact.user_id must equal the sender); every other bot sends the person there
with a link and learns only "registered", never the number.
"""
import os
import time
import uuid

from sqlalchemy import select

from ng.agency.service import AgencyError
from ng.domain.rbac import Denied, owner_like
from ng.models import Admin, TelegramBot
from ng.telegram import ui
from ng.telegram.legacy import _inline, _nav_row
from ng.telegram.shop import PERSIAN, toman

SHARE = {"keyboard": [[{"text": "📲 اشتراک‌گذاری شماره", "request_contact": True}]], "resize_keyboard": True, "one_time_keyboard": True}
REMOVE = {"remove_keyboard": True}
ERRORS = {"insufficient_funds": "موجودی کیف پول کافی نیست.", "insufficient_quota": "موجودی اکانت این گروه کافی نیست.", "group_not_offered": "این گروه برای این خریدار قیمت یا مجوز ندارد.",
          "amount_invalid": "مبلغ معتبر نیست.", "quantity_invalid": "تعداد معتبر نیست.", "price_invalid": "قیمت معتبر نیست.", "phone_invalid": "شماره معتبر نیست.",
          "buyer_not_direct": "قیمت فقط برای زیرمجموعهٔ مستقیم، «همهٔ نمایندگان» یا مشتریان تعیین می‌شود.", "god_only": "این امکان فقط برای GOD است.",
          "not_below_you": "این نماینده زیرمجموعهٔ شما نیست.", "group_not_allowed_for_you": "این گروه برای شما مجاز نیست.", "reason_required": "دلیل لازم است.",
          "group_duration_missing": "مدت این گروه هنوز تعیین نشده است؛ Administrator باید در پنل (گروه‌ها) مدت آن را مشخص کند.", "agent_inactive": "نماینده غیرفعال است.", "agent_name_taken": "نمایندهٔ دیگری با این نام هست.", "name_invalid": "نام معتبر نیست.", "permission": "اجازهٔ این کار را ندارید.", "not_a_party": "فروش سهمیه را فقط بالادست مستقیم انجام می‌دهد؛ برای این نماینده از «تأمین سهمیه» استفاده کنید.", "phone_change_needs_god": "تغییر شماره فقط با تأیید GOD ممکن است.", "contact_not_yours": "فقط شمارهٔ خودِ همین حساب تلگرام پذیرفته می‌شود."}


def number(text) -> int:
    digits = "".join(ch for ch in str(text).translate(PERSIAN) if ch.isdigit())
    return int(digits) if digits else 0


class AgencyBot:
    _origins: dict = {}

    # -- phone gate ------------------------------------------------------------------------------------------------------------------

    def _gate_on(self) -> bool:
        return os.environ.get("NG_AGENCY_PHONE_GATE", "1") != "0"

    def _is_god_bot(self, db=None) -> bool:
        with self.service.sessions() as db:
            bot = db.get(TelegramBot, self.service.bot_id)
            owner = db.get(Admin, bot.owner_admin_id) if bot and bot.owner_admin_id else None
            return owner is not None and (owner.role == "owner" or self.service.root_directory._holds_god(db, owner))

    def _central_username(self):
        with self.service.sessions() as db:
            for bot in db.scalars(select(TelegramBot).where(TelegramBot.enabled == 1, TelegramBot.username != "")).all():
                owner = db.get(Admin, bot.owner_admin_id) if bot.owner_admin_id else None
                if owner is not None and (owner.role == "owner" or self.service.root_directory._holds_god(db, owner)):
                    return bot.username
        return None

    def _phone_blocked(self, chat_id, user, message=None) -> bool:
        """True when this person has no registered phone yet (the update is consumed here)."""
        agency = self.service.root_agency()
        if self._gate_on() and agency.is_registered(user) and self._is_god_bot():
            text = ((message or {}).get("text") or "").strip()
            contact = (message or {}).get("contact")
            if text == "/phone":
                self._say(chat_id, "برای تغییر شماره، شمارهٔ جدید همین حساب تلگرام را بفرستید. تغییر پس از تأیید GOD اعمال می‌شود.", SHARE)
                return True
            if contact:
                try:
                    out = agency.register_phone(user, contact.get("user_id"), contact.get("phone_number"), self.service.bot_id)
                except (AgencyError, ValueError) as exc:
                    self._say(chat_id, ERRORS.get(str(exc), "شماره ثبت نشد."), REMOVE)
                    return True
                self._say(chat_id, "درخواست تغییر شماره برای تأیید GOD ثبت شد." if out.get("change_requested") else "✅ شمارهٔ شما همان است.", REMOVE)
                if out.get("change_requested"):
                    self._notify_gods("📱 درخواست تغییر شماره ثبت شد.", _inline([[{"text": "📱 بررسی درخواست‌ها", "callback_data": "ag:pcs"}]]))
                return True
        if not self._gate_on() or agency.is_registered(user):
            return False
        if self._is_god_bot():
            contact = (message or {}).get("contact")
            if contact:
                try:
                    agency.register_phone(user, contact.get("user_id"), contact.get("phone_number"), self.service.bot_id)
                except (AgencyError, ValueError) as exc:
                    self._say(chat_id, ERRORS.get(str(exc), "شماره ثبت نشد."), SHARE)
                    return True
                self._say(chat_id, "✅ شماره ثبت شد.", REMOVE)
                origin = self._origins.pop(user, None)
                if origin:
                    with self.service.sessions() as db:
                        back = db.get(TelegramBot, origin)
                        if back is not None and back.username:
                            self._say(chat_id, "برای بازگشت به فروشگاه بزنید:", _inline([[{"text": "🛒 بازگشت به فروشگاه", "url": f"https://t.me/{back.username}"}]]))
                            return True
                self._message({**message, "contact": None, "text": self._origins.pop("cmd:" + user, "/start")})
                return True
            text = (message or {}).get("text") or ""
            if text.startswith("/start ") and not text.startswith("/start reg_"):
                self._origins["cmd:" + user] = text[:120]                    # an activation link: replayed right after the number is registered
            if text.startswith("/start reg_"):
                self._origins[user] = text.split("reg_", 1)[1].strip()[:32]
            self._say(chat_id, "برای استفاده از ربات، ابتدا شماره موبایل خود را با دکمهٔ زیر ثبت کنید. فقط شمارهٔ همین حساب تلگرام پذیرفته می‌شود.", SHARE)
            return True
        central = self._central_username()
        if central is None:
            self._say(chat_id, "ثبت شماره هنوز فعال نشده است؛ لطفاً با پشتیبانی تماس بگیرید.")
        else:
            self._say(chat_id, "برای ادامه، یک‌بار شماره موبایل خود را در ربات مرکزی ثبت کنید (شماره به نماینده‌ها داده نمی‌شود). سپس به همین‌جا برگردید.",
                      _inline([[{"text": "📲 ثبت شماره", "url": f"https://t.me/{central}?start=reg_{self.service.bot_id}"}]]))
        return True

    def _notify_gods(self, text, markup):
        from ng.models import TelegramBinding
        with self.service.sessions() as db:
            for b in db.scalars(select(TelegramBinding).where(TelegramBinding.bot_id == self.service.bot_id)).all():
                admin = db.get(Admin, b.admin_id)
                if admin is not None and (admin.role == "owner" or self.service.root_directory._holds_god(db, admin)):
                    self._say(b.chat_id, text, markup)

    # -- hub -------------------------------------------------------------------------------------------------------------------------

    def _agency(self, actor, chat_id, _argument=""):
        agency = self.service.root_agency()
        with self.service.sessions() as db:
            own = agency.own_id(db, actor)
        self._card(actor, chat_id, own, hub=True)

    def _card(self, actor, chat_id, rid, hub=False):
        agency, god = self.service.root_agency(), owner_like(actor)
        data = agency.card(actor, rid)
        # one line per group: stock, what he pays, what his customers pay
        buy, retail = {p["group"]: p["price"] for p in data["buy_prices"]}, {p["group"]: p["price"] for p in data["sell_prices"] if p["buyer_key"] == "customers"}
        stock = {q["group"]: q["quantity"] for q in data["quota"]}
        groups = []
        for name in sorted({*stock, *buy, *retail}):
            prices = " · ".join(t for t in (f"خرید {buy[name]:,}" if name in buy else "", f"فروش {retail[name]:,}" if name in retail else "") if t)
            groups.append(f"  {'🟢' if stock.get(name, 0) else '⚪'} {name}: {stock.get(name, 0)} عدد" + (f"  ({prices})" if prices else ""))
        bots = "، ".join("@" + b["username"] for b in data["bots"] if b["username"]) or "ندارد"
        lines = [f"🏢 {data['name']}  {'🟢 فعال' if data['status'] == 'active' else '🔴 غیرفعال'}", ui.LINE]
        if not data["is_god_row"]:
            lines += [f"⬆️ بالادست: {data['upstream_name']}", f"💰 کیف پول: {toman(data['wallet'])}", "", "📦 موجودی اکانت", *(groups or ["  هنوز گروهی تعیین نشده است"])]
        lines += ["", f"👤 مشتری: {data['users']:,} مستقیم · {data['all_users']:,} در کل شاخه", f"👥 نماینده: {data['direct_agents']} مستقیم · {data['all_agents']} در کل شاخه", f"🤖 ربات فروش: {bots}"]
        if god:
            lines.append("📱 شماره: " + ("، ".join(data.get("phone") or []) or "ثبت نشده"))
        short = rid[:8]
        with self.service.sessions() as db:
            mine = agency.own_id(db, actor) == rid
        if mine:
            rows = [[{"text": "👥 مدیریت نمایندگان", "callback_data": f"ag:list|{short}"}, {"text": "🔎 جستجوی نماینده", "callback_data": "ag:find"}],
                    [{"text": "💳 شارژ نماینده", "callback_data": "ag:pick|chg"}, {"text": "🎁 تأمین سهمیه", "callback_data": "ag:pick|sup"}] if god else
                    [{"text": "🛒 خرید سهمیه", "callback_data": "ag:buy"}, {"text": "📦 فروش سهمیه", "callback_data": "ag:pick|sell"}],
                    [{"text": "🏷 قیمت فروش به مشتری", "callback_data": "ag:prc|customers"}] + ([] if god else [{"text": "💳 شارژ نماینده", "callback_data": "ag:pick|chg"}]),
                    [{"text": "💳 تراکنش‌ها", "callback_data": f"ag:led|{short}"}, {"text": "📊 گزارش فروش", "callback_data": f"ag:rep|{short}"}],
                    [{"text": "🤖 ربات فروش", "callback_data": "ag:shop"}, {"text": "👤 کاربران زیرشاخه", "callback_data": f"ag:usr|{short}"}],
                    [{"text": "👥 ساخت گروهی", "callback_data": "ag:bulk"}, {"text": "➕ ایجاد نماینده", "callback_data": f"ag:new|{short}"}]]
            if not god:
                rows.append([{"text": "🧾 شارژ کیف پول من", "callback_data": "ag:pay"}])
        else:
            rows = [[{"text": "👥 زیرمجموعه‌ها", "callback_data": f"ag:list|{short}"}, {"text": "👤 کاربران", "callback_data": f"ag:usr|{short}"}],
                    [{"text": "💳 شارژ کیف پول", "callback_data": f"ag:chg|{short}"}, {"text": "↩️ کاهش / اصلاح", "callback_data": f"ag:rec|{short}"}],
                    [{"text": "🛒 فروش سهمیه", "callback_data": f"ag:sell|{short}"}, {"text": "🏷 قیمت برای او", "callback_data": f"ag:prc|{short}"}],
                    [{"text": "🔐 دسترسی‌ها", "callback_data": f"ag:prm|{short}"}, {"text": "📊 گزارش", "callback_data": f"ag:rep|{short}"}],
                    [{"text": "💳 تراکنش‌ها", "callback_data": f"ag:led|{short}"}, {"text": "➕ زیرمجموعه", "callback_data": f"ag:new|{short}"}]]
            if god:
                rows.append([{"text": "🎁 تأمین سهمیه (GOD)", "callback_data": f"ag:sup|{short}"}])
            rows.append([{"text": "⛔ غیرفعال کردن" if data["status"] == "active" else "✅ فعال کردن", "callback_data": f"ag:tog|{short}"}, {"text": "⬅️ بازگشت", "callback_data": "ag:home"}])
        if god and mine:
            rows.append([{"text": "📱 فهرست شماره‌ها", "callback_data": "ag:book"}, {"text": "📱 تغییر شماره‌ها", "callback_data": "ag:pcs"}])
        rows.append([{"text": "🏠 منوی اصلی", "callback_data": "nav:"}])
        self._say(chat_id, "\n".join(lines), _inline(rows))

    # -- flows and callbacks ---------------------------------------------------------------------------------------------------------

    def _resolve(self, actor, short):
        agency = self.service.root_agency()
        items = agency.tree(actor)["items"]
        match = [i["id"] for i in items if i["id"].startswith(short)]
        if len(match) != 1:
            raise Denied("out_of_scope")
        return match[0]

    def _groups_for(self, actor, buyer=None, seller_view=False):
        """(id, name) pairs this step may use, read live from AccountingPlus: GOD every group; anyone else what the buyer is offered (or what he may buy himself)."""
        agency = self.service.root_agency()
        if buyer is None and owner_like(actor):
            return [(g["id"], g["name"]) for g in self.service.root_directory.list_groups(actor)]
        if buyer is None:
            with self.service.sessions() as db:
                buyer = agency.own_id(db, actor)
        return [(p["group_id"], p["group"]) for p in agency.card(actor, buyer)["buy_prices"]]

    def _pick_group(self, actor, chat_id, title, callback, buyer=None, seller_view=False):
        groups = self._groups_for(actor, buyer, seller_view)
        if not groups:
            extra = [[{"text": "🏷 تعیین قیمت و گروه", "callback_data": f"ag:prc|{buyer[:8]}"}]] if buyer and owner_like(actor) else []
            return self._say(chat_id, "هنوز گروهی با قیمت برای این خریدار تعریف نشده است.", _inline(extra + [[{"text": "🏠 منوی اصلی", "callback_data": "nav:"}]]))
        rows = [[{"text": f"📦 {name}", "callback_data": f"{callback}|{gid[:8]}"}] for gid, name in groups[:40]]
        rows.append(_nav_row(False))
        self._say(chat_id, title, _inline(rows))
        return None

    def _group_id(self, actor, short, buyer=None, seller_view=False):
        match = [i for i, _ in self._groups_for(actor, buyer, seller_view) if i.startswith(short)]
        if len(match) != 1:
            raise Denied("out_of_scope")
        return match[0]

    def _agency_callback(self, actor, chat_id, value):
        agency = self.service.root_agency()
        cmd, _, rest = value.partition("|")
        args = rest.split("|") if rest else []
        flow = lambda **kw: self._save_flow(actor, chat_id, {"nonce": uuid.uuid4().hex, **kw})
        cancel = {"cancel": [[{"text": "❌ لغو", "callback_data": "cnav:cancel"}]]}
        try:
            if self._extra_callback(actor, chat_id, cmd, args) or self._manage_callback(actor, chat_id, cmd, args):
                return None
            if cmd == "home":
                return self._agency(actor, chat_id)
            if cmd == "card":
                return self._card(actor, chat_id, self._resolve(actor, args[0]))
            if cmd == "list":
                rid = self._resolve(actor, args[0])
                items = [i for i in agency.tree(actor)["items"] if i["parent_id"] == rid]
                rows = [[{"text": f"{'🟢' if i['status'] == 'active' else '🔴'} {i['name']} — {toman(i['wallet'])} — 👤{i['users']}", "callback_data": f"ag:card|{i['id'][:8]}"}] for i in items[:40]]
                rows.append([{"text": "⬅️ بازگشت", "callback_data": f"ag:card|{args[0]}"}, {"text": "🏠 منوی اصلی", "callback_data": "nav:"}])
                return self._say(chat_id, f"👥 زیرمجموعه‌های مستقیم ({len(items)}):" if items else "زیرمجموعه‌ای ندارد.", _inline(rows))
            if cmd == "find":
                flow(flow="ag_find")
                return self._say(chat_id, "بخشی از نام نماینده را بفرستید:", _inline(cancel["cancel"]))
            if cmd == "book":
                items = agency.phone_book(actor)["items"]
                text = "\n".join(f"{i['phone']} — {i['name'] or 'بدون حساب'}" + (f" ({i['owner']})" if i["owner"] else "") for i in items[:50]) or "هنوز شماره‌ای ثبت نشده است."
                return self._say(chat_id, f"📱 شماره‌های ثبت‌شده ({len(items)})\n━━━━━━━━━━━━━━\n{text}" + ("\nفهرست کامل در پنل است." if len(items) > 50 else ""), _inline([[{"text": "🏠 منوی اصلی", "callback_data": "nav:"}]]))
            if cmd in {"chg", "rec"}:
                rid = self._resolve(actor, args[0])
                flow(flow="ag_money", mode=cmd, rid=rid)
                return self._say(chat_id, "مبلغ (تومان) را بفرستید:", _inline(cancel["cancel"]))
            if cmd == "new":
                rid = self._resolve(actor, args[0])
                flow(flow="ag_new", step="name", parent=rid)
                return self._say(chat_id, "نام نمایندهٔ جدید را بفرستید:", _inline(cancel["cancel"]))
            if cmd == "led":
                rid = self._resolve(actor, args[0])
                rows = agency.ledger(actor, rid, "wallet", 10)
                text = "\n".join(f"{r['at'][:16]} {r['kind']} {r['delta']:+,} → {r['balance_after']:,}" for r in rows) or "تراکنشی نیست."
                return self._say(chat_id, "📈 ۱۰ تراکنش آخر کیف پول:\n" + text, _inline([[{"text": "⬅️ بازگشت", "callback_data": f"ag:card|{args[0]}"}]]))
            if cmd == "inv":
                return self._agency_invite(actor, chat_id, self._resolve(actor, args[0]))
            if cmd == "pick":
                mode = args[0]
                items = [i for i in agency.tree(actor)["items"] if not i["is_god_row"]]
                with self.service.sessions() as db:
                    own = agency.own_id(db, actor)
                items = [i for i in items if i["id"] != own]
                page = int(args[1]) if len(args) > 1 else 0
                rows = [[{"text": f"🏢 {i['name']} — {toman(i['wallet'])}", "callback_data": f"ag:{mode}|{i['id'][:8]}"}] for i in items[page * 20:page * 20 + 20]]
                nav = ([{"text": "◀️ قبلی", "callback_data": f"ag:pick|{mode}|{page - 1}"}] if page else []) + ([{"text": "بعدی ▶️", "callback_data": f"ag:pick|{mode}|{page + 1}"}] if len(items) > (page + 1) * 20 else [])
                rows += ([nav] if nav else []) + [[{"text": "🏠 منوی اصلی", "callback_data": "nav:"}]]
                return self._say(chat_id, f"نماینده را انتخاب کنید ({len(items)}):" if items else "نماینده‌ای زیرمجموعهٔ شما نیست.", _inline(rows))
            if cmd == "ok":
                return self._agency_commit(actor, chat_id)
            if cmd == "tog":
                rid = self._resolve(actor, args[0])
                row = next(i for i in agency.tree(actor)["items"] if i["id"] == rid)
                self.service.root_directory.update_reseller(actor, rid, status="disabled" if row["status"] == "active" else "active")
                return self._card(actor, chat_id, rid)
            if cmd == "sup":
                rid = self._resolve(actor, args[0])
                return self._pick_group(actor, chat_id, "گروه سهمیه:", f"ag:supg|{args[0]}")
            if cmd == "supg":
                flow(flow="ag_qty", mode="supply", rid=self._resolve(actor, args[0]), gid=self._group_id(actor, args[1]))
                return self._say(chat_id, "تعداد سهمیه را بفرستید:", _inline(cancel["cancel"]))
            if cmd == "sell":
                rid = self._resolve(actor, args[0])
                return self._pick_group(actor, chat_id, "کدام گروه به او فروخته شود؟", f"ag:sellg|{args[0]}", buyer=rid)
            if cmd == "sellg":
                rid = self._resolve(actor, args[0])
                flow(flow="ag_qty", mode="trade", rid=rid, gid=self._group_id(actor, args[1], buyer=rid))
                return self._say(chat_id, "تعداد سهمیه را بفرستید:", _inline(cancel["cancel"]))
            if cmd == "buy":
                with self.service.sessions() as db:
                    own = agency.own_id(db, actor)
                return self._pick_group(actor, chat_id, "از بالادست کدام گروه را بخرید؟", "ag:buyg", buyer=own)
            if cmd == "buyg":
                with self.service.sessions() as db:
                    own = agency.own_id(db, actor)
                flow(flow="ag_qty", mode="trade", rid=own, gid=self._group_id(actor, args[0], buyer=own))
                return self._say(chat_id, "تعداد سهمیه را بفرستید:", _inline(cancel["cancel"]))
            if cmd == "prc":
                key = args[0] if args[0] in {"customers", "*"} else self._resolve(actor, args[0])
                return self._pick_group(actor, chat_id, "قیمت کدام گروه را تعیین می‌کنید؟", f"ag:prg|{args[0]}", seller_view=True)
            if cmd == "prg":
                key = args[0] if args[0] in {"customers", "*"} else self._resolve(actor, args[0])
                gid = self._group_id(actor, args[1], seller_view=True)
                flow(flow="ag_price", buyer=key, gid=gid)
                return self._say(chat_id, "قیمت هر اکانت (تومان) را بفرستید. برای حذف قیمت (عدم عرضهٔ این گروه) «-» بفرستید:", _inline(cancel["cancel"]))
        except (Denied, AgencyError, ValueError, StopIteration) as exc:
            return self._say(chat_id, ERRORS.get(str(exc), "عملیات انجام نشد."))
        return None

    def _agency_flow(self, actor, chat_id, text, flow):
        agency = self.service.root_agency()
        kind, nonce = flow["flow"], flow.get("nonce", uuid.uuid4().hex)
        try:
            if kind == "ag_find":
                self._cancel_flow(actor, chat_id)
                needle = text.strip().lower()
                items = [i for i in agency.tree(actor)["items"] if needle and needle in i["name"].lower()][:30]
                rows = [[{"text": f"🏢 {i['name']}", "callback_data": f"ag:card|{i['id'][:8]}"}] for i in items] + [[{"text": "🏠 منوی اصلی", "callback_data": "nav:"}]]
                self._say(chat_id, f"{len(items)} نتیجه:" if items else "نتیجه‌ای نبود.", _inline(rows))
            elif kind in {"ag_money", "ag_qty"}:
                value = number(text)
                if not value:
                    self._say(chat_id, "یک عدد معتبر بفرستید.")
                    return True
                flow["value"] = value
                self._save_flow(actor, chat_id, flow)
                card = agency.card(actor, flow["rid"])
                if kind == "ag_money":
                    what = ("💳 شارژ کیف پول" if flow["mode"] == "chg" else "↩️ کاهش موجودی") + f"\nمبلغ: {toman(value)}\nموجودی فعلی: {toman(card['wallet'])}"
                else:
                    name = next((n for i, n in self._groups_for(actor, flow["rid"] if flow["mode"] == "trade" else None) if i == flow["gid"]), "")
                    held = next((q["quantity"] for q in card["quota"] if q["group_id"] == flow["gid"]), 0)
                    what = ("🎁 تأمین سهمیه" if flow["mode"] == "supply" else "📦 انتقال سهمیه") + f"\nگروه: {name}\nتعداد: {value}\nموجودی فعلی: {held}"
                    if flow["mode"] == "trade":
                        unit = next((p["price"] for p in card["buy_prices"] if p["group_id"] == flow["gid"]), 0)
                        what += f"\nمبلغ کل: {toman(unit * value)}"
                self._say(chat_id, f"🧾 تأیید نهایی\n━━━━━━━━━━━━━━\n🏢 {card['name']}\n{what}", _inline([[{"text": "✅ تأیید", "callback_data": "ag:ok"}, {"text": "❌ لغو", "callback_data": "cnav:cancel"}]]))
            elif kind == "ag_price":
                self._cancel_flow(actor, chat_id)
                price = None if text.strip() == "-" else number(text)
                if price == 0 and text.strip() != "0":
                    raise AgencyError("price_invalid")
                agency.set_price(actor, flow["buyer"], flow["gid"], price)
                self._say(chat_id, "✅ قیمت حذف شد." if price is None else f"✅ قیمت ثبت شد: {toman(price)}")
            elif self._extra_flow(actor, chat_id, text, flow):
                pass
            elif kind in {"ag_prod", "ag_shopset"}:
                self._manage_flow(actor, chat_id, text, flow)
            elif kind == "ag_new":
                self._agency_new(actor, chat_id, text, flow)
        except (Denied, AgencyError, ValueError) as exc:
            self._cancel_flow(actor, chat_id)
            self._say(chat_id, ERRORS.get(str(exc), "عملیات انجام نشد: " + str(exc)[:80]))
        return True

    def _agency_commit(self, actor, chat_id):
        """Run the confirmed money / quota step once: the flow (and its idempotency nonce) is consumed."""
        flow = self._flow(actor, chat_id)
        if not flow or "value" not in flow:
            return self._say(chat_id, "زمان این گفتگو به پایان رسیده است.")
        self._cancel_flow(actor, chat_id)
        agency, value, key = self.service.root_agency(), flow["value"], "bot-" + flow["nonce"]
        back = _inline([[{"text": "🏢 مشخصات", "callback_data": f"ag:card|{flow['rid'][:8]}"}, {"text": "🏠 منوی اصلی", "callback_data": "nav:"}]])
        if flow["flow"] == "ag_money":
            out = agency.credit(actor, flow["rid"], value, key) if flow["mode"] == "chg" else agency.recall(actor, flow["rid"], value, key, "bot correction")
            return self._say(chat_id, f"✅ انجام شد. موجودی کیف پول: {toman(out['balance'])}", back)
        if flow["mode"] == "supply":
            out = agency.supply(actor, flow["rid"], flow["gid"], value, key)
            return self._say(chat_id, f"✅ سهمیه تأمین شد. موجودی اکانت: {out['quantity']}", back)
        out = agency.trade(actor, flow["rid"], flow["gid"], value, key)
        return self._say(chat_id, f"✅ انجام شد: {value} × {toman(out['unit_price'])} = {toman(out['total'])}\nموجودی اکانت خریدار: {out['quantity']}", back)

    def _agency_new(self, actor, chat_id, text, flow):
        self._cancel_flow(actor, chat_id)
        out = self.service.root_agency().create_agent(actor, text, flow["parent"])
        self._say(chat_id, f"✅ نمایندهٔ «{text.strip()}» ساخته شد و در ساختار نمایندگی ثبت شد.\nکار او فقط با ربات است و ورود وب ندارد.\n\nحالا گروه‌ها و قیمت او را تعیین کنید و لینک فعال‌سازی را برایش بفرستید:",
                  _inline([[{"text": "🔗 لینک فعال‌سازی", "callback_data": f"ag:inv|{out['id'][:8]}"}], [{"text": "🏷 گروه‌ها و قیمت او", "callback_data": f"ag:prc|{out['id'][:8]}"}],
                           [{"text": "🏢 مشخصات", "callback_data": f"ag:card|{out['id'][:8]}"}]]))

    def _agency_invite(self, actor, chat_id, rid):
        """A one-time activation link for the agent's own Telegram account (24 h). He registers his phone first, then is bound."""
        from datetime import timedelta
        from secrets import choice
        from ng.models import TelegramBot, TelegramPairing
        from ng.telegram.service import ALPHABET, _hash
        agency = self.service.root_agency()
        with self.service.sessions() as db:
            agency._scoped(db, actor, rid, strict=True)
            admin = db.scalar(select(Admin).where((Admin.reseller_id == rid) | (Admin.home_reseller_id == rid)).order_by(Admin.created_at))
            bot = db.get(TelegramBot, self.service.bot_id)
            if admin is None or not bot.username:
                raise AgencyError("agent_has_no_login")
            code = "".join(choice(ALPHABET) for _ in range(12))
            db.add(TelegramPairing(code_hash=_hash(code), bot_id=bot.id, admin_id=admin.id, expires_at=self.service.clock() + timedelta(hours=24)))
            self.service.root_directory._audit(db, actor.id, "agency.invite", "reseller", rid, {})
            db.commit()
        self._say(chat_id, f"🔗 لینک فعال‌سازی نماینده (۲۴ ساعت، یک‌بار مصرف):\nhttps://t.me/{bot.username}?start={code}\n\nاین لینک را فقط به خود نماینده بدهید.")
