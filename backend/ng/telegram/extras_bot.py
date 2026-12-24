"""Bulk creation, app downloads, discount codes, support tickets, agent payment receipts and the sales-bot setup link. All state is in AccountingPlus."""
import secrets
import uuid

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from ng.agency import extras
from ng.agency.service import AgencyError
from ng.domain.rbac import Denied, owner_like
from ng.models import (Admin, AgencyPayment, AgencyQuota, AppGuide, Customer, DiscountCode, Group, Reseller, ShopOrder, SupportMessage, SupportTicket,
                       TelegramBinding, TelegramBot, TelegramCustomerBinding)
from ng.telegram import shop
from ng.telegram.legacy import _inline

HELP_URL = "https://help.vipserver.net"
HOME = [{"text": "🏠 منوی اصلی", "callback_data": "nav:"}]
CANCEL = [{"text": "❌ لغو", "callback_data": "cnav:cancel"}]
STATUS = {"open": "🟡 باز", "answered": "🟢 پاسخ داده شد", "need_info": "❓ منتظر توضیح شما", "composing": "✍️ در حال نوشتن", "closed": "⚫ بسته"}
BULK_MAX = 100


class Extras:
    # -- apps and help -------------------------------------------------------------------------------------------------------------------

    def _apps(self, chat_id):
        """Download links read live from the Owner's application registry (panel: Application -> guides), never fixed here."""
        with self.service.sessions() as db:
            guides = db.scalars(select(AppGuide).where(AppGuide.enabled == 1, AppGuide.protocol == "openvpn").order_by(AppGuide.position, AppGuide.app_name)).all()
            android = next((g for g in guides if g.platform == "android" and g.app_url), None)
            ios = next((g for g in guides if g.platform == "ios" and g.app_url), None)
            rows = []
            if android:
                rows.append([{"text": f"📲 اندروید — {android.app_name}"[:60], "url": android.app_url}])
            if ios:
                rows.append([{"text": f"🍎 آیفون — {ios.app_name}"[:60], "url": ios.app_url}])
        rows.append([{"text": "📘 راهنمای نصب و اتصال", "url": HELP_URL}])
        self._say(chat_id, "📲 دانلود برنامه‌ها\n━━━━━━━━━━━━━━\nاندروید: برنامهٔ VIPServer\nآیفون: OpenVPN Connect (فقط برای پروتکل OpenVPN)\nبرای پروتکل‌های دیگر راهنما را ببینید.", _inline(rows))

    def _apps_menu(self, actor, chat_id, _argument=""):
        self._apps(chat_id)

    def _history(self, chat_id, user):
        with self.service.sessions() as db:
            orders = db.scalars(select(ShopOrder).where(ShopOrder.bot_id == self.service.bot_id, ShopOrder.telegram_user_id == user).order_by(ShopOrder.created_at.desc()).limit(10)).all()
            names = {"pending": "⏳ در انتظار تأیید", "approved": "✅ انجام شد", "rejected": "❌ رد شد", "awaiting_receipt": "💳 منتظر رسید"}
            lines = [f"{o.created_at:%Y-%m-%d} — {o.title} — {shop.toman(o.price)} — {names.get(o.status, o.status)}" for o in orders]
            customer = shop.paired_customer(self.service, user)
            if customer is not None:
                from ng.models import CustomerWalletEntry
                lines += [f"{e.created_at:%Y-%m-%d} — {e.memo or e.kind} — {shop.toman(e.delta)}" for e in db.scalars(select(CustomerWalletEntry).where(
                    CustomerWalletEntry.customer_id == customer.id).order_by(CustomerWalletEntry.created_at.desc()).limit(10)).all()]
        self._say(chat_id, "🧾 خریدهای من\n━━━━━━━━━━━━━━\n" + ("\n".join(lines) or "هنوز خریدی ندارید."))

    def _recipients(self):
        with self.service.sessions() as db:
            return sorted(set(db.scalars(select(TelegramCustomerBinding.telegram_user_id).where(
                TelegramCustomerBinding.bot_id == self.service.bot_id, TelegramCustomerBinding.telegram_user_id.is_not(None))).all()))

    # -- bulk creation -------------------------------------------------------------------------------------------------------------------

    def _bulk(self, actor, chat_id, _argument=""):
        self.service.directory._require(actor, "customers.create")
        groups = self.service.directory.list_groups(actor)
        with self.service.sessions() as db:
            own = self.service.root_agency().own_id(db, actor)
            db.commit()
        if not owner_like(actor):
            groups = [g for g in groups if own in g["isp_ids"]]
        rows = [[{"text": f"📦 {g['name']}", "callback_data": f"ag:bg|{g['id'][:8]}"}] for g in groups[:40]]
        self._say(chat_id, "👥 ساخت گروهی — گروه را انتخاب کنید:" if rows else "گروه مجازی برای شما تعریف نشده است.", _inline(rows + [HOME]))

    def _bulk_commit(self, actor, chat_id):
        flow = self._flow(actor, chat_id)
        if not flow or flow.get("flow") != "ag_bulk" or "prefix" not in flow:
            return self._say(chat_id, "زمان این گفتگو به پایان رسیده است.")
        self._cancel_flow(actor, chat_id)
        agency = self.service.root_agency()
        with self.service.sessions() as db:
            own = agency.own_id(db, actor)
            db.commit()
        made, error, serial = [], None, 0
        while len(made) < flow["count"] and serial < flow["count"] + 200:
            serial += 1
            name = f"{flow['prefix']}{serial:03d}"
            password = secrets.token_urlsafe(6)
            try:
                self.service.directory.create_customer(actor, own, flow["gid"], name, password, idempotency_key=f"bulk:{flow['nonce']}:{serial}")
                made.append((name, password))
            except IntegrityError:
                continue                                                     # the name is taken: the next number
            except (AgencyError, Denied, ValueError) as exc:
                error = str(exc)
                break
        if made:
            reveal = self.service.directory._permits(actor, "customers.password.reveal")
            lines = [f"{u}\t{p}" if reveal else u for u, p in made]
            with self.service.sessions() as db:
                group = db.get(Group, flow["gid"]).name
            head = f"گروه: {group}\nتعداد: {len(made)}\n" + ("نام کاربری\tرمز عبور\n" if reveal else "نام کاربری\n")
            self._file(chat_id, "sendDocument", "document", f"accounts-{flow['prefix']}.txt", (head + "\n".join(lines) + "\n").encode(), f"✅ {len(made)} اکانت ساخته شد ({group})")
            self._say(chat_id, "\n".join(lines[:20]) + ("\n… فهرست کامل در فایل است." if len(lines) > 20 else ""),
                      _inline([[{"text": "👤 کاربران", "callback_data": f"ag:usr|{own[:8]}"}], HOME]))
        if error:
            self._say(chat_id, ("موجودی سهمیه تمام شد. " if error == "insufficient_quota" else "ساخت متوقف شد. ") + f"ساخته‌شده: {len(made)} از {flow['count']}")
        return None

    # -- discount codes ------------------------------------------------------------------------------------------------------------------

    def _order_code_prompt(self, chat_id, user, order_id):
        with self.service.sessions() as db:
            order = db.get(ShopOrder, order_id, with_for_update=True)
            if order is None or order.telegram_user_id != user or order.status != "awaiting_receipt":
                return self._say(chat_id, "این سفارش دیگر در انتظار پرداخت نیست.")
            order.error = "await_code"
            db.commit()
        return self._say(chat_id, "🎟 کد تخفیف را بفرستید:")

    def _order_code(self, chat_id, user, text) -> bool:
        with self.service.sessions() as db:
            order = db.scalar(select(ShopOrder).where(ShopOrder.bot_id == self.service.bot_id, ShopOrder.telegram_user_id == user,
                                                      ShopOrder.status == "awaiting_receipt", ShopOrder.error == "await_code").with_for_update())
            if order is None or text.startswith("/"):
                return False
            order.error = ""
            full = int(order.price) + int(order.discount_amount or 0)
            try:
                row, off = extras.apply_code(db, order.seller_id, text, order.product_id, user, full, self.service.clock())
            except AgencyError as exc:
                db.commit()
                reason = {"code_used_up": "ظرفیت استفادهٔ این کد تمام شده است.", "code_not_for_product": "این کد برای این محصول نیست."}.get(str(exc), "کد تخفیف معتبر نیست.")
                self._say(chat_id, reason + " می‌توانید همان مبلغ قبلی را واریز و رسید را بفرستید.")
                return True
            order.discount_id, order.discount_amount, order.price = row.id, off, full - off
            price = int(order.price)
            db.commit()
        self._say(chat_id, f"✅ کد تخفیف اعمال شد\nقیمت: {shop.toman(full)}\nتخفیف: {shop.toman(off)}\n💰 مبلغ قابل پرداخت: {shop.toman(price)}\n\nپس از واریز، عکس رسید را بفرستید.")
        return True

    # -- support tickets -----------------------------------------------------------------------------------------------------------------

    def _ticket_message(self, customer_id, username, text, file_id=None):
        """A customer's support message: appended to his open ticket (or a new one) and sent to his own agent's administrators only."""
        user = shop.customer_chat(self.service, customer_id)
        with self.service.sessions() as db:
            ticket = db.scalar(select(SupportTicket).where(SupportTicket.bot_id == self.service.bot_id, SupportTicket.customer_id == customer_id, SupportTicket.status != "closed"))
            if ticket is None:
                ticket = SupportTicket(id=uuid.uuid4().hex, bot_id=self.service.bot_id, reseller_id=db.get(Customer, customer_id).reseller_id, customer_id=customer_id,
                                       telegram_user_id=str(user), subject=(text or "تصویر")[:80], created_at=self.service.clock())
                db.add(ticket)
                db.flush()
            ticket.status, ticket.updated_at = "open", self.service.clock()
            db.add(SupportMessage(id=uuid.uuid4().hex, ticket_id=ticket.id, text=(text or "")[:3000], file_id=file_id, created_at=self.service.clock()))
            ident = ticket.id
            db.commit()
        buttons = _inline([[{"text": "💬 پاسخ", "callback_data": "tk:r:" + ident}, {"text": "❓ توضیح بیشتر", "callback_data": "tk:i:" + ident}],
                           [{"text": "👤 مشخصات", "callback_data": "u:" + customer_id}, {"text": "⛔ بستن تیکت", "callback_data": "tk:c:" + ident}]])
        chats = self._operator_chats()
        for chat in chats:
            if file_id and self.service.operational(self.generation):
                self.transport.send_photo(chat, file_id, f"🎫 تیکت از {username}", buttons)
            else:
                self._say(chat, f"🎫 تیکت از {username}\n{(text or '')[:3000]}", buttons)
        if user:
            self._say(user, "🎫 پیام شما ثبت شد؛ پاسخ همین‌جا می‌آید.", _inline([[{"text": "📎 ارسال تصویر", "callback_data": "ct:p:" + ident}, {"text": "✅ بستن تیکت", "callback_data": "ct:c:" + ident}],
                                                                            [{"text": "📂 تیکت‌های من", "callback_data": "ct:l:" + ident}]]))
        return bool(chats)

    def _ticket_in_scope(self, db, actor, ident):
        ticket = db.get(SupportTicket, ident)
        if ticket is None or not (owner_like(actor) or self.service.root_directory._in_scope(db, actor, ticket.reseller_id)) \
                or not self.service.root_directory._permits(actor, "customers.read"):
            raise Denied("out_of_scope")
        return ticket

    def _tickets(self, actor, chat_id, _argument=""):
        self.service.directory._require(actor, "customers.read")
        with self.service.sessions() as db:
            query = select(SupportTicket, Customer.username).join(Customer, Customer.id == SupportTicket.customer_id).where(SupportTicket.status != "closed")
            if not owner_like(actor):
                access = self.service.root_directory._access(db, actor)
                if access.reseller_ids is not None:
                    query = query.where(SupportTicket.reseller_id.in_(access.reseller_ids))
            rows = [[{"text": f"{STATUS.get(t.status, t.status)} {u}: {t.subject[:30]}", "callback_data": "tk:v:" + t.id}]
                    for t, u in db.execute(query.order_by(SupportTicket.updated_at.desc()).limit(20)).all()]
        self._say(chat_id, "🎫 تیکت‌های باز:" if rows else "تیکت بازی ندارید.", _inline(rows + [HOME]))

    def _ticket_thread(self, db, ticket):
        lines = [f"🎫 {STATUS.get(ticket.status, ticket.status)}", "━━━━━━━━━━━━━━"]
        for m in reversed(db.scalars(select(SupportMessage).where(SupportMessage.ticket_id == ticket.id).order_by(SupportMessage.created_at.desc()).limit(10)).all()):
            lines.append(("👤 مشتری: " if m.from_customer else "🛟 پشتیبانی: ") + (m.text or "📎 تصویر"))
        return "\n".join(lines)

    def _ticket_admin(self, actor, chat_id, value):
        action, _, ident = value.partition(":")
        with self.service.sessions() as db:
            ticket = self._ticket_in_scope(db, actor, ident)
            if action == "v":
                text, user = self._ticket_thread(db, ticket), None
            elif action == "c":
                ticket.status, ticket.updated_at, user = "closed", self.service.clock(), ticket.telegram_user_id
                db.commit()
        if action == "v":
            return self._say(chat_id, text, _inline([[{"text": "💬 پاسخ", "callback_data": "tk:r:" + ident}, {"text": "❓ توضیح بیشتر", "callback_data": "tk:i:" + ident}],
                                                      [{"text": "⛔ بستن تیکت", "callback_data": "tk:c:" + ident}], HOME]))
        if action == "c":
            self._say(user, "⚫ تیکت شما بسته شد.")
            return self._say(chat_id, "تیکت بسته شد.")
        self._save_flow(actor, chat_id, {"flow": "ag_ticket", "ticket": ident, "need": action == "i"})
        return self._say(chat_id, "متن پاسخ را بنویسید:", _inline([CANCEL]))

    def _ticket_customer(self, chat_id, user, value):
        action, _, ident = value.partition(":")
        with self.service.sessions() as db:
            ticket = db.get(SupportTicket, ident)
            if ticket is None or ticket.telegram_user_id != user or ticket.bot_id != self.service.bot_id:
                return self._say(chat_id, "تیکت یافت نشد.")
            if action == "l":
                rows = [[{"text": f"{STATUS.get(t.status, t.status)} {t.subject[:40]}", "callback_data": "ct:v:" + t.id}] for t in db.scalars(
                    select(SupportTicket).where(SupportTicket.bot_id == self.service.bot_id, SupportTicket.telegram_user_id == user).order_by(SupportTicket.updated_at.desc()).limit(10)).all()]
                return self._say(chat_id, "📂 تیکت‌های شما:", _inline(rows))
            if action == "v":
                return self._say(chat_id, self._ticket_thread(db, ticket), _inline([[{"text": "💬 پاسخ", "callback_data": "ct:r:" + ident}, {"text": "✅ بستن تیکت", "callback_data": "ct:c:" + ident}]]))
            if action == "c":
                ticket.status = "closed"
            else:
                ticket.status = "composing"
            ticket.updated_at = self.service.clock()
            db.commit()
        return self._say(chat_id, "تیکت بسته شد." if action == "c" else "پیام یا تصویر خود را بفرستید:")

    def _composing(self, user):
        with self.service.sessions() as db:
            row = db.scalar(select(SupportTicket).where(SupportTicket.bot_id == self.service.bot_id, SupportTicket.telegram_user_id == user, SupportTicket.status == "composing"))
            if row is None:
                return None
            return row.customer_id, db.get(Customer, row.customer_id).username

    def _customer_input(self, chat_id, user, message) -> bool:
        """Free text or a photo from a person with no administrator binding that belongs to something he started (ticket, discount code)."""
        if (message.get("text") or "").strip() == "📲 دانلود برنامه‌ها":
            self._apps(chat_id)
            return True
        if (message.get("text") or "").strip() == "🧾 خریدهای من":
            self._history(chat_id, user)
            return True
        composing = self._composing(user)
        if composing and (message.get("photo") or (message.get("text") or "").strip()) and not (message.get("text") or "").startswith("/"):
            photo = message.get("photo")
            self._ticket_message(composing[0], composing[1], (message.get("text") or message.get("caption") or "").strip(), photo[-1]["file_id"] if photo else None)
            return True
        if message.get("text") and not message["text"].startswith("/"):
            answer = shop.take_code(self.service, user, message["text"].strip())
            if answer is not None:
                self._say(chat_id, answer)
                return True
        return bool(message.get("text")) and self._order_code(chat_id, user, message["text"].strip())

    # -- an agent pays his upstream ------------------------------------------------------------------------------------------------------

    def _upstream_chats(self, db, payee):
        row = db.get(Reseller, payee)
        out = []
        for b in db.scalars(select(TelegramBinding).where(TelegramBinding.bot_id == self.service.bot_id)).all():
            admin = db.get(Admin, b.admin_id)
            god = admin is not None and (admin.role == "owner" or self.service.root_directory._holds_god(db, admin))
            if admin is not None and ((row.owner_root and god) or (admin.home_reseller_id or admin.reseller_id) == payee):
                out.append(b.chat_id)
        return out

    def _payment_photo(self, actor, chat_id, message) -> bool:
        flow = self._flow(actor, chat_id)
        if not flow or flow.get("flow") != "ag_payphoto":
            return False
        self._cancel_flow(actor, chat_id)
        agency = self.service.root_agency()
        file_id = message["photo"][-1]["file_id"]
        with self.service.sessions() as db:
            own = agency.own_id(db, actor)
            row = AgencyPayment(id=uuid.uuid4().hex, bot_id=self.service.bot_id, payer_id=own, payee_id=agency.upstream(db, own), chat_id=str(chat_id), amount=flow["value"], file_id=file_id[:256],
                                created_at=self.service.clock())
            db.add(row)
            chats, name, ident = self._upstream_chats(db, row.payee_id), db.get(Reseller, own).name, row.id
            db.commit()
        buttons = _inline([[{"text": "✅ تأیید و شارژ", "callback_data": f"ag:pdc|{ident}|1"}, {"text": "❌ رد", "callback_data": f"ag:pdc|{ident}|0"}]])
        for chat in chats:
            self.transport.send_photo(chat, file_id, f"🧾 رسید شارژ از نماینده {name}\nمبلغ: {shop.toman(flow['value'])}", buttons)
        self._say(chat_id, "🧾 رسید ثبت شد؛ وضعیت: در انتظار تأیید بالادست." + ("" if chats else "\n(بالادست هنوز به این ربات متصل نیست؛ رسید در سامانه ثبت شده است.)"))
        return True

    def _settle_payment(self, ident, status):
        with self.service.sessions() as db:
            db.execute(update(AgencyPayment).where(AgencyPayment.id == ident, AgencyPayment.status == "approving").values(status=status))
            db.commit()

    def _payment_decide(self, actor, chat_id, ident, approve):
        agency = self.service.root_agency()
        with self.service.sessions() as db:
            row = db.get(AgencyPayment, ident)
            if row is None or row.status not in ("pending", "approving"):
                return self._say(chat_id, "این رسید قبلاً بررسی شده است.")
            if not owner_like(actor) and agency.own_id(db, actor) != row.payee_id:
                raise Denied("out_of_scope")
            payer, amount, user = row.payer_id, int(row.amount), row.chat_id
            # claimed first, so two administrators cannot decide twice; an approval interrupted half way is finished by pressing approve again
            if db.execute(update(AgencyPayment).where(AgencyPayment.id == ident, AgencyPayment.status.in_(("pending", "approving") if approve else ("pending",))).values(
                    status="approving" if approve else "rejected", decided_by=actor.id)).rowcount != 1:
                return self._say(chat_id, "این رسید قبلاً بررسی شده است.")
            db.commit()
        if approve:
            try:
                agency.credit(actor, payer, amount, "pay-" + ident, "card receipt")          # idempotent: a second press moves nothing
            except Exception:
                self._settle_payment(ident, "pending")
                raise
            self._settle_payment(ident, "approved")
        if approve:
            self._say(user, f"✅ رسید شما تأیید شد و {shop.toman(amount)} به کیف پول اضافه شد.")
            return self._say(chat_id, "✅ کیف پول نماینده شارژ شد.")
        self._save_flow(actor, chat_id, {"flow": "ag_reject", "user": user, "payment": ident})
        return self._say(chat_id, "رد شد. دلیل رد را بنویسید (برای پرداخت‌کننده ارسال می‌شود):", _inline([CANCEL]))

    # -- callbacks and flows -------------------------------------------------------------------------------------------------------------

    def _extra_callback(self, actor, chat_id, cmd, args) -> bool:
        flow = lambda **kw: self._save_flow(actor, chat_id, {"nonce": uuid.uuid4().hex, **kw})
        agency = self.service.root_agency()
        if cmd == "bulk":
            self._bulk(actor, chat_id)
        elif cmd == "bg":
            match = [g for g in self.service.directory.list_groups(actor) if g["id"].startswith(args[0])]
            if len(match) != 1:
                raise Denied("out_of_scope")
            flow(flow="ag_bulk", step="count", gid=match[0]["id"], gname=match[0]["name"])
            self._say(chat_id, f"📦 {match[0]['name']}\nتعداد اکانت (۱ تا {BULK_MAX}) را بفرستید:", _inline([CANCEL]))
        elif cmd == "bok":
            self._bulk_commit(actor, chat_id)
        elif cmd == "bc":
            if self._bot_by(actor, args[0])[0] != self.service.bot_id:
                self._say(chat_id, "پیام همگانی را داخل همان ربات فروش (با حساب خودتان) بفرستید.")
                return True
            flow(flow="ag_broadcast")
            self._say(chat_id, f"📣 متن پیام برای {len(self._recipients())} مشتری این ربات را بنویسید:", _inline([CANCEL]))
        elif cmd == "bcok":
            data = self._flow(actor, chat_id) or {}
            if data.get("flow") != "ag_broadcast" or not data.get("text"):
                raise Denied("out_of_scope")
            self._cancel_flow(actor, chat_id)
            sent = 0
            for user in self._recipients()[:500]:          # shortcut: sent inline, one by one; queue it when a bot has more than a few hundred customers
                try:
                    self._say(user, "📣 " + data["text"])
                    sent += 1
                except Exception:                          # a customer who blocked the bot must not stop the rest
                    pass
            self._say(chat_id, f"✅ برای {sent} مشتری فرستاده شد.")
        elif cmd == "pay":
            settings = shop.settings(self.service)
            if not settings["card_number"]:
                self._say(chat_id, "شماره کارت بالادست هنوز ثبت نشده است.")
            else:
                flow(flow="ag_pay")
                self._say(chat_id, f"💳 واریز به:\n{settings['card_number']}\n{settings['card_holder']}\n\nمبلغ واریزی (تومان) را بفرستید:", _inline([CANCEL]))
        elif cmd == "pdc":
            self._payment_decide(actor, chat_id, args[0], args[1] == "1")
        elif cmd == "botnew":
            with self.service.sessions() as db:
                origin = (db.get(TelegramBot, self.service.bot_id).public_origin or "").rstrip("/")
                if not origin:
                    self._say(chat_id, "نشانی پنل برای این ربات تنظیم نشده است.")
                    return True
                extras.new_setup_request(db, actor.id, self.service.bot_id, chat_id, self.service.clock)
                db.commit()
            self._say(chat_id, "🤖 ساخت ربات فروش\n━━━━━━━━━━━━━━\n۱. در @BotFather دستور /newbot را بزنید و توکن را کپی کنید.\n۲. دکمهٔ زیر را بزنید و توکن را در فرم امن وارد کنید (در چت نفرستید).\nاین درخواست ۱۵ دقیقه، یک‌بار و فقط برای حساب تلگرام خود شما معتبر است.",
                      _inline([[{"text": "🔐 ثبت امن توکن", "web_app": {"url": f"{origin}/api/agency/bot-setup?bot={self.service.bot_id}"}}], HOME]))
        elif cmd in {"dc", "dt"}:
            bot = self._bot_by(actor, args[0])
            with self.service.sessions() as db:
                own = agency.own_id(db, actor)
                if cmd == "dt":
                    row = db.scalar(select(DiscountCode).where(DiscountCode.reseller_id == own, DiscountCode.id.like(args[1] + "%")))
                    if row is not None:
                        row.enabled = 0 if row.enabled else 1
                        db.commit()
                rows = [[{"text": f"{'🟢' if c.enabled else '🔴'} {c.code} — {f'{c.value}%' if c.kind == 'percent' else shop.toman(c.value)} — استفاده: {extras.used(db, c.id)}" + (f"/{c.max_uses}" if c.max_uses else ""),
                          "callback_data": f"ag:dt|{args[0]}|{c.id[:8]}"}] for c in db.scalars(select(DiscountCode).where(DiscountCode.reseller_id == own).order_by(DiscountCode.created_at.desc()).limit(20)).all()]
            self._say(chat_id, f"🎟 کدهای تخفیف {bot[1] or bot[2]}\n(برای فعال/غیرفعال کردن روی کد بزنید)",
                      _inline(rows + [[{"text": "➕ کد جدید", "callback_data": "ag:dn|" + args[0]}], [{"text": "⬅️ بازگشت", "callback_data": "ag:sb|" + args[0]}] + HOME]))
        elif cmd == "dn":
            self._bot_by(actor, args[0])
            flow(flow="ag_code", step="code", bot=args[0])
            self._say(chat_id, "کد را بفرستید (حروف انگلیسی و عدد، مثل VIP20):", _inline([CANCEL]))
        elif cmd == "dp":
            data = self._flow(actor, chat_id) or {}
            if data.get("flow") != "ag_code" or "max" not in data:
                raise Denied("out_of_scope")
            self._cancel_flow(actor, chat_id)
            with self.service.sessions() as db:
                row = extras.add_code(db, agency.own_id(db, actor), data["code"], data["kind"], data["value"], data["days"], data["max"])
                if args[0] != "all":
                    row.product_ids = '["%s"]' % "".join(ch for ch in args[0] if ch.isalnum())
                db.commit()
            self._say(chat_id, f"✅ کد {data['code']} ساخته شد.", _inline([[{"text": "🎟 کدهای تخفیف", "callback_data": "ag:dc|" + data["bot"]}]]))
        else:
            return False
        return True

    def _extra_flow(self, actor, chat_id, text, flow) -> bool:
        from ng.telegram.agency_bot import number
        kind, text = flow["flow"], text.strip()
        if kind == "ag_bulk":
            if flow["step"] == "count":
                count = number(text)
                if not 1 <= count <= BULK_MAX:
                    self._say(chat_id, f"عددی بین ۱ تا {BULK_MAX} بفرستید.")
                    return True
                flow.update(count=count, step="prefix")
                self._save_flow(actor, chat_id, flow)
                self._say(chat_id, "پیشوند نام کاربری را بفرستید (مثل ali) یا «-» برای نام خودکار:", _inline([CANCEL]))
                return True
            prefix = "u" + "".join(secrets.choice("23456789") for _ in range(4)) if text == "-" else text
            if not (2 <= len(prefix) <= 20 and prefix.isascii() and prefix.replace("_", "").isalnum()):
                self._say(chat_id, "پیشوند باید ۲ تا ۲۰ حرف انگلیسی یا عدد باشد.")
                return True
            flow["prefix"] = prefix
            self._save_flow(actor, chat_id, flow)
            stock = ""
            with self.service.sessions() as db:
                agency = self.service.root_agency()
                own = agency.own_id(db, actor)
                if not agency._is_god_row(db, own):
                    have = db.get(AgencyQuota, (own, flow["gid"]))
                    stock = f"\nموجودی سهمیه: {have.quantity if have else 0}"
            self._say(chat_id, f"🧾 پیش‌نمایش\n━━━━━━━━━━━━━━\n📦 {flow['gname']}\n👥 تعداد: {flow['count']}\n👤 از {prefix}001{stock}",
                      _inline([[{"text": "✅ ساخت", "callback_data": "ag:bok"}], CANCEL]))
        elif kind == "ag_broadcast":
            flow["text"] = text[:3000]
            self._save_flow(actor, chat_id, flow)
            self._say(chat_id, f"پیش‌نمایش ({len(self._recipients())} گیرنده):\n\n📣 {text[:3000]}", _inline([[{"text": "✅ ارسال", "callback_data": "ag:bcok"}], CANCEL]))
        elif kind == "ag_ticket":
            self._cancel_flow(actor, chat_id)
            with self.service.sessions() as db:
                ticket = self._ticket_in_scope(db, actor, flow["ticket"])
                ticket.status, ticket.updated_at, user, ident = ("need_info" if flow.get("need") else "answered"), self.service.clock(), ticket.telegram_user_id, ticket.id
                db.add(SupportMessage(id=uuid.uuid4().hex, ticket_id=ident, from_customer=0, text=text[:3000], created_at=self.service.clock(), delivered_at=self.service.clock()))
                db.commit()
            self._say(user, f"🛟 پاسخ پشتیبانی:\n{text[:3000]}", _inline([[{"text": "💬 پاسخ", "callback_data": "ct:r:" + ident}, {"text": "✅ بستن تیکت", "callback_data": "ct:c:" + ident}]]))
            self._say(chat_id, "✅ پاسخ ارسال شد.")
        elif kind == "ag_pay":
            value = number(text)
            if value < 1000:
                self._say(chat_id, "مبلغ معتبر بفرستید.")
                return True
            self._save_flow(actor, chat_id, {"flow": "ag_payphoto", "value": value})
            self._say(chat_id, f"مبلغ: {shop.toman(value)}\nحالا عکس رسید را بفرستید:", _inline([CANCEL]))
        elif kind == "ag_reject":
            self._cancel_flow(actor, chat_id)
            with self.service.sessions() as db:
                if flow.get("order"):
                    db.get(ShopOrder, flow["order"]).error = text[:80]
                if flow.get("payment"):
                    db.get(AgencyPayment, flow["payment"]).reason = text[:200]
                self.service.root_directory._audit(db, actor.id, "payment.rejected", "telegram_user", str(flow["user"]), {"reason": text[:200]})
                db.commit()
            self._say(flow["user"], f"دلیل رد: {text[:500]}")
            self._say(chat_id, "دلیل ثبت و ارسال شد.")
        elif kind == "ag_code":
            step = flow["step"]
            if step == "code":
                if not extras.CODE.match(text.upper()):
                    self._say(chat_id, "کد باید ۳ تا ۲۴ حرف انگلیسی یا عدد باشد.")
                    return True
                flow.update(code=text.upper(), step="value")
                ask = "مقدار تخفیف: درصد با علامت ٪ (مثل 20%) یا مبلغ به تومان (مثل 50000):"
            elif step == "value":
                value, percent = number(text), ("%" in text or "٪" in text)
                if not value or (percent and value > 100):
                    self._say(chat_id, "مقدار معتبر نیست.")
                    return True
                flow.update(kind="percent" if percent else "amount", value=value, step="days")
                ask = "چند روز معتبر باشد؟ (0 = بدون پایان)"
            elif step == "days":
                flow.update(days=min(number(text), 3650), step="max")
                ask = "حداکثر تعداد استفاده؟ (0 = بدون محدودیت؛ هر مشتری یک بار)"
            else:
                flow.update(max=number(text))
                self._save_flow(actor, chat_id, flow)
                view = self.service.for_bot(self._bot_by(actor, flow["bot"])[0]).shop_view(actor)
                self._say(chat_id, "برای کدام محصول؟", _inline([[{"text": "همهٔ محصولات", "callback_data": "ag:dp|all"}]] + [[{"text": p["title"], "callback_data": "ag:dp|" + p["id"]}] for p in view["products"][:30]] + [CANCEL]))
                return True
            self._save_flow(actor, chat_id, flow)
            self._say(chat_id, ask, _inline([CANCEL]))
        else:
            return False
        return True
