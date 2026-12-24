"""A new customer's purchase in an agent's own bot, paid by a card-to-card receipt (the payment method the shop already has; no gateway is added).

registered phone (central bot) -> the agent's products with the agent's price and stock -> an order that freezes the price -> receipt photo -> the agent's
administrators approve -> ONE transaction spends the agent's quota and creates the real account (the order id is the idempotency key) -> the person is bound
to the account and receives the account card and configs. A failure after the money moved leaves the order PENDING (nothing is lost, nothing is repeated).
"""
import uuid
from datetime import timedelta
from secrets import token_urlsafe, randbelow

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ng.agency.service import AgencyError
from ng.clientapi.service import digest
from ng.domain.rbac import Denied
from ng.models import Admin, Customer, ShopOrder, TelegramBot, TelegramCustomerBinding
from ng.telegram import shop, ui
from ng.telegram.legacy import _inline
from ng.timeutil import aware


class Orders:
    def _seller(self):
        with self.service.sessions() as db:
            bot = db.get(TelegramBot, self.service.bot_id)
            owner = db.get(Admin, bot.owner_admin_id)
            return bot.isp_id or owner.home_reseller_id or owner.reseller_id

    def _stock(self, seller, group_id):
        """None = unlimited (GOD's own bot), else the agent's quota of the group."""
        agency = self.service.root_agency()
        with self.service.sessions() as db:
            if agency._is_god_row(db, seller):
                return None
            from ng.models import AgencyQuota
            row = db.get(AgencyQuota, (seller, group_id))
            return int(row.quantity) if row else 0

    def _unit_price(self, seller, product):
        """The agent's retail price from the agency tariff (what the panel sets) when there is one, else the shop product's own price."""
        with self.service.sessions() as db:
            price = self.service.root_agency().retail_price(db, seller, product["group_id"])
        return int(product["price"]) if price is None else price

    def _prospect_products(self, kind="service"):
        owner = shop._owner(self.service)
        seller = self._seller()
        groups = {g["id"] for g in self.service.directory.list_groups(owner) if not seller or seller in g["isp_ids"]}
        return seller, [p for p in shop.settings(self.service)["products"] if p["group_id"] in groups and p.get("kind", "service") == kind]

    def _prospect_menu(self, chat_id, user) -> bool:
        """The storefront for a registered person with no account here yet. False when this bot sells nothing (the caller keeps its old message)."""
        try:
            seller, products = self._prospect_products()
        except Denied:
            return False
        trial = self._prospect_products("trial")[1][:1] if not self._had_trial(user) else []
        if not products and not trial:
            return False
        rows = [[{"text": f"🎁 اکانت تست رایگان ({p['days']} روز)", "callback_data": "no:" + p["id"]}] for p in trial]
        for p in products:
            stock = self._stock(seller, p["group_id"])
            label = f"📦 {p['title']} — {shop.toman(self._unit_price(seller, p))}" + ("" if stock is None or stock > 0 else " (ناموجود)")
            rows.append([{"text": label, "callback_data": ("no:" if stock is None or stock > 0 else "ns:") + p["id"]}])
        welcome = shop.settings(self.service)["welcome"] or "به فروشگاه خوش آمدید."
        self._say(chat_id, f"🛒 {welcome}\n━━━━━━━━━━━━━━\nسرویس مورد نظر را انتخاب کنید:", _inline(rows))
        return True

    def _had_trial(self, user) -> bool:
        with self.service.sessions() as db:
            return db.scalar(select(ShopOrder.id).where(ShopOrder.bot_id == self.service.bot_id, ShopOrder.telegram_user_id == user, ShopOrder.kind == "trial")) is not None

    def _trial(self, chat_id, user, seller, product):
        """One free test account per Telegram user (whose phone is registered) per bot. It spends the agent's quota like any other account."""
        owner = shop._owner(self.service)
        order_id = uuid.uuid5(uuid.NAMESPACE_OID, f"trial:{self.service.bot_id}:{user}").hex          # the same id twice cannot exist: one trial
        with self.service.sessions() as db:
            db.add(ShopOrder(id=order_id, bot_id=self.service.bot_id, telegram_user_id=user, seller_id=seller, kind="trial", product_id=product["id"], title=product["title"],
                             group_id=product["group_id"], days=product["days"], price=0, status="approved", created_at=self.service.clock()))
            try:
                db.commit()
            except IntegrityError:
                return self._say(chat_id, "اکانت تست قبلاً دریافت شده است.")
        username, password = "t" + "".join(str(randbelow(10)) for _ in range(8)), token_urlsafe(9)
        try:
            customer = self.service.directory.create_customer(owner, seller, product["group_id"], username, password, relative_seconds=product["days"] * 86400,
                                                              idempotency_key="order:" + order_id)
        except (AgencyError, ValueError, Denied, IntegrityError):
            with self.service.sessions() as db:
                db.delete(db.get(ShopOrder, order_id))          # nothing was made: the person may try again later
                db.commit()
            return self._say(chat_id, "اکانت تست فعلاً در دسترس نیست.")
        with self.service.sessions() as db:
            db.get(ShopOrder, order_id).customer_id = customer.id
            db.add(TelegramCustomerBinding(bot_id=self.service.bot_id, customer_id=customer.id, telegram_user_id=user,
                                           bound_until=self.service.clock() + timedelta(days=30), credential_version=digest(customer.password_hash)))
            db.commit()
        self._account_card(owner, user, customer.id, password, delivery=True)
        return self._apps(user)

    def _order_start(self, chat_id, user, product_id):
        seller, trials = self._prospect_products("trial")
        trial = next((p for p in trials if p["id"] == product_id), None)
        if trial is not None:
            return self._trial(chat_id, user, seller, trial)
        seller, products = self._prospect_products()
        product = next((p for p in products if p["id"] == product_id), None)
        if product is None:
            return self._say(chat_id, "این محصول دیگر در دسترس نیست.")
        stock = self._stock(seller, product["group_id"])
        if stock is not None and stock < 1:
            return self._say(chat_id, "موجودی این سرویس تمام شده است. بعداً دوباره سر بزنید.")
        price = self._unit_price(seller, product)
        card, settings = None, shop.settings(self.service)
        if not settings["card_number"]:
            return self._say(chat_id, "نماینده هنوز روش پرداخت را تنظیم نکرده است.")
        card = " ".join(settings["card_number"][i:i + 4] for i in range(0, len(settings["card_number"]), 4))
        order = ShopOrder(id=uuid.uuid4().hex, bot_id=self.service.bot_id, telegram_user_id=user, seller_id=seller, kind="new", product_id=product["id"],
                          title=product["title"], group_id=product["group_id"], days=product["days"], price=price, created_at=self.service.clock())
        with self.service.sessions() as db:
            for old in db.scalars(select(ShopOrder).where(ShopOrder.bot_id == self.service.bot_id, ShopOrder.telegram_user_id == user, ShopOrder.status == "awaiting_receipt")).all():
                old.status = "rejected"; old.error = "replaced"
            db.add(order)
            db.commit()
        self._say(chat_id, f"🧾 سفارش: {product['title']}\n⏳ مدت: {product['days']} روز\n💰 مبلغ: {shop.toman(price)}\n━━━━━━━━━━━━━━\n"
                           f"مبلغ را کارت‌به‌کارت کنید به:\n{ui.code(card)}" + (f"\nبه نام: {settings['card_holder']}" if settings["card_holder"] else "")
                           + "\n\nسپس «عکس رسید» را همین‌جا بفرستید. پس از تأیید نماینده، اکانت ساخته و برایتان ارسال می‌شود.",
                  _inline([[{"text": "📋 کپی شماره کارت", "copy_text": {"text": settings["card_number"]}}, {"text": "📋 کپی مبلغ", "copy_text": {"text": str(price)}}],
                           [{"text": "🎟 کد تخفیف دارم", "callback_data": "dc:" + order.id}], [{"text": "❌ لغو سفارش", "callback_data": "oc:" + order.id}]]))

    def _order_receipt(self, chat_id, user, message) -> bool:
        with self.service.sessions() as db:
            order = db.scalar(select(ShopOrder).where(ShopOrder.bot_id == self.service.bot_id, ShopOrder.telegram_user_id == user,
                                                      ShopOrder.status == "awaiting_receipt").order_by(ShopOrder.created_at.desc()).with_for_update())
            if order is None:
                return False
            file_id = message["photo"][-1]["file_id"]
            order.file_id, order.status = file_id[:256], "pending"
            data = (order.id, order.title, int(order.price))
            db.commit()
        self._say(chat_id, "🧾 رسید دریافت شد. پس از تأیید نماینده اکانت شما ساخته می‌شود.")
        buttons = _inline([[{"text": "✅ تأیید و ساخت اکانت", "callback_data": "oa:" + data[0]}, {"text": "❌ رد", "callback_data": "or:" + data[0]}]])
        for chat in self._operator_chats():
            if self.service.operational(self.generation):
                self.transport.send_photo(chat, file_id, f"🧾 سفارش جدید: {data[1]}\nمبلغ: {shop.toman(data[2])}", buttons)
        return True

    def _order_cancel(self, chat_id, user, order_id):
        with self.service.sessions() as db:
            order = db.get(ShopOrder, order_id, with_for_update=True)
            if order is not None and order.telegram_user_id == user and order.status == "awaiting_receipt":
                order.status, order.error = "rejected", "cancelled"
                db.commit()
        self._say(chat_id, "سفارش لغو شد.")

    def _create_for_order(self, owner, seller, group_id, order_id, opened, password):
        """The account of one order, exactly once: its names come from the order id, so an approval repeated after a crash finds the account it already made instead of making another."""
        directory = self.service.directory
        for attempt in range(5):
            username = "u%08d" % (int(uuid.uuid5(uuid.NAMESPACE_OID, f"{order_id}:{attempt}").hex, 16) % 10 ** 8)
            with self.service.sessions() as db:
                made = db.scalar(select(Customer).where(Customer.username == username))
                if made is not None:
                    if made.reseller_id != seller or aware(made.created_at) < aware(opened):
                        continue                                                        # somebody else's account with this name: the next name
                    db.expunge(made)
            if made is not None:
                self.service.root_directory.set_password(owner, made.id, password)                       # the first password was never delivered
                with self.service.sessions() as db:
                    made = db.get(Customer, made.id)
                    db.expunge(made)
                return made, ""
            try:
                return directory.create_customer(owner, seller, group_id, username, password, idempotency_key="order:" + order_id), ""
            except IntegrityError:
                continue
            except (AgencyError, ValueError, Denied) as exc:
                return None, str(exc)
        return None, "username_taken"

    def _order_decide(self, actor, chat_id, order_id, approve):
        """An administrator of this bot (inside the seller's scope) approves or rejects a pending order."""
        owner = shop._owner(self.service)
        with self.service.sessions() as db:
            order = db.get(ShopOrder, order_id, with_for_update=True)
            if order is None or order.bot_id != self.service.bot_id:
                raise ValueError("order_missing")
            if order.status not in (("pending", "approving") if approve else ("pending",)):
                return self._say(chat_id, "این سفارش قبلاً بررسی شده است.")
            if not self.service.root_directory._in_scope(db, actor, order.seller_id) or not self.service.directory._permits(actor, "customers.create"):
                raise Denied("out_of_scope")
            if not approve:
                order.status, order.decided_by, order.decided_at = "rejected", actor.id, self.service.clock()
                user = order.telegram_user_id
                db.commit()
                self._say(user, "❌ رسید شما تأیید نشد. با نماینده در تماس باشید.")
                self._save_flow(actor, chat_id, {"flow": "ag_reject", "user": user, "order": order_id})
                return self._say(chat_id, "سفارش رد شد. دلیل رد را بنویسید (برای مشتری ارسال می‌شود):", _inline([[{"text": "❌ بدون دلیل", "callback_data": "cnav:cancel"}]]))
            seller, group_id, user, opened = order.seller_id, order.group_id, order.telegram_user_id, order.created_at
            order.status, order.decided_by = "approving", actor.id          # nobody can reject it now; an approval interrupted half way is finished by pressing approve again
            db.commit()
        customer, why = self._create_for_order(owner, seller, group_id, order_id, opened, password := token_urlsafe(9))
        if customer is None:
            with self.service.sessions() as db:
                db.get(ShopOrder, order_id).status = "pending"
                db.commit()
            return self._say(chat_id, "موجودی اکانت این گروه تمام شده است؛ ابتدا سهمیه بخرید و دوباره تأیید کنید." if why == "insufficient_quota" else ("مدت این گروه تعیین نشده است؛ Administrator باید آن را در پنل مشخص کند. سفارش در انتظار می‌ماند." if why == "group_duration_missing" else "ساخت اکانت انجام نشد؛ سفارش در انتظار می‌ماند."))
        with self.service.sessions() as db:
            order = db.get(ShopOrder, order_id, with_for_update=True)
            order.status, order.customer_id, order.decided_by, order.decided_at = "approved", customer.id, actor.id, self.service.clock()
            if db.get(TelegramCustomerBinding, (self.service.bot_id, customer.id)) is None:
                db.add(TelegramCustomerBinding(bot_id=self.service.bot_id, customer_id=customer.id, telegram_user_id=user,
                                               bound_until=self.service.clock() + timedelta(days=30), credential_version=digest(customer.password_hash)))
            self.service.root_directory._audit(db, actor.id, "shop.order.approved", "shop_order", order_id, {"customer": customer.username})
            db.commit()
        self._say(chat_id, f"✅ سفارش تأیید شد و اکانت {customer.username} ساخته و برای مشتری ارسال شد.")
        self._say(user, "✅ پرداخت شما تأیید شد.")
        self._account_card(owner, user, customer.id, password, delivery=True)
        self._apps(user)
