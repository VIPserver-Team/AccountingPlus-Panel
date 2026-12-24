"""The rest of the agency menu in the bot: users, reports, permissions, the agent's sales bots and shop, phone-change decisions.
Every action calls the same services as the panel; nothing is stored in the bot."""
import uuid

from sqlalchemy import func, select

from ng.agency.service import AgencyError
from ng.domain.rbac import Denied, owner_like
from ng.models import Customer, CustomerTopup, ShopOrder, TelegramBot
from ng.telegram import shop
from ng.telegram.agency_bot import ERRORS
from ng.telegram.legacy import _inline

KINDS = {"service": "🆕 سرویس / تمدید", "trial": "🎁 اکانت تست رایگان", "traffic": "📶 حجم اضافه", "time": "⏱ زمان اضافه"}
BACK = [{"text": "⬅️ بازگشت", "callback_data": "ag:home"}, {"text": "🏠 منوی اصلی", "callback_data": "nav:"}]
KIND_NAMES = {"wallet": "کیف پول", "god_credit": "شارژ GOD", "transfer_in": "دریافت", "transfer_out": "انتقال", "quota_buy": "خرید سهمیه", "quota_sale": "فروش سهمیه", "adjust": "اصلاح"}


class AgencyManage:
    def _own_bots(self, actor):
        agency = self.service.root_agency()
        with self.service.sessions() as db:
            own = agency.own_id(db, actor)
            rows = db.scalars(select(TelegramBot).where(TelegramBot.isp_id == own)).all()
            return [(b.id, b.name, b.username, bool(b.enabled)) for b in rows]

    def _bot_by(self, actor, short):
        match = [b for b in self._own_bots(actor) if b[0].startswith(short)]
        if len(match) != 1:
            raise Denied("out_of_scope")
        return match[0]

    def _manage_callback(self, actor, chat_id, cmd, args) -> bool:
        agency = self.service.root_agency()
        flow = lambda **kw: self._save_flow(actor, chat_id, {"nonce": uuid.uuid4().hex, **kw})
        cancel = _inline([[{"text": "❌ لغو", "callback_data": "cnav:cancel"}]])
        if cmd == "usr":
            rid = self._resolve(actor, args[0])
            data = agency.users(actor, rid, 20)
            rows = [[{"text": f"{'🟢' if i['status'] == 'active' else '🔴'} {i['username']} — {i['agent']}", "callback_data": "u:" + i["id"]}] for i in data["items"]]
            rows.append([{"text": "⬅️ بازگشت", "callback_data": f"ag:card|{args[0]}"}, BACK[1]])
            self._say(chat_id, f"👤 کاربران زیرشاخه — {data['total']} کاربر (۲۰ تای آخر):", _inline(rows))
        elif cmd == "rep":
            rid = self._resolve(actor, args[0])
            days = int(args[1]) if len(args) > 1 else 30
            rep = agency.report(actor, rid, days)
            w = rep["wallet"]
            g = lambda k: w.get(k, {"count": 0, "sum": 0})
            lines = [f"📊 گزارش {days} روز اخیر", "━━━━━━━━━━━━━━", f"💰 موجودی کیف پول (کل شاخه): {shop.toman(rep['now']['wallet'])}",
                     f"🛒 خرید سهمیه از بالادست: {g('quota_buy')['count']} بار — {shop.toman(-g('quota_buy')['sum'])}",
                     f"📦 فروش سهمیه به نمایندگان: {g('quota_sale')['count']} بار — {shop.toman(g('quota_sale')['sum'])}",
                     f"💳 شارژ دریافتی: {shop.toman(g('god_credit')['sum'] + g('transfer_in')['sum'])}"]
            for k, title in (("customer", "👤 فروش به مشتری"), ("buy", "📥 سهمیهٔ خریداری‌شده"), ("sell", "📤 سهمیهٔ فروخته‌شده")):
                for row in rep["quota"].get(k, []):
                    lines.append(f"{title} — {row['group']}: {abs(row['quantity'])} عدد" + (f" ({shop.toman(row['amount'])})" if row["amount"] else ""))
            lines.append(f"🤖 سفارش‌های ربات: {rep['bot_orders']['count']} — {shop.toman(rep['bot_orders']['amount'])}")
            if rep["activity"]:
                lines.append("🧾 فعالیت: " + "، ".join(f"{a.split('.', 1)[-1]} ×{n}" for a, n in rep["activity"].items()))
            self._say(chat_id, "\n".join(lines), _inline([[{"text": "۷ روز", "callback_data": f"ag:rep|{args[0]}|7"}, {"text": "۳۰ روز", "callback_data": f"ag:rep|{args[0]}|30"}, {"text": "۹۰ روز", "callback_data": f"ag:rep|{args[0]}|90"}],
                                                          [{"text": "⬅️ بازگشت", "callback_data": f"ag:card|{args[0]}"}, BACK[1]]]))
        elif cmd in {"prm", "pt"}:
            rid = self._resolve(actor, args[0])
            if cmd == "pt":
                view = agency.permissions(actor, rid)
                name = agency.DELEGABLE[int(args[1])]
                agency.set_permission(actor, rid, name, name not in view["assigned"])
            view = agency.permissions(actor, rid)
            if view["admin_id"] is None:
                return self._say(chat_id, "این نماینده ورود ندارد.") or True
            rows = [[{"text": ("✅ " if p in view["assigned"] else "⬜ ") + p, "callback_data": f"ag:pt|{args[0]}|{i}"}] for i, p in enumerate(agency.DELEGABLE) if p in view["delegable"]]
            rows.append([{"text": "⬅️ بازگشت", "callback_data": f"ag:card|{args[0]}"}, BACK[1]])
            self._say(chat_id, f"🔐 دسترسی‌های {view['username']}\nمجوزهای مؤثر: {len(view['effective'])}\nفقط مجوزهایی که خودتان دارید قابل واگذاری است.", _inline(rows))
        elif cmd == "led":                                   # richer than the first version
            rid = self._resolve(actor, args[0])
            rows = agency.ledger(actor, rid, "wallet", 10)
            text = "\n".join(f"{r['at'][5:16]} {KIND_NAMES.get(r['kind'], r['kind'])} {r['delta']:+,} ← {r['balance_after']:,}" for r in rows) or "تراکنشی نیست."
            quota = agency.ledger(actor, rid, "quota", 5)
            text += "\n\n📦 سهمیه:\n" + ("\n".join(f"{r['at'][5:16]} {r['kind']} {r['delta']:+d} ← {r['balance_after']}" for r in quota) or "—")
            self._say(chat_id, "📈 تراکنش‌ها\n━━━━━━━━━━━━━━\n" + text, _inline([[{"text": "⬅️ بازگشت", "callback_data": f"ag:card|{args[0]}"}, BACK[1]]]))
        elif cmd == "shop":
            bots = self._own_bots(actor)
            rows = [[{"text": f"🤖 {b[1] or b[2] or b[0][:6]} {'🟢' if b[3] else '🔴'}", "callback_data": "ag:sb|" + b[0][:8]}] for b in bots]
            if not owner_like(actor) and not bots:
                rows.append([{"text": "➕ ساخت ربات فروش", "callback_data": "ag:botnew"}])
            rows.append(BACK)
            self._say(chat_id, "🤖 ربات‌های فروش شما:" if bots else
                      ("برای GOD ربات‌ها در پنل مدیریت می‌شوند." if owner_like(actor) else "هنوز ربات فروش ندارید. با دکمهٔ زیر بسازید."), _inline(rows))
        elif cmd in {"sb", "sbt"}:
            bot = self._bot_by(actor, args[0])
            svc = self.service.for_bot(bot[0])
            if cmd == "sbt":
                svc.set_enabled(actor, not bot[3])
                bot = self._bot_by(actor, args[0])
            view = svc.shop_view(actor)
            with self.service.sessions() as db:
                pending = int(db.scalar(select(func.count()).select_from(ShopOrder).where(ShopOrder.bot_id == bot[0], ShopOrder.status.in_(("pending", "approving")))) or 0) + int(db.scalar(select(func.count()).select_from(CustomerTopup).where(CustomerTopup.bot_id == bot[0], CustomerTopup.status == "pending")) or 0)
            lines = [f"🤖 {bot[1] or bot[2]}", "━━━━━━━━━━━━━━", "وضعیت: " + ("🟢 فعال" if bot[3] else "🔴 غیرفعال"), f"🛍 محصولات: {len(view['products'])}",
                     "💳 کارت: " + (view["card_number"] or "ثبت نشده"), f"🧾 سفارش در انتظار: {pending}"]
            self._say(chat_id, "\n".join(lines), _inline([[{"text": ("⛔ غیرفعال کردن" if bot[3] else "✅ فعال کردن"), "callback_data": "ag:sbt|" + args[0]}, {"text": "🛍 محصولات", "callback_data": "ag:pl|" + args[0]}],
                [{"text": "💳 شماره کارت", "callback_data": "ag:cd|" + args[0]}, {"text": "📝 پیام خوش‌آمد", "callback_data": "ag:wl|" + args[0]}],
                [{"text": f"⏳ رسیدهای در انتظار ({pending})", "callback_data": "ag:rc|" + args[0]}], [{"text": "📊 وضعیت فروش", "callback_data": "ag:so|" + args[0]}, {"text": "🎟 کد تخفیف", "callback_data": "ag:dc|" + args[0]}],
                [{"text": "🎫 تیکت‌ها", "callback_data": "menu:tickets"}, {"text": "📣 پیام همگانی", "callback_data": "ag:bc|" + args[0]}], [{"text": "⬅️ بازگشت", "callback_data": "ag:shop"}, BACK[1]]]))
        elif cmd in {"pl", "pd"}:
            bot = self._bot_by(actor, args[0])
            svc = self.service.for_bot(bot[0])
            view = svc.shop_view(actor)
            if cmd == "pd":
                svc.shop_save(actor, {**{k: view[k] for k in ("welcome", "card_number", "card_holder")}, "products": [p for p in view["products"] if p["id"] != args[1]]})
                view = svc.shop_view(actor)
            groups = {g["id"]: g["name"] for g in view["groups"]}
            rows = [[{"text": f"🗑 {p['title']} — {shop.toman(p['price'])} ({groups.get(p['group_id'], '?')})", "callback_data": f"ag:pd|{args[0]}|{p['id']}"}] for p in view["products"]]
            rows += [[{"text": "➕ محصول جدید", "callback_data": "ag:pa|" + args[0]}], [{"text": "⬅️ بازگشت", "callback_data": "ag:sb|" + args[0]}, BACK[1]]]
            self._say(chat_id, "🛍 محصولات فروشگاه (برای حذف روی محصول بزنید):", _inline(rows))
        elif cmd == "pa":
            self._bot_by(actor, args[0])
            flow(flow="ag_prod", step="title", bot=args[0])
            self._say(chat_id, "عنوان محصول را بفرستید (مثلاً «یک‌ماهه ۲۰ گیگ»):", cancel)
        elif cmd == "pk":
            data = self._flow(actor, chat_id)
            data.update(kind=args[1], step="gb" if args[1] == "traffic" else "days")
            self._save_flow(actor, chat_id, data)
            self._say(chat_id, "حجم (گیگابایت) را بفرستید:" if args[1] == "traffic" else "مدت (روز) را بفرستید:", cancel)
        elif cmd == "pg":
            data = self._flow(actor, chat_id) or {}
            bot = self._bot_by(actor, args[0])
            svc = self.service.for_bot(bot[0])
            view = svc.shop_view(actor)
            gid = next(g["id"] for g in view["groups"] if g["id"].startswith(args[1]))
            item = {"title": data["title"], "group_id": gid, "days": data.get("days", 0), "price": data["price"], "kind": data.get("kind", "service"), "traffic_gb": data.get("gb", 0)}
            svc.shop_save(actor, {**{k: view[k] for k in ("welcome", "card_number", "card_holder")}, "products": view["products"] + [item]})
            self._cancel_flow(actor, chat_id)
            self._say(chat_id, "✅ محصول اضافه شد.", _inline([[{"text": "🛍 محصولات", "callback_data": "ag:pl|" + args[0]}]]))
        elif cmd in {"cd", "wl"}:
            self._bot_by(actor, args[0])
            flow(flow="ag_shopset", field="card_number" if cmd == "cd" else "welcome", bot=args[0])
            self._say(chat_id, "شمارهٔ کارت ۱۶ رقمی را بفرستید:" if cmd == "cd" else "متن خوش‌آمد فروشگاه را بفرستید:", cancel)
        elif cmd == "so":
            bot = self._bot_by(actor, args[0])
            with self.service.sessions() as db:
                stats = dict(db.execute(select(ShopOrder.status, func.count()).where(ShopOrder.bot_id == bot[0]).group_by(ShopOrder.status)).all())
                total = db.scalar(select(func.coalesce(func.sum(ShopOrder.price), 0)).where(ShopOrder.bot_id == bot[0], ShopOrder.status == "approved"))
            self._say(chat_id, "📊 وضعیت فروش ربات\n━━━━━━━━━━━━━━\n" + f"✅ تأییدشده: {stats.get('approved', 0)} ({shop.toman(total or 0)})\n⏳ در انتظار: {stats.get('pending', 0)}\n❌ ردشده: {stats.get('rejected', 0)}",
                      _inline([[{"text": "⬅️ بازگشت", "callback_data": "ag:sb|" + args[0]}, BACK[1]]]))
        elif cmd in {"rc", "rv"}:
            # receipts nobody has decided yet: the notification can be missed, this list cannot
            bot = self._bot_by(actor, args[0])
            with self.service.sessions() as db:
                orders = db.scalars(select(ShopOrder).where(ShopOrder.bot_id == bot[0], ShopOrder.status.in_(("pending", "approving"))).order_by(ShopOrder.created_at).limit(15)).all()
                topups = db.execute(select(CustomerTopup, Customer.username).join(Customer, Customer.id == CustomerTopup.customer_id).where(
                    CustomerTopup.bot_id == bot[0], CustomerTopup.status == "pending").order_by(CustomerTopup.created_at).limit(15)).all()
            if bot[0] != self.service.bot_id:
                self._say(chat_id, f"⏳ رسیدهای در انتظار: {len(orders) + len(topups)}\nتصویر رسید فقط در همان ربات فروش باز می‌شود؛ آنجا با حساب خودتان وارد شوید.", _inline([BACK]))
            elif cmd == "rv":
                item = next(((o.file_id, f"🛒 {o.title}\n💰 {shop.toman(o.price)}", "oa:" + o.id, "or:" + o.id) for o in orders if o.id == args[1]), None) or next(
                    ((r.file_id, f"💳 شارژ کیف پول {u}\n💰 {shop.toman(r.amount)}", "ta:" + r.id, "tr:" + r.id) for r, u in topups if r.id == args[1]), None)
                if item is None:
                    self._say(chat_id, "این رسید قبلاً بررسی شده است.", _inline([BACK]))
                else:
                    self.transport.send_photo(chat_id, item[0], "🧾 رسید\n" + item[1], _inline([[{"text": "✅ تأیید", "callback_data": item[2]}, {"text": "❌ رد", "callback_data": item[3]}]]))
            else:
                rows = [[{"text": f"🛒 {o.title} — {shop.toman(o.price)}", "callback_data": f"ag:rv|{args[0]}|{o.id}"}] for o in orders]
                rows += [[{"text": f"💳 {u} — {shop.toman(r.amount)}", "callback_data": f"ag:rv|{args[0]}|{r.id}"}] for r, u in topups]
                self._say(chat_id, "⏳ رسیدهای در انتظار بررسی:" if rows else "✅ رسید بررسی‌نشده‌ای نیست.", _inline(rows + [[{"text": "⬅️ بازگشت", "callback_data": "ag:sb|" + args[0]}, BACK[1]]]))
        elif cmd == "pcs":
            items = agency.phone_changes(actor)["items"]
            rows = [[{"text": f"✅ {i['who'] or '?'}: {i['requested']}", "callback_data": f"ag:pc|{i['id']}|1"}, {"text": "❌ رد", "callback_data": f"ag:pc|{i['id']}|0"}] for i in items[:20]]
            self._say(chat_id, "📱 درخواست‌های تغییر شماره" if items else "درخواستی نیست.", _inline(rows + [BACK]))
        elif cmd == "pc":
            out = agency.decide_phone_change(actor, args[0], args[1] == "1")
            self._say(chat_id, "✅ انجام شد." if args[1] == "1" else "رد شد.")
            self._say(out["telegram_user_id"], "✅ شمارهٔ جدید شما تأیید شد." if args[1] == "1" else "❌ تغییر شماره تأیید نشد.")
        else:
            return False
        return True

    def _manage_flow(self, actor, chat_id, text, flow) -> bool:
        if flow["flow"] == "ag_shopset":
            self._cancel_flow(actor, chat_id)
            bot = self._bot_by(actor, flow["bot"])
            svc = self.service.for_bot(bot[0])
            view = svc.shop_view(actor)
            body = {k: view[k] for k in ("welcome", "card_number", "card_holder")}
            body[flow["field"]] = text.strip()
            svc.shop_save(actor, {**body, "products": view["products"]})
            self._say(chat_id, "✅ ذخیره شد.", _inline([[{"text": "🤖 ربات", "callback_data": "ag:sb|" + flow["bot"]}]]))
            return True
        if flow["flow"] == "ag_prod":
            from ng.telegram.agency_bot import number
            step, rows_cancel = flow["step"], [{"text": "❌ لغو", "callback_data": "cnav:cancel"}]
            if step == "title":
                flow.update(title=text.strip()[:64], step="kind")
                self._save_flow(actor, chat_id, flow)
                self._say(chat_id, "نوع محصول:", _inline([[{"text": label, "callback_data": f"ag:pk|{flow['bot']}|{k}"}] for k, label in KINDS.items()] + [rows_cancel]))
            elif step in {"days", "gb"}:
                value = number(text)
                if not value:
                    return self._say(chat_id, "عدد معتبر بفرستید.") or True
                flow["days" if step == "days" else "gb"] = value
                flow["step"] = "price" if step == "gb" or flow.get("kind") != "traffic" else "price"
                if step == "gb":
                    flow["days"] = 0
                self._save_flow(actor, chat_id, flow)
                if flow.get("kind") == "trial":                          # free by definition: straight to the group
                    flow.update(price=0, step="group")
                    self._save_flow(actor, chat_id, flow)
                    view = self.service.for_bot(self._bot_by(actor, flow["bot"])[0]).shop_view(actor)
                    self._say(chat_id, "گروه اکانت تست:", _inline([[{"text": f"📦 {g['name']}", "callback_data": f"ag:pg|{flow['bot']}|{g['id'][:8]}"}] for g in view["groups"][:40]] + [rows_cancel]))
                    return True
                self._say(chat_id, "قیمت فروش به مشتری (تومان) را بفرستید:", _inline([rows_cancel]))
            elif step == "price":
                flow.update(price=number(text), step="group")
                self._save_flow(actor, chat_id, flow)
                view = self.service.for_bot(self._bot_by(actor, flow["bot"])[0]).shop_view(actor)
                self._say(chat_id, "گروه محصول:", _inline([[{"text": f"📦 {g['name']}", "callback_data": f"ag:pg|{flow['bot']}|{g['id'][:8]}"}] for g in view["groups"][:40]] + [rows_cancel]))
            return True
        return False
