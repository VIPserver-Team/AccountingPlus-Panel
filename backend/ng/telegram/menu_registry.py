"""Approved executable actions and the supported legacy row order."""
from dataclasses import dataclass

ADMIN = ("owner", "isp")
CUSTOMER = ("customer",)


@dataclass(frozen=True)
class Action:
    label: str
    description: str
    roles: tuple[str, ...]
    handler: str
    permission: str | None = None
    workflow: str | None = None


ACTIONS = {
    "dashboard": Action("📊 داشبورد", "خلاصه حساب و کاربران در دامنه شما", ("owner",), "_whoami"),
    "users": Action("👤 کاربران", "منوی مدیریت کاربران", ADMIN, "_users_menu", "customers.read"),
    "find": Action("🔎 جستجوی کاربر", "جستجو و مشاهده مشخصات کاربر", ADMIN, "_menu_find", "customers.read", "find"),
    "create": Action("➕ ساخت کاربر", "انتخاب نماینده و گروه و ساخت کاربر", ADMIN, "_create", "customers.create", "create"),
    "renew": Action("🔄 تمدید کاربر", "انتخاب کاربر و مدت تمدید", ADMIN, "_edit_renew", "customers.renew", "renew"),
    "online": Action("🟢 آنلاین", "نشست‌های تأییدشده و گزینه قطع مجاز", ADMIN, "_online", "sessions.read"),
    "expiring": Action("⏳ نزدیک انقضا", "کاربران نزدیک انقضا", ADMIN, "_expiring", "customers.read"),
    "expired": Action("❌ منقضی", "کاربران منقضی", ADMIN, "_expired", "customers.read"),
    "resellers": Action("👥 نمایندگان", "نمایندگان در دامنه دسترسی", ADMIN, "_resellers", "resellers.read"),
    "groups": Action("👥 گروه‌ها", "گروه‌ها و محدودیت سرویس", ADMIN, "_groups", "groups.read"),
    "bulk": Action("👥 ساخت گروهی", "ساخت چند اکانت با یک تأیید", ADMIN, "_bulk", "customers.create"),
    "apps": Action("📲 دانلود برنامه‌ها", "برنامهٔ اندروید و آیفون و راهنما", ADMIN + CUSTOMER, "_apps_menu"),
    "history": Action("🧾 خریدهای من", "سفارش‌ها و گردش کیف پول خودم", CUSTOMER, "history"),
    "tickets": Action("🎫 تیکت‌ها", "پیام‌ها و تیکت‌های مشتریان", ADMIN, "_tickets", "customers.read"),
    "agency": Action("🏢 نمایندگی", "درخت نمایندگان، کیف پول، سهمیه اکانت و قیمت‌ها", ADMIN, "_agency", "resellers.read"),
    "wallet": Action("💳 کیف پول", "مشاهده موجودی", ADMIN, "_wallet", "wallet.read"),
    "reports": Action("📊 گزارش‌ها", "گزارش‌های مالی خواندنی", ADMIN, "_reports", "wallet.read"),
    "prices": Action("📦 محصولات و قیمت‌ها", "نمایش تعرفه‌های سرویس", ADMIN, "_prices", "pricing.read"),
    "alerts": Action("🖥️ سلامت سرورها", "هشدارهای عملیاتی", ("owner",), "_alerts", "ops.read"),
    "whoami": Action("⚙️ حساب من", "حساب و نقش فعلی", ADMIN, "_whoami"),
    "help": Action("❔ راهنما", "راهنمای استفاده از منو", ADMIN, "_help_text"),
    "account": Action("👤 حساب من", "وضعیت حساب خودم", CUSTOMER, "account"),
    "services": Action("📦 سرویس‌های من", "سرویس‌های حساب خودم", CUSTOMER, "services"),
    "subscription": Action("🔗 اشتراک", "پیوند اشتراک فعال حساب خودم", CUSTOMER, "subscription"),
    "customer_help": Action("📚 آموزش اتصال", "راهنمای اتصال حساب", CUSTOMER, "help"),
    "support": Action("💬 پشتیبانی", "گفتگو با نماینده: هر پیام برای نماینده فرستاده می‌شود", CUSTOMER, "support"),
    "buy": Action("🛒 خرید / تمدید", "محصولات و قیمت‌های نماینده؛ خرید با کیف پول", CUSTOMER, "buy"),
    "topup": Action("💳 کیف پول و شارژ", "موجودی و شارژ کارت‌به‌کارت با ارسال رسید", CUSTOMER, "wallet"),
    "submenu": Action("📂 زیرمنو", "باز کردن صفحه دکمه‌ها", ADMIN + CUSTOMER, "navigation"),
}

DEFAULTS = {
    "owner": (("create", "bulk"), ("find", "renew"), ("agency",), ("users", "online"), ("wallet", "reports"),
              ("tickets", "apps"), ("expiring", "expired"), ("dashboard", "alerts"), ("groups", "help")),
    "isp": (("create", "bulk"), ("find", "renew"), ("agency",), ("users", "online"), ("wallet", "reports"),
            ("tickets", "apps"), ("expiring", "expired"), ("groups", "help")),
    "customer": (("buy", "topup"), ("services", "subscription"), ("support", "apps"), ("history", "account"), ("help",)),
}
USERS = (("find", "create"), ("renew", "online"), ("expiring", "expired"))


def action_for(role, key):
    # The customer's original saved action ID was "help".
    action = ACTIONS.get("customer_help" if role == "customer" and key == "help" else key)
    return action if action and role in action.roles else None


def label_rows(role, groups):
    return [[{"action_id": key, "label": action_for(role, key).label, "emoji": "", "visible": True}
             for key in group] for group in groups]


def catalog(role):
    keys = ["help" if key == "customer_help" else key for key, action in ACTIONS.items() if role in action.roles]
    return [{"action_id": key, "label": action_for(role, key).label, "description": action_for(role, key).description,
             "roles": list(action_for(role, key).roles), "permission": action_for(role, key).permission,
             "workflow": action_for(role, key).workflow,
             "callback": "nav" if key in {"users", "submenu"} else "menu"} for key in keys]
