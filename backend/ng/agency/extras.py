"""Discount codes and the one-time bot setup link: small rules shared by the bot and the HTTP form."""
import hashlib
import hmac
import json
import re
import secrets
import uuid
from datetime import timedelta
from urllib.parse import parse_qsl

from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select, update

from ng.agency.service import AgencyError
from ng.domain.rbac import Denied
from ng.models import Admin, BotSetupLink, DiscountCode, ShopOrder, TelegramBot, TelegramPairing
from ng.timeutil import aware, utcnow

CODE = re.compile(r"[A-Z0-9_-]{3,24}\Z")


def add_code(db, reseller_id, code, kind, value, days=0, max_uses=0, per_customer=1):
    code = (code or "").strip().upper()
    if not CODE.match(code):
        raise AgencyError("code_invalid")
    if kind not in {"percent", "amount"} or value < 1 or (kind == "percent" and value > 100):
        raise AgencyError("discount_invalid")
    if db.scalar(select(DiscountCode.id).where(DiscountCode.reseller_id == reseller_id, DiscountCode.code == code)):
        raise AgencyError("code_taken")
    row = DiscountCode(id=uuid.uuid4().hex, reseller_id=reseller_id, code=code, kind=kind, value=value, starts_at=utcnow(),
                       ends_at=utcnow() + timedelta(days=days) if days else None, max_uses=max_uses, per_customer=per_customer)
    db.add(row)
    return row


def used(db, code_id, user=None) -> int:
    """Orders that use the code: decided or waiting for a decision, and the ones opened in the last day that still wait for a receipt (they hold their place)."""
    query = select(func.count()).select_from(ShopOrder).where(ShopOrder.discount_id == code_id, or_(
        ShopOrder.status.in_(("pending", "approving", "approved")), (ShopOrder.status == "awaiting_receipt") & (ShopOrder.created_at > utcnow() - timedelta(days=1))))
    return int(db.scalar(query.where(ShopOrder.telegram_user_id == user) if user else query) or 0)


def apply_code(db, seller_id, code, product_id, user, price, now=None):
    """(discount row, amount off). Every rule is checked here; the seller's own codes only."""
    now = now or utcnow()
    row = db.scalar(select(DiscountCode).where(DiscountCode.reseller_id == seller_id, DiscountCode.code == (code or "").strip().upper()).with_for_update())
    if row is None or not row.enabled or (row.starts_at and aware(row.starts_at) > now) or (row.ends_at and aware(row.ends_at) < now):
        raise AgencyError("code_not_valid")
    products = json.loads(row.product_ids or "[]")
    if products and product_id not in products:
        raise AgencyError("code_not_for_product")
    if (row.max_uses and used(db, row.id) >= row.max_uses) or (row.per_customer and used(db, row.id, user) >= row.per_customer):
        raise AgencyError("code_used_up")
    off = price * row.value // 100 if row.kind == "percent" else min(row.value, price)
    return row, off


# -- the one-time bot setup form (a Telegram Mini App) ---------------------------------------------------------------------------------
# Nothing secret is in the URL: who is asking comes from Telegram's signed initData (HMAC with the token of the bot that showed the button), the permission is a
# bot_setup_links row made minutes earlier for exactly that Telegram user and that bot, spent atomically. The BotFather token travels once, in the POST body.

INIT_DATA_AGE = timedelta(minutes=15)


def new_setup_request(db, admin_id, bot_id, chat_id, clock=utcnow) -> None:
    for row in db.scalars(select(BotSetupLink).where(BotSetupLink.chat_id == str(chat_id), BotSetupLink.bot_id == bot_id, BotSetupLink.used_at.is_(None))).all():
        row.used_at = clock()                                  # only the newest request counts
    db.add(BotSetupLink(token_hash=hashlib.sha256(secrets.token_bytes(32)).hexdigest(), admin_id=admin_id, bot_id=bot_id, chat_id=str(chat_id), expires_at=clock() + timedelta(minutes=15)))


def telegram_user(init_data, bot_token, now) -> str | None:
    """The Telegram user id inside a Mini App's initData, or None when the signature, its age or the content is not right (core.telegram.org/bots/webapps)."""
    try:
        fields = dict(parse_qsl(init_data or "", keep_blank_values=True, strict_parsing=True, max_num_fields=30))
        given = fields.pop("hash")
        secret = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
        wanted = hmac.new(secret, "\n".join(f"{k}={fields[k]}" for k in sorted(fields)).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(wanted, given):
            return None
        age = now.timestamp() - int(fields["auth_date"])
        user = json.loads(fields["user"])["id"]
        return str(user) if -60 <= age <= INIT_DATA_AGE.total_seconds() and isinstance(user, int) and not isinstance(user, bool) else None
    except (KeyError, ValueError, TypeError):
        return None


PAGE = """<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>VIPServer</title>
<style nonce="@NONCE@">body{font-family:sans-serif;background:#0f1724;color:#e8eef7;padding:24px;max-width:460px;margin:auto;line-height:1.9}input{width:100%;box-sizing:border-box;padding:12px;direction:ltr;border-radius:8px;border:1px solid #33415c;background:#16233a;color:#fff}
button{margin-top:12px;width:100%;padding:14px;background:#2ea043;color:#fff;border:0;border-radius:8px;font-size:16px}button:disabled{opacity:.5}a{color:#58a6ff}</style>
<h2>🤖 اتصال ربات فروش</h2><p>در @BotFather دستور /newbot را بزنید و توکن ربات را فقط همین‌جا وارد کنید.</p>
<form id="f"><label for="t">توکن ربات</label><input id="t" type="password" autocomplete="off" required placeholder="123456:ABC..."><button id="b">ثبت ربات</button></form><p id="m" role="status"></p>
<script nonce="@NONCE@">
const $ = (id) => document.getElementById(id), hash = new URLSearchParams(location.hash.slice(1))
const initData = hash.get("tgWebAppData") || "", bot = new URLSearchParams(location.search).get("bot") || ""
history.replaceState(null, "", location.pathname)
if (!initData) { $("f").hidden = true; $("m").textContent = "این صفحه فقط از دکمهٔ «ثبت امن توکن» داخل ربات باز می‌شود." }
$("f").addEventListener("submit", async (event) => {
  event.preventDefault(); $("b").disabled = true; $("m").textContent = "در حال بررسی توکن…"
  try {
    const answer = await fetch(location.pathname, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ bot, init_data: initData, token: $("t").value.trim() }) })
    const body = await answer.json().catch(() => ({})); $("t").value = ""
    if (!answer.ok) { $("m").textContent = ({ bot_token_invalid: "توکن درست نیست.", setup_request_invalid: "مهلت این درخواست تمام شده است؛ در ربات دوباره «ساخت ربات فروش» را بزنید.", bot_token_in_use: "این ربات قبلاً در سامانه ثبت شده است." })[body.detail] || "ربات متصل نشد. توکن را بررسی و دوباره تلاش کنید."; return }
    $("f").hidden = true; $("m").textContent = "✅ ربات @" + body.username + " متصل و فعال شد. یک‌بار با حساب خودتان وارد آن شوید: "
    const link = document.createElement("a"); link.href = body.link; link.target = "_blank"; link.rel = "noopener"; link.textContent = "ورود به ربات فروش"; $("m").append(link)
  } finally { $("b").disabled = false }
})
</script></html>"""


class SetupBody(BaseModel):
    bot: str = Field(max_length=32)
    init_data: str = Field(max_length=4096)
    token: str = Field(max_length=100)


def register_setup_routes(app, guard):
    @app.get("/api/agency/bot-setup", include_in_schema=False)
    def form():
        nonce = secrets.token_urlsafe(16)
        # the ONLY page of the product another site may frame, and only Telegram's web client; the proxy must not add its own X-Frame-Options / CSP here
        return HTMLResponse(PAGE.replace("@NONCE@", nonce), headers={
            "Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors https://web.telegram.org"})

    @app.post("/api/agency/bot-setup", include_in_schema=False)
    def submit(body: SetupBody):
        return guard(lambda: connect(app, body.bot, body.init_data, body.token))


def connect(app, bot_id, init_data, bot_token):
    """Register, verify and enable the agent's sales bot, then offer him his own pairing link. One request, one bot; a failure gives the request back until it expires."""
    from sqlalchemy.exc import IntegrityError
    from ng.telegram import remote_commands
    from ng.telegram.service import ALPHABET
    from ng.telegram.service import _hash as pair_hash
    service, now = app.state.telegram, utcnow()
    with app.state.sessions() as db:
        origin_bot = db.get(TelegramBot, bot_id)
        user = telegram_user(init_data, service._open_token(origin_bot.token_ref), now) if origin_bot is not None and origin_bot.token_ref and origin_bot.enabled else None
        row = db.scalar(select(BotSetupLink).where(BotSetupLink.bot_id == bot_id, BotSetupLink.chat_id == user, BotSetupLink.used_at.is_(None), BotSetupLink.expires_at > now)) if user else None
        admin = db.get(Admin, row.admin_id) if row is not None else None
        if admin is None or not app.state.directory._admin_enabled(db, admin):
            raise Denied("setup_request_invalid")
        if not re.fullmatch(r"\d{5,16}:[A-Za-z0-9_-]{30,64}", bot_token):
            raise AgencyError("bot_token_invalid")
        link, admin_id, origin = row.token_hash, admin.id, origin_bot.public_origin
        if db.execute(update(BotSetupLink).where(BotSetupLink.token_hash == link, BotSetupLink.used_at.is_(None)).values(used_at=now)).rowcount != 1:
            raise Denied("setup_request_invalid")                                       # a second submit of the same request, at the same moment
        actor = db.scalar(select(Admin).where(Admin.role == "owner").order_by(Admin.created_at))     # the request row is the authorisation; the Owner is the registrar
        db.expunge(actor)
        existing = db.scalar(select(TelegramBot.id).where(TelegramBot.owner_admin_id == admin_id))
        db.commit()
    try:
        ident = existing or service.register_bot(actor, admin_id, "")["id"]
        child = service.for_bot(ident)
        child.rotate_token(actor, bot_token)
        remote_commands.call(child, actor, "verify", expected_username=None)
        child.edit_bot(actor, enabled=True, public_origin=origin or None)
    except Exception as exc:
        with app.state.sessions() as db:
            db.get(BotSetupLink, link).used_at = None
            db.commit()
        raise AgencyError("bot_token_in_use" if isinstance(exc, IntegrityError) else "bot_not_connected") from None       # never the token, never a database message
    with app.state.sessions() as db:
        code = "".join(secrets.choice(ALPHABET) for _ in range(12))
        db.add(TelegramPairing(code_hash=pair_hash(code), bot_id=ident, admin_id=admin_id, expires_at=utcnow() + timedelta(hours=24)))
        username = db.get(TelegramBot, ident).username
        db.commit()
    return {"ok": True, "username": username, "link": f"https://t.me/{username}?start={code}"}
