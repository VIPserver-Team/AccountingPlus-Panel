"""Authenticated Telegram webhook ingress and a durable, sealed per-bot update queue."""
import hashlib
import hmac
import re
import secrets
from base64 import b64decode, b64encode
from datetime import timedelta
from urllib.parse import urlsplit

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError

from ng.domain.rbac import Conflict, Denied
from ng.models import TelegramBot, TelegramWebhookUpdate
from ng.security import vault
from ng.telegram.panel import require_owner
from ng.telegram.transport import TelegramApiError
from ng.telegram.vpn_profiles import HOST

MAX_BODY = 64 * 1024
MAX_PENDING = 250
UPDATE_TTL = timedelta(hours=24)
PREFIX = "/api/telegram/incoming"
PATH_KEY = re.compile(r"[A-Za-z0-9_-]{43}")


def origin_of(value):
    try:
        url = urlsplit(value)
        if (url.scheme != "https" or not HOST.fullmatch(url.hostname or "")
                or not re.search(r"\.[a-z][a-z0-9-]*$", url.hostname or "") or url.username is not None
                or url.password is not None or url.path not in ("", "/") or url.query or url.fragment
                or url.port not in (None, 443, 8443) or url.netloc.lower() != (url.hostname + (
                    f":{url.port}" if url.port is not None else ""))):
            raise ValueError
        return f"https://{url.netloc.lower()}"
    except (TypeError, ValueError):
        raise ValueError("telegram_webhook_https_origin") from None


def digest(path):
    return hashlib.sha256(path.encode()).hexdigest()


def secret_for(token, path):
    return hmac.new(token.encode(), ("accountingplus-webhook:" + path).encode(), hashlib.sha256).hexdigest()


def matches(url, bot_id, expected, origin):
    if not expected or not origin or not isinstance(url, str):
        return False
    prefix = f"{origin}{PREFIX}/{bot_id}/"
    path = url.removeprefix(prefix)
    return bool(url.startswith(prefix) and PATH_KEY.fullmatch(path) and hmac.compare_digest(digest(path), expected))


def manage(service, actor, action, base_url=None, confirmed=False):
    require_owner(actor)
    if action in {"set", "delete"} and not confirmed:
        raise ValueError("telegram_webhook_confirmation_required")
    origin = origin_of(base_url) if action == "set" else None
    worker = secrets.token_hex(16)
    with service.sessions() as db:
        row = service._managed(db, actor, permission="telegram.read" if action == "test" else "telegram.write")
        gates = service.gates(row)
        if not gates["switch"] or gates["kill_switch"]:
            raise Denied("telegram_not_authorized")
        if not row.token_ref or (action == "set" and not row.verified_at):
            raise ValueError("telegram_not_configured")
        generation = row.generation
    if not service.acquire_lease(worker):
        raise Conflict("telegram_worker_busy")
    try:
        with service.sessions() as db:
            row = db.get(TelegramBot, service.bot_id, with_for_update=True)
            if row is None or row.generation != generation:
                raise Conflict("telegram_token_rotated")
            token = service._open_token(row.token_ref)
            client = service.new_transport(token, row)
            old_digest, old_origin = row.webhook_path_digest, row.webhook_origin
            if action == "delete" and not old_digest:
                return {"mode": "polling"}
        try:
            remote = client.get_webhook_info()
            if not isinstance(remote, dict) or not isinstance(remote.get("url"), str):
                raise TelegramApiError("telegram_bad_response")
            remote_url = remote["url"]
            is_current = matches(remote_url, service.bot_id, old_digest, old_origin)
            if action == "test":
                pending = remote.get("pending_update_count")
                last_error = remote.get("last_error_date")
                return {"mode": "webhook" if old_digest else "polling", "registered": is_current,
                        "pending_updates": pending if type(pending) is int else 0,
                        "last_delivery_error_at": last_error if type(last_error) is int else None,
                        "tested_at": service.clock().isoformat()}
            if remote_url and not is_current:
                raise Conflict("telegram_webhook_active")
            if action == "set" and is_current:
                if origin != old_origin:
                    raise Conflict("telegram_remove_webhook_first")
                return {"mode": "webhook", "registered": True}
            if action == "set":
                path = secrets.token_urlsafe(32)
                with service.sessions() as db:
                    row = db.get(TelegramBot, service.bot_id, with_for_update=True)
                    if row is None or row.generation != generation:
                        raise Conflict("telegram_token_rotated")
                    row.webhook_path_digest, row.webhook_origin = digest(path), origin
                    service.root_directory._audit(db, actor.id, "telegram.webhook_staged", "telegram_bot", row.id, {})
                    db.commit()
                url = f"{origin}{PREFIX}/{service.bot_id}/{path}"
                if client.set_webhook(url, secret_for(token, path)) is not True:
                    raise TelegramApiError("telegram_bad_response")
                return {"mode": "webhook", "url": url}
            if remote_url and client.delete_webhook() is not True:
                raise TelegramApiError("telegram_bad_response")
        except TelegramApiError:
            raise ValueError("telegram_webhook_call_failed") from None
        with service.sessions() as db:
            row = db.get(TelegramBot, service.bot_id, with_for_update=True)
            row.webhook_path_digest = row.webhook_origin = None
            service.root_directory._audit(db, actor.id, "telegram.webhook_removed", "telegram_bot", row.id, {})
            db.commit()
        return {"mode": "polling"}
    finally:
        service.release_lease(worker)


def enqueue(service, path, header, update):
    if not PATH_KEY.fullmatch(path) or not re.fullmatch(r"[a-f0-9]{64}", header):
        return "denied"
    now = service.clock()
    with service.sessions() as db:
        row = db.get(TelegramBot, service.bot_id, with_for_update=True)
        if not row or not row.webhook_path_digest or not hmac.compare_digest(digest(path), row.webhook_path_digest):
            return "denied"
        if not row.token_ref or not row.verified_at or not row.enabled or service.gates(row)["kill_switch"]:
            return "denied"
        if not hmac.compare_digest(header, secret_for(service._open_token(row.token_ref), path)):
            return "denied"
        if not isinstance(update, dict):
            return "invalid"
        ident = update.get("update_id")
        if type(ident) is not int or not 1 <= ident <= 2**63 - 1:
            return "invalid"
        if not any(isinstance(update.get(key), dict) for key in ("message", "callback_query")):
            return "ok"
        if not service.credential_key:
            return "busy"
        if db.get(TelegramWebhookUpdate, (row.id, ident)):
            return "ok"
        db.execute(delete(TelegramWebhookUpdate).where(TelegramWebhookUpdate.bot_id == row.id,
            TelegramWebhookUpdate.received_at < now - UPDATE_TTL))
        count = db.scalar(select(func.count()).select_from(TelegramWebhookUpdate).where(
            TelegramWebhookUpdate.bot_id == row.id))
        if count >= MAX_PENDING:
            return "busy"
        key = vault.derive_key(service.credential_key, b"telegram-webhook-queue")
        sealed = b64encode(vault.seal_json(key, update)).decode("ascii")
        db.add(TelegramWebhookUpdate(bot_id=row.id, update_id=ident, generation=row.generation,
                                    sealed_payload=sealed, received_at=now))
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            if not db.get(TelegramWebhookUpdate, (row.id, ident)):
                raise
        return "ok"


def queued(service, generation):
    with service.sessions() as db:
        rows = db.scalars(select(TelegramWebhookUpdate).where(TelegramWebhookUpdate.bot_id == service.bot_id,
            TelegramWebhookUpdate.generation == generation, TelegramWebhookUpdate.received_at >= service.clock() - UPDATE_TTL)
            .order_by(TelegramWebhookUpdate.update_id).limit(100)).all()
        key = vault.derive_key(service.credential_key, b"telegram-webhook-queue") if rows else None
        return [vault.open_json(key, b64decode(row.sealed_payload)) for row in rows]


def forget(service, generation, update_id):
    with service.sessions() as db:
        db.execute(delete(TelegramWebhookUpdate).where(TelegramWebhookUpdate.bot_id == service.bot_id,
            TelegramWebhookUpdate.generation == generation, TelegramWebhookUpdate.update_id == update_id))
        db.commit()
