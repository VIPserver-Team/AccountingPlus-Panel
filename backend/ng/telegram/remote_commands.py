"""Run explicitly requested Telegram API operations in the enabled worker."""
import json
import time
import uuid
from base64 import b64decode, b64encode
from datetime import timedelta

from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError

from ng.domain.rbac import Conflict, Denied
from ng.models import Admin, TelegramBot, TelegramRemoteCommand, TelegramSettings
from ng.security import vault
from ng.telegram import connectivity, panel, webhook
from ng.timeutil import aware

WAIT = 28
MAX_PENDING = 4
COMMAND_TTL = timedelta(seconds=60)
READ_ACTIONS = {"connectivity_test", "webhook_test"}


def execute(service, actor, action, args):
    if action == "verify":
        return service.verify_bot(actor, **args)
    if action == "connectivity_test":
        return connectivity.test(service, actor)
    if action in {"webhook_set", "webhook_delete", "webhook_test"}:
        return webhook.manage(service, actor, action.removeprefix("webhook_"), **args)
    raise ValueError("telegram_command_action")


def _key(service):
    return vault.derive_key(service.credential_key, b"telegram-command-result")


def call(service, actor, action, **args):
    if action != "verify":
        panel.require_owner(actor)
    with service.sessions() as db:
        bot = service._managed(db, actor, permission="telegram.read" if action in READ_ACTIONS else "telegram.write")
        gates = service.gates(bot)
        if gates["kill_switch"]:
            raise Denied("telegram_not_authorized")
        generation = bot.generation
    if gates["switch"]:
        return execute(service, actor, action, args)
    with service.sessions() as db:
        worker = db.get(TelegramSettings, "worker")
        if (worker is None or not service.credential_key or not json.loads(worker.value_json).get("online")
                or service.clock() - aware(worker.updated_at) >= COMMAND_TTL):
            raise Denied("telegram_not_authorized")
        bot = db.get(TelegramBot, service.bot_id, with_for_update=True)
        if bot is None or bot.generation != generation:
            raise Conflict("telegram_token_rotated")
        pending = db.scalar(select(func.count()).select_from(TelegramRemoteCommand).where(
            TelegramRemoteCommand.bot_id == bot.id, TelegramRemoteCommand.state.in_(("queued", "running")),
            TelegramRemoteCommand.created_at >= service.clock() - COMMAND_TTL))
        if pending >= MAX_PENDING:
            raise Conflict("telegram_worker_busy")
        ident = uuid.uuid4().hex
        db.add(TelegramRemoteCommand(id=ident, bot_id=bot.id, actor_id=actor.id, generation=generation,
                                    action=action, payload_json=json.dumps(args), state="queued",
                                    created_at=service.clock()))
        db.commit()
    deadline = time.monotonic() + WAIT
    while time.monotonic() < deadline:
        with service.sessions() as db:
            command = db.get(TelegramRemoteCommand, ident)
            if command and command.state == "done":
                result = vault.open_json(_key(service), b64decode(command.result_blob))
                db.delete(command)
                db.commit()
                error = result.get("error")
                if error == "denied":
                    raise Denied(result["detail"])
                if error == "conflict":
                    raise Conflict(result["detail"])
                if error:
                    raise ValueError(result["detail"])
                return result["value"]
        time.sleep(0.2)
    with service.sessions() as db:
        command = db.get(TelegramRemoteCommand, ident, with_for_update=True, populate_existing=True)
        if command and command.state == "queued":
            db.delete(command)
            db.commit()
            raise Conflict("telegram_worker_busy")
    raise Conflict("telegram_worker_result_pending")


def tick(service):
    """Claim one fresh command. A lost worker never replays a started remote request."""
    with service.sessions() as db:
        cutoff = service.clock() - COMMAND_TTL
        db.execute(delete(TelegramRemoteCommand).where(TelegramRemoteCommand.created_at < cutoff))
        command = db.scalar(select(TelegramRemoteCommand).join(TelegramBot, TelegramBot.id == TelegramRemoteCommand.bot_id)
                            .where(TelegramRemoteCommand.state == "queued",
                                   or_(TelegramBot.lease_until.is_(None), TelegramBot.lease_until <= service.clock()))
                            .order_by(TelegramRemoteCommand.created_at).limit(1)
                            .with_for_update(skip_locked=True, of=TelegramRemoteCommand))
        if command is None:
            db.commit()
            return False
        ident, action, args = command.id, command.action, json.loads(command.payload_json)
        bot = db.get(TelegramBot, command.bot_id)
        generation = bot.generation if bot else None
        target = service.for_bot(command.bot_id)
        actor = db.get(Admin, command.actor_id)
        if actor is not None:
            db.expunge(actor)
        eligible = actor is not None and generation == command.generation
        command.state = "running"
        db.commit()
    try:
        if not eligible:
            raise Denied("telegram_not_authorized")
        result = {"value": execute(target, actor, action, args)}
    except Denied as exc:
        result = {"error": "denied", "detail": exc.reason}
    except Conflict as exc:
        result = {"error": "conflict", "detail": str(exc)}
    except IntegrityError:
        result = {"error": "conflict", "detail": "conflict_retry"}
    except ValueError as exc:
        # Domain errors used by these operations are stable public codes.
        detail = str(exc)
        result = {"error": "invalid", "detail": detail if detail.replace("_", "").isalnum() and len(detail) <= 80
                  else "telegram_command_failed"}
    except Exception:
        result = {"error": "invalid", "detail": "telegram_command_failed"}
    with service.sessions() as db:
        command = db.get(TelegramRemoteCommand, ident)
        if command is not None:
            command.result_blob = b64encode(vault.seal_json(_key(service), result)).decode("ascii")
            command.state = "done"
            db.commit()
    return True
