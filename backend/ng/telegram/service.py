"""Telegram administration bot: configuration, pairing, preferences, and notifications.

The bot is off until three things are all true: the Owner stored a token and enabled the bot in the database,
`NG_TELEGRAM_REMOTE=1` is set for the runner process, and the kill switch file `telegram.disabled` is absent from
the configuration directory. Without all three nothing talks to Telegram. The bot acts through `Directory` with the
paired administrator's own scope, so it can never see or change more than the panel allows that administrator.
"""

import copy
import json
import hashlib
import os
import secrets as randomness
import time
import uuid
from datetime import datetime, timedelta
from pathlib import Path

from sqlalchemy import delete, or_, select, update
from sqlalchemy.exc import IntegrityError

from ng.domain.rbac import GLOBAL_ROLES, Denied
from ng.telegram.registry import Registry
from ng.telegram.scope import BotDirectory, DEFAULT_FEATURES
from ng.models import MoneySettings
from ng.models import (Admin, AuditEvent, Customer, OpsAlert, TelegramBinding, TelegramBot, TelegramPairing, TelegramPending,
                       TelegramPref, TelegramSent)
from ng.telegram import customer as customer_chat, panel, transport as tg
from ng.billing.pricing import currency_amounts
from ng.billing.wallet import WalletService
from ng.timeutil import aware, utcnow

BOT_ID = "main"
LEGACY_KINDS = ("alerts", "expiring", "expired")
INFRASTRUCTURE = {
    "server_unhealthy": ("server", {"server_certificate", "nas_sessions_silent", "wireguard_error"}),
    "backend_unhealthy": ("backend", {"ras_endpoint_error", "ras_assignment_error"}),
    "tunnel_unhealthy": ("tunnel", {"egress_blocked", "egress_backup"}),
    "backup_failed": ("backup", {"backup_failed"}),
}
CUSTOMER_NOTICES = {"customer.create": "created", "customer.update": "renewed", "customer.disable": "disabled"}
PRIVATE_NOTICES = ("customer_expiring", "customer_expired", "customer_low_quota")
KINDS = (*LEGACY_KINDS, "low_wallet", "low_quota", *CUSTOMER_NOTICES.values(), *INFRASTRUCTURE, *PRIVATE_NOTICES)
DEFAULT_THRESHOLDS = {"expiring": 3, "low_wallet": 0, "low_quota": 100,
                      "customer_expiring": 3, "customer_low_quota": 100, **{kind: 0 for kind in INFRASTRUCTURE}}
DAYS_PREFS = {"expiring", "customer_expiring"}
QUOTA_PREFS = {"low_quota", "customer_low_quota"}
PREF_UNSET = object()

PAIRING_TTL = 600
PENDING_TTL = 300
COOLDOWN = timedelta(hours=24)
EXPIRY_WINDOW = timedelta(days=3)
MAX_FAILURES = 5
FAILURE_WINDOW = 600
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


class TelegramService(Registry):
    def __init__(self, sessions, directory, secrets, transport_for=None, clock=utcnow, config_dir=None, environ=None, credential_key=None):
        self.credential_key = credential_key
        self.sessions = sessions
        self.directory = directory
        self.root_directory = directory
        self.bot_id = BOT_ID
        self.provision_later = None
        self.management = None
        self.secrets = secrets
        self.transport_for = transport_for
        self.clock = clock
        self.config_dir = Path(config_dir or os.environ.get("NG_CONFIG_DIR", "/etc/vpnplus-nextgen"))
        self.environ = environ if environ is not None else os.environ
        self._failures: dict[str, list[float]] = {}
        self._rates = {}

    def root_agency(self):
        from ng.agency.service import AgencyService
        return AgencyService(self.sessions, self.root_directory, self.clock)

    def for_bot(self, bot_id):
        child = copy.copy(self)
        child.bot_id = bot_id
        child.directory = BotDirectory(self.root_directory, bot_id)
        return child

    def operational(self, generation=None, runner_switch=False):
        row = self.bot()
        if row is None or (generation is not None and row.generation != generation):
            return False
        with self.sessions() as db:
            owner = db.get(Admin, row.owner_admin_id) if row.owner_admin_id else None
            if owner is None or not self.root_directory._admin_enabled(db, owner):
                return False
            owner.is_god = self.root_directory._holds_god(db, owner)
            from ng.domain.rbac import owner_like
            if row.isp_id and not owner_like(owner) and row.isp_id != (owner.home_reseller_id or owner.reseller_id):
                return False
            if not self.root_directory._access(db, owner).allows("telegram.use"):
                return False
        gates = self.gates(row)
        gates["switch"] = gates["switch"] or runner_switch
        return all(gates[k] for k in ("configured", "enabled", "verified", "switch")) and not gates["kill_switch"]

    def owner_bot(self):
        with self.sessions() as db:
            bot = db.get(TelegramBot, self.bot_id)
            owner = db.get(Admin, bot.owner_admin_id) if bot and bot.owner_admin_id else None
            return owner is not None and owner.role == "owner"

    def rate_allowed(self, user, limit=20, window=60):
        key = (self.bot_id, str(user))
        now = time.monotonic()
        recent = [t for t in self._rates.get(key, []) if now - t < window]
        self._rates[key] = recent
        if len(recent) >= limit:
            return False
        recent.append(now)
        if len(self._rates) > 5000:
            for stale in [k for k, v in self._rates.items() if not v or now-v[-1] >= window]:
                self._rates.pop(stale, None)
            while len(self._rates) > 5000:
                self._rates.pop(next(iter(self._rates)))
        return True

    def require_money_off(self):
        with self.sessions() as db:
            settings = db.get(MoneySettings, "default")
            if settings is not None and settings.charging_enabled:
                raise Denied("telegram_financial_writes_disabled")

    # -- gates

    def gates(self, row=None) -> dict:
        row = row if row is not None else self.bot()
        return {
            "configured": bool(row and row.token_ref),
            "enabled": bool(row and row.enabled),
            "verified": bool(row and row.verified_at),
            "switch": self.transport_for is not None or self.environ.get("NG_TELEGRAM_REMOTE") == "1",
            "kill_switch": (self.config_dir / "telegram.disabled").exists(),
        }

    def may_contact_telegram(self) -> bool:
        return self.operational()

    def transport(self, generation=None):
        """A transport for the bot, only when every gate is open."""
        if not self.operational(generation):
            raise Denied("telegram_not_authorized")
        row = self.bot()
        if generation is not None and row.generation != generation:
            raise Denied("telegram_token_rotated")
        if self.transport_for is not None:
            return self.transport_for(row)
        return self.new_transport(self._open_token(row.token_ref), row)

    # -- administration (panel API)

    def configure(self, actor, token: str, name: str = "") -> dict:
        # Compatibility with the old single Owner-bot API; ISP bots use registry routes.
        self.root_directory._require(actor, "telegram.write")
        if actor.role != "owner":
            raise Denied("permission")
        with self.sessions() as db:
            row = db.get(TelegramBot, self.bot_id)
            if row is None:
                db.add(TelegramBot(id=self.bot_id, owner_admin_id=actor.id,
                    features_json=json.dumps(DEFAULT_FEATURES + ["ops.read", "ops.write"]), created_at=self.clock()))
            elif row.owner_admin_id is None:
                row.owner_admin_id = actor.id
                row.features_json = json.dumps(DEFAULT_FEATURES)
            db.commit()
        self.rotate_token(actor, token, name)
        return self._status()

    def set_enabled(self, actor, enabled: bool) -> dict:
        self.edit_bot(actor, enabled=enabled)
        return self._status()

    def remove_token(self, actor) -> dict:
        self.revoke_bot(actor)
        return self._status()

    def status(self, actor) -> dict:
        self.root_directory._require(actor, "telegram.read")
        with self.sessions() as db:
            if db.get(TelegramBot, self.bot_id) is not None:          # with no legacy bot the answer is still "none", as before
                self._managed(db, actor, permission="telegram.read")
        return self._status()

    def _status(self) -> dict:
        with self.sessions() as db:
            row = db.get(TelegramBot, self.bot_id)
            bound = db.scalars(select(TelegramBinding).where(TelegramBinding.bot_id == self.bot_id)).all()
            return {"bot": None if row is None else self._view(row),
                    "gates": self.gates(row), "bindings": len(bound)}

    def new_pairing(self, actor, admin_id=None) -> dict:
        with self.sessions() as db:
            self._managed(db, actor)
            bot = db.get(TelegramBot, self.bot_id)
            target = admin_id or bot.owner_admin_id
            if bot.verified_at is None:
                raise ValueError("telegram_not_verified")
            admin = db.get(Admin, target)
            if admin is None or not self.root_directory._admin_enabled(db, admin):
                raise Denied("permission")
            if (admin.role == "owner" or self.root_directory._holds_god(db, admin)) and actor.id != admin.id and actor.role != "owner":
                raise Denied("permission")
            access = BotDirectory(self.root_directory, self.bot_id)._access(db, admin)
            if not access.allows("telegram.use") or access.reseller_ids == set():
                raise Denied("out_of_scope")
            code = "".join(randomness.choice(ALPHABET) for _ in range(12))
            db.add(TelegramPairing(code_hash=_hash(code), bot_id=self.bot_id, admin_id=target,
                                   expires_at=self.clock() + timedelta(seconds=PAIRING_TTL)))
            self.root_directory._audit(db, actor.id, "telegram.pairing_code", "telegram_bot", self.bot_id, {})
            db.commit()
        return {"code": code, "expires_in": PAIRING_TTL}

    def bindings(self, actor) -> list[dict]:
        self.directory._require(actor, "telegram.use")
        with self.sessions() as db:
            bot = db.get(TelegramBot, self.bot_id)
            if bot is None:
                return []
            query = select(TelegramBinding, Admin).join(Admin, Admin.id == TelegramBinding.admin_id).where(TelegramBinding.bot_id == self.bot_id)
            if ((actor.role != "owner" and bot.owner_admin_id != actor.id)
                    or not self.root_directory._permits(actor, "telegram.read")):
                query = query.where(TelegramBinding.admin_id == actor.id)
            return [{"admin_id": admin.id, "username": admin.username, "telegram_username": bound.telegram_username,
                     "bound_at": aware(bound.bound_at).isoformat()} for bound, admin in db.execute(query).all()]

    def unbind(self, actor, admin_id: str) -> dict:
        if admin_id != actor.id:
            self._owner_write(actor)
        else:
            self.directory._require(actor, "telegram.use")
        with self.sessions() as db:
            removed = db.execute(delete(TelegramBinding).where(TelegramBinding.admin_id == admin_id, TelegramBinding.bot_id == self.bot_id)).rowcount
            db.execute(delete(TelegramPending).where(TelegramPending.admin_id == admin_id, TelegramPending.bot_id == self.bot_id))
            self.directory._audit(db, actor.id, "telegram.unbind", "admin", admin_id, {})
            db.commit()
        return {"removed": int(removed or 0)}

    def set_pref(self, actor, kind: str, enabled: bool, threshold=PREF_UNSET) -> dict:
        self.directory._require(actor, "telegram.use")
        if kind not in KINDS:
            raise ValueError("telegram_pref_kind")
        if kind in PRIVATE_NOTICES:
            bot = self.bot()
            if bot is None or bot.owner_admin_id != actor.id:
                raise Denied("out_of_scope")
        maximum = (365 if kind in DAYS_PREFS else 1_000_000_000 if kind == "low_wallet"
                   else 102400 if kind in QUOTA_PREFS else 1440)
        if threshold is not PREF_UNSET and threshold is not None and (
                kind not in DEFAULT_THRESHOLDS or type(threshold) is not int
                or not (1 if kind in DAYS_PREFS else 0) <= threshold <= maximum):
            raise ValueError("telegram_pref_threshold")
        with self.sessions() as db:
            stored_kind = self._pref_kind(kind)
            row = db.get(TelegramPref, (actor.id, stored_kind))
            if row is None:
                row = TelegramPref(admin_id=actor.id, kind=stored_kind)
                db.add(row)
            row.enabled = int(enabled)
            if threshold is not PREF_UNSET:
                row.threshold = threshold
            db.commit()
        return self.prefs_for(actor.id, details=threshold is not PREF_UNSET or kind not in LEGACY_KINDS)

    def prefs_for(self, admin_id: str, details=False) -> dict:
        with self.sessions() as db:
            stored = {row.kind: (bool(row.enabled), row.threshold) for row in db.scalars(
                select(TelegramPref).where(TelegramPref.admin_id == admin_id))}
        result, thresholds = {}, {}
        for kind in KINDS if details else LEGACY_KINDS:
            enabled, threshold = stored.get(self._pref_kind(kind), (False, None))
            result[kind] = enabled
            if kind in DEFAULT_THRESHOLDS:
                thresholds[kind] = DEFAULT_THRESHOLDS[kind] if threshold is None else threshold
        return {**result, "thresholds": thresholds} if details else result

    def _pref_kind(self, kind):
        stored = INFRASTRUCTURE[kind][0] if kind in INFRASTRUCTURE else kind
        return stored if self.bot_id == BOT_ID else _hash(self.bot_id)[:16] + ":" + stored

    # -- used by the dispatcher

    def bot(self):
        with self.sessions() as db:
            row = db.get(TelegramBot, self.bot_id)
            if row is not None:
                db.expunge(row)
            return row

    def binding_for(self, telegram_user_id: str):
        with self.sessions() as db:
            row = db.scalar(select(TelegramBinding).where(
                TelegramBinding.bot_id == self.bot_id, TelegramBinding.telegram_user_id == str(telegram_user_id)))
            if row is not None:
                db.expunge(row)
            return row

    def actor_for(self, binding):
        if binding is None or binding.bot_id != self.bot_id or not self.operational():
            return None
        with self.sessions() as db:
            current = db.get(TelegramBinding, binding.id)
            if current is None:
                return None
            admin = db.get(Admin, current.admin_id)
            if admin is None or not self.root_directory._admin_enabled(db, admin):
                return None
            access = BotDirectory(self.root_directory, self.bot_id)._access(db, admin)
            if not access.allows("telegram.use") or access.reseller_ids == set():
                return None
            if self.clock() >= (aware(current.expires_at) if current.expires_at else aware(current.bound_at) + timedelta(days=30)):
                return None
            admin.is_god = self.root_directory._holds_god(db, admin)
            db.expunge(admin)
            return admin

    def throttled(self, telegram_user_id: str) -> bool:
        now = time.monotonic()
        recent = [stamp for stamp in self._failures.get((self.bot_id, str(telegram_user_id)), []) if now - stamp < FAILURE_WINDOW]
        self._failures[(self.bot_id, str(telegram_user_id))] = recent
        return len(recent) >= MAX_FAILURES

    def consume_pairing(self, code: str, telegram_user_id: str, chat_id: str, username: str) -> Admin:
        user = str(telegram_user_id)
        if not user.isascii() or not user.isdigit() or int(user) <= 0 or str(chat_id) != user:
            raise ValueError("pairing_invalid")
        if self.throttled(user) or not self.operational():
            raise ValueError("pairing_throttled")
        now = self.clock()
        with self.sessions() as db:
            pairing = db.get(TelegramPairing, _hash(code.strip().upper()))
            if pairing is None or pairing.bot_id != self.bot_id or pairing.used_at is not None or aware(pairing.expires_at) < now:
                self._failures.setdefault((self.bot_id, user), []).append(time.monotonic())
                raise ValueError("pairing_invalid")
            admin = db.get(Admin, pairing.admin_id)
            access = BotDirectory(self.root_directory, self.bot_id)._access(db, admin) if admin else None
            if access is None or not access.allows("telegram.use") or access.reseller_ids == set():
                raise ValueError("pairing_invalid")
            claimed = db.execute(update(TelegramPairing).where(TelegramPairing.code_hash == pairing.code_hash,
                TelegramPairing.used_at.is_(None), TelegramPairing.bot_id == self.bot_id).values(used_at=now)).rowcount
            if not claimed:
                raise ValueError("pairing_invalid")
            previous = db.scalar(select(TelegramBinding).where(TelegramBinding.bot_id == self.bot_id, TelegramBinding.telegram_user_id == user))
            if previous is not None:
                self._clear_pending(db, self.bot_id, previous.admin_id, previous.chat_id)
                db.delete(previous)
                db.flush()
            db.add(TelegramBinding(id=uuid.uuid4().hex, bot_id=self.bot_id, admin_id=admin.id, telegram_user_id=user,
                                   chat_id=user, telegram_username=(username or "")[:64], bound_at=now, expires_at=now + timedelta(days=30)))
            self.root_directory._audit(db, admin.id, "telegram.bound", "telegram_bot", self.bot_id, {})
            db.commit()
            db.expunge(admin)
            return admin

    def claim_update(self, update_id, generation):
        if not self.operational(generation):
            return False
        with self.sessions() as db:
            claimed = db.execute(update(TelegramBot).where(TelegramBot.id == self.bot_id,
                TelegramBot.generation == generation, TelegramBot.last_update_id < update_id,
                TelegramBot.enabled == 1).values(last_update_id=update_id, last_received_at=self.clock())).rowcount
            db.commit()
            return bool(claimed)

    def reset_idle_cursor(self, generation):
        # Telegram may randomize the next ID after a week without updates.
        # Old updates have expired by then; never use an old high offset to drop new ones.
        with self.sessions() as db:
            db.execute(update(TelegramBot).where(TelegramBot.id == self.bot_id,
                TelegramBot.generation == generation, TelegramBot.last_received_at < self.clock() - timedelta(days=7))
                .values(last_update_id=0, last_received_at=None))
            db.commit()

    def acquire_lease(self, worker_id):
        now = self.clock()
        with self.sessions() as db:
            claimed = db.execute(update(TelegramBot).where(TelegramBot.id == self.bot_id,
                or_(TelegramBot.lease_until.is_(None), TelegramBot.lease_until <= now, TelegramBot.lease_owner == worker_id))
                .values(lease_owner=worker_id, lease_until=now + timedelta(seconds=90))).rowcount
            db.commit()
            return bool(claimed)

    def release_lease(self, worker_id):
        with self.sessions() as db:
            db.execute(update(TelegramBot).where(TelegramBot.id == self.bot_id, TelegramBot.lease_owner == worker_id)
                       .values(lease_owner=None, lease_until=None))
            db.commit()

    def set_last_update(self, update_id: int) -> None:
        with self.sessions() as db:
            row = db.get(TelegramBot, self.bot_id)
            if row is not None and update_id > row.last_update_id:
                row.last_update_id = update_id
                db.commit()

    def record_status(self, status: str, error: str = "", username: str | None = None, generation=None) -> None:
        """Store runner health. The error text is stripped of the token before it is saved."""
        with self.sessions() as db:
            row = db.get(TelegramBot, self.bot_id)
            if row is None or (generation is not None and row.generation != generation):
                return
            token = ""
            if row.token_ref:
                try:
                    token = self._open_token(row.token_ref)
                except (KeyError, ValueError):
                    token = ""
            row.status, row.last_error = status, tg.redact(error, token)[:200]
            if status == "running": row.last_success_at = self.clock()
            if username is not None:
                row.username = username[:64]
            row.updated_at = self.clock()
            if status == "error":
                row.lease_owner = "backoff"
                row.lease_until = self.clock() + timedelta(seconds=30)
            if status in {"running", "degraded"}:
                row.last_poll_at = self.clock()
            db.commit()

    def new_pending(self, admin_id: str, chat_id: str, action: str, target_id: str, payload=None) -> str:
        ident = uuid.uuid4().hex
        with self.sessions() as db:
            expired = db.scalars(select(TelegramPending).where(TelegramPending.bot_id == self.bot_id,
                TelegramPending.expires_at < self.clock())).all()
            for row in expired:
                old = json.loads(row.payload_json or "{}")
                if old.get("password_ref"):
                    self._delete_after_commit(db, old["password_ref"])
                db.delete(row)
            db.add(TelegramPending(id=ident, bot_id=self.bot_id, admin_id=admin_id, chat_id=str(chat_id), action=action,
                target_id=target_id, payload_json=json.dumps(payload) if payload else None,
                expires_at=self.clock() + timedelta(seconds=PENDING_TTL)))
            db.commit()
        return ident

    def take_pending(self, ident: str, admin_id: str, chat_id: str):
        with self.sessions() as db:
            expired = db.scalar(select(TelegramPending).where(TelegramPending.id == ident,
                TelegramPending.bot_id == self.bot_id, TelegramPending.admin_id == admin_id,
                TelegramPending.chat_id == str(chat_id), TelegramPending.expires_at < self.clock()))
            if expired is not None:
                payload = json.loads(expired.payload_json or "{}")
                if payload.get("password_ref"):
                    self._delete_after_commit(db, payload["password_ref"])
                db.delete(expired)
                db.commit()
                return None
            row = db.execute(delete(TelegramPending).where(TelegramPending.id == ident,
                TelegramPending.bot_id == self.bot_id, TelegramPending.admin_id == admin_id,
                TelegramPending.chat_id == str(chat_id), TelegramPending.expires_at >= self.clock())
                .returning(TelegramPending.action, TelegramPending.target_id, TelegramPending.payload_json)).first()
            db.commit()
            return {"id": ident, "action": row[0], "target_id": row[1], "payload": json.loads(row[2] or "{}")} if row else None

    # -- notifications

    REMIND_DAYS = (3, 1)

    def _remind_customers(self, transport) -> int:
        """Each customer bound to this bot hears once at 3 days and once at 1 day before the expiry, with a renew button. The cooldown row is keyed by the expiry,
        so a renewal starts fresh reminders; the bot owner's admin row holds the ledger (TelegramSent needs an administrator)."""
        from ng.models import Customer, TelegramCustomerBinding, TelegramSent
        from ng.timeutil import aware
        now, sent = self.clock(), 0
        with self.sessions() as db:
            bot = db.get(TelegramBot, self.bot_id)
            if bot is None or not bot.owner_admin_id:
                return 0
            rows = db.execute(select(Customer, TelegramCustomerBinding.telegram_user_id).join(TelegramCustomerBinding, TelegramCustomerBinding.customer_id == Customer.id).where(
                TelegramCustomerBinding.bot_id == self.bot_id, TelegramCustomerBinding.telegram_user_id.is_not(None), Customer.status == "active",
                Customer.expires_at.is_not(None), Customer.expires_at > now, Customer.expires_at <= now + timedelta(days=max(self.REMIND_DAYS)))).all()
            todo = []
            for customer, user in rows:
                left = aware(customer.expires_at) - now
                mark = next((d for d in sorted(self.REMIND_DAYS) if left <= timedelta(days=d)), None)
                key = f"{customer.id}:{mark}:{aware(customer.expires_at):%Y%m%d}"[:64]
                if mark is None or db.get(TelegramSent, (bot.owner_admin_id, "remind", key)) is not None:
                    continue
                db.add(TelegramSent(admin_id=bot.owner_admin_id, kind="remind", subject_id=key, sent_at=now))
                todo.append((user, customer.username, max(1, left.days + (1 if left.seconds else 0))))
            db.commit()
        for user, username, days in todo:
            try:
                transport.send_message(user, f"⏰ یادآوری\nسرویس {username} تا {days} روز دیگر تمام می‌شود.\nبرای ادامه، تمدید کنید.",
                                       {"inline_keyboard": [[{"text": "🔄 تمدید سرویس", "callback_data": "sh:"}]]})
                sent += 1
            except Exception:                         # a customer who blocked the bot is skipped
                pass
        return sent

    def _deliver_replies(self, transport) -> int:
        """Staff replies written in the panel reach the customer through his bot (the API process never talks to Telegram)."""
        from ng.models import SupportMessage, SupportTicket
        with self.sessions() as db:
            rows = db.execute(select(SupportMessage, SupportTicket.telegram_user_id).join(SupportTicket, SupportTicket.id == SupportMessage.ticket_id).where(
                SupportTicket.bot_id == self.bot_id, SupportMessage.from_customer == 0, SupportMessage.delivered_at.is_(None)).limit(50)).all()
            todo = [(m.id, m.ticket_id, user, m.text) for m, user in rows]
        sent = 0
        for ident, ticket, user, text in todo:
            try:
                transport.send_message(user, f"🛟 پاسخ پشتیبانی:\n{text}", {"inline_keyboard": [[{"text": "💬 پاسخ", "callback_data": "ct:r:" + ticket}, {"text": "✅ بستن تیکت", "callback_data": "ct:c:" + ticket}]]})
                sent += 1
            except Exception:
                continue
            with self.sessions() as db:
                db.get(SupportMessage, ident).delivered_at = self.clock()
                db.commit()
        return sent

    def notify_once(self, transport, stop=None) -> dict:
        """Send new alerts, recoveries, and expiry digests to paired administrators who want them."""
        self._notify_stop = stop
        sent = {"alerts": 0, "recovered": 0, "expiring": 0, "expired": 0}
        for name, count in (("customer_reminders", self._remind_customers(transport)), ("ticket_replies", self._deliver_replies(transport))):
            if count:
                sent[name] = count
        delivered: set[str] = set()
        now = self.clock()
        with self.sessions() as db:
            recipients = [(bound.id, bound.admin_id, bound.chat_id) for bound in db.scalars(select(TelegramBinding).where(TelegramBinding.bot_id == self.bot_id)).all()]
        for binding_id, admin_id, chat_id in recipients:
            if stop is not None and stop.is_set():
                break
            with self.sessions() as db:
                binding = db.get(TelegramBinding, binding_id)
                if binding is not None:
                    db.expunge(binding)
            actor = self.actor_for(binding) if binding else None
            self._notification_chat = str(chat_id)
            if actor is None:
                continue
            prefs = self.prefs_for(admin_id, details=True)
            thresholds = prefs["thresholds"]
            can_read_ops = self.owner_bot() and actor.role in GLOBAL_ROLES and self.directory._permits(actor, "ops.read")
            if prefs["alerts"] and can_read_ops:
                sent["alerts"] += self._send_alerts(transport, actor, chat_id, now, delivered)
                sent["recovered"] += self._send_recoveries(transport, actor, chat_id, now)
            elif can_read_ops:
                for kind, (_, kinds) in INFRASTRUCTURE.items():
                    if prefs[kind]:
                        sent[kind] = sent.get(kind, 0) + self._send_infrastructure(
                            transport, actor, chat_id, now, kinds, thresholds[kind])
            if prefs["low_wallet"]:
                sent["low_wallet"] = sent.get("low_wallet", 0) + self._send_low_wallet(
                    transport, actor, chat_id, now, thresholds["low_wallet"])
            if prefs["expiring"]:
                sent["expiring"] += self._send_expiring(transport, actor, chat_id, now, thresholds["expiring"])
            if prefs["expired"]:
                sent["expired"] += self._send_expired(transport, actor, chat_id, now)
            if self.directory._permits(actor, "customers.read"):
                enabled = {name for name in CUSTOMER_NOTICES.values() if prefs[name]}
                if enabled:
                    for name, count in self._send_customer_notices(transport, actor, chat_id, now, enabled).items():
                        sent[name] = sent.get(name, 0) + count
                if prefs["low_quota"]:
                    sent["low_quota"] = sent.get("low_quota", 0) + self._send_low_quota(
                        transport, actor, chat_id, now, thresholds["low_quota"])
        self._mark_alerts_notified(delivered, now)
        bot = self.bot()
        if bot and bot.owner_admin_id and not self._notification_stopping():
            sent.update(customer_chat.notifications(self, transport, bot, self.prefs_for(bot.owner_admin_id, details=True), now))
        return sent

    def _active_admin(self, admin_id):
        with self.sessions() as db:
            binding = db.scalar(select(TelegramBinding).where(TelegramBinding.bot_id == self.bot_id, TelegramBinding.admin_id == admin_id))
            if binding is not None:
                db.expunge(binding)
        return self.actor_for(binding) if binding else None

    def _notification_stopping(self):
        stop = getattr(self, "_notify_stop", None)
        return stop is not None and stop.is_set()

    def _send_alerts(self, transport, actor, chat_id, now, delivered) -> int:
        with self.sessions() as db:
            rows = db.scalars(select(OpsAlert).where(
                OpsAlert.state == "open", OpsAlert.acknowledged_at.is_(None), OpsAlert.notified_at.is_(None))).all()
            items = [(row.id, row.severity, row.message) for row in rows]
        count = 0
        for ident, severity, message in items:
            if self._notification_stopping():
                break
            key = (actor.id, "alert", ident)
            if self._recent(key, now):
                continue
            transport.send_message(chat_id, panel.render(self, "alert", severity="بحرانی" if severity == "critical" else "هشدار", message=message))
            self._remember(key, now)
            delivered.add(ident)
            count += 1
        return count

    def _send_recoveries(self, transport, actor, chat_id, now) -> int:
        with self.sessions() as db:
            rows = db.scalars(select(OpsAlert).where(
                OpsAlert.state == "resolved", OpsAlert.notified_at.is_not(None))).all()
            items = [(row.id, row.message, aware(row.resolved_at)) for row in rows]
        count = 0
        for ident, message, resolved in items:
            if self._notification_stopping():
                break
            if resolved is None or now - resolved > COOLDOWN:
                continue
            key = (actor.id, "recovered", ident)
            if self._recent(key, now):
                continue
            transport.send_message(chat_id, panel.render(self, "recovered", message=message))
            self._remember(key, now)
            count += 1
        return count

    def _send_infrastructure(self, transport, actor, chat_id, now, kinds, minutes) -> int:
        with self.sessions() as db:
            rows = db.execute(select(OpsAlert.id, OpsAlert.severity, OpsAlert.message).where(
                OpsAlert.kind.in_(kinds), OpsAlert.state == "open", OpsAlert.acknowledged_at.is_(None),
                OpsAlert.first_seen_at <= now - timedelta(minutes=minutes)).limit(50)).all()
        count = 0
        for ident, severity, message in rows:
            key = (actor.id, "alert", ident)
            if self._notification_stopping():
                break
            if not self._recent(key, now):
                transport.send_message(chat_id, panel.render(self, "alert", severity=severity, message=message))
                self._remember(key, now)
                count += 1
        return count

    def _send_low_wallet(self, transport, actor, chat_id, now, threshold) -> int:
        wallet = WalletService(self.sessions, self.directory)
        try:
            currency = wallet.settings(actor)["currency"]
            accounts = wallet.accounts(actor)
        except Denied:
            return 0
        if currency not in {"IRT", "IRR"}:
            return 0
        count = 0
        for account in accounts:
            key = (actor.id, "low_wallet", account["reseller_id"])
            balance = int(account["balance"])
            if self._notification_stopping():
                break
            if balance <= threshold * (10 if currency == "IRR" else 1) and not self._recent(key, now):
                transport.send_message(chat_id, panel.render(self, "low_wallet", name=account["name"],
                    balance=currency_amounts(balance, currency)["toman"], threshold=threshold))
                self._remember(key, now)
                count += 1
        return count

    def _send_customer_notices(self, transport, actor, chat_id, now, enabled):
        actions = {action for action, kind in CUSTOMER_NOTICES.items() if kind in enabled}
        if "disabled" in enabled:
            actions.add("customer.update")
        with self.sessions() as db:
            access = self.directory._access(db, actor)
            statement = select(AuditEvent.id, AuditEvent.action, AuditEvent.target_id, AuditEvent.detail).join(
                Customer, Customer.id == AuditEvent.target_id).where(
                AuditEvent.action.in_(actions), AuditEvent.target_type == "customer",
                AuditEvent.created_at >= now - COOLDOWN,
            )
            if access.reseller_ids is not None:
                statement = statement.where(Customer.reseller_id.in_(access.reseller_ids))
            if access.group_ids is not None:
                statement = statement.where(Customer.group_id.in_(access.group_ids))
            if access.restricted_users:
                statement = statement.where(Customer.owner_admin_id == actor.id)
            events = db.execute(statement.order_by(AuditEvent.created_at.desc()).limit(100)).all()
        counts = {}
        for ident, action, customer_id, detail in reversed(events):
            if self._notification_stopping() or not self.operational():
                break
            kinds = [CUSTOMER_NOTICES[action]]
            if action == "customer.update":
                data = json.loads(detail or "{}")
                kinds = [kind for kind in ("renewed", "disabled") if data.get(kind)]
            try:
                customer = self.directory.visible_customer(actor, customer_id)
            except (Denied, ValueError):
                continue
            for kind in kinds:
                if kind not in enabled:
                    continue
                key = (actor.id, kind, ident)
                body = panel.render(self, kind, username=customer.username)
                if self._deliver_notice(transport, chat_id, body, key, now):
                    counts[kind] = counts.get(kind, 0) + 1
        return counts

    def _send_low_quota(self, transport, actor, chat_id, now, threshold):
        maximum = threshold * (1 << 20)
        count = 0
        for page in range(1, 4):
            result = self.directory.search_customers(actor, status="active", page=page, page_size=100)
            for row in result["items"]:
                if self._notification_stopping() or not self.operational() or count >= 20:
                    return count
                remaining = row["remaining_bytes"]
                if remaining is not None and remaining <= maximum:
                    key = (actor.id, "low_quota", row["id"])
                    body = panel.render(self, "low_quota", username=row["username"], remaining_mb=remaining // (1 << 20))
                    count += self._deliver_notice(transport, chat_id, body, key, now)
            if page * 100 >= result["total"]:
                break
        return count

    def _deliver_notice(self, transport, chat_id, body, key, now):
        key = self._sent_key(key)
        try:
            with self.sessions() as db:
                row = db.get(TelegramSent, key, with_for_update=True)
                if row is not None and now - aware(row.sent_at) < COOLDOWN:
                    return False
                if row is None:
                    db.add(TelegramSent(admin_id=key[0], kind=key[1], subject_id=key[2], sent_at=now))
                else:
                    row.sent_at = now
                db.commit()
        except IntegrityError:
            return False
        try:
            transport.send_message(chat_id, body)
        except tg.TelegramApiError as exc:
            # Telegram explicitly refuses a rate-limited send. A transport failure may
            # have happened after delivery, so retain its claim to prevent a duplicate.
            if exc.reason == "http_429":
                with self.sessions() as db:
                    row = db.get(TelegramSent, key, with_for_update=True)
                    if row is not None and aware(row.sent_at) == now:
                        db.delete(row)
                        db.commit()
            raise
        return True

    def _send_expiring(self, transport, actor, chat_id, now, days=3) -> int:
        try:
            items = self.expiry_items(actor, "expiring", days)
        except Denied:
            return 0
        fresh = [item for item in items if not self._recent((actor.id, "expiring", item["id"]), now)]
        if not fresh or self._notification_stopping():
            return 0
        names = ", ".join(item["username"] for item in fresh[:20])
        more = f" و {len(fresh) - 20} حساب دیگر" if len(fresh) > 20 else ""
        transport.send_message(chat_id, panel.render(self, "expiring", count=len(fresh), days=days, names=names, more=more))
        for item in fresh:
            self._remember((actor.id, "expiring", item["id"]), now)
        return 1

    def expiry_items(self, actor, kind, days=7, limit=50):
        # Reuse the central admission result, including relative/group expiry.
        # A bounded scan avoids a single large ISP monopolizing the polling worker.
        now, items = self.clock(), []
        for page in range(1, 21):
            found = self.directory.search_customers(actor, status="active", page=page, page_size=100)
            for item in found["items"]:
                expiry = item.get("admission", {}).get("expires_at")
                if not expiry:
                    continue
                expiry = aware(datetime.fromisoformat(expiry))
                if (kind == "expired" and expiry <= now) or (kind == "expiring" and now < expiry <= now + timedelta(days=days)):
                    items.append(item)
                    if len(items) >= limit:
                        return items
            if page * 100 >= found["total"]:
                break
        return items

    def _send_expired(self, transport, actor, chat_id, now):
        try:
            items = self.expiry_items(actor, "expired")
        except Denied:
            return 0
        fresh = [item for item in items if not self._recent((actor.id, "expired", item["id"]), now)]
        if not fresh or self._notification_stopping() or not self.operational():
            return 0
        transport.send_message(chat_id, panel.render(self, "expired", names=", ".join(i["username"] for i in fresh[:20])))
        for item in fresh:
            self._remember((actor.id, "expired", item["id"]), now)
        return 1

    def after_change(self, customer_ids):
        if self.provision_later is not None:
            for customer_id in customer_ids:
                try:
                    self.provision_later(customer_id)
                except Exception:
                    # Match the web API's best-effort scheduling, never recreate an account.
                    self.record_status("degraded", "customer_sync_deferred")

    def _mark_alerts_notified(self, delivered, now) -> None:
        """Only an alert somebody actually received counts as notified, so an unpaired bot loses nothing."""
        if not delivered:
            return
        with self.sessions() as db:
            for row in db.scalars(select(OpsAlert).where(OpsAlert.id.in_(delivered))).all():
                row.notified_at = now
            db.commit()

    def _sent_key(self, key):
        return (key[0], key[1], _hash(self.bot_id + ":" + getattr(self, "_notification_chat", "") + ":" + key[2]))

    def _recent(self, key, now) -> bool:
        with self.sessions() as db:
            key = self._sent_key(key)
            row = db.get(TelegramSent, key)
            return row is not None and now - aware(row.sent_at) < COOLDOWN

    def _remember(self, key, now) -> None:
        with self.sessions() as db:
            key = self._sent_key(key)
            row = db.get(TelegramSent, key)
            if row is None:
                db.add(TelegramSent(admin_id=key[0], kind=key[1], subject_id=key[2], sent_at=now))
            else:
                row.sent_at = now
            db.commit()

    def _owner_write(self, actor) -> None:
        with self.sessions() as db:
            self._managed(db, actor)


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()
