"""Legacy registry CRUD/pairing ownership pattern, adapted to the current Admin/secret store.

Reference: backend/telegram/registry.py (3ed3f37). No legacy customer,
finance, relay, or cp_ schema is imported into AccountingPlus.
"""
import hashlib
import json
import uuid
from datetime import timedelta

from sqlalchemy import delete, event, select

from ng.domain.rbac import Denied, owner_like
from ng.models import Admin, AuditEvent, TelegramBinding, TelegramBot, TelegramCustomerBinding, TelegramPairing, TelegramPending, TelegramWebhookUpdate
from ng.telegram.scope import DEFAULT_FEATURES, FEATURES, BotDirectory
from ng.security import vault
from ng.telegram import connectivity, transport as tg
from ng.timeutil import aware


class Registry:
    credential_key = None            # when set, a bot token is sealed (AES-GCM) before it reaches the secret store
    egress = None                    # when set, every Telegram call goes through its chosen path (direct or the emergency server)

    def new_transport(self, token, row):
        return connectivity.transport_for(self, row, token)

    def _seal_token(self, token):
        return vault.seal_json(self.credential_key, {"token": token}) if self.credential_key else token.encode()

    def _open_token(self, ref):
        blob = self.secrets.get(ref)
        if vault.is_sealed(blob):
            if not self.credential_key:
                raise ValueError("credential_unreadable")
            return vault.open_json(self.credential_key, blob)["token"]
        return blob.decode()                                  # a token stored before sealing existed

    def _may_manage(self, db, actor, owner, write=False):
        if owner is None: return False
        if actor.id == owner.id or actor.role == "owner": return True
        # A GOD grant is operational authority, not permission to impersonate the real Owner.
        if owner.role == "owner": return not write and owner_like(actor)
        home = owner.home_reseller_id or owner.reseller_id
        return bool(home and self.root_directory._in_scope(db, actor, home) and
                    self.root_directory._access(db, actor).allows("resellers.read"))

    def _managed(self, db, actor, bot_id=None, permission="telegram.write"):
        self.root_directory._require(actor, permission)
        if not self.root_directory._admin_enabled(db, db.get(Admin, actor.id)):
            raise Denied("permission")
        row = db.get(TelegramBot, bot_id or self.bot_id)
        if row is None:
            raise ValueError("telegram_bot_missing")
        if not self._may_manage(db, actor, db.get(Admin, row.owner_admin_id), permission == "telegram.write"):
            raise Denied("out_of_scope")
        return row

    def register_bot(self, actor, owner_admin_id, name="", features=None):
        self.root_directory._require(actor, "telegram.write")

        chosen = set(DEFAULT_FEATURES if features is None else features)
        if not chosen <= FEATURES:
            raise ValueError("telegram_features")
        with self.sessions() as db:
            owner = db.get(Admin, owner_admin_id)
            if owner is None or not self.root_directory._admin_enabled(db, owner):
                raise ValueError("telegram_owner_inactive")
            if not self._may_manage(db, actor, owner, True): raise Denied("out_of_scope")
            isp_id = owner.home_reseller_id or owner.reseller_id if owner.role != "owner" else None
            if isp_id:
                from ng.models import Reseller
                db.scalar(select(Reseller).where(Reseller.id == isp_id).with_for_update())
                if db.scalar(select(TelegramBot.id).where(TelegramBot.isp_id == isp_id)):
                    from sqlalchemy.exc import IntegrityError
                    raise IntegrityError("duplicate ISP bot", {}, None)
            if owner.role != "owner" and not (owner.home_reseller_id or owner.reseller_id):
                raise ValueError("telegram_isp_identity_required")
            if not self.root_directory._access(db, owner).allows("telegram.use"):
                raise Denied("permission")
            if owner.role != "owner" and chosen & {"ops.read", "ops.write"}:
                raise ValueError("telegram_owner_features")
            if actor.role != "owner":
                ceiling = self.root_directory._access(db, actor)
                chosen = {p for p in chosen if ceiling.allows(p)}
            row = TelegramBot(id=uuid.uuid4().hex, owner_admin_id=owner.id, isp_id=isp_id, name=name.strip()[:64],
                              features_json=json.dumps(sorted(chosen)), created_at=self.clock())
            db.add(row)
            self.root_directory._audit(db, actor.id, "telegram.register", "telegram_bot", row.id, {})
            db.commit()
            return self._view(row)

    def list_bots(self, actor):
        self.root_directory._require(actor, "telegram.read")
        with self.sessions() as db:
            query = select(TelegramBot).order_by(TelegramBot.created_at)
            return [self._view(row) for row in db.scalars(query).all()
                    if self._may_manage(db, actor, db.get(Admin, row.owner_admin_id))]

    def bot_detail(self, actor):
        with self.sessions() as db:
            row = self._managed(db, actor, permission="telegram.read")
            result = self._view(row)
            names = {a.id: a.username for a in db.scalars(select(Admin).where(Admin.id.in_(
                select(TelegramBinding.admin_id).where(TelegramBinding.bot_id == row.id)))).all()}
            result["operators"] = [{"id": b.id, "admin_id": b.admin_id, "username": names.get(b.admin_id, ""), "telegram_user_id": b.telegram_user_id,
                                   "telegram_username": b.telegram_username or "", "bound_at": aware(b.bound_at).isoformat(), "expires_at": aware(b.expires_at or (aware(b.bound_at) + timedelta(days=30))).isoformat()} for b in db.scalars(
                select(TelegramBinding).where(TelegramBinding.bot_id == row.id)).all()]
            return result

    def edit_bot(self, actor, *, name=None, features=None, enabled=None, public_origin=None):
        with self.sessions() as db:
            row = self._managed(db, actor)
            if public_origin is not None:
                from urllib.parse import urlsplit
                parsed = urlsplit(public_origin)
                if actor.role != "owner":
                    raise Denied("permission")
                if public_origin and (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                                      or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
                    raise ValueError("telegram_public_origin")
                row.public_origin = public_origin.rstrip("/") or None
            if features is not None:
                wanted = set(features)
                if not wanted <= FEATURES:
                    raise ValueError("telegram_features")
                owner = db.get(Admin, row.owner_admin_id) if row.owner_admin_id else None
                if owner is None or (owner.role != "owner" and wanted & {"ops.read", "ops.write"}):
                    raise ValueError("telegram_owner_features")
                if actor.role != "owner" and not wanted <= set(json.loads(row.features_json)):
                    raise Denied("permission")
                row.features_json = json.dumps(sorted(wanted))
            if name is not None:
                row.name = name.strip()[:64]
            if enabled is not None:
                if enabled and (not row.token_ref or row.verified_at is None):
                    raise ValueError("telegram_not_verified")
                row.enabled = int(enabled)
                row.status = "ready" if enabled else "disabled"
                if not enabled:
                    self._clear_pending(db, row.id)
            row.updated_at = self.clock()
            self.root_directory._audit(db, actor.id, "telegram.settings", "telegram_bot", row.id,
                                       {"enabled": bool(row.enabled), "features": json.loads(row.features_json)})
            db.commit()
            return self._view(row)

    def rotate_token(self, actor, token, name=None):
        token = (token or "").strip()
        if not tg.valid_token(token):
            raise ValueError("invalid_token_format")
        ref = None
        try:
            with self.sessions() as db:
                row = self._managed(db, actor)
                row = db.get(TelegramBot, row.id, with_for_update=True, populate_existing=True)
                if row.webhook_path_digest:
                    raise ValueError("telegram_remove_webhook_first")
                ref = self.secrets.put(self._seal_token(token))
                old = row.token_ref
                row.token_ref, row.token_digest = ref, hashlib.sha256(token.encode()).hexdigest()
                row.enabled, row.verified_at, row.telegram_bot_id = 0, None, None
                row.username, row.last_error, row.status = "", "", "not_verified"
                row.generation = int(row.generation or 0) + 1
                row.last_update_id, row.lease_owner, row.lease_until, row.last_received_at = 0, None, None, None
                if name is not None:
                    row.name = name[:64]
                self._clear_pending(db, row.id)
                db.execute(delete(TelegramWebhookUpdate).where(TelegramWebhookUpdate.bot_id == row.id))
                db.execute(delete(TelegramPairing).where(TelegramPairing.bot_id == row.id))
                db.execute(delete(TelegramBinding).where(TelegramBinding.bot_id == row.id))
                db.execute(delete(TelegramCustomerBinding).where(TelegramCustomerBinding.bot_id == row.id))
                self.root_directory._audit(db, actor.id, "telegram.token_rotate", "telegram_bot", row.id, {})
                db.commit()
                result = self._view(row)
        except Exception:
            if ref:
                self.secrets.delete(ref)
            raise
        if old:
            self.secrets.delete(old)
        return result

    def verify_bot(self, actor, expected_username=None):
        with self.sessions() as db:
            row = self._managed(db, actor)
            if not row.token_ref:
                raise ValueError("telegram_not_configured")
            if not self.gates(row)["switch"] or self.gates(row)["kill_switch"]:
                raise Denied("telegram_not_authorized")
            token = self._open_token(row.token_ref)
            generation = row.generation
            webhook_digest, webhook_origin = row.webhook_path_digest, row.webhook_origin
            transport = self.transport_for(row) if self.transport_for is not None else self.new_transport(token, row)
        try:
            me = transport.get_me()
            webhook = transport.get_webhook_info()
            from ng.telegram.webhook import matches
            if not isinstance(webhook, dict) or not isinstance(webhook.get("url"), str):
                raise ValueError("telegram_bad_response")
            if webhook_digest and not webhook["url"]:
                raise ValueError("telegram_webhook_not_registered")
            if webhook["url"] and not matches(webhook["url"], self.bot_id, webhook_digest, webhook_origin):
                raise ValueError("telegram_webhook_active")
            if (not isinstance(me, dict) or me.get("is_bot") is not True
                    or str(me.get("id")) != token.split(":", 1)[0]
                    or not isinstance(me.get("username"), str)):
                raise ValueError("telegram_identity_invalid")
            if expected_username and me["username"].lower() != expected_username.lstrip("@").lower():
                raise ValueError("telegram_identity_mismatch")
        except tg.TelegramApiError:
            self.record_status("error", "telegram_verification_failed", generation=generation)
            raise ValueError("telegram_verification_failed") from None
        with self.sessions() as db:
            row = self._managed(db, actor)
            if row.generation != generation:
                raise Denied("telegram_token_rotated")
            row.telegram_bot_id, row.username = str(me["id"]), me["username"][:64]
            row.verified_at, row.status, row.last_error = self.clock(), "verified", ""
            self.root_directory._audit(db, actor.id, "telegram.verified", "telegram_bot", row.id, {})
            db.commit()
            return self._view(row)

    def revoke_bot(self, actor, remove=False):
        with self.sessions() as db:
            row = self._managed(db, actor)
            row = db.get(TelegramBot, row.id, with_for_update=True, populate_existing=True)
            if row.webhook_path_digest:
                raise ValueError("telegram_remove_webhook_first")
            old = row.token_ref
            row.token_ref, row.token_digest, row.telegram_bot_id = None, None, None
            row.enabled, row.verified_at = 0, None
            row.generation = int(row.generation or 0) + 1
            row.status, row.username = "revoked", ""
            self._clear_pending(db, row.id)
            db.execute(delete(TelegramWebhookUpdate).where(TelegramWebhookUpdate.bot_id == row.id))
            db.execute(delete(TelegramBinding).where(TelegramBinding.bot_id == row.id))
            db.execute(delete(TelegramCustomerBinding).where(TelegramCustomerBinding.bot_id == row.id))
            db.execute(delete(TelegramPairing).where(TelegramPairing.bot_id == row.id))
            self.root_directory._audit(db, actor.id, "telegram.remove" if remove else "telegram.revoke", "telegram_bot", row.id, {})
            if remove:
                db.delete(row)
            db.commit()
        if old:
            self.secrets.delete(old)
        return {"removed": remove, "revoked": True}

    def remove_operator(self, actor, binding_id):
        with self.sessions() as db:
            self._managed(db, actor)
            row = db.get(TelegramBinding, binding_id)
            if row is None or row.bot_id != self.bot_id:
                raise Denied("out_of_scope")
            self._clear_pending(db, self.bot_id, row.admin_id, row.chat_id)
            db.delete(row)
            self.root_directory._audit(db, actor.id, "telegram.operator_revoke", "telegram_bot", self.bot_id, {})
            db.commit()
        return {"removed": True}

    def events(self, actor):
        with self.sessions() as db:
            self._managed(db, actor, permission="telegram.read")
            return [{"action": r.action, "at": aware(r.created_at).isoformat(), "detail": json.loads(r.detail)}
                    for r in db.scalars(select(AuditEvent).where(AuditEvent.target_type == "telegram_bot",
                        AuditEvent.target_id == self.bot_id).order_by(AuditEvent.created_at.desc()).limit(50)).all()]

    def _clear_pending(self, db, bot_id, admin_id=None, chat_id=None):
        query = select(TelegramPending).where(TelegramPending.bot_id == bot_id)
        if admin_id:
            query = query.where(TelegramPending.admin_id == admin_id)
        if chat_id:
            query = query.where(TelegramPending.chat_id == chat_id)
        for row in db.scalars(query).all():
            payload = json.loads(row.payload_json or "{}")
            if payload.get("password_ref"):
                self._delete_after_commit(db, payload["password_ref"])
            db.delete(row)

    def _delete_after_commit(self, db, ref):
        def discard(_session):
            try:
                self.secrets.delete(ref)
            except OSError:
                pass  # cleanup cannot turn a committed configuration change into a failed write
        event.listen(db, "after_commit", discard, once=True)

    def _operator_count(self, bot_id):
        with self.sessions() as db:
            rows=db.scalars(select(TelegramBinding).where(TelegramBinding.bot_id == bot_id)).all()
            return sum(aware(row.expires_at or row.bound_at + timedelta(days=30)) > self.clock() for row in rows)

    def retry_worker(self, actor):
        with self.sessions() as db:
            row = self._managed(db, actor)
            self._clear_pending(db, row.id)
            row.generation += 1
            row.lease_owner, row.lease_until, row.last_error = None, None, ""
            row.status = "waiting"
            self.root_directory._audit(db, actor.id, "telegram.worker_retry", "telegram_bot", row.id, {})
            db.commit()
        return {"queued": True, "note": "The existing polling process picks up the new generation; no system service is restarted."}

    # -- the reseller's shop (ng.telegram.shop): welcome text, card number, products and prices; the bot's own managers edit it

    def _shop_groups(self):
        from ng.telegram import shop
        owner = shop._owner(self)
        with self.sessions() as db:
            isp = db.get(TelegramBot, self.bot_id).isp_id or owner.home_reseller_id or owner.reseller_id
        return {g["id"]: g["name"] for g in self.root_directory.list_groups(owner) if not isp or isp in g["isp_ids"]}

    def shop_view(self, actor) -> dict:
        from ng.telegram import shop
        with self.sessions() as db:
            self._managed(db, actor, permission="telegram.read")
        groups = self._shop_groups()
        return {**shop.settings(self), "groups": [{"id": k, "name": v} for k, v in sorted(groups.items(), key=lambda kv: kv[1])]}

    def shop_save(self, actor, body: dict) -> dict:
        from ng.telegram import panel, shop
        with self.sessions() as db:
            self._managed(db, actor)
        value = shop.clean(body, self._shop_groups())
        panel.write(self, panel.setting_key("shop", self.bot_id), value, actor)
        return self.shop_view(actor)

    def _view(self, row):
        # Deliberately omit token ref, digest, lease identity and all token material.
        gates = self.gates(row)
        # NG_TELEGRAM_REMOTE=1 is set only in the runner's unit, never in this API process; the runner polls only with it on, so its fresh poll is the switch.
        gates["switch"] = gates["switch"] or bool(row.last_poll_at and self.clock() - aware(row.last_poll_at) < timedelta(seconds=120))
        return {"id": row.id, "owner_admin_id": row.owner_admin_id, "isp_id": row.isp_id, "name": row.name,
                "username": row.username, "configured": bool(row.token_ref), "enabled": bool(row.enabled),
                "verified": row.verified_at is not None, "status": row.status, "last_error": row.last_error,
                "paired_admins": self._operator_count(row.id),
                "last_connection_at": aware(row.last_success_at).isoformat() if row.last_success_at else None,
                "last_update_id": row.last_update_id, "last_poll_at": aware(row.last_poll_at).isoformat() if row.last_poll_at else None,
                "features": json.loads(row.features_json), "public_origin": row.public_origin,
                "delivery_mode": "webhook" if row.webhook_path_digest else "polling",
                "runtime_allowed": self.for_bot(row.id).operational(runner_switch=gates["switch"]), "gates": gates}
