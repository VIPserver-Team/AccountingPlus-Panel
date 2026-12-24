"""Owner-confirmed pilot for imported customers. Preview changes nothing.

Activation requires an explicit confirmation, a recoverable credential, and at
least one active NAS. Rollback returns the selected imported customers to
disabled and marks holding sessions for disconnect.
"""
import json

from sqlalchemy import select

from ng.domain.admission import evaluate_customer, policy_fields
from ng.domain.credentials import read_password
from ng.domain.rbac import Denied
from ng.models import AuditEvent, Customer, CustomerCredential, Group, ImportLink, Nas, RadiusSession, RasAssignment
from ng.security.passwords import verify_password
from ng.security.redact import safe_fields
from ng.sessions.types import HOLDING_STATES
from ng.timeutil import utcnow


class PilotActivation:
    def __init__(self, sessions, secret_store):
        self.sessions = sessions
        self.secrets = secret_store

    def preview(self, actor, customer_ids: list[str]) -> dict:
        self._owner(actor)
        with self.sessions() as db:
            return {"items": [self._item(db, customer_id) for customer_id in _ids(customer_ids)], "changed": False}

    def activate(self, actor, customer_ids: list[str], confirm: bool) -> dict:
        self._owner(actor)
        if confirm is not True:
            raise ValueError("confirm_required")
        changed = []
        with self.sessions() as db:
            if not db.scalar(select(Nas.id).where(Nas.status == "active")):
                raise ValueError("nas_unavailable")
            for customer_id in _ids(customer_ids):
                item = self._item(db, customer_id)
                if item["blockers"]:
                    raise ValueError(item["blockers"][0])
                customer = db.get(Customer, customer_id)
                if customer.status != "disabled":
                    raise ValueError("not_disabled")
                customer.status = "active"
                self._audit(db, actor.id, "import.pilot_activate", customer.id, {
                    "source_id": item["source_id"], "previous_status": "disabled",
                    "deny_reason_before": item["admission"]["deny_reason"],
                })
                changed.append(customer.id)
            db.commit()
        return {"activated": changed, "count": len(changed)}

    def rollback(self, actor, customer_ids: list[str], confirm: bool) -> dict:
        self._owner(actor)
        if confirm is not True:
            raise ValueError("confirm_required")
        changed = []
        marked = 0
        with self.sessions() as db:
            for customer_id in _ids(customer_ids):
                item = self._item(db, customer_id)
                if item["reason"] != "ok":
                    raise ValueError(item["reason"])
                customer = db.get(Customer, customer_id)
                previous = customer.status
                customer.status = "disabled"
                for session in db.scalars(select(RadiusSession).where(
                        RadiusSession.customer_id == customer.id, RadiusSession.state.in_(HOLDING_STATES))).all():
                    session.disconnect_status = "requested"
                    session.alarm = "disabled"
                    marked += 1
                self._audit(db, actor.id, "import.pilot_rollback", customer.id, {
                    "source_id": item["source_id"], "previous_status": previous, "sessions_marked": marked,
                })
                changed.append(customer.id)
            db.commit()
        return {"disabled": changed, "count": len(changed), "sessions_marked": marked}

    def _item(self, db, customer_id: str) -> dict:
        link = db.scalar(select(ImportLink).where(
            ImportLink.source_table == "users", ImportLink.local_table == "customers",
            ImportLink.local_id == customer_id))
        customer = db.get(Customer, customer_id)
        if customer is None or link is None:
            return {"id": customer_id, "reason": "not_imported", "blockers": ["not_imported"], "source_id": ""}
        group = db.get(Group, customer.group_id)
        decision = evaluate_customer(db, customer, group, utcnow())
        credential = db.get(CustomerCredential, customer.id)
        value = read_password(self.secrets, credential)
        available = bool(value) and customer.password_hash != "ibsng-reset-required"
        matches = bool(value) and verify_password(customer.password_hash, value)
        blockers = []
        if customer.status != "disabled":
            blockers.append("not_disabled")
        if not available:
            blockers.append("credential_unavailable")
        elif not matches:
            blockers.append("credential_mismatch")
        if decision.expires_at is not None and utcnow() >= decision.expires_at:
            blockers.append("expired")
        if item_basis_blocked(group):
            blockers.append("quota_representation")
        active_nas = db.scalars(select(Nas).where(Nas.status == "active")).all()
        if not active_nas:
            blockers.append("nas_unavailable")
        assignments = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == customer.id)).all()
        return {
            "id": customer.id,
            "username": customer.username,
            "source_id": link.source_id,
            "reason": "ok",
            "status": customer.status,
            "credential_state": "available" if matches else "unavailable",
            "leading_zero": bool(value and value.startswith("0")),
            "blockers": blockers,
            "source_status": customer.source_status,
            "source_locked": bool(customer.source_locked),
            "rollback_ready": True,
            "admission": policy_fields(decision, customer, group),
            "nas": {"active": [{"id": row.id, "name": row.name} for row in active_nas], "imported_disabled_not_used": True},
            "assignments": [{"protocol": row.protocol, "sync_state": row.sync_state, "enabled": row.enabled} for row in assignments],
        }

    def _owner(self, actor) -> None:
        if actor.role != "owner":
            raise Denied("permission")

    def _audit(self, db, actor_id, action, target, detail) -> None:
        db.add(AuditEvent(
            id=_uuid(), actor_id=actor_id, action=action, target_type="customer",
            target_id=target, detail=json.dumps(safe_fields(detail)), created_at=utcnow()))


def item_basis_blocked(group) -> bool:
    """The same charge cap is still stored as both a lifetime and a monthly limit."""
    return bool(
        group is not None and group.renewal_bytes is None
        and group.traffic_quota_bytes is not None and group.monthly_bytes is not None
        and int(group.traffic_quota_bytes) == int(group.monthly_bytes)
    )


def _ids(values: list[str]) -> list[str]:
    chosen = []
    for value in values:
        text = str(value or "").strip()
        if text and text not in chosen:
            chosen.append(text)
    if not chosen or len(chosen) > 50:
        raise ValueError("selection_bounds")
    return chosen


def _uuid() -> str:
    import uuid
    return str(uuid.uuid4())
