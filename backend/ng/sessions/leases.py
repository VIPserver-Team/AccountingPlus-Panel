"""What an unconfirmed lease is, and the Owner's reviewed cleanup of one.

A lease is an Access-Accept nobody has confirmed yet: the router should follow it with an Accounting-Start within seconds. It is NOT an online user. Three things can
be true of a lease that is still unconfirmed, and they are told apart here instead of being guessed:

* ``waiting``        - younger than the lease window. Normal; nothing to do.
* ``live_on_router`` - the router's own active-session list (a recent read through the optional router access) shows that very session. The Accounting-Start was
                       lost or is late; the session is real and is never closed from here.
* ``abandoned``      - older than the window with no accounting at all and the router does not list it (or, for a lease from before the lease clock existed, a recent
                       read of the router proves it is not there). Nothing will ever confirm it.

A lease created before the lease clock existed has no age (``unknown_age``): the automatic expiry never closes it. It can only be cleared with the router's own read as
proof, by the Owner, after reviewing this diagnostic.

``clear`` closes exactly one lease, inside one transaction under the customer's row lock, on the row as the database holds it at that moment: its identity, its state and
its evidence are checked again there, so a lease that was confirmed a moment ago, or replaced, is never closed. An Accounting packet that arrives for a cleared lease later
brings the session back (see ng.sessions.engine), so a delayed packet can neither be lost nor touch a newer session.
"""
import json
import uuid
from datetime import datetime

from sqlalchemy import select

from ng.domain.rbac import Denied, owner_like
from ng.models import AuditEvent, Customer, Nas
from ng.security.redact import safe_fields
from ng.sessions.engine import DEFAULT_LEASE_TTL, clear_unconfirmed_lease
from ng.sessions.types import LEASE_CLEARED
from ng.timeutil import aware, utcnow


def _iso(value):
    return value.isoformat() if value else None


def _moment(text) -> datetime | None:
    """The lease time the Owner's screen showed, as an aware datetime (None when it showed none; an unreadable value never matches a real lease time)."""
    if not text:
        return None
    try:
        return aware(datetime.fromisoformat(str(text)))
    except ValueError:
        return datetime.min.replace(tzinfo=aware(datetime(2000, 1, 1)).tzinfo)


class LeaseAdmin:
    def __init__(self, policy, sessions, directory, management=None, clock=utcnow):
        self.policy, self.sessions, self.directory, self.management, self.clock = policy, sessions, directory, management, clock

    # ---- evidence
    def window(self) -> int:
        """The lease window in seconds (the configured expiry, or the default when the automatic expiry is switched off, so the diagnostic still has a yardstick)."""
        return int((self.policy.lease_ttl or DEFAULT_LEASE_TTL).total_seconds())

    def router_lists(self, session) -> bool | None:
        """True: a recent read of the router's active list shows this session. False: a recent read does not. None: no recent read, which is no evidence either way."""
        view = self.management.router_view(session.nas_id) if self.management is not None else None
        if view is None:
            return None
        wanted = (session.username or "").lower()
        if session.acct_session_id:
            owner = view["ids"].get(session.acct_session_id)
            return owner is not None and (not wanted or owner in {"", wanted})
        return bool(wanted) and wanted in view["names"]

    def veto(self, session) -> bool:
        """The automatic expiry leaves a stale lease alone when the router still lists it."""
        return self.router_lists(session) is True

    def assess(self, session, now: datetime | None = None) -> dict:
        now = now or self.clock()
        leased_at = aware(session.leased_at) if session.leased_at else None
        age = max(0, int((now - leased_at).total_seconds())) if leased_at else None
        window = self.window()
        listed = self.router_lists(session)
        view = self.management.router_view(session.nas_id) if self.management is not None else None
        out = {"age_seconds": age, "window_seconds": window, "leased_at": _iso(leased_at), "accounting_seen": bool(session.started_at or session.last_event_at),
               "router": {"consulted": listed is not None, "lists_it": listed, "read_age_seconds": view["age_seconds"] if view else None},
               "basis": "", "can_clear": False}
        if session.state != "leased" or out["accounting_seen"]:
            return {**out, "verdict": "not_a_lease", "reason": "not_an_unconfirmed_lease"}
        if listed is True:
            return {**out, "verdict": "live_on_router", "reason": "router_lists_it"}
        if age is not None:
            if age >= window:
                return {**out, "verdict": "abandoned", "reason": "", "basis": "age", "can_clear": True}
            return {**out, "verdict": "waiting", "reason": "within_window"}
        if listed is False:
            return {**out, "verdict": "abandoned", "reason": "", "basis": "router_read", "can_clear": True}
        return {**out, "verdict": "unknown_age", "reason": "needs_router_proof"}

    def row_status(self, row) -> dict:
        """The short status an Online Users row carries for a pending (leased or reserved) session."""
        verdict = self.assess(row)
        return {"verdict": verdict["verdict"], "basis": verdict["basis"], "age_seconds": verdict["age_seconds"], "window_seconds": verdict["window_seconds"],
                "router_consulted": verdict["router"]["consulted"], "can_clear": verdict["can_clear"]}

    # ---- the Owner's diagnostic and cleanup
    @staticmethod
    def _owner(actor) -> None:
        if not owner_like(actor):
            raise Denied("owner_only")

    def _load(self, session_id: str):
        with self.policy.store.atomic():
            record = self.policy.store.get(session_id)
        if record is None:
            raise ValueError("session_missing")
        return record

    def diagnose(self, actor, session_id: str) -> dict:
        self._owner(actor)
        record = self._load(session_id)
        with self.sessions() as db:
            customer = db.get(Customer, record.customer_id) if record.customer_id else None
            nas = db.get(Nas, record.nas_id)
            kicks = db.scalars(select(AuditEvent).where(AuditEvent.target_type == "session", AuditEvent.target_id == record.id,
                                                       AuditEvent.action == "session.disconnect").order_by(AuditEvent.created_at.desc()).limit(5)).all()
            attempts = []
            for row in kicks:
                try:
                    detail = json.loads(row.detail or "{}")
                except json.JSONDecodeError:
                    detail = {}
                attempts.append({"at": _iso(aware(row.created_at)), "result": detail.get("result", ""), "error_cause": detail.get("error_cause"), "method": detail.get("method", "")})
        return {"session": {"id": record.id, "username": record.username, "customer_id": record.customer_id, "nas_name": nas.name if nas else "", "state": record.state,
                            "acct_session_id": record.acct_session_id or "", "framed_ip": record.framed_ip, "started_at": _iso(record.started_at), "close_reason": record.close_reason,
                            "customer_found": customer is not None},
                "kick_attempts": attempts, **self.assess(record)}

    def clear(self, actor, session_id: str, params: dict) -> dict:
        self._owner(actor)
        if params.get("confirm") is not True:
            raise ValueError("lease_clear_not_confirmed")
        record = self._load(session_id)
        expected = (str(params.get("acct_session_id") or ""), _moment(params.get("leased_at")))
        now = self.clock()
        verdict: dict = {}

        def allow(fresh) -> str:
            if (fresh.acct_session_id or "", aware(fresh.leased_at) if fresh.leased_at else None) != expected:
                return "lease_changed"                           # not the lease the Owner reviewed
            nonlocal verdict
            verdict = self.assess(fresh, now)
            return "" if verdict["can_clear"] else (verdict["reason"] or "not_confirmed")

        def record_audit(fresh) -> None:                         # written in the same transaction as the closure: both happen or neither does
            self.policy.store._db.add(AuditEvent(
                id=str(uuid.uuid4()), actor_id=actor.id, action="session.lease_cleared", target_type="session", target_id=session_id, created_at=now,
                detail=safe_fields({"username": fresh.username, "acct_session_id": fresh.acct_session_id or "", "age_seconds": verdict.get("age_seconds"),
                                    "basis": verdict.get("basis"), "router_consulted": verdict["router"]["consulted"], "by": getattr(actor, "username", "")})))

        ok, reason, fresh = clear_unconfirmed_lease(self.policy.store, session_id, record.customer_id, now, allow, record_audit)
        if not ok:
            return {"ok": False, "reason": reason, "state": fresh.state if fresh else None}
        return {"ok": True, "reason": LEASE_CLEARED, "basis": verdict.get("basis"), "state": "closed"}
