"""One-click customer deletion (Owner only): the Delete button is the authorization, the server does the whole cleanup.

For each selected customer, in this order:
  1. the customer is marked `deleting` (no new login, no new provisioning from here on; a retry finds it in this state);
  2. its open sessions get one Disconnect each (best effort, where the router supports one; reported, never a reason to keep the customer);
  3. every AccountingPlus WireGuard peer of this customer (found by its stable id, removed by its own marker) is removed from every router;
  4. every Sanaei / panel account of this customer (found by assignment, removed only while it carries this customer's marker) is removed;
  5. only when nothing managed is left, the customer record goes, with its history, tokens, subscription and sealed secrets.
A router or panel that does not answer leaves the customer in `deleting` with the exact failed targets; running the same call again resumes. Shared
inbounds, interfaces, groups, servers, tunnels, certificates and other customers are never touched: this module only calls the removal
mechanisms that already exist for one peer and one assignment.
"""
import re
import threading

from sqlalchemy import select

from ng.domain import removal
from ng.domain.rbac import Denied, owner_like
from ng.models import (
    Customer, RadiusSession, RasAssignment, RasEndpoint, WgPeer, WgPlacement, WgServer,
)

DELETING = "deleting"
_CODE = re.compile(r"^[a-z][a-z0-9_]{1,47}(:[a-z0-9_]{1,24})?$")


def reason(exc) -> str:
    """A short code for a failure: one of our snake_case codes as it is, a network error as `unreachable`, anything else (text from a router or a
    panel) as `failed`. Raw text never leaves this function."""
    text = exc.args[0] if exc.args and isinstance(exc.args[0], str) else ""
    if _CODE.match(text):
        return text
    return "unreachable" if isinstance(exc, (OSError, TimeoutError)) else "failed"


class CustomerRemoval:
    def __init__(self, sessions, directory, wireguard, ras, management=None):
        self.sessions, self.directory, self.wireguard, self.ras, self.management = sessions, directory, wireguard, ras, management
        self._guard = threading.Lock()
        self._busy: set[str] = set()

    # ---- entry point ------------------------------------------------------------------------------------------------------

    def delete(self, actor, ids: list[str], confirm: bool) -> dict:
        if actor is None or not owner_like(actor):                 # the Owner or a GOD administrator (Owner-equivalent for customer management); nobody else
            raise Denied("owner_only")
        if not confirm:
            raise ValueError("confirm_required")
        ids = list(dict.fromkeys(i for i in ids if isinstance(i, str) and i))
        if not ids:
            raise ValueError("nothing_selected")
        results = [self._one(actor, ident) for ident in ids]              # exactly the selected ids, one after the other; nothing is added
        return {"deleted": sum(1 for r in results if r["state"] == "deleted"),
                "pending": [r for r in results if r["state"] == "pending"], "results": results}

    # ---- one customer -----------------------------------------------------------------------------------------------------

    def _one(self, actor, ident: str) -> dict:
        with self._guard:
            if ident in self._busy:
                return {"id": ident, "username": "", "state": "pending", "failed": [{"kind": "customer", "target": "", "detail": "cleanup_in_progress"}]}
            self._busy.add(ident)
        try:
            return self._run(actor, ident)
        finally:
            with self._guard:
                self._busy.discard(ident)

    def _run(self, actor, ident: str) -> dict:
        with self.sessions() as db:
            customer = db.get(Customer, ident)
            if customer is None:
                return {"id": ident, "username": "", "state": "deleted", "failed": [], "already_gone": True}
            username = customer.username
            if customer.status != DELETING:
                customer.status = DELETING
                self.directory._audit(db, actor.id, "customer.delete_started", "customer", ident, {"username": username})
            db.commit()
        failed: list[dict] = []
        left_open = self._disconnect(actor, ident)
        failed += self._remove_peers(actor, ident)
        failed += self._remove_panel_accounts(actor, ident)
        if failed:
            with self.sessions() as db:
                self.directory._audit(db, actor.id, "customer.delete_pending", "customer", ident, {"username": username, "failed": failed[:20]})
                db.commit()
            return {"id": ident, "username": username, "state": "pending", "failed": failed, "sessions_left": left_open}
        try:
            refs = self._erase(actor, ident, username, left_open)
        except ValueError as exc:                                          # something managed appeared since the cleanup: keep the customer, say so
            return {"id": ident, "username": username, "state": "pending", "sessions_left": left_open,
                    "failed": [{"kind": "customer", "target": username, "detail": reason(exc)}]}
        for ref in refs:
            self.directory.secrets.delete(ref)
        return {"id": ident, "username": username, "state": "deleted", "failed": [], "sessions_left": left_open}

    # ---- steps ------------------------------------------------------------------------------------------------------------

    def _disconnect(self, actor, ident: str) -> int:
        """One Disconnect for each open session of this customer. Returns how many are still open or could not be asked: those are reported, not blocking
        (the customer can no longer log in, and a router that does not answer has nothing further this server can do)."""
        with self.sessions() as db:
            open_ids = list(db.scalars(select(RadiusSession.id).where(
                RadiusSession.customer_id == ident, RadiusSession.state.in_(removal.OPEN_STATES), RadiusSession.acct_session_id.is_not(None))).all())
        if self.management is None:
            return len(open_ids)
        left = 0
        for session_id in open_ids:
            try:
                outcome = self.management.disconnect(actor, session_id)
                left += 0 if outcome.get("ok") else 1
            except Exception:                                              # no method, no answer, already gone: reported through the count
                left += 1
        return left

    def _remove_peers(self, actor, ident: str) -> list[dict]:
        with self.sessions() as db:
            peers = [(p.id, p.name) for p in db.scalars(select(WgPeer).where(WgPeer.customer_id == ident)).all()]
        failed = []
        for peer_id, name in peers:
            try:
                self.wireguard.remove_peer(actor, peer_id)                 # marker-checked on the router, every placement, read back afterwards
            except Exception as exc:
                with self.sessions() as db:
                    query = select(WgServer.name).join(WgPlacement, WgPlacement.server_id == WgServer.id).where(WgPlacement.peer_id == peer_id)
                    servers = db.scalars(query.where(WgPlacement.last_error != "")).all() or db.scalars(query).all()      # the router that said no, else all of its routers
                failed.append({"kind": "wireguard", "target": ", ".join(servers) or name, "detail": reason(exc)})
        return failed

    def _remove_panel_accounts(self, actor, ident: str) -> list[dict]:
        with self.sessions() as db:
            rows = db.execute(select(RasAssignment, RasEndpoint.name).join(RasEndpoint, RasEndpoint.id == RasAssignment.endpoint_id)
                              .where(RasAssignment.customer_id == ident, RasAssignment.sync_state != "removed")).all()
            todo = [(a.id, a.endpoint_id, name, _may_exist_remotely(a)) for a, name in rows]
        failed = []
        for assignment_id, endpoint_id, name, remote in todo:
            if not remote:
                continue                                                   # never reached a panel: nothing there to remove (the row goes with the customer)
            try:
                outcome = self.ras.remove_assignment(actor, endpoint_id, assignment_id)
            except Exception as exc:
                failed.append({"kind": "sanaei", "target": name, "detail": reason(exc)})
                continue
            if not outcome.get("ok"):
                code = str(outcome.get("detail") or "")
                failed.append({"kind": "sanaei", "target": name, "detail": code if _CODE.match(code) else "remove_failed"})
        return failed

    def _erase(self, actor, ident: str, username: str, sessions_left: int) -> list[str]:
        """The last step, in one transaction, only when nothing managed is left. Anything that appeared since (a peer added by a race) stops it."""
        with self.sessions() as db:
            still = db.scalar(select(WgPeer.id).where(WgPeer.customer_id == ident))
            if still is not None:
                raise ValueError("cleanup_incomplete")
            for assignment, _name in db.execute(select(RasAssignment, RasEndpoint.name).join(RasEndpoint, RasEndpoint.id == RasAssignment.endpoint_id)
                                                .where(RasAssignment.customer_id == ident)).all():
                if assignment.sync_state != "removed" and _may_exist_remotely(assignment):
                    raise ValueError("cleanup_incomplete")
            refs = [assignment.subscription_ref for assignment in db.scalars(select(RasAssignment).where(RasAssignment.customer_id == ident)).all()]
            result = removal.delete_customers(db, actor, [ident], cleaned=True)
            self.directory._audit(db, actor.id, "customer.delete_done", "customer", None,
                                  {"username": username, "sessions_left": sessions_left, "id": ident})
            db.commit()
        return [ref for ref in refs + result["refs"] if ref]


def _may_exist_remotely(assignment) -> bool:
    """False only for an assignment that never reached its panel: no remote id, no readback, no recorded failure."""
    return bool(assignment.remote_id) or assignment.last_readback is not None or bool(assignment.last_error) or assignment.sync_state not in {
        "pending_authorization", "pending", "removed"}
