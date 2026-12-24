"""The lifecycle job (every minute): what a customer's state means for the WireGuard routers and the Sanaei panels, applied automatically.

* Locked, expired, out of traffic, or connected through another type (ng.domain.exclusive): the backends are re-converged as soon as that changes, with the same convergence a save
  uses (panel clients and WireGuard peers switched off, never deleted). Open Classic VPN sessions of a customer who just became locked or expired get a RADIUS Disconnect.
* Expired for more than 3 days: the WireGuard peers and the panel clients are REMOVED from the routers and panels; the customer, his Classic VPN username and password and his
  history stay. A renewal provisions them again like for a new customer.
* WireGuard / Proxy connection history: each presence observation opens or closes a `presence_events` row (the Classic VPN log is the RADIUS sessions table)."""
import uuid
from datetime import timedelta

from sqlalchemy import or_, select

from ng.domain import removal
from ng.domain.admission import evaluate_customer
from ng.domain.exclusive import live_families, off_families
from ng.domain.presence import online_list
from ng.domain.ibsng_access import Access
from ng.models import Customer, Group, LifecycleState, PresenceEvent, RadiusSession, RasAssignment, RasEndpoint, WgPeer
from ng.timeutil import aware, utcnow

CLEANUP_AFTER = timedelta(days=3)
BUDGET_SECONDS = 40
DENIED = {"disabled", "reseller_disabled", "expired", "quota_exhausted"}
EVERYONE = Access(frozenset({"*"}), None, None, None)


class Lifecycle:
    def __init__(self, ops):
        self.ops = ops

    def _candidates(self, db):
        with_backends = set(db.scalars(select(WgPeer.customer_id).where(WgPeer.customer_id.is_not(None), WgPeer.scoped_router_id.is_(None))).all())
        with_backends |= set(db.scalars(select(RasAssignment.customer_id).where(RasAssignment.sync_state != "removed")).all())
        return with_backends

    def _state(self, db, customer, now):
        group = db.get(Group, customer.group_id)
        decision = evaluate_customer(db, customer, group, now, check_usage_unverified=False, check_online_cap=False, check_protocol=False)
        denied = decision.deny_reason if decision.deny_reason in DENIED else ""
        live, off = sorted(live_families(db, customer.id, now)), sorted(off_families(db, customer.id, now))
        return denied, f"{denied}|{','.join(live)}" + (f"|{','.join(off)}" if off else ""), "classic_vpn" in live and "classic_vpn" in off, decision

    def run(self, owner) -> dict:
        now = self.ops.clock()
        report = {"converged": 0, "disconnected": 0, "cleaned": 0, "failures": 0, "presence_open": 0, "presence_closed": 0}
        with self.ops.sessions() as db:
            ids = self._candidates(db)
            ids |= set(db.scalars(select(RadiusSession.customer_id).where(RadiusSession.state == "open")).all())
            ids |= set(db.scalars(select(LifecycleState.customer_id).where(LifecycleState.cleaned_at.is_not(None))).all())      # a renewal must bring the removed backends back
            work = []
            for cid in sorted(i for i in ids if i):
                customer = db.get(Customer, cid)
                if customer is None:
                    continue
                denied, key, cut_classic, decision = self._state(db, customer, now)
                row = db.get(LifecycleState, cid)
                expired_long = denied == "expired" and decision.expires_at is not None and aware(decision.expires_at) <= now - CLEANUP_AFTER
                if row is None:                              # first sight: the last save / sync already applied an allowed state; only a denied one needs pushing now
                    row = LifecycleState(customer_id=cid, state=("" if denied else key), updated_at=now)
                    db.add(row)
                if row.state == "" and not denied:           # never applied by this job (or an interrupted first pass): nothing to push for an allowed customer
                    row.state = key
                if row.state != key or (expired_long and row.cleaned_at is None and cid in self._candidates_for(db, cid)):
                    work.append((cid, denied, row.state.split("|", 1)[0], expired_long, key, cut_classic, row.cleaned_at is not None and not denied))
            db.commit()
        import time
        deadline = time.monotonic() + BUDGET_SECONDS
        for cid, denied, was_denied, expired_long, key, cut_classic, returning in work:
            if time.monotonic() > deadline:              # the rest is picked up next minute: one slow panel must not hold the remote lane
                report["deferred"] = report.get("deferred", 0) + 1
                continue
            try:
                if expired_long:
                    self._cleanup(owner, cid)
                    report["cleaned"] += 1
                else:
                    if returning and self.ops.provisioning is not None:        # renewed after the cleanup: new peer and panel clients, through the normal queue
                        self.ops.provisioning.request_new([cid])
                    self._converge(owner, cid)
                    report["converged"] += 1
                if (denied and not was_denied) or cut_classic:
                    report["disconnected"] += self._disconnect(owner, cid)
                with self.ops.sessions() as db:
                    row = db.get(LifecycleState, cid)
                    row.state, row.updated_at = key, now
                    if expired_long:
                        row.cleaned_at = now
                    elif not denied:
                        row.cleaned_at = None
                    db.commit()
            except Exception:                         # one unreachable router or panel must not stop the others; the state is retried next minute
                report["failures"] += 1
        opened, closed = self.record_presence(now)
        report.update(presence_open=opened, presence_closed=closed)
        return report

    @staticmethod
    def _candidates_for(db, cid):
        found = db.scalar(select(WgPeer.id).where(WgPeer.customer_id == cid).limit(1)) or db.scalar(
            select(RasAssignment.id).where(RasAssignment.customer_id == cid, RasAssignment.sync_state != "removed").limit(1))
        return {cid} if found else set()

    def _converge(self, owner, cid):
        if self.ops.ras is not None:                                  # panel clients: on / off by the same desired state as every sync, only on the panels that hold this customer
            with self.ops.sessions() as db:
                endpoints = sorted(set(db.execute(select(RasAssignment.endpoint_id, RasEndpoint.kind).join(RasEndpoint, RasEndpoint.id == RasAssignment.endpoint_id).where(
                    RasAssignment.customer_id == cid, RasAssignment.sync_state != "removed")).all()))
            for endpoint, kind in endpoints:                          # a Sanaei client has a light on/off path (one read, one write); another kind of panel gets its one-customer sync
                if not (self.ops.ras.tick_customer(owner, endpoint, cid) if kind == "sanaei" else self.ops.ras.sync_endpoint(owner, endpoint, cid)).get("ok", True):
                    raise ValueError("panel_not_converged")         # kept as a failure and tried again next minute, never recorded as applied
        elif self.ops.setup is not None:
            self.ops.setup.provision_customer(owner, cid)
        if self.ops.wireguard is not None:                            # WireGuard peers on every group router
            if self.ops.wireguard.switch_customer(owner, cid):
                return
            with self.ops.sessions() as db:                           # a router did not answer or holds something else: the full group sync repairs it or reports the failure
                groups = sorted(set(db.scalars(select(WgPeer.group_id).where(WgPeer.customer_id == cid, WgPeer.scoped_router_id.is_(None))).all()))
            for group in groups:
                servers = self.ops.wireguard.sync_group(owner, group)["servers"]
                if any(not server.get("ok") and server.get("error") != "server_disabled" for server in servers):
                    raise ValueError("router_not_converged")

    def _cleanup(self, owner, cid):
        from ng.domain.customer_removal import CustomerRemoval
        remover = CustomerRemoval(self.ops.sessions, self.ops.directory, self.ops.wireguard, self.ops.ras, self.ops.management)
        failed = remover._remove_peers(owner, cid) + remover._remove_panel_accounts(owner, cid)
        with self.ops.sessions() as db:
            self.ops.directory._audit(db, owner.id, "customer.backends_removed", "customer", cid, {"reason": "expired_3_days", "failed": len(failed)})
            db.commit()
        if failed:
            raise ValueError("cleanup_incomplete")

    def _disconnect(self, owner, cid) -> int:
        if self.ops.management is None:
            return 0
        with self.ops.sessions() as db:
            open_ids = db.scalars(select(RadiusSession.id).where(RadiusSession.customer_id == cid, RadiusSession.state.in_(removal.OPEN_STATES),
                                                                 RadiusSession.acct_session_id.is_not(None))).all()
        done = 0
        for session_id in open_ids:
            try:
                done += 1 if self.ops.management.disconnect(owner, session_id).get("ok") else 0
            except Exception:
                pass
        return done

    def record_presence(self, now):
        """Open a row for each WireGuard / Proxy connection now online, close the ones no longer seen."""
        opened = closed = 0
        with self.ops.sessions() as db:
            online = {(r["customer_id"], r["family"]): r for r in online_list(db, EVERYONE, None, now=now)}
            current = {(e.customer_id, e.family): e for e in db.scalars(select(PresenceEvent).where(PresenceEvent.ended_at.is_(None))).all()}
            for key, row in online.items():
                event = current.get(key)
                if event is None:
                    db.add(PresenceEvent(id=uuid.uuid4().hex, customer_id=key[0], family=key[1], where=", ".join(row["where"])[:200], detail=", ".join(row["detail"])[:200],
                                         started_at=now, last_seen=now))
                    opened += 1
                else:
                    event.last_seen = now
            for key, event in current.items():
                if key not in online:
                    event.ended_at = event.last_seen
                    closed += 1
            db.commit()
        return opened, closed


def history(db, access, actor_id, customer_id=None, limit=100):
    """WireGuard / Proxy connections, newest first, inside the administrator's scope."""
    from ng.domain.presence import _scope
    query = select(PresenceEvent, Customer.username).join(Customer, Customer.id == PresenceEvent.customer_id).where(*_scope(access, actor_id, None))
    if customer_id:
        query = query.where(PresenceEvent.customer_id == customer_id)
    rows = db.execute(query.order_by(PresenceEvent.started_at.desc()).limit(min(max(int(limit), 1), 500))).all()
    return [{"id": e.id, "customer_id": e.customer_id, "username": u, "family": e.family, "where": e.where, "detail": e.detail,
             "started_at": aware(e.started_at).isoformat(), "last_seen": aware(e.last_seen).isoformat(), "ended_at": aware(e.ended_at).isoformat() if e.ended_at else None} for e, u in rows]
