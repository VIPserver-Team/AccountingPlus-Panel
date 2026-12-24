"""After a customer is created: bring the WireGuard peer and the Sanaei (proxy) account into existence, durably, and say honestly where each one stands.

The production bug this replaces (batch `titi001..titi040`, 2026-11-17): the bulk create handed each new customer to two fire-and-forget calls. WireGuard's only ran for a
customer that ALREADY had a peer (so a new customer never got one: peers were made only by the one-customer form's follow-up call in the browser, which Bulk Create never
made), and the panel's started one unbounded thread per customer, swallowed every exception and recorded nothing: forty simultaneous panel logins gave six
`provider_unreachable` and twenty-five customers that silently stayed "pending" with no reason.

Now the server owns the follow-up, the same way for one customer, a batch and a repair:

* `request_new` writes a durable `waiting` mark on the customer for each ENTITLED non-classic family (`customer.service_state`; it survives a restart);
* one worker drains the marks in small chunks, oldest first, through `CustomerServices.reconcile_many` (the same functions, locks and idempotence a person's Retry uses; each
  WireGuard group is synced once per chunk, not once per customer);
* a failure that may pass (a router or panel that did not answer) goes back to `waiting` with a growing back-off and, after `MAX_AUTO_ATTEMPTS`, becomes `failed` with its code;
  a failure only a person can fix (no WireGuard group, an ISP that does not allow it) is `failed` at once; nothing here ever retries forever and nothing is silent.

Nothing in this module creates a customer, charges a wallet, rotates a password or a WireGuard key, or touches a service that is already verified: a family is only ever marked
while it is missing or failed, and the engines it calls create a peer / panel account at most once.
"""

import json
import threading
from datetime import datetime, timedelta

from sqlalchemy import func, select

from ng.business.services import FAMILIES, effective_protocols
from ng.domain.customer_services import ORDER, PERMANENT, UNAVAILABLE, _tail, mark_families
from ng.domain.rbac import Denied, owner_like
from ng.models import Customer, CreationMember, Group, RasAssignment, WgPeer, WgPlacement
from ng.timeutil import aware, utcnow

BACKEND_FAMILIES = ("proxy", "wireguard")          # Classic VPN has no remote object to create: the RADIUS decision IS its provisioning
CHUNK = 12                                         # customers per worker pass
STALE_RUNNING = timedelta(minutes=10)              # a `running` mark older than this belongs to a worker that died: it is queued again
STATES = ("not_started", "waiting", "provisioning", "partial", "failed", "backend_unavailable")


def _parse(customer) -> dict:
    try:
        raw = json.loads(customer.service_state or "{}")
    except (TypeError, ValueError):
        return {}
    return {f: v for f, v in raw.items() if f in FAMILIES and isinstance(v, dict)} if isinstance(raw, dict) else {}


class Provisioning:
    inline = False                                  # tests drain the queue in the caller's thread

    def __init__(self, sessions, services, clock=utcnow, chunk: int = CHUNK):
        self.sessions, self.services, self.clock, self.chunk = sessions, services, clock, chunk
        self._busy = threading.Lock()

    # ------------------------------------------------------------------------------------------------------------ queueing

    def entitled_families(self, db, customer) -> list[str]:
        group = db.get(Group, customer.group_id)
        allowed = effective_protocols(db, customer, group)
        return [family for family in BACKEND_FAMILIES if FAMILIES[family] & allowed]

    def request_new(self, customer_ids) -> int:
        """Queue the follow-up of freshly created customers: mark each entitled backend family `waiting`. Cheap, never raises (the create already succeeded)."""
        queued = queue_new(self.sessions, customer_ids)
        if queued and self.inline:
            self.drain()
        return queued

    def request(self, customer_ids, families=None) -> int:
        """A person asked for a retry: queue the missing or failed families NOW (no back-off), leaving every verified one alone."""
        queued = 0
        for customer_id in dict.fromkeys(customer_ids or []):
            with self.sessions() as db:
                customer = db.get(Customer, customer_id)
                if customer is None:
                    continue
                wanted = [f for f in self.entitled_families(db, customer) if families is None or f in families]
            eligible = [f for f in wanted if self.services.state_of(customer_id, f) not in ("verified",)]
            if eligible and self.services.mark(customer_id, eligible, "waiting", force=True):
                queued += 1
        if queued and self.inline:
            self.drain()
        return queued

    # ------------------------------------------------------------------------------------------------------------ the worker

    def due(self, limit: int) -> list[tuple[str, tuple[str, ...]]]:
        """The oldest customers with a family that is `waiting` and whose next attempt time has come (or a stale `running` one), with just those families."""
        now = self.clock()
        out = []
        with self.sessions() as db:
            rows = db.scalars(select(Customer).where(Customer.service_state.like('%"waiting"%') | Customer.service_state.like('%"running"%'))
                              .order_by(Customer.created_at).limit(5000)).all()
            for customer in rows:
                due = []
                for family, entry in _parse(customer).items():
                    if family not in BACKEND_FAMILIES:
                        continue
                    when = entry.get("next_at")
                    ready_at = aware(datetime.fromisoformat(when)) if when else None
                    if entry.get("state") == "waiting" and (ready_at is None or ready_at <= now):
                        due.append(family)
                    elif entry.get("state") == "running":
                        started = entry.get("at")
                        if started and aware(datetime.fromisoformat(started)) < now - STALE_RUNNING:
                            due.append(family)
                if due:
                    out.append((customer.id, tuple(f for f in ORDER if f in due)))
                if len(out) >= limit:
                    break
        return out

    def drain(self, max_chunks: int = 1000) -> dict:
        """Process due customers chunk by chunk until nothing is due. At most one drain runs at a time; a second caller returns at once."""
        if not self._busy.acquire(blocking=False):
            return {"busy": True, "processed": 0}
        processed = 0
        try:
            system = self.services.setup._system_actor()
            if system is None:
                return {"busy": False, "processed": 0}
            for _ in range(max_chunks):
                batch = self.due(self.chunk)
                if not batch:
                    break
                by_families: dict[tuple[str, ...], list[str]] = {}
                for customer_id, families in batch:
                    self.services.mark(customer_id, families, "running")
                    by_families.setdefault(families, []).append(customer_id)
                for families, ids in by_families.items():
                    try:
                        self.services.reconcile_many(system, ids, set(families), auto=True)
                    except Exception:                                          # noqa: BLE001 - a chunk that blows up must not leave `running` marks behind forever
                        for customer_id in ids:
                            self.services._remember(customer_id, families[0], {"ok": False, "state": "failed", "code": "failed"}, True)
                    processed += len(ids)
        finally:
            self._busy.release()
        return {"busy": False, "processed": processed}

    def start(self, tick_seconds: float = 4.0):
        stop = threading.Event()

        def loop():
            while not stop.wait(tick_seconds):
                try:
                    self.drain()
                except Exception:                                               # noqa: BLE001 - the next tick tries again
                    pass

        thread = threading.Thread(target=loop, name="provisioning-worker", daemon=True)
        thread.start()
        return stop, thread

    # ------------------------------------------------------------------------------------------------------------ what is verified, what is not, and why (one rule for every screen)

    def _classify(self, customer, allowed, wanted: list[str], peers: dict, placements: dict, assignments: dict) -> dict[str, tuple[str, str, dict]]:
        """family -> (state, code, engines) for every entitled backend family, verified ones included so a caller can count them.
        Proxy is verified only when EVERY engine the customer may use has a ready, error-free panel account; some engines read back and one did not is `partial`, and `engines`
        names each engine's own state and reason. WireGuard is verified only when every router placement of its peer is enabled."""
        memory = _parse(customer)
        out = {}
        for family in wanted:
            entry = memory.get(family) or {}
            engines: dict[str, tuple[str, str]] = {}
            if family == "wireguard":
                states = [s for pid in peers.get(customer.id, ()) for s in placements.get(pid, ())]
                verified = bool(peers.get(customer.id)) and bool(states) and all(s == "enabled" for s in states)
                partial = bool(states) and any(s == "enabled" for s in states) and not verified
                targets_error = ""
            else:
                have = assignments.get(customer.id, {})
                for protocol in sorted(FAMILIES["proxy"] & allowed):
                    row = have.get(protocol)
                    if row is None:
                        engines[protocol] = ("missing", "")
                    else:
                        ready, sync, err = row
                        engines[protocol] = ("verified", "") if ready and sync != "error" else ("failed" if err or sync == "error" else "pending", err)
                good = [p for p, v in engines.items() if v[0] == "verified"]
                verified = bool(engines) and len(good) == len(engines)
                partial = bool(good) and not verified
                targets_error = next((v[1] for v in engines.values() if v[1]), "")
            if verified:
                out[family] = ("verified", "", engines)
                continue
            code = (targets_error or entry.get("code") or "") if partial else (entry.get("code") or targets_error)
            remembered = entry.get("state")
            if remembered == "waiting":
                state = "waiting"
            elif remembered == "running":
                state = "provisioning"
            elif partial:
                state = "partial"
            elif _tail(code) in UNAVAILABLE and (remembered in ("failed", "pending") or targets_error):
                state = "backend_unavailable"
            elif remembered == "failed" or targets_error:
                state = "failed"
            elif remembered == "pending":
                state = "failed" if _tail(code) in PERMANENT else "backend_unavailable"
            else:
                state, code = "not_started", ""
            out[family] = (state, code, engines)
        return out

    @staticmethod
    def _scope_query(*, group_id=None, reseller_id=None, batch_id=None, customer_ids=None, active_only=True):
        query = select(Customer).where(Customer.archived_at.is_(None)).order_by(Customer.created_at, Customer.username)
        if active_only:
            query = query.where(Customer.status == "active")
        if group_id:
            query = query.where(Customer.group_id == group_id)
        if reseller_id:
            query = query.where(Customer.reseller_id == reseller_id)
        if batch_id:
            query = query.where(Customer.id.in_(select(CreationMember.customer_id).where(CreationMember.batch_id == batch_id)))
        if customer_ids is not None:
            query = query.where(Customer.id.in_(list(customer_ids)))
        return query

    def _survey(self, db, *, group_id=None, reseller_id=None, batch_id=None, customer_ids=None, families=None, states=None, include_verified=False):
        """Yield (customer, {family: (state, code, engines)}) for every ACTIVE customer inside the scope that is entitled to a backend family. Without `include_verified` only the
        families that are NOT verified are listed (a customer with nothing to do is skipped)."""
        query = self._scope_query(group_id=group_id, reseller_id=reseller_id, batch_id=batch_id, customer_ids=customer_ids)
        db.info["reseller_protocols_cache"] = {}
        wanted = [f for f in BACKEND_FAMILIES if families is None or f in families]
        peers: dict[str, list[str]] = {}
        placements: dict[str, list[str]] = {}
        assignments: dict[str, dict[str, tuple]] = {}
        for pid, cid in db.execute(select(WgPeer.id, WgPeer.customer_id).where(WgPeer.customer_id.is_not(None))).all():
            peers.setdefault(cid, []).append(pid)
        for pid, state in db.execute(select(WgPlacement.peer_id, WgPlacement.actual_state)).all():
            placements.setdefault(pid, []).append(state)
        for cid, protocol, ready, sync, err in db.execute(select(RasAssignment.customer_id, RasAssignment.protocol, RasAssignment.provisioning_state, RasAssignment.sync_state, RasAssignment.last_error)
                                                          .where(RasAssignment.sync_state != "removed", RasAssignment.protocol.in_(sorted(FAMILIES["proxy"])))).all():
            row = (ready == "ready", sync, err or "")
            held = assignments.setdefault(cid, {}).get(protocol)
            if held is None or (row[0] and row[1] != "error" and not (held[0] and held[1] != "error")):      # two panels hold the same engine: the one that works speaks for it
                assignments[cid][protocol] = row
        groups: dict[str, Group | None] = {}
        for customer in db.scalars(query).all():
            if customer.group_id not in groups:
                groups[customer.group_id] = db.get(Group, customer.group_id)
            allowed = effective_protocols(db, customer, groups[customer.group_id])
            entitled = [f for f in wanted if FAMILIES[f] & allowed]
            if not entitled:
                continue
            rows = self._classify(customer, allowed, entitled, peers, placements, assignments)
            if not include_verified:
                rows = {f: v for f, v in rows.items() if v[0] != "verified"}
            if states:
                rows = {f: v for f, v in rows.items() if v[0] in states}
            if rows:
                yield customer, rows

    def report(self, actor, *, sample: int = 5) -> dict:
        """Read-only: which ACTIVE customers are entitled to WireGuard / Proxy without a verified backend object, and why. Changes nothing."""
        self._owner(actor)
        counts = {f: {state: 0 for state in STATES} for f in BACKEND_FAMILIES}
        causes: dict[tuple, dict] = {}
        by_group: dict[tuple, int] = {}
        total = 0
        with self.sessions() as db:
            scanned = db.scalar(select(func.count()).select_from(Customer).where(Customer.status == "active", Customer.archived_at.is_(None)))
            names = {g.id: g.name for g in db.scalars(select(Group)).all()}
            for customer, broken in self._survey(db):
                total += 1
                for family, (state, code, _engines) in broken.items():
                    counts[family][state] += 1
                    cause = causes.setdefault((family, state, code), {"family": family, "state": state, "code": code, "count": 0, "sample": []})
                    cause["count"] += 1
                    if len(cause["sample"]) < sample:
                        cause["sample"].append(customer.username)
                    key = (customer.group_id, family)
                    by_group[key] = by_group.get(key, 0) + 1
        return {"scanned": scanned, "affected_customers": total, "families": counts,
                "causes": sorted(causes.values(), key=lambda c: (-c["count"], c["family"], c["state"], c["code"])),
                "groups": sorted(({"group_id": gid, "group": names.get(gid, ""), "family": family, "affected": n} for (gid, family), n in by_group.items()),
                                 key=lambda r: (-r["affected"], r["group"], r["family"]))[:50],
                "note": "preview only: nothing is queued until a scoped repair is confirmed"}

    # ------------------------------------------------------------------------------------------------------------ progress of ONE scope (a creation batch, a group, an ISP)

    def _scope(self, actor, group_id, reseller_id, batch_id) -> tuple[list[str] | None, dict]:
        """Who may look at which scope. A creation batch: whoever can see that batch, and then only the customers that person can see. A group or an ISP: the Owner / a GOD.
        Returns (customer ids the caller may read, or None for 'every customer of the scope', the scope as it will be echoed)."""
        given = [k for k, v in (("batch_id", batch_id), ("group_id", group_id), ("reseller_id", reseller_id)) if v]
        if len(given) != 1:
            raise ValueError("repair_scope_required")
        scope = {given[0]: (batch_id or group_id or reseller_id)}
        if batch_id:
            from ng.batches.service import BatchHistory
            with self.sessions() as db:
                if db.scalar(BatchHistory(self.sessions, self.services.directory)._query(db, actor, {"batch_id": batch_id})) is None:
                    raise Denied("out_of_scope")
                ids = list(db.scalars(select(CreationMember.customer_id).where(CreationMember.batch_id == batch_id)).all())
                access = self.services.directory._access(db, actor)
                allowed = []
                for ident in ids:
                    customer = db.get(Customer, ident)
                    if customer is not None and self.services.directory._customer_visible(db, actor, customer) and not (access.restricted_users and customer.owner_admin_id != actor.id):
                        allowed.append(ident)
            return allowed, scope
        self._owner(actor)
        return None, scope

    def progress(self, actor, *, group_id=None, reseller_id=None, batch_id=None) -> dict:
        """Measured progress for one scope: per backend family how many customers are verified, waiting, being provisioned, partly provisioned, failed, or waiting for a backend that did
        not answer; per Proxy engine the same; and the causes. Reads only. `settled` is true when nothing is queued or running any more (failures stay visible until they are fixed)."""
        ids, scope = self._scope(actor, group_id, reseller_id, batch_id)
        keys = ("verified",) + STATES
        families = {f: {"entitled": 0, **{k: 0 for k in keys}} for f in BACKEND_FAMILIES}
        engines: dict[str, dict[str, int]] = {}
        causes: dict[tuple, dict] = {}
        with self.sessions() as db:
            query = self._scope_query(group_id=group_id, reseller_id=reseller_id, batch_id=batch_id, customer_ids=ids, active_only=False)
            customers = db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
            inactive = db.scalar(select(func.count()).select_from(query.order_by(None).where(Customer.status != "active").subquery()))
            for _customer, rows in self._survey(db, group_id=group_id, reseller_id=reseller_id, batch_id=batch_id, customer_ids=ids, include_verified=True):
                for family, (state, code, per_engine) in rows.items():
                    families[family]["entitled"] += 1
                    families[family][state] += 1
                    for protocol, (engine_state, _code) in per_engine.items():
                        engines.setdefault(protocol, {}).setdefault(engine_state, 0)
                        engines[protocol][engine_state] += 1
                    if state != "verified":
                        key = (family, state, code)
                        cause = causes.setdefault(key, {"family": family, "state": state, "code": code, "count": 0})
                        cause["count"] += 1
        busy = any(families[f][k] for f in families for k in ("waiting", "provisioning"))
        return {"scope": scope, "customers": customers, "inactive": inactive, "families": families, "engines": engines,
                "causes": sorted(causes.values(), key=lambda c: (-c["count"], c["family"], c["state"], c["code"])),
                "settled": not busy, "retryable": sum(families[f][k] for f in families for k in ("failed", "partial", "backend_unavailable", "not_started"))}

    def progress_customers(self, actor, *, group_id=None, reseller_id=None, batch_id=None, family=None, state=None, page: int = 1, page_size: int = 50) -> dict:
        """The customers behind the numbers, one page at a time: each backend family's state and reason, and each Proxy engine's own state and reason. By default only customers that
        still have something not verified; `state` filters to one state (including `verified`). No secret is ever returned."""
        ids, _scope = self._scope(actor, group_id, reseller_id, batch_id)
        if family is not None and family not in BACKEND_FAMILIES:
            raise ValueError("services_invalid")
        if state is not None and state not in ("verified",) + STATES:
            raise ValueError("repair_states")
        page, page_size = max(1, int(page)), min(200, max(1, int(page_size)))
        rows = []
        with self.sessions() as db:
            for customer, per_family in self._survey(db, group_id=group_id, reseller_id=reseller_id, batch_id=batch_id, customer_ids=ids,
                                                      families=[family] if family else None, states=[state] if state else None, include_verified=bool(state == "verified")):
                rows.append({"id": customer.id, "username": customer.username, "services": {
                    f: {"state": v[0], "code": v[1], "engines": {p: {"state": e[0], "code": e[1]} for p, e in v[2].items()}} for f, v in per_family.items()}})
        return {"total": len(rows), "page": page, "page_size": page_size, "items": rows[(page - 1) * page_size: page * page_size]}

    @staticmethod
    def _cell(value) -> str:
        text = str(value if value is not None else "")
        return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text

    def progress_export(self, actor, *, group_id=None, reseller_id=None, batch_id=None, family=None, state=None) -> str:
        """A CSV of the same rows (username, service, state, reason, engines): authorized exactly like the listing, free of any password, key or link."""
        import csv
        import io
        listing = self.progress_customers(actor, group_id=group_id, reseller_id=reseller_id, batch_id=batch_id, family=family, state=state, page=1, page_size=200)
        rows = list(listing["items"])
        page = 1
        while len(rows) < listing["total"]:
            page += 1
            rows += self.progress_customers(actor, group_id=group_id, reseller_id=reseller_id, batch_id=batch_id, family=family, state=state, page=page, page_size=200)["items"]
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["username", "service", "state", "reason", "engines"])
        for row in rows:
            for fam, v in row["services"].items():
                writer.writerow([self._cell(row["username"]), fam, v["state"], self._cell(v["code"]),
                                 self._cell("; ".join(f"{p}={e['state']}" + (f" ({e['code']})" if e["code"] else "") for p, e in v["engines"].items()))])
        return out.getvalue()

    # ------------------------------------------------------------------------------------------------------------ the confirmed scope job (no manual batches)

    def repair(self, actor, *, group_id=None, reseller_id=None, batch_id=None, customer_ids=None, families=None, states=None, limit: int | None = None, confirm: bool = False,
               confirm_count: int | None = None) -> dict:
        """The Owner's / a GOD's scoped provisioning job. A scope (a group, an ISP, a batch or explicit customers) is REQUIRED; without `confirm` it only lists what would be queued;
        with `confirm` the caller must repeat the previewed number (`confirm_count`), and then EVERY matching customer is queued at once: there is no per-call cap and no manual
        batches. The durable worker processes them in small internal chunks, oldest first, with back-off and resume. What is queued is the same `waiting` mark a person's Retry
        makes: only the missing or failed families, no wallet, no new key, no verified service touched. `limit` is optional (a deliberate smaller run) and is never required."""
        self._owner(actor)
        if not (group_id or reseller_id or batch_id or customer_ids):
            raise ValueError("repair_scope_required")
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 1):
            raise ValueError("repair_limit")
        if families is not None and (not isinstance(families, list) or any(f not in BACKEND_FAMILIES for f in families)):
            raise ValueError("services_invalid")
        wanted_states = set(states or ("not_started", "partial", "failed", "backend_unavailable", "waiting"))
        if not wanted_states <= set(STATES):
            raise ValueError("repair_states")
        picked, sample = [], []
        with self.sessions() as db:
            for customer, broken in self._survey(db, group_id=group_id, reseller_id=reseller_id, batch_id=batch_id, customer_ids=customer_ids, families=families, states=wanted_states):
                picked.append((customer.id, sorted(broken)))
                if len(sample) < 10:
                    sample.append({"username": customer.username, "services": {f: {"state": v[0], "code": v[1]} for f, v in broken.items()}})
                if limit is not None and len(picked) >= limit:
                    break
        out = {"matched": len(picked), "limit": limit, "sample": sample, "queued": 0, "confirmed": bool(confirm)}
        if not confirm:
            return out
        if confirm_count != len(picked):
            raise ValueError("repair_count_changed")                          # the preview the person confirmed is not what exists now: look again
        queued = 0
        for customer_id, fams in picked:
            if self.services.mark(customer_id, fams, "waiting", force=True):
                queued += 1
        with self.sessions() as db:
            self.services.directory._audit(db, actor.id, "customer.provisioning.repair", "customer", None, {
                "scope": {"group_id": group_id or "", "reseller_id": reseller_id or "", "batch_id": batch_id or "", "customers": len(customer_ids or [])},
                "matched": len(picked), "queued": queued, "families": families or list(BACKEND_FAMILIES)})
            db.commit()
        out["queued"] = queued
        if queued and self.inline:
            self.drain()
        return out

    @staticmethod
    def _owner(actor) -> None:
        if not owner_like(actor):
            raise Denied("owner_only")


def queue_new(sessions, customer_ids) -> int:
    """Queue freshly created customers (database only: the API's worker picks them up). For a process that has no `Provisioning` of its own, the Telegram worker."""
    queued = 0
    for customer_id in dict.fromkeys(customer_ids or []):
        try:
            with sessions() as db:
                customer = db.get(Customer, customer_id)
                group = db.get(Group, customer.group_id) if customer is not None else None
                allowed = effective_protocols(db, customer, group) if group is not None else set()
                has_peer = customer is not None and db.scalar(select(WgPeer.id).where(WgPeer.customer_id == customer_id).limit(1)) is not None
                held = set(db.scalars(select(RasAssignment.protocol).where(RasAssignment.customer_id == customer_id, RasAssignment.sync_state != "removed",
                                                                            RasAssignment.protocol.in_(sorted(FAMILIES["proxy"])))).all()) if customer is not None else set()
                has_panel = (FAMILIES["proxy"] & allowed) <= held                         # every engine the customer may use already has its account: nothing to create
                # a family that already has its objects is not queued again (a changed customer keeps what works; the existing convergence follows its group/status)
                families = [f for f in BACKEND_FAMILIES if FAMILIES[f] & allowed and not (f == "wireguard" and has_peer) and not (f == "proxy" and has_panel)]
            if families and mark_families(sessions, customer_id, families, "waiting"):
                queued += 1
        except Exception:                                                      # noqa: BLE001 - never fail a create
            continue
    return queued
