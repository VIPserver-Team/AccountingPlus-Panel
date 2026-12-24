"""Advanced Search selections and audited bulk jobs (Owner directive 2026-11-19).

The shape is always the same: **selection -> preview -> confirmed job -> bounded chunks -> per-customer results**.

* A *selection* is made on the server, inside the administrator's scope, and holds exactly the customer ids found at that moment (`customer_selections`). A bulk action refers to the selection,
  never to a filter, so a customer who matches the filter later is never touched, and an id outside the scope is refused instead of being quietly dropped.
* A *preview* writes nothing. It says how many customers are selected, where they are now, what the action will and will not change, and, for every customer, whether it can be done and if not why.
* A *job* is created only with an explicit confirmation (and, for archive and deletion, a typed phrase and a fresh password). It runs in small chunks, each customer in its own transaction through the
  SAME single-customer function a person's click uses, so every permission, scope and ceiling rule applies to every customer again at execution time. A failure is recorded against its customer with a
  code; nothing is retried silently; the same job can be resumed or its failed customers retried; the same idempotency key returns the same job.
* Renewals use the single-customer renewal and billing gates. An ISP transfer moves ONE field (`customers.reseller_id`, and the group only when the destination ISP
  cannot use the old one and the administrator named a replacement); the ledger keeps the ISP that was charged, because it records history.
"""

import csv
import io
import json
import threading
import time
import uuid
from datetime import datetime, timedelta

from sqlalchemy import func, select, update

from ng.business.services import active_families, describe, group_protocols, reseller_protocols
from ng.domain import advanced_search as search
from ng.domain import group_catalog
from ng.domain.advanced_search import Scope, SelectionTooLarge
from ng.domain.policy import within_ceiling
from ng.domain.rbac import Denied, owner_like
from ng.models import (
    Admin, Customer, CustomerBulkItem, CustomerBulkJob, CustomerSelection, Group, RadiusSession, RasAssignment, Reseller, WgPeer,
)
from ng.sessions.types import ESTABLISHED_STATES
from ng.timeutil import aware, utcnow

ACTIONS = ("change_group", "transfer_isp", "enable", "disable", "archive", "delete", "retry_provisioning", "renew")
DESTRUCTIVE = ("archive", "delete")
SELECTION_TTL = timedelta(hours=2)
CHUNK = 25
PROBLEM_SAMPLE = 200
RESULT_PAGE = 200
STALE_RUNNING = timedelta(seconds=90)
WRITE_PERMISSION = {"change_group": "customers.group", "transfer_isp": "customers.transfer", "enable": "customers.status", "disable": "customers.status",
                    "archive": "customers.archive", "delete": "customers.write", "retry_provisioning": "customers.write", "renew": "customers.renew"}


def phrase_for(action: str, count: int) -> str | None:
    """The sentence a person types to confirm an archive or a deletion: the action word and the exact number, so a confirmation for 12 can never confirm 1,200."""
    return {"archive": f"ARCHIVE {count}", "delete": f"DELETE {count}"}.get(action)


def _chunks(values, size=400):
    values = list(values)
    for start in range(0, len(values), size):
        yield values[start:start + size]


class BulkJobs:
    inline = False                                    # tests run a job to its end in the caller's thread

    def __init__(self, sessions, directory, *, removal=None, backups=None, provisioning=None, fresh=None, after_edit=None, clock=utcnow):
        self.sessions, self.directory, self.removal, self.backups, self.provisioning, self.fresh = sessions, directory, removal, backups, provisioning, fresh
        self.after_edit, self.clock = after_edit, clock
        self._lock = threading.Lock()
        self._active: set[str] = set()

    # ------------------------------------------------------------------------------------------------------------------- scope

    def scope(self, actor) -> Scope:
        with self.sessions() as db:
            access = self.directory._access(db, actor)
            if not access.allows("customers.read"):
                raise Denied("permission")
            admin_ids = None
            if access.reseller_ids is not None or access.restricted_users:
                try:
                    admin_ids = {a["id"] for a in self.directory.list_admins(actor)} | {actor.id}
                except Denied:
                    admin_ids = {actor.id}
            return Scope(reseller_ids=access.reseller_ids, group_ids=access.group_ids, owner_admin_id=actor.id if access.restricted_users else None, admin_ids=admin_ids)

    # ------------------------------------------------------------------------------------------------------------------- search

    def _allows(self, actor):
        """`allows(permission)` for this administrator, as the search vocabulary wants it."""
        return lambda permission: self.directory._permits(actor, permission)

    def meta(self, actor) -> dict:
        """The vocabulary for THIS administrator: a column that needs a permission they do not hold is not listed (B34)."""
        return search.meta(self._allows(actor))

    def search(self, actor, spec: dict, columns=None) -> dict:
        scope = self.scope(actor)
        allows = self._allows(actor)
        with self.sessions() as db:
            if columns is None:
                columns = search.get_columns(db, actor.id, allows)["columns"]
            allowed = set(search.permitted_columns(allows))
            denied = [c for c in dict.fromkeys(columns) if c in search.COLUMN_PERMISSION and c not in allowed]
            columns = [c for c in columns if c not in denied]                       # asking for a column one may not have is answered without it, and says so
            result = search.search(db, scope, spec, columns=columns)
        if denied:
            result["columns_denied"] = denied
        if "password" in columns and result["items"]:
            filled = self.directory.password_column(actor, [row["id"] for row in result["items"]])
            for row in result["items"]:
                found = filled["items"].get(row["id"]) or {"state": "restricted", "password": None}
                row["password"], row["password_state"] = found["password"], found["state"]
            result["password_ttl_seconds"] = filled["ttl_seconds"]
        elif "password" in columns:
            result["password_ttl_seconds"] = 120
        return result

    def get_columns(self, actor) -> dict:
        with self.sessions() as db:
            return search.get_columns(db, actor.id, self._allows(actor))

    def save_columns(self, actor, columns, page_size=None) -> dict:
        self.directory._require(actor, "customers.read")
        with self.sessions() as db:
            return search.save_columns(db, actor.id, columns, page_size, self._allows(actor))

    # ------------------------------------------------------------------------------------------------------------------- selections

    def make_selection(self, actor, *, conditions=None, ids=None) -> dict:
        """Store a selection. Either every customer a filter finds right now (`conditions`) or exactly the listed ids; both only inside the administrator's scope. A listed id the
        administrator cannot see refuses the whole selection (`selection_out_of_scope`): an action must never run on a different set than the one that was shown."""
        scope = self.scope(actor)
        now = self.clock()
        with self.sessions() as db:
            db.query(CustomerSelection).filter(CustomerSelection.expires_at < now).delete()
            if ids is not None:
                wanted = list(dict.fromkeys(i for i in ids if isinstance(i, str) and i))
                if not wanted:
                    raise ValueError("nothing_selected")
                if len(wanted) > search.SELECTION_MAX:
                    raise SelectionTooLarge(len(wanted), search.SELECTION_MAX)
                query = search._Query(db, scope, [])
                found = []
                for chunk in _chunks(wanted):
                    found += db.scalars(select(Customer.id).where(Customer.id.in_(chunk), query.scope_where())).all()
                if len(found) != len(wanted):
                    raise Denied("selection_out_of_scope")
                chosen, kind, filter_json = wanted, "ids", "{}"
            else:
                resolved = search.resolve_ids(db, scope, {"conditions": conditions or []})
                chosen, kind, filter_json = resolved["ids"], "filter", json.dumps({"conditions": conditions or []})
            if not chosen:
                raise ValueError("nothing_selected")
            row = CustomerSelection(id=uuid.uuid4().hex, admin_id=actor.id, kind=kind, filter_json=filter_json, ids_json=json.dumps(chosen), total=len(chosen),
                                    created_at=now, expires_at=now + SELECTION_TTL)
            db.add(row)
            db.commit()
            return {"id": row.id, "total": row.total, "kind": kind, "expires_at": aware(row.expires_at).isoformat()}

    def _selection(self, db, actor, selection_id: str) -> list[str]:
        row = db.get(CustomerSelection, selection_id or "")
        if row is None or row.admin_id != actor.id:
            raise ValueError("selection_missing")
        if aware(row.expires_at) < self.clock():
            raise ValueError("selection_expired")
        return json.loads(row.ids_json)

    def export_csv(self, actor, selection_id: str, columns=None, labels=None) -> str:
        """The selected customers as CSV with the chosen columns. Never a password or a secret: no such column exists."""
        scope = self.scope(actor)
        with self.sessions() as db:
            ids = self._selection(db, actor, selection_id)
            columns = [c for c in (columns or search.get_columns(db, actor.id, self._allows(actor))["columns"]) if c in search.COLUMNS and c not in search.EXPORT_EXCLUDED] or list(search.DEFAULT_COLUMNS)
            labels = labels if isinstance(labels, dict) else {}
            out = io.StringIO()
            out.write("﻿")                                                # Excel opens Persian text correctly with a BOM
            writer = csv.writer(out)
            writer.writerow([str(labels.get(c, c))[:60] for c in columns])
            query = search._Query(db, scope, [])
            for chunk in _chunks(ids, 200):
                visible = set(db.scalars(select(Customer.id).where(Customer.id.in_(chunk), query.scope_where())).all())       # scope again at export time
                rows = search._rows(db, [i for i in chunk if i in visible], columns, 0, self.clock())
                for row in rows:
                    writer.writerow([_cell(row.get(c)) for c in columns])
            self.directory._audit(db, actor.id, "customer.export_selection", "customer", None, {"count": len(ids), "columns": columns})
            db.commit()
            return out.getvalue()

    # ------------------------------------------------------------------------------------------------------------------- preview

    def preview(self, actor, selection_id: str, action: str, params: dict | None = None) -> dict:
        params = params or {}
        if action not in ACTIONS:
            raise ValueError("bulk_action")
        self._permit(actor, action)
        with self.sessions() as db:
            ids = self._selection(db, actor, selection_id)
            plan = self._plan(db, actor, action, params, ids)
        plan["action"], plan["selected"] = action, len(ids)
        plan["phrase"] = phrase_for(action, len(ids))
        plan["fresh_required"] = action in DESTRUCTIVE and not owner_like(actor)          # the Administrator and GOD are never asked again (BUG-010)
        plan["owner_only"] = action == "delete"
        return plan

    def _permit(self, actor, action: str) -> None:
        if action == "delete" and not owner_like(actor):
            raise Denied("owner_only")                                           # the one-click deletion is the Owner's or a GOD administrator's (it removes peers and panel accounts)
        if action == "transfer_isp" and not owner_like(actor):
            self.directory._require(actor, "customers.transfer")
            return
        if action in ("archive",):
            with self.sessions() as db:
                if not self.directory._allows_any(db, actor, ("customers.archive", "customers.write")):
                    raise Denied("permission")
            return
        if owner_like(actor):
            return
        self.directory._require(actor, WRITE_PERMISSION[action])

    def _plan(self, db, actor, action: str, params: dict, ids: list[str]) -> dict:
        customers = []
        for chunk in _chunks(ids):
            customers += db.scalars(select(Customer).where(Customer.id.in_(chunk))).all()
        by_id = {c.id: c for c in customers}
        groups = {g.id: g for g in db.scalars(select(Group)).all()}
        isps = {r.id: r for r in db.scalars(select(Reseller)).all()}
        online = self._count_in(db, RadiusSession.customer_id, ids, RadiusSession.state.in_(tuple(ESTABLISHED_STATES)))
        peers = self._count_in(db, WgPeer.customer_id, ids)
        panels = self._count_in(db, RasAssignment.customer_id, ids, RasAssignment.sync_state != "removed")
        distribution = {
            "isp": _count_by([isps[c.reseller_id].name if c.reseller_id in isps else "?" for c in customers]),
            "group": _count_by([groups[c.group_id].name if c.group_id in groups else "?" for c in customers]),
            "status": _count_by([c.status for c in customers]),
        }
        overrides = {"multi_login": sum(1 for c in customers if c.session_cap_override is not None),
                     "quota": sum(1 for c in customers if c.quota_mode in ("limited", "unlimited")),
                     "services": sum(1 for c in customers if c.services is not None)}
        plan = {"distribution": distribution, "online": len(online), "wireguard_peers": len(peers), "panel_accounts": len(panels), "overrides": overrides,
                "preserved": ["username", "password", "traffic_usage", "sessions", "wallet_and_ledger"]}
        handler = getattr(self, "_plan_" + action)
        problems = handler(db, actor, params, customers, by_id, groups, isps, online, peers, panels, plan)
        reasons = _count_by([p["reason"] for p in problems])
        plan["blocked"] = reasons
        plan["problems"] = problems[:PROBLEM_SAMPLE]
        plan["problems_truncated"] = len(problems) > PROBLEM_SAMPLE
        plan["will_change"] = len(customers) - len(problems) - plan.get("already", 0)
        plan["confirmable"] = plan["will_change"] > 0
        return plan

    @staticmethod
    def _count_in(db, column, ids, *extra) -> set[str]:
        found: set[str] = set()
        for chunk in _chunks(ids):
            found.update(i for i in db.scalars(select(column).where(column.in_(chunk), *extra)).all() if i)
        return found

    # -- change group

    def _dest_group(self, db, actor, group_id) -> Group:
        group = db.get(Group, group_id or "")
        if group is None or not self.directory._group_visible(db, actor, group.id):
            raise Denied("out_of_scope")
        return group

    def _plan_change_group(self, db, actor, params, customers, by_id, groups, isps, online, peers, panels, plan):
        group = self._dest_group(db, actor, params.get("group_id"))
        problems = []
        already = 0
        for c in customers:
            if c.status == "deleting":
                problems.append(_problem(c, "customer_deleting"))
            elif c.group_id == group.id:
                already += 1
            elif not owner_like(actor) and not group_catalog.usable(db, group.id, c.reseller_id):
                problems.append(_problem(c, "group_not_allowed"))
        plan["already"] = already
        families = describe(group_protocols(db, group, group.reseller_id))["services"] if group.reseller_id else []
        plan["destination"] = {"id": group.id, "name": group.name, "multi_login": group.session_cap, "traffic_quota_bytes": group.traffic_quota_bytes,
                               "relative_seconds": group.relative_seconds, "services": list(families)}
        plan["inheritance"] = {"keeps_individual_overrides": plan["overrides"],
                               "inherits_from_group": ["validity_default", "traffic_quota_unless_overridden", "multi_login_unless_overridden", "services_unless_overridden"]}
        return problems

    # -- transfer between ISPs

    def _plan_transfer_isp(self, db, actor, params, customers, by_id, groups, isps, online, peers, panels, plan):
        dest = isps.get(params.get("reseller_id") or "")
        if dest is None or dest.status != "active":
            raise ValueError("reseller_missing")
        scope = self.scope(actor)
        if scope.reseller_ids is not None and dest.id not in scope.reseller_ids:
            raise Denied("destination_out_of_scope")                              # never into a parent, a sibling or any ISP outside the administrator's own branch
        group_map = {k: v for k, v in (params.get("group_map") or {}).items() if isinstance(k, str) and isinstance(v, str)}
        default_group = params.get("default_group_id") or None
        incoming = [c for c in customers if c.reseller_id != dest.id]
        capacity = None
        if dest.max_customers is not None:
            current = int(db.scalar(select(func.count()).select_from(Customer).where(Customer.reseller_id == dest.id)) or 0)
            capacity = max(0, int(dest.max_customers) - current)
        ceiling_protocols = reseller_protocols(db, dest.id)
        problems, taken, decide = [], 0, {}
        for c in customers:
            if c.reseller_id == dest.id:
                plan["already"] = plan.get("already", 0) + 1
                continue
            reason = self._transfer_problem(db, actor, c, dest, groups, group_map, default_group, peers, panels, ceiling_protocols, scope)
            if reason is None and capacity is not None:
                taken += 1
                if taken > capacity:
                    reason = "destination_full"
            if reason is not None:
                problems.append(_problem(c, reason))
                if reason == "needs_group_decision":
                    old = groups.get(c.group_id)
                    entry = decide.setdefault(c.group_id, {"group_id": c.group_id, "name": old.name if old else "?", "count": 0})
                    entry["count"] += 1
        usable_groups = [{"id": g.id, "name": g.name} for g in groups.values() if group_catalog.usable(db, g.id, dest.id) and self.directory._group_visible(db, actor, g.id)]
        plan["destination"] = {"id": dest.id, "name": dest.name, "max_customers": dest.max_customers, "room": capacity, "usable_groups": sorted(usable_groups, key=lambda g: g["name"])}
        plan["needs_decision"] = list(decide.values())
        plan["transfer"] = {"from": plan["distribution"]["isp"], "to": dest.name, "incoming": len(incoming)}
        plan["preserved"] += ["ledger_attribution", "audit_history", "wireguard_peers", "panel_accounts"]
        return problems

    def _transfer_problem(self, db, actor, c, dest, groups, group_map, default_group, peers, panels, ceiling, scope):
        """Why this customer cannot be moved to `dest` right now (None = it can). Order matters only for the code shown."""
        if c.status == "deleting":
            return "customer_deleting"
        if c.status == "archived" or c.archived_at is not None:
            return "customer_archived"
        if scope.reseller_ids is not None and c.reseller_id not in scope.reseller_ids:
            return "out_of_scope"
        old = groups.get(c.group_id)
        target = old
        if old is None or not (owner_like(actor) or group_catalog.usable(db, old.id, dest.id)):         # the Administrator and GOD keep the customer's group (BUG-009)
            wanted = group_map.get(c.group_id) or default_group
            target = groups.get(wanted) if wanted else None
            if target is None:
                return "needs_group_decision"
            if not (owner_like(actor) or group_catalog.usable(db, target.id, dest.id)) or not self.directory._group_visible(db, actor, target.id):
                return "group_not_allowed"
            has_peer, has_panel = c.id in peers, c.id in panels
            if has_peer and (old is None or old.wireguard_group_id != target.wireguard_group_id):
                return "provisioned_backend_differs"
            if has_panel and (old is None or old.proxy_endpoint_id != target.proxy_endpoint_id):
                return "provisioned_backend_differs"
        if not owner_like(actor):                             # the Administrator/GOD keeps every active service as a per-customer exception (item 7)
            families = set(describe(group_protocols(db, target, dest.id))["services"])
            if c.id in peers and "wireguard" not in families:
                return "service_not_allowed:wireguard"
            if c.id in panels and "proxy" not in families:
                return "service_not_allowed:proxy"
            if c.services is not None and not set(json.loads(c.services)) <= families:
                return "service_override_conflict"
        if c.session_cap_override is not None and not within_ceiling(c.session_cap_override, dest.max_session_cap):
            return "ceiling"
        return None

    # -- enable / disable / archive / delete / retry

    def _renewal_change(self, actor, params):
        duration = params.get("renew_seconds")
        if type(duration) is not int or not 1 <= duration <= 2_147_483_647:
            raise ValueError("renew_seconds")
        if set(params) - {"renew_seconds", "expires_at", "clear_expiry"}:
            raise ValueError("renewal_params")
        clear = params.get("clear_expiry", False)
        timestamp = params.get("expires_at")
        if type(clear) is not bool or (clear and timestamp is not None):
            raise ValueError("renewal_params")
        change = {"renew_seconds": duration}
        if timestamp is not None:
            try:
                change["expires_at"] = aware(datetime.fromisoformat(timestamp))
            except (ValueError, TypeError):
                raise ValueError("expiry_invalid") from None
        if clear:
            change["clear_expiry"] = True
        if len(change) > 1:
            self.directory._require(actor, "customers.expiry")
        return change

    def _plan_renew(self, db, actor, params, customers, by_id, groups, isps, online, peers, panels, plan):
        change = self._renewal_change(actor, params)
        fixed = change.get("expires_at")
        now = self.clock()
        plan["fixed_expiry_preserved"] = len(change) == 1
        plan["past_fixed_expiry"] = sum(
            (deadline := fixed or (aware(customer.expires_at) if len(change) == 1 else None)) is not None
            and deadline <= now for customer in customers if customer.status != "deleting")
        return [_problem(customer, "customer_deleting") for customer in customers if customer.status == "deleting"]

    def _plan_enable(self, db, actor, params, customers, by_id, groups, isps, online, peers, panels, plan):
        problems = []
        plan["already"] = sum(1 for c in customers if c.status == "active")
        for c in customers:
            if c.status == "deleting":
                problems.append(_problem(c, "customer_deleting"))
        return problems

    def _plan_disable(self, db, actor, params, customers, by_id, groups, isps, online, peers, panels, plan):
        problems = []
        plan["already"] = sum(1 for c in customers if c.status == "disabled")
        for c in customers:
            if c.status == "deleting":
                problems.append(_problem(c, "customer_deleting"))
            elif c.status == "archived":
                problems.append(_problem(c, "customer_archived"))
        plan["notice"] = "open_sessions_stay_connected" if online else ""
        plan["online_kept_connected"] = len(online & set(by_id))
        return problems

    def _plan_archive(self, db, actor, params, customers, by_id, groups, isps, online, peers, panels, plan):
        problems = []
        plan["already"] = sum(1 for c in customers if c.status == "archived")
        for c in customers:
            if c.status == "deleting":
                problems.append(_problem(c, "customer_deleting"))
        plan["reversible"] = True
        plan["recovery"] = "enable_restores"
        plan["effects"] = {"sessions_kept": len(online), "wireguard_peers_kept": len(peers), "panel_accounts_kept": len(panels)}
        return problems

    def _plan_delete(self, db, actor, params, customers, by_id, groups, isps, online, peers, panels, plan):
        plan["reversible"] = False
        plan["recovery"] = "verified_backup_checkpoint"
        plan["effects"] = {"sessions_disconnected": len(online), "wireguard_peers_removed": len(peers), "panel_accounts_removed": len(panels),
                           "records_removed": len(customers)}
        plan["checkpoint"] = "a verified backup is taken before the first customer is touched; no customer is removed unless it verifies"
        return []

    def _plan_retry_provisioning(self, db, actor, params, customers, by_id, groups, isps, online, peers, panels, plan):
        problems = []
        for c in customers:
            if c.status in ("deleting", "archived", "disabled"):
                problems.append(_problem(c, "customer_" + c.status))
        return problems

    # ------------------------------------------------------------------------------------------------------------------- jobs

    def create_job(self, actor, selection_id: str, action: str, params: dict | None = None, *, confirm: bool = False, phrase: str | None = None,
                   idempotency_key: str | None = None) -> dict:
        params = params or {}
        if action not in ACTIONS:
            raise ValueError("bulk_action")
        if not confirm:
            raise ValueError("confirm_required")
        self._permit(actor, action)
        fingerprint = json.dumps({"a": action, "p": params, "s": selection_id}, sort_keys=True)
        with self.sessions() as db:
            if idempotency_key:
                existing = db.scalar(select(CustomerBulkJob).where(CustomerBulkJob.admin_id == actor.id, CustomerBulkJob.idempotency_key == idempotency_key[:80]))
                if existing is not None:
                    if json.dumps({"a": existing.action, "p": json.loads(existing.params_json), "s": existing.selection_id}, sort_keys=True) != fingerprint:
                        raise ValueError("idempotency_conflict")
                    return {**self._view(db, existing), "replayed": True}
            ids = self._selection(db, actor, selection_id)
            expected = phrase_for(action, len(ids))
            if expected is not None and (phrase or "").strip() != expected:
                raise ValueError("phrase_mismatch")
            if action in DESTRUCTIVE and self.fresh is not None:
                self.fresh.require(actor)                                          # "type your password again", within the last ten minutes
            plan = self._plan(db, actor, action, params, ids)                       # refused now (not when it is half done) if the target itself is not allowed
            if plan["will_change"] <= 0:
                raise ValueError("nothing_to_do")
            now = self.clock()
            job = CustomerBulkJob(id=uuid.uuid4().hex, admin_id=actor.id, admin_name=actor.username, action=action, params_json=json.dumps(params), selection_id=selection_id,
                                  idempotency_key=(idempotency_key or None) and idempotency_key[:80], status="queued", total=len(ids), created_at=now, updated_at=now)
            db.add(job)
            names = {}
            for chunk in _chunks(ids):
                names.update({c.id: c.username for c in db.scalars(select(Customer).where(Customer.id.in_(chunk))).all()})
            db.add_all([CustomerBulkItem(job_id=job.id, customer_id=ident, position=index, username=names.get(ident, ""), state="pending", updated_at=now)
                        for index, ident in enumerate(ids)])
            self.directory._audit(db, actor.id, "customer.bulk_job", "customer", None,
                                  {"job": job.id, "action": action, "count": len(ids), "params": _safe_params(params), "blocked": plan["blocked"]})
            db.commit()
            job_id = job.id
        self.start(job_id)
        return self._view_of(job_id)

    def start(self, job_id: str) -> None:
        if self.inline:
            self.run(job_id)
            return
        with self._lock:
            if job_id in self._active:
                return
            self._active.add(job_id)
        thread = threading.Thread(target=self._thread, args=(job_id,), name=f"bulk-{job_id[:8]}", daemon=True)
        thread.start()

    def _thread(self, job_id: str) -> None:
        try:
            self.run(job_id)
        finally:
            with self._lock:
                self._active.discard(job_id)

    def resume(self) -> int:
        """After a restart: every job that was queued or running goes on from its next pending customer (finished customers are never done twice)."""
        with self.sessions() as db:
            ids = db.scalars(select(CustomerBulkJob.id).where(CustomerBulkJob.action.in_(ACTIONS), CustomerBulkJob.status.in_(("queued", "running")))).all()
        for job_id in ids:
            self.start(job_id)
        return len(ids)

    def run(self, job_id: str, budget: float | None = None) -> dict:
        """Process a job in chunks until it is done, or until `budget` seconds have passed. Safe to call twice: a job is claimed by one runner at a time."""
        started = time.monotonic()
        with self.sessions() as db:
            job = db.get(CustomerBulkJob, job_id)
            if job is None or job.action not in ACTIONS:
                raise ValueError("job_missing")
            if job.status in ("completed", "partial", "failed", "cancelled"):
                return self._view(db, job)
            cutoff = self.clock() - STALE_RUNNING
            claim = db.execute(update(CustomerBulkJob).where(CustomerBulkJob.id == job_id, (CustomerBulkJob.status == "queued") | ((CustomerBulkJob.status == "running") & (CustomerBulkJob.updated_at < cutoff)))
                               .values(status="running", started_at=job.started_at or self.clock(), updated_at=self.clock()).execution_options(synchronize_session=False))
            db.commit()
            if not claim.rowcount:
                return self._view(db, db.get(CustomerBulkJob, job_id))
            action, params, admin_id = job.action, json.loads(job.params_json), job.admin_id
        actor = self._actor(admin_id)
        if action == "delete" and not self._checkpoint(actor, job_id):
            return self._finish(job_id, forced="failed", error="checkpoint_failed")
        while True:
            with self.sessions() as db:
                pending = db.scalars(select(CustomerBulkItem).where(CustomerBulkItem.job_id == job_id, CustomerBulkItem.state == "pending")
                                     .order_by(CustomerBulkItem.position).limit(CHUNK)).all()
                work = [(i.customer_id, i.username) for i in pending]
            if not work:
                break
            for customer_id, username in work:
                state, reason, detail = self._apply(actor, job_id, action, params, customer_id)
                self._record(job_id, customer_id, state, reason, detail)
            if budget is not None and time.monotonic() - started > budget:
                return self._view_of(job_id)
        return self._finish(job_id)

    def _actor(self, admin_id: str):
        with self.sessions() as db:
            admin = db.get(Admin, admin_id)
            if admin is None or admin.status != "active" or not self.directory._admin_enabled(db, admin):
                raise Denied("unauthenticated")
            god = admin.role != "owner" and self.directory._holds_god(db, admin)
            db.expunge(admin)
        admin.is_god = god
        return admin

    def _checkpoint(self, actor, job_id: str) -> bool:
        """A verified backup BEFORE anything is deleted. If it cannot be made and verified, nothing is deleted."""
        with self.sessions() as db:
            job = db.get(CustomerBulkJob, job_id)
            if job.checkpoint_json and job.checkpoint_json != "{}":
                return json.loads(job.checkpoint_json).get("verified") is True
        info = {"verified": False}
        try:
            record = self.backups.create(actor) if self.backups is not None else None
            backup_id = (record or {}).get("id")
            checked = self.backups.verify(actor, backup_id) if backup_id else {}
            info = {"backup_id": backup_id, "verified": bool(checked.get("ok")), "schema_version": checked.get("schema_version"), "customers": (checked.get("counts") or {}).get("customers")}
        except Exception as exc:                                                    # the code only; nothing else leaves this function
            info = {"verified": False, "error": str(exc)[:40] if isinstance(exc, (ValueError, Denied)) else "backup_failed"}
        with self.sessions() as db:
            db.execute(update(CustomerBulkJob).where(CustomerBulkJob.id == job_id).values(checkpoint_json=json.dumps(info)))
            self.directory._audit(db, actor.id, "customer.bulk_checkpoint", "customer", None, {"job": job_id, "verified": info.get("verified"), "backup_id": info.get("backup_id")})
            db.commit()
        return bool(info.get("verified"))

    # -- one customer

    def _apply(self, actor, job_id: str, action: str, params: dict, customer_id: str) -> tuple[str, str, dict]:
        try:
            return getattr(self, "_do_" + action)(actor, job_id, params, customer_id)
        except Denied as exc:
            return "failed", exc.reason, {}
        except ValueError as exc:
            return "failed", _code(exc), {}
        except Exception as exc:                                                    # a bug or a backend error is recorded for this customer and the job goes on
            return "failed", "error", {"type": type(exc).__name__}

    def _do_change_group(self, actor, job_id, params, customer_id):
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            if customer is None:
                return "failed", "customer_missing", {}
            if customer.group_id == params.get("group_id"):
                return "skipped", "already_in_group", {}
        self.directory.update_customer(actor, customer_id, group_id=params.get("group_id"))
        return "ok", "", {"group_id": params.get("group_id")}

    def _do_renew(self, actor, job_id, params, customer_id):
        change = self._renewal_change(actor, params)
        self.directory.update_customer(actor, customer_id, **change, renewal_job_id=job_id,
                                       idempotency_key=f"bulk-renew:{job_id}:{customer_id}")
        return "ok", "", {"renew_seconds": change["renew_seconds"], "renewal_applied": True}

    def _do_enable(self, actor, job_id, params, customer_id):
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            if customer is None:
                return "failed", "customer_missing", {}
            if customer.status == "active":
                return "skipped", "already_active", {}
        self.directory.update_customer(actor, customer_id, status="active")
        return "ok", "", {}

    def _do_disable(self, actor, job_id, params, customer_id):
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            if customer is None:
                return "failed", "customer_missing", {}
            if customer.status == "disabled":
                return "skipped", "already_disabled", {}
            if customer.status == "archived":
                return "skipped", "customer_archived", {}
        self.directory.update_customer(actor, customer_id, status="disabled")
        return "ok", "", {}

    def _do_archive(self, actor, job_id, params, customer_id):
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            if customer is None:
                return "failed", "customer_missing", {}
            if customer.status == "archived":
                return "skipped", "already_archived", {}
        self.directory.archive_customer(actor, customer_id, f"bulk:{job_id[:8]}", True)
        return "ok", "", {}

    def _do_delete(self, actor, job_id, params, customer_id):
        if self.removal is None:
            return "failed", "removal_unavailable", {}
        result = self.removal.delete(actor, [customer_id], True)
        row = (result.get("results") or [{}])[0]
        if row.get("state") == "deleted":
            return "ok", "already_gone" if row.get("already_gone") else "", {"sessions_left": row.get("sessions_left", 0)}
        return "failed", "cleanup_pending", {"failed": [{"kind": f.get("kind"), "target": f.get("target"), "detail": f.get("detail")} for f in (row.get("failed") or [])][:5]}

    def _do_retry_provisioning(self, actor, job_id, params, customer_id):
        if self.provisioning is None:
            return "failed", "provisioning_unavailable", {}
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            self.directory._demand_customer(db, actor, customer, "customers.write")
            if customer.status in ("deleting", "archived", "disabled"):
                return "skipped", "customer_" + customer.status, {}
        queued = self.provisioning.request([customer_id])
        return ("ok", "", {"queued": queued}) if queued else ("skipped", "nothing_to_provision", {})

    def _do_transfer_isp(self, actor, job_id, params, customer_id):
        """Move ONE customer to the destination ISP, after every rule has been checked again against the data as it is now."""
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            if customer is None:
                return "failed", "customer_missing", {}
            dest = db.get(Reseller, params.get("reseller_id") or "")
            if dest is None or dest.status != "active":
                return "failed", "reseller_missing", {}
            access = self.directory._access(db, actor)
            if not owner_like(actor) and not access.allows("customers.transfer"):
                return "failed", "permission", {}
            if access.reseller_ids is not None and (dest.id not in access.reseller_ids or customer.reseller_id not in access.reseller_ids):
                return "failed", "out_of_scope", {}
            if access.restricted_users and customer.owner_admin_id != actor.id:
                return "failed", "out_of_scope", {}
            if customer.reseller_id == dest.id:
                return "skipped", "already_in_isp", {}
            groups = {g.id: g for g in db.scalars(select(Group)).all()}
            peers = {customer.id} if db.scalar(select(func.count()).select_from(WgPeer).where(WgPeer.customer_id == customer.id)) else set()
            panels = {customer.id} if db.scalar(select(func.count()).select_from(RasAssignment).where(RasAssignment.customer_id == customer.id, RasAssignment.sync_state != "removed")) else set()
            group_map = {k: v for k, v in (params.get("group_map") or {}).items() if isinstance(k, str) and isinstance(v, str)}
            scope = Scope(reseller_ids=access.reseller_ids)
            problem = self._transfer_problem(db, actor, customer, dest, groups, group_map, params.get("default_group_id") or None, peers, panels, reseller_protocols(db, dest.id), scope)
            if problem:
                return "failed", problem, {}
            if dest.max_customers is not None:
                held = int(db.scalar(select(func.count()).select_from(Customer).where(Customer.reseller_id == dest.id)) or 0)
                if held >= int(dest.max_customers):
                    return "failed", "destination_full", {}
            old = groups.get(customer.group_id)
            new_group = old if (old is not None and group_catalog.usable(db, old.id, dest.id)) else groups.get(group_map.get(customer.group_id) or params.get("default_group_id") or "")
            before = {"reseller_id": customer.reseller_id, "group_id": customer.group_id}
            kept = active_families(db, customer, old) if owner_like(actor) else set()
            volume_before = self.directory.volume_of(db, customer)
            customer.reseller_id = dest.id
            self._drop_exceptions(db, actor, customer)
            if new_group is not None:
                customer.group_id = new_group.id
                try:
                    self.directory.volume_guard(actor, volume_before, self.directory.volume_of(db, customer))
                except ValueError as exc:
                    db.rollback()
                    return "failed", str(exc), {}
            if kept:                                          # the Administrator/GOD move keeps every active service (item 7)
                self.directory._keep_families(db, actor, customer, groups.get(customer.group_id), kept, "kept on an ISP move by the Administrator/GOD")
            self.directory._audit(db, actor.id, "customer.transfer", "customer", customer.id,
                                  {"job": job_id, "from_isp": before["reseller_id"], "to_isp": dest.id, "from_group": before["group_id"], "to_group": customer.group_id})
            db.commit()
            return "ok", "", {"from_isp": before["reseller_id"], "to_isp": dest.id, "group_changed": before["group_id"] != customer.group_id}

    def _drop_exceptions(self, db, actor, customer) -> None:
        """An ISP exception was granted for this customer inside ITS old ISP's policy: a new ISP never authorized it, so it does not follow the customer (the Owner can grant it again)."""
        from ng.business.services import exceptions_of
        held = sorted(exceptions_of(customer))
        if held:
            customer.service_exceptions = None
            self.directory._audit(db, actor.id, "customer.service_exception.cleared", "customer", customer.id, {"reason": "isp_changed", "families": held})

    # -- bookkeeping

    def _record(self, job_id: str, customer_id: str, state: str, reason: str, detail: dict) -> None:
        with self.sessions() as db:
            now = self.clock()
            db.execute(update(CustomerBulkItem).where(CustomerBulkItem.job_id == job_id, CustomerBulkItem.customer_id == customer_id, CustomerBulkItem.state == "pending")
                       .values(state=state, reason=reason[:64], detail_json=json.dumps(detail), updated_at=now))
            counts = dict(db.execute(select(CustomerBulkItem.state, func.count()).where(CustomerBulkItem.job_id == job_id).group_by(CustomerBulkItem.state)).all())
            db.execute(update(CustomerBulkJob).where(CustomerBulkJob.id == job_id).values(
                succeeded=counts.get("ok", 0), failed=counts.get("failed", 0), skipped=counts.get("skipped", 0),
                done=counts.get("ok", 0) + counts.get("failed", 0) + counts.get("skipped", 0), updated_at=now))
            db.commit()

    def _finish(self, job_id: str, forced: str | None = None, error: str = "") -> dict:
        with self.sessions() as db:
            job = db.get(CustomerBulkJob, job_id)
            pending = int(db.scalar(select(func.count()).select_from(CustomerBulkItem).where(CustomerBulkItem.job_id == job_id, CustomerBulkItem.state == "pending")) or 0)
            if forced:
                status = forced
            elif pending:
                status = "running"
            elif job.failed == 0:
                status = "completed"
            elif job.succeeded == 0 and job.skipped == 0:
                status = "failed"
            else:
                status = "partial"
            job.status, job.error = status, error or job.error
            if status != "running":
                job.finished_at = self.clock()
                self.directory._audit(db, job.admin_id, "customer.bulk_job_finished", "customer", None,
                                      {"job": job.id, "action": job.action, "status": status, "ok": job.succeeded, "failed": job.failed, "skipped": job.skipped, "error": job.error})
            job.updated_at = self.clock()
            db.commit()
            view = self._view(db, job)
        if status in ("completed", "partial") and job.action in {"change_group", "renew"}:
            self._after(job_id)
        return view

    def _after(self, job_id: str) -> None:
        """Queue the same provider follow-up as a single group change or renewal."""
        if self.after_edit is None:
            return
        with self.sessions() as db:
            ok = list(db.scalars(select(CustomerBulkItem.customer_id).where(CustomerBulkItem.job_id == job_id, CustomerBulkItem.state == "ok")).all())
        try:
            self.after_edit(ok)
        except Exception:
            pass

    # ------------------------------------------------------------------------------------------------------------------- reading jobs

    def _owned(self, db, actor, job_id: str) -> CustomerBulkJob:
        job = db.get(CustomerBulkJob, job_id)
        if job is None or job.action not in ACTIONS or (job.admin_id != actor.id and not owner_like(actor)):
            raise ValueError("job_missing")
        return job

    def _view(self, db, job) -> dict:
        return {"id": job.id, "action": job.action, "status": job.status, "total": job.total, "done": job.done, "succeeded": job.succeeded, "failed": job.failed,
                "skipped": job.skipped, "error": job.error, "checkpoint": json.loads(job.checkpoint_json or "{}"), "admin": job.admin_name,
                "created_at": aware(job.created_at).isoformat() if job.created_at else None, "finished_at": aware(job.finished_at).isoformat() if job.finished_at else None,
                "params": _safe_params(json.loads(job.params_json or "{}"))}

    def _view_of(self, job_id: str) -> dict:
        with self.sessions() as db:
            return self._view(db, db.get(CustomerBulkJob, job_id))

    def job(self, actor, job_id: str, *, state: str | None = None, page: int = 1) -> dict:
        with self.sessions() as db:
            job = self._owned(db, actor, job_id)
            view = self._view(db, job)
            query = select(CustomerBulkItem).where(CustomerBulkItem.job_id == job_id)
            if state in ("pending", "ok", "failed", "skipped"):
                query = query.where(CustomerBulkItem.state == state)
            page = max(1, int(page or 1))
            rows = db.scalars(query.order_by(CustomerBulkItem.position).offset((page - 1) * RESULT_PAGE).limit(RESULT_PAGE)).all()
            view["items"] = [{"customer_id": r.customer_id, "username": r.username, "state": r.state, "reason": r.reason, "detail": json.loads(r.detail_json or "{}")} for r in rows]
            view["by_reason"] = _count_by([r for (r,) in db.execute(select(CustomerBulkItem.reason).where(CustomerBulkItem.job_id == job_id, CustomerBulkItem.state == "failed")).all()])
            view["page"] = page
            return view

    def list_jobs(self, actor, limit: int = 20) -> list[dict]:
        with self.sessions() as db:
            query = select(CustomerBulkJob).order_by(CustomerBulkJob.created_at.desc()).limit(min(100, max(1, int(limit))))
            if not owner_like(actor):
                query = query.where(CustomerBulkJob.admin_id == actor.id)
            return [self._view(db, j) for j in db.scalars(query).all()]

    def results_csv(self, actor, job_id: str) -> str:
        with self.sessions() as db:
            self._owned(db, actor, job_id)
            out = io.StringIO()
            out.write("﻿")
            writer = csv.writer(out)
            writer.writerow(["position", "username", "state", "reason", "detail"])
            for r in db.scalars(select(CustomerBulkItem).where(CustomerBulkItem.job_id == job_id).order_by(CustomerBulkItem.position)).all():
                writer.writerow([r.position + 1, r.username, r.state, r.reason, r.detail_json if r.detail_json != "{}" else ""])
            return out.getvalue()

    def retry_failed(self, actor, job_id: str) -> dict:
        """Put a finished job's FAILED customers back in the queue (the ones that worked or were skipped are never redone) and run it again."""
        with self.sessions() as db:
            job = self._owned(db, actor, job_id)
            if job.status in ("queued", "running"):
                raise ValueError("job_running")
            self._permit(actor, job.action)
            if job.action in DESTRUCTIVE and self.fresh is not None:
                self.fresh.require(actor)
            moved = db.execute(update(CustomerBulkItem).where(CustomerBulkItem.job_id == job_id, CustomerBulkItem.state == "failed").values(state="pending", reason="", detail_json="{}"))
            if not moved.rowcount:
                raise ValueError("nothing_to_retry")
            job.status, job.finished_at, job.error, job.updated_at = "queued", None, "", self.clock()
            self.directory._audit(db, actor.id, "customer.bulk_retry", "customer", None, {"job": job_id, "customers": moved.rowcount})
            db.commit()
        self.start(job_id)
        return self._view_of(job_id)


# ---------------------------------------------------------------------------------------------------------------------------- helpers

def _problem(customer, reason: str) -> dict:
    return {"customer_id": customer.id, "username": customer.username, "reason": reason}


def _count_by(values) -> dict:
    counts: dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def _code(exc: Exception) -> str:
    text = exc.args[0] if exc.args and isinstance(exc.args[0], str) else "error"
    return text[:64] if text.replace("_", "").replace(":", "").isalnum() else "error"


def _safe_params(params: dict) -> dict:
    """What a job records about its parameters: ids and flags only, short."""
    safe = {}
    for key, value in (params or {}).items():
        if isinstance(value, (str, int, bool)) or value is None:
            safe[key] = value if not isinstance(value, str) else value[:64]
        elif isinstance(value, dict):
            safe[key] = {str(k)[:64]: str(v)[:64] for k, v in list(value.items())[:50]}
    return safe


def _cell(value):
    if isinstance(value, (list, tuple)):
        return " ".join(str(v) for v in value)
    return "" if value is None else value
