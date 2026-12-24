"""Scheduled checks and alerts. Lifecycle jobs require an explicit execution scope."""

import json
import os
import threading
import uuid
from contextlib import contextmanager
from datetime import timedelta

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import IntegrityError

from ng.domain import concurrency
from ng.domain.admission import evaluate_customer
from ng.domain.rbac import GLOBAL_ROLES, Denied, owner_like, true_owner
from ng.models import Admin, MoneySettings, OpsAlert, OpsJob, OpsLock, OpsRun, ConcurrencyScope, Customer, Group, RasAssignment, RasEndpoint, WgPeer
from ng.ops import checks
from ng.ops.scope import FIELDS, read_scope, validate_scope
from ng.timeutil import aware, utcnow

# name -> (interval seconds, enabled by default, needs a remote switch)
JOBS = {
    "health": (60, 1, False),
    "wallet_verify": (3600, 1, False),
    "lease_sweep": (30, 1, False),
    "ras_reconcile": (900, 0, True),
    "ras_drift": (900, 0, True),
    "server_certs": (21600, 1, True),
    "egress_failover": (30, 1, True),
    "wireguard_observe": (900, 0, True),
    "wireguard_reconcile": (60, 0, True),
    "concurrency_control": (30, 0, True),    # Scoped RouterOS / Sanaei enforcement for a selected customer
    "sanaei_backup": (86400, 1, True),       # one versioned backup per reachable Sanaei panel each day (full weekly, incremental between), then retention; a duplicate run does nothing
    "ras_mgmt_monitor": (15, 1, False),
    "lifecycle": (60, 1, True),              # lock / expiry / one-type-at-a-time applied to WireGuard and panels, cleanup 3 days after expiry, WireGuard + Proxy connection history
    "presence": (60, 1, True),               # READ-ONLY: WireGuard handshakes from each router and proxy lastOnline from each Sanaei panel, for Online Users; writes nothing remote      # reads /ppp active and the IPsec peers of the routers the Owner switched monitoring on for; a no-op until then
}
JOB_MIN_INTERVAL = {"ras_mgmt_monitor": 15}


def lane_of(name: str) -> str:
    """Which scheduler thread runs a job. Jobs run one after another inside a lane, so a job that can block for a long time must not share a lane with one that is
    waited on. Seen live: `egress_failover` (remote probes, 75 s whenever a provider is unreachable) shared the thread with the router monitor, so a session's protocol
    was named only every ~3 minutes, not every 30 s. Remote-infrastructure jobs get their own lane; scoped enforcement keeps its own; the rest are local and quick."""
    if name in FIELDS:
        return "scoped"
    return "remote" if JOBS.get(name, (0, 0, False))[2] else "local"
MIN_INTERVAL = 30
MAX_INTERVAL = 86400
LOCK_SECONDS = 300
KEEP_RUNS = 200


class OpsService:
    def __init__(self, sessions, directory, ras=None, wireguard=None, clock=utcnow, interim_seconds=120,
                 setup=None, radius=None):
        self.setup = setup
        self.provisioning = None                         # the durable follow-up queue (WireGuard peer + panel account), set by the app
        self.management = None                           # the MikroTik management service, set by the app
        self.radius = radius
        self.sessions = sessions
        self.directory = directory
        self.ras = ras
        self.wireguard = wireguard
        self.clock = clock
        self.interim_seconds = interim_seconds
        self.holder = f"{os.getpid()}-{uuid.uuid4().hex[:8]}"
        self.ensure_jobs()

    # -- administration

    def ensure_jobs(self) -> None:
        with self.sessions() as db:
            present = set(db.scalars(select(OpsJob.name)).all())
        for name, (interval, enabled, _remote) in JOBS.items():
            if name in present:
                continue
            try:
                with self.sessions() as db:                      # one row per transaction: workers starting together may both add the same job, and the loser just moves on
                    db.add(OpsJob(name=name, enabled=enabled, interval_seconds=interval))
                    db.commit()
            except IntegrityError:
                pass

    def status(self, actor) -> dict:
        self._gate(actor, "ops.read")
        with self.sessions() as db:
            jobs = [self._job_view(row) for row in db.scalars(select(OpsJob).order_by(OpsJob.name)).all()]
            open_rows = db.scalars(select(OpsAlert).where(OpsAlert.state == "open")).all()
            runs = db.scalars(select(OpsRun).order_by(OpsRun.started_at.desc()).limit(10)).all()
            return {
                "jobs": jobs,
                "alerts": {
                    "open": len(open_rows),
                    "critical": sum(1 for row in open_rows if row.severity == "critical"),
                    "unacknowledged": sum(1 for row in open_rows if row.acknowledged_at is None),
                },
                "runs": [_run_view(row) for row in runs],
            }

    def alerts(self, actor, state: str = "open", limit: int = 200) -> list[dict]:
        self._gate(actor, "ops.read")
        if state not in {"open", "resolved", "all"}:
            raise ValueError("ops_state")
        query = select(OpsAlert).order_by(OpsAlert.last_seen_at.desc()).limit(max(1, min(limit, 500)))
        if state != "all":
            query = query.where(OpsAlert.state == state)
        with self.sessions() as db:
            return [_alert_view(row) for row in db.scalars(query).all()]

    def acknowledge(self, actor, alert_id: str) -> dict:
        self._gate(actor, "ops.write")
        with self.sessions() as db:
            row = db.get(OpsAlert, alert_id)
            if row is None:
                raise ValueError("ops_alert_missing")
            if row.acknowledged_at is None:
                row.acknowledged_at = self.clock()
                row.acknowledged_by = actor.id
                self.directory._audit(db, actor.id, "ops.alert_ack", "ops_alert", row.id, {"kind": row.kind})
            db.commit()
            return _alert_view(row)

    def configure(self, actor, name: str, enabled: bool | None = None, interval_seconds: int | None = None, scope=None) -> dict:
        self._gate(actor, "ops.write")
        if name not in JOBS:
            raise ValueError("ops_job_unknown")
        if interval_seconds is not None and not JOB_MIN_INTERVAL.get(name, MIN_INTERVAL) <= int(interval_seconds) <= MAX_INTERVAL:
            raise ValueError("ops_interval")
        if name in FIELDS:
            self._scope_owner(actor)
            with self._scoped_guard() as acquired:
                if not acquired:
                    raise ValueError("execution_scope_busy")
                return self._configure(actor, name, enabled, interval_seconds, scope)
        if scope is not None:
            raise ValueError("execution_scope_unsupported")
        return self._configure(actor, name, enabled, interval_seconds, scope)

    def _configure(self, actor, name, enabled, interval_seconds, scope):
        with self.sessions() as db:
            row = db.get(OpsJob, name)
            if name in FIELDS:
                selected = read_scope(row) if scope is None else scope
                if (scope is not None and selected) or (bool(row.enabled) if enabled is None else enabled):
                    selected, _ = validate_scope(db, name, selected)
                if name == "concurrency_control" and "router_ids" in selected and (interval_seconds or row.interval_seconds) > 30:
                    raise ValueError("isolated_xray_interval_required")
                row.scope_json = json.dumps(selected)
            if enabled is not None:
                row.enabled = 1 if enabled else 0
            if interval_seconds is not None:
                row.interval_seconds = int(interval_seconds)
            self.directory._audit(db, actor.id, "ops.job_configure", "ops_job", name, {
                "enabled": bool(row.enabled), "interval_seconds": row.interval_seconds, "scope": read_scope(row)})
            db.commit()
            return self._job_view(row)

    @staticmethod
    def _scope_owner(actor):
        if not owner_like(actor):
            raise Denied("owner_only")

    def scope_preview(self, actor, name: str, scope: dict) -> dict:
        self._scope_owner(actor)
        if name not in FIELDS:
            raise ValueError("execution_scope_unsupported")
        with self.sessions() as db:
            scope, pairs = validate_scope(db, name, scope)
            effects = []
            current = None
            if name == "concurrency_control" and "router_ids" in scope:
                router, peer = scope["router_ids"][0], scope["peer_ids"][0]
                desired, reason = self.wireguard._want_why(db, db.get(WgPeer, peer), preview_scope=scope)
                effects.append({"endpoint_id": router, "subject_id": peer, "wanted_enabled": desired, "reason": reason})
                customer = db.get(Customer, scope["customer_ids"][0])
                decision = evaluate_customer(db, customer, db.get(Group, customer.group_id), self.clock(),
                                             check_online_cap=False, check_protocol=False, check_usage_unverified=False)
                current = concurrency.current(db, customer.id, decision.session_cap, self.clock())
            for endpoint, subject in pairs:
                if name.startswith("wireguard_"):
                    desired, reason = self.wireguard._want_why(db, db.get(WgPeer, subject))
                else:
                    customer = db.get(Customer, subject)
                    group = db.get(Group, customer.group_id)
                    assignments = db.scalars(select(RasAssignment).where(RasAssignment.endpoint_id == endpoint,
                        RasAssignment.customer_id == subject, RasAssignment.sync_state != "removed")).all()
                    for assignment in assignments:
                        desired, _, reason = self.ras.desired_state_why(db, customer, group, assignment,
                            preview_scope=scope if name == "concurrency_control" else None)
                        effects.append({"endpoint_id": endpoint, "subject_id": subject, "assignment_id": assignment.id,
                                        "wanted_enabled": desired, "reason": reason})
                    continue
                effects.append({"endpoint_id": endpoint, "subject_id": subject, "wanted_enabled": desired, "reason": reason})
            result = {"read_only": True, "scope": scope, "effects": effects,
                      "writes_remote": name in {"ras_reconcile", "wireguard_reconcile", "concurrency_control"}}
            if current is not None:
                result["connections"] = current
            return result

    def run_now(self, actor, name: str) -> dict:
        self._gate(actor, "ops.write")
        if name not in JOBS:
            raise ValueError("ops_job_unknown")
        if name in FIELDS:
            self._scope_owner(actor)
        return self.run_job(name, trigger="manual")

    # -- scheduling

    def tick(self, *, scoped: bool | None = None, lane: str | None = None) -> list[str]:
        """Run every enabled job that is due (all of them, or only one lane's). Safe to call from several processes."""
        now = self.clock()
        with self.sessions() as db:
            due = [(row.name, aware(row.last_started_at), row.interval_seconds)
                   for row in db.scalars(select(OpsJob).where(OpsJob.enabled == 1)).all()]
        ran = []
        for name, started, interval in sorted(due):
            if scoped is not None and (name in FIELDS) != scoped:
                continue
            if lane is not None and lane_of(name) != lane:
                continue
            if started is not None and (now - started).total_seconds() < interval:
                continue
            if self.run_job(name, trigger="schedule", only_if_due=True)["status"] not in {"busy", "not_due"}:
                ran.append(name)
        return ran

    def start_background(self, tick_seconds: float = 15.0):
        stop = threading.Event()

        def poll(lane, every):
            while not stop.wait(every):
                try:
                    self.tick(lane=lane)
                except Exception:   # a failing tick must never take the API down; the next tick retries
                    pass

        def loop():
            others = [threading.Thread(target=poll, args=(lane, tick_seconds), name=f"ops-{lane}-scheduler", daemon=True) for lane in ("scoped", "remote")]
            for thread in others:
                thread.start()
            try:
                poll("local", min(tick_seconds, 5.0))        # the quick local jobs (router monitor, lease sweep, health) are looked at often: a 15 s job is not held to a 30 s beat
            finally:
                for thread in others:
                    thread.join(timeout=tick_seconds)

        thread = threading.Thread(target=loop, name="ops-scheduler", daemon=True)
        thread.start()
        return stop, thread

    def run_job(self, name: str, trigger: str = "schedule", *, only_if_due: bool = False) -> dict:
        if name in FIELDS:
            with self._scoped_guard() as acquired:
                if not acquired:
                    return {"job": name, "status": "busy", "detail": {}}
                return self._run_guarded(name, trigger, only_if_due)
        lock = "job:" + name
        lease = self._acquire(lock)
        if lease is None:
            return {"job": name, "status": "busy", "detail": {}}
        try:
            return self._run_guarded(name, trigger, only_if_due)
        finally:
            self._release(lock, lease)

    @contextmanager
    def _scoped_guard(self):
        engine = self.sessions.kw["bind"]
        if engine.dialect.name == "postgresql":
            # A transaction advisory lock remains held for the whole remote run and releases if the worker dies.
            with engine.begin() as connection:
                yield connection.execute(text("SELECT pg_try_advisory_xact_lock(1670405744, 58)")).scalar_one()
            return
        lock = "job:scoped_enforcement"
        lease = self._acquire(lock)
        try:
            yield lease is not None
        finally:
            if lease is not None:
                self._release(lock, lease)

    def _run_guarded(self, name, trigger, only_if_due):
        started = self.clock()
        run_id = uuid.uuid4().hex
        with self.sessions() as db:
            job = db.get(OpsJob, name)
            previous = aware(job.last_started_at)
            if not job.enabled and (name in FIELDS or only_if_due):
                return {"job": name, "status": "not_due", "detail": {}}
            if only_if_due and previous and (started - previous).total_seconds() < job.interval_seconds:
                return {"job": name, "status": "not_due", "detail": {}}
            scope = read_scope(job) if name in FIELDS else None
            if scope is not None:
                db.execute(update(OpsRun).where(OpsRun.job == name, OpsRun.status == "running")
                           .values(status="error", finished_at=started, detail=json.dumps({"error": "interrupted"})))
            db.add(OpsRun(id=run_id, job=name, trigger=trigger, started_at=started, status="running"))
            job.last_started_at = started
            db.commit()
        try:
            if scope is None:
                status, detail = getattr(self, "_job_" + name)()
            else:
                status, detail = self._scoped_run(name, scope)
        except Exception as exc:   # recorded on the run; the exception text may hold remote data, so keep the class only
            status, detail = "error", {"error": exc.__class__.__name__}
        if scope is not None:
            detail["scope"] = scope
        finished = self.clock()
        with self.sessions() as db:
            run = db.get(OpsRun, run_id)
            run.finished_at, run.status, run.detail = finished, status, json.dumps(detail)
            job = db.get(OpsJob, name)
            job.last_finished_at, job.last_status, job.last_detail = finished, status, json.dumps(detail)
            keep = select(OpsRun.id).where(OpsRun.job == name).order_by(OpsRun.started_at.desc()).limit(KEEP_RUNS)
            db.execute(delete(OpsRun).where(OpsRun.job == name, OpsRun.id.not_in(keep)))
            db.commit()
        return {"job": name, "status": status, "detail": detail}
    # -- jobs

    def _job_health(self):
        now = self.clock()
        with self.sessions() as db:
            findings = checks.collect(db, now, self.interim_seconds)
            counts = self._sync_alerts(db, findings, now)
            db.commit()
        return "ok", {"findings": len(findings), **counts}

    def _job_sanaei_backup(self):
        if getattr(self, "sanaei", None) is None:
            return "skipped", {"detail": "not_configured"}
        out = self.sanaei.daily(self.clock())
        return ("error" if out["failed"] and not out["taken"] else "ok"), out

    def _job_lease_sweep(self):
        """Local only: close the leases no Accounting-Start ever confirmed (see ng.sessions.engine). Runs without any administrator action."""
        if self.radius is None or not self.radius.lease_ttl:
            return "skipped", {"detail": "lease_expiry_off"}
        total = 0
        for _round in range(20):                        # a backlog is worked off in batches; the next tick continues
            closed = self.radius.expire_stale_leases(limit=200)
            total += closed
            if closed < 200:
                break
        return "ok", {"expired": total, "ttl_seconds": int(self.radius.lease_ttl.total_seconds())}

    def _job_wallet_verify(self):
        """Local only: compare every wallet with its ledger once the Owner has chosen a currency."""
        with self.sessions() as db:
            settings = db.get(MoneySettings, "default")
            if settings is None or not settings.currency:
                return "skipped", {"detail": "money_not_configured"}
            findings = checks.wallet_findings(db)
            counts = self._sync_alerts(db, findings, self.clock(), kinds=checks.WALLET_KINDS)
            db.commit()
        return "ok", {"findings": len(findings), **counts}

    def _job_lifecycle(self):
        owner = self._system_actor()
        if owner is None:
            return "error", {"error": "no_active_owner"}
        from ng.ops.lifecycle import Lifecycle
        report = Lifecycle(self).run(owner)
        return ("error" if report["failures"] else "ok"), report

    def _job_presence(self):
        """Who is on WireGuard and on a proxy right now: one read of each WireGuard router and one inbound list of each Sanaei panel. Nothing is changed on any of them."""
        owner = self._system_actor()
        if owner is None:
            return "error", {"error": "no_active_owner"}
        detail = {"routers": 0, "router_failures": 0, "panels": 0, "proxy_read": 0, "panel_failures": []}
        if self.wireguard is not None:
            from ng.models import WgServer
            with self.sessions() as db:
                servers = db.scalars(select(WgServer.id)).all()
            for server_id in servers:
                try:
                    self.wireguard.observe(owner, server_id)
                    detail["routers"] += 1
                except Exception:   # one unreachable router must not hide the others
                    detail["router_failures"] += 1
        if self.ras is not None:
            proxy = self.ras.proxy_presence()
            detail.update(panels=proxy["panels"], proxy_read=proxy["read"], panel_failures=proxy["failed"])
        return ("error" if detail["router_failures"] or detail["panel_failures"] else "ok"), detail

    def _job_ras_mgmt_monitor(self):
        """The router-side view (/ppp active over the MikroTik API-SSL) names the protocol of sessions that already exist. It never opens or closes a session: RADIUS
        accounting stays the authority. A router that is down is recorded as that router's health and nothing else."""
        if self.management is None:
            return "skipped", {"detail": "not_configured"}
        summary = self.management.poll_all()
        if not summary["routers"]:
            return "skipped", {"detail": "no_router_monitored"}
        return "ok", summary

    def _scoped_run(self, name, scope):
        if not scope:
            return "skipped", {"detail": "execution_scope_required"}
        owner = self._system_actor()
        if owner is None:
            return "error", {"error": "no_active_owner"}
        try:
            with self.sessions() as db:
                scope, pairs = validate_scope(db, name, scope)
                if name == "concurrency_control":
                    settings = concurrency.load(db)
                    if settings.mode != "enforce" or settings.peer_control != "on" or settings.scope != "selected":
                        return "skipped", {"detail": "selected_peer_control_required"}
                    if any(db.get(ConcurrencyScope, ident) is None for ident in scope["customer_ids"]):
                        raise ValueError("execution_scope_outside_concurrency_selection")
                if "panel_ids" in scope and (self.ras is None or any(
                    not self.ras.contactable(db.get(RasEndpoint, ident)) for ident in scope["panel_ids"])):
                    return "skipped", {"detail": "panel_not_contactable"}
        except ValueError as exc:
            return "error", {"error": str(exc)}
        if name.startswith("wireguard_"):
            if self.wireguard is None:
                return "skipped", {"detail": "not_configured"}
            result = self._scoped_wireguard(owner, name, scope["router_ids"], pairs)
        elif name == "ras_drift":
            result = self._scoped_drift(owner, scope["panel_ids"])
        elif name == "concurrency_control" and "router_ids" in scope:
            if self.wireguard is None:
                return "skipped", {"detail": "not_configured"}
            result = self._scoped_concurrency(owner, scope)
        else:
            result = self._scoped_proxy(owner, name, pairs)
        status = "error" if result["failures"] else "ok"
        self._audit_job(owner, name, {**result, "scope": scope, "result": status})
        return status, result

    def _scoped_wireguard(self, owner, name, routers, pairs):
        result = {"ok": 0, "drift": 0, "failures": []}
        for router in routers:
            try:
                report = self.wireguard.scoped_run(owner, router, [peer for target, peer in pairs if target == router],
                                                   reconcile=name == "wireguard_reconcile")
                result["ok"] += 1
                result["drift"] += report["drift"]
            except ValueError as exc:
                result["failures"].append({"endpoint_id": router, "error": _remote_reason(str(exc))})
        return result

    def _scoped_proxy(self, owner, name, pairs):
        result = {"ok": 0, "changed": 0, "failures": []}
        for panel, customer in pairs:
            action = self.ras.tick_customer if name == "concurrency_control" else self.ras.sync_endpoint
            outcome = action(owner, panel, customer, scoped=True)
            if outcome.get("ok"):
                result["ok"] += 1
                result["changed"] += len(outcome.get("changed", []))
            else:
                result["failures"].append({"endpoint_id": panel, "customer_id": customer,
                                           "error": _remote_reason(outcome.get("detail", ""))})
        return result

    def _scoped_concurrency(self, owner, scope):
        router, peer = scope["router_ids"][0], scope["peer_ids"][0]
        panel, customer = scope["panel_ids"][0], scope["customer_ids"][0]
        result = {"ok": 0, "changed": 0, "failures": []}
        endpoint = router
        try:
            self.wireguard.scoped_run(owner, router, [peer], reconcile=False, require_owned_peer=True)
            endpoint = panel
            # This reads the selected client and commits its current evidence before the peer is evaluated.
            proxy = self.ras.tick_isolated_xray(owner, panel, customer)
            if not proxy.get("ok"):
                raise ValueError(proxy.get("detail", ""))
            result["changed"] = len(proxy["changed"])
            result["ok"] += 1
            endpoint = router
            wg = self.wireguard.enforce_capacity(owner, router, peer, customer)
            result["wireguard"] = wg
            result["changed"] += int(wg["changed"])
            result["ok"] += 1
        except ValueError as exc:
            result["failures"].append({"endpoint_id": endpoint, "customer_id": customer, "error": _remote_reason(str(exc))})
        return result

    def _scoped_drift(self, owner, panels):
        result = {"checked": 0, "drifting": 0, "failures": []}
        findings, checked = [], set()
        for ident in panels:
            report = self.ras.drift(owner, ident)
            if not report.get("ok"):
                result["failures"].append({"endpoint_id": ident, "error": _remote_reason(report.get("detail", ""))})
                continue
            result["checked"] += 1
            checked.add(ident)
            if report["drift"]:
                result["drifting"] += 1
                findings.append(checks.Finding("ras_drift", "ras_endpoint", ident, "warning",
                    f"{len(report['missing'])} missing, {len(report['mismatched'])} different, {len(report['orphans'])} unknown on the panel."))
        if checked:
            with self.sessions() as db:
                self._sync_alerts(db, findings, self.clock(), kinds=("ras_drift",), scope=checked)
                db.commit()
        return result

    def _job_server_certs(self):
        """Read each server's certificate and its renewal wiring again; the health job alerts on what this finds."""
        if self.setup is None or self.ras is None:
            return "skipped", {"detail": "not_configured"}
        owner = self._system_actor()
        if owner is None:
            return "error", {"error": "no_active_owner"}
        result = self.setup.refresh_certificates(owner)
        if result["checked"] or result["failed"]:
            self._audit_job(owner, "server_certs", result)
        return ("error" if result["failed"] else ("ok" if result["checked"] else "skipped")), result

    def _job_egress_failover(self):
        """Keep each group-managed route on the first ready tunnel of its list (never direct); nothing to do when no group has tunnels."""
        if self.setup is None or self.ras is None:
            return "skipped", {"detail": "not_configured"}
        owner = self._system_actor()
        if owner is None:
            return "error", {"error": "no_active_owner"}
        result = self.setup.egress_failover(owner)
        if not result["routes"] and not result.get("policies"):
            return "skipped", {"detail": "no_managed_routes"}
        if result["switched"]:
            self._audit_job(owner, "egress_failover", result)
        return ("error" if result.get("errors") else "ok"), result

    # -- helpers

    def _gate(self, actor, permission: str) -> None:
        self.directory._require(actor, permission)
        if actor.role not in GLOBAL_ROLES:
            raise Denied("permission")   # alerts name every ISP's equipment, so they are not scoped per ISP

    def _system_actor(self):
        with self.sessions() as db:
            owner = db.scalar(select(Admin).where(Admin.role == "owner", Admin.status == "active")
                              .order_by(Admin.created_at))
            if owner is not None:
                db.expunge(owner)
            return owner

    def _audit_job(self, owner, name: str, detail: dict) -> None:
        with self.sessions() as db:
            self.directory._audit(db, owner.id, "ops." + name, "ops_job", name, {**detail, "channel": "scheduler"})
            db.commit()

    def _sync_alerts(self, db, findings, now, kinds=checks.KINDS, scope=None) -> dict:
        """Open, refresh, and resolve alerts of `kinds`. With `scope`, only subjects in it can be resolved."""
        existing = {(row.kind, row.subject_type, row.subject_id): row
                    for row in db.scalars(select(OpsAlert).where(OpsAlert.kind.in_(kinds))).all()}
        opened = resolved = 0
        seen = set()
        for item in findings:
            key = (item.kind, item.subject_type, item.subject_id)
            seen.add(key)
            row = existing.get(key)
            if row is None:
                db.add(OpsAlert(id=uuid.uuid4().hex, kind=item.kind, subject_type=item.subject_type,
                                subject_id=item.subject_id, severity=item.severity, state="open",
                                message=item.message[:240], occurrences=1, first_seen_at=now, last_seen_at=now))
                opened += 1
                continue
            if row.state == "resolved":
                row.state, row.resolved_at, row.first_seen_at, row.occurrences = "open", None, now, 0
                row.acknowledged_at, row.acknowledged_by, row.notified_at = None, None, None
                opened += 1
            row.severity, row.message, row.last_seen_at = item.severity, item.message[:240], now
            row.occurrences += 1
        for key, row in existing.items():
            if row.state == "open" and key not in seen and (scope is None or key[2] in scope):
                row.state, row.resolved_at = "resolved", now
                resolved += 1
        return {"opened": opened, "resolved": resolved}

    def _acquire(self, name: str) -> str | None:
        now = self.clock()
        expires = now + timedelta(seconds=LOCK_SECONDS)
        lease = f"{self.holder}-{uuid.uuid4().hex}"
        with self.sessions() as db:
            taken = db.execute(update(OpsLock).where(
                OpsLock.name == name, OpsLock.expires_at <= now
            ).values(holder=lease, expires_at=expires)).rowcount
            if taken == 1:
                db.commit()
                return lease
            exists = db.scalar(select(func.count()).select_from(OpsLock).where(OpsLock.name == name))
            if exists:
                return None
            try:
                db.add(OpsLock(name=name, holder=lease, expires_at=expires))
                db.commit()
                return lease
            except IntegrityError:
                db.rollback()
                return None

    def _release(self, name: str, lease: str) -> None:
        with self.sessions() as db:
            db.execute(update(OpsLock).where(OpsLock.name == name, OpsLock.holder == lease)
                       .values(expires_at=self.clock() - timedelta(seconds=1)))
            db.commit()

    def _job_view(self, row: OpsJob) -> dict:
        remote = JOBS[row.name][2]
        try:
            detail = json.loads(row.last_detail or "{}")
        except ValueError:
            detail = {}
        return {
            "name": row.name, "enabled": bool(row.enabled), "interval_seconds": row.interval_seconds,
            "remote": remote,
            "scope": read_scope(row), "scope_fields": list(FIELDS.get(row.name, ())),
            "last_started_at": _iso(row.last_started_at), "last_finished_at": _iso(row.last_finished_at),
            "last_status": row.last_status, "last_detail": detail,
        }


def _remote_reason(code):
    # Provider error messages can include credentials or subscription links.
    allowed = {"isolated_xray_not_configured", "isolated_xray_ownership_mismatch", "isolated_xray_unreachable",
               "isolated_xray_operation_failed", "panel_not_contactable", "provider_unreachable", "router_unreachable", "panel_presence_unavailable", "panel_unreachable", "panel_rejected", "partial",
               "execution_scope_invalid_target", "execution_scope_unbound", "execution_scope_unsupported_assignment",
               "not_configured", "ras_missing", "write_not_approved", "wireguard_readback_mismatch",
               "scoped_interface_mismatch", "scoped_gateway_mismatch", "scoped_address_outside_pool",
               "remote_ownership_mismatch", "scoped_peer_ownership_mismatch", "scoped_peer_collision", "scoped_route_ownership_mismatch", "scoped_route_collision"}
    return code if isinstance(code, str) and code in allowed else "remote_operation_failed"


def _iso(value):
    return aware(value).isoformat() if value else None


def _run_view(row: OpsRun) -> dict:
    result = {"id": row.id, "job": row.job, "trigger": row.trigger, "status": row.status,
              "started_at": _iso(row.started_at), "finished_at": _iso(row.finished_at)}
    if row.job in FIELDS:
        result["detail"] = json.loads(row.detail or "{}")
    return result


def _alert_view(row: OpsAlert) -> dict:
    return {
        "id": row.id, "kind": row.kind, "subject_type": row.subject_type, "subject_id": row.subject_id,
        "severity": row.severity, "state": row.state, "message": row.message, "occurrences": row.occurrences,
        "first_seen_at": _iso(row.first_seen_at), "last_seen_at": _iso(row.last_seen_at),
        "resolved_at": _iso(row.resolved_at), "acknowledged": row.acknowledged_at is not None,
        "acknowledged_at": _iso(row.acknowledged_at),
    }
