"""Scheduled health checks, alerts, and gated remote reconciliation. Panels and routers are fakes."""
import json
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from ng.api.app import create_app
from ng.models import Admin, AuditEvent, BackupSchedule, Customer, Nas, OpsAlert, OpsJob, OpsRun, RadiusSession, RasAssignment, RasEndpoint, WgServer
from ng.ops import service as ops_module
from ng.timeutil import utcnow


class Clock:
    def __init__(self):
        self.now = utcnow()

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


def build(monkeypatch=None):
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    return app, http, {"Authorization": "Bearer " + token}


def ops(app, clock=None, **kw):
    service = ops_module.OpsService(app.state.sessions, app.state.directory, app.state.ras, app.state.wireguard,
                                    clock=clock or utcnow, **kw)
    return service


def open_alerts(app):
    with app.state.sessions() as db:
        return {(row.kind, row.subject_id): row for row in db.scalars(select(OpsAlert).where(OpsAlert.state == "open")).all()}


def seed_customer(http, auth):
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "Lab", "max_session_cap": 4, "allowed_protocols": ["sstp", "vless"]}).json()["id"]
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller, "name": "Lab", "session_cap": 1, "protocols": ["sstp", "vless"]}).json()["id"]
    return http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller, "group_id": group, "username": "alice", "password": "1"}).json()


def test_defaults_only_the_local_health_job_is_on():
    app, http, auth = build()
    jobs = {job["name"]: job for job in http.get("/api/ops/status", headers=auth).json()["jobs"]}
    assert jobs["health"]["enabled"] is True and jobs["health"]["remote"] is False
    assert jobs["ras_reconcile"]["enabled"] is False and jobs["ras_reconcile"]["remote"] is True
    assert jobs["wireguard_observe"]["enabled"] is False


def test_health_job_opens_updates_and_resolves_alerts():
    app, http, auth = build()
    clock = Clock()
    service = ops(app, clock)
    with app.state.sessions() as db:
        db.add(BackupSchedule(id="default", enabled=1, interval_hours=24, retention=14,
                              last_completed_at=clock.now - timedelta(hours=60), last_error="OSError"))
        db.add(RasEndpoint(id="e1", kind="sanaei", name="alpha", endpoint="", status="unverified",
                           last_error="provider_unreachable", qualification="unverified"))
        db.add(WgServer(id="w1", name="wg1", ssh_target="x", endpoint="x", interface_name="wg0", listen_port=1,
                        marker="m", status="unreachable", last_error="ssh_timeout"))
        db.commit()
    result = service.run_job("health")
    assert result["status"] == "ok" and result["detail"]["opened"] == 4
    found = open_alerts(app)
    assert {kind for kind, _ in found} == {"backup_failed", "backup_stale", "ras_endpoint_error", "wireguard_error"}
    assert found[("wireguard_error", "w1")].severity == "critical"
    assert found[("backup_failed", "schedule")].severity == "critical"
    service.run_job("health")
    with app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(OpsAlert)) == 4     # same rows, not new ones
        assert db.get(BackupSchedule, "default") is not None
    with app.state.sessions() as db:
        db.get(RasEndpoint, "e1").last_error = ""
        db.commit()
    result = service.run_job("health")
    assert result["detail"]["resolved"] == 1 and ("ras_endpoint_error", "e1") not in open_alerts(app)
    with app.state.sessions() as db:
        db.get(RasEndpoint, "e1").last_error = "provider_unreachable"
        db.commit()
    service.run_job("health")
    assert open_alerts(app)[("ras_endpoint_error", "e1")].occurrences == 1       # reopened, counted afresh


def test_a_panel_whose_last_contact_failed_is_an_endpoint_fault():
    app, http, auth = build()
    with app.state.sessions() as db:
        db.add(RasEndpoint(id="e1", kind="sanaei", name="alpha", endpoint="", status="unverified",
                           last_error="provider_unreachable", qualification="unverified"))
        db.commit()
    ops(app).run_job("health")
    assert ("ras_endpoint_error", "e1") in open_alerts(app)                     # without the old switch there is no excuse that hides a real fault


def test_silent_sessions_raise_one_alert_per_router():
    app, http, auth = build()
    clock = Clock()
    with app.state.sessions() as db:
        db.add(Nas(id="n1", name="edge-1", status="active", radius_source_address="10.0.0.1",
                   management_address="10.0.0.1", secret_ref="x"))
        for index, age in enumerate((3600, 4000, 5)):
            db.add(RadiusSession(id=f"s{index}", customer_id=None, nas_id="n1", boot_id=1, attempt_key=f"k{index}",
                                 state="open", last_event_at=clock.now - timedelta(seconds=age)))
        db.commit()
    ops(app, clock).run_job("health")
    alert = open_alerts(app)[("nas_sessions_silent", "n1")]
    assert "edge-1: 2 sessions" in alert.message


def test_ack_stays_open_until_the_condition_clears(monkeypatch):
    app, http, auth = build(monkeypatch)
    with app.state.sessions() as db:
        db.add(RasEndpoint(id="e1", kind="sanaei", name="alpha", endpoint="", status="unverified",
                           last_error="provider_unreachable", qualification="unverified"))
        db.commit()
    ops(app).run_job("health")
    alert = http.get("/api/ops/alerts", headers=auth).json()["items"][0]
    acked = http.post("/api/ops/alerts/" + alert["id"] + "/ack", headers=auth).json()
    assert acked["acknowledged"] is True and acked["state"] == "open"
    status = http.get("/api/ops/status", headers=auth).json()["alerts"]
    assert status == {"open": 1, "critical": 0, "unacknowledged": 0}
    with app.state.sessions() as db:
        actions = [row.action for row in db.scalars(select(AuditEvent)).all()]
    assert "ops.alert_ack" in actions


def test_health_runs_do_not_fill_the_audit_log():
    app, http, auth = build()
    service = ops(app)
    with app.state.sessions() as db:
        before = db.scalar(select(func.count()).select_from(AuditEvent))
    for _ in range(5):
        service.run_job("health")
    with app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(AuditEvent)) == before


def test_run_history_is_pruned(monkeypatch):
    app, http, auth = build()
    monkeypatch.setattr(ops_module, "KEEP_RUNS", 3)
    service = ops(app)
    for _ in range(6):
        service.run_job("health")
    with app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(OpsRun)) == 3


def test_tick_runs_only_enabled_due_jobs():
    app, http, auth = build()
    clock = Clock()
    service = ops(app, clock)
    assert service.tick() == ["egress_failover", "health", "lease_sweep", "lifecycle", "presence", "ras_mgmt_monitor", "sanaei_backup", "server_certs", "wallet_verify"]      # the wallet check skips itself without a currency, the others without servers
    assert service.tick() == []                      # not due yet
    clock.advance(seconds=61)
    assert service.tick() == ["egress_failover", "health", "lease_sweep", "lifecycle", "presence", "ras_mgmt_monitor"]      # the wallet check runs hourly; the failover pass, the lease sweep and the router monitor every 30 s
    for job in ("health", "egress_failover", "lease_sweep", "lifecycle", "presence", "ras_mgmt_monitor"):
        http.post(f"/api/ops/jobs/{job}", headers=auth, json={"enabled": False})
    clock.advance(seconds=120)
    assert service.tick() == []


def test_two_runners_never_run_the_same_job_together():
    app, http, auth = build()
    clock = Clock()
    first, second = ops(app, clock), ops(app, clock)
    assert first.holder != second.holder
    lease = first._acquire("job:health")
    assert lease is not None
    assert first.run_job("health")["status"] == "busy"   # a manual request and the scheduler can share one runner
    assert second.run_job("health")["status"] == "busy"
    first._release("job:health", lease)
    assert second.run_job("health")["status"] == "ok"

    abandoned = first._acquire("job:health")
    assert abandoned is not None
    clock.advance(seconds=ops_module.LOCK_SECONDS + 1)
    replacement = first._acquire("job:health")
    assert replacement and replacement != abandoned
    first._release("job:health", abandoned)
    assert second.run_job("health")["status"] == "busy"  # an old execution cannot release its successor's lease
    first._release("job:health", replacement)


def test_a_runner_with_a_stale_due_list_does_not_run_the_job_again():
    app, _, _ = build()
    clock = Clock()
    first, restarted = ops(app, clock), ops(app, clock)
    assert first.run_job("health", only_if_due=True)["status"] == "ok"
    assert restarted.run_job("health", only_if_due=True)["status"] == "not_due"
    with app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(OpsRun)) == 1
    clock.advance(seconds=61)
    assert restarted.run_job("health", only_if_due=True)["status"] == "ok"


def test_a_crashing_job_is_recorded_and_does_not_stop_the_scheduler(monkeypatch):
    app, http, auth = build()
    service = ops(app)

    def boom():
        raise RuntimeError("secret-looking text from a remote")

    monkeypatch.setattr(service, "_job_health", boom)
    result = service.run_job("health")
    assert result == {"job": "health", "status": "error", "detail": {"error": "RuntimeError"}}
    assert "secret-looking" not in json.dumps(http.get("/api/ops/status", headers=auth).json())
    service.tick()                                    # does not raise


def _scope_panel(http, auth, customer_id):
    ident = http.post("/api/ras", headers=auth, json={
        "kind": "sanaei", "name": "alpha", "endpoint": "https://alpha.example",
        "username": "panel", "password": "panel-secret"}).json()["id"]
    http.post("/api/ras/endpoint/" + ident + "/assignments", headers=auth,
              json={"customer_id": customer_id, "protocol": "vless", "inbound_ref": "1"})
    return {"panel_ids": [ident], "customer_ids": [customer_id]}


def test_remote_reconcile_needs_no_global_switch_and_skips_only_a_panel_that_cannot_be_reached(monkeypatch):
    app, http, auth = build(monkeypatch)
    scope = _scope_panel(http, auth, seed_customer(http, auth)["id"])
    app.state.ras.transport_for = None
    configured = http.post("/api/ops/jobs/ras_reconcile", headers=auth, json={"enabled": True, "scope": scope})
    assert configured.status_code == 200
    calls = []
    monkeypatch.setattr(app.state.ras, "sync_endpoint", lambda actor, panel, subject, *, scoped: calls.append(panel) or {"ok": True})
    assert ops(app).run_job("ras_reconcile")["status"] == "ok" and calls == scope["panel_ids"]           # no switch to turn on first
    monkeypatch.setattr(app.state.ras, "contactable", lambda _: False)
    result = ops(app).run_job("ras_reconcile")
    assert result["status"] == "skipped" and result["detail"] == {"detail": "panel_not_contactable", "scope": scope}


def test_remote_reconcile_syncs_only_selected_targets_and_audits_failure(monkeypatch):
    app, http, auth = build(monkeypatch)
    scope = _scope_panel(http, auth, seed_customer(http, auth)["id"])
    ident, customer = scope["panel_ids"][0], scope["customer_ids"][0]
    with app.state.sessions() as db:
        db.add(RasEndpoint(id="unrelated", kind="sanaei", name="unrelated", endpoint="", credential_ref="ref"))
        db.commit()
    calls = []
    app.state.ras.transport_for = lambda endpoint: pytest.fail("A preview must not contact a panel")
    preview = http.post("/api/ops/jobs/ras_reconcile/preview", headers=auth, json={"scope": scope})
    assert preview.status_code == 200 and preview.json()["read_only"]
    assert preview.json()["effects"][0]["subject_id"] == customer
    saved = http.post("/api/ops/jobs/ras_reconcile", headers=auth, json={"scope": scope})
    assert saved.status_code == 200 and saved.json()["scope"] == scope
    monkeypatch.setattr(app.state.ras, "contactable", lambda _: True)
    def sync(actor, panel, subject, *, scoped):
        calls.append((panel, subject, scoped))
        return {"ok": len(calls) != 2, "detail": "provider_unreachable"}
    monkeypatch.setattr(app.state.ras, "sync_endpoint", sync)
    service = ops(app)
    assert service.run_job("ras_reconcile")["status"] == "not_due"
    assert http.post("/api/ops/jobs/ras_reconcile/run", headers=auth).json()["status"] == "not_due"
    assert not calls
    assert http.post("/api/ops/jobs/ras_reconcile", headers=auth, json={"enabled": True}).status_code == 200
    assert service.run_job("ras_reconcile")["status"] == "ok"
    result = service.run_job("ras_reconcile")
    assert result["detail"]["failures"] == [{"endpoint_id": ident, "customer_id": customer, "error": "provider_unreachable"}]
    assert service.run_job("ras_reconcile")["status"] == "ok"
    assert calls == [(ident, customer, True)] * 3
    with app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Customer)) == 1
        audits = db.scalars(select(AuditEvent).where(AuditEvent.action == "ops.ras_reconcile")).all()
        assert len(audits) == 3 and all(json.loads(row.detail)["scope"] == scope for row in audits)


def test_scoped_jobs_refuse_missing_or_invalid_scopes_before_transport():
    app, http, auth = build()
    path = "/api/ops/jobs/wireguard_observe"
    app.state.wireguard.router_for = lambda _: pytest.fail("Unscoped jobs must not open a transport")
    assert http.post(path, headers=auth, json={"enabled": True}).json()["detail"] == "execution_scope_required"
    assert http.post(path, headers=auth, json={"scope": {"router_ids": ["unknown"], "peer_ids": ["unknown"]}}).json()["detail"] == "execution_scope_invalid_target"
    assert http.post(path + "/run", headers=auth).json()["status"] == "not_due"
    from ng.models import OpsJob
    with app.state.sessions() as db:
        db.get(OpsJob, "wireguard_observe").enabled = 1
        db.commit()
    result = ops(app).run_job("wireguard_observe", only_if_due=True)
    assert result["status"] == "skipped" and result["detail"]["detail"] == "execution_scope_required"


def test_api_permissions():
    app, http, auth = build()
    directory = app.state.directory
    owner = directory.actor(auth["Authorization"].split()[1])
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "Lab", "max_session_cap": 4, "allowed_protocols": ["sstp"]}).json()["id"]
    directory.create_admin("scoped", "scoped-password", "reseller_admin", reseller)
    directory.create_admin("watcher", "watcher-password", "operator")
    scoped = {"Authorization": "Bearer " + http.post("/api/login", json={
        "username": "scoped", "password": "scoped-password"}).json()["token"]}
    watcher = {"Authorization": "Bearer " + http.post("/api/login", json={
        "username": "watcher", "password": "watcher-password"}).json()["token"]}
    assert http.get("/api/ops/status").status_code == 401
    assert http.get("/api/ops/status", headers=scoped).status_code == 403
    assert http.get("/api/ops/status", headers=watcher).status_code == 403       # no ops.read grant
    with app.state.sessions() as db:
        scoped_id = db.scalar(select(Admin.id).where(Admin.username == "scoped"))
        watcher_id = db.scalar(select(Admin.id).where(Admin.username == "watcher"))
    directory.grant_permission(owner, scoped_id, "ops.read")
    directory.grant_permission(owner, watcher_id, "ops.read")
    assert http.get("/api/ops/status", headers=scoped).status_code == 403       # per-ISP admins never see global alerts
    assert http.get("/api/ops/status", headers=watcher).status_code == 200
    assert http.post("/api/ops/jobs/health/run", headers=watcher).status_code == 403
    assert http.post("/api/ops/jobs/health/run", headers=auth).json()["status"] == "ok"
    assert http.post("/api/ops/jobs/nope/run", headers=auth).status_code == 400
    assert http.post("/api/ops/jobs/health", headers=auth, json={"interval_seconds": 5}).status_code == 400
    assert http.get("/api/ops/alerts?state=bad", headers=auth).status_code == 400


def test_background_thread_runs_and_stops():
    """The thread ticks, records a run, and stops. The main thread must not read the shared in-memory database while the thread is writing it
    (one connection, shared: a read session closing rolls back the other thread's uncommitted row), so it waits on an event the tick sets and reads
    only after the thread has stopped."""
    import threading
    app = create_app("sqlite://", "radius-token")
    service = ops(app)
    ticked = threading.Event()
    real_tick = service.tick

    def tick_and_signal(*args, **kwargs):
        result = real_tick(*args, **kwargs)
        if kwargs.get("lane") == "local":
            ticked.set()
        return result
    service.tick = tick_and_signal
    stop, thread = service.start_background(tick_seconds=0.05)
    assert ticked.wait(timeout=10)
    stop.set()
    thread.join(timeout=5)
    assert not thread.is_alive()
    with app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(OpsRun)) >= 1


# ------------------------------------------------------------------------------------------------------- scheduler lanes (a slow job must not delay a waited-on one)

def test_each_job_has_one_lane_and_the_slow_remote_probes_are_not_in_the_local_one():
    for name in ("ras_mgmt_monitor", "lease_sweep", "health", "wallet_verify"):
        assert ops_module.lane_of(name) == "local", name
    for name in ("egress_failover", "server_certs"):
        assert ops_module.lane_of(name) == "remote", name
    for name in ("ras_drift", "ras_reconcile", "wireguard_observe", "wireguard_reconcile", "concurrency_control"):      # jobs with an execution scope keep their own lane, as before
        assert ops_module.lane_of(name) == "scoped", name
    assert {ops_module.lane_of(name) for name in ops_module.JOBS} == {"local", "remote", "scoped"}


def test_a_tick_can_be_limited_to_one_lane():
    app, _http, _auth = build()
    service = ops(app)
    assert service.tick(lane="local") == ["health", "lease_sweep", "ras_mgmt_monitor", "wallet_verify"]
    assert service.tick(lane="remote") == ["egress_failover", "lifecycle", "presence", "sanaei_backup", "server_certs"]


def test_a_slow_remote_job_cannot_delay_the_router_monitor(tmp_path):
    """Seen live: egress_failover took 75 s on every run (a provider was unreachable) and shared one thread with the router monitor, so the monitor ran every ~3 minutes
    instead of every 30 s and a new session stayed `Unknown` for minutes. With the old single thread the monitor below runs 0 times while the slow job is blocked."""
    import threading
    import time
    app = create_app(f"sqlite:///{tmp_path / 'ops.db'}", "radius-token")
    service = ops(app)
    release, entered, monitor_runs = threading.Event(), threading.Event(), []
    service._job_egress_failover = lambda: (entered.set(), release.wait(30), ("ok", {}))[2]
    service._job_ras_mgmt_monitor = lambda: (monitor_runs.append(time.monotonic()), ("ok", {}))[1]
    with app.state.sessions() as db:
        for name in ("egress_failover", "ras_mgmt_monitor"):
            row = db.get(OpsJob, name)
            row.enabled, row.interval_seconds = 1, 1                       # the operator-facing lower bound does not apply to this direct write
        db.commit()
    stop, thread = service.start_background(tick_seconds=0.1)
    try:
        assert entered.wait(10), "the slow job never started"
        deadline = time.monotonic() + 10
        while len(monitor_runs) < 3 and time.monotonic() < deadline:
            time.sleep(0.1)
        assert len(monitor_runs) >= 3 and not release.is_set(), monitor_runs     # three runs while the slow job was still blocked
    finally:
        release.set()
        stop.set()
        thread.join(timeout=10)
