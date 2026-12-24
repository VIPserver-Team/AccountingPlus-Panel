"""Sanaei lifecycle convergence and the read-only drift report. Panels are fakes; no panel is ever contacted."""
from datetime import timedelta

import json

import pytest
from sqlalchemy import func, select

from ng.models import Customer, OpsAlert, RasAssignment, WgPlacement
from ng.timeutil import utcnow
from tests.test_delivery import Delivery
from tests.test_service_assignments import Panel


class Recording(Panel):
    def __init__(self):
        super().__init__()
        self.calls, self.updates = [], []

    def __call__(self, method, path, form=None, json_body=None, headers=None, query=None):
        self.calls.append((method, path))
        if path.startswith("/panel/api/clients/update/"):
            self.updates.append(json_body)
            self.edit_client(json_body["email"], enable=json_body["enable"], expiryTime=json_body["expiryTime"])
        return super().__call__(method, path, form=form, json_body=json_body, headers=headers, query=query)

    def edit_client(self, email, **fields):
        """Change a client the way the real panel does: inside the inbound's settings."""
        for inbound in self.inbounds:
            settings = json.loads(inbound.get("settings") or "{}")
            for client in settings.get("clients") or []:
                if client.get("email") == email:
                    client.update(fields)
                    inbound["settings"] = json.dumps(settings)

    def writes(self):
        return [call for call in self.calls if call[0] != "GET" and call[1] not in {"/login"}]


@pytest.fixture()
def r(tmp_path):
    world = Delivery(tmp_path)
    world.app.state.ras.transport_for = lambda endpoint: world.panels.setdefault(endpoint.id, Recording())
    world.cid = world.customer("alice")
    world.assignment = world.assign(world.cid, "vless")
    world.panel = world.panels[world.endpoint]
    return world


def sync(r):
    return r.http.post(f"/api/ras/endpoint/{r.endpoint}/sync", headers=r.admin).json()


def drift(r):
    return r.http.get(f"/api/ras/endpoint/{r.endpoint}/drift", headers=r.admin)


def test_a_customer_created_disabled_gets_a_disabled_panel_client(tmp_path):
    world = Delivery(tmp_path)
    world.app.state.ras.transport_for = lambda endpoint: world.panels.setdefault(endpoint.id, Recording())
    cid = world.customer("alice")
    world.update(cid, status="disabled")
    world.assign(cid, "vless")
    inbound = world.panels[world.endpoint].inbounds[0]
    assert inbound["enable"] is False and inbound["remark"] == "acct-" + cid


def test_disabling_and_expiring_a_customer_switch_the_panel_client_off(r):
    assert r.panel.inbounds[0]["enable"] is True
    r.update(r.cid, status="disabled")
    sync(r)
    assert r.panel.updates[-1]["enable"] is False
    r.update(r.cid, status="active")
    sync(r)
    assert r.panel.updates[-1]["enable"] is True and r.panel.updates[-1]["expiryTime"] == 0
    soon = utcnow() + timedelta(days=5)
    r.update(r.cid, expires_at=soon.isoformat())
    sync(r)
    assert r.panel.updates[-1]["enable"] is True
    assert abs(r.panel.updates[-1]["expiryTime"] - int(soon.timestamp() * 1000)) < 1000        # the panel enforces the same expiry
    r.update(r.cid, expires_at=(utcnow() - timedelta(days=1)).isoformat())
    sync(r)
    assert r.panel.updates[-1]["enable"] is False


def test_an_assignment_the_admin_turned_off_stays_off(r):
    with r.app.state.sessions() as db:
        db.get(RasAssignment, r.assignment).enabled = 0
        db.commit()
    sync(r)
    assert r.panel.updates[-1]["enable"] is False


def test_the_quota_is_one_shared_usage_so_classic_traffic_switches_the_panel_client_off(r):
    """Owner, 2026-11-18: Classic, Proxy and WireGuard count against ONE quota. What the customer used over RADIUS therefore also stops the panel client at the next sync (never instantly)."""
    r.update(r.cid, quota_mode="limited", traffic_quota_bytes=1000)
    sync(r)
    assert r.panel.updates[-1]["enable"] is True            # nothing used yet
    with r.app.state.sessions() as db:
        db.get(Customer, r.cid).bytes_in = 5000
        db.commit()
    sync(r)
    assert r.panel.updates[-1]["enable"] is False           # the shared total is over the quota


def test_drift_report_is_clean_after_a_sync_and_never_writes(r):
    r.panel.calls.clear()
    report = drift(r)
    assert report.status_code == 200
    body = report.json()
    assert body["ok"] is True and body["drift"] == 0 and body["checked"] == 1 and body["live_qualified"] is False
    assert r.panel.writes() == []                              # list inbounds only
    with r.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(Customer)) == 1


def test_drift_report_names_missing_different_and_unknown_clients(r):
    bob = r.customer("bob", password="Bob-pass-1")
    r.assign(bob, "vless", sync=False)                          # pending, so it is not drift yet
    r.panel.calls.clear()
    r.panel.edit_client("alice", enable=False)                  # someone switched alice's client off on the panel
    r.panel.inbounds.append({"id": 9, "remark": "acct-ghost", "enable": True, "expiryTime": 0})
    r.panel.inbounds.append({"id": 10, "remark": "someone-elses", "enable": True, "expiryTime": 0})
    body = drift(r).json()
    assert body["drift"] == 2
    assert body["mismatched"] == [{"assignment": r.assignment, "username": "alice", "fields": ["enabled"]}]
    assert body["orphans"] == ["acct-ghost"] and body["missing"] == []      # a foreign remark is ignored
    r.panel.inbounds.clear()
    body = drift(r).json()
    assert [item["username"] for item in body["missing"]] == ["alice"] and body["orphans"] == []
    assert r.panel.writes() == []                              # the report itself never wrote


def test_drift_notices_a_changed_expiry(r):
    r.update(r.cid, expires_at=(utcnow() + timedelta(days=9)).isoformat())
    body = drift(r).json()
    assert body["mismatched"][0]["fields"] == ["expiry"]
    sync(r)
    assert drift(r).json()["drift"] == 0                        # a sync converges it


def test_drift_needs_no_switch_but_is_refused_for_unsupported_panels(tmp_path, monkeypatch):
    world = Delivery(tmp_path)
    world.app.state.ras.transport_for = None                                    # the real transport: the test network refuses it, no switch does
    assert world.http.get(f"/api/ras/endpoint/{world.endpoint}/drift", headers=world.admin).json()["detail"] == "provider_unreachable"
    shahan = world.http.post("/api/ras", headers=world.admin, json={
        "kind": "shahan", "name": "beta", "endpoint": "https://beta.example", "username": "u", "password": "p"}).json()["id"]
    assert world.http.get(f"/api/ras/endpoint/{shahan}/drift", headers=world.admin).json()["detail"] == "drift_unsupported"
    assert world.http.get("/api/ras/endpoint/nope/drift", headers=world.admin).status_code == 400
    assert world.http.get(f"/api/ras/endpoint/{world.endpoint}/drift").status_code == 401


def test_a_panel_that_is_down_reports_failure_not_drift(r):
    r.panel.down = True
    body = drift(r).json()
    assert body["ok"] is False and body["detail"] == "provider_unreachable"


def test_the_drift_job_raises_and_clears_an_alert_and_the_health_job_leaves_it_alone(r):
    ops = r.app.state.ops
    configured = r.http.post("/api/ops/jobs/ras_drift", headers=r.admin, json={"scope": {"panel_ids": [r.endpoint]}, "enabled": True})
    assert configured.status_code == 200
    r.panel.edit_client("alice", enable=False)
    result = ops.run_job("ras_drift")
    assert result["status"] == "ok" and result["detail"]["drifting"] == 1
    with r.app.state.sessions() as db:
        alerts = {row.kind: row for row in db.scalars(select(OpsAlert).where(OpsAlert.state == "open")).all()}
    assert "ras_drift" in alerts and "1 different" in alerts["ras_drift"].message
    ops.run_job("health")                                       # the local health job must not resolve it
    with r.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(OpsAlert).where(
            OpsAlert.kind == "ras_drift", OpsAlert.state == "open")) == 1
    r.panel.edit_client("alice", enable=True)
    ops.run_job("ras_drift")
    with r.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(OpsAlert).where(
            OpsAlert.kind == "ras_drift", OpsAlert.state == "open")) == 0


def test_the_drift_job_is_off_by_default_and_runs_without_any_switch(tmp_path, monkeypatch):
    world = Delivery(tmp_path)
    world.app.state.ras.transport_for = None
    jobs = {job["name"]: job for job in world.http.get("/api/ops/status", headers=world.admin).json()["jobs"]}
    assert jobs["ras_drift"]["enabled"] is False and jobs["ras_drift"]["remote"] is True
    assert "remote_authorized" not in jobs["ras_drift"]
    result = world.app.state.ops.run_job("ras_drift")
    assert result["status"] == "not_due"
    configured = world.http.post("/api/ops/jobs/ras_drift", headers=world.admin, json={"scope": {"panel_ids": [world.endpoint]}, "enabled": True})
    assert configured.status_code == 200
    result = world.app.state.ops.run_job("ras_drift")
    assert result["status"] != "skipped" and "remote_not_authorized" not in str(result)


def test_wireguard_drift_raises_an_alert_from_local_data(r):
    r.wireguard(r.cid)
    ops = r.app.state.ops
    ops.run_job("health")
    with r.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(OpsAlert).where(OpsAlert.kind == "wireguard_drift")) == 0
        for row in db.scalars(select(WgPlacement)).all():
            row.drift = "missing_on_router"
        db.commit()
    ops.run_job("health")
    with r.app.state.sessions() as db:
        alert = db.scalar(select(OpsAlert).where(OpsAlert.kind == "wireguard_drift", OpsAlert.state == "open"))
        for row in db.scalars(select(WgPlacement)).all():
            row.drift = ""
        db.commit()
    assert alert is not None and "1 peers differ from the router" in alert.message
    ops.run_job("health")
    with r.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(OpsAlert).where(
            OpsAlert.kind == "wireguard_drift", OpsAlert.state == "open")) == 0
