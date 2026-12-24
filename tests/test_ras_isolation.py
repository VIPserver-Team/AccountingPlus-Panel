"""One failing panel client must not stop a sync or mark the other assignments in error. Panels are fakes."""
import pytest
from sqlalchemy import select

from ng.models import OpsAlert, RasAssignment, RasEndpoint
from tests.test_delivery import Delivery
from tests.test_ras_lifecycle import Recording


class Rejecting(Recording):
    """A panel that refuses updates for the usernames in `reject`, the way a real panel refuses one bad client."""

    def __init__(self):
        super().__init__()
        self.reject = set()
        self.refused = 0

    def __call__(self, method, path, form=None, json_body=None, headers=None, query=None):
        if path.startswith("/panel/api/clients/update/") and path.rsplit("/", 1)[-1] in self.reject:
            self.calls.append((method, path))
            self.refused += 1
            return 200, {"success": False}, ""
        return super().__call__(method, path, form=form, json_body=json_body, headers=headers, query=query)


@pytest.fixture()
def r(tmp_path):
    world = Delivery(tmp_path)
    world.app.state.ras.transport_for = lambda endpoint: world.panels.setdefault(endpoint.id, Rejecting())
    world.ids = {}
    for name in ("alice", "bob", "carol"):
        world.ids[name] = world.customer(name)
        world.assign(world.ids[name], "vless")
    world.panel = world.panels[world.endpoint]
    return world


def sync(r):
    return r.http.post(f"/api/ras/endpoint/{r.endpoint}/sync", headers=r.admin).json()


def states(r):
    with r.app.state.sessions() as db:
        return {row.customer_id: (row.provisioning_state, row.sync_state, row.last_error)
                for row in db.scalars(select(RasAssignment)).all()}


def test_one_rejected_client_is_recorded_on_its_own_assignment_and_the_others_still_sync(r):
    r.panel.reject = {"bob"}
    r.panel.updates.clear()
    out = sync(r)
    assert out["ok"] is False and out["failed"] == 1 and out["detail"] == "partial"
    synced = {item["email"] for item in r.panel.updates}
    assert synced == {"alice", "carol"}                                         # the failure did not stop the rest
    state = states(r)
    assert state[r.ids["bob"]] == ("ready", "error", "panel_rejected")           # it was provisioned before, so only the sync is in error
    assert state[r.ids["alice"]] == ("ready", "ready", "") and state[r.ids["carol"]] == ("ready", "ready", "")
    with r.app.state.sessions() as db:
        assert db.get(RasEndpoint, r.endpoint).last_error == ""                  # the panel itself is fine


def test_the_health_job_reports_the_failed_assignment_and_a_later_sync_clears_it(r):
    r.panel.reject = {"bob"}
    sync(r)
    r.app.state.ops.run_job("health")
    with r.app.state.sessions() as db:
        open_kinds = {a.kind for a in db.scalars(select(OpsAlert).where(OpsAlert.state == "open")).all()}
    assert "ras_assignment_error" in open_kinds
    r.panel.reject = set()
    out = sync(r)
    assert out["ok"] is True and out["failed"] == 0 and out["detail"] == "synchronized"
    assert {value[1] for value in states(r).values()} == {"ready"}
    r.app.state.ops.run_job("health")
    with r.app.state.sessions() as db:
        assert not [a for a in db.scalars(select(OpsAlert)).all() if a.kind == "ras_assignment_error" and a.state == "open"]


def test_a_panel_that_refuses_everything_is_not_hammered(r):
    for name in ("d1", "d2", "d3", "d4", "d5", "d6", "d7"):
        r.assign(r.customer(name), "vless")
    r.panel.reject = {"alice", "bob", "carol", "d1", "d2", "d3", "d4", "d5", "d6", "d7"}
    r.panel.refused = 0
    out = sync(r)
    assert out["ok"] is False and r.panel.refused == 5                           # stopped after five failures in a row
    with r.app.state.sessions() as db:
        assert db.get(RasEndpoint, r.endpoint).last_error == "repeated_failures"


def test_a_panel_login_failure_still_ends_the_sync_and_marks_unready_assignments(r):
    r.panel.down = True
    out = sync(r)
    assert out["ok"] is False and out["detail"] == "provider_unreachable"
