"""Owner decision 2026-12-11: there is no global remote-operations switch. Contacting servers, panels and routers is authorized only by the role and
permission checks of each operation (and each server's own write approval); the Administrator needs no activation after installation."""
import pytest
from sqlalchemy import select

from ng.api.app import create_app
from ng.models import RasEndpoint, RemoteSetting
from tests.test_server_delegation import Lab


class FakeHost:
    """A server that answers the connection test: no network is touched."""

    def __call__(self, command, timeout=60, stdin=None):
        return 0, "NAME=Ubuntu\nVERSION_ID=24.04\nx86_64\n"


@pytest.fixture()
def lab():
    world = Lab()
    world.s_a, world.s_b = world.server("srv-a"), world.server("srv-bb")
    world.assign("server", world.s_a, world.a)
    world.assign("server", world.s_b, world.b)
    world.app.state.tunnels.runner_for = lambda target: FakeHost()
    return world


def test_the_switch_its_api_and_its_settings_tab_are_gone(lab):
    assert lab.http.get("/api/remote", headers=lab.owner).status_code == 404
    assert lab.http.post("/api/remote", headers=lab.owner, json={"enabled": True}).status_code == 404
    assert not hasattr(lab.app.state, "remote")


def test_an_upgraded_installation_forgets_the_stored_switch_and_the_refusals_it_left(tmp_path):
    url = f"sqlite:///{tmp_path / 'upgrade.sqlite'}"
    app = create_app(url, "radius-token")
    with app.state.sessions() as db:                         # what an older release left: the switch row, another switch, a refused panel
        db.add(RemoteSetting(id="remote", enabled=0))
        db.add(RemoteSetting(id="sanaei_live", enabled=0))
        db.add(RasEndpoint(id="p1", kind="sanaei", name="old-panel", endpoint="https://8.8.8.8/p/", last_error="remote_not_authorized"))
        db.add(RasEndpoint(id="p2", kind="sanaei", name="down-panel", endpoint="https://8.8.4.4/p/", last_error="provider_unreachable"))
        db.commit()
    app.state.engine.dispose()
    again = create_app(url, "radius-token")                   # the next start of the upgraded API
    with again.state.sessions() as db:
        assert db.get(RemoteSetting, "remote") is None and db.get(RemoteSetting, "sanaei_live") is not None       # only the removed switch goes
        errors = dict(db.execute(select(RasEndpoint.id, RasEndpoint.last_error)).all())
    assert errors == {"p1": "", "p2": "provider_unreachable"}                                                  # a real fault stays
    again.state.engine.dispose()


def test_the_administrator_contacts_a_server_right_after_installation(tmp_path):
    """No runner is injected here: the production SSH path is used against a closed local port, so the answer is the network's, not a switch's."""
    app = create_app(f"sqlite:///{tmp_path / 'fresh.sqlite'}", "radius-token")
    from fastapi.testclient import TestClient
    http = TestClient(app)
    app.state.directory.create_admin("Administrator", "owner-password-1", "owner")
    auth = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "Administrator", "password": "owner-password-1"}).json()["token"]}
    probe = http.post("/api/tunnels/servers/probe", headers=auth, json={"host": "127.0.0.1", "ssh_port": 1, "ssh_user": "root", "auth_kind": "password", "secret": "x" * 10})
    assert probe.status_code == 200, probe.text
    assert probe.json()["status"] != "CONNECTED" and "remote_not_authorized" not in probe.text                # it really tried, and the port is closed
    app.state.engine.dispose()


def test_a_delegated_administrator_operates_only_with_the_permission_and_only_its_own_servers(lab):
    operator = lab.delegate("operator", lab.a, "servers.read", "servers.operate")
    allowed = lab.post(f"/api/tunnels/servers/{lab.s_a}/test", {}, operator)
    assert allowed.status_code == 200 and allowed.json()["status"] == "CONNECTED", allowed.text               # no global activation was needed
    assert lab.post(f"/api/tunnels/servers/{lab.s_b}/test", {}, operator).json()["detail"] == "server_not_assigned"   # another ISP's server
    reader = lab.delegate("reader", lab.a, "servers.read")
    denied = lab.post(f"/api/tunnels/servers/{lab.s_a}/test", {}, reader)
    assert denied.status_code == 403 and denied.json()["detail"] == "permission"                               # the API, not only the screen, refuses
    nobody = lab.delegate("nobody", lab.a)
    assert lab.post(f"/api/tunnels/servers/{lab.s_a}/test", {}, nobody).status_code == 403


def test_owner_only_operations_stay_owner_only_whatever_is_granted(lab):
    everything = lab.delegate("everything", lab.a, "servers.read", "servers.create", "servers.edit", "servers.operate", "servers.delete", "ras.read")
    body = {"ssh_target": "root@8.8.8.8", "confirm_host": "8.8.8.8", "scope": "a long enough scope"}
    assert lab.post("/api/sanaei/install", body, everything).json()["detail"] == "owner_only"
    assert lab.post(f"/api/tunnels/servers/{lab.s_a}/sanaei/install", {"confirm_host": "x", "scope": "a long enough scope"}, everything).json()["detail"] == "owner_only"
    assert lab.post(f"/api/tunnels/servers/{lab.s_a}/approve-writes", {"scope": "a long enough scope", "confirm_name": "srv-a"}, everything).json()["detail"] == "owner_only"
    # the Owner still needs the server's own write approval before anything is installed: that per-server gate is unchanged
    refused = lab.post(f"/api/tunnels/servers/{lab.s_a}/sanaei/install", {"confirm_host": "198.51.100.15", "scope": "a long enough scope"})
    assert refused.json()["detail"] == "write_not_approved"
