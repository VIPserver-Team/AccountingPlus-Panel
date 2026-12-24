"""Delegated administration of servers and panels (B31/B32), Owner decision 2026-11-30: an ISP-scoped administrator may operate the servers ASSIGNED to their ISP, with precise permissions, and
nothing else. Synthetic data, no remote connection."""
import uuid

import pytest
from sqlalchemy import select, text

from ng.migrate import HEAD, migrate
from ng.models import ServerAssignment, TunnelServer
from ng.timeutil import utcnow
from tests.test_service_model_security import World

PANEL = "https://8.8.8.8:2053/panel/"                    # a public address: a delegated administrator is refused private and loopback ones


class Lab(World):
    def panel(self, name, auth=None, url=PANEL):
        made = self.post("/api/ras", {"kind": "sanaei", "name": name, "endpoint": url, "username": "u", "password": "p" * 12}, auth)
        return made

    def server(self, name):
        ident = uuid.uuid4().hex
        with self.app.state.sessions() as db:
            db.add(TunnelServer(id=ident, name=name, role="any", ssh_target=f"root@198.51.100.{len(name) + 10}", host=f"198.51.100.{len(name) + 10}", created_at=utcnow()))
            db.commit()
        return ident

    def assign(self, kind, ident, *isps, confirm=True):
        made = self.http.put(f"/api/servers/{kind}/{ident}/isps", headers=self.owner, json={"reseller_ids": list(isps), "confirm": confirm})
        assert made.status_code == 200 and made.json()["applied"] is True, made.text

    def delegate(self, name, isp, *grants):
        return self.admin(name, "reseller_admin", isp, grants=["customers.read", *grants])[1]


@pytest.fixture()
def lab():
    world = Lab()
    world.p_a = world.panel("panel-a").json()["id"]
    world.p_b = world.panel("panel-b", url="https://1.1.1.1:2053/panel/").json()["id"]
    world.p_0 = world.panel("panel-owner", url="https://9.9.9.9:2053/panel/").json()["id"]
    world.assign("panel", world.p_a, world.a)
    world.assign("panel", world.p_b, world.b)
    world.s_a, world.s_b, world.s_0 = world.server("srv-a"), world.server("srv-bb"), world.server("srv-owner")
    world.assign("server", world.s_a, world.a)
    world.assign("server", world.s_b, world.b)
    return world


def ids(response):
    return sorted(row["id"] for row in response.json()["items"])


def test_without_a_servers_permission_a_delegated_administrator_gets_nothing(lab):
    nobody = lab.delegate("nobody", lab.a)
    assert lab.http.get("/api/tunnels/servers", headers=nobody).status_code == 403
    assert lab.http.get(f"/api/ras/endpoint/{lab.p_a}", headers=nobody).status_code == 403
    assert lab.http.get("/api/servers/access", headers=nobody).json() == {"permissions": [], "owner": False, "scope": "assigned", "read_all": False, "servers": [], "panels": []}


def test_the_older_ras_read_still_reads_everything_for_an_administrator_with_no_isp_limit(lab):
    _, legacy = lab.admin("legacy-op", "operator", None, grants=["ras.read"])
    assert ids(lab.http.get("/api/tunnels/servers", headers=legacy)) == sorted([lab.s_a, lab.s_b, lab.s_0])
    assert lab.http.get("/api/servers/access", headers=legacy).json()["read_all"] is True
    assert lab.http.get(f"/api/ras/endpoint/{lab.p_b}", headers=legacy).status_code == 200
    assert {r["id"] for r in lab.http.get("/api/ras", headers=legacy).json()["items"]} >= {lab.p_a, lab.p_b, lab.p_0}
    assert lab.post(f"/api/tunnels/servers/{lab.s_a}", {"name": "x1"}, legacy).json()["detail"] == "permission"          # reading is all the older permission ever gave


def test_the_older_ras_read_is_no_way_round_the_assignment_for_an_isp_limited_administrator(lab):
    """Audit of every legacy path: an imported IBSng administrator holds ras.read for NAS devices; that must not open servers, panels, tunnels, jobs or the dashboard."""
    sneaky = lab.delegate("sneaky", lab.a, "ras.read", "nas.read", "customers.edit")
    assert lab.http.get("/api/servers/access", headers=sneaky).json()["read_all"] is False
    for path in ("/api/tunnels/servers", "/api/tunnels", "/api/tunnels/engines", f"/api/ras/endpoint/{lab.p_a}", f"/api/ras/endpoint/{lab.p_b}",
                 f"/api/ras/endpoint/{lab.p_a}/assignments", f"/api/ras/endpoint/{lab.p_a}/routes"):
        got = lab.http.get(path, headers=sneaky)
        assert got.status_code == 403, (path, got.status_code, got.text[:80])
    devices = lab.http.get("/api/ras", headers=sneaky)
    assert devices.status_code == 200 and not any(r.get("kind") in ("sanaei", "shahan", "wireguard") or r["id"] in (lab.p_a, lab.p_b, lab.p_0) for r in devices.json()["items"])
    assert lab.post(f"/api/ras/endpoint/{lab.p_a}/test", {}, sneaky).status_code == 403
    assert lab.post(f"/api/ras/endpoint/{lab.p_a}/sync", {}, sneaky).status_code == 403
    assert lab.http.get(f"/api/ras/endpoint/{lab.p_a}/delete-plan", headers=sneaky).status_code == 403
    # placing a customer on a panel is the same: not on a panel that is not theirs, even with the older permission and the right to edit customers
    cust = lab.http.get("/api/customers", headers=lab.owner).json()["items"][0]["id"]
    refused = lab.post(f"/api/ras/endpoint/{lab.p_b}/assignments", {"customer_id": cust, "protocol": "vless"}, sneaky)
    assert refused.status_code == 403 and refused.json()["detail"] in ("permission", "server_not_assigned")


def test_jobs_follow_the_same_assignment_and_the_dashboard_shortcut_does_too(lab):
    from ng.models import RemoteJob
    with lab.app.state.sessions() as db:
        for ident, target_type, target_id in (("j-a", "server", lab.s_a), ("j-b", "server", lab.s_b), ("j-c", "tunnel", "cleanup"), ("j-p", "panel", lab.p_a)):
            db.add(RemoteJob(id=ident, kind="probe", target_type=target_type, target_id=target_id, state="succeeded", steps="[]", result="{}", error="", actor_name="owner",
                             created_at=utcnow()))
        db.commit()
    reader = lab.delegate("reader", lab.a, "servers.read")
    seen = {j["id"] for j in lab.http.get("/api/jobs", headers=reader).json()["items"]}
    assert seen == {"j-a", "j-p"}
    assert lab.http.get("/api/jobs/j-a", headers=reader).status_code == 200
    assert lab.http.get("/api/jobs/j-b", headers=reader).json()["detail"] == "server_not_assigned"
    assert lab.http.get("/api/jobs/j-c", headers=reader).status_code == 403
    legacy_isp = lab.delegate("legacy-isp", lab.a, "ras.read")
    assert lab.http.get("/api/jobs", headers=legacy_isp).json()["items"] == [] and lab.http.get("/api/jobs/j-a", headers=legacy_isp).status_code == 403
    tunnel = lab.post("/api/tunnels", {"name": "cross-isp", "source_id": lab.s_a, "exit_id": lab.s_b}).json()["id"]
    with lab.app.state.sessions() as db:
        db.add(RemoteJob(id="j-t", kind="probe", target_type="tunnel", target_id=tunnel, state="succeeded", steps="[]", result="{}", error="", actor_name="owner",
                         created_at=utcnow()))
        db.commit()
    _, global_reader = lab.admin("global-reader", "operator", None, grants=["servers.read"])
    assert lab.http.get("/api/jobs/j-t", headers=global_reader).status_code == 200
    assert lab.http.get("/api/jobs/j-t", headers=reader).status_code == 403
    assert lab.http.get("/api/jobs/j-c", headers=global_reader).status_code == 403
    _, op = lab.admin("op2", "operator", None, grants=["ras.read"])
    assert {j["id"] for j in lab.http.get("/api/jobs", headers=op).json()["items"]} == {"j-a", "j-b", "j-c", "j-p", "j-t"}
    assert {j["id"] for j in lab.http.get("/api/jobs", headers=lab.owner).json()["items"]} == {"j-a", "j-b", "j-c", "j-p", "j-t"}
    shortcuts = lambda auth: {s["id"] for s in lab.http.get("/api/dashboard/preferences", headers=auth).json().get("shortcuts", [])}
    assert "sanaei" not in shortcuts(legacy_isp) and "tunnels" not in shortcuts(legacy_isp)
    assert {"sanaei", "tunnels"} <= shortcuts(reader)


def test_a_panel_reached_through_an_ssh_server_needs_that_server_too_and_assignments_warn_about_dependents(lab):
    via = lab.post("/api/ras", {"kind": "sanaei", "name": "via-ssh", "ssh_server_id": lab.s_a, "panel_port": 2053, "username": "u", "password": "p" * 12}).json()["id"]
    lab.assign("panel", via, lab.a)
    operator = lab.delegate("operator-a", lab.a, "servers.read", "servers.operate", "servers.edit")
    lab.assign("server", lab.s_a)                                               # the SSH server goes back to the Owner alone (the panel stays with ISP a)
    got = lab.post(f"/api/ras/endpoint/{via}", {"name": "via-ssh-2"}, operator)
    assert got.status_code == 403 and got.json()["detail"] == "server_not_assigned"                 # its login is the Owner's: no editing or operating through it
    assert lab.http.get(f"/api/ras/endpoint/{via}", headers=operator).status_code == 200            # looking at the record is still fine
    lab.assign("server", lab.s_a, lab.a)
    assert lab.post(f"/api/ras/endpoint/{via}", {"name": "via-ssh-2"}, operator).status_code == 200
    # the Owner is warned before breaking it: nothing changes until the request is confirmed
    plan = lab.http.put(f"/api/servers/server/{lab.s_a}/isps", headers=lab.owner, json={"reseller_ids": [lab.b]}).json()
    assert plan["applied"] is False and [(c["code"], c["id"], c["reseller_ids"]) for c in plan["conflicts"]] == [("panel_uses_server", via, [lab.a])]
    assert lab.http.get("/api/servers/assignments", headers=lab.owner).json() and lab.post(f"/api/ras/endpoint/{via}", {"name": "via-ssh-3"}, operator).status_code == 200
    done = lab.http.put(f"/api/servers/server/{lab.s_a}/isps", headers=lab.owner, json={"reseller_ids": [lab.b], "confirm": True}).json()
    assert done["applied"] is True and done["conflicts"][0]["id"] == via
    assert lab.post(f"/api/ras/endpoint/{via}", {"name": "via-ssh-4"}, operator).json()["detail"] == "server_not_assigned"
    # a panel cannot be given to an ISP that has no right to the server it is reached through
    lab.assign("panel", via)
    wrong = lab.http.put(f"/api/servers/panel/{via}/isps", headers=lab.owner, json={"reseller_ids": [lab.a]}).json()
    assert wrong["applied"] is False and wrong["conflicts"][0]["code"] == "panel_needs_server"
    # a tunnel needs both ends: shrinking one end warns about the tunnel
    other = lab.server("srv-b-three")
    lab.assign("server", other, lab.b)
    tun = lab.post("/api/tunnels", {"name": "b-pair", "source_id": lab.s_a, "exit_id": other}).json()["id"]
    shrink = lab.http.put(f"/api/servers/server/{lab.s_a}/isps", headers=lab.owner, json={"reseller_ids": []}).json()
    assert shrink["applied"] is False and any(c["code"] == "tunnel_uses_server" and c["id"] == tun for c in shrink["conflicts"])


def test_servers_read_shows_only_what_is_assigned_to_the_administrators_isps(lab):
    reader = lab.delegate("reader", lab.a, "servers.read")
    assert ids(lab.http.get("/api/tunnels/servers", headers=reader)) == [lab.s_a]
    assert lab.http.get(f"/api/ras/endpoint/{lab.p_a}", headers=reader).status_code == 200
    foreign = lab.http.get(f"/api/ras/endpoint/{lab.p_b}", headers=reader)
    assert foreign.status_code == 403 and foreign.json()["detail"] == "server_not_assigned"             # B32: the refusal says which one it is
    assert lab.http.get(f"/api/ras/endpoint/{lab.p_0}", headers=reader).json()["detail"] == "server_not_assigned"     # an unassigned panel is the Owner's alone
    listed = {row["id"] for row in lab.http.get("/api/ras", headers=reader).json()["items"]}
    assert listed == {lab.p_a}
    mine = lab.http.get("/api/servers/access", headers=reader).json()
    assert mine["scope"] == "assigned" and mine["servers"] == [lab.s_a] and mine["panels"] == [lab.p_a] and "servers.read" in mine["permissions"]
    assert {row["id"] for row in lab.http.get("/api/ras", headers=lab.owner).json()["items"]} >= {lab.p_a, lab.p_b, lab.p_0}


def test_each_action_needs_its_own_permission_and_delete_is_never_part_of_edit(lab):
    editor = lab.delegate("editor", lab.a, "servers.read", "servers.edit")
    assert lab.post(f"/api/ras/endpoint/{lab.p_a}", {"name": "panel-a2"}, editor).status_code == 200
    assert lab.post(f"/api/ras/endpoint/{lab.p_b}", {"name": "hijack"}, editor).json()["detail"] == "server_not_assigned"
    assert lab.http.delete(f"/api/ras/endpoint/{lab.p_a}", headers=editor).json()["detail"] == "permission"
    assert lab.post(f"/api/tunnels/servers/{lab.s_a}", {"name": "srv-a2"}, editor).status_code == 200
    assert lab.post(f"/api/tunnels/servers/{lab.s_b}", {"name": "nope"}, editor).json()["detail"] == "server_not_assigned"
    assert lab.post(f"/api/tunnels/servers/{lab.s_a}/remove", {}, editor).json()["detail"] == "permission"
    remover = lab.delegate("remover", lab.a, "servers.read", "servers.delete")
    assert lab.post(f"/api/tunnels/servers/{lab.s_a}/remove", {}, remover).status_code == 200
    assert lab.post(f"/api/tunnels/servers/{lab.s_b}/remove", {}, remover).json()["detail"] == "server_not_assigned"
    assert lab.http.delete(f"/api/ras/endpoint/{lab.p_b}", headers=remover).json()["detail"] == "server_not_assigned"
    assert lab.http.delete(f"/api/ras/endpoint/{lab.p_a}", headers=remover).status_code == 200
    with lab.app.state.sessions() as db:                                   # a removed server leaves no assignment behind
        left = {(r.kind, r.target_id) for r in db.scalars(select(ServerAssignment)).all()}
    assert ("panel", lab.p_a) not in left and ("server", lab.s_a) not in left and ("panel", lab.p_b) in left


def test_a_panel_created_by_an_isp_limited_administrator_belongs_to_their_isp_at_once(lab):
    maker = lab.delegate("maker", lab.a, "servers.read", "servers.create")
    made = lab.panel("made-by-isp-a", maker, url="https://203.0.114.5:2053/p/".replace("203.0.114.5", "8.8.4.4"))
    assert made.status_code == 200, made.text
    ident = made.json()["id"]
    assert lab.http.get(f"/api/ras/endpoint/{ident}", headers=maker).status_code == 200
    other = lab.delegate("other", lab.b, "servers.read")
    assert lab.http.get(f"/api/ras/endpoint/{ident}", headers=other).json()["detail"] == "server_not_assigned"
    with lab.app.state.sessions() as db:
        assert [r.reseller_id for r in db.scalars(select(ServerAssignment).where(ServerAssignment.target_id == ident)).all()] == [lab.a]
    assert lab.post("/api/ras", {"kind": "sanaei", "name": "needs-create", "endpoint": PANEL, "username": "u", "password": "p" * 12}, lab.delegate("reader2", lab.a, "servers.read")).status_code == 403


def test_a_delegated_administrator_cannot_aim_the_api_at_the_internal_network_or_lend_the_hosts_own_ssh_identity(lab):
    maker = lab.delegate("maker", lab.a, "servers.read", "servers.create", "servers.edit")
    for url in ("https://127.0.0.1:2053/p/", "https://10.0.0.5:2053/p/", "https://192.168.1.1/p/", "https://169.254.169.254/p/", "https://localhost:2053/p/"):
        refused = lab.panel("bad", maker, url=url)
        assert refused.status_code == 400 and refused.json()["detail"] == "target_protected", url
    assert lab.post("/api/ras/probe", {"kind": "sanaei", "endpoint": "https://127.0.0.1:2053/p/", "username": "u", "password": "p" * 12}, maker).json()["detail"] == "target_protected"
    assert lab.post("/api/tunnels/servers/probe", {"host": "10.1.2.3", "auth_kind": "password", "secret": "x" * 8}, maker).json()["detail"] == "target_protected"
    old_form = lab.post("/api/tunnels/servers", {"name": "agent-a", "ssh_target": "root@8.8.8.8", "role": "any"}, maker)
    assert old_form.status_code == 403 and old_form.json()["detail"] == "owner_only"                    # the older form logs in with THIS host's own SSH identity
    agent = lab.post("/api/tunnels/servers", {"name": "agent-b", "host": "8.8.8.8", "auth_kind": "agent", "role": "any"}, maker)
    assert agent.status_code == 403 and agent.json()["detail"] == "owner_only"
    moved = lab.post(f"/api/tunnels/servers/{lab.s_a}", {"host": "127.0.0.1", "auth_kind": "password", "secret": "x" * 8}, maker)
    assert moved.status_code == 400 and moved.json()["detail"] == "target_protected"
    switched = lab.post(f"/api/tunnels/servers/{lab.s_a}", {"auth_kind": "agent"}, maker)
    assert switched.status_code == 403 and switched.json()["detail"] == "owner_only"


def test_shared_infrastructure_stays_the_owners_whatever_is_granted(lab):
    everything = lab.delegate("everything", lab.a, "servers.read", "servers.create", "servers.edit", "servers.operate", "servers.delete", "ras.read")
    assert lab.post(f"/api/tunnels/servers/{lab.s_a}/approve-writes", {"scope": "a long enough scope", "confirm_name": "srv-a"}, everything).json()["detail"] == "owner_only"
    assert lab.post(f"/api/tunnels/servers/{lab.s_a}/revoke-writes", {}, everything).json()["detail"] == "owner_only"
    assert lab.post(f"/api/ras/endpoint/{lab.p_a}/api-canary", {"confirm": "x"}, everything).json()["detail"] == "owner_only"
    assert lab.post(f"/api/ras/endpoint/{lab.p_a}/inbounds", {"protocol": "vless", "port": 4430, "name": "x"}, everything).status_code in (403, 404, 405)
    assert lab.http.get("/api/servers/assignments", headers=everything).json()["detail"] == "owner_only"
    assert lab.http.put(f"/api/servers/panel/{lab.p_a}/isps", headers=everything, json={"reseller_ids": [lab.a, lab.b]}).json()["detail"] == "owner_only"


def test_the_owner_sets_assignments_with_validation_and_every_change_is_audited(lab):
    listed = {(row["kind"], row["id"]): row for row in lab.http.get("/api/servers/assignments", headers=lab.owner).json()}
    assert [i["id"] for i in listed[("panel", lab.p_a)]["isps"]] == [lab.a] and listed[("panel", lab.p_0)]["isps"] == []
    assert lab.http.put(f"/api/servers/panel/{lab.p_0}/isps", headers=lab.owner, json={"reseller_ids": ["nope"]}).json()["detail"] == "isp_missing"
    assert lab.http.put("/api/servers/router/x/isps", headers=lab.owner, json={"reseller_ids": []}).json()["detail"] == "assignment_invalid"
    assert lab.http.put(f"/api/servers/panel/missing/isps", headers=lab.owner, json={"reseller_ids": [lab.a]}).json()["detail"] == "server_missing"
    reader = lab.delegate("reader", lab.a, "servers.read")
    lab.assign("panel", lab.p_0, lab.a, lab.b)
    assert lab.http.get(f"/api/ras/endpoint/{lab.p_0}", headers=reader).status_code == 200
    lab.assign("panel", lab.p_0)                                                                        # taken back to the Owner alone
    assert lab.http.get(f"/api/ras/endpoint/{lab.p_0}", headers=reader).json()["detail"] == "server_not_assigned"
    events = [e for e in lab.http.get("/api/audit", headers=lab.owner, params={"limit": 100}).json()["items"] if e["action"] == "server.assignment"]
    assert len(events) >= 6


def test_a_tunnel_needs_both_of_its_ends_and_a_revoked_permission_stops_at_the_next_request(lab):
    maker = lab.delegate("maker", lab.a, "servers.read", "servers.edit")
    second = lab.server("srv-a-two")
    lab.assign("server", second, lab.a)
    made = lab.post("/api/tunnels", {"name": "a-to-a", "source_id": lab.s_a, "exit_id": second}, maker)
    assert made.status_code == 200, made.text
    mixed = lab.post("/api/tunnels", {"name": "a-to-b", "source_id": lab.s_a, "exit_id": lab.s_b}, maker)
    assert mixed.status_code == 403 and mixed.json()["detail"] == "server_not_assigned"
    third = lab.server("srv-b-two")
    lab.assign("server", third, lab.b)
    foreign = lab.post("/api/tunnels", {"name": "b-to-b", "source_id": lab.s_b, "exit_id": third}, lab.owner).json()["id"]
    names = [row["name"] for row in lab.http.get("/api/tunnels", headers=maker).json()["items"]]
    assert names == ["a-to-a"]
    assert lab.http.get(f"/api/tunnels/{foreign}", headers=maker).json()["detail"] == "server_not_assigned"
    ident = made.json()["id"]
    assert lab.post(f"/api/tunnels/{ident}/rename", {"name": "a-to-a-2"}, maker).status_code == 200
    assert lab.post(f"/api/tunnels/{ident}/apply", {"confirm_name": "a-to-a-2"}, maker).json()["detail"] == "owner_only"      # bringing a tunnel up changes shared infrastructure
    assert lab.post(f"/api/tunnels/{ident}/remove", {"confirm_name": "a-to-a-2"}, maker).json()["detail"] == "owner_only"
    with lab.app.state.sessions() as db:                                                               # the permission is withdrawn
        from ng.models import Admin, AdminGrant
        admin_id = db.scalar(select(Admin.id).where(Admin.username == "maker"))
        for grant in db.scalars(select(AdminGrant).where(AdminGrant.admin_id == admin_id, AdminGrant.permission == "servers.edit")).all():
            db.delete(grant)
        db.commit()
    assert lab.post(f"/api/tunnels/{ident}/rename", {"name": "again"}, maker).json()["detail"] == "permission"


def test_an_administrator_without_an_isp_limit_needs_only_the_permission(lab):
    _, op = lab.admin("op", "operator", None, grants=["servers.read", "servers.edit"])
    assert ids(lab.http.get("/api/tunnels/servers", headers=op)) == sorted([lab.s_a, lab.s_b, lab.s_0])
    assert lab.post(f"/api/tunnels/servers/{lab.s_0}", {"name": "srv-owner-2"}, op).status_code == 200
    assert lab.http.get("/api/servers/access", headers=op).json()["scope"] == "all"


def test_schema_57_adds_an_empty_assignment_table_and_changes_nothing_else():
    from ng.db import make_engine
    engine = make_engine("sqlite://")
    migrate(engine)
    with engine.begin() as connection:
        connection.execute(text("DROP TABLE server_assignments"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = 57"))
        connection.execute(text("UPDATE schema_meta SET value = '56' WHERE key = 'schema_version'"))
    assert migrate(engine) == ["server_assignments"]
    with engine.connect() as connection:
        assert connection.execute(text("SELECT COUNT(*) FROM server_assignments")).scalar() == 0
        assert connection.execute(text("SELECT value FROM schema_meta WHERE key = 'schema_version'")).scalar() == HEAD
    assert migrate(engine) == []
