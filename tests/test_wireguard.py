from tests.wireguard_fakes import legacy_group
import base64
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.wireguard.router import MemoryRouter, parse_handshake, parse_rows


def _key(seed: int, label: bytes) -> str:
    return base64.b64encode(bytes([seed]) + label * 31).decode()


def client():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app, client=("127.0.0.1", 50000))        # the local proxy: only a request that comes from it is believed about the caller's address
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    routers = {}
    counter = {"n": 1}

    def keygen():
        seed = counter["n"]
        counter["n"] += 1
        from ng.wireguard.keys import public_from_private
        private = base64.b64encode(bytes([seed]) * 32).decode()
        return private, public_from_private(private)

    def router_for(server):
        return routers.setdefault(server.id, MemoryRouter())

    app.state.wireguard.keygen = keygen
    app.state.wireguard.router_for = router_for
    return http, auth, routers


def approve(http, auth, server):
    """Writes need the Owner's approval of exactly this router."""
    done = http.post("/api/wireguard/servers/" + server["id"] + "/approve-writes", headers=auth, json={
        "scope": "WireGuard interface and peers only (test)", "confirm_name": server["name"]})
    assert done.status_code == 200, done.text
    for group in http.get("/api/wireguard/groups", headers=auth).json()["items"]:
        if server["id"] in group["server_ids"] and group["address_mode"] == "routed_hosts":
            assert http.post(f"/api/wireguard/groups/{group['id']}/members/{server['id']}/approve-routing", headers=auth,
                             json={"approve_owned_host_routes": True}).status_code == 200
    return done.json()


def test_two_servers_receive_the_same_peer_and_foreign_peers_stay():
    http, auth, routers = client()
    first = http.post("/api/wireguard/servers", headers=auth, json={
        "name": "one", "ssh_target": "one.example", "endpoint": "203.0.113.10", "listen_port": 51820,
    }).json()
    second = http.post("/api/wireguard/servers", headers=auth, json={
        "name": "two", "ssh_target": "two.example", "endpoint": "203.0.113.11", "listen_port": 51820,
    }).json()
    assert first["status"] == "online" and second["identity"] == "memory"
    assert first["write_approved"] is False                                       # a new router is read-only until approved
    approve(http, auth, first); approve(http, auth, second)
    group = legacy_group(http, {
        "name": "main", "subnet": "10.66.5.0/24", "listen_port": 51820,
        "server_ids": [first["id"], second["id"]],
    })
    routers[first["id"]].foreign.append({
        "comment": "someone-else", "public-key": _key(9, b"f"), "allowed-address": "10.9.0.9/32",
        "interface": "other", "disabled": "false",
    })
    peer = http.post("/api/wireguard/peers", headers=auth, json={"group_id": group["id"], "name": "phone"}).json()
    assert peer["tunnel_address"] == "10.66.5.2"
    for server_id in (first["id"], second["id"]):
        owned = [row for row in routers[server_id].peers if row["comment"] == peer["marker"]]
        assert len(owned) == 1
        assert owned[0]["public-key"] == peer["public_key"]
        assert owned[0]["allowed-address"] == "10.66.5.2/32"
        assert owned[0]["disabled"] == "false"
    assert routers[first["id"]].foreign[0]["comment"] == "someone-else"
    listed = http.get("/api/wireguard/peers", headers=auth).json()["items"]
    assert listed[0]["placements"][0]["drift"] == ""
    config = http.get("/api/wireguard/peers/" + peer["id"] + "/config", headers=auth).json()
    assert "PrivateKey = " in config["config"] and config["servers"] == 2
    assert [p["endpoint"] for p in config["profiles"]] == ["203.0.113.10:51820", "203.0.113.11:51820"]
    assert all(p["config"].count("[Peer]") == 1 for p in config["profiles"])       # one profile per node, never duplicate peers
    assert "203.0.113.10:51820" in config["config"] and "203.0.113.11:51820" not in config["config"]
    audit = http.get("/api/audit", headers=auth).json()["items"]
    secret = config["config"].split("PrivateKey = ", 1)[1].splitlines()[0]
    assert all(secret not in row["detail"] for row in audit)
    http.app.state.directory.create_admin("ops", "ops-password", "operator")
    ops = http.post("/api/login", json={"username": "ops", "password": "ops-password"}).json()["token"]
    assert http.get("/api/wireguard/peers", headers={"Authorization": "Bearer " + ops}).status_code == 403


def test_expiry_disables_the_owned_peer_and_an_unowned_interface_is_refused():
    http, auth, routers = client()
    server = http.post("/api/wireguard/servers", headers=auth, json={
        "name": "edge", "ssh_target": "edge.example", "endpoint": "203.0.113.10",
    }).json()
    approve(http, auth, server)
    group = legacy_group(http, {
        "name": "lab", "subnet": "10.66.5.0/24", "server_ids": [server["id"]],
    })
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    peer = http.post("/api/wireguard/peers", headers=auth, json={
        "group_id": group["id"], "name": "temp", "expires_at": past,
    }).json()
    owned = routers[server["id"]].peers[0]
    assert owned["disabled"] == "true"
    updated = http.post("/api/wireguard/peers/" + peer["id"], headers=auth, json={"clear_expiry": True, "enabled": True}).json()
    assert updated["enabled"] is True
    assert routers[server["id"]].peers[0]["disabled"] == "false"
    routers[server["id"]].interfaces = [{"name": "acctplus-wg", "comment": "operator", "public-key": "x"}]
    routers[server["id"]].addresses = []
    refused = http.post("/api/wireguard/groups/" + group["id"] + "/sync", headers=auth)
    assert refused.json()["servers"][0]["error"] == "interface_unowned"
    assert routers[server["id"]].interfaces[0]["comment"] == "operator"


def test_routeros_print_parser_reads_owned_rows_only_as_data():
    rows = parse_rows('.id=*1;name=acctplus-wg;comment=acctplus-wg-if:abc;public-key=abc=;.id=*2;comment=foreign')
    assert rows[0]["name"] == "acctplus-wg" and rows[1]["comment"] == "foreign"
    assert parse_handshake("never") is None
    assert parse_handshake("1m2s") == 62
    assert parse_handshake("00:00:24") == 24
    stats = parse_rows("comment=acctplus-wg:abc;rx=436;tx=380;last-handshake=00:00:13")
    assert stats[0]["rx"] == "436" and stats[0]["last-handshake"] == "00:00:13"


# ----------------------------------------------------------------------------- one-click preparation, preview, approval, replacement


def fixture(version="7.25"):
    http, auth, routers = client()
    app = http.app
    app.state.wireguard.router_for = lambda server: routers.setdefault(server.id, MemoryRouter())
    return http, auth, routers, app


def server_of(http, auth, name, endpoint):
    return http.post("/api/wireguard/servers", headers=auth, json={
        "name": name, "ssh_target": name + ".example", "endpoint": endpoint, "listen_port": 51820}).json()


def test_a_router_is_never_written_before_the_owner_approves_it_and_the_preview_writes_nothing():
    http, auth, routers, app = fixture()
    server = server_of(http, auth, "edge", "203.0.113.10")
    group = legacy_group(http, {"name": "g", "subnet": "10.77.1.0/24", "server_ids": [server["id"]]})
    peer = http.post("/api/wireguard/peers", headers=auth, json={"group_id": group["id"], "name": "p"}).json()
    assert peer["sync"]["servers"][0]["error"] == "write_not_approved"
    router = routers[server["id"]]
    assert router.interfaces == [] and router.peers == []                          # nothing reached the router
    plan = http.post(f"/api/wireguard/groups/{group['id']}/preview", headers=auth).json()
    assert plan["writes_done"] is False and plan["servers"][0]["blockers"] == ["write_not_approved"]
    assert plan["servers"][0]["interface"]["action"] == "create" and len(plan["servers"][0]["peers"]["add"]) == 1
    assert router.interfaces == [] and router.peers == []                          # a preview never writes
    dry = http.post(f"/api/wireguard/groups/{group['id']}/sync?dry_run=true", headers=auth).json()
    assert dry["writes_done"] is False
    approve(http, auth, server)
    plan = http.post(f"/api/wireguard/groups/{group['id']}/preview", headers=auth).json()
    assert plan["servers"][0]["would_write"] is True
    synced = http.post(f"/api/wireguard/groups/{group['id']}/sync", headers=auth).json()
    assert synced["servers"][0]["ok"] is True and len(router.peers) == 1
    again = http.post(f"/api/wireguard/groups/{group['id']}/preview", headers=auth).json()["servers"][0]
    assert again["peers"]["add"] == [] and again["peers"]["unchanged"] == 1 and again["interface"]["action"] == "ok"   # idempotent


def test_only_the_owner_can_approve_a_router_and_a_new_management_target_ends_the_approval():
    http, auth, routers, app = fixture()
    server = server_of(http, auth, "edge", "203.0.113.10")
    http.app.state.directory.create_admin("ops", "ops-password", "operator")
    ops = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "ops", "password": "ops-password"}).json()["token"]}
    body = {"scope": "WireGuard interface and peers only", "confirm_name": "edge"}
    assert http.post(f"/api/wireguard/servers/{server['id']}/approve-writes", headers=ops, json=body).status_code == 403
    assert http.post(f"/api/wireguard/servers/{server['id']}/approve-writes", headers=auth, json={**body, "confirm_name": "wrong"}).json()["detail"] == "confirmation_mismatch"
    assert http.post(f"/api/wireguard/servers/{server['id']}/approve-writes", headers=auth, json={**body, "scope": "x"}).json()["detail"] == "scope_required"
    approved = http.post(f"/api/wireguard/servers/{server['id']}/approve-writes", headers=auth, json=body).json()
    assert approved["write_approved"] and approved["write_scope"] == body["scope"]
    moved = http.post(f"/api/wireguard/servers/{server['id']}", headers=auth, json={"endpoint": "203.0.113.99"}).json()
    assert moved["endpoint"] == "203.0.113.99" and moved["write_approved"] is True    # a new public address is still the same router
    other = http.post(f"/api/wireguard/servers/{server['id']}", headers=auth, json={"ssh_target": "other.example"}).json()
    assert other["write_approved"] is False                                           # a different management target is a different router
    assert http.post(f"/api/wireguard/servers/{server['id']}/revoke-writes", headers=auth).json()["write_approved"] is False


def test_routeros_6_is_refused_and_an_unreadable_version_is_only_unknown():
    from ng.wireguard.service import _capability
    assert _capability("6.49.10 (long-term)")["wireguard"] is False
    assert _capability("7.25 (stable)")["wireguard"] is True
    assert _capability("test") == {"known": False, "wireguard": None, "reason": "version_unknown"}


def test_replacing_a_router_keeps_the_customers_peers_and_starts_the_new_node_pending():
    http, auth, routers, app = fixture()
    old, new, keep = (server_of(http, auth, n, ip) for n, ip in (("old", "203.0.113.10"), ("new", "203.0.113.20"), ("keep", "203.0.113.30")))
    for s in (old, keep):
        approve(http, auth, s)
    group = legacy_group(http, {"name": "g", "subnet": "10.77.2.0/24", "server_ids": [old["id"], keep["id"]]})
    peer = http.post("/api/wireguard/peers", headers=auth, json={"group_id": group["id"], "name": "p"}).json()
    assert {pl["server_id"] for pl in peer["placements"]} == {old["id"], keep["id"]}
    bad = http.post(f"/api/wireguard/groups/{group['id']}/replace-server", headers=auth, json={"old_server_id": keep["id"], "new_server_id": keep["id"]})
    assert bad.status_code == 400
    done = http.post(f"/api/wireguard/groups/{group['id']}/replace-server", headers=auth, json={"old_server_id": old["id"], "new_server_id": new["id"]}).json()
    assert done["peers"] == 1
    listed = http.get("/api/wireguard/peers", headers=auth).json()["items"][0]
    states = {pl["server_id"]: pl["actual_state"] for pl in listed["placements"]}
    assert set(states) == {old["id"], keep["id"], new["id"]} and states[new["id"]] == "pending"
    assert listed["id"] == peer["id"] and listed["public_key"] == peer["public_key"]  # the same peer and key: no customer recreated
    synced = http.post(f"/api/wireguard/groups/{group['id']}/sync", headers=auth).json()["servers"]
    assert {s["server_id"]: s.get("error") for s in synced}[new["id"]] == "write_not_approved" and len(routers[keep["id"]].peers) == 1


def test_subnets_are_suggested_without_overlapping_groups_and_one_click_only_prepares():
    http, auth, routers, app = fixture()
    server = server_of(http, auth, "edge", "203.0.113.10")
    assert http.get("/api/wireguard/suggest-subnet", headers=auth).json()["subnet"] == "10.200.0.0/18"
    prepared = http.post(f"/api/wireguard/servers/{server['id']}/one-click", headers=auth, json={}).json()
    assert prepared["ok"] and prepared["writes_done"] is False
    assert set(prepared["preview"]["servers"][0]["blockers"]) == {"write_not_approved", "routing_not_approved"}
    assert http.get("/api/wireguard/suggest-subnet", headers=auth).json()["subnet"] == "10.200.64.0/18"
    assert routers[server["id"]].interfaces == []



def test_group_metadata_edit_and_dependency_checked_delete():
    from sqlalchemy import select
    from ng.models import WgGroup
    from tests.test_customer_one_click_delete import World

    w = World()
    customer = w.customer("group-dependency", wireguard=True)
    api = "/api/wireguard/groups"
    used = api + "/" + w.wg["id"]
    peer = w.http.get("/api/wireguard/peers", headers=w.auth).json()["items"][0]
    before = w.router_peers()
    edited = w.post(used, {"name": "Renamed", "dns": ["192.0.2.53"], "enabled": True})
    assert edited.status_code == 200
    assert edited.json()["name"] == "Renamed"
    assert edited.json()["status"] == w.wg["status"] or edited.json()["status"] == "ready"
    assert edited.json()["public_key"] == w.wg["public_key"]
    after = w.http.get("/api/wireguard/peers", headers=w.auth).json()["items"][0]
    for key in ("id", "public_key", "tunnel_address", "customer_id"):
        assert peer[key] == after[key]
    assert after["customer_id"] == customer["id"] and w.router_peers() == before
    plan = w.http.get(used + "/delete-plan", headers=w.auth).json()
    assert not plan["can_delete"] and (plan["servers"], plan["peers"], plan["customers"]) == (2, 1, 1)
    assert w.post(used + "/delete", {"confirm": True}).json()["detail"] == "wireguard_group_in_use"

    spare = api + "/" + w.post(api, {"name": "Spare", "subnet": None, "listen_port": 51820, "server_ids": []}).json()["id"]
    assert w.http.get(spare + "/delete-plan", headers=w.auth).json()["can_delete"]
    assert w.post(spare + "/delete", {"confirm": False}).json()["detail"] == "confirm_required"
    w.app.state.directory.create_admin("read-only", "read-only-password", "operator")
    token = w.http.post("/api/login", json={"username": "read-only", "password": "read-only-password"}).json()["token"]
    denied = {"Authorization": "Bearer " + token}
    assert w.http.get(spare + "/delete-plan", headers=denied).status_code == 403
    assert w.http.post(spare + "/delete", headers=denied, json={"confirm": True}).status_code == 403
    assert w.post(spare + "/delete", {"confirm": True}).json() == {"deleted": True}
    with w.app.state.sessions() as db:
        assert list(db.scalars(select(WgGroup.name))) == ["Renamed"]
    assert w.router_peers() == before


def test_last_wireguard_group_is_protected_for_unmapped_entitled_customers():
    h, auth, _ = client()

    def post(path, body):
        response = h.post(path, headers=auth, json=body)
        assert response.status_code == 200, response.text
        return response.json()

    isp = post("/api/resellers", {"name": "Branch", "max_session_cap": 2, "services": ["wireguard"]})
    policy = post("/api/groups", {"reseller_id": isp["id"], "name": "Branch policy", "session_cap": 1, "services": ["wireguard"]})
    post("/api/customers", {"reseller_id": isp["id"], "group_id": policy["id"], "username": "pending-wireguard", "password": "fixture-password"})
    wg = post("/api/wireguard/groups", {"name": "Initial", "listen_port": 51820, "server_ids": []})
    url = "/api/wireguard/groups/" + wg["id"]
    plan = h.get(url + "/delete-plan", headers=auth).json()
    assert plan["default_in_use"] and not plan["can_delete"]
    post("/api/wireguard/groups", {"name": "Alternative", "listen_port": 51820, "server_ids": []})
    plan = h.get(url + "/delete-plan", headers=auth).json()
    assert not plan["default_in_use"] and plan["can_delete"]
    post("/api/groups/" + policy["id"], {"wireguard_group_id": wg["id"]})
    plan = h.get(url + "/delete-plan", headers=auth).json()
    assert plan["customer_groups"] == 1 and plan["customers"] == 1 and not plan["can_delete"]
