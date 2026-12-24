"""RAS devices and the WireGuard inventory have one permission per kind of action. Viewing never changes anything, a record change needs
the permission of that change, a panel record stays the Owner's, and a revoked permission stops working on the very next request."""
from tests.test_service_model_security import World

NAS = {"name": "mik-test", "radius_source_address": "192.0.2.10", "management_address": "192.0.2.10", "shared_secret": "x" * 20}


def nas_id(w, auth=None, **over):
    made = w.post("/api/nas", {**NAS, **over}, auth)
    assert made.status_code == 200, made.text
    return made.json()["id"]


def test_viewing_ras_devices_does_not_let_anyone_change_or_delete_them():
    w = World()
    existing = nas_id(w)
    _, viewer = w.admin("viewer", "operator", None, grants=["ras.read", "nas.read"])
    assert w.http.get("/api/ras", headers=viewer).status_code == 200
    assert w.post(f"/api/ras/nas/{existing}", {"status": "disabled"}, viewer).status_code == 403
    assert w.post(f"/api/ras/nas/{existing}", {"name": "renamed"}, viewer).status_code == 403
    assert w.http.delete(f"/api/ras/nas/{existing}", headers=viewer).status_code == 403
    assert w.post("/api/nas", {**NAS, "name": "n2", "radius_source_address": "192.0.2.11"}, viewer).status_code == 403


def test_each_ras_action_needs_its_own_permission():
    w = World()
    existing = nas_id(w)
    _, creator = w.admin("creator", "operator", None, grants=["ras.read", "nas.read", "nas.create"])
    _, editor = w.admin("editor", "operator", None, grants=["ras.read", "nas.read", "nas.edit"])
    _, switcher = w.admin("switcher", "operator", None, grants=["ras.read", "nas.read", "nas.status"])
    _, remover = w.admin("remover", "operator", None, grants=["ras.read", "nas.read", "nas.delete"])
    other = nas_id(w, creator, name="by-creator", radius_source_address="192.0.2.12")          # a creator can register
    assert w.post(f"/api/ras/nas/{other}", {"name": "nope"}, creator).status_code == 403          # but not edit, switch or delete
    assert w.post(f"/api/ras/nas/{other}", {"status": "disabled"}, creator).status_code == 403
    assert w.http.delete(f"/api/ras/nas/{other}", headers=creator).status_code == 403
    assert w.post(f"/api/ras/nas/{existing}", {"name": "mik-renamed", "management_address": "192.0.2.99"}, editor).status_code == 200
    assert w.post(f"/api/ras/nas/{existing}", {"endpoint": "192.0.2.98"}, editor).status_code == 200
    assert w.post(f"/api/ras/nas/{existing}", {"status": "disabled"}, editor).status_code == 403   # editing is not switching
    assert w.post(f"/api/ras/nas/{existing}", {"status": "disabled"}, switcher).status_code == 200
    assert w.post(f"/api/ras/nas/{existing}", {"name": "by-switcher"}, switcher).status_code == 403
    assert w.post(f"/api/ras/nas/{existing}", {"name": "both", "status": "active"}, switcher).status_code == 403   # a combined change needs both
    assert w.http.delete(f"/api/ras/nas/{other}", headers=remover).status_code == 200
    rows = {row["id"]: row for row in w.http.get("/api/ras", headers=w.owner).json()["items"]}
    assert other not in rows and rows[existing]["status"] == "disabled" and rows[existing]["endpoint"] == "192.0.2.98"


def test_a_ras_with_history_is_switched_off_not_deleted_and_an_unused_one_is_deleted():
    w = World()
    unused = nas_id(w)
    assert w.http.delete(f"/api/ras/nas/{unused}", headers=w.owner).json()["removed"] is True
    group = w.group_a
    used = nas_id(w, name="in-use", radius_source_address="192.0.2.20")
    assert w.post(f"/api/groups/{group}", {"permitted_ras": ["nas:" + used]}).status_code == 200
    kept = w.http.delete(f"/api/ras/nas/{used}", headers=w.owner).json()
    assert kept["removed"] is False and kept["status"] == "disabled"


def test_a_ras_can_be_registered_disabled_and_a_scoped_admin_can_register_with_the_permission():
    w = World()
    _, isp_admin = w.admin("isp-admin", "reseller_admin", w.a, grants=["ras.read", "nas.read", "nas.create"])
    made = w.post("/api/nas", {**NAS, "status": "disabled"}, isp_admin)
    assert made.status_code == 200
    assert {row["id"]: row for row in w.http.get("/api/ras", headers=w.owner).json()["items"]}[made.json()["id"]]["status"] == "disabled"
    assert w.post("/api/nas", {**NAS, "name": "bad", "radius_source_address": "192.0.2.30", "status": "weird"}, isp_admin).status_code == 400
    assert w.post("/api/nas", {**NAS, "name": "dup"}, isp_admin).status_code in (400, 409)       # the RADIUS source address is unique


def test_an_admin_limited_to_some_ras_devices_cannot_add_or_change_one_outside_its_list():
    w = World()
    existing = nas_id(w)
    admin_id, limited = w.admin("limited", "operator", None, grants=["ras.read", "nas.read", "nas.create", "nas.edit"])
    assert w.post("/api/nas", {**NAS, "name": "before", "radius_source_address": "192.0.2.39"}, limited).status_code == 200   # unrestricted so far
    # an imported "RAS ACCESS" list restricts the administrator to those devices; a token that matches none leaves it with none
    granted = w.post(f"/api/admins/{admin_id}/grants", {"grants": [{"name": n, "value": ""} for n in ("ras.read", "nas.read", "nas.create", "nas.edit")]
                                                          + [{"name": "RAS ACCESS", "value": "no-such-ras"}]})
    assert granted.status_code == 200, granted.text
    assert w.post("/api/nas", {**NAS, "name": "extra", "radius_source_address": "192.0.2.40"}, limited).status_code == 403
    assert w.post(f"/api/ras/nas/{existing}", {"name": "x1"}, limited).status_code == 403          # outside its RAS list


def test_a_panel_record_is_the_owners_whatever_ras_permission_is_held():
    w = World()
    _, boss = w.admin("boss", "operator", None, grants=["ras.read", "nas.read", "nas.write", "wireguard.write"])
    assert w.post("/api/ras", {"kind": "sanaei", "name": "panel-x", "endpoint": "https://panel.example.test:2053/p/"}, boss).status_code == 403
    made = w.post("/api/ras", {"kind": "sanaei", "name": "panel-x", "endpoint": "https://panel.example.test:2053/p/"})
    assert made.status_code == 200, made.text
    panel = made.json()["id"]
    assert w.post(f"/api/ras/endpoint/{panel}", {"name": "renamed"}, boss).status_code == 403
    assert w.http.delete(f"/api/ras/endpoint/{panel}", headers=boss).status_code == 403
    assert w.http.delete(f"/api/ras/endpoint/{panel}", headers=w.owner).status_code == 200


def test_wireguard_has_one_permission_per_kind_of_action_and_never_writes_a_router():
    w = World()
    _, viewer = w.admin("wg-view", "operator", None, grants=["wireguard.read"])
    _, creator = w.admin("wg-create", "operator", None, grants=["wireguard.read", "wireguard.create"])
    _, editor = w.admin("wg-edit", "operator", None, grants=["wireguard.read", "wireguard.edit", "ras.read"])
    _, syncer = w.admin("wg-sync", "operator", None, grants=["wireguard.read", "wireguard.sync"])
    server = {"name": "edge", "ssh_target": "edge.example", "endpoint": "203.0.113.5", "listen_port": 51820}
    assert w.post("/api/wireguard/servers", server, viewer).status_code == 403
    assert w.post("/api/wireguard/servers", server, editor).status_code == 403
    made = w.post("/api/wireguard/servers", server, creator)
    assert made.status_code == 200, made.text
    sid = made.json()["id"]
    assert w.post(f"/api/wireguard/servers/{sid}", {"endpoint": "203.0.113.6"}, creator).status_code == 403   # creating is not editing
    assert w.post(f"/api/wireguard/servers/{sid}", {"endpoint": "203.0.113.6"}, editor).status_code == 200
    assert w.post(f"/api/ras/wireguard/{sid}", {"status": "disabled"}, editor).status_code == 200
    assert w.post(f"/api/ras/wireguard/{sid}", {"status": "active"}, editor).status_code == 200
    assert w.http.delete(f"/api/ras/wireguard/{sid}", headers=editor).status_code == 403                      # deleting is its own permission
    assert w.post("/api/wireguard/peers", {"group_id": "x", "name": "p", "customer_id": None}, viewer).status_code == 403
    # a sync holder is still stopped by the Owner's per-router approval: nothing reaches a router that was not approved
    group = w.post("/api/wireguard/groups", {"name": "g1", "subnet": "10.200.0.0/18", "server_ids": [sid], "endpoint_domain": "wg.example.test"}, creator)
    assert group.status_code == 200, group.text
    synced = w.post(f"/api/wireguard/groups/{group.json()['id']}/sync", {}, syncer)
    assert synced.status_code == 200 and all(item.get("error") == "write_not_approved" for item in synced.json().get("servers", []))
    assert w.post(f"/api/wireguard/servers/{sid}/approve-writes", {"scope": "x", "confirm_name": "edge"}, syncer).status_code == 403
    assert w.http.delete(f"/api/ras/wireguard/{sid}", headers=w.owner).status_code in (200, 400, 409)


def test_a_broad_write_grant_still_means_every_precise_one_and_cannot_be_passed_on_beyond_what_is_held():
    w = World()
    _, old = w.admin("old", "operator", None, grants=["ras.read", "nas.read", "nas.write", "admins.read", "admins.write"])
    me = w.http.get("/api/me", headers=old).json()["permissions"]
    assert {"nas.create", "nas.edit", "nas.status", "nas.delete"} <= set(me)
    target, _ = w.admin("kid", "operator", None, grants=["ras.read"])
    assert w.post(f"/api/admins/{target}/grants", {"grants": [{"name": "nas.create", "value": ""}]}, old).status_code == 200
    assert w.post(f"/api/admins/{target}/grants", {"grants": [{"name": "wireguard.create", "value": ""}]}, old).status_code == 403   # not held


def test_a_revoked_permission_stops_working_on_the_next_request_with_the_same_token():
    w = World()
    admin_id, auth = w.admin("temp", "operator", None, grants=["ras.read", "nas.read", "nas.create"])
    assert w.post("/api/nas", NAS, auth).status_code == 200
    assert w.post(f"/api/admins/{admin_id}/grants", {"grants": [{"name": "ras.read", "value": ""}, {"name": "nas.read", "value": ""}]}).status_code == 200
    assert w.post("/api/nas", {**NAS, "name": "again", "radius_source_address": "192.0.2.50"}, auth).status_code == 403
    assert w.http.get("/api/ras", headers=auth).status_code == 200                                    # what is still granted still works


def test_a_group_carries_an_optional_description_that_groups_edit_changes():
    w = World()
    made = w.post("/api/groups", {"reseller_id": w.a, "name": "with-note", "session_cap": 1, "protocols": ["sstp"], "description": "  weekly plan  "})
    assert made.status_code == 200, made.text
    gid = made.json()["id"]
    row = lambda auth=None: next(g for g in w.http.get("/api/groups", headers=auth or w.owner).json()["items"] if g["id"] == gid)
    assert row()["description"] == "weekly plan"
    _, policy_only = w.admin("pol", "operator", w.a, grants=["groups.read", "groups.policy", "resellers.read"])
    assert w.post(f"/api/groups/{gid}", {"description": "nope"}, policy_only).status_code == 403           # a note is a plain edit, not a policy
    _, editor = w.admin("ed", "operator", w.a, grants=["groups.read", "groups.edit", "resellers.read"])
    assert w.post(f"/api/groups/{gid}", {"description": "new note"}, editor).status_code == 200
    assert row()["description"] == "new note"
    assert w.post(f"/api/groups/{gid}", {"session_cap": 2}).status_code == 200 and row()["description"] == "new note"   # untouched by other edits
    assert w.post(f"/api/groups/{gid}", {"description": ""}).status_code == 200 and row()["description"] == ""
