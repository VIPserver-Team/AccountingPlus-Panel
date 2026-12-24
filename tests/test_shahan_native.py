"""Shahan native contract (ported from legacy VPN-Plus): administrator login, owned users, lifecycle, subscription.

The panel is a fake that speaks the real form contract (login redirect, HTML-embedded user rows, newuser.php,
user_actions.php). Nothing here proves a live panel: `live_qualified` stays false.
"""
import base64
import re

import pytest
from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.ras.shahan import ACTIVE, INACTIVE, PanelError, ShahanClient

OWNER = "AccountingPlus:11111111-2222-3333-4444-555555555555"
OTHER = "AccountingPlus:99999999-2222-3333-4444-555555555555"


class FakePanel:
    """A Shahan panel: users keyed by name, a CSRF token, and every request recorded."""

    def __init__(self, admin=("admin", "secret")):
        self.admin, self.users, self.calls, self.next_id, self.down = admin, {}, [], 1, False
        self.links = ["vless://u@host:443?type=tcp#a", "ss://abc@host:8388#b"]

    def seed(self, name, owner="", password="pw", status=ACTIVE, devices="1", days=""):
        self.users[name] = {"id": str(self.next_id), "password": password, "info": owner, "multiuser": devices,
                            "finishdate": days, "status": status}
        self.next_id += 1

    def row(self, name):
        u = self.users[name]
        ident = u["id"]
        controls = "".join(
            f'<input name="edituser{key}{ident}" value="{value}">' for key, value in (
                ("username", name), ("password", u["password"]), ("mobile", ""), ("email", ""), ("traffic", ""),
                ("multiuser", u["multiuser"]), ("finishdate", u["finishdate"]), ("referral", ""), ("telegramid", ""),
                ("info", u["info"])))
        outputs = (f'<input name="sshqr{ident}" value="ssh://x"><input name="signboxqr{ident}" '
                   f'value="https://panel.test/sub.php?token=t{ident}">')
        return {"username": f"<b>{name}</b>", "status": f"<span>{u['status']}</span>", "actions": controls + outputs}

    def __call__(self, method, path, form=None, json_body=None, headers=None, query=None, root=False):
        self.calls.append((method, path, dict(form or {}), dict(query or {})))
        if self.down:
            return 500, {}, ""
        if path == "login.php" and method == "GET":
            return 200, {}, "<form>login</form>"
        if path == "login.php":
            ok = (form["username"], form["password"]) == self.admin
            return 302, {}, "index.php" if ok else "login.php"
        if path.startswith("/sub.php"):
            return 200, {}, base64.b64encode("\n".join(self.links).encode()).decode()
        if path == "api_index.php":
            needle = query["search[value]"]
            return 200, {"data": [self.row(n) for n in self.users if needle in n]}, ""
        if path == "newuser.php":
            prefix = "edituser" if "editusersubmit" in form else "newuser"
            name = form[prefix + "username"]
            existing = self.users.get(name)
            if existing is None:
                self.seed(name)
            u = self.users[name]
            u.update(password=form[prefix + "password"], info=form[prefix + "info"], multiuser=form[prefix + "multiuser"],
                     finishdate=form[prefix + "finishdate"])
            return 200, {}, ""
        if path == "user_actions.php":
            action, names = form["action"], form["users[]"]
            for name in names:
                if action == "delete":
                    self.users.pop(name, None)
                else:
                    self.users[name]["status"] = ACTIVE if action == "activate" else INACTIVE
            return 200, {"ok": True}, ""
        return 404, {}, ""

    def writes(self):
        return [c for c in self.calls if c[1] in {"newuser.php", "user_actions.php"}]


def client(panel=None):
    panel = panel or FakePanel()
    c = ShahanClient(panel)
    c.login("admin", "secret")
    return c, panel


def test_administrator_password_login_and_a_wrong_password():
    client()
    wrong = ShahanClient(FakePanel())
    with pytest.raises(PanelError, match="native_admin_auth_failed"):
        wrong.login("admin", "nope")
    down = FakePanel(); down.down = True
    with pytest.raises(PanelError, match="provider_unreachable"):
        ShahanClient(down).login("admin", "secret")


def test_converge_creates_an_owned_user_with_days_devices_and_state_and_is_idempotent():
    c, panel = client()
    row = c.converge("alice", "pw-1", OWNER, 30, 2, True)
    assert (row.owner, row.fields["multiuser"], row.fields["finishdate"], row.enabled) == (OWNER, "2", "30", True)
    writes = len(panel.writes())
    again = c.converge("alice", "pw-1", OWNER, 30, 2, True, remote_id=row.ident)
    assert again.ident == row.ident and len(panel.writes()) == writes            # nothing changed, nothing written


def test_lifecycle_deactivates_reactivates_and_updates_the_profile():
    c, panel = client()
    c.converge("alice", "pw-1", OWNER, 30, 1, True)
    assert not c.converge("alice", "pw-1", OWNER, 30, 1, False).enabled
    assert panel.users["alice"]["status"] == INACTIVE
    assert c.converge("alice", "pw-2", OWNER, 10, 3, True).enabled
    assert (panel.users["alice"]["password"], panel.users["alice"]["finishdate"], panel.users["alice"]["multiuser"]) == ("pw-2", "10", "3")


def test_a_panel_user_that_is_not_ours_is_never_changed_or_deleted():
    c, panel = client()
    panel.seed("bob", owner=OTHER, password="theirs")
    panel.seed("carol", owner="")                                               # made by hand, no marker
    for name in ("bob", "carol"):
        with pytest.raises(PanelError, match="remote_ownership_mismatch"):
            c.converge(name, "x", OWNER, 5, 1, True)
        with pytest.raises(PanelError, match="remote_ownership_mismatch"):
            c.delete(name, OWNER)
    assert (panel.users["bob"]["password"], "carol" in panel.users) == ("theirs", True)
    assert panel.writes() == []


def test_the_panels_own_id_must_keep_matching():
    c, panel = client()
    row = c.converge("alice", "pw", OWNER, None, 1, True)
    with pytest.raises(PanelError, match="remote_ownership_mismatch"):
        c.converge("alice", "pw", OWNER, None, 1, True, remote_id=str(int(row.ident) + 1))


def test_delete_removes_only_the_owned_user_and_is_repeatable():
    c, panel = client()
    c.converge("alice", "pw", OWNER, None, 1, True)
    c.delete("alice", OWNER)
    assert "alice" not in panel.users
    c.delete("alice", OWNER)                                                     # already gone: nothing to do


def test_malformed_input_is_refused_before_any_request():
    c, panel = client()
    with pytest.raises(PanelError, match="native_username_invalid"):
        c.read("a b")
    with pytest.raises(PanelError, match="invalid_ownership_marker"):
        c.save("alice", "pw", "VPNPlus:nope", 5)
    with pytest.raises(PanelError, match="invalid_days"):
        c.save("alice", "pw", OWNER, 0)
    with pytest.raises(PanelError, match="native_path_forbidden"):
        c._call("GET", "setting.php")
    assert panel.writes() == []


def test_the_panels_own_subscription_links_are_read_not_invented():
    c, panel = client()
    row = c.converge("alice", "pw", OWNER, None, 1, True)
    assert c.subscription_links(row) == panel.links
    panel.links = ["not a link"]
    assert c.subscription_links(row) == []                                     # only vless, vmess and ss lines count


# ----------------------------------------------------------------------------- through the unified RAS service


def world():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    auth = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]}
    reseller = http.post("/api/resellers", headers=auth, json={"name": "Lab", "max_session_cap": 4, "services": ["ssh", "classic_vpn"]}).json()["id"]
    group = http.post("/api/groups", headers=auth, json={"reseller_id": reseller, "name": "Lab", "session_cap": 2, "services": ["ssh", "classic_vpn"]}).json()["id"]
    customer = http.post("/api/customers", headers=auth, json={"reseller_id": reseller, "group_id": group, "username": "alice", "password": "pw-alice"}).json()
    panel = FakePanel()
    app.state.ras.transport_for = lambda endpoint: panel
    endpoint = http.post("/api/ras", headers=auth, json={"kind": "shahan", "name": "shahan-lab", "endpoint": "https://panel.test/",
                                                         "username": "admin", "password": "secret"}).json()["id"]
    assigned = http.post(f"/api/ras/endpoint/{endpoint}/assignments", headers=auth, json={"customer_id": customer["id"], "protocol": "ssh"}).json()
    return http, auth, app, customer, endpoint, assigned["id"], panel


def sync(http, auth, endpoint):
    return http.post(f"/api/ras/endpoint/{endpoint}/sync", headers=auth).json()


def test_sync_converges_the_customer_and_a_disabled_customer_is_switched_off_not_deleted():
    http, auth, app, customer, endpoint, assignment, panel = world()
    out = sync(http, auth, endpoint)
    assert out["ok"] is True, out
    user = panel.users["alice"]
    assert (user["info"], user["password"], user["multiuser"], user["status"]) == ("AccountingPlus:" + customer["id"], "pw-alice", "2", ACTIVE)
    entitlements = f"/api/business/customers/{customer['id']}/entitlements"
    view = http.get(entitlements, headers=auth).json()
    ssh = next(row for row in view["services"] if row["id"] == "ssh")
    assert ssh["state"] == "verified" and ssh["targets"][0]["name"] == "shahan-lab"
    retried = http.post(entitlements + "/retry", headers=auth, json={"family": "ssh"}).json()
    assert retried["results"] == [{"family": "ssh", "ok": True, "state": "verified", "code": ""}]
    assert http.post("/api/customers/" + customer["id"], headers=auth, json={"status": "disabled"}).status_code == 200
    assert sync(http, auth, endpoint)["ok"] is True
    assert panel.users["alice"]["status"] == INACTIVE and "alice" in panel.users
    listing = http.get("/api/ras", headers=auth).json()["items"]
    item = next(i for i in listing if i["id"] == endpoint)
    assert item["live_qualified"] is False


def test_a_hand_made_panel_user_with_the_same_name_is_reported_not_overwritten():
    http, auth, app, customer, endpoint, assignment, panel = world()
    panel.seed("alice", owner="", password="theirs")
    out = sync(http, auth, endpoint)
    assert out["ok"] is False and out["failed"] == 1
    assert panel.users["alice"]["password"] == "theirs" and panel.writes() == []


def test_removing_the_assignment_deletes_only_the_owned_panel_user_and_keeps_the_customer():
    http, auth, app, customer, endpoint, assignment, panel = world()
    sync(http, auth, endpoint)
    removed = http.post(f"/api/ras/endpoint/{endpoint}/assignments/{assignment}/remove", headers=auth)
    assert removed.status_code == 200 and removed.json()["customer_kept"] is True
    assert "alice" not in panel.users
    assert http.get("/api/customers/" + customer["id"], headers=auth).status_code == 200


def test_without_a_test_transport_the_real_one_is_used_and_no_switch_stands_in_front(monkeypatch):
    http, auth, app, customer, endpoint, assignment, panel = world()
    app.state.ras.transport_for = None
    out = sync(http, auth, endpoint)
    assert out["ok"] is False and out["detail"] == "provider_unreachable" and panel.calls == []                 # the test network refused the real transport

def test_filtered_panel_can_be_retired_and_endpoint_removed_without_remote_writes():
    http, auth, app, customer, endpoint, assignment, panel = world()
    assert sync(http, auth, endpoint)["ok"] is True
    path = f"/api/ras/endpoint/{endpoint}"
    placement = f"{path}/assignments/{assignment}"
    assert http.get(path, headers=auth).json()["last_error"] == ""
    assert http.get(path + "/delete-plan", headers=auth).json()["blockers"] == [{"kind": "assignments", "count": 1}]
    reseller = http.get("/api/customers/" + customer["id"], headers=auth).json()["reseller_id"]
    app.state.directory.create_admin("isp-operator", "isp-pass", "reseller_admin", reseller)
    token = http.post("/api/login", json={"username": "isp-operator", "password": "isp-pass"}).json()["token"]
    assert http.post(placement + "/abandon", headers={"Authorization": "Bearer " + token}).status_code == 403

    replacement = FakePanel()
    target = http.post("/api/ras", headers=auth, json={
        "kind": "shahan", "name": "replacement", "endpoint": "https://replacement.test/",
        "username": "admin", "password": "secret",
    }).json()["id"]
    app.state.ras.transport_for = lambda row: replacement if row.id == target else panel
    panel.down = True
    assert http.post(f"/api/ras/endpoint/{target}/assignments", headers=auth,
                     json={"customer_id": customer["id"], "protocol": "ssh"}).status_code == 200
    assert sync(http, auth, target)["ok"] is True
    assert replacement.users["alice"]["info"] == "AccountingPlus:" + customer["id"]
    calls = len(panel.calls)
    for _ in range(2):
        result = http.post(placement + "/abandon", headers=auth).json()
        assert result["ok"] and result["remote_deleted"] is False
    assert len(panel.calls) == calls and "alice" in panel.users
    assert http.get(path + "/assignments", headers=auth).json()["items"][0]["sync_state"] == "removed"
    assert http.get(path + "/delete-plan", headers=auth).json()["blockers"] == []
    assert http.delete(path, headers=auth).json()["customers_deleted"] == 0
    assert http.get("/api/customers/" + customer["id"], headers=auth).status_code == 200
