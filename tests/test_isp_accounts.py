"""One ISP is one login. The ISP and its sign-in are made together, the Owner sets and resets the password, the permissions belong to that login,
a sub-ISP's login sits under its parent's, and a failure never leaves a half-made ISP."""
from tests.test_service_model_security import World, CLASSIC

READ = [{"name": n} for n in ("customers.read", "groups.read", "resellers.read")]


def isp_row(w, name, auth=None):
    items = w.http.get("/api/isps", headers=auth or w.owner).json()["items"]
    return next((row for row in items if row["name"] == name), None)


def make(w, name, user, password="pw-" + "x" * 8, parent=None, grants=None, auth=None, status="active"):
    login = {"username": user, "password": password, "status": status}
    if grants is not None:
        login["grants"] = grants
    return w.post("/api/isps", {"name": name, "parent_id": parent, "max_session_cap": 2, "services": ["classic_vpn"], "login": login}, auth)


def test_an_isp_and_its_one_login_are_made_in_one_step_and_the_isp_can_sign_in():
    w = World()
    made = make(w, "isp-new", "isp-new-login", grants=READ + [{"name": "customers.create"}])
    assert made.status_code == 200, made.text
    row = made.json()
    assert row["login"]["username"] == "isp-new-login" and row["login"]["status"] == "active" and row["extra_logins"] == []
    assert row["login"]["permissions_mode"] == "explicit"
    signed = w.http.post("/api/login", json={"username": "isp-new-login", "password": "pw-xxxxxxxx"})
    assert signed.status_code == 200
    auth = {"Authorization": "Bearer " + signed.json()["token"]}
    me = w.http.get("/api/me", headers=auth).json()
    assert set(me["permissions"]) == {"customers.read", "groups.read", "resellers.read", "customers.create"}
    own = w.http.get("/api/isps", headers=auth).json()["items"]
    assert [r["name"] for r in own] == ["isp-new"]                                  # an ISP sees itself and what is below it, nothing else
    assert all(r["id"] != w.a and r["id"] != w.b for r in own)


def test_a_sub_isp_login_sits_under_its_parents_login_and_the_parents_ceiling_applies():
    w = World()
    parent = make(w, "parent-isp", "parent-login", grants=READ + [{"name": "customers.create"}])
    assert parent.status_code == 200, parent.text
    child = make(w, "child-isp", "child-login", parent=parent.json()["id"], grants=READ + [{"name": "customers.create"}])
    assert child.status_code == 200, child.text
    admins = {a["username"]: a for a in w.http.get("/api/admins", headers=w.owner).json()["items"]}
    assert admins["child-login"]["parent_username"] == "parent-login"
    assert admins["parent-login"]["parent_username"] == "owner"                    # Owner -> ISP -> sub-ISP
    w.post(f"/api/isps/{parent.json()['id']}/login", {"status": "disabled"})
    token = w.http.post("/api/login", json={"username": "child-login", "password": "pw-xxxxxxxx"})
    assert token.status_code in (401, 403)                                          # a disabled parent leaves no privileged child


def test_a_duplicate_login_or_a_bad_permission_leaves_no_half_made_isp():
    w = World()
    assert make(w, "isp-one", "shared-login").status_code == 200
    again = make(w, "isp-two", "shared-login")
    assert again.status_code == 400 and isp_row(w, "isp-two") is None
    bad = make(w, "isp-three", "login-three", grants=[{"name": "no.such.permission"}])
    assert bad.status_code in (400, 403) and isp_row(w, "isp-three") is None
    assert w.post("/api/isps", {"name": "isp-four", "max_session_cap": 1, "login": {"username": " ", "password": ""}}).status_code == 400
    assert isp_row(w, "isp-four") is None


def test_the_owner_sets_resets_and_disables_an_isps_password_and_creates_a_missing_login():
    w = World()
    made = make(w, "isp-pw", "pw-login")
    isp = made.json()["id"]
    assert w.http.post("/api/login", json={"username": "pw-login", "password": "pw-xxxxxxxx"}).status_code == 200
    reset = w.post(f"/api/isps/{isp}/login", {"password": "new-secret-7"})
    assert reset.status_code == 200, reset.text
    assert w.http.post("/api/login", json={"username": "pw-login", "password": "pw-xxxxxxxx"}).status_code in (401, 403)
    assert w.http.post("/api/login", json={"username": "pw-login", "password": "new-secret-7"}).status_code == 200
    assert w.post(f"/api/isps/{isp}/login", {"status": "disabled"}).json()["login"]["status"] == "disabled"
    assert w.http.post("/api/login", json={"username": "pw-login", "password": "new-secret-7"}).status_code in (401, 403)
    # an ISP made without a login (an older one) gets its login here, and the same name cannot be reused
    bare = w.post("/api/resellers", {"name": "bare-isp", "parent_id": None, "max_session_cap": 1, "max_customers": None, "allowed_protocols": CLASSIC}).json()["id"]
    assert isp_row(w, "bare-isp")["login"] is None
    assert w.post(f"/api/isps/{bare}/login", {"username": "pw-login", "password": "x" * 8}).status_code == 400
    created = w.post(f"/api/isps/{bare}/login", {"username": "bare-login", "password": "x" * 8, "grants": READ})
    assert created.status_code == 200 and created.json()["login"]["username"] == "bare-login"
    assert w.post(f"/api/isps/{bare}/login", {"grants": READ + [{"name": "customers.create"}]}).json()["login"]["operations"].count("customers.create") == 1


def test_an_isp_with_its_own_permissions_makes_a_sub_isp_only_within_what_it_holds():
    w = World()
    boss = make(w, "boss-isp", "boss-login", grants=READ + [{"name": n} for n in ("resellers.create", "admins.create", "customers.create", "admins.read")])
    assert boss.status_code == 200, boss.text
    token = w.http.post("/api/login", json={"username": "boss-login", "password": "pw-xxxxxxxx"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    parent = boss.json()["id"]
    ok = make(w, "sub-isp", "sub-login", parent=parent, grants=READ, auth=auth)
    assert ok.status_code == 200, ok.text
    over = make(w, "sub-isp-2", "sub-login-2", parent=parent, grants=READ + [{"name": "wallet.adjust"}], auth=auth)
    assert over.status_code == 403 and isp_row(w, "sub-isp-2") is None             # more than it holds: refused, and nothing left behind
    elsewhere = make(w, "sub-isp-3", "sub-login-3", parent=w.b, grants=READ, auth=auth)
    assert elsewhere.status_code == 403                                             # outside its own branch


def test_only_the_owner_deletes_an_isp_and_only_an_empty_one():
    w = World()
    empty = make(w, "scrap-isp", "scrap-login").json()
    busy_login = w.post(f"/api/isps/{empty['id']}/delete", {})
    assert busy_login.status_code == 400 and "logins" in busy_login.text                    # its login is still there
    w.post(f"/api/admins/{empty['login']['id']}/delete", {})
    _, boss = w.admin("boss", "operator", w.a, grants=["resellers.read", "admins.read"])
    assert w.post(f"/api/isps/{empty['id']}/delete", {}, boss).status_code == 403
    assert w.post(f"/api/isps/{w.a}/delete", {}).status_code == 400                         # isp-a has a customer and a group
    assert w.post(f"/api/isps/{empty['id']}/delete", {}).status_code == 200
    assert isp_row(w, "scrap-isp") is None
