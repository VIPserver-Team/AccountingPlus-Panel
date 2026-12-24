from tests.test_service_model_security import World


def test_disposable_admin_can_change_password_to_one_digit_and_old_login_fails():
    world = World()
    ident, delegated = world.admin("test-admin", "operator", world.a, grants=["admins.password.change"])
    path = f"/api/admins/{ident}"
    assert world.post(path, {"password": "7"}, delegated).status_code == 200
    assert world.post("/api/login", {"username": "test-admin", "password": "pw-test-admin"}).status_code == 401
    token = world.login("test-admin", "7")
    assert world.post(path, {"password": "8" * 140}, token).status_code == 200
    assert world.post("/api/login", {"username": "test-admin", "password": "7"}).status_code == 401
    assert world.login("test-admin", "8" * 140)


def test_customer_rename_and_visible_password_results_keep_isp_scope():
    world = World()
    _, delegated = world.admin("edit-a", "operator", world.a,
                               grants=["customers.read", "customers.edit", "customers.password.reveal"])
    records = world.http.get("/api/customers", headers=world.owner).json()["items"]
    by_name = {row["username"]: row["id"] for row in records}
    mine, foreign = by_name["cust-a"], by_name["cust-b"]
    assert world.post(f"/api/customers/{foreign}/username", {"username": "moved"}, delegated).status_code == 403
    renamed = world.post(f"/api/customers/{mine}/username", {"username": "renamed"}, delegated)
    assert renamed.status_code == 200 and renamed.json()["username"] == "renamed"
    assert world.post("/api/customers/credentials", {"ids": [mine, foreign]}, delegated).status_code == 403
    reveal = world.post("/api/customers/credentials", {"ids": [mine, foreign], "visible_only": True}, delegated)
    assert reveal.status_code == 200
    assert reveal.headers["cache-control"] == "no-store"
    assert [(item["id"], item["username"], item["password"]) for item in reveal.json()["items"]] == [(mine, "renamed", "pw-a")]
    assert world.post("/api/customers/credentials", {"ids": [mine], "visible_only": True, "format": "csv"}, delegated).status_code == 400
