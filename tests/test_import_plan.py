"""The import preview against the ACTIVE database, the reconciliation after an apply, and a second file that maps onto what was imported before.
Synthetic backups only; nothing here contacts IBSng or imports a production dump."""
import json

from tests.test_ibsng_import import approve, client, source


def upload(http, auth, text):
    made = http.post("/api/imports", headers=auth, json={"source": text})
    assert made.status_code == 200, made.text
    return made.json()["id"]


def test_the_plan_shows_isps_customers_and_logins_before_anything_is_written_and_marks_them_after():
    http, auth, app = client()
    batch = upload(http, auth, source())
    plan = http.get(f"/api/imports/{batch}/plan", headers=auth)
    assert plan.status_code == 200, plan.text
    body = plan.json()
    isps = {row["name"]: row for row in body["isps"]}
    assert set(isps) == {"root-isp", "child-isp"} and isps["root-isp"]["state"] == "new"
    assert isps["child-isp"]["state"] == "new" and isps["child-isp"]["visible"] is True and isps["child-isp"]["direct_customers"] == 0     # a real reseller is kept, empty or not
    assert isps["root-isp"]["customers"] >= 1 and isps["root-isp"]["groups"] == 1
    assert body["customers"]["new"] >= 1 and body["customers"]["already_imported"] == 0
    assert body["will_activate"] == body["customers"]["new"] and "RADIUS" not in plan.text and "correct-horse" not in plan.text
    assert body["policy"]["enable_imported_customers"] is True and body["updates"]["count"] == 0 and body["blockers"] == []
    assert http.get("/api/customers", headers=auth).json()["total"] == 0            # nothing was written
    assert approve(http, auth, batch).status_code == 200
    after = http.get(f"/api/imports/{batch}/plan", headers=auth).json()
    assert all(row["state"] == "already_imported" for row in after["isps"] if row["visible"])
    assert after["customers"]["new"] == 0 and after["customers"]["already_imported"] >= 1
    rec = http.get(f"/api/imports/{batch}/reconcile", headers=auth).json()
    assert rec["linked_by_this_batch"]["isp"] == 2 and rec["in_file"]["isp"] == 2
    assert rec["linked_by_this_batch"]["users"] == rec["in_file"]["users"] - rec["not_linked_by_this_batch"]["users"]
    assert set(rec["customers_by_status"]) == {"active"} and "root-isp" in rec["customers_per_isp"]
    rows = http.get("/api/customers", headers=auth, params={"page_size": 100}).json()["items"]
    assert rows and all(row["status"] == "active" for row in rows)                   # the Owner's policy for this import: enabled, not renewed


def test_an_imported_login_belongs_to_its_isp_holds_no_permission_and_cannot_sign_in():
    http, auth, app = client()
    batch = upload(http, auth, source())
    approve(http, auth, batch)
    isps = {row["name"]: row for row in http.get("/api/isps", headers=auth).json()["items"]}
    login = isps["root-isp"]["login"]
    assert login is not None and login["username"] == "desk" and login["status"] == "disabled"
    assert login["role"] == "reseller_admin" and login["permissions_mode"] == "explicit" and login["operations"] == []
    assert http.post("/api/login", json={"username": "desk", "password": "ibsng-reset-required"}).status_code in (400, 401, 403)
    # the Owner sets the password and the permissions in the one place
    opened = http.post(f"/api/isps/{isps['root-isp']['id']}/login", headers=auth, json={
        "password": "owner-chosen-1", "status": "active", "grants": [{"name": "customers.read"}, {"name": "groups.read"}, {"name": "resellers.read"}]})
    assert opened.status_code == 200, opened.text
    signed = http.post("/api/login", json={"username": "desk", "password": "owner-chosen-1"})
    assert signed.status_code == 200
    seen = http.get("/api/customers", headers={"Authorization": "Bearer " + signed.json()["token"]}, params={"page_size": 100}).json()
    assert seen["items"] and {row["reseller_id"] for row in seen["items"]} == {isps["root-isp"]["id"]}      # only its own ISP's customers


def test_a_second_file_maps_new_customers_onto_isps_and_groups_imported_before():
    http, auth, app = client()
    first = json.loads(source())
    second = json.loads(source())
    first_batch = upload(http, auth, json.dumps(first))
    assert approve(http, auth, first_batch).status_code == 200
    users = second["tables"]["users"]
    template = users[0]
    extra_id = max(int(row["user_id"]) for row in users) + 100
    second["tables"]["users"] = users + [{**template, "user_id": extra_id}]
    second["tables"]["normal_users"] = second["tables"]["normal_users"] + [
        {"user_id": extra_id, "normal_username": "late-arrival", "password_class": "plaintext", "normal_password": "pw123"}]
    second_batch = upload(http, auth, json.dumps(second))
    assert second_batch != first_batch
    plan = http.get(f"/api/imports/{second_batch}/plan", headers=auth).json()
    assert plan["customers"]["new"] == 1 and plan["customers"]["already_imported"] >= 1
    assert all(row["state"] == "already_imported" for row in plan["isps"] if row["visible"])
    done = approve(http, auth, second_batch)
    assert done.status_code == 200, done.text
    assert done.json()["created"]["customers"] == 1 and done.json()["created"]["isps"] == 0
    rows = http.get("/api/customers", headers=auth, params={"q": "late-arrival", "match": "exact"}).json()["items"]
    assert len(rows) == 1 and rows[0]["status"] == "active" and rows[0]["reseller_id"]
