"""RAS records: every field of the Add form can be changed afterwards, a secret is replaced only when a new one is typed, and what a deletion would do is
known before it is done (and the deletion itself keeps its safeguards). Nothing here contacts a router, a panel or FreeRADIUS."""
import json

from sqlalchemy import select

from ng.models import AuditEvent, Nas, RasEndpoint
from tests.test_service_model_security import World

RADIUS = {"X-NG-Radius-Token": "radius-token"}
NAS = {"name": "mik-one", "radius_source_address": "192.0.2.10", "management_address": "192.0.2.20", "shared_secret": "first-secret-0123456789", "status": "active"}


def make_nas(w, auth=None, **over):
    made = w.post("/api/nas", {**NAS, **over}, auth)
    assert made.status_code == 200, made.text
    return made.json()["id"]


def row(w, ident):
    with w.app.state.sessions() as db:
        found = db.get(Nas, ident)
        db.expunge(found)
        return found


def secret_of(w, ident):
    return w.app.state.directory.secrets.get(row(w, ident).secret_ref).decode()


def update(w, ident, auth=None, source="nas", **body):
    return w.post(f"/api/ras/{source}/{ident}", body, auth)


def all_audit_text(w):
    with w.app.state.sessions() as db:
        return "\n".join(f"{e.action} {e.detail}" for e in db.scalars(select(AuditEvent)).all())


def open_session(w, user="cust-a", password="pw-a", address="192.0.2.10", n="1"):
    reply = w.http.post("/internal/radius/authorize", headers=RADIUS, json={
        "username": user, "auth_type": "pap", "nas_ip": address, "password": password, "acct_session_id": "s" + n, "calling_station_id": "198.51.100." + n,
        "authenticator_hex": "au" + n, "protocol": "sstp"}).json()
    assert reply["decision"] == "accept", reply
    w.http.post("/internal/radius/accounting", headers=RADIUS, json={
        "status": "Start", "username": user, "nas_ip": address, "acct_session_id": "s" + n, "event_timestamp": "2026-11-08T12:00:00+00:00",
        "class_id": reply["class"], "packet_id": 1, "authenticator_hex": "st" + n})
    return reply, "s" + n


def stop_session(w, reply, session, user="cust-a", address="192.0.2.10"):
    w.http.post("/internal/radius/accounting", headers=RADIUS, json={
        "status": "Stop", "username": user, "nas_ip": address, "acct_session_id": session, "event_timestamp": "2026-11-08T12:05:00+00:00",
        "class_id": reply["class"], "packet_id": 2, "authenticator_hex": "sp" + session})


# ----------------------------------------------------------------------------------------------------------------------- classic RAS (NAS): edit parity

def test_every_field_of_the_add_form_can_be_changed_afterwards():
    w = World()
    ident = make_nas(w)
    detail = w.http.get(f"/api/ras/nas/{ident}", headers=w.owner).json()
    assert detail["fields"] == {"name": "mik-one", "radius_source_address": "192.0.2.10", "management_address": "192.0.2.20", "status": "active", "secret_set": True, "disconnect_port": None}
    changed = update(w, ident, name="mik-renamed", radius_source_address="192.0.2.77", endpoint="192.0.2.88", shared_secret="second-secret-0123456789", status="disabled")
    assert changed.status_code == 200, changed.text
    assert set(changed.json()["changed"]) == {"name", "radius_source_address", "management_address", "shared_secret", "status"} and changed.json()["secret_changed"]
    after = w.http.get(f"/api/ras/nas/{ident}", headers=w.owner).json()
    assert after["fields"] == {"name": "mik-renamed", "radius_source_address": "192.0.2.77", "management_address": "192.0.2.88", "status": "disabled", "secret_set": True, "disconnect_port": None}
    assert secret_of(w, ident) == "second-secret-0123456789"
    back = update(w, ident, status="active")
    assert back.status_code == 200 and row(w, ident).status == "active"


def test_a_blank_secret_keeps_the_stored_one_and_a_new_one_replaces_it_and_the_old_file_goes():
    w = World()
    ident = make_nas(w)
    old_ref = row(w, ident).secret_ref
    for body in ({"shared_secret": ""}, {"shared_secret": None}, {"name": "same-secret-different-name"}, {}):
        assert update(w, ident, **body).status_code == 200
        assert row(w, ident).secret_ref == old_ref and secret_of(w, ident) == "first-secret-0123456789"            # blank is never "erase"
    short = update(w, ident, shared_secret="short")                                     # the Owner's own value: accepted, kept exactly, only warned about
    assert short.status_code == 200 and short.json()["warnings"] == ["short_secret"] and secret_of(w, ident) == "short"
    short_ref = row(w, ident).secret_ref
    assert short_ref != old_ref
    assert update(w, ident, shared_secret="a-brand-new-secret-9876").status_code == 200
    old_ref = short_ref
    assert row(w, ident).secret_ref != old_ref and secret_of(w, ident) == "a-brand-new-secret-9876"
    try:
        w.app.state.directory.secrets.get(old_ref)
        raise AssertionError("the replaced secret file is still readable")
    except (KeyError, FileNotFoundError, ValueError):
        pass


def test_no_response_and_no_audit_row_ever_carries_a_shared_secret():
    w = World()
    ident = make_nas(w)
    responses = [update(w, ident, shared_secret="a-brand-new-secret-9876"), w.http.get(f"/api/ras/nas/{ident}", headers=w.owner), w.http.get("/api/ras", headers=w.owner),
                 w.http.get("/api/nas", headers=w.owner), w.http.get(f"/api/ras/nas/{ident}/delete-plan", headers=w.owner)]
    for response in responses:
        assert "first-secret-0123456789" not in response.text and "a-brand-new-secret-9876" not in response.text
    log = all_audit_text(w)
    assert "nas.secret_change" in log and "first-secret-0123456789" not in log and "a-brand-new-secret-9876" not in log


def test_the_radius_source_address_is_validated_unique_and_not_changed_under_open_sessions():
    w = World()
    first, second = make_nas(w), make_nas(w, name="mik-two", radius_source_address="192.0.2.11")
    assert update(w, first, radius_source_address="192.0.2.11").json()["detail"] == "address_taken"
    assert update(w, first, radius_source_address="  ").json()["detail"] == "address_invalid"
    assert update(w, first, radius_source_address="1.2.3 4").json()["detail"] == "address_invalid"
    assert update(w, first, radius_source_address="x" * 65).json()["detail"] == "address_invalid"
    assert update(w, first, name="mik-two").json()["detail"] == "ras_name_taken"
    assert row(w, first).radius_source_address == "192.0.2.10" and row(w, first).name == "mik-one"
    reply, session = open_session(w)
    assert update(w, first, radius_source_address="192.0.2.55").json()["detail"] == "address_in_use"       # its live session would keep reporting from the old address
    assert update(w, first, name="mik-one", radius_source_address="192.0.2.10").status_code == 200           # writing the same value back is fine
    stop_session(w, reply, session)
    assert update(w, first, radius_source_address="192.0.2.55").status_code == 200
    new = w.http.post("/internal/radius/authorize", headers=RADIUS, json={"username": "cust-b", "auth_type": "pap", "nas_ip": "192.0.2.55", "password": "pw-b",
                                                                        "acct_session_id": "z", "authenticator_hex": "zz", "protocol": "sstp"}).json()
    old = w.http.post("/internal/radius/authorize", headers=RADIUS, json={"username": "cust-b", "auth_type": "pap", "nas_ip": "192.0.2.10", "password": "pw-b",
                                                                        "acct_session_id": "y", "authenticator_hex": "yy", "protocol": "sstp"}).json()
    assert new["decision"] == "accept" and old["decision"] == "reject" and old["reason"] == "unknown_nas"
    assert row(w, second).radius_source_address == "192.0.2.11"             # the other record was not touched


def test_each_field_needs_the_permission_of_that_field_and_a_scoped_admin_stays_in_scope():
    w = World()
    ident = make_nas(w)
    _, editor = w.admin("editor", "operator", None, grants=["ras.read", "nas.read", "nas.edit"])
    _, switcher = w.admin("switcher", "operator", None, grants=["ras.read", "nas.read", "nas.status"])
    _, viewer = w.admin("viewer", "operator", None, grants=["ras.read", "nas.read"])
    for who in (switcher, viewer):
        assert update(w, ident, who, shared_secret="not-allowed-secret-000000").status_code == 403
        assert update(w, ident, who, radius_source_address="192.0.2.99").status_code == 403
    assert update(w, ident, editor, radius_source_address="192.0.2.99", shared_secret="editor-secret-0123456789").status_code == 200
    assert update(w, ident, editor, status="disabled").status_code == 403                       # editing is not switching


# ------------------------------------------------------------------------------------------------------------------- Sanaei / Shahan records

def add_panel(w, **over):
    body = {"kind": "sanaei", "name": "panel-one", "endpoint": "https://panel.example.test:2053/", "username": "admin-user", "password": "admin-password-1"}
    made = w.post("/api/ras", {**body, **over})
    assert made.status_code == 200, made.text
    return made.json()["id"]


def stored(w, ident):
    with w.app.state.sessions() as db:
        found = db.get(RasEndpoint, ident)
        db.expunge(found)
    return found, json.loads(w.app.state.ras.secrets.get(found.credential_ref).decode())


def test_a_panel_record_edits_name_endpoint_username_and_password_and_a_blank_password_is_kept():
    w = World()
    ident = add_panel(w)
    detail = w.http.get(f"/api/ras/endpoint/{ident}", headers=w.owner).json()
    assert detail["fields"] == {"name": "panel-one", "endpoint": "https://panel.example.test:2053/", "status": "unverified", "credentials_set": True, "username": "admin-user"}
    assert "admin-password-1" not in json.dumps(detail)
    before, creds = stored(w, ident)
    assert update(w, ident, source="endpoint", password="").status_code == 200 and stored(w, ident)[0].credential_ref == before.credential_ref
    assert update(w, ident, source="endpoint", username="renamed-user").status_code == 200                       # the password stays
    _, creds = stored(w, ident)
    assert creds == {"username": "renamed-user", "password": "admin-password-1"}
    assert update(w, ident, source="endpoint", password="new-password-2").status_code == 200                     # the username stays
    _, creds = stored(w, ident)
    assert creds == {"username": "renamed-user", "password": "new-password-2"}
    saved, _ = stored(w, ident)
    assert saved.credential_ref != before.credential_ref and saved.status == "unverified" and saved.qualification == "unverified"
    changed = update(w, ident, source="endpoint", name="panel-renamed", endpoint="https://panel2.example.test:2053/")
    assert changed.status_code == 200 and set(changed.json()["changed"]) == {"name", "endpoint"}
    log = all_audit_text(w)
    assert "ras.endpoint.update" in log and "admin-password-1" not in log and "new-password-2" not in log


def test_a_panel_login_is_never_sent_to_plain_http_and_one_half_alone_cannot_make_a_login():
    w = World()
    ident = add_panel(w)
    assert update(w, ident, source="endpoint", endpoint="http://panel.example.test:2053/").json()["detail"] == "endpoint_must_be_https"
    bare = w.post("/api/ras", {"kind": "shahan", "name": "no-login", "endpoint": "https://shahan.example.test/"}).json()["id"]
    assert update(w, bare, source="endpoint", username="only-a-name").json()["detail"] == "ras_credential"
    assert update(w, bare, source="endpoint", username="u", password="p").status_code == 200
    assert update(w, ident, source="endpoint", name="panel-one").status_code == 200
    taken = update(w, bare, source="endpoint", name="panel-one")
    assert taken.status_code == 400 and taken.json()["detail"] == "ras_name_taken"


def test_a_panel_record_stays_the_owners():
    w = World()
    ident = add_panel(w)
    _, admin = w.admin("nas-admin", "operator", None, grants=["ras.read", "nas.read", "nas.edit", "nas.delete"])
    assert update(w, ident, admin, source="endpoint", password="x").status_code == 403
    assert w.http.get(f"/api/ras/endpoint/{ident}/delete-plan", headers=admin).status_code == 403
    assert w.http.get(f"/api/ras/endpoint/{ident}", headers=admin).json()["fields"]["username"] == ""        # the login name is shown to the Owner only


# --------------------------------------------------------------------------------------------------------------------------------- deletion

def test_the_delete_plan_says_what_would_happen_and_changes_nothing():
    w = World()
    free = make_nas(w, name="unused", radius_source_address="192.0.2.30")
    plan = w.http.get(f"/api/ras/nas/{free}/delete-plan", headers=w.owner).json()
    assert plan["outcome"] == "remove" and plan["blockers"] == [] and plan["kept"] == []
    assert plan["identity"] == {"radius_source_address": "192.0.2.30", "management_address": "192.0.2.20"}
    used = make_nas(w)
    reply, session = open_session(w)
    plan = w.http.get(f"/api/ras/nas/{used}/delete-plan", headers=w.owner).json()
    assert plan["outcome"] == "blocked" and plan["blockers"] == [{"kind": "open_sessions", "count": 1}] and plan["affected"] == ["cust-a"]
    assert w.http.delete(f"/api/ras/nas/{used}", headers=w.owner).json()["detail"] == "ras_in_use"          # the deletion itself still refuses
    stop_session(w, reply, session)
    plan = w.http.get(f"/api/ras/nas/{used}/delete-plan", headers=w.owner).json()
    assert plan["outcome"] == "disable" and plan["kept"] == [{"kind": "history_sessions", "count": 1}] and plan["can_disable"] is True
    for _ in range(2):
        assert w.http.get(f"/api/ras/nas/{used}/delete-plan", headers=w.owner).json() == plan             # asking twice changes nothing
    assert row(w, used).status == "active"
    gone = w.http.delete(f"/api/ras/nas/{used}", headers=w.owner).json()
    assert gone == {"ok": True, "removed": False, "status": "disabled", "kept": "referenced"} and row(w, used).status == "disabled"
    assert w.http.delete(f"/api/ras/nas/{free}", headers=w.owner).json()["removed"] is True
    assert "nas.delete" in all_audit_text(w)


def test_the_delete_plan_needs_the_delete_permission_and_a_panel_record_reports_its_assignments():
    w = World()
    ident = make_nas(w)
    _, viewer = w.admin("viewer", "operator", None, grants=["ras.read", "nas.read"])
    _, remover = w.admin("remover", "operator", None, grants=["ras.read", "nas.read", "nas.delete"])
    assert w.http.get(f"/api/ras/nas/{ident}/delete-plan", headers=viewer).status_code == 403
    assert w.http.get(f"/api/ras/nas/{ident}/delete-plan", headers=remover).status_code == 200
    panel = add_panel(w)
    assert w.http.get(f"/api/ras/endpoint/{panel}/delete-plan", headers=w.owner).json()["outcome"] == "remove"
    assert w.http.delete(f"/api/ras/endpoint/{panel}", headers=w.owner).json()["removed"] is True
    assert "ras.endpoint.delete" in all_audit_text(w)


# ------------------------------------------------------------------------------------------------------------ customers: the delete dialog's plan

def test_a_customer_with_an_open_session_is_deleted_with_the_rest_by_the_owner_only():
    w = World()
    make_nas(w)
    ids = {r["username"]: r["id"] for r in w.http.get("/api/customers", headers=w.owner).json()["items"]}
    reply, session = open_session(w)
    _, isp_admin = w.admin("isp-a-admin", "reseller_admin", w.a)
    assert w.post("/api/customers/delete", {"ids": [ids["cust-b"]], "confirm": True}, isp_admin).status_code == 403          # an ISP administrator cannot delete
    done = w.post("/api/customers/delete", {"ids": [ids["cust-a"], ids["cust-b"]], "confirm": True}).json()
    assert done["deleted"] == 2 and done["pending"] == []
    names = {r["username"] for r in w.http.get("/api/customers", headers=w.owner).json()["items"]}
    assert "cust-a" not in names and "cust-b" not in names
