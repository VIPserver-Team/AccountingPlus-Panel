"""My Account: the primary Owner changes its own login name and/or password.

Disposable SQLite and the real HTTP app. Nothing here touches another administrator, a customer or any real system; the "other administrator" is a synthetic one
made inside the test. The Owner's own login in these tests is a synthetic account, never the real one.
"""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.models import Admin, AdminGrant, AdminToken, AuditEvent
from ng.security.passwords import verify_password


class World:
    def __init__(self):
        self.app = create_app("sqlite://", "radius-token")
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "first", "owner")
        self.auth = self.login("owner", "first")

    def login(self, name, password, expected=200):
        r = self.http.post("/api/login", json={"username": name, "password": password})
        assert r.status_code == expected, r.text
        return {"Authorization": "Bearer " + r.json()["token"]} if expected == 200 else None

    def change(self, headers=None, **body):
        return self.http.post("/api/me/credentials", headers=self.auth if headers is None else headers, json=body)

    def row(self, name=None, ident=None):
        with self.app.state.sessions() as db:
            row = db.scalar(select(Admin).where(Admin.username == name)) if name else db.get(Admin, ident)
            if row is not None:
                db.expunge(row)
            return row

    def tokens(self, ident):
        with self.app.state.sessions() as db:
            return len(db.scalars(select(AdminToken).where(AdminToken.admin_id == ident)).all())

    def audit(self, action):
        with self.app.state.sessions() as db:
            return [r.detail for r in db.scalars(select(AuditEvent).where(AuditEvent.action == action)).all()]


@pytest.fixture()
def w():
    return World()


def other_admin(w, name="isp-admin", password="other-pass"):
    from ng.business.services import FAMILIES
    isp = w.http.post("/api/resellers", headers=w.auth, json={"name": "Root", "max_session_cap": 5, "services": list(FAMILIES)}).json()["id"]
    made = w.http.post("/api/admins", headers=w.auth, json={"username": name, "password": password, "role": "reseller_admin", "reseller_id": isp, "grants": [{"name": "customers.read"}]})
    assert made.status_code == 200, made.text
    return made.json()["id"]


# ------------------------------------------------------------------------------------------------ the three kinds of change

def test_username_only_keeps_the_password_the_id_the_role_and_the_grants(w):
    before = w.row("owner")
    assert w.change(current_password="first", new_username="boss").status_code == 200
    after = w.row(ident=before.id)
    assert (after.id, after.role, after.status, after.password_hash, after.created_at) == (before.id, "owner", "active", before.password_hash, before.created_at)
    assert after.username == "boss"
    w.login("boss", "first")                                        # the new name with the SAME password
    w.login("owner", "first", expected=401)                         # the old name is gone


def test_password_only_keeps_the_name_and_the_old_password_stops_working(w):
    ident = w.row("owner").id
    assert w.change(current_password="first", new_password="second").status_code == 200
    w.login("owner", "second")
    w.login("owner", "first", expected=401)
    assert w.row(ident=ident).role == "owner"


def test_both_in_one_operation(w):
    r = w.change(current_password="first", new_username="boss", new_password="z")
    assert r.status_code == 200
    assert r.json() == {"username": "boss", "username_changed": True, "password_changed": True, "sessions_ended": 1}          # the one session the fixture opened

    w.login("boss", "z")
    w.login("owner", "first", expected=401)
    w.login("boss", "first", expected=401)
    w.login("owner", "z", expected=401)


def test_a_one_character_password_a_digit_and_unicode_are_accepted_exactly_as_typed(w):
    assert w.change(current_password="first", new_password="7").status_code == 200
    w.login("owner", "7")
    auth = w.login("owner", "7")
    assert w.change(headers=auth, current_password="7", new_password="0").status_code == 200
    auth = w.login("owner", "0")
    assert w.change(headers=auth, current_password="0", new_password="رمز عبور ۱۲۳").status_code == 200
    auth = w.login("owner", "رمز عبور ۱۲۳")
    assert w.change(headers=auth, current_password="رمز عبور ۱۲۳", new_password="  spaced  ").status_code == 200
    w.login("owner", "  spaced  ")
    w.login("owner", "spaced", expected=401)                         # nothing was trimmed


def test_the_stored_password_is_an_argon2_hash_and_no_plaintext_reaches_the_audit_log_or_the_response(w):
    r = w.change(current_password="first", new_username="boss", new_password="very-secret-new")
    assert "very-secret-new" not in r.text and "first" not in json.dumps(r.json())
    row = w.row("boss")
    assert row.password_hash.startswith("$argon2") and verify_password(row.password_hash, "very-secret-new")
    logged = json.dumps(w.audit("admin.credentials.change")) + json.dumps(w.audit("admin.credentials.change_failed"))
    assert "very-secret-new" not in logged and '"first"' not in logged and "boss" in logged


# ------------------------------------------------------------------------------------------------ the current password is always required

def test_a_wrong_or_missing_current_password_changes_nothing_even_with_a_live_session(w):
    before = w.row("owner")
    r = w.change(current_password="nope", new_username="boss", new_password="x")
    assert r.status_code == 403 and r.json()["detail"] == "current_password_wrong"          # 403, never 401: the panel must not sign the Owner out for a typo
    assert w.change(new_username="boss").status_code == 422                                  # no current password at all
    assert w.change(current_password="", new_username="boss").status_code == 422
    after = w.row("owner")
    assert (after.username, after.password_hash) == (before.username, before.password_hash)
    assert w.http.get("/api/me", headers=w.auth).status_code == 200                           # the session survived the failed attempts
    assert any("current_password_wrong" in d for d in w.audit("admin.credentials.change_failed"))


def test_five_wrong_answers_lock_the_form_then_even_the_right_one_waits(w, monkeypatch):
    for _ in range(5):
        assert w.change(current_password="bad", new_password="x").json()["detail"] == "current_password_wrong"
    r = w.change(current_password="first", new_password="x")
    assert r.status_code == 403 and r.json()["detail"] == "credential_form_locked"
    assert w.row("owner").username == "owner"
    import ng.domain.directory as directory_module
    real = directory_module.time.monotonic
    monkeypatch.setattr(directory_module.time, "monotonic", lambda: real() + 901)             # after the fifteen minutes the form opens again
    assert w.change(current_password="first", new_password="x").status_code == 200


def test_the_old_route_cannot_change_the_owners_password_without_the_current_one(w):
    ident = w.row("owner").id
    r = w.http.post(f"/api/admins/{ident}", headers=w.auth, json={"password": "sneaky"})
    assert r.status_code == 400 and r.json()["detail"] == "owner_password_via_account"
    w.login("owner", "first")
    w.login("owner", "sneaky", expected=401)


# ------------------------------------------------------------------------------------------------ names: uniqueness, shape, normalisation

def test_a_name_that_is_taken_is_refused_in_every_letter_case_and_nothing_changes(w):
    other_admin(w, "isp-admin")
    for taken in ("isp-admin", "ISP-Admin"):
        r = w.change(current_password="first", new_username=taken, new_password="x")
        assert r.status_code == 400 and r.json()["detail"] == "admin_exists"
    after = w.row("owner")
    assert after.username == "owner" and verify_password(after.password_hash, "first")       # the password change in the same request was not applied either
    w.login("owner", "first")


def test_a_wrong_current_password_never_reveals_whether_a_name_is_taken(w):
    other_admin(w, "isp-admin")
    taken = w.change(current_password="bad", new_username="isp-admin")
    free = w.change(current_password="bad", new_username="free-name")
    assert (taken.status_code, taken.json()) == (free.status_code, free.json())


@pytest.mark.parametrize("bad", ["", "   ", "has space", "tab\tname", "new\nline", "x" * 65, "nul\x00name", "zero\u200bwidth", "\u202eevil", "nbsp\u00a0name"])
def test_an_invalid_name_is_refused(w, bad):
    r = w.change(current_password="first", new_username=bad)
    assert r.status_code == 400 and r.json()["detail"] == "login_name_invalid"
    assert w.row("owner").username == "owner"


def test_the_name_is_trimmed_and_keeps_its_case_and_unicode(w):
    assert w.change(current_password="first", new_username="  Boss.Ramin@Home  ").json()["username"] == "Boss.Ramin@Home"
    w.login("Boss.Ramin@Home", "first")
    w.login("boss.ramin@home", "first", expected=401)                # login stays exact, as it always was
    auth = w.login("Boss.Ramin@Home", "first")
    assert w.change(headers=auth, current_password="first", new_username="رامین").status_code == 200
    w.login("رامین", "first")


def test_the_owner_can_take_the_name_owner_back_and_change_only_its_letter_case(w):
    assert w.change(current_password="first", new_username="boss").status_code == 200
    auth = w.login("boss", "first")
    assert w.change(headers=auth, current_password="first", new_username="owner").status_code == 200
    auth = w.login("owner", "first")
    assert w.change(headers=auth, current_password="first", new_username="Administrator").status_code == 200       # a case-only edit of its own name is not a clash with itself
    w.login("Administrator", "first")


def test_nothing_to_change_is_refused_and_ends_no_session(w):
    for body in ({"current_password": "first"}, {"current_password": "first", "new_username": "owner"}, {"current_password": "first", "new_password": "first"},
                 {"current_password": "first", "new_username": "owner", "new_password": "first"}):
        r = w.change(**body)
        assert r.status_code == 400 and r.json()["detail"] == "nothing_to_change", body
    assert w.http.get("/api/me", headers=w.auth).status_code == 200


def test_an_empty_new_password_is_refused_and_so_is_an_oversized_one(w):
    assert w.change(current_password="first", new_password="").status_code == 422
    assert w.change(current_password="first", new_password="x" * 1025).status_code == 422
    assert w.change(current_password="first", new_password="x" * 1024).status_code == 200


# ------------------------------------------------------------------------------------------------ identity, sessions, other administrators

def test_the_owners_sessions_end_and_nobody_elses_do(w):
    other_admin(w, "isp-admin", "other-pass")
    second = w.login("owner", "first")                               # a second browser of the Owner
    theirs = w.login("isp-admin", "other-pass")
    ident = w.row("owner").id
    assert w.tokens(ident) == 2
    r = w.change(current_password="first", new_username="boss")
    assert r.status_code == 200 and r.json()["sessions_ended"] == 2
    assert w.tokens(ident) == 0
    assert w.http.get("/api/me", headers=w.auth).status_code == 401           # the session that made the change
    assert w.http.get("/api/me", headers=second).status_code == 401           # and the other one
    assert w.http.get("/api/me", headers=theirs).status_code == 200            # another administrator is not signed out
    auth = w.login("boss", "first")
    me = w.http.get("/api/me", headers=auth).json()
    assert me["id"] == ident and me["role"] == "owner" and me["username"] == "boss"
    assert w.http.get("/api/resellers", headers=auth).status_code == 200       # full administrative access after the change


def test_other_administrators_and_their_grants_are_not_modified(w):
    ident = other_admin(w, "isp-admin", "other-pass")
    with w.app.state.sessions() as db:
        before = (db.get(Admin, ident).password_hash, db.get(Admin, ident).username, sorted(g.permission for g in db.scalars(select(AdminGrant).where(AdminGrant.admin_id == ident))))
    w.change(current_password="first", new_username="boss", new_password="second")
    with w.app.state.sessions() as db:
        after = (db.get(Admin, ident).password_hash, db.get(Admin, ident).username, sorted(g.permission for g in db.scalars(select(AdminGrant).where(AdminGrant.admin_id == ident))))
    assert before == after
    w.login("isp-admin", "other-pass")


def test_only_the_primary_owner_may_use_it(w):
    ident = other_admin(w, "isp-admin", "other-pass")
    theirs = w.login("isp-admin", "other-pass")
    r = w.change(headers=theirs, current_password="other-pass", new_password="mine")
    assert r.status_code == 403 and r.json()["detail"] == "owner_only"
    w.login("isp-admin", "other-pass")                               # untouched
    w.http.post(f"/api/admins/{ident}/god", headers=w.auth, json={"enabled": True})                       # a GOD administrator is not the Owner
    r = w.change(headers=w.login("isp-admin", "other-pass"), current_password="other-pass", new_password="mine")
    assert r.status_code == 403 and r.json()["detail"] == "owner_only"
    assert w.http.post("/api/me/credentials", json={"current_password": "x", "new_password": "y"}).status_code in (401, 403)       # no token at all


def test_the_admin_pages_still_mark_the_renamed_owner_and_the_name_owner_stays_reserved(w):
    ident = w.row("owner").id
    w.change(current_password="first", new_username="boss")
    auth = w.login("boss", "first")
    detail = w.http.get(f"/api/admins/{ident}", headers=auth).json()
    assert detail["owner"] is True and detail["parent_state"] == "owner" and detail["username"] == "boss"      # the Owner is the owner ROLE, whatever its login name
    r = w.http.post("/api/admins", headers=auth, json={"username": "owner", "password": "x", "role": "reseller_admin"})
    assert r.status_code == 400 and r.json()["detail"] == "owner_protected"                                    # "owner" stays reserved for the importer and the installer
    assert w.http.post(f"/api/admins/{ident}/god", headers=auth, json={"enabled": True}).json()["detail"] == "owner_protected"



def test_the_owner_signs_in_as_administrator_and_no_other_administrator_can_take_that_name(w):
    """The installation's one owner account is named Administrator (installer default); renaming keeps its identity, sessions renew under the
    new name, and no second administrator may be created as owner or under a look-alike of the reserved names."""
    ident = w.row("owner").id
    assert w.change(current_password="first", new_username="Administrator").status_code == 200
    auth = w.login("Administrator", "first")
    me = w.http.get("/api/me", headers=auth).json()
    assert me["role"] == "owner" and me["id"] == ident and me["username"] == "Administrator"
    for name, role in (("administrator", "reseller_admin"), ("ADMINISTRATOR", "operator"), ("Administrator", "operator"), ("someone", "owner")):
        r = w.http.post("/api/admins", headers=auth, json={"username": name, "password": "x" * 12, "role": role})
        assert r.status_code == 400 and r.json()["detail"] == "owner_protected", (name, r.text)
    assert w.http.post("/api/logout", headers=auth).status_code in (200, 204)
    assert w.http.get("/api/me", headers=auth).status_code == 401                         # signed out means signed out
    installer = Path(__file__).resolve().parents[1] / "deploy/installer/accountingplus.py"      # read, not imported: importing the `deploy` package shadows deploy/ubuntu/deploy.py for later tests
    assert "Administrator sign-in name [Administrator]" in installer.read_text()

def test_a_successful_change_forgets_the_remembered_fresh_confirmation(w):
    assert w.http.post("/api/me/confirm-password", headers=w.auth, json={"password": "first"}).status_code == 200
    ident = w.row("owner").id
    assert w.app.state.fresh._until.get(ident)
    w.change(current_password="first", new_password="second")
    assert not w.app.state.fresh._until.get(ident)


def test_the_response_is_never_cached(w):
    r = w.change(current_password="first", new_password="second")
    assert "no-store" in r.headers["cache-control"]


def test_the_deployment_gate_finds_the_owner_by_role_not_by_the_name_owner():
    import pathlib
    text = (pathlib.Path(__file__).resolve().parents[1] / "deploy" / "ubuntu" / "deploy.py").read_text()
    assert "username == \"owner\"" not in text and "username = 'owner'" not in text
    assert "role = 'owner'" in text and "Admin.role == \"owner\"" in text
    for name in ("seed.py", "register_nas.py"):
        helper = (pathlib.Path(__file__).resolve().parents[1] / "deploy" / "radius" / name).read_text()
        assert "username == \"owner\"" not in helper


def test_the_server_side_reset_still_finds_an_owner_that_renamed_its_login(tmp_path):
    """The one recovery path in the repository (the installer's `reset-password`) is given the username it was installed with; after My account renamed the login it must still reach the Owner."""
    import importlib.util
    from pathlib import Path
    database = tmp_path / "ng.sqlite"
    app = create_app(f"sqlite:///{database}", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "first", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "first"}).json()["token"]
    assert http.post("/api/me/credentials", headers={"Authorization": "Bearer " + token}, json={"current_password": "first", "new_username": "boss"}).status_code == 200
    spec = importlib.util.spec_from_file_location("installer_application", Path(__file__).resolve().parents[1] / "deploy" / "installer" / "application.py")
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    config, state = tmp_path / "config", tmp_path / "state"
    config.mkdir()
    state.mkdir()
    (config / "database.url").write_text(f"sqlite:///{database}")
    app.state.directory.create_admin("operator", "operator-original", "operator")
    result = adapter.execute("reset-password", {"username": "owner", "password": "recovered"}, config, state)
    assert result["owner_username"] == "boss"
    owner_token = http.post("/api/login", json={"username": "boss", "password": "recovered"}).json()["token"]
    auth = {"Authorization": "Bearer " + owner_token}
    assert http.get("/api/me", headers=auth).json()["role"] == "owner"
    operator_token = http.post("/api/login", json={"username": "operator", "password": "operator-original"}).json()["token"]
    assert http.post("/api/me/credentials", headers={"Authorization": "Bearer " + operator_token},
                     json={"current_password": "recovered", "new_password": "unauthorized"}).status_code == 403
    assert http.post("/api/login", json={"username": "boss", "password": "recovered"}).status_code == 200
    assert http.post("/api/login", json={"username": "owner", "password": "recovered"}).status_code == 401
