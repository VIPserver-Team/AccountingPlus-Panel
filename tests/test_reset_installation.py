"""The installation reset: every business row and the secrets only they used go in one transaction; the schema, the migration ledger and
the one owner account (renamed Administrator, sessions ended) stay; it refuses while writers run or without the exact confirmation; the
application starts clean afterwards. Needs NG_DATABASE_URL (a disposable PostgreSQL whose role may create databases)."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import make_url

from native_radius_harness import database_url, drop_databases
from ng.api.app import create_app
from ng.db import make_engine
from ng.ops import reset_installation as reset
from ng.security.secrets import FileSecretStore

pytestmark = pytest.mark.skipif(not database_url(), reason="NG_DATABASE_URL is not set")


@pytest.fixture
def installation(tmp_path, monkeypatch):
    base = database_url()
    name = f"{make_url(base).database}_reset"[:63]
    admin = make_engine(base).execution_options(isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        connection.execute(text(f'CREATE DATABASE "{name}"'))
    admin.dispose()
    url = make_url(base).set(database=name).render_as_string(hide_password=False)
    state = tmp_path / "state"
    (state / "secrets").mkdir(parents=True, mode=0o700)
    (state / "radius-sync").mkdir()
    (state / "radius-sync" / "selection.json").write_text("{}")
    (state / "shared-state.sqlite").write_text("x")
    monkeypatch.setenv("NG_DATABASE_URL", url)
    monkeypatch.setattr(reset, "STATE", state)
    monkeypatch.setattr(reset, "_writers_running", lambda: [])
    secrets = FileSecretStore(state / "secrets")
    app = create_app(url, "radius-token", secret_store=secrets)
    http = TestClient(app)
    d = app.state.directory
    d.create_admin("owner", "owner-password-1", "owner")
    owner = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "owner", "password": "owner-password-1"}).json()["token"]}
    root = http.get("/api/resellers", headers=owner).json()["items"][0]["id"] if http.get("/api/resellers", headers=owner).json()["items"] else \
        http.post("/api/resellers", headers=owner, json={"name": "Root", "max_session_cap": -1, "allowed_protocols": ["sstp"]}).json()["id"]
    isp = http.post("/api/resellers", headers=owner, json={"name": "IspA", "parent_id": root, "max_session_cap": 5, "allowed_protocols": ["sstp"]}).json()["id"]
    group = http.post("/api/groups", headers=owner, json={"name": "g1", "reseller_id": isp, "protocols": ["sstp"], "session_cap": 1}).json()["id"]
    for index in range(3):
        made = http.post("/api/customers", headers=owner, json={"reseller_id": isp, "group_id": group, "username": f"cust{index}", "password": "Secret-pass-1"})
        assert made.status_code == 200, made.text
    http.post("/api/admins", headers=owner, json={"username": "ispadmin", "password": "x" * 14, "role": "reseller_admin", "reseller_id": isp})
    yield {"url": url, "state": state, "app": app, "http": http, "owner": owner, "secrets": secrets}
    app.state.engine.dispose()
    drop_databases(base, (url,))


def test_everything_but_the_schema_and_the_administrator_goes_in_one_step(installation):
    before = reset.plan()
    assert before["delete"]["customers"] == 3 and before["admins"] == {"total": 2, "kept": 1} and before["secret_files"] > 0
    installation["app"].state.engine.dispose()
    with pytest.raises(SystemExit, match="refused"):
        reset.run("reset")
    (installation["state"] / "secrets" / "router_ed25519").write_text("a key a unit points at")
    out = reset.run(reset.CONFIRM)
    assert out["rows_deleted"] > 0 and out["secrets_left"] == 1 and "radius-sync/selection.json" in out["state_files_removed"]
    assert out["secrets_not_from_the_store"] == ["router_ed25519"]                     # never a file the store did not make: reported, kept
    after = reset.verify()
    assert after["non_empty"] == {"admins": 1, "audit_events": 1}                      # the Administrator and the record of this reset
    assert after["admins"] == [("Administrator", "owner", "active")] and all(v == 0 for v in after["business"].values())
    engine = make_engine(installation["url"])
    with engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM schema_migrations")).scalar() > 50
        assert connection.execute(text("SELECT action FROM audit_events")).scalar() == "system.reset"
    engine.dispose()


def test_the_administrator_signs_in_with_the_old_password_and_old_sessions_are_gone(installation):
    installation["app"].state.engine.dispose()
    reset.run(reset.CONFIRM)
    app = create_app(installation["url"], "radius-token", secret_store=installation["secrets"])        # the API starting again on the clean database
    http = TestClient(app)
    assert http.get("/api/me", headers=installation["owner"]).status_code == 401
    token = http.post("/api/login", json={"username": "Administrator", "password": "owner-password-1"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    me = http.get("/api/me", headers=auth).json()
    assert me["role"] == "owner" and me["username"] == "Administrator"
    assert http.get("/api/customers?page_size=1", headers=auth).json()["total"] == 0
    made = http.post("/api/resellers", headers=auth, json={"name": "Fresh", "max_session_cap": -1, "allowed_protocols": ["sstp"]})
    assert made.status_code == 200, made.text                                               # the clean installation works from zero
    app.state.engine.dispose()


def test_it_refuses_while_a_writer_runs(installation, monkeypatch):
    monkeypatch.setattr(reset, "_writers_running", lambda: ["vpnplus-nextgen-api"])
    with pytest.raises(SystemExit, match="stop the writers"):
        reset.run(reset.CONFIRM)


def test_the_command_line_password_reset_ends_the_sessions_and_the_new_password_works(installation):
    installation["app"].state.engine.dispose()
    with pytest.raises(SystemExit, match="12 characters"):
        reset.reset_password("short")
    assert reset.reset_password("A-new-long-password-1")["username"] == "owner"
    app = create_app(installation["url"], "radius-token", secret_store=installation["secrets"])
    http = TestClient(app)
    assert http.get("/api/me", headers=installation["owner"]).status_code == 401
    assert http.post("/api/login", json={"username": "owner", "password": "A-new-long-password-1"}).status_code == 200
    app.state.engine.dispose()
