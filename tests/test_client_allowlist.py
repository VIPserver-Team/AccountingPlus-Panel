"""The Customer API test-user allowlist: it fails closed and never reveals who is on it."""
import json

import pytest
from sqlalchemy import func, select

from ng.models import AuditEvent, ClientSession, ClientSettings, Customer
from tests.test_client_api import SERVICES, TEMPLATE, PSK, World


@pytest.fixture()
def w(tmp_path):
    world = World(tmp_path, services=False)
    with world.app.state.sessions() as db:                     # the Owner switched the app off and restricted it earlier (a new install starts on and open)
        row = db.get(ClientSettings, "default")
        row.enabled, row.restricted = 0, 1
        db.commit()
    world.customer("alice")
    world.customer("bob", password="Bob-pass-1")
    return world


def configure(world, **fields):
    body = {"enabled": True, "services": SERVICES, "l2tp_psk": PSK, "openvpn_template": TEMPLATE, **fields}
    return world.http.put("/api/client-app/config", headers=world.admin, json=body)


def sessions(world):
    with world.app.state.sessions() as db:
        return db.scalar(select(func.count()).select_from(ClientSession))


def test_enabling_without_a_choice_lets_nobody_in(w):
    assert configure(w).status_code == 200
    body = w.http.get("/api/client-app/config", headers=w.admin).json()
    assert body["enabled"] is True and body["restricted"] is True and body["allowlist"] == []
    assert w.login("alice").status_code == 401 and w.login("bob", "Bob-pass-1").status_code == 401
    assert sessions(w) == 0


def test_only_the_allowlisted_customer_signs_in_and_everyone_else_looks_like_a_wrong_password(w):
    saved = configure(w, allowlist=["alice"])
    assert saved.status_code == 200 and saved.json()["allowlist"] == ["alice"] and saved.json()["restricted"] is True
    assert w.login("alice").status_code == 200
    outside = w.login("bob", "Bob-pass-1")                                     # the right password, but not on the list
    wrong = w.login("alice", "nope")
    unknown = w.login("ghost", "nope")
    assert outside.status_code == wrong.status_code == unknown.status_code == 401
    assert outside.json() == wrong.json() == unknown.json() == {"error": {"code": "INVALID_CREDENTIALS"}}
    with w.app.state.sessions() as db:
        bob = db.scalar(select(Customer).where(Customer.username == "bob"))
        assert db.scalar(select(func.count()).select_from(ClientSession).where(ClientSession.customer_id == bob.id)) == 0


def test_removing_a_customer_ends_the_access_they_already_have(w):
    configure(w, allowlist=["alice", "bob"])
    alice, bob = w.tokens("alice"), w.tokens("bob", "Bob-pass-1")
    configure(w, allowlist=["alice"])
    assert w.http.get("/api/client/v1/sync", headers=w.auth(alice)).status_code == 200
    assert w.http.get("/api/client/v1/sync", headers=w.auth(bob)).status_code == 401
    refreshed = w.http.post("/api/client/v1/refresh", json={"refresh_token": bob["refresh_token"]})
    assert refreshed.status_code == 401 and refreshed.json()["error"]["code"] == "INVALID_TOKEN"
    configure(w, allowlist=["alice", "bob"])
    assert w.http.get("/api/client/v1/sync", headers=w.auth(bob)).status_code == 200      # added back, the same session works


def test_opening_and_closing_the_gate_and_an_unchanged_list(w):
    configure(w, allowlist=["alice"])
    assert w.login("bob", "Bob-pass-1").status_code == 401
    opened = configure(w, restricted=False)
    assert opened.json()["restricted"] is False and opened.json()["allowlist"] == ["alice"]  # the list is kept
    assert w.login("bob", "Bob-pass-1").status_code == 200
    closed = configure(w, restricted=True)                                      # no allowlist field: the list is unchanged
    assert closed.json()["allowlist"] == ["alice"] and w.login("bob", "Bob-pass-1").status_code == 401
    assert w.login("alice").status_code == 200
    cleared = configure(w, allowlist=[])
    assert cleared.json()["allowlist"] == [] and w.login("alice").status_code == 401        # an empty list fails closed


def test_the_list_only_accepts_real_non_archived_customers(w):
    cid = w.customer_row("bob").id
    assert configure(w, allowlist=["alice", "nobody"]).status_code == 400
    assert configure(w, allowlist=["ALICE"]).status_code == 400                 # exact usernames only
    assert configure(w, allowlist=[f"c{i}" for i in range(51)]).status_code == 400
    w.http.post(f"/api/customers/{cid}/archive", headers=w.admin, json={"reason": "gone", "confirm": True})
    assert configure(w, allowlist=["bob"]).status_code == 400
    assert configure(w, allowlist=["alice", "alice"]).json()["allowlist"] == ["alice"]       # duplicates collapse
    assert configure(w, allowlist=["alice"]).status_code == 200


def test_the_allowlist_does_not_enable_anyone(w):
    cid = w.customer_row("alice").id
    w.update(cid, status="disabled")
    configure(w, allowlist=["alice"])
    tokens = w.tokens("alice")                                                  # may sign in, as a disabled customer does
    sync = w.http.get("/api/client/v1/sync", headers=w.auth(tokens)).json()
    assert sync["account"]["status"] == "DISABLED" and w.intent(tokens, "sstp-main")["state"] == "ACCOUNT_DISABLED"
    with w.app.state.sessions() as db:
        assert db.get(Customer, cid).status == "disabled"                       # the list never changes a customer


def test_the_gate_leaves_subscription_links_and_the_disabled_switch_alone(w):
    configure(w, allowlist=["alice"])
    assert configure(w, enabled=False, allowlist=["alice"]).status_code == 200
    assert w.login("alice").json() == {"error": {"code": "CLIENT_API_DISABLED"}}            # off still means off
    assert w.http.get("/api/sub/" + "x" * 43).status_code == 404


def test_the_allowlist_is_a_global_administrator_setting(w):
    reseller = w.reseller
    w.app.state.directory.create_admin("scoped", "scoped-password", "reseller_admin", reseller)
    scoped = {"Authorization": "Bearer " + w.http.post("/api/login", json={
        "username": "scoped", "password": "scoped-password"}).json()["token"]}
    body = {"enabled": True, "services": [], "allowlist": ["bob"]}
    assert w.http.put("/api/client-app/config", headers=scoped, json=body).status_code == 403
    configure(w, allowlist=["alice"])
    with w.app.state.sessions() as db:
        details = [json.loads(row.detail) for row in db.scalars(select(AuditEvent)).all()
                   if row.action == "clientapp.configure"]
    assert details[-1]["restricted"] is True and details[-1]["allowlisted"] == 1
    assert "alice" not in json.dumps(details)                                   # the audit row counts names, it does not list them


def test_every_client_flow_works_with_foreign_keys_enforced(w):
    """SQLite ignores foreign keys unless asked. PostgreSQL does not, and a login once failed there for that reason."""
    with w.app.state.engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=ON")
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
    configure(w, allowlist=["alice"])
    tokens = w.tokens("alice")                                                  # inserts the session and its refresh token
    revision = w.services(tokens)["revision"]
    intent = w.intent(tokens, "sstp-main", revision)                            # inserts an intent that references the session
    assert w.profile(tokens, "sstp-main", intent["intent_id"], revision).status_code == 200
    rotated = w.http.post("/api/client/v1/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert rotated.status_code == 200
    other = w.tokens("alice")
    assert w.http.delete(f"/api/client/v1/sessions/{other['session_id']}", headers=w.auth(rotated.json())).json() == {"ok": True}
    assert w.http.post("/api/client/v1/logout", headers=w.auth(rotated.json())).json() == {"ok": True}


def test_a_correct_password_turned_away_by_the_closed_gate_is_logged_without_a_name_and_a_wrong_one_is_not(w, caplog):
    import logging
    configure(w, allowlist=["alice"])
    with caplog.at_level(logging.WARNING, logger="ng.clientapi.service"):
        assert w.login("bob", "nope").status_code == 401                                 # wrong password: nothing to report
        assert not [r for r in caplog.records if "restricted" in r.getMessage()]
        assert w.login("bob", "Bob-pass-1").status_code == 401                            # right password, not on the list
        assert w.login("ghost", "x").status_code == 401
    seen = [r.getMessage() for r in caplog.records if "restricted to an allowlist" in r.getMessage()]
    assert len(seen) == 1 and "1 customers" in seen[0]
    assert "bob" not in seen[0].lower() and "Bob-pass-1" not in seen[0]                  # neither the name nor the password reaches the log
    assert w.login("alice").status_code == 200 and sessions(w) == 1


def test_the_panel_can_open_and_close_the_gate_by_sending_back_the_services_it_read(w):
    """The Settings card does GET then PUT with the services as read: that round trip must change only the gate (PSK, template and list stay)."""
    assert configure(w).status_code == 200
    first = w.http.get("/api/client-app/config", headers=w.admin).json()
    assert first["restricted"] is True and first["allowlist"] == []
    def put(restricted):
        return w.http.put("/api/client-app/config", headers=w.admin, json={"enabled": first["enabled"], "services": first["services"], "restricted": restricted})
    opened = put(False)
    assert opened.status_code == 200 and opened.json()["restricted"] is False
    again = w.http.get("/api/client-app/config", headers=w.admin).json()
    assert again["services"] == first["services"] and again["allowlist"] == [] and again["config_revision"] == first["config_revision"] + 1
    assert again.get("l2tp_psk_set", True) == first.get("l2tp_psk_set", True) and again.get("openvpn_template_set", True) == first.get("openvpn_template_set", True)
    assert w.login("alice").status_code == 200 and w.login("bob", "Bob-pass-1").status_code == 200
    assert put(True).json()["restricted"] is True and w.login("bob", "Bob-pass-1").status_code == 401
