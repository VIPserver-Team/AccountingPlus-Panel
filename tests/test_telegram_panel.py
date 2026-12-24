"""What the Telegram Bots management page relies on: the clean-database empty state, route protection, ISP isolation, token sealing and
redaction, operator listing, grantable permissions and a safe worker start. Mock Telegram only; no live Telegram has been contacted."""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from ng.api.app import create_app
from ng.models import AuditEvent, TelegramBot
from ng.security import vault
from tests.test_telegram_isps import World

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def isp_with(w, name, grants):
    made = w.post("/api/isps", {"name": name, "max_session_cap": 2, "services": ["classic_vpn", "proxy", "wireguard"],
                                "login": {"username": name, "password": "test-isp", "grants": [{"name": g} for g in grants]}})
    return {"id": made["id"], "admin_id": made["login"]["id"], "name": name, "auth": w.login(name, "test-isp")}


def test_the_clean_database_shows_an_empty_state_and_nothing_is_contacted(tmp_path):
    app = create_app("sqlite://", "radius-token", config_dir=tmp_path)
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-pass", "owner")
    owner = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "owner", "password": "owner-pass"}).json()["token"]}
    assert http.get("/api/telegram/bots", headers=owner).json() == {"items": []}
    features = http.get("/api/telegram/features", headers=owner).json()
    assert features["service_families"] == ["classic_vpn", "proxy", "wireguard"] and "customers.read" in features["items"]
    assert http.get("/api/isps", headers=owner).json()["items"] == []
    me = http.get("/api/me", headers=owner).json()
    assert me["role"] == "owner" and me["id"]
    assert http.post("/api/telegram/bots/nothing/verify", headers=owner, json={}).json()["detail"] == "telegram_bot_missing"
    assert http.get("/api/telegram/bots/nothing", headers=owner).status_code == 400
    legacy = http.get("/api/telegram/status", headers=owner)                           # the older single-bot route still answers on a clean database
    assert legacy.status_code == 200 and legacy.json()["bot"] is None and legacy.json()["bindings"] == 0
    assert http.get("/api/telegram/status").status_code == 401


def test_every_route_needs_a_login_and_the_matching_permission(w):
    for method, path in (("get", "/api/telegram/bots"), ("get", "/api/telegram/features"), ("get", f"/api/telegram/bots/{w.ba}"),
                         ("post", f"/api/telegram/bots/{w.ba}/token"), ("post", f"/api/telegram/bots/{w.ba}/pairing"), ("delete", f"/api/telegram/bots/{w.ba}")):
        assert getattr(w.http, method)(path).status_code == 401
    blind = isp_with(w, "no-telegram", ["customers.read", "resellers.read"])
    assert w.http.get("/api/telegram/bots", headers=blind["auth"]).status_code == 403
    assert w.http.get("/api/telegram/features", headers=blind["auth"]).status_code == 403
    viewer = isp_with(w, "viewer", ["telegram.read", "telegram.use", "customers.read", "resellers.read"])
    seen = w.http.post("/api/telegram/bots", headers=viewer["auth"], json={"owner_admin_id": viewer["admin_id"]})
    assert seen.status_code == 403                                                    # read is not write
    own = w.http.get("/api/telegram/bots", headers=viewer["auth"]).json()["items"]
    assert own == []                                                                  # and it sees nobody else's bot
    writer = isp_with(w, "writer", ["telegram.read", "telegram.write", "telegram.use", "customers.read", "resellers.read"])
    mine = w.post("/api/telegram/bots", {"owner_admin_id": writer["admin_id"], "name": "mine"}, writer["auth"])["id"]
    assert mine and w.http.get(f"/api/telegram/bots/{mine}", headers=viewer["auth"]).status_code == 403
    # a login that may only read a bot of its own cannot change it
    with w.app.state.sessions() as db:
        row = db.get(TelegramBot, mine)
        assert row.enabled == 0 and row.token_ref is None and row.verified_at is None            # a new registration is inert
    w.post(f"/api/telegram/bots/{mine}", {"enabled": True}, writer["auth"], 400)             # cannot be enabled before a verified token


def test_an_isp_never_reaches_another_isps_bot_token_operators_events_or_customers(w):
    for method, path, body in (("get", f"/api/telegram/bots/{w.bb}", None), ("get", f"/api/telegram/bots/{w.bb}/events", None),
                               ("get", f"/api/telegram/bots/{w.bb}/preferences", None), ("post", f"/api/telegram/bots/{w.bb}/token", {"token": w.token(333333333)}),
                               ("post", f"/api/telegram/bots/{w.bb}/verify", {}), ("post", f"/api/telegram/bots/{w.bb}/pairing", {"admin_id": w.b["admin_id"]}),
                               ("post", f"/api/telegram/bots/{w.bb}/revoke", None), ("delete", f"/api/telegram/bots/{w.bb}", None)):
        response = getattr(w.http, method)(path, headers=w.a["auth"], **({"json": body} if body is not None else {}))
        assert response.status_code == 403, (method, path, response.text)
    # nor can A point its own bot at B's login
    assert w.http.post(f"/api/telegram/bots/{w.ba}/pairing", headers=w.a["auth"], json={"admin_id": w.b["admin_id"]}).status_code == 403
    w.pair(w.ba, w.a, 21)
    w.pair(w.bb, w.b, 22)
    detail_b = w.http.get(f"/api/telegram/bots/{w.bb}", headers=w.b["auth"]).json()
    binding_b = detail_b["operators"][0]["id"]
    assert w.http.post(f"/api/telegram/bots/{w.ba}/operators/{binding_b}/revoke", headers=w.a["auth"]).status_code == 403     # a binding of another bot
    assert w.http.post(f"/api/telegram/bots/{w.bb}/operators/{binding_b}/revoke", headers=w.a["auth"]).status_code == 403
    w.customer(w.b, "bob-private")
    w.update(w.ba, 21, "/customers")
    assert "bob-private" not in json.dumps(w.mock(w.ba).sent)                             # B's customer is not in A's bot's world
    w.update(w.ba, 21, "/search bob")
    assert "bob-private" not in json.dumps(w.mock(w.ba).sent)


def test_the_token_is_sealed_at_rest_and_never_returned_logged_or_echoed(w):
    token = w.token(111111111)
    with w.app.state.sessions() as db:
        row = db.get(TelegramBot, w.ba)
        blob = w.service.secrets.get(row.token_ref)
    assert blob.startswith(vault.MAGIC) and token.encode() not in blob and b"111111111" not in blob and w.service._open_token(row.token_ref) == token
    seen = [w.http.get("/api/telegram/bots", headers=w.a["auth"]).text, w.http.get(f"/api/telegram/bots/{w.ba}", headers=w.a["auth"]).text,
            w.http.get(f"/api/telegram/bots/{w.ba}/events", headers=w.a["auth"]).text, w.http.get(f"/api/telegram/bots/{w.ba}/preferences", headers=w.a["auth"]).text,
            w.http.get("/api/telegram/bots", headers=w.owner_auth).text]
    verified = w.post(f"/api/telegram/bots/{w.ba}/verify", {}, w.a["auth"])
    seen.append(json.dumps(verified))
    with w.app.state.sessions() as db:
        seen.append(" ".join(a.detail for a in db.scalars(select(AuditEvent)).all()))
    for text_ in seen:
        assert token not in text_ and "token_ref" not in text_ and "token_digest" not in text_ and "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" not in text_
    typo = "999999999:" + "B" * 35
    bad = w.http.post(f"/api/telegram/bots/{w.ba}/token", headers=w.a["auth"], json={"token": "not-a-token " + typo})
    assert bad.status_code == 400 and typo not in bad.text and bad.json()["detail"] == "invalid_token_format"
    echoed = w.http.post(f"/api/telegram/bots/{w.ba}/token", headers=w.a["auth"], json={"tokn": typo})
    assert echoed.status_code == 422 and typo not in echoed.text                         # validation errors never echo the value
    old_ref = None
    with w.app.state.sessions() as db:
        old_ref = db.get(TelegramBot, w.ba).token_ref
    w.post(f"/api/telegram/bots/{w.ba}/token", {"token": w.token(444444444)}, w.a["auth"])
    with w.app.state.sessions() as db:
        row = db.get(TelegramBot, w.ba)
        assert row.token_ref != old_ref and row.enabled == 0 and row.verified_at is None
    assert old_ref not in w.service.secrets.names()                                       # the old sealed token file is gone
    w.post(f"/api/telegram/bots/{w.ba}/revoke", None, w.a["auth"])
    with w.app.state.sessions() as db:
        row = db.get(TelegramBot, w.ba)
        assert row.token_ref is None and row.token_digest is None and not row.enabled
    with w.app.state.sessions() as db:
        assert db.get(TelegramBot, w.bb).token_ref in w.service.secrets.names()


def test_operators_are_listed_with_their_login_and_removed_one_at_a_time(w):
    w.pair(w.ba, w.a, 31)
    w.pair(w.ba, w.a, 32)
    detail = w.http.get(f"/api/telegram/bots/{w.ba}", headers=w.a["auth"]).json()
    assert {o["username"] for o in detail["operators"]} == {w.a["name"]} and len(detail["operators"]) == 2
    assert {o["telegram_user_id"] for o in detail["operators"]} == {"31", "32"} and all("code" not in o for o in detail["operators"])
    gone = detail["operators"][0]["id"]
    assert w.http.post(f"/api/telegram/bots/{w.ba}/operators/{gone}/revoke", headers=w.a["auth"]).status_code == 200
    again = w.http.get(f"/api/telegram/bots/{w.ba}", headers=w.a["auth"]).json()["operators"]
    assert len(again) == 1 and again[0]["id"] != gone
    events = w.http.get(f"/api/telegram/bots/{w.ba}/events", headers=w.a["auth"]).json()["items"]
    assert any(e["action"] == "telegram.operator_revoke" for e in events) and any(e["action"] == "telegram.pairing_code" for e in events)


def test_the_owner_grants_the_telegram_permissions_through_the_isp_login_and_the_editor_lists_them(w):
    plain = isp_with(w, "granted-later", ["customers.read", "resellers.read"])
    assert w.http.get("/api/telegram/bots", headers=plain["auth"]).status_code == 403
    done = w.post(f"/api/isps/{plain['id']}/login", {"grants": [{"name": n} for n in ("customers.read", "resellers.read", "telegram.read", "telegram.write", "telegram.use")]})
    assert {"telegram.read", "telegram.write", "telegram.use"} <= set(done["login"]["operations"])
    me = w.http.get("/api/me", headers=plain["auth"]).json()
    assert {"telegram.read", "telegram.write", "telegram.use"} <= set(me["permissions"]) and me["id"] == plain["admin_id"]
    assert w.http.get("/api/telegram/bots", headers=plain["auth"]).status_code == 200
    catalog = (ROOT / "frontend/src/permissions.js").read_text()
    assert '"telegram.read", "telegram.write", "telegram.use"' in catalog                  # the permission editor can grant all three


def test_the_worker_refuses_to_start_until_every_gate_is_in_place(tmp_path, monkeypatch, capsys):
    from ng.db import create_schema, make_engine
    from ng.telegram import run
    from ng.migrate import HEAD
    monkeypatch.delenv("NG_TELEGRAM_REMOTE", raising=False)
    monkeypatch.setenv("NG_DATABASE_FILE", str(tmp_path / "does-not-exist.url"))
    assert run.main() == 0 and "disabled" in capsys.readouterr().out                    # off by default: the database file is not even read
    database = tmp_path / "w.sqlite"
    (tmp_path / "w.url").write_text("sqlite:///" + str(database))
    engine = make_engine("sqlite:///" + str(database))
    create_schema(engine)
    with engine.begin() as c:
        c.execute(text("UPDATE schema_meta SET value='27' WHERE key='schema_version'"))
    monkeypatch.setenv("NG_TELEGRAM_REMOTE", "1")
    monkeypatch.setenv("NG_DATABASE_FILE", str(tmp_path / "w.url"))
    assert run.main() == 2 and "migrations" in capsys.readouterr().out                   # never migrates by itself
    with engine.begin() as c:
        c.execute(text("UPDATE schema_meta SET value='28' WHERE key='schema_version'"))
    assert run.main() == 2 and "migrations" in capsys.readouterr().out                    # 28 is not enough any more: the egress table is 29
    with engine.begin() as c:
        c.execute(text("UPDATE schema_meta SET value='54' WHERE key='schema_version'"))
    assert run.main() == 2 and "migrations" in capsys.readouterr().out
    with engine.begin() as c:
        c.execute(text("UPDATE schema_meta SET value=:head WHERE key='schema_version'"), {"head": HEAD})
    monkeypatch.setenv("NG_BACKUP_KEY", str(tmp_path / "missing.key"))
    monkeypatch.setenv("NG_SECRET_DIR", str(tmp_path / "secrets"))
    assert run.main() == 2 and "key" in capsys.readouterr().out                         # cannot open sealed tokens without the credential key


def test_registration_changes_nothing_else_and_leaves_money_and_isps_alone(w):
    before = w.http.get("/api/money/settings", headers=w.owner_auth).json()
    isps_before = [i["name"] for i in w.http.get("/api/isps", headers=w.owner_auth).json()["items"]]
    extra = isp_with(w, "third", ["telegram.read", "telegram.write", "telegram.use", "resellers.read", "customers.read"])
    w.post("/api/telegram/bots", {"owner_admin_id": extra["admin_id"], "name": "third"}, extra["auth"])
    assert w.http.get("/api/money/settings", headers=w.owner_auth).json() == before
    names = [i["name"] for i in w.http.get("/api/isps", headers=w.owner_auth).json()["items"]]
    assert sorted(names) == sorted(isps_before + ["third"])
    assert before["charging_enabled"] is False


def test_the_worker_loop_idles_with_no_bot_and_stops_promptly(tmp_path):
    import threading
    import time
    from ng.telegram.run import Runner
    app = create_app("sqlite://", "radius-token", config_dir=tmp_path)
    service = app.state.telegram
    service.transport_for = lambda row: None                          # the switch is "on"; there is simply no bot to poll
    runner, stop = Runner(service), threading.Event()
    thread = threading.Thread(target=runner.run, args=(stop,), daemon=True)
    thread.start()
    time.sleep(1.3)
    assert thread.is_alive()                                           # idling, not crashed
    stop.set()
    thread.join(5)
    assert not thread.is_alive()                                       # a stop request ends it within moments
    with app.state.sessions() as db:
        assert db.scalar(select(TelegramBot.id)) is None              # and it created nothing
