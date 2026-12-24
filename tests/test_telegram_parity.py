from datetime import timedelta
from urllib.parse import urlsplit

from sqlalchemy import select, update as sql_update

from ng.models import TelegramWebhookUpdate
from ng.telegram import panel, webhook
from ng.telegram.run import Runner
from tests.test_telegram_bot import message
from tests.test_telegram_isps import World


def test_webhook_seals_deduplicates_and_uses_the_existing_worker(tmp_path):
    w = World(tmp_path)
    bot = w.ba
    w.pair(bot, w.a, 10)
    root = f"/api/telegram/bots/{bot}/webhook"
    w.post(root, {"base_url": "http://panel.example.net", "confirmed": True}, status=400)
    w.post(root, {"base_url": "https://panel.example.net"}, status=400)
    w.post(root, {"base_url": "https://panel.example.net", "confirmed": True}, w.a["auth"], 403)
    url = w.post(root, {"base_url": "https://panel.example.net", "confirmed": True})["url"]
    path = urlsplit(url).path
    secret = webhook.secret_for(w.token(111111111), path.rsplit("/", 1)[-1])
    update = message(101, 10, "/whoami")
    name = "X-Telegram-Bot-Api-Secret-Token"
    assert w.http.post(path, json=update, headers={name: "0" * 64}).status_code == 404
    assert w.http.post(path.replace(bot, w.bb), json=update, headers={name: secret}).status_code == 404
    for _ in range(2):
        assert w.http.post(path, json=update, headers={name: secret}).status_code == 200
    with w.app.state.sessions() as db:
        row, = db.scalars(select(TelegramWebhookUpdate)).all()
        assert "whoami" not in row.sealed_payload
    late = message(99, 10, "/whoami")
    assert w.http.post(path, json=late, headers={name: secret}).status_code == 200
    with w.app.state.sessions() as db:
        db.execute(sql_update(TelegramWebhookUpdate).where(TelegramWebhookUpdate.update_id == 99)
                   .values(received_at=w.service.clock() - timedelta(hours=25)))
        db.commit()
    assert w.post(root + "/test")["registered"] is True
    w.mock(bot).webhook_url = ""
    assert w.post(f"/api/telegram/bots/{bot}/verify", status=400)["detail"] == "telegram_webhook_not_registered"
    w.mock(bot).webhook_url = url
    assert path not in w.http.get(f"/api/telegram/bots/{bot}", headers=w.owner_auth).text
    results = Runner(w.service).poll_once()["bots"]
    assert results[bot]["handled"] == 1 and w.mock(bot).offsets == []
    assert w.mock(w.bb).offsets == [1]
    w.post(f"/api/telegram/bots/{bot}/token", {"token": w.token(123456789)}, status=400)
    assert w.http.delete(root, headers=w.owner_auth).status_code == 400
    assert w.http.delete(root + "?confirmed=true", headers=w.owner_auth).json() == {"mode": "polling"}
    assert w.http.post(path, json=update, headers={name: secret}).status_code == 404
    Runner(w.service).poll_once()
    assert w.mock(bot).offsets == [102]


def test_menu_templates_thresholds_and_heartbeat_apply_without_worker_restart(tmp_path):
    w = World(tmp_path)
    bot = w.ba
    w.pair(bot, w.a, 10)
    def put(path, data, auth=None):
        return w.http.put(path, json=data, headers=auth or w.owner_auth)
    menus = "/api/telegram/menus/isp"
    button = {"action_id": "whoami", "label": "My account", "emoji": "👤", "visible": True}
    assert put(menus, {"rows": [[button]]}, w.a["auth"]).status_code == 403
    assert put(menus, {"rows": [[{**button, "action_id": "unknown"}]]}).status_code == 400
    assert put(menus, {"rows": [[button]]}).json()["history"]
    templates = "/api/telegram/templates"
    assert put(templates + "/paired", {"body": "{username.__class__}"}).status_code == 400
    assert put(templates + "/menu", {"body": "A new menu"}).status_code == 200
    w.update(bot, 10, "/menu")
    shown = w.mock(bot).sent[-1]
    assert shown["text"] == "A new menu"
    assert shown["reply_markup"]["keyboard"] == [["👤 My account"]]
    prefs = f"/api/telegram/bots/{bot}/preferences"
    assert w.post(prefs, {"kind": "expiring", "enabled": True, "threshold": 3})["thresholds"]["expiring"] == 3
    w.post(prefs, {"kind": "expiring", "enabled": True}, w.a["auth"])
    assert w.http.get(prefs + "?details=true", headers=w.a["auth"]).json()["thresholds"]["expiring"] == 3
    assert w.http.get(prefs, headers=w.a["auth"]).json() == {"expiring": True, "expired": False, "alerts": False}
    now = w.service.clock()
    w.customer(w.a, "three-days", expires_at=(now + timedelta(days=3)).isoformat())
    w.customer(w.a, "four-days", expires_at=(now + timedelta(days=4)).isoformat())
    assert put(templates + "/expiring", {"body": "{days} days: {names}"}).status_code == 200
    runner = Runner(w.service)
    runner.notify_once()
    assert "three-days" in w.mock(bot).sent[-1]["text"] and "four-days" not in w.mock(bot).sent[-1]["text"]
    count = len(w.mock(bot).sent)
    runner.notify_once()
    assert len(w.mock(bot).sent) == count
    endpoint = "/api/telegram/service"
    assert w.http.get(endpoint, headers=w.owner_auth).json()["worker_heartbeat_at"] is None
    panel.write(w.service, "worker", {})
    assert w.http.get(endpoint, headers=w.owner_auth).json()["bots_enabled"] == 2
    assert w.http.get(endpoint, headers=w.owner_auth).json()["worker_heartbeat_at"]


def test_api_without_remote_access_delegates_to_the_enabled_worker(tmp_path):
    import copy
    import threading

    from ng.telegram import remote_commands

    w = World(tmp_path, "sqlite:///" + str(tmp_path / "worker-command.db"))
    worker = copy.copy(w.service)
    w.service.transport_for = None
    w.service.environ = {}
    panel.write(worker, "worker", {"online": True})
    stop = threading.Event()

    def run_worker():
        while not stop.is_set():
            remote_commands.tick(worker)
            stop.wait(0.05)

    thread = threading.Thread(target=run_worker, daemon=True)
    thread.start()
    try:
        path = f"/api/telegram/bots/{w.ba}"
        assert w.post(path + "/verify")["verified"]
        webhook_result = w.post(path + "/webhook", {"base_url": "https://panel.example.net", "confirmed": True})
        assert webhook_result["url"] == w.mock(w.ba).webhook_url
        assert w.post(path + "/webhook/test")["registered"]
    finally:
        stop.set()
        thread.join(timeout=5)
