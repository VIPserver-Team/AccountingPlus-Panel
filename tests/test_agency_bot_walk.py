"""A general walk of the bot: press every button the menus offer (as GOD and as an agent) and fail on any raw error or crash. Mock Telegram only."""
import pytest
from sqlalchemy import select

from ng.models import Admin
from tests.test_agency_bot import World

BAD = ("عملیات انجام نشد", "out_of_scope", "Traceback", "دستور ناشناخته")
SKIP = ("ag:ok", "ag:bok", "ag:tog|", "ag:sbt|", "cnav:", "ag:pd|", "ag:botnew")          # they change something or need a confirmation first


@pytest.fixture
def w(tmp_path, monkeypatch):
    monkeypatch.setenv("NG_AGENCY_PHONE_GATE", "1")
    monkeypatch.setenv("NG_AGENCY_QUOTA", "1")
    return World(tmp_path)


def walk(w, bot, user, start):
    """Breadth-first over inline buttons; returns the failures and how many distinct buttons were pressed."""
    seen, queue, failures = set(), list(start), []
    mock = w.mock(bot)
    while queue and len(seen) < 150:
        data = queue.pop(0)
        key = data if data.startswith(("menu:", "nav:")) else data.split("|")[0] + "|" + str(data.count("|"))
        if key in seen or data.startswith(SKIP):
            continue
        seen.add(key)
        before = len(mock.sent)
        w.service.for_bot(bot)._rates.clear()
        try:
            w.update(bot, user, data=data)
        except Exception as exc:
            failures.append((data, repr(exc)[:200]))
            continue
        new = [m for m in mock.sent[before:]]
        answers = [a["text"] for a in mock.answered[-1:] if a["text"]]
        for text in [m.get("text", "") for m in new] + answers:
            if any(b in text for b in BAD):
                failures.append((data, text[:120]))
        for m in new:
            markup = m.get("reply_markup") or {}
            queue += [b["callback_data"] for row in markup.get("inline_keyboard", []) for b in row if b.get("callback_data")]
        w.update(bot, user, "/cancel")
    return failures, len(seen)


def test_walk_every_button(w):
    with w.app.state.sessions() as db:
        owner_admin = db.scalar(select(Admin.id).where(Admin.username == "owner"))
    central = w.bot({"admin_id": owner_admin, "name": "central"}, 333333333)
    agency = w.service.root_agency()
    for user in (10, 9001):
        agency.register_phone(str(user), str(user), f"98912000{user:04d}")
    w.pair(central, {"admin_id": owner_admin}, 9001)
    w.pair(w.ba, w.a, 10)
    w.customer(w.a, "walker")
    menus = [f"menu:{key}" for key in ("agency", "bulk", "apps", "tickets", "find", "create", "renew", "users", "online", "wallet", "reports", "groups", "help", "expiring", "expired", "dashboard")]
    god_failures, god_count = walk(w, central, 9001, menus)
    agent_failures, agent_count = walk(w, w.ba, 10, [m for m in menus if m != "menu:dashboard"])
    print("pressed", god_count, agent_count)
    assert not god_failures and not agent_failures, (god_failures, agent_failures)
    assert god_count > 20 and agent_count > 20


def test_walk_the_customer_menu(w):
    from ng.telegram import customer as customer_chat
    from ng.telegram.menu_registry import DEFAULTS, action_for
    w.service.root_agency().register_phone("71", "71", "989120000071")
    cid = w.customer(w.a, "walker")
    w.update(w.ba, 71, "/start " + customer_chat.issue(w.service.for_bot(w.ba), cid)["start_parameter"])
    mock = w.mock(w.ba)
    for row in DEFAULTS["customer"]:
        for key in row:
            w.service.for_bot(w.ba)._rates.clear()
            before = len(mock.sent)
            w.update(w.ba, 71, action_for("customer", key).label)
            texts = " ".join(m.get("text", "") for m in mock.sent[before:])
            assert texts and not any(b in texts for b in BAD), (key, texts[:120])
