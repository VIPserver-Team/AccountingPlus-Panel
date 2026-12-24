"""Telegram: sending a customer's personal configuration link. Mock Telegram and synthetic customers only (no real bot, token or network).

The paired administrator gets the link in their own chat, only for a customer inside their ISP scope, only when BOTH their own permission (`customers.config.share`) and the bot's
capability allow it; it is the same link the panel's Personal link dialog makes, never a password, and the token is in no audit row.
"""
import json

from sqlalchemy import select

from ng.models import AuditEvent, CustomerLink
from ng.telegram.scope import DEFAULT_FEATURES
from tests.test_telegram_isps import World
import pytest

ORIGIN = "https://accounting.example.test"



@pytest.fixture(autouse=True)
def _issued_by_hand(monkeypatch):
    """The bot hands out the link an administrator issued; automatic links (BUG-019) are covered by tests/test_personal_link_auto.py."""
    monkeypatch.setattr("ng.portal.links.auto_link", lambda *args, **kwargs: False)

@pytest.fixture
def w(tmp_path):
    w = World(tmp_path)
    w.post(f"/api/telegram/bots/{w.ba}", {"public_origin": ORIGIN})
    w.pair(w.ba, w.a, 10)
    return w


def allow(w, admin_id, capability=True, permission=True):
    if capability:
        w.post(f"/api/telegram/bots/{w.ba}", {"features": sorted(set(DEFAULT_FEATURES) | {"customers.config.share"})})
    if permission:
        w.app.state.directory.grant_permission(w.owner, admin_id, "customers.config.share")


def said(w):
    return [m["text"] for m in w.mock(w.ba).sent]


def trail(w):
    with w.app.state.sessions() as db:
        return json.dumps([[e.action, e.detail] for e in db.scalars(select(AuditEvent)).all()])


def test_the_link_goes_to_the_authorized_administrator_and_is_the_panels_own_link(w):
    allow(w, w.a["admin_id"])
    alice = w.customer(w.a, "alice")
    w.update(w.ba, 10, "/link alice")
    text = said(w)[-1]
    assert text.count(ORIGIN + "/c#") == 1 and "test-pass" not in " ".join(said(w))                        # a link, never a password
    token = text.split("/c#")[1].split()[0]
    page = w.http.post("/api/portal/open", json={"token": token, "code": None})
    assert page.status_code == 200 and page.json()["account"]["username"] == "alice"                      # it opens the customer's own page
    status = w.http.get(f"/api/customers/{alice}/portal-link", headers=w.owner_auth).json()
    assert status["exists"] and status["path"] == "/c#" + token                                           # the same link the panel shows
    w.update(w.ba, 10, "/link alice")
    assert said(w)[-1].split("/c#")[1].split()[0] == token                                                # asking again repeats it, no second link
    with w.app.state.sessions() as db:
        assert len(db.scalars(select(CustomerLink).where(CustomerLink.revoked_at.is_(None))).all()) == 1
    log = trail(w)
    assert token not in log and "customer.link.create" in log and "/link" in log                           # audited without the token


def test_another_isps_customer_is_never_linked_or_leaked(w):
    allow(w, w.a["admin_id"])
    bob = w.customer(w.b, "bob")
    w.update(w.ba, 10, "/link bob")
    assert "/c#" not in " ".join(said(w)) and "اجازهٔ انجام" in said(w)[-1].lower()
    assert w.http.get(f"/api/customers/{bob}/portal-link", headers=w.owner_auth).json()["exists"] is False
    w.update(w.ba, 10, "/link nobody-by-that-name")
    assert "/c#" not in said(w)[-1]


def test_both_the_administrators_permission_and_the_bots_capability_are_needed(w):
    w.customer(w.a, "alice")
    w.update(w.ba, 10, "/link alice")                                                                     # neither: refused
    assert "/c#" not in said(w)[-1]
    allow(w, w.a["admin_id"], capability=True, permission=False)                                         # the bot may, the administrator may not
    w.update(w.ba, 10, "/link alice")
    assert "/c#" not in said(w)[-1] and "اجازهٔ انجام" in said(w)[-1].lower()
    w.post(f"/api/telegram/bots/{w.ba}", {"features": sorted(DEFAULT_FEATURES)})                          # the administrator may, the bot may not
    w.app.state.directory.grant_permission(w.owner, w.a["admin_id"], "customers.config.share")
    w.update(w.ba, 10, "/link alice")
    assert "/c#" not in said(w)[-1]
    with w.app.state.sessions() as db:
        assert db.scalars(select(CustomerLink)).all() == []


def test_the_customer_card_offers_the_button_only_when_allowed_and_it_sends_the_same_link(w):
    w.customer(w.a, "alice")
    w.update(w.ba, 10, "/user alice")
    assert "l:" not in json.dumps(w.mock(w.ba).sent[-1].get("reply_markup"))
    allow(w, w.a["admin_id"])
    w.update(w.ba, 10, "/user alice")
    buttons = [b["callback_data"] for row in w.mock(w.ba).sent[-1]["reply_markup"]["inline_keyboard"] for b in row]
    link_button = next(b for b in buttons if b.startswith("l:"))
    w.update(w.ba, 10, data=link_button)
    assert ORIGIN + "/c#" in said(w)[-1] and "test-pass" not in said(w)[-1]


def test_a_bot_without_a_public_address_does_not_invent_one(w):
    allow(w, w.a["admin_id"])
    with w.app.state.sessions() as db:
        from ng.models import TelegramBot
        db.get(TelegramBot, w.ba).public_origin = None
        db.commit()
    w.customer(w.a, "alice")
    w.update(w.ba, 10, "/link alice")
    assert "/c#" not in said(w)[-1]


def test_configs_button_sends_only_ready_configs_inside_scope_and_the_password_only_with_reveal(w):
    allow(w, w.a["admin_id"])
    alice = w.customer(w.a, "alice")
    bob = w.customer(w.b, "bob")
    w.update(w.ba, 10, data="cfg:" + alice)
    text = " ".join(said(w))
    assert "alice" in text and "test-pass" not in text                                                # no reveal permission: no password
    w.update(w.ba, 10, data="cfg:" + bob)
    assert "bob" not in " ".join(said(w))                                                              # another ISP's customer: nothing
    assert "telegram.configs_sent" in trail(w)
