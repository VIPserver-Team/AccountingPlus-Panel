"""Security of the agency features: the Mini App that takes a bot token, one decision per receipt, one purchase per press, no free upgrade, no secret in a log. Mock Telegram."""
import hashlib
import hmac
import json
import time
import uuid
from urllib.parse import urlencode

import pytest
from sqlalchemy import func, select

from ng.agency import extras
from ng.api.accesslog import Redact, redact
from ng.models import AgencyPayment, BotSetupLink, Customer, CustomerWalletEntry, ShopOrder, TelegramBot
from ng.telegram import shop
from tests.test_agency import World as AgencyWorld, k
from tests.test_agency_bot import World, photo

PAY = "a" * 32


def init_data(bot_token, user, age=0, **extra):
    fields = {"auth_date": str(int(time.time()) - age), "query_id": "q", "signature": "s", "user": json.dumps({"id": user, "first_name": "x"}), **extra}
    secret = hmac.new(b"WebAppData", bot_token.encode(), hashlib.sha256).digest()
    check = "\n".join(f"{key}={fields[key]}" for key in sorted(fields))
    return urlencode({**fields, "hash": hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()})


@pytest.fixture
def w(tmp_path, monkeypatch):
    monkeypatch.setenv("NG_AGENCY_PHONE_GATE", "1")
    monkeypatch.setenv("NG_AGENCY_QUOTA", "1")
    return World(tmp_path)


def test_bot_setup_needs_telegrams_signature_the_same_person_and_one_live_request(w):
    made = w.isp("ISP-C")
    with w.app.state.sessions() as db:
        extras.new_setup_request(db, made["admin_id"], w.ba, 50)
        db.commit()
    signer, new = w.token(111111111), w.token(555555555)
    send = lambda data, token=new, bot=w.ba: w.http.post("/api/agency/bot-setup", json={"bot": bot, "init_data": data, "token": token})
    good = init_data(signer, 50)
    assert send(init_data(w.token(222222222), 50)).status_code == 403              # signed by another bot (an agent cannot mint a request for somebody else)
    assert send(init_data(signer, 51)).status_code == 403                          # another Telegram account with the same page
    assert send(init_data(signer, 50, age=3600)).status_code == 403                # an old, replayed initData
    assert send(good.replace("%22id%22%3A+50", "%22id%22%3A+51")).status_code == 403
    assert send(good, bot=w.bb).status_code == 403
    assert send(good, token="1:short").json()["detail"] == "bot_token_invalid"
    taken = send(good, token=w.token(222222222))                                   # another agent's bot: refused by a plain code, no database text, and the request survives
    assert taken.status_code == 400 and taken.json()["detail"] == "bot_token_in_use"
    done = send(good)
    assert done.status_code == 200 and done.json()["link"].startswith("https://t.me/") and new not in done.text
    assert send(good).status_code == 403                                           # spent
    with w.app.state.sessions() as db:
        assert db.scalar(select(TelegramBot.enabled).where(TelegramBot.owner_admin_id == made["admin_id"])) == 1
        assert db.scalar(select(func.count()).select_from(BotSetupLink).where(BotSetupLink.used_at.is_(None))) == 0


def test_only_the_mini_app_may_be_framed_and_only_by_telegram(w):
    page = w.http.get("/api/agency/bot-setup?bot=x")
    policy = page.headers["content-security-policy"]
    assert "frame-ancestors https://web.telegram.org" in policy and "default-src 'none'" in policy and "unsafe" not in policy and "x-frame-options" not in page.headers
    assert page.text.count("nonce-") == 0 and policy.split("'nonce-")[1].split("'")[0] in page.text


def test_a_receipt_has_one_decision_and_an_interrupted_approval_is_finished_not_repeated(w, monkeypatch):
    agency = w.service.root_agency()
    for user in (10, 81):
        agency.register_phone(str(user), str(user), f"98912000{user:04d}")
    w.pair(w.ba, w.a, 10)
    agency.supply(w.owner, w.a["id"], w.a["group"], 5, "stock-0001")
    saved = w.post(f"/api/telegram/bots/{w.ba}/shop", {"card_number": "6037991112345678", "products": [{"title": "m", "group_id": w.a["group"], "days": 1, "price": 1000}]}, auth=w.a["auth"])
    w.update(w.ba, 81, data="no:" + saved["products"][0]["id"], chat=81)
    w.offsets[w.ba] += 1
    w.dispatch(w.ba).handle_update(photo(w.offsets[w.ba], 81))
    with w.app.state.sessions() as db:
        order = db.scalar(select(ShopOrder.id))
    dispatcher = w.dispatch(w.ba)
    card = dispatcher._account_card
    with monkeypatch.context() as broken:                                          # the process dies after the account was made, before the order was closed
        broken.setattr(w.service.root_directory.__class__, "_audit", lambda self, db, actor, action, *rest: (_ for _ in ()).throw(RuntimeError("died")) if action == "shop.order.approved" else None)
        with pytest.raises(RuntimeError):
            w.update(w.ba, 10, data="oa:" + order)
    w.update(w.ba, 10, data="or:" + order)                                         # it cannot be rejected any more
    assert "قبلاً بررسی" in w.mock(w.ba).sent[-1]["text"]
    w.update(w.ba, 10, data="oa:" + order)
    with w.app.state.sessions() as db:
        assert db.get(ShopOrder, order).status == "approved"
        assert db.scalar(select(func.count()).select_from(Customer).where(Customer.username.like("u%"))) == 1
    assert agency.card(w.owner, w.a["id"])["quota"][0]["quantity"] == 4 and card


def test_a_refunded_press_is_charged_again_and_a_repeated_press_gives_nothing(w):
    agency, service = w.service.root_agency(), w.service.for_bot(w.ba)
    buyer = w.customer(w.a, "shopper")
    saved = w.post(f"/api/telegram/bots/{w.ba}/shop", {"products": [{"title": "m", "group_id": w.a["group"], "days": 1, "price": 1000},
                                                                     {"title": "10GB", "group_id": w.a["group"], "days": 0, "price": 1000, "kind": "traffic", "traffic_gb": 10}]}, auth=w.a["auth"])
    month, extra = (p["id"] for p in saved["products"])
    with w.app.state.sessions() as db:
        customer = db.get(Customer, buyer)
        db.expunge(customer)
    shop.post(service, buyer, 5000, "topup", key="t")
    balance = lambda: shop.balance(w.app.state.sessions(), buyer)
    assert not shop.buy(service, customer, month, "same")[0] and balance() == 5000        # no quota: refunded
    agency.supply(w.owner, w.a["id"], w.a["group"], 3, "stock-0001")
    assert shop.buy(service, customer, month, "same")[0] and balance() == 4000            # the same button later: a paid purchase, never a free one
    assert not shop.buy(service, customer, month, "same")[0] and balance() == 4000
    assert shop.buy(service, customer, extra, "vol")[0]
    with w.app.state.sessions() as db:
        volume = db.get(Customer, buyer).traffic_quota_bytes
    assert not shop.buy(service, customer, extra, "vol")[0] and balance() == 3000
    with w.app.state.sessions() as db:
        assert db.get(Customer, buyer).traffic_quota_bytes == volume                     # one payment, one volume
        assert db.scalar(select(func.count()).select_from(CustomerWalletEntry).where(CustomerWalletEntry.kind == "refund")) == 1


def test_an_upstream_receipt_is_decided_once(w):
    agency = w.service.root_agency()
    with w.app.state.sessions() as db:
        db.add(AgencyPayment(id=PAY, bot_id=w.ba, payer_id=w.a["id"], payee_id=agency.own_id(db, w.owner), chat_id="10", amount=5000))
        db.commit()
    bot = w.dispatch(w.ba)
    bot._payment_decide(w.owner, 1, PAY, True)
    bot._payment_decide(w.owner, 1, PAY, False)
    bot._payment_decide(w.owner, 1, PAY, True)
    with w.app.state.sessions() as db:
        assert db.get(AgencyPayment, PAY).status == "approved"
    assert agency.card(w.owner, w.a["id"])["wallet"] == 5000


def test_no_better_group_or_more_connections_without_a_renewal(monkeypatch):
    monkeypatch.setenv("NG_AGENCY_QUOTA", "1")
    w = AgencyWorld()
    d = w.app.state.directory
    x = d.actor(w.x_h["Authorization"].split()[1])
    two = w.http.post("/api/groups", headers=w.god, json={"reseller_id": w.X, "name": "two", "session_cap": 2, "protocols": ["sstp"], "relative_seconds": 30 * 86400}).json()["id"]
    for group in (w.group, two):
        w.post("quota/supply", w.god, reseller_id=w.X, group_id=group, quantity=1, key=k())
    cid = d.create_customer(x, w.X, w.group, "cap01", "Passw0rd!x").id
    for change in ({"group_id": two}, {"session_cap_override": 3}, {"session_cap_override": -1}):
        with pytest.raises(Exception, match="upgrade_by_purchase_only|ceiling"):
            d.update_customer(x, cid, **change)
    with pytest.raises(Exception, match="group_offer_needs_god|ceiling"):
        d.update_group(x, w.group, session_cap=-1)                                # -1 is "unlimited", not "less than one"
    d.update_customer(x, cid, group_id=two, renew_seconds=86400, idempotency_key="up-1")          # a renewal in the better group: its quota is spent
    assert {q["group"]: q["quantity"] for q in w.balance(w.X)["quota"]} == {"month": 0, "two": 0}
    d.update_customer(x, cid, session_cap_override=1)                              # fewer is free, and back to what was paid for too
    d.update_customer(x, cid, session_cap_override=2)


def test_secret_links_never_reach_the_access_log():
    import logging
    assert redact("/api/sub/SECRET/manifest?x=1") == "/api/sub/***/manifest" and redact("/api/telegram/incoming/bot1/SECRET") == "/api/telegram/incoming/bot1/***"
    record = logging.LogRecord("uvicorn.access", 20, "", 0, '%s - "%s %s HTTP/%s" %d', ("1.2.3.4", "GET", "/api/sub/SECRET", "1.1", 200), None)
    assert Redact().filter(record) and "SECRET" not in record.getMessage() and uuid


def test_time_and_volume_cost_what_they_are_worth(monkeypatch):
    """One quota is one account as the group defines it: not ten years, not a hundred times the volume, and no way around it by clearing or editing dates."""
    from datetime import timedelta
    from ng.timeutil import utcnow
    monkeypatch.setenv("NG_AGENCY_QUOTA", "1")
    w = AgencyWorld()
    d = w.app.state.directory
    x = d.actor(w.x_h["Authorization"].split()[1])
    day = 86400
    gid = w.http.post("/api/groups", headers=w.god, json={"reseller_id": w.X, "name": "m30", "session_cap": 1, "protocols": ["sstp"], "relative_seconds": 30 * day, "traffic_quota_bytes": 10 ** 9}).json()["id"]
    endless = w.http.post("/api/groups", headers=w.god, json={"reseller_id": w.X, "name": "endless", "session_cap": 1, "protocols": ["sstp"]}).json()["id"]
    for group in (gid, endless):
        w.post("quota/supply", w.god, reseller_id=w.X, group_id=group, quantity=10, key=k())
    with pytest.raises(ValueError, match="group_duration_missing"):
        d.create_customer(x, w.X, endless, "ever01", "Passw0rd!x")                                   # no duration set yet: not an everlasting account for one quota
    left = lambda: {q["group"]: q["quantity"] for q in w.balance(w.X)["quota"]}["m30"]
    with pytest.raises(ValueError, match="extend_by_renewal_only"):
        d.create_customer(x, w.X, gid, "long01", "Passw0rd!x", relative_seconds=3650 * day)
    cid = d.create_customer(x, w.X, gid, "time01", "Passw0rd!x").id
    d.create_customer(x, w.X, gid, "trial1", "Passw0rd!x", relative_seconds=day)                     # shorter is fine
    assert left() == 8
    for change in ({"clear_relative": True}, {"relative_seconds": 60 * day}, {"clear_relative": True, "expires_at": utcnow() + timedelta(days=90)}, {"temp_extend_until": utcnow() + timedelta(days=90)}):
        with pytest.raises(ValueError, match="extend_by_renewal_only"):
            d.update_customer(x, cid, **change)
    d.update_customer(x, cid, renew_seconds=90 * day, idempotency_key="r90")
    assert left() == 5                                                                               # three months in a one-month group
    d.update_customer(x, cid, quota_mode="limited", traffic_quota_bytes=10 ** 9 + 25 * 10 ** 8, paid_volume=True, idempotency_key="v25")
    assert left() == 2                                                                               # 2.5 times the group's volume more
    with pytest.raises(ValueError, match="insufficient_quota"):
        d.bulk_customers(x, [cid], "renew", 91 * day, True, "bulk-91")
    assert left() == 2
