"""The hidden Advanced Profiles section and expired customers (Owner directive 2026-11-19, final): seven taps only reveal a password prompt; the Owner-set shared password, verified by the server,
decides; it works for EVERY customer, including one whose subscription has expired; an expired customer can still sign in but gets no managed VPN secret."""
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from ng.models import AuditEvent
from ng.timeutil import utcnow
from test_client_api import World, assert_contract

PASSWORD = "Unlock-Sample-77"


@pytest.fixture()
def world(tmp_path):
    w = World(tmp_path)
    w.alice = w.customer("alice")
    w.bob = w.customer("bob")
    return w


def unlock(world, tokens, password):
    return world.http.post("/api/client/v1/advanced-unlock", headers=world.auth(tokens), json={"password": password})


def set_password(world, value=PASSWORD):
    return world.http.put("/api/client-app/advanced-password", headers=world.admin, json={"password": value})


def test_nothing_unlocks_until_the_owner_sets_a_password_and_it_is_never_returned(world):
    alice = world.tokens("alice")
    refused = unlock(world, alice, PASSWORD)
    assert refused.status_code == 503 and refused.json() == {"error": {"code": "ADVANCED_NOT_CONFIGURED"}}
    assert world.http.get("/api/client-app/advanced-password", headers=world.admin).json() == {"configured": False, "version": 0, "set_at": None}
    done = set_password(world)
    assert done.status_code == 200 and done.json()["configured"] is True and done.json()["version"] == 1 and PASSWORD not in done.text
    assert PASSWORD not in world.http.get("/api/client-app/advanced-password", headers=world.admin).text


def test_every_customer_can_unlock_with_the_right_password_and_only_the_right_one(world):
    set_password(world)
    for name in ("alice", "bob"):                                                          # no tester list: any signed-in customer
        tokens = world.tokens(name)
        good = unlock(world, tokens, PASSWORD)
        assert good.status_code == 200 and good.json() == {"ok": True, "version": 1}
        assert_contract("AdvancedUnlockResult", good.json())
    alice = world.tokens("alice")
    for wrong in ("Unlock-Sample-78", PASSWORD.lower(), PASSWORD + " ", "x"):
        bad = unlock(world, alice, wrong)
        assert bad.status_code == 403 and bad.json() == {"error": {"code": "ADVANCED_PASSWORD_INVALID"}}
    assert world.http.post("/api/client/v1/advanced-unlock", headers=world.auth(alice), json={"password": ""}).status_code == 422
    assert world.http.post("/api/client/v1/advanced-unlock", headers=world.auth(alice), json={"password": "x" * 300}).status_code == 422
    assert world.http.post("/api/client/v1/advanced-unlock", json={"password": PASSWORD}).status_code == 401              # a customer session is required
    assert world.http.post("/api/client/v1/advanced-unlock", headers={"Authorization": "Bearer ca_nonsense"}, json={"password": PASSWORD}).status_code == 401


def test_guessing_is_rate_limited_and_audited_without_the_password(world):
    set_password(world)
    alice = world.tokens("alice")
    codes = [unlock(world, alice, f"guess-number-{i}").status_code for i in range(9)]
    assert codes[:6] == [403] * 6 and set(codes[6:]) == {429}                              # six tries per five minutes per session, then the answer is "slow down"
    assert unlock(world, alice, PASSWORD).status_code == 429                                # even the right one waits: a brute force gains nothing
    world.clock.advance(minutes=6)
    assert unlock(world, alice, PASSWORD).status_code == 200
    with world.app.state.sessions() as db:
        failed = db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.action == "client.advanced_unlock_failed"))
        details = " ".join(db.scalars(select(AuditEvent.detail).where(AuditEvent.action.like("client.advanced_unlock%") | (AuditEvent.action == "clientapp.advanced_password_set"))).all())
    assert failed == 6 and PASSWORD not in details and "guess-number" not in details


def test_the_owner_can_rotate_the_password_and_a_customer_cannot_touch_it(world):
    set_password(world)
    alice = world.tokens("alice")
    assert world.http.put("/api/client-app/advanced-password", headers=world.auth(alice), json={"password": "Customer-Choice-1"}).status_code == 401
    assert world.http.get("/api/client-app/advanced-password", headers=world.auth(alice)).status_code == 401
    assert world.http.put("/api/client-app/advanced-password", headers=world.admin, json={"password": "short"}).json()["detail"] == "advanced_password_length"
    rotated = set_password(world, "Rotated-Sample-88").json()
    assert rotated["version"] == 2
    assert unlock(world, alice, PASSWORD).status_code == 403                                # the old one stops working at once
    assert unlock(world, alice, "Rotated-Sample-88").json() == {"ok": True, "version": 2}


def test_an_expired_customer_still_signs_in_unlocks_advanced_but_gets_no_managed_secret(world):
    set_password(world)
    world.update(world.alice, expires_at=(utcnow() - timedelta(days=2)).isoformat())
    tokens = world.tokens("alice")                                                           # identity is proven: the app opens
    sync = world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).json()
    assert sync["account"]["status"] == "EXPIRED"                                            # the app shows its banner from this
    assert {s["id"] for s in sync["services"]}                                               # the managed services are still LISTED (as unavailable): nothing is hidden
    intent = world.intent(tokens, "sstp-main")
    assert intent["state"] == "ACCOUNT_EXPIRED" and "intent_id" not in intent               # a managed profile is never issued
    revision = world.services(tokens)["revision"]
    assert world.http.get("/api/client/v1/services/sstp-main/profile", params={"revision": revision}, headers={**world.auth(tokens), "X-Connect-Intent": "forged"}).status_code >= 400
    assert unlock(world, tokens, PASSWORD).status_code == 200                                # the advanced tools do not depend on the subscription
    assert unlock(world, tokens, "wrong-password-1").status_code == 403


def test_renewal_restores_managed_access_without_a_new_sign_in(world):
    alice_id = world.alice
    world.update(alice_id, expires_at=(utcnow() - timedelta(days=1)).isoformat())
    tokens = world.tokens("alice")
    assert world.intent(tokens, "sstp-main")["state"] == "ACCOUNT_EXPIRED"
    world.update(alice_id, expires_at=(utcnow() + timedelta(days=30)).isoformat())
    sync = world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).json()
    assert sync["account"]["status"] == "ACTIVE"
    assert world.intent(tokens, "sstp-main")["state"] == "ALLOWED"                           # same session, same service identity: only the state changed
    world.update(alice_id, status="disabled")
    assert world.http.get("/api/client/v1/sync", headers=world.auth(world.tokens("alice"))).json()["account"]["status"] == "DISABLED"      # a disabled account is its own explicit state, not "expired"
    assert world.login("alice", "wrong-password").status_code == 401                         # wrong credentials are refused as ever
