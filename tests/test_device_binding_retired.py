"""The one-phone-per-customer app login rule is RETIRED (Owner, 2026-11-18): a customer can sign in from any number of phones, nothing is registered, compared or refused because of a
phone, an administrator never resets one, and a client built for the retired rule (Android 2.0, a first iOS build) that still sends its proofs keeps working. The tables stay; nothing
is deleted and no existing session is disturbed."""
from sqlalchemy import func, select

from ng.domain import rbac
from ng.models import ClientDevice, ClientSession, Customer
from test_client_api import World

PASSWORD = "Pa55-word"


def proof():
    return {"public_key": "A" * 40, "nonce": "n" * 24, "signature": "B" * 40}


def test_a_customer_signs_in_from_two_phones_and_neither_is_refused(tmp_path):
    world = World(tmp_path)
    world.customer("alice", password=PASSWORD)
    first = world.login("alice", PASSWORD, platform="android", device_name="Phone A")
    second = world.login("alice", PASSWORD, platform="android", device_name="Phone B")
    assert first.status_code == 200 and second.status_code == 200
    with world.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(ClientDevice)) == 0
        assert db.scalar(select(func.count()).select_from(ClientSession).where(ClientSession.device_id.is_not(None))) == 0
    for tokens in (first.json(), second.json()):
        assert world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).status_code == 200


def test_proofs_from_the_retired_rule_are_accepted_and_ignored(tmp_path):
    """Android 2.0 sends {public_key, nonce, signature} on login and {nonce, signature} on refresh; even a malformed one must not refuse a sign-in or a refresh."""
    world = World(tmp_path)
    world.customer("alice", password=PASSWORD)
    for device in (proof(), {"garbage": True}, {}):
        got = world.login("alice", PASSWORD, device=device)
        assert got.status_code == 200, got.text
        refreshed = world.http.post("/api/client/v1/refresh", json={"refresh_token": got.json()["refresh_token"], "device": device})
        assert refreshed.status_code == 200, refreshed.text
    with world.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(ClientDevice)) == 0


def test_the_challenge_route_still_answers_for_a_client_that_asks(tmp_path):
    world = World(tmp_path)
    got = world.http.post("/api/client/v1/device/challenge")
    assert got.status_code == 200 and len(got.json()["nonce"]) >= 20 and got.json()["expires_in"] == 120


def test_a_session_that_was_bound_before_the_retirement_is_an_ordinary_session(tmp_path):
    """No production row exists, but a developer database may: a session with a device_id (even of a revoked device) keeps working and refreshes without a proof."""
    world = World(tmp_path)
    cid = world.customer("alice", password=PASSWORD)
    tokens = world.tokens("alice", PASSWORD)
    with world.app.state.sessions() as db:
        db.add(ClientDevice(id="d1", customer_id=cid, key_fp="f" * 64, public_key="k", status="revoked"))
        db.flush()
        row = db.scalar(select(ClientSession).where(ClientSession.customer_id == cid))
        row.device_id = "d1"
        db.commit()
    assert world.http.get("/api/client/v1/sync", headers=world.auth(tokens)).status_code == 200
    assert world.http.post("/api/client/v1/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 200


def test_the_administrator_side_is_gone(tmp_path):
    world = World(tmp_path)
    cid = world.customer("alice", password=PASSWORD)
    assert world.http.get(f"/api/customers/{cid}/app-device", headers=world.admin).status_code in (404, 405)
    assert world.http.post(f"/api/customers/{cid}/app-device/reset", headers=world.admin, json={}).status_code in (404, 405)
    assert world.http.put("/api/client-app/device-policy", headers=world.admin, json={"device_policy": "enforce"}).status_code in (404, 405)
    assert "device_policy" not in world.http.get("/api/client-app/config", headers=world.admin).json()
    assert "customers.device.reset" not in rbac.NAMED_PERMISSIONS


def test_no_customer_or_password_was_touched(tmp_path):
    world = World(tmp_path)
    world.customer("alice", password=PASSWORD)
    with world.app.state.sessions() as db:
        before = db.scalar(select(Customer.password_hash).where(Customer.username == "alice"))
    world.login("alice", PASSWORD, device=proof())
    with world.app.state.sessions() as db:
        assert db.scalar(select(Customer.password_hash).where(Customer.username == "alice")) == before
