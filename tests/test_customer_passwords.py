"""A customer's VPN password is whatever the Owner chooses, from one character to 128, with no composition rule; the administrators' rule is separate.

Every password below is created through the API, checked the way a router checks it (PAP and MSCHAPv2 against /internal/radius/authorize), changed through
the password endpoint, and checked again. The old password must stop working. Nothing is trimmed, case-folded or Unicode-normalised.
"""
import secrets as pysecrets
import unicodedata

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.models import Customer
from ng.security import passwords
from ng.security.mschap import nt_response
from ng.security.passwords import hash_password, nt_password_hash, validate_customer_password, validate_password, verify_password

RADIUS = {"X-NG-Radius-Token": "radius-token"}
NAS = "203.0.113.10"
AUTH = bytes.fromhex("5B5D7C7D7B3F2F3E3C2C602132262628")
PEER = bytes.fromhex("21402324255E262A28295F2B3A337C7E")

SHORT_AND_PLAIN = ["1", "0", "00", "007", "abc", "123", "1234", "abc123", "Abc", "ABC", "a", "-", "!"]
STRANGE = [" ", "a b", " lead", "trail ", "with\ttab", "pässwörd", "گذرواژه", "۱۲۳۴", "😀", "quote\"s'", "back\\slash", "x" * 128]


@pytest.fixture()
def world():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": f"Bearer {token}"}
    reseller = http.post("/api/resellers", headers=auth, json={"name": "root", "max_session_cap": 5, "allowed_protocols": ["openvpn", "sstp", "l2tp", "ikev2"]}).json()
    group = http.post("/api/groups", headers=auth, json={"reseller_id": reseller["id"], "name": "g", "session_cap": 5, "protocols": ["openvpn", "sstp", "l2tp"]}).json()
    http.post("/api/nas", headers=auth, json={"name": "edge", "radius_source_address": NAS, "management_address": NAS, "shared_secret": "nextgen-radius-secret"})

    class W:
        pass

    w = W()
    w.http, w.auth, w.reseller, w.group, w.app = http, auth, reseller["id"], group["id"], app
    w.count = 0
    return w


def create(w, password, username=None):
    w.count += 1
    name = username or f"cust{w.count}"
    made = w.http.post("/api/customers", headers=w.auth, json={"reseller_id": w.reseller, "group_id": w.group, "username": name, "password": password})
    return name, made


def pap(w, name, password, n=None):
    n = n or pysecrets.token_hex(4)
    return w.http.post("/internal/radius/authorize", headers=RADIUS, json={
        "username": name, "auth_type": "pap", "nas_ip": NAS, "password": password, "acct_session_id": "p" + n, "calling_station_id": "198.51.100." + str(len(n)),
        "authenticator_hex": "pap" + n, "protocol": "sstp"}).json()


def mschap(w, name, password, n=None):
    n = n or pysecrets.token_hex(4)
    response = nt_response(AUTH, PEER, name, nt_password_hash(password))
    return w.http.post("/internal/radius/authorize", headers=RADIUS, json={
        "username": name, "auth_type": "mschapv2", "nas_ip": NAS, "acct_session_id": "m" + n, "calling_station_id": "198.51.101." + str(len(n)),
        "authenticator_hex": "ms" + n, "protocol": "l2tp",
        "mschap": {"auth_challenge_hex": AUTH.hex(), "peer_challenge_hex": PEER.hex(), "nt_response_hex": response.hex()}}).json()


def stop(w, name, reply, n):
    """End the session so the next check is not refused for the session cap."""
    w.http.post("/internal/radius/accounting", headers=RADIUS, json={
        "status": "Stop", "username": name, "nas_ip": NAS, "acct_session_id": n, "event_timestamp": "2026-11-08T12:00:00+00:00", "class_id": reply.get("class", ""),
        "packet_id": 1, "authenticator_hex": "st" + n})


@pytest.mark.parametrize("password", SHORT_AND_PLAIN + STRANGE)
def test_any_password_from_one_to_128_characters_is_stored_and_works_for_pap_and_mschapv2(world, password):
    name, made = create(world, password)
    assert made.status_code == 200, (password, made.text)
    n = pysecrets.token_hex(3)
    first = pap(world, name, password, "a" + n)
    assert first["decision"] == "accept", (password, first)
    stop(world, name, first, "pa" + n)
    assert pap(world, name, password + "x", "b" + n)["reason"] == "bad_credentials"
    second = mschap(world, name, password, "c" + n)
    assert second["decision"] == "accept" and second["mschap2_success"].startswith("S="), (password, second)
    with world.app.state.sessions() as db:
        row = db.scalar(select(Customer).where(Customer.username == name))
        assert verify_password(row.password_hash, password) and not verify_password(row.password_hash, password.strip() + "!")


@pytest.mark.parametrize("old,new", [("abc123", "1"), ("1", "abc"), ("secret-phrase", "0"), ("0", "x" * 128), ("pässwörd", "123")])
def test_changing_a_customer_password_to_a_short_or_numeric_one_replaces_the_old_one(world, old, new):
    name, made = create(world, old)
    assert made.status_code == 200
    cid = made.json()["id"]
    changed = world.http.post(f"/api/customers/{cid}/password", headers=world.auth, json={"password": new})
    assert changed.status_code == 200, changed.text
    assert pap(world, name, old)["decision"] == "reject" if old != new else True
    assert mschap(world, name, old)["decision"] == "reject" if old != new else True
    accepted = pap(world, name, new)
    assert accepted["decision"] == "accept"
    stop(world, name, accepted, "x")
    assert mschap(world, name, new)["decision"] == "accept"


def test_the_only_limits_are_one_and_128_characters(world):
    assert create(world, "")[1].status_code == 400 and create(world, "")[1].json()["detail"] == "password_length"
    assert create(world, "x" * 129)[1].json()["detail"] == "password_length"
    assert create(world, "x" * 128)[1].status_code == 200
    cid = create(world, "ok")[1].json()["id"]
    assert world.http.post(f"/api/customers/{cid}/password", headers=world.auth, json={"password": ""}).status_code == 400
    assert world.http.post(f"/api/customers/{cid}/password", headers=world.auth, json={"password": "y" * 129}).status_code == 400
    assert pap(world, "cust" + str(world.count), "ok")["decision"] == "accept"            # a refused change leaves the old password in place


def test_nothing_is_trimmed_or_normalised(world):
    nfc, nfd = unicodedata.normalize("NFC", "é1"), unicodedata.normalize("NFD", "é1")
    assert nfc != nfd
    name, made = create(world, nfc)
    assert made.status_code == 200
    assert pap(world, name, nfd)["decision"] == "reject"                                   # the other spelling is a different password
    name2, _ = create(world, "abc ")
    assert pap(world, name2, "abc")["decision"] == "reject" and pap(world, name2, "abc ")["decision"] == "accept"


def test_batch_creation_accepts_a_one_character_or_numeric_password_and_a_one_digit_random_length(world):
    preview = world.http.post("/api/customers/batch/preview", headers=world.auth, json={
        "expression": "bat{001-003}", "reseller_id": world.reseller, "group_id": world.group, "password": "1", "mode": "atomic"})
    assert preview.status_code == 200, preview.text
    made = world.http.post("/api/customers/batch", headers=world.auth, json={
        "deliver_credentials": True, "expression": "rnd{001-003}", "reseller_id": world.reseller, "group_id": world.group, "password": None, "password_length": 1, "mode": "atomic"})
    assert made.status_code == 200, made.text
    assert all(len(item["password"]) == 1 for item in made.json()["items"])


def test_the_administrator_rule_is_a_separate_function_and_is_untouched():
    assert validate_customer_password is not validate_password
    for ok in ("a", "x" * 128):
        validate_password(ok)
        validate_customer_password(ok)
    for bad in ("", "x" * 129):
        with pytest.raises(ValueError):
            validate_password(bad)
        with pytest.raises(ValueError):
            validate_customer_password(bad)
    assert (passwords.MIN_LENGTH, passwords.MAX_LENGTH) == (1, 128) == (passwords.CUSTOMER_MIN_LENGTH, passwords.CUSTOMER_MAX_LENGTH)
    assert hash_password("an-admin-password").startswith("$argon2")                         # the stored form is unchanged: Argon2 for the check, sealed NT hash for MSCHAPv2


def test_a_radius_shared_secret_has_its_own_rule_separate_from_the_customer_password(world):
    # The RAS shared secret is the Owner's own value (technical limits only, a short one warned about); the customer password rule is still 1-128 and
    # unchanged, and the two cannot affect each other. The long form of this is in tests/test_radius_sync_panel.py.
    short = world.http.post("/api/nas", headers=world.auth, json={"name": "n2", "radius_source_address": "203.0.113.11", "management_address": "203.0.113.11", "shared_secret": "abc"})
    assert short.status_code == 200 and short.json()["warnings"] == ["short_secret"]
    tooLong = world.http.post("/api/nas", headers=world.auth, json={"name": "n3", "radius_source_address": "203.0.113.12", "management_address": "203.0.113.12", "shared_secret": "x" * 129})
    assert tooLong.status_code == 400 and tooLong.json()["detail"] == "secret_length"
    assert (passwords.CUSTOMER_MIN_LENGTH, passwords.CUSTOMER_MAX_LENGTH) == (1, 128)
