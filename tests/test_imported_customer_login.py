"""Customers that came from an IBSng import must sign in to the customer app with their ORIGINAL username and password, whatever their ISP administrator's
state, with the product's own gate semantics: a closed gate refuses everybody alike; an open one lets an enabled customer in, shows an expired account its
state without letting it connect, and never says "wrong password" to a correct one."""
import json
import logging

import pytest
from sqlalchemy import select

from ng.models import Admin, Customer, CustomerCredential
from tests.test_client_api import PSK, SERVICES, TEMPLATE
from tests.test_ibsng_import import approve, client as import_client
from tests.test_ibsng_owner_import import isp as source_isp, make, upload

PASSWORDS = {"ann": "Ann-pass-123", "ben": "Ben-pass-456", "old": "Old-pass-789", "off": "Off-pass-000"}
WRONG = {"error": {"code": "INVALID_CREDENTIALS"}}


@pytest.fixture()
def world():
    http, auth, app = import_client()
    isps = [source_isp(0, "Main"), source_isp(3, "r1", 0), source_isp(4, "r2", 0)]
    users = [(10, 1, "ann", PASSWORDS["ann"], 3), (11, 1, "ben", PASSWORDS["ben"], 4), (12, 1, "old", PASSWORDS["old"], 3), (13, 1, "off", PASSWORDS["off"], 3), (14, 1, "nopw", None, 3)]
    users[4] = (14, 1, "nopw", "", 3)
    attrs = [{"user_id": 12, "attr_name": "abs_exp_date", "attr_value": "1000000000"}]                       # long expired
    admins = [{"admin_id": 20, "admin_username": "r1-admin", "admin_isp_id": 3, "admin_password": "$1$x$y"}]
    batch = upload(http, auth, make(isps, [(1, "1M", 3)], users, admins=admins, attrs=attrs))
    assert approve(http, auth, batch).status_code == 200
    return http, auth, app


def configure(http, auth, **fields):
    body = {"enabled": True, "services": SERVICES, "l2tp_psk": PSK, "openvpn_template": TEMPLATE, **fields}
    return http.put("/api/client-app/config", headers=auth, json=body)


def sign_in(http, username, password):
    return http.post("/api/client/v1/login", json={"username": username, "password": password, "platform": "android", "app_version": "1.3.0"})


def bearer(response):
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def test_a_closed_gate_refuses_every_imported_customer_like_a_wrong_password_until_the_owner_opens_it(world, caplog):
    http, auth, app = world
    assert configure(http, auth, restricted=True).status_code == 200                        # the Owner restricted it: enabled, restricted, empty allowlist
    with caplog.at_level(logging.WARNING, logger="ng.clientapi.service"):
        closed = sign_in(http, "ann", PASSWORDS["ann"])
    assert closed.status_code == 401 and closed.json() == WRONG
    assert [r for r in caplog.records if "restricted to an allowlist" in r.getMessage()]    # visible to the Owner in the log
    opened = configure(http, auth, restricted=False)
    assert opened.status_code == 200 and opened.json()["restricted"] is False
    assert sign_in(http, "ann", PASSWORDS["ann"]).status_code == 200


def test_imported_customers_sign_in_with_their_original_passwords_and_see_their_own_account(world):
    http, auth, app = world
    configure(http, auth, restricted=False)
    for name in ("ann", "ben"):
        made = sign_in(http, name, PASSWORDS[name])
        assert made.status_code == 200 and made.json()["token_type"] == "Bearer"
        sync = http.get("/api/client/v1/sync", headers=bearer(made))
        assert sync.status_code == 200
        body = sync.json()
        assert body["account"]["username"] == name and body["services"]                       # its own identity and the services its group gives it
        text = json.dumps(body) + json.dumps(made.json())
        assert PASSWORDS[name] not in text and "argon2" not in text.lower()                  # no password, no hash in anything the app receives
    decision = http.post("/api/client/v1/connect-intent", headers=bearer(sign_in(http, "ann", PASSWORDS["ann"])),
                         json={"service_id": http.get("/api/client/v1/sync", headers=bearer(sign_in(http, "ann", PASSWORDS["ann"]))).json()["services"][0]["id"], "revision": http.get("/api/client/v1/sync", headers=bearer(sign_in(http, "ann", PASSWORDS["ann"]))).json()["revision"]})
    assert decision.status_code == 200 and decision.json()["state"] == "ALLOWED"
    # a customer's session belongs to that customer alone
    ann, ben = sign_in(http, "ann", PASSWORDS["ann"]), sign_in(http, "ben", PASSWORDS["ben"])
    assert http.get("/api/client/v1/sync", headers=bearer(ann)).json()["account"]["username"] == "ann"
    assert http.get("/api/client/v1/sync", headers=bearer(ben)).json()["account"]["username"] == "ben"


def test_wrong_passwords_and_customers_without_a_usable_password_get_the_plain_answer(world):
    http, auth, app = world
    configure(http, auth, restricted=False)
    assert sign_in(http, "ann", "not-the-password").json() == WRONG
    assert sign_in(http, "ann", PASSWORDS["ann"].lower()).status_code == 401                # case matters
    with app.state.sessions() as db:
        nopw = db.scalar(select(Customer).where(Customer.username == "nopw"))
        assert nopw.status == "active"                                                       # enabled, but nothing verifies against its marker hash
        assert db.get(CustomerCredential, nopw.id) is None or db.get(CustomerCredential, nopw.id).availability != "available"
    for guess in ("", "x", "ibsng-reset-required", "password", "nopw"):
        if guess:
            assert sign_in(http, "nopw", guess).json() == WRONG
    assert sign_in(http, "nobody", "whatever").json() == WRONG


def test_an_expired_customer_signs_in_and_sees_its_state_but_cannot_connect(world):
    http, auth, app = world
    configure(http, auth, restricted=False)
    made = sign_in(http, "old", PASSWORDS["old"])
    assert made.status_code == 200                                                           # a correct password is never reported as a wrong one
    sync = http.get("/api/client/v1/sync", headers=bearer(made)).json()
    decision = http.post("/api/client/v1/connect-intent", headers=bearer(made), json={"service_id": sync["services"][0]["id"], "revision": sync["revision"]})
    assert decision.json()["state"] == "ACCOUNT_EXPIRED"
    profile = http.get(f"/api/client/v1/services/{sync['services'][0]['id']}/profile", headers=bearer(made), params={"revision": sync["revision"]})
    assert profile.status_code != 200                                                        # no profile (no VPN credential material) is issued to an expired account


def test_a_disabled_customer_is_shown_disabled_and_cannot_connect_and_the_isp_administrator_is_not_involved(world):
    http, auth, app = world
    configure(http, auth, restricted=False)
    with app.state.sessions() as db:
        admin = db.scalar(select(Admin).where(Admin.username == "r1-admin"))
        assert admin.status == "disabled"                                                    # imported without a password, switched off
        customer = db.scalar(select(Customer).where(Customer.username == "off"))
        customer.status = "disabled"
        db.commit()
    assert http.post("/api/login", json={"username": "r1-admin", "password": "anything"}).status_code in (401, 403)       # that login cannot be used...
    assert sign_in(http, "ann", PASSWORDS["ann"]).status_code == 200                         # ...and its being off does not touch r1's customers
    made = sign_in(http, "off", PASSWORDS["off"])
    assert made.status_code == 200
    sync = http.get("/api/client/v1/sync", headers=bearer(made)).json()
    assert (sync["account"].get("status") or sync["account"].get("state")) == "DISABLED"
    decision = http.post("/api/client/v1/connect-intent", headers=bearer(made), json={"service_id": sync["services"][0]["id"], "revision": sync["revision"]})
    assert decision.json()["state"] == "ACCOUNT_DISABLED"


def test_a_customer_token_is_not_an_administrator_session(world):
    http, auth, app = world
    configure(http, auth, restricted=False)
    token = bearer(sign_in(http, "ann", PASSWORDS["ann"]))
    for path in ("/api/customers", "/api/groups", "/api/resellers", "/api/imports", "/api/client-app/config"):
        assert http.get(path, headers=token).status_code in (401, 403), path                 # a customer gets no panel privilege from signing in
