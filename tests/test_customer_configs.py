"""Customers -> Manage VPN configurations: an administrator attaches an extra configuration to ONE existing customer (Owner directive 2026-11-19, final)."""
import base64
import json
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from ng.models import AuditEvent, Customer, CustomerConfig, RasAssignment, WgPeer
from ng.timeutil import utcnow
from test_advanced_search import Shop
from test_client_api import World

UUID = "b9984674-f771-4e67-a198-9e82afcf4e5c"
VLESS = f"vless://{UUID}@germany.example.test:443?encryption=none&security=tls&sni=germany.example.test&type=ws&path=%2Fws#Germany"
TROJAN = "trojan://s3cretpass@t.example.test:443?sni=t.example.test#T"
WG = "[Interface]\nPrivateKey = WDQqbmzZ1n2uXlq8w2eN9o3t8yPzJf1n3M5D8m0n4Fo=\nAddress = 10.66.0.9/32\n\n[Peer]\nPublicKey = Pj8Tp2zXn6ZbWw5d0Y3g7u1k9m4q2s6a8c0e5f7h1iA=\nAllowedIPs = 0.0.0.0/0\nEndpoint = wg.example.test:51820\n"
OVPN = "client\ndev tun\nremote vpn.example.test 1194 udp\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIBsynthetic\n-----END CERTIFICATE-----\n</ca>\n"


@pytest.fixture()
def shop(tmp_path):
    s = Shop(tmp_path)
    s.alice = s.customer("alice", isp=s.hossein)
    s.bob = s.customer("bob", isp=s.sina)
    return s


def add(shop, customer, text, name=None, headers=None):
    return shop.http.post(f"/api/customers/{customer}/configs", headers=headers or shop.owner, json={"text": text, "name": name})


def test_the_owner_attaches_views_edits_and_removes_a_configuration_on_one_customer(shop):
    made = add(shop, shop.alice, VLESS, "VLESS Germany")
    assert made.status_code == 200
    item = made.json()
    assert item["protocol"] == "vless" and item["name"] == "VLESS Germany" and item["source"] == "external" and item["summary"]["server"] == "germany.example.test:443" and item["delivered"] is True
    assert UUID not in made.text                                                            # a listing never carries the secret
    listing = shop.http.get(f"/api/customers/{shop.alice}/configs", headers=shop.owner).json()
    assert [i["name"] for i in listing["items"]] == ["VLESS Germany"] and UUID not in json.dumps(listing)
    assert shop.http.get(f"/api/customers/{shop.bob}/configs", headers=shop.owner).json()["items"] == []        # no other customer receives it
    shown = shop.http.get(f"/api/customers/{shop.alice}/configs/{item['id']}/text", headers=shop.owner)
    assert shown.json()["text"] == VLESS and shown.headers["cache-control"] == "no-store"
    renamed = shop.http.post(f"/api/customers/{shop.alice}/configs/{item['id']}", headers=shop.owner, json={"name": "Germany 2"}).json()
    assert renamed["name"] == "Germany 2"
    assert shop.http.post(f"/api/customers/{shop.alice}/configs/{item['id']}", headers=shop.owner, json={"text": TROJAN}).json()["detail"] == "config_protocol_change"
    replaced = shop.http.post(f"/api/customers/{shop.alice}/configs/{item['id']}", headers=shop.owner, json={"text": VLESS.replace("germany", "berlin")}).json()
    assert replaced["summary"]["server"] == "berlin.example.test:443"
    other = add(shop, shop.alice, WG, "WG lab").json()
    assert other["protocol"] == "wireguard" and add(shop, shop.alice, OVPN, "Backup").json()["delivered"] is False
    removed = shop.http.delete(f"/api/customers/{shop.alice}/configs/{item['id']}", headers=shop.owner).json()
    assert [i["name"] for i in removed["items"]] == ["WG lab", "Backup"]
    assert shop.http.get(f"/api/customers/{shop.alice}/configs/{item['id']}/text", headers=shop.owner).json()["detail"] == "config_missing"
    with shop.app.state.sessions() as db:
        actions = {a for a in db.scalars(select(AuditEvent.action)).all() if a.startswith("customer.config")}
        details = " ".join(db.scalars(select(AuditEvent.detail).where(AuditEvent.action.like("customer.config%"))).all())
    assert {"customer.config_attach", "customer.config_update", "customer.config_remove", "customer.config_reveal"} <= actions and UUID not in details


def test_removing_an_attachment_touches_no_server_side_account(shop):
    def counts():
        with shop.app.state.sessions() as db:
            return (db.scalar(select(func.count()).select_from(RasAssignment)), db.scalar(select(func.count()).select_from(WgPeer)), db.scalar(select(func.count()).select_from(Customer)))
    before = counts()
    first = add(shop, shop.alice, VLESS).json()
    shop.http.delete(f"/api/customers/{shop.alice}/configs/{first['id']}", headers=shop.owner)
    assert counts() == before
    assert shop.db(lambda db: db.scalar(select(func.count()).select_from(CustomerConfig))) == 0


def test_bad_configurations_are_refused_by_code(shop):
    for text, code in (("", "config_empty"), ("hello", "config_unrecognized"), ("vless://nohost", "config_bad_link"), (VLESS + "\n" + VLESS, "config_one_link"),
                       (WG.replace("PostUp", "").replace("[Peer]", "PostUp = x\n[Peer]"), "config_unsafe"), (WG.replace("Endpoint = wg.example.test:51820", ""), "config_bad_wireguard"),
                       (OVPN + "\nserver 10.8.0.0 255.255.255.0\n", "config_unsafe"), ("x" * 70000, "config_too_large")):
        refused = add(shop, shop.alice, text)
        assert refused.status_code == 400 and refused.json()["detail"] == code, (code, refused.text)
    assert shop.http.get(f"/api/customers/{shop.alice}/configs", headers=shop.owner).json()["items"] == []
    for _ in range(20):
        assert add(shop, shop.alice, TROJAN).status_code == 200
    assert add(shop, shop.alice, TROJAN).json()["detail"] == "config_too_many"


def test_only_an_authorized_administrator_of_that_customer_can_manage_configurations(shop):
    viewer = shop.admin("viewer", shop.hossein, ["customers.read"])
    manager = shop.admin("manager", shop.hossein, ["customers.read", "customers.config.manage"])
    assert add(shop, shop.alice, VLESS, headers=viewer).status_code == 403                  # reading customers is not managing their configurations
    assert shop.http.get(f"/api/customers/{shop.alice}/configs", headers=viewer).status_code == 403
    made = add(shop, shop.alice, VLESS, headers=manager)
    assert made.status_code == 200
    assert add(shop, shop.bob, VLESS, headers=manager).status_code == 403                    # Sina's customer is outside Hossein's branch
    assert shop.http.get(f"/api/customers/{shop.bob}/configs", headers=manager).status_code == 403
    assert shop.http.delete(f"/api/customers/{shop.alice}/configs/{made.json()['id']}", headers=viewer).status_code == 403
    assert shop.http.get(f"/api/customers/{shop.alice}/configs/{made.json()['id']}/text", headers=viewer).status_code == 403
    assert shop.http.get(f"/api/customers/{shop.alice}/configs").status_code == 401
    assert shop.http.delete(f"/api/customers/{shop.alice}/configs/{made.json()['id']}", headers=manager).status_code == 200


def client_world(tmp_path):
    w = World(tmp_path)
    isp = w.http.post("/api/resellers", headers=w.admin, json={"name": "Proxy ISP", "max_session_cap": 4, "allowed_protocols": ["sstp", "vless", "trojan", "wireguard"]}).json()["id"]
    group = w.http.post("/api/groups", headers=w.admin, json={"reseller_id": isp, "name": "Proxy", "session_cap": 2, "protocols": ["sstp", "vless", "trojan", "wireguard"]}).json()["id"]
    made = w.http.post("/api/customers", headers=w.admin, json={"reseller_id": isp, "group_id": group, "username": "carol", "password": "Pa55-word"})
    assert made.status_code == 200, made.text
    return w, made.json()["id"]


def test_an_attached_configuration_reaches_the_customers_own_app_only_while_the_subscription_allows(tmp_path):
    w, carol = client_world(tmp_path)
    w.customer("dave")
    first = w.http.post(f"/api/customers/{carol}/configs", headers=w.admin, json={"text": VLESS, "name": "VLESS Germany"}).json()
    wg = w.http.post(f"/api/customers/{carol}/configs", headers=w.admin, json={"text": WG, "name": "WG lab"}).json()
    w.http.post(f"/api/customers/{carol}/configs", headers=w.admin, json={"text": OVPN, "name": "Backup"})
    tokens = w.tokens("carol")
    services = w.services(tokens)
    attached = {s["label"]: s for s in services["services"] if s["id"].startswith("cx-")}
    assert set(attached) == {"VLESS Germany", "WG lab"}                                       # the OpenVPN client profile is stored for download, not put in the app's list
    assert attached["VLESS Germany"]["protocol"] == "vless" and attached["WG lab"]["protocol"] == "wireguard" and attached["VLESS Germany"]["state"] == "READY"
    assert set(attached["VLESS Germany"]) == {"id", "protocol", "label", "state"}              # the published contract is unchanged
    intent = w.intent(tokens, attached["VLESS Germany"]["id"])
    assert intent["state"] == "ALLOWED"
    got = w.profile(tokens, attached["VLESS Germany"]["id"], intent["intent_id"]).json()
    assert got["profile"] == {"format": "proxy-uri", "protocol": "vless", "uri": VLESS}
    wg_intent = w.intent(tokens, attached["WG lab"]["id"])
    assert w.profile(tokens, attached["WG lab"]["id"], wg_intent["intent_id"]).json()["profile"] == {"format": "wg-quick", "config": WG.strip()}
    # another customer never sees it
    dave = w.tokens("dave")
    assert not [s for s in w.services(dave)["services"] if s["id"].startswith("cx-")]
    # a changed attachment changes the revision (a phone must not keep an old copy)
    before = services["revision"]
    w.http.post(f"/api/customers/{carol}/configs/{first['id']}", headers=w.admin, json={"text": VLESS.replace("germany", "berlin")})
    assert w.services(tokens)["revision"] != before
    # the subscription rules still apply: expired -> listed but refused; renewed -> allowed again with the same identity
    w.update(carol, expires_at=(utcnow() - timedelta(days=1)).isoformat())
    expired = w.http.get("/api/client/v1/sync", headers=w.auth(w.tokens("carol"))).json()
    assert expired["account"]["status"] == "EXPIRED"
    ident = next(s["id"] for s in expired["services"] if s["label"] == "VLESS Germany")
    assert w.intent(w.tokens("carol"), ident)["state"] == "ACCOUNT_EXPIRED"
    w.update(carol, expires_at=(utcnow() + timedelta(days=30)).isoformat())
    assert w.intent(w.tokens("carol"), ident)["state"] == "ALLOWED"
    # disabling the attachment withdraws it from the app without deleting it
    w.http.post(f"/api/customers/{carol}/configs/{first['id']}", headers=w.admin, json={"enabled": False})
    assert "VLESS Germany" not in [s["label"] for s in w.services(w.tokens("carol"))["services"]]
    assert w.http.get(f"/api/customers/{carol}/configs", headers=w.admin).json()["items"][0]["enabled"] is False


def test_an_attachment_the_group_does_not_entitle_is_stored_but_not_delivered(tmp_path):
    w = World(tmp_path)
    erin = w.customer("erin")                                                                 # this group has no proxy engines
    w.http.post(f"/api/customers/{erin}/configs", headers=w.admin, json={"text": VLESS, "name": "VLESS Germany"})
    assert not [s for s in w.services(w.tokens("erin"))["services"] if s["id"].startswith("cx-")]
    assert w.http.get(f"/api/customers/{erin}/configs", headers=w.admin).json()["items"][0]["name"] == "VLESS Germany"


def test_the_personal_link_lists_attachments_while_the_account_is_active(tmp_path):
    w, carol = client_world(tmp_path)
    w.http.post(f"/api/customers/{carol}/configs", headers=w.admin, json={"text": TROJAN, "name": "Trojan extra"})
    issued = w.http.post(f"/api/customers/{carol}/portal-link", headers=w.admin, json={}).json()
    token = issued["path"].split("#")[1]
    page = w.http.post("/api/portal/open", json={"token": token, "code": None}).json()
    assert [(a["name"], a["protocol"], a["text"]) for a in page["attached"]] == [("Trojan extra", "trojan", TROJAN)]
    w.update(carol, expires_at=(utcnow() - timedelta(days=1)).isoformat())
    assert "attached" not in w.http.post("/api/portal/open", json={"token": token, "code": None}).json()


# ---------------------------------------------------------------------------------------------------------------- subscription addresses, SSTP and IKEv2 details (Owner directive 2026-11-20)

SUBSCRIPTION = "https://sub.example.test/api/v1/s/Zk3-token_123?format=base64"
SSTP = json.dumps({"kind": "sstp", "server": "sstp.example.test", "port": 443, "username": "cust1", "password": "Sstp-pass-1", "tls_name": "sstp.example.test"})
IKEV2 = json.dumps({"kind": "ikev2", "server": "ike.example.test", "remote_id": "ike.example.test", "username": "cust1", "password": "Ike-pass-1"})


def test_a_subscription_address_sstp_details_and_ikev2_details_are_attached_validated_and_never_leak_their_secrets(shop):
    sub, sstp, ike = (add(shop, shop.alice, text, name).json() for text, name in ((SUBSCRIPTION, "Proxy Subscription 2"), (SSTP, "SSTP2"), (IKEV2, "IKEv2 Berlin")))
    assert (sub["protocol"], sstp["protocol"], ike["protocol"]) == ("subscription", "sstp", "ikev2")
    assert sub["summary"] == {"server": "sub.example.test"} and sstp["summary"] == {"server": "sstp.example.test:443", "username": "cust1"} and ike["summary"] == {"server": "ike.example.test", "username": "cust1"}
    listing = json.dumps(shop.http.get(f"/api/customers/{shop.alice}/configs", headers=shop.owner).json())
    for secret in ("Zk3-token_123", "Sstp-pass-1", "Ike-pass-1"):
        assert secret not in listing                                                       # a listing, an audit row and a summary never carry the secret
    with shop.app.state.sessions() as db:
        assert "Sstp-pass-1" not in " ".join(db.scalars(select(AuditEvent.detail)).all())
    assert [i["delivered"] for i in (sub, sstp, ike)] == [False, False, False]              # the app's list takes proxies and WireGuard only: these are shown on the personal link
    shown = shop.http.get(f"/api/customers/{shop.alice}/configs/{sstp['id']}/text", headers=shop.owner).json()
    assert "Username: cust1" in shown["readable"] and "Port: 443" in shown["readable"] and shown["qr"] is False and json.loads(shown["text"])["kind"] == "sstp"
    assert shop.http.get(f"/api/customers/{shop.alice}/configs/{sub['id']}/text", headers=shop.owner).json()["qr"] is True
    edited = shop.http.post(f"/api/customers/{shop.alice}/configs/{ike['id']}", headers=shop.owner, json={"text": IKEV2.replace("ike.example", "ike2.example")}).json()
    assert edited["summary"]["server"] == "ike2.example.test"
    assert shop.http.post(f"/api/customers/{shop.alice}/configs/{ike['id']}", headers=shop.owner, json={"text": SSTP}).json()["detail"] == "config_protocol_change"
    assert [i["name"] for i in shop.http.get(f"/api/customers/{shop.bob}/configs", headers=shop.owner).json()["items"]] == []                         # no other customer sees them


@pytest.mark.parametrize("text, code", [
    ("http://sub.example.test/s/1", "config_bad_subscription"), ("https://user:pw@sub.example.test/s", "config_bad_subscription"), ("https://", "config_bad_subscription"),
    (json.dumps({"kind": "sstp", "server": "x.example.test", "username": "u"}), "config_bad_sstp"),                                              # no password
    (json.dumps({"kind": "sstp", "server": "x.example.test", "port": 70000, "username": "u", "password": "p"}), "config_bad_sstp"),
    (json.dumps({"kind": "sstp", "server": "bad host!", "username": "u", "password": "p"}), "config_bad_sstp"),
    (json.dumps({"kind": "sstp", "server": "x.example.test", "username": "u", "password": "p", "script": "rm -rf /"}), "config_bad_sstp"),             # only the known keys
    (json.dumps({"kind": "ikev2", "server": "x.example.test", "username": "u", "password": "p", "ca_pem": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}), "config_bad_ikev2"),
    (json.dumps({"kind": "wireguard", "server": "x.example.test"}), "config_unrecognized"), ("{not json", "config_unrecognized"),
])
def test_bad_subscriptions_and_connection_details_are_refused_with_their_reason(shop, text, code):
    refused = add(shop, shop.alice, text)
    assert refused.status_code == 400 and refused.json()["detail"] == code


def test_only_proxy_links_and_wireguard_reach_the_apps_service_list_and_the_personal_link_shows_the_rest_readably(shop):
    from ng.domain import customer_configs
    for text, name in ((VLESS, "V"), (WG, "W"), (OVPN, "O"), (SUBSCRIPTION, "S"), (SSTP, "SSTP2"), (IKEV2, "I")):
        assert add(shop, shop.alice, text, name).status_code == 200
    with shop.app.state.sessions() as db:
        customer = db.get(Customer, shop.alice)
        assert sorted(i["label"] for i in customer_configs.attached_items(db, shop.app.state.customer_configs.secrets, customer)) == ["V", "W"]
        page = shop.app.state.portal._attached(db, customer)
    by_name = {p["name"]: p for p in page}
    assert set(by_name) == {"V", "W", "O", "S", "SSTP2", "I"}
    assert by_name["SSTP2"]["text"].startswith("Server: sstp.example.test") and "Password: Sstp-pass-1" in by_name["SSTP2"]["text"] and by_name["SSTP2"]["qr"] is False
    assert by_name["S"]["text"] == SUBSCRIPTION and by_name["S"]["qr"] is True and by_name["O"]["qr"] is False
