"""Customer search credentials and the service popups: the complete recoverable password for who may see it, and the customer's EXISTING Classic VPN, WireGuard and Sanaei / Proxy
details on request, without creating or rotating anything and without leaking a secret to the wrong administrator, the logs, the audit trail or a cache. Synthetic customers, fake
routers and a fake panel only."""
import base64
import json

import pytest
from sqlalchemy import func, select

from ng.models import AuditEvent, ClientSubscription, Customer, CustomerCredential, RasAssignment, WgPeer, WgPlacement
from test_client_api import PSK, SERVICES, TEMPLATE, World as AppWorld
from test_customer_one_click_delete import World as ServiceWorld


# ----------------------------------------------------------------------------------------------- passwords: who sees them, how

@pytest.fixture()
def app(tmp_path):
    world = AppWorld(tmp_path)
    world.customer("alice", password="Pa55-word")
    world.customer("bob", password="1234")                                      # a short numeric password stays valid
    return world


def admin_with(world, name, grants, isp=None):
    world.app.state.directory.create_admin(name, name + "-password", "reseller_admin", isp or world.reseller)
    from ng.models import Admin
    with world.app.state.sessions() as db:
        ident = db.scalar(select(Admin.id).where(Admin.username == name))
    owner = world.app.state.directory.actor(world.admin["Authorization"].split()[1])
    for grant in grants:
        world.app.state.directory.grant_permission(owner, ident, grant)
    return {"Authorization": "Bearer " + world.http.post("/api/login", json={"username": name, "password": name + "-password"}).json()["token"]}, ident


def ids(world, *names):
    with world.app.state.sessions() as db:
        return [db.scalar(select(Customer.id).where(Customer.username == n)) for n in names]


def test_the_owner_reads_the_complete_username_and_password_no_store_and_it_is_audited_without_the_secret(app):
    a, b = ids(app, "alice", "bob")
    got = app.http.post("/api/customers/credentials", headers=app.admin, json={"ids": [a, b]})
    assert got.status_code == 200 and got.headers["cache-control"] == "no-store"
    items = {i["username"]: i for i in got.json()["items"]}
    assert items["alice"]["password"] == "Pa55-word" and items["bob"]["password"] == "1234" and got.json()["ttl_seconds"] == 120
    csv = app.http.post("/api/customers/credentials", headers=app.admin, json={"ids": [a], "format": "csv"})
    assert csv.headers["cache-control"] == "no-store" and "Pa55-word" in csv.text
    events = [e for e in app.http.get("/api/audit", headers=app.admin, params={"limit": 50}).json()["items"] if e["action"] == "customer.password_reveal"]
    assert events and "alice" in str(events[0]["detail"]) and "Pa55-word" not in json.dumps(events) and "1234" not in json.dumps(events)
    listing = app.http.get("/api/customers", headers=app.admin, params={"q": "alice"})                  # the search itself never carries a password
    assert "Pa55-word" not in listing.text and "password\": \"" not in listing.text
    export = app.http.get("/api/customers/export", headers=app.admin)
    assert export.status_code == 200 and "Pa55-word" not in export.text and "1234" not in export.text.split("\n", 1)[1]


def test_a_password_that_is_not_recoverable_says_so_and_nothing_is_invented_or_changed(app):
    (a,) = ids(app, "alice")
    with app.app.state.sessions() as db:                                                               # an account whose only copy is the one-way hash
        db.get(CustomerCredential, a).secret_ref = None
        db.get(CustomerCredential, a).availability = "unavailable"
        before = db.get(Customer, a).password_hash
        db.commit()
    item = app.http.post("/api/customers/credentials", headers=app.admin, json={"ids": [a]}).json()["items"][0]
    assert item["available"] is False and item["password"] is None
    with app.app.state.sessions() as db:
        assert db.get(Customer, a).password_hash == before                                             # untouched: not reset, not replaced


def test_credentials_follow_the_permission_and_the_administrators_own_customers(app):
    a, b = ids(app, "alice", "bob")
    other = app.http.post("/api/resellers", headers=app.admin, json={"name": "Other", "max_session_cap": 4, "allowed_protocols": ["sstp"]}).json()["id"]
    group = app.http.post("/api/groups", headers=app.admin, json={"reseller_id": other, "name": "g2", "session_cap": 1, "protocols": ["sstp"]}).json()["id"]
    foreign = app.http.post("/api/customers", headers=app.admin, json={"reseller_id": other, "group_id": group, "username": "carol", "password": "carol-pw"}).json()["id"]
    reader, _ = admin_with(app, "reader", ["customers.read", "customers.password.reveal"])
    plain, _ = admin_with(app, "plain", ["customers.read"])
    ok = app.http.post("/api/customers/credentials", headers=reader, json={"ids": [a]})
    assert ok.status_code == 200 and ok.json()["items"][0]["password"] == "Pa55-word"                     # an ISP administrator, for its own customers
    assert app.http.post("/api/customers/credentials", headers=reader, json={"ids": [foreign]}).status_code == 403          # another ISP's customer
    assert app.http.post("/api/customers/credentials", headers=plain, json={"ids": [a]}).status_code == 403                 # without the credential permission
    assert app.http.get(f"/api/customers/{a}/service-details/classic_vpn", headers=plain).status_code == 403
    assert app.http.get(f"/api/customers/{foreign}/service-details/classic_vpn", headers=reader).status_code == 403
    god, god_id = admin_with(app, "godly", ["customers.read"])
    assert app.http.post(f"/api/admins/{god_id}/god", headers=app.admin, json={"enabled": True}).json()["god"] is True
    assert app.http.post("/api/customers/credentials", headers=god, json={"ids": [foreign, a]}).status_code == 200            # GOD: the whole hierarchy
    assert app.http.post("/api/customers/credentials", json={"ids": [a]}).status_code == 401


def test_classic_vpn_popup_shows_the_account_the_protocols_and_the_server_addresses(app):
    assert app.configure(enabled=True).status_code == 200
    (a,) = ids(app, "alice")
    out = app.http.get(f"/api/customers/{a}/service-details/classic_vpn", headers=app.admin)
    assert out.status_code == 200 and out.headers["cache-control"] == "no-store"
    body = out.json()
    assert (body["username"], body["password"], body["status"]) == ("alice", "Pa55-word", "ok")
    assert set(body["protocols"]) == {"sstp", "l2tp", "ikev2", "openvpn"}
    by = {i["protocol"]: i for i in body["items"]}
    assert by["sstp"]["addresses"] == [{"host": "vpn.example.test", "port": None, "transport": ""}] and by["l2tp"]["addresses"][0]["port"] == 1701
    assert by["openvpn"]["addresses"] == [{"host": "vpn.example.test", "port": 1194, "transport": "udp"}]
    assert PSK not in out.text and "synthetic-ca" not in out.text                                         # shared secrets and templates are not part of a customer's popup
    assert app.http.get(f"/api/customers/{a}/service-details/nonsense", headers=app.admin).json()["detail"] == "service_invalid"
    audit = [e for e in app.http.get("/api/audit", headers=app.admin, params={"limit": 50}).json()["items"] if e["action"] == "customer.service_view"]
    assert audit and "Pa55-word" not in json.dumps(audit)


# ----------------------------------------------------------------------------------------------- WireGuard and Sanaei / Proxy

@pytest.fixture()
def svc(monkeypatch):
    return ServiceWorld()


def details(world, customer, service, headers=None):
    return world.http.get(f"/api/customers/{customer['id']}/service-details/{service}", headers=headers or world.auth)


def counts(world):
    with world.app.state.sessions() as db:
        return {"peers": db.scalar(select(func.count()).select_from(WgPeer)), "placements": db.scalar(select(func.count()).select_from(WgPlacement)),
                "assignments": db.scalar(select(func.count()).select_from(RasAssignment)), "subs": db.scalar(select(func.count()).select_from(ClientSubscription)),
                "keys": sorted((p.public_key, p.private_ref, p.tunnel_address) for p in db.scalars(select(WgPeer)).all()),
                "refs": sorted(a.subscription_ref or "" for a in db.scalars(select(RasAssignment)).all())}


def test_the_wireguard_popup_shows_the_existing_config_for_every_server_and_changes_nothing(svc):
    alice = svc.customer("alice", wireguard=True)
    before = counts(svc)
    out = details(svc, alice, "wireguard")
    assert out.status_code == 200 and out.headers["cache-control"] == "no-store"
    body = out.json()
    (peer,) = body["items"]
    assert peer["group"] == "main" and peer["address"].startswith("10.66.5.") and peer["status"] == "ok"
    assert len(peer["profiles"]) == 2 and {p["name"] for p in peer["profiles"]} == {"r1", "r2"}                  # the customer chooses a server inside the popup
    first = peer["profiles"][0]
    assert first["endpoint"].endswith(":51820") and "[Interface]" in first["config"] and f"Address = {peer['address']}/32" in first["config"]
    assert "PrivateKey = " in first["config"] and base64.b64decode(first["qr_png_base64"])[:8] == b"\x89PNG\r\n\x1a\n"       # a real QR image of that configuration
    again = details(svc, alice, "wireguard").json()["items"][0]["profiles"][0]
    assert again["config"] == first["config"]                                                              # the same key and text every time: nothing was regenerated
    assert counts(svc) == before                                                                           # no new peer, placement, key, address or account
    bob = svc.customer("bob")
    assert details(svc, bob, "wireguard").json() == {"service": "wireguard", "customer": {"id": bob["id"], "username": "bob", "status": "active", "isp": "Lab", "group": "Lab"},
                                                      "username": "bob", "items": [], "status": "not_provisioned", "allowed": True,
                                                      "can": {"download": True, "password": True}}      # a customer with nothing provisioned says so


def test_the_wireguard_popup_names_the_real_reason_when_the_config_is_not_ready(svc):
    alice = svc.customer("alice", wireguard=True)
    svc.post(f"/api/customers/{alice['id']}", {"status": "disabled"})
    (peer,) = details(svc, alice, "wireguard").json()["items"]
    assert peer["status"] == "unavailable" and peer["reason"] == "config_not_ready" and peer["profiles"] == []


def test_the_proxy_popup_lists_only_the_provisioned_protocols_with_links_qr_and_the_existing_subscription(svc):
    alice = svc.customer("alice", panels=(0, 1), protocols=("vless", "vmess"))
    before = counts(svc)
    out = details(svc, alice, "proxy")
    assert out.status_code == 200 and out.headers["cache-control"] == "no-store"
    body = out.json()
    got = {(i["panel"], i["protocol"]): i for i in body["items"]}
    assert set(got) == {("p1", "vless"), ("p1", "vmess"), ("p2", "vless"), ("p2", "vmess")}                    # only what exists: no trojan, no shadowsocks
    first = got[("p1", "vless")]
    assert first["state"] == "ready" and first["link"] and first["reason"] == ""
    assert base64.b64decode(first["qr_png_base64"])[:8] == b"\x89PNG\r\n\x1a\n"
    assert body["subscription_path"] is None                                                                 # no subscription exists, and viewing does not make one
    assert counts(svc) == before
    with svc.app.state.sessions() as db:                                                                     # a protocol whose link is not available says why
        row = db.scalar(select(RasAssignment).where(RasAssignment.customer_id == alice["id"], RasAssignment.protocol == "vmess"))
        row.subscription_ref, row.last_error = None, "panel_rejected"
        db.commit()
    broken = {(i["panel"], i["protocol"]): i for i in details(svc, alice, "proxy").json()["items"]}[("p1", "vmess")]
    assert broken["link"] is None and broken["reason"] == "panel_rejected" and broken["qr_png_base64"] is None
    bob = svc.customer("bob")
    assert details(svc, bob, "proxy").json()["status"] == "not_provisioned"


def test_an_existing_subscription_link_is_shown_but_never_issued_or_rotated_by_looking(svc):
    alice = svc.customer("alice", panels=(0,), protocols=("vless",))
    issued = svc.http.post(f"/api/customers/{alice['id']}/delivery/subscription", headers=svc.auth, json={})
    assert issued.status_code == 200
    token_path = issued.json()["path"]
    shown = details(svc, alice, "proxy").json()
    assert shown["subscription_path"] == token_path
    assert details(svc, alice, "proxy").json()["subscription_path"] == token_path                            # the same token each time
    assert counts(svc)["subs"] == 1


def test_no_secret_reaches_the_audit_trail_or_an_administrator_without_the_permission(svc):
    alice = svc.customer("alice", wireguard=True, panels=(0,), protocols=("vless",))
    first_conf = details(svc, alice, "wireguard").json()["items"][0]["profiles"][0]["config"]
    private = next(line.split("= ", 1)[1] for line in first_conf.splitlines() if line.startswith("PrivateKey"))
    link = details(svc, alice, "proxy").json()["items"][0]["link"]
    trail = json.dumps(svc.http.get("/api/audit", headers=svc.auth, params={"limit": 200}).json())
    assert private not in trail and link not in trail and "[Interface]" not in trail
    assert "customer.service_view" in trail
    svc.app.state.directory.create_admin("viewer", "viewer-password", "reseller_admin", svc.isp)
    viewer = {"Authorization": "Bearer " + svc.http.post("/api/login", json={"username": "viewer", "password": "viewer-password"}).json()["token"]}
    for service in ("wireguard", "proxy", "classic_vpn"):
        assert details(svc, alice, service, viewer).status_code == 403                                      # not even the existence of a config is told to them
    assert svc.http.get(f"/api/customers/{alice['id']}/service-details/wireguard").status_code == 401
