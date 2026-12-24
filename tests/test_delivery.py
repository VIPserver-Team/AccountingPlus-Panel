from tests.wireguard_fakes import legacy_group
"""Proxy and WireGuard services in the customer app, and subscription links. Panels and routers are fakes."""
import base64
import json

import pytest
from sqlalchemy import select

from ng.models import AuditEvent, ClientSubscription, Customer, RasAssignment, WgPlacement
from tests.test_client_api import SERVICES, World, assert_contract
from tests.test_service_assignments import Panel
from tests.test_wireguard import _key
from ng.wireguard.router import MemoryRouter


class Delivery(World):
    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        # An ISP and a group that may use every kind of service.
        self.reseller = self.http.post("/api/resellers", headers=self.admin, json={
            "name": "Everything ISP", "max_session_cap": 4,
            "allowed_protocols": ["sstp", "l2tp", "ikev2", "openvpn", "vless", "shadowsocks", "wireguard"]}).json()["id"]
        self.group = self.http.post("/api/groups", headers=self.admin, json={
            "reseller_id": self.reseller, "name": "Everything", "session_cap": 2,
            "protocols": ["sstp", "vless", "shadowsocks", "wireguard"]}).json()["id"]
        self.panels = {}
        self.app.state.ras.transport_for = lambda endpoint: self.panels.setdefault(endpoint.id, Panel())
        self.routers, counter = {}, {"n": 1}

        def keygen():
            seed = counter["n"]
            counter["n"] += 1
            from ng.wireguard.keys import public_from_private
            private = base64.b64encode(bytes([seed]) * 32).decode()
            return private, public_from_private(private)

        self.app.state.wireguard.keygen = keygen
        self.app.state.wireguard.router_for = lambda server: self.routers.setdefault(server.id, MemoryRouter())
        self.endpoint = self.http.post("/api/ras", headers=self.admin, json={
            "kind": "sanaei", "name": "alpha", "endpoint": "https://alpha.example",
            "username": "panel", "password": "panel-secret"}).json()["id"]

    def assign(self, customer_id, protocol="vless", sync=True):
        response = self.http.post(f"/api/ras/endpoint/{self.endpoint}/assignments", headers=self.admin,
                                  json={"customer_id": customer_id, "protocol": protocol})
        assert response.status_code == 200, response.text
        if sync:
            self.http.post(f"/api/ras/endpoint/{self.endpoint}/sync", headers=self.admin)
        return response.json()["id"]

    def wireguard(self, customer_id):
        server = self.http.post("/api/wireguard/servers", headers=self.admin, json={
            "name": "one", "ssh_target": "one.example", "endpoint": "203.0.113.10", "listen_port": 51820}).json()
        assert self.http.post("/api/wireguard/servers/" + server["id"] + "/approve-writes", headers=self.admin, json={
            "scope": "WireGuard interface and peers only (test)", "confirm_name": "one"}).status_code == 200
        group = legacy_group(self.http, {
            "name": "main", "subnet": "10.66.5.0/24", "listen_port": 51820, "server_ids": [server["id"]]})
        return self.http.post("/api/wireguard/peers", headers=self.admin, json={
            "group_id": group["id"], "name": "phone", "customer_id": customer_id}).json()


@pytest.fixture()
def d(tmp_path):
    world = Delivery(tmp_path)
    world.customer("alice")
    return world


def kinds(world, tokens):
    return {item["protocol"]: item for item in world.services(tokens)["services"]}


# ----------------------------------------------------------------------------- catalog


def test_proxy_service_appears_pending_then_ready_and_its_profile_matches_the_contract(d):
    cid = d.customer_row("alice").id
    d.assign(cid, "vless", sync=False)
    tokens = d.tokens()
    assert kinds(d, tokens)["vless"]["state"] == "PENDING"                      # not provisioned yet
    d.http.post(f"/api/ras/endpoint/{d.endpoint}/sync", headers=d.admin)
    listing = d.services(tokens)
    entry = kinds(d, tokens)["vless"]
    assert entry["state"] == "READY" and entry["id"].startswith("px-") and entry["label"] == "alpha vless"
    revision = listing["revision"]
    intent = d.intent(tokens, entry["id"], revision)
    assert intent["state"] == "ALLOWED"
    profile = d.profile(tokens, entry["id"], intent["intent_id"], revision)
    assert profile.status_code == 200, profile.text
    assert_contract("Profile", profile.json())
    assert profile.json()["profile"] == {"format": "proxy-uri", "protocol": "vless", "uri": "vless://secret-link"}


def test_a_changed_proxy_profile_changes_the_revision_so_a_phone_tries_it_again(d):
    cid = d.customer_row("alice").id
    assignment = d.assign(cid, "vless")
    tokens = d.tokens()
    before = d.services(tokens)["revision"]
    assert d.services(tokens)["revision"] == before                              # stable while nothing changes
    with d.app.state.sessions() as db:                                           # the same service, now delivered with another link (TLS, a new domain)
        row = db.get(RasAssignment, assignment)
        d.app.state.ras.secrets.delete(row.subscription_ref)
        row.subscription_ref = d.app.state.ras.secrets.put(b"vless://changed-link")
        db.commit()
    after = d.services(tokens)
    assert after["revision"] != before
    d.customer("bob")                                                            # a customer with no proxy link keeps a stable revision of their own
    assert d.services(d.tokens("bob"))["revision"] == d.services(d.tokens("bob"))["revision"]


def test_a_link_for_the_wrong_protocol_is_never_handed_out(d):
    d.assign(d.customer_row("alice").id, "shadowsocks")                          # the fake panel returns a vless:// link
    assert kinds(d, d.tokens())["shadowsocks"]["state"] == "PENDING"


def test_group_protocol_policy_and_assignment_state_decide_what_is_listed(d):
    cid = d.customer_row("alice").id
    assignment = d.assign(cid, "vless")
    tokens = d.tokens()
    assert "vless" in kinds(d, tokens)
    narrow = d.http.post("/api/groups", headers=d.admin, json={
        "reseller_id": d.reseller, "name": "Narrow", "session_cap": 1, "protocols": ["sstp"]}).json()["id"]
    d.update(cid, group_id=narrow)
    assert "vless" not in kinds(d, d.tokens())                                  # the group no longer allows it
    d.update(cid, group_id=d.group)
    assert "vless" in kinds(d, d.tokens())
    d.http.post(f"/api/ras/endpoint/{d.endpoint}/assignments/{assignment}/remove", headers=d.admin)
    assert "vless" not in kinds(d, d.tokens())                                  # a removed assignment is gone


def test_wireguard_is_ready_only_after_a_router_readback(d):
    cid = d.customer_row("alice").id
    peer = d.wireguard(cid)
    tokens = d.tokens()
    entry = kinds(d, tokens)["wireguard"]
    assert entry["state"] == "READY" and entry["id"] == "wg-" + peer["id"]
    revision = d.services(tokens)["revision"]
    intent = d.intent(tokens, entry["id"], revision)
    profile = d.profile(tokens, entry["id"], intent["intent_id"], revision)
    assert profile.status_code == 200, profile.text
    assert_contract("Profile", profile.json())
    config = profile.json()["profile"]["config"]
    assert profile.json()["profile"]["format"] == "wg-quick"
    assert "[Interface]" in config and "PrivateKey = " in config and "203.0.113.10:51820" in config
    with d.app.state.sessions() as db:
        for row in db.scalars(select(WgPlacement)).all():
            row.actual_state = "pending"
        db.commit()
    assert kinds(d, d.tokens())["wireguard"]["state"] == "PENDING"              # no readback, so not offered as ready


def test_wireguard_is_hidden_when_the_group_does_not_allow_it(d):
    cid = d.customer_row("alice").id
    d.wireguard(cid)
    narrow = d.http.post("/api/groups", headers=d.admin, json={
        "reseller_id": d.reseller, "name": "Narrow", "session_cap": 1, "protocols": ["sstp"]}).json()["id"]
    d.update(cid, group_id=narrow)
    assert "wireguard" not in kinds(d, d.tokens())


def test_services_of_another_customer_are_never_listed(d):
    d.customer("bob", password="Bob-pass-1")
    d.assign(d.customer_row("bob").id, "vless")
    assert "vless" not in kinds(d, d.tokens("alice"))
    assert "vless" in kinds(d, d.tokens("bob", "Bob-pass-1"))


# ----------------------------------------------------------------------------- subscription links


def issue(d, cid, **body):
    return d.http.post(f"/api/customers/{cid}/delivery/subscription", headers=d.admin, json=body)


def test_subscription_link_is_issued_stored_hashed_and_served_as_a_proxy_list(d):
    cid = d.customer_row("alice").id
    d.assign(cid, "vless")
    first = issue(d, cid)
    assert first.status_code == 200
    path, url = first.json()["path"], first.json()["url"]
    token = path.rsplit("/", 1)[1]
    assert url.endswith(path) and url.startswith("https://")
    with d.app.state.sessions() as db:
        row = db.get(ClientSubscription, cid)
        assert token not in row.token_hash + row.secret_ref and len(row.token_hash) == 64
    served = d.http.get(path)
    assert served.status_code == 200 and served.headers["content-type"].startswith("text/plain")
    assert served.headers["cache-control"] == "no-store" and "expire=0" in served.headers["subscription-userinfo"]
    assert base64.b64decode(served.text).decode().splitlines() == ["vless://secret-link"]
    assert issue(d, cid).json()["path"] == path                                  # asking again shows the same link


def test_rotating_and_revoking_stop_the_old_link(d):
    cid = d.customer_row("alice").id
    d.assign(cid, "vless")
    old = issue(d, cid).json()["path"]
    new = issue(d, cid, rotate=True).json()["path"]
    assert new != old and d.http.get(old).status_code == 404 and d.http.get(new).status_code == 200
    assert d.http.post(f"/api/customers/{cid}/delivery/subscription/revoke", headers=d.admin).json() == {"revoked": True}
    assert d.http.get(new).status_code == 404
    assert d.http.post(f"/api/customers/{cid}/delivery/subscription/revoke", headers=d.admin).json() == {"revoked": False}
    assert issue(d, cid).json()["path"] not in {old, new}                        # a revoked customer can be given a fresh one


def test_every_refusal_looks_the_same(d):
    cid = d.customer_row("alice").id
    d.assign(cid, "vless")
    path = issue(d, cid).json()["path"]
    unknown = d.http.get("/api/sub/" + "x" * 43)
    assert unknown.status_code == 404 and unknown.json() == {"detail": "not_found"}
    d.update(cid, status="disabled")
    disabled = d.http.get(path)
    assert disabled.status_code == 404 and disabled.json() == unknown.json()     # disabled looks like unknown
    d.update(cid, status="active")
    assert d.http.get(path).status_code == 200
    d.update(cid, expires_at="2020-01-01T00:00:00+00:00")
    assert d.http.get(path).status_code == 404                                   # expired customers stop receiving configs


def test_a_customer_without_a_ready_proxy_gets_nothing(d):
    cid = d.customer_row("alice").id
    d.assign(cid, "vless", sync=False)
    assert d.http.get(issue(d, cid).json()["path"]).status_code == 404


def test_only_authorized_in_scope_administrators_can_issue_links(d):
    cid = d.customer_row("alice").id
    other = d.http.post("/api/resellers", headers=d.admin, json={
        "name": "Other", "max_session_cap": 2, "allowed_protocols": ["sstp"]}).json()["id"]
    d.app.state.directory.create_admin("scoped", "scoped-password", "reseller_admin", other)
    d.app.state.directory.create_admin("plain", "plain-password", "operator")
    scoped = {"Authorization": "Bearer " + d.http.post("/api/login", json={
        "username": "scoped", "password": "scoped-password"}).json()["token"]}
    plain = {"Authorization": "Bearer " + d.http.post("/api/login", json={
        "username": "plain", "password": "plain-password"}).json()["token"]}
    url = f"/api/customers/{cid}/delivery/subscription"
    assert d.http.post(url, headers=plain, json={}).status_code == 403           # no reveal permission
    assert d.http.post(url, headers=scoped, json={}).status_code == 403          # another ISP's customer
    assert d.http.post(url, json={}).status_code == 401
    assert d.http.post(url + "/revoke", headers=plain).status_code == 403


def test_subscription_fetch_is_rate_limited_per_token(d):
    cid = d.customer_row("alice").id
    d.assign(cid, "vless")
    path = issue(d, cid).json()["path"]
    codes = [d.http.get(path).status_code for _ in range(62)]
    assert codes[:60] == [200] * 60 and codes[60] == 429


def test_links_and_secrets_stay_out_of_the_audit_log(d):
    cid = d.customer_row("alice").id
    d.assign(cid, "vless")
    token = issue(d, cid).json()["path"].rsplit("/", 1)[1]
    issue(d, cid)
    issue(d, cid, rotate=True)
    d.http.post(f"/api/customers/{cid}/delivery/subscription/revoke", headers=d.admin)
    with d.app.state.sessions() as db:
        rows = db.scalars(select(AuditEvent)).all()
    text = " ".join(row.detail for row in rows)
    assert {"delivery.subscription_issue", "delivery.subscription_reveal", "delivery.subscription_revoke"} <= {
        row.action for row in rows}
    assert token not in text and "vless://secret-link" not in text


def _node(d, name, ip):
    server = d.http.post("/api/wireguard/servers", headers=d.admin, json={
        "name": name, "ssh_target": name + ".example", "endpoint": ip, "listen_port": 51820}).json()
    assert d.http.post(f"/api/wireguard/servers/{server['id']}/approve-writes", headers=d.admin, json={
        "scope": "WireGuard interface and peers only (test)", "confirm_name": name}).status_code == 200
    return server


def test_the_manifest_is_one_stable_url_with_each_ready_wireguard_node_as_its_own_profile(d):
    cid = d.customer_row("alice").id
    one, two, three = _node(d, "n1", "203.0.113.10"), _node(d, "n2", "203.0.113.11"), _node(d, "n3", "203.0.113.12")
    group = legacy_group(d.http, {
        "name": "main", "subnet": "10.66.5.0/24", "server_ids": [one["id"], two["id"]]})
    peer = d.http.post("/api/wireguard/peers", headers=d.admin, json={"group_id": group["id"], "name": "phone", "customer_id": cid}).json()
    path = issue(d, cid).json()["path"]
    token = path.rsplit("/", 1)[1]
    manifest = d.http.get(path + "/manifest")
    assert manifest.status_code == 200 and manifest.headers["cache-control"] == "no-store"
    body = manifest.json()
    assert body["format"] == "accountingplus-subscription" and body["user"]["username"] == "alice"
    assert [p["endpoint"] for p in body["wireguard"]] == ["203.0.113.10:51820", "203.0.113.11:51820"]
    assert all(p["config"].count("[Peer]") == 1 and "PrivateKey = " in p["config"] for p in body["wireguard"])
    # replacing a router changes the profiles, never the link or the customer; the new node is not offered until a readback sees it
    d.http.post(f"/api/wireguard/groups/{group['id']}/replace-server", headers=d.admin, json={"old_server_id": two["id"], "new_server_id": three["id"]})
    after = d.http.get(path + "/manifest").json()
    assert [p["endpoint"] for p in after["wireguard"]] == ["203.0.113.10:51820", "203.0.113.11:51820"]
    d.http.post(f"/api/wireguard/groups/{group['id']}/sync", headers=d.admin)
    assert d.http.post(f"/api/wireguard/groups/{group['id']}/members/{three['id']}/cutover", headers=d.admin).status_code == 200
    final = d.http.get(path + "/manifest").json()
    assert [p["endpoint"] for p in final["wireguard"]] == ["203.0.113.10:51820", "203.0.113.12:51820"]
    assert issue(d, cid).json()["path"] == path and d.customer_row("alice").id == cid and peer["customer_id"] == cid
    d.http.post(f"/api/customers/{cid}/delivery/subscription/revoke", headers=d.admin)
    assert d.http.get(path + "/manifest").status_code == 404                   # revocation ends the manifest too
