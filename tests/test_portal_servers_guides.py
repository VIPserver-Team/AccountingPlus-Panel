"""The customer's personal page: two published L2TP and two published SSTP servers per customer (random, stable, never a disabled one), OpenVPN as a downloadable file (never the
server inventory), the Owner's app and tutorial registry shown live under each protocol the customer really has, and the permissions that govern both. Synthetic data only."""
import json

import pytest
from sqlalchemy import func, select

from ng.models import Admin, AppGuide, CustomerEndpoint
from test_client_api import PEM, TEMPLATE, World as AppWorld
from test_customer_portal import issue, open_page, token_of

SECRET_OVPN_HOST = "ovpn-inventory-secret.example.test"


def services(sstp=("s1", "s2", "s3", "s4", "s5"), l2tp=("l1", "l2", "l3", "l4"), disabled=("s5", "l4"), weights=None):
    def servers(names, protocol):
        return [{"hostname": f"{n}.example.test", "enabled": n not in disabled, **({"weight": weights[n]} if weights and n in weights else {})} for n in names]
    return [
        {"id": "sstp-main", "protocol": "sstp", "label": "SSTP", "auth": "mschapv2", "ca_certificate": PEM, "servers": servers(sstp, "sstp")},
        {"id": "l2tp-main", "protocol": "l2tp", "label": "L2TP", "port": 1701, "auth": "mschapv2", "servers": servers(l2tp, "l2tp")},
        {"id": "ikev2-main", "protocol": "ikev2", "label": "IKEv2", "auth": "eap-mschapv2", "ca_certificate": PEM, "servers": [{"hostname": "ikv.example.test", "enabled": True}]},
        {"id": "ovpn-main", "protocol": "openvpn", "label": "OpenVPN", "endpoints": [
            {"id": "a", "hostname": SECRET_OVPN_HOST, "port": 2353, "transport": "tcp", "priority": 0, "label": "A"}]},
    ]


@pytest.fixture()
def world(tmp_path):
    w = AppWorld(tmp_path)
    assert w.configure(enabled=True, services=services()).status_code == 200
    return w


def page(world, name="alice", **issue_args):
    ident = world.customer(name, password="Pa55-word")
    token = token_of(issue(world, ident, **issue_args))
    return ident, token, open_page(world, token).json()


def servers_of(body, protocol):
    return next(i for i in body["classic"]["items"] if i["protocol"] == protocol)


def stored(world, ident, protocol):
    with world.app.state.sessions() as db:
        return [r.hostname for r in db.scalars(select(CustomerEndpoint).where(CustomerEndpoint.customer_id == ident, CustomerEndpoint.protocol == protocol).order_by(CustomerEndpoint.slot)).all()]


# ------------------------------------------------------------------------------------------------------------------ two stable servers per protocol


def test_each_customer_gets_two_distinct_enabled_servers_per_protocol_and_keeps_them(world):
    ident, token, body = page(world)
    for protocol, pool in (("l2tp", {"l1", "l2", "l3"}), ("sstp", {"s1", "s2", "s3", "s4"})):
        item = servers_of(body, protocol)
        hosts = [s["host"] for s in item["servers"]]
        assert len(hosts) == 2 and len(set(hosts)) == 2 and item["shortage"] == 0
        assert {h.split(".")[0] for h in hosts} <= pool                                              # never the disabled l4 / s5
        assert stored(world, ident, protocol) == hosts
        more = [s["host"] for s in item["more"]]                                                     # item 18: every other enabled subdomain follows the customer's two
        assert len(more) == len(pool) - 2 and not set(more) & set(hosts) and {h.split(".")[0] for h in more} <= pool
    assert set(body["app"]) == {"android"}                                                            # the download button appears only when an APK is published
    first = json.dumps(body["classic"], sort_keys=True)
    for _ in range(5):                                                                              # a refresh never changes them
        assert json.dumps(open_page(world, token).json()["classic"], sort_keys=True) == first
    popup = world.http.get(f"/api/customers/{ident}/service-details/classic_vpn", headers=world.admin).json()
    assert [a["host"] for a in next(i for i in popup["items"] if i["protocol"] == "sstp")["assigned"]] == [s["host"] for s in servers_of(body, "sstp")["servers"]]


def test_the_choice_is_random_across_customers_and_uses_the_whole_published_list(world):
    seen = {"l2tp": set(), "sstp": set()}
    for n in range(24):
        _ident, _token, body = page(world, f"user{n:02d}")
        for protocol in seen:
            seen[protocol].update(s["host"] for s in servers_of(body, protocol)["servers"])
    assert len(seen["l2tp"]) == 3 and len(seen["sstp"]) == 4                                         # every enabled server is used, none outside the list


def test_a_removed_or_disabled_server_is_replaced_in_its_own_slot_only(world):
    ident, token, body = page(world)
    before = [s["host"] for s in servers_of(body, "sstp")["servers"]]
    dropped = before[0].split(".")[0]
    assert world.configure(enabled=True, services=services(sstp=tuple(n for n in ("s1", "s2", "s3", "s4", "s5") if n != dropped), disabled=("s5", "l4")), template=None).status_code == 200
    after = [s["host"] for s in servers_of(open_page(world, token).json(), "sstp")["servers"]]
    assert after[1] == before[1] and after[0] != before[0] and len(set(after)) == 2 and after[0].split(".")[0] != dropped
    assert world.configure(enabled=True, services=services(disabled=("s5", "l4", after[1].split(".")[0])), template=None).status_code == 200
    third = [s["host"] for s in servers_of(open_page(world, token).json(), "sstp")["servers"]]
    assert third[0] == after[0] and third[1] != after[1]


def test_with_fewer_than_two_eligible_servers_the_customer_sees_what_exists_and_the_shortage(world):
    assert world.configure(enabled=True, services=services(sstp=("s1", "s2"), l2tp=("l1",), disabled=("s2",)), template=None).status_code == 200
    ident, token, body = page(world, "short")
    sstp, l2tp = servers_of(body, "sstp"), servers_of(body, "l2tp")
    assert [s["host"] for s in sstp["servers"]] == ["s1.example.test"] and sstp["shortage"] == 1
    assert [s["host"] for s in l2tp["servers"]] == ["l1.example.test"] and l2tp["shortage"] == 1
    assert world.configure(enabled=True, services=services(sstp=("s1",), l2tp=("l1",), disabled=("s1", "l1")), template=None).status_code == 200
    none = open_page(world, token).json()
    assert servers_of(none, "sstp")["servers"] == [] and servers_of(none, "sstp")["shortage"] == 2        # nothing is invented
    assert servers_of(none, "sstp")["ready"] is False
    assert set(servers_of(none, "l2tp")) == {"id", "label", "protocol", "servers", "shortage", "ready"}
    assert stored(world, ident, "sstp") == []


def test_unhealthy_servers_are_avoided_while_two_healthy_ones_exist_and_the_owner_can_move_customers_off_a_dead_one(world, monkeypatch):
    service = world.app.state.published_servers
    monkeypatch.setattr(service, "probe", lambda protocol, host, timeout=4.0: {"state": "down" if host.startswith("s1.") else "up", "detail": "test", "checked_at": "2026-11-17T00:00:00+00:00"})
    checked = world.http.post("/api/client-app/servers/check", headers=world.admin, json={"protocols": ["sstp"]})
    assert checked.status_code == 200 and {r["hostname"]: r["state"] for r in checked.json()["results"]}["s1.example.test"] == "down"
    shown = {s["hostname"]: s for s in next(i for i in world.http.get("/api/client-app/config", headers=world.admin).json()["services"] if i["protocol"] == "sstp")["servers"]}
    assert shown["s1.example.test"]["health"]["state"] == "down" and shown["s2.example.test"]["health"]["state"] == "up"
    for n in range(12):
        _i, _t, body = page(world, f"h{n:02d}")
        assert "s1.example.test" not in [s["host"] for s in servers_of(body, "sstp")["servers"]]
    revision = world.http.get("/api/client-app/config", headers=world.admin).json()["config_revision"]
    assert world.http.post("/api/client-app/servers/check", headers=world.admin, json={}).status_code == 200
    assert world.http.get("/api/client-app/config", headers=world.admin).json()["config_revision"] == revision        # a health check is not a change customers must re-sync
    # a customer who already holds a server that turned out to be dead keeps it until the Owner moves them
    ident, token, body = page(world, "holder")
    with world.app.state.sessions() as db:
        row = db.scalar(select(CustomerEndpoint).where(CustomerEndpoint.customer_id == ident, CustomerEndpoint.protocol == "sstp", CustomerEndpoint.slot == 1))
        row.hostname = "s1.example.test"
        db.commit()
    assert servers_of(open_page(world, token).json(), "sstp")["servers"][0]["host"] == "s1.example.test"
    released = world.http.post("/api/client-app/servers/release", headers=world.admin, json={"protocol": "sstp", "hostname": "S1.example.test"}).json()
    assert released["released"] >= 1
    assert "s1.example.test" not in [s["host"] for s in servers_of(open_page(world, token).json(), "sstp")["servers"]]


def test_weights_bias_the_pick_and_a_zero_chance_is_impossible(world):
    assert world.configure(enabled=True, services=services(sstp=("s1", "s2", "s3"), disabled=("l4",), weights={"s1": 100, "s2": 1, "s3": 1}), template=None).status_code == 200
    firsts = [servers_of(page(world, f"w{n:02d}")[2], "sstp")["servers"][0]["host"] for n in range(30)]
    assert firsts.count("s1.example.test") >= 20


def test_private_and_internal_addresses_are_never_published(world):
    for bad in ("10.1.2.3", "192.168.0.10", "127.0.0.1", "169.254.1.1", "localhost", "router.local", "172.20.0.5"):
        items = services()
        items[1]["servers"].append({"hostname": bad, "enabled": True})
        got = world.configure(enabled=True, services=items, template=None)
        assert got.status_code == 400 and got.json()["detail"] == "private_address", bad
    items = services()
    items[1]["servers"].append({"hostname": "198.51.100.7", "enabled": True, "label": "Frankfurt", "weight": 5})       # a public address is fine for L2TP (no TLS identity to prove)
    assert world.configure(enabled=True, services=items, template=None).status_code == 200
    l2tp = next(i for i in world.http.get("/api/client-app/config", headers=world.admin).json()["services"] if i["protocol"] == "l2tp")
    assert any(s["hostname"] == "198.51.100.7" and s["label"] == "Frankfurt" and s["weight"] == 5 for s in l2tp["servers"]) and l2tp["hostname"] == "l1.example.test"


def test_the_android_app_still_receives_the_first_enabled_l2tp_host(world):
    world.customer("applegacy", password="Pa55-word")
    login = world.tokens("applegacy")
    revision = world.services(login)["revision"]
    intent = world.intent(login, "l2tp-main", revision)
    profile = world.profile(login, "l2tp-main", intent["intent_id"], revision).json()["profile"]
    assert profile["hostname"] == "l1.example.test" and profile["port"] == 1701


# ------------------------------------------------------------------------------------------------------------------ OpenVPN is a file, not a server list


def test_openvpn_is_a_download_and_the_server_inventory_never_reaches_the_page(world):
    _ident, token, body = page(world, "ovpn", show_password=True)
    item = servers_of(body, "openvpn")
    assert item["filename"] == "ovpn.ovpn" and item["profile"]["available"] is True and "servers" not in item and "addresses" not in item
    assert SECRET_OVPN_HOST not in json.dumps(body)
    file = world.http.post("/api/portal/openvpn", json={"token": token, "code": None})
    assert file.status_code == 200 and f"remote {SECRET_OVPN_HOST} 2353 tcp" in file.text
    assert "Pa55-word" not in file.text


def test_ikev2_shows_published_servers_with_the_identity_and_the_ca_is_only_for_the_customers_own_page(world):
    ident, _token, body = page(world, "ike")
    ike = servers_of(body, "ikev2")
    assert ike["servers"] == [{"host": "ikv.example.test", "remote_id": "ikv.example.test"}] and ike["ca_pem"].startswith("-----BEGIN CERTIFICATE-----") and ike["port"] == 500
    assert servers_of(body, "sstp")["ca_pem"] and servers_of(body, "l2tp")["port"] == 1701 and servers_of(body, "sstp")["port"] == 443
    popup = world.http.get(f"/api/customers/{ident}/service-details/classic_vpn", headers=world.admin)
    assert "BEGIN CERTIFICATE" not in popup.text


# ------------------------------------------------------------------------------------------------------------------ the guide registry


def test_the_defaults_are_the_verified_help_site_and_official_store_links(world):
    items = world.http.get("/api/client-app/guides", headers=world.admin).json()["items"]
    assert len(items) >= 15 and all(i["enabled"] for i in items)
    for row in items:
        for key in ("app_url", "guide_url", "video_url"):
            assert row[key] == "" or row[key].startswith("https://")
    help_links = [r[k] for r in items for k in ("app_url", "guide_url", "video_url") if r[k].startswith("https://help.vipserver.net/")]
    assert help_links and all("vipserver.net" in link for link in help_links)
    covered = {(r["protocol"], r["platform"]) for r in items}
    assert {("openvpn", "android"), ("openvpn", "ios"), ("l2tp", "ios"), ("wireguard", "android"), ("wireguard", "ios"), ("vless", "android"), ("vless", "ios")} <= covered
    assert any(r["app_url"].endswith("ViPServer.ovpn") for r in items)                              # the shared profile the help site hosts, same file AccountingPlus serves


def test_a_registry_edit_shows_on_an_existing_personal_link_and_only_for_protocols_the_customer_has(world):
    _ident, token, body = page(world, "guide")
    assert set(body["guides"]) == {"l2tp", "openvpn", "ikev2"}                                       # (the defaults cover L2TP on iPhone, OpenVPN and IKEv2; none for SSTP yet)
    assert "vless" not in body["guides"] and "wireguard" not in body["guides"]                         # nothing for services the customer does not have
    assert any(g["app_name"] == "OpenVPN Connect" for g in body["guides"]["openvpn"]["android"])
    registry = world.http.get("/api/client-app/guides", headers=world.admin).json()["items"]
    registry.append({"protocol": "sstp", "platform": "android", "app_name": "Owner SSTP App", "app_url": "https://example.com/sstp.apk", "guide_url": "https://help.vipserver.net/", "enabled": True})
    for row in registry:
        if row["protocol"] == "openvpn" and row["platform"] == "ios":
            row["enabled"] = False
    saved = world.http.put("/api/client-app/guides", headers=world.admin, json={"items": registry})
    assert saved.status_code == 200 and saved.json()["items"][-1]["app_name"] == "Owner SSTP App"
    again = open_page(world, token).json()                                                          # the SAME link, no new one
    assert [g["app_name"] for g in again["guides"]["sstp"]["android"]] == ["Owner SSTP App"]
    assert again["guides"]["openvpn"]["ios"] == []


def test_guide_links_must_be_plain_https_and_a_bad_row_changes_nothing(world):
    registry = world.http.get("/api/client-app/guides", headers=world.admin).json()["items"]
    base = {"protocol": "openvpn", "platform": "android", "app_name": "X", "enabled": True}
    for bad in ({"app_url": "http://example.com/a"}, {"app_url": "javascript:alert(1)"}, {"guide_url": "https://user:pw@example.com/"}, {"video_url": "https://exa mple.com"},
                {"app_url": "ftp://example.com/x"}, {"app_url": "https://example.com/" + "a" * 600}, {}):
        got = world.http.put("/api/client-app/guides", headers=world.admin, json={"items": registry + [{**base, **bad}]})
        assert got.status_code == 400, bad
    assert world.http.put("/api/client-app/guides", headers=world.admin, json={"items": registry + [{**base, "protocol": "gopher", "app_url": "https://example.com/a"}]}).status_code == 400
    assert len(world.http.get("/api/client-app/guides", headers=world.admin).json()["items"]) == len(registry)


def test_an_owner_who_empties_the_registry_is_never_reseeded(world, tmp_path):
    assert world.http.put("/api/client-app/guides", headers=world.admin, json={"items": []}).json()["items"] == []
    from ng.clientapi.guides import seed_guides_once
    assert seed_guides_once(world.app.state.sessions.kw["bind"]) == 0
    assert world.http.get("/api/client-app/guides", headers=world.admin).json()["items"] == []


# ------------------------------------------------------------------------------------------------------------------ permissions


def operator(world, name, grants):
    d = world.app.state.directory
    d.create_admin(name, name + "-pw", "operator")
    with world.app.state.sessions() as db:
        ident = db.scalar(select(Admin.id).where(Admin.username == name))
    owner = d.actor(world.admin["Authorization"].split()[1])
    for grant in grants:
        d.grant_permission(owner, ident, grant)
    token = world.http.post("/api/login", json={"username": name, "password": name + "-pw"}).json()["token"]
    return {"Authorization": "Bearer " + token}


def test_server_addresses_and_guides_are_separate_permissions_and_write_implies_both(world):
    only_guides = operator(world, "guideonly", ["clientapp.read", "clientapp.guides"])
    only_servers = operator(world, "serveronly", ["clientapp.read", "clientapp.write", "clientapp.servers"])
    reader = operator(world, "reader", ["clientapp.read"])
    writer = operator(world, "writer", ["clientapp.read", "clientapp.write"])
    registry = world.http.get("/api/client-app/guides", headers=reader).json()["items"]
    assert world.http.put("/api/client-app/guides", headers=reader, json={"items": registry}).status_code == 403
    assert world.http.put("/api/client-app/guides", headers=only_guides, json={"items": registry}).status_code == 200
    assert world.http.put("/api/client-app/guides", headers=writer, json={"items": registry}).status_code == 200            # write implies guides
    changed = services(sstp=("s1", "s2", "s3", "s4", "s6"))
    assert world.http.put("/api/client-app/config", headers=only_guides, json={"enabled": True, "services": changed}).status_code == 403
    assert world.http.put("/api/client-app/config", headers=reader, json={"enabled": True, "services": changed}).status_code == 403
    assert world.http.put("/api/client-app/config", headers=writer, json={"enabled": True, "services": changed}).status_code == 200      # write implies servers
    assert world.http.post("/api/client-app/servers/check", headers=reader, json={}).status_code == 403
    assert world.http.post("/api/client-app/servers/release", headers=only_guides, json={"protocol": "sstp", "hostname": "s1.example.test"}).status_code == 403
    assert only_servers and world.http.post("/api/client-app/servers/release", headers=only_servers, json={"protocol": "sstp", "hostname": "s1.example.test"}).status_code == 200
    with world.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(AppGuide)) == len(registry)
