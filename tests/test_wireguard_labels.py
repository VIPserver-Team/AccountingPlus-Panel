"""The MikroTik peer shows the customer's username. A managed WireGuard peer carries the exact AccountingPlus username as its native peer `name` (RouterOS 7.15+); its comment stays
the internal ownership marker, so nothing about how peers are recognised, enabled, disabled or removed changes. Peer keys, tunnel addresses and every peer that is not ours are left
alone. Synthetic routers only (an in-memory router, and the exact words the API transport would send); no real router is contacted."""
import pytest
from sqlalchemy import select

from ng.models import Customer, WgPeer, WgServer
from ng.wireguard.api_router import ApiRouter
from ng.wireguard.router import peer_label, peer_script
from tests.test_wireguard import approve
from tests.test_wireguard_ha import authorized, customer, node, w  # noqa: F401  (the fixtures)


def peers_on(routers, server):
    return [r for r in routers[server["id"]].peers]


def add_customer_peer(w, group, username="alice"):
    http, auth, routers, post, _group = w
    c = customer(w, username)
    made = post("/peers", {"group_id": group["id"], "name": "device-" + username, "customer_id": c["id"]})
    assert made.status_code == 200, made.text
    return c, made.json()


def set_version(w, server, version):
    http, _auth, routers, _post, _group = w
    routers[server["id"]].identity = lambda: ("memory", version)
    with http.app.state.sessions() as db:
        db.get(WgServer, server["id"]).routeros_version = version
        db.commit()


def test_the_customers_username_is_the_peer_name_on_every_router_of_the_group_and_nothing_else_changes(w):
    http, auth, routers, post, group = w
    one, two = node(w, "one"), node(w, "two")
    g = group(servers=[one["id"], two["id"]])
    authorized(w, one, g["id"])
    authorized(w, two, g["id"])
    c, made = add_customer_peer(w, g, "alice")
    for server in (one, two):
        rows = peers_on(routers, server)
        assert len(rows) == 1 and rows[0]["name"] == "alice"                               # the exact username, the same on both routers
        assert rows[0]["comment"].startswith("acctplus-wg:") and rows[0]["allowed-address"].endswith("/32")
    key, address = peers_on(routers, one)[0]["public-key"], peers_on(routers, one)[0]["allowed-address"]
    again = http.post(f"/api/wireguard/groups/{g['id']}/sync", headers=auth, json={})
    assert again.status_code == 200 and all(s["ok"] for s in again.json()["servers"]) and {s["peer_labels"] for s in again.json()["servers"]} == {"username"}
    assert len(peers_on(routers, one)) == 1 and peers_on(routers, one)[0]["public-key"] == key and peers_on(routers, one)[0]["allowed-address"] == address   # no duplicate, no new key or address


def test_a_router_that_joins_the_group_later_gets_the_same_label_and_the_same_peer(w):
    http, auth, routers, post, group = w
    one = node(w, "one")
    g = group(servers=[one["id"]])
    authorized(w, one, g["id"])
    add_customer_peer(w, g, "bob")
    late = node(w, "late")
    with http.app.state.sessions() as db:
        from ng.models import WgMember
        import uuid
        if not db.scalar(select(WgMember).where(WgMember.group_id == g["id"], WgMember.server_id == late["id"])):
            db.add(WgMember(id=uuid.uuid4().hex, group_id=g["id"], server_id=late["id"]))
            db.commit()
    authorized(w, late, g["id"])
    synced = http.post(f"/api/wireguard/groups/{g['id']}/sync", headers=auth, json={}).json()
    assert all(s["ok"] for s in synced["servers"])
    assert [r["name"] for r in peers_on(routers, late)] == ["bob"] and peers_on(routers, late)[0]["public-key"] == peers_on(routers, one)[0]["public-key"]


def test_disable_enable_and_delete_follow_the_customer_and_the_label_stays_the_username(w):
    http, auth, routers, post, group = w
    one = node(w, "one")
    g = group(servers=[one["id"]])
    authorized(w, one, g["id"])
    c, made = add_customer_peer(w, g, "carol")
    assert http.post(f"/api/customers/{c['id']}/disable", headers=auth).status_code == 200
    http.post(f"/api/wireguard/groups/{g['id']}/sync", headers=auth, json={})
    row = peers_on(routers, one)[0]
    assert row["disabled"] in {"true", "yes"} and row["name"] == "carol"
    assert http.post(f"/api/customers/{c['id']}", headers=auth, json={"status": "active"}).status_code == 200
    http.post(f"/api/wireguard/groups/{g['id']}/sync", headers=auth, json={})
    assert peers_on(routers, one)[0]["disabled"] in {"false", "no"} and peers_on(routers, one)[0]["name"] == "carol"
    assert http.post(f"/api/wireguard/peers/{made['id']}/remove", headers=auth, json={}).status_code == 200
    assert peers_on(routers, one) == []


def test_a_peer_made_before_labels_gets_its_name_in_place_with_the_same_key_address_and_marker(w):
    http, auth, routers, post, group = w
    one = node(w, "one")
    g = group(servers=[one["id"]])
    authorized(w, one, g["id"])
    c, made = add_customer_peer(w, g, "dave")
    row = peers_on(routers, one)[0]
    before = {k: row[k] for k in ("public-key", "allowed-address", "comment")}
    row.pop("name")                                                                        # as a router that was set up before this change
    plan = http.post(f"/api/wireguard/groups/{g['id']}/sync?dry_run=true", headers=auth, json={}).json()
    assert plan["servers"][0]["peers"]["update"], plan                                       # the preview names the relabel
    synced = http.post(f"/api/wireguard/groups/{g['id']}/sync", headers=auth, json={}).json()
    assert all(s["ok"] for s in synced["servers"])
    rows = peers_on(routers, one)
    assert len(rows) == 1 and rows[0]["name"] == "dave" and {k: rows[0][k] for k in before} == before


def test_a_peer_that_is_not_ours_is_never_touched_even_if_its_name_is_a_customers_username(w):
    http, auth, routers, post, group = w
    one = node(w, "one")
    g = group(servers=[one["id"]])
    authorized(w, one, g["id"])
    manual = {"interface": "acctplus-wg", "public-key": "M" * 43 + "=", "allowed-address": "10.99.0.9/32", "comment": "the owner's own phone", "name": "erin",
              "disabled": "false", "last-handshake": "never", "rx": "0", "tx": "0"}
    routers[one["id"]].foreign.append(dict(manual))
    add_customer_peer(w, g, "erin")
    mine = peers_on(routers, one)
    assert len(mine) == 1 and mine[0]["name"] == "erin" and mine[0]["public-key"] != manual["public-key"]
    assert routers[one["id"]].foreign == [manual]                                           # untouched: same key, address, comment and name
    http.post(f"/api/wireguard/groups/{g['id']}/sync", headers=auth, json={})
    assert routers[one["id"]].foreign == [manual]


def test_a_router_below_7_15_has_no_peer_name_so_nothing_is_sent_and_the_sync_says_why(w):
    http, auth, routers, post, group = w
    old = node(w, "old")
    set_version(w, old, "7.14.3 (stable)")
    g = group(servers=[old["id"]])
    authorized(w, old, g["id"])
    add_customer_peer(w, g, "frank")
    rows = peers_on(routers, old)
    assert len(rows) == 1 and "name" not in rows[0] and rows[0]["comment"].startswith("acctplus-wg:")
    synced = http.post(f"/api/wireguard/groups/{g['id']}/sync", headers=auth, json={}).json()
    assert synced["servers"][0]["ok"] is True and synced["servers"][0]["peer_labels"] == "unsupported_routeros"      # honest: working peers, no name on this router


def test_a_name_changed_by_hand_on_the_router_is_seen_as_drift_and_put_back(w):
    http, auth, routers, post, group = w
    one = node(w, "one")
    g = group(servers=[one["id"]])
    authorized(w, one, g["id"])
    add_customer_peer(w, g, "gina")
    peers_on(routers, one)[0]["name"] = "someone-else"
    plan = http.post(f"/api/wireguard/groups/{g['id']}/sync?dry_run=true", headers=auth, json={}).json()
    assert plan["servers"][0]["peers"]["update"]
    http.post(f"/api/wireguard/groups/{g['id']}/sync", headers=auth, json={})
    assert peers_on(routers, one)[0]["name"] == "gina" and len(peers_on(routers, one)) == 1


def test_a_peer_without_a_customer_is_labelled_with_its_own_name(w):
    http, auth, routers, post, group = w
    one = node(w, "one")
    g = group(servers=[one["id"]])
    authorized(w, one, g["id"])
    made = post("/peers", {"group_id": g["id"], "name": "office-laptop"})
    assert made.status_code == 200, made.text
    assert [r["name"] for r in peers_on(routers, one)] == ["office-laptop"]


# ----------------------------------------------------------------------------- the words each transport sends


def test_the_ssh_script_names_the_peer_only_with_a_safe_label():
    spec = {"marker": "acctplus-wg:" + "a" * 32, "interface": "acctplus-wg", "allowed_address": "10.200.0.2/32", "public_key": "A" * 43 + "=", "disabled": False}
    assert 'name="alice"' in peer_script({**spec, "label": "alice"}) and peer_script({**spec, "label": "alice"}).count('name="alice"') == 2     # on add and on set
    for unsafe in ('a"b', "x y", "$(rm)", "", "é" * 3, "a" * 65):
        assert "name=" not in peer_script({**spec, "label": unsafe}) and peer_label({"label": unsafe}) == ""
    assert "name=" not in peer_script(spec)


class Stub:
    def __init__(self, owned):
        self.sent, self.owned = [], owned

    def talk(self, words):
        self.sent.append(words)
        return []


def api_words(owned, label):
    router = ApiRouter.__new__(ApiRouter)
    stub = Stub(owned)
    router._run = lambda work: work(stub)
    router._owned = lambda api, path, marker: owned
    router.ensure_peer({"marker": "acctplus-wg:" + "a" * 32, "interface": "acctplus-wg", "allowed_address": "10.200.0.2/32", "public_key": "A" * 43 + "=", "disabled": False, "label": label})
    return stub.sent[-1]


def test_the_api_transport_sends_the_name_on_add_and_on_update_and_never_changes_the_comment():
    added = api_words([], "alice")
    assert added[0].endswith("/add") and "=name=alice" in added and "=comment=acctplus-wg:" + "a" * 32 in added
    updated = api_words([{"id": "*1"}], "alice")
    assert updated[0].endswith("/set") and "=name=alice" in updated and not any(w.startswith("=comment=") for w in updated)
    assert not any(w.startswith("=name=") for w in api_words([], "")) and not any(w.startswith("=name=") for w in api_words([{"id": "*1"}], "bad name"))
