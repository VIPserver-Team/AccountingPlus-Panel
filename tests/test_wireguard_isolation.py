from tests.wireguard_fakes import legacy_group
"""An isolated WireGuard test scope beside an existing interface, per-router rollback, and the RouterOS commands it would send.

The in-memory router mirrors the shape of the frozen MikroTik that was read (an `acctplus-wg` interface on 51820 with an
address and one disabled peer). Nothing here writes to a real router.
"""
import re

import pytest

from ng.wireguard import router as wgrouter
from ng.wireguard.router import MemoryRouter
from tests.test_wireguard import approve, client

EXISTING = {"name": "acctplus-wg", "listen-port": "51820", "mtu": "1380", "comment": "acctplus-wg-if:84e140faf6c848cc80451115a3ea6a9e"}
STRAY_PEER = {"comment": "acctplus-wg:ea71fbdf0c5d4911bc06b43e91d3238d", "interface": "acctplus-wg", "public-key": "S" * 43 + "=",
              "allowed-address": "10.66.5.2/32", "disabled": "true", "rx": "0", "tx": "0"}


def router_like_the_frozen_one():
    r = MemoryRouter()
    r.interfaces.append(dict(EXISTING))
    r.addresses.append({"address": "10.66.5.1/24", "interface": "acctplus-wg", "comment": EXISTING["comment"]})
    r.addresses.append({"address": "10.8.1.1/30", "interface": "gre-to-NTL-001"})
    r.peers.append(dict(STRAY_PEER))
    return r


def world():
    http, auth, routers = client()
    server = http.post("/api/wireguard/servers", headers=auth, json={
        "name": "iso", "ssh_target": "router.example", "endpoint": "203.0.113.50", "interface_name": "acctplus-wgtest", "listen_port": 51821}).json()
    routers[server["id"]] = router_like_the_frozen_one()
    return http, auth, routers, server


def snapshot(r):
    return ([dict(x) for x in r.interfaces], [dict(x) for x in r.addresses], [dict(x) for x in r.peers], [dict(x) for x in r.foreign])


def test_one_click_beside_an_existing_interface_proposes_new_objects_and_lists_nothing_of_the_old_ones_as_removals():
    http, auth, routers, server = world()
    prep = http.post(f"/api/wireguard/servers/{server['id']}/one-click", headers=auth, json={"group_name": "iso-test"}).json()
    assert prep["ok"] and prep["writes_done"] is False
    node = prep["preview"]["servers"][0]
    assert node["interface"] == {"name": "acctplus-wgtest", "action": "create", "gateway_address": "add"}
    assert node["peers"]["add"] == [] and node["peers"]["stray_owned_untouched"] == [] and node["peers"]["other_interfaces_untouched"] == 1
    assert node["address_conflicts"] == [] and set(node["blockers"]) == {"write_not_approved", "routing_not_approved"} and node["would_write"] is False
    assert snapshot(routers[server["id"]]) == snapshot(router_like_the_frozen_one())              # the preview changed nothing


def test_the_suggested_subnet_never_overlaps_a_subnet_already_on_the_router():
    http, auth, routers, server = world()
    routers[server["id"]].addresses.append({"address": "10.200.0.1/32", "interface": "somewhere"})
    prep = http.post(f"/api/wireguard/servers/{server['id']}/one-click", headers=auth, json={"group_name": "iso-test"}).json()
    node = prep["preview"]["servers"][0]
    assert [c["address"] for c in node["address_conflicts"]] == ["10.200.0.1/32"] and "address_conflict" in node["blockers"]


@pytest.mark.parametrize("mutate,blocker", [
    (lambda r: r.interfaces.append({"name": "acctplus-wgtest", "listen-port": "51821", "comment": "someone-else"}), "interface_name_taken"),
    (lambda r: r.interfaces.__setitem__(0, dict(EXISTING, **{"listen-port": "51821"})), "listen_port_conflict"),
])
def test_a_name_or_port_clash_with_an_existing_interface_blocks_the_write(mutate, blocker):
    http, auth, routers, server = world()
    mutate(routers[server["id"]])
    prep = http.post(f"/api/wireguard/servers/{server['id']}/one-click", headers=auth, json={"group_name": "iso-test"}).json()
    assert blocker in prep["preview"]["servers"][0]["blockers"]


def test_a_full_isolated_cycle_adds_only_new_objects_then_rolls_back_to_the_original_router():
    http, auth, routers, server = world()
    before = snapshot(routers[server["id"]])
    group = http.post(f"/api/wireguard/servers/{server['id']}/one-click", headers=auth, json={"group_name": "iso-test"}).json()["group_id"]
    approve(http, auth, server)
    peer = http.post("/api/wireguard/peers", headers=auth, json={"group_id": group, "name": "probe"}).json()
    r = routers[server["id"]]
    assert [i["name"] for i in r.interfaces] == ["acctplus-wg", "acctplus-wgtest"]
    assert snapshot(r)[0][0] == before[0][0] and r.peers[0] == STRAY_PEER                          # the existing interface and peer are byte-identical
    assert {a["address"] for a in r.addresses} == {"10.66.5.1/24", "10.8.1.1/30", "10.200.0.1/32"}
    assert peer["tunnel_address"] == "10.200.0.2"
    shown = http.post(f"/api/wireguard/groups/{group}/rollback", headers=auth, json={"server_id": server["id"]}).json()
    assert shown["writes_done"] is False and shown["peers"] == [peer["marker"]] and shown["interface"] == "remove"
    assert len(r.peers) == 2                                                                      # a dry run removed nothing
    done = http.post(f"/api/wireguard/groups/{group}/rollback", headers=auth, json={"server_id": server["id"], "dry_run": False}).json()
    assert done["ok"] is True and done["remaining"] == []
    assert snapshot(r) == before, "the router must be exactly as it was"
    placements = http.get("/api/wireguard/peers", headers=auth).json()["items"][0]["placements"]
    assert placements[0]["actual_state"] == "pending"                                             # a later sync can apply the group again


def test_rollback_keeps_the_interface_while_a_foreign_peer_is_on_it_and_never_touches_other_interfaces():
    http, auth, routers, server = world()
    group = http.post(f"/api/wireguard/servers/{server['id']}/one-click", headers=auth, json={"group_name": "iso-test"}).json()["group_id"]
    approve(http, auth, server)
    http.post("/api/wireguard/peers", headers=auth, json={"group_id": group, "name": "probe"})
    r = routers[server["id"]]
    r.foreign.append({"comment": "hand-made", "interface": "acctplus-wgtest", "public-key": "F" * 43 + "=", "allowed-address": "10.200.0.200/32"})
    plan = http.post(f"/api/wireguard/groups/{group}/rollback", headers=auth, json={"server_id": server["id"]}).json()
    assert plan["interface"] == "keep_foreign_peers" and plan["peers_left_on_interface"] == 1
    http.post(f"/api/wireguard/groups/{group}/rollback", headers=auth, json={"server_id": server["id"], "dry_run": False})
    assert any(i["name"] == "acctplus-wgtest" for i in r.interfaces) and r.foreign[0]["comment"] == "hand-made"
    assert r.peers == [STRAY_PEER] and r.interfaces[0]["name"] == "acctplus-wg"


def test_rollback_is_refused_without_the_routers_approval_and_contacts_nothing():
    http, auth, routers, server = world()
    group = http.post(f"/api/wireguard/servers/{server['id']}/one-click", headers=auth, json={"group_name": "iso-test"}).json()["group_id"]
    out = http.post(f"/api/wireguard/groups/{group}/rollback", headers=auth, json={"server_id": server["id"], "dry_run": False})
    assert out.status_code == 400 and out.json()["detail"] == "write_not_approved"
    assert http.post(f"/api/wireguard/groups/{group}/rollback", headers=auth, json={"server_id": "nope"}).json()["detail"] == "server_not_in_group"


# ----------------------------------------------------------------------------- the RouterOS commands that would be sent

KEY = "A" * 43 + "="
PATHS = {"/interface wireguard", "/interface wireguard peers", "/ip address"}
PARAMS = {("/interface wireguard", "add"): {"name", "listen-port", "mtu", "comment"},
          ("/interface wireguard", "set"): {"private-key", "listen-port"},
          ("/interface wireguard peers", "add"): {"interface", "public-key", "allowed-address", "comment", "persistent-keepalive", "disabled"},
          ("/interface wireguard peers", "set"): {"disabled", "public-key", "allowed-address"},
          ("/ip address", "add"): {"address", "interface", "comment"}}
FORBIDDEN = ("radius", "ppp", "firewall", "route", "certificate", "sstp", "ovpn", "l2tp", "ipsec", "pool", "profile", "nat", "mangle",
             "user", "service", "system", "queue", "dns", "bridge", "vlan", "ether", "gre", "eoip", "ike")


def scripts():
    marker, imarker = "acctplus-wg:" + "a" * 32, "acctplus-wg-if:" + "b" * 32
    iface = {"name": "acctplus-wgtest", "listen_port": 51821, "marker": imarker, "public_key": KEY, "private_key": KEY, "address": "10.200.0.1/32"}
    peer = {"interface": "acctplus-wgtest", "public_key": KEY, "allowed_address": "10.88.0.2/32", "marker": marker}
    return [wgrouter.interface_script(iface), wgrouter.peer_script(dict(peer, disabled=False)), wgrouter.peer_script(dict(peer, disabled=True)),
            wgrouter.remove_script(marker), wgrouter.remove_interface_script(imarker, "acctplus-wgtest")]


def tokens(script):
    """(path, verb, [parameter names], rest) for every command in a script; strings are blanked first."""
    blanked = re.sub(r'"[^"]*"', '""', script)
    found = []
    for match in re.finditer(r"(/[a-z][a-z-]*(?: [a-z][a-z-]*)*?) (add|set|remove|find|get|print)\b([^;}]*)", blanked):
        path, verb, rest = match.groups()
        found.append((path, verb, re.findall(r"([a-z][a-z-]*)=", rest), rest.strip()))
    return found


def test_every_command_stays_inside_wireguard_and_the_one_address_it_owns():
    for script in scripts():
        commands = tokens(script)
        assert commands, script
        for path, verb, params, rest in commands:
            assert path in PATHS, f"outside the WireGuard scope: {path} in {script}"
            assert verb in {"add", "set", "remove", "find"}, verb
            if (path, verb) in PARAMS:
                assert set(params) <= PARAMS[(path, verb)], (path, verb, params)
            if verb == "remove":
                assert re.fullmatch(r"\$[a-z]+", rest), f"remove must name a variable found by marker, never a wildcard: {rest!r}"
        lowered = re.sub(r'"[^"]*"', "", script).lower()
        for word in FORBIDDEN:
            assert word not in lowered.replace("interface wireguard", "").replace("wireguard", ""), (word, script)


def test_a_remove_always_follows_a_find_by_the_owned_marker():
    for script in scripts():
        for var in re.findall(r"remove (\$[a-z]+)", script):
            assert re.search(r":local " + re.escape(var[1:]) + r" \[/[a-z ]+ find where comment=\"[a-z:0-9-]+\"\]", script), script
    assert "find where comment" in scripts()[3] and "peers remove $n" in scripts()[3]


def test_the_interface_is_only_removed_when_no_peer_remains_on_it():
    script = scripts()[4]
    assert "peers find where interface=$name]] = 0" in script and script.index("peers find") < script.index("/interface wireguard remove")


@pytest.mark.parametrize("bad", ['x"; /ip firewall filter remove [find]; "', "a b", "ab\ncd"])
def test_markers_and_names_cannot_inject_commands(bad):
    with pytest.raises(ValueError):
        wgrouter.remove_script(bad)
    with pytest.raises(ValueError):
        wgrouter.remove_interface_script("acctplus-wg-if:" + "b" * 32, bad)


# ----------------------------------------------------------------------------- several routers, drift, repair


def test_two_routers_drift_independently_and_each_profile_reports_its_own_node():
    http, auth, routers = client()
    ids = []
    for index, name in enumerate(("alpha", "beta")):
        made = http.post("/api/wireguard/servers", headers=auth, json={
            "name": name, "ssh_target": f"{name}.example", "endpoint": f"203.0.113.{60 + index}", "interface_name": "acctplus-wgtest",
            "listen_port": 51821}).json()
        approve(http, auth, made)
        ids.append(made["id"])
    group = legacy_group(http, {"name": "pair", "subnet": "10.88.0.0/24", "listen_port": 51821, "server_ids": ids})
    peer = http.post("/api/wireguard/peers", headers=auth, json={"group_id": group["id"], "name": "phone"}).json()
    assert all(any(p["comment"] == peer["marker"] for p in routers[i].peers) for i in ids)

    routers[ids[1]].peers.clear()                                             # beta lost the peer behind our back
    for i in ids:
        assert http.post(f"/api/wireguard/servers/{i}/observe", headers=auth).status_code == 200
    placements = {p["server_id"]: p for p in http.get("/api/wireguard/peers", headers=auth).json()["items"][0]["placements"]}
    assert placements[ids[0]]["drift"] == "" and placements[ids[1]]["drift"] == "missing_on_router"
    profiles = {p["name"]: p for p in http.get(f"/api/wireguard/peers/{peer['id']}/config", headers=auth).json()["profiles"]}
    assert profiles["alpha"]["state"] == "enabled" and profiles["beta"]["state"] == "pending"          # each node reports itself
    assert profiles["alpha"]["config"] != profiles["beta"]["config"] and "203.0.113.60:51821" in profiles["alpha"]["config"]

    repaired = http.post(f"/api/wireguard/groups/{group['id']}/sync", headers=auth).json()
    assert all(s["ok"] for s in repaired["servers"])
    assert any(p["comment"] == peer["marker"] for p in routers[ids[1]].peers)

    routers[ids[0]].peers[0]["public-key"] = "Z" * 43 + "="                                          # a foreign change to alpha's peer key
    http.post(f"/api/wireguard/servers/{ids[0]}/observe", headers=auth)
    placements = {p["server_id"]: p for p in http.get("/api/wireguard/peers", headers=auth).json()["items"][0]["placements"]}
    assert placements[ids[0]]["drift"] == "public_key" and placements[ids[1]]["drift"] == ""
