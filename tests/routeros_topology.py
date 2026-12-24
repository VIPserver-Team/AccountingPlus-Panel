"""Router designs for the WireGuard preparation tests, modelled on the Owner's real MikroTiks as the earlier VPN-Plus project recorded them (GRE tunnels, per-connection load
balancing over routing tables, a PPP customer pool routed by one source mark, a plain single uplink). They are imitations: they prove our logic against those shapes, they are
not evidence about any real router."""
from ng.wireguard import api_router


def _ids(device, rows):
    for row in rows:
        row.setdefault(".id", device._id())
        row.setdefault("disabled", "false")
    return rows


def base_firewall(device):
    """A typical protected router: accept established, drop invalid, drop everything else arriving on the uplink, forward drop for the uplink, one broad masquerade."""
    device.menus["/ip/firewall/filter"] = _ids(device, [
        {"chain": "input", "action": "accept", "connection-state": "established,related", "comment": "defconf: established"},
        {"chain": "input", "action": "drop", "connection-state": "invalid", "comment": "defconf: invalid"},
        {"chain": "input", "action": "drop", "in-interface": "ether1", "comment": "defconf: drop all from WAN"},
        {"chain": "forward", "action": "accept", "connection-state": "established,related", "comment": "defconf: established"},
        {"chain": "forward", "action": "drop", "connection-state": "invalid", "comment": "defconf: invalid"},
        {"chain": "forward", "action": "drop", "in-interface": "ether1", "comment": "defconf: drop from WAN"},
    ])
    device.menus["/ip/firewall/nat"] = _ids(device, [{"chain": "srcnat", "action": "masquerade", "out-interface": "ether1", "comment": "defconf: masquerade"}])
    device.addresses.extend(_ids(device, [{"address": "203.0.113.2/24", "interface": "ether1", "network": "203.0.113.0"}]))
    device.routes.extend(_ids(device, [{"dst-address": "0.0.0.0/0", "gateway": "203.0.113.1", "routing-table": "main", "distance": "1", "active": "true", "immediate-gw": "203.0.113.1%ether1"}]))


def add_gre(device, n: int, active: bool = True):
    name = f"gre-to-NTL-{n:03d}"
    device.base_interfaces.append({"name": name, "type": "gre-tunnel", "running": "true" if active else "false", "disabled": "false"})
    device.addresses.extend(_ids(device, [{"address": f"5{n}.5{n}.5{n}.1/30", "interface": name}]))
    return name, f"5{n}.5{n}.5{n}.2"


def add_table(device, table: str, n: int, active: bool = True):
    name, gateway = add_gre(device, n, active)
    device.menus["/routing/table"].append({".id": device._id(), "name": table, "fib": "true", "disabled": "false"})
    device.routes.extend(_ids(device, [{"dst-address": "0.0.0.0/0", "gateway": gateway, "routing-table": table, "distance": "1", "check-gateway": "ping",
                                        "active": "true" if active else "false", "immediate-gw": f"{gateway}%{name}" if active else ""}]))
    return name


def pcc_gre(device, buckets: int = 3):
    """The load-balanced design: LB-USERS customers are spread over `buckets` routing tables, each with a live default through its own GRE tunnel."""
    base_firewall(device)
    mangle = []
    for i in range(buckets):
        add_table(device, f"LB{i + 1}", i + 1)
        mangle.append({"chain": "prerouting", "action": "mark-connection", "src-address-list": "LB-USERS", "new-connection-mark": f"lb{i + 1}-conn",
                       "per-connection-classifier": f"both-addresses-and-ports:{buckets}/{i}", "passthrough": "yes", "dst-address-type": "!local"})
    for i in range(buckets):
        mangle.append({"chain": "prerouting", "action": "mark-routing", "src-address-list": "LB-USERS", "connection-mark": f"lb{i + 1}-conn",
                       "new-routing-mark": f"LB{i + 1}", "passthrough": "no", "dst-address-type": "!local"})
    device.menus["/ip/firewall/mangle"] = _ids(device, mangle)
    device.menus["/ip/firewall/address-list"] = _ids(device, [{"list": "LB-USERS", "address": "192.168.0.0/16", "comment": "customers"}])


def ppp_source_policy(device):
    """The simple design: the PPP customer pool is routed by one source mark into the router's customer table, whose default goes through a GRE tunnel."""
    base_firewall(device)
    add_table(device, "customers", 1)
    device.menus["/ppp/profile"] = _ids(device, [{"name": "profile-L2TP", "remote-address": "pool-ppp"}])
    device.menus["/ip/pool"] = _ids(device, [{"name": "pool-ppp", "ranges": "192.168.0.2-192.168.63.250"}])
    device.menus["/ip/firewall/mangle"] = _ids(device, [{"chain": "prerouting", "action": "mark-routing", "src-address": "192.168.0.0/18", "new-routing-mark": "customers",
                                                         "passthrough": "no"}])


def plain_uplink(device):
    """A router with one ordinary internet uplink and no customer policy routing at all."""
    base_firewall(device)


def plain_tunnel(device):
    """A router whose single main default route is a tunnel."""
    base_firewall(device)
    name, gateway = add_gre(device, 1)
    device.routes[:] = _ids(device, [{"dst-address": "0.0.0.0/0", "gateway": gateway, "routing-table": "main", "distance": "1", "active": "true",
                                      "immediate-gw": f"{gateway}%{name}"}])


def unrecognised_tables(device, tables: int = 2):
    """Several tunnel tables exist, but nothing says which one carries customers: the design cannot be recognised and nothing is guessed."""
    base_firewall(device)
    for i in range(tables):
        add_table(device, f"exit{i + 1}", i + 1)


STALE_A = "acctplus-wg-if:" + "d" * 32 + ":egress"
STALE_B = "acctplus-wg-if:" + "6" * 32 + ":egress"


def multi_purpose(device):
    """One router serving everything at once, after the Owner's Server007-A-WG-IKV (BUG-003): L2TP, SSTP and OpenVPN pools sent by one source mark into a GRE table
    with several tunnels, an IKEv2 pool, the Owner's own site-to-site WireGuard, a policy rule for the marked PPP customers, a local-networks rule, a NAT that skips some
    destinations, and two routing rules an earlier AccountingPlus preparation left behind, bound to WireGuard interfaces that no longer exist (RouterOS shows their old ids)."""
    base_firewall(device)
    add_table(device, "Netherland", 1)
    for n, active in ((2, True), (3, False)):                 # a second live tunnel and a backup that is down right now
        name, gateway = add_gre(device, n, active)
        device.routes.extend(_ids(device, [{"dst-address": "0.0.0.0/0", "gateway": gateway, "routing-table": "Netherland", "distance": str(n - 1), "check-gateway": "ping",
                                            "active": "true" if active else "false", "immediate-gw": f"{gateway}%{name}" if active else ""}]))
    device.menus["/ip/pool"] = _ids(device, [{"name": "pool-L2TP", "ranges": "192.168.0.2-192.168.63.250"}, {"name": "pool-SSTP", "ranges": "192.168.64.2-192.168.127.250"},
                                             {"name": "pool-open", "ranges": "192.168.128.2-192.168.191.250"}, {"name": "IKEV2-pool", "ranges": "172.172.0.2-172.172.63.250"}])
    device.menus["/ppp/profile"] = _ids(device, [{"name": "profile-L2TP", "remote-address": "pool-L2TP"}, {"name": "profile-SSTP", "remote-address": "pool-SSTP"},
                                                 {"name": "profile-OPEN", "remote-address": "pool-open"}])
    device.menus["/ip/firewall/mangle"] = _ids(device, [{"chain": "forward", "action": "change-mss", "passthrough": "yes"},
                                                        {"chain": "prerouting", "action": "mark-routing", "src-address": "192.168.0.0/16", "new-routing-mark": "Netherland",
                                                         "passthrough": "yes"}])
    device.menus["/ip/firewall/nat"].extend(_ids(device, [{"chain": "srcnat", "action": "masquerade", "dst-address-list": "!iran"}]))
    device.menus["/routing/rule"] = _ids(device, [
        {"src-address": "10.200.0.0/18", "interface": "*21", "action": "lookup-only-in-table", "table": "Netherland", "inactive": "true", "comment": STALE_A},
        {"src-address": "192.168.0.0/16", "routing-mark": "Netherland", "action": "lookup", "table": "main", "inactive": "false"},
        {"src-address": "10.200.64.0/18", "interface": "*25", "action": "lookup-only-in-table", "table": "Netherland", "inactive": "true", "comment": STALE_B},
        {"dst-address": "10.0.0.0/8", "action": "lookup", "table": "main", "comment": "local networks"},
    ])
    device.interfaces.append({".id": device._id(), "name": "wg-site", "listen-port": "13231", "comment": "Owner site link", "running": "true"})
    device.addresses.extend(_ids(device, [{"address": "10.99.0.1/30", "interface": "wg-site"}]))
    device.peers.append({".id": device._id(), "interface": "wg-site", "allowed-address": "10.99.0.2/32,172.30.0.0/16", "comment": "Owner branch"})


def snapshot_of(device) -> dict:
    """What ApiRouter.snapshot() returns for this device (same menus, same shape), without a network."""
    out = {path: [dict(r) for r in (device.table(path) or [])] for path in api_router.SNAPSHOT_MENUS}
    out["/ip/firewall/address-list"] = [dict(r) for r in device.menus["/ip/firewall/address-list"] if r.get("list") == "LB-USERS"]
    names = set()
    for r in out["/ip/firewall/mangle"]:
        if r.get("chain") == "prerouting" and r.get("action") in ("mark-routing", "jump"):
            for key in ("dst-address-list", "src-address-list"):
                if r.get(key) and not r[key].startswith("!") and r[key] != "LB-USERS":
                    names.add(r[key])
    out["policy_address_lists"] = {n: [dict(r) for r in device.menus["/ip/firewall/address-list"] if r.get("list") == n] for n in sorted(names)}
    return out
