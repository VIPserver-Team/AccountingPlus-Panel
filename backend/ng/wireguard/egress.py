"""Find the egress path a MikroTik already has for its customers, and decide how a WireGuard pool joins it. Pure functions over a read-only snapshot of the router.

Ported from the approved VPN-Plus implementation (reference revision 1c5b12f, ``replication/main_dataplane.py`` and ``main_dedicated.py``), which was qualified on the
Owner's routers: the router already carries the tunnels (GRE and the like), the routing tables and the load balancing. WireGuard clients must leave through THAT path, not
through the ordinary internet uplink, and nothing here creates a tunnel, a route, a routing table, a mangle rule or a default route. The only things a plan can add are:

* ``existing_lb_users``   : the pool joins the router's existing LB-USERS address list (its per-connection load balancing then routes the pool like every other customer);
* ``existing_source_policy`` / ``selected_table`` : ONE ``/routing/rule`` with ``lookup-only-in-table`` for this pool and this WireGuard interface, into the table the router already
  uses for its customers (proven from the PPP pools) or the table the Owner picked from the tables that really have a live tunnel default;
  none when one of the router's own rules already sends the whole pool into that table. The router's other routing rules stay as they are: a rule for another
  incoming interface, for a routing mark the pool never gets or for some destinations only is compatible (``review_rules``); only a rule that would send WireGuard
  customers elsewhere or drop them is a conflict, shown to the Owner with the rule itself;
* ``plain_main``          : nothing, when the router has a single resolvable default route and no customer policy routing at all.

Anything else fails closed with one stable reason (``EgressBlocked``) that names the minimal decision the Owner has to take. A table is never guessed. The reasons keep the names
the earlier project used, so its qualification notes still read the same.
"""
import ipaddress
import re

# Interface types RouterOS reports for a tunnel (an interface that carries traffic to another router), as opposed to a physical port, a bridge or a VLAN.
TUNNEL_TYPES = frozenset({"gre", "gre-tunnel", "ipip", "ipip-tunnel", "eoip", "eoip-tunnel", "wg", "wireguard", "l2tp-out", "sstp-out", "ovpn-out", "pptp-out", "pppoe-out",
                          "vxlan", "6to4", "6to4-tunnel", "ipsec", "vpls", "bonding"})
READ = ("/ip/route", "/ip/address", "/interface", "/routing/rule", "/routing/table", "/ip/firewall/mangle", "/ip/firewall/nat", "/ip/firewall/filter", "/ip/pool",
        "/ppp/profile", "/ip/settings", "/ip/firewall/connection/tracking", "/ip/firewall/raw", "/interface/wireguard", "/interface/wireguard/peers",
        "/ip/dhcp-server/network", "/ip/firewall/address-list")


class EgressBlocked(ValueError):
    """The router's routing design cannot be reused safely as it is. ``code`` is the stable reason, ``detail`` bounded non-secret evidence, ``candidates`` what the Owner may choose."""

    def __init__(self, code: str, detail: dict | None = None, candidates: list | None = None):
        super().__init__(code)
        self.code, self.detail, self.candidates = code, detail or {}, candidates or []


def fail(code: str, **detail):
    raise EgressBlocked(code, detail)


def enabled(row: dict) -> bool:
    return str(row.get("disabled", "false")).lower() not in ("true", "yes", "1")


def switch_on(row: dict, key: str) -> bool:
    """RouterOS switches may be present with an empty value on the native API."""
    return key in row and row[key] in ("true", "yes", "")


def covers(address: str, pool: str) -> bool:
    try:
        return ipaddress.ip_network(pool).subnet_of(ipaddress.ip_network(address, strict=False))
    except (TypeError, ValueError):
        return False


def _overlaps(address, pool: str) -> bool | None:
    try:
        return ipaddress.ip_network(str(address), strict=False).overlaps(ipaddress.ip_network(pool))
    except (TypeError, ValueError):
        return None


def policy_lists(mangle: list[dict]) -> set[str]:
    """Destination address-list names that existing customer routing marks depend on (so the snapshot can read them)."""
    names = {r["dst-address-list"] for r in mangle if enabled(r) and r.get("chain") == "prerouting" and r.get("action") == "mark-routing"
             and r.get("src-address-list") != "LB-USERS" and r.get("dst-address-list") and not r["dst-address-list"].startswith("!")}
    return names


# ---------------------------------------------------------------------------------------------------------------------------------- default routes

def has_active_default(data: dict, table: str) -> bool:
    return any(r.get("dst-address") == "0.0.0.0/0" and r.get("routing-table", "main") == table and enabled(r) and r.get("active") == "true" for r in data["/ip/route"])


def gateways(data: dict, table: str, active_only: bool = True) -> list[str]:
    """Every active default route of ``table`` must resolve to an existing, enabled interface. Returns those interfaces.

    ``active_only=False`` (used only to OFFER a table the Owner may choose, never to recognise a design) also accepts a table whose default routes are enabled but not active at
    this moment (a ping check on the gateway can fail while the tunnel itself is up) provided each resolves to an enabled, RUNNING interface; a down tunnel is still refused."""
    found = []
    links = {r["name"] for r in data["/interface"] if enabled(r)}
    running = {r["name"] for r in data["/interface"] if enabled(r) and str(r.get("running", "true")).lower() != "false"}
    relaxed = not active_only and not has_active_default(data, table)
    for r in data["/ip/route"]:
        if r.get("dst-address") != "0.0.0.0/0" or r.get("routing-table", "main") != table or not enabled(r):
            continue
        if r.get("active") != "true" and not relaxed:
            continue
        immediate = r.get("immediate-gw", "")
        if "%" in immediate:
            interface = immediate.rsplit("%", 1)[1]
        elif r.get("gateway") in links:
            interface = r["gateway"]
        else:
            try:
                gateway = ipaddress.ip_address(r.get("gateway", "").split("%")[0].removesuffix("@main"))
                addresses = [a for a in data["/ip/address"] if enabled(a) and a.get("invalid") != "true"
                             and gateway in ipaddress.ip_interface(a["address"]).network]
            except ValueError:
                fail("gateway_unresolved", table=table)
            if len(addresses) != 1:
                fail("gateway_unresolved", table=table)
            interface = addresses[0]["interface"]
        if interface not in links or (relaxed and interface not in running):
            fail("egress_interface_unavailable", table=table, interface=interface)
        found.append(interface)
    if not found:
        candidates = sorted({r.get("gateway", "") for r in data["/ip/route"] if r.get("routing-table", "main") == table
                             and r.get("dst-address") == "0.0.0.0/0" and enabled(r) and r.get("gateway")})
        fail("table_without_active_default", table=table, gateways=candidates)
    if table != "main" and not any(r.get("name") == table and enabled(r) and ("fib" not in r or switch_on(r, "fib")) for r in data["/routing/table"]):
        fail("table_not_fib", table=table)
    return sorted(set(found))


def interface_kinds(data: dict, interfaces) -> dict:
    kinds = {r["name"]: r.get("type", "") for r in data["/interface"]}
    return {name: ("tunnel" if kinds.get(name, "") in TUNNEL_TYPES else "port") for name in interfaces}


def ppp_source(rule: dict, data: dict) -> bool:
    """A simple policy used by a configured customer PPP pool, not a guessed table name."""
    try:
        network = ipaddress.ip_network(rule.get("src-address"), strict=False)
    except (TypeError, ValueError):
        return False
    names = {r.get("remote-address") for r in data["/ppp/profile"]}
    for pool in data["/ip/pool"]:
        if pool.get("name") not in names:
            continue
        try:
            ranges = str(pool["ranges"]).split(",")
            if ranges and all(all(ipaddress.ip_address(ip) in network for ip in span.split("-")) for span in ranges):
                return True
        except (KeyError, ValueError):
            continue
    return False


def candidates(data: dict) -> list[dict]:
    """The routing tables that carry customer traffic through a tunnel: a FIB table whose enabled default routes resolve to a running tunnel interface (``active`` says whether one is
    active right now: a failing gateway ping can leave a table inactive while its tunnels are up).

    These are the only things an Owner may be asked to choose between when the design cannot be recognised. The ``main`` table is not a candidate here (it is the plain-uplink
    case, offered separately and only with an explicit confirmation)."""
    out = []
    names = {r["routing-table"] for r in data["/ip/route"] if r.get("routing-table", "main") != "main" and r.get("dst-address") == "0.0.0.0/0" and enabled(r)}
    for table in sorted(names):
        try:
            interfaces = gateways(data, table, active_only=False)
        except EgressBlocked:
            continue
        kinds = interface_kinds(data, interfaces)
        if interfaces and all(kind == "tunnel" for kind in kinds.values()):
            out.append({"table": table, "interfaces": interfaces, "active": has_active_default(data, table)})
    return out


# ---------------------------------------------------------------------------------------------------------------------------------- recognising the design

def _disjoint_source(rule: dict, pool: str) -> bool:
    try:
        return not ipaddress.ip_network(rule.get("src-address"), strict=False).overlaps(ipaddress.ip_network(pool))
    except (TypeError, ValueError):
        return False


def discover(pool: str, interface: str, marker: str, data: dict) -> dict:
    """Recognise how the router's customers already reach their egress and what the pool must do to join. Raises ``EgressBlocked`` for anything unknown or ambiguous."""
    if any(r.get("rp-filter") == "strict" for r in data["/ip/settings"]):
        fail("strict_reverse_path_filter")
    conflict = review_rules(pool, interface, marker, data)["conflict"]
    if conflict:
        fail("existing_routing_rule_conflict", rule=conflict)
    mangle = [r for r in data["/ip/firewall/mangle"] if enabled(r) and r.get("chain") == "prerouting"]
    marks = [r for r in mangle if r.get("action") == "mark-routing"]
    lb = [r for r in marks if r.get("src-address-list") == "LB-USERS"]
    if lb:
        return _lb_users(pool, data, mangle, marks, lb)
    simple = [r for r in marks if ppp_source(r, data)]
    permitted = {"chain", "action", "src-address", "new-routing-mark", "passthrough", "disabled", "comment", "bytes", "packets", ".id", "dynamic", "invalid", "log", "log-prefix"}
    if len(simple) == 1 and len(marks) == 1:
        rule = simple[0]
        if any(v and k not in permitted for k, v in rule.items()):
            fail("source_policy_selector_requires_review")
        table = rule.get("new-routing-mark")
        if not table or table == "main":
            fail("source_policy_table_unresolved")
        if any(r is not rule for r in mangle):
            fail("source_policy_order_requires_review")
        return {"pattern": "existing_source_policy", "tables": [table], "interfaces": gateways(data, table),
                "rule": _egress_rule(pool, interface, marker, table)}
    if marks or any(r.get("action") in ("mark-connection", "jump") for r in mangle):
        fail("unsupported_policy")
    if any(r.get("routing-table", "main") != "main" and r.get("dst-address") == "0.0.0.0/0" and enabled(r) for r in data["/ip/route"]):
        fail("unproven_customer_egress")
    interfaces = gateways(data, "main")
    if len(interfaces) != 1:
        fail("main_egress_ambiguous", interfaces=interfaces)
    return {"pattern": "plain_main", "tables": ["main"], "interfaces": interfaces}


def _egress_rule(pool, interface, marker, table):
    return {"src-address": pool, "interface": interface, "action": "lookup-only-in-table", "table": table, "disabled": "false", "comment": marker + ":egress"}


def _lb_users(pool, data, mangle, marks, lb) -> dict:
    entries = [r for r in data["/ip/firewall/address-list"] if enabled(r) and r.get("list") == "LB-USERS"]
    if not entries:
        fail("existing_lb_users_missing")
    tables = sorted({r.get("new-routing-mark") for r in lb if r.get("new-routing-mark")})
    if not tables or len(tables) != len(lb):
        fail("lb_policy_ambiguous")
    classifiers = [r for r in mangle if r.get("action") == "mark-connection" and r.get("src-address-list") == "LB-USERS"]
    if not classifiers:
        fail("lb_classifier_missing")
    buckets = []
    for c in classifiers:
        match = re.fullmatch(r"(both-addresses-and-ports|both-addresses|src-address|dst-address|both-ports|src-port|dst-port):(\d+)/(\d+)", str(c.get("per-connection-classifier", "")))
        if not match:
            fail("lb_classifier_requires_review")
        method, count, bucket = match.groups()
        buckets.append((method, int(count), int(bucket)))
    if not buckets or len({(m, n) for m, n, _ in buckets}) != 1 or len(buckets) != buckets[0][1] or {b for _, _, b in buckets} != set(range(buckets[0][1])):
        fail("lb_classifier_incomplete")
    gates = ("dst-address-list", "dst-address-type")
    if len({tuple(c.get(k, "") for k in gates) for c in classifiers}) != 1:
        fail("lb_classifier_gates_ambiguous")
    for c in classifiers:
        if any(c.get(k) for k in ("src-address", "in-interface", "in-interface-list", "protocol", "dst-port", "nth")):
            fail("lb_selector_requires_review")
    for r in lb:
        if not r.get("connection-mark") or not any(c.get("new-connection-mark") == r["connection-mark"] and all(c.get(k, "") == r.get(k, "") for k in gates) for c in classifiers):
            fail("lb_classifier_missing")
        if any(r.get(k) for k in ("src-address", "in-interface", "in-interface-list", "protocol", "dst-port", "nth")):
            fail("lb_selector_requires_review")
    egress = sorted({i for table in tables for i in gateways(data, table)})
    override_tables = set()
    for rule in marks:
        if rule in lb:
            continue
        if _disjoint_source(rule, pool):
            continue
        selector = rule.get("dst-address-list")
        observed = data.get("policy_address_lists", {})
        if selector and not selector.startswith("!") and selector in observed and not any(enabled(r) for r in observed[selector]):
            continue                                            # a positively observed empty selector cannot match any destination
        table = rule.get("new-routing-mark")
        if not rule.get("dst-address-list") or not table:
            fail("lb_competing_policy_requires_review")
        try:
            interfaces = gateways(data, table)
        except EgressBlocked:
            fail("lb_competing_policy_requires_review")
        override_tables.add(table)
        egress = sorted(set(egress) | set(interfaces))
    tables = sorted(set(tables) | override_tables)
    return {"pattern": "existing_lb_users", "tables": tables, "interfaces": egress, "enrolled": any(covers(r.get("address"), pool) for r in entries)}


# ---------------------------------------------------------------------------------------------------------------------------------- the Owner's choice

def _may_apply(r: dict, pool: str, interface: str, data: dict) -> bool:
    """False only when this prerouting mangle rule provably never sees the pool's packets (other sources, other lists, another incoming interface)."""
    members = data.get("policy_address_lists", {})
    if r.get("src-address") and _disjoint_source(r, pool):
        return False
    listed = r.get("src-address-list")
    if listed and not listed.startswith("!") and listed in members and all(_overlaps(m.get("address"), pool) is False for m in members[listed]):
        return False
    if listed == "LB-USERS":
        entries = [m for m in data["/ip/firewall/address-list"] if enabled(m) and m.get("list") == "LB-USERS"]
        if entries and all(_overlaps(m.get("address"), pool) is False for m in entries):
            return False
    if r.get("in-interface") and r["in-interface"] != interface and not r["in-interface"].startswith("!"):
        return False
    return True


def competing_marks(pool: str, interface: str, data: dict, table: str = "") -> list[str]:
    """Reasons an Owner-chosen table could be bypassed: prerouting rules that may still assign this pool's packets to another path. Empty means provably none."""
    reasons = []
    for r in data["/ip/firewall/mangle"]:
        if not enabled(r) or r.get("chain") != "prerouting" or r.get("action") not in ("mark-routing", "jump"):
            continue
        if table and r.get("action") == "mark-routing" and r.get("new-routing-mark") == table:
            continue                                            # it sends the pool to the very table that was chosen: not a bypass
        if not _may_apply(r, pool, interface, data):
            continue
        reasons.append(r.get("comment") or r.get("action"))
    return reasons


# ---------------------------------------------------------------------------------------------------------------------------------- the router's own routing rules

OWNED_EGRESS = re.compile(r"acctplus-wg-if:[0-9a-f]{32}:egress")
ROUTES = ("lookup", "lookup-only-in-table")


def _mark_reaches(pool: str, interface: str, data: dict, mark: str) -> bool:
    """Could a prerouting mangle rule give the pool's packets this routing mark (a jump is assumed to be able to)?"""
    return any(enabled(r) and r.get("chain") == "prerouting" and _may_apply(r, pool, interface, data)
               and (r.get("action") == "jump" or (r.get("action") == "mark-routing" and r.get("new-routing-mark") == mark)) for r in data["/ip/firewall/mangle"])


def _rule_view(r: dict) -> dict:
    """One routing rule as WinBox shows it: its id and selectors, bounded."""
    keys = (".id", "src-address", "dst-address", "interface", "routing-mark", "min-prefix", "action", "table", "comment")
    return {k.lstrip("."): str(r[k])[:64] for k in keys if r.get(k) not in (None, "")}


def review_rules(pool: str, interface: str, marker: str, data: dict, table: str | None = None) -> dict:
    """Every routing rule that could see the pool's source addresses, in router order, sorted by what it means for WireGuard customers. A multi-purpose router keeps its rules:
    AccountingPlus never edits or removes one, it only decides whether its own lookup rule can join them.

    ``kept``      rules that cannot change where WireGuard customers go (they match another incoming interface, a routing mark nothing gives the pool, only some
                  destinations) or that send them into the very ``table`` chosen. Listed for the Owner, left as they are.
    ``covering``  a rule that already sends the whole pool into ``table`` with ``lookup-only-in-table``: no duplicate rule is added.
    ``conflict``  the first rule that would send WireGuard customers to another table or drop them. The Owner decides; nothing is guessed."""
    names = {r.get("name") for r in data["/interface"]}
    kept = []
    for r in data["/routing/rule"]:
        if not enabled(r) or r.get("comment") == marker + ":egress" or _disjoint_source(r, pool):
            continue
        view = _rule_view(r)
        whole = covers(r.get("src-address") or "0.0.0.0/0", pool)
        if r.get("interface") and r["interface"] != interface:
            # a routing rule's interface is the INCOMING one; WireGuard customers arrive on ours. A missing interface shows as its old id (*21) and never returns.
            view["why"] = "stale_owned_rule" if OWNED_EGRESS.fullmatch(r.get("comment", "")) else "other_interface"
            view["interface_missing"] = r["interface"] not in names
        elif r.get("routing-mark") and not _mark_reaches(pool, interface, data, r["routing-mark"]):
            view["why"] = "other_routing_mark"
        elif r.get("dst-address") not in (None, "", "0.0.0.0/0") or (r.get("min-prefix") not in (None, "") and r.get("action") == "lookup"):
            view["why"] = "destination_specific"            # some destinations only (min-prefix hides the default route and falls through)
        elif table and r.get("action") in ROUTES and r.get("table") == table:
            if r.get("action") == "lookup-only-in-table" and whole:
                return {"kept": kept, "covering": view, "conflict": None}     # every pool packet stops here: later rules never see it
            view["why"] = "same_table"
        else:
            view["effect"] = "routes_elsewhere" if r.get("action") in ROUTES else "blocks_traffic"
            view["partial"] = not whole
            return {"kept": kept, "covering": None, "conflict": view}
        kept.append(view)
    return {"kept": kept, "covering": None, "conflict": None}


def choose(pool: str, interface: str, marker: str, data: dict, choice: dict | None = None) -> dict:
    """The egress decision for one router. ``choice`` is what the Owner picked before ({"kind": "table", "table": T} or {"kind": "main"}); it is only needed when the design
    is not recognised on its own, and only ever picks among the tables that really carry a tunnel (or, explicitly, the plain uplink)."""
    choice = choice or {}
    options = candidates(data)
    try:
        plan = discover(pool, interface, marker, data)
    except EgressBlocked as blocked:
        blocked.candidates = options
        if choice.get("kind") == "table" and any(o["table"] == choice.get("table") for o in options):
            return _selected(pool, interface, marker, data, choice["table"], options, blocked)
        raise
    plan["kept_rules"] = review_rules(pool, interface, marker, data)["kept"]
    kinds = interface_kinds(data, plan["interfaces"])
    plan["kinds"] = kinds
    plan["tunnel"] = bool(kinds) and all(kind == "tunnel" for kind in kinds.values())
    plan["candidates"] = options
    if plan["pattern"] == "plain_main" and not plan["tunnel"]:
        if choice.get("kind") == "main":
            plan["confirmed_uplink"] = True
            return plan
        raise EgressBlocked("egress_is_internet_uplink", {"interfaces": plan["interfaces"]}, options)
    return plan


def _selected(pool, interface, marker, data, table, options, original: EgressBlocked) -> dict:
    # Only reachable when the design was not recognised (e.g. several marks the router uses for its own purposes). The chosen table must be provably out of every other
    # policy's way: no routing rule or mark can still send this pool somewhere else, and the pool is not already enrolled elsewhere.
    if original.code in ("strict_reverse_path_filter",):
        raise original
    others = competing_marks(pool, interface, data, table)
    if others:
        raise EgressBlocked("selected_table_bypassed", {"rules": others[:5]}, options)
    review = review_rules(pool, interface, marker, data, table)
    if review["conflict"]:
        raise EgressBlocked("existing_routing_rule_conflict", {"rule": review["conflict"]}, options)
    interfaces = gateways(data, table, active_only=False)
    return {"pattern": "selected_table", "tables": [table], "interfaces": interfaces, "kinds": interface_kinds(data, interfaces), "tunnel": True,
            "rule": _egress_rule(pool, interface, marker, table), "candidates": options, "chosen": True, "inactive": not has_active_default(data, table),
            "covered_by": review["covering"], "kept_rules": review["kept"]}


# ---------------------------------------------------------------------------------------------------------------------------------- what the router has, for the Owner

def facts(data: dict) -> dict:
    """A bounded, secret-free summary of the router's routing design, shown with a blocker so the reason is visible instead of guessed: every table that has a default route (with
    the verdict of the very check that decides whether it is an eligible tunnel table), the tunnel interfaces, the prerouting mangle rules that steer traffic, and the routing
    rules. Names, flags and selectors only: no addresses of customers, no credentials. It must never break a plan."""
    try:
        def pick(row, keys):
            return {k: str(row[k])[:60] for k in keys if row.get(k) not in (None, "")}
        tunnels = [pick(r, ("name", "type", "disabled", "running")) for r in data["/interface"] if r.get("type", "") in TUNNEL_TYPES][:30]
        tables = []
        for name in sorted({r.get("routing-table", "main") for r in data["/ip/route"] if r.get("dst-address") == "0.0.0.0/0"})[:20]:
            rows = [r for r in data["/ip/route"] if r.get("dst-address") == "0.0.0.0/0" and r.get("routing-table", "main") == name]
            try:
                interfaces, verdict = gateways(data, name, active_only=False), "eligible" if name != "main" else "main"
            except EgressBlocked as blocked:
                interfaces, verdict = [], blocked.code
            entry = {"table": name, "fib": next((str(t.get("fib", "yes")) for t in data["/routing/table"] if t.get("name") == name), "not listed"),
                     "defaults": [pick(r, ("gateway", "immediate-gw", "active", "disabled", "distance", "check-gateway", "comment")) for r in rows][:6], "interfaces": interfaces, "verdict": verdict, "active": has_active_default(data, name)}
            if interfaces:
                entry["interface_types"] = interface_kinds(data, interfaces)
            tables.append(entry)
        mangle = [pick(r, ("chain", "action", "new-routing-mark", "new-connection-mark", "connection-mark", "routing-mark", "src-address", "dst-address", "src-address-list",
                           "dst-address-list", "in-interface", "in-interface-list", "out-interface", "protocol", "src-port", "dst-port", "connection-state",
                           "per-connection-classifier", "passthrough", "disabled", "comment")) for r in data["/ip/firewall/mangle"]
                  if r.get("chain") == "prerouting" and r.get("action") in ("mark-routing", "mark-connection", "jump", "accept", "passthrough")][:40]
        rules = [pick(r, ("src-address", "dst-address", "interface", "routing-mark", "action", "table", "disabled", "inactive", "comment")) for r in data["/routing/rule"]][:20]
        return {"tunnel_interfaces": tunnels, "default_route_tables": tables, "prerouting_mangle": mangle, "routing_rules": rules,
                "lb_users_entries": sum(1 for r in data["/ip/firewall/address-list"] if r.get("list") == "LB-USERS")}
    except Exception:                                                        # noqa: BLE001  (a summary must never turn a clear blocker into a crash)
        return {"error": "facts_unavailable"}


# ---------------------------------------------------------------------------------------------------------------------------------- the postcondition

def nat_covers(rows: list[dict], pool: str, interfaces) -> bool:
    """An existing source-NAT masquerade that already translates this pool on the egress interfaces (so the owned rule would be redundant)."""
    for r in rows:
        if not enabled(r) or r.get("chain") != "srcnat" or r.get("action") not in ("masquerade", "src-nat"):
            continue
        if any(r.get(k) for k in ("src-address-list", "dst-address-list", "in-interface-list", "in-interface", "dst-address", "protocol", "dst-port", "src-port")):
            continue
        if r.get("src-address") and not covers(r["src-address"], pool):
            continue
        out = r.get("out-interface")
        if out and out not in interfaces:
            continue
        if out and any(i not in (out,) for i in interfaces) and len(interfaces) > 1:
            continue
        return True
    return False


def reasons(pool: str, interface: str, port: int, marker: str, data: dict, plan: dict) -> list[str]:
    """Read-only postcondition: every object the plan needs is there, enabled, not shadowed by a rule that would drop the packets first, and the egress agrees."""
    try:
        if any(r.get("ip-forward") in ("no", "false", "0") for r in data.get("/ip/settings", [])):
            fail("ip_forward_disabled")
        if any(r.get("enabled") in ("no", "false", "0") for r in data.get("/ip/firewall/connection/tracking", [])):
            fail("nat_connection_tracking_disabled")
        if any(enabled(r) and r.get("chain") == "prerouting" and r.get("action") in ("drop", "jump", "notrack") for r in data.get("/ip/firewall/raw", [])):
            fail("raw_filter_requires_review")
        if plan["pattern"] == "existing_lb_users" and not plan.get("enrolled") and not any(
                covers(r.get("address"), pool) for r in data["/ip/firewall/address-list"] if enabled(r) and r.get("list") == "LB-USERS"):
            fail("lb_users_not_enrolled")
        if plan["pattern"] in ("existing_source_policy", "selected_table"):
            rows = [r for r in data["/routing/rule"] if r.get("comment") == plan["rule"]["comment"]]
            if plan.get("covered_by") and not rows:             # the router's own rule routes the pool: it must still be there and still be the one that does
                now = review_rules(pool, interface, marker, data, plan["rule"]["table"])["covering"]
                if not now or now.get("id") != plan["covered_by"].get("id"):
                    fail("source_policy_not_enrolled")
            elif len(rows) != 1 or not rule_matches(rows[0], plan["rule"]):
                fail("source_policy_not_enrolled")
        rows = data["/ip/firewall/filter"]
        for suffix, chain in (("input", "input"), ("forward-in", "forward"), ("forward-out", "forward")):
            owned = next((r for r in rows if r.get("comment") == marker + ":" + suffix and enabled(r)), None)
            if owned is None:
                fail("filter_missing_or_disabled", rule=suffix)
            for row in rows[:rows.index(owned)]:
                if not enabled(row) or row.get("chain") != chain or row.get("action") not in ("drop", "reject", "fasttrack-connection", "jump"):
                    continue
                if row.get("connection-state") == "invalid":
                    continue                                      # an invalid-only drop never shadows valid traffic
                if chain == "input" and row.get("protocol") and row.get("protocol") != "udp":
                    continue
                if chain == "input" and row.get("dst-port") and row["dst-port"] != str(port):
                    continue
                if row.get("in-interface") and row["in-interface"] != interface and suffix == "forward-in":
                    continue
                if row.get("out-interface") and row["out-interface"] != interface and suffix == "forward-out":
                    continue
                if row.get("src-address-list") == "dns attack" and chain == "input":
                    continue
                fail("filter_order_requires_review", rule=suffix)
        nats = data["/ip/firewall/nat"]
        owned_nat = next((r for r in nats if r.get("comment") == marker + ":nat" and enabled(r)), None)
        if owned_nat is None:
            if not nat_covers(nats, pool, plan["interfaces"]):
                fail("nat_missing_or_disabled")
        else:
            if owned_nat.get("chain") != "srcnat" or owned_nat.get("action") != "masquerade" or owned_nat.get("src-address") != pool:
                fail("nat_mismatch")
            if owned_nat.get("out-interface") and owned_nat["out-interface"] not in plan["interfaces"]:
                fail("nat_egress_mismatch")
            if any(owned_nat.get(k) for k in ("src-address-list", "dst-address-list", "in-interface-list", "out-interface-list")):
                fail("nat_selector_requires_review")
            for row in nats[:nats.index(owned_nat)]:
                if not enabled(row) or row.get("chain") != "srcnat":
                    continue
                if row.get("src-address") and not covers(row["src-address"], pool):
                    if _overlaps(row["src-address"], pool) is False:
                        continue
                if row.get("action") == "masquerade" and not row.get("out-interface"):
                    continue                                      # an existing broad masquerade stays authoritative and need not hit the owned counter
                fail("nat_order_requires_review")
        return []
    except EgressBlocked as exc:
        return [exc.code]


def rule_matches(row: dict, expected: dict) -> bool:
    return enabled(row) and all(str(row.get(k, "")) == str(v) for k, v in expected.items() if k != "disabled")
