"""Prepare a RouterOS 7 MikroTik for WireGuard: what to create, what to reuse, in what order, how to check it, and how to take back exactly what one attempt created.

Ported from the approved VPN-Plus implementation (reference revision 1c5b12f: ``provisioning/mikrotik_prepare.py`` and ``replication/group_provisioning.py``). The router is
already configured for its own network and tunnels, so this only ever adds a small, tagged set of objects for the WireGuard pool and reuses everything else:

* the WireGuard interface and its gateway address (marked with the router's own marker, as before),
* three narrow firewall accepts (UDP handshake in, forward in, forward out), each placed ahead of the first rule that would drop the traffic,
* one source-NAT masquerade for the pool, only when no existing masquerade already translates it,
* the egress enrolment found by ``egress.choose``: one address-list entry or one routing rule, or nothing at all.

Every object it creates carries a comment ``<server marker>:<role>`` (so it can be recognised, re-used and removed safely later); an object without that comment is never edited or
removed; running it twice changes nothing the second time; a failed attempt removes only the objects that attempt created. No tunnel, route, routing table, mangle rule, default
route, PPP/L2TP/SSTP/OpenVPN/IKEv2 setting or customer connection is touched, and no key or password enters a plan, an audit row or a log line.
"""
import copy
import hashlib
import ipaddress
import json

from ng.wireguard import egress

ROLES = ("input", "forward-in", "forward-out")
BLOCKING = ("drop", "reject", "jump", "fasttrack-connection")


class PrepareFailed(ValueError):
    def __init__(self, code: str, detail: str = "", created: list | None = None):
        super().__init__(code)
        self.code, self.detail, self.created = code, detail, created or []


def _enabled(row: dict) -> bool:
    return egress.enabled(row)


def _filters(marker: str, interface: str, port: int) -> dict:
    return {
        "input": {"chain": "input", "protocol": "udp", "dst-port": str(port), "action": "accept", "comment": marker + ":input"},
        "forward-in": {"chain": "forward", "in-interface": interface, "action": "accept", "comment": marker + ":forward-in"},
        "forward-out": {"chain": "forward", "out-interface": interface, "action": "accept", "comment": marker + ":forward-out"},
    }


def _insert_before(rows: list[dict], chain: str, srcnat: bool = False):
    """The router id of the rule the new one must precede, or None to append. A new accept must come ahead of the first rule of its chain that would drop or divert it."""
    for row in rows:
        if not _enabled(row) or row.get("chain") != chain:
            continue
        if srcnat or (row.get("action") in BLOCKING and row.get("connection-state") != "invalid"):
            return row
    return None


def _position(rows: list[dict], before: dict | None) -> int:
    """Where a new rule goes in the (already partly extended) simulated list: just ahead of the rule it must precede, found by its router id."""
    if before is None:
        return len(rows)
    return next((i for i, r in enumerate(rows) if r.get(".id") and r.get(".id") == before.get(".id")), len(rows))


def _same(row: dict, expected: dict) -> bool:
    return _enabled(row) and all(str(row.get(k, "")) == str(v) for k, v in expected.items() if k not in ("place-before", "disabled"))


def _clean_owned(row: dict, expected: dict) -> bool:
    """An owned object that carries any selector beyond the ones we wrote is not ours to reason about (somebody edited it)."""
    ignored = set(expected) | {".id", "disabled", "bytes", "packets", "dynamic", "invalid", "log", "log-prefix", "comment"}
    return not any(v not in ("", None, "false", "0") and k not in ignored for k, v in row.items())


def build_plan(spec: dict, data: dict, choice: dict | None = None) -> dict:
    """Decide, from a read-only snapshot, exactly what a preparation would do. Changes nothing. ``spec``: marker, interface, port, pool, gateway, public_key."""
    marker, interface, port, pool = spec["marker"], spec["interface"], int(spec["port"]), spec["pool"]
    net = ipaddress.ip_network(pool)
    blockers: list[dict] = []

    def block(code, **detail):
        if not any(b["code"] == code for b in blockers):
            blockers.append({"code": code, "detail": detail})

    # -- the WireGuard interface and its address -----------------------------------------------------------------------
    wg = data["/interface/wireguard"]
    named = [r for r in wg if r.get("name") == interface]
    if any(r.get("name") == interface and r.get("type") not in ("wg", "wireguard") for r in data["/interface"]):
        block("interface_name_taken")
    if len(named) > 1 or any(r.get("comment") != marker for r in named):
        block("interface_name_taken")
    if sum(r.get("comment") == marker for r in wg) > 1 or any(r.get("comment") == marker and r.get("name") != interface for r in wg):
        block("duplicate_interface_marker")
    if any(str(r.get("listen-port")) == str(port) and r.get("name") != interface for r in wg):
        block("listen_port_conflict", port=port)
    owned_if = named[0] if len(named) == 1 and named[0].get("comment") == marker else None
    if owned_if is None:
        interface_action = "create"
    elif str(owned_if.get("listen-port")) != str(port) or (owned_if.get("public-key") not in ("", None, spec["public_key"])):
        interface_action = "update"
    else:
        interface_action = "reuse"
    addresses = data["/ip/address"]
    has_gateway = any(r.get("comment") == marker and r.get("interface") == interface and r.get("address") == spec["gateway"] for r in addresses)
    for row in addresses + data["/ip/dhcp-server/network"]:
        if row.get("comment") == marker or row.get("interface") == interface:
            continue
        if egress._overlaps(row.get("address"), pool):
            block("address_conflict", address=str(row.get("address")), interface=row.get("interface", ""))
    for row in data["/ip/pool"]:
        for span in str(row.get("ranges", "")).split(","):
            if not span:
                continue
            ends = span.split("-")
            try:
                if "/" in span:
                    clash = ipaddress.ip_network(span, strict=False).overlaps(net)
                else:
                    clash = int(ipaddress.ip_address(ends[0])) <= int(net.broadcast_address) and int(ipaddress.ip_address(ends[-1])) >= int(net.network_address)
            except ValueError:
                continue
            if clash:
                block("pool_conflict", pool=row.get("name", ""))
    for row in data["/interface/wireguard/peers"]:
        if row.get("interface") == interface:
            continue
        if any(egress._overlaps(v.strip(), pool) for v in row.get("allowed-address", "").split(",") if v.strip()):
            block("foreign_peer_pool_overlap")

    # -- forwarding prerequisites the Owner's router must already satisfy ------------------------------------------------
    if any(r.get("ip-forward") in ("no", "false", "0") for r in data["/ip/settings"]):
        block("ip_forward_disabled")
    if any(r.get("enabled") in ("no", "false", "0") for r in data["/ip/firewall/connection/tracking"]):
        block("connection_tracking_disabled")
    if any(_enabled(r) and r.get("chain") == "prerouting" and r.get("action") in ("drop", "jump", "notrack") for r in data["/ip/firewall/raw"]):
        block("raw_filter_requires_review")

    # -- the egress path the router already has ---------------------------------------------------------------------------
    plan_egress, needs_choice = None, None
    try:
        plan_egress = egress.choose(pool, interface, marker, data, choice)
    except egress.EgressBlocked as why:
        block(why.code, **why.detail)
        options = why.candidates
        hard = why.code in ("strict_reverse_path_filter",)
        if not hard and (options or why.code == "egress_is_internet_uplink"):
            needs_choice = {"kind": "egress", "reason": why.code, "options": options, "allow_uplink": why.code == "egress_is_internet_uplink"}

    # -- what to create ---------------------------------------------------------------------------------------------------
    actions: list[dict] = [
        {"kind": "interface", "name": interface, "action": interface_action, "port": port},
        {"kind": "address", "address": spec["gateway"], "interface": interface, "action": "reuse" if has_gateway else "add"},
    ]
    proposed = copy.deepcopy(data)
    filt = data["/ip/firewall/filter"]
    for role, fields in _filters(marker, interface, port).items():
        owned = [r for r in filt if r.get("comment") == fields["comment"]]
        if len(owned) > 1 or (owned and (not _same(owned[0], fields) or not _clean_owned(owned[0], fields))):
            block("owned_object_changed", role=role)
            continue
        if owned:
            actions.append({"kind": "filter", "role": role, "action": "reuse", "fields": fields})
            continue
        before = _insert_before(filt, fields["chain"])
        actions.append({"kind": "filter", "role": role, "action": "add", "fields": fields, "before": (before or {}).get("comment") or (before or {}).get("action") or "",
                        "before_id": (before or {}).get(".id", "")})
        proposed["/ip/firewall/filter"].insert(_position(proposed["/ip/firewall/filter"], before), dict(fields))
    pool_tunnels = plan_egress["interfaces"] if plan_egress else []
    nat_fields = {"chain": "srcnat", "src-address": pool, "action": "masquerade", "comment": marker + ":nat"}
    nat = data["/ip/firewall/nat"]
    owned_nat = [r for r in nat if r.get("comment") == nat_fields["comment"]]
    if len(owned_nat) > 1 or (owned_nat and (not _same(owned_nat[0], nat_fields) or not _clean_owned(owned_nat[0], nat_fields))):
        block("owned_object_changed", role="nat")
    elif owned_nat:
        actions.append({"kind": "nat", "action": "reuse", "fields": nat_fields})
    elif egress.nat_covers(nat, pool, pool_tunnels):
        actions.append({"kind": "nat", "action": "covered", "fields": nat_fields})
    else:
        before = _insert_before(nat, "srcnat", srcnat=True)
        actions.append({"kind": "nat", "action": "add", "fields": nat_fields, "before": (before or {}).get("comment") or (before or {}).get("action") or "",
                        "before_id": (before or {}).get(".id", "")})
        proposed["/ip/firewall/nat"].insert(_position(proposed["/ip/firewall/nat"], before), dict(nat_fields))
    if plan_egress is not None:
        pattern = plan_egress["pattern"]
        if pattern == "existing_lb_users":
            fields = {"list": "LB-USERS", "address": pool, "comment": marker + ":lb-users"}
            owned = [r for r in data["/ip/firewall/address-list"] if r.get("comment") == fields["comment"]]
            if owned and (len(owned) > 1 or not _same(owned[0], fields)):
                block("owned_object_changed", role="lb-users")
            elif owned or plan_egress.get("enrolled"):
                actions.append({"kind": "egress", "pattern": pattern, "action": "reuse", "fields": fields})
            else:
                actions.append({"kind": "egress", "pattern": pattern, "action": "add", "fields": fields})
                proposed["/ip/firewall/address-list"].append(dict(fields))
        elif pattern in ("existing_source_policy", "selected_table"):
            rule = plan_egress["rule"]
            owned = [r for r in data["/routing/rule"] if r.get("comment") == rule["comment"]]
            if owned and (len(owned) > 1 or not egress.rule_matches(owned[0], rule)):
                block("owned_object_changed", role="egress")
            elif owned:
                actions.append({"kind": "egress", "pattern": pattern, "action": "reuse", "fields": rule})
            elif plan_egress.get("covered_by"):                # the router's own rule already does it: nothing is added and that rule is not touched
                actions.append({"kind": "egress", "pattern": pattern, "action": "covered", "fields": rule, "covered_by": plan_egress["covered_by"]})
            else:
                actions.append({"kind": "egress", "pattern": pattern, "action": "add", "fields": rule})
                proposed["/routing/rule"].append(dict(rule))
        else:
            actions.append({"kind": "egress", "pattern": pattern, "action": "reuse", "fields": {}})
        # the postcondition on the router AS IT WOULD BE after the plan: a rule that would drop the traffic first blocks before any write
        if not blockers:
            for code in egress.reasons(pool, interface, port, marker, proposed, plan_egress):
                block(code)
    plan = {"interface": interface, "port": port, "pool": pool, "gateway": spec["gateway"], "egress": _public_egress(plan_egress), "actions": actions,
            "blockers": blockers, "choice_needed": needs_choice, "writes": sum(1 for a in actions if a["action"] in ("create", "update", "add"))}
    if plan_egress is None:                                    # the router's routing design was not accepted: show what it has, so the reason is a fact and not a guess
        plan["routing_facts"] = egress.facts(data)
    plan["hash"] = fingerprint(plan)
    return plan


def _public_egress(plan_egress: dict | None) -> dict | None:
    if plan_egress is None:
        return None
    keep = ("pattern", "tables", "interfaces", "kinds", "tunnel", "enrolled", "chosen", "confirmed_uplink", "inactive", "covered_by", "kept_rules")
    out = {k: plan_egress[k] for k in keep if k in plan_egress}
    out["candidates"] = plan_egress.get("candidates", [])
    return out


def fingerprint(plan: dict) -> str:
    """The identity of what the Owner confirms: the actions, the egress decision and the blockers. Counters, ids and timestamps are not part of it."""
    body = {"actions": [{k: a.get(k) for k in ("kind", "role", "name", "action", "address", "pattern")} | {"fields": a.get("fields", {})} for a in plan["actions"]],
            "egress": {k: (plan["egress"] or {}).get(k) for k in ("pattern", "tables", "interfaces")}, "blockers": [b["code"] for b in plan["blockers"]]}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def verify(spec: dict, data: dict, plan: dict) -> list[str]:
    """After the writes: the interface runs with the group's key and port, the address and every object is there, and the egress agrees. Empty means READY."""
    marker, interface, port = spec["marker"], spec["interface"], int(spec["port"])
    problems = []
    row = next((r for r in data["/interface/wireguard"] if r.get("name") == interface and r.get("comment") == marker), None)
    if row is None:
        return ["interface_missing"]
    if str(row.get("listen-port")) != str(port) or row.get("public-key") != spec["public_key"]:
        problems.append("interface_identity")
    if row.get("running") not in ("true", "yes"):
        problems.append("interface_not_running")
    if not any(r.get("comment") == marker and r.get("interface") == interface and r.get("address") == spec["gateway"] for r in data["/ip/address"]):
        problems.append("gateway_address_missing")
    pe = plan.get("egress")
    full = dict(pe or {})
    if "rule" not in full:
        for a in plan["actions"]:
            if a["kind"] == "egress" and a["fields"].get("table"):
                full["rule"] = a["fields"]
    if pe is None:
        problems.append("egress_unknown")
    else:
        problems += egress.reasons(spec["pool"], interface, port, marker, data, full)
    return problems


# ---------------------------------------------------------------------------------------------------------------------------------- doing it

def apply(router, spec: dict, plan: dict, private_key: str, sleep=None) -> dict:
    """Carry out a confirmed plan on the router. Everything is created through ``router`` (the scoped API adapter). On any failure, only the objects THIS attempt created
    are removed again, in reverse order, and the outcome says what was and was not restored."""
    marker, interface = spec["marker"], spec["interface"]
    created: list[tuple[str, str]] = []                  # (kind, comment) in creation order
    interface_created = False
    try:
        by_kind = {a["kind"]: a for a in plan["actions"] if a["kind"] in ("interface", "address")}
        if by_kind["interface"]["action"] != "reuse" or by_kind["address"]["action"] != "reuse":
            router.ensure_interface({"name": interface, "listen_port": spec["port"], "marker": marker, "public_key": spec["public_key"], "private_key": private_key,
                                     "address": spec["gateway"]})
            interface_created = by_kind["interface"]["action"] == "create"
            if interface_created:
                created.append(("interface", marker))
        order = [a for a in plan["actions"] if a["kind"] in ("filter", "nat", "egress") and a["action"] == "add"]
        for action in order:
            fields = dict(action["fields"])
            path = {"filter": "/ip/firewall/filter", "nat": "/ip/firewall/nat"}.get(action["kind"])
            if action["kind"] == "egress":
                path = "/ip/firewall/address-list" if action["pattern"] == "existing_lb_users" else "/routing/rule"
            if action.get("before_id"):
                fields["place-before"] = action["before_id"]
            router.add_owned(path, fields)
            created.append((path, fields["comment"]))
        after = router.snapshot()
        problems = verify(spec, after, plan)
        if problems:
            raise PrepareFailed(problems[0], ",".join(problems), created)
    except PrepareFailed as failure:
        failure.created = created
        failure.restored = undo_attempt(router, spec, created)
        raise
    except ValueError as failure:                               # a router refusal or a vanished router
        error = PrepareFailed(str(failure), "", created)
        error.restored = undo_attempt(router, spec, created)
        raise error from None
    return {"created": [c for _, c in created], "interface_created": interface_created}


def undo_attempt(router, spec: dict, created: list[tuple[str, str]]) -> dict:
    """Remove exactly what one attempt created, newest first. An object that is already gone is fine; one that cannot be removed is reported, never forced."""
    out = {"removed": [], "failed": []}
    for kind, comment in reversed(created):
        try:
            if kind == "interface":
                router.remove_interface(spec["marker"], spec["interface"])
                out["removed"].append(comment)
            elif router.remove_owned(kind, comment) is not False:
                out["removed"].append(comment)
            else:
                out["failed"].append(comment)
        except ValueError:
            out["failed"].append(comment)
    return out


def owned_objects(data: dict, marker: str) -> list[tuple[str, str]]:
    """Every object on the router that carries one of this server's tagged comments (for 'remove WireGuard setup'): (menu, comment), newest role first."""
    found = []
    spots = (("/routing/rule", ":egress"), ("/ip/firewall/address-list", ":lb-users"), ("/ip/firewall/nat", ":nat"), ("/ip/firewall/filter", ":forward-out"),
             ("/ip/firewall/filter", ":forward-in"), ("/ip/firewall/filter", ":input"))
    for path, suffix in spots:
        rows = data.get(path, [])
        if any(r.get("comment") == marker + suffix for r in rows):
            found.append((path, marker + suffix))
    return found
