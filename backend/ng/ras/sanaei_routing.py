"""Scoped Xray routing for one Sanaei inbound, ported from legacy VPN-Plus (`backend/sanaei/routing.py`, 1c5b12f).

Pure functions over the panel's Xray template. A route is one rule that selects an outbound for exactly one inbound tag,
never for a shared user. Everything this module writes is recognizable by the `acctplus-route-` prefix; anything else in
the template (rules, outbounds, other inbounds' rules) is left alone, and a rule or outbound that looks like ours but is not
byte-for-byte what we would write is a conflict, not something to overwrite.

DIRECT selects the template's single `freedom` outbound. TUNNEL adds an owned loopback SOCKS outbound (the egress end of
an FRP tunnel on the Iran-side server) and selects it. Explicit global `blackhole` rules keep precedence: a route rule is
inserted after them, and an existing route rule that sits before one is refused.
"""
import copy
import uuid

PREFIX = "acctplus-route-"
MODES = ("DIRECT", "TUNNEL")


def outbound_tag(route_id: str) -> str:
    return PREFIX + "egress-" + str(uuid.UUID(route_id))


def _socks(tag: str, port: int) -> dict:
    return {"tag": tag, "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": port}]}}


def _owned_socks(row: dict, tag: str) -> bool:
    servers = (row.get("settings") or {}).get("servers", [])
    return (len(servers) == 1 and isinstance(servers[0], dict) and type(servers[0].get("port")) is int
            and row == _socks(tag, servers[0]["port"]))


def _rules_of(config: dict, inbound: str) -> list:
    """Rules that mention this inbound. Only the exact shape we write counts as ours."""
    mine = []
    for rule in config.get("routing", {}).get("rules", []):
        if inbound not in (rule.get("inboundTag") or []):
            continue
        if set(rule) == {"type", "inboundTag", "outboundTag"} and rule["inboundTag"] == [inbound] and rule["type"] == "field":
            mine.append(rule)
        else:
            raise ValueError("route_rule_ownership_conflict")
    if len(mine) > 1:
        raise ValueError("route_ambiguous")
    return mine


def _check(config) -> None:
    if not isinstance(config, dict) or not isinstance(config.get("outbounds"), list) or not config["outbounds"]:
        raise ValueError("invalid_xray_template")
    if any(not isinstance(x, dict) for x in config["outbounds"] + config.get("routing", {}).get("rules", [])):
        raise ValueError("invalid_xray_template")


def apply_route(config: dict, inbound: str, route_id: str, mode: str, proxy_port: int | None = None) -> dict:
    """The template with one route for `inbound`. Idempotent: applying the same route again returns an equal template."""
    result = copy.deepcopy(config)
    _check(result)
    if not inbound or not isinstance(inbound, str):
        raise ValueError("route_inbound_missing")
    if mode not in MODES:
        raise ValueError("route_mode_invalid")
    own = outbound_tag(route_id)
    outbounds = result["outbounds"]
    rules = result.setdefault("routing", {}).setdefault("rules", [])
    if mode == "DIRECT":
        direct = [x["tag"] for x in outbounds if x.get("protocol") == "freedom" and x.get("tag")]
        if len(direct) != 1:
            raise ValueError("route_direct_outbound_ambiguous" if direct else "route_direct_outbound_missing")
        selected = direct[0]
    else:
        if type(proxy_port) is not int or not 1 <= proxy_port <= 65535:
            raise ValueError("route_tunnel_not_ready")
        selected = own
        found = [x for x in outbounds if x.get("tag") == own]
        if found and (len(found) != 1 or not _owned_socks(found[0], own)):
            raise ValueError("route_outbound_ownership_conflict")
        if found:
            outbounds[outbounds.index(found[0])] = _socks(own, proxy_port)
        else:
            outbounds.append(_socks(own, proxy_port))
    owned = {"type": "field", "inboundTag": [inbound], "outboundTag": selected}
    matches = _rules_of(result, inbound)
    denied = {x.get("tag") for x in outbounds if x.get("protocol") == "blackhole"}
    after_denies = max([i + 1 for i, r in enumerate(rules) if r.get("outboundTag") in denied] or [0])
    if matches:
        index = rules.index(matches[0])
        if index < after_denies:
            raise ValueError("route_rule_precedes_global_deny")
        rules[index] = owned
    else:
        rules.insert(after_denies, owned)
    if mode == "DIRECT":
        result = _drop_outbound(result, own)
    return result


def _drop_outbound(config: dict, tag: str) -> dict:
    outbounds = config.get("outbounds", [])
    owned = [x for x in outbounds if x.get("tag") == tag]
    if owned and (len(owned) != 1 or not _owned_socks(owned[0], tag) or outbounds[0] is owned[0]):
        raise ValueError("route_outbound_ownership_conflict")
    if any(r.get("outboundTag") == tag for r in config.get("routing", {}).get("rules", [])):
        raise ValueError("route_outbound_still_referenced")
    if any(x.get("proxySettings", {}).get("tag") == tag or x.get("streamSettings", {}).get("sockopt", {}).get("dialerProxy") == tag
           for x in outbounds):
        raise ValueError("route_outbound_still_referenced")
    config["outbounds"] = [x for x in outbounds if x.get("tag") != tag]
    return config


def remove_route(config: dict, inbound: str, route_id: str) -> dict:
    """The template without this inbound's route rule and without its owned SOCKS outbound."""
    result = copy.deepcopy(config)
    _check(result)
    matches = _rules_of(result, inbound)
    if "routing" in result:
        result["routing"]["rules"] = [r for r in result["routing"].get("rules", []) if r not in matches]
    return _drop_outbound(result, outbound_tag(route_id))


def describe(before: dict, after: dict, inbound: str, route_id: str) -> dict:
    """A reviewable summary of what a change does to the template (for the preview)."""
    own = outbound_tag(route_id)
    had_rule = bool(_rules_of(before, inbound))
    has_rule = bool(_rules_of(after, inbound))
    out_before = any(x.get("tag") == own for x in before.get("outbounds", []))
    out_after = any(x.get("tag") == own for x in after.get("outbounds", []))
    return {"changes": before != after, "rule": ("kept" if had_rule and has_rule else "added" if has_rule else
                                                 "removed" if had_rule else "none"),
            "outbound": ("kept" if out_before and out_after else "added" if out_after else "removed" if out_before else "none"),
            "outbound_tag": own if out_after else "", "inbound_tag": inbound}
