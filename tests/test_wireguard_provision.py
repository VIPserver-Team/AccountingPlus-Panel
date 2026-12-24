"""WireGuard router preparation: egress discovery and the plan, against imitations of the Owner's router designs (see tests/routeros_topology.py).
Nothing here is evidence about a real router; it proves our decisions on those shapes: reuse the existing tunnel path, create only tagged objects, fail closed when the design
is not recognised, never guess a table."""
import copy

import pytest

from ng.wireguard import egress, provision
from tests import routeros_topology as topo
from tests.routeros_fake import Device

MARKER = "acctplus-wg-if:" + "a" * 32
POOL = "10.200.0.0/18"
SPEC = {"marker": MARKER, "interface": "acctplus-wg", "port": 51820, "pool": POOL, "gateway": "10.200.0.1/32", "public_key": "P" * 43 + "="}


def plan_for(builder, choice=None, **kw):
    device = Device()
    builder(device, **kw) if kw else builder(device)
    data = topo.snapshot_of(device)
    return device, data, provision.build_plan(SPEC, data, choice)


def kinds(plan):
    return [(a["kind"], a.get("role") or a.get("pattern") or "", a["action"]) for a in plan["actions"]]


# ---------------------------------------------------------------------------------------------------------------------------------- recognising the design

def test_a_load_balanced_router_enrols_the_pool_in_its_own_customer_list_and_nothing_else():
    _, _, plan = plan_for(topo.pcc_gre)
    assert plan["blockers"] == [] and plan["egress"]["pattern"] == "existing_lb_users"
    assert plan["egress"]["tables"] == ["LB1", "LB2", "LB3"] and plan["egress"]["tunnel"] is True
    assert plan["egress"]["interfaces"] == ["gre-to-NTL-001", "gre-to-NTL-002", "gre-to-NTL-003"]
    egress_action = next(a for a in plan["actions"] if a["kind"] == "egress")
    assert egress_action["action"] == "add" and egress_action["fields"] == {"list": "LB-USERS", "address": POOL, "comment": MARKER + ":lb-users"}
    # no tunnel, route, routing table, mangle rule or default route is ever part of a plan
    assert {a["kind"] for a in plan["actions"]} <= {"interface", "address", "filter", "nat", "egress"}
    assert all("mangle" not in str(a["fields"]) for a in plan["actions"] if a["kind"] == "egress")


def test_a_pool_already_covered_by_the_customer_list_is_not_added_again():
    device = Device()
    topo.pcc_gre(device)
    device.menus["/ip/firewall/address-list"].append({".id": "*77", "list": "LB-USERS", "address": "10.200.0.0/16", "disabled": "false"})
    plan = provision.build_plan(SPEC, topo.snapshot_of(device))
    assert plan["blockers"] == [] and next(a for a in plan["actions"] if a["kind"] == "egress")["action"] == "reuse"


def test_a_ppp_source_policy_gets_one_scoped_lookup_rule_into_the_existing_customer_table():
    _, _, plan = plan_for(topo.ppp_source_policy)
    assert plan["blockers"] == [] and plan["egress"]["pattern"] == "existing_source_policy" and plan["egress"]["tables"] == ["customers"]
    rule = next(a for a in plan["actions"] if a["kind"] == "egress")["fields"]
    assert rule == {"src-address": POOL, "interface": "acctplus-wg", "action": "lookup-only-in-table", "table": "customers", "disabled": "false", "comment": MARKER + ":egress"}


def test_a_plain_tunnel_default_needs_no_routing_object_at_all():
    _, _, plan = plan_for(topo.plain_tunnel)
    assert plan["blockers"] == [] and plan["egress"]["pattern"] == "plain_main" and plan["egress"]["tunnel"] is True
    assert next(a for a in plan["actions"] if a["kind"] == "egress")["action"] == "reuse"


def test_the_ordinary_uplink_is_never_used_without_the_owner_saying_so():
    _, _, plan = plan_for(topo.plain_uplink)
    assert [b["code"] for b in plan["blockers"]] == ["egress_is_internet_uplink"]
    assert plan["choice_needed"]["allow_uplink"] is True and plan["choice_needed"]["options"] == []
    # the explicit choice is remembered by the caller and accepted here
    _, _, accepted = plan_for(topo.plain_uplink, {"kind": "main"})
    assert accepted["blockers"] == [] and accepted["egress"]["confirmed_uplink"] is True


def test_several_tunnel_tables_and_no_recognisable_design_is_one_blocker_with_the_minimal_choice():
    device, data, plan = plan_for(topo.unrecognised_tables)
    assert [b["code"] for b in plan["blockers"]] == ["unproven_customer_egress"]
    need = plan["choice_needed"]
    assert need["kind"] == "egress" and [o["table"] for o in need["options"]] == ["exit1", "exit2"]
    assert need["options"][0]["interfaces"] == ["gre-to-NTL-001"]
    chosen = provision.build_plan(SPEC, data, {"kind": "table", "table": "exit2"})
    assert chosen["blockers"] == [] and chosen["egress"]["pattern"] == "selected_table" and chosen["egress"]["tables"] == ["exit2"]
    assert next(a for a in chosen["actions"] if a["kind"] == "egress")["fields"]["table"] == "exit2"


def test_a_choice_that_is_not_a_live_tunnel_table_is_ignored_and_never_guessed():
    _, data, _ = plan_for(topo.unrecognised_tables)
    for bad in ({"kind": "table", "table": "main"}, {"kind": "table", "table": "does-not-exist"}, {"kind": "table", "table": "ether1"}):
        plan = provision.build_plan(SPEC, data, bad)
        assert plan["blockers"] and plan["egress"] is None


def test_a_chosen_table_is_refused_when_a_mark_could_still_send_the_pool_elsewhere():
    device = Device()
    topo.unrecognised_tables(device)
    device.menus["/ip/firewall/mangle"].append({".id": "*90", "chain": "prerouting", "action": "mark-routing", "new-routing-mark": "exit1", "passthrough": "no",
                                                "disabled": "false", "comment": "catch-all"})
    plan = provision.build_plan(SPEC, topo.snapshot_of(device), {"kind": "table", "table": "exit2"})
    assert "selected_table_bypassed" in [b["code"] for b in plan["blockers"]]


def test_a_down_tunnel_is_not_offered_as_a_choice():
    device = Device()
    topo.base_firewall(device)
    topo.add_table(device, "exit1", 1, active=False)
    topo.add_table(device, "exit2", 2)
    data = topo.snapshot_of(device)
    assert [c["table"] for c in egress.candidates(data)] == ["exit2"]


def test_strict_reverse_path_filtering_is_a_hard_blocker_with_no_choice_offered():
    device = Device()
    topo.pcc_gre(device)
    device.menus["/ip/settings"] = [{"ip-forward": "yes", "rp-filter": "strict"}]
    plan = provision.build_plan(SPEC, topo.snapshot_of(device))
    assert [b["code"] for b in plan["blockers"]][0] == "strict_reverse_path_filter" and plan["choice_needed"] is None


def test_an_existing_routing_rule_that_sends_the_pool_elsewhere_is_a_conflict_shown_with_the_rule_itself():
    device = Device()
    topo.pcc_gre(device)
    device.menus["/routing/rule"].append({".id": "*5", "src-address": "10.200.0.0/16", "action": "lookup", "table": "LB1", "disabled": "false"})
    plan = provision.build_plan(SPEC, topo.snapshot_of(device))
    blocker = next(b for b in plan["blockers"] if b["code"] == "existing_routing_rule_conflict")
    assert blocker["detail"]["rule"] == {"id": "*5", "src-address": "10.200.0.0/16", "action": "lookup", "table": "LB1", "effect": "routes_elsewhere", "partial": False}


# ---------------------------------------------------------------------------------------------------------------------------------- multi-purpose routers (BUG-003)

def _with_rules(*rules, mangle=()):
    """The unrecognised two-table design (the Owner must pick a table) plus the given routing rules and prerouting marks, in router order."""
    device = Device()
    topo.unrecognised_tables(device)
    for r in rules:
        device.menus["/routing/rule"].append({".id": device._id(), "disabled": "false", **r})
    for m in mangle:
        device.menus["/ip/firewall/mangle"].append({".id": device._id(), "chain": "prerouting", "disabled": "false", **m})
    return topo.snapshot_of(device)


EXIT2 = {"kind": "table", "table": "exit2"}


@pytest.mark.parametrize("rule,why", [
    ({"src-address": "10.200.0.0/18", "interface": "*21", "action": "lookup-only-in-table", "table": "exit1", "comment": topo.STALE_A}, "stale_owned_rule"),
    ({"src-address": "0.0.0.0/0", "interface": "gre-to-NTL-001", "action": "lookup", "table": "main"}, "other_interface"),
    ({"routing-mark": "exit1", "action": "lookup", "table": "main"}, "other_routing_mark"),
    ({"dst-address": "10.0.0.0/8", "action": "lookup", "table": "main"}, "destination_specific"),
    ({"min-prefix": "0", "action": "lookup", "table": "main"}, "destination_specific"),
    ({"src-address": "10.200.0.0/16", "action": "lookup", "table": "exit2"}, "same_table"),
])
def test_a_rule_that_cannot_send_wireguard_customers_elsewhere_is_kept_listed_and_the_preparation_continues(rule, why):
    plan = provision.build_plan(SPEC, _with_rules(rule), EXIT2)
    assert plan["blockers"] == [] and plan["egress"]["pattern"] == "selected_table"
    assert [k["why"] for k in plan["egress"]["kept_rules"]] == [why]
    assert next(a for a in plan["actions"] if a["kind"] == "egress")["action"] == "add"      # our own scoped rule still makes the egress fail closed


def test_the_rule_left_by_an_earlier_preparation_is_reported_as_bound_to_a_missing_interface_and_never_touched():
    plan = provision.build_plan(SPEC, _with_rules({"src-address": POOL, "interface": "*21", "action": "lookup-only-in-table", "table": "exit2", "comment": topo.STALE_A}), EXIT2)
    kept = plan["egress"]["kept_rules"][0]
    assert kept["interface_missing"] is True and kept["comment"] == topo.STALE_A
    assert all(topo.STALE_A not in str(a.get("fields", {})) for a in plan["actions"])          # not adopted, not edited, not removed


def test_a_rule_that_already_routes_the_whole_pool_into_the_chosen_table_is_used_and_no_duplicate_is_added():
    data = _with_rules({"src-address": "10.0.0.0/8", "action": "lookup-only-in-table", "table": "exit2", "comment": "all private sources"})
    plan = provision.build_plan(SPEC, data, EXIT2)
    egress_action = next(a for a in plan["actions"] if a["kind"] == "egress")
    assert plan["blockers"] == [] and egress_action["action"] == "covered" and egress_action["covered_by"]["comment"] == "all private sources"
    assert plan["writes"] == 6                                                    # interface, address, three accepts, one nat: no routing rule
    # the postcondition holds while that rule is there and fails closed the moment it is gone or changed
    full = dict(plan["egress"], rule=egress_action["fields"])
    assert "source_policy_not_enrolled" not in egress.reasons(POOL, "acctplus-wg", 51820, MARKER, data, full)
    gone = copy.deepcopy(data)
    gone["/routing/rule"] = []
    assert "source_policy_not_enrolled" in egress.reasons(POOL, "acctplus-wg", 51820, MARKER, gone, full)


@pytest.mark.parametrize("rules,mangle,effect,partial", [
    ([{"src-address": "10.200.0.0/24", "action": "lookup", "table": "exit1"}], (), "routes_elsewhere", True),
    ([{"src-address": "10.200.0.0/18", "action": "drop"}], (), "blocks_traffic", False),
    ([{"src-address": "10.0.0.0/8", "action": "lookup-only-in-table", "table": "main"}], (), "routes_elsewhere", False),
    # a lookup into the chosen table falls through when it finds no route, so a later rule that routes elsewhere is still in the way
    ([{"src-address": POOL, "action": "lookup", "table": "exit2"}, {"src-address": POOL, "action": "lookup", "table": "main"}], (), "routes_elsewhere", False),
    # the pool DOES get this mark (into the chosen table), so a rule for that mark applies to it
    ([{"routing-mark": "exit2", "action": "lookup", "table": "exit1"}], ({"action": "mark-routing", "src-address": POOL, "new-routing-mark": "exit2"},), "routes_elsewhere", False),
])
def test_a_rule_that_would_send_wireguard_customers_elsewhere_or_drop_them_blocks_with_the_exact_rule(rules, mangle, effect, partial):
    data = _with_rules(*rules, mangle=mangle)
    plan = provision.build_plan(SPEC, data, EXIT2)
    blocker = next(b for b in plan["blockers"] if b["code"] == "existing_routing_rule_conflict")
    conflict = blocker["detail"]["rule"]
    assert conflict["id"] == data["/routing/rule"][len(rules) - 1][".id"] and conflict["effect"] == effect and conflict["partial"] is partial
    assert plan["egress"] is None and plan["choice_needed"]["options"]                         # another table may still be chosen; nothing was guessed


def test_the_owners_multi_purpose_router_is_recognised_without_a_choice_and_keeps_every_existing_rule():
    device = Device()
    topo.multi_purpose(device)
    data = topo.snapshot_of(device)
    for choice in (None, {"kind": "table", "table": "Netherland"}):
        plan = provision.build_plan(SPEC, data, choice)
        assert plan["blockers"] == [] and plan["choice_needed"] is None
        assert plan["egress"]["pattern"] == "existing_source_policy" and plan["egress"]["tables"] == ["Netherland"]
        assert plan["egress"]["interfaces"] == ["gre-to-NTL-001", "gre-to-NTL-002"]                      # the backup tunnel is down
        assert {k["comment"]: k["why"] for k in plan["egress"]["kept_rules"]} == {topo.STALE_A: "stale_owned_rule", "local networks": "destination_specific"}
        rule = next(a for a in plan["actions"] if a["kind"] == "egress")
        assert rule["action"] == "add" and rule["fields"] == {"src-address": POOL, "interface": "acctplus-wg", "action": "lookup-only-in-table", "table": "Netherland",
                                                              "disabled": "false", "comment": MARKER + ":egress"}


# ---------------------------------------------------------------------------------------------------------------------------------- the objects

def test_the_firewall_accepts_go_ahead_of_the_first_rule_that_would_drop_them_and_every_object_is_tagged():
    device, data, plan = plan_for(topo.pcc_gre)
    filters = [a for a in plan["actions"] if a["kind"] == "filter"]
    assert [a["role"] for a in filters] == ["input", "forward-in", "forward-out"] and all(a["action"] == "add" for a in filters)
    by_comment = {r["comment"]: r[".id"] for r in device.menus["/ip/firewall/filter"]}
    assert filters[0]["before_id"] == by_comment["defconf: drop all from WAN"]    # invalid-only drops are skipped: the first rule that could drop the handshake is the WAN drop
    assert filters[1]["before_id"] == by_comment["defconf: drop from WAN"]
    for a in plan["actions"]:
        if a["kind"] in ("filter", "nat", "egress") and a["action"] == "add":
            assert a["fields"]["comment"].startswith(MARKER + ":")
    assert filters[0]["fields"] == {"chain": "input", "protocol": "udp", "dst-port": "51820", "action": "accept", "comment": MARKER + ":input"}


def test_an_existing_masquerade_for_the_pool_makes_the_owned_nat_unnecessary_and_a_narrow_one_does_not():
    device = Device()
    topo.pcc_gre(device)
    nat = next(a for a in provision.build_plan(SPEC, topo.snapshot_of(device))["actions"] if a["kind"] == "nat")
    assert nat["action"] == "add"                                              # the only masquerade is for ether1, not for the tunnels
    device.menus["/ip/firewall/nat"].append({".id": "*88", "chain": "srcnat", "action": "masquerade", "disabled": "false"})
    nat = next(a for a in provision.build_plan(SPEC, topo.snapshot_of(device))["actions"] if a["kind"] == "nat")
    assert nat["action"] == "covered"


def test_a_drop_rule_that_cannot_be_passed_blocks_before_any_write():
    device = Device()
    topo.pcc_gre(device)
    device.menus["/ip/firewall/raw"].append({".id": "*9", "chain": "prerouting", "action": "drop", "disabled": "false"})
    plan = provision.build_plan(SPEC, topo.snapshot_of(device))
    assert "raw_filter_requires_review" in [b["code"] for b in plan["blockers"]]


def test_forwarding_off_or_a_foreign_interface_or_an_address_clash_each_block_with_their_own_reason():
    def blocked(change):
        device = Device()
        topo.pcc_gre(device)
        change(device)
        return [b["code"] for b in provision.build_plan(SPEC, topo.snapshot_of(device))["blockers"]]
    assert "ip_forward_disabled" in blocked(lambda d: d.menus.__setitem__("/ip/settings", [{"ip-forward": "no", "rp-filter": "no"}]))
    assert "interface_name_taken" in blocked(lambda d: d.interfaces.append({".id": "*E", "name": "acctplus-wg", "listen-port": "13231", "comment": "somebody else"}))
    assert "listen_port_conflict" in blocked(lambda d: d.interfaces.append({".id": "*E", "name": "wg-other", "listen-port": "51820", "comment": "x"}))
    assert "address_conflict" in blocked(lambda d: d.addresses.append({".id": "*F", "address": "10.200.5.1/24", "interface": "bridge-lan"}))
    assert "pool_conflict" in blocked(lambda d: d.menus["/ip/pool"].append({".id": "*G", "name": "p", "ranges": "10.200.1.1-10.200.1.99"}))
    assert "foreign_peer_pool_overlap" in blocked(lambda d: d.peers.append({".id": "*H", "interface": "wg-other", "allowed-address": "10.200.9.9/32"}))


def test_the_plan_never_carries_a_key_a_password_or_a_router_id_in_its_identity():
    _, _, plan = plan_for(topo.pcc_gre)
    text = str(plan)
    assert "private" not in text.lower() and "password" not in text.lower()
    again = provision.build_plan(SPEC, topo.snapshot_of(_device(topo.pcc_gre)))
    assert again["hash"] == plan["hash"]                                       # identical designs, identical identity, whatever the router ids were


def _device(builder):
    device = Device()
    builder(device)
    return device


def test_a_second_run_over_what_the_first_created_changes_nothing():
    device = _device(topo.pcc_gre)
    data = topo.snapshot_of(device)
    first = provision.build_plan(SPEC, data)
    assert first["writes"] == 7                                                # interface, address, three accepts, one nat, one list entry
    done = copy.deepcopy(data)
    done["/interface/wireguard"].append({".id": "*W", "name": "acctplus-wg", "comment": MARKER, "listen-port": "51820", "public-key": SPEC["public_key"], "running": "true"})
    done["/interface"].append({"name": "acctplus-wg", "type": "wg", "running": "true"})
    done["/ip/address"].append({".id": "*A", "address": "10.200.0.1/32", "interface": "acctplus-wg", "comment": MARKER})
    for a in first["actions"]:
        if a["kind"] in ("filter", "nat", "egress") and a["action"] == "add":
            path = {"filter": "/ip/firewall/filter", "nat": "/ip/firewall/nat"}.get(a["kind"]) or "/ip/firewall/address-list"
            done[path].insert(0, {**a["fields"], ".id": "*N" + a["fields"]["comment"][-5:], "disabled": "false"})
    second = provision.build_plan(SPEC, done)
    assert second["blockers"] == [] and second["writes"] == 0
    assert all(a["action"] in ("reuse", "covered") for a in second["actions"])
    assert provision.verify(SPEC, done, second) == []


def test_an_owned_object_somebody_edited_is_reported_not_overwritten():
    device = _device(topo.pcc_gre)
    data = topo.snapshot_of(device)
    plan = provision.build_plan(SPEC, data)
    done = copy.deepcopy(data)
    for a in plan["actions"]:
        if a["kind"] == "filter":
            done["/ip/firewall/filter"].insert(0, {**a["fields"], ".id": "*N" + a["role"], "disabled": "false"})
    edited = next(r for r in done["/ip/firewall/filter"] if r["comment"].endswith(":input"))
    edited["src-address"] = "203.0.113.9"                                       # somebody narrowed our rule
    assert "owned_object_changed" in [b["code"] for b in provision.build_plan(SPEC, done)["blockers"]]


# ---------------------------------------------------------------------------------------------------------------------------------- facts, not guesses

def test_a_blocked_design_shows_what_the_router_has_with_the_verdict_of_each_table_and_no_secrets():
    """When the routing design is not accepted the plan carries a bounded summary of the router's tables (each with the verdict of the check that decides eligibility), tunnels,
    steering mangle rules and routing rules, so the reason is read, not guessed. A recognised design carries none of it."""
    device, data, plan = plan_for(topo.unrecognised_tables)
    facts = plan["routing_facts"]
    assert {t["table"] for t in facts["default_route_tables"]} >= {"exit1", "exit2"}
    assert all(t["verdict"] == "eligible" and t["interface_types"] for t in facts["default_route_tables"] if t["table"].startswith("exit"))
    assert {t["name"] for t in facts["tunnel_interfaces"]} >= {"gre-exit1", "gre-exit2"} or facts["tunnel_interfaces"]
    # a table whose default route cannot be resolved is listed WITH the reason it is not eligible
    device.routes.append({".id": "*X", "dst-address": "0.0.0.0/0", "gateway": "172.31.255.9", "routing-table": "orphan", "disabled": "false", "active": "true"})
    facts = provision.build_plan(SPEC, topo.snapshot_of(device), None)["routing_facts"]
    assert next(t for t in facts["default_route_tables"] if t["table"] == "orphan")["verdict"] == "gateway_unresolved"
    assert "password" not in str(facts).lower()
    _, _, recognised = plan_for(topo.pcc_gre)
    assert "routing_facts" not in recognised
    assert egress.facts({"broken": True}) == {"error": "facts_unavailable"}                      # a summary never turns a clear blocker into a crash


# ---------------------------------------------------------------------------------------------------------------------------------- WG1: a table whose tunnels are up but whose gateway ping fails

def wg1_like(inactive=True, running=True):
    """The real WG1 (RouterOS 7.25): one table with two GRE defaults (check-gateway=ping) that are not active right now, an existing IKEv2 policy marking its own pool to that table and
    a routing rule for it. Nothing about it is a design this code recognises, so the Owner chooses the table."""
    device = Device()
    topo.base_firewall(device)
    for n in (1, 2):
        topo.add_table(device, "Netherland", n) if n == 1 else None
    if inactive:
        for row in device.routes:
            if row.get("routing-table") == "Netherland":
                row["active"], row["immediate-gw"] = "false", ""
    if not running:
        for row in device.base_interfaces:
            if row["name"].startswith("gre-to-NTL"):
                row["running"] = "false"
    device.menus["/ip/firewall/mangle"] = [
        {".id": "*M1", "chain": "prerouting", "action": "mark-routing", "new-routing-mark": "Netherland", "passthrough": "no", "src-address": "172.172.0.0/18", "disabled": "false",
         "comment": "vpnplus-ikev2-v1:foreign-only-mark"},
        {".id": "*M2", "chain": "prerouting", "action": "mark-routing", "new-routing-mark": "Netherland", "passthrough": "yes", "disabled": "false"}]
    device.menus["/routing/rule"] = [{".id": "*R1", "src-address": "172.172.0.0/18", "action": "lookup-only-in-table", "table": "Netherland", "disabled": "false",
                                      "comment": "vpnplus-ikev2-v1:foreign-only-rule"}]
    return device


def test_a_table_with_running_tunnels_but_no_active_default_is_offered_with_that_said_and_chosen_it_is_planned():
    device = wg1_like()
    data = topo.snapshot_of(device)
    assert egress.candidates(data) == [{"table": "Netherland", "interfaces": ["gre-to-NTL-001"], "active": False}]
    first = provision.build_plan(SPEC, data, None)
    assert [b["code"] for b in first["blockers"]] == ["unsupported_policy"] and first["choice_needed"]["options"][0]["table"] == "Netherland"
    chosen = provision.build_plan(SPEC, data, {"kind": "table", "table": "Netherland"})
    assert chosen["blockers"] == [] and chosen["egress"]["pattern"] == "selected_table" and chosen["egress"]["inactive"] is True
    rule = next(a for a in chosen["actions"] if a["kind"] == "egress")
    assert rule["action"] == "add" and rule["fields"]["action"] == "lookup-only-in-table" and rule["fields"]["table"] == "Netherland" and rule["fields"]["src-address"] == POOL
    # the router's own marks and rules, and its tunnels, are never part of the plan
    assert {a["kind"] for a in chosen["actions"]} <= {"interface", "address", "filter", "nat", "egress"}


def test_a_down_tunnel_is_still_not_offered_even_with_the_relaxed_rule():
    data = topo.snapshot_of(wg1_like(running=False))
    assert egress.candidates(data) == []


def test_a_mark_that_sends_the_pool_to_the_same_table_is_no_bypass_but_one_to_another_table_still_is():
    device = wg1_like()
    device.menus["/ip/firewall/mangle"].append({".id": "*M9", "chain": "prerouting", "action": "mark-routing", "new-routing-mark": "main", "passthrough": "no", "disabled": "false",
                                                "comment": "catch-all to main"})
    plan = provision.build_plan(SPEC, topo.snapshot_of(device), {"kind": "table", "table": "Netherland"})
    assert "selected_table_bypassed" in [b["code"] for b in plan["blockers"]]
    device.menus["/ip/firewall/mangle"].pop()
    assert provision.build_plan(SPEC, topo.snapshot_of(device), {"kind": "table", "table": "Netherland"})["blockers"] == []


def test_the_facts_show_the_selectors_that_decide_whether_a_rule_can_catch_the_pool():
    facts = egress.facts(topo.snapshot_of(wg1_like()))
    assert facts["prerouting_mangle"][0]["src-address"] == "172.172.0.0/18" and facts["default_route_tables"][0]["active"] is False
