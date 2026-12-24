"""Service entitlements compiled to the existing engine masks, never a second identity."""
import json

from ng.domain.policy import parse_protocols
from ng.domain.rbac import Denied
from ng.models import Reseller

FAMILIES = {
    "classic_vpn": frozenset({"sstp", "l2tp", "openvpn", "ikev2"}),
    "proxy": frozenset({"vless", "vmess", "trojan", "shadowsocks"}),
    "wireguard": frozenset({"wireguard"}),
    "ssh": frozenset({"ssh"}),
}


CAPABILITIES = (
    {"id": "classic_vpn", "label": "svc_classic", "note": "svc_classic_note", "backend": "radius", "implemented": True},
    {"id": "proxy", "label": "svc_proxy", "note": "svc_proxy_note", "backend": "sanaei", "implemented": True},
    {"id": "wireguard", "label": "svc_wireguard", "note": "svc_wireguard_note", "backend": "wireguard", "implemented": True},
    {"id": "ssh", "label": "svc_ssh", "note": "svc_ssh_note", "backend": "ssh", "implemented": True},
)


def capability_catalog() -> dict:
    """What the editors may offer: every implemented family with its engines (from FAMILIES), and the planned ones by name only."""
    items = [{"id": c["id"], "label": c["label"], "note": c["note"], "backend": c["backend"], "engines": sorted(FAMILIES[c["id"]])} for c in CAPABILITIES if c["implemented"] and c["id"] in FAMILIES]
    return {"items": items, "planned": [c["id"] for c in CAPABILITIES if not c["implemented"]]}


def compile_services(services):
    if not isinstance(services, (list, tuple, set)) or any(s not in FAMILIES for s in services):
        raise ValueError("services_invalid")
    return set().union(*(FAMILIES[s] for s in services))


def describe(protocols):
    protocols = set(protocols)
    return {
        "services": sorted(s for s, engines in FAMILIES.items() if protocols & engines),
        "legacy_partial_services": sorted(s for s, engines in FAMILIES.items()
                                          if protocols & engines and not engines <= protocols),
        "effective_protocols": sorted(protocols),
    }


def own_protocols(row) -> set:
    """What ONE ISP row offers by itself. The Owner's own row (`owner_root`) stands for the Owner and homes the catalog, so it offers every family whatever list an older import
    stored on it (the importer once wrote three families, no SSH); every other ISP offers exactly its stored list."""
    return set().union(*FAMILIES.values()) if row.owner_root else parse_protocols(row.allowed_protocols)


def reseller_protocols(db, reseller_id):
    # A list of customers needs the same ISP's ceiling for every row. While `db.info["reseller_protocols_cache"]` holds a dict (the search sets it
    # for one read-only page) each ISP is worked out once; otherwise nothing is cached.
    cache = db.info.get("reseller_protocols_cache")
    if cache is not None and reseller_id in cache:
        return set(cache[reseller_id])
    start = reseller_id
    allowed = set().union(*FAMILIES.values())
    seen = set()
    while reseller_id:
        if reseller_id in seen:
            allowed = set()
            break
        seen.add(reseller_id)
        row = db.get(Reseller, reseller_id)
        if row is None or row.status != "active":
            allowed = set()
            break
        allowed &= own_protocols(row)
        reseller_id = row.parent_id
    if cache is not None:
        cache[start] = frozenset(allowed)
    return allowed


def group_protocols(db, group, reseller_id=None):
    """What a group allows, within the ceiling of the ISP using it. A shared (catalog) group is used by many ISPs, so callers that know whose
    customer this is pass that ISP; without one it is the group's own home ISP (the same ISP for an ISP-private group)."""
    if group is None:
        return set()
    return parse_protocols(group.protocols) & reseller_protocols(db, reseller_id or group.reseller_id)


OVERRIDE_STATES = ("inherit", "enabled", "disabled")


def overrides_of(customer) -> dict[str, str]:
    """The explicit per-family state a customer carries ({family: "enabled" | "disabled"}); a family not listed follows the group. A record that only has the older
    `services` list reads as the same thing: a family left out of the list is Disabled for that customer, and a family in it simply follows the group."""
    try:
        stored = json.loads(customer.service_overrides or "{}")
    except (TypeError, ValueError):
        stored = {}
    states = {family: state for family, state in (stored.items() if isinstance(stored, dict) else ()) if family in FAMILIES and state in ("enabled", "disabled")}
    if customer.services is not None:
        try:
            listed = set(json.loads(customer.services))
        except (TypeError, ValueError):
            listed = set(FAMILIES)
        for family in FAMILIES:
            if family not in listed:
                states.setdefault(family, "disabled")
    return states


def exceptions_of(customer) -> dict[str, dict]:
    """The Owner/GOD-authorized, audited exceptions a customer carries ({family: {by, by_name, at, note}}): each lets THIS customer use a family its ISP chain does not offer, but only while
    the customer's own state for that family is Enabled. Nothing else (the ISP, its other customers, the group) is touched by one."""
    try:
        stored = json.loads(getattr(customer, "service_exceptions", None) or "{}")
    except (TypeError, ValueError):
        stored = {}
    return {family: info for family, info in (stored.items() if isinstance(stored, dict) else ()) if family in FAMILIES and isinstance(info, dict)}


def effective_protocols(db, customer, group):
    """What this customer may use: the group's engines inside the ceiling of the customer's OWN ISP chain, then the customer's explicit per-family overrides. Every consumer
    (the customer form, RADIUS admission, the WireGuard and Sanaei engines, the client app) asks this one function."""
    if group is None:
        return set()
    ceiling = reseller_protocols(db, customer.reseller_id)
    return customer_protocols(customer, parse_protocols(group.protocols) & ceiling, ceiling)


def customer_protocols(customer, allowed, ceiling=None):
    """`allowed` is the group's engines inside the ISP ceiling. A legacy narrowing applies first; then each explicit family state: Disabled removes the family, Enabled gives
    the whole family but only as far as the ISP ceiling reaches (an explicit Enabled never exceeds what the ISP itself may offer)."""
    base = set(allowed)
    allowed = set(base)
    if customer.services is not None:
        allowed &= compile_services(json.loads(customer.services))
    if customer.legacy_protocol_ceiling is not None:
        allowed &= parse_protocols(customer.legacy_protocol_ceiling)
    limit = set(ceiling) if ceiling is not None else base
    excepted = set()
    for family in exceptions_of(customer):                              # a scoped, audited exception widens what an explicit Enabled may reach for THIS customer only
        excepted |= FAMILIES[family]
    stored = {}
    try:
        stored = json.loads(customer.service_overrides or "{}")
    except (TypeError, ValueError):
        stored = {}
    for family, state in (stored.items() if isinstance(stored, dict) else ()):
        engines = FAMILIES.get(family)
        if engines is None:
            continue
        if state == "disabled":
            allowed -= engines
        elif state == "enabled":
            allowed = (allowed - engines) | (engines & (limit | excepted))
    return allowed


def entitlement(db, customer, group) -> list[dict]:
    """One row per family: what the group offers, what the ISP allows, the customer's own state, whether the customer is entitled, and the single reason when it is not."""
    ceiling = reseller_protocols(db, customer.reseller_id)
    offered = parse_protocols(group.protocols) if group is not None else set()
    effective = effective_protocols(db, customer, group)
    states = overrides_of(customer)
    excepted = exceptions_of(customer)
    rows = []
    for family, engines in FAMILIES.items():
        state = states.get(family, "inherit")
        entitled = bool(engines & effective)
        if entitled:
            blocker = None
        elif state == "disabled":
            blocker = "disabled_by_override"
        elif state == "enabled" or (engines & offered):
            blocker = "isp_not_authorized"                     # the group or the customer asks for it, the ISP chain does not allow it
        else:
            blocker = "group_excludes"
        rows.append({"id": family, "override": state, "group_offers": bool(engines & offered), "isp_allows": bool(engines & ceiling),
                     "entitled": entitled, "blocker": blocker,
                     "exception": excepted.get(family),                                         # recorded for this customer (None = none)
                     "exception_in_use": bool(family in excepted and state == "enabled" and not engines & ceiling)})
    return rows


def active_families(db, customer, group) -> set[str]:
    effective = effective_protocols(db, customer, group)
    return {family for family, engines in FAMILIES.items() if engines & effective}


def group_families(customer, group) -> set[str]:
    """The families the group offers that this customer has not explicitly turned off: what an Administrator/GOD create or group change asks for."""
    offered = parse_protocols(group.protocols) if group is not None else set()
    off = {family for family, state in overrides_of(customer).items() if state == "disabled"}
    return {family for family, engines in FAMILIES.items() if engines & offered} - off


def keep_families(db, actor, customer, group, families, note) -> list[str]:
    """Item 7 (Owner, 2026-12-14): when the Administrator or a GOD creates, moves or regroups a customer, the customer gets every family in `families` even where its ISP chain
    does not offer it: an explicit Enabled plus an audited exception for THIS customer only. The ISP gains no general permission. Returns the families that needed it."""
    effective = effective_protocols(db, customer, group)
    missing = sorted(f for f in families if f in FAMILIES and not FAMILIES[f] & effective)
    if not missing:
        return []
    ceiling = reseller_protocols(db, customer.reseller_id)
    try:
        stored = json.loads(customer.service_overrides or "{}")
    except (TypeError, ValueError):
        stored = {}
    stored = stored if isinstance(stored, dict) else {}
    held = exceptions_of(customer)
    from ng.timeutil import utcnow
    for family in missing:
        stored[family] = "enabled"
        if not FAMILIES[family] & ceiling:
            held[family] = {"by": actor.id, "by_name": actor.username, "at": utcnow().isoformat(), "note": note}
    customer.service_overrides = json.dumps(stored, sort_keys=True)
    customer.service_exceptions = json.dumps(held, sort_keys=True) if held else None
    return missing


def preview_entitlement(db, reseller_id, group) -> list[dict]:
    """The same answer for a customer that does not exist yet (the create form): this ISP, this group, no override."""
    from ng.models import Customer
    return entitlement(db, Customer(reseller_id=reseller_id, group_id=getattr(group, "id", None)), group)


def set_customer_services(db, customer, group, services, *, accept_family_defaults=False, ceiling_free=False):
    # ceiling_free: the Administrator or a GOD chooses from the whole group, whatever the customer's ISP chain offers (item 7); keep_families then records the exceptions
    allowed = parse_protocols(group.protocols) if ceiling_free and group is not None else group_protocols(db, group, customer.reseller_id)
    wanted = compile_services(services) if services is not None else allowed
    if services is not None and not set(services) <= set(describe(allowed)["services"]):
        raise Denied("service_ceiling")
    customer.services = json.dumps(sorted(set(services))) if services is not None else None
    if accept_family_defaults:
        customer.legacy_protocol_ceiling = None
    return wanted & allowed


def backend_allowed(group, kind, ident):
    if group is None:
        return False
    if kind == "endpoint" and group.proxy_endpoint_id and group.proxy_endpoint_id != ident:
        return False
    if kind == "wireguard":
        return not group.wireguard_group_id or group.wireguard_group_id == ident
    return group.permitted_ras is None or f"{kind}:{ident}" in json.loads(group.permitted_ras)
