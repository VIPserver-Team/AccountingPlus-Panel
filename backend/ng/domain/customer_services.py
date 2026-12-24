"""One customer, three independent services: Classic VPN, WireGuard and Proxy (Sanaei).

The ENTITLEMENT is decided in one place (`ng.business.services.effective_protocols`: the group's engines inside the ceiling of the customer's own ISP chain, then the
customer's explicit per-family state). This module only does two things with it:

* `apply`: write the customer's explicit per-family state (Inherit / Enabled / Disabled), inside the administrator's own authority and the ISP ceiling, and then
* `reconcile`: bring the backends in line with the entitlement through the mechanisms that already exist, never a second engine:
    Classic VPN  RADIUS admission reads the entitlement on every login, so there is nothing remote to change;
    WireGuard    `WireGuardService.add_peer` (one peer per customer and WireGuard group, existing keys kept) and `sync_group` (every router of that group);
    Proxy        `ServerSetupService.provision_customer` (the customer's account on every ready Sanaei panel, the group's tunnel policy kept) and `remove_assignment`.

Retrying never duplicates anything: a peer, a panel account, a customer and a charge each exist at most once, and this module never charges. A failure of one backend is
remembered on the customer (`service_state`) with its exact code, the other services keep what they have, and the same call run again finishes only what is missing.
A disabled service revokes only this customer's own resource of that family; the customer, the other families, shared inbounds, interfaces, groups and tunnels stay.

What a customer's service can SAY (never a bare "pending" without a reason):
    verified             the backend object exists and was read back (Proxy: EVERY engine the customer may use, not just one of them);
    partial              some of a service's backend objects read back and at least one did not: the first failing engine's own code is the reason;
    waiting             queued (`queued`, with the next attempt) or never started (`not_queued`: nothing is scheduled, press Retry);
    provisioning         the worker is on it right now;
    failed               a real error with its code (`failed`) - or `backend_unavailable` when the router / panel did not answer;
    disabled / not_authorized   not entitled (the group or the ISP does not offer it).
"""
import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import timedelta

from sqlalchemy import select

from ng.business.services import (
    CAPABILITIES, FAMILIES, OVERRIDE_STATES, customer_protocols, effective_protocols, entitlement, exceptions_of, overrides_of, own_protocols, preview_entitlement, reseller_protocols,
)
from ng.domain.policy import parse_protocols
from ng.domain import group_catalog
from ng.domain.customer_removal import reason
from ng.domain.rbac import Denied, owner_like
from ng.models import Customer, Group, RasAssignment, RasEndpoint, Reseller, WgGroup, WgPeer, WgPlacement, WgServer
from ng.timeutil import utcnow

ORDER = tuple(c["id"] for c in CAPABILITIES if c["implemented"] and c["id"] in FAMILIES)          # the registry orders the editors: a new family appears the day it is implemented
PROXY_ENGINES = FAMILIES["proxy"]
BACKEND_FAMILY_IDS = ("proxy", "wireguard")                 # the families that have a remote object per customer (Classic VPN is the RADIUS decision itself)
_CODE = re.compile(r"^[a-z][a-z0-9_]{1,47}(:[a-z0-9_]{1,24})?$")
# A failure whose cause is "the backend did not answer" (a router, a panel, a tunnel): worth trying again by itself, and told apart from a real refusal.
UNAVAILABLE = frozenset({"provider_unreachable", "provider_timeout", "router_unreachable", "server_missing", "unreachable", "not_read_back",
                         "ssh_unreachable", "tcp_timeout", "no_panel_ready"})
# A failure only a person can fix (a mapping or an authorization is missing): never retried by itself.
PERMANENT = frozenset({"wireguard_group_missing", "wireguard_group_choice", "protocol_excluded", "isp_not_authorized", "customer_deleting", "customer_missing"})
MAX_AUTO_ATTEMPTS = 5
BACKOFF_SECONDS = (20, 60, 180, 600, 1800)           # the wait before attempt 2, 3, ...: a panel that is busy or restarting gets time to answer


def _tail(code) -> str:
    return str(code or "").split(":")[-1]


def _code(text) -> str:
    text = str(text or "")
    return text if _CODE.match(text) else "failed"


class CustomerServices:
    def __init__(self, sessions, directory, wireguard, setup, ras):
        self.sessions, self.directory, self.wireguard, self.setup, self.ras = sessions, directory, wireguard, setup, ras
        self._guard = threading.Lock()
        self._locks: dict[str, threading.Lock] = {}

    # ------------------------------------------------------------------------------------------------------------ what a form may offer

    def preview(self, actor, reseller_id: str, group_id: str) -> dict:
        """What a NEW customer of this ISP in this group would be entitled to, answered by the same function every engine uses (no customer is created)."""
        self.directory._require(actor, "customers.read")
        with self.sessions() as db:
            reseller = db.get(Reseller, reseller_id)
            group = db.get(Group, group_id)
            if reseller is None or group is None or not self.directory._in_scope(db, actor, reseller_id) or not self.directory._group_visible(db, actor, group_id):
                raise Denied("out_of_scope")
            if not owner_like(actor) and not group_catalog.usable(db, group_id, reseller_id):
                raise ValueError("group_not_allowed")                         # the same rule creation itself applies (the Administrator and GOD pass: BUG-009)
            rows = preview_entitlement(db, reseller_id, group)
            return {"reseller_id": reseller.id, "reseller": reseller.name, "group_id": group.id, "group": group.name,
                    "wireguard_group_id": group.wireguard_group_id, "services": [r["id"] for r in rows if r["entitled"]], "families": rows}

    # ------------------------------------------------------------------------------------------------------------ the editor's view

    def view(self, actor, customer_id: str) -> dict:
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            self.directory._demand_customer(db, actor, customer, "customers.read")
            return self._view(db, actor, customer)

    def _view(self, db, actor, customer) -> dict:
        group = db.get(Group, customer.group_id)
        isp = db.get(Reseller, customer.reseller_id)
        can_edit = self._may_edit(db, actor, customer)
        ceiling = reseller_protocols(db, customer.reseller_id)
        actor_ceiling = self._actor_ceiling(db, actor)
        remembered = _remembered(customer)
        rows = {row["id"]: row for row in entitlement(db, customer, group)}
        peers = db.scalars(select(WgPeer).where(WgPeer.customer_id == customer.id)).all()
        live = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == customer.id, RasAssignment.sync_state != "removed")).all()
        out = []
        god = owner_like(actor)
        for family in ORDER:
            row = rows[family]
            row["can_enable"] = bool(FAMILIES[family] & ceiling) and (actor_ceiling is None or bool(FAMILIES[family] & actor_ceiling))
            row["editable"] = can_edit
            row.update(self._status(db, customer, group, family, row, peers, live, remembered.get(family)))
            # permission, provisioning and availability are three different answers (never one "Active")
            row["permission"] = "allowed" if row["entitled"] else row["blocker"]
            row["provisioning"] = self._provisioning_word(row)
            row["availability"] = self._availability_word(row)
            # an ISP restriction the Owner / a GOD may lift for THIS customer (an audited exception) or for the whole ISP (a separate, previewed decision)
            row["can_grant_exception"] = bool(god and can_edit and not (FAMILIES[family] & ceiling))
            row["can_grant_isp"] = bool(god and not (FAMILIES[family] & ceiling))
            out.append(row)
        return {"customer_id": customer.id, "username": customer.username, "status": customer.status, "group": group.name if group else "",
                "wireguard_group_id": group.wireguard_group_id if group else None,
                "isp": {"id": isp.id, "name": isp.name, "services": sorted(f for f in FAMILIES if FAMILIES[f] & ceiling)} if isp else None,
                "can_edit": can_edit, "can_grant": bool(god), "services": out}

    @staticmethod
    def _provisioning_word(row) -> str:
        """Has a real backend object been created / reconciled? none | waiting | provisioning | provisioned | verified | failed."""
        if not row["entitled"]:
            return "none"
        state = row["state"]
        if row["id"] == "classic_vpn":
            return "verified" if state == "verified" else "none"        # RADIUS reads the entitlement on every login: nothing remote exists to provision
        return {"backend_unavailable": "failed", "pending": "waiting", "entitled": "waiting"}.get(state, state)

    @staticmethod
    def _availability_word(row) -> str:
        """Is the backend reachable according to the checks that exist? ok | unavailable | unknown | n/a."""
        if not row["entitled"]:
            return "n/a"
        if row["state"] == "backend_unavailable":
            return "unavailable"
        return "ok" if row["state"] == "verified" else "unknown"

    def _status(self, db, customer, group, family, row, peers, live, failure) -> dict:
        """entitled | provisioned | verified | pending | failed | disabled | not_authorized, with the backend objects that prove it."""
        targets, state, detail = [], "disabled", row["blocker"] or ""
        if not row["entitled"]:
            state = "not_authorized" if row["blocker"] == "isp_not_authorized" else "disabled"
            if family == "wireguard":
                targets = self._wg_targets(db, peers)
            if family in {"proxy", "ssh"}:
                targets = self._panel_targets(db, live, family)
            return {"state": state, "detail": detail, "targets": targets, "failure": None}
        if family == "classic_vpn":
            state = "verified" if customer.status == "active" else "entitled"
            return {"state": state, "detail": "radius_authorization" if state == "verified" else "customer_not_active", "targets": [{"kind": "group", "name": group.name if group else "", "state": "enabled"}], "failure": None}
        if family == "wireguard":
            targets = self._wg_targets(db, peers)
            if targets and all(t["state"] == "enabled" for t in targets):
                state = "verified"
            elif failure and failure.get("state") == "failed":
                state = "failed"
            elif targets:
                state = "provisioned" if any(t["state"] in ("provisioning", "pending") for t in targets) else "pending"
            else:
                state = "failed" if failure else "pending"
            return self._finish_status(state, failure, targets)
        targets = self._panel_targets(db, live, family)
        wanted = [a for a in live if a.protocol in FAMILIES[family]]
        if family == "ssh" and not wanted:
            return {"state": "waiting", "detail": "ssh_placement_required", "targets": [], "failure": None}
        allowed = effective_protocols(db, customer, group)
        engines = FAMILIES[family] & allowed                                    # the engines this customer may use now: a leftover of an engine switched off does not count
        ready = {a.protocol for a in wanted if a.protocol in engines and a.provisioning_state == "ready"
                 and a.sync_state != "error" and a.policy_state != "excluded"}
        if wanted:                                                           # an entitled engine with no panel account at all is a row of its own, never invisible
            targets += [{"kind": family, "name": "", "protocol": p, "state": "pending", "error": ""} for p in sorted(engines - {a.protocol for a in wanted})]
        if engines and engines <= ready:
            state = "verified"                                              # EVERY allowed engine's account was read back from the panel
        elif ready:
            state = "partial"                                               # some engines read back, at least one did not: never "Verified"
        elif failure and failure.get("state") == "failed":
            state = "failed"
        elif wanted:
            state = "failed" if all(a.provisioning_state == "error" for a in wanted) else "provisioned"
        else:
            state = "failed" if failure else "pending"
        return self._finish_status(state, failure, targets)

    @staticmethod
    def _finish_status(state, failure, targets) -> dict:
        """The honest, explainable name of a service's state (see the module docstring). `pending` is kept only where a reconcile answered "pending" WITH a reason."""
        if state == "verified":
            return {"state": state, "detail": "", "targets": targets, "failure": None}
        remembered = (failure or {}).get("state")
        code = (failure or {}).get("code", "")
        if remembered in ("waiting", "running"):
            return {"state": "waiting" if remembered == "waiting" else "provisioning", "detail": code or "queued", "targets": targets, "failure": failure}
        if not code:                                                   # no recorded failure: the backend objects themselves say what went wrong
            code = next((t["error"] for t in targets if t.get("error")), "")
        if state == "partial":                                         # the engine that failed, not a generic "partial": its own error is the reason
            code = next((t["error"] for t in targets if t.get("error")), code)
        if state == "pending" and not failure and not targets:
            return {"state": "waiting", "detail": "not_queued", "targets": targets, "failure": None}
        if state in ("failed", "pending", "provisioned") and _tail(code) in UNAVAILABLE and state != "provisioned":
            return {"state": "backend_unavailable", "detail": code, "targets": targets, "failure": failure}
        return {"state": state, "detail": code if state in ("failed", "pending", "provisioned", "partial") else "", "targets": targets,
                "failure": failure if state in ("failed", "pending", "partial") else None}

    def _wg_targets(self, db, peers) -> list[dict]:
        out = []
        for peer in peers:
            group = db.get(WgGroup, peer.group_id)
            for place in db.scalars(select(WgPlacement).where(WgPlacement.peer_id == peer.id)).all():
                server = db.get(WgServer, place.server_id)
                out.append({"kind": "wireguard", "group": group.name if group else "", "name": server.name if server else "", "state": place.actual_state,
                            "error": _code(place.last_error) if place.last_error else "", "last_sync": place.observed_at.isoformat() if place.observed_at else ""})
            if not db.scalars(select(WgPlacement.id).where(WgPlacement.peer_id == peer.id)).all():
                out.append({"kind": "wireguard", "group": group.name if group else "", "name": "", "state": "pending", "error": ""})
        return out

    def _panel_targets(self, db, live, family) -> list[dict]:
        out = []
        for item in live:
            if item.protocol not in FAMILIES[family]:
                continue
            endpoint = db.get(RasEndpoint, item.endpoint_id)
            out.append({"kind": family, "name": endpoint.name if endpoint else "", "protocol": item.protocol,
                        "state": "excluded" if item.policy_state == "excluded" else
                        "enabled" if item.provisioning_state == "ready" else (item.provisioning_state or "pending"),
                        "error": _code(item.last_error) if item.last_error else "", "last_sync": item.last_readback.isoformat() if item.last_readback else ""})
        return out

    # ------------------------------------------------------------------------------------------------------------ authority

    def _may_edit(self, db, actor, customer) -> bool:
        try:
            self.directory._demand_customer(db, actor, customer, "customers.services")
            return True
        except Denied:
            return False

    @staticmethod
    def _actor_ceiling(db, actor):
        """None for the Owner and a GOD (their authority is the ISP ceiling itself); otherwise the families the administrator's own ISP chain can offer."""
        if owner_like(actor):
            return None
        return reseller_protocols(db, getattr(actor, "reseller_id", None))

    # ------------------------------------------------------------------------------------------------------------ change the explicit states

    def apply(self, actor, customer_id: str, changes: dict, wireguard_group_id: str | None = None, exceptions=None, revoke_exceptions=None, note: str = "") -> dict:
        exceptions, revoke_exceptions = list(dict.fromkeys(exceptions or [])), list(dict.fromkeys(revoke_exceptions or []))
        if not isinstance(changes, dict) or any(f not in FAMILIES or s not in OVERRIDE_STATES for f, s in changes.items()) or any(f not in FAMILIES for f in exceptions + revoke_exceptions):
            raise ValueError("services_invalid")
        if (exceptions or revoke_exceptions) and not owner_like(actor):
            raise Denied("owner_only")                                      # lifting an ISP restriction for one customer is the Owner's / a GOD's decision, from the acting administrator's own role
        if set(exceptions) & set(revoke_exceptions):
            raise ValueError("services_invalid")
        self._owner_choice(actor, wireguard_group_id)
        with self._lock(customer_id):
            with self.sessions() as db:
                customer = db.get(Customer, customer_id)
                self.directory._demand_customer(db, actor, customer, "customers.services")
                if customer.status == "deleting":
                    raise ValueError("customer_deleting")
                ceiling = reseller_protocols(db, customer.reseller_id)
                actor_ceiling = self._actor_ceiling(db, actor)
                held = exceptions_of(customer)
                for family in exceptions:
                    if FAMILIES[family] & ceiling:
                        raise ValueError("exception_not_needed")           # the ISP already offers it: nothing to lift
                    if changes.get(family) != "enabled" and overrides_of(customer).get(family) != "enabled":
                        raise ValueError("exception_needs_enabled")        # an exception only widens an explicit Enabled: the administrator says both, in the same save
                for family, state in changes.items():
                    if state != "enabled":
                        continue
                    if not FAMILIES[family] & ceiling and family not in exceptions and family not in held:
                        raise ValueError("isp_not_authorized")              # the ISP chain does not offer it and no exception was granted for THIS customer
                    if actor_ceiling is not None and not FAMILIES[family] & actor_ceiling:
                        raise Denied("service_ceiling")
                if exceptions or revoke_exceptions:
                    stored = dict(held)
                    for family in exceptions:
                        stored[family] = {"by": actor.id, "by_name": actor.username, "at": utcnow().isoformat(), "note": str(note or "")[:200]}
                        self.directory._audit(db, actor.id, "customer.service_exception.grant", "customer", customer.id,
                                              {"family": family, "username": customer.username, "isp": customer.reseller_id, "note": str(note or "")[:200]})
                    for family in revoke_exceptions:
                        if stored.pop(family, None) is not None:
                            self.directory._audit(db, actor.id, "customer.service_exception.revoke", "customer", customer.id, {"family": family, "username": customer.username})
                    customer.service_exceptions = json.dumps(stored) if stored else None
                    db.commit()
                before = overrides_of(customer)
                states = dict(before)                                      # a legacy `services` list is carried over as the same Disabled states
                for family, state in changes.items():
                    if state == "inherit":
                        states.pop(family, None)
                    else:
                        states[family] = state
                if states != _stored(customer) or customer.services is not None:
                    customer.services = None
                    customer.service_overrides = json.dumps({f: states[f] for f in ORDER if f in states}) if states else None
                    self.directory._audit(db, actor.id, "customer.services.update", "customer", customer.id,
                                          {"changes": changes, "overrides": states, "username": customer.username})
                    db.commit()
        results = self._reconcile(actor, customer_id, (set(changes) | set(exceptions) | set(revoke_exceptions)) or None, wireguard_group_id)
        return {**self.view(actor, customer_id), "results": results}

    # ------------------------------------------------------------------------------------------------------------ an ISP restriction, lifted for the WHOLE ISP (a separate decision)

    @staticmethod
    def _owner_only_isp(actor) -> None:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")

    def isp_grant_preview(self, actor, reseller_id: str, family: str) -> dict:
        """What allowing a service family for a WHOLE ISP (and the ISPs below it) would change: the customers that would become entitled, by ISP and group. Writes nothing and
        provisions nothing: entitlement and provisioning are separate steps."""
        self._owner_only_isp(actor)
        if family not in FAMILIES:
            raise ValueError("services_invalid")
        with self.sessions() as db:
            isp = db.get(Reseller, reseller_id)
            if isp is None:
                raise ValueError("reseller_missing")
            engines = FAMILIES[family]
            parent_blocks = None
            node = db.get(Reseller, isp.parent_id) if isp.parent_id else None
            while node is not None:
                if not engines <= own_protocols(node):
                    parent_blocks = {"id": node.id, "name": node.name}
                    break
                node = db.get(Reseller, node.parent_id) if node.parent_id else None
            already = bool(engines & own_protocols(isp))
            affected = self._isp_effect(db, isp, family)
            return {"isp": {"id": isp.id, "name": isp.name}, "family": family, "already_allowed": already, "blocked_by_ancestor": parent_blocks,
                    "customers_in_branch": affected["total"], "would_become_entitled": affected["gain"], "by_isp": affected["by_isp"], "by_group": affected["by_group"],
                    "explicit_overrides_kept": affected["kept"], "provisioning_runs_now": False}

    def _isp_effect(self, db, isp, family) -> dict:
        from ng.business.services import group_protocols
        engines = FAMILIES[family]
        ids, frontier = {isp.id}, [isp.id]
        while frontier:
            kids = db.scalars(select(Reseller.id).where(Reseller.parent_id.in_(frontier))).all()
            frontier = [k for k in kids if k not in ids]
            ids.update(frontier)
        isps = {r.id: r for r in db.scalars(select(Reseller).where(Reseller.id.in_(ids))).all()}
        groups = {g.id: g for g in db.scalars(select(Group)).all()}
        cache: dict = {}

        def chain(rid, widened):
            key = (rid, widened)
            if key not in cache:
                allowed, seen, node = set().union(*FAMILIES.values()), set(), rid
                while node and node not in seen:
                    seen.add(node)
                    row = isps.get(node) or db.get(Reseller, node)
                    if row is None or row.status != "active":
                        allowed = set()
                        break
                    own = own_protocols(row)
                    allowed &= (own | engines) if (widened and node == isp.id) else own
                    node = row.parent_id
                cache[key] = allowed
            return cache[key]

        total = gain = kept = 0
        by_isp, by_group = {}, {}
        for customer in db.scalars(select(Customer).where(Customer.reseller_id.in_(ids), Customer.status.notin_(("archived", "deleting")))).all():
            total += 1
            group = groups.get(customer.group_id)
            if group is None:
                continue
            offered = parse_protocols(group.protocols)
            before = customer_protocols(customer, offered & chain(customer.reseller_id, False), chain(customer.reseller_id, False))
            after = customer_protocols(customer, offered & chain(customer.reseller_id, True), chain(customer.reseller_id, True))
            if not engines & before and engines & after:
                gain += 1
                by_isp[isps[customer.reseller_id].name] = by_isp.get(isps[customer.reseller_id].name, 0) + 1
                by_group[group.name] = by_group.get(group.name, 0) + 1
            if family in overrides_of(customer):
                kept += 1
        return {"total": total, "gain": gain, "kept": kept, "by_isp": by_isp, "by_group": by_group}

    def isp_grant(self, actor, reseller_id: str, family: str, confirm: bool) -> dict:
        """Allow a service family for the whole ISP. A separate confirmation after the preview; only entitlement changes (nothing is provisioned here, no customer's explicit state, quota or
        password is touched, and the ISP's other settings stay)."""
        self._owner_only_isp(actor)
        if not confirm:
            raise ValueError("confirm_required")
        preview = self.isp_grant_preview(actor, reseller_id, family)
        if preview["already_allowed"]:
            raise ValueError("exception_not_needed")
        if preview["blocked_by_ancestor"]:
            raise Denied("protocol_ceiling")                                   # a parent ISP does not offer it: allow it there first
        with self.sessions() as db:
            isp = db.get(Reseller, reseller_id)
            wanted = sorted(parse_protocols(isp.allowed_protocols) | FAMILIES[family])
        self.directory.update_reseller(actor, reseller_id, allow_protocols=wanted)
        with self.sessions() as db:
            self.directory._audit(db, actor.id, "isp.service.grant", "reseller", reseller_id, {"family": family, "would_become_entitled": preview["would_become_entitled"]})
            db.commit()
        return {**self.isp_grant_preview(actor, reseller_id, family), "granted": True}

    # ------------------------------------------------------------------------------------------------------------ a group's default services: what a change would do

    def group_services_preview(self, actor, group_id: str, services: list[str]) -> dict:
        """What changing a group's default services would do to its members, per family: customers that follow the group and would gain or lose it, customers whose own explicit state
        keeps winning, customers the ISP ceiling still blocks, and how many would need provisioning. Reads only."""
        self.directory._require(actor, "groups.read")
        if not isinstance(services, (list, tuple)) or any(f not in FAMILIES for f in services):
            raise ValueError("services_invalid")
        wanted = set().union(*(FAMILIES[f] for f in services)) if services else set()
        with self.sessions() as db:
            group = db.get(Group, group_id)
            if group is None or not self.directory._group_visible(db, actor, group.id):
                raise Denied("out_of_scope")
            peers = set(db.scalars(select(WgPeer.customer_id)).all())
            live = {}
            for a in db.scalars(select(RasAssignment).where(RasAssignment.sync_state != "removed")).all():
                live.setdefault(a.customer_id, set()).add(a.protocol)
            current = parse_protocols(group.protocols)
            rows = {f: {"family": f, "now": bool(FAMILIES[f] & current), "wanted": f in services, "gain": 0, "lose": 0, "override_kept": 0, "isp_blocked": 0, "needs_provisioning": 0, "sample": [],
                        "entitled_after": 0, "already_provisioned": 0, "queue_size": 0, "backend": self._backend_ready(db, group, f)} for f in FAMILIES}
            members = db.scalars(select(Customer).where(Customer.group_id == group.id, Customer.status.notin_(("archived", "deleting")))).all()
            for customer in members:
                ceiling = reseller_protocols(db, customer.reseller_id)
                for family, engines in FAMILIES.items():
                    row = rows[family]
                    after_set = customer_protocols(customer, wanted & ceiling, ceiling)
                    if (family in services) and not (engines & ceiling):
                        row["isp_blocked"] += 1
                    if engines & after_set:                                     # entitled after the change, by the group or by the customer's own state
                        row["entitled_after"] += 1
                        if family in BACKEND_FAMILY_IDS:
                            mine = engines & after_set
                            have = (customer.id in peers) if family == "wireguard" else mine <= live.get(customer.id, set())
                            row["already_provisioned" if have else "queue_size"] += 1
                    if family in overrides_of(customer):
                        row["override_kept"] += 1
                        continue
                    before = bool(engines & customer_protocols(customer, current & ceiling, ceiling))
                    after = bool(engines & after_set)
                    if after and not before:
                        row["gain"] += 1
                        have = (customer.id in peers) if family == "wireguard" else bool(live.get(customer.id, set()) & engines) if family == "proxy" else True
                        if not have:
                            row["needs_provisioning"] += 1
                        if len(row["sample"]) < 8:
                            row["sample"].append(customer.username)
                    elif before and not after:
                        row["lose"] += 1
            return {"group": {"id": group.id, "name": group.name}, "members": len(members), "families": [rows[f] for f in ORDER],
                    "provisioning_runs_now": False, "note": "group_change_never_provisions"}

    @staticmethod
    def _backend_ready(db, group, family) -> dict:
        """Can a backend serve this family at all right now? (a Sanaei panel that is configured; a WireGuard group the group maps to). Not a health probe: it names what is missing."""
        if family == "proxy":
            rows = db.scalars(select(RasEndpoint).where(RasEndpoint.kind == "sanaei")).all()
            if group is not None and group.proxy_endpoint_id:
                rows = [r for r in rows if r.id == group.proxy_endpoint_id]
            usable = [r for r in rows if r.credential_ref]
            return {"ready": bool(usable), "reason": "" if usable else "no_panel_ready", "servers": [r.name for r in usable]}
        if family == "wireguard":
            target, missing = CustomerServices._wg_target(db, group, None, [])
            return {"ready": target is not None, "reason": "" if target is not None else (missing or "wireguard_group_missing"), "servers": []}
        return {"ready": True, "reason": "", "servers": []}

    # ------------------------------------------------------------------------------------------------------------ bring the backends in line

    def retry(self, actor, customer_id: str, family: str | None = None, wireguard_group_id: str | None = None) -> dict:
        """The retry (and the create form's follow-up): reconcile the entitlement the customer ALREADY has. It changes no entitlement, so creating customers or editing them
        is enough to ask for it."""
        if family is not None and family not in FAMILIES:
            raise ValueError("services_invalid")
        self._owner_choice(actor, wireguard_group_id)
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            if customer is None or not self.directory._customer_visible(db, actor, customer):
                raise Denied("out_of_scope")
            access = self.directory._access(db, actor)
            if access.restricted_users and customer.owner_admin_id != actor.id:
                raise Denied("out_of_scope")
            if not any(access.allows(p) for p in ("customers.services", "customers.edit", "customers.create")):
                raise Denied("permission")
        if family == "ssh":
            return self._retry_ssh(actor, customer_id)
        if family:
            wanted = {family}
        else:                                                              # "Retry" without a family finishes only what is missing or failed: a verified service is not touched
            wanted = {row["id"] for row in self.view(actor, customer_id)["services"] if not (row["id"] != "classic_vpn" and row["entitled"] and row["state"] == "verified")}
        results = self._reconcile(actor, customer_id, wanted, wireguard_group_id)
        return {**self.view(actor, customer_id), "results": results}

    def _retry_ssh(self, actor, customer_id):
        self.directory._require(actor, "ras.read")
        self.directory._require(actor, "customers.edit")
        with self.sessions() as db:
            endpoints = db.scalars(select(RasAssignment.endpoint_id).join(
                RasEndpoint, RasEndpoint.id == RasAssignment.endpoint_id).where(
                RasAssignment.customer_id == customer_id, RasAssignment.protocol == "ssh",
                RasAssignment.sync_state != "removed", RasEndpoint.kind == "shahan")).all()
        reports = [self.ras.sync_endpoint(actor, endpoint, customer_id) for endpoint in endpoints]
        results = []
        for report in reports:
            items = report.get("results") or []
            if not report["ok"] or not items:
                results.append({"family": "ssh", "ok": False, "state": "failed", "code": report["detail"]})
            else:
                for item in items:
                    ok = item["detail"] != "protocol_excluded"
                    results.append({"family": "ssh", "ok": ok, "state": "verified" if ok else "disabled",
                                    "code": "" if ok else item["detail"]})
        if not results:
            results.append({"family": "ssh", "ok": False, "state": "waiting", "code": "ssh_placement_required"})
        return {**self.view(actor, customer_id), "results": results}

    def retry_batch(self, actor, batch_id: str) -> dict:
        """Retry Failed Provisioning for one creation batch. The batch must be one the caller may see; every customer is checked with the one-customer rule; what is queued is
        the same mark a person's Retry makes (missing or failed families only, no back-off wait)."""
        from ng.batches.service import BatchHistory
        from ng.models import CreationMember
        with self.sessions() as db:
            history = BatchHistory(self.sessions, self.directory)
            if db.scalar(history._query(db, actor, {"batch_id": batch_id})) is None:
                raise Denied("out_of_scope")
            ids = list(db.scalars(select(CreationMember.customer_id).where(CreationMember.batch_id == batch_id)).all())
            allowed, denied = [], 0
            access = self.directory._access(db, actor)
            may = any(access.allows(p) for p in ("customers.services", "customers.edit", "customers.create"))
            for ident in ids:
                customer = db.get(Customer, ident)
                if customer is None or not may or not self.directory._customer_visible(db, actor, customer) or (access.restricted_users and customer.owner_admin_id != actor.id):
                    denied += 1 if customer is not None else 0
                    continue
                allowed.append(ident)
        if not may:
            raise Denied("permission")
        queued = self.queue.request(allowed) if self.queue is not None else 0
        return {"batch_id": batch_id, "customers": len(ids), "queued": queued, "skipped": len(allowed) - queued, "denied": denied}

    queue = None                                                           # the Provisioning worker (set by the application)

    @staticmethod
    def _owner_choice(actor, wireguard_group_id) -> None:
        """Picking a WireGuard group by hand (when the customer's group names none) is infrastructure placement: the Owner's or a GOD's decision."""
        if wireguard_group_id and not owner_like(actor):
            raise Denied("owner_only")

    def _lock(self, customer_id):
        with self._guard:
            return self._locks.setdefault(customer_id, threading.Lock())

    parallel_families = None          # item 19: None = the service families of a chunk run side by side on PostgreSQL (production); a test may force True/False

    def _lanes_ok(self) -> bool:
        if self.parallel_families is not None:
            return bool(self.parallel_families)
        try:
            with self.sessions() as db:
                return db.get_bind().dialect.name == "postgresql"
        except Exception:                                                     # noqa: BLE001 - unknown: stay sequential
            return False

    def _reconcile(self, actor, customer_id: str, families, wg_choice=None, auto: bool = False, defer: dict | None = None, lane: bool = False) -> list[dict]:
        """One customer, every wanted family, one after the other (a failure of one never stops the others). `auto`: the background worker's attempt (a failure that may
        pass is queued again with a back-off instead of being reported as failed). `defer`: collect the WireGuard groups to sync once for a whole chunk of customers.
        `lane`: one family of a chunk run beside the others (item 19): only that family's lock is held, and the caller writes the one audit row."""
        system = self.setup._system_actor()
        results = []
        wanted = [f for f in ("classic_vpn", *BACKEND_FAMILY_IDS) if families is None or f in families]
        with ExitStack() as held:
            for key in ([] if lane else [customer_id]) + [(customer_id, f) for f in wanted]:        # always the same order: never a deadlock between a lane and a full reconcile
                held.enter_context(self._lock(key))
            with self.sessions() as db:
                customer = db.get(Customer, customer_id)
                if customer is None:
                    raise ValueError("customer_missing")
                if customer.status == "deleting":
                    raise ValueError("customer_deleting")
            for family in ("classic_vpn", *BACKEND_FAMILY_IDS):
                if families is not None and family not in families:
                    continue
                try:
                    result = {"classic_vpn": self._classic, "proxy": self._proxy, "wireguard": self._wireguard}[family](system, customer_id, wg_choice, *([defer] if family == "wireguard" else []))
                except (ValueError, OSError, TimeoutError, Denied) as exc:
                    result = {"ok": False, "state": "failed", "code": reason(exc) if not isinstance(exc, Denied) else "permission"}
                except Exception as exc:                                    # noqa: BLE001 - one backend never stops the others
                    result = {"ok": False, "state": "failed", "code": reason(exc)}
                result["family"] = family
                if not result.get("deferred"):
                    self._remember(customer_id, family, result, auto)
                results.append(result)
            if not lane and not any(r.get("deferred") for r in results):
                self._audit_reconcile(actor, customer_id, results)
        return results

    def _audit_reconcile(self, actor, customer_id: str, results: list[dict]) -> None:
        with self.sessions() as db:
            self.directory._audit(db, getattr(actor, "id", None), "customer.services.reconcile", "customer", customer_id, {
                "results": [{"family": r["family"], "ok": r["ok"], "state": r["state"], "code": r.get("code", ""), "changed": r.get("changed", [])} for r in results]})
            db.commit()

    def reconcile_many(self, actor, customer_ids: list[str], families=None, auto: bool = False) -> dict:
        """A chunk of customers (a bulk create's, a repair's, a protocol added to existing customers). Item 19: each service family is its own lane, so WireGuard and the
        Sanaei panels work at the same time instead of one waiting for the other (at most one thread per family, each with its own per-customer lock; one family's failure
        never stops another). Every WireGuard group is still synced to its routers once per chunk. One audit row per customer, as before."""
        wanted = [f for f in ("classic_vpn", *BACKEND_FAMILY_IDS) if families is None or f in families]
        if len(wanted) < 2 or not self._lanes_ok():
            return self._reconcile_chunk(actor, customer_ids, families, auto)
        per: dict[str, dict] = {}
        with ThreadPoolExecutor(max_workers=len(wanted), thread_name_prefix="provision-lane") as pool:
            lanes = {family: pool.submit(self._reconcile_chunk, actor, customer_ids, {family}, auto, True) for family in wanted}
            for family, future in lanes.items():
                try:
                    per[family] = future.result()
                except Exception as exc:                                     # noqa: BLE001 - a lane that blows up is reported for its own family only
                    per[family] = {customer_id: [{"family": family, "ok": False, "state": "failed", "code": reason(exc)}] for customer_id in customer_ids}
        done = {customer_id: [r for family in wanted for r in per[family].get(customer_id, [])] for customer_id in customer_ids}
        for customer_id, results in done.items():
            if results and not any(r.get("deferred") for r in results):
                self._audit_reconcile(actor, customer_id, results)
        return done

    def _reconcile_chunk(self, actor, customer_ids: list[str], families=None, auto: bool = False, lane: bool = False) -> dict:
        from ng.ras import sanaei_operation
        with sanaei_operation.operation():                    # item 20: one panel session and inventory for the whole chunk (every write is still read back)
            return self._reconcile_chunk_in(actor, customer_ids, families, auto, lane)

    def _reconcile_chunk_in(self, actor, customer_ids: list[str], families=None, auto: bool = False, lane: bool = False) -> dict:
        defer: dict[str, set[str]] = {}
        done: dict[str, list[dict]] = {}
        for customer_id in customer_ids:
            try:
                done[customer_id] = self._reconcile(actor, customer_id, families, None, auto, defer, lane)
            except (ValueError, Denied) as exc:                              # a customer that is gone or being deleted: nothing to do, the rest continue
                done[customer_id] = [{"family": next(iter(families)) if lane else "proxy", "ok": False, "state": "failed",
                                      "code": reason(exc) if not isinstance(exc, Denied) else "permission"}]
        system = self.setup._system_actor()
        for group_id, members in defer.items():
            problems = []
            try:
                report = self.wireguard.sync_group(system, group_id)
                problems = [_code(srv.get("error")) for srv in report.get("servers", []) if not srv.get("ok", True)]
            except (ValueError, OSError, TimeoutError) as exc:
                problems = [reason(exc)]
            for customer_id in sorted(members):
                for index, result in enumerate(done.get(customer_id, [])):
                    if result.get("deferred") and result["family"] == "wireguard":
                        final = self._wg_verdict(customer_id, problems, result.get("changed", []))
                        final["family"] = "wireguard"
                        self._remember(customer_id, "wireguard", final, auto)
                        done[customer_id][index] = final
                if not lane and not any(r.get("deferred") for r in done.get(customer_id, [])):
                    self._audit_reconcile(actor, customer_id, done[customer_id])
        return done

    def _remember(self, customer_id: str, family: str, result: dict, auto: bool = False) -> None:
        """Keep a failure (or a wait) on the customer, with its exact code, the number of attempts and, for a failure that may pass by itself, when the worker tries again."""
        with self._lock((customer_id, "state")), self.sessions() as db:          # lanes of one customer write the same field: one at a time (item 19)
            customer = db.get(Customer, customer_id)
            if customer is None:
                return
            memory = _remembered(customer)
            if result["ok"]:
                memory.pop(family, None)
            else:
                before = memory.get(family) or {}
                attempts = int(before.get("attempts") or 0) + 1
                code = result.get("code", "")
                entry = {"state": "failed" if result["state"] == "failed" else "pending", "code": code, "at": utcnow().isoformat(), "attempts": attempts}
                if auto and _tail(code) not in PERMANENT and attempts < MAX_AUTO_ATTEMPTS:
                    entry["state"] = "waiting"                              # try again by itself, later; the code says why it did not work this time
                    entry["next_at"] = (utcnow() + timedelta(seconds=BACKOFF_SECONDS[min(attempts - 1, len(BACKOFF_SECONDS) - 1)])).isoformat()
                memory[family] = entry
            customer.service_state = json.dumps(memory) if memory else None
            db.commit()

    def state_of(self, customer_id: str, family: str) -> str:
        """The current state name of one family (verified | waiting | provisioning | failed | backend_unavailable | pending | provisioned | disabled | ...)."""
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            if customer is None:
                return "disabled"
            group = db.get(Group, customer.group_id)
            row = {r["id"]: r for r in entitlement(db, customer, group)}[family]
            peers = db.scalars(select(WgPeer).where(WgPeer.customer_id == customer.id)).all()
            live = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == customer.id, RasAssignment.sync_state != "removed")).all()
            return self._status(db, customer, group, family, row, peers, live, _remembered(customer).get(family))["state"]

    # -- the queue's marks: waiting (queued) and running (the worker is on it)

    def mark(self, customer_id: str, families, state: str, code: str = "queued", force: bool = False) -> list[str]:
        return mark_families(self.sessions, customer_id, families, state, code, force)

    # -- Classic VPN: the RADIUS decision IS the provisioning

    def _classic(self, system, customer_id, wg_choice) -> dict:
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            group = db.get(Group, customer.group_id)
            entitled = bool(FAMILIES["classic_vpn"] & effective_protocols(db, customer, group))
        return {"ok": True, "state": "verified" if entitled else "disabled", "changed": []}

    # -- Proxy (Sanaei): the existing per-customer convergence, then only this customer's leftovers of a family that is off

    def _proxy(self, system, customer_id, wg_choice) -> dict:
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            group = db.get(Group, customer.group_id)
            entitled = FAMILIES["proxy"] & effective_protocols(db, customer, group)
        report = self.setup.provision_customer(system, customer_id)
        servers = report.get("servers") or []
        changed = sorted({f"{s['endpoint']}:{p}" for s in servers for p in (s.get("added") or []) + (s.get("moved") or [])}
                         | {f"-{s['endpoint']}:{p}" for s in servers for p in (s.get("removed") or [])})
        if not entitled:
            swept = self._sweep_proxy(system, customer_id)
            return {"ok": True, "state": "disabled", "changed": changed + swept}
        errors = [e for s in servers for e in (s.get("errors") or [])]
        if errors:
            return {"ok": False, "state": "failed", "code": _code(errors[0]), "changed": changed}
        with self.sessions() as db:
            held = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == customer_id, RasAssignment.sync_state != "removed",
                                                          RasAssignment.protocol.in_(sorted(entitled)))).all()
            states = [(a.provisioning_state == "ready" and a.sync_state != "error") for a in held]
        if not any(states):
            return {"ok": False, "state": "pending", "code": "no_panel_ready", "changed": changed}
        if not all(states):                                                   # some engines read back, one did not: never "verified" from the first one alone
            return {"ok": False, "state": "pending", "code": "not_read_back", "changed": changed}
        return {"ok": True, "state": "verified", "changed": changed}

    def _sweep_proxy(self, system, customer_id) -> list[str]:
        """The customer's own panel accounts of a family that is now off, on any panel (found by assignment, removed only while they carry this customer's marker)."""
        swept = []
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            group = db.get(Group, customer.group_id)
            allowed = effective_protocols(db, customer, group)
            leftovers = [(a.endpoint_id, a.id, a.protocol) for a in db.scalars(select(RasAssignment).where(
                RasAssignment.customer_id == customer_id, RasAssignment.sync_state != "removed", RasAssignment.protocol.in_(sorted(PROXY_ENGINES)))).all()
                if a.protocol not in allowed]
        for endpoint_id, assignment_id, protocol in leftovers:
            self.ras.remove_assignment(system, endpoint_id, assignment_id)
            swept.append(f"-{endpoint_id[:8]}:{protocol}")
        return swept

    # -- WireGuard: one peer per customer and WireGuard group, its keys kept; routers follow through the existing sync

    def _wireguard(self, system, customer_id, wg_choice, defer: dict | None = None) -> dict:
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            group = db.get(Group, customer.group_id)
            entitled = "wireguard" in effective_protocols(db, customer, group)
            username = customer.username
            peers = [(p.id, p.group_id, bool(p.enabled)) for p in db.scalars(select(WgPeer).where(WgPeer.customer_id == customer_id)).all()]
            target, missing = self._wg_target(db, group, wg_choice, [gid for _id, gid, _e in peers])
        changed, groups = [], set()
        if not entitled:
            with self.sessions() as db:
                for peer in db.scalars(select(WgPeer).where(WgPeer.customer_id == customer_id)).all():
                    if peer.policy_state != "excluded":
                        peer.policy_state = "excluded"                      # keys and address stay; the routers stop carrying it at the next sync
                        changed.append("excluded")
                    groups.add(peer.group_id)
                db.commit()
            return self._wg_finish(system, customer_id, groups, False, changed, defer)
        if target is None:
            return {"ok": False, "state": "pending", "code": missing, "changed": []}
        mine = next(((pid, gid, enabled) for pid, gid, enabled in peers if gid == target), None)
        if mine is None:
            self.wireguard.add_peer(system, target, username, customer_id, None, sync=defer is None)   # creates the peer once (keys, address, placements); syncs every router unless a chunk syncs once
            changed.append("peer_created")
            groups.add(target)
        else:
            with self.sessions() as db:
                peer = db.get(WgPeer, mine[0])
                if peer.policy_state == "excluded":
                    peer.policy_state = ""                                   # entitled again: the SAME peer, key and address come back
                    changed.append("peer_restored")
                db.commit()
            groups.add(target)
        return self._wg_finish(system, customer_id, groups, True, changed, defer)

    def _wg_finish(self, system, customer_id, groups, entitled, changed, defer: dict | None = None) -> dict:
        if defer is not None and groups:                                   # a chunk: the group is synced once after every customer has its peer
            for group_id in groups:
                defer.setdefault(group_id, set()).add(customer_id)
            return {"ok": False, "state": "provisioning", "changed": changed, "deferred": True}
        problems = []
        for group_id in sorted(groups):
            report = self.wireguard.sync_group(system, group_id)
            problems += [_code(s.get("error")) for s in report.get("servers", []) if not s.get("ok", True)]
        return self._wg_verdict(customer_id, problems, changed, entitled)

    def _wg_verdict(self, customer_id, problems, changed, entitled: bool | None = None) -> dict:
        """After the routers were synced: did every placement of this customer's peers read back as enabled?"""
        if problems:
            return {"ok": False, "state": "failed", "code": problems[0], "changed": changed}
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            if entitled is None:
                entitled = "wireguard" in effective_protocols(db, customer, db.get(Group, customer.group_id))
            states = [p.actual_state for peer in db.scalars(select(WgPeer).where(WgPeer.customer_id == customer_id)).all()
                      for p in db.scalars(select(WgPlacement).where(WgPlacement.peer_id == peer.id)).all()]
        if not entitled:
            return {"ok": True, "state": "disabled", "changed": changed}
        verified = bool(states) and all(s == "enabled" for s in states)
        return {"ok": verified, "state": "verified" if verified else "provisioned", "changed": changed,
                **({} if verified else {"code": "not_read_back"})}

    @staticmethod
    def _wg_target(db, group, choice, existing):
        """Which WireGuard group this customer's peer belongs to: the group's own mapping, else the customer's existing peer, else the only WireGuard group there is."""
        known = {row.id for row in db.scalars(select(WgGroup)).all()}
        if choice:
            if choice not in known:
                return None, "wireguard_group_missing"
            if group is not None and group.wireguard_group_id and group.wireguard_group_id != choice:
                raise ValueError("protocol_excluded")                       # the group's own mapping is not overridden by a form
            return choice, ""
        if group is not None and group.wireguard_group_id:
            return (group.wireguard_group_id, "") if group.wireguard_group_id in known else (None, "wireguard_group_missing")
        usable = [gid for gid in existing if gid in known]
        if usable:
            return usable[0], ""
        if len(known) == 1:
            return next(iter(known)), ""
        return None, ("wireguard_group_missing" if not known else "wireguard_group_choice")


def _stored(customer) -> dict:
    try:
        raw = json.loads(customer.service_overrides or "{}")
    except (TypeError, ValueError):
        return {}
    return {f: s for f, s in raw.items() if f in FAMILIES and s in ("enabled", "disabled")} if isinstance(raw, dict) else {}


def _remembered(customer) -> dict:
    try:
        raw = json.loads(customer.service_state or "{}")
    except (TypeError, ValueError):
        return {}
    return {f: v for f, v in raw.items() if f in FAMILIES and isinstance(v, dict)} if isinstance(raw, dict) else {}


def mark_families(sessions, customer_id: str, families, state: str, code: str = "queued", force: bool = False) -> list[str]:
    """Set a family's mark to `waiting` (queued) or `running` (the worker is on it) on the customer's own record (`service_state`, durable). A family that is already queued or
    running is left alone unless `force` (a person pressed Retry: try now, whatever the back-off said). Returns the families that were marked. Needs only the database, so the
    Telegram process can queue a customer it created for the API's worker."""
    marked = []
    with sessions() as db:
        customer = db.get(Customer, customer_id)
        if customer is None or customer.status in ("deleting", "archived"):
            return []
        memory = _remembered(customer)
        now = utcnow().isoformat()
        for family in families:
            before = memory.get(family) or {}
            if state == "waiting" and before.get("state") in ("waiting", "running") and not force:
                continue
            entry = {"state": state, "code": code if state == "waiting" else before.get("code", ""), "at": now, "attempts": 0 if force else int(before.get("attempts") or 0)}
            if state == "running" and before.get("next_at"):
                entry["next_at"] = before["next_at"]                     # kept, so a worker that dies mid-way still honours the back-off
            memory[family] = entry
            marked.append(family)
        if marked:
            customer.service_state = json.dumps(memory)
            db.commit()
    return marked
