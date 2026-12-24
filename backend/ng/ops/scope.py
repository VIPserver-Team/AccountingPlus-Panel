"""Validate the exact inventory a lifecycle job may use before it gets a transport."""
import json
import re

from sqlalchemy import or_, select

from ng.models import Customer, ImportLink, Nas, RadiusSession, RasAssignment, RasEndpoint, WgMember, WgPeer, WgPlacement, WgServer
from ng.sessions.types import HOLDING_STATES

FIELDS = {
    "wireguard_observe": ("router_ids", "peer_ids"),
    "wireguard_reconcile": ("router_ids", "peer_ids"),
    "ras_reconcile": ("panel_ids", "customer_ids"),
    "ras_drift": ("panel_ids",),
    "concurrency_control": ("panel_ids", "customer_ids", "nas_ids", "router_ids", "peer_ids"),
}
IDENT = re.compile(r"[A-Za-z0-9_-]{1,36}")
MAX_TARGETS = 12


def read_scope(row) -> dict:
    try:
        scope = json.loads(row.scope_json or "{}")
    except (TypeError, ValueError):
        return {}
    return scope if isinstance(scope, dict) else {}


def validate_scope(db, job: str, scope: dict) -> tuple[dict, list[tuple[str, str]]]:
    required = FIELDS[job]
    legacy_proxy = job == "concurrency_control" and set(scope) == {"panel_ids", "customer_ids", "nas_ids"}
    if legacy_proxy:
        required = ("panel_ids", "customer_ids", "nas_ids")
    if set(scope) != set(required):
        raise ValueError("execution_scope_required")
    scope = {field: _ids(scope[field]) for field in required}
    customers = scope.get("customer_ids", [])
    if job == "concurrency_control" and not legacy_proxy and any(len(ids) != 1 for ids in scope.values()):
        raise ValueError("execution_scope_concurrency_single_target")
    if customers:
        _exact(db, customers, Customer.id, Customer.archived_at.is_(None))
        imported = select(ImportLink.local_id).where(ImportLink.local_table == "customers", ImportLink.local_id.in_(customers))
        if db.scalar(imported.limit(1)) is not None:
            raise ValueError("execution_scope_imported_customer")
    if "panel_ids" in scope:
        panels = scope["panel_ids"]
        isolated = job == "concurrency_control" and not legacy_proxy
        if isolated:
            _exact(db, panels, RasEndpoint.id, RasEndpoint.kind == "isolated_xray")
        else:
            _exact(db, panels, RasEndpoint.id, RasEndpoint.kind == "sanaei", RasEndpoint.credential_ref.is_not(None))
        if not customers:
            return scope, []
        rows = db.execute(select(RasAssignment.endpoint_id, RasAssignment.customer_id, RasAssignment.inbound_ref,
                                 RasAssignment.policy_state, RasAssignment.provisioning_state).where(
            RasAssignment.endpoint_id.in_(panels), RasAssignment.customer_id.in_(customers),
            RasAssignment.sync_state != "removed")).all()
        if isolated:
            assigned_customers = db.scalars(select(RasAssignment.customer_id).where(
                RasAssignment.endpoint_id == panels[0], RasAssignment.sync_state != "removed")).all()
            if assigned_customers != customers:
                raise ValueError("isolated_xray_ownership_mismatch")
        if (isolated and len(rows) != 1) or any(
                (row.inbound_ref != "isolated" if isolated else not row.inbound_ref)
                or row.policy_state == "excluded"
                or (job == "concurrency_control" and row.provisioning_state != "ready") for row in rows):
            raise ValueError("execution_scope_unsupported_assignment")
        pairs = sorted({(row.endpoint_id, row.customer_id) for row in rows})
        _matches(pairs, panels, customers)
        if "nas_ids" in scope:
            nas = scope["nas_ids"]
            _exact(db, nas, Nas.id, Nas.status == "active")
            sessions = select(RadiusSession.id).where(RadiusSession.customer_id.in_(customers),
                RadiusSession.state.in_(HOLDING_STATES), RadiusSession.nas_id.not_in(nas))
            if db.scalar(sessions.limit(1)) is not None:
                raise ValueError("execution_scope_unselected_nas")
            if legacy_proxy:
                return scope, pairs
            wg_scope = {key: scope[key] for key in FIELDS["wireguard_reconcile"]}
            validate_scope(db, "wireguard_reconcile", wg_scope)
            peer = db.get(WgPeer, scope["peer_ids"][0])
            if peer.customer_id != customers[0]:
                raise ValueError("execution_scope_unbound")
            other_peers = select(WgPeer.id).where(WgPeer.customer_id == customers[0], WgPeer.enabled == 1, WgPeer.id != peer.id)
            other_placements = select(WgPlacement.id).where(WgPlacement.peer_id == peer.id, WgPlacement.server_id != scope["router_ids"][0])
            other_panels = select(RasAssignment.id).where(RasAssignment.customer_id == customers[0],
                RasAssignment.sync_state != "removed", RasAssignment.endpoint_id != panels[0])
            emails = db.scalars(select(RasAssignment.remote_email).where(
                RasAssignment.customer_id == customers[0], RasAssignment.sync_state != "removed",
                RasAssignment.endpoint_id == panels[0])).all()
            username = db.get(Customer, customers[0]).username
            if (any(db.scalar(query.limit(1)) is not None for query in (other_peers, other_placements, other_panels))
                    or len({email or username for email in emails}) != 1):
                raise ValueError("execution_scope_unselected_service")
        return scope, pairs
    routers, peers = scope["router_ids"], scope["peer_ids"]
    writing = job == "wireguard_reconcile"
    server_checks = [WgServer.status != "disabled", WgServer.transport == "api"]
    member_checks = [WgMember.active == 1]
    if writing:
        server_checks.append(WgServer.write_approved_at.is_not(None))
        member_checks.extend((WgMember.routes_approved_at.is_not(None), WgPeer.scoped_router_id == WgPlacement.server_id))
    _exact(db, routers, WgServer.id, *server_checks)
    rows = db.execute(select(WgPlacement.server_id, WgPeer.id, WgPeer.customer_id).join(
        WgPeer, WgPeer.id == WgPlacement.peer_id).join(WgMember,
        (WgMember.group_id == WgPeer.group_id) & (WgMember.server_id == WgPlacement.server_id)).where(
        WgPlacement.server_id.in_(routers), WgPlacement.peer_id.in_(peers),
        or_(WgPeer.scoped_router_id.is_(None), WgPeer.scoped_router_id == WgPlacement.server_id), *member_checks)).all()
    assigned = {row.customer_id for row in rows if row.customer_id is not None}
    if assigned:
        _exact(db, assigned, Customer.id, Customer.archived_at.is_(None))
        imported = select(ImportLink.local_id).where(ImportLink.local_table == "customers", ImportLink.local_id.in_(assigned))
        if db.scalar(imported.limit(1)) is not None:
            raise ValueError("execution_scope_imported_customer")
    pairs = sorted({(row.server_id, row.id) for row in rows})
    _matches(pairs, routers, peers)
    return scope, pairs


def _ids(values) -> list[str]:
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_TARGETS:
        raise ValueError("execution_scope_required")
    if any(not isinstance(value, str) or not IDENT.fullmatch(value) for value in values) or len(values) != len(set(values)):
        raise ValueError("execution_scope_invalid")
    return sorted(values)


def _exact(db, values, column, *conditions) -> None:
    if set(db.scalars(select(column).where(column.in_(values), *conditions))) != set(values):
        raise ValueError("execution_scope_invalid_target")


def _matches(pairs, endpoints, subjects) -> None:
    if {a for a, _ in pairs} != set(endpoints) or {b for _, b in pairs} != set(subjects):
        raise ValueError("execution_scope_unbound")
