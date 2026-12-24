"""Server-side customer search. The browser receives one page, not the whole table."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, case, false, func, or_, select
from sqlalchemy.orm import Session

from ng.business.services import FAMILIES, describe, effective_protocols, group_protocols, parse_protocols, reseller_protocols
from ng.domain.admission import evaluate_customer, policy_fields
from ng.domain.policy import binding_quota, expiry_fields
from ng.timeutil import utcnow
from ng.models import Customer, CustomerCredential, Group, ImportLink, RadiusSession, RasAssignment, Reseller, WgPeer, WgPlacement
from ng.sessions.types import ESTABLISHED_STATES

# "online" means a session the router really built; a lease (an admission nobody has confirmed yet) is not an online user
OPEN_STATES = tuple(sorted(ESTABLISHED_STATES))


def search_page(db: Session, *, reseller_ids: set[str] | None, group_ids: set[str] | None = None,
                owner_admin_id: str | None = None, username: str | None = None,
                match: str = "partial", source_id: str | None = None, group_id: str | None = None,
                reseller_id: str | None = None, status: str | None = None, presence: str | None = None,
                created_from: datetime | None = None, created_to: datetime | None = None,
                expires_from: datetime | None = None, expires_to: datetime | None = None,
                usage_min: int | None = None, remaining_max: int | None = None,
                protocol: str | None = None, quota_mode: str | None = None, expiry: str | None = None,
                order: str = "username", page: int = 1, page_size: int = 12, service_mode: str = "any", multi_service: bool = False) -> dict:
    db.info["reseller_protocols_cache"] = {}          # one read-only page: each ISP's service ceiling is worked out once, not once per row
    db.info["reseller_chain_cache"] = {}
    try:
        return _search_page(db, reseller_ids=reseller_ids, group_ids=group_ids, owner_admin_id=owner_admin_id, username=username, match=match,
                            source_id=source_id, group_id=group_id, reseller_id=reseller_id, status=status, presence=presence,
                            created_from=created_from, created_to=created_to, expires_from=expires_from, expires_to=expires_to,
                            usage_min=usage_min, remaining_max=remaining_max, protocol=protocol, quota_mode=quota_mode, expiry=expiry, order=order,
                            page=page, page_size=page_size, service_mode=service_mode, multi_service=multi_service)
    finally:
        db.info.pop("reseller_protocols_cache", None)
        db.info.pop("reseller_chain_cache", None)


def _search_page(db: Session, *, reseller_ids, group_ids, owner_admin_id, username, match, source_id, group_id, reseller_id, status, presence,
                 created_from, created_to, expires_from, expires_to, usage_min, remaining_max, protocol, quota_mode, expiry, order, page, page_size,
                 service_mode="any", multi_service=False) -> dict:
    page = max(1, int(page or 1))
    page_size = min(100, max(1, int(page_size or 12)))
    if reseller_ids is not None and not reseller_ids:
        return {"items": [], "total": 0, "page": page, "page_size": page_size}
    if group_ids is not None and not group_ids:
        return {"items": [], "total": 0, "page": page, "page_size": page_size}
    online_ids, seen_ids = live_sources()
    used = Customer.bytes_in + Customer.bytes_out
    conditions = []
    if reseller_ids is not None:
        conditions.append(Customer.reseller_id.in_(reseller_ids))
    if group_ids is not None:
        conditions.append(Customer.group_id.in_(group_ids))
    if owner_admin_id:
        conditions.append(Customer.owner_admin_id == owner_admin_id)
    if reseller_id:
        conditions.append(Customer.reseller_id == reseller_id)
    if group_id:
        conditions.append(Customer.group_id == group_id)
    needle = (username or "").strip()
    if needle:
        if match == "exact":
            conditions.append(Customer.username == needle)
        else:
            conditions.append(Customer.username.ilike(f"%{needle}%"))
    if source_id:
        linked = select(ImportLink.local_id).where(
            ImportLink.source_table == "users", ImportLink.source_id == str(source_id))
        conditions.append(Customer.id.in_(linked))
    now = datetime.now(timezone.utc)
    if status == "expired":
        conditions.append(and_(Customer.expires_at.is_not(None), Customer.expires_at < now))
    elif status in {"active", "disabled", "archived", "deleting"}:
        conditions.append(Customer.status == status)
    # the absolute expiry date only; an account whose end is "N seconds after the first login" has no stored date to filter on
    horizon = {"soon7": timedelta(days=7), "soon30": timedelta(days=30)}
    if expiry == "expired":
        conditions.append(and_(Customer.expires_at.is_not(None), Customer.expires_at < now))
    elif expiry in horizon:
        conditions.append(and_(Customer.expires_at.is_not(None), Customer.expires_at >= now, Customer.expires_at < now + horizon[expiry]))
    elif expiry == "never":
        conditions.append(and_(Customer.expires_at.is_(None), Customer.relative_seconds.is_(None)))
    elif expiry == "dated":
        conditions.append(Customer.expires_at.is_not(None))
    if presence == "online":
        conditions.append(Customer.id.in_(online_ids))
    elif presence == "offline":                                  # offline only where a live source can see the customer and shows no session
        conditions.append(and_(Customer.id.not_in(online_ids), Customer.id.in_(seen_ids)))
    elif presence == "unknown":                                  # nothing AccountingPlus can see: neither online nor offline is claimed
        conditions.append(and_(Customer.id.not_in(online_ids), Customer.id.not_in(seen_ids)))
    if created_from:
        conditions.append(Customer.created_at >= created_from)
    if created_to:
        conditions.append(Customer.created_at <= created_to)
    if expires_from:
        conditions.append(Customer.expires_at >= expires_from)
    if expires_to:
        conditions.append(Customer.expires_at <= expires_to)
    if usage_min is not None:
        conditions.append(used >= int(usage_min))
    if protocol or multi_service:
        token_predicate = service_predicates(db)
        family_predicate = token_predicate
        if protocol:
            tokens = list(dict.fromkeys(p.strip().lower() for p in protocol.split(",") if p.strip()))
            if not tokens:
                conditions.append(false())
            elif service_mode == "all":
                conditions.append(and_(*(token_predicate(t) for t in tokens)))        # every selected service
            else:
                conditions.append(or_(*(token_predicate(t) for t in tokens)))         # at least one of the selected services
        if multi_service:
            conditions.append(sum((case((family_predicate(f), 1), else_=0) for f in FAMILIES), start=0) >= 2)        # two or more families enabled
    if quota_mode == "inherit":
        conditions.append(or_(Customer.quota_mode.is_(None), Customer.quota_mode == "inherit"))
    elif quota_mode in {"unlimited", "limited"}:
        conditions.append(Customer.quota_mode == quota_mode)
    if remaining_max is not None:
        cap = int(remaining_max)
        limited_customer = and_(
            Customer.quota_mode == "limited",
            func.coalesce(Customer.traffic_quota_bytes, 0) - used <= cap,
        )
        inherited = and_(
            or_(Customer.quota_mode.is_(None), Customer.quota_mode == "inherit"),
            Group.traffic_quota_bytes.is_not(None),
            Group.traffic_quota_bytes - used <= cap,
        )
        conditions.append(or_(limited_customer, inherited))
    joined = select(Customer, Group, Reseller.name).join(Group, Group.id == Customer.group_id).join(
        Reseller, Reseller.id == Customer.reseller_id)
    if conditions:
        joined = joined.where(and_(*conditions))
    total = int(db.scalar(select(func.count()).select_from(joined.subquery())) or 0)
    ordering = _ordering(order, used)
    rows = db.execute(
        joined.order_by(*ordering).offset((page - 1) * page_size).limit(page_size)
    ).all()
    if not rows:
        return {"items": [], "total": total, "page": page, "page_size": page_size}
    ids = [customer.id for customer, _group, _name in rows]
    online_all, seen_all = live_sources()
    online = set(db.scalars(select(Customer.id).where(Customer.id.in_(ids), Customer.id.in_(online_all))).all())
    seen = set(db.scalars(select(Customer.id).where(Customer.id.in_(ids), Customer.id.in_(seen_all))).all())
    credentials = {row.customer_id: row.availability for row in db.scalars(
        select(CustomerCredential).where(CustomerCredential.customer_id.in_(ids))).all()}
    sources = {row.local_id: row.source_id for row in db.scalars(select(ImportLink).where(
        ImportLink.local_table == "customers", ImportLink.local_id.in_(ids), ImportLink.source_table == "users")).all()}
    now = utcnow()
    items = []
    for customer, group, reseller_name in rows:
        decision = evaluate_customer(db, customer, group, now)
        item = _view(customer, group, reseller_name, customer.id in online, credentials.get(customer.id), sources.get(customer.id))
        item["online_state"] = "online" if customer.id in online else ("offline" if customer.id in seen else "unknown")
        item.update(describe(effective_protocols(db, customer, group)))
        item["protocols"] = sorted(effective_protocols(db, customer, group))
        item["isp_max_session_cap"] = decision.isp_max_session_cap
        item.update(expiry_fields(customer, now))
        item["admission"] = policy_fields(decision, customer, group, db)
        items.append(item)
    return {"items": items, "total": total, "page": page, "page_size": page_size}


def service_predicates(db):
    """token -> SQL predicate: the customers who really have this service, a family (all of its engines) or one engine. Their group allows the engine, their own ISP's
    ceiling allows it, their service list names its family. Shared by the simple search and the advanced search."""
    groups = db.scalars(select(Group)).all()
    isp_ids = db.scalars(select(Reseller.id)).all()

    def token_predicate(token: str):
        predicates = []
        for name in FAMILIES.get(token, {token}):
            family = next((f for f, engines in FAMILIES.items() if name in engines), None)
            if family is None:
                continue
            # what a customer gets is its group's protocols within the ceiling of ITS OWN ISP (a group may be shared by many ISPs)
            eligible = [g.id for g in groups if name in parse_protocols(g.protocols)]
            isps = [rid for rid in isp_ids if name in reseller_protocols(db, rid)]
            if not eligible or not isps:
                continue
            predicates.append(and_(Customer.group_id.in_(eligible), Customer.reseller_id.in_(isps),
                or_(Customer.services.is_(None), Customer.services.like(f'%"{family}"%')),
                or_(Customer.legacy_protocol_ceiling.is_(None), Customer.legacy_protocol_ceiling.like(f'%"{name}"%'))))
        return or_(*predicates) if predicates else false()

    return token_predicate


LIVE_HANDSHAKE_SECONDS = 180            # a WireGuard peer that shook hands this recently is online
LIVE_OBSERVATION_AGE = timedelta(minutes=10)


def live_sources():
    """(online, seen): customers a real, live source says are connected now, and customers some live source can see at all. Offline is claimed only for the second
    kind. Sources: an established RADIUS session; a panel account the panel reported online at a read-back no older than the observation window (known states only: an old read-back is no evidence either way); a WireGuard peer with a fresh handshake. A customer who
    only ever appears in the imported IBSng history, or in no source, is neither online nor offline: unknown."""
    now = datetime.now(timezone.utc)
    fresh = now - LIVE_OBSERVATION_AGE
    imported = select(ImportLink.local_id).where(ImportLink.local_table == "sessions")
    online = (select(RadiusSession.customer_id).where(RadiusSession.state.in_(OPEN_STATES), RadiusSession.customer_id.is_not(None))
              .union(select(RasAssignment.customer_id).where(RasAssignment.online_state == "online", RasAssignment.sync_state != "removed", RasAssignment.last_readback >= fresh),
                     select(WgPeer.customer_id).join(WgPlacement, WgPlacement.peer_id == WgPeer.id).where(
                         WgPeer.customer_id.is_not(None), WgPlacement.handshake_seconds.is_not(None), WgPlacement.handshake_seconds <= LIVE_HANDSHAKE_SECONDS,
                         WgPlacement.observed_at >= fresh)))
    seen = (select(RadiusSession.customer_id).where(RadiusSession.customer_id.is_not(None), RadiusSession.id.not_in(imported))
            .union(select(RasAssignment.customer_id).where(RasAssignment.online_state.in_(("online", "offline")), RasAssignment.sync_state != "removed", RasAssignment.last_readback >= fresh),
                   select(WgPeer.customer_id).join(WgPlacement, WgPlacement.peer_id == WgPeer.id).where(
                       WgPeer.customer_id.is_not(None), WgPlacement.observed_at >= fresh)))
    return online, seen


def _ordering(order, used):
    """Sorting is a fixed set of columns, never an expression from the request. The username is always the tie-break, so pages are stable."""
    table = {
        "username": (Customer.username,), "-username": (Customer.username.desc(),),
        "usage": (used.desc(), Customer.username), "-usage": (used.asc(), Customer.username),
        "expires": (Customer.expires_at.asc().nulls_last(), Customer.username), "-expires": (Customer.expires_at.desc().nulls_last(), Customer.username),
        "created": (Customer.created_at.asc(), Customer.username), "-created": (Customer.created_at.desc(), Customer.username),
        "status": (Customer.status, Customer.username), "-status": (Customer.status.desc(), Customer.username),
        "isp": (Reseller.name, Customer.username), "-isp": (Reseller.name.desc(), Customer.username),
    }
    return table.get(order or "username", table["username"])


def _view(customer, group, reseller_name, online, availability, source_id) -> dict:
    basis, effective, used = binding_quota(customer, group)
    remaining = None if effective is None else max(0, int(effective) - int(used or 0))
    try:
        import json
        protocols = json.loads(group.protocols or "[]")
        if not isinstance(protocols, list):
            protocols = []
    except json.JSONDecodeError:
        protocols = []
    return {
        "id": customer.id,
        "username": customer.username,
        "source_id": source_id or "",
        "status": customer.status,
        "created_at": customer.created_at.isoformat() if customer.created_at else None,
        "reseller_id": customer.reseller_id,
        "reseller_name": reseller_name or "",
        "group_id": customer.group_id,
        "group_name": group.name,
        "quota_mode": customer.quota_mode or "inherit",
        "customer_quota_bytes": customer.traffic_quota_bytes,
        "group_quota_bytes": group.traffic_quota_bytes,
        "effective_quota_bytes": effective,
        "quota_basis": basis,
        "source_status": customer.source_status,
        "remaining_bytes": remaining,
        "protocols": protocols,
        "bytes_in": customer.bytes_in,
        "bytes_out": customer.bytes_out,
        "online_seconds": customer.online_seconds,
        "expires_at": customer.expires_at.isoformat() if customer.expires_at else None,
        "relative_seconds": customer.relative_seconds,
        "first_login_at": customer.first_login_at.isoformat() if customer.first_login_at else None,
        "session_cap_override": customer.session_cap_override,
        "group_session_cap": group.session_cap,
        "effective_session_cap": customer.session_cap_override if customer.session_cap_override is not None else group.session_cap,
        "session_cap_source": "customer" if customer.session_cap_override is not None else "group",
        "quota_source": "customer" if customer.quota_mode in ("unlimited", "limited") else "group",
        "online": online,
        "archived_at": customer.archived_at.isoformat() if customer.archived_at else None,
        "password_available": availability == "available",
        "password_state": "available" if availability == "available" else "unavailable",
    }
