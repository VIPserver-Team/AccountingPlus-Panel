"""One admission decision for RADIUS, sessions, search, reports, and WireGuard.

WireGuard does not consume a RADIUS session slot, so it skips the online-cap,
unverified-usage, and protocol checks. Status, expiry, and quota stay shared.
"""
import json

from ng.business.services import customer_protocols, describe, effective_protocols

from sqlalchemy import func, select

from ng.domain.policy import (
    UNLIMITED, AdmissionPolicy, binding_quota, customer_expiry, effective_traffic_quota, protocol_allowed,
    session_cap,
)
from ng.domain import effective_policy
from ng.domain.quotas import period_exhausted
from ng.models import Customer, Group, RadiusSession, Reseller
from ng.sessions.types import HOLDING_STATES


def reseller_chain(db, reseller_id):
    ancestors = []
    origin_id = reseller_id
    reseller_blocked = False
    chains = db.info.get("reseller_chain_cache")          # set by the customer search for one read-only page: one walk per ISP, not per row
    if chains is not None and origin_id in chains:
        ancestors, reseller_blocked = list(chains[origin_id][0]), chains[origin_id][1]
        reseller_id = None
    seen = set()
    while reseller_id and reseller_id not in seen:
        seen.add(reseller_id)
        reseller = db.get(Reseller, reseller_id)
        if reseller is None or reseller.status != "active":
            reseller_blocked = True
            break
        ancestors.append(reseller)
        reseller_id = reseller.parent_id
    if chains is not None and origin_id not in chains:
        chains[origin_id] = (list(ancestors), reseller_blocked)
    return ancestors, reseller_blocked


def hierarchy_session_ceiling(ancestors) -> int:
    return max(0, session_cap(UNLIMITED, None, [row.max_session_cap for row in ancestors]))


def evaluate_customer(db, customer: Customer, group: Group, now, *, interim_seconds: int = 120,
                      check_usage_unverified: bool = True, check_online_cap: bool = True,
                      check_protocol: bool = True, protocol: str | None = None,
                      reset_quota: bool = False) -> AdmissionPolicy:
    ancestors, reseller_blocked = reseller_chain(db, customer.reseller_id)
    expiry, _ = customer_expiry(customer, now)
    ceilings = [item.max_session_cap for item in ancestors] or [1]
    cap = session_cap(group.session_cap, customer.session_cap_override, ceilings)
    traffic_quota = effective_traffic_quota(
        customer.quota_mode, customer.traffic_quota_bytes, group.traffic_quota_bytes, group.quota_mode)
    base = dict(customer_id=customer.id, session_cap=cap, traffic_quota_bytes=traffic_quota,
                online_time_quota_seconds=group.online_time_quota_seconds, expires_at=expiry,
                session_timeout=group.session_timeout_seconds, idle_timeout=group.idle_timeout_seconds,
                interim_seconds=interim_seconds, subservice_cap=group.subservice_cap,
                isp_max_session_cap=hierarchy_session_ceiling(ancestors))
    if reseller_blocked:
        return AdmissionPolicy(allowed=False, deny_reason="reseller_disabled", must_disconnect=True, **base)
    if check_online_cap:
        for reseller in ancestors:
            if reseller.max_online_users is not None and online_in_subtree(db, reseller.id) >= reseller.max_online_users:
                return AdmissionPolicy(allowed=False, deny_reason="reseller_online_cap", **base)
    if customer.status != "active":
        return AdmissionPolicy(allowed=False, deny_reason="disabled", must_disconnect=True, **base)
    if expiry is not None and now >= expiry:
        return AdmissionPolicy(allowed=False, deny_reason="expired", must_disconnect=True, **base)
    if traffic_quota is not None and customer.bytes_in + customer.bytes_out >= traffic_quota:
        return AdmissionPolicy(allowed=False, deny_reason="quota_exhausted", must_disconnect=True, **base)
    if (customer.quota_mode not in {"unlimited", "limited"} and group.renewal_bytes is not None
            and group.traffic_quota_bytes is None and int(customer.renewal_used or 0) >= int(group.renewal_bytes)):
        return AdmissionPolicy(allowed=False, deny_reason="quota_exhausted", must_disconnect=True, **base)
    if group.online_time_quota_seconds is not None and customer.online_seconds >= group.online_time_quota_seconds:
        return AdmissionPolicy(allowed=False, deny_reason="quota_exhausted", must_disconnect=True, **base)
    if period_exhausted(db, customer, group, now, reset=reset_quota):
        return AdmissionPolicy(allowed=False, deny_reason="quota_exhausted", must_disconnect=True, **base)
    if check_usage_unverified and traffic_quota is not None and latest_usage_unverified(db, customer.id):
        return AdmissionPolicy(allowed=False, deny_reason="usage_unverified", must_disconnect=True, **base)
    if check_protocol and not protocol_allowed(effective_protocols(db, customer, group), protocol):
        return AdmissionPolicy(allowed=False, deny_reason="protocol_denied", **base)
    return AdmissionPolicy(allowed=True, deny_reason=None, **base)


def policy_fields(policy: AdmissionPolicy, customer: Customer, group: Group, db=None) -> dict:
    try:
        protocols = json.loads(group.protocols or "[]")
        if not isinstance(protocols, list):
            protocols = []
    except json.JSONDecodeError:
        protocols = []
    protocols = sorted(effective_protocols(db, customer, group) if db is not None else customer_protocols(customer, protocols))
    lifetime = policy.traffic_quota_bytes
    monthly = customer.monthly_override_bytes if customer.monthly_override_bytes is not None else group.monthly_bytes
    basis, allowance, used = binding_quota(customer, group)
    return {
        **describe(protocols),
        "service_override": json.loads(customer.services) if customer.services is not None else None,
        "legacy_service_exception": customer.legacy_protocol_ceiling is not None,
        "allowed": policy.allowed,
        "deny_reason": policy.deny_reason,
        "session_cap": policy.session_cap,
        "isp_max_session_cap": policy.isp_max_session_cap,
        "effective": effective_policy.describe(customer, group, policy.session_cap),
        "traffic_quota_bytes": lifetime,
        "monthly_quota_bytes": monthly,
        "quota_basis": basis,
        "allowance_bytes": allowance,
        "used_bytes": used,
        "renewal_bytes": group.renewal_bytes,
        "renewal_used": int(customer.renewal_used or 0),
        "source_status": customer.source_status,
        "charge_on_lifetime_and_monthly": bool(
            lifetime is not None and monthly is not None and int(lifetime) == int(monthly) and group.renewal_bytes is None),
        "online_time_quota_seconds": policy.online_time_quota_seconds,
        "expires_at": policy.expires_at.isoformat() if policy.expires_at else None,
        "protocols": protocols,
        "quota_mode": customer.quota_mode or "inherit",
        "status": customer.status,
        "bytes_in": customer.bytes_in,
        "bytes_out": customer.bytes_out,
    }


def preload_listing_policy(db, customer_ids: set[str]) -> None:
    """Snapshots scoped to this read-only session list request."""
    from ng.models import QuotaBucket

    db.info["reseller_chain_cache"] = {}
    db.info["listing_subtree_counts"] = {}
    if not customer_ids:
        return
    ranks = select(
        RadiusSession.customer_id, RadiusSession.alarm,
        func.row_number().over(partition_by=RadiusSession.customer_id,
                               order_by=(RadiusSession.stopped_at.desc(), RadiusSession.id)).label("position"),
    ).where(RadiusSession.customer_id.in_(customer_ids), RadiusSession.state == "closed").subquery()
    db.info["listing_usage_alarms"] = dict(db.execute(
        select(ranks.c.customer_id, ranks.c.alarm).where(ranks.c.position == 1)).all())
    buckets = db.scalars(select(QuotaBucket).where(QuotaBucket.customer_id.in_(customer_ids))).all()
    db.info["listing_quota_buckets"] = {(b.customer_id, b.period, b.kind): b for b in buckets}


def latest_usage_unverified(db, customer_id: str) -> bool:
    snapshot = db.info.get("listing_usage_alarms")
    if snapshot is not None:
        return snapshot.get(customer_id) == "usage_unverified"
    # Only the newest closed session's alarm matters: read one value of one row (the same ordering as before), not every closed session of the customer as
    # whole entities. This runs for every accounting packet of a customer with a traffic quota, and a long-lived customer has hundreds of closed sessions.
    row = db.execute(select(RadiusSession.alarm).where(
        RadiusSession.customer_id == customer_id, RadiusSession.state == "closed",
    ).order_by(RadiusSession.stopped_at.desc()).limit(1)).first()
    return row is not None and row[0] == "usage_unverified"


def online_in_subtree(db, root: str) -> int:
    counts = db.info.get("listing_subtree_counts")
    if counts is not None and root in counts:
        return counts[root]
    ids = {root}
    changed = True
    while changed:
        changed = False
        for item in db.scalars(select(Reseller.id).where(Reseller.parent_id.in_(ids))).all():
            if item not in ids:
                ids.add(item)
                changed = True
    count = db.scalar(select(func.count()).select_from(RadiusSession)
                      .join(Customer, Customer.id == RadiusSession.customer_id)
                      .where(Customer.reseller_id.in_(ids), RadiusSession.state.in_(HOLDING_STATES)))
    if counts is not None:
        counts[root] = count
    return count
