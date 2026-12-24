"""Periodic quotas.

Traffic quota and online-time quota are separate from the reseller wallet.
Credit settlement is retired and no longer changes `credit_units`. A missing
Accounting-Stop does not reset a bucket. Historical credit rows stay in place.
"""
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from ng.domain.policy import PERIODS, period_window
from ng.models import AuditEvent, Customer, Group, QuotaBucket
from ng.security.redact import safe_fields
from ng.timeutil import aware, utcnow


def group_limits(group: Group, customer: Customer | None = None) -> list[tuple[str, str, int]]:
    if customer is not None and customer.quota_mode in {"unlimited", "limited"}:
        return []
    if group.quota_mode == "unlimited":
        return []
    monthly = group.monthly_bytes
    if customer is not None and customer.monthly_override_bytes is not None:
        monthly = customer.monthly_override_bytes
    pairs = (
        ("daily", "traffic", group.daily_bytes),
        ("weekly", "traffic", group.weekly_bytes),
        ("monthly", "traffic", monthly),
        ("daily", "time", group.daily_seconds),
        ("weekly", "time", group.weekly_seconds),
        ("monthly", "time", group.monthly_seconds),
    )
    return [(period, kind, limit) for period, kind, limit in pairs if limit is not None]


def period_exhausted(db: Session, customer: Customer, group: Group, now, *, reset: bool = False) -> bool:
    snapshot = db.info.get("listing_quota_buckets")
    for period, kind, limit in group_limits(group, customer):
        if reset:
            used = _bucket(db, customer.id, period, kind, now).used
        else:
            bucket = (snapshot.get((customer.id, period, kind)) if snapshot is not None
                      else _find_bucket(db, customer.id, period, kind))
            used = bucket.used if bucket is not None and now < aware(bucket.next_reset_at) else 0
        if used >= limit:
            return True
    return False


def apply_usage(db: Session, customer: Customer, group: Group, delta_bytes: int,
                delta_seconds: int, now) -> str | None:
    """Add this event's usage. Reset a bucket when its UTC window has elapsed."""
    exhausted = None
    if (customer.quota_mode not in {"unlimited", "limited"} and group.renewal_bytes is not None
            and group.traffic_quota_bytes is None):
        customer.renewal_used = int(customer.renewal_used or 0) + int(delta_bytes or 0)
        if customer.renewal_used >= int(group.renewal_bytes):
            exhausted = "quota_exhausted"
    for period, kind, limit in group_limits(group, customer):
        bucket = _bucket(db, customer.id, period, kind, now)
        amount = delta_bytes if kind == "traffic" else delta_seconds
        if amount:
            bucket.used += amount
        if bucket.used >= limit:
            exhausted = "quota_exhausted"
    return exhausted


def _bucket(db: Session, customer_id: str, period: str, kind: str, now) -> QuotaBucket:
    if period not in PERIODS:
        raise ValueError("period")
    row = _find_bucket(db, customer_id, period, kind)
    start, end = period_window(period, now)
    if row is None:
        row = QuotaBucket(id=str(uuid.uuid4()), customer_id=customer_id, period=period, kind=kind,
                          used=0, period_start=start, next_reset_at=end)
        db.add(row)
        cache = db.info.get("bucket_cache")
        if cache is not None:
            cache["rows"][(customer_id, period, kind)] = row         # a bucket created in this transaction is found by the next lookup, as the database would find it
        return row
    if now >= aware(row.next_reset_at):
        db.add(AuditEvent(
            id=str(uuid.uuid4()), actor_id=None, action="quota.reset", target_type="customer",
            target_id=customer_id, created_at=utcnow(),
            detail=safe_fields({
                "period": period, "kind": kind, "used": row.used,
                "period_start": row.period_start.isoformat(),
                "next_period_start": start.isoformat(),
            })))
        row.used = 0
        row.period_start = start
        row.next_reset_at = end
    return row


def _find_bucket(db: Session, customer_id: str, period: str, kind: str) -> QuotaBucket | None:
    cache = db.info.get("bucket_cache")
    if cache is not None:
        # An accounting packet reads each of the customer's buckets twice (the period check, then the usage) and a group has up to six: load them all once,
        # under the customer row lock the caller already holds, and answer from memory for the rest of the transaction (RadiusPolicy.accounting scopes it).
        if customer_id not in cache["loaded"]:
            for row in db.scalars(select(QuotaBucket).where(QuotaBucket.customer_id == customer_id)):
                cache["rows"][(customer_id, row.period, row.kind)] = row
            cache["loaded"].add(customer_id)
        return cache["rows"].get((customer_id, period, kind))
    return db.scalar(select(QuotaBucket).where(
        QuotaBucket.customer_id == customer_id, QuotaBucket.period == period, QuotaBucket.kind == kind))


def seed_periodic_usage(db: Session, customer: Customer, used: int, now) -> None:
    """Record traffic already consumed in the current monthly bucket."""
    if used < 1:
        return
    bucket = _bucket(db, customer.id, "monthly", "traffic", now)
    bucket.used = used


def _settle_credit(db: Session, customer: Customer, group: Group, delta_bytes: int) -> str | None:
    """Retired. Traffic no longer moves `credit_units`. Existing ledger rows are kept."""
    del db, customer, group, delta_bytes
    return None
