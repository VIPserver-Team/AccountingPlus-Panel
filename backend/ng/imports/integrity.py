"""Compare imported customers with a restored IBSng source. Nothing is written.

Password text is checked in memory and is not included in the report.
"""
from collections import Counter

from sqlalchemy import select, text

from ng.imports.pg_source import read_database
from ng.imports.service import PROTOCOLS, TIME_LIMITS, TRAFFIC_LIMITS, _int, _limit, _positive, _unix, _usage
from ng.models import Customer, Group, ImportLink
from ng.security.passwords import nt_password_hash, verify_password

SAMPLE = 20


def audit_import(source_engine, db, secret_store) -> dict:
    public, secrets, policy = read_database(source_engine)
    user_links = _links(db, "users", "customers")
    group_links = _links(db, "groups", "groups")
    isp_links = _links(db, "isp", "resellers")
    customers = {row.id: row for row in db.scalars(select(Customer)).all()}
    groups = {row.id: row for row in db.scalars(select(Group)).all()}
    normal = {str(row.get("user_id")): row for row in public.get("normal_users") or []}
    source_groups = {str(row.get("group_id")): row for row in public.get("groups") or []}
    attrs = {}
    for row in public.get("user_attrs") or []:
        attrs.setdefault(str(row.get("user_id")), {})[row.get("attr_name")] = row.get("attr_value")
    group_attrs = {}
    for row in public.get("group_attrs") or []:
        group_attrs.setdefault(str(row.get("group_id")), {})[row.get("attr_name")] = row.get("attr_value")
    mismatches = []
    passwords = Counter()
    leading_zeros = 0
    status_local = Counter()
    quota_modes = Counter()
    for user in public.get("users") or []:
        source = str(user.get("user_id"))
        account = normal.get(source)
        local_id = user_links.get(source)
        if account is None or local_id is None or local_id not in customers:
            _sample(mismatches, "missing_customer", source)
            continue
        customer = customers[local_id]
        status_local[customer.status] += 1
        quota_modes[customer.quota_mode or "inherit"] += 1
        username = str(account.get("normal_username") or "")
        if customer.username != username:
            _sample(mismatches, "username", source)
        group_source = str(user.get("group_id") or "")
        group_id = group_links.get(group_source)
        if customer.group_id != group_id:
            _sample(mismatches, "group", source)
        source_group = source_groups.get(group_source) or {}
        reseller_id = isp_links.get(str(source_group.get("isp_id") or ""))
        if reseller_id and customer.reseller_id != reseller_id:
            _sample(mismatches, "isp", source)
        values = attrs.get(source, {})
        monthly_override = _positive(values.get("traffic_periodic_accounting_monthly_limit"))
        if customer.quota_mode not in {None, "inherit"} or customer.traffic_quota_bytes is not None:
            _sample(mismatches, "quota_mode", source)
        if customer.monthly_override_bytes != monthly_override:
            _sample(mismatches, "traffic_quota", source)
        usage_in, usage_out = _usage(values)
        if customer.bytes_in != usage_in or customer.bytes_out != usage_out:
            _sample(mismatches, "usage", source)
        expected_expiry = _unix(values.get("abs_exp_date"))
        if _same_time(customer.expires_at, expected_expiry) is False:
            _sample(mismatches, "absolute_expiry", source)
        if customer.relative_seconds != _positive(values.get("rel_exp_date")):
            _sample(mismatches, "relative_expiry", source)
        if customer.session_cap_override != _positive(values.get("multi_login")):
            _sample(mismatches, "session_cap", source)
        if customer.status != "disabled":
            _sample(mismatches, "status_not_disabled", source)
        kind = account.get("password_class") or "missing"
        secret = (secrets.get("users") or {}).get(source) or {}
        outcome, leading = _password(customer, kind, secret.get("value") or "", secret_store)
        passwords[outcome] += 1
        leading_zeros += leading
    group_report = _groups(groups, group_links, group_attrs, public.get("charge_plans") or {})
    return {
        "source_users": len(public.get("users") or []),
        "linked_users": len(user_links),
        "local_customers": len(customers),
        "passwords": dict(passwords),
        "leading_zero_passwords_verified": leading_zeros,
        "local_status": dict(status_local),
        "quota_modes": dict(quota_modes),
        "source_status": _source_status(source_engine),
        "locked_users": _locked_users(source_engine),
        "groups": group_report,
        "policy": policy,
        "protocols_derived": sorted(PROTOCOLS),
        "mismatches": mismatches,
        "mismatch_counts": dict(Counter(item["kind"] for item in mismatches)),
        "customers_changed": False,
    }


def _groups(groups, group_links, group_attrs, charge_plans) -> dict:
    same_lifetime_and_monthly = 0
    unlimited = 0
    limited = 0
    renewal = 0
    protocol_drift = 0
    cap_drift = 0
    for source, local_id in group_links.items():
        group = groups.get(local_id)
        if group is None:
            continue
        values = group_attrs.get(source, {})
        plan = charge_plans.get(source) or {}
        monthly = _positive(values.get("traffic_periodic_accounting_monthly_limit"))
        if plan.get("basis") == "renewal" and not plan.get("ambiguous"):
            renewal += 1
            if (group.renewal_bytes != plan.get("bytes") or group.traffic_quota_bytes is not None
                    or group.monthly_bytes is not None):
                cap_drift += 1
        elif plan.get("ambiguous") and plan.get("bytes"):
            same_lifetime_and_monthly += 1
            limited += 1
            if (group.renewal_bytes is not None or group.traffic_quota_bytes != plan.get("bytes")
                    or group.monthly_bytes != plan.get("bytes")):
                cap_drift += 1
        else:
            limit = _limit(values, TRAFFIC_LIMITS)
            if group.traffic_quota_bytes != limit:
                cap_drift += 1
            if group.traffic_quota_bytes is not None and group.monthly_bytes == group.traffic_quota_bytes:
                same_lifetime_and_monthly += 1
                limited += 1
            elif group.traffic_quota_bytes is None and group.renewal_bytes is None:
                unlimited += 1
            else:
                limited += 1
            if group.monthly_bytes != monthly:
                cap_drift += 1
        if group.session_cap != (_int(values.get("multi_login")) or 1):
            cap_drift += 1
        if sorted(_protocols(group)) != sorted(PROTOCOLS):
            protocol_drift += 1
        if _limit(values, TIME_LIMITS) != group.online_time_quota_seconds:
            cap_drift += 1
    return {
        "linked": len(group_links),
        "lifetime_equals_monthly": same_lifetime_and_monthly,
        "unlimited_lifetime": unlimited,
        "limited_lifetime": limited,
        "renewal": renewal,
        "protocol_drift": protocol_drift,
        "field_drift": cap_drift,
    }


def _password(customer, kind: str, value: str, secret_store) -> tuple[str, int]:
    if kind in {"plaintext", "too_short"} and value and not any(character.isspace() for character in value):
        stored = verify_password(customer.password_hash, value)
        try:
            nt_match = secret_store.get(customer.nt_hash_ref) == nt_password_hash(value)
        except KeyError:
            nt_match = False
        leading = 1 if stored and nt_match and value.startswith("0") else 0
        return ("verified" if stored and nt_match else "mismatch"), leading
    if kind == "ntlm":
        return "mschap_only", 0
    if customer.password_hash == "ibsng-reset-required":
        return "reset_required", 0
    return "unverified", 0


def _links(db, source_table: str, local_table: str) -> dict[str, str]:
    rows = db.scalars(select(ImportLink).where(
        ImportLink.source_table == source_table, ImportLink.local_table == local_table)).all()
    return {row.source_id: row.local_id for row in rows}


def _source_status(engine) -> dict:
    with engine.connect() as connection:
        rows = connection.execute(text("SELECT status, count(*) FROM users GROUP BY status")).all()
    return {str(status): int(count) for status, count in rows}


def _locked_users(engine) -> int:
    with engine.connect() as connection:
        return int(connection.execute(text(
            "SELECT count(*) FROM user_attrs WHERE attr_name = 'lock' AND attr_value IN ('1', 't', 'true', 'yes')"
        )).scalar() or 0)


def _protocols(group: Group) -> list:
    import json
    try:
        values = json.loads(group.protocols or "[]")
    except json.JSONDecodeError:
        return []
    return values if isinstance(values, list) else []


def _same_time(stored, expected) -> bool:
    if stored is None or expected is None:
        return stored is None and expected is None
    return int(stored.timestamp()) == int(expected.timestamp())


def _sample(bucket: list, kind: str, source: str) -> None:
    if sum(1 for item in bucket if item["kind"] == kind) >= SAMPLE:
        return
    bucket.append({"kind": kind, "source_id": source})
