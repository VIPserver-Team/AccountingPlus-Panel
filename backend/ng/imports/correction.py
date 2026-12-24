"""Reclassify imported charge allowances. A dry-run writes nothing.

A group is rewritten only when its current lifetime and monthly columns hold
the same positive charge-rule cap and the source charge is an unambiguous
renewal allowance. Any other shape is left as it is. Usage counters, status,
and credit are not rewritten. ``cpmb`` stays in the provenance and is not enforced.
"""
import json

from sqlalchemy import select, text

from ng.imports.charges import classify_charge, source_status_name, traffic_used
from ng.models import AuditEvent, Customer, Group, ImportLink
from ng.security.redact import safe_fields
from ng.timeutil import utcnow

PERIODIC_ATTRS = (
    "traffic_periodic_accounting_daily_limit",
    "traffic_periodic_accounting_weekly_limit",
    "traffic_periodic_accounting_monthly_limit",
    "periodic_reset_month_rule_usage",
    "periodic_reset_week_rule_usage",
)


def plan_correction(source_engine, db) -> dict:
    source = _source(source_engine)
    groups = {row.id: row for row in db.scalars(select(Group)).all()}
    customers = {row.id: row for row in db.scalars(select(Customer)).all()}
    group_links = _links(db, "groups", "groups")
    user_links = _links(db, "users", "customers")
    group_actions = []
    unexplained = []
    for source_id, local_id in sorted(group_links.items()):
        group = groups.get(local_id)
        if group is None:
            unexplained.append({"kind": "missing_group", "source_id": source_id})
            continue
        decision = _group_decision(source, source_id, group)
        group_actions.append(decision)
        if decision["action"] == "unexplained":
            unexplained.append({"kind": decision["reason"], "source_id": source_id, "name": group.name})
    customer_actions = []
    status_counts = {}
    blocked_groups = {item["source_id"] for item in group_actions if item["action"] != "reclassify_renewal"}
    for source_id, local_id in user_links.items():
        customer = customers.get(local_id)
        user = source["users"].get(source_id)
        if customer is None or user is None:
            unexplained.append({"kind": "missing_customer", "source_id": source_id})
            continue
        name = source_status_name(user.get("status"))
        if user.get("status") is not None and name is None:
            unexplained.append({"kind": "unknown_status", "source_id": source_id})
        if name:
            status_counts[name] = status_counts.get(name, 0) + 1
        group_source = str(user.get("group_id"))
        renewal = next((item for item in group_actions if item["source_id"] == group_source and item["action"] == "reclassify_renewal"), None)
        used = None
        if renewal is not None:
            used = traffic_used(user.get("usages"), renewal["rule_id"])
            if used is None:
                unexplained.append({"kind": "usage_shape", "source_id": source_id})
                blocked_groups.add(group_source)
        customer_actions.append({
            "source_id": source_id,
            "customer_id": customer.id,
            "source_status": name,
            "source_locked": user.get("locked") is True,
            "renewal_used": used,
            "group_source": group_source,
            "bytes_in": customer.bytes_in,
            "bytes_out": customer.bytes_out,
            "status": customer.status,
            "credit_units": customer.credit_units,
        })
        if customer.credit_units not in {0, None}:
            unexplained.append({"kind": "credit_not_retired", "source_id": source_id})
    for item in group_actions:
        if item["source_id"] in blocked_groups and item["action"] == "reclassify_renewal":
            item["action"] = "unexplained"
            item["reason"] = "usage_shape"
    reclassify = [item for item in group_actions if item["action"] == "reclassify_renewal"]
    return {
        "customers": len(customers),
        "disabled": sum(1 for row in customers.values() if row.status == "disabled"),
        "groups": len(groups),
        "group_actions": group_actions,
        "reclassify": [item["name"] for item in reclassify],
        "unchanged": [item["name"] for item in group_actions if item["action"] == "unchanged"],
        "blocked": [{"name": item["name"], "reason": item["reason"]} for item in group_actions if item["action"] == "blocked"],
        "customer_actions": customer_actions,
        "source_status": status_counts,
        "unexplained": unexplained,
        "customers_changed": False,
    }


def apply_correction(source_engine, db, *, confirm: bool) -> dict:
    if confirm is not True:
        raise ValueError("confirm_required")
    plan = plan_correction(source_engine, db)
    if plan["unexplained"]:
        raise ValueError("unexplained_difference")
    groups = {row.id: row for row in db.scalars(select(Group)).all()}
    customers = {row.id: row for row in db.scalars(select(Customer)).all()}
    group_links = _links(db, "groups", "groups")
    rewritten = []
    for item in plan["group_actions"]:
        if item["action"] != "reclassify_renewal":
            continue
        group = groups[group_links[item["source_id"]]]
        if group.traffic_quota_bytes != item["bytes"] or group.monthly_bytes != item["bytes"]:
            raise ValueError("unexplained_difference")
        group.renewal_bytes = item["bytes"]
        group.traffic_quota_bytes = None
        group.monthly_bytes = None
        group.charge_provenance = json.dumps({
            "charge_id": item["charge_id"], "rule_id": item["rule_id"],
            "description": item["description"], "bytes": item["bytes"],
            "basis": "renewal", "cpmb_retired": item.get("cpmb"),
        })
        rewritten.append(group.name)
    usage_updates = 0
    for item in plan["customer_actions"]:
        customer = customers[item["customer_id"]]
        customer.source_status = item["source_status"]
        customer.source_locked = 1 if item["source_locked"] else 0
        if item["renewal_used"] is not None:
            customer.renewal_used = item["renewal_used"]
            usage_updates += 1
        if customer.bytes_in != item["bytes_in"] or customer.bytes_out != item["bytes_out"]:
            raise ValueError("usage_counter_changed")
        if customer.status != item["status"]:
            raise ValueError("status_changed")
    db.add(AuditEvent(
        id=_audit_id(), actor_id=None, action="import.charge_correction", target_type="group",
        target_id=None, created_at=utcnow(),
        detail=safe_fields({
            "reclassified": rewritten, "blocked": plan["blocked"],
            "source_status": plan["source_status"], "usage_updates": usage_updates,
        }),
    ))
    plan["reclassify"] = rewritten
    plan["customers_changed"] = False
    plan["applied"] = True
    return plan


def _group_decision(source: dict, source_id: str, group: Group) -> dict:
    periodic = [name for name in PERIODIC_ATTRS if name in source["group_attrs"].get(source_id, {})]
    charge_id = source["group_attrs"].get(source_id, {}).get("charge")
    rules = source["rules"].get(str(charge_id), []) if charge_id else []
    classified = classify_charge(rules)
    base = {
        "source_id": source_id, "name": group.name, "charge_id": charge_id,
        "basis": classified["basis"], "bytes": classified.get("bytes"),
        "rule_id": classified.get("rule_id"), "description": classified.get("description"),
        "cpmb": classified.get("cpmb"), "reason": classified.get("reason"),
    }
    if periodic:
        return {**base, "action": "blocked", "reason": "periodic_attribute"}
    if classified["ambiguous"]:
        return {**base, "action": "blocked"}
    if classified["basis"] == "unlimited":
        if group.traffic_quota_bytes is None and group.monthly_bytes is None and group.renewal_bytes is None:
            return {**base, "action": "unchanged"}
        return {**base, "action": "unexplained", "reason": "unlimited_has_quota"}
    if classified["basis"] == "lifetime":
        return {**base, "action": "blocked", "reason": "lifetime_not_in_this_backup"}
    allowance = classified["bytes"]
    if group.traffic_quota_bytes == allowance and group.monthly_bytes == allowance:
        return {**base, "action": "reclassify_renewal"}
    return {**base, "action": "unexplained", "reason": "allowance_mismatch"}


def _source(engine) -> dict:
    with engine.connect() as connection:
        rules: dict[str, list[dict]] = {}
        for row in connection.execute(text("""
            SELECT r.charge_id, r.charge_rule_id, r.charge_rule_description, r.charge_rule_priority,
                   a.attr_name, a.attr_value
            FROM charge_rules r
            LEFT JOIN charge_rule_attrs a ON a.charge_rule_id = r.charge_rule_id
            ORDER BY r.charge_id, r.charge_rule_id
        """)).mappings():
            bucket = rules.setdefault(str(row["charge_id"]), [])
            ident = str(row["charge_rule_id"])
            found = next((item for item in bucket if item["rule_id"] == ident), None)
            if found is None:
                found = {
                    "rule_id": ident, "description": row["charge_rule_description"],
                    "priority": row["charge_rule_priority"], "attrs": {},
                }
                bucket.append(found)
            if row["attr_name"]:
                found["attrs"][row["attr_name"]] = row["attr_value"]
        group_attrs: dict[str, dict] = {}
        for row in connection.execute(text("SELECT group_id, attr_name, attr_value FROM group_attrs")).mappings():
            group_attrs.setdefault(str(row["group_id"]), {})[row["attr_name"]] = row["attr_value"]
        locked = {
            str(row["user_id"]): str(row["attr_value"]).lower() == "true"
            for row in connection.execute(text(
                "SELECT user_id, attr_value FROM user_attrs WHERE attr_name = 'lock'"
            )).mappings()
        }
        users = {}
        for row in connection.execute(text(
            "SELECT user_id, group_id, status, CAST(charge_rule_usages AS TEXT) AS usages FROM users"
        )).mappings():
            users[str(row["user_id"])] = {
                "group_id": row["group_id"], "status": row["status"],
                "usages": row["usages"], "locked": locked.get(str(row["user_id"]), False),
            }
    return {"rules": rules, "group_attrs": group_attrs, "users": users}


def _links(db, source_table: str, local_table: str) -> dict[str, str]:
    rows = db.scalars(select(ImportLink).where(
        ImportLink.source_table == source_table, ImportLink.local_table == local_table)).all()
    return {row.source_id: row.local_id for row in rows}


def _audit_id() -> str:
    import uuid
    return str(uuid.uuid4())
