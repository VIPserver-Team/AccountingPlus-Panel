"""IBSng revision 150 charge-rule traffic semantics.

`max_rule_traffic_usage` is a byte cap for one charge rule. The UI divides it
by 1048576 to display mebibytes. Usage of that rule is stored on the user and
is cleared by an explicit renew, unless the rule's `dont_reset_usage` value
includes the RENEW bit. A calendar month is a separate attribute
(`periodic_reset_month_rule_usage` or `traffic_periodic_accounting_monthly`).
A traffic number on a charge rule is not itself a monthly limit. `cpmb` is a
retired credit price and is not an allowance.
"""

SOURCE_STATUS = {0: "package", 1: "recharged", 2: "temporary_extended"}


def source_status_name(value) -> str | None:
    try:
        return SOURCE_STATUS[int(value)]
    except (TypeError, ValueError, KeyError):
        return None


def classify_charge(rules: list[dict]) -> dict:
    """Classify one charge from its rules.

    Each rule is ``{"rule_id", "description", "priority", "attrs"}``.
    An extra rule beside the single traffic cap is left unresolved: the cap is
    reported, and ``ambiguous`` stays true so the caller does not rewrite it.
    """
    traffic = []
    for rule in rules:
        attrs = rule.get("attrs") or {}
        number = _positive(attrs.get("max_rule_traffic_usage"))
        if number is None:
            continue
        traffic.append({
            "rule_id": str(rule.get("rule_id")),
            "description": str(rule.get("description") or ""),
            "priority": rule.get("priority"),
            "bytes": number,
            "dont_reset_renew": _renew_bit(attrs.get("dont_reset_usage")),
            "cpmb": attrs.get("cpmb"),
        })
    if not traffic:
        return {"basis": "unlimited", "bytes": None, "ambiguous": False, "reason": None, "rules": len(rules)}
    if len(traffic) > 1:
        return {
            "basis": "unchanged", "bytes": None, "ambiguous": True,
            "reason": "multiple_traffic_rules", "rules": len(rules), "traffic_rules": len(traffic),
        }
    chosen = traffic[0]
    extras = [rule for rule in rules if str(rule.get("rule_id")) != chosen["rule_id"]]
    if extras:
        return {
            "basis": "unchanged", "bytes": chosen["bytes"], "ambiguous": True,
            "reason": "extra_rule", "rule_id": chosen["rule_id"],
            "description": chosen["description"], "rules": len(rules),
            "extra_rules": [str(rule.get("description") or rule.get("rule_id")) for rule in extras],
        }
    basis = "lifetime" if chosen["dont_reset_renew"] else "renewal"
    return {
        "basis": basis, "bytes": chosen["bytes"], "ambiguous": False, "reason": None,
        "rule_id": chosen["rule_id"], "description": chosen["description"],
        "cpmb": None if chosen["cpmb"] in {None, ""} else str(chosen["cpmb"]),
        "rules": 1,
    }


def traffic_used(raw, rule_id: str) -> int | None:
    """Traffic bytes already consumed for one rule. Missing usage is zero.

    ``None`` means the stored document is not the revision 150 shape and must
    not be treated as zero.
    """
    if raw is None or raw == "":
        return 0
    import json
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    triple = data.get(str(rule_id))
    if triple is None:
        return 0
    if not isinstance(triple, (list, tuple)) or len(triple) < 3:
        return None
    try:
        return int(triple[2])
    except (TypeError, ValueError):
        return None


def _positive(value) -> int | None:
    try:
        number = int(str(value).split(",")[0])
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _renew_bit(value) -> bool:
    try:
        return bool(int(str(value)) & 1)
    except (TypeError, ValueError):
        return False
