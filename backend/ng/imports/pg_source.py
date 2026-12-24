"""Read an isolated restored IBSng database. Production IBSng is never contacted.

Ownership: a customer belongs to the ISP in `users.isp_id` (the column IBSng itself shows as the owner). The group's own ISP
(`groups.isp_id`) says who owns the GROUP, not who owns the people in it: groups are shared, so reading ownership from them put 6,396 of
a real file's customers under one ISP. `users.first_login` is an integer (epoch seconds), not a timestamp.

The database name must be an isolated restore created for this import. Passwords
are classified in SQL and are not returned except for the two encodings
AccountingPlus can hold: a long plaintext password, which is rehashed later, and
a 32-hex NT hash. Every imported customer is still created disabled.
"""

import re
from datetime import datetime, timezone

from sqlalchemy import text

from ng.imports.charges import classify_charge
from ng.imports.parse import classify_password

SOURCE_NAME = re.compile(r"^vpnplus_ibsng_src_[0-9a-f]{8}$")
SENSITIVE_AUDIT = ("password", "secret", "credit", "deposit")
# Closed connection history and the audit trail are not customer records. Above this many rows they are not loaded into the preview (their
# counts are still reported), so a very large archive cannot exhaust memory; customer usage counters come from user_attrs, not from here.
HISTORY_LIMIT = 250_000
TIMESTAMP_COLUMNS = ("creation_date", "nearest_exp_date", "first_login")


def read_database(engine) -> tuple[dict, dict, dict]:
    with engine.connect() as connection:
        connection = connection.execution_options(postgresql_readonly=True, isolation_level="REPEATABLE READ")
        history = _count(connection, "SELECT count(*) FROM connection_log WHERE logout_time IS NOT NULL")
        audit = _count(connection, """
            SELECT count(*) FROM user_audit_log
            WHERE attr_name NOT ILIKE '%password%' AND attr_name NOT ILIKE '%secret%'
              AND attr_name NOT ILIKE '%credit%' AND attr_name NOT ILIKE '%deposit%'""")
        snapshot = {
            "column_types": {row["column_name"]: row["data_type"] for row in _rows(connection, """
                SELECT column_name, data_type FROM information_schema.columns
                WHERE table_schema = 'public' AND table_name = 'users'
                  AND column_name IN ('creation_date', 'nearest_exp_date', 'first_login', 'real_first_login', 'last_login', 'isp_id')
            """)},
            "source_stats": _source_stats(connection),
            "history_rows": history, "audit_rows": audit,
            "isp": _rows(connection, """
                SELECT isp_id, isp_parent_id, isp_name, isp_locked, isp_deposit::text AS isp_deposit,
                       isp_max_online_users_limit, isp_max_registered_users_limit
                FROM isp ORDER BY isp_id
            """),
            "groups": _rows(connection, "SELECT group_id, group_name, status, isp_id FROM groups ORDER BY group_id"),
            "group_attrs": _rows(connection, "SELECT group_id, attr_name, attr_value FROM group_attrs"),
            "charges": _rows(connection, """
                SELECT r.charge_id, r.charge_rule_id, r.charge_rule_description, r.charge_rule_priority,
                       a.attr_name, a.attr_value
                FROM charge_rules r
                LEFT JOIN charge_rule_attrs a ON a.charge_rule_id = r.charge_rule_id
            """),
            "users": _rows(connection, """
                SELECT user_id, isp_id, group_id, status, credits::text AS credits, creation_date::text AS creation_date,
                       nearest_exp_date::text AS nearest_exp_date, first_login::text AS first_login,
                       real_first_login::text AS real_first_login, last_login::text AS last_login,
                       CAST(charge_rule_usages AS TEXT) AS charge_rule_usages
                FROM users ORDER BY user_id
            """),
            "normal_users": _password_rows(connection),
            "user_attrs": _rows(connection, "SELECT user_id, attr_name, attr_value FROM user_attrs"),
            "ras": _rows(connection, """
                SELECT ras_id, ras_description, host(ras_ip) AS ras_ip,
                       (radius_secret IS NOT NULL AND radius_secret <> '') AS secret_present
                FROM ras ORDER BY ras_id
            """),
            "connection_log": (_rows(connection, """
                SELECT connection_log_id, user_id, login_time::text AS login_time,
                       logout_time::text AS logout_time, ras_id
                FROM connection_log
                WHERE logout_time IS NOT NULL
            """) if history <= HISTORY_LIMIT else []),
            "admin": _rows(connection, """
                SELECT admin_id, admin_username, admin_isp_id, admin_locked,
                       CASE
                         WHEN admin_password IS NULL OR admin_password = '' THEN 'missing'
                         WHEN admin_password LIKE '$1$%%' THEN 'md5crypt'
                         WHEN admin_password LIKE '$$$%%' THEN 'sha512'
                         WHEN admin_password LIKE '1$1%%' THEN 'bcrypt'
                         WHEN admin_password ~ '^[0-9a-fA-F]{32}$' THEN 'ntlm'
                         ELSE 'reset_required'
                       END AS password_class
                FROM admin ORDER BY admin_id
            """),
            "admin_perms": _rows(connection, "SELECT admin_id, perm_name FROM admin_perms"),
            "audit_kept": (_rows(connection, """
                SELECT user_audit_log, object_id, attr_name, change_time::text AS change_time
                FROM user_audit_log
                WHERE attr_name NOT ILIKE '%%password%%'
                  AND attr_name NOT ILIKE '%%secret%%'
                  AND attr_name NOT ILIKE '%%credit%%'
                  AND attr_name NOT ILIKE '%%deposit%%'
            """) if audit <= HISTORY_LIMIT else []),
            "audit_skipped": int(connection.execute(text("""
                SELECT count(*) FROM user_audit_log
                WHERE attr_name ILIKE '%password%' OR attr_name ILIKE '%secret%'
                   OR attr_name ILIKE '%credit%' OR attr_name ILIKE '%deposit%'
            """)).scalar() or 0),
            "voip_users": (int(connection.execute(text("SELECT count(*) FROM voip_users")).scalar() or 0)
                           if connection.execute(text("SELECT to_regclass('public.voip_users')")).scalar() else 0),
        }
    return build_public(snapshot)


def build_public(snapshot: dict) -> tuple[dict, dict, dict]:
    """Turn fetched rows into the importer's public tables. No password value remains."""
    plans_by_charge = _plans(snapshot.get("charges") or [])
    group_attrs = [dict(row) for row in snapshot.get("group_attrs") or []]
    charge_of = {}
    rel_of = {}
    for row in group_attrs:
        if row.get("attr_name") == "charge":
            charge_of[str(row.get("group_id"))] = str(row.get("attr_value"))
        if row.get("attr_name") == "rel_exp_date":
            rel_of[str(row.get("group_id"))] = row.get("attr_value")
    charge_plans = {}
    limited_groups = 0
    for group_id, charge_id in charge_of.items():
        plan = dict(plans_by_charge.get(charge_id) or {"basis": "unlimited", "bytes": None, "ambiguous": False})
        charge_plans[group_id] = plan
        if plan.get("basis") in {"renewal", "lifetime"} and not plan.get("ambiguous"):
            limited_groups += 1
    user_attrs = [dict(row) for row in snapshot.get("user_attrs") or [] if row.get("attr_name") != "normal_password_last_change"]
    present = {(str(row.get("user_id")), row.get("attr_name")) for row in user_attrs}
    users = []
    expiry = 0
    for row in snapshot.get("users") or []:
        source = str(row.get("user_id"))
        item = {
            "user_id": row.get("user_id"),
            "isp_id": row.get("isp_id"),                       # the owner: users.isp_id, never the group's ISP
            "group_id": row.get("group_id"),
            "status": row.get("status"),
            "charge_rule_usages": row.get("charge_rule_usages"),
            "creation_date": row.get("creation_date"),
            "real_first_login": row.get("real_first_login"),
            "last_login": row.get("last_login"),
            "credit": row.get("credits") if row.get("credits") not in {None, "", "{0}", "{0.00}"} else "0",
        }
        users.append(item)
        # `source_ts` keeps the file's own timestamp text. A value that carries an offset is exact; a naive one (a column without time zone)
        # is read in the time zone the Owner confirms in the preview, so the epoch written here is only the UTC reading of it.
        if (source, "abs_exp_date") not in present and row.get("nearest_exp_date"):
            user_attrs.append({"user_id": source, "attr_name": "abs_exp_date", "attr_value": _unix_text(row.get("nearest_exp_date")),
                               "source_ts": str(row.get("nearest_exp_date"))})
            expiry += 1
        if (source, "first_login") not in present and str(row.get("first_login") or "").strip() not in {"", "None"}:
            epoch = _unix_text(row.get("first_login"))                  # an integer column: epoch seconds, already exact
            entry = {"user_id": source, "attr_name": "first_login", "attr_value": epoch}
            if not _is_epoch(row.get("first_login")):
                entry["source_ts"] = str(row.get("first_login"))
            user_attrs.append(entry)
        if (source, "rel_exp_date") not in present and rel_of.get(str(row.get("group_id"))):
            user_attrs.append({"user_id": source, "attr_name": "rel_exp_date", "attr_value": rel_of[str(row.get("group_id"))]})
    normal = []
    secrets = {"users": {}, "admins": {}}
    for row in snapshot.get("normal_users") or []:
        kind = row.get("password_class") or classify_password(row.get("normal_password"))
        source = str(row.get("user_id"))
        normal.append({"user_id": row.get("user_id"), "normal_username": row.get("normal_username"), "password_class": kind})
        if kind in {"plaintext", "ntlm"} and row.get("normal_password"):
            secrets["users"][source] = {"kind": kind, "value": row.get("normal_password")}
    policy = {
        "limited_groups": limited_groups,
        "unlimited_groups": len(snapshot.get("groups") or []) - limited_groups,
        "expiry_dates": expiry,
        "relative_expiry_groups": len(rel_of),
        "sensitive_audit_skipped": int(snapshot.get("audit_skipped") or 0),
        "voip_users": int(snapshot.get("voip_users") or 0),
        "timestamp_columns": dict(snapshot.get("column_types") or {}),
        "zone_evidence": zone_evidence(snapshot),
        "history_rows": int(snapshot.get("history_rows") or 0),
        "audit_rows": int(snapshot.get("audit_rows") or 0),
        "history_loaded": len(snapshot.get("connection_log") or []),
        "history_limit": HISTORY_LIMIT,
        "customers_disabled": False,                  # the Owner's import policy enables every imported customer; the source state is kept as metadata
        "charge_plans": {key: {"basis": value.get("basis"), "bytes": value.get("bytes")} for key, value in charge_plans.items()},
    }
    public = {
        "isp": [_text_row(row) for row in snapshot.get("isp") or []],
        "groups": [_text_row(row) for row in snapshot.get("groups") or []],
        "group_attrs": [_text_row(row) for row in group_attrs],
        "users": users,
        "normal_users": normal,
        "user_attrs": [_text_row(row) for row in user_attrs],
        "ras": [_ras_row(row) for row in snapshot.get("ras") or []],
        "connection_log": [_text_row(row) for row in snapshot.get("connection_log") or []],
        "user_audit_log": [_text_row(row) for row in snapshot.get("audit_kept") or []],
        "admin": [_text_row(row) for row in snapshot.get("admin") or []],
        "admin_perms": [_text_row(row) for row in snapshot.get("admin_perms") or []],
        "voip_users": [{"user_id": index} for index in range(int(snapshot.get("voip_users") or 0))],
        "charge_plans": charge_plans,
        "source_stats": snapshot.get("source_stats"),
    }
    return public, secrets, policy


def _plans(rows: list[dict]) -> dict:
    by_charge: dict[str, dict] = {}
    for row in rows:
        charge_id = str(row.get("charge_id"))
        rule_id = str(row.get("charge_rule_id") or "1")
        rules = by_charge.setdefault(charge_id, {})
        rule = rules.setdefault(rule_id, {
            "rule_id": rule_id,
            "description": row.get("charge_rule_description") or "",
            "priority": row.get("charge_rule_priority"),
            "attrs": {},
        })
        if row.get("attr_name"):
            rule["attrs"][row.get("attr_name")] = row.get("attr_value")
        elif row.get("attr_value") not in {None, ""}:
            rule["attrs"]["max_rule_traffic_usage"] = row.get("attr_value")
    return {charge_id: classify_charge(list(rules.values())) for charge_id, rules in by_charge.items()}


def _password_rows(connection) -> list[dict]:
    statement = text("""
        SELECT user_id, normal_username, normal_password,
               CASE
                 WHEN normal_password IS NULL OR normal_password = '' THEN 'missing'
                 WHEN normal_password LIKE '$1$%' THEN 'md5crypt'
                 WHEN normal_password LIKE '$$$%' THEN 'sha512'
                 WHEN normal_password LIKE '1$1%' THEN 'bcrypt'
                 WHEN normal_password ~ '^[0-9a-fA-F]{32}$' THEN 'ntlm'
                 WHEN normal_password ~ '[[:space:]]' THEN 'unsupported'
                 WHEN char_length(normal_password) BETWEEN 1 AND 128 THEN 'plaintext'
                 ELSE 'unsupported'
               END AS password_class
        FROM normal_users
    """)
    rows = []
    for row in connection.execute(statement).mappings().all():
        item = {"user_id": row["user_id"], "normal_username": row["normal_username"], "password_class": row["password_class"]}
        if row["password_class"] in {"plaintext", "ntlm"}:
            item["normal_password"] = row["normal_password"]
        rows.append(item)
    return rows


def _count(connection, statement: str) -> int:
    return int(connection.execute(text(statement)).scalar() or 0)


def _rows(connection, statement: str) -> list[dict]:
    return [dict(row) for row in connection.execute(text(statement)).mappings().all()]


def _ras_row(row: dict) -> dict:
    item = _text_row(row)
    item["secret_present"] = "1" if row.get("secret_present") in {True, "t", "true", "True", "1"} else ""
    return item


def _text_row(row: dict) -> dict:
    return {key: None if value is None else str(value) for key, value in row.items()}


def _positive(value):
    try:
        number = int(str(value).split(",")[0])
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _is_epoch(value) -> bool:
    text_value = str(value if value is not None else "").strip()
    return text_value.lstrip("-").isdigit()


def zone_evidence(snapshot: dict) -> dict:
    """How far IBSng's naive timestamps are from UTC, measured on the file itself: IBSng computes `nearest_exp_date` (a timestamp WITHOUT time zone)
    from `first_login` (epoch, so exact) plus the group's `rel_exp_date`. The gap between the two is the server's UTC offset."""
    rel = {str(row.get("group_id")): _positive(row.get("attr_value")) for row in snapshot.get("group_attrs") or [] if row.get("attr_name") == "rel_exp_date"}
    gaps = {}
    for row in snapshot.get("users") or []:
        first, near, relative = row.get("first_login"), row.get("nearest_exp_date"), rel.get(str(row.get("group_id")))
        if not relative or not _is_epoch(first) or not near:
            continue
        try:
            naive = datetime.fromisoformat(str(near).replace(" ", "T")).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        gap = int(naive.timestamp()) - int(first) - relative
        gaps[gap] = gaps.get(gap, 0) + 1
    total = sum(gaps.values())
    if not total:
        return {"samples": 0}
    offset, count = max(gaps.items(), key=lambda item: item[1])
    return {"samples": total, "offset_seconds": offset, "agree": count, "share": round(count / total, 4)}


def _source_stats(connection) -> dict:
    """Counts taken straight from the restored tables, independent of the importer's own mapping, so the preview can be checked against them."""
    def rows(sql):
        return [tuple(row) for row in connection.execute(text(sql)).all()]
    has_voip = bool(connection.execute(text("SELECT to_regclass('public.voip_users')")).scalar())
    named = "EXISTS (SELECT 1 FROM normal_users n WHERE n.user_id = u.user_id AND n.normal_username IS NOT NULL AND n.normal_username <> '')"
    voip = "EXISTS (SELECT 1 FROM voip_users v WHERE v.user_id = u.user_id)" if has_voip else "false"
    totals = rows(f"SELECT count(*), count(DISTINCT u.user_id), count(*) FILTER (WHERE {named}) FROM users u")[0]
    voip_only = [int(row[0]) for row in rows(f"SELECT u.user_id FROM users u WHERE NOT {named} AND {voip} ORDER BY u.user_id LIMIT 2000")]
    without = [int(row[0]) for row in rows(f"SELECT u.user_id FROM users u WHERE NOT {named} AND NOT {voip} ORDER BY u.user_id LIMIT 2000")]
    per_isp = {str(row[0]): {"all": int(row[1]), "named": int(row[2])} for row in rows(
        f"SELECT u.isp_id, count(*), count(*) FILTER (WHERE {named}) FROM users u GROUP BY u.isp_id")}
    subtree = {str(row[0]): {"all": int(row[1]), "named": int(row[2])} for row in rows(f"""
        WITH RECURSIVE t(root, id) AS (SELECT isp_id, isp_id FROM isp UNION ALL SELECT t.root, i.isp_id FROM t JOIN isp i ON i.isp_parent_id = t.id)
        SELECT t.root, count(u.user_id), count(u.user_id) FILTER (WHERE {named}) FROM t LEFT JOIN users u ON u.isp_id = t.id GROUP BY t.root""")}
    usernames = rows("SELECT count(*), count(DISTINCT normal_username), count(DISTINCT lower(normal_username)) FROM normal_users")[0]
    return {"users_total": int(totals[0]), "users_distinct": int(totals[1]), "users_named": int(totals[2]), "users_without_username_row": without, "users_voip_only": voip_only,
            "users_without_username_total": int(totals[0]) - int(totals[2]), "per_isp": per_isp, "subtree": subtree,
            "normal_username_rows": int(usernames[0]), "normal_usernames_distinct": int(usernames[1]), "normal_usernames_distinct_ci": int(usernames[2]),
            "voip_table_present": has_voip}


def _unix_text(value) -> str:
    if _is_epoch(value):
        return str(int(str(value).strip()))
    text_value = str(value).replace(" ", "T")
    try:
        parsed = datetime.fromisoformat(text_value)
    except ValueError:
        return "0"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return str(int(parsed.timestamp()))
