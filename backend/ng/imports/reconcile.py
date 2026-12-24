"""Reconcile what the importer will create against the source, user by user and ISP by ISP. Read only; never holds a password.

Two independent measures are compared:
  * the SOURCE counts, taken by SQL straight from the restored IBSng tables (`public["source_stats"]`: per `users.isp_id` and, with a recursive
    query over `isp.isp_parent_id`, per branch), and
  * the PROJECTION, worked out by the importer's own mapping (`hierarchy.analyze`).
They must agree for every ISP, every source user id must be either projected or excluded with a reason, and nothing may be unresolved. A
file that did not come from a database (a JSON or COPY export) has no independent source counts: the report says so.
"""
from ng.imports import hierarchy

EXCLUSION_NO_USERNAME = "no_username_row"


def build(public: dict, analysis: dict) -> dict:
    nodes = analysis["nodes"]
    stats = public.get("source_stats")
    ids = analysis["all_user_ids"]
    named = analysis["named_users"]
    excluded = analysis["excluded_no_username"]
    unresolved = len(analysis["unresolved_owner"]) + len(analysis["unresolved_group"])
    projected_by_isp = {ident: len(users) for ident, users in analysis["customers_of"].items()}
    problems = []
    rows = []
    for ident in analysis["order"]:
        node = nodes[ident]
        source_direct = source_subtree = None
        if stats:
            source_direct = (stats["per_isp"].get(ident) or {"named": 0})["named"]
            source_subtree = (stats["subtree"].get(ident) or {"named": 0})["named"]
        projected_direct = projected_by_isp.get(ident, 0)
        projected_subtree = node["subtree_customers"]
        row = {"source_isp_id": ident, "name": node["name"], "parent_source_id": node["source_parent_id"],
               "source_direct_all_rows": (stats["per_isp"].get(ident) or {"all": 0})["all"] if stats else None,
               "source_direct": source_direct, "preview_direct": projected_direct,
               "direct_difference": None if source_direct is None else projected_direct - source_direct,
               "source_subtree": source_subtree, "preview_subtree": projected_subtree,
               "subtree_difference": None if source_subtree is None else projected_subtree - source_subtree,
               "state": "owner" if node["owner_root"] else ("hidden" if not node["visible"] else "shown")}
        rows.append(row)
        if (row["direct_difference"] or 0) or (row["subtree_difference"] or 0):
            problems.append({"kind": "isp_count_mismatch", "source_isp_id": ident, "name": node["name"],
                             "direct_difference": row["direct_difference"], "subtree_difference": row["subtree_difference"]})
    projected_total = sum(projected_by_isp.values())
    source_users = stats["users_total"] if stats else len(ids)
    distinct = stats["users_distinct"] if stats else len(set(ids))
    explained = projected_total + len(excluded) + unresolved
    unexplained = source_users - explained
    if stats:
        if source_users != len(ids):
            problems.append({"kind": "rows_read_differ_from_source", "source": source_users, "read": len(ids)})
        if stats["users_without_username_total"] != len(excluded):
            problems.append({"kind": "excluded_count_differs", "source": stats["users_without_username_total"], "importer": len(excluded)})
        elif stats["users_without_username_total"] <= len(stats["users_without_username_row"]) + len(stats.get("users_voip_only") or []) \
                and {str(i) for i in stats["users_without_username_row"]} | {str(i) for i in stats.get("users_voip_only") or []} != {str(i) for i in excluded}:
            problems.append({"kind": "excluded_ids_differ", "source": stats["users_without_username_total"], "importer": len(excluded)})
    if unexplained:
        problems.append({"kind": "unexplained_users", "count": unexplained})
    if unresolved:
        problems.append({"kind": "unresolved_ownership", "owner": len(analysis["unresolved_owner"]), "group": len(analysis["unresolved_group"])})
    voip_only = set(str(i) for i in (stats or {}).get("users_voip_only") or [])
    bare = [uid for uid in excluded if uid not in voip_only]
    voip = [uid for uid in excluded if uid in voip_only]
    reasons = []
    if bare:
        reasons.append({"reason": EXCLUSION_NO_USERNAME, "count": len(bare), "user_ids": bare[:200], "all_listed": len(bare) <= 200,
                        "exclusion_correct": True, "must_import": False,
                        "explanation": "No normal_users and no voip_users row and no attributes: an incomplete account that cannot be a login. "
                                       "Nothing is invented for it."})
    if voip:
        reasons.append({"reason": "voip_only_not_imported", "count": len(voip), "user_ids": voip[:200], "all_listed": len(voip) <= 200,
                        "exclusion_correct": True, "must_import": False, "explanation": "A VoIP-only account is not a VPN customer; AccountingPlus has no VoIP service."})
    return {
        "independent_source_counts": bool(stats),
        "ui_total": source_users, "distinct_user_ids": distinct, "rows_read": len(ids),
        "eligible": len(named), "projected_customers": projected_total, "excluded": len(excluded), "excluded_reasons": reasons,
        "unresolved_owner": analysis["unresolved_owner"][:50], "unresolved_owner_count": len(analysis["unresolved_owner"]),
        "unresolved_group": analysis["unresolved_group"][:50], "unresolved_group_count": len(analysis["unresolved_group"]),
        "fallback_owner_assignments": 0, "unexplained": unexplained, "per_isp": rows, "problems": problems,
        "ok": not problems and unexplained == 0,
        "username_rows": stats["normal_username_rows"] if stats else len(named),
        "usernames_distinct": stats["normal_usernames_distinct"] if stats else len(set(named.values())),
        "usernames_distinct_case_insensitive": stats["normal_usernames_distinct_ci"] if stats else len({v.lower() for v in named.values()}),
        "owner_root": analysis["owner_root"], "owner": hierarchy.OWNER,
    }
