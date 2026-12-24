"""Schema 55 cleanup for retired Telegram emergency transport data."""

import json

from sqlalchemy import text

from ng.telegram.vpn_profiles import Invalid, METHODS, default_policy, validate_policy


def migrate_egress(connection):
    row = connection.execute(text(
        "SELECT policy_json, profiles_json, state_json FROM telegram_egress WHERE id = 'default'"
    )).mappings().one_or_none()
    if row is None:
        return

    raw_policy = json.loads(row["policy_json"] or "[]")
    compatible = [item for item in raw_policy if isinstance(item, dict) and item.get("id") != "l2tp"]
    try:
        policy = validate_policy(compatible) if raw_policy else default_policy()
    except Invalid:
        policy = [{"id": method, "enabled": False} for method in METHODS]

    stored = json.loads(row["profiles_json"] or "{}")
    retired = stored.pop("l2tp", {})
    catalog = stored.get("catalog", {})
    retired_ids = {ident for ident, item in catalog.items() if item["method"] == "l2tp"}
    if retired.get("catalog_id") and retired["catalog_id"] not in catalog:
        retired_ids.add(retired["catalog_id"])
    for ident in retired_ids:
        catalog.pop(ident, None)

    mode = stored.get("connection_mode") or {}
    if mode.get("preferred") == "l2tp":
        # A manual pin stays closed until the Owner chooses another method.
        mode["preferred"] = None

    state = json.loads(row["state_json"] or "{}")
    for key in ("methods", "checks", "tests"):
        if key in state:
            state[key].pop("l2tp", None)
    if state.get("active") == "l2tp":
        state.pop("active")
    # Previous failures, switches and the last successful path are historical evidence.
    connection.execute(text("""
        UPDATE telegram_egress SET policy_json=:policy, profiles_json=:profiles, state_json=:state
        WHERE id='default'
    """), {"policy": json.dumps(policy), "profiles": json.dumps(stored), "state": json.dumps(state)})

    if not retired_ids:
        return

    for bot in connection.execute(text("SELECT id, connectivity_json FROM telegram_bots")).mappings().all():
        config = json.loads(bot["connectivity_json"] or "{}")
        if config.get("profile_id") in retired_ids:
            # Named modes with fail_closed stay closed. Fail-open modes retain
            # their existing policy fallback and can be assigned a new profile.
            config["profile_id"] = None
            connection.execute(text("UPDATE telegram_bots SET connectivity_json=:config WHERE id=:id"),
                               {"config": json.dumps(config), "id": bot["id"]})
