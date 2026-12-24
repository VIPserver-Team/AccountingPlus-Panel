"""What a NEW customer of one ISP in one group gets, as the server resolves it. Both create forms (one customer, and a batch) show exactly this and nothing the
browser worked out itself: validity, quota, session cap and services all come from the group (the services narrowed by the creating ISP's own ceiling)."""

from ng.business.services import preview_entitlement


def _quota(group) -> dict:
    lifetime, renewal = group.traffic_quota_bytes, group.renewal_bytes
    if lifetime and renewal:
        basis, allowance = "mixed", lifetime
    elif renewal:
        basis, allowance = "renewal", renewal
    elif lifetime:
        basis, allowance = "lifetime", lifetime
    else:
        basis, allowance = "unlimited", None
    return {"basis": basis, "bytes": allowance, "renewal_bytes": renewal, "mode": group.quota_mode or "group"}


def group_policy(db, group, reseller_id, relative_seconds, expires_at) -> dict:
    """`relative_seconds` / `expires_at` are the group's own validity (already resolved by the directory); nothing here invents a default."""
    families = preview_entitlement(db, reseller_id, group)
    days = relative_seconds // 86400 if relative_seconds and relative_seconds % 86400 == 0 else None
    return {
        "source": "group",
        "validity": {"relative_seconds": relative_seconds, "days": days, "expires_at": expires_at.isoformat() if expires_at else None,
                     "kind": "relative" if relative_seconds else ("absolute" if expires_at else "none")},
        "quota": _quota(group),
        "session_cap": group.session_cap,
        "services": [row["id"] for row in families if row["entitled"]],
        "families": families,
        "wireguard_group_id": group.wireguard_group_id,
    }
