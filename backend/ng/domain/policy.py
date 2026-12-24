import json
from dataclasses import dataclass
from datetime import datetime, timedelta

from ng.timeutil import aware

CLASSIC_PROTOCOLS = frozenset({"openvpn", "sstp", "l2tp", "ikev2"})
# Policy names a group may allow. ssh_tls is not an adapter, so it is not in this set.
POLICY_PROTOCOLS = (
    "l2tp", "sstp", "openvpn", "ikev2",
    "wireguard", "ssh",
    "vless", "vmess", "trojan", "shadowsocks",
)
UNLIMITED = -1
SUPPORTED_AUTH = frozenset({"pap", "mschapv2", "eap-mschapv2"})
PERIODS = frozenset({"daily", "weekly", "monthly"})


@dataclass(frozen=True)
class AdmissionPolicy:
    customer_id: str | None
    allowed: bool
    deny_reason: str | None
    session_cap: int = 1
    traffic_quota_bytes: int | None = None
    online_time_quota_seconds: int | None = None
    expires_at: datetime | None = None
    session_timeout: int | None = None
    idle_timeout: int | None = None
    interim_seconds: int = 120
    must_disconnect: bool = False
    subservice_cap: int | None = None
    isp_max_session_cap: int = 0


def effective_traffic_quota(mode: str | None, customer_bytes: int | None, group_bytes: int | None,
                            group_mode: str | None = None) -> int | None:
    """Per-user override, then the group allowance. A missing user mode is inherit.

    `group_mode` is set only when an administrator saved Unlimited or Limited.
    A null group mode keeps the stored byte column, including a missing cap.
    """
    if mode == "unlimited":
        return None
    if mode == "limited":
        if customer_bytes is None or int(customer_bytes) < 1:
            return 0
        return int(customer_bytes)
    if group_mode == "unlimited":
        return None
    if group_mode == "limited":
        if group_bytes is None or int(group_bytes) < 1:
            return 0
        return int(group_bytes)
    return None if group_bytes is None else int(group_bytes)


def binding_quota(customer, group) -> tuple[str, int | None, int]:
    """The one traffic allowance that admits this customer, plus bytes already used.

    A lifetime override replaces the group package. A renewal allowance is not
    also a lifetime or monthly cap. Periodic buckets stay on their own counters.
    """
    used_total = int(customer.bytes_in or 0) + int(customer.bytes_out or 0)
    mode = customer.quota_mode
    if mode == "unlimited":
        return "unlimited", None, used_total
    if mode == "limited":
        allowance = effective_traffic_quota(mode, customer.traffic_quota_bytes, None)
        return "lifetime", allowance, used_total
    if (group is not None and group.quota_mode == "unlimited" and group.renewal_bytes is None
            and group.traffic_quota_bytes is None):
        return "unlimited", None, used_total
    if group is not None and group.renewal_bytes is not None and group.traffic_quota_bytes is None:
        return "renewal", int(group.renewal_bytes), int(customer.renewal_used or 0)
    if group is not None and group.traffic_quota_bytes is not None:
        return "lifetime", int(group.traffic_quota_bytes), used_total
    periodic = None
    if customer.monthly_override_bytes is not None:
        periodic = int(customer.monthly_override_bytes)
    elif group is not None:
        periodic = group.monthly_bytes or group.weekly_bytes or group.daily_bytes
    if periodic is not None:
        return "periodic", int(periodic), used_total
    return "unlimited", None, used_total


def parse_protocols(raw: str) -> set[str]:
    try:
        values = json.loads(raw or "[]")
    except json.JSONDecodeError as exc:
        raise ValueError("protocols_invalid") from exc
    if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
        raise ValueError("protocols_invalid")
    return set(values)


def within_ceiling(child: int, parent: int) -> bool:
    """-1 is unlimited. A child cannot be unlimited when the parent is capped."""
    if child != UNLIMITED and child < 1:
        return False
    if parent == UNLIMITED:
        return True
    if child == UNLIMITED:
        return False
    return child <= parent


def tighter_cap(cap: int, ceiling: int) -> int:
    if ceiling == UNLIMITED:
        return cap
    if cap == UNLIMITED:
        return ceiling
    return min(cap, ceiling)


def effective_expiry(expires_at: datetime | None, relative_seconds: int | None,
                     first_login_at: datetime | None, *, now: datetime | None = None,
                     renew_seconds: int | None = None, renewed_at: datetime | None = None,
                     monthly_expire_day: int | None = None,
                     temp_extend_until: datetime | None = None) -> datetime | None:
    """Earliest natural deadline unless a still-active extension overrides it."""
    return _expiry_deadline(expires_at, relative_seconds, first_login_at, now, renew_seconds,
                            renewed_at, monthly_expire_day, temp_extend_until)[0]


def _expiry_deadline(expires_at, relative_seconds, first_login_at, now, renew_seconds,
                     renewed_at, monthly_expire_day, temp_extend_until):
    if temp_extend_until is not None and now is not None and now < temp_extend_until:
        return temp_extend_until, "temporary_extension"
    deadlines = []
    if expires_at is not None:
        deadlines.append((expires_at, "fixed"))
    if relative_seconds is not None and first_login_at is not None:
        deadlines.append((first_login_at + timedelta(seconds=relative_seconds), "relative"))
    if renew_seconds is not None and renewed_at is not None:
        deadlines.append((renewed_at + timedelta(seconds=renew_seconds), "renewal"))
    if monthly_expire_day is not None and now is not None:
        deadlines.append((monthly_deadline(now, monthly_expire_day), "monthly"))
    return min(deadlines, key=lambda entry: entry[0]) if deadlines else (None, None)


def customer_expiry(customer, now):
    return _expiry_deadline(aware(customer.expires_at), customer.relative_seconds, aware(customer.first_login_at),
                            now, customer.renew_seconds, aware(customer.renewed_at), customer.monthly_expire_day,
                            aware(customer.temp_extend_until))


def expiry_fields(customer, now):
    deadline, source = customer_expiry(customer, now)
    return {"effective_expires_at": deadline.isoformat() if deadline is not None else None, "expiry_source": source}


def monthly_deadline(now: datetime, day: int) -> datetime:
    if day < 1 or day > 28:
        raise ValueError("monthly_expire_day")
    candidate = now.replace(day=day, hour=0, minute=0, second=0, microsecond=0)
    if now < candidate:
        return candidate
    month = candidate.month + 1
    year = candidate.year
    if month == 13:
        month, year = 1, year + 1
    return candidate.replace(year=year, month=month)


def period_window(period: str, now: datetime) -> tuple[datetime, datetime]:
    """UTC window that contains now. Daily starts at 00:00, weekly on Monday, monthly on day 1."""
    if period not in PERIODS:
        raise ValueError("period")
    start = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if period == "daily":
        return start, start + timedelta(days=1)
    if period == "weekly":
        start = start - timedelta(days=start.weekday())
        return start, start + timedelta(days=7)
    next_month = start.replace(day=1)
    month = next_month.month + 1
    year = next_month.year
    if month == 13:
        month, year = 1, year + 1
    return start.replace(day=1), next_month.replace(year=year, month=month, day=1)


def session_cap(group_cap: int, override: int | None, ancestor_ceilings: list[int]) -> int:
    cap = override if override is not None else group_cap
    for ceiling in ancestor_ceilings:
        cap = tighter_cap(cap, ceiling)
    if cap != UNLIMITED and cap < 1:
        raise ValueError("session_cap")
    return cap


def cap_reached(holding: int, cap: int | None) -> bool:
    if cap is None:
        return True
    if cap == UNLIMITED:
        return False
    return holding >= cap


def quota_translation(kind: str, effective_bytes: int | None) -> dict:
    """Say what the backend can enforce. Panel counters are not RADIUS counters."""
    if kind == "radius":
        return {
            "effective_bytes": effective_bytes, "remote_enforced": effective_bytes is not None,
            "capability": "radius_accounting", "mismatch": False,
            "counter_scope": "radius", "merged_with_radius": False,
        }
    return {
        "effective_bytes": effective_bytes, "remote_enforced": False,
        "capability": "unavailable", "mismatch": effective_bytes is not None,
        "counter_scope": "panel_observation" if kind == "sanaei" else "unavailable",
        "merged_with_radius": False, "live_qualified": False,
    }


def protocol_allowed(group_protocols: set[str], requested: str | None) -> bool:
    """An unnamed RADIUS service is not a guess.

    Called-Station-Id, NAS-Port-Id, or Connect-Info can name l2tp, sstp,
    openvpn, or ikev2. NAS-Port-Type and Service-Type do not. Until one of
    those service tokens is present, authorization stays on the previous
    rule: allow when the group still permits any classic protocol.
    """
    if requested in {None, "", "classic", "unknown"}:
        return bool(group_protocols & CLASSIC_PROTOCOLS)
    if requested in {"wireguard", "proxy"}:
        return False
    return requested in group_protocols
