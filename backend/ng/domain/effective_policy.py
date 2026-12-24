"""The policy a customer actually has, and where each part comes from. The GROUP defines the subscription policy; a customer inherits it; an explicit override made after creation takes
precedence. Inheritance is an EXPLICIT state: `customers.session_cap_override IS NULL` / `customers.quota_mode IN (NULL, 'inherit')` mean "inherit", whatever number the group holds, and
a stored number that happens to equal the group's is still an override (it keeps its value when the group changes).

    Effective Multi-Login   = the customer's override when set, otherwise the group's value, then tightened by the ISP ceilings (the number the session engine enforces).
    Effective traffic quota = the customer's override (Unlimited or a fixed amount) when set, otherwise the group's allowance.

Nothing here writes anything: editing a policy must never rotate a password, recreate a service account, reset usage or expiry, or disconnect a session.
"""
from ng.domain.policy import binding_quota, effective_traffic_quota

OVERRIDE_QUOTA_MODES = frozenset({"unlimited", "limited"})


def multi_login(customer, group, admitted: int | None = None) -> dict:
    """`admitted` is the cap the admission engine computed (after the ISP ceilings), when the caller has it."""
    override = customer.session_cap_override
    raw = override if override is not None else group.session_cap
    effective = raw if admitted is None else admitted
    return {"value": effective, "source": "customer" if override is not None else "group", "group_value": group.session_cap,
            "customer_override": override, "limited_by_isp": effective != raw}


def traffic(customer, group) -> dict:
    basis, allowance, used = binding_quota(customer, group)
    mode = customer.quota_mode if customer.quota_mode in OVERRIDE_QUOTA_MODES else "inherit"
    group_bytes = effective_traffic_quota(None, None, group.traffic_quota_bytes, group.quota_mode)
    return {"mode": "unlimited" if allowance is None else "limited", "bytes": allowance, "source": "customer" if mode != "inherit" else "group",
            "customer_mode": mode, "customer_bytes": customer.traffic_quota_bytes if mode == "limited" else None,
            "group_bytes": group_bytes, "group_unlimited": group_bytes is None, "basis": basis, "used_bytes": used}


def describe(customer, group, admitted: int | None = None) -> dict:
    return {"multi_login": multi_login(customer, group, admitted), "traffic": traffic(customer, group)}
