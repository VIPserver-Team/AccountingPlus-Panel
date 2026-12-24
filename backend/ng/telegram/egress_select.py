"""Selection among the Owner's ORDERED Telegram egress methods, with hysteresis. Never flaps.

Generalises the legacy AUTO state machine (VPN-Plus backend/emergency/select.py, revision 3ed3f37) from "direct or one backup" to a
priority list: leave the active method only after FAIL_THRESHOLD consecutive failed checks, and only for a method whose last check
succeeded; return to a higher-priority method only after RECOVER_THRESHOLD consecutive good checks and the minimum dwell time since the
previous switch. It chooses only among the methods it is given (the enabled ones), so a disabled method is never selected and "no
usable method" is the explicit result "none", never an unapproved fallback. Pure: no clock, no I/O.
"""
FAIL_THRESHOLD = 2          # consecutive failed checks before leaving the active method
RECOVER_THRESHOLD = 2       # consecutive good checks before returning to a higher-priority method
MIN_DWELL = 120.0           # seconds between voluntary switches (failback); a failed active method is left at once


def decide(order: list[str], active: str | None, streaks: dict, usable: dict, dwell_ok: bool) -> tuple[str, str]:
    """(method or "none", reason). `order` is the enabled methods, highest priority first; `streaks[m]` has ok_streak/fail_streak;
    `usable[m]` says the method's most recent check succeeded and is fresh."""
    if not order:
        return "none", "nothing_enabled"
    if active not in order:
        pick = next((m for m in order if usable.get(m)), None)
        if pick:
            return pick, "initial" if active is None else ("recovered" if active == "none" else "method_changed")
        if active is None and all(streaks[m]["fail_streak"] < FAIL_THRESHOLD for m in order):
            return order[0], "assumed"                           # nothing observed yet: the highest-priority enabled method
        return "none", "nothing_reaches_telegram"
    if streaks[active]["fail_streak"] >= FAIL_THRESHOLD:
        pick = next((m for m in order if m != active and usable.get(m)), None)
        return (pick, "active_failed") if pick else ("none", "nothing_reaches_telegram")
    if dwell_ok:
        for method in order[:order.index(active)]:
            if usable.get(method) and streaks[method]["ok_streak"] >= RECOVER_THRESHOLD:
                return method, "higher_priority_recovered"
    return active, "keep"
