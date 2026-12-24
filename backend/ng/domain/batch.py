"""IBSng-style username ranges. `ram{001-100}` keeps the width of the start token.

This is the ONE expansion rule: the batch preview, the batch itself and (as `frontend/src/batchPattern.js`, mirrored line by line and proven equal by
`tests/fixtures/batch_patterns.json`) the form that shows the count while you type all use it. Error codes are part of the contract.
"""

import re
import secrets

# digits of the range are ASCII, Persian (۰-۹) or Arabic-Indic (٠-٩): a Persian keyboard types `ram{۰۰۱-۱۰۰}`; the names it makes are always ASCII
DIGITS = "0-9\u06f0-\u06f9\u0660-\u0669"
RANGE = re.compile(rf"^(.*)\{{([{DIGITS}]+)-([{DIGITS}]+)\}}(.*)$")
_ASCII = str.maketrans("\u06f0\u06f1\u06f2\u06f3\u06f4\u06f5\u06f6\u06f7\u06f8\u06f9\u0660\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669", "01234567890123456789")
USERNAME = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
MAX_EXPANSION = 5000


def expand_usernames(expression: str, limit: int = MAX_EXPANSION) -> list[str]:
    text = (expression or "").strip()
    match = RANGE.fullmatch(text)
    if match is None:
        if USERNAME.fullmatch(text):
            return [text]
        raise ValueError("range_invalid")
    prefix, start, end, suffix = match.groups()
    start, end = start.translate(_ASCII), end.translate(_ASCII)
    width = len(start)
    first, last = int(start), int(end)
    if last < first:
        raise ValueError("range_invalid")
    if last - first + 1 > limit:
        raise ValueError("batch_too_large")                   # a well-formed range that is simply too long: said so, not "invalid"
    # a second {..} range, an unmatched brace or an illegal character would only show up in the names; refuse it by the first name before building thousands
    if not USERNAME.fullmatch(f"{prefix}{str(first).zfill(width)}{suffix}") or not USERNAME.fullmatch(f"{prefix}{str(last).zfill(width)}{suffix}"):
        raise ValueError("username_invalid")
    names = [f"{prefix}{str(number).zfill(width)}{suffix}" for number in range(first, last + 1)]
    if any(not USERNAME.fullmatch(name) for name in names):
        raise ValueError("username_invalid")
    return names


def describe_expression(expression: str) -> dict:
    """The count and the two ends, or the exact reason it cannot be used. Never raises: the form shows this while the operator is still typing."""
    try:
        names = expand_usernames(expression)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "count": 0, "first": None, "last": None}
    return {"ok": True, "error": None, "count": len(names), "first": names[0], "last": names[-1]}


def generate_numeric_passwords(length: int, count: int) -> list[str]:
    if length < 1 or length > 128 or count < 1:
        raise ValueError("password_length")
    alphabet = "0123456789"
    return ["".join(secrets.choice(alphabet) for _ in range(length)) for _ in range(count)]
