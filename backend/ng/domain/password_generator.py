"""Passwords for a batch of customers: what the Owner asked for, generated with the operating system's cryptographic randomness, never truncated, never logged.

A policy is `{mode, length, case, symbols, allow_repeats}`:

* `numeric`  digits only, exactly `length` of them (3 or 4 digit PINs are allowed on purpose: AccountingPlus's password policy is permissive, down to ONE character);
* `letters`  letters only (`case`: upper | lower | both);
* `alnum`    letters and digits (`case` for the letters); with two characters or more at least one letter AND one digit;
* `mixed`    upper-case, lower-case and digits, plus symbols when `symbols` is on; with `length` at least the number of classes every class appears;
* `same`     one password the Owner typed, for every customer (it is not generated here; the caller passes it separately, so it never sits inside a stored policy).

Every generated password in a batch is different whenever the password space allows it. When the space is too small for the number of customers the batch is refused with
`password_space_too_small` (nothing is created or charged) unless the Owner explicitly allowed repeats. The only source of randomness is `secrets` (`SystemRandom`): no
`random`, no counter, no time, no seed, so one password says nothing about the next.
"""

import secrets
import string

MODES = ("numeric", "letters", "alnum", "mixed", "same")
CASES = ("both", "upper", "lower")
MIN_LENGTH, MAX_LENGTH = 1, 128                 # the same bounds as AccountingPlus's password policy (security/passwords.py)
SYMBOLS = "!@#$%&*-_=+?"                        # typable on a phone, safe in a form, no quotes, no backslash, no space
_SYSTEM = secrets.SystemRandom()


class PasswordPolicyError(ValueError):
    """The code is the message: it is shown to the Owner translated (`password_policy`, `password_length`, `password_space_too_small`)."""


def parse(raw: dict | None) -> dict:
    """A validated copy of a policy. Never raises anything but PasswordPolicyError."""
    if not isinstance(raw, dict):
        raise PasswordPolicyError("password_policy")
    mode = raw.get("mode")
    if mode not in MODES:
        raise PasswordPolicyError("password_policy")
    if mode == "same":
        return {"mode": "same", "length": None, "case": "both", "symbols": False, "allow_repeats": True}
    length = raw.get("length")
    if isinstance(length, bool) or not isinstance(length, int) or not MIN_LENGTH <= length <= MAX_LENGTH:
        raise PasswordPolicyError("password_length")                     # never truncated, never rounded: a length outside the bounds is refused
    case = raw.get("case", "both")
    if case not in CASES:
        raise PasswordPolicyError("password_policy")
    symbols = raw.get("symbols", False)
    repeats = raw.get("allow_repeats", False)
    if not isinstance(symbols, bool) or not isinstance(repeats, bool):
        raise PasswordPolicyError("password_policy")
    return {"mode": mode, "length": length, "case": case if mode in {"letters", "alnum"} else "both", "symbols": symbols and mode == "mixed", "allow_repeats": repeats}


def _letters(case: str) -> str:
    return (string.ascii_uppercase if case in {"both", "upper"} else "") + (string.ascii_lowercase if case in {"both", "lower"} else "")


def classes(policy: dict) -> list[str]:
    """The character classes of a policy; a password of enough length holds at least one character of each (letters mode and numeric mode have a single class)."""
    mode = policy["mode"]
    if mode == "numeric":
        return [string.digits]
    if mode == "letters":
        return [_letters(policy["case"])]
    if mode == "alnum":
        return [_letters(policy["case"]), string.digits]
    if mode == "mixed":
        return [string.ascii_uppercase, string.ascii_lowercase, string.digits] + ([SYMBOLS] if policy["symbols"] else [])
    raise PasswordPolicyError("password_policy")


def alphabet(policy: dict) -> str:
    return "".join(classes(policy))


def space_size(policy: dict) -> int:
    """EXACTLY how many different passwords the policy can make (inclusion-exclusion over the required classes), so "100 distinct 3-digit PINs" is answered truthfully."""
    if policy["mode"] == "same":
        return 1
    groups, length = classes(policy), policy["length"]
    total = len(alphabet(policy))
    if len(groups) < 2 or length < len(groups):
        return total ** length
    size, k = 0, len(groups)
    for mask in range(1 << k):
        left = total - sum(len(groups[i]) for i in range(k) if mask >> i & 1)
        size += (-1) ** bin(mask).count("1") * left ** length
    return size


def one(policy: dict) -> str:
    """One password. At least one character of every class when the length allows it, then the rest from the whole alphabet, then a secure shuffle."""
    groups, length, pool = classes(policy), policy["length"], alphabet(policy)
    if len(groups) < 2 or length < len(groups):
        return "".join(secrets.choice(pool) for _ in range(length))
    chars = [secrets.choice(group) for group in groups] + [secrets.choice(pool) for _ in range(length - len(groups))]
    _SYSTEM.shuffle(chars)
    return "".join(chars)


def generate(policy: dict, count: int) -> list[str]:
    """`count` passwords, all different when the space allows it. Raises `password_space_too_small` when it does not and repeats were not allowed."""
    if count < 0:
        raise PasswordPolicyError("password_policy")
    policy = parse(policy)
    if policy["mode"] == "same":
        raise PasswordPolicyError("password_policy")                   # the same password is supplied, not generated
    if count == 0:
        return []
    space = space_size(policy)
    if count > space and not policy["allow_repeats"]:
        raise PasswordPolicyError("password_space_too_small")
    length = policy["length"]
    if policy["mode"] == "numeric" and length <= 15 and count <= space:        # a secure random SAMPLE of the digit strings: distinct by construction, no retry loop
        return [str(n).zfill(length) for n in _SYSTEM.sample(range(10 ** length), count)]
    wanted = min(count, space)
    found: dict[str, None] = {}
    attempts, cap = 0, 200 * wanted + 5000
    while len(found) < wanted:
        attempts += 1
        if attempts > cap:
            raise PasswordPolicyError("password_space_too_small")          # the space is smaller than it looked: refuse rather than loop or silently repeat
        found[one(policy)] = None
    out = list(found)
    while len(out) < count:                                                 # only with allow_repeats and a space smaller than the batch
        out.append(secrets.choice(out))
    _SYSTEM.shuffle(out)
    return out


def describe(policy: dict, count: int) -> dict:
    """What the form shows BEFORE anything is generated: the format and the size of the password space, never a sample password."""
    policy = parse(policy)
    if policy["mode"] == "same":
        return {"mode": "same", "length": None, "format": "same", "space": 1, "count": count, "distinct": count <= 1, "problem": None, "warning": "same_password"}
    space = space_size(policy)
    problem = None if count <= space else ("password_repeats_allowed" if policy["allow_repeats"] else "password_space_too_small")
    return {"mode": policy["mode"], "length": policy["length"], "case": policy["case"], "symbols": policy["symbols"], "classes": len(classes(policy)),
            "alphabet": len(alphabet(policy)), "space": str(space) if space < 10 ** 18 else None, "space_huge": space >= 10 ** 18, "count": count,
            "distinct": count <= space, "problem": problem, "allow_repeats": policy["allow_repeats"], "warning": None}
