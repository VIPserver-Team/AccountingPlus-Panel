import os
import threading
from contextlib import contextmanager

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

from ng.security.md4 import md4

HASHER = PasswordHasher()
DUMMY_ADMIN_HASH = HASHER.hash("not-a-real-administrator")       # verified against when a sign-in names no administrator, so unknown and known names cost the same
MIN_LENGTH = 1
MAX_LENGTH = 128

# One Argon2id verification takes about 50 ms and 64 MiB. The ANONYMOUS sign-in paths (administrator sign-in, customer sign-in, the customer page's access code) verify a password for anybody
# who asks, so without a bound a flood of requests would hold one verification per worker thread at once: dozens of them, gigabytes of memory. They take a slot first; when none frees up
# within HASH_WAIT_SECONDS the caller is told to try again (429). The RADIUS path does NOT use this: it calls `verify_password` directly and its capacity is not touched.
HASH_SLOTS = threading.BoundedSemaphore(int(os.environ.get("NG_HASH_SLOTS", "6")))
HASH_WAIT_SECONDS = 3.0


class HashBusy(Exception):
    """Every verification slot stayed taken for HASH_WAIT_SECONDS: the caller should try again shortly."""


@contextmanager
def hashing_slot():
    if not HASH_SLOTS.acquire(timeout=HASH_WAIT_SECONDS):
        raise HashBusy()
    try:
        yield
    finally:
        HASH_SLOTS.release()


def validate_password(password: str) -> None:
    """Accept any non-empty password the Owner supplies, including one character and leading zeros.

    The upper bound is the storage limit used by the NT hash and the secret store.
    Length is not a strength policy.
    """
    if not isinstance(password, str) or not MIN_LENGTH <= len(password) <= MAX_LENGTH:
        raise ValueError("password_length")


CUSTOMER_MIN_LENGTH = 1
CUSTOMER_MAX_LENGTH = 128


def validate_customer_password(password: str) -> None:
    """The rule for a CUSTOMER's VPN password, and only that: one to 128 characters, nothing else.

    No minimum beyond one character, no required mix of letters, digits or symbols, no generated pattern, no trimming and no Unicode normalisation: the
    password the Owner types is the password that is stored and the one the router sends. The upper bound is the storage limit of the sealed NT hash
    and the secret store (it is also the RADIUS User-Password limit for PAP). Administrators' own passwords keep going through ``validate_password``;
    the two rules are separate on purpose so that changing one can never change the other, and neither has anything to do with a RADIUS shared secret.
    """
    if not isinstance(password, str) or not CUSTOMER_MIN_LENGTH <= len(password) <= CUSTOMER_MAX_LENGTH:
        raise ValueError("password_length")


def hash_customer_password(password: str) -> str:
    validate_customer_password(password)
    return HASHER.hash(password)


def nt_customer_password_hash(password: str) -> bytes:
    """16-byte NT hash of a customer's password (verifies MSCHAPv2)."""
    validate_customer_password(password)
    return md4(password.encode("utf-16-le"))


def hash_password(password: str) -> str:
    validate_password(password)
    return HASHER.hash(password)


def hash_admin_password(password: str) -> str:
    if not isinstance(password, str) or not password:
        raise ValueError("password_length")
    return HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def nt_password_hash(password: str) -> bytes:
    """16-byte NT hash. This verifies MSCHAPv2. It does not verify CHAP-MD5."""
    validate_password(password)
    return md4(password.encode("utf-16-le"))
