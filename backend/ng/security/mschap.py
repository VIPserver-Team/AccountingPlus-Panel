"""MSCHAPv2 verification from an NT hash. RFC 2759.

CHAP-MD5 is a different construction and is rejected by the caller when only
an NT hash is available.
"""
import hashlib
import hmac
from dataclasses import dataclass

from Crypto.Cipher import DES

from ng.security.md4 import md4


def _str_to_key(source: bytes) -> bytes:
    if len(source) != 7:
        raise ValueError("des_key_length")
    key = bytearray(8)
    key[0] = source[0] >> 1
    key[1] = ((source[0] & 0x01) << 6) | (source[1] >> 2)
    key[2] = ((source[1] & 0x03) << 5) | (source[2] >> 3)
    key[3] = ((source[2] & 0x07) << 4) | (source[3] >> 4)
    key[4] = ((source[3] & 0x0F) << 3) | (source[4] >> 5)
    key[5] = ((source[4] & 0x1F) << 2) | (source[5] >> 6)
    key[6] = ((source[5] & 0x3F) << 1) | (source[6] >> 7)
    key[7] = source[6] & 0x7F
    for index, value in enumerate(key):
        value = (value << 1) & 0xFE
        if bin(value).count("1") % 2 == 0:
            value |= 0x01
        key[index] = value
    return bytes(key)


def _des_encrypt(challenge: bytes, key7: bytes) -> bytes:
    cipher = DES.new(_str_to_key(key7), DES.MODE_ECB)
    return cipher.encrypt(challenge)


def challenge_hash(peer_challenge: bytes, authenticator_challenge: bytes, username: str) -> bytes:
    digest = hashlib.sha1(peer_challenge + authenticator_challenge + username.encode("utf-8")).digest()
    return digest[:8]


def challenge_response(challenge: bytes, nt_hash: bytes) -> bytes:
    if len(challenge) != 8 or len(nt_hash) != 16:
        raise ValueError("mschap_length")
    padded = nt_hash + bytes(5)
    return b"".join(_des_encrypt(challenge, padded[offset:offset + 7]) for offset in (0, 7, 14))


def nt_response(authenticator_challenge: bytes, peer_challenge: bytes, username: str, nt_hash: bytes) -> bytes:
    return challenge_response(
        challenge_hash(peer_challenge, authenticator_challenge, username),
        nt_hash,
    )


def verify_nt_response(authenticator_challenge: bytes, peer_challenge: bytes, username: str,
                       nt_hash: bytes, presented: bytes) -> bool:
    expected = nt_response(authenticator_challenge, peer_challenge, username, nt_hash)
    return hmac.compare_digest(expected, presented)


_MAGIC_1 = b"Magic server to client signing constant"
_MAGIC_2 = b"Pad to make it do more than one iteration"


def authenticator_response(nt_hash: bytes, response: bytes, peer_challenge: bytes,
                           authenticator_challenge: bytes, username: str) -> str:
    password_hash_hash = md4(nt_hash)
    digest = hashlib.sha1(password_hash_hash + response + _MAGIC_1).digest()
    challenge = challenge_hash(peer_challenge, authenticator_challenge, username)
    final = hashlib.sha1(digest + challenge + _MAGIC_2).hexdigest().upper()
    return "S=" + final


@dataclass(frozen=True)
class MschapAttempt:
    authenticator_challenge: bytes
    peer_challenge: bytes
    nt_response: bytes
    username: str


def verify_attempt(attempt: MschapAttempt, nt_hash: bytes) -> bool:
    return verify_nt_response(
        attempt.authenticator_challenge, attempt.peer_challenge,
        attempt.username, nt_hash, attempt.nt_response,
    )


def verify_derived_challenge(challenge: bytes, nt_hash: bytes, presented: bytes) -> bool:
    """Check an NT-Response against the 8-byte challenge FreeRADIUS already derived."""
    if len(presented) != 24:
        return False
    return hmac.compare_digest(challenge_response(challenge, nt_hash), presented)
