"""Encryption of router management credentials before they reach the secret store.

The secret store keeps files at mode 0600. A RouterOS API password is wrapped once more with AES-GCM under a key derived from the
backup key, so a copy of the secret directory alone (a stray archive, a misconfigured backup) does not reveal it. The wrapped blob
is what the secret store holds; the plaintext credential never leaves the process that decrypts it and is never logged.
"""

import hashlib
import hmac
import json
import os

from Crypto.Cipher import AES

MAGIC = b"NGCRD1"
AAD = b"accountingplus-router-credential-v1"


def derive_key(master: bytes, purpose: bytes = b"router-credentials") -> bytes:
    if len(master) != 32:
        raise ValueError("credential_vault_unavailable")
    return hmac.new(master, b"accountingplus/" + purpose, hashlib.sha256).digest()


def seal_json(key: bytes, value: dict) -> bytes:
    if len(key) != 32:
        raise ValueError("credential_vault_unavailable")
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(AAD)
    body, tag = cipher.encrypt_and_digest(json.dumps(value, sort_keys=True).encode())
    return MAGIC + nonce + tag + body


def open_json(key: bytes, blob: bytes) -> dict:
    if len(key) != 32 or not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 28:
        raise ValueError("credential_unreadable")
    nonce, tag, body = blob[6:18], blob[18:34], blob[34:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(AAD)
    try:
        return json.loads(cipher.decrypt_and_verify(body, tag))
    except (ValueError, KeyError):
        raise ValueError("credential_unreadable") from None


def is_sealed(blob: bytes) -> bool:
    return blob.startswith(MAGIC)
