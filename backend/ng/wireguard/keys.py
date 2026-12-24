"""Legacy X25519 key encoding, using the already installed PyCryptodome primitive.

Adapted from replication/group_identity.py::derive_public_key and wireguard/peers.py
at VPN-Plus 1c5b12f. No shell tool or second secret store is needed.
"""
import base64
from Crypto.PublicKey import ECC


def public_from_private(private):
    try:
        raw = base64.b64decode(private, validate=True)
        if len(raw) != 32 or raw == bytes(32):
            raise ValueError()
        key = ECC.construct(curve="Curve25519", seed=raw)
        return base64.b64encode(key.public_key().export_key(format="raw")).decode()
    except (TypeError, ValueError):
        raise ValueError("invalid_group_private_key") from None


def generate_keypair():
    key = ECC.generate(curve="Curve25519")
    private = base64.b64encode(key.seed).decode()
    return private, public_from_private(private)
