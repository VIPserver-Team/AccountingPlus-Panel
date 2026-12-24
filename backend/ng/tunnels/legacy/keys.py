"""The key handling the legacy engines asked of `paramiko` and `cryptography`, supplied without installing either.

ECDSA and RSA keys come from OpenSSH's `ssh-keygen` (already needed to reach the servers); X25519 follows RFC 7748. A key exists
only in memory and, for the moment ssh-keygen runs, in a private directory that is removed straight afterwards. The names mirror
what the legacy modules call (`ECDSAKey.generate`, `from_private_key`, `write_private_key`, `get_name`, `get_base64`, `asbytes`;
`X25519PrivateKey`, `Encoding.Raw`, ...), so the engines run unchanged.
"""
import base64
import os
import subprocess
import tempfile


def _private_dir() -> str:
    return tempfile.mkdtemp(prefix="ng-key-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)


class _SshKey:
    TYPE = ""
    DEFAULT_BITS = 0

    def __init__(self, pem: str, public_line: str):
        self.pem, self._public = pem, public_line.strip()

    @classmethod
    def generate(cls, bits: int | None = None):
        directory = _private_dir()
        try:
            path = os.path.join(directory, "key")
            subprocess.run(["ssh-keygen", "-q", "-t", cls.TYPE, "-b", str(bits or cls.DEFAULT_BITS), "-m", "PEM", "-N", "", "-C", "", "-f", path],
                           check=True, capture_output=True, timeout=60)
            with open(path, encoding="ascii") as private, open(path + ".pub", encoding="ascii") as public:
                return cls(private.read(), public.read())
        finally:
            for name in os.listdir(directory):
                os.remove(os.path.join(directory, name))
            os.rmdir(directory)

    @classmethod
    def from_private_key(cls, handle):
        pem = handle.read()
        directory = _private_dir()
        try:
            path = os.path.join(directory, "key")
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w", encoding="ascii") as out:
                out.write(pem)
            public = subprocess.run(["ssh-keygen", "-y", "-f", path], check=True, capture_output=True, text=True, timeout=30).stdout
            return cls(pem, public)
        finally:
            for name in os.listdir(directory):
                os.remove(os.path.join(directory, name))
            os.rmdir(directory)

    def write_private_key(self, handle) -> None:
        handle.write(self.pem)

    def get_name(self) -> str:
        return self._public.split()[0]

    def get_base64(self) -> str:
        return self._public.split()[1]

    def asbytes(self) -> bytes:
        return base64.b64decode(self.get_base64())


class ECDSAKey(_SshKey):
    TYPE, DEFAULT_BITS = "ecdsa", 256


class RSAKey(_SshKey):
    TYPE, DEFAULT_BITS = "rsa", 3072


# ----------------------------------------------------------------------------- X25519 (RFC 7748)

_P = 2**255 - 19
_A24 = 121665


def _scalar_mult(scalar: bytes, u_bytes: bytes) -> bytes:
    k = bytearray(scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        swap ^= bit
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b = (x2 + z2) % _P, (x2 - z2) % _P
        aa, bb = a * a % _P, b * b % _P
        e = (aa - bb) % _P
        c, d = (x3 + z3) % _P, (x3 - z3) % _P
        da, cb = d * a % _P, c * b % _P
        x3 = (da + cb) ** 2 % _P
        z3 = x1 * ((da - cb) ** 2) % _P
        x2 = aa * bb % _P
        z2 = e * (aa + _A24 * e) % _P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, _P - 2, _P) % _P).to_bytes(32, "little")


class Encoding:
    Raw = "raw"


class PublicFormat:
    Raw = "raw"


class PrivateFormat:
    Raw = "raw"


class NoEncryption:
    pass


class _X25519PublicKey:
    def __init__(self, raw: bytes):
        self._raw = raw

    def public_bytes(self, encoding=None, format=None) -> bytes:
        return self._raw


class X25519PrivateKey:
    def __init__(self, raw: bytes):
        if len(raw) != 32:
            raise ValueError("x25519_key_length")
        self._raw = raw

    @classmethod
    def generate(cls):
        return cls(os.urandom(32))

    @classmethod
    def from_private_bytes(cls, raw: bytes):
        return cls(bytes(raw))

    def private_bytes(self, encoding=None, format=None, encryption_algorithm=None) -> bytes:
        return self._raw

    def public_key(self) -> _X25519PublicKey:
        return _X25519PublicKey(_scalar_mult(self._raw, (9).to_bytes(32, "little")))
