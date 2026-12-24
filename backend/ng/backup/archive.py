"""Versioned tar members inside an AES-GCM envelope. The downloadable file is ciphertext."""

import hashlib
import io
import json
import os
import time
import tarfile
from pathlib import PurePosixPath

from Crypto.Cipher import AES

FORMAT = 1
SCHEMA = "7"
COMPATIBLE = frozenset({"2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32", "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48", "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64", "65", "66", "67", "68"})
MAGIC = b"NGBAK1"
AAD = b"accountingplus-backup-v1"
MAX_BYTES = 256 * 1024 * 1024
ALLOWED = frozenset({
    "manifest.json", "database.dump", "configuration.json", "secrets.json",
    "protected/radius.token", "protected/owner.password",
})
REQUIRED = frozenset({"database.dump", "configuration.json", "secrets.json"})
EXCLUDED = (
    "database_url",
    "tls_private_key",
    "letsencrypt_account",
    "backup_key",
)


def ensure_key(path) -> bytes:
    """The backup key, created once. Several API workers may start together: the key is written in full to a private file and linked into place (`os.link` fails if the name
    exists), so a reader never sees a half-written key and the loser of the race reads the winner's key, never a second one."""
    if path.is_file():
        data = path.read_bytes()
        if len(data) != 32:
            raise ValueError("backup_key_invalid")
        return data
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    key = os.urandom(32)
    private = path.with_name(f".{path.name}.{os.getpid()}.{os.urandom(4).hex()}.tmp")
    descriptor = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(descriptor, key)
    finally:
        os.close(descriptor)
    try:
        os.link(private, path)
    except FileExistsError:
        data = path.read_bytes()
        if len(data) != 32:
            raise ValueError("backup_key_invalid") from None
        return data
    finally:
        private.unlink(missing_ok=True)
    return key


def seal(plaintext: bytes, key: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError("backup_key_invalid")
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(AAD)
    body, tag = cipher.encrypt_and_digest(plaintext)
    return MAGIC + nonce + tag + body


def open_seal(blob: bytes, key: bytes) -> bytes:
    if len(key) != 32 or not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + 28:
        raise ValueError("backup_envelope")
    nonce, tag, body = blob[6:18], blob[18:34], blob[34:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(AAD)
    try:
        return cipher.decrypt_and_verify(body, tag)
    except ValueError as exc:
        raise ValueError("backup_decryption_failed") from exc


def pack(payloads: dict[str, bytes], *, schema_version: str, dump_format: str, counts: dict[str, int],
         consistent_counts: bool = False) -> bytes:
    unknown = set(payloads) - ALLOWED
    if unknown or not REQUIRED <= set(payloads):
        raise ValueError("backup_payload_allowlist")
    manifest = {
        "format": FORMAT,
        "schema_version": schema_version,
        "dump_format": dump_format,
        "counts": counts,
        "excluded": list(EXCLUDED),
        "files": {name: hashlib.sha256(data).hexdigest() for name, data in sorted(payloads.items())},
    }
    if consistent_counts:
        manifest["consistent_counts"] = True
    members = {"manifest.json": json.dumps(manifest, sort_keys=True).encode(), **payloads}
    if sum(len(data) for data in members.values()) > MAX_BYTES:
        raise ValueError("backup_size_limit")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o600
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def unpack(plaintext: bytes) -> tuple[dict, dict[str, bytes]]:
    if len(plaintext) > MAX_BYTES:
        raise ValueError("backup_size_limit")
    files: dict[str, bytes] = {}
    total = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r:gz") as archive:
            for member in archive:
                path = PurePosixPath(member.name)
                if (not member.isfile() or member.issym() or member.islnk() or path.is_absolute()
                        or ".." in path.parts or member.name not in ALLOWED or member.name in files):
                    raise ValueError("unsafe_archive_member")
                total += member.size
                if total > MAX_BYTES or member.size < 0:
                    raise ValueError("backup_size_limit")
                extracted = archive.extractfile(member)
                if extracted is None:
                    raise ValueError("unsafe_archive_member")
                files[member.name] = extracted.read(member.size + 1)
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ValueError("invalid_backup_archive") from exc
    try:
        manifest = json.loads(files.pop("manifest.json"))
        if manifest.get("format") != FORMAT or manifest.get("schema_version") not in COMPATIBLE:
            raise ValueError("backup_incompatible")
        if manifest.get("dump_format") not in {"pg_custom", "json_tables"}:
            raise ValueError("backup_incompatible")
        expected = set(manifest["files"])
        if set(files) != expected or not REQUIRED <= expected:
            raise ValueError("backup_member_set_mismatch")
        for name, data in files.items():
            if hashlib.sha256(data).hexdigest() != manifest["files"][name]:
                raise ValueError("backup_integrity_failed")
    except (KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid_backup_manifest") from exc
    return manifest, files
