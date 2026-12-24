"""The local copy of the pinned Sanaei (3x-ui) release, kept on the AccountingPlus server.

A panel installed from this copy never reaches GitHub: the release archive is sent to the target over the same SSH connection the
installer already uses and is checked there against the SHA-256 pinned below before anything is extracted. Nothing is published on
the web (no download URL exists for these files).

The files are the official upstream release assets of https://github.com/MHSanaei/3x-ui (GPL-3.0; Xray-core MPL-2.0), unmodified.
Each archive contains the panel, Xray, the management script `x-ui.sh` and the systemd unit, so nothing else is fetched at install
time. The upstream LICENSE travels with them.

    python -m ng.ras.sanaei_mirror status            what is present and verified
    python -m ng.ras.sanaei_mirror fetch             download the missing files from the official release, verify, keep
    python -m ng.ras.sanaei_mirror import FILE.tar   take the files from a bundle (offline servers), verify, keep
    python -m ng.ras.sanaei_mirror bundle FILE.tar   write a bundle of the verified files (for a release asset)
"""

import hashlib
import json
import os
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

VERSION = "3.9.0"
TAG = "v" + VERSION
FILES = {                                       # name -> SHA-256 (GitHub's own asset digest and the release's .sha256 agree)
    "x-ui-linux-amd64.tar.gz": "d7cbe0bf6358ee0d2117c24fd2efb483502e411d38e2ea59bd0bf5e7a3e39390",
    "x-ui-linux-arm64.tar.gz": "9a2e43c976a2e71618a30d8f38b52476b25ed363c6989599e2f625cc52f51a81",
    "LICENSE": "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986",
}
ARCHES = {"amd64": "x-ui-linux-amd64.tar.gz", "arm64": "x-ui-linux-arm64.tar.gz"}
UPSTREAM = {
    "x-ui-linux-amd64.tar.gz": f"https://github.com/MHSanaei/3x-ui/releases/download/{TAG}/x-ui-linux-amd64.tar.gz",
    "x-ui-linux-arm64.tar.gz": f"https://github.com/MHSanaei/3x-ui/releases/download/{TAG}/x-ui-linux-arm64.tar.gz",
    "LICENSE": f"https://raw.githubusercontent.com/MHSanaei/3x-ui/{TAG}/LICENSE",
}
MAX_FILE = 200 * 1024 * 1024
STAMP = ".verified.json"


class MirrorMissing(ValueError):
    pass


def root() -> Path:
    return Path(os.environ.get("NG_SANAEI_MIRROR", "/var/lib/vpnplus-nextgen/mirror/sanaei")) / VERSION


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _stamps(base: Path) -> dict:
    try:
        return json.loads((base / STAMP).read_text())
    except (OSError, ValueError):
        return {}


def _verified(base: Path, name: str, stamps: dict) -> bool:
    """A file counts when its size and mtime are the ones recorded right after its SHA-256 matched (hashing 80 MB on every page view is waste)."""
    path = base / name
    try:
        info = path.stat()
    except OSError:
        return False
    seen = stamps.get(name) or {}
    return seen.get("sha256") == FILES[name] and seen.get("size") == info.st_size and seen.get("mtime") == int(info.st_mtime)


def _keep(base: Path, name: str, source: Path) -> None:
    """Move a downloaded/extracted file into place only after its hash matched; record the proof."""
    actual = sha256(source)
    if actual != FILES[name]:
        source.unlink(missing_ok=True)
        raise ValueError(f"sanaei_mirror_checksum_mismatch:{name}")
    os.chmod(source, 0o640)
    os.replace(source, base / name)
    stamps = _stamps(base)
    info = (base / name).stat()
    stamps[name] = {"sha256": actual, "size": info.st_size, "mtime": int(info.st_mtime)}
    (base / STAMP).write_text(json.dumps(stamps, sort_keys=True))


def status() -> dict:
    base = root()
    stamps = _stamps(base)
    files = {name: _verified(base, name, stamps) for name in FILES}
    return {"version": VERSION, "source": "https://github.com/MHSanaei/3x-ui/releases/tag/" + TAG, "files": files,
            "arches": [arch for arch, name in ARCHES.items() if files[name]], "ready": all(files.values())}


def path_for(arch: str) -> tuple[Path, str]:
    """(archive path, SHA-256) of the verified archive for a target architecture, or MirrorMissing."""
    name = ARCHES.get(arch)
    if name is None:
        raise MirrorMissing("unsupported_architecture")
    base = root()
    if not _verified(base, name, _stamps(base)):
        raise MirrorMissing("sanaei_local_copy_missing")
    return base / name, FILES[name]


def fetch(names=None, opener=urllib.request.urlopen) -> dict:
    """Download the missing files from the official release over HTTPS, verify each against its pinned hash, keep them."""
    base = root()
    base.mkdir(parents=True, exist_ok=True)
    stamps, done = _stamps(base), []
    for name in names or FILES:
        if _verified(base, name, stamps):
            continue
        handle, temp = tempfile.mkstemp(dir=base, prefix=".part-")
        try:
            with os.fdopen(handle, "wb") as out, opener(UPSTREAM[name], timeout=60) as response:
                size = 0
                while chunk := response.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_FILE:
                        raise ValueError("sanaei_mirror_file_too_large")
                    out.write(chunk)
            _keep(base, name, Path(temp))
            done.append(name)
        finally:
            Path(temp).unlink(missing_ok=True)
        stamps = _stamps(base)
    return {**status(), "fetched": done}


def import_bundle(bundle: str) -> dict:
    """Take the pinned files out of a bundle (only those names, regular files, hash-checked); anything else in it is ignored."""
    base = root()
    base.mkdir(parents=True, exist_ok=True)
    taken = []
    with tarfile.open(bundle, "r:*") as archive:
        for member in archive.getmembers():
            name = Path(member.name).name
            if name not in FILES or not member.isfile() or member.size > MAX_FILE:
                continue
            handle, temp = tempfile.mkstemp(dir=base, prefix=".part-")
            try:
                with os.fdopen(handle, "wb") as out:
                    out.write(archive.extractfile(member).read())
                _keep(base, name, Path(temp))
                taken.append(name)
            finally:
                Path(temp).unlink(missing_ok=True)
    return {**status(), "imported": taken}


def bundle(target: str) -> dict:
    base = root()
    if not status()["ready"]:
        raise MirrorMissing("sanaei_local_copy_missing")
    with tarfile.open(target, "w") as archive:
        for name in FILES:
            archive.add(base / name, arcname=f"sanaei-{TAG}/{name}")
    return {"bundle": target, "sha256": sha256(Path(target)), "version": VERSION}


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    command = args[0] if args else "status"
    try:
        if command == "status":
            out = status()
        elif command == "fetch":
            out = fetch()
        elif command == "import" and len(args) == 2:
            out = import_bundle(args[1])
        elif command == "bundle" and len(args) == 2:
            out = bundle(args[1])
        else:
            print(__doc__)
            return 2
    except (OSError, ValueError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out.get("ready", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())
