"""The Android application AccountingPlus hands out by direct download (before any app store listing).

The server keeps one release: `<dir>/release.json` and the APK files it lists. Only listed files are ever served, and only while their
size and SHA-256 match the listing. The listing is made by `prepare` on a machine with the Android SDK: it reads each APK's package,
version and signing certificate with aapt2/apksigner and refuses a debuggable build, another package, mixed versions or mixed signers,
so a debug APK can never be the customer download and every file updates an installed app in place (same signing certificate).

    python -m ng.clientapi.android_release prepare --sdk ~/AndroidDev/sdk --out DIR --date 2026-12-05 APK [APK...]
    python -m ng.clientapi.android_release import DIR      copy a prepared release into place (hashes checked)
    python -m ng.clientapi.android_release status
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

PACKAGE = "net.vipserver.vpnplus"
NAME = re.compile(r"^[A-Za-z0-9._-]{1,128}\.apk$")
_checked: dict = {}                    # (path, size, mtime) -> sha256 already verified in this process


def root() -> Path:
    return Path(os.environ.get("NG_ANDROID_RELEASE_DIR", "/var/lib/vpnplus-nextgen/downloads/android"))


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _intact(path: Path, size: int, digest: str) -> bool:
    try:
        info = path.stat()
    except OSError:
        return False
    if not path.is_file() or info.st_size != size:
        return False
    key = (str(path), info.st_size, int(info.st_mtime))
    if key not in _checked:
        _checked[key] = sha256(path)
    return _checked[key] == digest


def load() -> dict | None:
    """The release as listed, with each file's availability; None when no release is installed."""
    base = root()
    try:
        release = json.loads((base / "release.json").read_text())
    except (OSError, ValueError):
        return None
    if release.get("package") != PACKAGE or not isinstance(release.get("files"), list):
        return None
    files = []
    for item in release["files"]:
        name = str(item.get("name", ""))
        if not NAME.fullmatch(name):
            continue
        files.append({**item, "available": _intact(base / name, int(item.get("size", -1)), str(item.get("sha256", "")))})
    return {**release, "files": files}


def path_of(name: str) -> Path | None:
    release = load()
    if release is None or not NAME.fullmatch(name or ""):
        return None
    for item in release["files"]:
        if item["name"] == name and item["available"]:
            return root() / name
    return None


def primary() -> str | None:
    """The file `latest` points at: the one for every phone (universal), else the first available."""
    release = load()
    if release is None:
        return None
    usable = [item for item in release["files"] if item["available"]]
    universal = [item for item in usable if item.get("abi") == "universal"]
    return (universal or usable or [{}])[0].get("name")


# ---- preparing a release (on a machine with the Android SDK)

def _tool(sdk: Path, name: str) -> str:
    versions = sorted((sdk / "build-tools").iterdir(), key=lambda p: [int(x) if x.isdigit() else 0 for x in p.name.split(".")])
    return str(versions[-1] / name)


def inspect(apk: Path, sdk: Path) -> dict:
    badging = subprocess.run([_tool(sdk, "aapt2"), "dump", "badging", str(apk)], capture_output=True, text=True, check=True).stdout
    package = re.search(r"package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'", badging)
    abis = re.search(r"native-code: (.+)", badging)
    certs = subprocess.run([_tool(sdk, "apksigner"), "verify", "--print-certs", str(apk)], capture_output=True, text=True, check=True).stdout
    signer = re.search(r"Signer(?: #1)?:? certificate SHA-256 digest: ([0-9a-f]{64})", certs)
    dn = re.search(r"Signer(?: #1)?:? certificate DN: (.+)", certs)
    if not package or not signer:
        raise ValueError(f"{apk.name}: package or signer unreadable")
    abi_list = re.findall(r"'([^']+)'", abis.group(1)) if abis else []
    return {"package": package.group(1), "version_code": int(package.group(2)), "version_name": package.group(3),
            "debuggable": "application-debuggable" in badging, "signer_sha256": signer.group(1), "signer_dn": dn.group(1).strip() if dn else "",
            "abi": "universal" if len(abi_list) > 1 else (abi_list[0] if abi_list else "universal")}


def prepare(apks: list[str], out: str, sdk: str, released_at: str) -> dict:
    sdk_path, target = Path(sdk), Path(out)
    facts = [(Path(apk), inspect(Path(apk), sdk_path)) for apk in apks]
    for apk, item in facts:
        if item["debuggable"] or item["package"] != PACKAGE:
            raise ValueError(f"{apk.name}: not a customer release ({item['package']}, debuggable={item['debuggable']})")
    if len({(i["version_code"], i["version_name"], i["signer_sha256"]) for _a, i in facts}) != 1:
        raise ValueError("the APKs differ in version or signing certificate")
    first = facts[0][1]
    target.mkdir(parents=True, exist_ok=True)
    files = []
    for apk, item in facts:
        shutil.copy2(apk, target / apk.name)
        files.append({"name": apk.name, "abi": item["abi"], "size": apk.stat().st_size, "sha256": sha256(apk)})
    release = {"package": PACKAGE, "version_name": first["version_name"], "version_code": first["version_code"], "released_at": released_at,
               "signer_sha256": first["signer_sha256"], "signer_dn": first["signer_dn"], "files": files}
    (target / "release.json").write_text(json.dumps(release, indent=2, sort_keys=True))
    return release


def import_dir(source: str) -> dict:
    src, base = Path(source), root()
    release = json.loads((src / "release.json").read_text())
    if release.get("package") != PACKAGE:
        raise ValueError("not this application's release")
    base.mkdir(parents=True, exist_ok=True)
    for item in release["files"]:
        if not NAME.fullmatch(item["name"]) or sha256(src / item["name"]) != item["sha256"]:
            raise ValueError(f"{item['name']}: name or SHA-256 does not match the listing")
    for item in release["files"]:
        shutil.copy2(src / item["name"], base / (item["name"] + ".part"))
        os.replace(base / (item["name"] + ".part"), base / item["name"])
    listed = {item["name"] for item in release["files"]}
    (base / "release.json.part").write_text(json.dumps(release, indent=2, sort_keys=True))
    os.replace(base / "release.json.part", base / "release.json")
    for old in base.glob("*.apk"):                     # the previous release's files go once the new listing is in place
        if old.name not in listed:
            old.unlink()
    return load()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="ng.clientapi.android_release")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("prepare")
    p.add_argument("--sdk", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--date", required=True)
    p.add_argument("apks", nargs="+")
    i = sub.add_parser("import")
    i.add_argument("source")
    sub.add_parser("status")
    args = parser.parse_args(argv)
    try:
        out = prepare(args.apks, args.out, args.sdk, args.date) if args.command == "prepare" else import_dir(args.source) if args.command == "import" else load()
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 1
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
