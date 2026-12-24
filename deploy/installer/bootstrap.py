#!/usr/bin/env python3
"""Verified AccountingPlus fresh-install entry point for Ubuntu 24.04 amd64."""

import argparse
import hashlib
import hmac
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit


MAX_ARCHIVE = 512 * 1024**2
MAX_PAYLOAD = 2 * 1024**3
TAG = re.compile(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-rc\.[1-9]\d*)?")
REPO = re.compile(r"[A-Za-z0-9-]+/[A-Za-z0-9][A-Za-z0-9_.-]*")
CDN = {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}


class Refused(RuntimeError):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def bounded_copy(source, destination):
    size = 0
    digest = hashlib.sha256()
    while chunk := source.read(1024 * 1024):
        size += len(chunk)
        if size > MAX_ARCHIVE:
            raise Refused("Release archive exceeds its size limit.")
        destination.write(chunk)
        digest.update(chunk)
    return digest.hexdigest()


def read_token(path):
    if path is None:
        return None
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "r") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
                or info.st_uid not in {0, os.getuid()} or info.st_size > 4096):
            raise Refused("The token file must be private, regular and owned by the caller or root.")
        token = stream.read().strip()
    if not re.fullmatch(r"[A-Za-z0-9_]+", token):
        raise Refused("Invalid GitHub token file.")
    return token


def download(args, destination):
    if (not args.repository or not REPO.fullmatch(args.repository)
            or not args.asset_id or args.asset_id < 1):
        raise Refused("Specify the approved GitHub repository and asset ID.")
    base = f"https://api.github.com/repos/{args.repository}/releases"
    headers = {"User-Agent": "AccountingPlus-Installer", "Accept": "application/vnd.github+json"}
    token = read_token(args.token_file)
    if token:
        headers["Authorization"] = "Bearer " + token
    opener = urllib.request.build_opener(NoRedirect)
    with opener.open(urllib.request.Request(f"{base}/tags/{args.version}", headers=headers), timeout=30) as response:
        release = json.loads(response.read(2 * 1024**2))
    if (release.get("immutable") is not True or release.get("tag_name") != args.version
            or release.get("draft") or release.get("prerelease")):
        raise Refused("The release must be immutable, published and stable.")
    asset = next((entry for entry in release.get("assets", []) if entry.get("id") == args.asset_id), None)
    if (not asset or asset.get("digest") != "sha256:" + args.sha256
            or not re.fullmatch(r"accountingplus-[A-Za-z0-9.-]+\.tar\.gz", asset.get("name") or "")):
        raise Refused("The GitHub asset does not match the independent approval.")
    headers["Accept"] = "application/octet-stream"
    try:
        response = opener.open(urllib.request.Request(f"{base}/assets/{args.asset_id}", headers=headers), timeout=45)
    except urllib.error.HTTPError as exc:
        try:
            location = exc.headers.get("Location", "")
            target = urlsplit(location)
            if (exc.code not in {302, 307} or target.scheme != "https" or target.hostname not in CDN
                    or target.username or target.password or target.port not in {None, 443}):
                raise Refused("The GitHub asset endpoint declined the download.") from None
        finally:
            exc.close()
        # The signed CDN URL is sufficient. Never forward the GitHub token.
        response = opener.open(location, timeout=45)
    with response:
        return bounded_copy(response, destination)


def unpack(archive, destination, version, revision):
    total = 0
    seen = set()
    with tarfile.open(archive, "r:gz") as release:
        for entry in release:
            path = PurePosixPath(entry.name)
            if (path.is_absolute() or not path.parts or ".." in path.parts or path in seen
                    or not (entry.isfile() or entry.isdir()) or len(seen) >= 50000):
                raise Refused("Unsafe release archive member.")
            seen.add(path)
            total += entry.size
            if total > MAX_PAYLOAD:
                raise Refused("Release payload exceeds its size limit.")
            release.extract(entry, destination, filter="data")
    manifest = json.loads((destination / "release.json").read_text())
    if (manifest.get("application_commit") != revision or manifest.get("version") != version
            or manifest.get("installer_dirty") or manifest.get("architectures") != ["amd64"]):
        raise Refused("Installed package identity does not match the approved release.")
    script = destination / "deploy/installer/install.sh"
    if not script.is_file():
        raise Refused("Release is missing the fresh installer.")
    return script


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--repository")
    source.add_argument("--archive", type=Path, help="Use an independently approved local release archive")
    parser.add_argument("--asset-id", type=int)
    parser.add_argument("--token-file", type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--config-file", type=Path)
    args = parser.parse_args()
    try:
        os_info = platform.freedesktop_os_release()
        if (os.geteuid() != 0 or os_info.get("ID") != "ubuntu" or os_info.get("VERSION_ID") != "24.04"
                or platform.machine() != "x86_64" or not Path("/run/systemd/system").is_dir()):
            raise Refused("Run as root on Ubuntu 24.04 LTS amd64 with systemd.")
        if (not TAG.fullmatch(args.version) or not re.fullmatch("[0-9a-f]{40}", args.revision)
                or not re.fullmatch("[0-9a-f]{64}", args.sha256)):
            raise Refused("Supply the approved version, full revision and independent SHA-256.")
        with tempfile.TemporaryDirectory(prefix="accountingplus-install-") as directory:
            root = Path(directory)
            archive = root / "release.tar.gz"
            with archive.open("wb") as destination:
                if args.archive:
                    with args.archive.open("rb") as local:
                        actual = bounded_copy(local, destination)
                else:
                    actual = download(args, destination)
            if not hmac.compare_digest(actual, args.sha256):
                raise Refused("Release archive SHA-256 mismatch.")
            payload = root / "payload"
            script = unpack(archive, payload, args.version, args.revision)
            command = ["/bin/sh", str(script), "--source", str(payload)]
            if args.config_file:
                command.extend(["--config-file", str(args.config_file)])
            return subprocess.run(command).returncode
    except Refused as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, KeyError, ValueError, tarfile.TarError):
        print("The release could not be downloaded or verified. No unverified script was executed.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
