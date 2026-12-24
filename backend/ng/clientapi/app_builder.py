"""Android App Builder and the addresses the app is told to use.

The panel keeps the app's identity (name, package, version, logo) and the two addresses of THIS installation: the primary domain, and a
reserved domain that may have no DNS record at all until the operator activates it (`vip` > Activate Reserved Domain). The app reads them
from GET /api/client/v1/endpoints over its current, TLS-validated address and keeps them, so moving to the reserved domain needs no new build.

A build is only requested here. The API never runs a build tool: it writes a validated job file; the separate, low-priority
`accountingplus-android-builder` worker (user apbuilder, installed by `vip` > Install Android App Builder) reads it, builds and signs the APK
with this installation's own permanent key, and writes the result back. Every value is validated again by the worker.
"""
import hashlib
import json
import os
import re
import secrets
import struct
import time
from pathlib import Path

from ng.domain.rbac import Denied, owner_like

ROOT = Path(os.environ.get("NG_APP_BUILDER_DIR", "/var/lib/vpnplus-nextgen/app-builder"))
DOMAINS = Path(os.environ.get("NG_DOMAINS_FILE", "/var/lib/vpnplus-nextgen/domains.json"))       # written by the installer / vip (root)
TOOLS = Path(os.environ.get("NG_ANDROID_TOOLS_FILE", "/var/lib/accountingplus-android/READY.json"))  # written by vip after the tools are installed

DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
PACKAGE = re.compile(r"[a-z][a-z0-9_]{0,30}(?:\.[a-z][a-z0-9_]{0,30}){1,5}\Z")
VERSION = re.compile(r"(?:0|[1-9]\d{0,3})(?:\.(?:0|[1-9]\d{0,3})){0,3}\Z")
NAME = re.compile(r"[^\x00-\x1f<>&\"'\\\\%@?#]{1,30}\Z")          # shown under the launcher icon; nothing XML, format or resource syntax can use
BUILD_ID = re.compile(r"[0-9]{8}T[0-9]{6}-[0-9a-f]{6}\Z")
RESERVED_PACKAGES = {"net.vipserver.vpnplus"}                       # VIPServer's own app: another installation must not take its identity
MAX_LOGO = 1024 * 1024


def domains() -> dict:
    """{primary, backup, reserved} as the installer / vip recorded them ({} on an installation that has not written the file yet)."""
    try:
        data = json.loads(DOMAINS.read_text())
    except (OSError, ValueError):
        return {}
    return {k: data.get(k) or "" for k in ("primary", "backup", "reserved") if isinstance(data.get(k, ""), str)}


def _clean_domain(value, field):
    value = (value or "").strip().lower().removeprefix("https://").rstrip("/")
    if value and not DOMAIN.fullmatch(value):
        raise ValueError(field + "_invalid")
    return value


def png_size(data: bytes) -> tuple[int, int]:
    if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise ValueError("logo_not_png")
    return struct.unpack(">II", data[16:24])


class AppBuilder:
    def __init__(self, root: Path | None = None):
        self.root = Path(root or ROOT)

    # ---- storage ---------------------------------------------------------------------------------------------------------------
    def _config(self) -> dict:
        try:
            saved = json.loads((self.root / "config.json").read_text())
        except (OSError, ValueError):
            saved = {}
        found = domains()
        return {"app_name": saved.get("app_name") or "AccountingPlus", "package": saved.get("package") or "",
                "version_name": saved.get("version_name") or "1.0.0", "version_code": int(saved.get("version_code") or 1),
                "primary": saved.get("primary") or found.get("primary", ""), "reserved": saved.get("reserved") or found.get("reserved", ""),
                "has_logo": (self.root / "logo.png").is_file()}

    def _write(self, path: Path, data: bytes, mode=0o660):
        if not path.parent.is_dir():
            path.parent.mkdir(parents=True)
            os.chmod(path.parent, 0o2770)                                  # the builder worker (group apbuild) reads and answers here
        tmp = path.with_name("." + path.name + "." + secrets.token_hex(4))
        tmp.write_bytes(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)

    @staticmethod
    def _permit(actor):
        if not owner_like(actor):
            raise Denied("owner_only")                               # the Administrator or a GOD: the app carries the installation's identity and signing key

    # ---- what the app reads (no sign-in) ---------------------------------------------------------------------------------------
    def endpoints(self) -> dict:
        """The server's own record (vip) wins: after an activation or a promotion the app learns the new order without a new build. The reserved
        domain is announced even without DNS: the app tries it only when every other address fails."""
        found, config = domains(), self._config()
        hosts = [found.get("primary"), found.get("backup"), found.get("reserved")] if found.get("primary") else [config["primary"], config["reserved"]]
        origins = [f"https://{host}" for host in dict.fromkeys(h for h in hosts if h)]
        return {"origins": origins, "revision": hashlib.sha256("\n".join(origins).encode()).hexdigest()[:16]}

    # ---- the panel page --------------------------------------------------------------------------------------------------------
    def view(self, actor) -> dict:
        self._permit(actor)
        try:
            tools = json.loads(TOOLS.read_text())
        except (OSError, ValueError):
            tools = None
        return {"config": self._config(), "domains": domains(), "tools": tools, "builds": self.builds()}

    def save(self, actor, body: dict) -> dict:
        self._permit(actor)
        current = self._config()
        name = (body.get("app_name") if body.get("app_name") is not None else current["app_name"]).strip()
        package = (body.get("package") if body.get("package") is not None else current["package"]).strip()
        version_name = str(body.get("version_name") or current["version_name"]).strip()
        version_code = int(body.get("version_code") or current["version_code"])
        if not NAME.fullmatch(name):
            raise ValueError("app_name_invalid")
        if package and (not PACKAGE.fullmatch(package) or package in RESERVED_PACKAGES):
            raise ValueError("package_invalid")
        if not VERSION.fullmatch(version_name):
            raise ValueError("version_name_invalid")
        if not 1 <= version_code <= 2_100_000_000:
            raise ValueError("version_code_invalid")
        primary = _clean_domain(body.get("primary", current["primary"]), "primary")
        reserved = _clean_domain(body.get("reserved", current["reserved"]), "reserved")
        if reserved and reserved == primary:
            raise ValueError("reserved_same_as_primary")
        saved = {"app_name": name, "package": package, "version_name": version_name, "version_code": version_code, "primary": primary, "reserved": reserved}
        self._write(self.root / "config.json", json.dumps(saved, indent=2).encode())
        return self._config()

    def set_logo(self, actor, data: bytes) -> dict:
        self._permit(actor)
        if len(data) > MAX_LOGO:
            raise ValueError("logo_too_large")
        width, height = png_size(data)
        if not (192 <= width <= 2048 and width == height):
            raise ValueError("logo_size")                               # a square PNG, 192-2048 px (512 is ideal)
        self._write(self.root / "logo.png", data)
        return self._config()

    def builds(self) -> list[dict]:
        found = []
        for folder in sorted((self.root / "builds").glob("*"), reverse=True)[:30]:
            try:
                status = json.loads((folder / "status.json").read_text())
            except (OSError, ValueError):
                continue
            found.append({k: status.get(k) for k in ("id", "state", "created_at", "finished_at", "app_name", "package", "version_name", "version_code",
                                                     "primary", "reserved", "sha256", "size", "error", "signer")})
        return found

    def request_build(self, actor) -> dict:
        self._permit(actor)
        try:
            json.loads(TOOLS.read_text())
        except (OSError, ValueError):
            raise ValueError("builder_not_installed") from None         # vip > Install Android App Builder
        config = self._config()
        if not config["package"] or not config["primary"]:
            raise ValueError("package_and_primary_required")
        if not config["has_logo"]:
            raise ValueError("logo_required")
        builds = self.builds()
        if any(b["state"] in {"queued", "running"} for b in builds):
            raise ValueError("build_in_progress")
        done = [b for b in builds if b["state"] == "done" and b["package"] == config["package"]]
        if done and config["version_code"] <= max(b["version_code"] for b in done):
            raise ValueError("version_code_must_increase")              # an update installs over the app only with a higher version code
        ident = time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + "-" + secrets.token_hex(3)
        job = {**config, "id": ident, "state": "queued", "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        job.pop("has_logo")
        self._write(self.root / "builds" / ident / "status.json", json.dumps(job, indent=2).encode())
        self._write(self.root / "queue" / (ident + ".json"), json.dumps(job).encode())
        return job

    def artifact(self, actor, ident: str, kind: str) -> Path:
        self._permit(actor)
        if not BUILD_ID.fullmatch(ident or "") or kind not in {"apk", "log"}:
            raise ValueError("build_missing")
        path = self.root / "builds" / ident / ("app.apk" if kind == "apk" else "build.log")
        if not path.is_file():
            raise ValueError("build_missing")
        return path
