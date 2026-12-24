#!/usr/bin/env python3
"""Deploy AccountingPlus to accountingplus-target. Dry-run unless --production is given.

Run from the Owner's Mac with the repository venv:  .venv/bin/python deploy/ubuntu/deploy.py

Dry-run (the default) only reads: local git state, a read-only probe of the server, and a local build of
the upload archive. It never creates a backup, uploads, restarts, or writes anything on the server.

--production runs the same preflight again, then: verified backup, staged upload with hash checks, a
migration rehearsal of the staged code on a disposable restore of that backup, an atomic file swap, an API
restart only when backend code changed, and post-deploy verification. See docs/deploy/DEPLOYMENT.md.

--production runs the full local test suite first. --focused-tests FILE... (fast TEST deploy of a focused fix) runs only
the named test files instead; it is refused unless the target configuration is in its testing phase, and when the schema
changes. Everything after the tests (backup, rehearsal, rollback copy, restart, verification) is the same in both modes.

The script writes only under the application directory and the web root. It never touches /etc, FreeRADIUS,
nginx, systemd units, secrets, the virtualenv, or the live database contents, and it never pushes to git.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import stat
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

REPO = Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Target:
    alias: str = "accountingplus-target"
    hostname: str = "192.0.2.10"
    user: str = "deployer"
    port: str = "22"
    identity: str = "vpnplus_nextgen"
    remote_hostname: str = "accountingplus"
    app_dir: str = "/home/deployer/vpnplus-nextgen"
    web_root: str = "/var/www/accountingplus"
    service: str = "vpnplus-nextgen-api"
    companion: str = "vpnplus-nextgen-telegram"        # the Telegram worker runs this same code in its own process: restarted with the API, only when it is installed and running
    telegram_helper: str = "vpnplus-nextgen-tgvpn"
    radius_agent: str = "vpnplus-nextgen-radius-agent"   # the native RADIUS agent runs this same code too: restarted with the API when running
    other_services: tuple = ("postgresql", "freeradius", "nginx")
    health_url: str = "http://127.0.0.1:8080/healthz"
    public_url: str = "https://panel.example.invalid"
    staging_root: str = "/home/deployer/.deploy-staging"
    rollback_root: str = "/home/deployer/deploy-rollback"
    lock_file: str = "/home/deployer/.accountingplus-deploy.lock"


TARGET = Target()
BRANCH = "main"
MIN_FREE_BYTES = 2 * 1024**3
NATIVE_RADIUS_TEMPLATES = "backend/ng/radius/freeradius/"
LOCAL_TEST_TIMEOUT_SECONDS = 2 * 60 * 60

# Only these tracked paths are ever uploaded. deploy/ (units, FreeRADIUS, nginx material) is never uploaded.
TREE_PATHSPEC = ["backend/ng", "tests", "docs", "README.md", "AGENTS.md", "pyproject.toml"]
DIST_PREFIX = "frontend/dist/"
RUNTIME_PREFIX = "backend/ng/"
ALLOWED_PREFIXES = ("backend/ng/", "tests/", "docs/", "frontend/dist/")
ALLOWED_FILES = ("README.md", "AGENTS.md", "pyproject.toml")
# What the web root may receive from frontend/dist: the page, its hashed bundles, and the brand icons the page links to (favicon, touch icons, the brand/ folder). Nothing else: an
# unexpected file name in a build is refused, never written.
PANEL_FILES = ("index.html", "favicon.svg", "favicon-32.png", "favicon-48.png", "apple-touch-icon.png", "icon-192.png", "icon-512.png")
PANEL_PREFIXES = ("assets/", "brand/")
BLOCKED = re.compile(
    r"(^|/)(\.env[^/]*|[^/]*\.(key|pem|crt|p12|password|secret|token)|database\.url|\.git|\.venv|node_modules)(/|$)"
)
SKIP_PARTS = {"__pycache__", ".DS_Store", ".pytest_cache"}

# A site may supply its authorized open-session policy in its private target
# configuration. The default of the command line is to require confirmation.
OPEN_SESSIONS_POLICY = "testing-phase"  # Compatibility default for existing library callers.
OPEN_SESSIONS_NOTE = "the Owner's standing authorization for the testing phase"


def open_sessions_allowed(args) -> bool:
    return bool(getattr(args, "allow_open_sessions", False)) or getattr(args, "open_sessions_policy", OPEN_SESSIONS_POLICY) == "testing-phase"


def focused_paths(repo: Path, paths) -> list[str]:
    """The test files a fast TEST deploy runs instead of the full suite: existing files under tests/, optionally narrowed to a test (file::name). Never an option."""
    out = []
    for item in paths:
        rel = str(item).split("::", 1)[0]
        if str(item).startswith("-") or not rel.startswith("tests/") or ".." in PurePosixPath(rel).parts or not (repo / rel).is_file():
            raise Blocked(f"focused test {item!r} must be an existing file under tests/")
        out.append(str(item))
    return out


def private_json(path: Path) -> dict:
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "r") as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid()
                    or info.st_size > 64 * 1024):
                raise Blocked("configuration must be an owner-only regular file")
            value = json.load(handle)
    except (OSError, ValueError):
        raise Blocked("private configuration could not be read") from None
    if not isinstance(value, dict):
        raise Blocked("private configuration must be a JSON object")
    return value


def configured_target(path: Path) -> tuple[Target, str]:
    values = private_json(path)
    policy = values.pop("open_sessions_policy", "ask")
    required = {"alias", "hostname", "user", "port", "identity", "remote_hostname",
                "app_dir", "web_root", "public_url", "staging_root", "rollback_root", "lock_file"}
    if not required <= values.keys() or policy not in {"ask", "testing-phase"}:
        raise Blocked("complete target configuration and an authorized session policy are required")
    try:
        return Target(**values), policy
    except TypeError:
        raise Blocked("unknown target configuration field") from None


def baseline_approval(repo: Path, approval: Path, manifest: Path) -> dict:
    from urllib.parse import urlsplit

    value = private_json(approval)
    try:
        raw = manifest.read_bytes()
        item = json.loads(raw)
        source = value["from_revision"]
        destination = value["to_revision"]
        if (not all(isinstance(v, str) and re.fullmatch(r"[a-f0-9]{40}", v) for v in (source, destination))
                or source == destination or value.get("confirmation") != "approve-clean-baseline"
                or value.get("manifest_sha256") != hashlib.sha256(raw).hexdigest()
                or not re.fullmatch(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)", item["version"])
                or item.get("lineage") != "clean-baseline"
                or item.get("base_revision") != source or item.get("revision") != destination
                or item.get("schema") != value.get("schema")
                or not str(value.get("schema")).isdigit()
                or urlsplit(value.get("target", "")).scheme != "https"):
            raise Blocked("baseline approval and release manifest disagree")
        clean_root = item.get("clean_root", destination)
        if (not isinstance(clean_root, str) or not re.fullmatch(r"[a-f0-9]{40}", clean_root)
                or value.get("clean_root", destination) != clean_root):
            raise Blocked("the approved clean root differs from the release manifest")
        git = make_git(repo)
        if git(["rev-parse", "HEAD"]).strip() != destination or git(
            ["rev-list", "--max-parents=0", destination]
        ).split() != [clean_root]:
            raise Blocked("the checkout does not descend from exactly the approved clean root")
        if source in git(["rev-list", destination]).split():
            raise Blocked("the installed revision is already in the approved clean history")
        return {**value, "version": item["version"]}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise Blocked("invalid clean-baseline approval or manifest") from None


FRONTEND_SOURCES = ["frontend/src", "frontend/index.html", "frontend/package.json", "frontend/package-lock.json",
                    "frontend/vite.config.js"]


class Blocked(Exception):
    """A preflight or verification step failed."""


# ----------------------------------------------------------------------------- paths and manifests


def is_skipped(rel: str) -> bool:
    parts = rel.split("/")
    return any(part in SKIP_PARTS or part.startswith("._") for part in parts) or rel.endswith((".pyc", ".pyo"))


def safe_rel(rel: str) -> str:
    """Return rel when it is a plain relative path inside the upload allow-list, else raise."""
    path = PurePosixPath(rel)
    if not rel or path.is_absolute() or ".." in path.parts or "" in rel.split("/"):
        raise Blocked("unsafe path: " + rel)
    if BLOCKED.search(rel):
        raise Blocked("path matches the secret/venv block-list: " + rel)
    if rel not in ALLOWED_FILES and not rel.startswith(ALLOWED_PREFIXES):
        raise Blocked("path is outside the upload allow-list: " + rel)
    return rel


@dataclass(frozen=True)
class FileInfo:
    rel: str
    sha256: str
    mode: int
    size: int

    @property
    def runtime(self) -> bool:
        return self.rel.startswith(RUNTIME_PREFIX)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def local_manifest(repo: Path, git) -> tuple[dict[str, FileInfo], dict[str, FileInfo]]:
    """Tracked files to upload, split into (application tree, frontend dist). Dist keys are dist-relative."""
    listing = git(["ls-files", "-z", "--"] + TREE_PATHSPEC + [DIST_PREFIX.rstrip("/")])
    tree: dict[str, FileInfo] = {}
    dist: dict[str, FileInfo] = {}
    for rel in sorted(item for item in listing.split("\0") if item):
        if is_skipped(rel):
            continue
        safe_rel(rel)
        path = repo / rel
        info = FileInfo(rel, sha256_file(path), 0o755 if path.stat().st_mode & 0o111 else 0o644, path.stat().st_size)
        if rel.startswith(DIST_PREFIX):
            dist[rel[len(DIST_PREFIX):]] = FileInfo(rel[len(DIST_PREFIX):], info.sha256, 0o644, info.size)
        else:
            tree[rel] = info
    return tree, dist


def parse_schema_head(migrate_source: str) -> str:
    match = re.search(r'^HEAD\s*=\s*"(\d+)"', migrate_source, re.M)
    if not match:
        raise Blocked("cannot read HEAD from backend/ng/migrate.py")
    return match.group(1)


def deps_signature(pyproject: str) -> str:
    """The parts of pyproject.toml that decide what must be installed on the server."""
    requires = re.search(r"^requires-python\s*=\s*(.+)$", pyproject, re.M)
    block = re.search(r"^dependencies\s*=\s*\[(.*?)\]", pyproject, re.M | re.S)
    if not block:
        raise Blocked("cannot read dependencies from pyproject.toml")
    items = sorted(re.findall(r'"([^"]+)"', block.group(1)))
    return json.dumps({"requires": requires.group(1).strip() if requires else "", "dependencies": items})


# ----------------------------------------------------------------------------- plan


@dataclass
class Plan:
    local_head: str
    schema_local: str
    schema_remote: str
    tree_changes: dict = field(default_factory=dict)   # rel -> "new" | "modified"
    dist_changes: dict = field(default_factory=dict)   # dist-relative path -> "new" | "modified"
    remote_only: list = field(default_factory=list)
    problems: list = field(default_factory=list)
    warnings: list = field(default_factory=list)

    @property
    def runtime_changes(self) -> list:
        return sorted(rel for rel in self.tree_changes if rel.startswith(RUNTIME_PREFIX))

    @property
    def restart_required(self) -> bool:
        return bool(self.runtime_changes)

    @property
    def migrations_pending(self) -> bool:
        return int(self.schema_local) > int(self.schema_remote)

    @property
    def nothing_to_do(self) -> bool:
        return not self.tree_changes and not self.dist_changes


def build_plan(tree, dist, probe, local_head, local_pyproject, schema_local) -> Plan:
    db = probe.get("db") or {}
    plan = Plan(local_head=local_head, schema_local=schema_local, schema_remote=str(db.get("schema_version", "")))
    for rel, info in tree.items():
        remote = probe["tree"].get(rel)
        if remote is None:
            plan.tree_changes[rel] = "new"
        elif remote != info.sha256:
            plan.tree_changes[rel] = "modified"
    for rel, info in dist.items():
        remote = probe["dist"].get(rel)
        if remote is None:
            plan.dist_changes[rel] = "new"
        elif remote != info.sha256:
            plan.dist_changes[rel] = "modified"
    plan.remote_only = sorted(probe.get("remote_only", []))
    if not plan.schema_remote.isdigit():
        plan.problems.append("server schema version is unreadable")
    elif int(plan.schema_remote) > int(schema_local):
        plan.problems.append(
            f"server schema head {plan.schema_remote} is newer than the code to deploy ({schema_local})")
    if probe.get("pyproject") is not None and deps_signature(probe["pyproject"]) != deps_signature(local_pyproject):
        plan.problems.append(
            "dependencies or requires-python changed in pyproject.toml; installing packages on the server "
            "is a separate approved step, so this script stops")
    if plan.remote_only:
        plan.warnings.append(f"{len(plan.remote_only)} files exist on the server but not in the repository; "
                             "they are left alone")
    return plan


# ----------------------------------------------------------------------------- upload archive


def build_archive(repo: Path, plan: Plan, tree, dist, directory: Path) -> tuple[Path, str, int]:
    """gzip tar of only the changed files: tree/<rel> and dist/<rel>. No AppleDouble or xattr entries."""
    path = directory / "upload.tgz"
    with open(path, "wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w") as archive:
                members = [("tree/" + rel, repo / rel, tree[rel].mode) for rel in sorted(plan.tree_changes)]
                members += [("dist/" + rel, repo / DIST_PREFIX / rel, 0o644) for rel in sorted(plan.dist_changes)]
                for name, source, mode in members:
                    data = source.read_bytes()
                    info = tarfile.TarInfo(name)
                    info.size, info.mode, info.mtime = len(data), mode, 0
                    archive.addfile(info, io.BytesIO(data))
    return path, sha256_file(path), path.stat().st_size


# ----------------------------------------------------------------------------- remote programs
# Each program runs on the server with the application virtualenv's Python (3.12, psycopg available).
# DATA is the JSON document sent after the program. Programs print one JSON object on their last line.

REMOTE_COMMON = r'''
import hashlib, json, os, re, shutil, subprocess, sys
d = json.loads(DATA)
SKIP = {"__pycache__", ".DS_Store", ".pytest_cache"}
def skipped(rel):
    return any(p in SKIP or p.startswith("._") for p in rel.split("/")) or rel.endswith((".pyc", ".pyo"))
def sha(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None
def run(*cmd, timeout=20):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout.strip()
    except Exception as exc:
        return 255, str(exc)
def inside(root, rel):
    full = os.path.realpath(os.path.join(root, rel))
    if not full.startswith(os.path.realpath(root) + os.sep):
        raise SystemExit("path escapes " + root + ": " + rel)
    return full
'''

REMOTE_PROBE = REMOTE_COMMON + r'''
import getpass, socket, urllib.request
app, web = d["app_dir"], d["web_root"]
out = {"host": socket.gethostname(), "user": getpass.getuser()}
osr = {}
try:
    for line in open("/etc/os-release"):
        if "=" in line:
            k, v = line.rstrip().split("=", 1)
            osr[k] = v.strip('"')
except OSError:
    pass
out["os"] = osr.get("PRETTY_NAME", "")
out["app_writable"] = os.access(app, os.W_OK)
out["web_writable"] = os.access(web, os.W_OK)
out["free_bytes"] = shutil.disk_usage("/").free
out["services"] = {s: run("systemctl", "is-active", s)[1] for s in d["services"]}
out["backup_timer"] = run("systemctl", "is-active", "vpnplus-nextgen-backup.timer")[1]
out["backup_service"] = run("systemctl", "is-active", "vpnplus-nextgen-backup.service")[1]
show = dict(l.split("=", 1) for l in run("systemctl", "show", d["service"], "-p", "MainPID", "-p", "ActiveEnterTimestamp")[1].splitlines() if "=" in l)
out["service_pid"] = show.get("MainPID", "")
out["service_since"] = show.get("ActiveEnterTimestamp", "")
out["sudo_ok"] = run("sudo", "-n", "true")[0] == 0
try:
    with urllib.request.urlopen(d["health_url"], timeout=5) as r:
        body = json.loads(r.read().decode())
        out["health"] = {"http": r.status, "status": body.get("status")}
except Exception as exc:
    out["health"] = {"http": 0, "status": "error", "error": exc.__class__.__name__}
out["tree"] = {rel: sha(inside(app, rel)) for rel in d["tree"]}
out["dist"] = {rel: sha(inside(web, rel)) for rel in d["dist"]}
only = []
for root in ("backend/ng", "tests", "docs"):
    for base, dirs, files in os.walk(os.path.join(app, root)):
        for name in files:
            rel = os.path.relpath(os.path.join(base, name), app)
            if not skipped(rel) and rel not in d["tree"]:
                only.append(rel)
out["remote_only"] = sorted(only)[:500]
try:
    out["pyproject"] = open(os.path.join(app, "pyproject.toml")).read()
except OSError:
    out["pyproject"] = None
try:
    out["revision"] = json.load(open(os.path.join(app, "DEPLOYED_REVISION")))
except (OSError, ValueError):
    out["revision"] = None
if d.get("since"):
    _, log = run("journalctl", "-u", d["service"], "--since", d["since"], "--no-pager", "-o", "cat", timeout=30)
    out["journal_problems"] = sum(1 for l in log.splitlines() if "Traceback" in l or " ERROR" in l or l.startswith("ERROR"))
try:
    import psycopg
    url = re.sub(r"^postgresql\+\w+://", "postgresql://", open("/etc/vpnplus-nextgen/database.url").read().strip())
    with psycopg.connect(url, autocommit=True, connect_timeout=5,
                         options="-c default_transaction_read_only=on -c statement_timeout=5000") as conn:
        cur = conn.cursor()
        db = {}
        cur.execute("select value from schema_meta where key = 'schema_version'")
        db["schema_version"] = (cur.fetchone() or [""])[0]
        counts = {}
        for table in d["count_tables"]:
            cur.execute("select count(*) from " + table)
            counts[table] = cur.fetchone()[0]
        db["counts"] = counts
        cur.execute("select count(*) from sessions where state <> 'closed'")
        db["open_sessions"] = cur.fetchone()[0]
        cur.execute("select id, schema_version, customer_count, created_at from backup_records order by created_at desc limit 1")
        row = cur.fetchone()
        db["latest_backup"] = None if row is None else {"id": row[0], "schema_version": row[1], "customers": row[2], "created_at": row[3].isoformat()}
        out["db"] = db
except Exception as exc:
    out["db"] = None
    out["db_error"] = exc.__class__.__name__
print(json.dumps(out))
'''

# Creates and verifies a backup, or rehearses the staged code on a disposable restore of it.
# It builds the service without ng.db.create_schema so it never runs a migration on the live database.
REMOTE_BACKUP = REMOTE_COMMON + r'''
from sqlalchemy import select
from ng.backup.service import BackupService
from ng.db import make_engine, make_sessions
from ng.domain.directory import Directory
from ng.models import Admin
from ng.security.secrets import FileSecretStore
from pathlib import Path
import ng
cfg = Path(d.get("config_dir", "/etc/vpnplus-nextgen"))
url = (cfg / "database.url").read_text().strip()
engine = make_engine(url)
sessions = make_sessions(engine)
secrets = FileSecretStore(Path(d.get("secret_dir", "/var/lib/vpnplus-nextgen/secrets")))
if d["mode"] == "create":
    if d.get("staged"):
        from ng.migrate import HEAD, MIGRATIONS
        from sqlalchemy import text
        with engine.connect() as conn:
            schema = conn.scalar(text("SELECT value FROM schema_meta WHERE key = 'schema_version'"))
            applied = conn.execute(text("SELECT version, checksum FROM schema_migrations ORDER BY version")).all()
        if schema != HEAD or applied != [(step.version, step.checksum) for step in MIGRATIONS]:
            raise SystemExit("staged backup code does not match the live schema and migration ledger")
    directory = Directory(sessions, secrets)
    with sessions() as db:
        # the Owner is the administrator with the owner ROLE: its login name can be changed in My Account, so it is never looked up by the name "owner"
        owner = db.scalar(select(Admin).where(Admin.role == "owner").order_by(Admin.created_at).limit(1))
        if owner is None or owner.status != "active":
            raise SystemExit("active owner account not found")
        db.expunge(owner)
else:
    # The staged code may know columns the live schema does not have yet (that is what is being rehearsed), so it must not read the
    # live `admins` table through its own models: the owner comes from plain SQL and the permission check is an owner-only stand-in.
    # Nothing is written to the live database; the migrations run on the disposable restore.
    from sqlalchemy import text
    from types import SimpleNamespace
    with engine.connect() as conn:
        found = conn.execute(text("SELECT id, username, role, status FROM admins WHERE role = 'owner' ORDER BY created_at LIMIT 1")).first()
    if found is None or found.status != "active" or found.role != "owner":
        raise SystemExit("active owner account not found")
    owner = SimpleNamespace(id=found.id, username=found.username, role=found.role, status=found.status)

    class OwnerOnly:
        def _require(self, actor, permission):
            if getattr(actor, "role", "") != "owner" or getattr(actor, "status", "") != "active":
                raise PermissionError(permission)

        def _check(self, actor, permission, scope=None):          # AP-SEC-13: the backup service asks "permission AND no ISP limit"; only the Owner takes part in the rehearsal
            self._require(actor, permission)
    directory = OwnerOnly()
svc = BackupService(engine, sessions, secrets, Path(d.get("backup_dir", "/var/lib/vpnplus-nextgen/backups")),
                    cfg / "backup.key", url, cfg, directory)
out = {"ng_path": os.path.dirname(ng.__file__)}
if d["mode"] == "create":
    record = svc.create(owner)
    verified = svc.verify(owner, record["id"])
    out.update(ok=bool(verified.get("ok")), id=record["id"], record=record, counts=verified["counts"],
               schema_version=verified["schema_version"], dialect=engine.dialect.name,
               consistent_counts=verified.get("consistent_counts", False))
else:
    result = svc.preview(owner, d["backup_id"])
    out.update(ok=bool(result.get("ok")), staging_dropped=result.get("staging_dropped"),
               active_database_changed=result.get("active_database_changed"),
               secrets_match=result.get("secrets_match"), counts_match=result.get("compatible"))
    # the tables whose row count differs between the backup's own manifest and the restored copy (numbers only): so a failed rehearsal says WHICH table, not just "counts do not match"
    before, after = result.get("counts") or {}, result.get("staging_counts") or {}
    out["differences"] = {name: [before.get(name), after.get(name)] for name in sorted(set(before) | set(after)) if before.get(name) != after.get(name)}
print(json.dumps(out))
'''

REMOTE_STAGE = REMOTE_COMMON + r'''
import tarfile
stage = d["stage_dir"]
root = d["staging_root"]
if not os.path.realpath(stage).startswith(os.path.realpath(root) + os.sep):
    raise SystemExit("stage dir outside staging root")
app = d["app_dir"]
archive = os.path.join(stage, "upload.tgz")
if sha(archive) != d["archive_sha256"]:
    raise SystemExit("uploaded archive hash mismatch")
extract = os.path.join(stage, "extract")
os.makedirs(extract)
with tarfile.open(archive) as tf:
    tf.extractall(extract, filter="data")
mismatches = []
for rel, want in d["expect_tree"].items():
    if sha(os.path.join(extract, "tree", rel)) != want:
        mismatches.append(rel)
for rel, want in d["expect_dist"].items():
    if sha(os.path.join(extract, "dist", rel)) != want:
        mismatches.append("dist/" + rel)
if mismatches:
    raise SystemExit("extracted files differ from the manifest: " + ", ".join(mismatches[:10]))
# A complete copy of the application code with the upload overlaid, so the rehearsal imports exactly what will run.
code = os.path.join(stage, "backend", "ng")
shutil.copytree(os.path.join(app, "backend", "ng"), code,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "._*", ".DS_Store"))
for rel in d["runtime_changes"]:
    target = os.path.join(stage, rel)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    shutil.copyfile(os.path.join(extract, "tree", rel), target)
bad = [rel for rel, want in d["expect_runtime"].items() if sha(os.path.join(stage, rel)) != want]
if bad:
    raise SystemExit("staged code differs from the repository: " + ", ".join(bad[:10]))
for rel in d["runtime_changes"]:
    if rel.endswith(".py"):                        # a bundled data file (a font, a licence text) is hash-checked above, never compiled
        compile(open(os.path.join(stage, rel)).read(), rel, "exec")
env = dict(os.environ, PYTHONPATH=os.path.join(stage, "backend"), PYTHONDONTWRITEBYTECODE="1")
r = subprocess.run([sys.executable, "-c", "import ng.api.app, ng.migrate; print(ng.migrate.HEAD)"],
                   capture_output=True, text=True, env=env, timeout=60)
if r.returncode != 0:
    raise SystemExit("staged code does not import (missing dependency?): " + r.stderr.strip().splitlines()[-1][:200])
if r.stdout.strip() != d["schema_local"]:
    raise SystemExit("staged schema head " + r.stdout.strip() + " != " + d["schema_local"])
print(json.dumps({"ok": True, "staged_runtime_files": len(d["expect_runtime"]), "schema_head": r.stdout.strip()}))
'''

REMOTE_APPLY = REMOTE_COMMON + r'''
import datetime, fcntl, tarfile
app, web = d["app_dir"], d["web_root"]
stage = d["stage_dir"]
if not os.path.realpath(stage).startswith(os.path.realpath(d["staging_root"]) + os.sep):
    raise SystemExit("stage dir outside staging root")
blocked = re.compile(d["blocked"])
for rel in d["tree"]:
    if blocked.search(rel) or not (rel in d["allowed_files"] or rel.startswith(tuple(d["allowed_prefixes"]))):
        raise SystemExit("refusing path outside the allow-list: " + rel)
panel_files, panel_prefixes = tuple(d.get("panel_files", ["index.html"])), tuple(d.get("panel_prefixes", ["assets/"]))
for rel in d["dist"]:
    if blocked.search(rel) or not (rel in panel_files or rel.startswith(panel_prefixes)):
        raise SystemExit("refusing panel path outside the allow-list: " + rel)
lock = open(d["lock_file"], "w")
try:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
except OSError:
    raise SystemExit("another deploy holds the lock")
if d.get("expected_revision"):
    with open(os.path.join(app, "DEPLOYED_REVISION")) as current:
        if json.load(current).get("commit") != d["expected_revision"]:
            raise SystemExit("installed revision changed while staging")
rollback = d["rollback_dir"]
if not os.path.realpath(rollback).startswith(os.path.realpath(d["rollback_root"]) + os.sep):
    raise SystemExit("rollback dir outside rollback root")
os.makedirs(d["rollback_root"], mode=0o700, exist_ok=True)
os.mkdir(rollback, 0o700)
extract = os.path.join(stage, "extract")
new_files = []
with tarfile.open(os.path.join(rollback, "previous-files.tgz"), "w:gz") as saved:
    marker = os.path.join(app, "DEPLOYED_REVISION")
    if os.path.isfile(marker):
        saved.add(marker, arcname="previous/DEPLOYED_REVISION")
    for rel in sorted(d["tree"]):
        target = inside(app, rel)
        if os.path.exists(target):
            saved.add(target, arcname="previous/" + rel)
        else:
            new_files.append(rel)
    if "index.html" in d["dist"] and os.path.exists(os.path.join(web, "index.html")):
        saved.add(os.path.join(web, "index.html"), arcname="previous-web/index.html")
open(os.path.join(rollback, "new-files.txt"), "w").write("\n".join(new_files) + "\n")
def put(src, dest, mode):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".deploy-tmp"
    shutil.copyfile(src, tmp)
    os.chmod(tmp, mode)
    os.replace(tmp, dest)
for rel, mode in sorted(d["tree"].items()):
    put(os.path.join(extract, "tree", rel), inside(app, rel), mode)
assets = sorted(rel for rel in d["dist"] if rel != "index.html")
for rel in assets:
    put(os.path.join(extract, "dist", rel), inside(web, rel), 0o644)
if "index.html" in d["dist"]:
    put(os.path.join(extract, "dist", "index.html"), inside(web, "index.html"), 0o644)
revision = dict(d["revision"], deployed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                rollback_dir=rollback)
tmp = os.path.join(app, "DEPLOYED_REVISION.deploy-tmp")
open(tmp, "w").write(json.dumps(revision, indent=2) + "\n")
os.replace(tmp, os.path.join(app, "DEPLOYED_REVISION"))
print(json.dumps({"ok": True, "tree_files": len(d["tree"]), "dist_files": len(d["dist"]), "rollback_dir": rollback,
                  "new_files": len(new_files)}))
'''

REMOTE_CLEANUP = REMOTE_COMMON + r'''
stage = d["stage_dir"]
if os.path.realpath(stage).startswith(os.path.realpath(d["staging_root"]) + os.sep):
    shutil.rmtree(stage, ignore_errors=True)
print(json.dumps({"ok": True}))
'''

COUNT_TABLES = ["customers", "admins", "resellers", "groups", "nas", "sessions", "audit_events",
                "ras_endpoints", "ras_assignments", "wg_servers", "backup_records"]
STABLE_COUNTS = ["customers", "admins", "resellers", "groups", "nas", "sessions", "ras_endpoints",
                 "ras_assignments", "wg_servers"]
REMOTE_LOADER = ("import sys;s=sys.stdin.read();c,d=s.split('\\n#__DATA__\\n',1);"
                 "g={'DATA':d,'__name__':'remote'};exec(compile(c,'remote','exec'),g)")


class Remote:
    """Runs the programs above over the existing SSH alias. Nothing else is run on the server."""

    def __init__(self, target: Target = TARGET, runner=subprocess.run):
        self.target = target
        self.runner = runner
        self.ssh = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "ServerAliveInterval=15",
                    target.alias]

    def invoke(self, payload: str, pythonpath: str | None, timeout: int):
        python = self.target.app_dir + "/.venv/bin/python"
        env = "env PYTHONDONTWRITEBYTECODE=1 " + ("PYTHONPATH=" + shlex.quote(pythonpath) + " " if pythonpath else "")
        command = env + shlex.quote(python) + " -c " + shlex.quote(REMOTE_LOADER)
        return self.runner(self.ssh + [command], input=payload, capture_output=True, text=True, timeout=timeout)

    def program(self, source: str, data: dict, pythonpath: str | None = None, timeout: int = 180) -> dict:
        result = self.invoke(source + "\n#__DATA__\n" + json.dumps(data), pythonpath, timeout)
        if result.returncode != 0:
            tail = (result.stderr.strip().splitlines() or ["no error output"])[-1][:300]
            raise Blocked(f"remote program failed ({result.returncode}): {tail}")
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        try:
            return json.loads(lines[-1])
        except (IndexError, ValueError) as exc:
            raise Blocked("remote program returned no JSON") from exc

    def probe(self, tree, dist, since: str | None = None) -> dict:
        return self.program(REMOTE_PROBE, {
            "app_dir": self.target.app_dir, "web_root": self.target.web_root, "service": self.target.service,
            "services": [self.target.service, *self.target.other_services], "health_url": self.target.health_url,
            "tree": sorted(tree), "dist": sorted(dist), "count_tables": COUNT_TABLES, "since": since})

    def backup(self, paths: dict | None = None, *, stage_dir: str | None = None) -> dict:
        return self.program(REMOTE_BACKUP, {"mode": "create", **(paths or {}), "staged": stage_dir is not None},
                            pythonpath=(stage_dir or self.target.app_dir) + "/backend", timeout=600)

    def rehearse(self, stage_dir: str, backup_id: str, paths: dict | None = None) -> dict:
        return self.program(REMOTE_BACKUP, {"mode": "rehearse", "backup_id": backup_id, **(paths or {})},
                            pythonpath=stage_dir + "/backend", timeout=600)

    def upload(self, archive: Path, stage_dir: str) -> None:
        root = stage_dir.rsplit("/", 1)[0]
        command = (f"mkdir -p -m 700 {shlex.quote(root)} && mkdir -m 700 {shlex.quote(stage_dir)} && "
                   f"cat > {shlex.quote(stage_dir + '/upload.tgz')}")
        with open(archive, "rb") as handle:
            result = self.runner(self.ssh + [command], stdin=handle, capture_output=True, timeout=300)
        if result.returncode != 0:
            raise Blocked("upload failed")

    def stage(self, data: dict) -> dict:
        return self.program(REMOTE_STAGE, data)

    def apply(self, data: dict) -> dict:
        return self.program(REMOTE_APPLY, data)

    def cleanup(self, data: dict) -> dict:
        return self.program(REMOTE_CLEANUP, data)

    def restart_api(self) -> None:
        result = self.runner(self.ssh + [f"sudo -n systemctl restart {shlex.quote(self.target.service)}"],
                             capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise Blocked("systemctl restart failed: " + result.stderr.strip()[-200:])
        # the Telegram worker is a second process of the same code (and models): left running it would keep serving the old version. Restarted only if it is installed and active.
        self.restart_active(self.target.companion)
        self.restart_active(self.target.radius_agent)

    def rerender_native_radius(self) -> None:
        """The packaged FreeRADIUS templates changed: when this host runs the native site, render them again (config test, FreeRADIUS restart)."""
        app = shlex.quote(self.target.app_dir)
        command = (f"if [ \"$(sudo -n readlink /etc/freeradius/3.0/sites-enabled/ng)\" = ../sites-available/ng-native ]; then "
                   f"cd /tmp && sudo -n env PYTHONPATH={app}/backend {app}/.venv/bin/python -m ng.radius.native_install enable; fi")
        result = self.runner(self.ssh + [command], capture_output=True, text=True, timeout=300)
        if result.returncode != 0:
            raise Blocked("native RADIUS re-render failed: " + (result.stderr or result.stdout).strip()[-300:])

    def restart_active(self, unit: str) -> None:
        name = shlex.quote(unit)
        command = f"if systemctl is-active --quiet {name}; then sudo -n systemctl restart {name} && systemctl is-active --quiet {name}; fi"
        result = self.runner(self.ssh + [command], capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            raise Blocked(f"systemctl restart failed for {unit}: " + result.stderr.strip()[-200:])


# ----------------------------------------------------------------------------- local helpers


def run_local(args: list[str], cwd: Path = REPO, timeout: int = 900) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=timeout)


def make_git(repo: Path, runner=run_local):
    def git(args: list[str]) -> str:
        result = runner(["git", *args], cwd=repo)
        if result.returncode != 0:
            raise Blocked("git " + " ".join(args[:2]) + " failed: " + result.stderr.strip()[:200])
        return result.stdout
    return git


def http_get(url: str, timeout: int = 15) -> tuple[int, bytes]:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, b""
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise Blocked(f"GET {url} failed: {exc.__class__.__name__}") from exc


class Report:
    def __init__(self, out=sys.stdout):
        self.out = out
        self.failed = False

    def line(self, text: str = "") -> None:
        print(text, file=self.out, flush=True)

    def check(self, ok: bool, text: str, fatal: bool = True) -> bool:
        self.line(("[PASS] " if ok else "[FAIL] " if fatal else "[WARN] ") + text)
        if not ok and fatal:
            self.failed = True
        return ok


# ----------------------------------------------------------------------------- deployment


class Deployer:
    def __init__(self, repo: Path, args, remote: Remote, report: Report, git=None, local=run_local, fetch=http_get,
                 sleep=time.sleep, target: Target = TARGET):
        self.repo, self.args, self.remote, self.report = repo, args, remote, report
        self.git = git or make_git(repo, local)
        self.local, self.fetch, self.sleep, self.target = local, fetch, sleep, target

    # -- local preflight
    def preflight_local(self) -> dict:
        r = self.report
        r.line("Local preflight")
        r.check(self.repo.name == "VPN-Plus-NextGen" and (self.repo / ".git").exists(),
                f"repository is {self.repo}")
        branch = self.git(["branch", "--show-current"]).strip()
        r.check(branch == BRANCH, f"branch is {branch!r} (expected {BRANCH!r})")
        dirty = self.git(["status", "--porcelain", "--untracked-files=all"]).strip()
        r.check(not dirty, "working tree is clean" if not dirty else "working tree has uncommitted changes")
        head = self.git(["rev-parse", "HEAD"]).strip()
        r.line(f"       HEAD {head}")
        self.check_ssh_config()
        src = self.git(["log", "-1", "--format=%H", "--"] + FRONTEND_SOURCES).strip()
        built = self.git(["log", "-1", "--format=%H", "--", DIST_PREFIX.rstrip("/")]).strip()
        fresh = bool(built) and (not src or self.local(["git", "merge-base", "--is-ancestor", src, built],
                                                         cwd=self.repo).returncode == 0)
        r.check(fresh, "frontend/dist is at least as new as frontend sources (git history)")
        tree, dist = local_manifest(self.repo, self.git)
        if "index.html" not in dist:
            raise Blocked("frontend/dist/index.html is not tracked")
        index = (self.repo / DIST_PREFIX / "index.html").read_text()
        referenced = re.findall(r'/assets/([A-Za-z0-9._-]+)', index)
        r.check(bool(referenced) and all("assets/" + name in dist for name in referenced),
                "dist/index.html only references assets present in dist")
        schema = parse_schema_head((self.repo / "backend/ng/migrate.py").read_text())
        r.line(f"       code schema head {schema}; {len(tree)} application files, {len(dist)} panel files")
        focused = getattr(self.args, "focused_tests", None)
        if self.args.production or self.args.with_tests:
            selection = focused_paths(self.repo, focused) if focused else []
            try:
                result = self.local([sys.executable, "-m", "pytest", "-q", "-rf", *selection], cwd=self.repo,
                                    timeout=LOCAL_TEST_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                raise Blocked(f"local test suite exceeded its {LOCAL_TEST_TIMEOUT_SECONDS // 60}-minute limit") from None
            lines = result.stdout.strip().splitlines() or [""]
            failed = [line[:200] for line in lines if line.startswith("FAILED ")][:10]          # a failure names its tests, so it can be investigated and never guessed at
            name = "focused tests (fast TEST deploy; the full suite was NOT run)" if focused else "local test suite"
            r.check(result.returncode == 0, name + " passes: " + lines[-1] + ("".join("\n       " + line for line in failed) if result.returncode else ""))
        else:
            r.line("[SKIP] local test suite (dry-run without --with-tests; --production always runs it)")
        return {"head": head, "tree": tree, "dist": dist, "schema": schema}

    def check_ssh_config(self) -> None:
        result = self.local(["ssh", "-G", self.target.alias], cwd=self.repo)
        values = {}
        for line in result.stdout.splitlines():
            key, _, value = line.partition(" ")
            values.setdefault(key.lower(), value)
        ok = (result.returncode == 0 and values.get("hostname") == self.target.hostname
              and values.get("user") == self.target.user and values.get("port") == self.target.port
              and values.get("identityfile", "").endswith(self.target.identity)
              and values.get("stricthostkeychecking") in {"true", "yes"})
        self.report.check(ok, f"ssh alias {self.target.alias} resolves to {values.get('user')}@{values.get('hostname')}"
                              f":{values.get('port')} with key {Path(values.get('identityfile', '-')).name}, "
                              f"strict host keys {values.get('stricthostkeychecking')}")

    # -- remote preflight and plan
    def preflight_remote(self, local: dict) -> tuple[dict, Plan]:
        r = self.report
        r.line("Remote preflight (read-only)")
        probe = self.remote.probe(local["tree"], local["dist"])
        t = self.target
        r.check(probe["host"] == t.remote_hostname and probe["user"] == t.user,
                f"connected to {probe['user']}@{probe['host']} ({probe['os']})")
        r.check(probe["os"].startswith("Ubuntu 24.04"), "server OS is Ubuntu 24.04")
        r.check(probe["app_writable"] and probe["web_writable"], "application directory and web root are writable")
        r.check(probe["free_bytes"] >= MIN_FREE_BYTES, f"free disk {probe['free_bytes'] // 1024**2} MiB")
        for name, state in probe["services"].items():
            r.check(state == "active", f"service {name} is {state}")
        r.check(probe["backup_timer"] == "active", f"backup timer is {probe['backup_timer']}")
        r.check(probe["backup_service"] != "activating", f"no backup is running ({probe['backup_service']})")
        r.check(probe["health"].get("http") == 200 and probe["health"].get("status") == "ok",
                f"API health {probe['health']}")
        db = probe.get("db")
        if db is None:
            raise Blocked(f"database not readable over a read-only connection ({probe.get('db_error')})")
        r.check(True, "database readable over a read-only connection")
        r.line("       " + ", ".join(f"{k}={v}" for k, v in db["counts"].items() if k in STABLE_COUNTS)
               + f", open sessions={db['open_sessions']}, schema={db['schema_version']}")
        plan = build_plan(local["tree"], local["dist"], probe, local["head"],
                          (self.repo / "pyproject.toml").read_text(), local["schema"])
        if self.args.backend_only:
            plan.dist_changes.clear()
            r.check(bool(probe["dist"].get("index.html")), "existing panel index is readable")
            status, body = self.fetch(t.public_url + "/")
            r.check(status == 200 and hashlib.sha256(body).hexdigest() == probe["dist"].get("index.html"),
                    "existing public panel matches the on-host index")
        for problem in plan.problems:
            r.check(False, problem)
        revision = probe.get("revision")
        expected = getattr(self.args, "expected_revision", None)
        baseline = getattr(self.args, "baseline", None)
        if getattr(self.args, "require_forward", False) and not baseline:
            installed = (revision or {}).get("commit", "")
            valid = bool(re.fullmatch(r"[a-f0-9]{40}", installed or "")) and self.local(
                ["git", "merge-base", "--is-ancestor", installed, local["head"]], cwd=self.repo,
            ).returncode == 0
            r.check(valid, "candidate descends from the installed revision or has explicit clean-baseline approval")
            if valid:
                self.args.expected_revision = installed
                expected = installed
        if baseline:
            r.check(db["schema_version"] == local["schema"] == baseline["schema"],
                    "clean-baseline transition preserves the live schema")
        if expected:
            r.check((revision or {}).get("commit") == expected, "installed revision matches the update preview")
        r.line("       server revision file: " + (revision["commit"][:12] if revision else "none (first tracked deploy)"))
        return probe, plan

    def show_plan(self, plan: Plan, probe: dict, archive_info) -> None:
        r = self.report
        r.line("Plan")
        r.line(f"       application files to write: {len(plan.tree_changes)} "
               f"({len(plan.runtime_changes)} runtime, {len(plan.tree_changes) - len(plan.runtime_changes)} reference)")
        r.line(f"       panel files to write: {len(plan.dist_changes)}"
               + (" (backend-only)" if self.args.backend_only else ""))
        for rel in plan.runtime_changes[:20]:
            r.line(f"         runtime  {plan.tree_changes[rel]:9} {rel}")
        r.line("       migration: " + (f"pending {plan.schema_remote} -> {plan.schema_local}, rehearsed on a disposable "
                                        "restore of the fresh backup before anything is written"
                                        if plan.migrations_pending else f"none (schema stays {plan.schema_remote})"))
        r.line("       API restart: " + ("yes (backend code changes)" if plan.restart_required else "no"))
        native = sorted(rel for rel in plan.tree_changes if rel.startswith(NATIVE_RADIUS_TEMPLATES))
        if native:
            r.line(f"       FreeRADIUS: native templates changed ({len(native)}); re-rendered and restarted when the native site is active")
        r.line("       " + ("nginx" if native else "FreeRADIUS, nginx") + ", PostgreSQL, MikroTik, IBSng: not touched")
        if archive_info:
            r.line(f"       upload archive: {archive_info[2]} bytes, sha256 {archive_info[1][:16]}")
        for warning in plan.warnings:
            r.check(False, warning, fatal=False)
        open_sessions = probe["db"]["open_sessions"]
        if plan.restart_required and open_sessions:
            if open_sessions_allowed(self.args):
                r.line(f"       open sessions: {open_sessions}; the API restart proceeds under {OPEN_SESSIONS_NOTE}")
            else:
                r.check(False, f"{open_sessions} open sessions and an API restart is planned; production mode needs "
                               "--allow-open-sessions (the restart drops no tunnel but interrupts RADIUS callbacks for "
                               "a few seconds)", fatal=False)

    def dry_run(self) -> int:
        r = self.report
        r.line("AccountingPlus deploy: DRY-RUN (nothing on the server is changed)")
        local = self.preflight_local()
        probe, plan = self.preflight_remote(local)
        archive_info = None
        if not r.failed and not plan.nothing_to_do:
            with tempfile.TemporaryDirectory() as tmp:
                archive_info = build_archive(self.repo, plan, local["tree"], local["dist"], Path(tmp))
        self.show_plan(plan, probe, archive_info)
        if r.failed:
            r.line("Result: BLOCKED. Fix the failed checks; no production deploy would be allowed.")
            return 1
        if plan.nothing_to_do:
            r.line("Result: the server already matches this commit. Nothing to deploy.")
            return 0
        pending = (f" --ack-migration {plan.schema_remote}:{plan.schema_local}" if plan.migrations_pending else "")
        r.line("Result: ready. To deploy exactly this commit run:")
        scope = " --backend-only" if self.args.backend_only else ""
        options = ""
        if getattr(self.args, "target_config", None):
            options += " --target-config " + shlex.quote(str(self.args.target_config))
        if getattr(self.args, "baseline_approval", None):
            options += " --baseline-approval " + shlex.quote(str(self.args.baseline_approval))
            options += " --baseline-manifest " + shlex.quote(str(self.args.baseline_manifest))
        if getattr(self.args, "focused_tests", None):
            options += " --focused-tests " + " ".join(shlex.quote(t) for t in self.args.focused_tests)
        r.line(f"  .venv/bin/python deploy/ubuntu/deploy.py{options} --production --confirm-commit {local['head'][:12]}{pending}{scope}")
        return 0

    # -- production
    def production(self) -> int:
        r, args = self.report, self.args
        r.line("AccountingPlus deploy: PRODUCTION to " + self.target.public_url)
        local = self.preflight_local()
        if not args.confirm_commit or args.confirm_commit != local["head"][:12]:
            r.check(False, f"--confirm-commit must be {local['head'][:12]} (the HEAD to be deployed)")
            return 1
        probe, plan = self.preflight_remote(local)
        if getattr(args, "focused_tests", None) and plan.migrations_pending:
            # Owner 2026-12-15: on the testing-phase TEST target (the only place --focused-tests is accepted) a schema change may ship with focused
            # tests; the Owner tests by hand. The backup, the migration rehearsal on a disposable restore and the rollback copy still run.
            r.line(f"       schema moves {plan.schema_remote} -> {plan.schema_local} with focused tests only (Owner 2026-12-15, TEST); the migration rehearsal still runs")
        if plan.migrations_pending and args.ack_migration != f"{plan.schema_remote}:{plan.schema_local}":
            r.check(False, f"schema moves {plan.schema_remote} -> {plan.schema_local}; pass "
                           f"--ack-migration {plan.schema_remote}:{plan.schema_local} to confirm")
        self.open_sessions_proceeded = 0
        if plan.restart_required and probe["db"]["open_sessions"]:
            if open_sessions_allowed(args):
                self.open_sessions_proceeded = probe["db"]["open_sessions"]
                r.line(f"[NOTE] {self.open_sessions_proceeded} open session(s) detected; the API restart proceeds under {OPEN_SESSIONS_NOTE}; no customer is disconnected first")
            else:
                r.check(False, f"{probe['db']['open_sessions']} open sessions; pass --allow-open-sessions to restart the API")
        if plan.restart_required and not probe["sudo_ok"]:
            r.check(False, "passwordless sudo is not available for the API restart")
        if r.failed:
            r.line("Result: BLOCKED before any change. Nothing on the server was modified.")
            return 1
        if plan.nothing_to_do:
            r.line("Result: the server already matches this commit. Nothing to deploy.")
            return 0
        with tempfile.TemporaryDirectory() as tmp:
            archive = build_archive(self.repo, plan, local["tree"], local["dist"], Path(tmp))
            self.show_plan(plan, probe, archive)
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + local["head"][:8]
            stage_dir = f"{self.target.staging_root}/{stamp}"
            rollback_dir = f"{self.target.rollback_root}/{stamp}"
            return self.execute(local, plan, probe, archive, stage_dir, rollback_dir)

    def _prepare_update(self, local, plan, probe, archive, stage_dir):
        r, remote = self.report, self.remote
        before = probe["db"]
        staged = remote.stage({
            "stage_dir": stage_dir, "staging_root": self.target.staging_root, "app_dir": self.target.app_dir,
            "archive_sha256": archive[1], "schema_local": local["schema"],
            "expect_tree": {rel: local["tree"][rel].sha256 for rel in plan.tree_changes},
            "expect_dist": {rel: local["dist"][rel].sha256 for rel in plan.dist_changes},
            "runtime_changes": plan.runtime_changes,
            "expect_runtime": {rel: info.sha256 for rel, info in local["tree"].items() if info.runtime}})
        r.check(staged["ok"], f"staged copy matches the repository ({staged['staged_runtime_files']} runtime files, "
                              f"imports cleanly, schema head {staged['schema_head']})")
        if not staged["ok"]:
            return None
        r.line("Step 2: verified backup (no migration)")
        # A schema-neutral update can repair the backup used for its own gate.
        # The staged code verifies the live migration ledger before opening the backup.
        backup_stage = stage_dir if local["schema"] == before["schema_version"] else None
        backup = remote.backup(stage_dir=backup_stage) if backup_stage else remote.backup()
        record = backup["record"]
        ok = (backup["ok"] and backup["schema_version"] == before["schema_version"]
              and backup["counts"].get("customers", 0) >= before["counts"]["customers"]
              and backup["counts"].get("admins", 0) >= before["counts"]["admins"]
              and (backup_stage is None or (
                  backup["ng_path"].startswith(backup_stage + "/backend/")
                  and (backup["dialect"] != "postgresql" or backup["consistent_counts"])
              )))
        r.check(ok, f"backup {backup['id'][:12]} ({record['size_bytes']} bytes, schema {backup['schema_version']}, "
                    f"{record['customer_count']} customers) decrypts and matches the live counts")
        if not ok:
            r.line("Result: BLOCKED. A backup row exists but no application file was changed.")
            return None
        r.line("Step 3: rehearsal of the staged code on a disposable restore of the backup")
        rehearsal = remote.rehearse(stage_dir, backup["id"])
        good = (rehearsal["ok"] and rehearsal["staging_dropped"] and rehearsal["active_database_changed"] is False
                and rehearsal["ng_path"].startswith(stage_dir))
        r.check(good, "restore + staged migrations succeed, counts match, disposable database dropped, "
                      "live database unchanged")
        if not good:
            r.line("  rehearsal detail: " + ", ".join(f"{key}={rehearsal.get(key)}" for key in ("ok", "counts_match", "secrets_match", "staging_dropped", "active_database_changed")))
            if rehearsal.get("differences"):
                r.line("  tables whose row count differs (backup manifest vs restored copy): " + ", ".join(f"{name} {pair[0]} -> {pair[1]}" for name, pair in rehearsal["differences"].items()))
            r.line(f"Result: BLOCKED. Backup {backup['id'][:12]} exists; the live code and files are unchanged.")
            return None
        return backup

    def execute(self, local, plan, probe, archive, stage_dir, rollback_dir) -> int:
        r, remote = self.report, self.remote
        r.line("Step 1: upload and stage")
        remote.upload(archive[0], stage_dir)
        backup = None
        try:
            backup = self._prepare_update(local, plan, probe, archive, stage_dir)
        finally:
            if backup is None:
                try:
                    remote.cleanup({"stage_dir": stage_dir, "staging_root": self.target.staging_root})
                except Blocked:
                    r.check(False, f"staging directory {stage_dir} was not removed; delete it by hand", fatal=False)
        if backup is None:
            return 1
        r.line("Step 4: write files (point of no return for files; the database is untouched until the restart)")
        revision = {"commit": local["head"], "schema_head": local["schema"], "backup_id": backup["id"],
                    "previous_commit": (probe.get("revision") or {}).get("commit"),
                    "test_gate": "focused: " + " ".join(self.args.focused_tests) if getattr(self.args, "focused_tests", None) else "full"}
        if getattr(self.args, "release_tag", None):
            revision["version"] = self.args.release_tag
        baseline = getattr(self.args, "baseline", None)
        if baseline:
            revision["baseline_manifest_sha256"] = baseline["manifest_sha256"]
        started = datetime.now(timezone.utc)
        try:
            applied = remote.apply({
                "stage_dir": stage_dir, "staging_root": self.target.staging_root, "app_dir": self.target.app_dir,
                "web_root": self.target.web_root, "rollback_dir": rollback_dir,
                "rollback_root": self.target.rollback_root, "lock_file": self.target.lock_file,
                "blocked": BLOCKED.pattern, "allowed_prefixes": list(ALLOWED_PREFIXES),
                "allowed_files": list(ALLOWED_FILES), "panel_files": list(PANEL_FILES), "panel_prefixes": list(PANEL_PREFIXES),
                "tree": {rel: local["tree"][rel].mode for rel in plan.tree_changes},
                "dist": sorted(plan.dist_changes), "revision": revision,
                "expected_revision": getattr(self.args, "expected_revision", None)})
            r.check(applied["ok"], f"{applied['tree_files']} application and {applied['dist_files']} panel files "
                                   f"written; previous versions saved in {applied['rollback_dir']}")
            if plan.restart_required:
                r.line("Step 5: restart the API and its active Telegram worker")
                remote.restart_api()
                self.wait_for_api(probe)
                if {"backend/ng/telegram/vpn_helper.py", "backend/ng/telegram/vpn_profiles.py"} & set(plan.tree_changes):
                    r.line("       restart the active Telegram VPN helper for the connector changes")
                    remote.restart_active(self.target.telegram_helper)
            if any(rel.startswith(NATIVE_RADIUS_TEMPLATES) for rel in plan.tree_changes):
                r.line("       render the changed native FreeRADIUS templates (native_install enable)")
                remote.rerender_native_radius()
            r.line("Step 6: verify")
            self.verify(local, plan, probe, backup, started)
        except Blocked as exc:
            r.check(False, str(exc))
            self.print_recovery(rollback_dir, backup, plan)
            return 3
        if r.failed:
            self.print_recovery(rollback_dir, backup, plan)
            return 3
        try:
            remote.cleanup({"stage_dir": stage_dir, "staging_root": self.target.staging_root})
        except Blocked:
            r.check(False, f"staging directory {stage_dir} was not removed; delete it by hand", fatal=False)
        proceeded = getattr(self, "open_sessions_proceeded", 0)
        r.line(f"Result: DEPLOYED {local['head'][:12]} to {self.target.public_url}. Backup {backup['id']}. "
               f"Rollback copy {rollback_dir}."
               + (f" Open sessions at the start: {proceeded}, proceeded under {OPEN_SESSIONS_NOTE}." if proceeded else ""))
        return 0

    def wait_for_api(self, before: dict) -> None:
        for _ in range(30):
            self.sleep(2)
            now = self.remote.probe({}, {})
            if (now["health"].get("status") == "ok" and now["service_pid"] != before["service_pid"]
                    and now["services"][self.target.service] == "active"):
                return
        raise Blocked("API did not become healthy within 60 seconds of the restart")

    def verify(self, local, plan, before, backup, started) -> None:
        r = self.report
        since = started.strftime("%Y-%m-%d %H:%M:%S")
        after = self.remote.probe(local["tree"], local["dist"], since=since)
        r.check(all(after["tree"].get(rel) == info.sha256 for rel, info in local["tree"].items()),
                "every deployed application file matches the repository hash")
        if self.args.backend_only:
            r.check(after["dist"] == before["dist"], "panel file hashes match the pre-deployment snapshot")
            expected_panel = before["dist"]["index.html"]
        else:
            r.check(all(after["dist"].get(rel) == info.sha256 for rel, info in local["dist"].items()),
                    "every panel file matches the repository hash")
            expected_panel = local["dist"]["index.html"].sha256
        revision = after.get("revision") or {}
        r.check(revision.get("commit") == local["head"], f"DEPLOYED_REVISION is {str(revision.get('commit'))[:12]}")
        db = after["db"]
        r.check(db is not None and db["schema_version"] == local["schema"], f"schema head is {db and db['schema_version']}")
        lost = [t for t in STABLE_COUNTS if db["counts"][t] < before["db"]["counts"][t]]
        r.check(not lost, "no table lost rows (customers, administrators, ISPs, groups, NAS, sessions)"
                if not lost else "tables lost rows: " + ", ".join(lost))
        r.check(after["health"].get("status") == "ok", "API /healthz is ok")
        r.check(all(after["services"][s] == "active" for s in after["services"]), "all services still active")
        if plan.restart_required:
            r.check(after["service_pid"] != before["service_pid"], "API process restarted once")
        else:
            r.check(after["service_pid"] == before["service_pid"], "API process was not restarted")
        r.check(after.get("journal_problems", 0) == 0, f"no tracebacks or errors in the API log since {since} UTC")
        status, body = self.fetch(self.target.public_url + "/healthz")
        r.check(status == 200 and b'"ok"' in body, f"{self.target.public_url}/healthz returns 200 ok")
        status, body = self.fetch(self.target.public_url + "/")
        r.check(status == 200 and hashlib.sha256(body).hexdigest() == expected_panel,
                "public index.html matches the expected panel build")
        for rel in sorted(plan.dist_changes):
            if rel != "index.html":
                code, data = self.fetch(self.target.public_url + "/" + rel)
                r.check(code == 200 and hashlib.sha256(data).hexdigest() == local["dist"][rel].sha256,
                        f"public {rel} matches")

    def print_recovery(self, rollback_dir: str, backup: dict, plan: Plan) -> None:
        t, r = self.target, self.report
        r.line("Result: FAILED after files were written. Nothing was rolled back automatically.")
        r.line(f"  Backup taken before the deploy: {backup['id']} (decrypts and restores into a disposable database).")
        r.line("  Previous code, if you decide to restore it (the database schema is NOT rolled back):")
        r.line(f"    ssh {t.alias} 'cd {t.app_dir} && tar -xzf {rollback_dir}/previous-files.tgz --strip-components=1"
               f" && sudo -n systemctl restart {t.service}'")
        r.line(f"  Review {rollback_dir}/new-files.txt for files introduced by the failed revision.")
        r.line("  Verify the restored DEPLOYED_REVISION against the rolled-back application files before enabling updates.")
        r.line("  Overwriting the live database from a backup needs a separate Owner approval.")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--target-config", type=Path, required=True, help="Private configuration for the authorized host")
    parser.add_argument("--baseline-approval", type=Path, help="Private Owner approval for an exact clean-root transition")
    parser.add_argument("--baseline-manifest", type=Path, help="Verified clean-root release manifest")
    parser.add_argument("--production", action="store_true",
                        help="actually deploy; without it the run is a dry-run")
    parser.add_argument("--confirm-commit", metavar="SHA12", help="first 12 characters of the HEAD to deploy")
    parser.add_argument("--ack-migration", metavar="FROM:TO", help="required when the schema head will change")
    parser.add_argument("--allow-open-sessions", action="store_true",
                        help="allow an API restart while sessions are open (already the policy during the testing phase: see OPEN_SESSIONS_POLICY)")
    parser.add_argument("--backend-only", action="store_true",
                        help="deploy application changes and preserve the installed panel build")
    parser.add_argument("--with-tests", action="store_true", help="also run the local test suite in a dry-run")
    parser.add_argument("--release-version", metavar="vX.Y.Z",
                        help="record this release version in DEPLOYED_REVISION (shown by the panel); refused unless the local tag of that name points at HEAD")
    parser.add_argument("--focused-tests", nargs="+", metavar="TEST_FILE",
                        help="fast TEST deploy of a focused fix: run only these files under tests/ instead of the full suite. Only for a target in its "
                             "testing phase and never with a schema change; backup, rehearsal, rollback and health checks are unchanged. Official releases, "
                             "schema, security and architectural changes keep the full suite (AGENTS.md)")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    report = Report()
    lock = None
    try:
        target, args.open_sessions_policy = configured_target(args.target_config)
        args.require_forward = True
        if getattr(args, "release_version", None):
            if not re.fullmatch(r"v\d+\.\d+\.\d+", args.release_version):
                raise Blocked("--release-version must look like v1.0.0")
            tagged = run_local(["git", "rev-parse", "--verify", "-q", args.release_version + "^{commit}"], cwd=REPO).stdout.strip()
            head = run_local(["git", "rev-parse", "HEAD"], cwd=REPO).stdout.strip()
            if not tagged or tagged != head:
                raise Blocked(f"the tag {args.release_version} does not point at HEAD")
            if getattr(args, "focused_tests", None):
                raise Blocked("a release version is installed after the full test suite, never with --focused-tests")
            args.release_tag = args.release_version
        if getattr(args, "focused_tests", None) and (args.open_sessions_policy != "testing-phase" or args.baseline_approval):
            raise Blocked("--focused-tests is only for a TEST target in its testing phase (open_sessions_policy testing-phase), never for a clean-baseline release")
        if bool(args.baseline_approval) != bool(args.baseline_manifest):
            raise Blocked("supply both the clean-baseline approval and manifest")
        if args.baseline_approval:
            args.baseline = baseline_approval(REPO, args.baseline_approval, args.baseline_manifest)
            if args.baseline["target"] != target.public_url or args.backend_only:
                raise Blocked("clean-baseline approval does not cover this target or scope")
            args.expected_revision = args.baseline["from_revision"]
            args.release_tag = args.baseline["version"]
        if args.production:
            import fcntl
            lock = open(args.target_config.parent / "accountingplus-deploy.lock", "a")
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                report.line("Another deploy is running on this Mac.")
                return 1
        deployer = Deployer(REPO, args, Remote(target), report, target=target)
        return deployer.production() if args.production else deployer.dry_run()
    except Blocked as exc:
        report.check(False, str(exc))
        report.line("Result: BLOCKED. No application or panel file was written.")
        return 1
    finally:
        if lock:
            lock.close()


if __name__ == "__main__":
    sys.exit(main())
