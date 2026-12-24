"""Switch this host's FreeRADIUS to the native AccountingPlus RADIUS path, or back. Run as root on the AccountingPlus server.

  python -m ng.radius.native_install check      # what would change; nothing written
  python -m ng.radius.native_install enable     # role, grants, credentials, modules, site, config test, FreeRADIUS restart
  python -m ng.radius.native_install disable    # the previous site again (FreeRADIUS restart)
  python -m ng.radius.native_install status

What `enable` does, in order, stopping at the first failure (and putting the previous site back if FreeRADIUS refuses the new one):
 1. the FreeRADIUS PostgreSQL driver (package freeradius-postgresql) is present, else installs it with apt
 2. database role `freerad` (LOGIN, no password: peer authentication of the FreeRADIUS OS user over the local socket)
 3. schema ng_radius installed (the API's migration normally did it) and EXECUTE granted to `freerad` on the entry points only
 4. radius_credentials written for every customer (from the secret store, the files stay the source)
 5. modules ng-native and site ng-native written from backend/ng/radius/freeradius (database name filled in), site `ng` pointed at ng-native,
    previous target remembered in /var/lib/vpnplus-nextgen/radius-native.previous
 6. `freeradius -C` config test, restart, and a check that the site answers
 7. the RADIUS agent unit (vpnplus-nextgen-radius-agent) installed, enabled and started
"""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

RADDB = Path(os.environ.get("NG_RADDB", "/etc/freeradius/3.0"))
CONFIG = Path(os.environ.get("NG_CONFIG_DIR", "/etc/vpnplus-nextgen"))
STATE = Path(os.environ.get("NG_STATE_DIR", "/var/lib/vpnplus-nextgen"))
PREVIOUS = STATE / "radius-native.previous"
# (API unit, agent unit): the hand-built TEST host, then a host made by deploy/installer
LAYOUTS = (("vpnplus-nextgen-api.service", "vpnplus-nextgen-radius-agent"), ("accountingplus-api.service", "accountingplus-radius-agent"))


def _layout() -> tuple[str, str]:
    for api, agent in LAYOUTS:
        if Path("/etc/systemd/system", api).exists():
            return api, agent
    return LAYOUTS[0]


def _app_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _run(argv, *, check=True, **kw):
    result = subprocess.run(argv, capture_output=True, text=True, **kw)
    if check and result.returncode:
        raise SystemExit(f"{' '.join(argv[:3])}... failed: {(result.stderr or result.stdout).strip()[-800:]}")
    return result


def _database() -> tuple[str, str]:
    url = (CONFIG / "database.url").read_text().strip()
    return url, urlsplit(url).path.lstrip("/")


def _psql(database: str, sql: str) -> str:
    return _run(["runuser", "-u", "postgres", "--", "psql", "-v", "ON_ERROR_STOP=1", "-Atq", "-d", database, "-c", sql]).stdout.strip()


def _api_identity() -> dict:
    """User, group and environment of the API unit: the agent runs as the same account with the same secret store."""
    shown = _run(["systemctl", "show", _layout()[0], "-p", "User", "-p", "Group", "-p", "Environment", "-p", "WorkingDirectory"]).stdout
    values = dict(line.split("=", 1) for line in shown.splitlines() if "=" in line)
    return values


def check() -> dict:
    _, database = _database()
    link = RADDB / "sites-enabled" / "ng"
    return {
        "database": database,
        "driver_present": any(Path("/usr/lib/freeradius").glob("rlm_sql_postgresql.so")),
        "role_present": _psql(database, "SELECT count(*) FROM pg_roles WHERE rolname = 'freerad'") == "1",
        "functions_present": _psql(database, "SELECT to_regprocedure('ng_radius.version()') IS NOT NULL") == "t",
        "site_target": os.readlink(link) if link.is_symlink() else None,
        "native_enabled": link.is_symlink() and os.readlink(link).endswith("ng-native"),
        "agent_active": _run(["systemctl", "is-active", _layout()[1]], check=False).stdout.strip(),
    }


def _render(source: Path, target: Path, database: str) -> None:
    text = source.read_text().replace("@DATABASE@", database)
    tmp = target.with_suffix(".tmp")
    tmp.write_text(text)
    shutil.chown(tmp, "root", "freerad")
    tmp.chmod(0o640)
    os.replace(tmp, target)


def _wait_active(unit: str, seconds: float = 20) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if _run(["systemctl", "is-active", unit], check=False).stdout.strip() == "active":
            return True
        time.sleep(0.5)
    return False


def enable() -> dict:
    url, database = _database()
    root = _app_root()
    source = Path(__file__).with_name("freeradius")                    # ships with the code: the source tree and the installed package
    steps = {}
    if not any(Path("/usr/lib/freeradius").glob("rlm_sql_postgresql.so")):
        _run(["apt-get", "install", "-y", "--no-install-recommends", "freeradius-postgresql"], env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"})
        steps["driver"] = "installed"
    _psql(database, "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'freerad') THEN CREATE ROLE freerad LOGIN; END IF; END $$")
    _psql(database, f'GRANT CONNECT ON DATABASE "{database}" TO freerad')

    sys.path.insert(0, str(root / "backend"))
    from ng.db import make_engine, make_sessions
    from ng.migrate import migrate, schema_write
    from ng.radius import native
    from ng.security.secrets import FileSecretStore
    engine = make_engine(url)
    migrate(engine)                                             # schema 61 and the functions, if the deploy has not run it yet
    with schema_write(engine) as connection:
        native.install(connection)
        steps["granted"] = native.grant(connection)
    identity = _api_identity()
    environment = dict(item.split("=", 1) for item in identity.get("Environment", "").split() if "=" in item)
    secrets = FileSecretStore(Path(environment.get("NG_SECRET_DIR", "/var/lib/vpnplus-nextgen/secrets")))
    steps["credentials"] = native.reconcile_credentials(make_sessions(engine), secrets, limit=10_000_000)
    engine.dispose()

    _render(source / "mods-available" / "ng-native", RADDB / "mods-available" / "ng-native", database)
    _render(source / "sites-available" / "ng-native", RADDB / "sites-available" / "ng-native", database)
    module_link = RADDB / "mods-enabled" / "ng-native"
    if not module_link.exists():
        module_link.symlink_to("../mods-available/ng-native")
    link = RADDB / "sites-enabled" / "ng"
    previous = os.readlink(link) if link.is_symlink() else None
    if previous and not previous.endswith("ng-native"):
        PREVIOUS.write_text(previous)
    _relink(link, "../sites-available/ng-native")
    test = _run(["freeradius", "-C", "-d", str(RADDB)], check=False)
    if test.returncode:
        if previous:
            _relink(link, previous)
        raise SystemExit(f"FreeRADIUS refused the native site; previous site restored.\n{(test.stdout + test.stderr)[-1500:]}")
    _run(["systemctl", "restart", "freeradius"])
    if not _wait_active("freeradius"):
        if previous:
            _relink(link, previous)
            _run(["systemctl", "restart", "freeradius"], check=False)
        raise SystemExit("FreeRADIUS did not come back with the native site; previous site restored")
    steps["freeradius"] = "native"
    steps["health"] = _run(["runuser", "-u", "freerad", "--", "psql", "-Atq", "-d", database, "-c", "SELECT ng_radius.health()"]).stdout.strip()
    _install_agent(identity, root)
    steps["agent"] = "active" if _wait_active(_layout()[1]) else "not active"
    return steps


def _relink(link: Path, target: str) -> None:
    tmp = link.with_name(link.name + ".tmp")
    if tmp.is_symlink() or tmp.exists():
        tmp.unlink()
    tmp.symlink_to(target)
    os.replace(tmp, link)


def _install_agent(identity: dict, root: Path) -> None:
    name = _layout()[1]
    if Path("/etc/systemd/system", name + ".service").exists():
        # The installer (or an earlier enable) owns the unit; an installer unit points at /opt/accountingplus/current and must stay so.
        _run(["systemctl", "enable", name])
        _run(["systemctl", "restart", name])
        return
    user, group = identity.get("User") or "root", identity.get("Group") or identity.get("User") or "root"
    environment = " ".join(f"{k}={v}" for k, v in (item.split("=", 1) for item in identity.get("Environment", "").split() if "=" in item)
                           if k.startswith("NG_") and k in {"NG_SECRET_DIR", "NG_DATABASE_FILE"})
    unit = f"""[Unit]
Description=AccountingPlus RADIUS agent (native RADIUS path: Disconnect-Requests, credential repair)
After=network.target postgresql.service

[Service]
User={user}
Group={group}
WorkingDirectory={root}
Environment=PYTHONPATH={root}/backend {environment}
ExecStart={root}/.venv/bin/python -m ng.radius.agent
Restart=always
RestartSec=3
NoNewPrivileges=true
UMask=0077

[Install]
WantedBy=multi-user.target
"""
    name = _layout()[1]
    Path("/etc/systemd/system", name + ".service").write_text(unit)
    _run(["systemctl", "daemon-reload"])
    _run(["systemctl", "enable", "--now", name])
    _run(["systemctl", "restart", name])


def disable() -> dict:
    link = RADDB / "sites-enabled" / "ng"
    if not PREVIOUS.exists():
        raise SystemExit(f"no previous site recorded in {PREVIOUS}")
    previous = PREVIOUS.read_text().strip()
    _relink(link, previous)
    test = _run(["freeradius", "-C", "-d", str(RADDB)], check=False)
    if test.returncode:
        _relink(link, "../sites-available/ng-native")
        raise SystemExit(f"FreeRADIUS refused the previous site; native kept.\n{(test.stdout + test.stderr)[-1500:]}")
    _run(["systemctl", "restart", "freeradius"])
    return {"site": previous, "freeradius": "active" if _wait_active("freeradius") else "not active",
            "agent": "left running (harmless: it only acts on queued native disconnects)"}


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    command = argv[0] if argv else "status"
    if command in {"enable", "disable"} and os.geteuid() != 0:
        raise SystemExit("run as root")
    result = {"check": check, "status": check, "enable": enable, "disable": disable}[command]()
    print(json.dumps(result, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
