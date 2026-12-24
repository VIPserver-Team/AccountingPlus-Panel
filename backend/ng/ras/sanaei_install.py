"""Sanaei 3x-ui installation on an authorized Linux server, ported from legacy VPN-Plus (`providers/sanaei.py::install`, 1c5b12f).

The procedure is the one the legacy project verified live: the official `install.sh`, pinned by commit and SHA-256, run
non-interactively; then every identity field is forced through the panel's own CLI (the installer's environment variables
were found unreliable); a service restart; and a readiness poll that performs a real login. Nothing runs by itself:
`plan()` returns the redacted steps and contacts nothing, and `install()` needs an injected runner, which the service only
supplies after the Owner's approval of this exact host.

The installed panel has no TLS (`XUI_SSL_MODE=none`, as in the legacy flow). It is therefore NOT registered automatically:
the panel client only talks HTTPS, so a certificate step is a separate decision.
"""

import base64
import re
import secrets
import shlex
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from ng import progress
from ng.ras import sanaei_mirror

STATE_DIR = "/var/lib/acctplus-sanaei"           # outside /usr/local/x-ui, which the official installer replaces on upgrade
INSTALLER_COMMIT = "3cd4bf504c3cd8ea9b1c1fdb032a9796c5c43ddb"
INSTALLER_SHA256 = "18616fe26c8f6c92db6daa2dcd7cd53c5143ee69ecfd26d8ea6dc9b2c78607a6"
QUALIFIED_VERSION = "3.9.0"
PROXY_PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks")
SOURCES = ("local", "github")                    # local: the verified copy on this AccountingPlus server, sent over SSH; github: the official installer
HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
SSH_TARGET = re.compile(r"^[A-Za-z0-9_.:@-]{1,128}$")


class InstallRefused(ValueError):
    pass


@dataclass
class InstallOutcome:
    ok: bool
    reason: str = ""
    management_port: int = 0
    web_base_path: str = ""
    log_tail: str = ""
    reused: bool = False            # an installation this deployment made earlier was reconfigured, not reinstalled
    rolled_back: str = ""           # what a failed first install undid ("service_stopped"), empty when nothing was undone


def normalize(params: dict) -> dict:
    """Validate and complete the parameters. The administrator password is generated here, never accepted from a default."""
    target = str(params.get("ssh_target") or "")
    if not SSH_TARGET.fullmatch(target):
        raise InstallRefused("ssh_target_invalid")
    host = target.rsplit("@", 1)[-1].split(":")[0]
    if not HOST.fullmatch(host):
        raise InstallRefused("host_invalid")
    version = str(params.get("provider_version") or QUALIFIED_VERSION).removeprefix("v")
    if version != QUALIFIED_VERSION:
        raise InstallRefused("unsupported_sanaei_install_version")
    protocols = tuple(params.get("protocols") or PROXY_PROTOCOLS)
    if len(protocols) != len(set(protocols)) or not set(protocols) <= set(PROXY_PROTOCOLS):
        raise InstallRefused("unsupported_protocol_selected")
    port = int(params.get("management_port") or 2053)
    if not 1024 <= port <= 65535:
        raise InstallRefused("management_port_invalid")
    base = str(params.get("web_base_path") or secrets.token_urlsafe(9)).strip("/")
    if not re.fullmatch(r"[A-Za-z0-9_-]{4,64}", base):
        raise InstallRefused("web_base_path_invalid")
    source = str(params.get("install_source") or ("local" if sanaei_mirror.status()["arches"] else "github"))
    if source not in SOURCES:
        raise InstallRefused("install_source_invalid")
    if source == "local" and version != sanaei_mirror.VERSION:
        raise InstallRefused("unsupported_sanaei_install_version")
    if source == "local" and not sanaei_mirror.status()["arches"]:
        raise InstallRefused("sanaei_local_copy_missing")
    return {"ssh_target": target, "host": host, "version": version, "protocols": protocols, "management_port": port,
            "web_base_path": base, "bind_loopback": bool(params.get("bind_loopback", False)), "adopt_existing": bool(params.get("adopt_existing")), "admin_username": str(params.get("admin_username") or "admin" + secrets.token_hex(3)),
            "admin_password": str(params.get("admin_password") or secrets.token_urlsafe(18)), "source": source, "reinstall": bool(params.get("reinstall"))}


ARCH_PROBE = ": arch; command -v tar >/dev/null && command -v sha256sum >/dev/null && command -v systemctl >/dev/null || { echo prerequisites_missing; exit 1; }; uname -m"
INSTALL_EXIT = {97: "github_unreachable", 98: "sanaei_archive_checksum_mismatch", 99: "sanaei_archive_incomplete"}


def arch_of(machine: str) -> str:
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine.strip(), "")


def _local_install(remote: str, sha: str, arch: str) -> str:
    """What the official install.sh does on Debian/Ubuntu, from the archive already on the server and checked against its pinned hash:
    the panel, Xray, the management script and the unit all come from that one archive. The previous files are kept as x-ui.previous."""
    f = shlex.quote(remote)
    return (
        f"set -e; f={f}; trap 'rm -f \"$f\"' EXIT; "
        f"printf '%s  %s\\n' {sha} \"$f\" | sha256sum -c - >/dev/null 2>&1 || {{ echo sanaei_archive_checksum_mismatch; exit 98; }}; "
        "w=$(mktemp -d /usr/local/.x-ui-new.XXXXXX); tar -xzf \"$f\" -C \"$w\"; "
        f"if [ ! -x \"$w/x-ui/x-ui\" ] || [ ! -f \"$w/x-ui/bin/xray-linux-{arch}\" ] || [ ! -f \"$w/x-ui/x-ui.service.debian\" ]; then rm -rf \"$w\"; echo sanaei_archive_incomplete; exit 99; fi; "
        "systemctl stop x-ui >/dev/null 2>&1 || true; rm -rf /usr/local/x-ui.previous; "
        "if [ -d /usr/local/x-ui ]; then mv /usr/local/x-ui /usr/local/x-ui.previous; fi; "
        "mv \"$w/x-ui\" /usr/local/x-ui; rmdir \"$w\"; "
        f"chmod +x /usr/local/x-ui/x-ui /usr/local/x-ui/x-ui.sh /usr/local/x-ui/bin/xray-linux-{arch}; "
        "install -m 0755 /usr/local/x-ui/x-ui.sh /usr/bin/x-ui; install -m 0644 /usr/local/x-ui/x-ui.service.debian /etc/systemd/system/x-ui.service; "
        "systemctl daemon-reload; systemctl enable x-ui >/dev/null 2>&1; (cd /usr/local/x-ui && ./x-ui migrate >/dev/null 2>&1) || true; systemctl start x-ui; "
        f"echo 'x-ui {sanaei_mirror.TAG} installation finished (AccountingPlus local copy)'")


def _restore() -> str:
    """A failed reinstall puts the previous panel files back and starts it again (the database in /etc/x-ui is never touched)."""
    return (": restore; if [ -d /usr/local/x-ui.previous ]; then systemctl stop x-ui >/dev/null 2>&1; rm -rf /usr/local/x-ui; "
            "mv /usr/local/x-ui.previous /usr/local/x-ui; install -m 0755 /usr/local/x-ui/x-ui.sh /usr/bin/x-ui 2>/dev/null; systemctl start x-ui; fi; exit 0")


def upload(runner, local: Path, remote: str, timeout: int = 600) -> tuple[int, str]:
    """Copy a file to the server over the runner's own connection: byte for byte when the runner can (`put`), else base64 through stdin."""
    put = getattr(runner, "put", None) or getattr(getattr(runner, "inner", None), "put", None)
    if put is not None:
        return put(str(local), remote, timeout)
    data = base64.b64encode(Path(local).read_bytes()).decode()
    return runner(f"umask 077; base64 -d > {shlex.quote(remote)}", timeout, stdin=data)


def _steps(p: dict) -> list[tuple[str, str, int]]:
    user, password, port, base = p["admin_username"], p["admin_password"], p["management_port"], p["web_base_path"]
    reach = ("curl -fsS -o /dev/null --connect-timeout 10 --max-time 20 https://github.com/MHSanaei/3x-ui "
             "|| { echo github_unreachable; exit 97; }; ")
    install = (
        "export XUI_NONINTERACTIVE=1 "
        f"XUI_USERNAME={shlex.quote(user)} XUI_PASSWORD={shlex.quote(password)} "
        f"XUI_PANEL_PORT={port} XUI_WEB_BASE_PATH={shlex.quote(base)} XUI_DB_TYPE=sqlite XUI_SSL_MODE=none; " + reach +
        "vp_sanaei_installer=$(mktemp); "
        f"curl -fLsS --connect-timeout 15 --max-time 120 https://raw.githubusercontent.com/MHSanaei/3x-ui/{INSTALLER_COMMIT}/install.sh "
        '> "$vp_sanaei_installer" && '
        f'printf "%s  %s\\n" {INSTALLER_SHA256} "$vp_sanaei_installer" | sha256sum -c - && '
        f'bash "$vp_sanaei_installer" v{p["version"]}; '
        'vp_sanaei_status=$?; rm -f "$vp_sanaei_installer"; exit "$vp_sanaei_status"')
    configure = ("cd /usr/local/x-ui && ./x-ui setting "
                 f"-username {shlex.quote(user)} -password {shlex.quote(password)} -port {port} -webBasePath {shlex.quote(base)}"
                 + (" -listenIP 127.0.0.1" if p["bind_loopback"] else ""))
    return [("install", install, 300), ("configure", configure, 30), ("restart", "systemctl restart x-ui", 30)]


def _probe() -> str:
    # A `ready:` marker with no x-ui binary behind it is `marker_only:`: the panel was removed outside AccountingPlus (x-ui's own uninstaller leaves the marker directory).
    return (f": probe; if [ -f {STATE_DIR}/state ]; then s=$(cat {STATE_DIR}/state); case \"$s\" in ready:*) [ -e /usr/local/x-ui/x-ui ] || s=\"marker_only:$s\";; esac; echo \"$s\"; "
            "elif [ -e /usr/local/x-ui/x-ui ] || systemctl cat x-ui >/dev/null 2>&1; then echo unowned; else echo none; fi")


def _mark(value: str) -> str:
    return f": mark; umask 077; mkdir -p {STATE_DIR} && printf %s {shlex.quote(value)} > {STATE_DIR}/state"


def _undo() -> str:
    return ": undo; systemctl stop x-ui; systemctl disable x-ui; exit 0"


def target_of(params: dict) -> tuple[str, str]:
    """(ssh_target, host) of a server an operation will contact."""
    target = str(params.get("ssh_target") or "")
    if not SSH_TARGET.fullmatch(target):
        raise InstallRefused("ssh_target_invalid")
    host = target.rsplit("@", 1)[-1].split(":")[0]
    if not HOST.fullmatch(host):
        raise InstallRefused("host_invalid")
    return target, host


def _login_probe(p: dict) -> str:
    url = f"http://127.0.0.1:{p['management_port']}/{p['web_base_path']}"
    return (
        "JAR=$(mktemp); "
        f"BODY=$(curl -s -c \"$JAR\" {shlex.quote(url + '/')}); "
        "CSRF=$(echo \"$BODY\" | grep -oE 'name=\"csrf-token\" content=\"[^\"]*\"' | sed -E 's/.*content=\"([^\"]*)\".*/\\1/'); "
        f"curl -s -b \"$JAR\" -X POST {shlex.quote(url + '/login')} "
        f"-d {shlex.quote('username=' + p['admin_username'] + '&password=' + p['admin_password'])} "
        "-H \"X-CSRF-Token: $CSRF\"; rm -f \"$JAR\"")


def _components(p: dict) -> str:
    arch = 'x-ui/bin/xray-linux-$(uname -m | sed "s/x86_64/amd64/;s/aarch64/arm64/")'
    return f"test -x /usr/local/{arch}"


def _redact(text: str, p: dict) -> str:
    for secret in (p["admin_password"], p["admin_username"]):
        text = text.replace(secret, "[REDACTED]")
    return text


def plan(params: dict) -> dict:
    """The exact steps, with the credentials hidden. Contacts nothing."""
    p = normalize(params)
    steps = [{"step": "probe", "command": _probe(), "timeout_seconds": 20},
             {"step": "mark_installing", "command": _mark("installing:" + p["version"]), "timeout_seconds": 20}]
    if p["source"] == "local":
        steps += [{"step": "arch", "command": ARCH_PROBE, "timeout_seconds": 20},
                  {"step": "upload", "command": f"send the verified {sanaei_mirror.TAG} archive for that architecture from this server over SSH", "timeout_seconds": 600},
                  {"step": "install", "command": _local_install("/tmp/acctplus-xui-<random>.tar.gz", "<pinned sha256>", "<arch>"), "timeout_seconds": 300}]
        steps += [{"step": name, "command": _redact(cmd, p), "timeout_seconds": timeout} for name, cmd, timeout in _steps(p)[1:]]
    else:
        steps += [{"step": name, "command": _redact(cmd, p), "timeout_seconds": timeout} for name, cmd, timeout in _steps(p)]
    steps.append({"step": "ready", "command": "poll a real login on the panel's local port, up to 30 times, 2 s apart", "timeout_seconds": 10})
    steps.append({"step": "components", "command": _components(p), "timeout_seconds": 30})
    steps.append({"step": "mark_ready", "command": _mark("ready:" + p["version"]), "timeout_seconds": 20})
    return {"host": p["host"], "ssh_target": p["ssh_target"], "version": p["version"], "protocols": list(p["protocols"]),
            "management_port": p["management_port"], "web_base_path": p["web_base_path"],
            "installer": {"commit": INSTALLER_COMMIT, "sha256": INSTALLER_SHA256}, "source": p["source"], "reinstall": p["reinstall"],
            "local_copy": sanaei_mirror.status(),
            "tls": "none (no certificate): installed from Server Management the panel is registered and reached through its server over SSH on its "
                   "own loopback address; the older ssh_target form does not register it",
            "idempotent": "a host this deployment installed at the same version is reconfigured, not reinstalled; a panel it did not "
                          "install is refused unless adopt_existing is set (then only configured)",
            "rollback": "a failed first install stops and disables the x-ui service it started; files are kept and a retry reruns "
                        "the installer. Removing the panel is a separate step.",
            "steps": steps, "writes_done": False}


def _state(runner) -> str:
    status, out = runner(_probe(), 20)
    word = (out or "").strip().splitlines()[-1] if status == 0 and (out or "").strip() else ""
    return word if word in {"none", "unowned"} or word.startswith(("installing:", "ready:", "marker_only:")) else "unknown"


def install(runner, params: dict, *, sleep=time.sleep) -> tuple[InstallOutcome, dict]:
    """Run the steps through `runner(command, timeout) -> (exit_status, output)`. Returns the outcome and the generated credentials."""
    p = normalize(params)
    creds = {"admin_username": p["admin_username"], "admin_password": p["admin_password"]}
    progress.note("probe", detail="reading what is already on the server")
    state = _state(runner)
    if state == "unknown":
        return InstallOutcome(False, "install_state_unreadable"), creds
    if state.startswith("marker_only:"):                         # our marker, no installation behind it: a fresh install, never the reuse path that would configure a missing x-ui
        progress.note("probe", detail="the earlier installation is gone; installing again")
        state = "none"
    if state == "unowned" and not p["adopt_existing"]:
        return InstallOutcome(False, "existing_installation_unowned"), creds
    if state.startswith("ready:") and state != "ready:" + p["version"]:
        return InstallOutcome(False, "installed_version_differs"), creds
    reuse = state.startswith("ready:") or state == "unowned"
    rebuild = reuse and p["reinstall"] and state.startswith("ready:")       # a panel this deployment installed: replace its files, keep its database
    steps = _steps(p)[1:] if reuse and not rebuild else _steps(p)
    if rebuild and p["source"] == "github":                               # the official installer replaces the files itself: keep a copy to put back
        steps = [("backup", "rm -rf /usr/local/x-ui.previous && cp -a /usr/local/x-ui /usr/local/x-ui.previous", 120)] + steps
    tail = ""

    def failed(reason: str) -> tuple[InstallOutcome, dict]:
        undone = ""
        if rebuild:
            runner(_restore(), 60)
            undone = "previous_files_restored"
        elif not reuse:                                         # only what this run started is undone
            runner(_undo(), 30)
            undone = "service_stopped"
        return InstallOutcome(False, reason, log_tail=tail, rolled_back=undone), creds

    if p["source"] == "local" and (not reuse or rebuild):
        progress.note("arch", detail="reading the server's architecture")
        status, out = runner(ARCH_PROBE, 20)
        arch = arch_of((out or "").strip().splitlines()[-1] if status == 0 and (out or "").strip() else "")
        if status != 0:
            return InstallOutcome(False, "prerequisites_missing" if "prerequisites_missing" in (out or "") else "install_state_unreadable"), creds
        try:
            archive, digest = sanaei_mirror.path_for(arch)
        except sanaei_mirror.MirrorMissing as exc:
            return InstallOutcome(False, str(exc)), creds
        if sanaei_mirror.sha256(archive) != digest:
            return InstallOutcome(False, "sanaei_archive_checksum_mismatch"), creds
        remote = f"/tmp/acctplus-xui-{secrets.token_hex(8)}.tar.gz"
        progress.note("upload", detail=f"sending the verified {sanaei_mirror.TAG} archive ({arch}) from AccountingPlus")
        sent, out = upload(runner, archive, remote)
        if sent != 0:
            runner(f"rm -f {shlex.quote(remote)}", 20)
            return InstallOutcome(False, "local_copy_upload_failed", log_tail=(out or "")[-500:]), creds
        steps = [("install", _local_install(remote, digest, arch), 300)] + _steps(p)[1:]

    if not reuse and runner(_mark("installing:" + p["version"]), 20)[0]:
        return InstallOutcome(False, "state_marker_failed"), creds
    reasons = {"backup": "previous_files_backup_failed", "install": "install_script_failed", "configure": "post_install_setting_failed",
               "restart": "restart_after_setting_failed"}
    for name, command, timeout in steps:
        progress.note(name)
        status, output = runner(command, timeout)
        output = _redact(output or "", p)
        tail = output[-1500:]
        if status != 0 or (name == "install" and "installation finished" not in output):
            return failed(INSTALL_EXIT.get(status, reasons[name]) if name == "install" else reasons[name])
    probe = _login_probe(p)
    progress.note("ready", detail="waiting for a real login on the panel")
    for _ in range(30):
        _status, output = runner(probe, 10)
        if '"success"' in (output or "") and "true" in (output or ""):
            break
        sleep(2)
    else:
        return failed("management_service_not_ready_after_install")
    progress.note("components", detail="checking the Xray binary")
    if runner(_components(p), 30)[0] != 0:
        return failed("sanaei_native_component_missing")
    if runner(_mark("ready:" + p["version"]), 20)[0]:
        return failed("state_marker_failed")
    if rebuild:
        runner("rm -rf /usr/local/x-ui.previous", 60)
    return InstallOutcome(True, management_port=p["management_port"], web_base_path=p["web_base_path"], log_tail=tail[-500:], reused=reuse and not rebuild), creds


def recover_identity(runner) -> dict | None:
    """Read the public identity of an installed panel (port, web path, administrator name). Never a password; never writes."""
    status, out = runner("cd /usr/local/x-ui && ./x-ui setting -show", 30)
    if status != 0:
        return None
    port, base = None, ""
    for line in (out or "").splitlines():
        text = line.strip()
        if text.startswith("port:"):
            try:
                port = int(text.split(":", 1)[1].strip())
            except ValueError:
                pass
        elif text.startswith("webBasePath:"):
            base = text.split(":", 1)[1].strip().strip("/")
    status, name = runner(
        "python3 - <<'PY'\nimport os, sqlite3\nfor path in ('/etc/x-ui/x-ui.db', '/usr/local/x-ui/db/x-ui.db'):\n"
        "    if os.path.isfile(path):\n        con = sqlite3.connect('file:' + path + '?mode=ro', uri=True)\n"
        "        try:\n            row = con.execute('select username from users limit 1').fetchone()\n"
        "            print(row[0] if row else '')\n        finally:\n            con.close()\n        break\nPY", 20)
    username = (name or "").strip().splitlines()[-1] if status == 0 and (name or "").strip() else ""
    if not username or port is None:
        return None
    return {"admin_username": username, "management_port": port, "web_base_path": base}


@dataclass
class PortOutcome:
    ok: bool
    reason: str = ""
    port: int = 0
    rolled_back: bool = False


def port_plan(params: dict) -> dict:
    p = _port_params(params)
    return {"host": p["host"], "old_port": p["old_port"], "new_port": p["new_port"], "writes_done": False,
            "steps": [{"step": "check", "detail": f"port {p['new_port']} must not be listening"},
                      {"step": "change", "detail": f"x-ui setting -port {p['new_port']}, then restart x-ui"},
                      {"step": "verify", "detail": "a real login on the new port (30 tries, 2 s apart)"},
                      {"step": "revert", "detail": f"if anything after the change fails: set port {p['old_port']} again, restart, and verify a login there"}]}


def _port_params(params: dict) -> dict:
    target, host = target_of(params)
    old, new = int(params.get("old_port") or 0), int(params.get("new_port") or 0)
    if not (1024 <= old <= 65535 and 1024 <= new <= 65535) or old == new:
        raise InstallRefused("management_port_invalid")
    base = str(params.get("web_base_path") or "").strip("/")
    if not re.fullmatch(r"[A-Za-z0-9_-]{4,64}", base):
        raise InstallRefused("web_base_path_invalid")
    user, password = str(params.get("admin_username") or ""), str(params.get("admin_password") or "")
    if not user or not password:
        raise InstallRefused("admin_credentials_required")
    return {"ssh_target": target, "host": host, "old_port": old, "new_port": new, "web_base_path": base,
            "admin_username": user, "admin_password": password}


def change_port(runner, params: dict, *, sleep=time.sleep) -> PortOutcome:
    """Move the panel's management port. Anything that fails after the change puts the old port back and proves a login on it."""
    p = _port_params(params)

    def logs_in(port: int) -> bool:
        probe = _login_probe({"management_port": port, "web_base_path": p["web_base_path"],
                              "admin_username": p["admin_username"], "admin_password": p["admin_password"]})
        for _ in range(30):
            _s, out = runner(probe, 10)
            if '"success"' in (out or "") and "true" in (out or ""):
                return True
            sleep(2)
        return False

    def move(port: int) -> str:
        status, out = runner(f"cd /usr/local/x-ui && ./x-ui setting -port {port}", 30)
        if status != 0 or "successfully" not in (out or "").lower():
            return "setting_command_failed"
        if runner("systemctl restart x-ui", 30)[0] != 0:
            return "restart_failed"
        return ""

    status, listening = runner("ss -lnt 2>/dev/null | awk '{print $4}'", 20)
    if status == 0 and any(token.rsplit(":", 1)[-1] == str(p["new_port"]) for token in (listening or "").split()):
        return PortOutcome(False, "management_port_in_use", p["old_port"])
    reason = move(p["new_port"])
    if not reason and logs_in(p["new_port"]):
        return PortOutcome(True, "", p["new_port"])
    reason = reason or "new_port_login_failed"
    back = not move(p["old_port"]) and logs_in(p["old_port"])
    return PortOutcome(False, reason, p["old_port"], rolled_back=back)


class SshRunner:
    """Runs one command on the target over the system `ssh` (key authentication only, no prompts)."""

    def __init__(self, target: str):
        if not SSH_TARGET.fullmatch(target):
            raise InstallRefused("ssh_target_invalid")
        self.target = target

    def __call__(self, command: str, timeout: int, stdin: str | None = None) -> tuple[int, str]:
        """`stdin` carries file content and secrets, so they never appear in the remote command line."""
        try:
            done = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=yes", self.target, command],
                capture_output=True, text=True, timeout=timeout + 15, check=False, input=stdin if stdin is not None else "")
        except (OSError, subprocess.TimeoutExpired):
            return 255, ""
        return done.returncode, (done.stdout or "") + (done.stderr or "")

    def put(self, local: str, remote: str, timeout: int = 600) -> tuple[int, str]:
        try:
            with open(local, "rb") as source:
                done = subprocess.run(
                    ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=yes", self.target, f"umask 077; cat > {shlex.quote(remote)}"],
                    stdin=source, capture_output=True, timeout=timeout + 15, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return 255, ""
        return done.returncode, (done.stderr or b"").decode(errors="replace")
