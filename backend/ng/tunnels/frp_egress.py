"""FRP SOCKS egress, ported from legacy VPN-Plus (`backend/tunnels/engines/frp_egress.py`, 1c5b12f).

Roles: the source (Iran side, where the Sanaei panel runs) runs `frps` and exposes a SOCKS proxy on 127.0.0.1 only; the exit
(foreign) dials the source's control port with `frpc` and opens destinations. A process that is running is not evidence: a
tunnel is READY only when the public address seen through the proxy equals the exit's own public address.

Every method takes `run(command, timeout=60, stdin=None) -> (exit_status, output)` for each host, so nothing here opens a
connection or reads a secret store. Credential bytes (token, certificate key) never appear in a command line: they travel on
stdin. Everything this module creates is owned by one tunnel id: a directory with an `owner` marker, a systemd unit whose
exact text is checked before it is ever touched again, and nothing outside them. A directory or unit that exists without
that proof is never modified, and a first install that fails is rolled back on the hosts where this run created it.
"""
import ipaddress
import json
import secrets
import shlex
import time
import uuid
from dataclasses import dataclass, field

from ng import progress

RELEASE_VERSION = "0.71.0"
RELEASE_URL = f"https://github.com/fatedier/frp/releases/download/v{RELEASE_VERSION}"
# No independent pin yet: the tarball is verified against the release's own checksum file. Pinning needs the Owner to
# approve one download of the release to record its SHA-256 here.
RELEASE_SHA256 = ""
ROOT = "/opt/acctplus-egress"
CONTROL_BASE, PROXY_BASE, PORT_SPAN = 30000, 40000, 9000
HEALTH_TARGETS = ("https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com")
HEALTH_ATTEMPTS = 3
HEALTH_BACKOFF = (1.0, 2.0, 4.0)
WAIT_ATTEMPTS, WAIT_DELAY = 15, 1


@dataclass
class Spec:
    tunnel_id: str
    source_host: str
    exit_host: str
    control: int
    proxy: int
    token: str = field(default="", repr=False)


@dataclass
class Outcome:
    ok: bool
    reason: str = ""
    rolled_back: list = field(default_factory=list)
    rollback_failed: list = field(default_factory=list)
    steps: list = field(default_factory=list)


@dataclass
class Health:
    ok: bool
    reason: str = ""
    checks: dict = field(default_factory=dict)


class _Stop(Exception):
    pass


def new_token() -> str:
    return secrets.token_urlsafe(32)


def derived_ports(tunnel_id: str) -> tuple[int, int]:
    offset = int(uuid.UUID(tunnel_id)) % PORT_SPAN
    return CONTROL_BASE + offset, PROXY_BASE + offset


def allocate(tunnel_id: str, occupied) -> tuple[int, int]:
    """Control and proxy ports that avoid every port another tunnel on these hosts already claims."""
    occupied = set(occupied or ())
    control, proxy = derived_ports(tunnel_id)
    for step in range(PORT_SPAN):
        c, p = CONTROL_BASE + (control - CONTROL_BASE + step) % PORT_SPAN, PROXY_BASE + (proxy - PROXY_BASE + step) % PORT_SPAN
        if c not in occupied and p not in occupied:
            return c, p
    raise ValueError("no_free_tunnel_ports")


@dataclass
class Layout:
    id: str
    directory: str
    unit: str
    control: int
    proxy: int

    @property
    def unit_path(self) -> str:
        return f"/etc/systemd/system/{self.unit}.service"


def layout(spec: Spec) -> Layout:
    ident = str(uuid.UUID(spec.tunnel_id))
    return Layout(ident, f"{ROOT}/{ident}", f"acctplus-egress-{ident}", spec.control, spec.proxy)


def configurations(spec: Spec, token: str | None = None) -> tuple[str, str]:
    """(frps.toml for the source, frpc.toml for the exit). `token` overrides the real one, for the redacted preview."""
    l, quote, secret = layout(spec), json.dumps, spec.token if token is None else token
    server = (f'bindPort = {l.control}\nproxyBindAddr = "127.0.0.1"\nauth.method = "token"\nauth.token = {quote(secret)}\n'
              f'transport.tls.force = true\ntransport.tls.certFile = "{l.directory}/server.crt"\n'
              f'transport.tls.keyFile = "{l.directory}/server.key"\n')
    client = (f'serverAddr = {quote(spec.source_host)}\nserverPort = {l.control}\nauth.method = "token"\nauth.token = {quote(secret)}\n'
              'transport.tls.enable = true\ntransport.tls.serverName = "acctplus-egress.local"\n'
              f'transport.tls.trustedCaFile = "{l.directory}/server.crt"\n'
              f'[[proxies]]\nname = "egress-{l.id}"\ntype = "tcp"\nremotePort = {l.proxy}\n[proxies.plugin]\ntype = "socks5"\n')
    return server, client


def unit(directory: str, binary: str, config: str) -> str:
    return ("[Unit]\nDescription=AccountingPlus owned Internet egress\nAfter=network-online.target\n"
            "[Service]\nType=simple\nUMask=0077\n"
            f"ExecStart={directory}/{binary} -c {directory}/{config}\nRestart=on-failure\nRestartSec=5\n"
            "[Install]\nWantedBy=multi-user.target\n")


ROLES = {"source": ("frps", "frps.toml"), "exit": ("frpc", "frpc.toml")}


# ----------------------------------------------------------------------------- commands (each starts with a tag a reader can grep)


def c_ports() -> str:
    return ": ports; ss -lnt 2>/dev/null | awk '{print $4}'"


def c_state(l: Layout) -> str:
    d = shlex.quote(l.directory)
    return (f': state; if [ -L {d} ]; then echo symlink; elif [ ! -e {d} ]; then echo absent; '
            f'elif [ "$(cat {d}/owner 2>/dev/null)" = {l.id} ]; then echo owned; else echo foreign; fi')


def c_read(path: str) -> str:
    return f": read; cat {shlex.quote(path)} 2>/dev/null"


def c_prepare(l: Layout) -> str:
    return f": prepare; umask 077; mkdir -p {shlex.quote(l.directory)}"


def c_write(path: str) -> str:
    q = shlex.quote(path)
    # A previous file is kept beside it before it is replaced; the content arrives on stdin, never on the command line.
    return (f': write; umask 077; if [ -f {q} ]; then cp -p {q} {q}.rollback-{uuid.uuid4().hex[:12]}; fi; '
            f'cat > {q}.new && chmod 600 {q}.new && mv -f {q}.new {q}')


def c_download(l: Layout) -> str:
    base, d = f"frp_{RELEASE_VERSION}_linux_$A", shlex.quote(l.directory)
    check = (f'printf "%s  %s\\n" {RELEASE_SHA256} {base}.tar.gz | sha256sum -c -' if RELEASE_SHA256 else
             f'curl -fsSL --max-time 60 {RELEASE_URL}/frp_sha256_checksums.txt | grep -F " {base}.tar.gz" | sha256sum -c -')
    return (f': download; case "$(uname -m)" in x86_64) A=amd64;; aarch64) A=arm64;; *) exit 3;; esac; set -e; cd {d}; '
            f'curl -fsSL --max-time 180 -o {base}.tar.gz {RELEASE_URL}/{base}.tar.gz; {check}; '
            f'tar xzf {base}.tar.gz --strip-components=1 {base}/frps {base}/frpc; rm -f {base}.tar.gz')


def c_cert(l: Layout) -> str:
    d = shlex.quote(l.directory)
    return (f': cert; umask 077; test -s {d}/server.key || openssl req -x509 -newkey rsa:2048 -nodes -days 365 '
            f'-subj /CN=acctplus-egress.local -addext subjectAltName=DNS:acctplus-egress.local '
            f'-keyout {d}/server.key -out {d}/server.crt 2>/dev/null')


def c_verify(l: Layout, role: str) -> str:
    binary, config = ROLES[role]
    return f": verify; {shlex.quote(l.directory)}/{binary} verify -c {shlex.quote(l.directory)}/{config}"


def c_enable(l: Layout) -> str:
    return f": enable; systemctl daemon-reload && systemctl enable {l.unit} && systemctl restart {l.unit}"


def c_active(l: Layout) -> str:
    return (f": active; for i in $(seq 1 {WAIT_ATTEMPTS}); do systemctl is-active --quiet {l.unit} && exit 0; "
            f"sleep {WAIT_DELAY}; done; exit 1")


def c_owned(l: Layout, action: str) -> str:
    return f': {action}; test "$(cat {shlex.quote(l.directory)}/owner 2>/dev/null)" = {l.id} && systemctl {action} {l.unit}'


def c_remove(l: Layout) -> str:
    d = shlex.quote(l.directory)
    return (f': remove; test ! -L {d} && test "$(cat {d}/owner 2>/dev/null)" = {l.id} && '
            f'(systemctl stop {l.unit}; systemctl disable {l.unit}; rm -f {shlex.quote(l.unit_path)}; rm -rf -- {d}; systemctl daemon-reload)')


def c_control(host: str, port: int) -> str:
    return f': control; timeout 5 bash -c "echo >/dev/tcp/{host}/{port}"'


def c_listen(port: int) -> str:
    return f": listen; ss -lntp 2>/dev/null | grep -F :{port} || true"


def c_ip(url: str, socks_port: int | None = None) -> str:
    base = f"env -u ALL_PROXY -u all_proxy -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy curl -fsS --max-time 15 {shlex.quote(url)}"
    return (f": ip-direct; {base} --noproxy '*'" if socks_port is None else
            f": ip-socks; {base} --noproxy '' --socks5-hostname 127.0.0.1:{socks_port}")


# ----------------------------------------------------------------------------- helpers


def _read(run, path: str):
    status, out = run(c_read(path), 20)
    return None if status else out


def _write(run, path: str, content: str) -> None:
    status, _ = run(c_write(path), 30, content)
    if status:
        raise _Stop("egress_write_failed")


def _busy(run) -> set:
    status, out = run(c_ports(), 20)
    ports = set()
    if status == 0:
        for token in out.split():
            tail = token.rsplit(":", 1)[-1]
            if tail.isdigit():
                ports.add(int(tail))
    return ports


def _wait_active(run, l: Layout) -> bool:
    return run(c_active(l), WAIT_ATTEMPTS * WAIT_DELAY + 10)[0] == 0


def _dir_state(run, l: Layout) -> str:
    status, out = run(c_state(l), 20)
    word = out.strip().splitlines()[-1] if status == 0 and out.strip() else ""
    return word if word in {"absent", "owned", "foreign", "symlink"} else "foreign"


def _expected(l: Layout, role: str) -> str:
    binary, config = ROLES[role]
    return unit(l.directory, binary, config)


def _ip(text):
    try:
        return ipaddress.ip_address((text or "").strip())
    except ValueError:
        return None


def plan(spec: Spec) -> list[dict]:
    """What an install would do, in order, with the token hidden. Contacts nothing."""
    l = layout(spec)
    server, client = configurations(spec, "[REDACTED]")
    steps = [
        {"host": "both", "step": "preflight", "detail": f"ownership of {l.directory} and {l.unit_path}; listening ports on the source"},
        {"host": "both", "step": "prepare", "detail": f"create {l.directory} (mode 700) with an owner marker for tunnel {l.id}"},
        {"host": "both", "step": "download", "detail": f"frp {RELEASE_VERSION} from {RELEASE_URL}, checked against "
                    + ("a pinned SHA-256" if RELEASE_SHA256 else "the release's own checksum file")},
        {"host": "source", "step": "certificate", "detail": "self-signed TLS certificate for the control channel; the public part is copied to the exit"},
        {"host": "source", "step": "configure", "detail": f"frps.toml: control port {l.control} (public), SOCKS on 127.0.0.1:{l.proxy} only", "content": server},
        {"host": "exit", "step": "configure", "detail": f"frpc.toml: dials {spec.source_host}:{l.control}, offers a SOCKS5 plugin", "content": client},
        {"host": "both", "step": "service", "detail": f"systemd unit {l.unit} on each host, enabled and started, then polled until active"},
        {"host": "both", "step": "health", "detail": "the address seen through the proxy must equal the exit's own public address"},
        {"host": "both", "step": "rollback", "detail": "if a first install fails, the files and unit this run created on that host are removed"},
    ]
    return steps


# ----------------------------------------------------------------------------- operations


def install(source, exit_, spec: Spec) -> Outcome:
    """Install both ends. `source` and `exit_` are runners. A failed first install is rolled back where this run created it."""
    l, hosts = layout(spec), {"source": source, "exit": exit_}
    if spec.source_host == spec.exit_host:
        return Outcome(False, "egress_requires_separate_hosts")
    if not (1 <= l.control <= 65535 and 1 <= l.proxy <= 65535 and l.control != l.proxy):
        return Outcome(False, "egress_invalid_ports")
    if not spec.token:
        return Outcome(False, "egress_token_missing")
    progress.note("preflight", detail="ownership, units and ports on both servers")
    states = {}
    for name, run in hosts.items():
        states[name] = _dir_state(run, l)
        if states[name] in {"foreign", "symlink"}:
            return Outcome(False, "egress_ownership_unproven")
        present = _read(run, l.unit_path)
        if present is not None and present != _expected(l, name):
            return Outcome(False, "egress_unit_ownership_unproven")
    if states["source"] != "owned" and {l.control, l.proxy} & _busy(source):
        return Outcome(False, "egress_port_collision")
    created = [name for name, state in states.items() if state == "absent"]
    done = []
    try:
        for name, run in hosts.items():
            progress.note("download_" + name, detail=f"frp {RELEASE_VERSION} on the {name} server")
            if run(c_prepare(l), 20)[0]:
                raise _Stop("egress_directory_failed")
            _write(run, f"{l.directory}/owner", l.id)
            if run(c_download(l), 240)[0]:
                raise _Stop("egress_download_failed")
            done.append(name)
        progress.note("certificate", detail="TLS certificate for the control channel")
        if source(c_cert(l), 60)[0]:
            raise _Stop("egress_certificate_failed")
        certificate = _read(source, f"{l.directory}/server.crt")
        if not certificate:
            raise _Stop("egress_certificate_failed")
        _write(exit_, f"{l.directory}/server.crt", certificate)
        progress.note("configure", detail="frps and frpc configuration")
        server, client = configurations(spec)
        _write(source, f"{l.directory}/frps.toml", server)
        _write(exit_, f"{l.directory}/frpc.toml", client)
        for name, run in hosts.items():
            progress.note("service_" + name, detail=f"verify, enable and start the {name} unit")
            if run(c_verify(l, name), 30)[0]:
                raise _Stop("egress_config_invalid")
            _write(run, l.unit_path, _expected(l, name))
            if run(c_enable(l), 60)[0] or not _wait_active(run, l):
                raise _Stop("egress_service_failed")
    except _Stop as stop:
        rolled, failed = _rollback(hosts, l, created)
        return Outcome(False, str(stop), rolled, failed)
    return Outcome(True)


def _rollback(hosts: dict, l: Layout, created: list) -> tuple[list, list]:
    rolled, failed = [], []
    for name in created:
        (rolled if hosts[name](c_remove(l), 60)[0] == 0 else failed).append(name)
    return rolled, failed


def health(source, exit_, spec: Spec, *, sleep=time.sleep) -> Health:
    progress.note("health", detail="services, control port, proxy, then the address seen through the proxy")
    l = layout(spec)
    checks = {"source_service_active": False, "exit_service_active": False, "control_port_reachable": False,
              "socks_proxy_ready": False, "exit_direct_internet": False, "foreign_egress_verified": False}
    if not _wait_active(source, l):
        return Health(False, "egress_service_not_active", checks)
    checks["source_service_active"] = True
    if not _wait_active(exit_, l):
        return Health(False, "egress_service_not_active", checks)
    checks["exit_service_active"] = True
    checks["control_port_reachable"] = exit_(c_control(spec.source_host, l.control), 10)[0] == 0
    if not checks["control_port_reachable"]:
        return Health(False, "egress_control_unreachable", checks)
    status, listening = source(c_listen(l.proxy), 15)
    checks["socks_proxy_ready"] = status == 0 and f":{l.proxy}" in listening
    if not checks["socks_proxy_ready"]:
        return Health(False, "egress_socks_not_ready", checks)
    reason = "egress_traffic_not_verified"
    for attempt in range(HEALTH_ATTEMPTS):
        for url in HEALTH_TARGETS:
            a, direct = exit_(c_ip(url), 20)
            outside = _ip(direct) if a == 0 else None
            if outside is None:
                reason = "egress_direct_internet_failed"
                continue
            checks["exit_direct_internet"] = True
            b, proxied = source(c_ip(url, l.proxy), 20)
            through = _ip(proxied) if b == 0 else None
            if through is None:
                reason = "egress_proxied_internet_failed"
                continue
            if through == outside:
                checks.update(foreign_egress_verified=True, observed_exit_ip=str(through), health_target=url)
                return Health(True, "", checks)
            reason = "egress_public_identity_mismatch"
        if attempt + 1 < HEALTH_ATTEMPTS:
            sleep(HEALTH_BACKOFF[min(attempt, len(HEALTH_BACKOFF) - 1)])
    return Health(False, reason, checks)


def status(source, exit_, spec: Spec) -> dict:
    """Cheap liveness (no traffic): is each end's unit active, and does the source listen on the proxy port?"""
    l = layout(spec)
    out = {"source_service_active": source(f"systemctl is-active --quiet {l.unit}", 15)[0] == 0,
           "exit_service_active": exit_(f"systemctl is-active --quiet {l.unit}", 15)[0] == 0}
    code, listening = source(c_listen(l.proxy), 15)
    out["socks_proxy_ready"] = code == 0 and f":{l.proxy}" in listening
    return out


def _preflight_owned(hosts: dict, l: Layout) -> str:
    for name, run in hosts.items():
        if _dir_state(run, l) != "owned":
            return "egress_ownership_unproven"
        if _read(run, l.unit_path) != _expected(l, name):
            return "egress_unit_ownership_unproven"
        if run(c_verify(l, name), 30)[0]:
            return "egress_resume_preflight_failed"
    return ""


def stop(source, exit_, spec: Spec) -> Outcome:
    l = layout(spec)
    for run in (source, exit_):
        if run(c_owned(l, "stop"), 30)[0]:
            return Outcome(False, "egress_stop_failed")
    return Outcome(True)


def start(source, exit_, spec: Spec) -> Outcome:
    """Resume the exact owned installation: both ends are checked before either is started; no credential is regenerated."""
    l, hosts = layout(spec), {"source": source, "exit": exit_}
    bad = _preflight_owned(hosts, l)
    if bad:
        return Outcome(False, bad)
    for run in (source, exit_):
        if run(c_owned(l, "start"), 30)[0] or not _wait_active(run, l):
            return Outcome(False, "egress_start_failed")
    return Outcome(True)


def restart(source, exit_, spec: Spec) -> Outcome:
    l, hosts = layout(spec), {"source": source, "exit": exit_}
    bad = _preflight_owned(hosts, l)
    if bad:
        return Outcome(False, bad)
    for run in (source, exit_):                     # source first: the exit reconnects to a running server
        if run(c_owned(l, "restart"), 30)[0] or not _wait_active(run, l):
            return Outcome(False, "egress_restart_failed")
    return Outcome(True)


def remove(source, exit_, spec: Spec) -> Outcome:
    """Idempotent: a host with nothing there is fine; a host whose files are not provably ours is left untouched, and so is the other."""
    l, hosts = layout(spec), {"source": source, "exit": exit_}
    present = []
    for name, run in hosts.items():
        state = _dir_state(run, l)
        if state == "absent" and _read(run, l.unit_path) is None:
            continue
        if state != "owned":
            return Outcome(False, "egress_ownership_unproven")
        if _read(run, l.unit_path) not in {None, _expected(l, name)}:
            return Outcome(False, "egress_unit_ownership_unproven")
        present.append(run)
    for run in present:
        if run(c_remove(l), 60)[0]:
            return Outcome(False, "egress_cleanup_failed")
    return Outcome(True)


def move_exit(source, old_exit, new_exit, spec: Spec, *, new_host: str, sleep=time.sleep) -> Outcome:
    """Replace the foreign end. The source keeps its certificate, token and ports, so the source side is not touched.

    Two clients cannot hold the proxy name at once, so the old exit is stopped first; if the new exit does not prove real
    egress it is cleaned up and the old exit is started again. Only after the new exit is healthy is the old one removed
    (when it is reachable at all).
    """
    l = layout(spec)
    if new_host in {spec.source_host, spec.exit_host}:
        return Outcome(False, "egress_requires_separate_hosts")
    if _dir_state(source, l) != "owned" or _read(source, l.unit_path) != _expected(l, "source"):
        return Outcome(False, "egress_ownership_unproven")
    state = _dir_state(new_exit, l)
    if state in {"foreign", "symlink"}:
        return Outcome(False, "egress_ownership_unproven")
    present = _read(new_exit, l.unit_path)
    if present is not None and present != _expected(l, "exit"):
        return Outcome(False, "egress_unit_ownership_unproven")
    certificate = _read(source, f"{l.directory}/server.crt")
    if not certificate:
        return Outcome(False, "egress_certificate_failed")
    created = ["exit"] if state == "absent" else []
    if old_exit is not None:
        run_old = old_exit(c_owned(l, "stop"), 30)[0]
        if run_old:
            return Outcome(False, "egress_stop_failed")
    moved = replace(spec, exit_host=new_host)
    try:
        if new_exit(c_prepare(l), 20)[0]:
            raise _Stop("egress_directory_failed")
        _write(new_exit, f"{l.directory}/owner", l.id)
        if new_exit(c_download(l), 240)[0]:
            raise _Stop("egress_download_failed")
        _write(new_exit, f"{l.directory}/server.crt", certificate)
        _write(new_exit, f"{l.directory}/frpc.toml", configurations(moved)[1])
        if new_exit(c_verify(l, "exit"), 30)[0]:
            raise _Stop("egress_config_invalid")
        _write(new_exit, l.unit_path, _expected(l, "exit"))
        if new_exit(c_enable(l), 60)[0] or not _wait_active(new_exit, l):
            raise _Stop("egress_service_failed")
        verdict = health(source, new_exit, moved, sleep=sleep)
        if not verdict.ok:
            raise _Stop(verdict.reason)
    except _Stop as stop:
        rolled, failed = _rollback({"exit": new_exit}, l, created)
        if old_exit is not None:
            old_exit(c_owned(l, "start"), 30)
        return Outcome(False, str(stop), rolled, failed)
    if old_exit is not None:
        old_exit(c_remove(l), 60)
    return Outcome(True)


def replace(spec: Spec, **changes) -> Spec:
    return Spec(**{**spec.__dict__, **changes})
