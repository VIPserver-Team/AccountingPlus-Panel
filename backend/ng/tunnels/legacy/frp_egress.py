# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/frp_egress.py at 1c5b12f). Only import lines and the on-server
# namespace (acctplus-* -> acctplus-*) differ from the original.
"""FRP SOCKS egress: Provider stays on Source; only Exit opens destinations.

Distinct per-assignment paths/units; does not replace legacy FRP forwarding.
Pending real staging qualification. A running process is not traffic evidence.
"""
import errno
import ipaddress
import json
import shlex
import time
import uuid

from .frp import _exec, _wait_active, _download_cmd, INSTALL_DIR
from . import egress_ports
from .contracts import TunnelOutcome, TunnelHealthResult, TunnelEngineCapabilities


# Redundant public-IP echo endpoints. Health must not depend on one third
# party; any single matching pair is sufficient evidence.
HEALTH_IP_TARGETS = (
    'https://api.ipify.org',
    'https://ifconfig.me/ip',
    'https://icanhazip.com',
)
HEALTH_ATTEMPTS = 3
HEALTH_BACKOFF_SECONDS = (1.0, 2.0, 4.0)
SERVICE_WAIT_ATTEMPTS = 15
SERVICE_WAIT_DELAY = 1


def layout(desired):
    ident = str(uuid.UUID(desired.exit_id))
    control, proxy = egress_ports.derived_ports(
        ident, primary_port=desired.listen_port, remote_port=desired.remote_port)
    return {'id': ident, 'directory': '/opt/acctplus-egress/' + ident,
            'unit': 'acctplus-egress-' + ident,
            'control': control,
            'proxy': proxy}


def configurations(desired):
    p = layout(desired)
    quote = json.dumps
    server = (f'bindPort = {p["control"]}\nproxyBindAddr = "127.0.0.1"\n'
              f'auth.method = "token"\nauth.token = {quote(desired.auth_token)}\n'
              'transport.tls.force = true\n'
              f'transport.tls.certFile = "{p["directory"]}/server.crt"\n'
              f'transport.tls.keyFile = "{p["directory"]}/server.key"\n')
    client = (f'serverAddr = {quote(desired.source.host)}\nserverPort = {p["control"]}\n'
              f'auth.method = "token"\nauth.token = {quote(desired.auth_token)}\n'
              'transport.tls.enable = true\ntransport.tls.serverName = "acctplus-egress.local"\n'
              f'transport.tls.trustedCaFile = "{p["directory"]}/server.crt"\n'
              f'[[proxies]]\nname = "egress-{p["id"]}"\ntype = "tcp"\n'
              f'remotePort = {p["proxy"]}\n[proxies.plugin]\ntype = "socks5"\n')
    return server, client


def write(client, path, content):
    # Credential bytes travel on SFTP, never shell argv or output.
    with client.open_sftp() as sftp:
        try:
            previous = sftp.stat(path)
        except OSError as exc:
            if exc.errno != errno.ENOENT:
                raise
        else:
            if previous.st_size > 4 * 1024 * 1024:
                raise ValueError('egress_existing_file_too_large')
            with sftp.open(path, 'rb') as old:
                content_before = old.read()
            backup = path + '.rollback-' + uuid.uuid4().hex
            with sftp.open(backup, 'wb') as saved:
                saved.write(content_before)
            sftp.chmod(backup, 0o600)
        with sftp.open(path + '.new', 'w') as out:
            out.write(content)
        sftp.chmod(path + '.new', 0o600)
        sftp.posix_rename(path + '.new', path)


def unit(directory, binary, config):
    return ('[Unit]\nDescription=VPN-Plus owned Internet egress\nAfter=network-online.target\n'
            '[Service]\nType=simple\nUMask=0077\n'
            f'ExecStart={directory}/{binary} -c {directory}/{config}\n'
            'Restart=on-failure\nRestartSec=5\n'
            '[Install]\nWantedBy=multi-user.target\n')


def _busy_ports(client):
    """Ports currently listening on a host (best-effort ss parse)."""
    code, out = _exec(client, "ss -lnt 2>/dev/null | awk '{print $4}' || true", timeout=20)
    if code:
        return set()
    ports = set()
    for token in out.split():
        if ':' not in token:
            continue
        tail = token.rsplit(':', 1)[-1]
        try:
            ports.add(int(tail))
        except ValueError:
            continue
    return ports


def _curl_ip(client, url, socks_port=None):
    command = ('env -u ALL_PROXY -u all_proxy -u HTTPS_PROXY -u https_proxy '
               '-u HTTP_PROXY -u http_proxy curl -fsS --max-time 15 ' + shlex.quote(url))
    if socks_port is None:
        command += " --noproxy '*'"
    else:
        command += f" --noproxy '' --socks5-hostname 127.0.0.1:{socks_port}"
    return _exec(client, command, timeout=20)


def _parse_ip(text):
    try:
        return ipaddress.ip_address((text or '').strip())
    except ValueError:
        return None


class FRPEgressEngine:
    capabilities = TunnelEngineCapabilities(transports=('tcp',), install=True, configure=True, health=True, stop=True, start=True, remove=True)

    def install(self, source, target, desired):
        p = layout(desired)
        if desired.source.host == desired.exit.host:
            return TunnelOutcome(False, reason='egress_requires_separate_hosts')
        if desired.transport not in (None, '', 'tcp'):
            return TunnelOutcome(False, reason='egress_transport_not_supported')
        if not 1 <= p['control'] <= 65535 or not 1 <= p['proxy'] <= 65535 or p['control'] == p['proxy']:
            return TunnelOutcome(False, reason='egress_invalid_ports')
        live_busy = _busy_ports(source) | _busy_ports(target)
        # Our own already-owned unit may already hold these ports on retry —
        # only foreign listeners count as collisions.
        owned = False
        code, owner = _exec(source, f'cat {p["directory"]}/owner 2>/dev/null || true')
        if not code and owner.strip() == p['id']:
            owned = True
        if not owned and (p['control'] in live_busy or p['proxy'] in live_busy):
            return TunnelOutcome(False, reason='egress_port_collision')
        # Preflight both hosts before changing either. A unit-name collision
        # cannot grant ownership merely because the directory is absent.
        for client, binary, config in ((source, 'frps', 'frps.toml'), (target, 'frpc', 'frpc.toml')):
            with client.open_sftp() as sftp:
                try:
                    with sftp.open('/etc/systemd/system/' + p['unit'] + '.service', 'rb') as existing:
                        current_unit = existing.read(16384)
                except OSError as exc:
                    if exc.errno != errno.ENOENT:
                        raise
                else:
                    if current_unit != unit(p['directory'], binary, config).encode():
                        return TunnelOutcome(False, reason='egress_unit_ownership_unproven')
            code, _ = _exec(client, f'test ! -L {p["directory"]} && '
                           f'(test ! -e {p["directory"]} || '
                           f'test "$(cat {p["directory"]}/owner 2>/dev/null)" = {p["id"]})')
            if code:
                return TunnelOutcome(False, reason='egress_ownership_unproven')
        for client in (source, target):
            # An existing directory requires exact ownership evidence.
            code, _ = _exec(client, f'test ! -e {p["directory"]} || '
                           f'test "$(cat {p["directory"]}/owner 2>/dev/null)" = {p["id"]}')
            if code:
                return TunnelOutcome(False, reason='egress_ownership_unproven')
            code, _ = _exec(client, f'umask 077; mkdir -p {p["directory"]}')
            if code:
                return TunnelOutcome(False, reason='egress_directory_failed')
            write(client, p['directory'] + '/owner', p['id'])
            code, _ = _exec(client, _download_cmd().replace(INSTALL_DIR, p['directory']))
            if code:
                return TunnelOutcome(False, reason='egress_download_failed')
        code, _ = _exec(source, f'umask 077; test -s {p["directory"]}/server.key || '
                       f'openssl req -x509 -newkey rsa:2048 -nodes -days 365 '
                       f'-subj /CN=acctplus-egress.local -addext subjectAltName=DNS:acctplus-egress.local '
                       f'-keyout {p["directory"]}/server.key -out {p["directory"]}/server.crt 2>/dev/null')
        if code:
            return TunnelOutcome(False, reason='egress_certificate_failed')
        with source.open_sftp() as sftp:
            with sftp.open(p['directory'] + '/server.crt') as cert:
                public_cert = cert.read()
        write(target, p['directory'] + '/server.crt', public_cert)
        server, client_config = configurations(desired)
        write(source, p['directory'] + '/frps.toml', server)
        write(target, p['directory'] + '/frpc.toml', client_config)
        for client, binary, config in ((source, 'frps', 'frps.toml'), (target, 'frpc', 'frpc.toml')):
            code, _ = _exec(client, f'{p["directory"]}/{binary} verify -c {p["directory"]}/{config}')
            if code:
                return TunnelOutcome(False, reason='egress_config_invalid')
            write(client, '/etc/systemd/system/' + p['unit'] + '.service', unit(p['directory'], binary, config))
            code, _ = _exec(client, f'systemctl daemon-reload && systemctl enable {p["unit"]} && systemctl restart {p["unit"]}')
            if code or not _wait_active(client, p['unit'], attempts=SERVICE_WAIT_ATTEMPTS, delay=SERVICE_WAIT_DELAY):
                return TunnelOutcome(False, reason='egress_service_failed')
        return TunnelOutcome(True, listen_port=p['proxy'], remote_port=p['control'])

    def health(self, source, target, desired):
        p = layout(desired)
        checks = {
            'source_service_active': False,
            'exit_service_active': False,
            'control_port_reachable': False,
            'socks_proxy_ready': False,
            'exit_direct_internet': False,
            'foreign_egress_verified': False,
            'health_target': None,
        }
        if not _wait_active(source, p['unit'], attempts=SERVICE_WAIT_ATTEMPTS, delay=SERVICE_WAIT_DELAY):
            return TunnelHealthResult(False, reason='egress_service_not_active', checks=checks)
        checks['source_service_active'] = True
        if not _wait_active(target, p['unit'], attempts=SERVICE_WAIT_ATTEMPTS, delay=SERVICE_WAIT_DELAY):
            return TunnelHealthResult(False, reason='egress_service_not_active', checks=checks)
        checks['exit_service_active'] = True

        code, _ = _exec(
            target,
            f'timeout 5 bash -c "echo >/dev/tcp/{desired.source.host}/{p["control"]}"',
            timeout=10,
        )
        checks['control_port_reachable'] = code == 0
        if code:
            return TunnelHealthResult(False, reason='egress_control_unreachable', checks=checks)

        code, listen = _exec(
            source, f'ss -lntp 2>/dev/null | grep -F ":{p["proxy"]}" || true', timeout=15)
        checks['socks_proxy_ready'] = (not code) and (f':{p["proxy"]}' in listen)
        if not checks['socks_proxy_ready']:
            return TunnelHealthResult(False, reason='egress_socks_not_ready', checks=checks)

        last_reason = 'egress_traffic_not_verified'
        for attempt in range(HEALTH_ATTEMPTS):
            for url in HEALTH_IP_TARGETS:
                a, outside = _curl_ip(target, url)
                outside_ip = _parse_ip(outside) if not a else None
                if outside_ip is None:
                    last_reason = 'egress_direct_internet_failed'
                    continue
                checks['exit_direct_internet'] = True
                b, proxied = _curl_ip(source, url, socks_port=p['proxy'])
                proxied_ip = _parse_ip(proxied) if not b else None
                if proxied_ip is None:
                    last_reason = 'egress_proxied_internet_failed'
                    continue
                if outside_ip == proxied_ip:
                    checks['foreign_egress_verified'] = True
                    checks['observed_exit_ip'] = str(proxied_ip)
                    checks['health_target'] = url
                    return TunnelHealthResult(
                        True, reason=None, handshake_confirmed=True, checks=checks)
                last_reason = 'egress_public_identity_mismatch'
            if attempt + 1 < HEALTH_ATTEMPTS:
                time.sleep(HEALTH_BACKOFF_SECONDS[min(attempt, len(HEALTH_BACKOFF_SECONDS) - 1)])
        return TunnelHealthResult(False, reason=last_reason, handshake_confirmed=False, checks=checks)

    def stop(self, source, target, desired):
        p = layout(desired)
        for client in (source, target):
            code, _ = _exec(client, f'test "$(cat {p["directory"]}/owner 2>/dev/null)" = {p["id"]} '
                           f'&& systemctl stop {p["unit"]}')
            if code:
                return TunnelOutcome(False, reason='egress_stop_failed')
        return TunnelOutcome(True)

    def start(self, source, target, desired):
        """Resume the exact owned installation without regenerating credentials.

        Preflight both endpoints before starting either. The orchestration
        layer additionally requires real foreign-egress health before READY.
        """
        p = layout(desired)
        for client, binary, config in ((source, 'frps', 'frps.toml'), (target, 'frpc', 'frpc.toml')):
            try:
                with client.open_sftp() as sftp:
                    with sftp.open('/etc/systemd/system/' + p['unit'] + '.service', 'rb') as f:
                        if f.read(16384) != unit(p['directory'], binary, config).encode():
                            return TunnelOutcome(False, reason='egress_unit_ownership_unproven')
            except OSError:
                return TunnelOutcome(False, reason='egress_unit_ownership_unproven')
            code, _ = _exec(client, f'test ! -L {p["directory"]} && '
                           f'test "$(cat {p["directory"]}/owner 2>/dev/null)" = {p["id"]} && '
                           f'{p["directory"]}/{binary} verify -c {p["directory"]}/{config}')
            if code:
                return TunnelOutcome(False, reason='egress_resume_preflight_failed')
        for client in (source, target):
            code, _ = _exec(client, f'systemctl start {p["unit"]}')
            if code or not _wait_active(client, p['unit'], attempts=SERVICE_WAIT_ATTEMPTS, delay=SERVICE_WAIT_DELAY):
                return TunnelOutcome(False, reason='egress_start_failed')
        return TunnelOutcome(True)

    def remove(self, source, target, desired):
        """Idempotent cleanup of an exact owned installation, never legacy FRP."""
        p = layout(desired)
        present = []
        for client, binary, config in ((source, 'frps', 'frps.toml'), (target, 'frpc', 'frpc.toml')):
            code, _ = _exec(client, f'test ! -e {p["directory"]} && test ! -L {p["directory"]} && '
                           f'test ! -e /etc/systemd/system/{p["unit"]}.service')
            if code == 0:
                continue
            code, _ = _exec(client, f'test ! -L {p["directory"]} && '
                           f'test "$(cat {p["directory"]}/owner 2>/dev/null)" = {p["id"]}')
            if code:
                return TunnelOutcome(False, reason='egress_ownership_unproven')
            try:
                with client.open_sftp() as sftp:
                    with sftp.open('/etc/systemd/system/' + p['unit'] + '.service', 'rb') as f:
                        if f.read(16384) != unit(p['directory'], binary, config).encode():
                            return TunnelOutcome(False, reason='egress_unit_ownership_unproven')
            except OSError:
                return TunnelOutcome(False, reason='egress_unit_ownership_unproven')
            present.append(client)
        for client in present:
            code, _ = _exec(client, f'systemctl stop {p["unit"]} && systemctl disable {p["unit"]} && '
                           f'rm /etc/systemd/system/{p["unit"]}.service && '
                           f'rm -rf -- {p["directory"]} && systemctl daemon-reload')
            if code:
                return TunnelOutcome(False, reason='egress_cleanup_failed')
        return TunnelOutcome(True)
