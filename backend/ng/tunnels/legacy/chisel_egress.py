# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/chisel_egress.py at 1c5b12f). Only import lines and the on-server
# namespace (acctplus-* -> acctplus-*) differ from the original.
"""Owned reverse-SOCKS egress, distinct from legacy Chisel port forwarding.

The Iran server listens; the foreign client opens Internet destinations.
SSH transport pins a persistent key; authentication is delivered in files.
No qualification claim is implied by installing this adapter.
"""
import base64
import errno
import hashlib
import io
import json
import re

from . import keys as paramiko

from .frp import _exec, _wait_active
from .frp_egress import layout as port_layout, write
from .chisel import _download_cmd, INSTALL_DIR
from .contracts import TunnelOutcome, TunnelHealthResult, TunnelEngineCapabilities


def layout(desired):
    p = port_layout(desired)
    return {**p, 'directory': '/opt/acctplus-chisel-egress/' + p['id'],
            'unit': 'acctplus-chisel-egress-' + p['id']}


def unit(desired, source):
    p = layout(desired)
    root = p['directory']
    command = (f'{root}/chisel server --port {p["control"]} --reverse '
               f'--keyfile {root}/server.key --authfile {root}/users.json '
               f'--tls-key {root}/tls.key --tls-cert {root}/tls.crt') if source else (
               f'{root}/chisel client --fingerprint $FINGERPRINT '
               f'--tls-ca {root}/tls.crt --sni acctplus-egress.local '
               f'https://{desired.source.host}:{p["control"]} R:127.0.0.1:{p["proxy"]}:socks')
    return ('[Unit]\nDescription=VPN-Plus owned Chisel Internet egress\nAfter=network-online.target\n'
            '[Service]\nType=simple\nUMask=0077\n' +
            ('' if source else f'EnvironmentFile={root}/client.env\n') +
            f'ExecStart={command}\nRestart=on-failure\nRestartSec=2\n'
            '[Install]\nWantedBy=multi-user.target\n')


def owned(client, desired, source, *, absent=False):
    p = layout(desired)
    code, _ = _exec(client, f'test ! -L {p["directory"]} && '
                   f'test "$(cat {p["directory"]}/owner 2>/dev/null)" = {p["id"]}')
    if code:
        if not absent:
            return False
        code, _ = _exec(client, f'test ! -e {p["directory"]} && test ! -L {p["directory"]} '
                       f'&& test ! -e /etc/systemd/system/{p["unit"]}.service')
        return code == 0
    try:
        with client.open_sftp() as sftp:
            with sftp.open('/etc/systemd/system/' + p['unit'] + '.service', 'rb') as f:
                return f.read(16384) == unit(desired, source).encode()
    except OSError:
        return False


class ChiselEgressEngine:
    capabilities = TunnelEngineCapabilities(transports=('tcp',), multi_exit=True,
        install=True, configure=True, health=True, stop=True, start=True, restart=True,
        repair=True, remove=True)

    def install(self, source, target, desired):
        p = layout(desired)
        if desired.source.host == desired.exit.host or desired.transport not in (None, '', 'tcp'):
            return TunnelOutcome(False, reason='egress_invalid_endpoints_or_transport')
        if not all(1 <= p[k] <= 65535 for k in ('proxy', 'control')) or p['proxy'] == p['control']:
            return TunnelOutcome(False, reason='egress_invalid_ports')
        if not re.fullmatch(r'[A-Za-z0-9_-]{24,128}', desired.auth_token):
            return TunnelOutcome(False, reason='egress_invalid_authentication')
        for client, side in ((source, True), (target, False)):
            if not owned(client, desired, side, absent=True):
                return TunnelOutcome(False, reason='egress_ownership_unproven')
        # Do not steal an unrelated listener; retries of owned instances
        # retain their existing ports and configuration.
        for port in (p['control'], p['proxy']):
            code, _ = _exec(source, f'test -f {p["directory"]}/owner || '
                           f'test -z "$(ss -H -lnt sport = :{port})"')
            if code:
                return TunnelOutcome(False, reason='egress_port_in_use')
        # Record the exact owned unit before downloads: an interrupted
        # install must remain recognizable for a safe retry or cleanup.
        for client, side in ((source, True), (target, False)):
            code, _ = _exec(client, f'umask 077; mkdir -p {p["directory"]}')
            if code:
                return TunnelOutcome(False, reason='egress_directory_failed')
            write(client, p['directory'] + '/owner', p['id'])
            write(client, '/etc/systemd/system/' + p['unit'] + '.service', unit(desired, side))
            code, _ = _exec(client, _download_cmd().replace(INSTALL_DIR, p['directory']), timeout=90)
            if code:
                return TunnelOutcome(False, reason='egress_download_failed')
        # Persistent transport key generated locally in memory, never argv.
        with source.open_sftp() as sftp:
            try:
                with sftp.open(p['directory'] + '/server.key', 'r') as f:
                    key = paramiko.ECDSAKey.from_private_key(io.StringIO(f.read().decode()))
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise
                key = paramiko.ECDSAKey.generate(bits=256)
                value = io.StringIO(); key.write_private_key(value)
                write(source, p['directory'] + '/server.key', value.getvalue())
        fingerprint = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode()
        code, _ = _exec(source, f'umask 077; test -s {p["directory"]}/tls.key || '
                       'openssl req -x509 -newkey rsa:2048 -nodes -days 365 '
                       '-subj /CN=acctplus-egress.local -addext subjectAltName=DNS:acctplus-egress.local '
                       f'-keyout {p["directory"]}/tls.key -out {p["directory"]}/tls.crt 2>/dev/null')
        if code:
            return TunnelOutcome(False, reason='egress_certificate_failed')
        with source.open_sftp() as sftp:
            with sftp.open(p['directory'] + '/tls.crt', 'rb') as cert:
                write(target, p['directory'] + '/tls.crt', cert.read())
        write(source, p['directory'] + '/users.json', json.dumps({
            'vpnplus:' + desired.auth_token: [f'^R:127\\.0\\.0\\.1:{p["proxy"]}$']}))
        write(target, p['directory'] + '/client.env',
              f'AUTH=vpnplus:{desired.auth_token}\nFINGERPRINT={fingerprint}\n')
        for client, side in ((source, True), (target, False)):
            write(client, '/etc/systemd/system/' + p['unit'] + '.service', unit(desired, side))
            code, _ = _exec(client, f'systemctl daemon-reload && systemctl enable {p["unit"]}')
            if code:
                return TunnelOutcome(False, reason='egress_service_failed')
        return self.restart(source, target, desired)

    def _operation(self, source, target, desired, operation):
        p = layout(desired)
        if not all(owned(c, desired, side) for c, side in ((source, True), (target, False))):
            return TunnelOutcome(False, reason='egress_ownership_unproven')
        for client in (source, target):
            code, _ = _exec(client, f'systemctl {operation} {p["unit"]}')
            if code or (operation != 'stop' and not _wait_active(client, p['unit'])):
                return TunnelOutcome(False, reason='egress_service_failed')
        return TunnelOutcome(True, listen_port=p['proxy'], remote_port=p['control'])

    def start(self, source, target, desired):
        return self._operation(source, target, desired, 'start')

    def stop(self, source, target, desired):
        return self._operation(source, target, desired, 'stop')

    def restart(self, source, target, desired):
        return self._operation(source, target, desired, 'restart')

    def repair(self, source, target, desired):
        return self.restart(source, target, desired)

    def health(self, source, target, desired):
        import ipaddress
        p = layout(desired)
        for client, side in ((source, True), (target, False)):
            if not owned(client, desired, side) or not _wait_active(client, p['unit']):
                return TunnelHealthResult(False, reason='egress_service_not_active')
        command = 'env -u ALL_PROXY -u all_proxy -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy curl -fsS --max-time 15 https://api.ipify.org'
        a, foreign = _exec(target, command + " --noproxy '*'", timeout=20)
        b, proxied = _exec(source, command + f" --noproxy '' --socks5-hostname 127.0.0.1:{p['proxy']}", timeout=20)
        try:
            ok = not a and not b and ipaddress.ip_address(foreign.strip()) == ipaddress.ip_address(proxied.strip())
        except ValueError:
            ok = False
        return TunnelHealthResult(bool(ok), reason=None if ok else 'egress_traffic_not_verified',
            handshake_confirmed=bool(ok), checks={'foreign_egress_verified': bool(ok)})

    def remove(self, source, target, desired):
        p = layout(desired)
        present = []
        if not all(owned(c, desired, side, absent=True) for c, side in ((source, True), (target, False))):
            return TunnelOutcome(False, reason='egress_ownership_unproven')
        for client in (source, target):
            code, _ = _exec(client, f'test -e {p["directory"]}')
            if code == 0:
                present.append(client)
        for client in present:
            code, _ = _exec(client, f'systemctl daemon-reload && systemctl stop {p["unit"]} && '
                           f'systemctl disable {p["unit"]} && '
                           f'rm /etc/systemd/system/{p["unit"]}.service && '
                           f'rm -rf -- {p["directory"]} && systemctl daemon-reload')
            if code:
                return TunnelOutcome(False, reason='egress_cleanup_failed')
        return TunnelOutcome(True)
