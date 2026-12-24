# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/rathole_egress.py at 1c5b12f). Only import lines and the on-server
# namespace (acctplus-* -> acctplus-*) differ from the original.
"""UUID-owned Rathole TCP Internet egress, separate from legacy forwarding.

Rathole server on Iran exposes a LOOPBACK SOCKS port. Its foreign client
forwards it to an independently owned loopback SOCKS endpoint on the Exit.
Noise authenticates the server and encrypts transport; UDP is not qualified. No global sysctl/NAT.
"""
import base64
import errno
import ipaddress
from .keys import X25519PrivateKey, Encoding, PublicFormat, PrivateFormat, NoEncryption
import json
from pathlib import Path
import re

from .rathole import RELEASE_VERSION
from .frp import _exec, _wait_active
from .frp_egress import layout as ports, write
from .contracts import TunnelOutcome, TunnelHealthResult, TunnelEngineCapabilities


def layout(desired):
    p = ports(desired)
    return {**p, 'directory': '/opt/acctplus-rathole-egress/' + p['id'],
            'unit': 'acctplus-rathole-egress-' + p['id'],
            'socks': 50000 + (int(p['id'].replace('-', ''), 16) % 9000)}


def units(desired, source):
    p = layout(desired); root = p['directory']
    common = ('[Unit]\nDescription=VPN-Plus owned Rathole egress\nAfter=network-online.target\n'
              '[Service]\nType=simple\nUMask=0077\nNoNewPrivileges=true\n'
              'ProtectSystem=strict\nProtectHome=true\nPrivateTmp=true\n')
    ending = '\nRestart=on-failure\nRestartSec=2\n[Install]\nWantedBy=multi-user.target\n'
    result = {p['unit']: common + f'ExecStart={root}/rathole {root}/config.toml' + ending}
    if not source:
        result[p['unit'] + '-socks'] = common + f'ExecStart=/usr/bin/python3 {root}/socks.py {p["socks"]}' + ending
    return result


def owned(client, desired, source, absent=False):
    p = layout(desired)
    code, _ = _exec(client, f'test ! -L {p["directory"]} && '
                   f'test "$(cat {p["directory"]}/owner 2>/dev/null)" = {p["id"]}')
    if code:
        if not absent:
            return False
        checks = ' && '.join(f'test ! -e /etc/systemd/system/{name}.service && test ! -L /etc/systemd/system/{name}.service'
                             for name in units(desired, source))
        code, _ = _exec(client, f'test ! -e {p["directory"]} && test ! -L {p["directory"]} && {checks}')
        return code == 0
    try:
        with client.open_sftp() as sftp:
            for name, content in units(desired, source).items():
                with sftp.open('/etc/systemd/system/' + name + '.service', 'rb') as f:
                    if f.read(16384) != content.encode():
                        return False
    except OSError:
        return False
    return True


def configurations(desired, private_key, public_key):
    p = layout(desired)
    token = json.dumps(desired.auth_token)
    return (f'[server]\nbind_addr = "0.0.0.0:{p["control"]}"\n'
            '[server.transport]\ntype = "noise"\n[server.transport.noise]\n'
            f'local_private_key = {json.dumps(private_key)}\n'
            f'[server.services.egress]\ntoken = {token}\nbind_addr = "127.0.0.1:{p["proxy"]}"\n',
            '[client]\nremote_addr = ' + json.dumps(f'{desired.source.host}:{p["control"]}') + '\n'
            '[client.transport]\ntype = "noise"\n[client.transport.noise]\n'
            f'remote_public_key = {json.dumps(public_key)}\n'
            f'[client.services.egress]\ntoken = {token}\nlocal_addr = "127.0.0.1:{p["socks"]}"\n')


class RatholeEgressEngine:
    capabilities = TunnelEngineCapabilities(transports=('tcp',), multi_exit=True,
        install=True, configure=True, start=True, stop=True, restart=True,
        health=True, repair=True, remove=True)

    def install(self, source, target, desired):
        p = layout(desired)
        if desired.source.host == desired.exit.host or desired.transport not in (None, '', 'tcp'):
            return TunnelOutcome(False, reason='egress_invalid_endpoints_or_transport')
        if not all(type(p[k]) is int and 1024 <= p[k] <= 65535 for k in ('control', 'proxy')) or p['control'] == p['proxy']:
            return TunnelOutcome(False, reason='egress_invalid_ports')
        if not re.fullmatch(r'[A-Za-z0-9_-]{24,128}', desired.auth_token):
            return TunnelOutcome(False, reason='egress_invalid_authentication')
        if not all(owned(c, desired, side, True) for c, side in ((source, True), (target, False))):
            return TunnelOutcome(False, reason='egress_ownership_unproven')
        for c, required in ((source, (p['proxy'], p['control'])), (target, (p['socks'],))):
            for port in required:
                code, _ = _exec(c, f'test -f {p["directory"]}/owner || test -z "$(ss -H -lnt sport = :{port})"')
                if code:
                    return TunnelOutcome(False, reason='egress_port_in_use')
            code, _ = _exec(c, 'test "$(uname -m)" = x86_64 && command -v python3 >/dev/null')
            if code:
                return TunnelOutcome(False, reason='egress_runtime_unsupported')
        for c, side in ((source, True), (target, False)):
            code, _ = _exec(c, f'umask 077; mkdir -p {p["directory"]}')
            if code:
                return TunnelOutcome(False, reason='egress_directory_failed')
            write(c, p['directory'] + '/owner', p['id'])
            for name, content in units(desired, side).items():
                write(c, '/etc/systemd/system/' + name + '.service', content)
            url = f'https://github.com/rathole-org/rathole/releases/download/v{RELEASE_VERSION}/rathole-x86_64-unknown-linux-gnu.zip'
            code, _ = _exec(c, f'cd {p["directory"]} && curl -fsSL --connect-timeout 20 --max-time 120 --retry 1 --retry-all-errors --retry-delay 3 -o binary.tar.gz {url} && '
                           "python3 -c \"import zipfile;open('rathole','wb').write(zipfile.ZipFile('binary.tar.gz').read('rathole'))\" && chmod 0755 rathole && rm binary.tar.gz", timeout=270)
            if code:
                return TunnelOutcome(False, reason='egress_download_failed')
            if not side:
                write(c, p['directory'] + '/socks.py', Path(__file__).with_name('egress_socks.py').read_bytes())
            code, _ = _exec(c, 'systemctl daemon-reload && systemctl enable ' + ' '.join(units(desired, side)))
            if code:
                return TunnelOutcome(False, reason='egress_service_failed')
        with source.open_sftp() as sftp:
            try:
                with sftp.open(p['directory'] + '/noise.key', 'rb') as f:
                    key = X25519PrivateKey.from_private_bytes(base64.b64decode(f.read(), validate=True))
            except OSError as exc:
                if exc.errno != errno.ENOENT:
                    raise
                key = X25519PrivateKey.generate()
                write(source, p['directory'] + '/noise.key', base64.b64encode(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())))
        private = base64.b64encode(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())).decode()
        public = base64.b64encode(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()
        server_config, client_config = configurations(desired, private, public)
        write(source, p['directory'] + '/config.toml', server_config)
        write(target, p['directory'] + '/config.toml', client_config)
        return self.restart(source, target, desired)

    def _operation(self, source, target, desired, action):
        if not all(owned(c, desired, side) for c, side in ((source, True), (target, False))):
            return TunnelOutcome(False, reason='egress_ownership_unproven')
        for c, side in ((target, False), (source, True)):
            for name in reversed(units(desired, side)):
                code, _ = _exec(c, f'systemctl {action} {name}')
                if code or (action != 'stop' and not _wait_active(c, name)):
                    return TunnelOutcome(False, reason='egress_service_failed')
        p = layout(desired)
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
        if not all(owned(c, desired, side) and all(_wait_active(c, name) for name in units(desired, side))
                   for c, side in ((source, True), (target, False))):
            return TunnelHealthResult(False, reason='egress_service_not_active')
        command = 'env -u ALL_PROXY -u all_proxy -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy curl -fsS --max-time 15 https://api.ipify.org'
        a, foreign = _exec(target, command + " --noproxy '*'", timeout=20)
        b, proxied = _exec(source, command + f" --noproxy '' --socks5-hostname 127.0.0.1:{layout(desired)['proxy']}", timeout=20)
        try:
            ok = not a and not b and ipaddress.ip_address(foreign.strip()) == ipaddress.ip_address(proxied.strip())
        except ValueError:
            ok = False
        return TunnelHealthResult(bool(ok), reason=None if ok else 'egress_traffic_not_verified',
            handshake_confirmed=bool(ok), checks={'foreign_egress_verified': bool(ok)})

    def remove(self, source, target, desired):
        if not all(owned(c, desired, side, True) for c, side in ((source, True), (target, False))):
            return TunnelOutcome(False, reason='egress_ownership_unproven')
        p = layout(desired)
        for c, side in ((source, True), (target, False)):
            code, _ = _exec(c, f'test -e {p["directory"]}')
            if code:
                continue
            names = ' '.join(units(desired, side))
            paths = ' '.join('/etc/systemd/system/' + name + '.service' for name in units(desired, side))
            code, _ = _exec(c, f'systemctl stop {names} && systemctl disable {names} && rm {paths} && '
                           f'rm -rf -- {p["directory"]} && systemctl daemon-reload')
            if code:
                return TunnelOutcome(False, reason='egress_cleanup_failed')
        return TunnelOutcome(True)
