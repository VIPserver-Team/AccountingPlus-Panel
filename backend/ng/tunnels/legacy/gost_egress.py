# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/gost_egress.py at 1c5b12f). Only import lines and the on-server
# namespace (acctplus-* -> acctplus-*) differ from the original.
"""UUID-owned native GOST v3 SOCKS/TLS foreign Internet exit. TCP only.

TLS trust is pinned to the owned certificate; secrets stay in mode-0600 JSON.
No global routes/NAT, no implicit adoption of legacy GOST.
"""
import ipaddress
import json
import re

from .gost import RELEASE_VERSION
from .frp import _exec, _wait_active
from .frp_egress import layout as ports, write
from .contracts import TunnelOutcome, TunnelHealthResult, TunnelEngineCapabilities


def layout(desired):
    p = ports(desired)
    return {**p, 'directory': '/opt/acctplus-gost-egress/' + p['id'],
            'unit': 'acctplus-gost-egress-' + p['id']}


def units(desired, source):
    p = layout(desired);root = p['directory']
    return {p['unit']: ('[Unit]\nDescription=VPN-Plus owned GOST TLS egress\nAfter=network-online.target\n'
        '[Service]\nType=simple\nUMask=0077\nNoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\n'
        f'ExecStart={root}/gost -C {root}/config.json\nRestart=on-failure\nRestartSec=2\n'
        '[Install]\nWantedBy=multi-user.target\n')}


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


def configurations(desired):
    p = layout(desired);root=p['directory']
    auth={'username':'vpnplus','password':desired.auth_token}
    local={'log':{'level':'fatal'},'services':[{'name':'egress','addr':f'127.0.0.1:{p["proxy"]}',
        'handler':{'type':'socks5','chain':'foreign','metadata':{'udp':False}},'listener':{'type':'tcp'}}],
        'chains':[{'name':'foreign','hops':[{'name':'exit','nodes':[{'name':'exit',
        'addr':f'{desired.exit.host}:{p["control"]}', 'connector':{'type':'socks5','auth':auth},
        'dialer':{'type':'tls','tls':{'caFile':root+'/tls.crt','secure':True,'serverName':'acctplus-egress.local'}}}]}]}]}
    foreign={'log':{'level':'fatal'},'services':[{'name':'exit','addr':f'0.0.0.0:{p["control"]}',
        'handler':{'type':'socks5','auth':auth,'metadata':{'udp':False,'notls':True}},
        'listener':{'type':'tls','tls':{'certFile':root+'/tls.crt','keyFile':root+'/tls.key'}}}]}
    return json.dumps(local),json.dumps(foreign)


class GostEgressEngine:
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
        for c, required in ((source, (p['proxy'],)), (target, (p['control'],))):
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
            url = f'https://github.com/go-gost/gost/releases/download/v{RELEASE_VERSION}/gost_{RELEASE_VERSION}_linux_amd64.tar.gz'
            code, _ = _exec(c, f'cd {p["directory"]} && curl -fsSL --connect-timeout 20 --max-time 120 --retry 1 --retry-all-errors --retry-delay 3 -o binary.tar.gz {url} && '
                'tar xzf binary.tar.gz gost && chmod 0755 gost && rm binary.tar.gz', timeout=270)
            if code:
                return TunnelOutcome(False, reason='egress_download_failed')
            code, _ = _exec(c, 'systemctl daemon-reload && systemctl enable ' + ' '.join(units(desired, side)))
            if code:
                return TunnelOutcome(False, reason='egress_service_failed')
        code, _ = _exec(target, f'umask 077; test -s {p["directory"]}/tls.key || '
            'openssl req -x509 -newkey rsa:2048 -nodes -days 365 '
            '-subj /CN=acctplus-egress.local -addext subjectAltName=DNS:acctplus-egress.local '
            f'-keyout {p["directory"]}/tls.key -out {p["directory"]}/tls.crt 2>/dev/null')
        if code:
            return TunnelOutcome(False, reason='egress_certificate_failed')
        with target.open_sftp() as sftp:
            with sftp.open(p['directory']+'/tls.crt','rb') as cert:
                write(source,p['directory']+'/tls.crt',cert.read())
        source_config, target_config = configurations(desired)
        write(source,p['directory']+'/config.json',source_config)
        write(target,p['directory']+'/config.json',target_config)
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
