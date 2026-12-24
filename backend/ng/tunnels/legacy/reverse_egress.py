# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/reverse_egress.py at 1c5b12f). Only import lines and the on-server
# namespace (acctplus-* -> acctplus-*) differ from the original.
"""Owned native OpenSSH reverse TCP egress, isolated from management SSH.

Dedicated keys/listener authorize only one loopback remote forward, no shell.
Foreign SOCKS opens Internet connections. UDP not qualified.
"""
import ipaddress
import io
import errno
from pathlib import Path
from . import keys as paramiko
import re

from .frp import _exec, _wait_active
from .frp_egress import layout as ports, write
from .contracts import TunnelOutcome, TunnelHealthResult, TunnelEngineCapabilities


def layout(desired):
    p = ports(desired)
    return {**p, 'directory': '/opt/acctplus-reverse-egress/' + p['id'],
            'unit': 'acctplus-reverse-egress-' + p['id'],
            'socks':50000 + int(p['id'].replace('-', ''),16)%9000}


def units(desired, source):
    p=layout(desired);root=p['directory']
    common=('[Unit]\nDescription=VPN-Plus owned SSH reverse egress\nAfter=network-online.target\n'
        '[Service]\nType=simple\nUMask=0077\n')
    ending='\nRestart=on-failure\nRestartSec=2\n[Install]\nWantedBy=multi-user.target\n'
    command=f'/usr/sbin/sshd -D -e -f {root}/sshd.conf' if source else f'/usr/bin/ssh -N -F {root}/ssh.conf egress'
    result={p['unit']:common+f'ExecStart={command}'+ending}
    if not source:
        result[p['unit']+'-socks']=common+f'ExecStart=/usr/bin/python3 {root}/socks.py {p["socks"]}'+ending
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


def configurations(desired):
    p=layout(desired);root=p['directory']
    server=(f'Port {p["control"]}\nListenAddress 0.0.0.0\nHostKey {root}/host.key\n'
        f'PidFile /run/{p["unit"]}.pid\nAuthorizedKeysFile {root}/authorized_keys\n'
        'UsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n'
        'AuthenticationMethods publickey\nPubkeyAuthentication yes\nPermitRootLogin prohibit-password\n'
        'AllowUsers root\nStrictModes yes\nForceCommand /usr/bin/false\nMaxSessions 0\n'
        'PermitTTY no\nPermitUserRC no\nAllowAgentForwarding no\nX11Forwarding no\n'
        'PermitTunnel no\nAllowStreamLocalForwarding no\nAllowTcpForwarding remote\n'
        f'PermitListen 127.0.0.1:{p["proxy"]}\nPermitOpen none\nGatewayPorts no\n'
        'LogLevel ERROR\nClientAliveInterval 15\nClientAliveCountMax 3\n')
    client=(f'Host egress\n HostName {desired.source.host}\n Port {p["control"]}\n User root\n'
        f' IdentityFile {root}/client.key\n UserKnownHostsFile {root}/known_hosts\n'
        ' GlobalKnownHostsFile /dev/null\n StrictHostKeyChecking yes\n IdentitiesOnly yes\n'
        ' BatchMode yes\n PasswordAuthentication no\n ConnectTimeout 10\n'
        ' ServerAliveInterval 15\n ServerAliveCountMax 3\n ExitOnForwardFailure yes\n LogLevel ERROR\n'
        f' RemoteForward 127.0.0.1:{p["proxy"]} 127.0.0.1:{p["socks"]}\n')
    return server,client


def persistent_key(client,path):
    with client.open_sftp() as sftp:
        try:
            with sftp.open(path,'rb') as f:
                return paramiko.RSAKey.from_private_key(io.StringIO(f.read().decode()))
        except OSError as exc:
            if exc.errno!=errno.ENOENT:
                raise
    key=paramiko.RSAKey.generate(3072);out=io.StringIO();key.write_private_key(out)
    write(client,path,out.getvalue());return key


class ReverseEgressEngine:
    capabilities = TunnelEngineCapabilities(transports=('tcp',), multi_exit=True,
        install=True, configure=True, start=True, stop=True, restart=True,
        health=True, repair=True, remove=True)

    def install(self, source, target, desired):
        p = layout(desired)
        try:
            ipaddress.ip_address(desired.source.host)
            ipaddress.ip_address(desired.exit.host)
        except ValueError:
            return TunnelOutcome(False,reason='egress_ip_endpoints_required')
        if desired.source.host == desired.exit.host or desired.transport not in (None, '', 'tcp'):
            return TunnelOutcome(False, reason='egress_invalid_endpoints_or_transport')
        if not all(type(p[k]) is int and 1024 <= p[k] <= 65535 for k in ('control', 'proxy')) or p['control'] == p['proxy']:
            return TunnelOutcome(False, reason='egress_invalid_ports')
        if not re.fullmatch(r'[A-Za-z0-9_-]{24,128}', desired.auth_token):
            return TunnelOutcome(False, reason='egress_invalid_authentication')
        if not all(owned(c, desired, side, True) for c, side in ((source, True), (target, False))):
            return TunnelOutcome(False, reason='egress_ownership_unproven')
        for c, required in ((source, (p['proxy'],p['control'])), (target, (p['socks'],))):
            for port in required:
                code, _ = _exec(c, f'test -f {p["directory"]}/owner || test -z "$(ss -H -lnt sport = :{port})"')
                if code:
                    return TunnelOutcome(False, reason='egress_port_in_use')
            code, _ = _exec(c, 'command -v ssh >/dev/null && command -v sshd >/dev/null && command -v python3 >/dev/null')
            if code:
                return TunnelOutcome(False, reason='egress_runtime_unsupported')
        for c, side in ((source, True), (target, False)):
            code, _ = _exec(c, f'umask 077; mkdir -p {p["directory"]}')
            if code:
                return TunnelOutcome(False, reason='egress_directory_failed')
            write(c, p['directory'] + '/owner', p['id'])
            for name, content in units(desired, side).items():
                write(c, '/etc/systemd/system/' + name + '.service', content)
            if not side:
                write(c,p['directory']+'/socks.py',Path(__file__).with_name('egress_socks.py').read_bytes())
            code, _ = _exec(c, 'systemctl daemon-reload && systemctl enable ' + ' '.join(units(desired, side)))
            if code:
                return TunnelOutcome(False, reason='egress_service_failed')
        host=persistent_key(source,p['directory']+'/host.key')
        client=persistent_key(target,p['directory']+'/client.key')
        write(source,p['directory']+'/authorized_keys',
            f'restrict,port-forwarding,permitlisten="127.0.0.1:{p["proxy"]}" '+client.get_name()+' '+client.get_base64()+'\n')
        write(target,p['directory']+'/known_hosts',
            f'[{desired.source.host}]:{p["control"]} '+host.get_name()+' '+host.get_base64()+'\n')
        source_config,target_config=configurations(desired)
        write(source,p['directory']+'/sshd.conf',source_config)
        write(target,p['directory']+'/ssh.conf',target_config)
        code,_=_exec(source,f'/usr/sbin/sshd -t -f {p["directory"]}/sshd.conf')
        if code:
            return TunnelOutcome(False,reason='reverse_sshd_config_invalid')
        return self.restart(source, target, desired)

    def _operation(self, source, target, desired, action):
        if not all(owned(c, desired, side) for c, side in ((source, True), (target, False))):
            return TunnelOutcome(False, reason='egress_ownership_unproven')
        for c, side in ((source, True), (target, False)):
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
