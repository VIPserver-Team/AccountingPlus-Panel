# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/gre_egress.py at 1c5b12f). Only import lines and the on-server
# namespace (acctplus-* -> acctplus-*) differ from the original.
"""Owned GRE private routing carrying TCP to an isolated foreign SOCKS Exit.

No global forwarding/NAT is needed: the foreign process opens Internet sockets.
Only the owned /30 is routed through GRE; the Iran bridge binds that source IP.
GRE has no encryption/authentication. Existing routes/default gateway stay intact.
"""
import ipaddress
import json
from pathlib import Path

from .frp import _exec, _wait_active
from .frp_egress import layout as ports, write
from .contracts import TunnelOutcome, TunnelHealthResult, TunnelEngineCapabilities


def layout(desired):
    p = ports(desired)
    value = int(p['id'].replace('-', ''), 16)
    base = int(ipaddress.IPv4Address('198.18.0.0')) + (value % 32768) * 4
    return {**p, 'directory': '/opt/acctplus-gre-egress/' + p['id'],
            'unit': 'acctplus-gre-egress-' + p['id'],
            'interface': 'vpg' + p['id'].replace('-', '')[:10],
            'network': str(ipaddress.IPv4Address(base)) + '/30',
            'source_ip': str(ipaddress.IPv4Address(base + 1)),
            'exit_ip': str(ipaddress.IPv4Address(base + 2)),
            'key': value % 4294967295 + 1,
            'socks': 50000 + value % 9000}


def units(desired, source):
    p = layout(desired);root = p['directory']
    network = ('[Unit]\nDescription=VPN-Plus owned GRE private route\nAfter=network-online.target\n'
               '[Service]\nType=oneshot\nRemainAfterExit=yes\nUMask=0077\n'
               f'ExecStart=/usr/bin/python3 {root}/network.py {root}/network.json up\n'
               f'ExecStop=/usr/bin/python3 {root}/network.py {root}/network.json down\n'
               '[Install]\nWantedBy=multi-user.target\n')
    command = (f'/usr/bin/python3 {root}/bridge.py {p["proxy"]} {p["source_ip"]} {p["exit_ip"]} {p["socks"]}'
               if source else f'/usr/bin/python3 {root}/socks.py {p["socks"]} {p["exit_ip"]}')
    proxy = ('[Unit]\nDescription=VPN-Plus owned GRE TCP egress\n'
             f'Requires={p["unit"]}.service\nAfter={p["unit"]}.service\n'
             '[Service]\nType=simple\nUMask=0077\nNoNewPrivileges=true\nProtectSystem=strict\nProtectHome=true\n'
             f'ExecStart={command}\nRestart=on-failure\nRestartSec=2\n'
             '[Install]\nWantedBy=multi-user.target\n')
    return {p['unit']: network, p['unit'] + '-proxy': proxy}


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




class GREEgressEngine:
    capabilities = TunnelEngineCapabilities(transports=('tcp',), multi_exit=True,
        install=True, configure=True, start=True, stop=True, restart=True,
        health=True, repair=True, remove=True)

    def install(self, source, target, desired):
        p = layout(desired)
        try:
            ipaddress.IPv4Address(desired.source.host);ipaddress.IPv4Address(desired.exit.host)
        except ValueError:
            return TunnelOutcome(False, reason='gre_ipv4_endpoints_required')
        if desired.source.host == desired.exit.host or desired.transport not in (None, '', 'tcp', 'ip'):
            return TunnelOutcome(False, reason='egress_invalid_endpoints_or_transport')
        if not 1024 <= p['proxy'] <= 65535:
            return TunnelOutcome(False, reason='egress_invalid_ports')
        if not all(owned(c, desired, side, True) for c, side in ((source, True), (target, False))):
            return TunnelOutcome(False, reason='egress_ownership_unproven')
        for c, side in ((source, True), (target, False)):
            code, _ = _exec(c, f'test -f {p["directory"]}/owner || (! ip link show {p["interface"]} >/dev/null 2>&1 && '
                           f'test "$(ip -j route show exact {p["network"]})" = "[]" && '
                           f'test -z "$(ss -H -lnt sport = :{p["proxy"] if side else p["socks"]})")')
            if code:
                return TunnelOutcome(False, reason='gre_namespace_in_use')
        for c, side in ((source, True), (target, False)):
            code, _ = _exec(c, f'umask 077; mkdir -p {p["directory"]}')
            if code:
                return TunnelOutcome(False, reason='egress_directory_failed')
            write(c, p['directory'] + '/owner', p['id'])
            config = {'interface': p['interface'], 'owner': 'acctplus-egress-' + p['id'],
                      'local': desired.source.host if side else desired.exit.host,
                      'remote': desired.exit.host if side else desired.source.host,
                      'address': p['source_ip'] if side else p['exit_ip'], 'key': p['key']}
            write(c, p['directory'] + '/network.json', json.dumps(config))
            for name, filename in [('network.py', 'gre_runtime.py'), ('socks.py', 'egress_socks.py'), ('bridge.py', 'gre_bridge.py')]:
                write(c, p['directory'] + '/' + name, Path(__file__).with_name(filename).read_bytes())
            for name, content in units(desired, side).items():
                write(c, '/etc/systemd/system/' + name + '.service', content)
            code, _ = _exec(c, 'systemctl daemon-reload && systemctl enable ' + ' '.join(units(desired, side)))
            if code:
                return TunnelOutcome(False, reason='egress_service_failed')
        return self.start(source, target, desired)

    def _operation(self, source, target, desired, action):
        if not all(owned(c, desired, side) for c, side in ((source, True), (target, False))):
            return TunnelOutcome(False, reason='egress_ownership_unproven')
        for c, side in ((target, False), (source, True)):
            for name in (reversed(units(desired, side)) if action == 'stop' else units(desired, side)):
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
