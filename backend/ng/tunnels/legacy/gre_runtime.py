# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/gre_runtime.py at 1c5b12f). Only import lines and the on-server
# namespace (vpnplus-* -> acctplus-*) differ from the original.
"""Owned GRE interface lifecycle; no default routes, sysctl or global NAT."""
import json
import subprocess
import sys


def run(args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def apply(config, action):
    name = config['interface']
    current = subprocess.run(['ip', '-j', '-d', 'link', 'show', 'dev', name], capture_output=True, text=True)
    exists = current.returncode == 0
    if exists:
        item = json.loads(current.stdout)[0]
        if item.get('ifalias') != config['owner'] or item.get('linkinfo', {}).get('info_kind') != 'gre':
            raise ValueError('gre_ownership_unproven')
        info = item['linkinfo']['info_data']
        if info.get('local') != config['local'] or info.get('remote') != config['remote']:
            raise ValueError('gre_endpoint_drift')
    if action == 'down':
        if exists:
            run(['ip', 'tunnel', 'del', name])
        return
    if action != 'up':
        raise ValueError('invalid_action')
    if not exists:
        run(['ip', 'tunnel', 'add', name, 'mode', 'gre', 'local', config['local'],
             'remote', config['remote'], 'key', str(config['key']), 'ttl', '64'])
        run(['ip', 'link', 'set', name, 'alias', config['owner']])
    addresses = json.loads(run(['ip', '-j', 'addr', 'show', 'dev', name]))[0].get('addr_info', [])
    existing = [(v['local'], v['prefixlen']) for v in addresses if v['family'] == 'inet']
    if existing and existing != [(config['address'], 30)]:
        raise ValueError('gre_address_drift')
    if not existing:
        run(['ip', 'addr', 'add', config['address'] + '/30', 'dev', name])
    run(['ip', 'link', 'set', name, 'mtu', '1400', 'up'])


if __name__ == '__main__':
    with open(sys.argv[1]) as source:
        apply(json.load(source), sys.argv[2])
