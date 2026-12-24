# Reused from backend/replication/main_group.py at 1c5b12f. Owner adaptation: /18.
import ipaddress
import re
INTERFACE_BASE = "acctplus-wg"
PORT_START, PORT_END = 51840, 51899
POOL_BASE = ipaddress.ip_network("10.200.0.0/16")
POOL_PREFIX = 18
_INTERFACE = re.compile(r"acctplus-[a-z0-9-]{1,24}")

def allocate_resources(occupied_interfaces=(), occupied_ports=(), occupied_networks=()):
    """Deterministically pick a free interface name, listen port and private pool.

    Pure: depends only on the occupancy the caller reports, so tests use fixed fixtures.
    """
    taken_if = set(occupied_interfaces)
    interface = INTERFACE_BASE
    n = 1
    while interface in taken_if:
        n += 1
        interface = INTERFACE_BASE + '-' + str(n)
    if not _INTERFACE.fullmatch(interface):
        raise ValueError('interface_namespace_exhausted')
    taken_ports = set(occupied_ports)
    port = next((p for p in range(PORT_START, PORT_END + 1) if p not in taken_ports), None)
    if port is None:
        raise ValueError('listen_port_exhausted')
    nets = [ipaddress.ip_network(str(n), strict=False) for n in occupied_networks]
    pool = None
    for candidate in POOL_BASE.subnets(new_prefix=POOL_PREFIX):
        if not any(candidate.overlaps(used) for used in nets):
            pool = candidate
            break
    if pool is None:
        raise ValueError('pool_exhausted')
    gateway = next(pool.hosts())
    return {'interface': interface, 'listen_port': port, 'pool': str(pool), 'gateway': str(gateway)}
