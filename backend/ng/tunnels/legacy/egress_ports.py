# Vendored from the legacy VPN-Plus panel (backend/tunnels/egress_ports.py at 1c5b12f). Only import lines and the on-server
# namespace (vpnplus-* -> acctplus-*) differ from the original.
"""Shared INTERNET_EGRESS control/proxy port reservation helpers.

FRP (and sibling egress engines) derive deterministic ports from the Exit
id when the Exit row has not yet persisted primary_port/remote_port.
Multiple Backends/Exits on one host must not silently collide on those
ranges — this module is the reservation view over stored Exit rows.
"""
from __future__ import annotations

CONTROL_BASE = 30000
PROXY_BASE = 40000
PORT_SPAN = 9000


def _as_port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    if 1 <= port <= 65535:
        return port
    return None


def derived_ports(exit_id, primary_port=None, remote_port=None):
    """Concrete control/proxy ports for one Exit id."""
    import uuid
    control = _as_port(remote_port)
    proxy = _as_port(primary_port)
    if control is not None and proxy is not None:
        return control, proxy
    offset = int(uuid.UUID(str(exit_id))) % PORT_SPAN
    return CONTROL_BASE + offset, PROXY_BASE + offset


def reserved_on_hosts(store, source_host, exit_host, exclude_exit_id=None):
    """Ports already claimed by VPN-Plus egress Exit rows on these hosts.

    Control listens on the Source; SOCKS proxy also lands on the Source
    for FRP INTERNET_EGRESS. Exit host occupancy is tracked too so a host
    that acts as Source for one Backend and Exit for another cannot overlap.
    """
    used = set()
    for backend in store.listing():
        for row in store.list_exits(backend['id']):
            if exclude_exit_id and row['id'] == exclude_exit_id:
                continue
            if row.get('purpose') != 'INTERNET_EGRESS':
                continue
            try:
                _, source_server, exit_server = store.exit_ssh_targets(row['id'])
            except Exception:
                continue
            hosts = {source_server.get('host'), exit_server.get('host')}
            if source_host not in hosts and exit_host not in hosts:
                continue
            control, proxy = derived_ports(row['id'], row.get('primary_port'), row.get('remote_port'))
            used.add(control)
            used.add(proxy)
    return used


def allocate(exit_id, occupied, primary_port=None, remote_port=None):
    """Pick non-colliding control/proxy ports; prefer already-persisted ones."""
    control = _as_port(remote_port)
    proxy = _as_port(primary_port)
    occupied = set(occupied or ())
    if control is not None and proxy is not None:
        if control != proxy and control not in occupied and proxy not in occupied:
            return control, proxy
        # Persisted pair collides — fall through to search.
    import uuid
    base = int(uuid.UUID(str(exit_id))) % PORT_SPAN
    for step in range(PORT_SPAN):
        offset = (base + step) % PORT_SPAN
        control = CONTROL_BASE + offset
        proxy = PROXY_BASE + offset
        if control in occupied or proxy in occupied or control == proxy:
            continue
        return control, proxy
    raise ValueError('egress_port_allocation_exhausted')
