# Reused from backend/replication/pool_capacity.py at 1c5b12f742a97627603f515cc76b4f6b0d3ec527.
"""Group IPv4 pool capacity / safety helpers (authoritative CIDR = ha_groups.pool)."""
import ipaddress


def parse_pool(cidr):
    net = ipaddress.ip_network(cidr, strict=True)
    if net.version != 4:
        raise ValueError('ipv4_pool_required')
    if not net.is_private:
        raise ValueError('private_pool_required')
    # Mission: configurable including /16; keep hard ceiling at /16.
    if not 16 <= net.prefixlen <= 30:
        raise ValueError('pool_prefix_out_of_range')
    if net.num_addresses < 4:
        raise ValueError('pool_too_small')
    return net


def gateway(net):
    return next(net.hosts())


def reserved(net):
    """Network, gateway, broadcast (when applicable)."""
    values = {net.network_address, gateway(net)}
    if net.prefixlen <= 30:
        values.add(net.broadcast_address)
    return values


def capacity(net):
    reserved_ips = reserved(net)
    usable = [ip for ip in net.hosts() if ip not in reserved_ips]
    # hosts() already excludes network/broadcast for <=/30; still exclude gateway.
    usable = [ip for ip in net.hosts() if ip != gateway(net)]
    return {
        'cidr': str(net),
        'gateway': str(gateway(net)),
        'total_address_capacity': net.num_addresses,
        'reserved_addresses': len(reserved_ips),
        'usable_client_addresses': len(usable),
    }


def summarize(net, allocated_ips):
    stats = capacity(net)
    allocated = sorted({str(ipaddress.ip_address(ip)) for ip in allocated_ips})
    reserved_set = {str(ip) for ip in reserved(net)}
    for ip in allocated:
        addr = ipaddress.ip_address(ip)
        if addr not in net:
            raise ValueError('allocated_outside_pool')
        if addr in reserved(net):
            raise ValueError('allocated_reserved_address')
    available = stats['usable_client_addresses'] - len(allocated)
    usage = 0.0
    if stats['usable_client_addresses']:
        usage = round(100.0 * len(allocated) / stats['usable_client_addresses'], 2)
    return {
        **stats,
        'allocated_ips': len(allocated),
        'available_ips': max(0, available),
        'usage_percent': usage,
        'reserved_ip_list': sorted(reserved_set),
    }


def validate_pool_change(old_cidr, new_cidr, allocated_ips):
    old = parse_pool(old_cidr)
    new = parse_pool(new_cidr)
    for ip in allocated_ips:
        addr = ipaddress.ip_address(ip)
        if addr not in new or addr in reserved(new):
            raise ValueError('pool_change_strands_allocation')
    return new


def detect_overlap(candidate_cidr, other_cidrs):
    candidate = parse_pool(candidate_cidr)
    for other in other_cidrs:
        if candidate.overlaps(ipaddress.ip_network(other)):
            raise ValueError('overlapping_group_pools')
    return candidate
