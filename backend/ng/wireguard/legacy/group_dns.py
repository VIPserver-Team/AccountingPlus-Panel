# Reused from backend/replication/group_dns.py at 1c5b12f742a97627603f515cc76b4f6b0d3ec527.
def dns_entries(members, resolved, error=False):
    """One verdict per address: MATCHED, MISSING_FROM_DNS (member not published), UNKNOWN_DNS_IP (not a member), DNS_ERROR."""
    if error:
        return [{'ip': None, 'member': None, 'member_id': None, 'status': 'DNS_ERROR'}]
    expected = {ip for member in members for ip in member['ips']}
    entries = []
    for member in members:
        if not member['ips']:
            entries.append({'ip': None, 'member': member['name'], 'member_id': member['member_id'],
                            'status': 'MISSING_FROM_DNS', 'reason': 'member_public_endpoint_missing'})
        for ip in member['ips']:
            entries.append({'ip': ip, 'member': member['name'], 'member_id': member['member_id'],
                            'status': 'MATCHED' if ip in resolved else 'MISSING_FROM_DNS'})
    entries.extend({'ip': ip, 'member': None, 'member_id': None, 'status': 'UNKNOWN_DNS_IP'}
                   for ip in sorted(set(resolved) - expected))
    return entries

def dns_status(entries, members, checked):
    """Group verdict. A group that was never checked or has nothing to compare is not reported as matched."""
    seen = {entry['status'] for entry in entries}
    if not checked:
        return 'NOT_CHECKED'
    if 'DNS_ERROR' in seen:
        return 'DNS_ERROR'
    if not members and not entries:
        return 'NO_MEMBERS'
    for status in ('MISSING_FROM_DNS', 'UNKNOWN_DNS_IP'):
        if status in seen:
            return status
    return 'MATCHED'

def project_dns(detail, members, hostname):
    """Compare a retained DNS observation with CURRENT endpoint membership."""
    expected = sorted({ip for member in members for ip in member['ips']})
    detail = dict(detail or {})
    resolved = set(detail.get('resolved_ipv4') or []) | set(detail.get('resolved_ipv6') or [])
    matched = [m['name'] or m['member_id'] for m in members if set(m['ips']) & resolved]
    missing = [m['name'] or m['member_id'] for m in members if not set(m['ips']) & resolved]
    unknown = sorted(resolved - set(expected))
    reason = ('no_admitted_ready_members' if not members else
              'member_public_endpoint_missing' if any(not m['ips'] for m in members) else
              'dns_not_checked' if not detail.get('checked_at') else
              'dns_resolution_failed' if not resolved else
              'dns_records_mismatch' if missing or unknown else 'ok')
    state = ('OK' if reason == 'ok' else 'PARTIAL' if matched and resolved else
             'UNRESOLVED' if not resolved else 'MISMATCH')
    error = bool(detail.get('error'))
    entries = dns_entries(members, resolved, error)
    return {**detail, 'hostname': hostname, 'current_ips': sorted(resolved), 'expected_ips': expected,
            'matched_members': matched, 'members_missing_from_dns': missing, 'unknown_dns_ips': unknown,
            'state': state, 'reason': reason, 'dns_write_occurred': False,
            'entries': entries, 'status': dns_status(entries, members, bool(detail.get('checked_at')))}
