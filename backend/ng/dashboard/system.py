"""Bounded, cached local read-only measurements. No SSH, agents, package or network changes."""
import json
import os
from datetime import timedelta
from pathlib import Path
import shutil
import subprocess
import threading
import time
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from ng.models import AuditEvent, PacketReceipt
from ng.timeutil import utcnow

_lock = threading.Lock()
_cache = None
_cpu = None
_radius = None
PORTS = (1812, 1813)


def _cpu_times():
    fields = list(map(int, Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    return sum(fields), fields[3] + fields[4]


def _udp_listeners() -> set:
    """UDP ports with a bound socket (state 07 = unconnected UDP). None-safe: a host without /proc simply yields no ports."""
    seen = set()
    for name in ('udp', 'udp6'):
        try: lines = Path('/proc/net/' + name).read_text(errors='replace').splitlines()[1:]
        except OSError: continue
        for line in lines:
            fields = line.split()
            if len(fields) > 3 and fields[3] == '07' and ':' in fields[1]:
                try: seen.add(int(fields[1].rsplit(':', 1)[1], 16))
                except ValueError: continue
    return seen


def snapshot(sessions):
    global _cache, _cpu
    with _lock:
        if _cache is not None and time.monotonic() - _cache[0] < 15:
            return dict(_cache[1], cached=True)
        out = {'observed_at': utcnow().isoformat(), 'max_age_seconds': 15, 'cached': False,
               'cpu_percent': None, 'uptime_seconds': None, 'memory_total': None, 'memory_free': None, 'memory_percent': None,
               'radius_auth_listener': None, 'radius_accounting_listener': None, 'api': 'healthy', 'postgresql': 'unavailable'}
        try:
            memory = {line.split(':')[0]: int(line.split()[1]) * 1024 for line in Path('/proc/meminfo').read_text().splitlines() if line.split()[1].isdigit()}
            out.update(memory_total=memory['MemTotal'], memory_free=memory['MemAvailable'], memory_percent=round(100 * (1 - memory['MemAvailable'] / memory['MemTotal']), 1))
            total, idle = _cpu_times()
            if _cpu is None:                         # the first reading after a restart has nothing to compare with: take a short second sample instead of showing nothing
                time.sleep(0.25)
                _cpu = (total, idle)
                total, idle = _cpu_times()
            if total > _cpu[0]: out['cpu_percent'] = round(100 * (1 - (idle - _cpu[1]) / (total - _cpu[0])), 1)
            _cpu = (total, idle)
            out['uptime_seconds'] = int(float(Path('/proc/uptime').read_text().split()[0]))
            ports = _udp_listeners()
            out.update(radius_auth_listener=1812 in ports, radius_accounting_listener=1813 in ports)
        except (OSError, ValueError, KeyError, IndexError): pass
        disk = shutil.disk_usage('/')
        out.update(disk_total=disk.total, disk_free=disk.free, disk_percent=round(100 * disk.used / disk.total, 1), load_average=list(os.getloadavg()))
        out['services'] = {}
        for name in ('freeradius', 'postgresql'):
            try:
                r = subprocess.run(['systemctl', 'is-active', name], capture_output=True, timeout=1)
                out['services'][name] = r.stdout.decode().strip() if r.returncode in {0, 3} else 'unavailable'
            except (OSError, subprocess.TimeoutExpired): out['services'][name] = 'unavailable'
        out['database'] = 'unavailable'
        try:
            with sessions() as db:
                db.execute(text('SELECT 1'))
                out['database'] = 'healthy'
                if db.bind.dialect.name == 'postgresql': out['postgresql'] = 'healthy'
        except SQLAlchemyError:
            pass
        _cache = (time.monotonic(), out)
        return out


def radius_snapshot(sessions, clock=utcnow):
    """FreeRADIUS as this host sees it, and the decisions AccountingPlus itself made. Only counters AccountingPlus really keeps are shown: accepted and rejected
    authentications (its own audit trail, with the reason) and accounting packets it received (de-duplicated receipts). FreeRADIUS's internal packet statistics are not
    exported anywhere readable, so none are invented."""
    global _radius
    with _lock:
        now = clock()
        if _radius is not None and (now - _radius[0]).total_seconds() < 30:
            return dict(_radius[1], cached=True)
        out = {'observed_at': now.isoformat(), 'cached': False, 'service': 'unavailable', 'active': None, 'auth_listener': None, 'accounting_listener': None,
               'ok': None, 'warnings': [], 'stats': None, 'rejects_by_reason': [], 'source': 'accountingplus_audit_and_receipts'}
        try:
            answer = subprocess.run(['systemctl', 'is-active', 'freeradius'], capture_output=True, timeout=2)
            word = answer.stdout.decode().strip()
            if answer.returncode in {0, 3} and word:
                out.update(service=word, active=word == 'active')
        except (OSError, subprocess.TimeoutExpired): pass
        ports = _udp_listeners()
        if Path('/proc/net/udp').exists():
            out.update(auth_listener=1812 in ports, accounting_listener=1813 in ports)
        if out['active'] is False: out['warnings'].append('service_down')
        if out['auth_listener'] is False: out['warnings'].append('auth_not_listening')
        if out['accounting_listener'] is False: out['warnings'].append('accounting_not_listening')
        if out['active'] is not None or out['auth_listener'] is not None:
            out['ok'] = not out['warnings']
        try:
            with sessions() as db:
                windows = {'5m': timedelta(minutes=5), '1h': timedelta(hours=1), '24h': timedelta(hours=24)}
                stats = {}
                for name, span in windows.items():
                    since = now - span
                    counts = dict(db.execute(select(AuditEvent.action, func.count()).where(AuditEvent.action.in_(('radius.accept', 'radius.reject')), AuditEvent.created_at >= since).group_by(AuditEvent.action)).all())
                    packets = db.scalar(select(func.count()).select_from(PacketReceipt).where(PacketReceipt.received_at >= since)) or 0
                    stats[name] = {'accepts': int(counts.get('radius.accept', 0)), 'rejects': int(counts.get('radius.reject', 0)), 'accounting_packets': int(packets)}
                out['stats'] = stats
                reasons = {}
                for (detail,) in db.execute(select(AuditEvent.detail).where(AuditEvent.action == 'radius.reject', AuditEvent.created_at >= now - timedelta(hours=1)).limit(2000)).all():
                    try: why = json.loads(detail or '{}').get('reason')
                    except (ValueError, AttributeError): why = None
                    reasons[str(why or 'unknown')[:48]] = reasons.get(str(why or 'unknown')[:48], 0) + 1
                out['rejects_by_reason'] = [{'reason': k, 'count': v} for k, v in sorted(reasons.items(), key=lambda kv: -kv[1])[:6]]
        except SQLAlchemyError:
            out['warnings'].append('statistics_unavailable')
        _radius = (now, out)
        return out
