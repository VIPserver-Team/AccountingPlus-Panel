import json
from datetime import timedelta

from sqlalchemy import func, select

from ng.domain.rbac import Denied, owner_like
from ng.sessions.types import ESTABLISHED_STATES
from ng.models import (Admin, AdminPresence, AdminToken, AuditEvent, Customer, DashboardPreference,
                       Nas, NasManagement, RadiusSession, RasEndpoint, Reseller, Tunnel, TunnelServer, WgServer, GroupEgress, RasInboundRoute)
from ng.timeutil import aware, utcnow

# The operational widgets, in their default order. Everything an administrator may see is ON until they say otherwise (a saved choice is never overridden).
WIDGETS = {'online': 'sessions.read', 'administrators': 'admins.read', 'server': 'ops.read', 'radius': 'ops.read', 'infrastructure': 'ras.read', 'logins': 'admins.read'}
OWNER_ONLY = {'server', 'radius', 'infrastructure'}          # inventories and host health have no ISP ownership in this architecture: global, so Owner/GOD only
LEGACY = {'system': 'server'}                                 # the first release called the host card "system"
LAYOUT_VERSION = 2
UP = {'online', 'ready', 'verified', 'healthy', 'ok', 'available', 'connected', 'active', 'reachable', 'up'}
DOWN = {'unreachable', 'failed', 'error', 'offline', 'down', 'unhealthy', 'degraded', 'timeout'}
SHORTCUTS = {
    'online': ('/online', 'sessions.read'), 'create': ('/users?focus=create', 'customers.create'),
    'bulk': ('/users?focus=bulk', 'customers.create'), 'search': ('/users?focus=search', 'customers.read'),
    'history': ('/users?tab=history', 'customers.read'), 'isps': ('/resellers', 'resellers.read'),
    'wallet': ('/wallet', 'wallet.read'), 'accounting': ('/accounting', 'reports.read'),
    'wireguard': ('/wireguard', 'wireguard.read'), 'sanaei': ('/sanaei', 'ras.read'),
    'tunnels': ('/tunnels', 'ras.read'), 'ras': ('/ras', 'ras.read'), 'telegram': ('/telegram', 'telegram.read'),
}


class DashboardService:
    def __init__(self, sessions, directory, clock=utcnow):
        self.sessions, self.directory, self.clock = sessions, directory, clock
        self._online_cache = {}

    def _actor(self, db, actor):
        current = db.get(Admin, actor.id)
        if current is None or not self.directory._admin_enabled(db, current):
            raise Denied('unauthenticated')
        return current, self.directory._access(db, current)

    def layout(self, actor, value=None):
        with self.sessions() as db:
            current, access = self._actor(db, actor)
            key = (actor.id, current.home_reseller_id or current.reseller_id or '__global__')
            row = db.get(DashboardPreference, key)
            if value is not None:
                if not isinstance(value, dict) or set(value) - {'widgets', 'shortcuts'}:
                    raise ValueError('dashboard_layout')
                clean = {'v': LAYOUT_VERSION}
                for kind, catalog in [('widgets', WIDGETS), ('shortcuts', SHORTCUTS)]:
                    entries = value.get(kind, [])
                    if not isinstance(entries, list) or len(entries) > len(catalog):
                        raise ValueError('dashboard_layout')
                    seen, clean[kind] = set(), []
                    for item in entries:
                        if not isinstance(item, dict) or item.get('id') not in catalog or item['id'] in seen:
                            raise ValueError('dashboard_layout')
                        if any(not isinstance(item.get(flag, True), bool) for flag in ('show', 'enabled')):
                            raise ValueError('dashboard_layout')
                        seen.add(item['id'])
                        clean[kind].append({name: item.get(name, True) for name in ('show', 'enabled')} | {'id': item['id']})
                if row is None:
                    row = DashboardPreference(admin_id=actor.id, scope_id=key[1])
                    db.add(row)
                row.layout_json, row.updated_at = json.dumps(clean), self.clock()
                self.directory._audit(db, actor.id, 'dashboard.preferences', 'admin', actor.id, {})
                db.commit()
            saved = self._saved(row)
            out = {'version': LAYOUT_VERSION, 'scope_id': key[1], 'customized': bool(saved.get('widgets') or saved.get('shortcuts')), 'widgets': [], 'shortcuts': []}
            for kind, catalog in [('widgets', WIDGETS), ('shortcuts', SHORTCUTS)]:
                listed = [r for r in saved.get(kind, []) if r.get('id') in catalog]
                ordered = listed + [{'id': name} for name in catalog if name not in {r['id'] for r in listed}]
                for item in ordered:
                    name = item['id']
                    permission = catalog[name] if kind == 'widgets' else catalog[name][1]
                    if kind == 'shortcuts' and name in ('sanaei', 'tunnels'):
                        # servers and tunnels: the precise permission, or the older ras.read for an administrator with no ISP limit (an ISP-limited one gets no server data through it)
                        if not (access.allows('servers.read') or (access.allows('ras.read') and access.reseller_ids is None)):
                            continue
                    elif not access.allows(permission):
                        continue
                    if kind == 'widgets' and name in OWNER_ONLY and not owner_like(actor):
                        continue
                    result = {'id': name, 'show': item.get('show', True), 'enabled': item.get('enabled', True)}
                    if kind == 'shortcuts': result['path'] = catalog[name][0]
                    out[kind].append(result)
            return out

    @staticmethod
    def _saved(row) -> dict:
        """The administrator's own stored choice. An old row (first release) is read for what it really was: that release always stored all four widgets and showed
        none of them until asked, so a row that hides every one of its widgets is the untouched default and counts as no choice at all."""
        try:
            saved = json.loads(row.layout_json) if row else {}
        except ValueError:
            saved = {}
        if not isinstance(saved, dict):
            return {}
        widgets = [dict(r, id=LEGACY.get(r.get('id'), r.get('id'))) for r in saved.get('widgets', []) if isinstance(r, dict)]
        if saved.get('v', 1) < LAYOUT_VERSION and widgets and not any(r.get('show') for r in widgets):
            widgets = []
        return {**saved, 'widgets': widgets, 'shortcuts': [r for r in saved.get('shortcuts', []) if isinstance(r, dict)]}

    THEMES = ("system", "midnight", "graphite", "ocean", "pearl", "sand")
    APPEARANCE_SCOPE = "ui:appearance"                       # a reserved scope next to the ISP-scoped dashboard layouts: one row per administrator, no schema step

    CALENDARS = ("jalali", "gregorian")
    UI_SCALES = ("auto", "75", "85", "90", "100", "110", "125")

    def appearance(self, actor, value=None):
        """The administrator's own look of the panel (the theme), kept on the account so it follows them to the next login and to another device. Never a security setting."""
        with self.sessions() as db:
            current, _access = self._actor(db, actor)
            row = db.get(DashboardPreference, (actor.id, self.APPEARANCE_SCOPE))
            saved = json.loads(row.layout_json) if row else {}
            if value is not None:
                # theme, calendar (BUG-007) and UI scale (BUG-006): each saved on its own, the others kept. Display only: dates stay standard timestamps.
                if (not isinstance(value, dict) or not value or set(value) - {'theme', 'calendar', 'ui_scale'}
                        or ('theme' in value and value['theme'] not in self.THEMES) or ('calendar' in value and value['calendar'] not in self.CALENDARS)
                        or ('ui_scale' in value and value['ui_scale'] not in self.UI_SCALES)):
                    raise ValueError('appearance_invalid')
                if row is None:
                    row = DashboardPreference(admin_id=actor.id, scope_id=self.APPEARANCE_SCOPE)
                    db.add(row)
                saved = {**saved, **value}
                row.layout_json, row.updated_at = json.dumps(saved), self.clock()
                db.commit()
            theme = saved.get('theme')
            return {'theme': theme if theme in self.THEMES else None, 'themes': list(self.THEMES),
                    'calendar': saved.get('calendar') if saved.get('calendar') in self.CALENDARS else None,
                    'ui_scale': saved.get('ui_scale') if saved.get('ui_scale') in self.UI_SCALES else None}

    def widget(self, actor, name, reseller_id=None, nas_id=None, service=None, fresh=False):
        if name not in {row['id'] for row in self.layout(actor)['widgets']}:
            raise Denied('permission')
        if name == 'online': return self.online(actor, reseller_id, nas_id, service, fresh=fresh)
        if name == 'administrators': return self.administrators(actor)
        if name == 'infrastructure': return self.infrastructure(actor)
        if name == 'logins': return self.logins(actor)
        if name == 'server':
            from ng.dashboard.system import snapshot
            return snapshot(self.sessions)
        if name == 'radius':
            from ng.dashboard.system import radius_snapshot
            return radius_snapshot(self.sessions, self.clock)
        raise ValueError('dashboard_widget')

    ONLINE_TTL = 10                      # seconds: the grouped read is cheap, but twelve administrators refreshing every few seconds need not each run it

    def online(self, actor, reseller_id=None, nas_id=None, service=None, fresh=False):
        """Who is connected right now, as AccountingPlus's own RADIUS accounting knows it. A session is a connection; a customer is a person: one customer on two
        sessions is two sessions and ONE customer, and the breakdowns say both. The set is exactly the one the Online Users page lists (established sessions:
        confirmed by the router's Accounting-Start or a router read), so a number here and the list it links to cannot disagree."""
        if service not in {None, '', 'classic_vpn', 'proxy', 'wireguard', 'l2tp', 'sstp', 'openvpn', 'ikev2'}:
            raise ValueError('service_invalid')
        with self.sessions() as db:
            _, access = self._actor(db, actor)
            if not access.allows('sessions.read'): raise Denied('permission')
            if reseller_id and not self.directory._in_scope(db, actor, reseller_id): raise Denied('out_of_scope')
            if nas_id and access.nas_ids is not None and nas_id not in access.nas_ids: raise Denied('out_of_scope')
            now = self.clock()
            cache_key = (actor.id, reseller_id or '', nas_id or '', service or '')
            hit = self._online_cache.get(cache_key)
            if hit and not fresh and (now - hit[0]).total_seconds() < self.ONLINE_TTL:
                return dict(hit[1], cached=True)
            supported = service not in {'wireguard', 'proxy'}
            from ng.domain.presence import family_presence
            presence = family_presence(db, access, actor.id, reseller_id=reseller_id, now=now)          # WireGuard and Proxy: evidence with its age, never a guess
            conditions = [RadiusSession.customer_id == Customer.id, RadiusSession.state.in_(tuple(ESTABLISHED_STATES))]
            if access.reseller_ids is not None: conditions.append(Customer.reseller_id.in_(access.reseller_ids))
            if access.group_ids is not None: conditions.append(Customer.group_id.in_(access.group_ids))
            if access.nas_ids is not None: conditions.append(RadiusSession.nas_id.in_(access.nas_ids))
            if access.restricted_users: conditions.append(Customer.owner_admin_id == actor.id)
            if reseller_id: conditions.append(Customer.reseller_id == reseller_id)
            if nas_id: conditions.append(RadiusSession.nas_id == nas_id)
            if service in {'l2tp', 'sstp', 'openvpn', 'ikev2'}: conditions.append(RadiusSession.access_protocol == service)
            rows = db.execute(select(Customer.id, Customer.reseller_id, RadiusSession.nas_id, RadiusSession.access_protocol, RadiusSession.state,
                RadiusSession.last_event_at).where(*conditions)).all() if supported else []
            customers, isp_ids, nas_ids = set(), set(), set()
            buckets = {'isp': {}, 'ras': {}, 'protocol': {}}
            states, newest = {}, None
            for customer_id, isp, node, protocol, state, event_at in rows:
                customers.add(customer_id)
                states[state] = states.get(state, 0) + 1
                if event_at and (newest is None or aware(event_at) > newest): newest = aware(event_at)
                for name, key in (('isp', isp), ('ras', node), ('protocol', protocol or 'unknown')):
                    entry = buckets[name].setdefault(key, [0, set()])
                    entry[0] += 1
                    entry[1].add(customer_id)
            isps = {r.id: r.name for r in db.scalars(select(Reseller).where(Reseller.id.in_(set(buckets['isp'])))).all()} if buckets['isp'] else {}
            nas_query = select(Nas)
            if access.nas_ids is not None: nas_query = nas_query.where(Nas.id.in_(access.nas_ids))
            if nas_id: nas_query = nas_query.where(Nas.id == nas_id)
            known_nas = {r.id: r for r in db.scalars(nas_query).all()}
            def rows_of(name, label=lambda k: k, extra=None):
                out = [{'id': k, 'name': label(k), 'sessions': v[0], 'customers': len(v[1]), 'count': len(v[1])} for k, v in buckets[name].items()]
                for item in out:
                    if extra: item.update(extra(item['id']))
                return sorted(out, key=lambda r: (-r['customers'], str(r['name'])))
            ras_rows = rows_of('ras', lambda k: known_nas[k].name if k in known_nas else k)
            if supported and not service:
                # every registered RAS of this administrator's scope is listed: a RAS with no sessions shows 0 ONLY when AccountingPlus has ever seen its accounting
                listed = {r['id'] for r in ras_rows}
                for node in sorted(known_nas.values(), key=lambda r: r.name):
                    if node.id not in listed: ras_rows.append({'id': node.id, 'name': node.name, 'sessions': 0, 'customers': 0, 'count': 0})
            for item in ras_rows:
                node = known_nas.get(item['id'])
                item['observed'] = bool(node and (node.accounting_seen_boot or item['sessions']))
            reporting = sum(1 for r in known_nas.values() if r.accounting_seen_boot) if known_nas else 0
            stale = bool(rows) and newest is not None and (now - newest) > timedelta(minutes=30)
            result = {
                'observed_at': now.isoformat(), 'cached': False, 'status': 'available' if supported else 'unavailable',
                'source': 'verified_classic_sessions',
                'source_label': {'id': 'accountingplus_radius', 'status': 'available' if supported else 'unavailable'},
                'sources': [
                    {'id': 'accountingplus_radius', 'status': 'available' if supported else 'unavailable', 'observed_at': now.isoformat()},
                    {'id': 'legacy_ibsng', 'status': 'not_observed'},         # no read-only IBSng source is connected to AccountingPlus: its live sessions are not counted here
                ],
                'total': len(customers) if supported else None, 'customers': len(customers) if supported else None,
                'session_count': len(rows) if supported else None, 'sessions': len(rows) if supported else None,
                'by_state': states, 'stale': stale,
                'ras': ras_rows if supported else [], 'isps': rows_of('isp', lambda k: isps.get(k, k)) if supported else [],
                'protocols': rows_of('protocol') if supported else [],
                'by_isp': [{'id': r['id'], 'name': r['name'], 'count': r['customers']} for r in rows_of('isp', lambda k: isps.get(k, k))] if supported else [],
                'by_ras': [{'id': r['id'], 'name': r['name'], 'count': r['customers']} for r in ras_rows] if supported else [],
                'by_protocol': {r['id']: r['customers'] for r in rows_of('protocol')} if supported else {},
                'by_family': {'classic_vpn': len(customers) if supported else None,
                              'wireguard': presence['wireguard']['online'] if presence['wireguard']['status'] == 'available' else None,
                              'proxy': presence['proxy']['online'] if presence['proxy']['status'] == 'available' else None},
                'family_notes': {name: {'available': 'observed', 'stale': 'stale_observation', 'no_observation': 'no_observation'}[presence[name]['status']] for name in ('wireguard', 'proxy')},
                'presence': presence,
                'coverage': {'ras_total': len(known_nas), 'ras_reporting': reporting},
                'last_event_at': newest.isoformat() if newest else None,
                'note': 'The total counts established Classic sessions. WireGuard and Proxy are reported separately from the last router observation and panel read-back, with their age (presence); leases, imported accounts and legacy IBSng sessions are not counted.'}
            if service in {'wireguard', 'proxy'}:                                  # one family asked for: the evidence of that family, in the same shape
                block = presence[service]
                result.update({'status': 'available' if block['status'] == 'available' else 'unavailable', 'source': block['source'], 'source_label': {'id': block['source'], 'status': block['status']},
                               'total': block['online'] if block['status'] == 'available' else None, 'customers': block['online'] if block['status'] == 'available' else None,
                               'stale': block['status'] == 'stale', 'last_event_at': block['newest_observation']})
            if len(self._online_cache) > 256: self._online_cache.clear()
            self._online_cache[cache_key] = (now, result)
            return result

    def administrators(self, actor):
        with self.sessions() as db:
            _, access = self._actor(db, actor)
            if not access.allows('admins.read'): raise Denied('permission')
            now = self.clock()
            rows = db.execute(select(Admin, func.max(AdminPresence.last_seen_at), func.count(AdminPresence.token_hash)).join(AdminPresence, AdminPresence.admin_id == Admin.id)
                .join(AdminToken, AdminToken.token_hash == AdminPresence.token_hash)
                .where(AdminToken.expires_at > now, AdminPresence.last_seen_at >= now - timedelta(minutes=30))
                .group_by(Admin.id)).all()
            items = []
            for admin, seen, tokens in rows:
                scope = admin.home_reseller_id or admin.reseller_id
                if not self.directory._admin_visible(db, actor, admin): continue
                if not self.directory._admin_enabled(db, admin): continue
                isp = db.get(Reseller, scope) if scope else None
                items.append({'id': admin.id, 'username': admin.username, 'role': admin.role, 'isp': isp.name if isp else None, 'sessions': int(tokens),
                    'state': 'online' if now - aware(seen) <= timedelta(minutes=5) else 'recent', 'last_activity_at': aware(seen).isoformat()})
            items.sort(key=lambda r: r['last_activity_at'], reverse=True)
            return {'items': items, 'active': sum(1 for r in items if r['state'] == 'online'), 'recent': sum(1 for r in items if r['state'] == 'recent'),
                    'observed_at': now.isoformat(), 'online_threshold_seconds': 300, 'recent_threshold_seconds': 1800}

    def logins(self, actor, limit=12):
        """The latest sign-ins of the administrators this actor may see. 'Last activity' is the administrator's latest authenticated request (there is no sign-out
        event to show: a token simply expires). Failed attempts are security information and are shown to the Owner side only."""
        with self.sessions() as db:
            _, access = self._actor(db, actor)
            if not access.allows('admins.read'): raise Denied('permission')
            wide = owner_like(actor)
            actions = ('admin.login', 'admin.login_failed', 'admin.login_denied') if wide else ('admin.login',)
            events = db.scalars(select(AuditEvent).where(AuditEvent.action.in_(actions)).order_by(AuditEvent.created_at.desc()).limit(limit * 6 if not wide else limit * 2)).all()
            admins = {a.id: a for a in db.scalars(select(Admin).where(Admin.id.in_({e.actor_id for e in events if e.actor_id}))).all()} if events else {}
            latest = dict(db.execute(select(AdminPresence.admin_id, func.max(AdminPresence.last_seen_at)).where(AdminPresence.admin_id.in_(set(admins))).group_by(AdminPresence.admin_id)).all()) if admins else {}
            items, shown = [], set()
            for event in events:
                try: detail = json.loads(event.detail or '{}')
                except ValueError: detail = {}
                if not isinstance(detail, dict): detail = {}
                admin = admins.get(event.actor_id) if event.actor_id else None
                if admin is not None and not self.directory._admin_visible(db, actor, admin): continue
                if admin is None and not wide: continue
                scope = (admin.home_reseller_id or admin.reseller_id) if admin else None
                isp = db.get(Reseller, scope) if scope else None
                # "last activity" belongs to the administrator's NEWEST sign-in only: on an older row it would read as that old session still being active
                seen = latest.get(admin.id) if admin and admin.id not in shown and event.action == 'admin.login' else None
                if seen is not None: shown.add(admin.id)
                address = str(detail.get('ip') or '')[:64]
                if address.startswith('127.') or address in {'::1', 'localhost'}: address = ''           # a proxy on this host answered: that is not the administrator's address
                items.append({'id': event.id, 'event': event.action.split('.', 1)[1], 'username': admin.username if admin else str(detail.get('username') or '')[:64],
                    'role': admin.role if admin else None, 'isp': isp.name if isp else None, 'at': aware(event.created_at).isoformat(),
                    'ip': address or None, 'last_activity_at': aware(seen).isoformat() if seen else None})
                if len(items) >= limit: break
            return {'items': items, 'observed_at': self.clock().isoformat()}

    def infrastructure(self, actor):
        if not owner_like(actor): raise Denied('permission')
        with self.sessions() as db:
            items = []
            def item(kind, row, state, stamp, path, **extra):
                seen = aware(stamp)
                items.append({'id': row.id, 'kind': kind, 'name': row.name, 'status': state if seen else 'unavailable',
                    'observed_at': seen.isoformat() if seen else None, 'stale': seen is None or self.clock() - seen > timedelta(minutes=15), 'path': path, **extra})
            for row in db.scalars(select(TunnelServer)).all(): item('linux', row, 'online' if row.last_test_ok else 'unreachable', row.last_test_at, '/servers', role=row.role)
            for row in db.scalars(select(RasEndpoint)).all(): item('sanaei', row, row.status, row.verified_at, '/sanaei')
            selected = set(db.scalars(select(RasInboundRoute.tunnel_id).where(RasInboundRoute.tunnel_id.is_not(None), RasInboundRoute.state == 'ready')).all())
            priorities = {}
            for edge in db.scalars(select(GroupEgress).order_by(GroupEgress.position)).all(): priorities.setdefault(edge.tunnel_id, []).append(edge.position)
            for row in db.scalars(select(Tunnel).where(Tunnel.state != 'removed')).all():
                positions = priorities.get(row.id, [])
                item('tunnel', row, row.state, row.health_at, '/tunnels', engine=row.engine,
                     priority='primary' if 0 in positions else 'backup' if positions else 'unassigned', active=bool(row.id in selected and row.health_ok and row.enabled and row.state == 'ready'))
            for row in db.scalars(select(WgServer)).all():
                prep = json.loads(row.prep_json or '{}')
                stamp = prep.get('verified_at') or prep.get('checked_at')
                from datetime import datetime
                try: observed = datetime.fromisoformat(stamp) if isinstance(stamp, str) else None
                except ValueError: observed = None
                item('wireguard', row, row.status, observed, '/wireguard')
            # classic RAS (MikroTik): reachability over the optional management API, and the last time its RADIUS accounting reached AccountingPlus
            management = {m.nas_id: m for m in db.scalars(select(NasManagement)).all()}
            last_event = dict(db.execute(select(RadiusSession.nas_id, func.max(RadiusSession.last_event_at)).group_by(RadiusSession.nas_id)).all())
            for node in db.scalars(select(Nas).order_by(Nas.name)).all():
                managed = management.get(node.id)
                known = bool(managed and managed.enabled and managed.status_at)
                state = ('online' if managed.status in {'ok', 'connected', 'online', 'ready', 'verified'} else 'unreachable') if known else 'unavailable'
                stamp = aware(managed.status_at) if known else None
                accounting = last_event.get(node.id)
                items.append({'id': node.id, 'kind': 'ras', 'name': node.name, 'status': state, 'observed_at': stamp.isoformat() if stamp else None,
                    'stale': stamp is None or self.clock() - stamp > timedelta(minutes=15), 'path': '/ras', 'role': 'RAS',
                    'last_accounting_at': aware(accounting).isoformat() if accounting else None, 'accounting_seen': bool(node.accounting_seen_boot)})
            summary = {'total': len(items), 'up': 0, 'down': 0, 'unknown': 0, 'by_kind': {}}
            for row in items:
                state = 'up' if row['status'] in UP else 'down' if row['status'] in DOWN else 'unknown'
                summary[state] += 1
                kind = summary['by_kind'].setdefault(row['kind'], {'total': 0, 'up': 0, 'down': 0, 'unknown': 0})
                kind['total'] += 1; kind[state] += 1
            stamps = [r['observed_at'] for r in items if r['observed_at']]
            return {'items': items, 'summary': summary, 'observed_at': self.clock().isoformat(), 'newest_check_at': max(stamps) if stamps else None, 'source': 'stored_monitoring_only'}
