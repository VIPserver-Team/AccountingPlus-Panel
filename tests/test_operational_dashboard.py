"""The operational dashboard: widgets on by default, per-administrator choices, and honest numbers (sessions vs customers, per RAS / ISP / protocol, source
coverage, host health, FreeRADIUS). Synthetic customers, NAS and /proc only: nothing here talks to a real router or reads the real host."""
import json
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.dashboard import system
from ng.models import (Admin, AdminPresence, AuditEvent, Customer, DashboardPreference, PacketReceipt, RadiusSession)
from ng.timeutil import utcnow

OPERATIONAL = ['online', 'administrators', 'server', 'radius', 'infrastructure', 'logins']


@pytest.fixture
def lab():
    app = create_app('sqlite://', 'test-radius')
    d = app.state.directory
    owner = d.create_admin('owner', 'test-only', 'owner')
    isp = d.create_reseller(owner, 'Alpha ISP', None, 3, ['sstp', 'l2tp', 'openvpn'])
    other = d.create_reseller(owner, 'Beta ISP', None, 3, ['sstp', 'l2tp', 'openvpn'])
    group = d.create_group(owner, isp.id, 'Monthly', 2, ['sstp', 'l2tp', 'openvpn'])
    other_group = d.create_group(owner, other.id, 'Beta monthly', 2, ['sstp', 'l2tp', 'openvpn'])
    http = TestClient(app, client=("127.0.0.1", 50000))                  # the local proxy: only a request that comes from it is believed about the caller's address (X-Forwarded-For)

    def login(name):
        token = http.post('/api/login', json={'username': name, 'password': 'test-only'}).json()['token']
        return {'Authorization': 'Bearer ' + token}

    class Lab:
        pass
    lab = Lab()
    lab.app, lab.d, lab.owner, lab.isp, lab.other, lab.group, lab.other_group, lab.http, lab.login = app, d, owner, isp, other, group, other_group, http, login
    lab.auth = login('owner')
    return lab


def customer(lab, name, isp=None, group=None):
    return lab.d.create_customer(lab.owner, (isp or lab.isp).id, (group or lab.group).id, name, 'synthetic-only')


def session(lab, who, nas, state='open', protocol='sstp', sid=None, event_at=None):
    with lab.app.state.sessions() as db:
        key = sid or f'{who.username}-{nas.name}-{state}-{protocol}'
        db.add(RadiusSession(id=key, customer_id=who.id, nas_id=nas.id, boot_id=1, attempt_key=key, acct_session_id=key, state=state, access_protocol=protocol,
                             started_at=utcnow(), last_event_at=event_at or utcnow()))
        db.commit()


def two_routers(lab):
    return lab.d.register_nas(lab.owner, 'RAS-1', '203.0.113.1', '203.0.113.1', 'test-only'), lab.d.register_nas(lab.owner, 'RAS-2', '203.0.113.2', '203.0.113.2', 'test-only')


# ---------------------------------------------------------------------------------------------------------------- 1-3: the widgets and the choices


def test_the_owner_sees_every_operational_widget_by_default(lab):
    layout = lab.http.get('/api/dashboard/preferences', headers=lab.auth).json()
    assert [w['id'] for w in layout['widgets']] == OPERATIONAL
    assert all(w['show'] and w['enabled'] for w in layout['widgets'])               # nothing saved: the page is never empty
    assert layout['customized'] is False
    assert len(layout['shortcuts']) >= 10 and all(s['show'] for s in layout['shortcuts'])


def test_a_hidden_widget_stays_hidden_and_the_rest_keep_their_default(lab):
    mine = [{'id': 'radius', 'show': False, 'enabled': True}, {'id': 'online', 'show': True, 'enabled': True}]
    assert lab.http.put('/api/dashboard/preferences', headers=lab.auth, json={'widgets': mine, 'shortcuts': []}).status_code == 200
    layout = lab.http.get('/api/dashboard/preferences', headers=lab.auth).json()
    shown = {w['id']: w['show'] for w in layout['widgets']}
    assert shown['radius'] is False and shown['online'] is True
    assert all(shown[name] for name in OPERATIONAL if name != 'radius')            # a widget I never touched is on, including ones added later
    assert [w['id'] for w in layout['widgets']][:2] == ['radius', 'online']        # my order is kept
    assert layout['customized'] is True
    assert lab.http.get('/api/dashboard/preferences', headers=lab.auth).json()['widgets'][0]['show'] is False       # and it survives the next visit


def test_an_untouched_first_release_row_is_the_default_but_a_real_choice_is_kept(lab):
    old = {'widgets': [{'id': n, 'show': False, 'enabled': True} for n in ('online', 'administrators', 'infrastructure', 'system')], 'shortcuts': []}
    with lab.app.state.sessions() as db:
        db.add(DashboardPreference(admin_id=lab.owner.id, scope_id='__global__', layout_json=json.dumps(old)))
        db.commit()
    layout = lab.http.get('/api/dashboard/preferences', headers=lab.auth).json()
    assert all(w['show'] for w in layout['widgets']) and layout['customized'] is False          # all four hidden = the old empty default, not a decision
    choice = {'widgets': [{'id': 'online', 'show': True, 'enabled': True}, {'id': 'administrators', 'show': False, 'enabled': True},
                          {'id': 'infrastructure', 'show': False, 'enabled': True}, {'id': 'system', 'show': False, 'enabled': True}], 'shortcuts': []}
    with lab.app.state.sessions() as db:
        db.get(DashboardPreference, (lab.owner.id, '__global__')).layout_json = json.dumps(choice)
        db.commit()
    shown = {w['id']: w['show'] for w in lab.http.get('/api/dashboard/preferences', headers=lab.auth).json()['widgets']}
    assert shown['online'] is True and shown['administrators'] is False and shown['infrastructure'] is False
    assert shown['server'] is False                                                         # the old "system" card is the host-health card now


def test_each_administrators_layout_is_their_own(lab):
    lab.d.create_admin('second', 'test-only', 'owner')
    second = lab.login('second')
    lab.http.put('/api/dashboard/preferences', headers=lab.auth, json={'widgets': [{'id': 'online', 'show': False, 'enabled': True}], 'shortcuts': []})
    assert lab.http.get('/api/dashboard/preferences', headers=second).json()['widgets'][0]['show'] is True
    assert lab.http.get('/api/dashboard/preferences', headers=lab.auth).json()['widgets'][0]['show'] is False


# ---------------------------------------------------------------------------------------------------------------- 4-7: online numbers


def test_online_by_ras_isp_and_protocol_with_sessions_kept_apart_from_customers(lab):
    ras1, ras2 = two_routers(lab)
    a, b, c, d = customer(lab, 'a'), customer(lab, 'b'), customer(lab, 'c', lab.other, lab.other_group), customer(lab, 'closed')
    session(lab, a, ras1, protocol='sstp')                  # a: two sessions, two protocols, one RAS
    session(lab, a, ras1, protocol='l2tp')
    session(lab, b, ras2, protocol='openvpn')
    session(lab, c, ras2, protocol='sstp')                   # another ISP's customer on the same RAS
    session(lab, d, ras1, state='closed')                    # not online
    session(lab, d, ras1, state='leased', protocol='sstp')    # a reservation, not a connection
    stats = lab.http.get('/api/dashboard/widgets/online', headers=lab.auth).json()
    assert stats['sessions'] == 4 and stats['customers'] == 3                                 # one customer on two sessions is ONE customer
    assert stats['total'] == 3 and stats['session_count'] == 4
    by_ras = {r['name']: (r['sessions'], r['customers']) for r in stats['ras']}
    assert by_ras == {'RAS-1': (2, 1), 'RAS-2': (2, 2)}
    by_isp = {r['name']: (r['sessions'], r['customers']) for r in stats['isps']}
    assert by_isp == {'Alpha ISP': (3, 2), 'Beta ISP': (1, 1)}
    by_protocol = {r['id']: (r['sessions'], r['customers']) for r in stats['protocols']}
    assert by_protocol == {'sstp': (2, 2), 'l2tp': (1, 1), 'openvpn': (1, 1)}
    assert stats['by_family']['classic_vpn'] == 3
    # the filters the dashboard's numbers link to give the same numbers as the breakdown
    assert lab.http.get(f'/api/dashboard/widgets/online?nas_id={ras1.id}', headers=lab.auth).json()['customers'] == 1
    assert lab.http.get(f'/api/dashboard/widgets/online?reseller_id={lab.other.id}', headers=lab.auth).json()['customers'] == 1
    assert lab.http.get('/api/dashboard/widgets/online?service=sstp', headers=lab.auth).json()['sessions'] == 2


def test_the_dashboard_total_is_exactly_what_the_online_users_page_lists(lab):
    ras1, ras2 = two_routers(lab)
    for i, state in enumerate(('open', 'uncertain', 'closing', 'leased', 'reserved', 'closed')):
        session(lab, customer(lab, f'u{i}'), ras1, state=state)
    listed = lab.http.get('/api/sessions?open_only=true', headers=lab.auth).json()['items']
    stats = lab.http.get('/api/dashboard/widgets/online', headers=lab.auth).json()
    assert stats['sessions'] == len(listed) == 3
    assert stats['by_state'] == {'open': 1, 'uncertain': 1, 'closing': 1}
    one = listed[0]
    assert one['reseller_id'] == lab.isp.id and one['nas_id'] in {ras1.id, ras2.id}       # what the links filter on


def test_no_invented_values_when_the_source_cannot_answer(lab):
    ras1, ras2 = two_routers(lab)
    stats = lab.http.get('/api/dashboard/widgets/online', headers=lab.auth).json()
    assert stats['total'] == 0 and stats['sessions'] == 0                                      # a real zero from a real source...
    sources = {s['id']: s['status'] for s in stats['sources']}
    assert sources == {'accountingplus_radius': 'available', 'legacy_ibsng': 'not_observed'}   # ...labelled, with the legacy source honestly not observed
    assert all(r['observed'] is False for r in stats['ras'])                                    # a RAS whose accounting was never seen is not "0 online"
    for family in ('wireguard', 'proxy'):
        r = lab.http.get(f'/api/dashboard/widgets/online?service={family}', headers=lab.auth).json()
        assert r['total'] is None and r['status'] == 'unavailable' and r['ras'] == [] and r['by_family'][family] is None
    assert stats['family_notes'] == {'wireguard': 'no_observation', 'proxy': 'no_observation'}
    for family in ('wireguard', 'proxy'):
        evidence = stats['presence'][family]
        assert evidence['status'] == 'no_observation'
        assert evidence['offline'] == 0 and evidence['newest_observation'] is None


def test_a_ras_that_has_reported_accounting_shows_a_real_zero_and_a_silent_source_is_flagged_stale(lab):
    ras1, ras2 = two_routers(lab)
    with lab.app.state.sessions() as db:
        db.get(type(ras1), ras1.id).accounting_seen_boot = 1
        db.commit()
    who = customer(lab, 'old')
    session(lab, who, ras2, event_at=utcnow() - timedelta(hours=2))
    stats = lab.http.get('/api/dashboard/widgets/online', headers=lab.auth).json()
    rows = {r['name']: r for r in stats['ras']}
    assert rows['RAS-1']['customers'] == 0 and rows['RAS-1']['observed'] is True
    assert rows['RAS-2']['customers'] == 1
    assert stats['stale'] is True and stats['coverage'] == {'ras_total': 2, 'ras_reporting': 1}


def test_the_online_numbers_follow_the_administrators_scope_and_are_cached_briefly(lab):
    ras1, ras2 = two_routers(lab)
    session(lab, customer(lab, 'mine'), ras1)
    session(lab, customer(lab, 'theirs', lab.other, lab.other_group), ras1)
    lab.d.create_admin('beta', 'test-only', 'reseller_admin', lab.other.id)
    beta = lab.login('beta')
    mine = lab.http.get('/api/dashboard/widgets/online', headers=beta).json()
    assert mine['customers'] == 1 and [r['name'] for r in mine['isps']] == ['Beta ISP']          # only its own hierarchy
    assert lab.http.get(f'/api/dashboard/widgets/online?reseller_id={lab.isp.id}', headers=beta).status_code == 403
    before = lab.http.get('/api/dashboard/widgets/online', headers=lab.auth).json()
    session(lab, customer(lab, 'late'), ras1, sid='late-1')
    again = lab.http.get('/api/dashboard/widgets/online', headers=lab.auth).json()
    assert again['cached'] is True and again['customers'] == before['customers']               # a few seconds of cache, not a query per refresh
    assert lab.http.get('/api/dashboard/widgets/online?fresh=true', headers=lab.auth).json()['customers'] == before['customers'] + 1


# ---------------------------------------------------------------------------------------------------------------- 8-9: host and FreeRADIUS


class FakePath:
    """Serves chosen /proc files and defers everything else to the real filesystem."""
    files: dict = {}

    def __init__(self, *parts):
        self.p = str(Path(*parts))

    def read_text(self, **kw):
        return self.files[self.p] if self.p in self.files else Path(self.p).read_text(**kw)

    def exists(self):
        return self.p in self.files or Path(self.p).exists()


UDP = ('  sl  local_address rem_address   st\n'
       '   1: 00000000:0714 00000000:0000 07 00000000:00000000\n'          # 0x0714 = 1812
       '   2: 00000000:0715 00000000:0000 07 00000000:00000000\n')         # 0x0715 = 1813


@pytest.fixture
def host(monkeypatch):
    FakePath.files = {
        '/proc/meminfo': 'MemTotal:       8000000 kB\nMemAvailable:   2000000 kB\n',
        '/proc/stat': 'cpu  100 0 100 800 0 0 0 0 0 0\n', '/proc/uptime': '93784.50 100.0\n', '/proc/net/udp': UDP, '/proc/net/udp6': '  sl\n'}
    monkeypatch.setattr(system, 'Path', FakePath)
    monkeypatch.setattr(system, '_cache', None)
    monkeypatch.setattr(system, '_cpu', None)
    monkeypatch.setattr(system, '_radius', None)
    monkeypatch.setattr(system.time, 'sleep', lambda s: FakePath.files.__setitem__('/proc/stat', 'cpu  150 0 150 850 0 0 0 0 0 0\n'))
    return FakePath


def systemctl(monkeypatch, state='active'):
    class Done:
        returncode, stdout = (0 if state == 'active' else 3), (state + '\n').encode()
    monkeypatch.setattr(system.subprocess, 'run', lambda *a, **k: Done())


def test_server_health_reports_cpu_memory_disk_load_uptime_and_the_check_time(lab, host, monkeypatch):
    systemctl(monkeypatch)
    r = lab.http.get('/api/dashboard/widgets/server', headers=lab.auth).json()
    assert r['cpu_percent'] == 66.7                                  # the first reading is a real one: 100 of 150 ticks busy between two quick samples
    assert (r['memory_total'], r['memory_free'], r['memory_percent']) == (8000000 * 1024, 2000000 * 1024, 75.0)
    assert r['uptime_seconds'] == 93784
    assert r['disk_total'] > 0 and r['disk_free'] >= 0 and 0 <= r['disk_percent'] <= 100 and len(r['load_average']) == 3
    assert r['observed_at'] and r['database'] == 'healthy'
    assert lab.http.get('/api/dashboard/widgets/server', headers=lab.auth).json()['cached'] is True


def test_freeradius_status_listeners_and_only_reliable_counters(lab, host, monkeypatch):
    systemctl(monkeypatch)
    now = utcnow()
    with lab.app.state.sessions() as db:
        for i in range(3): db.add(AuditEvent(id=f'a{i}', actor_id=None, action='radius.accept', target_type='customer', detail='{}', created_at=now - timedelta(minutes=1)))
        db.add(AuditEvent(id='r1', actor_id=None, action='radius.reject', target_type='customer', detail=json.dumps({'reason': 'bad_password'}), created_at=now - timedelta(minutes=2)))
        db.add(AuditEvent(id='r2', actor_id=None, action='radius.reject', target_type='customer', detail=json.dumps({'reason': 'bad_password'}), created_at=now - timedelta(minutes=3)))
        db.add(AuditEvent(id='r3', actor_id=None, action='radius.reject', target_type='customer', detail=json.dumps({'reason': 'unknown_nas'}), created_at=now - timedelta(hours=3)))
        for i in range(5): db.add(PacketReceipt(fingerprint=f'f{i}', nas_id='', received_at=now - timedelta(minutes=1)))
        db.add(PacketReceipt(fingerprint='old', nas_id='', received_at=now - timedelta(hours=5)))
        db.commit()
    r = lab.http.get('/api/dashboard/widgets/radius', headers=lab.auth).json()
    assert (r['service'], r['active'], r['auth_listener'], r['accounting_listener'], r['ok'], r['warnings']) == ('active', True, True, True, True, [])
    assert r['stats']['5m'] == {'accepts': 3, 'rejects': 2, 'accounting_packets': 5}
    assert r['stats']['24h'] == {'accepts': 3, 'rejects': 3, 'accounting_packets': 6}
    assert r['rejects_by_reason'] == [{'reason': 'bad_password', 'count': 2}]               # the last hour only
    assert set(r) >= {'source'} and 'access_requests' not in r['stats']['5m']                 # no counter FreeRADIUS does not export is invented


def test_a_stopped_freeradius_or_a_missing_listener_is_a_warning_not_a_green_light(lab, host, monkeypatch):
    systemctl(monkeypatch, 'inactive')
    FakePath.files['/proc/net/udp'] = UDP.replace('0715', '9999')                       # 1813 not bound
    r = lab.http.get('/api/dashboard/widgets/radius', headers=lab.auth).json()
    assert r['active'] is False and r['auth_listener'] is True and r['accounting_listener'] is False and r['ok'] is False
    assert set(r['warnings']) == {'service_down', 'accounting_not_listening'}


def test_when_the_host_cannot_be_asked_the_values_are_unavailable_not_zero(lab, monkeypatch):
    monkeypatch.setattr(system, '_radius', None)
    monkeypatch.setattr(system, '_cache', None)
    monkeypatch.setattr(system.subprocess, 'run', lambda *a, **k: (_ for _ in ()).throw(OSError('no systemctl')))
    monkeypatch.setattr(system, 'Path', lambda *parts: type('P', (), {'read_text': lambda self, **k: (_ for _ in ()).throw(OSError('no /proc')), 'exists': lambda self: False})())
    r = lab.http.get('/api/dashboard/widgets/radius', headers=lab.auth).json()
    assert r['active'] is None and r['auth_listener'] is None and r['ok'] is None
    s = lab.http.get('/api/dashboard/widgets/server', headers=lab.auth).json()
    assert s['cpu_percent'] is None and s['memory_percent'] is None and s['uptime_seconds'] is None


# ---------------------------------------------------------------------------------------------------------------- 10: administrators and RBAC


def test_active_administrators_with_presence_and_scope(lab):
    lab.d.create_admin('beta', 'test-only', 'reseller_admin', lab.other.id)
    beta = lab.login('beta')
    lab.http.get('/api/dashboard/preferences', headers=lab.auth)
    lab.http.get('/api/dashboard/preferences', headers=beta)
    owner_view = lab.http.get('/api/dashboard/widgets/administrators', headers=lab.auth).json()
    names = {r['username']: r for r in owner_view['items']}
    assert set(names) == {'owner', 'beta'} and names['beta']['isp'] == 'Beta ISP' and names['beta']['sessions'] == 1
    assert owner_view['active'] == 2 and names['owner']['state'] == 'online'
    seen = lab.http.get('/api/dashboard/widgets/administrators', headers=beta)
    if seen.status_code == 200:                                                              # an ISP administrator, when allowed to read admins, never sees the Owner
        assert 'owner' not in {r['username'] for r in seen.json()['items']}
    with lab.app.state.sessions() as db:                                                     # a signed-in token that has gone quiet for an hour is not "active"
        for row in db.scalars(select(AdminPresence)).all(): row.last_seen_at = utcnow() - timedelta(hours=1)
        db.commit()
    assert lab.app.state.dashboard.administrators(lab.owner)['items'] == []              # (called directly: an HTTP call would itself be fresh activity)


def test_the_host_and_infrastructure_cards_are_for_the_owner_side_only(lab):
    lab.d.create_admin('beta', 'test-only', 'reseller_admin', lab.other.id)
    beta = lab.login('beta')
    shown = {w['id'] for w in lab.http.get('/api/dashboard/preferences', headers=beta).json()['widgets']}
    assert not shown & {'server', 'radius', 'infrastructure'}
    for name in ('server', 'radius', 'infrastructure'):
        assert lab.http.get(f'/api/dashboard/widgets/{name}', headers=beta).status_code == 403


def test_login_history_shows_the_latest_sign_ins_with_isp_and_activity_and_hides_failures_from_isps(lab):
    lab.d.create_admin('beta', 'test-only', 'reseller_admin', lab.other.id)
    lab.http.post('/api/login', json={'username': 'beta', 'password': 'wrong'}, headers={'x-forwarded-for': '198.51.100.7'})
    lab.http.post('/api/login', json={'username': 'beta', 'password': 'test-only'}, headers={'x-forwarded-for': '198.51.100.9'})
    beta = lab.login('beta')
    lab.http.get('/api/dashboard/preferences', headers=beta)                                 # the sign-in is followed by activity
    r = lab.http.get('/api/dashboard/widgets/logins', headers=lab.auth).json()
    events = [(i['event'], i['username']) for i in r['items']]
    assert ('login', 'owner') in events and ('login', 'beta') in events and ('login_failed', 'beta') in events
    beta_login = next(i for i in r['items'] if i['username'] == 'beta' and i['event'] == 'login' and i['ip'] == '198.51.100.9')      # the address nginx forwards (it sets the header to the connection address, so there is one)
    assert beta_login['isp'] == 'Beta ISP'
    assert next(i for i in r['items'] if i['event'] == 'login_failed')['ip'] == '198.51.100.7'
    newest_beta = next(i for i in r['items'] if i['username'] == 'beta' and i['event'] == 'login')
    assert newest_beta['last_activity_at'] and not beta_login['last_activity_at']          # shown on the newest sign-in only
    assert [i['at'] for i in r['items']] == sorted((i['at'] for i in r['items']), reverse=True)
    inside = lab.http.get('/api/dashboard/widgets/logins', headers=beta)
    if inside.status_code == 200:
        assert {i['event'] for i in inside.json()['items']} <= {'login'} and 'owner' not in {i['username'] for i in inside.json()['items']}


def test_infrastructure_card_counts_what_is_registered_and_what_is_reachable(lab):
    ras1, ras2 = two_routers(lab)
    r = lab.http.get('/api/dashboard/widgets/infrastructure', headers=lab.auth).json()
    assert r['summary']['by_kind']['ras']['total'] == 2 and r['summary']['total'] == len(r['items'])
    assert r['summary']['up'] + r['summary']['down'] + r['summary']['unknown'] == r['summary']['total']
    assert all(i['status'] == 'unavailable' for i in r['items'] if i['kind'] == 'ras')       # never checked: unavailable, not "online"
    assert r['source'] == 'stored_monitoring_only'


def test_login_history_hides_a_proxy_address_and_shows_last_activity_only_on_the_newest_sign_in(lab):
    """Behind nginx every request looks like 127.0.0.1: that is not the administrator's address and must not be shown as one. 'Last activity' is the administrator's
    latest request, so it belongs to the newest sign-in row only (on an older row it would read as that old session still being active)."""
    for _ in range(3):
        lab.http.post('/api/login', json={'username': 'owner', 'password': 'test-only'}, headers={'x-forwarded-for': '127.0.0.1'})
    lab.http.post('/api/login', json={'username': 'owner', 'password': 'test-only'}, headers={'x-forwarded-for': '203.0.113.77'})
    rows = lab.http.get('/api/dashboard/widgets/logins', headers=lab.auth).json()['items']
    owner_rows = [r for r in rows if r['username'] == 'owner' and r['event'] == 'login']
    assert len(owner_rows) >= 4
    assert all(r['ip'] != '127.0.0.1' for r in rows)
    assert sum(1 for r in owner_rows if r['last_activity_at']) == 1 and owner_rows[0]['last_activity_at']          # the newest row, only
    assert any(r['ip'] == '203.0.113.77' for r in owner_rows)
