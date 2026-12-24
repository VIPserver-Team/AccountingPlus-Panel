"""Simple customer creation: ISP + existing group + username(pattern) + password, and nothing else. The group is the single source of policy; the preview is the
server's own answer (count, usernames, policy, price, wallet) and the batch that follows does exactly that. Synthetic data only."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import select

from ng.domain.batch import describe_expression, expand_usernames
from ng.models import Customer, Group, WalletLedger
from tests.test_batch_history import create, shop  # noqa: F401  (the fixture)
from tests.test_customer_service_overrides import Lab

FIXTURE = Path(__file__).parent / 'fixtures' / 'batch_patterns.json'
CASES = json.loads(FIXTURE.read_text())


def preview(shop, expression='ram{001-100}', mode='atomic', group=None, isp=None):
    app, owner, the_isp, other, the_group, http, auth = shop
    return http.post('/api/customers/batch/preview', headers=auth, json={'expression': expression, 'reseller_id': (isp or the_isp).id, 'group_id': (group or the_group).id, 'mode': mode})


def charges(shop):
    with shop[0].state.sessions() as db:
        return db.scalars(select(WalletLedger).where(WalletLedger.kind == 'charge')).all()


# ------------------------------------------------------------------------------------------------------------- the pattern, one rule on both sides


@pytest.mark.parametrize('case', CASES, ids=lambda c: c['expression'][:24] or 'empty')
def test_the_server_expands_every_fixture_pattern_as_specified(case):
    got = describe_expression(case['expression'])
    assert got == {'ok': case['ok'], 'error': case.get('error'), 'count': case.get('count', 0), 'first': case.get('first'), 'last': case.get('last')}
    if case['ok']:
        names = expand_usernames(case['expression'])
        assert len(names) == case['count'] and names[0] == case['first'] and names[-1] == case['last'] and len(set(names)) == len(names)
    else:
        with pytest.raises(ValueError, match=case['error']):
            expand_usernames(case['expression'])


@pytest.mark.skipif(shutil.which('node') is None, reason='node is not installed')
def test_the_form_expands_every_fixture_pattern_exactly_like_the_server():
    """The same fixture, run through the browser module (frontend/src/batchPattern.js) under node: what the form shows while you type equals what the server will do."""
    script = (f"import {{ describePattern }} from {json.dumps((Path(__file__).parent.parent / 'frontend/src/batchPattern.js').as_uri())};"
              f"import fs from 'node:fs'; const out = JSON.parse(fs.readFileSync({json.dumps(str(FIXTURE))}, 'utf8')).map((c) => describePattern(c.expression)); console.log(JSON.stringify(out));")
    done = subprocess.run(['node', '--input-type=module', '-e', script], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    for case, got in zip(CASES, json.loads(done.stdout)):
        assert got == {'ok': case['ok'], 'error': case.get('error'), 'count': case.get('count', 0), 'first': case.get('first'), 'last': case.get('last')}, case['expression']


def test_describe_endpoint_answers_without_touching_anything(shop):
    app, owner, isp, other, group, http, auth = shop
    assert http.post('/api/customers/batch/describe', headers=auth, json={'expression': 'ram{101-250}'}).json() == {'ok': True, 'error': None, 'count': 150, 'first': 'ram101', 'last': 'ram250'}
    assert http.post('/api/customers/batch/describe', headers=auth, json={'expression': 'ram{1-}'}).json()['error'] == 'range_invalid'
    assert http.post('/api/customers/batch/describe', json={'expression': 'x'}).status_code == 401
    assert not charges(shop)


# ------------------------------------------------------------------------------------------------------------- the preview


def test_ram_001_to_100_is_exactly_100_users_with_price_wallet_and_balance_after(shop):
    r = preview(shop).json()
    assert (r['count'], r['first'], r['last'], r['will_write'], r['eligible'], r['duplicate_count']) == (100, 'ram001', 'ram100', 100, 100, 0)
    assert r['usernames'][0] == 'ram001' and r['usernames'][-1] == 'ram100' and len(r['usernames']) == 100
    assert (r['unit_amount'], r['charge_total'], r['balance'], r['after'], r['currency']) == (10, 1000, 2000, 1000, 'IRT')
    assert r['ready'] is True and r['problem'] is None


def test_ram_101_to_250_is_exactly_150_users(shop):
    r = preview(shop, 'ram{101-250}').json()
    assert (r['count'], r['first'], r['last'], r['charge_total'], r['after']) == (150, 'ram101', 'ram250', 1500, 500)


def test_a_wrong_pattern_or_an_excessive_size_is_refused_before_any_operation(shop):
    for expression, code in (('ram{100-001}', 'range_invalid'), ('ram{001-100', 'range_invalid'), ('ram{1-5001}', 'batch_too_large'), ('a{1-2}b{3-4}', 'username_invalid')):
        r = preview(shop, expression)
        assert r.status_code == 400 and r.json()['detail'] == code, expression
        assert create(shop, expression, 'key-' + code + str(len(expression))).status_code == 400
    assert not charges(shop)


def test_duplicates_are_counted_and_decide_what_will_really_be_written(shop):
    app, owner, isp, other, group, http, auth = shop
    assert create(shop, 'ram{003-004}', 'seed-key-000001').status_code == 200
    atomic = preview(shop, 'ram{001-005}').json()
    assert (atomic['count'], atomic['duplicate_count'], atomic['duplicates'], atomic['eligible'], atomic['will_write'], atomic['ready']) == (5, 2, ['ram003', 'ram004'], 3, 0, False)
    assert atomic['charge_total'] == 0                                                          # "create none" charges none
    partial = preview(shop, 'ram{001-005}', mode='partial').json()
    assert (partial['eligible'], partial['will_write'], partial['charge_total'], partial['ready']) == (3, 3, 30, True)


def test_preview_and_the_batch_agree_on_count_charge_and_balance(shop):
    app, owner, isp, other, group, http, auth = shop
    assert create(shop, 'ram{003-004}', 'seed-key-000001').status_code == 200
    before = http.get('/api/wallet/accounts', headers=auth).json()['items']
    start = next(a for a in before if a['reseller_id'] == isp.id)['balance']
    r = preview(shop, 'ram{001-006}', mode='partial').json()
    made = http.post('/api/customers/batch', headers=auth | {'Idempotency-Key': 'agree-key-0001'},
                     json={'expression': 'ram{001-006}', 'reseller_id': isp.id, 'group_id': group.id, 'password': 'synthetic-only', 'mode': 'partial'}).json()
    assert made['written'] == r['will_write'] == 4 and made['duplicates'] == r['duplicates']
    end = next(a for a in http.get('/api/wallet/accounts', headers=auth).json()['items'] if a['reseller_id'] == isp.id)['balance']
    assert start - end == r['charge_total'] == 40 and end == r['after']
    names = {x['username'] for x in made['items']}
    assert names == set(r['usernames']) - set(r['duplicates'])                                  # exactly the usernames the preview listed


def test_not_enough_money_is_said_in_the_preview_and_the_batch_does_nothing(shop):
    r = preview(shop, 'ram{001-300}').json()                                                      # 3000 > 2000
    assert (r['count'], r['charge_total'], r['after'], r['ready'], r['problem']) == (300, 3000, -1000, False, 'insufficient_funds')
    assert create(shop, 'ram{001-300}', 'poor-key-00001').status_code == 400
    assert not charges(shop)


def test_a_retried_batch_creates_and_charges_once(shop):
    app, owner, isp, other, group, http, auth = shop
    first = create(shop, 'ram{001-010}', 'once-key-000001').json()
    again = create(shop, 'ram{001-010}', 'once-key-000001').json()
    assert first['written'] == 10 and again['replayed'] and again['batch_id'] == first['batch_id']
    assert len(charges(shop)) == 1 and charges(shop)[0].delta == -100


# ------------------------------------------------------------------------------------------------------------- the group is the only source of policy


def test_every_created_customer_inherits_validity_quota_sessions_and_services_from_the_group(shop):
    app, owner, isp, other, group, http, auth = shop
    r = preview(shop, 'ram{001-003}').json()
    assert r['policy']['validity'] == {'relative_seconds': 30 * 86400, 'days': 30, 'expires_at': None, 'kind': 'relative'}
    assert r['policy']['quota']['bytes'] == 1024 ** 3 and r['policy']['session_cap'] == 2 and r['policy']['services'] == ['classic_vpn']
    assert create(shop, 'ram{001-003}', 'inherit-key-0001').status_code == 200
    with app.state.sessions() as db:
        for row in db.scalars(select(Customer).where(Customer.username.like('ram00%'))).all():
            assert row.relative_seconds == 30 * 86400                                              # the group's own value, copied from the group
            assert (row.quota_mode, row.traffic_quota_bytes, row.session_cap_override, row.services, row.service_overrides) == (None, None, None, None, None)
            assert row.status == 'active' and row.group_id == group.id


def test_no_validity_is_invented_when_the_group_has_none(shop):
    app, owner, isp, other, group, http, auth = shop
    with app.state.sessions() as db:
        db.get(Group, group.id).relative_seconds = None
        db.commit()
    r = preview(shop, 'free{1-2}').json()
    assert r['policy']['validity'] == {'relative_seconds': None, 'days': None, 'expires_at': None, 'kind': 'none'}        # not one day, not thirty
    assert create(shop, 'free{1-2}', 'novalidity-key01').status_code == 200
    with app.state.sessions() as db:
        assert db.scalar(select(Customer).where(Customer.username == 'free1')).relative_seconds is None


def test_the_normal_form_sends_no_policy_fields_and_the_bulk_form_has_none():
    """The form's request is only expression, ISP, group, password (+ optional comment/credential delivery/duplicate mode); reading the source keeps that true."""
    source = (Path(__file__).parent.parent / 'frontend/src/views/Customers.vue').read_text()
    body = source[source.index('async function runBatch()'):source.index('function printSheet()')]
    for forbidden in ('relative_seconds', 'traffic_quota_bytes', 'quota_mode', 'services', 'session_cap', 'status:'):
        assert forbidden not in body, forbidden
    template = source[source.index('<!-- ================= bulk create'):source.index('<!-- imported pilot activation -->')]
    for forbidden in ('cu_validityDays', 'batch.quota', 'batch.status', 'batch.services', 'batch.relative_days'):
        assert forbidden not in template, forbidden


def test_the_administrator_creates_with_a_group_the_isp_does_not_list_and_an_unknown_group_is_still_refused(shop):
    """BUG-009 (Owner, 2026-12-13): the Administrator and GOD create customers for any ISP with any existing group (preview, single and batch)."""
    app, owner, isp, other, group, http, auth = shop
    foreign = app.state.directory.create_group(owner, other.id, 'Private to the other ISP', 1, ['sstp'])
    assert preview(shop, 'x{1-2}', group=foreign).status_code == 200
    assert http.get('/api/customers/create/preview', headers=auth, params={'reseller_id': isp.id, 'group_id': foreign.id}).status_code == 200
    one = http.post('/api/customers', headers=auth | {'Idempotency-Key': 'foreign-one-001'}, json={'reseller_id': isp.id, 'group_id': foreign.id, 'username': 'solo', 'password': 'synthetic-only'})
    assert one.status_code == 200
    with app.state.sessions() as db:
        db.delete(db.scalar(select(Customer).where(Customer.username == 'solo')))         # so the unknown-group check below starts from no 'solo'
        db.commit()
    unknown = http.post('/api/customers', headers=auth | {'Idempotency-Key': 'unknown-grp-001'}, json={'reseller_id': isp.id, 'group_id': 'no-such-group', 'username': 'solo', 'password': 'synthetic-only'})
    assert unknown.status_code in {400, 403, 404}
    with app.state.sessions() as db:
        assert db.scalar(select(Customer).where(Customer.username == 'solo')) is None


def test_the_single_customer_preview_and_creation_use_the_same_resolver_and_price(shop):
    app, owner, isp, other, group, http, auth = shop
    one = http.get('/api/customers/create/preview', headers=auth, params={'reseller_id': isp.id, 'group_id': group.id}).json()
    batch = preview(shop, 'solo{1-1}').json()
    for key in ('policy', 'unit_amount', 'charge_total', 'balance', 'after', 'currency'):
        assert one[key] == batch[key], key
    made = http.post('/api/customers', headers=auth | {'Idempotency-Key': 'single-key-0001'}, json={'reseller_id': isp.id, 'group_id': group.id, 'username': 'solo', 'password': 'synthetic-only'})
    assert made.status_code == 200, made.text
    assert charges(shop)[-1].delta == -one['charge_total']
    with app.state.sessions() as db:
        row = db.scalar(select(Customer).where(Customer.username == 'solo'))
        assert row.relative_seconds == 30 * 86400 and row.session_cap_override is None and row.service_overrides is None


# ------------------------------------------------------------------------------------------------------------- services: group policy AND the ISP's own ceiling


def test_the_preview_never_promises_a_service_the_creating_isp_cannot_use():
    """The deployed `protocol_excluded` bug, reproduced with the production shape: a shared group that offers Classic + Proxy + WireGuard, and an ISP whose OWN ceiling
    is Classic only. Neither create preview may promise WireGuard or Proxy to that ISP (and both say the same thing); an ISP that is allowed all three gets all three."""
    lab = Lab()
    one = lab.http.get('/api/customers/create/preview', headers=lab.auth, params={'reseller_id': lab.classic_isp.id, 'group_id': lab.vip.id})
    assert one.status_code == 200, one.text
    families = {f['id']: f for f in one.json()['policy']['families']}
    assert one.json()['policy']['services'] == ['classic_vpn']
    assert families['classic_vpn']['entitled'] is True
    assert families['wireguard']['entitled'] is False and families['wireguard']['blocker'] == 'isp_not_authorized'
    assert families['proxy']['entitled'] is False
    bulk = lab.http.post('/api/customers/batch/preview', headers=lab.auth, json={'expression': 'v{1-2}', 'reseller_id': lab.classic_isp.id, 'group_id': lab.vip.id})
    assert bulk.status_code == 200 and bulk.json()['policy']['services'] == ['classic_vpn']
    full = lab.http.get('/api/customers/create/preview', headers=lab.auth, params={'reseller_id': lab.full_isp.id, 'group_id': lab.vip.id}).json()
    assert set(full['policy']['services']) == {'classic_vpn', 'proxy', 'wireguard'}
    # the regression itself: creating in the Classic-only ISP does not try (and fail) to provision WireGuard
    made = lab.customer('ramin33', lab.classic_isp, lab.vip)
    assert lab.services(made)['wireguard']['state'] == 'not_authorized' and lab.peers(made) == []


def test_per_customer_overrides_still_work_after_a_simple_creation(shop):
    app, owner, isp, other, group, http, auth = shop
    assert create(shop, 'ov{1-2}', 'override-key-001').status_code == 200
    with app.state.sessions() as db:
        who = db.scalar(select(Customer).where(Customer.username == 'ov1'))
    view = http.get(f'/api/business/customers/{who.id}/entitlements', headers=auth)
    assert view.status_code == 200
    entitlements = {r["id"]: r for r in view.json()["services"]}
    assert set(entitlements) == {"classic_vpn", "proxy", "wireguard", "ssh"}
    assert entitlements["ssh"]["entitled"] is False
    changed = http.post(f'/api/business/customers/{who.id}/entitlements', headers=auth, json={'changes': {'classic_vpn': 'disabled'}})
    assert changed.status_code == 200
    with app.state.sessions() as db:
        assert json.loads(db.get(Customer, who.id).service_overrides) == {'classic_vpn': 'disabled'}
        assert db.scalar(select(Customer).where(Customer.username == 'ov2')).service_overrides is None          # the neighbour is untouched
