"""Isolated RouterOS-shaped simulation; no live qualification or DNS/network writes."""
import json
from datetime import timedelta

import pytest
from sqlalchemy import select, text

from ng.models import Customer, WgGroup, WgMember, WgPeer, WgPlacement, WgServer
from ng.timeutil import utcnow
from ng.wireguard.keys import generate_keypair, public_from_private
from tests.test_wireguard import client, server_of, approve


@pytest.fixture
def w():
    http, auth, routers = client()
    def post(path, body=None):
        return http.post('/api/wireguard' + path, headers=auth, json=body or {})
    def group(name='a', servers=None, **extra):
        r = post('/groups', {'name': name, 'server_ids': servers or [], 'endpoint_domain': name + '.example.test', **extra})
        assert r.status_code == 200, r.text
        return r.json()
    return http, auth, routers, post, group


def node(w, name):
    http, auth, *_ = w
    return server_of(http, auth, name, '203.0.113.' + str(len(w[2]) + 10))


def authorized(w, server, gid):
    http, auth, _, post, _ = w
    approve(http, auth, server)
    assert post(f'/groups/{gid}/members/{server["id"]}/approve-routing', {'approve_owned_host_routes': True}).status_code == 200


def customer(w, username='alice'):
    http, auth, *_ = w
    r = http.post('/api/resellers', headers=auth, json={'name': username, 'allowed_protocols': ['wireguard'], 'max_session_cap': 2}).json()['id']
    g = http.post('/api/groups', headers=auth, json={'name': username, 'reseller_id': r, 'protocols': ['wireguard'], 'session_cap': 1}).json()['id']
    return http.post('/api/customers', headers=auth, json={'username': username, 'password': 'test-only-password', 'reseller_id': r, 'group_id': g}).json()


def test_four_slash18_pools_reserve_once_and_report_exhaustion(w):
    http, auth, _, post, group = w
    expected = ['10.200.0.0/18', '10.200.64.0/18', '10.200.128.0/18', '10.200.192.0/18']
    assert [group(str(i))['subnet'] for i in range(4)] == expected
    assert post('/groups', {'name': 'exhausted'}).json()['detail'] == 'pool_exhausted'
    assert post('/groups', {'name': 'overlap', 'subnet': expected[0]}).json()['detail'] == 'overlapping_group_pools'
    assert post('/groups', {'name': 'wrong', 'subnet': '10.200.0.0/24'}).json()['detail'] == 'group_pool_must_be_10_200_slash18'
    pools = http.get('/api/wireguard/groups', headers=auth).json()['items']
    assert all(p['pool']['usable_client_addresses'] == 16381 for p in pools)
    assert len({p['public_key'] for p in pools}) == 4


def test_shared_identity_same_peer_address_host_routes_and_idempotent_one_click(w):
    http, auth, routers, post, group = w
    one, two = node(w, 'one'), node(w, 'two')
    g = group(servers=[one['id'], two['id']])
    c = customer(w)
    peer = post('/peers', {'group_id': g['id'], 'name': 'alice', 'customer_id': c['id']}).json()
    assert all(not r.interfaces for r in routers.values())
    for server in [one, two]:
        authorized(w, server, g['id'])
        result = post(f'/groups/{g["id"]}/members/{server["id"]}/configure').json()
        assert result['ok'] is True, result
        assert post(f'/groups/{g["id"]}/members/{server["id"]}/configure').json()['ok'] is True
        router = routers[server['id']]
        assert len(router.interfaces) == len(router.addresses) == len(router.peers) == len(router.routes) == 1
        assert router.interfaces[0]['public-key'] == g['public_key']
        assert router.addresses[0]['address'] == '10.200.0.1/32'  # No duplicated connected /18 prefix.
        assert router.peers[0]['allowed-address'] == peer['tunnel_address'] + '/32'
        assert router.routes[0]['dst-address'] == peer['tunnel_address'] + '/32'
    again = post('/peers', {'group_id': g['id'], 'name': 'retry', 'customer_id': c['id']}).json()
    assert again['id'] == peer['id'] and again['public_key'] == peer['public_key']
    conf = http.get(f'/api/wireguard/peers/{peer["id"]}/config', headers=auth).json()
    assert len(conf['profiles']) == 1 and 'Endpoint = a.example.test:51820' in conf['config']
    assert conf['automatic_failover'] is False
    with http.app.state.sessions() as db:
        saved = db.get(WgGroup, g['id'])
        assert public_from_private(http.app.state.wireguard.secrets.get(saved.private_ref).decode()) == g['public_key']
        assert len(list(db.scalars(select(Customer)).all())) == 1


def test_routing_has_separate_explicit_authorization_and_no_write_on_collision(w):
    _, auth, routers, post, group = w
    one = node(w, 'one')
    g = group(servers=[one['id']])
    post('/servers/' + one['id'] + '/approve-writes', {'scope': 'WireGuard interface and peers', 'confirm_name': one['name']})
    assert post(f'/groups/{g["id"]}/members/{one["id"]}/configure').json()['error'] == 'routing_not_approved'
    router = routers[one['id']]
    assert not router.interfaces
    assert post(f'/groups/{g["id"]}/members/{one["id"]}/approve-routing', {}).status_code == 400
    authorized(w, one, g['id'])
    router.routes.append({'dst-address': '10.200.0.0/16', 'gateway': 'gre-existing'})
    assert post(f'/groups/{g["id"]}/members/{one["id"]}/configure').json()['error'] == 'route_pool_overlap'
    assert not router.interfaces


def test_node_addition_replacement_and_endpoint_change_preserve_delivery_identity(w):
    http, auth, routers, post, group = w
    one = node(w, 'one')
    g = group(servers=[one['id']])
    authorized(w, one, g['id'])
    c = customer(w)
    peer = post('/peers', {'group_id': g['id'], 'name': 'phone', 'customer_id': c['id']}).json()
    issue = lambda: http.post(f'/api/customers/{c["id"]}/delivery/subscription', headers=auth, json={}).json()['path']
    path = issue()
    baseline = http.get(path + '/manifest').json()['wireguard'][0]['config']
    two = node(w, 'two')
    assert post(f'/groups/{g["id"]}/members', {'server_id': two['id']}).status_code == 200
    authorized(w, two, g['id'])
    assert post(f'/groups/{g["id"]}/members/{two["id"]}/configure').json()['ok']
    assert routers[two['id']].peers[0]['public-key'] == peer['public_key']
    three = node(w, 'three')
    assert post(f'/groups/{g["id"]}/replace-server', {'old_server_id': one['id'], 'new_server_id': three['id']}).status_code == 200
    assert post(f'/groups/{g["id"]}/members/{three["id"]}/cutover').status_code == 400
    authorized(w, three, g['id'])
    assert post(f'/groups/{g["id"]}/members/{three["id"]}/configure').json()['ok']
    assert post(f'/groups/{g["id"]}/members/{three["id"]}/cutover').json()['ok']
    assert not routers[one['id']].peers and not routers[one['id']].routes  # Explicit cutover removed only old replicas.
    assert post(f'/servers/{three["id"]}', {'endpoint': '203.0.113.99'}).status_code == 200
    assert issue() == path
    assert http.get(path + '/manifest').json()['wireguard'][0]['config'] == baseline
    download = path + f'/wireguard/{peer["id"]}.conf'
    assert http.get(download).text == baseline
    assert http.get(download).headers['cache-control'] == 'no-store'
    http.post(f'/api/customers/{c["id"]}/delivery/subscription/revoke', headers=auth)
    assert http.get(download).status_code == 404


def test_release_waits_for_all_recorded_replicas_before_address_reuse(w):
    http, auth, routers, post, group = w
    one, two = node(w, 'one'), node(w, 'two')
    g = group(servers=[one['id'], two['id']])
    for n in [one, two]: authorized(w, n, g['id'])
    peer = post('/peers', {'group_id': g['id'], 'name': 'release-me'}).json()
    post(f'/groups/{g["id"]}/members/{two["id"]}/detach')
    original = http.app.state.wireguard.router_for
    class Down:
        def read(self): raise ValueError('router_unreachable')
    http.app.state.wireguard.router_for = lambda s: Down() if s.id == two['id'] else original(s)
    assert post(f'/peers/{peer["id"]}/remove').status_code == 400
    other = post('/peers', {'group_id': g['id'], 'name': 'other'}).json()
    assert other['tunnel_address'] != peer['tunnel_address']
    http.app.state.wireguard.router_for = original
    assert post(f'/peers/{peer["id"]}/remove').json()['ok']
    new = post('/peers', {'group_id': g['id'], 'name': 'new'}).json()
    assert new['tunnel_address'] == peer['tunnel_address']
    assert not any(r.get('comment') == peer['marker'] for r in routers[two['id']].peers + routers[two['id']].routes)


def test_resource_drift_and_expiry_prevent_ready_delivery(w):
    http, auth, routers, post, group = w
    one = node(w, 'one'); g = group(servers=[one['id']]); authorized(w, one, g['id'])
    c = customer(w)
    peer = post('/peers', {'group_id': g['id'], 'name': 'phone', 'customer_id': c['id']}).json()
    path = http.post(f'/api/customers/{c["id"]}/delivery/subscription', headers=auth, json={}).json()['path']
    assert http.get(path + '/manifest').status_code == 200
    routers[one['id']].routes.clear()
    observed = post('/servers/' + one['id'] + '/observe').json()
    assert observed['drift'] and observed['resource_drift']
    assert http.get(path + '/manifest').status_code == 404
    assert post(f'/groups/{g["id"]}/members/{one["id"]}/configure').json()['ok']
    post('/peers/' + peer['id'], {'expires_at': (utcnow() - timedelta(seconds=1)).isoformat()})
    assert http.get(path + '/manifest').status_code == 404


def test_a_connection_test_does_not_withdraw_a_node_that_was_verified_in_agreement(w):
    """Delivery needs the node `ready`, which only a sync or an observation can say. A connectivity test says nothing about drift, so it
    must keep that verdict (a phone showed "config not ready" after someone pressed Test); it still reports an unreachable node."""
    http, auth, routers, post, group = w
    one = node(w, 'one'); g = group(servers=[one['id']]); authorized(w, one, g['id'])
    c = customer(w)
    post('/peers', {'group_id': g['id'], 'name': 'phone', 'customer_id': c['id']})
    path = http.post(f'/api/customers/{c["id"]}/delivery/subscription', headers=auth, json={}).json()['path']
    def status():
        return next(s for s in http.get('/api/wireguard/servers', headers=auth).json()['items'] if s['id'] == one['id'])['status']
    assert status() == 'ready' and http.get(path + '/manifest').status_code == 200
    assert post(f'/servers/{one["id"]}/test').json()['ok'] is True
    assert status() == 'ready' and http.get(path + '/manifest').status_code == 200
    routers[one['id']].routes.clear()                                                    # real drift is still found by an observation
    assert post('/servers/' + one['id'] + '/observe').json()['resource_drift']
    assert status() == 'needs_sync' and http.get(path + '/manifest').status_code == 404
    assert post(f'/servers/{one["id"]}/test').json()['ok'] is True
    assert status() == 'needs_sync'                                                      # and a test does not clear it either


def test_legacy_pools_are_not_renumbered_and_new_groups_cannot_overlap_them(w):
    http, auth, _, post, group = w
    from tests.wireguard_fakes import legacy_group
    old = legacy_group(http, {'name': 'historical', 'subnet': '10.200.1.0/24', 'server_ids': []})
    peer = post('/peers', {'group_id': old['id'], 'name': 'existing'}).json()
    new = group()
    assert new['subnet'] == '10.200.64.0/18'
    assert http.get('/api/wireguard/peers', headers=auth).json()['items'][0]['tunnel_address'] == '10.200.1.2'
    assert peer['tunnel_address'] == '10.200.1.2'


def test_legacy_dns_verdicts_never_claim_udp_failover(w):
    http, _, _, _, group = w
    one = node(w, 'one'); g = group(servers=[one['id']])
    import socket
    # Use the authenticated Admin ORM object, not a token response.
    with http.app.state.sessions() as db:
        from ng.models import Admin
        owner = db.scalar(select(Admin).where(Admin.username == 'owner'))
    resolve = lambda *args: [(socket.AF_INET, socket.SOCK_DGRAM, 17, '', ('203.0.113.10', 0))]
    result = http.app.state.wireguard.check_dns(owner, g['id'], resolver=resolve)
    assert result['status'] == 'MATCHED' and result['dns_write_occurred'] is False
    assert result['udp_reachability'] == 'not_verified' and result['automatic_failover'] is False


def test_x25519_keys_are_generated_in_process():
    private, public = generate_keypair()
    assert public_from_private(private) == public
    with pytest.raises(ValueError, match='invalid_group_private_key'):
        public_from_private('not-a-key')


def test_connection_pins_host_identity_and_never_returns_credentials(w):
    http, _, _, post, _ = w
    server = node(w, 'one')
    secret = 'password-for-fake-router'
    http.app.state.wireguard.scanner = lambda host, port: [{'fp': 'SHA256:test', 'type': 'ssh-ed25519', 'key': 'AAAA'}]
    calls = []
    class Runner:
        def __init__(self, **kw): calls.append(kw)
        def raw(self, command, timeout, stdin): return 0, 'fake-router\n7.25\n', ''
    http.app.state.wireguard.runner_factory = Runner
    body = {'host': '203.0.113.10', 'user': 'admin', 'secret': secret}
    assert post('/connection/probe', body).json()['status'] == 'HOST_KEY_REVIEW' and not calls
    assert post('/connection/probe', {**body, 'host_fp': 'SHA256:wrong'}).json()['status'] == 'HOST_KEY_CHANGED' and not calls
    result = post('/servers/' + server['id'] + '/connection', {**body, 'host_fp': 'SHA256:test'}).json()
    assert result['status'] == 'CONNECTED' and result['credential_saved'] is True
    assert secret not in json.dumps(result)
    assert calls[0]['host_key'] == '203.0.113.10 ssh-ed25519 AAAA'


def test_partial_write_never_releases_an_address_without_verified_cleanup(w):
    http, _, routers, post, group = w
    one = node(w, 'one'); g = group(servers=[one['id']]); authorized(w, one, g['id'])
    router = routers[one['id']]
    real = router.ensure_peer
    def interrupted(spec):
        real(spec)
        raise ValueError('lost_after_write')
    router.ensure_peer = interrupted
    peer = post('/peers', {'group_id': g['id'], 'name': 'uncertain'}).json()
    assert router.peers
    assert peer['sync']['servers'][0]['ok'] is False
    post('/servers/' + one['id'] + '/revoke-writes')
    assert post('/peers/' + peer['id'] + '/remove').json()['detail'] == 'write_not_approved'
    assert post('/peers', {'group_id': g['id'], 'name': 'other'}).json()['tunnel_address'] != peer['tunnel_address']


def test_configuration_qr_is_a_local_png_and_preserves_customer_counters(w):
    import base64
    http, auth, _, post, group = w
    one = node(w, 'one'); g = group(servers=[one['id']]); authorized(w, one, g['id'])
    c = customer(w)
    peer = post('/peers', {'group_id': g['id'], 'name': 'qr', 'customer_id': c['id']}).json()
    with http.app.state.sessions() as db:
        before = db.get(Customer, c['id'])
        counters = (before.bytes_in, before.bytes_out)
    config = http.get('/api/wireguard/peers/' + peer['id'] + '/config', headers=auth).json()
    assert base64.b64decode(config['qr_png_base64']).startswith(b'\x89PNG\r\n\x1a\n')
    with http.app.state.sessions() as db:
        after = db.get(Customer, c['id'])
        assert (after.bytes_in, after.bytes_out) == counters


def test_scoped_administrators_cannot_read_other_customers_wireguard_keys(w):
    http, auth, _, post, group = w
    c = customer(w)
    with http.app.state.sessions() as db:
        from ng.models import Admin
        owner = db.scalar(select(Admin).where(Admin.username == 'owner'))
        reseller_id = db.get(Customer, c['id']).reseller_id
    http.app.state.directory.save_admin(owner, 'shop', 'shop-password', 'reseller_admin', reseller_id=reseller_id,
                                       grants=[('wireguard.read', ''), ('wireguard.write', '')])
    token = http.post('/api/login', json={'username': 'shop', 'password': 'shop-password'}).json()['token']
    headers = {'Authorization': 'Bearer ' + token}
    for path in ['servers','groups','peers']:
        assert http.get('/api/wireguard/' + path, headers=headers).status_code == 403


def test_stored_ssh_adapter_uses_original_session_with_exact_pinned_key(monkeypatch):
    import paramiko
    from ng.wireguard.ssh_credentials import RouterCredentialRunner
    key = paramiko.RSAKey.generate(1024)
    events = []
    class Client:
        def __init__(self): self.hostkeys = paramiko.HostKeys()
        def get_host_keys(self): return self.hostkeys
        def set_missing_host_key_policy(self, policy): assert isinstance(policy, paramiko.RejectPolicy)
        def connect(self, **kw):
            assert self.hostkeys.check('[router.example]:2222', key)
            assert kw['password'] == 'test-password' and kw['allow_agent'] is False
            events.append('connected')
        def close(self): events.append('closed')
    class Session:
        def __init__(self, client, fingerprint): pass
        def run(self, script, timeout):
            assert script == ':put "test"'
            return 'test'
        def close(self): events.append('session-closed')
    monkeypatch.setattr(paramiko, 'SSHClient', Client)
    monkeypatch.setattr('ng.wireguard.ssh_credentials.RouterOSSession', Session)
    runner = RouterCredentialRunner(host='router.example', port=2222, user='admin', auth_kind='password',
                                   secret='test-password', host_key='[router.example]:2222 ssh-rsa ' + key.get_base64())
    assert runner.raw('', 5, ':put "test"') == (0, 'test', '')
    assert events == ['connected', 'session-closed']


def test_database_reservations_serialize_concurrent_group_and_customer_requests(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from fastapi.testclient import TestClient
    from ng.api.app import create_app
    from ng.models import Admin
    app = create_app('sqlite:///' + str(tmp_path / 'concurrent.sqlite'), 'test-radius-token')
    app.state.directory.create_admin('owner', 'test-owner-password', 'owner')
    with app.state.sessions() as db:
        owner = db.scalar(select(Admin).where(Admin.username == 'owner'))
    service = app.state.wireguard
    with ThreadPoolExecutor(max_workers=4) as pool:
        groups = list(pool.map(lambda i: service.add_group(owner, 'g' + str(i), None, 51820, [], 'g' + str(i) + '.example.test'), range(4)))
    assert len({g['subnet'] for g in groups}) == 4
    http = TestClient(app)
    auth = {'Authorization': 'Bearer ' + http.post('/api/login', json={'username': 'owner', 'password': 'test-owner-password'}).json()['token']}
    r = http.post('/api/resellers', headers=auth, json={'name':'isp','max_session_cap':2,'allowed_protocols':['wireguard']}).json()['id']
    g = http.post('/api/groups', headers=auth, json={'name':'customers','reseller_id':r,'session_cap':1,'protocols':['wireguard']}).json()['id']
    cid = http.post('/api/customers', headers=auth, json={'username':'same','password':'test-customer','reseller_id':r,'group_id':g}).json()['id']
    with ThreadPoolExecutor(max_workers=4) as pool:
        peers = list(pool.map(lambda i: service.add_peer(owner, groups[0]['id'], 'same', cid, None), range(4)))
    assert len({p['id'] for p in peers}) == len({p['tunnel_address'] for p in peers}) == 1
    with app.state.sessions() as db:
        assert len(list(db.scalars(select(WgPeer)).all())) == 1


def test_scheduler_converges_only_the_selected_peer_on_the_selected_router(w):
    from copy import deepcopy
    http, auth, routers, post, group = w
    one, two = node(w, "one"), node(w, "two")
    g = group(servers=[one["id"], two["id"]])
    for server in (one, two):
        authorized(w, server, g["id"])
    other_peer = post("/peers", {"group_id": g["id"], "name": "leave-alone"}).json()
    with http.app.state.sessions() as db:
        for ident in (one["id"], two["id"]):
            db.get(WgServer, ident).transport = "api"
        db.commit()
    peer = post("/peers", {"group_id": g["id"], "name": "expires", "scoped_router_id": one["id"]}).json()
    assert [row["server_id"] for row in peer["placements"]] == [one["id"]]
    assert peer["sync"]["deferred"]
    post("/peers/" + peer["id"], {"expires_at": (utcnow() - timedelta(seconds=1)).isoformat()})
    scope = {"router_ids": [one["id"]], "peer_ids": [peer["id"]]}
    path = "/api/ops/jobs/wireguard_reconcile"
    assert http.post(path, headers=auth, json={"scope": scope, "enabled": True}).status_code == 200
    live = routers[one["id"]]
    other = deepcopy(routers[two["id"]].read())
    local_unselected = deepcopy(live.read())
    service = http.app.state.ops
    assert live.read() == local_unselected                                        # nothing happened before the job ran (no switch to turn on first)
    assert "wireguard_reconcile" in service.tick() or service.run_job("wireguard_reconcile")["status"] == "ok"
    assert routers[two["id"]].read() == other
    assert live.interfaces == local_unselected["interfaces"]
    matches = {row["comment"]: row for row in live.peers}
    assert matches["acctplus-wg:" + peer["id"]]["disabled"] == "true"
    assert matches["acctplus-wg:" + other_peer["id"]] in local_unselected["peers"]


def test_enrolled_management_target_cannot_be_overwritten_and_forget_old_replicas(w):
    _, _, _, post, group = w
    one = node(w, 'one'); g = group(servers=[one['id']])
    result = post('/servers/' + one['id'], {'ssh_target': 'replacement.example'})
    assert result.json()['detail'] == 'management_target_change_requires_replacement'
    assert post('/servers/' + one['id'], {'endpoint': '203.0.113.99'}).status_code == 200


def test_inventory_grants_do_not_export_group_or_customer_private_keys(w):
    http, auth, _, post, group = w
    one = node(w, 'one'); g = group(servers=[one['id']]); authorized(w, one, g['id'])
    peer = post('/peers', {'group_id': g['id'], 'name': 'private'}).json()
    owner = http.app.state.directory.actor(auth['Authorization'][7:])
    http.app.state.directory.save_admin(owner, 'wg-reader', 'reader-test-password', 'operator',
                                       grants=[('wireguard.read', ''), ('wireguard.write', '')])
    token = http.post('/api/login', json={'username':'wg-reader','password':'reader-test-password'}).json()['token']
    headers = {'Authorization':'Bearer ' + token}
    assert http.get('/api/wireguard/servers', headers=headers).status_code == 200
    assert http.get('/api/wireguard/peers/' + peer['id'] + '/config', headers=headers).status_code == 403
    assert http.post('/api/wireguard/servers/' + one['id'] + '/commands', headers=headers).status_code == 403


def test_qr_uses_the_library_and_falls_back_to_qrencode_when_it_is_not_installed(monkeypatch):
    import base64
    import builtins
    import shutil
    from ng.wireguard import service
    assert base64.b64decode(service._qr("[Interface]\nPrivateKey = x"))[:4] == b"\x89PNG"
    real = builtins.__import__

    def blocked(name, *args, **kwargs):
        if name.split(".")[0] == "qrcode":
            raise ImportError(name)
        return real(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", blocked)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    assert service._qr("x") is None                      # neither the library nor the binary: no QR, the text config is still delivered


def test_an_observation_merges_the_peers_traffic_into_the_customers_shared_usage_once(w):
    """The router reports cumulative rx / tx. Each observation adds only the difference to the customer, a repeated reading adds nothing, and a counter that went backwards (router restart) is new traffic."""
    http, auth, routers, post, group = w
    one = node(w, 'one'); g = group(servers=[one['id']]); authorized(w, one, g['id'])
    c = customer(w)
    peer = post('/peers', {'group_id': g['id'], 'name': 'phone', 'customer_id': c['id']}).json()
    row = next(r for r in routers[one['id']].peers if r.get('comment') == peer['marker'])
    def usage():
        with http.app.state.sessions() as db:
            item = db.get(Customer, c['id'])
            return item.bytes_in, item.bytes_out
    start = usage()
    row.update({'rx': '1000', 'tx': '2000'})
    assert post('/servers/' + one['id'] + '/observe').status_code == 200
    assert usage() == (start[0] + 1000, start[1] + 2000)
    assert post('/servers/' + one['id'] + '/observe').status_code == 200                  # the same reading again: nothing added
    assert usage() == (start[0] + 1000, start[1] + 2000)
    row.update({'rx': '1500', 'tx': '2000'})
    post('/servers/' + one['id'] + '/observe')
    assert usage() == (start[0] + 1500, start[1] + 2000)
    row.update({'rx': '100', 'tx': '50'})                                                  # the router restarted: its counters started again
    post('/servers/' + one['id'] + '/observe')
    assert usage() == (start[0] + 1600, start[1] + 2050)
    with http.app.state.sessions() as db:
        placement = db.scalar(select(WgPlacement).where(WgPlacement.peer_id == peer['id']))
        assert (placement.counted_rx, placement.counted_tx) == (100, 50) and placement.actual_state == 'enabled'
