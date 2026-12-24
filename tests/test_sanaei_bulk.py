"""BUG-004: canonical identities, selected protocols, durable progress and scoped retries; fake 3x-ui only."""
import json
import base64
from collections import Counter

import pytest
from sqlalchemy import delete, select
from ng.models import Customer, Group, Reseller, RasAssignment, CustomerBulkJob, CustomerBulkItem
from tests.test_panel_management import PanelWorld
from ng.ras.sanaei import LINK_SCHEMES

@pytest.fixture
def world():
    w=PanelWorld()
    w.app.state.sanaei_bulk.inline=True
    with w.app.state.sessions() as db:
        db.execute(delete(RasAssignment))
        db.get(Group,w.group_id).protocols=json.dumps(['vless','vmess','trojan','shadowsocks'])
        db.get(Reseller,w.reseller_id).allowed_protocols=json.dumps(['vless','vmess','trojan','shadowsocks'])
        db.commit()
    calls=Counter();base=w.panel.__call__
    def transport(method,path,**kwargs):
        calls[path]+=1
        if path.startswith('/panel/api/clients/links/'):
            return 200,{'success':True,'obj':['vmess://'+base64.b64encode(json.dumps({'add':'panel.example.test','port':'20000','id':'synthetic'}).encode()).decode() if name=='vmess' else scheme+'uuid@panel.example.test:20000' for name,scheme in LINK_SCHEMES.items()]},''
        return base(method,path,**kwargs)
    w.app.state.ras.transport_for=lambda endpoint:transport
    for n,protocol in enumerate(['vless','vmess','trojan','shadowsocks'],1):
        w.panel.inbounds.append({'id':n,'remark':'ap-'+protocol,'protocol':protocol,'port':20000+n,'enable':True,'settings':'{"clients":[]}',
            'streamSettings':'{"network":"tcp","security":"none"}'})
    w.calls=calls
    return w

def start(w,target_type='customer',target_id=None,key='synthetic-key-00001',protocols=None):
    target={'target_type':target_type,'target_id':target_id or w.customer['id'],'protocols':protocols or ['vless','vmess']}
    preview=w.post('/api/sanaei/panels/'+w.endpoint+'/proxy/preview',target)
    assert preview.status_code==200,preview.text
    return w.post('/api/sanaei/panels/'+w.endpoint+'/proxy',{**target,'idempotency_key':key,'preview_fingerprint':preview.json()['fingerprint']})

def test_single_multiple_protocols_preserve_one_client_and_retry_is_idempotent(world):
    w=world
    response=start(w);assert response.status_code==200,response.text
    result=response.json();assert result['status']=='completed' and result['succeeded']==1,result
    with w.app.state.sessions() as db:
        rows=db.scalars(select(RasAssignment)).all();assert len(rows)==2
        identities={r.protocol:(r.id,r.subscription_ref) for r in rows}
        assert db.query(Customer).count()==1
    assert len(w.panel.clients)==1
    client=json.loads(json.dumps(w.panel.clients['alice']))
    assert w.calls['/login']==1 and w.calls['/panel/api/inbounds/list']==1
    assert w.calls['/panel/api/clients/traffic/alice']==1
    assert start(w).json()['id']==result['id']
    repeated=start(w,key='synthetic-key-00002').json();assert repeated['skipped']==1 and repeated['failed']==0,repeated
    assert w.panel.clients['alice']==client
    with w.app.state.sessions() as db:
        assert {r.protocol:(r.id,r.subscription_ref) for r in db.scalars(select(RasAssignment)).all()}==identities


def test_group_snapshot_skips_disabled_preserves_customers_and_reports_failures(world):
    w=world
    extra=w.post('/api/customers',{'reseller_id':w.reseller_id,'group_id':w.group_id,'username':'bob','password':'test-only-password'}).json()
    with w.app.state.sessions() as db:
        db.get(Customer,extra['id']).status='disabled';db.commit()
    preview=w.post('/api/sanaei/panels/'+w.endpoint+'/proxy/preview',{'target_type':'group','target_id':w.group_id,'protocols':['vless']})
    assert preview.json()['total']==2 and preview.json()['eligible']==1,preview.text
    out=start(w,'group',w.group_id).json();assert out['done']==2 and out['skipped']==1 and out['failed']==0,out
    assert 'bob' not in w.panel.clients
    assert len(w.panel.clients)==1


def test_failed_items_only_retry_and_forbidden_operator(world):
    w=world
    w.panel.down=True
    bad=start(w).json();assert bad['failed']==1 and bad['status']=='partial',bad
    w.panel.down=False
    fixed=w.post('/api/sanaei/proxy-jobs/'+bad['id']+'/retry').json();assert fixed['failed']==0 and fixed['succeeded']==1,fixed
    operator=w.login('op','op-password')
    assert w.http.get('/api/sanaei/proxy-jobs/'+bad['id'],headers=operator).status_code==403
    assert w.post('/api/sanaei/panels/'+w.endpoint+'/proxy/preview',{'target_type':'group','target_id':w.group_id,'protocols':['vless']},operator).status_code==403


def test_idempotency_scope_conflict_and_missing_panel(world):
    w=world
    assert start(w).status_code==200
    assert start(w,protocols=['vless']).status_code==400
    missing=w.post('/api/sanaei/panels/missing/proxy/preview',{'target_type':'group','target_id':w.group_id,'protocols':['vless']})
    assert missing.status_code==400
    assert w.http.get('/api/sanaei/proxy-jobs/not-a-job',headers=w.auth).status_code==403


def test_restarted_job_keeps_snapshot_and_can_resume(world):
    from ng.ras.sanaei_bulk import SanaeiBulk,ACTION
    w=world
    w.app.state.sanaei_bulk._launch=lambda _:None
    queued=start(w).json()
    resumed=SanaeiBulk(w.app.state.ras);resumed.inline=True
    state=resumed.get(w.app.state.directory.actor(w.auth['Authorization'][7:]),queued['id'])
    assert state['status']=='failed' and state['done']==0
    result=resumed.retry(w.app.state.directory.actor(w.auth['Authorization'][7:]),queued['id'])
    assert result['status']=='completed' and result['done']==1,result


def test_group_membership_change_after_preview_is_refused(world):
    w=world
    body={'target_type':'group','target_id':w.group_id,'protocols':['vless']}
    preview=w.post('/api/sanaei/panels/'+w.endpoint+'/proxy/preview',body).json()
    w.post('/api/customers',{'reseller_id':w.reseller_id,'group_id':w.group_id,'username':'joined-later','password':'synthetic-only-password'})
    denied=w.post('/api/sanaei/panels/'+w.endpoint+'/proxy',{**body,'idempotency_key':'stale-preview-key-01','preview_fingerprint':preview['fingerprint']})
    assert denied.status_code==400 and denied.json()['detail']=='selection_changed'
    assert not w.panel.clients


def test_unreachable_panel_is_not_reauthenticated_for_every_customer(world):
    w=world
    for n in range(3):
        w.post('/api/customers',{'reseller_id':w.reseller_id,'group_id':w.group_id,'username':f'offline-{n}','password':'synthetic-only-password'})
    w.calls.clear();w.panel.down=True
    result=start(w,'group',w.group_id).json()
    assert result['done']==4 and result['failed']==4,result
    assert w.calls['/']==1


def test_all_four_protocols_use_one_identity_when_required_tls_is_present(world):
    w=world
    w.panel.inbounds[2]['streamSettings']=json.dumps({'network':'tcp','security':'tls','tlsSettings':{'serverName':'panel.example.test'}})
    result=start(w,protocols=['vless','vmess','trojan','shadowsocks']).json()
    assert result['status']=='completed' and result['succeeded']==1,result
    assert len(w.panel.clients)==1 and len(w.panel.clients['alice']['inboundIds'])==4
    with w.app.state.sessions() as db:
        assert db.query(RasAssignment).count()==4 and db.query(Customer).count()==1


def test_trojan_is_not_provisioned_on_a_plaintext_or_wrong_protocol_inbound(world):
    w=world
    result=start(w,protocols=['trojan']).json()
    assert result['failed']==1 and result['failures'][0]['reason']=='protocol_requires_tls_inbound',result
    assert not w.panel.clients
