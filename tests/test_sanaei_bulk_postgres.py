"""Opt-in LOCAL disposable PostgreSQL check of the actual two-worker provisioning path."""
import json
import os
import time
from collections import Counter
from threading import Lock
import pytest
from sqlalchemy import delete, select
from sqlalchemy.engine import make_url
from ng.models import Customer,Group,Reseller,RasAssignment
from ng.ras.sanaei import LINK_SCHEMES
from tests.test_panel_management import PanelWorld
from tests.test_sanaei_bulk import start

URL=os.environ.get('NG_BUG004_TEST_DATABASE_URL','')
@pytest.mark.skipif(not URL,reason='requires an empty disposable local PostgreSQL database')
def test_two_workers_provision_group_without_duplicate_clients(monkeypatch):
    url=make_url(URL)
    assert url.host in {'127.0.0.1','localhost'} and url.database.startswith('bug004_')
    import tests.test_tunnels_service as fixture
    original=fixture.create_app
    monkeypatch.setattr(fixture,'create_app',lambda _url,*args,**kwargs:original(URL,*args,**kwargs))
    w=PanelWorld()
    w.app.state.setup.inline=True;w.app.state.provisioning.inline=True
    # Reproduce the PostgreSQL-only root cause before exercising the repaired endpoint.
    from sqlalchemy.exc import DataError
    from ng.models import RemoteSetting
    with w.app.state.sessions() as db:
        db.add(RemoteSetting(id='auto_tunnel_group'))
        with pytest.raises(DataError) as error:
            db.commit()
        assert error.value.orig.sqlstate == '22001'
        db.rollback()
    for enabled in (True, False):
        response=w.http.put('/api/sanaei/auto-group',headers=w.auth,json={'enabled':enabled})
        assert response.status_code==200 and response.json()['enabled'] is enabled,response.text
    with w.app.state.sessions() as db:
        assert db.get(RemoteSetting,'follow_tunnels').enabled==0
    with w.app.state.sessions() as db:
        db.execute(delete(RasAssignment));db.get(Group,w.group_id).protocols=json.dumps(['vless','vmess'])
        db.get(Reseller,w.reseller_id).allowed_protocols=json.dumps(['vless','vmess']);db.commit()
    for number in range(31):
        response=w.post('/api/customers',{'reseller_id':w.reseller_id,'group_id':w.group_id,'username':f'parallel-{number:03}','password':'synthetic-only-password'})
        assert response.status_code==200,response.text
    for n,protocol in enumerate(['vless','vmess'],1):
        w.panel.inbounds.append({'id':n,'remark':'ap-'+protocol,'protocol':protocol,'port':20000+n,'enable':True,'settings':'{"clients":[]}',
            'streamSettings':'{"network":"tcp","security":"none"}'})
    original_transport=w.panel.__call__;counter=Counter();guard=Lock()
    def transport(method,path,**kwargs):
        with guard:
            counter[path]+=1
            if path.startswith('/panel/api/clients/links/'):
                import base64
                return 200,{'success':True,'obj':['vless://synthetic@panel.example.test:20000','vmess://'+base64.b64encode(json.dumps({'add':'panel.example.test','port':'20000','id':'synthetic'}).encode()).decode()]},''
            return original_transport(method,path,**kwargs)
    w.app.state.ras.transport_for=lambda endpoint:transport
    w.app.state.sanaei_bulk.inline=False
    response=start(w,'group',w.group_id);assert response.status_code==200,response.text
    job=response.json();deadline=time.monotonic()+60
    while job['status'] in {'running','queued'} and time.monotonic()<deadline:
        time.sleep(.05);job=w.http.get('/api/sanaei/proxy-jobs/'+job['id'],headers=w.auth).json()
    assert job['status']=='completed' and job['succeeded']==32 and job['failed']==0,job
    assert len(w.panel.clients)==32
    assert counter['/login']==2 and counter['/panel/api/inbounds/list']==2
    with w.app.state.sessions() as db:
        assert db.query(Customer).count()==32
        assert db.query(RasAssignment).count()==64
        assert len({(a.endpoint_id,a.customer_id,a.protocol) for a in db.scalars(select(RasAssignment))})==64
