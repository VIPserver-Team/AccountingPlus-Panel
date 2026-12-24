import io
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from ng.api.app import create_app
from ng.models import Customer,CreationBatch,Group,WalletLedger


@pytest.fixture
def shop():
    app=create_app('sqlite://','synthetic-radius')
    d=app.state.directory
    owner=d.create_admin('owner','test-only','owner')
    isp=d.create_reseller(owner,'ISP تست',None,3,['sstp'])
    other=d.create_reseller(owner,'Unrelated',None,3,['sstp'])
    group=d.create_group(owner,isp.id,'گروه ماهانه',2,['sstp'])
    with app.state.sessions() as db:
        g=db.get(Group,group.id);g.relative_seconds=30*86400;g.traffic_quota_bytes=1024**3;db.commit()
    app.state.wallet.configure(owner,currency='IRT',writes_enabled=True,charging_enabled=True)
    app.state.pricing.set_group_price(owner,group.id,10)
    app.state.wallet.admin_credit(owner,isp.id,2000,'lab','synthetic-funding-0001')
    http=TestClient(app);token=http.post('/api/login',json={'username':'owner','password':'test-only'}).json()['token']
    return app,owner,isp,other,group,http,{'Authorization':'Bearer '+token}


def create(shop,expression='ramin{001-100}',key='synthetic-batch-0001'):
    app,owner,isp,other,group,http,auth=shop
    return http.post('/api/customers/batch',headers=auth|{'Idempotency-Key':key},json={'expression':expression,'reseller_id':isp.id,'group_id':group.id,'password':'synthetic-only'})


def test_hundred_inherit_charge_once_and_replay(shop):
    app,owner,isp,other,group,http,auth=shop
    preview=http.post('/api/customers/batch/preview',headers=auth,json={'expression':'ramin{001-100}','reseller_id':isp.id,'group_id':group.id})
    assert preview.status_code==200,preview.text
    assert preview.json()['quote']['total']==1000
    response=create(shop);assert response.status_code==200,response.text
    batch=response.json()['batch_id'];assert response.json()['written']==100
    again=create(shop);assert again.status_code==200,again.text
    assert again.json()['replayed'] and again.json()['batch_id']==batch
    detail=http.get('/api/customers/batches/'+batch+'?page_size=20',headers=auth).json()
    assert detail['total']==100 and len(detail['items'])==20
    assert detail['requested_count']==100 and detail['created_count']==100
    assert detail['financial']['total_charged']==1000 and len(detail['financial']['ledger_refs'])==1
    with app.state.sessions() as db:
        customer=db.scalar(select(Customer).where(Customer.username=='ramin001'))
        assert customer.relative_seconds==30*86400 and customer.quota_mode is None
        assert len(db.scalars(select(WalletLedger).where(WalletLedger.kind=='charge')).all())==1
    assert 'password' not in str(detail)


def test_failure_collision_invalid_and_insufficient_are_receipts(shop):
    app,owner,isp,other,group,http,auth=shop
    assert create(shop,'same').status_code==200
    assert create(shop,'same','collision-key-0001').json()['written']==0
    bad=create(shop,'bad{100-001}','invalid-range-0001');assert bad.status_code==400
    expensive=create(shop,'large{001-300}','too-expensive-001');assert expensive.status_code==400
    receipts=http.get('/api/customers/batches?status=failed',headers=auth).json()
    assert receipts['total']==3
    assert {r['last_error'] for r in receipts['items']}=={'duplicate_username','range_invalid','insufficient_funds'}


def test_search_scope_and_deletion_keep_receipts(shop):
    from ng.domain.removal import delete_customers
    app,owner,isp,other,group,http,auth=shop
    response=create(shop,'kept');batch=response.json()['batch_id']
    ident=response.json()['items'][0]['id']
    with app.state.sessions() as db:
        delete_customers(db,owner,[ident]);db.commit()
    data=http.get('/api/customers/batches/'+batch,headers=auth).json()
    assert data['items'][0]['username']=='kept' and data['items'][0]['current_status']=='deleted'
    assert http.get('/api/customers/batches?username=kept&match=exact',headers=auth).json()['total']==1
    admin=app.state.directory.create_admin('unrelated','test-only','reseller_admin',other.id)
    assert app.state.batch_history.search(admin)['total']==0
    with pytest.raises(Exception):app.state.batch_history.detail(admin,batch)
    with pytest.raises(Exception):app.state.batch_history.export(admin,'xlsx',{},[batch])


def test_exports_real_excel_pdf_and_no_secrets(shop):
    from openpyxl import load_workbook
    from pypdf import PdfReader
    app,owner,isp,other,group,http,auth=shop
    batch=create(shop,'export001').json()['batch_id']
    for format in ['xlsx','pdf']:
        r=http.post('/api/customers/batches/export',headers=auth,json={'format':format,'ids':[batch],'locale':'fa'})
        assert r.status_code==200,r.text[:100] if r.status_code!=200 else ''
        assert r.headers['cache-control']=='no-store'
        assert b'synthetic-only' not in r.content
        if format=='xlsx':
            w=load_workbook(io.BytesIO(r.content));assert w.sheetnames==['Batches','Customers']
            assert w['Batches'].sheet_view.rightToLeft
            assert w['Batches']['M2'].value==10 and w['Batches']['M2'].data_type=='n'
            assert w['Customers']['B2'].value=='export001'
            assert w['Batches']['B2'].is_date
        else:
            p=PdfReader(io.BytesIO(r.content));assert len(p.pages)>=1
            assert 'export001' in p.pages[0].extract_text()


def test_exports_without_the_optional_libraries_say_so_instead_of_failing(monkeypatch):
    """A server that has not had the `exports` extra installed (the production host today) must answer a clear, translatable code, never an internal error."""
    import sys
    for name in ("openpyxl", "reportlab", "arabic_reshaper", "bidi"):
        monkeypatch.setitem(sys.modules, name, None)                      # importing a module set to None raises ImportError
    from ng.batches import exports
    import pytest
    for kind in ("xlsx", "pdf"):
        with pytest.raises(ValueError, match="export_dependencies_missing"):
            exports.render([], [], kind, "en")
