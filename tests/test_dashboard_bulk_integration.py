"""Cross-feature boundaries using native SQL/billing and disposable local data only."""
import io
from datetime import timedelta
import pytest
from openpyxl import load_workbook
from sqlalchemy import select
from ng.models import CreationBatch, Customer, RadiusSession, WalletLedger
from ng.timeutil import utcnow
from tests.test_batch_history import shop,create


def test_online_counts_distinct_verified_customers_and_scopes(shop):
    app,owner,isp,other,group,http,auth=shop
    create(shop,'observed')
    directory=app.state.directory
    nas=directory.register_nas(owner,'synthetic','203.0.113.42','203.0.113.42','test-only')
    with app.state.sessions() as db:
        customer=db.scalar(select(Customer).where(Customer.username=='observed'))
        for i,state in enumerate(('open','open','uncertain','leased')):
            db.add(RadiusSession(id=f'observed-{i}',customer_id=customer.id,nas_id=nas.id,boot_id=1,attempt_key=str(i),
                acct_session_id=str(i),state=state,access_protocol='sstp',started_at=utcnow(),last_event_at=utcnow()))
        db.commit()
    stats=app.state.dashboard.online(owner)
    assert stats['total']==1 and stats['session_count']==3         # one customer, three established sessions (open, open, uncertain: the Online Users page lists the same three); the lease is not online
    assert stats['by_protocol']=={'sstp':1}
    assert stats['by_family']=={'classic_vpn':1,'wireguard':None,'proxy':None}
    outsider=directory.create_admin('outside','test-only','reseller_admin',other.id)
    assert app.state.dashboard.online(outsider)['total']==0
    with pytest.raises(Exception):app.state.dashboard.online(outsider,reseller_id=isp.id)
    assert not any(w['id'] in {'infrastructure','server','radius'} for w in app.state.dashboard.layout(outsider)['widgets'])


def test_failed_and_interrupted_batches_retry_without_duplicate_charge(shop):
    app,owner,isp,other,group,http,auth=shop
    app.state.pricing.set_group_price(owner,group.id,3000)
    fail=create(shop,'retry','failed-retry-0001');assert fail.status_code==400
    failed_id=fail.headers['X-Creation-Batch-ID']
    app.state.wallet.admin_credit(owner,isp.id,5000,'synthetic','retry-funds-0001')
    success=create(shop,'retry','failed-retry-0001');assert success.status_code==200,success.text
    assert success.json()['batch_id']==failed_id and success.json()['written']==1
    assert create(shop,'retry','failed-retry-0001').json()['replayed']
    # A lost process before its transaction starts leaves a recoverable receipt.
    app.state.pricing.set_group_price(owner,group.id,9000)
    interrupted=create(shop,'recovered','interrupted-0001');ident=interrupted.headers['X-Creation-Batch-ID']
    with app.state.sessions() as db:
        row=db.get(CreationBatch,ident);row.status='processing';row.updated_at=utcnow();db.commit()
    assert 'batch_in_progress' in create(shop,'recovered','interrupted-0001').text
    with app.state.sessions() as db:
        db.get(CreationBatch,ident).updated_at=utcnow()-timedelta(minutes=6);db.commit()
    app.state.wallet.admin_credit(owner,isp.id,9000,'synthetic','recover-funds-0001')
    assert create(shop,'recovered','interrupted-0001').json()['written']==1
    assert create(shop,'recovered','interrupted-0001').json()['replayed']
    with app.state.sessions() as db:
        assert len(db.scalars(select(WalletLedger).where(WalletLedger.kind=='charge')).all())==2


def test_export_literal_formula_and_scope_cannot_be_overridden(shop):
    app,owner,isp,other,group,http,auth=shop
    ident=create(shop,'exported').json()['batch_id']
    with app.state.sessions() as db:
        db.get(CreationBatch,ident).comment='=HYPERLINK("https://example.invalid","test")';db.commit()
    blob=app.state.batch_history.export(owner,'xlsx',{},[ident])
    workbook=load_workbook(io.BytesIO(blob))
    assert workbook['Batches']['O2'].data_type=='s'
    assert workbook['Batches']['O2'].value.startswith('=HYPERLINK')
    outsider=app.state.directory.create_admin('outside','test-only','reseller_admin',other.id)
    with pytest.raises(Exception):app.state.batch_history.export(outsider,'xlsx',{'reseller_ids':[isp.id]},[ident])


def test_database_failure_is_reported_as_unavailable(monkeypatch):
    from sqlalchemy.exc import OperationalError
    import ng.dashboard.system as system
    monkeypatch.setattr(system,'_cache',None)
    def broken():raise OperationalError('SELECT 1',{},Exception('synthetic outage'))
    result=system.snapshot(broken)
    assert result['database']=='unavailable' and result['postgresql']=='unavailable'


def test_duplicate_legacy_isp_bots_fail_closed_without_discarding_tokens():
    from sqlalchemy import create_engine,text
    from ng.migrate import _telegram_commerce
    engine=create_engine('sqlite://')
    with engine.begin() as db:
        db.execute(text('CREATE TABLE admins (id TEXT PRIMARY KEY,role TEXT,home_reseller_id TEXT,reseller_id TEXT)'))
        db.execute(text('CREATE TABLE telegram_bots (id TEXT PRIMARY KEY,owner_admin_id TEXT,token_ref TEXT)'))
        db.execute(text('CREATE TABLE telegram_bindings (id TEXT PRIMARY KEY,bound_at TIMESTAMP)'))
        for ident in ('a','b'):
            db.execute(text("INSERT INTO admins VALUES (:id,'reseller_admin','same-isp','same-isp')"),{'id':ident})
            db.execute(text('INSERT INTO telegram_bots VALUES (:id,:id,:ref)'),{'id':ident,'ref':'synthetic-ref-'+ident})
    with pytest.raises(ValueError,match='duplicate_isp'):
        with engine.begin() as db:_telegram_commerce(db)
    with engine.connect() as db:
        assert db.execute(text('SELECT id,owner_admin_id,token_ref FROM telegram_bots ORDER BY id')).all()==[
            ('a','a','synthetic-ref-a'),('b','b','synthetic-ref-b')]


def test_customer_reader_cannot_export_financial_fields_without_wallet_permission(shop):
    app,owner,isp,other,group,http,auth=shop
    ident=create(shop,'reader-export').json()['batch_id']
    reader=app.state.directory.create_admin('customer-reader','test-only','reseller_admin',isp.id)
    receipt=app.state.batch_history.detail(reader,ident)
    assert receipt['financial'] is None
    data=app.state.batch_history.export(reader,'xlsx',{},[ident])
    workbook=load_workbook(io.BytesIO(data))
    assert all(workbook['Batches'].cell(2,c).value is None for c in (11,12,13,14))
