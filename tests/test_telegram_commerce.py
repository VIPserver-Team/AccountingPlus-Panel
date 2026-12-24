"""Actual native financial services, synthetic customers and mock Telegram/disconnect only."""
import json
from datetime import timedelta
import pytest
from sqlalchemy import select
from ng.models import Admin, AdminGrant, BillingOperation, Customer, Nas, RadiusSession, TelegramBinding, WalletLedger
from ng.telegram.scope import DEFAULT_FEATURES
from tests.test_telegram_isps import World


@pytest.fixture
def w(tmp_path):
    w=World(tmp_path)
    w.app.state.wallet.configure(w.owner,currency='IRT',writes_enabled=True,charging_enabled=True)
    w.app.state.pricing.set_group_price(w.owner,w.a['group'],25)
    w.app.state.wallet.admin_credit(w.owner,w.a['id'],1000,'lab_funding','commerce-fund-0001')
    w.pair(w.ba,w.a,10)
    return w


def balance(w,isp):
    with w.app.state.sessions() as db:
        from ng.models import Reseller
        return db.get(Reseller,isp).wallet_units


def test_native_create_renew_and_duplicate_callbacks_charge_exactly_once(w):
    confirm=w.pending(w.ba,10,f"/create {w.a['group']} paid-customer secret")
    assert '25' in w.mock(w.ba).sent[-1]['text'] and 'تومان' in w.mock(w.ba).sent[-1]['text']
    w.update(w.ba,10,data=confirm);w.update(w.ba,10,data=confirm)
    assert balance(w,w.a['id'])==975
    with w.app.state.sessions() as db:
        row=db.scalar(select(Customer).where(Customer.username=='paid-customer'))
        assert row.reseller_id==w.a['id'] and row.relative_seconds==86400
    renew=w.pending(w.ba,10,'/renew paid-customer 1')
    w.update(w.ba,10,data=renew);w.update(w.ba,10,data=renew)
    assert balance(w,w.a['id'])==950
    with w.app.state.sessions() as db:
        assert len(db.scalars(select(WalletLedger).where(WalletLedger.kind=='charge')).all())==2
    w.update(w.ba,10,'/prices')
    assert '25' in w.mock(w.ba).sent[-1]['text']
    assert 'secret' not in ' '.join(m['text'] for m in w.mock(w.ba).sent)


def test_price_change_after_confirmation_is_rejected_without_charging(w):
    confirm=w.pending(w.ba,10,f"/create {w.a['group']} stale-price secret")
    w.app.state.pricing.set_group_price(w.owner,w.a['group'],30)
    w.update(w.ba,10,data=confirm)
    assert balance(w,w.a['id'])==1000
    with w.app.state.sessions() as db:assert not db.scalars(select(Customer)).all()
    assert 'تغییر' in w.mock(w.ba).sent[-1]['text']


def test_parent_funds_only_descendant_and_retry_does_not_transfer_twice(w):
    child=w.post('/api/isps',{'name':'Child','parent_id':w.a['id'],'services':['classic_vpn'],'max_session_cap':1,
        'login':{'username':'child','password':'test-only','grants':[{'name':p} for p in DEFAULT_FEATURES]}})
    confirm=w.pending(w.ba,10,f"/transfer {child['id']} 100")
    assert 'انتقال' in w.mock(w.ba).sent[-1]['text'] and '100' in w.mock(w.ba).sent[-1]['text']
    w.update(w.ba,10,data=confirm);w.update(w.ba,10,data=confirm)
    assert balance(w,w.a['id'])==900 and balance(w,child['id'])==100
    before=balance(w,w.b['id'])
    w.update(w.ba,10,f"/transfer {w.b['id']} 10")
    assert balance(w,w.b['id'])==before
    w.update(w.ba,10,f"/credit {w.a['id']} 500")
    assert balance(w,w.a['id'])==900
    with w.app.state.sessions() as db:
        assert len(db.scalars(select(WalletLedger).where(WalletLedger.kind=='transfer_out')).all())==1
        assert len(db.scalars(select(WalletLedger).where(WalletLedger.kind=='transfer_in')).all())==1


def test_god_credit_is_real_auditable_and_revocation_is_immediate(w):
    w.app.state.directory.set_god(w.owner,w.a['admin_id'],True)
    confirm=w.pending(w.ba,10,f"/credit {w.b['id']} 50")
    assert 'GOD' in w.mock(w.ba).sent[-1]['text']
    w.update(w.ba,10,data=confirm)
    assert balance(w,w.b['id'])==50
    again=w.pending(w.ba,10,f"/credit {w.b['id']} 60")
    with w.app.state.sessions() as db:
        db.query(AdminGrant).filter(AdminGrant.admin_id==w.a['admin_id'],AdminGrant.permission=='GOD').delete();db.commit()
    w.update(w.ba,10,data=again)
    assert balance(w,w.b['id'])==50
    with w.app.state.sessions() as db:
        rows=db.scalars(select(WalletLedger).where(WalletLedger.kind=='admin_credit',WalletLedger.actor_id==w.a['admin_id'])).all()
        assert len(rows)==1 and rows[0].delta==50


def test_insufficient_funds_are_not_bypassed(w):
    w.app.state.pricing.set_group_price(w.owner,w.a['group'],2000)
    w.update(w.ba,10,f"/create {w.a['group']} unaffordable secret")
    assert 'موجودی' in w.mock(w.ba).sent[-1]['text']
    assert balance(w,w.a['id'])==1000
    with w.app.state.sessions() as db:assert not db.scalars(select(Customer)).all()


def test_expired_pairing_rejected_and_retry_is_auditable(w):
    with w.app.state.sessions() as db:
        b=db.scalar(select(TelegramBinding).where(TelegramBinding.bot_id==w.ba));b.expires_at=w.service.clock()-timedelta(seconds=1);db.commit()
    w.update(w.ba,10,'/wallet')
    assert 'غیرفعال' in w.mock(w.ba).sent[-1]['text']
    old=w.service.for_bot(w.ba).bot().generation
    w.post(f'/api/telegram/bots/{w.ba}/retry')
    assert w.service.for_bot(w.ba).bot().generation==old+1


def test_one_isp_cannot_register_a_second_bot_through_an_extra_admin(w):
    extra=w.app.state.directory.create_admin('extra','test-only','reseller_admin',w.a['id'])
    w.app.state.directory.grant_permission(w.owner,extra.id,'telegram.use')
    w.post('/api/telegram/bots',{'owner_admin_id':extra.id},status=409)


def test_reports_use_shared_accounting_service_and_scope(w):
    w.update(w.ba,10,'/reports')
    text='\n'.join(m['text'] for m in w.mock(w.ba).sent[-4:])
    assert 'Asia/Tehran' in text and 'گزارش' in text
    assert w.b['name'] not in text


def test_only_confirmed_selected_session_is_kicked_and_never_deleted(w):
    # Provision synthetic canonical users through the web service, no remote backend.
    a=w.app.state.directory.create_customer(w.owner,w.a['id'],w.a['group'],'online-a','test-only',idempotency_key='kick-create-a-0001')
    # B's price/funds are configured only for synthetic setup.
    w.app.state.pricing.set_group_price(w.owner,w.b['group'],25)
    w.app.state.wallet.admin_credit(w.owner,w.b['id'],100,'lab','kick-fund-b-0001')
    b=w.app.state.directory.create_customer(w.owner,w.b['id'],w.b['group'],'online-b','test-only',idempotency_key='kick-create-b-0001')
    nas=w.app.state.directory.register_nas(w.owner,'lab-nas','203.0.113.20','203.0.113.20','fake-radius-secret')
    with w.app.state.sessions() as db:
        for sid,customer in [('session-a',a),('session-b',b)]:
            db.add(RadiusSession(id=sid,nas_id=nas.id,boot_id=1,attempt_key=sid,customer_id=customer.id,username=customer.username,state='open',acct_session_id='acct-'+sid,
                started_at=w.service.clock(),last_event_at=w.service.clock(),framed_ip='10.9.0.2'))
        db.commit()
    calls=[]
    w.app.state.management.disconnect_sender=lambda secret,user,acct,host,port:calls.append((user,acct)) or 41
    w.app.state.management._wait_for_stop=lambda _sid:False
    w.service.management=w.app.state.management
    w.dispatchers.clear()
    w.update(w.ba,10,'/online')
    assert 'online-a' in w.mock(w.ba).sent[-1]['text'] and 'online-b' not in w.mock(w.ba).sent[-1]['text']
    w.update(w.ba,10,data='kick:session-a')
    confirm=w.mock(w.ba).sent[-1]['reply_markup']['inline_keyboard'][0][0]['callback_data']
    assert not calls
    w.update(w.ba,10,data=confirm);w.update(w.ba,10,data=confirm)
    assert calls==[('online-a','acct-session-a')]
    with w.app.state.sessions() as db:
        assert db.get(RadiusSession,'session-a').state=='closing'
        assert db.get(RadiusSession,'session-b').state=='open'
        assert db.get(Customer,a.id)


def test_customer_card_does_not_call_uncertain_session_online(w):
    customer=w.app.state.directory.create_customer(w.owner,w.a['id'],w.a['group'],'uncertain-customer','test-only',idempotency_key='uncertain-create-0001')
    nas=w.app.state.directory.register_nas(w.owner,'uncertain-nas','203.0.113.55','203.0.113.55','test-only')
    with w.app.state.sessions() as db:
        db.add(RadiusSession(id='uncertain-session',nas_id=nas.id,boot_id=1,attempt_key='uncertain',customer_id=customer.id,
            username=customer.username,state='uncertain',acct_session_id='synthetic-acct',started_at=w.service.clock()))
        db.commit()
    w.update(w.ba,10,'/user uncertain-customer')
    assert 'اتصال تأییدشده‌ای دیده نمی‌شود' in w.mock(w.ba).sent[-1]['text']
