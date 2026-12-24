"""Telegram interactions over the SAME Directory, pricing, wallet and accounting services as the web."""
from datetime import datetime
from decimal import Decimal, InvalidOperation

from sqlalchemy import select
from ng.billing.accounting import AccountingService
from ng.billing.pricing import PricingService, currency_amounts, days_of
from ng.billing.wallet import WalletService
from ng.domain.directory import _group_protocol, _quota_tier
from ng.domain.rbac import Denied, owner_like
from ng.models import BillingOperation, WalletLedger, Customer, Group, MoneySettings, Nas, NasManagement, Reseller, TelegramBot
from ng.telegram.legacy import _inline, _nav_row


def quote_identity(quote):
    if quote is None: return None
    rule=quote.get('rule') or {}
    return {key:quote.get(key) for key in ('currency','unit_amount','total','charging_enabled','writes_enabled')} | {'rule':rule.get('id'),'version':rule.get('version')}


def toman(amount,currency):
    return currency_amounts(amount,currency)['toman'] or 'نامشخص'


class Commerce:
    def _wallet_service(self):
        return WalletService(self.service.sessions,self.service.directory,clock=self.service.clock)

    def _accounts(self,actor):
        return [dict(row,id=row['reseller_id']) for row in self._wallet_service().accounts(actor)]

    def _pricing_service(self):
        return PricingService(self.service.sessions,self.service.directory,self._wallet_service(),clock=self.service.clock)

    def _quote(self,actor,isp,group,kind,quantity=1,seconds=None,customer_id=None,enforce=True,family=None):
        with self.service.sessions() as db:
            g=db.get(Group,group)
            if g is None: raise Denied('out_of_scope')
            customer=db.get(Customer,customer_id) if customer_id else Customer(quota_mode=None,bytes_in=0,bytes_out=0)
            seconds=seconds if seconds is not None else self.service.directory._validity_defaults(db,g,None,None)[0]
            quota=_quota_tier(customer,g);protocol=_group_protocol(g)
        quote=self._pricing_service().quote(actor,isp,kind,group_id=group,quantity=quantity,
            duration_days=days_of(seconds),quota_bytes=quota,**({'service_family':family} if family else {'_legacy_protocol':protocol}))
        if enforce and quote['charging_enabled'] and quote['writes_enabled'] and quote.get('problem'):
            raise ValueError(quote['problem'])
        return quote

    def _quote_text(self,quote):
        if not quote: return 'قیمت در دسترس نیست.'
        if not (quote['charging_enabled'] and quote['writes_enabled']): return 'شارژ خودکار طبق تنظیمات وب غیرفعال است.'
        return (f"قیمت هر مشتری: {toman(quote['unit_amount'],quote['currency'])} تومان\n"
                f"جمع: {toman(quote['total'],quote['currency'])} تومان\n"
                f"موجودی قابل استفاده: {toman(quote['available'],quote['currency'])} تومان")

    def _assert_quote(self,actor,payload,target,kind,quantity=1,seconds=None,customer_id=None):
        current=self._quote(actor,payload['reseller_id'],target,kind,quantity,seconds,customer_id)
        if payload.get('quote') != quote_identity(current): raise ValueError('price_changed_confirm_again')

    def _allowed_isps(self,actor):
        directory=self.service.directory
        if directory._permits(actor,'resellers.read'):
            return directory.list_resellers(actor)
        ident=actor.home_reseller_id or actor.reseller_id
        if not ident:return []
        directory._check(actor,'customers.create',ident)
        with self.service.sessions() as db:
            row=db.get(Reseller,ident)
            return [{'id':row.id,'name':row.name}] if row else []

    def _create_groups(self,actor,chat_id,isp):
        self.service.directory._check(actor,'customers.create',isp)
        groups=self._creatable(actor,isp)
        self._save_flow(actor,chat_id,{'flow':'create','step':'group','reseller_id':isp})
        self._say(chat_id,'گروه را انتخاب کنید یا نام آن را برای جستجو بفرستید:',_inline([[{'text':g['name'],'callback_data':'cgroup:'+g['id']}] for g in groups[:50]]+[_nav_row(False)]))

    def _recharge(self,actor,chat_id,argument='',kind=None):
        operation=kind or ('admin_credit' if owner_like(actor) and self.service.directory._permits(actor,'wallet.adjust') else 'transfer')
        permission='wallet.adjust' if operation=='admin_credit' else 'wallet.transfer'
        self.service.directory._require(actor,permission)
        if operation=='admin_credit' and not owner_like(actor): raise Denied('permission')
        if argument:
            parts=argument.split()
            if len(parts)!=2: raise ValueError('funding_arguments')
            return self._prepare_funding(actor,chat_id,parts[0],parts[1],operation)
        accounts=self._funding_targets(actor,operation)
        self._save_flow(actor,chat_id,{'flow':'funding','step':'recipient','operation':operation})
        authority='اعتبار مدیریتی (بدون کسر از کیف پول)' if operation=='admin_credit' else 'انتقال از کیف پول خود به زیرمجموعه'
        self._say(chat_id,authority+'\nنمایندهٔ مقصد را انتخاب کنید یا نام آن را برای جستجو بفرستید:',_inline([[{'text':a['name'],'callback_data':'fundto:'+a['id']}] for a in accounts[:50]]+[_nav_row(False)]))

    def _funding_targets(self,actor,operation):
        accounts=self._accounts(actor)
        source=actor.home_reseller_id or actor.reseller_id
        if operation=='admin_credit': return accounts
        with self.service.sessions() as db:
            return [a for a in accounts if a['id']!=source and source in self._wallet_service()._ancestors(db,a['id'])]

    def _prepare_funding(self,actor,chat_id,recipient,amount,operation):
        permission='wallet.adjust' if operation=='admin_credit' else 'wallet.transfer'
        self.service.directory._check(actor,permission,recipient)
        if operation=='admin_credit' and not owner_like(actor): raise Denied('permission')
        wallet=self._wallet_service();settings=wallet.settings(actor)
        if not settings['writes_enabled'] or settings['currency'] not in {'IRT','IRR'}: raise ValueError('wallet_writes_disabled')
        try:
            native=Decimal(amount)*(10 if settings['currency']=='IRR' else 1)
            if not native.is_finite() or native!=native.to_integral_value() or native<=0:raise ValueError('amount_invalid')
            native=int(native)
        except (InvalidOperation,ValueError):raise ValueError('amount_invalid') from None
        from ng.billing.wallet import MAX_AMOUNT
        if native>MAX_AMOUNT:raise ValueError('amount_invalid')
        target=next((a for a in self._funding_targets(actor,operation) if a['id']==recipient),None)
        if target is None:raise Denied('out_of_scope')
        source=actor.home_reseller_id or actor.reseller_id
        accounts=self._accounts(actor)
        if operation=='transfer':
            parent=next((a for a in accounts if a['id']==source),None)
            if not parent or parent['available']<native:raise ValueError('insufficient_funds')
            authority=parent['name']+' → '+target['name']
            projected=f"موجودی فرستنده پس از انتقال: {toman(parent['balance']-native,settings['currency'])} تومان\n"
        else:
            authority=('Owner' if actor.role=='owner' else 'GOD')+' — اعتبار مدیریتی'
            projected='بدون کسر از کیف پول؛ ثبت جداگانه در دفتر مالی\n'
        payload={'amount':native,'currency':settings['currency'],'source_id':source}
        pending=self.service.new_pending(actor.id,chat_id,operation,recipient,payload)
        self._say(chat_id,f"{authority}\nگیرنده: {target['name']}\nمبلغ: {toman(native,settings['currency'])} تومان\n{projected}"
            f"موجودی گیرنده پس از عملیات: {toman(target['balance']+native,settings['currency'])} تومان\nتأیید می‌کنید؟",
            _inline([[{'text':'تأیید','callback_data':'ok:'+pending},{'text':'لغو','callback_data':'no:'+pending}]]))

    def _commerce_flow(self,actor,chat_id,text,flow):
        if flow.get('flow')=='funding' and flow.get('step')=='recipient':
            matches=[a for a in self._funding_targets(actor,flow['operation']) if text.casefold() in a['name'].casefold() or text==a['id']]
            if len(matches)==1:
                flow.update(step='amount',recipient=matches[0]['id']);self._save_flow(actor,chat_id,flow)
                self._say(chat_id,'مبلغ را به تومان ارسال کنید:')
            else:self._say(chat_id,'نماینده را انتخاب کنید یا جستجو را دقیق‌تر کنید:',_inline([[{'text':a['name'],'callback_data':'fundto:'+a['id']}] for a in matches[:20]]))
            return True
        if flow.get('flow')=='create' and flow.get('step')=='isp':
            matches=[a for a in self._allowed_isps(actor) if text.casefold() in a['name'].casefold() or text==a['id']]
            self._say(chat_id,'نماینده را انتخاب کنید:',_inline([[{'text':a['name'],'callback_data':'cisp:'+a['id']}] for a in matches[:20]]))
            return True
        if flow.get('flow')=='create' and flow.get('step')=='group':
            matches=[g for g in self._creatable(actor,flow.get('reseller_id')) if text.casefold() in g['name'].casefold() or text==g['id']]
            self._say(chat_id,'گروه را انتخاب کنید:',_inline([[{'text':g['name'],'callback_data':'cgroup:'+g['id']}] for g in matches[:20]]))
            return True
        if flow.get('flow')=='funding' and flow.get('step')=='amount':
            self._prepare_funding(actor,chat_id,flow['recipient'],text,flow['operation']);self._cancel_flow(actor,chat_id);return True
        return False

    def _commerce_callback(self,actor,chat_id,kind,value):
        if kind=='cisp':
            flow=self._flow(actor,chat_id)
            if not flow or flow.get('flow')!='create' or flow.get('step')!='isp':raise ValueError('conversation_expired')
            if value not in {r['id'] for r in self._allowed_isps(actor)}:raise Denied('out_of_scope')
            self._create_groups(actor,chat_id,value);return True
        if kind=='fundto':
            flow=self._flow(actor,chat_id)
            if not flow or flow.get('flow')!='funding' or flow.get('step')!='recipient':raise ValueError('conversation_expired')
            if value not in {r['id'] for r in self._funding_targets(actor,flow['operation'])}:raise Denied('out_of_scope')
            flow.update(step='amount',recipient=value);self._save_flow(actor,chat_id,flow)
            self._say(chat_id,'مبلغ را به تومان ارسال کنید:');return True
        if kind=='kick': self._ask_kick(actor,chat_id,value);return True
        if kind=='menu':
            self._run_menu(actor, chat_id, value)
            return True
        return False

    def _save_search(self,actor,chat_id):
        self.service.directory._require(actor,'customers.read')
        self._save_flow(actor,chat_id,{'flow':'find','step':'query'});self._say(chat_id,'نام کاربری را ارسال کنید:')

    def _execute_commerce(self,actor,pending):
        action,target,payload=pending['action'],pending['target_id'],pending['payload']
        if action in {'transfer','admin_credit'}:
            wallet=self._wallet_service()
            if wallet.settings(actor)['currency']!=payload['currency']:raise ValueError('currency_changed')
            permission='wallet.adjust' if action=='admin_credit' else 'wallet.transfer'
            self.service.directory._check(actor,permission,target)
            key='telegram:'+pending['id']
            if action=='admin_credit':
                if not owner_like(actor):raise Denied('permission')
                result=wallet.admin_credit(actor,target,payload['amount'],'telegram_admin_credit',key,reference=pending['id'])
                reference,balance=result['id'],result['balance_after']
            else:
                result=wallet.transfer(actor,payload['source_id'],target,payload['amount'],key,reference=pending['id'])
                reference,balance=result['in']['id'],result['in']['balance_after']
            self.result_summary=f"مرجع تراکنش: {reference}\nموجودی گیرنده: {toman(balance,payload['currency'])} تومان"
            return []
        if action=='kick':
            row=self.service.directory.session_for_disconnect(actor,target)
            if row.state!='open' or self.service.management is None:raise ValueError('disconnect_unavailable')
            result=self.service.management.disconnect(actor,target)
            self.result_summary=('پاسخ RAS: '+str(result.get('result','unknown'))+'\n'+
                ('پایان نشست تأیید شد.' if result.get('closed') else 'بسته شدن نشست هنوز تأیید نشده است؛ وضعیت واقعی در صفحه آنلاین دیده می‌شود.'))
            return []
        return None

    def _ask_kick(self,actor,chat_id,session_id):
        row=self.service.directory.session_for_disconnect(actor,session_id)
        if row.state!='open' or self.service.management is None:raise ValueError('disconnect_unavailable')
        with self.service.sessions() as db:
            nas=db.get(Nas,row.nas_id);cfg=db.get(NasManagement,row.nas_id)
            if nas is None:raise ValueError('disconnect_unavailable')
            method,why=self.service.management.method_for(nas,cfg)
            if method is None:raise ValueError(why)
            if method=='api' and not owner_like(actor):raise Denied('permission')
        pending=self.service.new_pending(actor.id,chat_id,'kick',session_id)
        self._say(chat_id,f"قطع فقط همین نشست؟\n{row.username}\nشناسهٔ نشست: {row.id}\nIP: {row.framed_ip or '—'}\nروش: {method}",
            _inline([[{'text':'تأیید قطع','callback_data':'ok:'+pending},{'text':'لغو','callback_data':'no:'+pending}]]))

    def _billing_receipt(self,actor,isp,pending_id,kind='create'):
        self.service.directory._check(actor,'customers.create' if kind=='create' else 'customers.renew',isp)
        with self.service.sessions() as db:
            operation=db.scalar(select(BillingOperation).where(BillingOperation.reseller_id==isp,BillingOperation.idempotency_key=='telegram:'+pending_id))
            if operation is None:
                self.result_summary='ثبت مالی انجام نشد؛ شارژ خودکار طبق تنظیمات وب غیرفعال است.'
                return
            ledger=db.get(WalletLedger,operation.ledger_id) if operation.ledger_id else None
            currency=ledger.currency if ledger else db.get(MoneySettings,'default').currency
            self.result_summary=f"مرجع: {ledger.id if ledger else operation.id}\nمبلغ: {toman(operation.amount,currency)} تومان"
            if ledger: self.result_summary+=f"\nموجودی: {toman(ledger.balance_after,currency)} تومان"

    def _reports(self,actor,chat_id,_argument=''):
        wallet=self._wallet_service()
        with self.service.sessions() as db:
            access=self.service.directory._access(db,actor)
            bot=db.get(TelegramBot,self.service.bot_id)
        home=actor.home_reseller_id or actor.reseller_id or (bot.isp_id if bot else None)
        if access.reseller_ids is not None and home not in access.reseller_ids:
            home=bot.isp_id if bot and bot.isp_id in access.reseller_ids else next(iter(sorted(access.reseller_ids)),None)
        report=AccountingService(self.service.sessions,self.service.directory,wallet,clock=self.service.clock).report(actor,period='today',
            scope='all' if access.reseller_ids is None else 'subtree',reseller_id=home)
        total=report['total'];currency=report['currency']
        self._say(chat_id,f"گزارش امروز — Asia/Tehran\nمشتری جدید: {total['new_customers']}\nتمدید ثبت‌شده در دفتر مالی: {total['renewals']}\n"
            f"فروش: {toman(total['new_sales'],currency)} تومان\nتمدید: {toman(total['renewal_charges'],currency)} تومان\n"
            f"مشتری فعال: {total['active_customers']}\nموجودی: {toman(total['current_balance'],currency)} تومان\n"
            'انتقال وجه فروش محسوب نمی‌شود. تمدیدهای بدون ثبت مالی در شمار دفتر مالی نیستند.')
        if self.service.directory._permits(actor,'customers.read'):
            expiring=self.service.expiry_items(actor,'expiring',days=7,limit=10)
            self._say(chat_id,'نزدیک انقضا (حداکثر ۱۰): '+(', '.join(r['username'] for r in expiring) or '—'))
        entries=wallet.ledger(actor,page=1,page_size=5)['items']
        if entries:self._say(chat_id,'تراکنش‌های اخیر:\n'+'\n'.join(f"{r['id']} / {r['kind']} / {toman(r['delta'],currency)} تومان" for r in entries))
