"""Track requests/results around Directory.create_batch. Charges remain in its original transaction."""
import hashlib
import inspect
import json
import uuid
from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import delete, exists, func, select, update
from sqlalchemy.exc import IntegrityError
from ng.domain.batch import expand_usernames
from ng.domain.rbac import Denied
from ng.models import (Admin, AuditEvent, BillingOperation, CreationBatch, CreationOutcome, Customer, Group, MoneySettings, Reseller, WalletLedger)
from ng.timeutil import aware, utcnow

TEHRAN = ZoneInfo('Asia/Tehran')
SAFE_ERRORS = {'range_invalid','username_invalid','password_length','insufficient_funds','price_not_configured','group_not_allowed',
    'customer_ceiling','ceiling','status_invalid','quota_mode','traffic_quota_bytes','relative_seconds','duplicate_username','out_of_scope','permission','wallet_writes_disabled','password_policy','password_space_too_small'}


def tracked_create(directory, actor, args, kwargs):
    params = inspect.signature(directory._create_batch_impl).bind(actor, *args, **kwargs)
    params.apply_defaults()
    values = dict(params.arguments); values.pop('actor')
    source, comment = values.pop('source'), values.pop('comment')
    if source not in {'web','telegram'} or len(comment or '') > 500: raise ValueError('batch_metadata')
    reseller, group_id, expression = values['reseller_id'], values['group_id'], values['expression']
    directory._check(actor, 'customers.create', reseller)
    safe_values = {k:v for k,v in values.items() if k not in {'password','history_id','idempotency_key'}}
    fingerprint = hashlib.sha256(json.dumps(safe_values,sort_keys=True).encode()).hexdigest()
    key = values.get('idempotency_key')
    request_key = hashlib.sha256(f'{actor.id}:{reseller}:{key}'.encode()).hexdigest() if key else None
    now, batch_id = utcnow(), uuid.uuid4().hex
    try: names = expand_usernames(expression)
    except ValueError: names = []
    with directory._session() as db:
        batch = db.scalar(select(CreationBatch).where(CreationBatch.request_key == request_key)) if request_key else None
        if not batch or batch.status not in {'completed','partial'}:
            count=db.scalar(select(func.count()).select_from(AuditEvent).where(AuditEvent.actor_id==actor.id,
                AuditEvent.action=='customer.batch_attempt',AuditEvent.created_at>now-timedelta(minutes=1)))
            if count >= 30: raise ValueError('batch_rate_limited')
        if batch:
            batch_id = batch.id
            if batch.request_fingerprint != fingerprint: raise ValueError('idempotency_conflict')
            if batch.status in {'completed','partial'}:
                return {'written':0,'original_written':batch.created_count,'duplicates':[], 'items':[], 'batch_id':batch.id,'replayed':True}
            if batch.status == 'processing' and aware(batch.updated_at) > now - timedelta(minutes=5): raise ValueError('batch_in_progress')
            claimed = db.execute(update(CreationBatch).where(CreationBatch.id==batch.id, CreationBatch.status==batch.status,
                CreationBatch.updated_at==batch.updated_at).values(status='processing',updated_at=now))
            if not claimed.rowcount: raise ValueError('batch_in_progress')
            db.execute(delete(CreationOutcome).where(CreationOutcome.batch_id==batch.id))
        else:
            isp, group = db.get(Reseller,reseller), db.get(Group,group_id)
            # No foreign-group labels enter the receipt before authorization.
            group_name = group.name if group and directory._group_visible(db,actor,group_id) else ''
            batch = CreationBatch(id=batch_id, actor_id=actor.id, actor_name=actor.username, reseller_id=reseller,
                reseller_name=isp.name if isp else '', group_id=group_id, group_name=group_name, expression=expression[:128],
                requested_count=len(names), created_count=0, status='processing', source=source, comment=comment or '',
                request_key=request_key,request_fingerprint=fingerprint,created_at=now,updated_at=now)
            db.add(batch)
        directory._audit(db,actor.id,'customer.batch_attempt','creation_batch',batch_id,{'source':source})
        try: db.commit()
        except IntegrityError: raise ValueError('batch_in_progress') from None
    values['history_id'] = batch_id
    try:
        result = directory._create_batch_impl(actor, **values)
        if not result.get('written') and not result.get('replayed'):
            _failed(directory,batch_id,names,'duplicate_username')
            result['batch_id'] = batch_id
        return result
    except Exception as exc:
        reason = str(exc) if str(exc) in SAFE_ERRORS else 'batch_failed'
        _failed(directory,batch_id,names,reason)
        exc.batch_id = batch_id
        raise


def _failed(directory, batch_id, names, reason):
    with directory._session() as db:
        row = db.get(CreationBatch,batch_id)
        if row.status in {'completed','partial'}: return
        row.status,row.last_error,row.failed_count,row.updated_at='failed',reason,len(names),utcnow()
        db.execute(delete(CreationOutcome).where(CreationOutcome.batch_id==batch_id))
        for username in names:
            db.add(CreationOutcome(id=uuid.uuid4().hex,batch_id=batch_id,username=username,result='failed',reason=reason))
        db.commit()


def complete(db, batch, names, items, duplicates):
    made = {item['username']:item['id'] for item in items}
    batch.created_count,batch.failed_count=len(items),len(names)-len(items)
    batch.status='partial' if batch.failed_count else 'completed'
    batch.updated_at=utcnow()
    operation=db.scalar(select(BillingOperation).where(BillingOperation.customer_id==batch.id).order_by(BillingOperation.created_at.desc()))
    ledger=db.get(WalletLedger,operation.ledger_id) if operation and operation.ledger_id else None
    settings=db.get(MoneySettings,'default')
    batch.total_charged = int(operation.amount) if operation else 0
    batch.unit_amount = ledger.unit_amount if ledger else (0 if operation and not operation.amount else None)
    batch.currency=settings.currency if settings else None
    batch.ledger_refs=json.dumps([ledger.id] if ledger else [])
    for name in names:
        db.add(CreationOutcome(id=uuid.uuid4().hex,batch_id=batch.id,customer_id=made.get(name),username=name,
            result='created' if name in made else 'failed',reason='' if name in made else 'duplicate_username'))


class BatchHistory:
    def __init__(self,sessions,directory,clock=utcnow): self.sessions,self.directory,self.clock=sessions,directory,clock

    def _query(self,db,actor,filters):
        self.directory._require(actor,'customers.read')
        current=db.get(Admin,actor.id)
        if current is None or not self.directory._admin_enabled(db,current): raise Denied('permission')
        access=self.directory._access(db,current)
        q=select(CreationBatch)
        if access.reseller_ids is not None: q=q.where(CreationBatch.reseller_id.in_(access.reseller_ids))
        if access.group_ids is not None: q=q.where(CreationBatch.group_id.in_(access.group_ids))
        if access.restricted_users: q=q.where(CreationBatch.actor_id==actor.id)
        isps=filters.get('reseller_ids') or []
        if filters.get('reseller_id'): isps=list(isps)+[filters['reseller_id']]
        if isps:
            if any(not self.directory._in_scope(db,actor,x) for x in isps): raise Denied('out_of_scope')
            q=q.where(CreationBatch.reseller_id.in_(isps))
        if filters.get('admin'): q=q.where(CreationBatch.actor_name.ilike('%'+filters['admin'].replace('%','\\%').replace('_','\\_')+'%',escape='\\'))
        for field in ('group_id','actor_id','status','source'):
            if filters.get(field): q=q.where(getattr(CreationBatch,field)==filters[field])
        ids=filters.get('ids') or ([filters['batch_id']] if filters.get('batch_id') else [])
        if ids: q=q.where(CreationBatch.id.in_(ids))
        for field,op in [('min_count',CreationBatch.created_count.__ge__),('max_count',CreationBatch.created_count.__le__)]:
            if filters.get(field) is not None: q=q.where(op(int(filters[field])))
        if filters.get('username'):
            username=filters['username']
            condition=CreationOutcome.username==username
            if filters.get('match','contains')=='contains':
                escaped=username.replace('\\','\\\\').replace('%','\\%').replace('_','\\_')
                condition=CreationOutcome.username.ilike('%'+escaped+'%',escape='\\')
            q=q.where(exists(select(CreationOutcome.id).where(CreationOutcome.batch_id==CreationBatch.id,condition)))
        start,end=filters.get('date_from'),filters.get('date_to')
        period=filters.get('period')
        today=self.clock().astimezone(TEHRAN).date()
        if period:
            if period=='today': start,end=today,today
            elif period=='week': start,end=today-timedelta(days=(today.weekday()-5)%7),today
            elif period=='month': start,end=today.replace(day=1),today
            elif period=='last_month': end=today.replace(day=1)-timedelta(days=1);start=end.replace(day=1)
            else: raise ValueError('date_range')
        def bound(value,end=False):
            if value is None or value=='': return None
            from datetime import date
            if isinstance(value,date) or len(str(value))==10:
                day=value if isinstance(value,date) else date.fromisoformat(value)
                return datetime.combine(day+timedelta(days=1 if end else 0),time(),TEHRAN).astimezone(timezone.utc)
            stamp=datetime.fromisoformat(str(value))
            return stamp.replace(tzinfo=TEHRAN).astimezone(timezone.utc) if stamp.tzinfo is None else stamp.astimezone(timezone.utc)
        start,end=bound(start),bound(end,True)
        if start and end and start>=end: raise ValueError('date_range')
        if start:q=q.where(CreationBatch.created_at>=start)
        if end:q=q.where(CreationBatch.created_at<end)
        orders={'date':CreationBatch.created_at,'isp':CreationBatch.reseller_name,'count':CreationBatch.created_count,
                'username':select(func.min(CreationOutcome.username)).where(CreationOutcome.batch_id==CreationBatch.id).correlate(CreationBatch).scalar_subquery()}
        order=filters.get('order','date');direction=filters.get('direction','desc')
        if order not in orders or direction not in {'asc','desc'}: raise ValueError('batch_sort')
        return q.order_by(orders[order].asc() if direction=='asc' else orders[order].desc(),CreationBatch.id)

    def _view(self,db,actor,row):
        financial=self.directory._access(db,actor).allows('wallet.read')
        return {'id':row.id,'created_at':aware(row.created_at).isoformat(),'display_time':aware(row.created_at).astimezone(TEHRAN).isoformat(),
            'actor_id':row.actor_id,'admin':row.actor_name,'reseller_id':row.reseller_id,'isp':row.reseller_name,'group_id':row.group_id,
            'group':row.group_name,'expression':row.expression,'requested_count':row.requested_count,'created_count':row.created_count,
            'failed_count':row.failed_count if row.source!='legacy' else None,'status':row.status,'source':row.source,'comment':row.comment,'last_error':row.last_error,
            'financial':{'currency':row.currency,'unit_amount':row.unit_amount,'total_charged':row.total_charged,'ledger_refs':json.loads(row.ledger_refs)} if financial else None}

    def search(self,actor,*,page=1,page_size=25,**filters):
        if page<1 or not 1<=page_size<=100: raise ValueError('pagination')
        with self.sessions() as db:
            query=self._query(db,actor,filters)
            total=db.scalar(select(func.count()).select_from(query.order_by(None).subquery()))
            return {'items':[self._view(db,actor,r) for r in db.scalars(query.offset((page-1)*page_size).limit(page_size)).all()],
                    'total':total,'page':page,'page_size':page_size}

    def detail(self,actor,batch_id,*,page=1,page_size=50):
        if page<1 or not 1<=page_size<=200: raise ValueError('pagination')
        with self.sessions() as db:
            row=db.scalar(self._query(db,actor,{'batch_id':batch_id}))
            if row is None: raise Denied('out_of_scope')
            q=select(CreationOutcome).where(CreationOutcome.batch_id==batch_id).order_by(CreationOutcome.username)
            total=db.scalar(select(func.count()).select_from(q.subquery()))
            outcomes=db.scalars(q.offset((page-1)*page_size).limit(page_size)).all()
            live={r.id:r for r in db.scalars(select(Customer).where(Customer.id.in_([r.customer_id for r in outcomes if r.customer_id]))).all()}
            return self._view(db,actor,row)|{'items':[{'username':r.username,'customer_id':r.customer_id,'result':r.result,'reason':r.reason,
                'current_status':live[r.customer_id].status if r.customer_id in live else ('deleted' if r.customer_id else None)} for r in outcomes],
                'total':total,'page':page,'page_size':page_size}

    def export(self,actor,format,filters,ids=None,locale='fa'):
        if format not in {'pdf','xlsx'} or locale not in {'fa','en'}: raise ValueError('export_format')
        with self.sessions() as db:
            rows=db.scalars(self._query(db,actor,dict(filters,ids=ids or []))).all()
            if len(rows)>1000: raise ValueError('export_too_large')
            if ids and {r.id for r in rows}!=set(ids): raise Denied('out_of_scope')
            views=[self._view(db,actor,r) for r in rows]
            outcomes=db.scalars(select(CreationOutcome).where(CreationOutcome.batch_id.in_([r.id for r in rows])).order_by(CreationOutcome.batch_id,CreationOutcome.username).limit(50001)).all()
            if len(outcomes)>50000: raise ValueError('export_too_large')
            customer_ids=list({r.customer_id for r in outcomes if r.customer_id})
            live={}
            for start in range(0,len(customer_ids),450):
                live.update({r.id:r.status for r in db.scalars(select(Customer).where(Customer.id.in_(customer_ids[start:start+450]))).all()})
            details=[{'batch_id':r.batch_id,'username':r.username,'customer_id':r.customer_id,'result':r.result,'reason':r.reason,'current_status':live.get(r.customer_id,'deleted' if r.customer_id else '')} for r in outcomes]
            self.directory._audit(db,actor.id,'customer.batch_export','creation_batch',None,{'format':format,'batches':len(rows),'customers':len(details)})
            db.commit()
        from ng.batches.exports import render
        return render(views,details,format,locale)
