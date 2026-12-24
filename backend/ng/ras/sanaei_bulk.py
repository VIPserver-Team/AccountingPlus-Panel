"""Sanaei-only durable provisioning, using existing canonical customers and bulk-job tables."""
import hashlib
import json
import threading
import uuid
from functools import wraps
from ng.coordination import HeldLock
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ng.business.services import effective_protocols, backend_allowed
from ng.domain.admission import evaluate_customer
from ng.domain.rbac import Denied
from ng.models import TunnelServer, Admin, Customer, Group, GroupEgress, Tunnel, RasAssignment, RasEndpoint, CustomerBulkJob, CustomerBulkItem
from ng.ras import sanaei, sanaei_operation, capabilities
from ng.timeutil import utcnow

ACTION = 'sanaei_provision'

def admitted(fn):
    @wraps(fn)
    def run(self, *args, **kwargs):
        with HeldLock(self.ras.sessions.kw.get('bind'), 'sanaei-proxy-admission', blocking=True, timeout=10):
            return fn(self, *args, **kwargs)
    return run

class SanaeiBulk:
    inline = False
    workers = 2

    def __init__(self, ras):
        self.ras = ras
        self._guard = threading.Lock()
        self._threads = {}
        self._pool = ThreadPoolExecutor(max_workers=2,thread_name_prefix='sanaei-job')
        self._interrupt_stale()

    @admitted
    def _interrupt_stale(self):
        with self.ras.sessions() as db:
            ids=list(db.scalars(select(CustomerBulkJob.id).where(CustomerBulkJob.action==ACTION,CustomerBulkJob.status.in_(['queued','running']))))
        for ident in ids:
            alive=HeldLock(self.ras.sessions.kw.get('bind'),'sanaei-proxy-job:'+ident)
            if not alive.acquire():
                continue
            try:
                with self.ras.sessions() as db:
                    row=db.get(CustomerBulkJob,ident)
                    if row.status in {'queued','running'}:
                        row.status='failed';row.error='api_restarted';db.commit()
            finally:
                alive.release()

    def _plan(self, actor, ident, target_type, target_id, protocols):
        self.ras._owner(actor)
        self.ras.directory._require(actor, 'customers.edit')
        if target_type not in {'customer', 'group'} or not isinstance(protocols, list) or not protocols or len(protocols)>4 or len(set(protocols))!=len(protocols) or not set(protocols)<=set(sanaei.CAPABILITIES['protocols']):
            raise ValueError('sanaei_target_invalid')
        with self.ras.sessions() as db:
            panel = self.ras._sanaei_endpoint(db, ident)
            if panel.status=='disabled':
                raise ValueError('panel_disabled')
            if target_type=='customer':
                customer = db.get(Customer, target_id)
                if customer is None:
                    raise ValueError('customer_missing')
                self.ras.directory.visible_customer(actor, customer.id)
                rows = [customer]
            else:
                if db.get(Group, target_id) is None:
                    raise ValueError('group_missing')
                rows = db.scalars(select(Customer).where(Customer.group_id==target_id).order_by(Customer.id)).all()
            ids = [c.id for c in rows]
            allowed = [self._protocols(db,panel,c,protocols) for c in rows]
            stats={'eligible':sum(bool(p) for p in allowed),'protocol_counts':{p:sum(p in wanted for wanted in allowed) for p in protocols}}
        return {'endpoint_id':ident, 'target_type':target_type, 'target_id':target_id, 'protocols':sorted(protocols)}, ids, stats

    def _protocols(self, db, panel, customer, protocols):
        group = db.get(Group, customer.group_id)
        if customer.status!='active' or customer.archived_at is not None or not backend_allowed(group, 'endpoint', panel.id):
            return set()
        decision = evaluate_customer(db, customer, group, utcnow(), check_usage_unverified=False, check_online_cap=False, check_protocol=False)
        if decision.deny_reason in {'disabled','reseller_disabled','expired','quota_exhausted'}:
            return set()
        return set(protocols) & effective_protocols(db, customer, group)

    def preview(self, actor, ident, target_type, target_id, protocols):
        params, ids, stats = self._plan(actor, ident, target_type, target_id, protocols)
        return {**params, 'total':len(ids), **stats, 'skipped':len(ids)-stats['eligible'], 'fingerprint':self._fingerprint(params,ids)}

    @staticmethod
    def _fingerprint(params,ids):
        return hashlib.sha256(json.dumps([params,ids],sort_keys=True).encode()).hexdigest()

    @admitted
    def start(self, actor, ident, target_type, target_id, protocols, idempotency_key, preview_fingerprint):
        params, ids, _ = self._plan(actor, ident, target_type, target_id, protocols)
        if not isinstance(idempotency_key,str) or not 16<=len(idempotency_key)<=80:
            raise ValueError('idempotency_key_required')
        if preview_fingerprint!=self._fingerprint(params,ids):
            raise ValueError('selection_changed')
        encoded = json.dumps(params,sort_keys=True)
        with self._guard:
            with self.ras.sessions() as db:
                existing = db.scalar(select(CustomerBulkJob).where(CustomerBulkJob.admin_id==actor.id, CustomerBulkJob.idempotency_key==idempotency_key))
                if existing:
                    if existing.action!=ACTION or existing.params_json!=encoded:
                        raise ValueError('idempotency_conflict')
                    return self.get(actor, existing.id)
                row = CustomerBulkJob(id=str(uuid.uuid4()),admin_id=actor.id,admin_name=actor.username,action=ACTION,
                    params_json=encoded,idempotency_key=idempotency_key,total=len(ids))
                db.add(row)
                for position, customer_id in enumerate(ids):
                    db.add(CustomerBulkItem(job_id=row.id,customer_id=customer_id,position=position))
                self.ras.directory._audit(db, actor.id, 'sanaei.bulk.start', 'bulk_job', row.id, {**params,'count':len(ids)})
                db.commit()
                job_id = row.id
        self._launch(job_id)
        return self.get(actor,job_id)

    def get(self, actor, job_id):
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            job = db.get(CustomerBulkJob, job_id)
            if job is None or job.action!=ACTION or job.admin_id!=actor.id:
                raise Denied('out_of_scope')
            items = db.scalars(select(CustomerBulkItem).where(CustomerBulkItem.job_id==job_id, CustomerBulkItem.state=='failed').order_by(CustomerBulkItem.position).limit(50)).all()
            return {'id':job.id,'status':job.status,'total':job.total,'done':job.done,'succeeded':job.succeeded,'failed':job.failed,'skipped':job.skipped,
                'error':job.error,'failures':[{'customer_id':i.customer_id,'username':i.username,'reason':i.reason} for i in items]}

    @admitted
    def retry(self, actor, job_id):
        self.get(actor,job_id)
        with self._guard:
            if job_id in self._threads:
                raise ValueError('job_busy')
            with self.ras.sessions() as db:
                job = db.get(CustomerBulkJob,job_id)
                if job.status in {'queued','running'}:
                    raise ValueError('job_busy')
                for item in db.scalars(select(CustomerBulkItem).where(CustomerBulkItem.job_id==job_id,CustomerBulkItem.state=='failed')).all():
                    item.state='pending';item.reason=''
                job.status='queued';job.error='';db.commit()
        self._launch(job_id)
        return self.get(actor,job_id)

    def _launch(self, job_id):
        alive=HeldLock(self.ras.sessions.kw.get('bind'),'sanaei-proxy-job:'+job_id)
        if not alive.acquire():
            raise ValueError('job_busy')
        try:
            if self.inline:
                self._run(job_id,alive)
            else:
                with self._guard:
                    self._threads[job_id]=self._pool.submit(self._run,job_id,alive)
        except BaseException:
            alive.release()
            raise

    def _run(self, job_id, alive):
        try:
            with self.ras.sessions() as db:
                job=db.get(CustomerBulkJob,job_id);params=json.loads(job.params_json);admin_id=job.admin_id
                job.status='running';job.started_at=utcnow();db.commit()
                ids=db.scalars(select(CustomerBulkItem.customer_id).where(CustomerBulkItem.job_id==job_id,CustomerBulkItem.state=='pending').order_by(CustomerBulkItem.position)).all()
            # At most one bulk mutator on one panel; two bounded, independent client sessions inside it.
            with HeldLock(self.ras.sessions.kw.get('bind'),'sanaei-proxy-panel:'+params['endpoint_id'],blocking=True,timeout=600):
                size=1 if self.inline else min(2,max(1,self.workers))
                with ThreadPoolExecutor(max_workers=size) as pool:
                    list(pool.map(lambda chunk:self._chunk(job_id,admin_id,params,chunk), [ids[n::size] for n in range(size)]))
            self._counts(job_id,finished=True)
        except Exception as exc:
            with self.ras.sessions() as db:
                job=db.get(CustomerBulkJob,job_id);job.status='failed';job.error='sanaei_job_failed';job.finished_at=utcnow();db.commit()
        finally:
            alive.release()
            with self._guard:
                self._threads.pop(job_id,None)

    def _chunk(self, job_id, admin_id, params, ids):
        with sanaei_operation.operation():
            panel_error=None
            for customer_id in ids:
                state,reason='ok','';username=''
                try:
                    with self.ras.sessions() as db:
                        actor=db.get(Admin,admin_id)
                        # Serialize customer status/deletion against remote provisioning; FK inserts remain compatible on PostgreSQL.
                        customer=db.scalar(select(Customer).where(Customer.id==customer_id).with_for_update(key_share=True))
                        self.ras._owner(actor);self.ras.directory._require(actor,'customers.edit')
                        panel=self.ras._sanaei_endpoint(db,params['endpoint_id'])
                        self.ras.directory.visible_customer(actor,customer_id)
                        username=customer.username if customer else ''
                        protocols=self._protocols(db,panel,customer,params['protocols']) if customer else set()
                        if not protocols:
                            state,reason='skipped','customer_not_eligible'
                        else:
                            if panel_error:
                                raise ValueError(panel_error)
                            if panel.ssh_server_id:
                                server=db.get(TunnelServer,panel.ssh_server_id)
                                if server is None or not capabilities.allows(server,'manage_clients'):
                                    raise ValueError('write_not_approved' if server is None else capabilities.missing(server,'manage_clients'))
                            if not self.ras.contactable(panel):
                                raise ValueError('remote_not_authorized')
                            _checked,client=self.ras._panel(actor,panel.id,write=True)
                            inventory=client.inbound_summaries()
                            listed={r['protocol']:r for r in inventory if r['owned'] and r['enable'] and r['remark']==sanaei.MANUAL+r['protocol']}
                            changed=False
                            for protocol in sorted(protocols):
                                held=db.scalar(select(RasAssignment).where(RasAssignment.endpoint_id==panel.id,RasAssignment.customer_id==customer_id,RasAssignment.protocol==protocol))
                                if held is not None and held.sync_state=='ready':
                                    continue  # never move, re-key or overwrite an already provisioned service
                                row=listed.get(protocol)
                                egress=db.scalars(select(GroupEgress.tunnel_id).where(GroupEgress.group_id==customer.group_id).order_by(GroupEgress.position)).all()
                                if held is None and egress:
                                    egress=[t for t in egress if (node:=db.get(Tunnel,t)) is not None and node.source_id==panel.ssh_server_id and node.state!='removed']
                                    if not egress:
                                        raise ValueError('group_egress_not_on_panel')
                                    row,why=self.ras.setup._policy_inbound(actor,panel.ssh_server_id,panel,protocol,egress)
                                    if row is None:
                                        raise ValueError(why)
                                if held is not None and held.inbound_ref:
                                    row=next((r for r in inventory if str(r['id'])==held.inbound_ref),None)
                                if row is None or not row['owned'] or not row['enable'] or row['protocol']!=protocol:
                                    raise ValueError('inbound_missing')
                                if protocol in sanaei.TLS_REQUIRED and row.get('security')!='tls':
                                    raise ValueError('protocol_requires_tls_inbound')
                                if held is None:
                                    if row is None:
                                        raise ValueError('inbound_missing')
                                    result=self.ras.assign(actor,panel.id,customer_id,protocol,str(row['id']))
                                    db.expire_all();held=db.get(RasAssignment,result['id'])
                                outcome=self.ras._sync_one(db,actor,panel,held,client)
                                if outcome.get('remote_unchanged'):
                                    raise ValueError('protocol_excluded')
                                db.commit();changed=True
                            if not changed:
                                state,reason='skipped','already_provisioned'
                except (ValueError,Denied,IntegrityError) as exc:
                    state,reason='failed',str(exc)[:64] if not isinstance(exc,IntegrityError) else 'conflict_retry'
                    if reason in {'provider_unreachable','authentication_failed','csrf_token_not_found','remote_not_authorized','ras_credential'}:
                        panel_error=reason
                except Exception:
                    state,reason='failed','sanaei_customer_failed'
                with self.ras.sessions() as db:
                    item=db.get(CustomerBulkItem,(job_id,customer_id));item.state=state;item.reason=reason;item.username=username;item.updated_at=utcnow();db.commit()
                self._counts(job_id)

    def _counts(self, job_id, finished=False):
        # Serialize aggregate updates from the two workers; progress is persisted per completed customer.
        with self._guard:
            with self.ras.sessions() as db:
                from sqlalchemy import func
                counts=dict(db.execute(select(CustomerBulkItem.state,func.count()).where(CustomerBulkItem.job_id==job_id).group_by(CustomerBulkItem.state)).all())
                job=db.get(CustomerBulkJob,job_id);job.succeeded=counts.get('ok',0);job.failed=counts.get('failed',0);job.skipped=counts.get('skipped',0)
                job.done=job.succeeded+job.failed+job.skipped;job.updated_at=utcnow()
                if finished:
                    job.status='partial' if job.failed else 'completed';job.finished_at=utcnow()
                db.commit()
