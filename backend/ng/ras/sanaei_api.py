"""Sanaei-specific dialogs/jobs, registered without changing other protocol APIs."""
from typing import Literal
from fastapi import Depends
from pydantic import BaseModel, Field
from ng.ras.sanaei_bulk import SanaeiBulk
from ng.ras.sanaei_access import PanelAccess
from ng.models import RasEndpoint, RasAssignment, TunnelServer
from sqlalchemy import select, func

class ProxyTarget(BaseModel):
    target_type: Literal['customer','group']
    target_id: str = Field(min_length=1,max_length=64)
    protocols: list[Literal['vless','vmess','trojan','shadowsocks']] = Field(min_length=1,max_length=4)

class ProxyCreate(ProxyTarget):
    idempotency_key: str = Field(min_length=16,max_length=80)
    preview_fingerprint: str = Field(pattern=r'^[0-9a-f]{64}$')

class AccessBody(BaseModel):
    domain: str = Field(min_length=3,max_length=253)

class InstallBody(AccessBody):
    protocols: list[Literal['vless','vmess','trojan','shadowsocks']] = Field(min_length=1,max_length=4)
    email: str = ''
    confirm_name: str

def register(app, actor, guard):
    bulk=SanaeiBulk(app.state.ras)
    access=PanelAccess(app.state.ras)
    app.state.sanaei_access=access

    @app.get('/api/sanaei/panels')
    def panels(current=Depends(actor)):
        def read():
            rows=[row for row in app.state.ras.list_devices(current) if row['kind']=='sanaei']
            with app.state.ras.sessions() as db:
                for row in rows:
                    row['customers']=db.scalar(select(func.count(func.distinct(RasAssignment.customer_id))).where(RasAssignment.endpoint_id==row['id'],RasAssignment.sync_state!='removed')) or 0
                    row['access']=access.view(current,row['id'])
            return {'items':rows}
        return guard(read)

    @app.post('/api/sanaei/panels/{ident}/jobs/{action}')
    def panel_job(ident:str,action:Literal['test','sync'],current=Depends(actor)):
        def start():
            app.state.ras._gate_panel(current,"servers.operate",ident)
            if action=='sync':
                app.state.ras._owner(current)
                app.state.directory._require(current,'customers.edit')
            with app.state.ras.sessions() as db:
                app.state.ras._sanaei_endpoint(db,ident)
            return app.state.jobs.start(current,'sanaei_'+action,'panel',ident,lambda:app.state.ras.test(current,'endpoint',ident) if action=='test' else app.state.ras.sync_endpoint(current,ident))
        return guard(start)

    @app.post('/api/sanaei/panels/{ident}/access')
    def configure_access(ident:str,body:AccessBody,current=Depends(actor)):
        def start():
            app.state.ras._owner(current)
            with app.state.ras.sessions() as db:
                panel=app.state.ras._sanaei_endpoint(db,ident)
                app.state.setup._gate(current,panel.ssh_server_id,write=True)
            return app.state.jobs.start(current,'sanaei_access','server',panel.ssh_server_id,lambda:access.ensure(current,ident,body.domain))
        return guard(start)

    @app.post('/api/sanaei/servers/{server_id}/install')
    def install(server_id:str,body:InstallBody,current=Depends(actor)):
        def start():
            app.state.ras._owner(current)
            with app.state.ras.sessions() as db:
                server=db.get(TunnelServer,server_id)
                if server is None or server.name!=body.confirm_name:
                    raise ValueError('server_confirmation_required')
                if db.scalar(select(RasEndpoint.id).where(RasEndpoint.ssh_server_id==server_id,RasEndpoint.kind=='sanaei')):
                    raise ValueError('sanaei_already_registered')
            params={'domain':body.domain,'email':body.email,'protocols':body.protocols,'tunnels':[],'confirm_servers':[body.confirm_name]}
            app.state.setup.ensure_one_click(current,server_id,params)
            def work():
                if server.write_approved_at is None:
                    app.state.tunnels.approve_writes(current,server_id,'Sanaei installation and dedicated HTTPS access',body.confirm_name)
                result=app.state.setup.setup(current,server_id,params,manage_firewall=False,bind_loopback=True)
                if not result.get('ok'):
                    return result
                with app.state.ras.sessions() as db:
                    panel=db.scalar(select(RasEndpoint).where(RasEndpoint.ssh_server_id==server_id,RasEndpoint.kind=='sanaei'))
                    ident=panel.id
                result['access']=access.ensure(current,ident,body.domain)
                return result
            return app.state.jobs.start(current,'sanaei_install','server',server_id,work)
        return guard(start)

    app.state.sanaei_bulk=bulk
    @app.post('/api/sanaei/panels/{ident}/proxy/preview')
    def preview(ident:str, body:ProxyTarget, current=Depends(actor)):
        return guard(lambda:bulk.preview(current,ident,**body.model_dump()))
    @app.post('/api/sanaei/panels/{ident}/proxy')
    def create(ident:str, body:ProxyCreate, current=Depends(actor)):
        return guard(lambda:bulk.start(current,ident,**body.model_dump()))
    @app.get('/api/sanaei/proxy-jobs/{job_id}')
    def state(job_id:str,current=Depends(actor)):
        return guard(lambda:bulk.get(current,job_id))
    @app.post('/api/sanaei/proxy-jobs/{job_id}/retry')
    def retry(job_id:str,current=Depends(actor)):
        return guard(lambda:bulk.retry(current,job_id))
