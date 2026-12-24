from fastapi import Depends, Query, Response
from pydantic import BaseModel, Field
from ng.batches.service import BatchHistory


class ExportBody(BaseModel):
    format: str
    ids: list[str] = Field(default_factory=list, max_length=1000)
    filters: dict = Field(default_factory=dict)
    locale: str = 'fa'


class CredentialExportBody(BaseModel):
    format: str
    locale: str = 'fa'
    base_url: str = Field(default='', max_length=220)        # the page's own origin: prefixes the personal link printed in the requester's own file
    include_links: bool = False                               # create a missing personal link first (needs the share permission)


class ConfirmBody(BaseModel):
    password: str = Field(min_length=1, max_length=1024)


SENSITIVE_HEADERS = {'Cache-Control': 'no-store, private', 'Pragma': 'no-cache', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer'}


def register(app, actor, guard):
    service=BatchHistory(app.state.sessions,app.state.directory)
    app.state.batch_history=service

    @app.get('/api/customers/batches')
    def search(page:int=1,page_size:int=25,reseller_id:str|None=None,reseller_ids:list[str]=Query(default=[]),
               group_id:str|None=None,actor_id:str|None=None,admin:str|None=None,status:str|None=None,source:str|None=None,
               batch_id:str|None=None,username:str|None=None,match:str='contains',date_from:str|None=None,date_to:str|None=None,
               period:str|None=None,min_count:int|None=None,max_count:int|None=None,order:str='date',direction:str='desc',current=Depends(actor)):
        filters={k:v for k,v in locals().items() if k not in {'current','page','page_size'}}
        return guard(lambda:service.search(current,page=page,page_size=page_size,**filters))

    @app.post('/api/customers/batches/export')
    def export(body:ExportBody,current=Depends(actor)):
        content=guard(lambda:service.export(current,body.format,body.filters,body.ids,body.locale))
        media='application/pdf' if body.format=='pdf' else 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        return Response(content,media_type=media,headers={'Content-Disposition':f'attachment; filename="creation-history.{body.format}"','Cache-Control':'no-store'})

    @app.get('/api/customers/batches/{batch_id}')
    def detail(batch_id:str,page:int=1,page_size:int=50,current=Depends(actor)):
        return guard(lambda:service.detail(current,batch_id,page=page,page_size=page_size))

    @app.post('/api/me/confirm-password')
    def confirm_password(body:ConfirmBody,response:Response,current=Depends(actor)):
        """"Type your password again" before a credential-bearing export: remembered for ten minutes, rate limited, audited without the password."""
        response.headers.update(SENSITIVE_HEADERS)
        return guard(lambda:app.state.fresh.confirm(current,body.password))

    def _file(call):
        name,content,media=guard(call)
        return Response(content,media_type=media,headers={**SENSITIVE_HEADERS,'Content-Disposition':f'attachment; filename="{name}"'})

    @app.post('/api/customers/{customer_id}/credentials-export')
    def customer_credentials_export(customer_id:str,body:CredentialExportBody,current=Depends(actor)):
        """ONE customer's credential-bearing PDF or Excel (their username, real password, servers, link): customers.password.reveal + the format's own export permission, fresh password."""
        return _file(lambda:app.state.credential_exports.for_customer(current,customer_id,body.format,body.locale,body.base_url,body.include_links))

    @app.post('/api/customers/batches/{batch_id}/credentials-export')
    def batch_credentials_export(batch_id:str,body:CredentialExportBody,current=Depends(actor)):
        """One batch's credential-bearing PDF or Excel: every row its own username/password pair, only customers inside the caller's scope."""
        return _file(lambda:app.state.credential_exports.for_batch(current,batch_id,body.format,body.locale,body.base_url,body.include_links))
