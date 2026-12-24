"""BUG-004 session lifecycle, TLS contract, no implicit POST retry, secret-free command lines."""
from pathlib import Path
import subprocess
from unittest.mock import Mock
import pytest
from ng.ras import sanaei_operation
from ng.ras.sanaei_https import Exchange
from ng.ras.sanaei_ssh import SharedSSH
from ng.ras.transport import TransportError
from ng.tunnels.ssh import ServerRunner

def test_scope_reuses_client_then_closes_without_cross_job_leak():
    events=[]
    from contextlib import contextmanager
    class Client:
        @contextmanager
        def batch(self):
            events.append('open')
            try:yield self
            finally:events.append('close')
    with sanaei_operation.operation():
        first=sanaei_operation.cached('one',Client)
        assert sanaei_operation.cached('one',Client) is first
        with sanaei_operation.operation():assert sanaei_operation.cached('one',Client) is first
    with sanaei_operation.operation():assert sanaei_operation.cached('one',Client) is not first
    assert events==['open','close','open','close']

def test_ssh_scope_pins_host_and_never_puts_password_in_argv(monkeypatch):
    calls=[]
    def run(argv,**kwargs):
        calls.append((argv,kwargs));return subprocess.CompletedProcess(argv,0,'synthetic','')
    monkeypatch.setattr(subprocess,'run',run)
    source=ServerRunner(host='panel.example.test',port=22,user='root',auth_kind='password',secret='synthetic-secret',host_key='panel.example.test ssh-ed25519 synthetic')
    with sanaei_operation.operation():
        shared=sanaei_operation.shared_ssh(source)
        assert sanaei_operation.shared_ssh(source) is shared
        path=Path(shared.work)
        assert path.stat().st_mode & 0o777==0o700
        shared('read-first',10,'body');shared('read-next',10,'body')
        assert 'synthetic-secret' not in repr(calls[0][0])
        assert 'StrictHostKeyChecking=yes' in calls[0][0] and 'ControlMaster=auto' in calls[0][0]
        assert calls[0][1]['env']['NG_SSH_PASSWORD']=='synthetic-secret'
    assert not path.exists()
    assert '-O' in calls[-1][0] and 'exit' in calls[-1][0]

def test_https_keepalive_uses_system_validation_and_does_not_retry_posts(monkeypatch):
    import http.client
    made=[]
    class Response:
        status=200
        def read(self,limit):assert limit==4_194_305;return b'{}'
        def getheaders(self):return []
        def getheader(self,key,default):return default
    class Connection:
        def __init__(self,*args,**kwargs):
            assert 'context' not in kwargs  # no unverified TLS context supplied
            made.append(self);self.requests=[];self.closed=False
        def request(self,*args,**kwargs):self.requests.append((args,kwargs))
        def getresponse(self):return Response()
        def close(self):self.closed=True
    monkeypatch.setattr('ng.ras.sanaei_https.OneWriteHTTPSConnection',Connection)
    exchange=Exchange()
    for _ in range(2):exchange('panel.example.test',443,'POST','/x',{'Connection':'close'},b'{}',timeout=25,tls=True)
    assert len(made)==1 and len(made[0].requests)==2
    assert made[0].requests[0][1]['headers']['Connection']=='keep-alive'
    made[0].getresponse=Mock(side_effect=OSError('synthetic'))
    with pytest.raises(OSError):exchange('panel.example.test',443,'POST','/x',{},b'{}',timeout=25,tls=True)
    assert len(made[0].requests)==3 and made[0].closed
    with pytest.raises(TransportError):exchange('other.example.test',443,'GET','/',{},None,timeout=25,tls=True)


def test_https_preserves_single_write_header_and_body_contract():
    from ng.ras.sanaei_https import OneWriteHTTPSConnection
    connection=OneWriteHTTPSConnection('panel.example.test',443,timeout=25)
    writes=[]
    connection.send=writes.append
    connection.request('POST','/login',body=b'username=synthetic',headers={'Content-Type':'application/x-www-form-urlencoded'})
    assert len(writes)==1 and writes[0].endswith(b'\r\n\r\nusername=synthetic')
    assert b'Host: panel.example.test' in writes[0]
