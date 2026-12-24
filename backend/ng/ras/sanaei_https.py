"""Operation-local HTTPS keep-alive for Sanaei. System TLS validation; no automatic write retries."""
import http.client
from ng.ras.transport import HttpsTransport, TransportError

MAX_BODY=4_194_304

class OneWriteHTTPSConnection(http.client.HTTPSConnection):
    def _send_output(self, message_body=None, encode_chunked=False):
        # Preserve wire.py's qualified single TLS write; streaming/chunked request bodies are not accepted here.
        if encode_chunked or (message_body is not None and not isinstance(message_body,(bytes,bytearray))):
            raise TransportError('request_body_invalid')
        self._buffer.extend((b'',b''))
        payload=b'\r\n'.join(self._buffer)
        self._buffer.clear()
        self.send(payload+(bytes(message_body) if message_body else b''))

class Exchange:
    def __init__(self):
        self.connection=None
        self.target=None

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection=None

    def __call__(self,host,port,method,target,headers,body,*,timeout,tls,create_connection=None):
        if not tls or create_connection is not None or any(k.lower()=='host' for k in headers):
            raise TransportError('endpoint_invalid')
        if self.target is not None and self.target!=(host,port):
            raise TransportError('path_forbidden')
        self.target=(host,port)
        if self.connection is None:
            # HTTPSConnection uses the default system CA store and hostname validation.
            self.connection=OneWriteHTTPSConnection(host,port,timeout=timeout)
        try:
            send={k:v for k,v in headers.items() if k.lower()!='connection'}
            send['Connection']='keep-alive'
            self.connection.request(method,target,body=body,headers=send)
            response=self.connection.getresponse()
            payload=response.read(MAX_BODY+1)
            if len(payload)>MAX_BODY:
                raise TransportError('response_too_large')
            return response.status,response.getheaders(),payload,response.getheader('Content-Type',''),response.getheader('Location','')
        except Exception:
            # An ambiguous write is never silently replayed. A later idempotent retry reads it back first.
            self.close()
            raise


def transport(endpoint,stack):
    exchange=Exchange()
    stack.callback(exchange.close)
    return HttpsTransport(endpoint,exchange=exchange)
