"""One-write HTTP/1.1 client for panel HTTPS, ported from the legacy VPN-Plus `backend/shahan/wire.py`.

Some Apache/PHP TLS stacks never complete a POST whose headers and body arrive in separate TLS records (the standard
library's default), so headers and body leave in one write. TLS verification stays on, there are no proxies, bodies are
bounded, and nothing is logged.
"""
import http.client
import json
import socket
import ssl

MAX_BODY = 4 * 1024 * 1024


def build_http_request(method, target, host, port, headers, body=None, host_header=None):
    if body is not None and not isinstance(body, (bytes, bytearray)):
        body = str(body).encode("ascii")
    if host_header is None:
        host_header = host if port in (None, 80, 443) else f"{host}:{port}"
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host_header}"]
    seen = {key.lower() for key in headers}
    if "host" in seen:
        raise ValueError("host_reserved")
    for key, value in headers.items():
        lines.append(f"{key}: {value}")
    if body is not None:
        if "content-length" not in seen:
            lines.append(f"Content-Length: {len(body)}")
    elif method == "POST" and "content-length" not in seen:
        lines.append("Content-Length: 0")
    payload = "\r\n".join(lines).encode("ascii") + b"\r\n\r\n"
    if body:
        payload += bytes(body)
    return payload


def exchange(host, port, method, target, headers, body=None, *, timeout=25, tls=True, server_hostname=None,
             create_connection=None, context=None, host_header=None):
    payload = build_http_request(method, target, host, port, headers, body, host_header=host_header)
    sock = (create_connection or socket.create_connection)((host, port), timeout)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if tls:
            sock = (context or ssl.create_default_context()).wrap_socket(sock, server_hostname=server_hostname or host)
        sock.settimeout(timeout)
        sock.sendall(payload)
        response = http.client.HTTPResponse(sock, method=method)
        response.begin()
        status = response.status
        headers_out = response.getheaders()
        content_type = response.getheader("Content-Type")
        location = response.getheader("Location")
        # A redirect's cookies and Location are in the headers; some TLS multiplexers stall on the unused body.
        data = b"" if status in (301, 302, 303, 307, 308) else _read_complete_json_or_body(response)
        return status, headers_out, data, content_type, location
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _first_json_complete(buf):
    try:
        text = buf.decode("utf-8")
    except UnicodeDecodeError:
        return False
    start = 0
    while start < len(text) and text[start] in " \t\n\r":
        start += 1
    if start >= len(text) or text[start] != "{":
        return False
    try:
        json.JSONDecoder().raw_decode(text, start)
        return True
    except json.JSONDecodeError:
        return False


def _read_complete_json_or_body(response):
    """Stop after the first JSON object: some TLS multiplexers stall after a small envelope while Content-Length claims more."""
    buf = b""
    while len(buf) <= MAX_BODY:
        try:
            chunk = response.read(2048)
        except (TimeoutError, socket.timeout):
            if _first_json_complete(buf):
                return buf
            raise TimeoutError("provider_timeout") from None
        if not chunk:
            break
        buf += chunk
        if len(buf) > MAX_BODY:
            raise ValueError("response_too_large")
        if _first_json_complete(buf):
            return buf
    return buf
