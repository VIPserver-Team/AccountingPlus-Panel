"""Optional FreeRADIUS 3.2 Python transport for AccountingPlus."""

from http.client import HTTPConnection, HTTPException
from ipaddress import ip_address
import json
import os
from urllib.parse import urlsplit

import radiusd

from bridge import (
    _octets,
    _token_file,
    authorize_reply,
    build_accounting_body,
    build_authorize_body,
    render_accounting,
)


MAX_REPLY_BYTES = 65536


def _request_attributes(vps):
    env = {name.upper().replace("-", "_"): value for name, value in vps}
    env["PACKET_SRC_IP_ADDRESS"] = env.get("TMP_STRING_6", "")
    return env, env.get("TMP_STRING_7", "")


def _post(path, payload):
    upstream = urlsplit(os.environ.get("NG_RADIUS_API", "http://127.0.0.1:8080"))
    if (upstream.scheme != "http" or not upstream.hostname or upstream.username or upstream.password
            or upstream.path not in {"", "/"} or upstream.query or upstream.fragment
            or not ip_address(upstream.hostname).is_loopback):
        raise ValueError("radius_upstream_must_be_loopback")
    token = _token_file()
    connection = HTTPConnection(upstream.hostname, upstream.port, timeout=5)
    try:
        connection.request("POST", path, json.dumps(payload).encode(),
                           {"Content-Type": "application/json", "X-NG-Radius-Token": token})
        response = connection.getresponse()
        data = response.read(MAX_REPLY_BYTES + 1)
        if len(data) > MAX_REPLY_BYTES:
            raise ValueError("radius_reply_too_large")
        value = json.loads(data)
        return response.status, value if isinstance(value, dict) else {}
    finally:
        connection.close()


def authorize(vps):
    try:
        env, authenticator = _request_attributes(vps)
        body = build_authorize_body(env, authenticator)
        response = _octets(env.get("MS_CHAP2_RESPONSE"))
        status, payload = _post("/internal/radius/authorize", body)
        code, attributes = authorize_reply(status, payload, response[0] if response else None)
    except (HTTPException, OSError, ValueError):
        return radiusd.RLM_MODULE_FAIL
    outcome = radiusd.RLM_MODULE_OK if code == 0 else radiusd.RLM_MODULE_REJECT
    return outcome, attributes, ()


def accounting(vps):
    try:
        env, authenticator = _request_attributes(vps)
        body = build_accounting_body(env, authenticator, event_epoch=env.get("TMP_STRING_8"))
        code, _ = render_accounting(*_post("/internal/radius/accounting", body))
    except (HTTPException, OSError, ValueError):
        code = 1
    return radiusd.RLM_MODULE_OK if code == 0 else radiusd.RLM_MODULE_FAIL
