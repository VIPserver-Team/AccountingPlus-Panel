"""FreeRADIUS exec gateway. FreeRADIUS decrypts the packet; this process only posts JSON to localhost."""

import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone


MAX_RADIUS_SECONDS = (1 << 32) - 1
MAX_FUTURE_SKEW_SECONDS = 300


def build_authorize_body(env: dict[str, str], authenticator_hex: str = "") -> dict:
    challenge = _octets(env.get("MS_CHAP_CHALLENGE"))
    response = _octets(env.get("MS_CHAP2_RESPONSE"))
    password = _text(env.get("USER_PASSWORD"))
    body = {
        "username": _text(env.get("USER_NAME")),
        "auth_type": "pap",
        "nas_ip": _text(env.get("NAS_IP_ADDRESS")) or _text(env.get("PACKET_SRC_IP_ADDRESS")),
        "password": password or None,
        "acct_session_id": _text(env.get("ACCT_SESSION_ID")),
        "calling_station_id": _text(env.get("CALLING_STATION_ID")),
        "authenticator_hex": authenticator_hex,
        "protocol": _text(env.get("NG_PROTOCOL")) or None,
    }
    if challenge is not None and response is not None and len(response) >= 50:
        body["auth_type"] = "mschapv2"
        body["password"] = None
        body["mschap"] = {
            "auth_challenge_hex": challenge.hex(),
            "peer_challenge_hex": response[2:18].hex(),
            "nt_response_hex": response[26:50].hex(),
        }
    return body


def build_accounting_body(env: dict[str, str], authenticator_hex: str = "", *, event_epoch: str | None = None) -> dict:
    timestamp, source = _event_timestamp(event_epoch, env)
    return {
        "status": _text(env.get("ACCT_STATUS_TYPE")),
        "username": _text(env.get("USER_NAME")),
        "nas_ip": _text(env.get("NAS_IP_ADDRESS")) or _text(env.get("PACKET_SRC_IP_ADDRESS")),
        "acct_session_id": _text(env.get("ACCT_SESSION_ID")),
        "event_timestamp": timestamp,
        "event_timestamp_source": source,
        "input_gigawords_present": bool(_text(env.get("ACCT_INPUT_GIGAWORDS"))),
        "output_gigawords_present": bool(_text(env.get("ACCT_OUTPUT_GIGAWORDS"))),
        "input_octets": _int(env.get("ACCT_INPUT_OCTETS")),
        "input_gigawords": _int(env.get("ACCT_INPUT_GIGAWORDS")),
        "output_octets": _int(env.get("ACCT_OUTPUT_OCTETS")),
        "output_gigawords": _int(env.get("ACCT_OUTPUT_GIGAWORDS")),
        "authenticator_hex": authenticator_hex,
        "packet_id": _int(env.get("PACKET_ID")),
        "class_id": _text(env.get("CLASS")),
        "framed_ip": _text(env.get("FRAMED_IP_ADDRESS")) or None,
        "calling_station_id": _text(env.get("CALLING_STATION_ID")),
        "called_station_id": _text(env.get("CALLED_STATION_ID")),
        "nas_port_id": _text(env.get("NAS_PORT_ID")),
        "connect_info": _text(env.get("CONNECT_INFO")),
        "nas_port_type": _text(env.get("NAS_PORT_TYPE")),
        "service_type": _text(env.get("SERVICE_TYPE")),
        "counters_present": any(env.get(name) not in (None, "") for name in (
            "ACCT_INPUT_OCTETS", "ACCT_OUTPUT_OCTETS",
            "ACCT_INPUT_GIGAWORDS", "ACCT_OUTPUT_GIGAWORDS",
        )),
    }


REST_ACCOUNTING_ATTRIBUTES = (
    "Acct-Status-Type", "User-Name", "NAS-IP-Address", "Acct-Session-Id", "Event-Timestamp", "Acct-Delay-Time",
    "Acct-Input-Octets", "Acct-Input-Gigawords", "Acct-Output-Octets", "Acct-Output-Gigawords", "Packet-Id",
    "Class", "Framed-IP-Address", "Calling-Station-Id", "Called-Station-Id", "NAS-Port-Id", "Connect-Info",
    "NAS-Port-Type", "Service-Type", "Tmp-String-6", "Tmp-String-7", "Tmp-String-8",
)


def build_rest_accounting_body(attributes: dict) -> dict:
    """Normalize the FreeRADIUS 3.2 REST JSON VP list like the Python bridge."""
    env = {}
    for name in REST_ACCOUNTING_ATTRIBUTES:
        if name not in attributes:
            continue
        attribute = attributes[name]
        if not isinstance(attribute, dict):
            raise ValueError("invalid_rest_attribute")
        values = attribute.get("value")
        if not isinstance(values, list) or not values or type(values[-1]) not in (str, int):
            raise ValueError("invalid_rest_attribute")
        env[name.upper().replace("-", "_")] = str(values[-1])
    env["PACKET_SRC_IP_ADDRESS"] = env.get("TMP_STRING_6", "")
    return build_accounting_body(env, env.get("TMP_STRING_7", ""), event_epoch=env.get("TMP_STRING_8"))


def authorize_reply(status: int, payload: dict, mschap_ident: int | None = None) -> tuple[int, tuple]:
    if status == 200 and payload.get("decision") == "accept":
        attributes = [("Class", str(payload.get("class", "")))]
        for attribute, key in (
            ("Session-Timeout", "session_timeout"),
            ("Idle-Timeout", "idle_timeout"),
            ("Acct-Interim-Interval", "interim_seconds"),
        ):
            value = payload.get(key)
            if isinstance(value, int):
                attributes.append((attribute, str(value)))
        success = payload.get("mschap2_success")
        if isinstance(success, str) and success.startswith("S=") and mschap_ident is not None:
            raw = bytes((mschap_ident,)) + success.encode()
            attributes.append(("MS-CHAP2-Success", "0x" + raw.hex()))
        return 0, tuple(attributes)
    return 1, (("Reply-Message", "access_denied"),)


def render_authorize(status: int, payload: dict, mschap_ident: int | None = None) -> tuple[int, str]:
    code, attributes = authorize_reply(status, payload, mschap_ident)
    return code, "".join(f'{name} := "{value}"\n' if name in {"Class", "Reply-Message"}
                         else f"{name} := {value}\n" for name, value in attributes)


def render_accounting(status: int, payload: dict) -> tuple[int, str]:
    if status == 200 and payload.get("ok") is True:
        return 0, ""
    return 1, ""


def main(argv: list[str] | None = None, env: dict[str, str] | None = None) -> int:
    argv = list(sys.argv if argv is None else argv)
    env = os.environ if env is None else env
    kind = argv[1] if len(argv) > 1 else ""
    authenticator = argv[2] if len(argv) > 2 else ""
    token = env.get("NG_RADIUS_TOKEN") or _token_file()
    base = env.get("NG_RADIUS_API", "http://127.0.0.1:8080").rstrip("/")
    if kind == "authorize":
        request = build_authorize_body(env, authenticator)
        response = _octets(env.get("MS_CHAP2_RESPONSE"))
        ident = response[0] if response else None
        status, payload = _post(f"{base}/internal/radius/authorize", token, request)
        code, text = render_authorize(status, payload, ident)
    elif kind == "accounting":
        epoch_arg = argv[3].removeprefix("epoch=") if len(argv) > 3 else None
        try:
            request = build_accounting_body(env, authenticator, event_epoch=epoch_arg)
        except ValueError as error:
            print(str(error), file=sys.stderr)
            return 1
        status, payload = _post(f"{base}/internal/radius/accounting", token, request)
        code, text = render_accounting(status, payload)
    else:
        return 1
    sys.stdout.write(text)
    return code


def _token_file() -> str:
    return open(os.environ.get("NG_RADIUS_TOKEN_FILE", "/etc/vpnplus-nextgen/radius.token"), encoding="utf-8").read().strip()


def _post(url: str, token: str, body: dict) -> tuple[int, dict]:
    request = urllib.request.Request(
        url, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "X-NG-Radius-Token": token},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode())
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode()
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {}
        return exc.code, payload


def _text(value: str | None) -> str:
    if not value:
        return ""
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1]
    if text[:2].lower() == "0x":
        try:
            decoded = bytes.fromhex(text[2:]).decode()
        except ValueError:
            return text
        if decoded.isprintable():
            return decoded
    return text


def _octets(value: str | None) -> bytes | None:
    if not value:
        return None
    text = value.strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1]
    if text[:2].lower() == "0x":
        text = text[2:]
    text = text.replace(" ", "")
    if not text or len(text) % 2:
        return None
    try:
        return bytes.fromhex(text)
    except ValueError:
        return None


def _int(value: str | None) -> int:
    try:
        return int(value or "0")
    except ValueError:
        return 0


def _radius_seconds(value: str, error: str) -> int:
    if not value.isascii() or not value.isdecimal() or len(value) > 10:
        raise ValueError(error)
    seconds = int(value)
    if seconds > MAX_RADIUS_SECONDS:
        raise ValueError(error)
    return seconds


def _event_timestamp(explicit_epoch: str | None, env: dict[str, str]) -> tuple[str, str]:
    received = int(datetime.now(timezone.utc).timestamp())
    # FreeRADIUS exec exports date attributes as localized strings. The site
    # supplies the integer expansion separately. Numeric environment values
    # remain supported for callers already passing the RADIUS epoch.
    value = _text(explicit_epoch) or _text(env.get("EVENT_TIMESTAMP"))
    if value:
        epoch = _radius_seconds(value, "invalid_event_timestamp")
        if not 0 < epoch <= received + MAX_FUTURE_SKEW_SECONDS:
            raise ValueError("invalid_event_timestamp")
        source = "nas"
    else:
        delay = _text(env.get("ACCT_DELAY_TIME"))
        seconds = _radius_seconds(delay, "invalid_acct_delay_time") if delay else 0
        epoch = received - seconds
        if epoch <= 0:
            raise ValueError("invalid_acct_delay_time")
        source = "delay" if delay else "receive"
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(), source


if __name__ == "__main__":
    raise SystemExit(main())
