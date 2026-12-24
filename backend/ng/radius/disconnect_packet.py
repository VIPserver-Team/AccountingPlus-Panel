"""RADIUS Disconnect-Request (RFC 5176) with Message-Authenticator.

The destination port is an argument. It has to come from a read of
/radius incoming on that router. RouterOS 7.25 accepts this packet when the
Message-Authenticator is calculated with a zero Request Authenticator and the
Request Authenticator is then the RFC 2866 MD5 over that signed packet.
A random Request Authenticator is ignored.

The reply is only believed when its Response Authenticator checks against the shared secret and the request's authenticator and identifier (``verify_reply``). The
Message-Authenticator of a reply is not verified: RouterOS 6.49 has not been observed, and which authenticator it signs a reply with is not documented.
"""
import hashlib
import hmac
import secrets
import socket
import time
from dataclasses import dataclass


def disconnect_request(secret: bytes, username: str, acct_session_id: str,
                       nas_ip: str, identifier: int = 1) -> bytes:
    if not secret or not username or not acct_session_id:
        raise ValueError("disconnect_fields")
    attributes = b"".join((
        _text(1, username),
        _text(44, acct_session_id),
        _ip(4, nas_ip),
        bytes((80, 18)) + bytes(16),
    ))
    length = 20 + len(attributes)
    zero_header = bytes((40, identifier)) + length.to_bytes(2, "big") + bytes(16)
    digest = hmac.new(secret, zero_header + attributes, hashlib.md5).digest()
    attributes = attributes[:-16] + digest
    authenticator = hashlib.md5(zero_header + attributes + secret).digest()
    return zero_header[:4] + authenticator + attributes


@dataclass(frozen=True)
class DisconnectReply:
    code: int                       # 41 Disconnect-ACK, 42 Disconnect-NAK
    error_cause: int | None = None  # RFC 5176 Error-Cause of a NAK (503: the router has no such session)


def verify_reply(secret: bytes, request: bytes, reply: bytes) -> DisconnectReply | None:
    """The reply to THIS request, authenticated with the shared secret, or None. A datagram that is not an ACK or NAK, answers another identifier, is truncated, or
    whose Response Authenticator (RFC 2865: MD5 over the reply with the REQUEST authenticator and the secret) does not check, is not from the router and is ignored."""
    if len(reply) < 20 or reply[0] not in (41, 42) or reply[1] != request[1]:
        return None
    length = int.from_bytes(reply[2:4], "big")
    if length < 20 or length > len(reply):
        return None
    reply = reply[:length]
    expected = hashlib.md5(reply[:4] + request[4:20] + reply[20:] + secret).digest()
    if not hmac.compare_digest(expected, reply[4:20]):
        return None
    cause, index = None, 20
    while index + 2 <= length:
        kind, size = reply[index], reply[index + 1]
        if size < 2 or index + size > length:
            return None
        if kind == 101 and size == 6:
            cause = int.from_bytes(reply[index + 2:index + 6], "big")
        index += size
    return DisconnectReply(reply[0], cause)


def exchange_disconnect(secret: bytes, username: str, acct_session_id: str, nas_ip: str, port: int, timeout: float = 3.0,
                        identifier: int | None = None) -> DisconnectReply:
    """Send ONE Disconnect-Request and return the router's authenticated ACK or NAK. Datagrams that do not authenticate are ignored; if none does before the timeout,
    TimeoutError. There is no retransmission: a repeated request after a lost ACK would be answered with a NAK for a session that is already gone."""
    packet = disconnect_request(secret, username, acct_session_id, nas_ip, secrets.randbelow(256) if identifier is None else identifier)
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(packet, (nas_ip, port))
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("disconnect_timeout")
            sock.settimeout(left)
            try:
                data, _source = sock.recvfrom(4096)
            except socket.timeout:
                raise TimeoutError("disconnect_timeout") from None
            verified = verify_reply(secret, packet, data)
            if verified is not None:
                return verified


def send_disconnect(secret: bytes, username: str, acct_session_id: str, nas_ip: str,
                   port: int, timeout: float = 3.0) -> int:
    """The reply code of one authenticated exchange. 41 is ACK, 42 is NAK."""
    return exchange_disconnect(secret, username, acct_session_id, nas_ip, port, timeout).code


def _text(code: int, value: str) -> bytes:
    raw = value.encode()
    if len(raw) > 253:
        raise ValueError("attribute_length")
    return bytes((code, len(raw) + 2)) + raw


def _ip(code: int, value: str) -> bytes:
    return bytes((code, 6)) + socket.inet_aton(value)
