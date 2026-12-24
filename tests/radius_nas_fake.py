"""A RouterOS-like `/radius incoming` listener for tests: a real UDP socket that authenticates a Disconnect-Request the way a NAS must (Request Authenticator and
Message-Authenticator checked with the shared secret), finds the session by Acct-Session-Id AND User-Name, and answers ACK or NAK (with Error-Cause) with a proper
Response Authenticator. Modes stage the failures the real network can produce.

It proves our packet and our handling against RFC 5176 as I read it, and against the one RouterOS 7.25 observation recorded in ng/radius/disconnect_packet.py. It is NOT
evidence about RouterOS 6.49.23."""
import hashlib
import hmac
import socket
import threading


def attributes(packet: bytes) -> list[tuple[int, bytes]]:
    out, index = [], 20
    while index + 2 <= len(packet):
        size = packet[index + 1]
        assert size >= 2 and index + size <= len(packet), "malformed attribute"
        out.append((packet[index], packet[index + 2:index + size]))
        index += size
    return out


def response(secret: bytes, request: bytes, code: int, attrs: bytes = b"") -> bytes:
    head = bytes((code, request[1])) + (20 + len(attrs)).to_bytes(2, "big")
    return head + hashlib.md5(head + request[4:20] + attrs + secret).digest() + attrs


class FakeRadiusNas:
    """mode: "normal" answers properly; "silent" never answers; "nak" always refuses (Error-Cause 503); "impostor" answers with a reply signed with another secret;
    "wrong_id" answers an identifier that is not the request's."""

    def __init__(self, secret=b"first-secret-0123456789", mode="normal", sessions=None, on_removed=None):
        self.secret, self.mode, self.on_removed = secret, mode, on_removed
        self.sessions = list(sessions or [])                       # [{"user": ..., "sid": ...}], what the router holds
        self.received: list[dict] = []                              # every datagram: {"valid": bool, "user", "sid", "nas_ip", "code"}
        self.removed: list[dict] = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def close(self):
        self.stop = True
        try:
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"", ("127.0.0.1", self.port))
        except OSError:
            pass
        self.thread.join(timeout=2)
        self.sock.close()

    def _loop(self):
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                return
            if not data or self.stop:
                continue
            reply = self._handle(data)
            if reply is not None:
                self.sock.sendto(reply, addr)

    def _valid(self, data: bytes) -> bool:
        if len(data) < 20 or data[0] != 40 or int.from_bytes(data[2:4], "big") != len(data):
            return False
        zero = data[:4] + bytes(16) + data[20:]
        if not hmac.compare_digest(hashlib.md5(zero + self.secret).digest(), data[4:20]):
            return False                                            # the Request Authenticator (RFC 5176 2.3)
        index = 20
        while index + 2 <= len(data):
            kind, size = data[index], data[index + 1]
            if kind == 80:                                          # Message-Authenticator, computed with a zero Request Authenticator, its own value zeroed
                blank = bytearray(zero)
                blank[index + 2:index + size] = bytes(size - 2)
                return hmac.compare_digest(hmac.new(self.secret, bytes(blank), hashlib.md5).digest(), data[index + 2:index + size])
            index += size
        return True

    def _handle(self, data: bytes):
        attrs = dict(attributes(data)) if len(data) >= 20 else {}
        note = {"valid": self._valid(data), "user": attrs.get(1, b"").decode(), "sid": attrs.get(44, b"").decode(),
                "nas_ip": socket.inet_ntoa(attrs[4]) if 4 in attrs and len(attrs[4]) == 4 else "", "code": data[0] if data else 0}
        self.received.append(note)
        if not note["valid"] or self.mode == "silent":
            return None                                             # a NAS drops what does not authenticate
        if self.mode == "impostor":
            return response(b"not-the-shared-secret", data, 41)
        if self.mode == "wrong_id":
            forged = bytearray(response(self.secret, data, 41))
            forged[1] = (data[1] + 1) % 256
            return bytes(forged)
        found = next((s for s in self.sessions if s["user"] == note["user"] and s["sid"] == note["sid"]), None)
        if self.mode == "nak" or found is None:
            cause = bytes((101, 6)) + (503).to_bytes(4, "big")     # Error-Cause: Session-Context-Not-Found
            return response(self.secret, data, 42, cause)
        self.sessions.remove(found)
        self.removed.append(found)
        if self.on_removed:
            self.on_removed(found)                                  # before the ACK goes out, so a test can have the Accounting-Stop processed first
        return response(self.secret, data, 41)
