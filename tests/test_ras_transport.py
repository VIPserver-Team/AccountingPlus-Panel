"""The real panel transport, exercised against a local plain-HTTP loopback server (the only plain HTTP it ever accepts)."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from ng.ras.transport import HttpsTransport, TransportError


class Handler(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *args):
        pass

    def _reply(self, status, body=b"", headers=()):
        self.send_response(status)
        for key, value in headers:
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        Handler.seen.append((self.command, self.path, self.headers.get("Cookie", "")))
        if self.path.startswith("/p/login.php"):
            self._reply(200, b"<form>", [("Set-Cookie", "PHPSESSID=abc123; Path=/; HttpOnly")])
        elif self.path.startswith("/p/redirect"):
            self._reply(302, b"", [("Location", "login.php")])
        elif self.path.startswith("/sub.php"):
            self._reply(200, b"vless://x")
        else:
            self._reply(200, json.dumps({"ok": True, "path": self.path}).encode())

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        Handler.seen.append((self.command, self.path, self.headers.get("Cookie", ""), self.headers.get("Content-Type", ""), body))
        self._reply(200, json.dumps({"echo": body}).encode())


@pytest.fixture()
def base():
    Handler.seen = []
    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/p/"
    server.shutdown()


def test_cookies_json_forms_queries_redirects_and_root_requests(base):
    t = HttpsTransport(base, loopback_http=True)
    assert t("GET", "login.php")[0] == 200 and t.cookies == {"PHPSESSID": "abc123"}
    status, data, raw = t("GET", "api_index.php", query={"token": "t", "search[value]": "a b"})
    assert status == 200 and data["ok"] is True and "search%5Bvalue%5D=a+b" in data["path"]
    assert Handler.seen[-1][2] == "PHPSESSID=abc123"                              # the session cookie is replayed
    status, data, raw = t("POST", "newuser.php", form={"a": "1", "users[]": ["x", "y"]})
    assert "a=1" in data["echo"] and Handler.seen[-1][3] == "application/x-www-form-urlencoded"
    status, data, raw = t("POST", "x", json_body={"k": "v"})
    assert json.loads(data["echo"]) == {"k": "v"} and Handler.seen[-1][3] == "application/json"
    assert t("GET", "redirect") == (302, {}, "login.php")                         # redirects are never followed; raw is Location
    assert t("GET", "/sub.php?x=1", root=True)[2] == "vless://x"                  # root-relative: not under the panel prefix


def test_unsafe_endpoints_methods_and_paths_are_refused():
    for bad in ("http://example.com/", "https://user:pw@example.com/", "https://example.com/?q=1", "https://ex ample.com/",
                "https://example.com/../x", "ftp://example.com/", "http://127.0.0.1:1/"):
        with pytest.raises(TransportError, match="endpoint_invalid"):
            HttpsTransport(bad)
    t = HttpsTransport("https://example.com/p/", exchange=lambda *a, **k: (200, [], b"{}", None, None))
    for path in ("../etc", "//evil.com/x", "http://evil.com/", "a\\b"):
        with pytest.raises(TransportError, match="path_forbidden"):
            t("GET", path)
    with pytest.raises(TransportError, match="method_forbidden"):
        t("DELETE", "x")


def test_a_failing_connection_is_reported_as_unreachable_without_detail():
    t = HttpsTransport("http://127.0.0.1:1/", loopback_http=True, timeout=1)
    with pytest.raises(TransportError, match="provider_unreachable"):
        t("GET", "login.php")


def test_the_default_client_factory_uses_the_real_transport_for_every_supported_panel_without_a_switch(monkeypatch):
    from ng.api.app import create_app
    app = create_app("sqlite://", "radius-token")
    ras = app.state.ras
    assert ras.transport_for is None and ras.contactable(type("R", (), {"kind": "shahan"})()) is True
    assert ras.contactable(type("R", (), {"kind": "unknown"})()) is False
