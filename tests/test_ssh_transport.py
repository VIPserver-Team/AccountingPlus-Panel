"""The panel transport over SSH+curl: the request travels as a curl config on stdin, and the response is parsed like the HTTPS one."""
import json
import re
from urllib.parse import parse_qsl

import pytest

from ng.ras.sanaei import PanelError, SanaeiClient
from ng.ras.transport import SshCurlTransport, TransportError
from tests.test_sanaei_routes import RoutePanel


def unquote(value):
    return re.sub(r'\\(["\\nrt])', lambda m: {"n": "\n", "r": "\r", "t": "\t"}.get(m.group(1), m.group(1)), value)


class Server:
    """Plays the panel's host: it reads the curl config, calls a fake panel in-process and answers like `curl -i`."""

    def __init__(self, panel):
        self.panel, self.seen, self.commands = panel, [], []

    def __call__(self, command, timeout=60, stdin=None):
        self.commands.append(command)
        assert command == "curl -K -", "nothing but the fixed command may be on the command line"
        cfg = {}
        for line in stdin.splitlines():
            key, _, rest = line.partition(" = ")
            cfg.setdefault(key, []).append(unquote(rest[1:-1]) if rest.startswith('"') else rest)
        self.seen.append(cfg)
        url = cfg["url"][0]
        path = re.sub(r"^https?://127\.0\.0\.1:\d+/panelbase", "", url)
        headers = dict(h.split(": ", 1) for h in cfg.get("header", []))
        body = cfg.get("data-binary", [None])[0]
        form = json_body = None
        if body is not None:
            if headers.get("Content-Type") == "application/json":
                json_body = json.loads(body)
            else:
                form = dict(parse_qsl(body))
        method = cfg["request"][0]
        code, data, raw = self.panel(method, path, form=form, json_body=json_body, headers=headers)
        if path == "/" and code == 200:
            return 0, f"HTTP/1.1 200 OK\r\nSet-Cookie: session=abc; Path=/\r\nContent-Type: text/html\r\n\r\n{raw}"
        text = json.dumps(data) if data else raw
        return 0, f"HTTP/1.1 {code} X\r\nContent-Type: application/json\r\n\r\n{text}"


def client(panel=None):
    panel = panel or RoutePanel()
    server = Server(panel)
    c = SanaeiClient(SshCurlTransport(server, "http://127.0.0.1:2053/panelbase"))
    return c, server, panel


def test_login_and_calls_work_through_ssh_without_secrets_on_any_command_line():
    c, server, panel = client()
    c.login("admin", "pw-very-secret")
    assert c.health is not None and c.inbounds() == []
    assert set(server.commands) == {"curl -K -"}
    login = next(cfg for cfg in server.seen if cfg["url"][0].endswith("/login"))
    assert "username=admin&password=pw-very-secret" in login["data-binary"][0]            # in the stdin config, not on a command line
    assert any("X-CSRF-Token: tok" in h for h in login["header"])
    later = server.seen[-1]
    assert any(h.startswith("Cookie: session=abc") for h in later["header"])            # the session cookie is kept and sent back


def test_json_bodies_and_the_template_update_survive_the_quoting():
    c, server, panel = client()
    c.login("admin", "pw")
    assert c.update_xray(lambda config: dict(config, marker='quote " backslash \\ end')) is True
    assert panel.template["marker"] == 'quote " backslash \\ end'


@pytest.mark.parametrize("url", ["https://panel.example/x", "http://10.0.0.5:2053/x", "http://127.0.0.1/x", "http://127.0.0.1:2053/../x",
                                 "http://u:p@127.0.0.1:2053/x", "ftp://127.0.0.1:2053/x"])
def test_only_a_loopback_panel_with_a_port_is_accepted(url):
    with pytest.raises(TransportError, match="endpoint_invalid"):
        SshCurlTransport(lambda *a, **k: (0, ""), url)


def test_an_unreachable_server_and_a_garbled_answer_are_errors_not_successes():
    down = SshCurlTransport(lambda *a, **k: (255, ""), "http://127.0.0.1:2053/x")
    with pytest.raises(TransportError, match="provider_unreachable"):
        down("GET", "/")
    garbled = SshCurlTransport(lambda *a, **k: (0, "<html>no status line</html>"), "http://127.0.0.1:2053/x")
    with pytest.raises(TransportError, match="response_invalid"):
        garbled("GET", "/")
