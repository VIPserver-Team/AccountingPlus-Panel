"""Open Panel: the Owner reaches a Sanaei panel's own web interface through AccountingPlus, with no management port opened.

The panel here is a FIXTURE that behaves the way 3x-ui is documented to: pages that write their own base path into links and scripts, a cookie session set by a login
POST, a redirect to the login page when there is no session, a JSON API, and a binary asset. What these tests prove is the gateway's own behaviour: who may open a
session, what it forwards, what it rewrites and what it refuses. They do NOT prove that a real 3x-ui renders correctly behind the rewrite, or that a dedicated host,
certificate and reverse-proxy rule exist: that is the live check in docs/ras/MANAGEMENT-GATEWAY.md.
"""
import base64
import json

import pytest

from ng.models import AuditEvent, RasEndpoint, TunnelServer
from ng.ras import gateway as gw
from ng.timeutil import utcnow
from tests.test_tunnels_service import World

BASE = "AbCdEfGhIjKl"
PNG = bytes(range(256)) * 4


class FixturePanel:
    """`raw(method, path, headers, body) -> (status, [(header, value)], bytes)`, the shape SshRawCurl returns."""

    def __init__(self):
        self.calls = []

    def __call__(self, method, path, headers, body):
        self.calls.append((method, path, dict(headers), body))
        p = path.split("?")[0]
        cookie = headers.get("Cookie", "")
        if p in (f"/{BASE}/", f"/{BASE}"):
            html = (f'<html><head><link href="/{BASE}/assets/app.css"><script>window.basePath = "/{BASE}/";</script>'
                    f'<script src="/{BASE}/assets/app.js"></script></head><body>login</body></html>')
            return 200, [("Content-Type", "text/html; charset=utf-8"), ("Content-Security-Policy", "default-src *"), ("Content-Length", str(len(html)))], html.encode()
        if p == f"/{BASE}/login" and method == "POST":
            ok = b"password=right" in (body or b"")
            heads = [("Content-Type", "application/json")]
            if ok:
                heads.append(("Set-Cookie", f"3x-ui=SESSION; Path=/{BASE}/; Domain=127.0.0.1; HttpOnly; Max-Age=3600"))
            return 200, heads, json.dumps({"success": ok}).encode()
        if p == f"/{BASE}/panel/":
            if "3x-ui=SESSION" not in cookie:
                return 302, [("Location", f"/{BASE}/")], b""
            return 200, [("Content-Type", "text/html")], f'<script>var base="/{BASE}/";</script>inbounds'.encode()
        if p == f"/{BASE}/panel/api/inbounds/list" and method == "POST":
            return 200, [("Content-Type", "application/json")], json.dumps({"success": True, "obj": [{"remark": f"/{BASE}/ stays in data"}]}).encode()
        if p == f"/{BASE}/assets/app.js":
            return 200, [("Content-Type", "application/javascript")], f'axios.defaults.baseURL = "/{BASE}/";'.encode()
        if p == f"/{BASE}/assets/logo.png":
            return 200, [("Content-Type", "image/png")], PNG
        if p == f"/{BASE}/go-away":
            return 302, [("Location", "http://evil.example/steal")], b""
        return 404, [("Content-Type", "text/plain")], b"no"


@pytest.fixture
def g(monkeypatch):
    w = World()
    w.app.state.jobs.inline = True
    panel = FixturePanel()
    with w.app.state.sessions() as db:
        server = TunnelServer(id="s" * 32, name="iran-1", host="203.0.113.10", ssh_port=22, ssh_user="root", auth_kind="password", ssh_target="root@203.0.113.10",
                              role="source", host_key="k", host_fp="fp", created_at=utcnow())
        db.add(server)
        db.add(RasEndpoint(id="e" * 32, kind="sanaei", name="Proxy-sanaei", endpoint=f"http://127.0.0.1:2053/{BASE}/", ssh_server_id=server.id, origin="installed",
                           status="unverified", created_at=utcnow()))
        db.add(RasEndpoint(id="f" * 32, kind="sanaei", name="By-url", endpoint="https://panel.example/x/", origin="existing", status="unverified", created_at=utcnow()))
        db.commit()
    w.app.state.gateway.raw_for = lambda row: panel
    w.app.state.gateway.public_base = "https://panel.example.net"
    w.panel, w.ep = panel, "e" * 32
    return w


def confirm(g):
    assert g.post("/api/me/confirm-password", {"password": "owner-password"}).status_code == 200


def open_session(g):
    confirm(g)
    out = g.post(f"/api/ras/endpoint/{g.ep}/gateway")
    assert out.status_code == 200, out.text
    return out.json()


def get(g, url, **kw):
    return g.http.request(kw.pop("method", "GET"), "/gw" + url.removeprefix("https://panel.example.net"), **kw)


def test_without_the_dedicated_host_it_says_exactly_what_is_missing_and_opens_nothing(g):
    g.app.state.gateway.public_base = ""
    status = g.http.get(f"/api/ras/endpoint/{g.ep}/gateway", headers=g.auth).json()
    assert status["configured"] is False and status["eligible"] is True and len(status["requirements"]) == 4
    confirm(g)
    refused = g.post(f"/api/ras/endpoint/{g.ep}/gateway")
    assert refused.status_code == 400 and refused.json()["detail"] == "gateway_not_configured"


def test_only_the_owner_with_a_fresh_password_opens_a_session_and_each_open_is_audited(g):
    # the Administrator is no longer asked for the password again (BUG-010); an operator without the permission is still refused
    operator = g.login("op", "op-password")
    assert g.post(f"/api/ras/endpoint/{g.ep}/gateway", {}, operator).status_code in (401, 403)
    assert g.http.get(f"/api/ras/endpoint/{g.ep}/gateway", headers=operator).status_code in (401, 403)
    opened = open_session(g)
    assert opened["url"].startswith("https://panel.example.net/") and opened["url"].endswith(f"/{BASE}/") and opened["login_path"] == f"/{BASE}/"
    with g.app.state.sessions() as db:
        events = [e for e in db.query(AuditEvent).all() if e.action == "sanaei.gateway.open"]
    assert len(events) == 1 and opened["url"].split("/")[3] not in (events[0].detail or "")       # the token itself is never written to the audit trail


def test_a_panel_without_a_server_or_a_login_path_is_not_offered_the_gateway(g):
    confirm(g)
    by_url = g.post(f"/api/ras/endpoint/{'f' * 32}/gateway")
    assert by_url.status_code == 400 and by_url.json()["detail"] == "gateway_needs_a_server"
    with g.app.state.sessions() as db:
        db.get(RasEndpoint, g.ep).endpoint = "http://127.0.0.1:2053/"
        db.commit()
    assert g.post(f"/api/ras/endpoint/{g.ep}/gateway").json()["detail"] == "gateway_needs_a_login_path"


def test_the_pages_stay_inside_the_gateway_the_login_cookie_is_scoped_and_the_panels_own_login_is_still_needed(g):
    url = open_session(g)["url"]
    token = url.split("/")[3]
    page = get(g, url)
    assert page.status_code == 200
    body = page.text
    assert f'"/{token}/{BASE}/"' in body and f'href="/{token}/{BASE}/assets/app.css"' in body and f'src="/{token}/{BASE}/assets/app.js"' in body
    assert page.headers["referrer-policy"] == "no-referrer" and "no-store" in page.headers["cache-control"]
    assert "content-security-policy" not in page.headers                                       # the dedicated host's own rule decides it, never the panel's
    redirect = get(g, f"{url}panel/", follow_redirects=False)                                    # no session at the panel yet: its own redirect stays INSIDE the gateway
    assert redirect.status_code == 302 and redirect.headers["location"] == f"/{token}/{BASE}/"
    form = {"content-type": "application/x-www-form-urlencoded"}
    wrong = get(g, f"{url}login", method="POST", content=b"username=admin&password=bad", headers=form)
    assert "set-cookie" not in wrong.headers
    right = get(g, f"{url}login", method="POST", content=b"username=admin&password=right", headers=form)
    cookie = right.headers["set-cookie"]
    assert f"Path=/{token}/{BASE}/" in cookie and "Domain" not in cookie and "HttpOnly" in cookie and "Secure" in cookie
    inside = get(g, f"{url}panel/", headers={"cookie": "3x-ui=SESSION"})
    assert inside.status_code == 200 and f'"/{token}/{BASE}/"' in inside.text
    data = get(g, f"{url}panel/api/inbounds/list", method="POST", content=b"{}", headers={"content-type": "application/json", "x-csrf-token": "T"})
    assert data.json()["obj"][0]["remark"] == f"/{BASE}/ stays in data"                         # JSON is passed through untouched
    assert g.panel.calls[-1][2]["X-CSRF-Token"] == "T"


def test_a_binary_asset_arrives_byte_for_byte_and_a_redirect_elsewhere_is_never_followed(g):
    url = open_session(g)["url"]
    assert get(g, f"{url}assets/logo.png").content == PNG
    away = get(g, f"{url}go-away", follow_redirects=False)
    assert away.status_code == 302 and "location" not in away.headers


def test_nothing_outside_the_panels_own_path_and_no_credential_of_accountingplus_is_forwarded(g):
    url = open_session(g)["url"]
    token = url.split("/")[3]
    for bad in (f"/gw/{token}/other/", f"/gw/{token}/{BASE}/../x", f"/gw/{token}/{BASE}/a//b"):
        assert g.http.get(bad).status_code == 404, bad
    assert get(g, f"{url}x", method="DELETE").status_code == 405
    assert get(g, f"{url}login", method="POST", content=b"\x00\xff", headers={"content-type": "application/octet-stream"}).status_code == 415
    assert get(g, f"{url}login", method="POST", content=b"x" * (gw.MAX_REQUEST + 1), headers={"content-type": "application/json"}).status_code == 413
    get(g, url, headers={"authorization": "Bearer SECRET", "x-forwarded-for": "9.9.9.9", "referer": "https://acc/", "cookie": "3x-ui=SESSION"})
    sent = g.panel.calls[-1][2]
    assert "Authorization" not in sent and "Referer" not in sent and not any("SECRET" in v for v in sent.values()) and sent["Cookie"] == "3x-ui=SESSION"


def test_a_session_is_one_per_panel_expires_and_can_be_closed(g):
    first = open_session(g)["url"]
    second = open_session(g)["url"]
    assert get(g, first).status_code == 404 and get(g, second).status_code == 200              # a new session ends the old one
    clock = [g.app.state.gateway.clock()]
    g.app.state.gateway.clock = lambda: clock[0]
    third = open_session(g)["url"]
    assert get(g, third).status_code == 200
    clock[0] += gw.TTL - 10
    assert get(g, third).status_code == 200                                                        # use renews it...
    clock[0] += gw.TTL - 10
    assert get(g, third).status_code == 200
    clock[0] += gw.MAX_LIFE                                                                       # ...but never past the cap
    assert get(g, third).status_code == 404
    fourth = open_session(g)["url"]
    assert g.post(f"/api/ras/endpoint/{g.ep}/gateway/close").json() == {"closed": True}
    assert get(g, fourth).status_code == 404
    assert g.http.get("/gw/short/x").status_code == 404                                           # a malformed token is not even looked up


def test_the_ssh_curl_request_carries_credentials_on_stdin_and_decodes_the_answer():
    raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: a=b\r\n\r\n" + PNG
    seen = {}

    def run(script, timeout, stdin):
        seen["script"], seen["stdin"] = script, stdin
        return 0, base64.b64encode(raw).decode() + "\nrc=0\n"
    status, headers, body = gw.SshRawCurl(run, "http://127.0.0.1:2053/x/")("POST", "/x/login", {"Cookie": "3x-ui=SECRETCOOKIE", "Content-Type": "application/json"}, b'{"a":"q\\"uote"}')
    assert (status, body) == (200, PNG) and ("Set-Cookie", "a=b") in headers
    assert "SECRETCOOKIE" in seen["stdin"] and "SECRETCOOKIE" not in seen["script"] and 'url = "http://127.0.0.1:2053/x/login"' in seen["stdin"]
    with pytest.raises(gw.GatewayError):
        gw.SshRawCurl(lambda *a: (0, "e30=\nrc=7\n"), "http://127.0.0.1:2053/x/")("GET", "/x/", {}, None)
    with pytest.raises(gw.GatewayError):
        gw.SshRawCurl(run, "http://evil.example:2053/x/")


def test_the_gateway_runner_multiplexes_only_when_asked_and_keeps_the_pinned_host_key(monkeypatch, tmp_path):
    from ng.ras.gateway_runner import GatewayRunner
    runner = GatewayRunner(host="203.0.113.10", port=22, user="root", auth_kind="password", secret="pw", host_key="203.0.113.10 ssh-ed25519 AAAAC3Fake")
    monkeypatch.delenv("NG_GATEWAY_SSH_MUX", raising=False)
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    plain, _ = runner._argv(str(tmp_path / "a"), "true")
    assert "ControlMaster=auto" not in plain and "StrictHostKeyChecking=yes" in plain
    monkeypatch.setenv("NG_GATEWAY_SSH_MUX", "1")
    muxed, _ = runner._argv(str(tmp_path / "b"), "true")
    assert "ControlMaster=auto" in muxed and muxed[-2:] == ["root@203.0.113.10", "true"] and "StrictHostKeyChecking=yes" in muxed
