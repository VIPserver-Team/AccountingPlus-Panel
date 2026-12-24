"""The real transport the Sanaei and Shahan clients call: `transport(method, path, form, json_body, headers, query)`.

It returns `(status, data, raw)` where `data` is the parsed JSON object (or {}) and `raw` is the response text. For a
redirect `raw` is the `Location` header, because both panels signal a failed login by redirecting back to the login page.

Safety: HTTPS only (plain HTTP only for 127.0.0.1 in tests), TLS verification on, no proxies, redirects never followed,
requests only to the host and path prefix the endpoint was registered with, bounded bodies and time. A cookie jar keeps the
panel session for the life of one transport object. Nothing is logged and no credential is stored here.
"""
import json
import re
from http.cookies import SimpleCookie
from urllib.parse import urlencode, urlsplit

from ng.ras import wire


class TransportError(ValueError):
    pass


_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
_PATH = re.compile(r"^/[A-Za-z0-9_./-]*$")


class HttpsTransport:
    def __init__(self, base_url: str, *, timeout: int = 25, loopback_http: bool = False, connector=None, exchange=None):
        parsed = urlsplit((base_url or "").strip())
        loopback = loopback_http and parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
        if ((parsed.scheme != "https" and not loopback) or not parsed.hostname or not _HOST.fullmatch(parsed.hostname)
                or parsed.username or parsed.password or parsed.query or parsed.fragment
                or not _PATH.match(parsed.path or "/") or ".." in (parsed.path or "")):
            raise TransportError("endpoint_invalid")
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise TransportError("endpoint_invalid")
        self.host, self.tls = parsed.hostname, not loopback
        self.port = parsed.port or (443 if self.tls else 80)
        self.prefix = (parsed.path or "/").rstrip("/")
        self.timeout, self.connector, self.cookies = timeout, connector, {}
        self._exchange = exchange or wire.exchange

    def _target(self, path: str, query, root: bool = False) -> str:
        if not path or ".." in path or "\\" in path or path.startswith("//") or "://" in path:
            raise TransportError("path_forbidden")
        target = ("" if root else self.prefix) + "/" + path.lstrip("/")
        return target + ("?" + urlencode(query, doseq=True) if query else "")

    def __call__(self, method, path, form=None, json_body=None, headers=None, query=None, root=False):
        if method not in {"GET", "POST"}:
            raise TransportError("method_forbidden")
        send = {"Accept": "application/json,text/html", "User-Agent": "AccountingPlus-panel-client", "Connection": "close"}
        send.update(headers or {})
        if self.cookies:
            send["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        body = None
        if json_body is not None:
            body, send["Content-Type"] = json.dumps(json_body).encode(), "application/json"
        elif form is not None:
            body, send["Content-Type"] = urlencode(form, doseq=True).encode(), "application/x-www-form-urlencoded"
        try:
            status, header_rows, data, _ctype, location = self._exchange(
                self.host, self.port, method, self._target(path, query, root), send, body, timeout=self.timeout,
                tls=self.tls, create_connection=self.connector)
        except TransportError:
            raise
        except Exception:
            raise TransportError("provider_unreachable") from None
        for key, value in header_rows:
            if key.lower() == "set-cookie":
                jar = SimpleCookie()
                try:
                    jar.load(value)
                except Exception:
                    continue
                self.cookies.update({name: morsel.value for name, morsel in jar.items()})
        if 300 <= status < 400:
            return status, {}, location or ""
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise TransportError("response_invalid") from None
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = {}
        return status, parsed if isinstance(parsed, dict) else {}, text


def _curl_quote(value: str) -> str:
    """A value inside the double quotes of a curl config line."""
    return (value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t"))


class SshCurlTransport:
    """The panel transport for a panel that has no TLS: each request is a curl on the panel's own server, over SSH, to its loopback.

    Same call signature and return value as HttpsTransport. The request (URL, cookie, CSRF header, body) is sent to curl as a config
    on stdin, so no credential or session token appears in a process list on either machine, and the panel's login never crosses
    the Internet in clear text. `run(command, timeout, stdin) -> (exit_status, output)` is the server's SSH runner.
    """

    def __init__(self, run, base_url: str, *, timeout: int = 25):
        parsed = urlsplit((base_url or "").strip())
        if (parsed.scheme not in {"http", "https"} or parsed.hostname not in {"127.0.0.1", "localhost"} or parsed.username or parsed.password
                or parsed.query or parsed.fragment or not _PATH.match(parsed.path or "/") or ".." in (parsed.path or "")):
            raise TransportError("endpoint_invalid")
        if parsed.port is None or not 1 <= parsed.port <= 65535:
            raise TransportError("endpoint_invalid")
        self.run, self.scheme, self.port = run, parsed.scheme, parsed.port
        self.prefix, self.timeout, self.cookies = (parsed.path or "/").rstrip("/"), timeout, {}

    _target = HttpsTransport._target

    def __call__(self, method, path, form=None, json_body=None, headers=None, query=None, root=False):
        if method not in {"GET", "POST"}:
            raise TransportError("method_forbidden")
        send = {"Accept": "application/json,text/html", "User-Agent": "AccountingPlus-panel-client"}
        send.update(headers or {})
        if self.cookies:
            send["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        body = None
        if json_body is not None:
            body, send["Content-Type"] = json.dumps(json_body), "application/json"
        elif form is not None:
            body, send["Content-Type"] = urlencode(form, doseq=True), "application/x-www-form-urlencoded"
        lines = [f'url = "{self.scheme}://127.0.0.1:{self.port}{_curl_quote(self._target(path, query, root))}"', f'request = "{method}"',
                 "silent", "show-error", "include", f"max-time = {int(self.timeout)}", "max-filesize = 4194304"]
        if self.scheme == "https":
            lines.append("insecure")                                        # loopback to the panel's own certificate
        lines += [f'header = "{_curl_quote(k + ": " + v)}"' for k, v in send.items()]
        if body is not None:
            lines.append(f'data-binary = "{_curl_quote(body)}"')
        status, out = self.run("curl -K -", self.timeout + 15, "\n".join(lines) + "\n")
        if status != 0:
            raise TransportError("provider_unreachable")
        return self._parse(out)

    def _parse(self, out: str):
        text = out.replace("\r\n", "\n")
        blocks = []
        while text.startswith("HTTP/"):                                     # curl -i prints one header block per response
            head, _, text = text.partition("\n\n")
            blocks.append(head)
        if not blocks:
            raise TransportError("response_invalid")
        head = blocks[-1].split("\n")
        try:
            status = int(head[0].split()[1])
        except (IndexError, ValueError):
            raise TransportError("response_invalid") from None
        location = ""
        for line in head[1:]:
            key, _, value = line.partition(":")
            if key.lower() == "set-cookie":
                jar = SimpleCookie()
                try:
                    jar.load(value.strip())
                except Exception:
                    continue
                self.cookies.update({name: morsel.value for name, morsel in jar.items()})
            elif key.lower() == "location":
                location = value.strip()
        if 300 <= status < 400:
            return status, {}, location
        try:
            parsed = json.loads(text)
        except ValueError:
            parsed = {}
        return status, parsed if isinstance(parsed, dict) else {}, text
