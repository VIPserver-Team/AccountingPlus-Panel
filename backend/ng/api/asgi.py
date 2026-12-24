"""The two checks every HTTP request passes, as plain ASGI middleware.

They used to be `@app.middleware("http")` functions. Starlette runs those through BaseHTTPMiddleware, which gives each request its own task and a pair of memory streams
for the response. For two header/path checks that costs about a millisecond of CPU per request, a large share of an accounting callback (one per customer every Interim).
The checks, their order, the status codes, the bodies and the headers are unchanged; `tests/test_api_asgi_middleware.py` pins them.
"""
from starlette.responses import Response
from starlette.types import ASGIApp, Receive, Scope, Send


def _path(scope: Scope) -> str:
    # Starlette builds request.url from the ASGI path without prepending root_path.
    return scope["path"]


def _content_length(scope: Scope) -> str:
    for name, value in scope["headers"]:
        if name == b"content-length":
            return value.decode("latin-1")
    return ""


class BodyLimit:
    """A request body is read whole before it is validated, so a body over the route's limit is refused by its declared Content-Length (nginx buffers requests, so it is always there).
    `limit_for(path)` returns the byte limit, or None for the routes that stream to disk."""

    def __init__(self, app: ASGIApp, limit_for):
        self.app = app
        self.limit_for = limit_for

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            length = _content_length(scope)
            if length.isdigit():
                limit = self.limit_for(_path(scope))
                if limit is not None and int(length) > limit:
                    await Response('{"detail":"request_too_large"}', status_code=413, media_type="application/json")(scope, receive, send)
                    return
        await self.app(scope, receive, send)


class MaintenanceGate:
    """While a restore swaps databases nothing else may write: every other request is told to retry. `is_set()` says whether maintenance is on."""

    def __init__(self, app: ASGIApp, is_set):
        self.app = app
        self.is_set = is_set

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and self.is_set() and not _path(scope).startswith("/api/restore/"):
            await Response('{"detail":"maintenance"}', status_code=503, media_type="application/json", headers={"Retry-After": "15"})(scope, receive, send)
            return
        await self.app(scope, receive, send)
