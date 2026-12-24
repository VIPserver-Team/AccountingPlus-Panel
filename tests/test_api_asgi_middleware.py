"""The request-body limit and the maintenance gate are plain ASGI middleware (ng/api/asgi.py). These pin the behaviour the old @app.middleware("http") versions had."""
import pytest
from fastapi.testclient import TestClient

from ng.api.app import ANONYMOUS_BODY_LIMIT, API_BODY_LIMIT, body_limit_for, create_app


@pytest.fixture()
def rig(tmp_path):
    app = create_app("sqlite:///" + str(tmp_path / "x.sqlite"), "t", backup_dir=tmp_path / "b")
    return app, TestClient(app)


def test_the_limit_depends_on_the_route():
    assert body_limit_for("/api/login") == ANONYMOUS_BODY_LIMIT == 64 * 1024
    assert body_limit_for("/api/client/v1/refresh") == ANONYMOUS_BODY_LIMIT
    assert body_limit_for("/api/portal/anything") == ANONYMOUS_BODY_LIMIT
    assert body_limit_for("/api/customers") == API_BODY_LIMIT == 16 * 1024 * 1024
    assert body_limit_for("/api/restore/upload") is None and body_limit_for("/api/imports/abc") is None    # these two stream to disk


def test_an_oversized_declared_body_is_refused_with_413_and_the_same_json(rig):
    _, http = rig
    reply = http.post("/api/login", content=b"{}", headers={"content-length": str(ANONYMOUS_BODY_LIMIT + 1)})
    assert reply.status_code == 413 and reply.json() == {"detail": "request_too_large"}
    assert reply.headers["content-type"] == "application/json"
    big = http.post("/api/customers", content=b"{}", headers={"content-length": str(API_BODY_LIMIT + 1)})
    assert big.status_code == 413


def test_a_body_within_the_limit_and_a_streaming_route_are_not_refused(rig):
    _, http = rig
    assert http.post("/api/login", json={"username": "x", "password": "y"}).status_code != 413
    assert http.post("/api/login", content=b"{}", headers={"content-length": str(ANONYMOUS_BODY_LIMIT)}).status_code != 413
    huge = http.post("/api/imports/upload", content=b"{}", headers={"content-length": str(API_BODY_LIMIT * 4)})
    assert huge.status_code != 413


def test_a_missing_or_non_numeric_content_length_is_not_a_413(rig):
    _, http = rig
    assert http.get("/healthz").status_code == 200
    assert http.post("/api/login", content=b"{}", headers={"content-length": "abc"}).status_code != 413


def test_the_maintenance_gate_answers_503_with_retry_after_except_for_restore_routes(rig):
    app, http = rig
    app.state.maintenance.set()
    try:
        gated = http.get("/healthz")
        assert gated.status_code == 503 and gated.json() == {"detail": "maintenance"} and gated.headers["retry-after"] == "15"
        assert http.post("/internal/radius/accounting", json={}).status_code == 503
        assert http.get("/api/restore/status").status_code != 503
        assert http.get("/api/restore/").status_code != 503
    finally:
        app.state.maintenance.clear()
    assert http.get("/healthz").status_code == 200


def test_the_gate_is_outside_the_body_limit(rig):
    app, http = rig
    app.state.maintenance.set()
    try:
        both = http.post("/api/login", content=b"{}", headers={"content-length": str(ANONYMOUS_BODY_LIMIT + 1)})
        assert both.status_code == 503             # maintenance answers first, as it did when both were BaseHTTPMiddleware
    finally:
        app.state.maintenance.clear()


def test_root_path_preserves_anonymous_limits_and_the_restore_exception(rig):
    app, _ = rig
    http = TestClient(app, root_path="/accounting")
    oversized = http.post("/api/login", content=b"{}", headers={"content-length": str(ANONYMOUS_BODY_LIMIT + 1)})
    assert oversized.status_code == 413
    assert http.get("/api/restore/status").status_code == 401
    app.state.maintenance.set()
    try:
        assert http.get("/api/restore/status").status_code == 401
        assert http.post("/internal/radius/accounting", json={}).status_code == 503
    finally:
        app.state.maintenance.clear()
