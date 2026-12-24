"""The secret policy table (B33) is pinned against the code: permissions exist, routes exist, audit actions are written, secret answers are not cached."""
import inspect
import re
from pathlib import Path

from ng.api.app import create_app
from ng.domain import rbac, secret_policy
from ng.batches import credential_exports

ROOT = Path(__file__).resolve().parents[1] / "backend" / "ng"


def catalog():
    found = set(rbac.CREDENTIAL_PERMISSIONS | rbac.CONFIG_PERMISSIONS | rbac.EXPORT_PERMISSIONS)
    for perms in rbac.PERMISSIONS.values():
        found |= set(perms)
    return found


def test_every_permission_and_route_in_the_policy_exists():
    known = catalog()
    app = create_app("sqlite://", "radius-token")
    routes = {(m, r.path) for r in app.routes if hasattr(r, "methods") for m in r.methods}
    for secret in secret_policy.POLICY:
        for perm in secret.permissions:
            assert perm in known, (secret.name, perm)
        for route in secret.routes:
            method, path = route.split(" ", 1)
            assert (method, path) in routes, (secret.name, route)
    assert set(credential_exports.PERMISSION.values()) <= known


def test_every_audit_action_in_the_policy_is_written_by_the_code():
    source = "\n".join(p.read_text() for p in ROOT.rglob("*.py") if p.name != "secret_policy.py")
    for secret in secret_policy.POLICY:
        for action in secret.audit:
            assert re.search(r'["\']' + re.escape(action) + r'["\']', source), (secret.name, action)


def test_the_routes_that_answer_with_a_password_say_no_store_in_the_code():
    source = inspect.getsource(__import__("ng.api.app", fromlist=["x"]))
    for needle in ("def reveal_credentials", "def advanced_search_customers", "def create_batch"):
        body = source[source.index(needle):][:1400]
        assert "no-store" in body, needle
