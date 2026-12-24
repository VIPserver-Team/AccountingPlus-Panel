"""BUG-019 (Owner, 2026-12-13): every customer has their personal link from the start, and older customers get one from an idempotent backfill. No access code,
no expiry, the customer's password on the page, the token never in an audit row."""
import json

from sqlalchemy import select

from ng.models import AuditEvent, CustomerLink
from ng.portal.links import backfill
from test_customer_one_click_delete import World as ServiceWorld


def links(world, customer_id):
    with world.app.state.sessions() as db:
        return db.scalars(select(CustomerLink).where(CustomerLink.customer_id == customer_id)).all()


def test_a_new_customer_has_one_open_link_and_copying_it_returns_the_same_one():
    w = ServiceWorld()
    alice = w.customer("alice")
    rows = links(w, alice["id"])
    assert len(rows) == 1 and rows[0].revoked_at is None and rows[0].expires_at is None and rows[0].code_hash is None and rows[0].show_password == 1
    copied = w.post(f"/api/customers/{alice['id']}/portal-link").json()
    assert copied["created"] is False and copied["path"].startswith("/c#") and len(links(w, alice["id"])) == 1
    token = copied["path"][3:]
    with w.app.state.sessions() as db:
        trail = json.dumps([[e.action, e.detail] for e in db.scalars(select(AuditEvent)).all()])
    assert token not in trail and "customer.link.create" in trail
    page = w.http.post("/api/portal/open", json={"token": token})
    assert page.status_code == 200 and page.headers["cache-control"].startswith("no-store") and "noindex" in page.headers["x-robots-tag"]


def test_the_backfill_gives_a_link_to_customers_without_one_and_a_second_run_changes_nothing():
    w = ServiceWorld()
    alice, bob = w.customer("alice"), w.customer("bob")
    with w.app.state.sessions() as db:
        for row in db.scalars(select(CustomerLink).where(CustomerLink.customer_id == bob["id"])).all():
            db.delete(row)                                                       # bob was created before automatic links existed
        db.commit()
    first = backfill(w.app.state.sessions, w.app.state.directory.secrets, "system")
    assert first["links_created"] == 1 and len(links(w, bob["id"])) == 1 and len(links(w, alice["id"])) == 1
    assert backfill(w.app.state.sessions, w.app.state.directory.secrets, "system")["links_created"] == 0


def test_add_to_app_signs_the_app_in_with_the_personal_link_and_never_with_a_revoked_one():
    """Item 17 (Owner, 2026-12-14): the page's "Add to app" button hands the app the link's token; the app gets a normal session for that customer without a username
    or password, through the same rate limits and the app's own gate. A revoked link signs nobody in."""
    w = ServiceWorld()
    alice = w.customer("alice")
    token = w.post(f"/api/customers/{alice['id']}/portal-link").json()["path"][3:]
    signed = w.http.post("/api/client/v1/link-login", json={"link_token": token, "platform": "android", "app_version": "2.7.13"})
    assert signed.status_code == 200, signed.text
    tokens = signed.json()
    tokens = tokens.get("data", tokens)
    assert tokens["access_token"].startswith("ca_") and tokens["refresh_token"].startswith("cr_")
    assert tokens["username"] == "alice" and tokens["password"]                                   # an automatic link shows the password, so the app keeps signing in by itself
    from test_client_api import assert_contract
    assert_contract("LinkTokens", tokens)
    me = w.http.get("/api/client/v1/sync", headers={"authorization": "Bearer " + tokens["access_token"]})
    assert me.status_code == 200 and json.dumps(me.json()).count('"alice"') >= 1
    with w.app.state.sessions() as db:
        trail = json.dumps([[e.action, e.detail] for e in db.scalars(select(AuditEvent)).all()])
    assert token not in trail and "customer.link.app" in trail and "personal_link" in trail
    assert w.post(f"/api/customers/{alice['id']}/portal-link/revoke").status_code == 200
    refused = w.http.post("/api/client/v1/link-login", json={"link_token": token})
    assert refused.status_code == 401
    assert w.http.post("/api/client/v1/link-login", json={"link_token": "short"}).status_code in (400, 422)
