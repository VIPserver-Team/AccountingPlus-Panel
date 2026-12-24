"""Customer Search `password` column (B36) and per-administrator columns (B34): the server fills the column per row only where the administrator may see it, answers `available`,
`unavailable` (hash-only) or `restricted` per row, audits one event per page without any password, never caches the page, and keeps the column out of filters, sorts and exports.
Synthetic customers only."""
import json

from sqlalchemy import select

from ng.domain import advanced_search as adv
from ng.models import AuditEvent, Customer, CustomerCredential
from test_advanced_search import Shop, cond

import pytest


@pytest.fixture()
def shop(tmp_path):
    world = Shop(tmp_path)
    world.customer("alice")
    world.customer("bob")
    world.customer("carol", isp=world.sina)              # another branch of the ISP tree
    return world


def rows(found):
    assert found.status_code == 200, found.text
    return {r["username"]: r for r in found.json()["items"]}


def audit(shop, action):
    with shop.app.state.sessions() as db:
        return [e for e in db.scalars(select(AuditEvent).where(AuditEvent.action == action)).all()]


def test_the_owner_gets_the_password_per_row_with_its_state_no_store_and_one_audit_event_without_any_password(shop):
    found = shop.search(columns=["username", "password"])
    assert found.headers["cache-control"] == "no-store"
    body = found.json()
    got = {r["username"]: r for r in body["items"]}
    assert got["alice"]["password"] == "alice-pw" and got["alice"]["password_state"] == "available"
    assert got["bob"]["password"] == "bob-pw" and body["password_ttl_seconds"] == 120 and "columns_denied" not in body
    events = audit(shop, "customer.password_column_view")
    assert len(events) == 1                                                        # one event for the page, not one per customer
    detail = json.dumps(events[0].detail if hasattr(events[0], "detail") else events[0].__dict__, default=str)
    assert "alice" in detail and "alice-pw" not in detail and "bob-pw" not in detail
    assert audit(shop, "customer.password_reveal") == []                           # the cheaper action, not an explicit reveal


def test_a_customer_whose_only_stored_copy_is_the_hash_is_unavailable_and_nothing_is_invented(shop):
    with shop.app.state.sessions() as db:
        cid = db.scalar(select(Customer.id).where(Customer.username == "bob"))
        db.get(CustomerCredential, cid).secret_ref = None
        db.get(CustomerCredential, cid).availability = "unavailable"
        before = db.get(Customer, cid).password_hash
        db.commit()
    got = rows(shop.search(columns=["username", "password"]))
    assert got["bob"]["password"] is None and got["bob"]["password_state"] == "unavailable"
    assert got["alice"]["password_state"] == "available"
    with shop.app.state.sessions() as db:
        assert db.get(Customer, cid).password_hash == before                      # reading is not changing


def test_without_the_permission_the_column_is_not_offered_not_saved_and_not_served(shop):
    boss = shop.admin("boss", shop.hossein, ["customers.read"])
    assert "password" not in shop.http.get("/api/customers/advanced/meta", headers=boss).json()["columns"]            # B34: the vocabulary follows the administrator
    assert "password" in shop.http.get("/api/customers/advanced/meta", headers=shop.owner).json()["columns"]
    found = shop.search(headers=boss, columns=["username", "password"])
    body = found.json()
    assert found.status_code == 200 and body["columns_denied"] == ["password"] and "password_ttl_seconds" not in body
    assert all("password" not in r and "password_state" not in r for r in body["items"])
    assert "cache-control" not in found.headers or found.headers["cache-control"] != "no-store"
    assert shop.http.put("/api/customers/advanced/columns", headers=boss, json={"columns": ["username", "password"]}).json()["detail"] == "column_not_permitted"
    assert audit(shop, "customer.password_column_view") == []                    # nothing was looked at


def test_a_saved_choice_that_lost_its_permission_is_dropped_by_the_server(shop):
    reader = shop.admin("reader", shop.hossein, ["customers.read", "customers.password.reveal"])
    saved = shop.http.put("/api/customers/advanced/columns", headers=reader, json={"columns": ["username", "password", "isp"]}).json()
    assert saved["columns"] == ["username", "password", "isp"]
    assert shop.search(headers=reader).json()["items"][0]["password_state"] == "available"            # no `columns` in the request: the saved choice applies
    with shop.app.state.sessions() as db:                                          # the administrator's permission is withdrawn
        from ng.models import Admin, AdminGrant
        admin_id = db.scalar(select(Admin.id).where(Admin.username == "reader"))
        for grant in db.scalars(select(AdminGrant).where(AdminGrant.admin_id == admin_id, AdminGrant.permission == "customers.password.reveal")).all():
            db.delete(grant)
        db.commit()
    assert shop.http.get("/api/customers/advanced/columns", headers=reader).json()["columns"] == ["username", "isp"]
    found = shop.search(headers=reader).json()
    assert all("password" not in r for r in found["items"]) and "password_ttl_seconds" not in found


def test_an_isp_administrator_sees_passwords_of_its_own_branch_only(shop):
    reader = shop.admin("reader", shop.hossein, ["customers.read", "customers.password.reveal"])
    got = rows(shop.search(headers=reader, columns=["username", "password"]))
    assert set(got) == {"alice", "bob"} and got["alice"]["password"] == "alice-pw"       # carol belongs to another branch: not in the page at all, so never read


def test_restricted_passwords_masks_only_the_rows_not_created_by_the_administrator_and_the_page_still_answers(shop, monkeypatch):
    reader = shop.admin("reader", shop.hossein, ["customers.read", "customers.password.reveal"])
    with shop.app.state.sessions() as db:
        from ng.models import Admin
        reader_id = db.scalar(select(Admin.id).where(Admin.username == "reader"))
        db.execute(Customer.__table__.update().where(Customer.username == "alice").values(owner_admin_id=reader_id))
        db.commit()
    from dataclasses import replace
    original = shop.app.state.directory._access

    def restricted(db, actor, _seen=None):
        access = original(db, actor, _seen)
        return replace(access, restricted_passwords=True) if actor.username == "reader" else access
    monkeypatch.setattr(shop.app.state.directory, "_access", restricted)
    found = shop.search(headers=reader, columns=["username", "password"])
    got = rows(found)                                                                # B36 limit 1: one foreign row no longer fails the whole page
    assert got["alice"]["password_state"] == "available" and got["alice"]["password"] == "alice-pw"
    assert got["bob"]["password_state"] == "restricted" and got["bob"]["password"] is None


def test_the_password_cannot_be_filtered_sorted_or_exported(shop):
    assert shop.search(cond("password", "eq", "alice-pw")).status_code == 400
    assert shop.search(sort="password").status_code == 400 and shop.search(sort="-password").status_code == 400
    sel = shop.http.post("/api/customers/advanced/selection", headers=shop.owner, json={"conditions": []}).json()
    out = shop.http.post(f"/api/customers/advanced/selection/{sel['id']}/export", headers=shop.owner, json={"columns": ["username", "password"], "labels": {"password": "Password"}})
    assert out.status_code == 200
    assert "alice-pw" not in out.text and "bob-pw" not in out.text and "Password" not in out.text.splitlines()[0]
    assert "password" not in adv.FIELDS and "password" not in adv.SORTS


def test_a_page_with_no_matches_still_says_how_long_a_shown_password_lives(shop):
    found = shop.search(cond("username", "eq", "nobody"), columns=["username", "password"]).json()
    assert found["items"] == [] and found["total"] == 0 and found["password_ttl_seconds"] == 120
