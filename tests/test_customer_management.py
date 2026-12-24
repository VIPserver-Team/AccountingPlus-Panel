"""Customer edits are split by what is changed, bulk edits go through the same rules one customer at a time and say who changed, and only the
Owner moves customers between ISPs (and never one something is provisioned for)."""
import uuid

from ng.models import RasAssignment
from tests.test_service_model_security import World, CLASSIC


def customer_id(w, name):
    rows = w.http.get("/api/customers", headers=w.owner, params={"q": name, "match": "exact"}).json()["items"]
    return rows[0]["id"]


def spare_group(w, isp, name, services=("classic_vpn",)):
    made = w.post("/api/groups", {"reseller_id": isp, "name": name, "session_cap": 1, "services": list(services)})
    assert made.status_code == 200, made.text
    return made.json()["id"]


def test_each_kind_of_customer_edit_has_its_own_permission_and_the_old_edit_stands_for_all():
    w = World()
    cid = customer_id(w, "cust-a")
    other = spare_group(w, w.a, "a-two")
    base = ["customers.read", "groups.read", "resellers.read"]
    _, grouper = w.admin("grouper", "operator", w.a, grants=base + ["customers.group"])
    _, timer = w.admin("timer", "operator", w.a, grants=base + ["customers.expiry"])
    _, quota = w.admin("quota", "operator", w.a, grants=base + ["customers.quota"])
    _, caps = w.admin("caps", "operator", w.a, grants=base + ["customers.sessions"])
    _, old = w.admin("old-edit", "operator", w.a, grants=base + ["customers.edit"])
    assert w.post(f"/api/customers/{cid}", {"group_id": other}, grouper).status_code == 200
    assert w.post(f"/api/customers/{cid}", {"group_id": w.group_a}, grouper).status_code == 200
    assert w.post(f"/api/customers/{cid}", {"clear_expiry": True}, grouper).status_code == 403        # a group changer cannot change expiry
    assert w.post(f"/api/customers/{cid}", {"clear_expiry": True}, timer).status_code == 200
    assert w.post(f"/api/customers/{cid}", {"group_id": other}, timer).status_code == 403
    assert w.post(f"/api/customers/{cid}", {"quota_mode": "unlimited"}, quota).status_code == 200
    assert w.post(f"/api/customers/{cid}", {"quota_mode": "unlimited", "clear_expiry": True}, quota).status_code == 403   # combined needs both
    assert w.post(f"/api/customers/{cid}", {"session_cap_override": 1}, caps).status_code == 200
    assert w.post(f"/api/customers/{cid}", {"quota_mode": "inherit"}, caps).status_code == 403
    me = w.http.get("/api/me", headers=old).json()["permissions"]
    assert {"customers.group", "customers.expiry", "customers.quota", "customers.sessions", "customers.services"} <= set(me)
    assert w.post(f"/api/customers/{cid}", {"group_id": other, "clear_expiry": True, "quota_mode": "inherit"}, old).status_code == 200


def test_a_bulk_edit_reports_each_customer_and_stays_inside_the_administrators_scope():
    w = World()
    mine, theirs = customer_id(w, "cust-a"), customer_id(w, "cust-b")
    other = spare_group(w, w.a, "a-two")
    _, boss = w.admin("boss", "operator", w.a, grants=["customers.read", "groups.read", "resellers.read", "customers.group"])
    body = {"ids": [mine, theirs], "group_id": other}
    assert w.post("/api/customers/bulk/edit", body, boss).status_code == 400                   # not confirmed
    seen = w.post("/api/customers/bulk/edit", {**body, "preview": True}, boss).json()
    assert seen["preview"] is True and seen["ok"] == 1 and seen["failed"] == 1
    rows = {row["id"]: row for row in seen["results"]}
    assert rows[mine]["ok"] and rows[theirs]["error"] == "out_of_scope"
    now = {row["username"]: row["group_id"] for row in w.http.get("/api/customers", headers=w.owner).json()["items"]}
    assert now["cust-a"] == w.group_a                                                         # a preview wrote nothing
    done = w.post("/api/customers/bulk/edit", {**body, "confirm": True}, boss).json()
    assert done["ok"] == 1 and done["failed"] == 1
    now = {row["username"]: row["group_id"] for row in w.http.get("/api/customers", headers=w.owner).json()["items"]}
    assert now["cust-a"] == other and now["cust-b"] == w.group_b                              # only the one in scope moved
    refused = w.post("/api/customers/bulk/edit", {"ids": [mine], "clear_expiry": True, "confirm": True}, boss).json()
    assert refused["ok"] == 0 and refused["results"][0]["error"] == "permission"              # a change it may not make
    assert w.post("/api/customers/bulk/edit", {"ids": [], "group_id": other, "confirm": True}, boss).status_code == 400
    assert w.post("/api/customers/bulk/edit", {"ids": [f"x{n}" for n in range(501)], "group_id": other, "confirm": True}, boss).status_code == 400


def test_only_the_owner_moves_customers_between_isps_and_never_one_that_is_provisioned():
    w = World()
    mine = customer_id(w, "cust-a")
    _, boss = w.admin("boss", "operator", w.a, grants=["customers.read", "customers.edit", "resellers.read", "groups.read"])
    move = {"ids": [mine], "reseller_id": w.b, "group_id": w.group_b, "confirm": True}
    assert w.post("/api/customers/bulk/reassign", move, boss).status_code == 403
    panel = w.post("/api/ras", {"kind": "sanaei", "name": "panel-t", "endpoint": "https://panel.example.test:2053/p/"}).json()["id"]
    with w.app.state.directory._session() as db:
        db.add(RasAssignment(id=uuid.uuid4().hex, endpoint_id=panel, customer_id=mine, protocol="vless"))
        db.commit()
    blocked = w.post("/api/customers/bulk/reassign", move).json()
    assert blocked["ok"] == 0 and blocked["results"][0]["error"] == "customer_provisioned"
    with w.app.state.directory._session() as db:
        db.query(RasAssignment).delete()
        db.commit()
    other = w.post("/api/customers/bulk/reassign", {**move, "group_id": w.group_a, "preview": True, "confirm": False})
    assert other.status_code == 200 and other.json()["ok"] == 1                               # the Administrator may use any group, even one the new ISP does not hold (item 7)
    seen = w.post("/api/customers/bulk/reassign", {**move, "preview": True, "confirm": False}).json()
    assert seen["ok"] == 1
    assert next(r for r in w.http.get("/api/customers", headers=w.owner).json()["items"] if r["username"] == "cust-a")["reseller_id"] == w.a
    done = w.post("/api/customers/bulk/reassign", move).json()
    assert done["ok"] == 1
    row = next(r for r in w.http.get("/api/customers", headers=w.owner).json()["items"] if r["username"] == "cust-a")
    assert row["reseller_id"] == w.b and row["group_id"] == w.group_b and row["status"] == "active"


def test_an_administrator_move_keeps_a_customers_classic_vpn_even_into_a_proxy_only_group():
    w = World()
    mine = customer_id(w, "cust-a")
    assert w.post(f"/api/customers/{mine}", {"services": ["classic_vpn"]}).status_code == 200
    proxy_only = spare_group(w, w.b, "b-proxy", services=("proxy",))
    result = w.post("/api/customers/bulk/reassign", {"ids": [mine], "reseller_id": w.b, "group_id": proxy_only, "confirm": True}).json()
    assert result["ok"] == 1                                                                  # item 7: the Administrator's move keeps every active service
    from ng.business.services import active_families
    from ng.models import Customer, Group
    with w.http.app.state.sessions() as db:
        moved = db.get(Customer, mine)
        assert "classic_vpn" in active_families(db, moved, db.get(Group, moved.group_id))


def test_search_can_cover_an_isp_and_everything_below_it_inside_the_administrators_scope():
    w = World()
    child = w.post("/api/resellers", {"name": "a-child", "parent_id": w.a, "max_session_cap": 2, "max_customers": None, "allowed_protocols": CLASSIC}).json()["id"]
    cg = spare_group(w, child, "child-group")
    assert w.post("/api/customers", {"reseller_id": child, "group_id": cg, "username": "cust-child", "password": "pw-c"}).status_code == 200
    names = lambda auth, **q: sorted(r["username"] for r in w.http.get("/api/customers", headers=auth, params=q).json()["items"])
    assert names(w.owner, reseller_id=w.a) == ["cust-a"]
    assert names(w.owner, reseller_id=w.a, include_children="true") == ["cust-a", "cust-child"]
    _, branch = w.admin("branch", "reseller_admin", w.a, grants=["customers.read", "resellers.read", "groups.read"])
    assert names(branch, reseller_id=w.a, include_children="true") == ["cust-a", "cust-child"]
    assert names(branch, reseller_id=w.b, include_children="true") == []                    # another branch stays out of reach


def test_a_search_page_does_not_query_the_database_once_per_customer():
    """A page of customers used to cost about eight queries a row, which is seconds on the live database. It must stay a handful in all."""
    import uuid
    from sqlalchemy import event
    from ng.models import Customer
    from ng.timeutil import utcnow
    w = World()
    d = w.app.state.directory
    with d._session() as db:
        for i in range(60):
            db.add(Customer(id=str(uuid.uuid4()), username=f"bulk{i:03d}", reseller_id=w.a, group_id=w.group_a, status="disabled", created_at=utcnow(),
                            password_hash="x", nt_hash_ref="x"))
        db.commit()
    statements = []
    engine = d._sessions.kw["bind"]
    listener = lambda conn, cur, statement, *a, **k: statements.append(statement)
    event.listen(engine, "before_cursor_execute", listener)
    try:
        page = w.http.get("/api/customers", headers=w.owner, params={"q": "bulk", "page_size": 50}).json()
    finally:
        event.remove(engine, "before_cursor_execute", listener)
    assert len(page["items"]) == 50 and page["total"] == 60
    assert len(statements) < 40, len(statements)
    assert all(item["protocols"] for item in page["items"][:3])
