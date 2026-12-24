"""Charge-rule renewal allowances. Disposable rows only; nothing here contacts IBSng."""
import json
import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text

from ng.api.app import create_app
from ng.domain.admission import evaluate_customer
from ng.imports.charges import classify_charge, traffic_used
from ng.imports.correction import apply_correction, plan_correction
from ng.models import AuditEvent, Customer, Group, ImportBatch, ImportLink
from ng.timeutil import utcnow
from test_ibsng_credentials import account, add_user, pap, world

# The accounting events below carry explicit timestamps while admission decisions read the real clock. A fixed date (it used to be 2026-10-31) lets the 30-day lifetime these tests start at
# "NOW - 10 days" run out on a real day, so the clock is the real one, a few minutes back (the events run up to four minutes after it and must not be in the future).
NOW = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=10)
ONE_GIB = 1073741824
FOUR_G = 4299161600


def test_classify_keeps_a_traffic_number_off_the_monthly_bucket():
    renewal = classify_charge([{
        "rule_id": "6", "description": "Ch-Limited-1G",
        "attrs": {"max_rule_traffic_usage": str(ONE_GIB), "cpmb": "1.0"},
    }])
    assert renewal["basis"] == "renewal" and renewal["ambiguous"] is False and renewal["bytes"] == ONE_GIB
    lifetime = classify_charge([{
        "rule_id": "1", "description": "kept",
        "attrs": {"max_rule_traffic_usage": "10", "dont_reset_usage": "1"},
    }])
    assert lifetime["basis"] == "lifetime"
    extra = classify_charge([
        {"rule_id": "8", "description": "Ch-Limited-4G", "attrs": {"max_rule_traffic_usage": str(FOUR_G), "cpmb": "1.0"}},
        {"rule_id": "11", "description": "Expire", "attrs": {}},
    ])
    assert extra["ambiguous"] is True and extra["reason"] == "extra_rule" and extra["bytes"] == FOUR_G
    assert classify_charge([{"rule_id": "1", "description": "open", "attrs": {}}])["basis"] == "unlimited"
    assert traffic_used(None, "6") == 0
    assert traffic_used('{"6": [0, 0, 100]}', "6") == 100
    assert traffic_used("not-json", "6") is None


def test_correction_rewrites_only_an_unambiguous_renewal_allowance():
    http, _auth, _reseller, groups = _imported_world()
    source = _source_engine()
    with http.app.state.sessions() as db:
        before = plan_correction(source, db)
        assert before["unexplained"] == []
        assert set(before["reclassify"]) == {"VIP-1G"}
        assert "VIP-4G" in {item["name"] for item in before["blocked"]}
        assert "open" in before["unchanged"]
        assert before["customers_changed"] is False
        assert db.scalar(select(Group).where(Group.name == "VIP-1G")).traffic_quota_bytes == ONE_GIB
    try:
        with http.app.state.sessions() as db:
            apply_correction(source, db, confirm=False)
    except ValueError as exc:
        assert str(exc) == "confirm_required"
    else:
        raise AssertionError("dry confirmation was accepted")
    with http.app.state.sessions() as db:
        group = db.scalar(select(Group).where(Group.name == "VIP-1G"))
        group.traffic_quota_bytes = 100
        db.commit()
        try:
            apply_correction(source, db, confirm=True)
        except ValueError as exc:
            assert str(exc) == "unexplained_difference"
        else:
            raise AssertionError("mismatched allowance was applied")
        db.rollback()
        group = db.scalar(select(Group).where(Group.name == "VIP-1G"))
        assert group.traffic_quota_bytes == 100
        group.traffic_quota_bytes = ONE_GIB
        group.monthly_bytes = ONE_GIB
        db.commit()
    with http.app.state.sessions() as db:
        applied = apply_correction(source, db, confirm=True)
        db.commit()
        assert applied["applied"] is True and applied["customers_changed"] is False
        renewal = db.scalar(select(Group).where(Group.name == "VIP-1G"))
        ambiguous = db.scalar(select(Group).where(Group.name == "VIP-4G"))
        opened = db.scalar(select(Group).where(Group.name == "open"))
        assert renewal.renewal_bytes == ONE_GIB
        assert renewal.traffic_quota_bytes is None and renewal.monthly_bytes is None
        provenance = json.loads(renewal.charge_provenance)
        assert provenance["charge_id"] == "6" and provenance["bytes"] == ONE_GIB and provenance["basis"] == "renewal"
        assert ambiguous.traffic_quota_bytes == FOUR_G and ambiguous.monthly_bytes == FOUR_G
        assert ambiguous.renewal_bytes is None
        assert opened.traffic_quota_bytes is None and opened.monthly_bytes is None and opened.renewal_bytes is None
        used = db.scalar(select(Customer).where(Customer.username == "used"))
        fresh = db.scalar(select(Customer).where(Customer.username == "fresh"))
        assert used.status == "disabled" and used.bytes_in == 40 and used.bytes_out == 10
        assert used.renewal_used == 100 and used.source_status == "package" and used.credit_units == 0
        assert fresh.source_status == "recharged" and fresh.renewal_used == 0 and fresh.status == "disabled"
        assert any(row.action == "import.charge_correction" for row in db.scalars(select(AuditEvent)))
    assert groups["renewal"]["id"]


def test_malformed_usage_blocks_the_correction():
    http, _auth, _reseller, _groups = _imported_world()
    source = _source_engine(usages="not-json")
    with http.app.state.sessions() as db:
        plan = plan_correction(source, db)
        assert any(item["kind"] == "usage_shape" for item in plan["unexplained"])
        try:
            apply_correction(source, db, confirm=True)
        except ValueError as exc:
            assert str(exc) == "unexplained_difference"
        else:
            raise AssertionError("malformed usage was applied")
        assert db.scalar(select(Group).where(Group.name == "VIP-1G")).renewal_bytes is None


def test_renewal_accounting_resets_on_renew_and_wireguard_ignores_the_radius_slot():
    http, auth, reseller, group = world(session_cap=1)
    with http.app.state.sessions() as db:
        row = db.get(Group, group["id"])
        row.renewal_bytes = 1000
        row.traffic_quota_bytes = None
        row.monthly_bytes = None
        db.commit()
    created = add_user(http, auth, reseller, group, "cycle", "1234")
    with http.app.state.sessions() as db:
        customer = db.get(Customer, created["id"])
        customer.relative_seconds = 2592000
        customer.first_login_at = NOW - timedelta(days=10)
        db.commit()
    opened = pap(http, "cycle", "1234", "s1", "a1")
    assert opened["decision"] == "accept"
    with http.app.state.sessions() as db:
        customer = db.get(Customer, created["id"])
        pack = db.get(Group, group["id"])
        wireguard = evaluate_customer(
            db, customer, pack, utcnow(), check_usage_unverified=False,
            check_online_cap=False, check_protocol=False)
    assert wireguard.allowed is True
    assert pap(http, "cycle", "1234", "s1b", "a1b")["reason"] == "session_cap"
    assert account(http, "cycle", "s1", opened["class"], "Start", 1, "s", NOW)["state"] == "open"
    assert account(http, "cycle", "s1", opened["class"], "Interim-Update", 2, "i", NOW + timedelta(seconds=30), 300)["ok"] is True
    stopped = account(http, "cycle", "s1", opened["class"], "Stop", 3, "t", NOW + timedelta(seconds=60), 300)
    assert stopped["state"] == "closed"
    searched = http.get("/api/customers?q=cycle&match=exact", headers=auth).json()["items"][0]
    detail = http.get("/api/customers/" + created["id"], headers=auth).json()
    report = http.get("/api/reports/usage", headers=auth).json()["items"]
    reported = next(item for item in report if item["username"] == "cycle")
    assert searched["quota_basis"] == "renewal" and searched["effective_quota_bytes"] == 1000
    assert searched["remaining_bytes"] == 400
    assert detail["quota_basis"] == searched["quota_basis"]
    assert detail["effective_quota_bytes"] == searched["effective_quota_bytes"]
    assert detail["admission"]["used_bytes"] == 600
    assert reported["effective_quota_bytes"] == 1000 and reported["admission"]["used_bytes"] == 600
    again = pap(http, "cycle", "1234", "s2", "a2")
    assert again["decision"] == "accept"
    assert account(http, "cycle", "s2", again["class"], "Stop", 4, "t2", NOW + timedelta(minutes=3), 500)["state"] == "closed"
    blocked = pap(http, "cycle", "1234", "s3", "a3")
    assert blocked["decision"] == "reject" and blocked["reason"] == "quota_exhausted"
    renewed = http.post("/api/customers/" + created["id"], headers=auth, json={"renew_seconds": 2592000})
    assert renewed.status_code == 200
    with http.app.state.sessions() as db:
        customer = db.get(Customer, created["id"])
        assert customer.renewal_used == 0 and customer.first_login_at is None
    restored = pap(http, "cycle", "1234", "s4", "a4")
    assert restored["decision"] == "accept"
    assert account(http, "cycle", "s4", restored["class"], "Start", 5, "s4", NOW + timedelta(minutes=4))["state"] == "open"
    http.post("/api/customers/" + created["id"], headers=auth, json={"renew_seconds": 2592000})
    with http.app.state.sessions() as db:
        customer = db.get(Customer, created["id"])
        assert customer.renewal_used == 0 and customer.first_login_at is not None
    assert pap(http, "cycle", "1234", "s5", "a5")["reason"] == "session_cap"


def test_two_sessions_and_a_customer_lifetime_override():
    http, auth, reseller, group = world(session_cap=2)
    with http.app.state.sessions() as db:
        row = db.get(Group, group["id"])
        row.renewal_bytes = 1000
        db.commit()
    add_user(http, auth, reseller, group, "pair", "1234")
    assert pap(http, "pair", "1234", "p1", "b1")["decision"] == "accept"
    assert pap(http, "pair", "1234", "p2", "b2")["decision"] == "accept"
    assert pap(http, "pair", "1234", "p3", "b3")["reason"] == "session_cap"
    limited = add_user(http, auth, reseller, group, "own", "1234")
    http.post("/api/customers/" + limited["id"], headers=auth, json={
        "quota_mode": "limited", "traffic_quota_bytes": 50,
    })
    opened = pap(http, "own", "1234", "o1", "o1")
    assert opened["decision"] == "accept"
    assert account(http, "own", "o1", opened["class"], "Stop", 1, "ot", NOW, 50)["state"] == "closed"
    assert pap(http, "own", "1234", "o2", "o2")["reason"] == "quota_exhausted"
    with http.app.state.sessions() as db:
        customer = db.get(Customer, limited["id"])
        assert customer.renewal_used == 0 and customer.bytes_in + customer.bytes_out == 100


def test_group_save_keeps_one_allowance():
    http, auth, _reseller, group = world()
    listed = http.get("/api/groups", headers=auth).json()["items"]
    assert listed[0]["quota_basis"] == "unlimited" and listed[0]["allowance_bytes"] is None
    saved = http.post("/api/groups/" + group["id"], headers=auth, json={
        "renewal_bytes": 1000, "clear_traffic_quota": True, "session_cap": 2,
    })
    assert saved.status_code == 200
    view = http.get("/api/groups", headers=auth).json()["items"][0]
    assert view["quota_basis"] == "renewal" and view["allowance_bytes"] == 1000
    assert view["traffic_quota_bytes"] is None and view["session_cap"] == 2
    kept = http.post("/api/groups/" + group["id"], headers=auth, json={"session_cap": 3})
    assert kept.status_code == 200
    view = http.get("/api/groups", headers=auth).json()["items"][0]
    assert view["renewal_bytes"] == 1000 and view["session_cap"] == 3
    limited = http.post("/api/groups/" + group["id"], headers=auth, json={
        "traffic_quota_bytes": 500, "clear_renewal": True,
    })
    assert limited.status_code == 200
    view = http.get("/api/groups", headers=auth).json()["items"][0]
    assert view["quota_basis"] == "lifetime" and view["allowance_bytes"] == 500
    assert view["renewal_bytes"] is None
    cleared = http.post("/api/groups/" + group["id"], headers=auth, json={
        "clear_traffic_quota": True, "clear_renewal": True,
    })
    assert cleared.status_code == 200
    view = http.get("/api/groups", headers=auth).json()["items"][0]
    assert view["quota_basis"] == "unlimited" and view["renewal_bytes"] is None
    both = http.post("/api/groups/" + group["id"], headers=auth, json={
        "traffic_quota_bytes": 500, "renewal_bytes": 1000,
    })
    assert both.status_code == 400


def _imported_world():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "root", "max_session_cap": 2, "allowed_protocols": ["sstp"],
    }).json()
    created = {}
    for name, allowance in (("VIP-1G", ONE_GIB), ("VIP-4G", FOUR_G), ("open", None)):
        body = {"reseller_id": reseller["id"], "name": name, "session_cap": 1, "protocols": ["sstp"]}
        if allowance is not None:
            body["traffic_quota_bytes"] = allowance
        created[name] = http.post("/api/groups", headers=auth, json=body).json()
    users = {
        "used": http.post("/api/customers", headers=auth, json={
            "reseller_id": reseller["id"], "group_id": created["VIP-1G"]["id"], "username": "used", "password": "1234",
        }).json(),
        "fresh": http.post("/api/customers", headers=auth, json={
            "reseller_id": reseller["id"], "group_id": created["VIP-4G"]["id"], "username": "fresh", "password": "1234",
        }).json(),
    }
    with app.state.sessions() as db:
        for name, allowance in (("VIP-1G", ONE_GIB), ("VIP-4G", FOUR_G)):
            group = db.get(Group, created[name]["id"])
            group.monthly_bytes = allowance
        used = db.get(Customer, users["used"]["id"])
        used.status = "disabled"
        used.bytes_in = 40
        used.bytes_out = 10
        fresh = db.get(Customer, users["fresh"]["id"])
        fresh.status = "disabled"
        batch = ImportBatch(id=uuid.uuid4().hex, fingerprint=uuid.uuid4().hex, source_format="test",
                            source_revision="150", status="applied", report="{}")
        db.add(batch)
        links = (
            ("groups", "6", "groups", created["VIP-1G"]["id"]),
            ("groups", "8", "groups", created["VIP-4G"]["id"]),
            ("groups", "1", "groups", created["open"]["id"]),
            ("users", "10", "customers", users["used"]["id"]),
            ("users", "11", "customers", users["fresh"]["id"]),
        )
        for source_table, source_id, local_table, local_id in links:
            db.add(ImportLink(
                id=uuid.uuid4().hex, batch_id=batch.id, source_table=source_table, source_id=source_id,
                local_table=local_table, local_id=local_id,
            ))
        db.commit()
    return http, auth, reseller, {"renewal": created["VIP-1G"], "ambiguous": created["VIP-4G"], "open": created["open"]}


def _source_engine(usages=None):
    engine = create_engine("sqlite://")
    stored = usages if usages is not None else '{"6": [0, 0, 100]}'
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE charge_rules (charge_id INTEGER, charge_rule_id INTEGER, "
            "charge_rule_description TEXT, charge_rule_priority INTEGER)"))
        connection.execute(text(
            "CREATE TABLE charge_rule_attrs (charge_rule_id INTEGER, attr_name TEXT, attr_value TEXT)"))
        connection.execute(text("CREATE TABLE group_attrs (group_id INTEGER, attr_name TEXT, attr_value TEXT)"))
        connection.execute(text("CREATE TABLE user_attrs (user_id INTEGER, attr_name TEXT, attr_value TEXT)"))
        connection.execute(text(
            "CREATE TABLE users (user_id INTEGER, group_id INTEGER, status INTEGER, charge_rule_usages TEXT)"))
        connection.execute(text(
            "INSERT INTO charge_rules VALUES (6, 6, 'Ch-Limited-1G', 1), (8, 8, 'Ch-Limited-4G', 1), "
            "(8, 11, 'Expire', 2), (1, 1, 'Ch-Unlimite', 1), (7, 7, 'Ch-Limited-0.5G', 1)"))
        connection.execute(text(
            "INSERT INTO charge_rule_attrs (charge_rule_id, attr_name, attr_value) VALUES "
            "(6, 'max_rule_traffic_usage', :one), (6, 'cpmb', '1.0'), "
            "(8, 'max_rule_traffic_usage', :four), (8, 'cpmb', '1.0'), "
            "(7, 'max_rule_traffic_usage', '314572800'), (7, 'cpmb', '1.0')"
        ), {"one": str(ONE_GIB), "four": str(FOUR_G)})
        connection.execute(text(
            "INSERT INTO group_attrs (group_id, attr_name, attr_value) VALUES "
            "(6, 'charge', '6'), (8, 'charge', '8'), (1, 'charge', '1')"))
        connection.execute(text(
            "INSERT INTO users (user_id, group_id, status, charge_rule_usages) VALUES "
            "(10, 6, 0, :usages), (11, 8, 1, NULL)"), {"usages": stored})
    return engine
