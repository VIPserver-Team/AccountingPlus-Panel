"""One group's default must not become every customer's package."""
from fastapi.testclient import TestClient
from sqlalchemy import inspect, select, text

from ng.api.app import create_app
from ng.db import create_schema, make_engine
from ng.models import Customer
from ng.radius.service import AuthRequest


def quota_isolation(database_url: str) -> None:
    app = create_app(database_url, "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    reseller = http.post("/api/resellers", headers=auth, json={
        "name": "root", "max_session_cap": 4, "allowed_protocols": ["sstp"],
    }).json()
    group = http.post("/api/groups", headers=auth, json={
        "reseller_id": reseller["id"], "name": "shared", "session_cap": 1,
        "protocols": ["sstp"], "traffic_quota_bytes": 5000,
    }).json()
    first = http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": "quota-a", "password": "quota-password-a",
    }).json()
    second = http.post("/api/customers", headers=auth, json={
        "reseller_id": reseller["id"], "group_id": group["id"], "username": "quota-b", "password": "quota-password-b",
    }).json()
    limited = http.post("/api/customers/" + second["id"], headers=auth, json={
        "quota_mode": "limited", "traffic_quota_bytes": 100,
    })
    assert limited.status_code == 200
    http.post("/api/nas", headers=auth, json={
        "name": "edge", "radius_source_address": "203.0.113.10", "management_address": "203.0.113.10",
        "shared_secret": "nextgen-radius-secret",
    })

    def customers():
        return {row["username"]: row for row in http.get("/api/customers", headers=auth).json()["items"]}

    rows = customers()
    assert rows["quota-a"]["quota_mode"] == "inherit"
    assert rows["quota-a"]["effective_quota_bytes"] == 5000
    assert rows["quota-b"]["quota_mode"] == "limited"
    assert rows["quota-b"]["effective_quota_bytes"] == 100
    stored = http.get("/api/groups", headers=auth).json()["items"]
    assert stored[0]["traffic_quota_bytes"] == 5000

    opened = http.post("/api/customers/" + first["id"], headers=auth, json={"quota_mode": "unlimited"})
    assert opened.status_code == 200
    rows = customers()
    assert rows["quota-a"]["effective_quota_bytes"] is None
    assert rows["quota-b"]["effective_quota_bytes"] == 100
    assert rows["quota-b"]["quota_mode"] == "limited"
    assert http.get("/api/groups", headers=auth).json()["items"][0]["traffic_quota_bytes"] == 5000

    with app.state.sessions() as db:
        for username, used in (("quota-a", 9000), ("quota-b", 100)):
            row = db.scalar(select(Customer).where(Customer.username == username))
            row.bytes_in = used
        db.commit()

    def admit(username, password):
        return app.state.policy.authorize(AuthRequest(
            username=username, auth_type="pap", nas_ip="203.0.113.10", password=password,
            acct_session_id=username, calling_station_id="198.51.100.10", protocol="sstp",
        ))

    assert admit("quota-a", "quota-password-a")["decision"] == "accept"
    denied = admit("quota-b", "quota-password-b")
    assert denied["decision"] == "reject" and denied["reason"] == "quota_exhausted"


def test_two_customers_in_one_group_keep_separate_quotas():
    quota_isolation("sqlite://")


def test_existing_table_gains_quota_columns_without_dropping_credit():
    engine = make_engine("sqlite://")
    create_schema(engine)
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE customers DROP COLUMN quota_mode"))
        connection.execute(text("ALTER TABLE customers DROP COLUMN traffic_quota_bytes"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = 2"))
        connection.execute(text("UPDATE schema_meta SET value = '2' WHERE key = 'schema_version'"))
    create_schema(engine)
    names = {column["name"] for column in inspect(engine).get_columns("customers")}
    assert {"quota_mode", "traffic_quota_bytes", "credit_units"} <= names
