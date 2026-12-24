"""Multi-level agency: scope, wallet, quota, prices, phone. Disposable database, made-up amounts."""
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.agency.phone import normalize
from ng.api.app import create_app
from ng.models import Admin, AgencyIdentity, AgencyQuota, TelegramBinding
from ng.timeutil import utcnow


def k():
    return "k-" + uuid.uuid4().hex[:16]


class World:
    def __init__(self):
        self.app = create_app("sqlite://", "radius-token")
        self.http = TestClient(self.app)
        self.d = self.app.state.directory
        self.d.create_admin("owner", "owner-password", "owner")
        self.god = self.login("owner", "owner-password")
        self.X = self.agent("X")
        self.Y = self.agent("Y", self.X)
        self.Z = self.agent("Z", self.Y)
        self.B = self.agent("B")
        self.group = self.http.post("/api/groups", headers=self.god, json={"reseller_id": self.X, "name": "month", "session_cap": 1, "protocols": ["sstp"], "relative_seconds": 30 * 86400}).json()["id"]

    def login(self, name, password):
        token = self.http.post("/api/login", json={"username": name, "password": password}).json()["token"]
        return {"Authorization": "Bearer " + token}

    def agent(self, name, parent=None):
        rid = self.http.post("/api/resellers", headers=self.god, json={"name": name, "parent_id": parent, "max_session_cap": 4, "allowed_protocols": ["sstp"]}).json()["id"]
        self.d.create_admin(name.lower(), name.lower() + "-password", "reseller_admin", rid)
        setattr(self, name.lower() + "_h", self.login(name.lower(), name.lower() + "-password"))
        return rid

    def god_actor(self):
        return self.god

    def post(self, path, who, **body):
        return self.http.post("/api/agency/" + path, headers=who, json=body)

    def balance(self, rid):
        return self.http.get(f"/api/agency/agents/{rid}", headers=self.god).json()

    def qty(self, rid):
        return {q["group_id"]: q["quantity"] for q in self.balance(rid)["quota"]}.get(self.group, 0)


@pytest.fixture
def w(monkeypatch):
    monkeypatch.setenv("NG_AGENCY_QUOTA", "1")
    return World()


def test_scope_x_sees_subtree_not_b(w):
    ids = {i["id"] for i in w.http.get("/api/agency/tree", headers=w.x_h).json()["items"]}
    assert {w.X, w.Y, w.Z} <= ids and w.B not in ids
    assert w.http.get(f"/api/agency/agents/{w.Z}", headers=w.x_h).status_code == 200
    assert w.http.get(f"/api/agency/agents/{w.B}", headers=w.x_h).status_code == 403          # changing the id does not help
    assert w.http.get(f"/api/agency/agents/{w.X}", headers=w.y_h).status_code == 403          # nor upwards


def test_only_god_makes_free_money_and_quota(w):
    assert w.post("wallet/credit", w.x_h, reseller_id=w.X, amount=5, key=k()).status_code == 403
    assert w.post("quota/supply", w.x_h, reseller_id=w.X, group_id=w.group, quantity=5, key=k()).status_code == 403
    assert w.post("wallet/credit", w.x_h, reseller_id=w.Y, amount=100, key=k()).json()["detail"] == "insufficient_funds"
    assert w.post("wallet/credit", w.god, reseller_id=w.X, amount=5_000_000, key=k()).json()["balance"] == 5_000_000


def test_wallet_transfer_example_and_idempotency(w):
    w.post("wallet/credit", w.god, reseller_id=w.X, amount=5_000_000, key=k())
    key = k()
    first = w.post("wallet/credit", w.x_h, reseller_id=w.Y, amount=2_000_000, key=key).json()
    again = w.post("wallet/credit", w.x_h, reseller_id=w.Y, amount=2_000_000, key=key).json()
    assert first["balance"] == again["balance"] == 2_000_000 and again["replayed"]
    assert (w.balance(w.X)["wallet"], w.balance(w.Y)["wallet"]) == (3_000_000, 2_000_000)
    assert w.post("wallet/credit", w.x_h, reseller_id=w.B, amount=1, key=k()).status_code == 403
    assert w.post("wallet/credit", w.x_h, reseller_id=w.Y, amount=3_000_001, key=k()).json()["detail"] == "insufficient_funds"
    assert w.balance(w.X)["wallet"] == 3_000_000


def test_quota_purchase_chain_and_prices(w):
    w.post("wallet/credit", w.god, reseller_id=w.X, amount=5_000_000, key=k())
    assert w.post("quota/trade", w.x_h, buyer_id=w.X, group_id=w.group, quantity=1, key=k()).json()["detail"] == "group_not_offered"
    assert w.http.put("/api/agency/prices", headers=w.god, json={"buyer_key": w.X, "group_id": w.group, "price": 200_000}).status_code == 200
    bought = w.post("quota/trade", w.x_h, buyer_id=w.X, group_id=w.group, quantity=10, key=k()).json()
    assert bought["total"] == 2_000_000 and w.qty(w.X) == 10 and w.balance(w.X)["wallet"] == 3_000_000
    assert w.http.put("/api/agency/prices", headers=w.x_h, json={"buyer_key": w.Y, "group_id": w.group, "price": 300_000}).status_code == 200
    assert w.http.put("/api/agency/prices", headers=w.x_h, json={"buyer_key": w.Z, "group_id": w.group, "price": 1}).json()["detail"] == "buyer_not_direct"
    w.post("wallet/credit", w.x_h, reseller_id=w.Y, amount=1_200_000, key=k())
    assert w.post("quota/trade", w.x_h, buyer_id=w.Y, group_id=w.group, quantity=4, key=k()).status_code == 200
    assert (w.qty(w.X), w.qty(w.Y)) == (6, 4)
    assert (w.balance(w.X)["wallet"], w.balance(w.Y)["wallet"]) == (3_000_000 - 1_200_000 + 1_200_000, 0)
    assert w.post("quota/trade", w.x_h, buyer_id=w.Y, group_id=w.group, quantity=1, key=k()).json()["detail"] == "insufficient_funds"
    assert w.qty(w.X) == 6                                                      # the failed sale moved nothing
    # a sub-agent cannot oversell: Y holds 4
    w.http.put("/api/agency/prices", headers=w.y_h, json={"buyer_key": w.Z, "group_id": w.group, "price": 350_000})
    w.post("wallet/credit", w.god, reseller_id=w.Z, amount=10_000_000, key=k())
    assert w.post("quota/trade", w.z_h, buyer_id=w.Z, group_id=w.group, quantity=5, key=k()).json()["detail"] == "insufficient_quota"
    assert w.post("quota/trade", w.z_h, buyer_id=w.Z, group_id=w.group, quantity=4, key=k()).status_code == 200
    assert (w.qty(w.Y), w.qty(w.Z)) == (0, 4)


def test_trade_retry_with_same_key_is_one_trade(w):
    w.post("wallet/credit", w.god, reseller_id=w.X, amount=1_000_000, key=k())
    w.http.put("/api/agency/prices", headers=w.god, json={"buyer_key": "*", "group_id": w.group, "price": 100_000})
    key = k()
    for _ in range(3):
        assert w.post("quota/trade", w.x_h, buyer_id=w.X, group_id=w.group, quantity=2, key=key).status_code == 200
    assert w.qty(w.X) == 2 and w.balance(w.X)["wallet"] == 800_000


def test_agent_cannot_price_a_group_it_cannot_buy(w):
    assert w.http.put("/api/agency/prices", headers=w.x_h, json={"buyer_key": "customers", "group_id": w.group, "price": 450_000}).status_code == 403


def test_creation_spends_quota_atomically_and_old_agents_are_limited_too(w):
    actor = lambda h: w.app.state.directory.actor(h["Authorization"].split()[1])
    d = w.app.state.directory
    gb = w.http.post("/api/groups", headers=w.god, json={"reseller_id": w.B, "name": "bg", "session_cap": 1, "protocols": ["sstp"], "relative_seconds": 30 * 86400}).json()["id"]
    with pytest.raises(ValueError, match="insufficient_quota"):
        d.create_customer(actor(w.b_h), w.B, gb, "legacy01", "Passw0rd!x")                    # an old agent with no quota cannot sell either
    w.post("quota/supply", w.god, reseller_id=w.X, group_id=w.group, quantity=1, key=k())
    d.create_customer(actor(w.x_h), w.X, w.group, "alice01", "Passw0rd!x")
    assert w.qty(w.X) == 0
    with pytest.raises(ValueError, match="insufficient_quota"):
        d.create_customer(actor(w.x_h), w.X, w.group, "bob0001", "Passw0rd!x")
    w.post("quota/supply", w.god, reseller_id=w.X, group_id=w.group, quantity=1, key=k())
    with pytest.raises(Exception):
        d.create_customer(actor(w.x_h), w.X, w.group, "alice01", "Passw0rd!x")                # username taken: rolled back whole
    assert w.qty(w.X) == 1
    d.create_customer(actor(w.god), w.X, w.group, "gods001", "Passw0rd!x")            # GOD is never limited
    assert w.qty(w.X) == 1


def test_phone_formats_and_god_only_search(w):
    for raw in ("09121234567", "+989121234567", "00989121234567", "۰۹۱۲۱۲۳۴۵۶۷", " 0912 123 4567"):
        assert normalize(raw) == "+989121234567"
    svc = w.app.state.agency
    with pytest.raises(ValueError, match="contact_not_yours"):
        svc.register_phone("111", "222", "989121234567")
    svc.register_phone("111", "111", "989121234567")
    with w.app.state.sessions() as db:
        admin = db.scalar(select(Admin).where(Admin.username == "y"))
        db.add(TelegramBinding(id=uuid.uuid4().hex[:32], bot_id="b", admin_id=admin.id, telegram_user_id="111", chat_id="1", bound_at=utcnow()))
        try:
            db.commit()
        except Exception:
            db.rollback()
    found = w.http.get("/api/agency/phones", headers=w.god)
    assert found.status_code == 200 and any(i["phone"] == "+989121234567" for i in found.json()["items"])
    for who in (w.x_h, w.y_h, w.b_h):
        assert w.http.get("/api/agency/phones", headers=who).status_code == 403
    assert "phone" not in w.http.get(f"/api/agency/agents/{w.Y}", headers=w.x_h).json()          # the key is not even there
    assert "989121234567" not in w.http.get(f"/api/agency/agents/{w.Y}", headers=w.x_h).text


def test_customer_phone_is_god_only(w):
    cid = w.app.state.directory.create_customer(w.app.state.directory.actor(w.god["Authorization"].split()[1]), w.X, w.group, "carol01", "Passw0rd!x").id
    assert w.http.get(f"/api/agency/phone/customer/{cid}", headers=w.god).json() == {"items": []}
    assert w.http.get(f"/api/agency/phone/customer/{cid}", headers=w.x_h).status_code == 403


def test_report_users_and_permissions_stay_in_the_branch(w):
    w.post("wallet/credit", w.god, reseller_id=w.X, amount=1_000_000, key=k())
    w.http.put("/api/agency/prices", headers=w.god, json={"buyer_key": w.X, "group_id": w.group, "price": 100_000})
    w.post("quota/trade", w.x_h, buyer_id=w.X, group_id=w.group, quantity=3, key=k())
    rep = w.http.get(f"/api/agency/agents/{w.X}/report", headers=w.x_h).json()
    assert rep["wallet"]["quota_buy"]["sum"] == -300_000 and rep["quota"]["buy"][0]["quantity"] == 3
    assert w.http.get(f"/api/agency/agents/{w.B}/report", headers=w.x_h).status_code == 403
    assert w.http.get(f"/api/agency/agents/{w.B}/users", headers=w.x_h).status_code == 403
    assert w.http.get(f"/api/agency/agents/{w.Y}/users", headers=w.x_h).status_code == 200
    # permissions: an agent can hand out only what it holds, never GOD, never to itself or outside the branch; without admins.permissions it cannot at all
    assert w.http.put(f"/api/agency/agents/{w.Y}/permissions", headers=w.x_h, json={"permission": "sessions.read", "on": True}).status_code == 403
    with w.app.state.sessions() as db:
        xid = db.scalar(select(Admin.id).where(Admin.username == "x"))
    god = w.d.actor(w.god["Authorization"].split()[1])
    with w.app.state.sessions() as db:
        yid = db.scalar(select(Admin.id).where(Admin.username == "y"))
    w.d.update_admin(god, yid, parent_admin_id=xid)                   # the real creation flow records the parent login; the test helper did not
    for name in ("admins.permissions", "admins.read"):
        w.d.grant_permission(god, xid, name)
    w.x_h = w.login("x", "x-password")
    assert w.http.put(f"/api/agency/agents/{w.Y}/permissions", headers=w.x_h, json={"permission": "GOD", "on": True}).json()["detail"] == "permission_not_delegable"
    assert w.http.put(f"/api/agency/agents/{w.Y}/permissions", headers=w.x_h, json={"permission": "sessions.read", "on": True}).status_code == 200
    assert w.http.put(f"/api/agency/agents/{w.X}/permissions", headers=w.x_h, json={"permission": "sessions.read", "on": True}).status_code == 403
    assert w.http.put(f"/api/agency/agents/{w.B}/permissions", headers=w.x_h, json={"permission": "sessions.read", "on": True}).status_code == 403


def test_a_plaintext_schema65_row_is_encrypted_on_first_use(w):
    from ng.models import AgencyIdentity
    with w.app.state.sessions() as db:
        db.add(AgencyIdentity(telegram_user_id="55", phone="+989125555555", verified_at=utcnow()))
        db.commit()
    assert w.http.get("/api/agency/phones", headers=w.god).status_code == 200
    with w.app.state.sessions() as db:
        row = db.get(AgencyIdentity, "55")
        assert row.phone is None and row.phone_ref and row.phone_digest


def test_renewal_spends_quota_and_the_date_cannot_be_edited_forward(w):
    from datetime import timedelta
    d = w.app.state.directory
    x = d.actor(w.x_h["Authorization"].split()[1])
    w.post("quota/supply", w.god, reseller_id=w.X, group_id=w.group, quantity=2, key=k())
    cid = d.create_customer(x, w.X, w.group, "renew01", "Passw0rd!x", expires_at=utcnow() + timedelta(days=5)).id
    d.update_customer(x, cid, renew_seconds=86400, idempotency_key="r-1")
    assert w.qty(w.X) == 0
    with pytest.raises(ValueError, match="insufficient_quota"):
        d.update_customer(x, cid, renew_seconds=86400, idempotency_key="r-2")
    d.update_customer(x, cid, expires_at=utcnow() + timedelta(days=400))                     # moves nothing: the renewal's own end still counts ...
    with w.app.state.sessions() as db:
        from ng.models import Customer
        assert w.app.state.agency.validity_end(db.get(Customer, cid), utcnow()) < utcnow() + timedelta(days=2)
    with pytest.raises(ValueError, match="insufficient_quota"):
        d.bulk_customers(x, [cid], "renew", 86400, True, "bulk-1")


def test_an_agent_cannot_raise_volume_without_quota(w):
    d = w.app.state.directory
    actor = lambda h: d.actor(h["Authorization"].split()[1])
    big = w.http.post("/api/groups", headers=w.god, json={"reseller_id": w.X, "name": "big", "session_cap": 1, "protocols": ["sstp"], "relative_seconds": 30 * 86400, "traffic_quota_bytes": 10**10}).json()["id"]
    small = w.http.post("/api/groups", headers=w.god, json={"reseller_id": w.X, "name": "small", "session_cap": 1, "protocols": ["sstp"], "relative_seconds": 30 * 86400, "traffic_quota_bytes": 10**9}).json()["id"]
    w.post("quota/supply", w.god, reseller_id=w.X, group_id=small, quantity=2, key=k())
    x = actor(w.x_h)
    cid = d.create_customer(x, w.X, small, "vol01", "Passw0rd!x").id
    for change in ({"quota_mode": "limited", "traffic_quota_bytes": 2 * 10**9}, {"quota_mode": "unlimited"}, {"group_id": big}):
        with pytest.raises(ValueError, match="volume_by_purchase_only"):
            d.update_customer(x, cid, **change)
    d.update_customer(x, cid, quota_mode="limited", traffic_quota_bytes=5 * 10**8)          # lowering is free
    d.update_customer(x, cid, quota_mode="limited", traffic_quota_bytes=15 * 10**8, paid_volume=True, idempotency_key="pv-1")   # a sale: one quota
    with pytest.raises(ValueError, match="insufficient_quota"):
        d.update_customer(x, cid, quota_mode="limited", traffic_quota_bytes=3 * 10**9, paid_volume=True, idempotency_key="pv-2")
    d.update_customer(actor(w.god), cid, quota_mode="unlimited")                              # GOD is not limited


def test_an_agent_cannot_enlarge_his_own_group(w):
    d = w.app.state.directory
    x = d.actor(w.x_h["Authorization"].split()[1])
    gid = w.http.post("/api/groups", headers=w.x_h, json={"reseller_id": w.X, "name": "own", "session_cap": 1, "protocols": ["sstp"], "relative_seconds": 30 * 86400, "traffic_quota_bytes": 10**9})
    assert gid.status_code == 200, gid.text
    gid = gid.json()["id"]
    for change in ({"traffic_quota_bytes": 10**10}, {"session_cap": 3}, {"quota_mode": "unlimited"}):
        with pytest.raises(ValueError, match="group_offer_needs_god"):
            d.update_group(x, gid, **change)
    d.update_group(x, gid, traffic_quota_bytes=10**8)                     # smaller is allowed
    d.update_group(d.actor(w.god["Authorization"].split()[1]), gid, traffic_quota_bytes=10**11)


def test_a_fresh_install_has_one_stable_administrator_row():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    h = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]}
    first, second = http.get("/api/agency/tree", headers=h).json(), http.get("/api/agency/tree", headers=h).json()
    assert first["me"] == second["me"] and [i["id"] for i in second["items"]] == [second["me"]]
    assert http.get(f"/api/agency/agents/{first['me']}", headers=h).status_code == 200
