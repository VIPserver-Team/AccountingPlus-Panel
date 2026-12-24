"""The rules the customer, group, ISP and administrator screens depend on, checked at the API: ISP scoping of searches, delegation of
permissions, and the ISP service ceiling. The screens only hide or lock controls; these are what actually refuse."""
from fastapi.testclient import TestClient

from ng.api.app import create_app

CLASSIC = ["sstp", "l2tp", "openvpn", "ikev2"]
ALL = CLASSIC + ["wireguard", "vless", "vmess", "trojan", "shadowsocks"]


class World:
    def __init__(self):
        self.app = create_app("sqlite://", "radius-token")
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        self.owner = self.login("owner", "owner-password")
        self.main = self.post("/api/resellers", {"name": "main", "parent_id": None, "max_session_cap": 5, "max_customers": None, "allowed_protocols": ALL}).json()["id"]
        self.a = self.post("/api/resellers", {"name": "isp-a", "parent_id": self.main, "max_session_cap": 3, "max_customers": None, "allowed_protocols": CLASSIC + ["vless"]}).json()["id"]
        self.b = self.post("/api/resellers", {"name": "isp-b", "parent_id": self.main, "max_session_cap": 3, "max_customers": None, "allowed_protocols": ALL}).json()["id"]
        self.group_a = self.post("/api/groups", {"reseller_id": self.a, "name": "a-classic", "session_cap": 1, "protocols": CLASSIC}).json()["id"]
        self.group_b = self.post("/api/groups", {"reseller_id": self.b, "name": "b-classic", "session_cap": 1, "protocols": CLASSIC}).json()["id"]
        self.post("/api/customers", {"reseller_id": self.a, "group_id": self.group_a, "username": "cust-a", "password": "pw-a"})
        self.post("/api/customers", {"reseller_id": self.b, "group_id": self.group_b, "username": "cust-b", "password": "pw-b"})

    def login(self, user, password):
        token = self.http.post("/api/login", json={"username": user, "password": password}).json()["token"]
        return {"Authorization": "Bearer " + token}

    def post(self, path, body, auth=None):
        return self.http.post(path, headers=auth or self.owner, json=body)

    def admin(self, name, role, isp, grants=None):
        """`grants=None` leaves the role's own operations; an explicit list (even an empty one) replaces them."""
        body = {"username": name, "password": "pw-" + name, "role": role, "reseller_id": isp, "status": "active", "parent_admin_id": None}
        if grants is not None:
            body["grants"] = [{"name": g, "value": ""} for g in grants]
        made = self.post("/api/admins", body)
        assert made.status_code == 200, made.text
        return made.json()["id"], self.login(name, "pw-" + name)


def test_a_reseller_admin_only_finds_customers_of_its_own_isp_whatever_the_filter():
    w = World()
    _, auth = w.admin("res-a", "reseller_admin", w.a)
    for query in ({}, {"protocol": ",".join(CLASSIC)}, {"reseller_id": w.b}, {"group_id": w.group_b}):
        rows = w.http.get("/api/customers", headers=auth, params=query).json()["items"]
        assert [row["username"] for row in rows] in ([], ["cust-a"]), query
        assert "cust-b" not in [row["username"] for row in rows], query


def test_an_admin_without_the_admin_permission_cannot_change_anyones_grants():
    w = World()
    _, op = w.admin("op-a", "operator", w.a)
    target, _ = w.admin("res-a", "reseller_admin", w.a)
    assert w.post(f"/api/admins/{target}/grants", {"grants": [{"name": "customers.password.reveal", "value": ""}]}, op).status_code == 403


def test_an_admin_cannot_delegate_a_permission_it_does_not_hold():
    w = World()
    _, boss = w.admin("boss", "operator", w.a, grants=["admins.read", "admins.write", "sessions.read"])   # an explicit list replaces the role
    target, _ = w.admin("res-a", "reseller_admin", w.a)
    refused = w.post(f"/api/admins/{target}/grants", {"grants": [{"name": "wallet.adjust", "value": ""}]}, boss)
    assert refused.status_code == 403
    allowed = w.post(f"/api/admins/{target}/grants", {"grants": [{"name": "sessions.read", "value": ""}]}, boss)   # held, so it can be passed on
    assert allowed.status_code == 200


def test_an_isp_cannot_offer_a_service_beyond_its_ceiling_and_a_child_ceiling_cannot_exceed_the_parent():
    w = World()
    assert w.post(f"/api/groups/{w.group_a}", {"protocols": CLASSIC + ["wireguard"]}).status_code == 403          # isp-a has no WireGuard
    assert w.post(f"/api/groups/{w.group_a}", {"protocols": CLASSIC + ["vless"]}).status_code == 200
    child = w.post("/api/resellers", {"name": "isp-a-child", "parent_id": w.a, "max_session_cap": 1, "max_customers": None, "allowed_protocols": CLASSIC + ["wireguard"]})
    assert child.status_code in (400, 403)                                                                         # a child cannot allow more than its parent


def test_only_the_owner_can_raise_an_isp_ceiling():
    w = World()
    _, boss = w.admin("boss", "operator", w.a, grants=["resellers.write"])
    assert w.post(f"/api/resellers/{w.a}", {"allow_protocols": ["wireguard"]}, boss).status_code == 403
    assert w.post(f"/api/resellers/{w.a}", {"allow_protocols": ["wireguard"]}).status_code == 200
