"""The customer's own connection log (Owner request, BUG-002 acceptance 2026-12-12): every login RADIUS decided for a customer, with the outcome, a reason
code the page translates, the method and the router, newest first, kept apart from what administrators changed.

Synthetic records, the Python RADIUS path over /internal/radius/authorize (tests/test_native_radius_parity.py requires the native path to write the
same audit rows byte for byte, the router name included)."""
from tests.test_service_model_security import World

TOKEN = {"X-NG-Radius-Token": "radius-token"}


def login(w, username, password, nas_ip="192.0.2.1", auth_type="pap"):
    return w.http.post("/internal/radius/authorize", headers=TOKEN,
                       json={"username": username, "auth_type": auth_type, "nas_ip": nas_ip, "password": password}).json()


def customer_id(w, username):
    return next(row["id"] for row in w.http.get("/api/customers", headers=w.owner).json()["items"] if row["username"] == username)


def record(w, ident, auth=None):
    return w.http.get("/api/customers/" + ident, headers=auth or w.owner)


def test_every_login_decision_reaches_the_customers_own_log_with_its_reason_and_router():
    w = World()
    w.post("/api/nas", {"name": "SRV-LOG-A", "radius_source_address": "192.0.2.1", "management_address": "192.0.2.1", "shared_secret": "log-test-secret-0001"})
    w.post("/api/nas", {"name": "SRV-LOG-OFF", "radius_source_address": "192.0.2.2", "management_address": "192.0.2.2", "shared_secret": "log-test-secret-0002",
                        "status": "disabled"})
    ident = customer_id(w, "cust-a")
    assert login(w, "cust-a", "not-the-password")["reason"] == "bad_credentials"
    assert login(w, "cust-a", "pw-a", nas_ip="192.0.2.2")["reason"] == "unknown_nas"          # a disabled router: the customer still learns why
    assert login(w, "cust-a", "pw-a")["decision"] == "accept"
    assert w.post(f"/api/customers/{ident}/disable", {}).status_code == 200
    assert login(w, "cust-a", "pw-a")["reason"] == "disabled"
    body = record(w, ident).json()
    attempts = [(a["outcome"], a["reason"], a["auth_type"], a["nas"]) for a in body["attempts"]]
    assert attempts == [("rejected", "disabled", "pap", "SRV-LOG-A"), ("accepted", "leased", "pap", "SRV-LOG-A"),
                        ("rejected", "unknown_nas", "pap", "SRV-LOG-OFF"), ("rejected", "bad_credentials", "pap", "SRV-LOG-A")]
    assert all(a["created_at"] for a in body["attempts"]) and body["attempts"][1]["session"]
    assert not any(item["action"].startswith("radius.") for item in body["history"])        # administrator history is not pushed out by logins
    assert any(item["action"] == "customer.disable" for item in body["history"])
    assert "not-the-password" not in str(body["attempts"]) and "pw-a" not in str(body["attempts"])
    # an unregistered router address is named by its address
    assert login(w, "cust-b", "pw-b", nas_ip="198.51.100.250")["reason"] == "unknown_nas"
    assert [(a["reason"], a["nas"]) for a in record(w, customer_id(w, "cust-b")).json()["attempts"]] == [("unknown_nas", "198.51.100.250")]


def test_the_log_is_scoped_like_the_customer_and_bounded():
    w = World()
    w.post("/api/nas", {"name": "SRV-LOG-A", "radius_source_address": "192.0.2.1", "management_address": "192.0.2.1", "shared_secret": "log-test-secret-0001"})
    for _ in range(55):
        login(w, "cust-a", "wrong")
    ident = customer_id(w, "cust-a")
    assert len(record(w, ident).json()["attempts"]) == 50                                     # the newest 50
    _, other_isp = w.admin("res-b", "reseller_admin", w.b)
    assert record(w, ident, other_isp).status_code in (403, 404)                              # another ISP's administrator sees neither the customer nor its log
    _, own_isp = w.admin("res-a", "reseller_admin", w.a)
    assert len(record(w, ident, own_isp).json()["attempts"]) == 50
