"""Security regression tests from the independent audit of AccountingPlus v0.1.6 (see the audit report). Disposable in-memory SQLite, in-process client: no router, panel, network or live data.

Every test states the secure behaviour. Against the unpatched v0.1.6 source these fail (that is the evidence); with the audit patches they pass.
Set AUDIT_REPO to the checkout whose `deploy/installer` and `backend` are under test (default: this repository)."""
import importlib.util
import re
import os
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO = Path(os.environ.get("AUDIT_REPO", Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(REPO / "backend"))

from ng.api.app import create_app                      # noqa: E402
from ng.business.services import FAMILIES              # noqa: E402
from ng.models import AdminToken, Customer             # noqa: E402
from sqlalchemy import select                           # noqa: E402

GRANTS = ["customers.read", "customers.write", "customers.password.reveal", "groups.read", "groups.write", "resellers.read", "resellers.write", "resellers.edit", "resellers.create",
          "wallet.read", "wallet.adjust", "wallet.transfer", "admins.read", "admins.write", "admins.password.change", "sessions.read"]


class World:
    """Owner; ISP A (with a child ISP A1) and ISP B; one group and two customers in A and B; an administrator for A and one for B with explicit grants."""
    def __init__(self):
        self.app = create_app("sqlite://", "radius-token")
        self.app.state.setup.provision_later = lambda *_: None
        self.app.state.setup.provision_group_later = lambda *_: None
        self.http = TestClient(self.app, raise_server_exceptions=False, client=("127.0.0.1", 50000))        # the local proxy: only it is believed about the caller's address
        self.app.state.directory.create_admin("owner", "ownerpass", "owner")
        self.owner = self.login("owner", "ownerpass")
        self.isp, self.group, self.customers, self.admin, self.hdr = {}, {}, {}, {}, {}
        for key in ("A", "B"):
            self.isp[key] = self.post("/api/resellers", {"name": f"ISP-{key}", "max_session_cap": 5, "max_customers": 100, "services": list(FAMILIES)})["id"]
            self.group[key] = self.post("/api/groups", {"name": f"G-{key}", "reseller_id": self.isp[key], "services": list(FAMILIES), "relative_seconds": 86400, "session_cap": 2})["id"]
            self.customers[key] = [self.post("/api/customers", {"username": f"{key.lower()}user{i}", "password": f"pw-{key}{i}-secret", "reseller_id": self.isp[key],
                                                                "group_id": self.group[key]})["id"] for i in (1, 2)]
            self.admin[key] = self.post("/api/admins", {"username": f"admin{key}", "password": f"adminpass{key}", "role": "reseller_admin", "reseller_id": self.isp[key],
                                                        "grants": [{"name": g} for g in GRANTS]})["id"]
            self.hdr[key] = self.login(f"admin{key}", f"adminpass{key}")
        self.child = self.post("/api/resellers", {"name": "ISP-A1", "parent_id": self.isp["A"], "max_session_cap": 2, "max_customers": 10, "services": list(FAMILIES)})["id"]

    def login(self, user, password, ip=None):
        headers = {"x-forwarded-for": ip} if ip else {}
        r = self.http.post("/api/login", json={"username": user, "password": password}, headers=headers)
        assert r.status_code == 200, r.text
        return {"Authorization": "Bearer " + r.json()["token"]}

    def post(self, path, data, headers=None, expected=200):
        r = self.http.post(path, headers=self.owner if headers is None else headers, json=data)
        assert r.status_code == expected, (path, r.status_code, r.text[:300])
        return r.json()

    def money_on(self):
        self.post("/api/money/settings", {"currency": "IRT", "writes_enabled": True, "charging_enabled": False})


@pytest.fixture
def w():
    return World()


# ---------------------------------------------------------------------------------------------------------- A1 administrator sign-in

def test_wrong_administrator_passwords_are_throttled_and_a_right_one_does_not_get_around_it(w):
    codes = [w.http.post("/api/login", json={"username": "adminA", "password": f"guess{i}"}, headers={"x-forwarded-for": "198.51.100.7"}).status_code for i in range(12)]
    assert codes[:8] == [401] * 8 and set(codes[8:]) == {429}, codes
    blocked = w.http.post("/api/login", json={"username": "adminA", "password": "adminpassA"}, headers={"x-forwarded-for": "198.51.100.7"})
    assert blocked.status_code == 429 and blocked.headers.get("retry-after")                  # the right password is refused too while the window is full
    other = w.http.post("/api/login", json={"username": "adminA", "password": "adminpassA"}, headers={"x-forwarded-for": "203.0.113.20"})
    assert other.status_code == 200                                                          # the genuine administrator on another address is not locked out by a stranger


def test_a_successful_sign_in_resets_the_counter_for_that_name_and_address(w):
    for i in range(5):
        w.http.post("/api/login", json={"username": "adminB", "password": f"x{i}"}, headers={"x-forwarded-for": "198.51.100.8"})
    assert w.http.post("/api/login", json={"username": "adminB", "password": "adminpassB"}, headers={"x-forwarded-for": "198.51.100.8"}).status_code == 200
    codes = [w.http.post("/api/login", json={"username": "adminB", "password": f"y{i}"}, headers={"x-forwarded-for": "198.51.100.8"}).status_code for i in range(8)]
    assert set(codes) == {401}, codes


def test_an_unknown_administrator_name_costs_one_password_verification_like_a_known_one(w, monkeypatch):
    import ng.domain.directory as directory
    calls = []
    real = directory.verify_password
    monkeypatch.setattr(directory, "verify_password", lambda hashed, password: (calls.append(1), real(hashed, password))[1])
    w.http.post("/api/login", json={"username": "no-such-administrator", "password": "x"})
    unknown = len(calls); calls.clear()
    w.http.post("/api/login", json={"username": "adminA", "password": "wrong"})
    assert unknown == len(calls) == 1, (unknown, len(calls))


def test_the_anonymous_login_body_is_bounded(w):
    r = w.http.post("/api/login", content=b'{"username":"x","password":"' + b"A" * (200 * 1024) + b'"}', headers={"content-type": "application/json"})
    assert r.status_code == 413, r.status_code
    assert w.http.post("/api/login", json={"username": "x", "password": "A" * 5000}).status_code == 422          # and a password is not unbounded


def test_other_json_routes_have_a_body_ceiling_but_the_two_upload_families_do_not(w):
    big = b'{"x":"' + b"A" * (17 * 1024 * 1024) + b'"}'
    assert w.http.post("/api/customers", content=big, headers={**w.owner, "content-type": "application/json"}).status_code == 413
    # an upload route is not cut by the ceiling (it answers for its own reasons: here the caller is not the Owner)
    assert w.http.post("/api/restore/upload", content=big, headers=w.hdr["A"]).status_code in (401, 403)


# ---------------------------------------------------------------------------------------------------------- A2 sessions

def test_resetting_an_administrators_password_ends_that_administrators_sessions(w):
    assert w.http.get("/api/me", headers=w.hdr["A"]).status_code == 200
    assert w.http.post(f"/api/admins/{w.admin['A']}", headers=w.owner, json={"password": "reset-by-the-owner"}).status_code == 200
    assert w.http.get("/api/me", headers=w.hdr["A"]).status_code == 401
    assert w.http.post("/api/login", json={"username": "adminA", "password": "reset-by-the-owner"}).status_code == 200


def test_sign_out_ends_the_session_on_the_server(w):
    token = w.hdr["A"]
    assert w.http.post("/api/logout", headers=token).status_code == 200
    assert w.http.get("/api/me", headers=token).status_code == 401
    assert w.http.get("/api/me", headers=w.hdr["B"]).status_code == 200                       # another administrator's session is untouched
    with w.app.state.sessions() as db:
        assert db.scalar(select(AdminToken).where(AdminToken.admin_id == w.admin["A"])) is None


# ---------------------------------------------------------------------------------------------------------- A3 self-escalation

def test_an_isp_administrator_cannot_raise_the_ceilings_of_its_own_isp_but_may_lower_them(w):
    A = w.isp["A"]
    r = w.http.post(f"/api/resellers/{A}", headers=w.hdr["A"], json={"max_session_cap": 9999})
    assert r.status_code == 403 and r.json()["detail"] == "own_isp_limits", r.text
    r = w.http.post(f"/api/resellers/{A}", headers=w.hdr["A"], json={"max_customers": 1000000})
    assert r.status_code == 403 and r.json()["detail"] == "own_isp_limits", r.text
    assert w.http.post(f"/api/resellers/{A}", headers=w.hdr["A"], json={"max_session_cap": 3, "max_customers": 50}).status_code == 200      # lowering is fine
    assert w.http.post(f"/api/resellers/{A}", headers=w.owner, json={"max_session_cap": 8, "max_customers": 500}).status_code == 200          # the Owner raises
    assert w.http.post(f"/api/resellers/{w.child}", headers=w.hdr["A"], json={"max_session_cap": 4}).status_code == 200                      # a sub-ISP is the parent's to size


def test_an_isp_administrator_cannot_credit_limit_or_reverse_its_own_wallet(w):
    w.money_on()
    A = w.isp["A"]
    key = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    r = w.http.post("/api/wallet/adjust", headers=w.hdr["A"], json={"reseller_id": A, "amount": 1_000_000, "reason": "self", "key": key})
    assert r.status_code == 403 and r.json()["detail"] == "own_wallet", r.text
    r = w.http.post("/api/wallet/credit-limit", headers=w.hdr["A"], json={"reseller_id": A, "credit_limit": 5_000_000})
    assert r.status_code == 403 and r.json()["detail"] == "own_wallet", r.text
    # the Owner funds A; A then cannot reverse or "un-charge" entries on its own wallet either
    entry = w.post("/api/wallet/adjust", {"reseller_id": A, "amount": 500, "reason": "funding", "key": "owner-funding-0001"})
    r = w.http.post("/api/wallet/reverse", headers=w.hdr["A"], json={"ledger_id": entry["id"], "key": "reverse-own-0001"})
    assert r.status_code == 403 and r.json()["detail"] == "own_wallet", r.text


def test_an_isp_administrator_still_manages_the_wallet_of_its_sub_isp(w):
    """What a parent keeps (funding by transfer from its own wallet, corrections that take money away, lowering a limit) and what it no longer has (adding money or credit limit out of nothing:
    tests/test_wallet_funding_boundary.py)."""
    w.money_on()
    w.post("/api/wallet/admin-credit", {"reseller_id": w.isp["A"], "amount": 1000, "reason": "owner funding", "key": "owner-fund-a-0000001"})
    funded = w.http.post("/api/wallet/transfer", headers=w.hdr["A"], json={"from_id": w.isp["A"], "to_id": w.child, "amount": 100, "key": "parent-funds-child-01"})
    assert funded.status_code == 200, funded.text
    cut = w.http.post("/api/wallet/adjust", headers=w.hdr["A"], json={"reseller_id": w.child, "amount": -10, "reason": "support", "key": "child-adjust-0001"})
    assert cut.status_code == 200, cut.text
    assert w.http.post("/api/wallet/adjust", headers=w.hdr["A"], json={"reseller_id": w.child, "amount": 10, "reason": "support", "key": "child-adjust-0002"}).status_code == 403
    w.post("/api/wallet/credit-limit", {"reseller_id": w.child, "credit_limit": 2000})
    assert w.http.post("/api/wallet/credit-limit", headers=w.hdr["A"], json={"reseller_id": w.child, "credit_limit": 1000}).status_code == 200
    assert w.http.post("/api/wallet/credit-limit", headers=w.hdr["A"], json={"reseller_id": w.child, "credit_limit": 5000}).status_code == 403


# ---------------------------------------------------------------------------------------------------------- A4 information and input

def test_a_bulk_edit_never_names_a_customer_outside_the_callers_scope(w):
    mine, theirs = w.customers["A"][1], w.customers["B"][1]
    r = w.http.post("/api/customers/bulk/edit", headers=w.hdr["A"], json={"ids": [mine, theirs], "status": "disabled", "confirm": True})
    assert r.status_code == 200, r.text
    rows = {x["id"]: x for x in r.json()["results"]}
    assert rows[mine]["ok"] is True and rows[mine]["username"] == "auser2"
    assert rows[theirs]["ok"] is False and rows[theirs]["error"] == "out_of_scope" and not rows[theirs].get("username"), rows[theirs]
    with w.app.state.sessions() as db:
        assert db.get(Customer, theirs).status == "active"


@pytest.mark.parametrize("name", ["twin\n", "twin\r\n", "tw in", "twin;id"])
def test_a_customer_username_with_a_newline_or_other_stray_character_is_refused_on_create(w, name):
    r = w.http.post("/api/customers", headers=w.owner, json={"username": name, "password": "x", "reseller_id": w.isp["A"], "group_id": w.group["A"]})
    assert r.status_code == 400, (name, r.status_code, r.text)


# ---------------------------------------------------------------------------------------------------------- B1 installer: nginx and unit

def _installer():
    spec = importlib.util.spec_from_file_location("accountingplus_installer", REPO / "deploy/installer/accountingplus.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_nginx_rate_limits_the_anonymous_endpoints_and_sets_the_client_address_and_browser_headers():
    text = _installer().nginx({"host": "acc.example.test", "port": 443, "ssl": True})
    for zone in ("ap_login", "ap_client_login", "ap_public", "ap_api"):
        assert f"zone={zone}:" in text and f"limit_req zone={zone}" in text
    assert text.count("proxy_set_header X-Real-IP $remote_addr;") == 6 and text.count("limit_req_status 429;") == 6       # every proxied location, one answer for "too many"
    assert text.count('proxy_set_header Upgrade $http_upgrade;') == 6 and text.count('proxy_set_header Connection "upgrade";') == 6      # unchanged from v0.1.6
    assert "location = /api/login" in text and "location = /api/client/v1/login" in text and text.count("client_max_body_size 64k;") == 4
    assert text.count("client_max_body_size 1024m;") == 1                        # only the upload family may be large
    assert "client_max_body_size 16m;" in text
    rates = dict(re.findall(r"zone=(ap_\w+):10m rate=(\d+)r/m", text))
    assert int(rates["ap_login"]) <= 10 and all(int(rates[z]) >= 600 for z in ("ap_client_login", "ap_public", "ap_api")), rates      # customers share carrier addresses: only the administrator's sign-in is tight
    for header in ("X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy", "Strict-Transport-Security"):
        assert header in text, header
    assert "Strict-Transport-Security" not in _installer().nginx({"host": "acc.example.test", "port": 80, "ssl": False})       # never HSTS over plain HTTP


def test_the_api_unit_trusts_the_loopback_proxy_address_so_per_address_limits_work():
    assert "Environment=NG_TRUST_PROXY=1" in _installer().api_unit()


# ---------------------------------------------------------------------------------------------------------- A8 subscription link availability

def test_random_subscription_tokens_cannot_lock_a_real_subscriber_out(w):
    from ng.models import ClientSettings
    with w.app.state.sessions() as db:
        row = db.get(ClientSettings, "default"); row.enabled = 1; row.restricted = 0; db.commit()
    path = w.post(f"/api/customers/{w.customers['A'][0]}/delivery/subscription", {"rotate": False})["path"]
    assert w.http.get(path).status_code in (200, 404)                                          # a link with no proxy service reads as not_found; either way it is not rate limited
    flood = [w.http.get(f"/api/sub/{'x' * 43}{i:03d}").status_code for i in range(650)]
    assert 429 in flood                                                                        # the flood itself is cut off
    assert w.http.get(path).status_code != 429                                                 # the real subscriber is not
    assert w.http.get(path + "/manifest").status_code != 429


# ---------------------------------------------------------------------------------------------------------- A1b administrator sign-in cannot be locked out by strangers

def _admin_login(w, name, password, address, http=None):
    return (http or w.http).post("/api/login", json={"username": name, "password": password}, headers={"x-forwarded-for": address})


def test_strangers_on_many_addresses_cannot_lock_the_administrator_out_of_an_address_it_used_before(w):
    assert _admin_login(w, "adminA", "adminpassA", "203.0.113.20").status_code == 200                 # the administrator's usual address is recorded by the sign-in audit
    for i in range(100):                                                                              # one wrong answer each from a hundred addresses: no per-address limit is reached
        assert _admin_login(w, "adminA", f"guess{i}", f"198.51.100.{i + 1}").status_code == 401
    assert _admin_login(w, "adminA", "adminpassA", "203.0.113.20").status_code == 200                 # not locked out
    assert _admin_login(w, "adminA", "adminpassA", "192.0.2.99").status_code == 429                   # a first-time address waits: guessing from new places is capped as a whole
    assert _admin_login(w, "adminB", "adminpassB", "192.0.2.99").status_code == 200                   # nobody else is affected


def test_a_restart_does_not_forget_which_addresses_an_administrator_uses(w):
    assert _admin_login(w, "adminA", "adminpassA", "203.0.113.20").status_code == 200
    directory = w.app.state.directory
    directory._known_addresses.clear(); directory._known_loaded.clear()                                # a new process: nothing in memory, the sign-in audit remembers
    for i in range(100):
        _admin_login(w, "adminA", f"guess{i}", f"198.51.100.{i + 1}")
    assert _admin_login(w, "adminA", "adminpassA", "203.0.113.20").status_code == 200


def test_a_caller_cannot_choose_its_address_by_sending_a_header(w):
    direct = TestClient(w.app, raise_server_exceptions=False, client=("203.0.113.9", 50000))          # reaches the API without the proxy
    codes = [_admin_login(w, "adminA", f"guess{i}", f"198.51.100.{i + 1}", direct).status_code for i in range(12)]    # a new "address" in the header on every call
    assert codes[:8] == [401] * 8 and set(codes[8:]) == {429}, codes                                  # the header is ignored: the counter follows the connection


def test_the_sign_in_audit_names_the_caller_not_the_proxy(w):
    from ng.models import AuditEvent
    _admin_login(w, "adminA", "adminpassA", "203.0.113.20")
    with w.app.state.sessions() as db:
        details = [row.detail for row in db.scalars(select(AuditEvent).where(AuditEvent.action == "admin.login")).all()]
    assert any('"203.0.113.20"' in d for d in details) and not any("127.0.0.1" in d for d in details)


# ---------------------------------------------------------------------------------------------------------- A13 whole-database backups belong to no ISP

def _grant(w, admin_key, names):
    w.post(f"/api/admins/{w.admin[admin_key]}/grants", {"grants": [{"name": g} for g in GRANTS + names]})


def test_an_isp_administrator_never_reaches_whole_database_backups_even_when_granted_the_permission(w):
    _grant(w, "A", ["backups.read", "backups.write", "backups.restore"])               # the Owner's grant is on record, but the ISP limit stays in force
    made = w.post("/api/backups", {})                                                    # the Owner makes one
    bid = made["id"]
    probes = [("GET", "/api/backups"), ("POST", "/api/backups"), ("GET", "/api/backups/schedule"), ("POST", "/api/backups/schedule"),
              ("POST", f"/api/backups/{bid}/verify"), ("GET", f"/api/backups/{bid}/download"), ("POST", f"/api/backups/{bid}/preview")]
    for method, path in probes:
        r = w.http.request(method, path, headers=w.hdr["A"], json={"enabled": False, "interval_hours": 24, "retention": 7} if path.endswith("schedule") else {})
        assert r.status_code in {403, 404, 405, 422} and r.status_code != 200, (method, path, r.status_code, r.text[:120])
    assert w.http.get("/api/backups", headers=w.hdr["A"]).status_code == 403


def test_the_owner_and_an_explicitly_granted_unlimited_operator_still_manage_backups(w):
    assert w.http.get("/api/backups", headers=w.owner).status_code == 200
    w.app.state.directory.create_admin("deputy", "deputy-password", "operator")
    deputy = w.login("deputy", "deputy-password")
    assert w.http.get("/api/backups", headers=deputy).status_code == 403                # an operator has no backup rights by role
    ident = next(a["id"] for a in w.http.get("/api/admins", headers=w.owner).json()["items"] if a["username"] == "deputy")
    w.post(f"/api/admins/{ident}/grants", {"grants": [{"name": "backups.read"}]})
    assert w.http.get("/api/backups", headers=deputy).status_code == 200                # explicit grant, no ISP limit: allowed


# ---------------------------------------------------------------------------------------------------------- A1 wallet: off by default, and no path creates money for the caller

def _total_balance(w):
    return sum(item["balance"] for item in w.http.get("/api/wallet/accounts", headers=w.owner).json()["items"])


def test_money_writes_are_off_by_default_and_every_money_route_refuses_even_the_owner(w):
    assert w.http.get("/api/money/settings", headers=w.owner).json()["writes_enabled"] is False
    A = w.isp["A"]
    bodies = {"/api/wallet/adjust": {"reseller_id": A, "amount": 100, "reason": "x", "key": "k-adjust-00000001"},
              "/api/wallet/credit-limit": {"reseller_id": A, "credit_limit": 100},
              "/api/wallet/admin-credit": {"reseller_id": A, "amount": 100, "reason": "x", "key": "k-credit-00000001"},
              "/api/wallet/transfer": {"from_id": A, "to_id": w.child, "amount": 100, "key": "k-transfer-0000001"}}
    for path, body in bodies.items():
        r = w.http.post(path, headers=w.owner, json=body)
        assert r.status_code == 400 and r.json()["detail"] == "financial_writes_disabled", (path, r.status_code, r.text[:120])
    assert _total_balance(w) == 0


def test_no_path_lets_an_isp_administrator_create_money_for_its_own_wallet(w):
    w.money_on()
    A, child = w.isp["A"], w.child
    w.post("/api/wallet/admin-credit", {"reseller_id": A, "amount": 1000, "reason": "seed funding", "key": "seed-fund-000000001"})
    before = _total_balance(w)
    attempts = {"adjust own wallet": ("/api/wallet/adjust", {"reseller_id": A, "amount": 10**6, "reason": "x", "key": "k-adjust-own-000001"}),
                "raise own credit limit": ("/api/wallet/credit-limit", {"reseller_id": A, "credit_limit": 10**6}),
                "admin-credit own wallet": ("/api/wallet/admin-credit", {"reseller_id": A, "amount": 10**6, "reason": "x", "key": "k-credit-own-000001"}),
                "transfer to itself": ("/api/wallet/transfer", {"from_id": A, "to_id": A, "amount": 10, "key": "k-transfer-self-0001"}),
                "pull money up from the sub-ISP": ("/api/wallet/transfer", {"from_id": child, "to_id": A, "amount": 10, "key": "k-transfer-up-00001"})}
    for name, (path, body) in attempts.items():
        r = w.http.post(path, headers=w.hdr["A"], json=body)
        assert r.status_code in {400, 403}, (name, r.status_code, r.text[:120])
    assert _total_balance(w) == before                                                    # nothing was created
    funded = w.http.post("/api/wallet/transfer", headers=w.hdr["A"], json={"from_id": A, "to_id": child, "amount": 400, "key": "k-transfer-down-0001"})
    assert funded.status_code == 200, funded.text                                         # funding a sub-ISP from its own balance still works ...
    assert _total_balance(w) == before                                                    # ... and moves money, it does not create it
