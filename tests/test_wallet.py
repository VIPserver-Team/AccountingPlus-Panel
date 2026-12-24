"""The reseller wallet ledger. Disposable databases and made-up amounts only."""
import threading
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select, text

from ng.api.app import create_app
from ng.billing.wallet import WalletService
from ng.db import make_engine
from ng.migrate import migrate
from ng.models import Admin, AuditEvent, Reseller, WalletLedger
from ng.timeutil import utcnow

KEY = iter(range(10**6))


def key():
    return f"test-key-{next(KEY):08d}"


class World:
    def __init__(self, url="sqlite://", enable=True):
        self.app = create_app(url, "radius-token")
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        self.auth = self.login("owner", "owner-password")
        self.owner = self.app.state.directory.actor(self.auth["Authorization"].split()[1])
        self.root = self.reseller("Root")
        self.a = self.reseller("A", self.root)
        self.a1 = self.reseller("A1", self.a)
        self.b = self.reseller("B", self.root)
        if enable:
            self.settings(currency="IRT", writes_enabled=True)

    def login(self, name, password):
        token = self.http.post("/api/login", json={"username": name, "password": password}).json()["token"]
        return {"Authorization": "Bearer " + token}

    def reseller(self, name, parent=None):
        return self.http.post("/api/resellers", headers=self.auth, json={
            "name": name, "parent_id": parent, "max_session_cap": 4, "allowed_protocols": ["sstp"]}).json()["id"]

    def settings(self, **fields):
        return self.http.post("/api/money/settings", headers=self.auth, json=fields)

    def adjust(self, rid, amount, reason="deposit", k=None, headers=None, **extra):
        return self.http.post("/api/wallet/adjust", headers=headers or self.auth, json={
            "reseller_id": rid, "amount": amount, "reason": reason, "key": k or key(), **extra})

    def account(self, rid):
        return next(x for x in self.http.get("/api/wallet/accounts", headers=self.auth).json()["items"] if x["reseller_id"] == rid)

    def admin(self, name, role, scope=None, grants=()):
        self.app.state.directory.create_admin(name, name + "-password", role, scope)
        with self.app.state.sessions() as db:
            ident = db.scalar(select(Admin.id).where(Admin.username == name))
        for grant in grants:
            self.app.state.directory.grant_permission(self.owner, ident, grant)
        return self.login(name, name + "-password")

    def rows(self):
        with self.app.state.sessions() as db:
            return db.scalars(select(WalletLedger).order_by(WalletLedger.created_at)).all()


@pytest.fixture()
def w():
    return World()


# ----------------------------------------------------------------------------- settings and the off switch


def test_financial_writes_are_off_until_the_owner_chooses_a_currency_and_turns_them_on():
    w = World(enable=False)
    assert w.http.get("/api/money/settings", headers=w.auth).json() == {
        "currency": "", "unit": "", "writes_enabled": False, "charging_enabled": False, "block_unpriced": True,
        "currency_locked": False}
    refused = w.adjust(w.a, 100)
    assert refused.status_code == 400 and refused.json()["detail"] == "financial_writes_disabled"
    assert w.settings(writes_enabled=True).json()["detail"] == "currency_required"
    assert w.settings(currency="USD").json()["detail"] == "currency_invalid"
    assert w.settings(charging_enabled=True).json()["detail"] == "writes_required"
    on = w.settings(currency="IRR", writes_enabled=True).json()
    assert on["unit"] == "rial" and on["writes_enabled"] is True
    assert w.adjust(w.a, 100).status_code == 200
    assert w.settings(writes_enabled=False).json()["charging_enabled"] is False        # off takes charging with it


def test_the_unit_cannot_change_once_money_has_moved_and_only_the_owner_can_configure(w):
    scoped = w.admin("ops", "operator", grants=["wallet.read", "wallet.adjust"])
    assert w.http.post("/api/money/settings", headers=scoped, json={"writes_enabled": False}).status_code == 403
    assert w.settings(currency="IRR").status_code == 200                                # nothing posted yet: still changeable
    w.adjust(w.a, 100)
    locked = w.settings(currency="IRT")
    assert locked.status_code == 400 and locked.json()["detail"] == "currency_locked"
    assert w.http.get("/api/money/settings", headers=w.auth).json()["currency_locked"] is True
    assert all(row.currency == "IRR" for row in w.rows())


# ----------------------------------------------------------------------------- postings


def test_credit_and_debit_keep_an_exact_ledger_and_an_audit_trail(w):
    first = w.adjust(w.a, 1_000_000, reference="receipt-17", memo="bank deposit").json()
    assert (first["delta"], first["balance_after"], first["kind"]) == (1_000_000, 1_000_000, "adjustment")
    assert first["reference"] == "receipt-17" and first["admin"] == "owner" and first["currency"] == "IRT"
    second = w.adjust(w.a, -250_000, reason="correction").json()
    assert second["balance_after"] == 750_000
    account = w.account(w.a)
    assert (account["balance"], account["credit_limit"], account["available"], account["debt"]) == (750_000, 0, 750_000, 0)
    with w.app.state.sessions() as db:
        audit = [row for row in db.scalars(select(AuditEvent)).all() if row.action == "wallet.adjust"]
    assert len(audit) == 2 and "receipt-17" in audit[0].detail


def test_a_debit_beyond_the_balance_and_credit_limit_is_refused_and_changes_nothing(w):
    w.adjust(w.a, 100)
    refused = w.adjust(w.a, -101)
    assert refused.status_code == 400 and refused.json()["detail"] == "insufficient_funds"
    assert w.account(w.a)["balance"] == 100 and len(w.rows()) == 1
    assert w.http.post("/api/wallet/credit-limit", headers=w.auth, json={"reseller_id": w.a, "credit_limit": 500}).json()["available"] == 600
    allowed = w.adjust(w.a, -450).json()
    assert allowed["balance_after"] == -350
    account = w.account(w.a)
    assert (account["debt"], account["available"]) == (350, 150)
    assert w.adjust(w.a, -151).json()["detail"] == "insufficient_funds"
    assert w.http.get("/api/wallet/verify", headers=w.auth).json()["ok"] is True


def test_amounts_must_be_whole_numbers_in_range(w):
    for bad in (0, 10**13 + 1):
        assert w.adjust(w.a, bad).status_code == 400
    assert w.adjust(w.a, 1.5).status_code == 422                                      # no fractions
    assert w.adjust(w.a, True).status_code in {400, 422}
    assert w.adjust(w.a, 5, reason="").json()["detail"] == "reason_required"
    assert w.adjust(w.a, 5, k="short").json()["detail"] == "idempotency_key_invalid"
    assert w.adjust("no-such-reseller", 5).status_code in {400, 403}
    assert w.rows() == []


def test_a_repeated_key_moves_money_once(w):
    k = key()
    first = w.adjust(w.a, 500, k=k)
    again = w.adjust(w.a, 500, k=k)
    assert first.json()["replayed"] is False and again.json()["replayed"] is True
    assert first.json()["id"] == again.json()["id"] and w.account(w.a)["balance"] == 500 and len(w.rows()) == 1
    conflict = w.adjust(w.a, 600, k=k)
    assert conflict.status_code == 400 and conflict.json()["detail"] == "idempotency_conflict"
    assert w.adjust(w.b, 500, k=k).json()["replayed"] is False                        # the same key on another wallet is separate
    assert w.account(w.a)["balance"] == 500


def test_transfers_move_money_between_a_parent_and_its_descendants_only(w):
    w.adjust(w.a, 1000)
    k = key()
    done = w.http.post("/api/wallet/transfer", headers=w.auth, json={"from_id": w.a, "to_id": w.a1, "amount": 400, "key": k, "reference": "top-up"})
    assert done.status_code == 200 and done.json()["out"]["delta"] == -400 and done.json()["in"]["delta"] == 400
    assert (w.account(w.a)["balance"], w.account(w.a1)["balance"]) == (600, 400)
    again = w.http.post("/api/wallet/transfer", headers=w.auth, json={"from_id": w.a, "to_id": w.a1, "amount": 400, "key": k, "reference": "top-up"})
    assert again.json()["replayed"] is True and w.account(w.a1)["balance"] == 400
    back = w.http.post("/api/wallet/transfer", headers=w.auth, json={"from_id": w.a1, "to_id": w.a, "amount": 100, "key": key()})
    assert back.status_code == 400 and back.json()["detail"] == "transfer_not_in_tree"  # money moves only DOWN the hierarchy: a child never credits its parent (the Owner's rule)
    assert (w.account(w.a)["balance"], w.account(w.a1)["balance"]) == (600, 400)
    sideways = w.http.post("/api/wallet/transfer", headers=w.auth, json={"from_id": w.a, "to_id": w.b, "amount": 1, "key": key()})
    assert sideways.json()["detail"] == "transfer_not_in_tree"
    assert w.http.post("/api/wallet/transfer", headers=w.auth, json={"from_id": w.a, "to_id": w.a, "amount": 1, "key": key()}).status_code == 400
    broke = w.http.post("/api/wallet/transfer", headers=w.auth, json={"from_id": w.a, "to_id": w.a1, "amount": 10**9, "key": key()})
    assert broke.json()["detail"] == "insufficient_funds"
    assert sum(r.delta for r in w.rows()) == 1000                                    # transfers never create or destroy money


def test_a_failed_transfer_leaves_neither_side_changed(w):
    w.adjust(w.a, 1000)
    w.http.post(f"/api/resellers/{w.a1}", headers=w.auth, json={"status": "disabled"})
    failed = w.http.post("/api/wallet/transfer", headers=w.auth, json={"from_id": w.a, "to_id": w.a1, "amount": 300, "key": key()})
    assert failed.status_code == 400 and failed.json()["detail"] == "reseller_inactive"
    assert w.account(w.a)["balance"] == 1000 and len(w.rows()) == 1


def test_a_correction_is_a_new_row_and_only_once(w):
    entry = w.adjust(w.a, 700, reference="wrong-receipt").json()
    k = key()
    reversal = w.http.post("/api/wallet/reverse", headers=w.auth, json={"ledger_id": entry["id"], "key": k, "memo": "entered twice"})
    assert reversal.status_code == 200 and reversal.json()["delta"] == -700 and reversal.json()["kind"] == "reversal"
    assert reversal.json()["reverses_id"] == entry["id"] and w.account(w.a)["balance"] == 0
    assert w.http.post("/api/wallet/reverse", headers=w.auth, json={"ledger_id": entry["id"], "key": k}).json()["replayed"] is True
    other = w.http.post("/api/wallet/reverse", headers=w.auth, json={"ledger_id": entry["id"], "key": key()})
    assert other.json()["detail"] == "already_reversed"
    assert w.http.post("/api/wallet/reverse", headers=w.auth, json={"ledger_id": reversal.json()["id"], "key": key()}).json()["detail"] == "not_reversible"
    listed = {r["id"]: r for r in w.http.get("/api/wallet/ledger", headers=w.auth).json()["items"]}
    assert listed[entry["id"]]["reversed_by"] == reversal.json()["id"]
    assert len(w.rows()) == 2                                                         # nothing was edited or deleted


def test_reversing_a_deposit_that_was_spent_is_refused(w):
    entry = w.adjust(w.a, 100).json()
    w.adjust(w.a, -100)
    refused = w.http.post("/api/wallet/reverse", headers=w.auth, json={"ledger_id": entry["id"], "key": key()})
    assert refused.json()["detail"] == "insufficient_funds"


# ----------------------------------------------------------------------------- scope and permissions


def test_write_permissions_precede_json_and_body_validation(w):
    w.http.post("/api/admins", headers=w.auth, json={
        "username": "request-reader", "password": "reader-password", "role": "reseller_admin",
        "reseller_id": w.a, "grants": [{"name": "wallet.read"}, {"name": "customers.read"}],
    }).raise_for_status()
    reader = w.login("request-reader", "reader-password")
    valid_fields_required = ("/api/wallet/adjust", "/api/wallet/transfer", "/api/wallet/reverse",
                             "/api/wallet/credit-limit", "/api/wallet/admin-credit",
                             "/api/groups", "/api/resellers", "/api/isps", "/api/admins")
    for route in valid_fields_required:
        for body in ("{}", "{"):
            headers = {"Content-Type": "application/json"}
            assert w.http.post(route, content=body, headers=headers).status_code == 401
            forbidden = w.http.post(route, content=body, headers=headers | reader)
            assert forbidden.status_code == 403, (route, body, forbidden.text)
            assert forbidden.json() == {"detail": "permission"}
            invalid = w.http.post(route, content=body, headers=headers | w.auth)
            assert invalid.status_code == 422
            assert invalid.json()["detail"]


def test_permissions_and_isp_scope(w):
    reader = w.admin("reader", "reseller_admin", w.a, grants=["wallet.read"])
    plain = w.admin("plain", "reseller_admin", w.a)
    w.adjust(w.a, 100)
    w.adjust(w.a1, 50)
    w.adjust(w.b, 70)
    assert w.http.get("/api/wallet/accounts", headers=plain).status_code == 403
    mine = {x["name"] for x in w.http.get("/api/wallet/accounts", headers=reader).json()["items"]}
    assert mine == {"A", "A1"}                                                        # own ISP and below, never a sibling or the parent
    assert w.http.get(f"/api/wallet/ledger?reseller_id={w.b}", headers=reader).status_code == 403
    tree = w.http.get(f"/api/wallet/ledger?reseller_id={w.a}&include_children=true", headers=reader).json()
    assert {r["reseller"] for r in tree["items"]} == {"A", "A1"}
    assert w.http.get("/api/wallet/ledger", headers=reader).json()["total"] == 2
    assert w.adjust(w.a, 10, headers=reader).status_code == 403                       # reading is not writing
    writer = w.admin("writer", "reseller_admin", w.a, grants=["wallet.read", "wallet.adjust"])
    assert w.adjust(w.a1, 10, headers=writer).json()["detail"] == "unbacked_credit"            # a parent cannot ADD money to a descendant (it funds one with a transfer from its own wallet) ...
    assert w.adjust(w.a1, -10, headers=writer).status_code == 200                              # ... but may take money away: a correction
    assert w.adjust(w.b, 10, headers=writer).status_code == 403
    assert w.http.post("/api/wallet/credit-limit", headers=writer, json={"reseller_id": w.b, "credit_limit": 5}).status_code == 403
    assert w.http.get("/api/wallet/summary", headers=reader).json()["entries"] == 3


# ----------------------------------------------------------------------------- reports


def test_search_filters_pagination_summary_and_csv(w):
    w.adjust(w.a, 1000, reference="INV-100", memo="march deposit")
    w.adjust(w.a, -200, reason="fee", reference="INV-101")
    w.adjust(w.b, 300, reference="INV-102")
    w.http.post("/api/wallet/transfer", headers=w.auth, json={"from_id": w.a, "to_id": w.a1, "amount": 100, "key": key()})
    ledger = lambda **q: w.http.get("/api/wallet/ledger", headers=w.auth, params=q).json()
    assert ledger(q="INV-10")["total"] == 3 and ledger(q="march")["total"] == 1
    assert ledger(kind="transfer_in")["total"] == 1 and ledger(reseller_id=w.a)["total"] == 3
    assert ledger(reseller_id=w.a, include_children=True)["total"] == 4
    assert ledger(page_size=2)["total"] == 5 and len(ledger(page_size=2)["items"]) == 2 and len(ledger(page=3, page_size=2)["items"]) == 1
    future = (utcnow() + timedelta(days=1)).isoformat()
    assert ledger(date_from=future)["total"] == 0 and ledger(date_to=future)["total"] == 5
    assert w.http.get("/api/wallet/ledger?kind=bogus", headers=w.auth).status_code == 400
    summary = w.http.get("/api/wallet/summary", headers=w.auth).json()
    assert summary["credited"] == 1000 + 300 + 100 and summary["debited"] == -200 - 100 and summary["currency"] == "IRT"
    assert summary["by_kind"]["adjustment"] == {"total": 1100, "count": 3}
    csv = w.http.get("/api/wallet/ledger.csv", headers=w.auth)
    assert csv.status_code == 200 and "wallet-ledger.csv" in csv.headers["content-disposition"]
    lines = csv.text.strip().splitlines()
    assert lines[0].startswith("no,time_tehran,reseller,kind,operation,group,amount") and len(lines) == 6


def test_a_spreadsheet_formula_in_a_reference_is_neutralised_in_the_export(w):
    w.adjust(w.a, 5, reference='=HYPERLINK("http://evil.test")', memo="+cmd")
    text_ = w.http.get("/api/wallet/ledger.csv", headers=w.auth).text
    assert "'=HYPERLINK" in text_ and ",+cmd," not in text_ and "'+cmd" in text_


# ----------------------------------------------------------------------------- integrity


def test_verify_reports_a_balance_the_ledger_does_not_explain(w):
    w.adjust(w.a, 100)
    assert w.http.get("/api/wallet/verify", headers=w.auth).json() == {"checked": 4, "ok": True, "problems": []}
    with w.app.state.sessions() as db:
        db.get(Reseller, w.a).wallet_units += 5                                       # someone edits the stored balance by hand
        db.commit()
    report = w.http.get("/api/wallet/verify", headers=w.auth).json()
    assert report["ok"] is False and report["problems"][0]["unexplained"] == 5 and report["problems"][0]["name"] == "A"


def test_a_balance_that_existed_before_the_ledger_is_kept_and_shown_as_unexplained():
    w = World(enable=False)
    with w.app.state.sessions() as db:
        db.get(Reseller, w.b).wallet_units = 40                                       # an existing record, no source data for it
        db.commit()
    w.settings(currency="IRT", writes_enabled=True)
    assert w.account(w.b)["balance"] == 40 and w.rows() == []
    problem = w.http.get("/api/wallet/verify", headers=w.auth).json()["problems"][0]
    assert (problem["balance"], problem["ledger_sum"], problem["unexplained"]) == (40, 0, 40)   # not invented, not hidden
    assert w.adjust(w.b, 10).json()["balance_after"] == 50


def test_the_migration_keeps_existing_wallets_and_ledger_rows():
    engine = make_engine("sqlite://")
    migrate(engine)
    with engine.begin() as c:
        c.execute(text("DROP INDEX ux_wallet_ledger_idem"))
        for column in ("kind", "reference", "memo", "idempotency_key", "actor_id", "actor_name", "customer_id", "customer_name",
                       "counterparty_id", "reverses_id", "currency"):
            c.execute(text(f"ALTER TABLE wallet_ledger DROP COLUMN {column}"))
        c.execute(text("ALTER TABLE resellers DROP COLUMN credit_limit"))
        c.execute(text("DROP TABLE money_settings"))
        c.execute(text("DELETE FROM schema_migrations WHERE version = 17"))
        c.execute(text("INSERT INTO resellers (id, name, status, max_session_cap, wallet_units, allowed_protocols, created_at) "
                       "VALUES ('r1', 'old', 'active', 1, 42, '[]', '2026-01-01')"))
        c.execute(text("INSERT INTO wallet_ledger (id, reseller_id, delta, balance_after, reason, created_at) "
                       "VALUES ('l1', 'r1', 42, 42, 'opening', '2026-01-01')"))
    assert migrate(engine) == ["wallet_ledger"]
    with engine.connect() as c:
        row = c.execute(text("SELECT wallet_units, credit_limit FROM resellers WHERE id = 'r1'")).one()
        ledger = c.execute(text("SELECT delta, balance_after, reason, kind, idempotency_key FROM wallet_ledger")).one()
    assert tuple(row) == (42, 0) and tuple(ledger) == (42, 42, "opening", "adjustment", None)


# ----------------------------------------------------------------------------- concurrency (a real file database, real threads)


def test_concurrent_debits_never_overdraw_and_a_shared_key_posts_once(tmp_path):
    w = World("sqlite:///" + str(tmp_path / "wallet.sqlite"))
    w.adjust(w.a, 100)
    service: WalletService = w.app.state.wallet
    outcomes, lock = [], threading.Lock()

    def debit(index):
        try:
            service.adjust(w.owner, w.a, -10, "fee", f"parallel-debit-{index:04d}")
            result = "ok"
        except ValueError as exc:
            result = str(exc)
        with lock:
            outcomes.append(result)

    threads = [threading.Thread(target=debit, args=(i,)) for i in range(25)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes.count("ok") == 10 and outcomes.count("insufficient_funds") == 15, outcomes
    assert w.account(w.a)["balance"] == 0
    assert w.http.get("/api/wallet/verify", headers=w.auth).json()["ok"] is True

    same = []
    shared = "shared-retry-key-0001"

    def retry():
        try:
            same.append(service.adjust(w.owner, w.b, 70, "deposit", shared)["replayed"])
        except Exception as exc:                       # pragma: no cover - would be a failed test below
            same.append(repr(exc))

    threads = [threading.Thread(target=retry) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(map(str, same)) == ["False"] + ["True"] * 7, same
    assert w.account(w.b)["balance"] == 70
    with w.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(WalletLedger).where(WalletLedger.reseller_id == w.b)) == 1


# ----------------------------------------------------------------------------- integrity job and alerts


def alerts(w, kind=None):
    with w.app.state.sessions() as db:
        from ng.models import OpsAlert
        return [(a.kind, a.state, a.severity) for a in db.scalars(select(OpsAlert)).all() if kind is None or a.kind == kind]


def test_the_wallet_check_is_skipped_until_a_currency_is_chosen():
    w = World(enable=False)
    assert w.app.state.ops.run_job("wallet_verify")["status"] == "skipped"
    assert alerts(w) == []


def test_a_balance_that_differs_from_its_ledger_raises_a_critical_alert_that_the_health_job_leaves_alone(w):
    w.adjust(w.a, 1000)
    first = w.app.state.ops.run_job("wallet_verify")
    assert first["status"] == "ok" and first["detail"]["findings"] == 0
    with w.app.state.sessions() as db:
        db.execute(text("UPDATE resellers SET wallet_units = wallet_units + 7 WHERE id = :id"), {"id": w.a})
        db.commit()
    assert w.app.state.ops.run_job("wallet_verify")["detail"]["opened"] == 1
    assert alerts(w, "wallet_mismatch") == [("wallet_mismatch", "open", "critical")]
    w.app.state.ops.run_job("health")                                           # the minute-by-minute job must not resolve it
    assert alerts(w, "wallet_mismatch") == [("wallet_mismatch", "open", "critical")]
    with w.app.state.sessions() as db:
        db.execute(text("UPDATE resellers SET wallet_units = wallet_units - 7 WHERE id = :id"), {"id": w.a})
        db.commit()
    assert w.app.state.ops.run_job("wallet_verify")["detail"]["resolved"] == 1
    assert alerts(w, "wallet_mismatch") == [("wallet_mismatch", "resolved", "critical")]


def test_a_balance_past_its_credit_limit_is_flagged(w):
    w.adjust(w.a, 100)
    with w.app.state.sessions() as db:
        db.execute(text("UPDATE resellers SET wallet_units = -50 WHERE id = :id"), {"id": w.a})
        db.execute(text("INSERT INTO wallet_ledger (id, reseller_id, delta, balance_after, reason, created_at, kind, "
                        "reference, memo, idempotency_key, actor_id, actor_name, customer_name, currency) "
                        "VALUES ('fix1', :id, -150, -50, 'x', '2026-01-01', 'adjustment', '', '', 'fix-key-0001', '', '', '', 'IRT')"),
                   {"id": w.a})
        db.commit()
    w.app.state.ops.run_job("wallet_verify")
    assert alerts(w, "wallet_overdrawn") == [("wallet_overdrawn", "open", "critical")]
