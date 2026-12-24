"""Accounting: the custom From/To date range (inclusive Tehran calendar days, filtered in the database on the ledger's own timestamps), the row-number column, stable pagination and exports
that carry the same range. Nothing here writes to the ledger except the fixture rows the test inserts itself."""
import csv
import io
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.models import WalletLedger

UTC = timezone.utc


class Books:
    def __init__(self):
        self.app = create_app("sqlite://", "radius-token")
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        token = self.http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
        self.admin = {"Authorization": "Bearer " + token}
        self.isp = self.http.post("/api/resellers", headers=self.admin, json={"name": "isp", "max_session_cap": 2, "allowed_protocols": ["sstp"]}).json()["id"]
        self.balance, self.counter = 0, 0
        self.app.state.accounting.clock = lambda: datetime(2026, 12, 1, 12, 0, tzinfo=UTC)

    def entry(self, when, delta=-1000, kind="charge", reason="create", operation=None):
        self.counter += 1
        self.balance += delta
        with self.app.state.sessions() as db:
            db.add(WalletLedger(id=f"e{self.counter:04d}", reseller_id=self.isp, delta=delta, balance_after=self.balance, reason=reason, created_at=when, kind=kind,
                                operation=operation if operation is not None else (reason if kind == "charge" else ""), group_name="g", customer_name=f"u{self.counter}", currency="IRT"))
            db.commit()

    def get(self, path, **params):
        return self.http.get(path, headers=self.admin, params={"reseller_id": self.isp, **params})


@pytest.fixture()
def books():
    b = Books()
    # Tehran is UTC+03:30 with no daylight saving: 2026-11-01 00:00 Tehran = 2026-10-31 20:30 UTC
    b.entry(datetime(2026, 10, 31, 20, 29, 59, tzinfo=UTC))                         # 23:59:59 on 31 Oct (Tehran): OUTSIDE the range
    b.entry(datetime(2026, 10, 31, 20, 30, 0, tzinfo=UTC))                          # 00:00:00 on 1 Nov: the first moment INSIDE
    b.entry(datetime(2026, 11, 8, 9, 0, 0, tzinfo=UTC), reason="renew", delta=-2000)
    b.entry(datetime(2026, 11, 8, 9, 0, 0, tzinfo=UTC))                              # the same instant as the previous one: ordering must stay stable
    b.entry(datetime(2026, 11, 8, 9, 0, 0, tzinfo=UTC), kind="admin_credit", reason="bonus", delta=7000, operation="")
    b.entry(datetime(2026, 11, 15, 20, 29, 59, tzinfo=UTC))                         # 23:59:59 on 15 Nov: the last second INSIDE (the whole end day counts)
    b.entry(datetime(2026, 11, 15, 20, 30, 0, tzinfo=UTC))                          # 00:00:00 on 16 Nov: OUTSIDE
    return b


RANGE = {"period": "custom", "date_from": "2026-11-01", "date_to": "2026-11-15"}


def test_the_range_includes_both_whole_calendar_days_and_nothing_outside(books):
    drill = books.get("/api/accounting/activity", **RANGE).json()
    assert drill["total"] == 5
    assert sorted(item["id"] for item in drill["items"]) == ["e0002", "e0003", "e0004", "e0005", "e0006"]


def test_the_summary_totals_match_the_filtered_rows(books):
    report = books.get("/api/accounting/report", **RANGE).json()
    row = report["rows"][0]
    items = books.get("/api/accounting/activity", **RANGE).json()["items"]
    assert report["from"].startswith("2026-11-01T00:00:00+03:30") and report["to"].startswith("2026-11-16T00:00:00+03:30") and report["timezone"] == "Asia/Tehran"
    assert row["entries"] == len(items) == 5
    assert row["net_movement"] == sum(item["delta"] for item in items)
    assert row["new_sales"] == sum(-item["delta"] for item in items if item["kind"] == "charge" and item["reason"] == "create") == 3000
    assert row["renewal_charges"] == 2000 and row["admin_credits"] == 7000 and (row["new_customers_billed"], row["renewals"]) == (3, 1)
    assert row["closing_balance"] - row["opening_balance"] == row["net_movement"]


def test_a_single_day_range_and_the_other_filters_still_combine(books):
    one_day = books.get("/api/accounting/report", period="custom", date_from="2026-11-08", date_to="2026-11-08").json()["rows"][0]
    assert one_day["entries"] == 3
    narrowed = books.get("/api/accounting/report", operation="renew", **RANGE).json()
    assert narrowed["filtered"] is True and narrowed["rows"][0]["renewal_charges"] == 2000 and narrowed["rows"][0]["new_sales"] == 0
    only_renewals = books.get("/api/accounting/activity", operation="renew", **RANGE).json()
    assert [item["id"] for item in only_renewals["items"]] == ["e0003"]
    credits = books.get("/api/accounting/activity", kind="admin_credit", **RANGE).json()
    assert credits["total"] == 1


@pytest.mark.parametrize("params", [{"period": "custom", "date_from": "2026-11-15", "date_to": "2026-11-01"}, {"period": "custom", "date_to": "2026-11-15"},
                                    {"period": "custom", "date_from": "11/01/2026", "date_to": "2026-11-15"}, {"period": "custom", "date_from": "2026-02-30", "date_to": "2026-03-01"}])
def test_an_invalid_or_reversed_range_is_refused(books, params):
    for path in ("/api/accounting/report", "/api/accounting/activity", "/api/accounting/activity.csv"):
        refused = books.get(path, **params)
        assert refused.status_code == 400 and refused.json()["detail"] == "date_invalid", path


def test_the_predefined_periods_still_work(books):
    for period in ("today", "yesterday", "this_week", "this_month", "last_month"):
        assert books.get("/api/accounting/report", period=period).status_code == 200


# ---- row numbers

def test_row_numbers_start_at_one_follow_the_sort_and_continue_across_pages(books):
    pages = [books.get("/api/accounting/activity", page=n, page_size=2, **RANGE).json() for n in (1, 2, 3)]
    assert [p["first_row"] for p in pages] == [1, 3, 5]
    numbers = [item["row"] for p in pages for item in p["items"]]
    assert numbers == [1, 2, 3, 4, 5]
    order = [item["id"] for p in pages for item in p["items"]]
    assert len(set(order)) == 5                                                                                    # every entry exactly once: no repeats or gaps at page boundaries
    times = [item["created_at"] for p in pages for item in p["items"]]
    assert times == sorted(times, reverse=True)                                                                     # newest first, and the three equal instants keep a fixed order
    again = [item["id"] for n in (1, 2, 3) for item in books.get("/api/accounting/activity", page=n, page_size=2, **RANGE).json()["items"]]
    assert again == order                                                                                           # the same query gives the same pages: stable pagination


def test_page_one_of_fifty_is_one_to_fifty_and_page_two_is_fifty_one_to_one_hundred():
    books = Books()
    for index in range(120):
        books.entry(datetime(2026, 11, 3, 6, 0, 0, tzinfo=UTC), delta=-10)                                          # 120 entries at the very same instant
    first = books.get("/api/accounting/activity", page=1, page_size=50, **RANGE).json()
    second = books.get("/api/accounting/activity", page=2, page_size=50, **RANGE).json()
    third = books.get("/api/accounting/activity", page=3, page_size=50, **RANGE).json()
    assert [i["row"] for i in first["items"]] == list(range(1, 51)) and [i["row"] for i in second["items"]] == list(range(51, 101)) and [i["row"] for i in third["items"]] == list(range(101, 121))
    ids = [i["id"] for p in (first, second, third) for i in p["items"]]
    assert len(set(ids)) == 120                                                                                      # equal timestamps: no entry repeated or lost between pages


def test_the_csv_carries_the_same_range_and_its_own_row_numbers(books):
    exported = books.get("/api/accounting/activity.csv", **RANGE)
    assert exported.status_code == 200
    rows = list(csv.DictReader(io.StringIO(exported.text)))
    assert list(rows[0].keys())[:2] == ["no", "time_tehran"]
    assert [row["no"] for row in rows] == ["1", "2", "3", "4", "5"]
    assert sorted(row["entry_id"] for row in rows) == ["e0002", "e0003", "e0004", "e0005", "e0006"]                    # exactly the filtered entries, not the ones outside
    assert all(row["time_tehran"][:10] >= "2026-11-01" and row["time_tehran"][:10] <= "2026-11-15" for row in rows)
    assert exported.text.count("\n") == 6                                                                            # a header and five entries


def test_the_ledger_is_not_changed_by_reading_a_report(books):
    with books.app.state.sessions() as db:
        before = [(r.id, r.delta, r.balance_after) for r in db.query(WalletLedger).order_by(WalletLedger.id).all()]
    books.get("/api/accounting/report", **RANGE)
    books.get("/api/accounting/activity", **RANGE)
    books.get("/api/accounting/activity.csv", **RANGE)
    with books.app.state.sessions() as db:
        assert [(r.id, r.delta, r.balance_after) for r in db.query(WalletLedger).order_by(WalletLedger.id).all()] == before
