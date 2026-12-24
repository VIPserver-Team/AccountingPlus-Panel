"""Real PDF and Excel files from the bulk history, with the libraries that production now carries (pinned in pyproject `exports`): Persian shaping and order in the PDF, valid number and date
cells in the workbook, one batch or a filtered history, large batches over many pages, the administrator's own ISP only, no financial column without wallet access and no credential
anywhere. Synthetic customers only."""
import io
import re

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook
from pypdf import PdfReader
from sqlalchemy import select

from ng.models import Customer
from tests.test_batch_history import create, shop  # noqa: F401  (the fixture)

SHAPED = re.compile("[ﹰ-﻿ﭐ-﷿]")


def export(shop, format, **body):
    app, owner, isp, other, group, http, auth = shop
    return http.post("/api/customers/batches/export", headers=auth, json={"format": format, **body})


def text_of(pdf_bytes):
    return "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf_bytes)).pages)


def test_the_persian_pdf_is_shaped_and_in_visual_right_to_left_order_with_the_bundled_font(shop):
    import arabic_reshaper
    batch = create(shop, "ramin{001-003}").json()["batch_id"]
    got = export(shop, "pdf", ids=[batch], locale="fa")
    assert got.status_code == 200 and got.headers["content-type"] == "application/pdf" and got.headers["cache-control"] == "no-store"
    assert got.content[:5] == b"%PDF-" and b"Vazirmatn" in got.content                                            # a real PDF with the bundled Persian font embedded
    text = text_of(got.content)
    assert SHAPED.search(text), "Persian letters must be joined (presentation forms), not left as separate isolated letters"
    assert not re.search("[ب-ي]{4,}", text.replace(" ", ""))                                          # no run of unshaped logical-order letters
    title = "تاریخچه ساخت مشتریان"
    shaped = arabic_reshaper.reshape(title)
    assert shaped in text and title not in text                                                                   # an RTL-aware reader gets the title back in the right order, joined
    assert "ramin001" in text and "ramin003" in text
    english = export(shop, "pdf", ids=[batch], locale="en")
    assert "Customer creation history" in text_of(english.content) and "تاریخچه" not in text_of(english.content)         # the English report has English headings (the fixture's group name is Persian on purpose)


def test_the_workbook_has_real_numbers_dates_and_a_right_to_left_sheet_for_persian(shop):
    batch = create(shop, "ramin{001-012}").json()["batch_id"]
    book = load_workbook(io.BytesIO(export(shop, "xlsx", ids=[batch], locale="fa").content))
    assert book.sheetnames == ["Batches", "Customers"] and book["Batches"].sheet_view.rightToLeft and book["Customers"].sheet_view.rightToLeft
    sheet = book["Batches"]
    header = [c.value for c in sheet[1]]
    row = {name: sheet.cell(2, i + 1) for i, name in enumerate(header)}
    for name in ("Requested", "Created", "Failed", "Unit price", "Total charged"):
        assert row[name].data_type == "n" and isinstance(row[name].value, int), name                         # numbers are numbers, not text
    assert (row["Requested"].value, row["Created"].value, row["Total charged"].value) == (12, 12, 120) and row["Total charged"].number_format == "#,##0"
    assert row["Created (Asia/Tehran)"].is_date and row["Created (Asia/Tehran)"].number_format == "yyyy-mm-dd hh:mm:ss"
    assert sum(1 for _ in book["Customers"].iter_rows(min_row=2)) == 12 and book["Customers"]["B2"].value == "ramin001"
    assert sheet.tables and sheet.freeze_panes == "B2" and sheet.auto_filter.ref
    left = load_workbook(io.BytesIO(export(shop, "xlsx", ids=[batch], locale="en").content))
    assert not left["Batches"].sheet_view.rightToLeft


def test_text_that_looks_like_a_formula_stays_text(shop):
    app, owner, isp, other, group, http, auth = shop
    made = http.post("/api/customers/batch", headers=auth | {"Idempotency-Key": "formula-key-0001"}, json={
        "expression": "calc{1-2}", "reseller_id": isp.id, "group_id": group.id, "password": "synthetic-only", "comment": '=HYPERLINK("http://x","y")'})
    assert made.status_code == 200, made.text
    book = load_workbook(io.BytesIO(export(shop, "xlsx", ids=[made.json()["batch_id"]]).content))
    comment = book["Batches"].cell(2, 15)
    assert comment.data_type == "s" and comment.value.startswith("=HYPERLINK")                                      # never evaluated, never a link


def test_a_filtered_history_exports_every_match_not_only_the_page_and_one_batch_exports_alone(shop):
    app, owner, isp, other, group, http, auth = shop
    app.state.wallet.admin_credit(owner, isp.id, 100000, "lab", "export-funds-0001")
    ids = [create(shop, f"set{i}{{01-0{i + 1}}}", f"export-key-{i:04d}").json()["batch_id"] for i in range(1, 6)]
    page = http.get("/api/customers/batches", headers=auth, params={"page": 1, "page_size": 2}).json()
    assert page["total"] == 5 and len(page["items"]) == 2                                                          # the list is paged...
    everything = load_workbook(io.BytesIO(export(shop, "xlsx", filters={}).content))
    assert sum(1 for _ in everything["Batches"].iter_rows(min_row=2)) == 5                                         # ...the export is not
    only = load_workbook(io.BytesIO(export(shop, "xlsx", ids=[ids[2]]).content))
    assert sum(1 for _ in only["Batches"].iter_rows(min_row=2)) == 1
    filtered = load_workbook(io.BytesIO(export(shop, "xlsx", filters={"group_id": group.id, "min_count": 4}).content))
    assert {r[0].value for r in filtered["Batches"].iter_rows(min_row=2)} == set(ids[2:])
    assert export(shop, "xlsx", filters={}, ids=["no-such-batch"]).status_code in {403, 400}


def test_a_large_batch_fills_many_pdf_pages_and_every_customer_is_in_the_workbook(shop):
    app, owner, isp, other, group, http, auth = shop
    app.state.wallet.admin_credit(owner, isp.id, 100000, "lab", "export-funds-0002")
    with app.state.sessions() as db:
        before = len(db.scalars(select(Customer)).all())
    batch = create(shop, "big{001-600}", "export-big-0001").json()["batch_id"]
    with app.state.sessions() as db:
        assert len(db.scalars(select(Customer)).all()) - before == 600
    pdf = export(shop, "pdf", ids=[batch], locale="en")
    pages = PdfReader(io.BytesIO(pdf.content)).pages
    text = "\n".join(p.extract_text() for p in pages)
    assert len(pages) >= 8 and "big001" in text and "big600" in text and text.count("big0") + text.count("big1") + text.count("big2") + text.count("big3") + text.count("big4") + text.count("big5") + text.count("big6") >= 600
    book = load_workbook(io.BytesIO(export(shop, "xlsx", ids=[batch]).content))
    assert sum(1 for _ in book["Customers"].iter_rows(min_row=2)) == 600 and book["Customers"].cell(601, 2).value == "big600"


def test_an_isp_administrator_exports_only_its_own_batches_and_never_the_credentials(shop):
    app, owner, isp, other, group, http, auth = shop
    mine = create(shop, "mine{1-2}", "export-mine-0001").json()["batch_id"]
    d = app.state.directory
    foreign_group = d.create_group(owner, other.id, "Other group", 1, ["sstp"])
    app.state.wallet.admin_credit(owner, other.id, 1000, "lab", "export-funds-0003")
    app.state.pricing.set_group_price(owner, foreign_group.id, 5)
    theirs = http.post("/api/customers/batch", headers=auth | {"Idempotency-Key": "export-theirs-001"}, json={
        "expression": "theirs{1-2}", "reseller_id": other.id, "group_id": foreign_group.id, "password": "synthetic-only"}).json()["batch_id"]
    admin = d.create_admin("isp-admin", "test-only", "reseller_admin", isp.id)
    seen = load_workbook(io.BytesIO(app.state.batch_history.export(admin, "xlsx", {})))
    assert [r[0].value for r in seen["Batches"].iter_rows(min_row=2)] == [mine]
    users = {r[1].value for r in seen["Customers"].iter_rows(min_row=2)}
    assert users == {"mine1", "mine2"}
    with pytest.raises(Exception):
        app.state.batch_history.export(admin, "xlsx", {}, [theirs])                                                # another ISP's batch by id: refused
    token = http.post("/api/login", json={"username": "isp-admin", "password": "test-only"}).json()["token"]
    for kind in ("xlsx", "pdf"):
        got = http.post("/api/customers/batches/export", headers={"Authorization": "Bearer " + token}, json={"format": kind, "filters": {}})
        assert got.status_code == 200 and b"synthetic-only" not in got.content and b"theirs1" not in got.content
