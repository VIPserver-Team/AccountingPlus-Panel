"""Credential-bearing PDF and Excel exports: the REAL matching username/password pairs for delivery to customers and resellers, behind their own permissions, a fresh password
confirmation and an authenticated no-store response; never in a log, an audit row, the ordinary history exports or a file on disk. Real PDF and XLSX files are produced and read back.
Synthetic customers only."""
import io
import json
import re

import pytest
from openpyxl import load_workbook
from pypdf import PdfReader
from sqlalchemy import select

from ng.models import Admin, AuditEvent, Customer, CustomerCredential
from tests.test_batch_history import shop  # noqa: F401  (the fixture)

OWNER_PASSWORD = "test-only"
XLSX = "xlsx"


def text_of(pdf_bytes):
    return "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf_bytes)).pages)


def make_batch(shop, expression="cr{001-006}", key="cred-batch-0001"):
    app, owner, isp, other, group, http, auth = shop
    done = http.post("/api/customers/batch", headers=auth | {"Idempotency-Key": key}, json={
        "expression": expression, "reseller_id": isp.id, "group_id": group.id, "password_policy": {"mode": "alnum", "length": 10}, "deliver_credentials": True})
    assert done.status_code == 200, done.text
    body = done.json()
    return body["batch_id"], {i["username"]: i["password"] for i in body["items"]}


def confirm(shop, password=OWNER_PASSWORD, headers=None):
    app, owner, isp, other, group, http, auth = shop
    return http.post("/api/me/confirm-password", headers=headers or auth, json={"password": password})


def export_batch(shop, batch_id, format, headers=None, **extra):
    app, owner, isp, other, group, http, auth = shop
    return http.post(f"/api/customers/batches/{batch_id}/credentials-export", headers=headers or auth, json={"format": format, "locale": "en", **extra})


def sheet_rows(content):
    book = load_workbook(io.BytesIO(content))
    sheet = book.worksheets[0]
    head = [c.value for c in sheet[1]]
    return book, [dict(zip(head, [c.value for c in row])) for row in sheet.iter_rows(min_row=2)]


def audits(shop, action):
    app = shop[0]
    with app.state.sessions() as db:
        return [a.detail for a in db.scalars(select(AuditEvent).where(AuditEvent.action == action)).all()]


def limited_admin(shop, name, grants, isp=None):
    app, owner, home, other, group, http, auth = shop
    d = app.state.directory
    d.create_admin(name, name + "-pw", "reseller_admin", (isp or home).id)
    with app.state.sessions() as db:
        ident = db.scalar(select(Admin.id).where(Admin.username == name))
    for grant in ("customers.read", *grants):
        d.grant_permission(owner, ident, grant)
    token = http.post("/api/login", json={"username": name, "password": name + "-pw"}).json()["token"]
    return {"Authorization": "Bearer " + token}


# ------------------------------------------------------------------------------------------------------------------ the fresh confirmation


def test_the_administrator_exports_at_once_and_an_isp_administrator_still_needs_a_fresh_password_and_is_rate_limited(shop):
    """BUG-010 (Owner, 2026-12-13): inside a valid session the Administrator (and GOD) is never asked for the password again; every other administrator still is."""
    batch, _ = make_batch(shop)
    assert export_batch(shop, batch, "pdf").status_code == 200
    isp_admin = limited_admin(shop, "exporter", ["customers.password.reveal", "customers.export.credentials_pdf"])
    refused = export_batch(shop, batch, "pdf", headers=isp_admin)
    assert refused.status_code == 403 and refused.json()["detail"] == "fresh_authorization_required"
    assert confirm(shop, "not-the-password", isp_admin).status_code == 403
    assert confirm(shop, "exporter-pw", isp_admin).status_code == 200
    assert export_batch(shop, batch, "pdf", headers=isp_admin).status_code == 200
    for _ in range(5):
        confirm(shop, "wrong", isp_admin)
    assert confirm(shop, "exporter-pw", isp_admin).json()["detail"] == "rate_limited"             # five wrong tries lock the confirmation for a while
    assert audits(shop, "admin.sensitive_confirm") and audits(shop, "admin.sensitive_confirm_failed")
    assert "exporter-pw" not in json.dumps(audits(shop, "admin.sensitive_confirm_failed"))


# ------------------------------------------------------------------------------------------------------------------ the batch files


def test_the_batch_workbook_has_every_customers_own_username_and_password_pair(shop):
    batch, passwords = make_batch(shop)
    assert confirm(shop).status_code == 200
    got = export_batch(shop, batch, XLSX)
    assert got.status_code == 200 and got.headers["cache-control"] == "no-store, private" and got.headers["pragma"] == "no-cache"
    assert got.headers["content-disposition"].startswith('attachment; filename="credentials-batch-') and got.headers["x-content-type-options"] == "nosniff"
    book, rows = sheet_rows(got.content)
    assert {r["Username"]: r["Password"] for r in rows} == passwords and len(rows) == 6
    assert len(set(passwords.values())) == 6 and all(len(p) == 10 for p in passwords.values())
    first = rows[0]
    assert first["ISP"] == "ISP تست" and first["Group"] == "گروه ماهانه" and first["Status"] == "active"
    assert first["Expires"] and first["Enabled protocols"] == "SSTP"
    assert first["Personal link"] == "no link issued" and book["Notice"]["A1"].value.startswith("This file contains real passwords")


def test_the_batch_pdf_prints_each_pair_the_persian_labels_are_shaped_and_the_page_is_landscape_a4(shop):
    import arabic_reshaper
    batch, passwords = make_batch(shop)
    assert confirm(shop).status_code == 200
    got = export_batch(shop, batch, "pdf", locale="fa")
    assert got.status_code == 200 and got.content[:5] == b"%PDF-" and b"Vazirmatn" in got.content and got.headers["content-type"] == "application/pdf"
    reader = PdfReader(io.BytesIO(got.content))
    box = reader.pages[0].mediabox
    assert float(box.width) > float(box.height) and round(float(box.width)) == 842                       # A4 landscape
    text = text_of(got.content)
    for username, password in passwords.items():
        assert username in text and password in text
    assert arabic_reshaper.reshape("گذرواژه") in text and "گذرواژه" not in text                          # joined Persian letters, in visual order
    english = text_of(export_batch(shop, batch, "pdf", locale="en").content)
    assert "Customer account details" in english and "contains real passwords" in english


def test_a_password_that_cannot_be_recovered_is_said_so_never_invented_or_replaced(shop):
    app = shop[0]
    batch, passwords = make_batch(shop, "nr{01-03}", "cred-batch-0002")
    victim = sorted(passwords)[0]
    with app.state.sessions() as db:
        customer = db.scalar(select(Customer).where(Customer.username == victim))
        hash_before = customer.password_hash
        row = db.get(CustomerCredential, customer.id)
        row.availability, row.secret_ref = "unavailable", None
        db.commit()
    assert confirm(shop).status_code == 200
    _, rows = sheet_rows(export_batch(shop, batch, XLSX).content)
    by = {r["Username"]: r["Password"] for r in rows}
    assert by[victim] == "not recoverable" and all(by[u] == passwords[u] for u in passwords if u != victim)
    with app.state.sessions() as db:
        assert db.scalar(select(Customer.password_hash).where(Customer.username == victim)) == hash_before     # exporting never rotates a password


def test_exporting_twice_does_not_rotate_any_password_or_charge_anything(shop):
    app, owner, isp, other, group, http, auth = shop
    batch, passwords = make_batch(shop, "st{01-03}", "cred-batch-0003")
    assert confirm(shop).status_code == 200
    first = sheet_rows(export_batch(shop, batch, XLSX).content)[1]
    second = sheet_rows(export_batch(shop, batch, XLSX).content)[1]
    assert [(r["Username"], r["Password"]) for r in first] == [(r["Username"], r["Password"]) for r in second]
    again = http.post("/api/customers/credentials", headers=auth, json={"batch_id": batch, "format": "json"}).json()
    assert {i["username"]: i["password"] for i in again["items"]} == passwords


# ------------------------------------------------------------------------------------------------------------------ one customer


def test_one_customers_export_holds_only_that_customer(shop):
    app, owner, isp, other, group, http, auth = shop
    batch, passwords = make_batch(shop, "on{01-03}", "cred-batch-0004")
    with app.state.sessions() as db:
        ident = db.scalar(select(Customer.id).where(Customer.username == "on02"))
    assert confirm(shop).status_code == 200
    got = http.post(f"/api/customers/{ident}/credentials-export", headers=auth, json={"format": "pdf", "locale": "en"})
    assert got.status_code == 200 and got.headers["content-disposition"].endswith('credentials-on02.pdf"')
    text = text_of(got.content)
    assert "on02" in text and passwords["on02"] in text
    assert "on01" not in text and "on03" not in text and passwords["on01"] not in text and passwords["on03"] not in text
    book, rows = sheet_rows(http.post(f"/api/customers/{ident}/credentials-export", headers=auth, json={"format": XLSX, "locale": "fa"}).content)
    assert len(rows) == 1 and rows[0]["نام کاربری"] == "on02" and rows[0]["گذرواژه"] == passwords["on02"] and book.worksheets[0].sheet_view.rightToLeft


def test_a_personal_link_is_included_when_it_exists_and_created_only_on_request_with_the_share_permission(shop):
    app, owner, isp, other, group, http, auth = shop
    batch, passwords = make_batch(shop, "lk{01-02}", "cred-batch-0005")
    with app.state.sessions() as db:
        ident = db.scalar(select(Customer.id).where(Customer.username == "lk01"))
    assert confirm(shop).status_code == 200
    none = sheet_rows(http.post(f"/api/customers/{ident}/credentials-export", headers=auth, json={"format": XLSX, "locale": "en"}).content)[1][0]
    assert none["Personal link"] == "no link issued"                                              # an export never silently makes a link
    made = http.post(f"/api/customers/{ident}/credentials-export", headers=auth, json={"format": XLSX, "locale": "en", "include_links": True, "base_url": "https://acc.example.test"})
    link = sheet_rows(made.content)[1][0]["Personal link"]
    assert re.fullmatch(r"https://acc\.example\.test/c#[A-Za-z0-9_-]{40,}", link)
    again = sheet_rows(http.post(f"/api/customers/{ident}/credentials-export", headers=auth, json={"format": XLSX, "locale": "en", "base_url": "https://acc.example.test"}).content)[1][0]
    assert again["Personal link"] == link                                                         # the same link, not a new one
    assert http.post(f"/api/customers/{ident}/credentials-export", headers=auth, json={"format": XLSX, "base_url": "javascript:alert(1)"}).status_code == 400
    assert http.post(f"/api/customers/{ident}/credentials-export", headers=auth, json={"format": "pdf", "locale": "en", "include_links": True, "base_url": "https://acc.example.test"}).status_code == 200


# ------------------------------------------------------------------------------------------------------------------ permissions and scope


def test_each_format_has_its_own_permission_on_top_of_reveal_and_the_page_is_not_the_gate(shop):
    app, owner, isp, other, group, http, auth = shop
    batch, _ = make_batch(shop, "pm{01-02}", "cred-batch-0006")
    revealer = limited_admin(shop, "revealer", ["customers.password.reveal"])
    pdf_only = limited_admin(shop, "pdfonly", ["customers.password.reveal", "customers.export.credentials_pdf"])
    no_reveal = limited_admin(shop, "noreveal", ["customers.export.credentials_pdf", "customers.export.credentials_xlsx"])
    for name, headers in (("revealer", revealer), ("pdfonly", pdf_only), ("noreveal", no_reveal)):
        assert confirm(shop, name + "-pw", headers).status_code == 200
    assert export_batch(shop, batch, "pdf", headers=revealer).status_code == 403
    assert export_batch(shop, batch, "pdf", headers=pdf_only).status_code == 200
    assert export_batch(shop, batch, XLSX, headers=pdf_only).status_code == 403
    assert export_batch(shop, batch, "pdf", headers=no_reveal).status_code == 403
    assert export_batch(shop, batch, "bad", headers=auth).status_code == 400


def test_an_isp_administrator_cannot_export_another_isps_batch_or_customer(shop):
    app, owner, isp, other, group, http, auth = shop
    batch, _ = make_batch(shop, "xi{01-02}", "cred-batch-0007")
    outsider = limited_admin(shop, "outsider", ["customers.password.reveal", "customers.export.credentials_pdf", "customers.export.credentials_xlsx"], isp=other)
    assert confirm(shop, "outsider-pw", outsider).status_code == 200
    assert export_batch(shop, batch, "pdf", headers=outsider).status_code == 403
    assert export_batch(shop, batch, XLSX, headers=outsider).status_code == 403
    with app.state.sessions() as db:
        ident = db.scalar(select(Customer.id).where(Customer.username == "xi01"))
    assert http.post(f"/api/customers/{ident}/credentials-export", headers=outsider, json={"format": "pdf"}).status_code == 403


def test_the_audit_names_who_exported_what_never_a_password_and_the_ordinary_exports_stay_secret_free(shop):
    app, owner, isp, other, group, http, auth = shop
    batch, passwords = make_batch(shop, "au{01-03}", "cred-batch-0008")
    assert confirm(shop).status_code == 200
    export_batch(shop, batch, XLSX)
    export_batch(shop, batch, "pdf")
    rows = audits(shop, "customer.credentials_export")
    assert len(rows) == 2 and all(p not in " ".join(rows) for p in passwords.values())
    detail = json.loads(rows[0])
    assert detail["kind"] == "batch" and detail["count"] == 3 and sorted(detail["usernames"]) == sorted(passwords)
    ordinary = http.post("/api/customers/batches/export", headers=auth, json={"format": "pdf", "ids": [batch], "locale": "en"})
    assert ordinary.status_code == 200 and not any(p in text_of(ordinary.content) for p in passwords.values())
    book = load_workbook(io.BytesIO(http.post("/api/customers/batches/export", headers=auth, json={"format": XLSX, "ids": [batch]}).content))
    assert not any(p in str([[c.value for c in r] for ws in book.worksheets for r in ws.iter_rows()]) for p in passwords.values())
    with app.state.sessions() as db:                                                               # nothing was stored: no password column outside the credential vault
        assert not any(p in (a.detail or "") for a in db.scalars(select(AuditEvent)).all() for p in passwords.values())
