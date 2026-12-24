"""Credential-bearing exports: a PDF or an Excel file that carries the customers' REAL passwords, for delivering accounts to customers and authorized resellers.

They are a separate, loudly labelled feature next to the ordinary secret-free history exports (`ng.batches.exports`), never a mode of them.

* Two permissions of their own (`customers.export.credentials_pdf` / `..._xlsx`) on top of `customers.password.reveal`, inside the administrator's own customers (and the owned-
  customers restriction on passwords). Enforced here, in the API, never only in the page.
* A FRESH confirmation: the administrator re-types their own password shortly before (`FreshAuthorization`, ten minutes, rate limited), because a file of plaintext passwords is the most
  sensitive thing the panel can make.
* Built on demand, in memory, and answered over an authenticated `no-store` response: nothing is written to disk, cached, queued or kept. The audit row records who exported how many
  customers in which format (and the first usernames, exactly like a password reveal), never a password. Nothing is rotated by exporting: the stored recoverable password is read as it is.
* A password that cannot be recovered (an imported customer whose password was never kept) is printed as exactly that, never invented and never replaced.
* One customer's export holds only that customer. A batch export holds only the batch's customers, each row with its own username/password pair.
* The personal link is shown when one exists; with `include_links` (and the share permission) a missing one is created first, the same way the Customers page creates it.
"""
import io
import re
import threading
import time
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape
from zoneinfo import ZoneInfo

from sqlalchemy import select

from ng.business.services import FAMILIES, effective_protocols
from ng.clientapi import endpoint_assignment, guides as guide_registry
from ng.domain.admission import evaluate_customer
from ng.domain.credentials import read_password
from ng.domain.rbac import Denied
from ng.models import CreationMember, Customer, CustomerCredential, CustomerLink, Group, Reseller
from ng.security.passwords import verify_password
from ng.timeutil import aware, utcnow

TEHRAN = ZoneInfo("Asia/Tehran")
FRESH_SECONDS = 600
MAX_ROWS = 2000
ENGINE_NAMES = {"sstp": "SSTP", "l2tp": "L2TP", "openvpn": "OpenVPN", "ikev2": "IKEv2", "vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks",
                "wireguard": "WireGuard"}
ORDER = ("l2tp", "sstp", "openvpn", "ikev2", "wireguard", "vless", "vmess", "trojan", "shadowsocks")
PERMISSION = {"pdf": "customers.export.credentials_pdf", "xlsx": "customers.export.credentials_xlsx"}
MEDIA = {"pdf": "application/pdf", "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}
BASE = re.compile(r"^https?://[A-Za-z0-9.-]{1,200}(:\d{1,5})?$")

T = {  # fa, en
    "title": ("اطلاعات اتصال VPN", "VPN account details"), "batch_title": ("اطلاعات اتصال مشتریان", "Customer account details"),
    "warn": ("این فایل شامل گذرواژه‌های واقعی است؛ فقط به خود مشتری یا نماینده مجاز تحویل دهید.", "This file contains real passwords: deliver it only to the customer or an authorized reseller."),
    "username": ("نام کاربری", "Username"), "password": ("گذرواژه", "Password"), "isp": ("نماینده", "ISP"), "group": ("گروه", "Group"), "status": ("وضعیت", "Status"),
    "expires": ("تاریخ انقضا", "Expires"), "protocols": ("پروتکل‌های فعال", "Enabled protocols"), "l2tp1": ("سرور L2TP ۱", "L2TP server 1"), "l2tp2": ("سرور L2TP ۲", "L2TP server 2"),
    "sstp1": ("سرور SSTP ۱", "SSTP server 1"), "sstp2": ("سرور SSTP ۲", "SSTP server 2"), "ovpn": ("فایل OpenVPN", "OpenVPN profile"), "link": ("لینک شخصی", "Personal link"),
    "qr": ("QR لینک شخصی", "Personal link QR"), "none": ("—", "—"), "no_password": ("قابل بازیابی نیست", "not recoverable"), "no_link": ("لینک ساخته نشده", "no link issued"),
    "no_expiry": ("بدون انقضا", "no expiry"), "generated": ("ساخته شده در", "Generated"), "ovpn_how": ("از لینک شخصی دکمه دانلود را بزنید", "use the Download button on the personal link"),
    "sheet": ("مشتریان", "Customers"), "notice": ("هشدار", "Notice"), "page": ("صفحه", "Page"), "active": ("فعال", "active"),
}


def tr(key: str, locale: str) -> str:
    return T[key][0 if locale == "fa" else 1]


class FreshAuthorization:
    """"Type your password again": remembers, per administrator, that they did within the last ten minutes. Five wrong tries in fifteen minutes lock it for a while.
    In memory in one process; in the shared store (ng.shared_state) when several API workers run, so the answer does not depend on which worker the next request reaches."""

    def __init__(self, directory, sessions, clock=time.monotonic, shared=None):
        self.directory, self.sessions, self.clock, self.shared = directory, sessions, clock, shared
        self._until: dict[str, float] = {}
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def confirm(self, actor, password: str) -> dict:
        from ng.models import Admin
        now = self.clock()
        if self.shared is not None:
            if self.shared.count("fresh-fail:" + actor.id, 900) >= 5:
                raise Denied("rate_limited")
        else:
            with self._lock:
                tries = [t for t in self._fails.get(actor.id, []) if now - t < 900]
                self._fails[actor.id] = tries
                if len(tries) >= 5:
                    raise Denied("rate_limited")
        with self.sessions() as db:
            admin = db.get(Admin, actor.id)
            ok = admin is not None and admin.status == "active" and isinstance(password, str) and verify_password(admin.password_hash, password[:1024])
            self.directory._audit(db, actor.id, "admin.sensitive_confirm" if ok else "admin.sensitive_confirm_failed", "admin", actor.id, {})
            db.commit()
        if self.shared is not None:
            if not ok:
                self.shared.add("fresh-fail:" + actor.id)
                raise Denied("bad_credentials")
            self.shared.clear("fresh-fail:" + actor.id)
            self.shared.put("fresh-until:" + actor.id, repr(time.time() + FRESH_SECONDS))
            with self._lock:
                self._until[actor.id] = now + FRESH_SECONDS          # a mirror for inspection; `require` reads the shared store
            return {"valid_for_seconds": FRESH_SECONDS}
        with self._lock:
            if not ok:
                self._fails[actor.id].append(now)
                raise Denied("bad_credentials")
            self._fails[actor.id] = []
            self._until[actor.id] = now + FRESH_SECONDS
        return {"valid_for_seconds": FRESH_SECONDS}

    def forget(self, admin_id: str) -> None:
        """A changed login ends what "type your password again" remembered for it."""
        if self.shared is not None:
            self.shared.drop("fresh-until:" + admin_id)
            self.shared.clear("fresh-fail:" + admin_id)
        with self._lock:
            self._until.pop(admin_id, None)
            self._fails.pop(admin_id, None)

    def require(self, actor) -> None:
        # Owner directive (BUG-010, 2026-12-13): the Administrator and every GOD administrator are never asked to type their password again inside a valid
        # session. Their sign-in, the session, permission checks, CSRF protection and the audit stay exactly as they are; everyone else is still asked.
        from ng.domain.rbac import owner_like
        if owner_like(actor):
            return
        if self.shared is not None:
            got = self.shared.get("fresh-until:" + actor.id)
            if got is None or float(got[1]) < time.time():
                raise Denied("fresh_authorization_required")
            return
        with self._lock:
            if self._until.get(actor.id, 0) < self.clock():
                raise Denied("fresh_authorization_required")


class CredentialExports:
    def __init__(self, sessions, directory, secrets, portal=None, fresh=None):
        self.sessions, self.directory, self.secrets, self.portal, self.fresh = sessions, directory, secrets, portal, fresh

    # ------------------------------------------------------------------------------------------------ the rows

    def _authorize(self, db, actor, format: str):
        if format not in PERMISSION:
            raise ValueError("export_format")
        access = self.directory._access(db, actor)
        for permission in ("customers.password.reveal", PERMISSION[format]):
            if not access.allows(permission):
                raise Denied("permission")
        if self.fresh is not None:
            self.fresh.require(actor)
        return access

    def _openvpn_url(self, db) -> str:
        for guide in guide_registry.public_for(db, ["openvpn"]).get("openvpn", {}).values():
            for row in guide:
                if row["app_url"].lower().split("?")[0].endswith(".ovpn"):
                    return row["app_url"]
        return ""

    def _link(self, db, actor, access, customer, base_url: str, create: bool) -> str:
        if self.portal is None:
            return ""
        row = self.portal._active(db, customer.id)
        path = self.portal._path(row) if row is not None else None
        if path is None and create and access.allows("customers.config.share") and customer.status not in ("archived", "deleting"):
            db.commit()                                                                  # the issue below opens its own session
            path = self.portal.issue(actor, customer.id, show_password=False)["path"]
        return (base_url + path) if path else ""

    def _rows(self, db, actor, access, customers, base_url: str, create_links: bool) -> list[dict]:
        now = utcnow()
        isps = {r.id: r.name for r in db.scalars(select(Reseller)).all()}
        profile_url = self._openvpn_url(db)
        rows = []
        for customer in customers:
            if access.restricted_passwords and customer.owner_admin_id != actor.id:
                raise Denied("out_of_scope")
            group = db.get(Group, customer.group_id)
            allowed = effective_protocols(db, customer, group)
            decision = evaluate_customer(db, customer, group, now)
            expires = aware(decision.expires_at).astimezone(TEHRAN) if decision.expires_at else None
            engines = [p for p in ORDER if p in allowed]
            given = endpoint_assignment.assign(db, customer.id, set(engines)) if group is not None else {}
            secret = read_password(self.secrets, db.get(CustomerCredential, customer.id))
            rows.append({"username": customer.username, "password": secret, "isp": isps.get(customer.reseller_id, ""), "group": group.name if group else "",
                         "status": customer.status, "expires": expires, "protocols": [ENGINE_NAMES[p] for p in engines],
                         "l2tp": [s["host"] for s in given.get("l2tp", {}).get("servers", [])], "sstp": [s["host"] for s in given.get("sstp", {}).get("servers", [])],
                         "openvpn": "openvpn" in allowed, "profile_url": profile_url if "openvpn" in allowed else "",
                         "link": self._link(db, actor, access, customer, base_url, create_links)})
        return rows

    def _audit(self, db, actor, kind: str, rows: list[dict], format: str, batch_id: str = "") -> None:
        self.directory._audit(db, actor.id, "customer.credentials_export", "creation_batch" if batch_id else "customer", batch_id or None, {
            "format": format, "kind": kind, "count": len(rows), "usernames": [r["username"] for r in rows][:50]})          # who was exported; never a password

    # ------------------------------------------------------------------------------------------------ the entry points

    def for_customer(self, actor, customer_id: str, format: str, locale: str = "fa", base_url: str = "", include_link: bool = False) -> tuple[str, bytes, str]:
        locale, base_url = self._clean(locale, base_url)
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            self.directory._demand_customer(db, actor, customer, "customers.read")
            access = self._authorize(db, actor, format)
            rows = self._rows(db, actor, access, [customer], base_url, include_link)
            self._audit(db, actor, "customer", rows, format)
            db.commit()
        safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in customer.username) or "customer"
        return f"credentials-{safe}.{format}", render(rows, format, locale, batch=False), MEDIA[format]

    def for_batch(self, actor, batch_id: str, format: str, locale: str = "fa", base_url: str = "", include_links: bool = False) -> tuple[str, bytes, str]:
        from ng.batches.service import BatchHistory
        locale, base_url = self._clean(locale, base_url)
        with self.sessions() as db:
            history = BatchHistory(self.sessions, self.directory)
            if db.scalar(history._query(db, actor, {"batch_id": batch_id})) is None:
                raise Denied("out_of_scope")
            access = self._authorize(db, actor, format)
            ids = list(db.scalars(select(CreationMember.customer_id).where(CreationMember.batch_id == batch_id)).all())
            if not ids:
                raise ValueError("export_empty")
            if len(ids) > MAX_ROWS:
                raise ValueError("export_too_large")
            customers = []
            for ident in ids:
                customer = db.get(Customer, ident)
                if customer is None:
                    continue                                                           # deleted since: it is simply not in the file
                self.directory._demand_customer(db, actor, customer, "customers.read")
                customers.append(customer)
            customers.sort(key=lambda c: c.username)
            rows = self._rows(db, actor, access, customers, base_url, include_links)
            self._audit(db, actor, "batch", rows, format, batch_id)
            db.commit()
        return f"credentials-batch-{batch_id[:8]}.{format}", render(rows, format, locale, batch=True), MEDIA[format]

    @staticmethod
    def _clean(locale: str, base_url: str) -> tuple[str, str]:
        if locale not in ("fa", "en"):
            raise ValueError("export_format")
        base_url = (base_url or "").rstrip("/")
        if base_url and not BASE.match(base_url):
            raise ValueError("export_format")                                           # only the page's own origin: it prefixes a link in the requester's own file
        return locale, base_url


# ------------------------------------------------------------------------------------------------ the files

def render(rows: list[dict], format: str, locale: str, batch: bool) -> bytes:
    try:
        return (xlsx(rows, locale, batch) if format == "xlsx" else pdf(rows, locale, batch))
    except ImportError as exc:                                                         # the export libraries are an optional extra
        raise ValueError("export_dependencies_missing") from exc


def _stamp(locale: str) -> str:
    return datetime.now(TEHRAN).strftime("%Y-%m-%d %H:%M") + " (Asia/Tehran)"


def _expiry(row: dict, locale: str) -> str:
    return row["expires"].strftime("%Y-%m-%d") if row["expires"] else tr("no_expiry", locale)


def _password(row: dict, locale: str) -> str:
    return row["password"] if row["password"] is not None else tr("no_password", locale)


def _qr_png(text: str) -> bytes | None:
    import base64
    from ng.wireguard.service import _qr
    encoded = _qr(text) if text else None
    return base64.b64decode(encoded) if encoded else None


def xlsx(rows: list[dict], locale: str, batch: bool) -> bytes:
    from openpyxl import Workbook
    from openpyxl.drawing.image import Image as XlImage
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter
    keys = ["username", "password", "isp", "group", "status", "expires", "protocols", "l2tp1", "l2tp2", "sstp1", "sstp2", "ovpn", "link"]
    workbook = Workbook()
    notice = workbook.active
    notice.title = tr("notice", locale)
    sheet = workbook.create_sheet(tr("sheet", locale), 0)
    for ws in (sheet, notice):
        ws.sheet_view.rightToLeft = locale == "fa"
        ws.sheet_view.showGridLines = False
    sheet.append([tr(k, locale) for k in keys])
    for r in rows:
        sheet.append([r["username"], _password(r, locale), r["isp"], r["group"], tr("active", locale) if r["status"] == "active" else r["status"], _expiry(r, locale),
                      ", ".join(r["protocols"]) or tr("none", locale), *(r["l2tp"] + [""] * 2)[:2], *(r["sstp"] + [""] * 2)[:2],
                      (r["profile_url"] or tr("ovpn_how", locale)) if r["openvpn"] else tr("none", locale), r["link"] or tr("no_link", locale)])
    for cells in sheet.iter_rows():
        for cell in cells:
            cell.data_type = "s"                                                       # user-controlled text never becomes a formula or an external reference
            cell.font = Font(name="Tahoma", size=11)
            cell.alignment = Alignment(horizontal="right" if locale == "fa" else "left", vertical="center", wrap_text=True)
    for cell in sheet[1]:
        cell.font = Font(name="Tahoma", size=11, bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="183B56")
    for index, width in enumerate((22, 22, 22, 22, 12, 14, 30, 26, 26, 26, 26, 44, 56), 1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    sheet.row_dimensions[1].height = 28
    sheet.freeze_panes = "B2"
    sheet.page_setup.orientation = "landscape"
    sheet.sheet_properties.pageSetUpPr.fitToPage = True
    sheet.page_setup.fitToWidth, sheet.page_setup.fitToHeight = 1, 0
    sheet.print_title_rows = "1:1"
    if not batch and rows:                                                             # one customer's workbook also carries the personal link's QR, printable
        png = _qr_png(rows[0]["link"])
        if png:
            image = XlImage(io.BytesIO(png))
            image.width = image.height = 150
            sheet.add_image(image, "A4")
    notice["A1"], notice["A2"], notice["A3"] = tr("warn", locale), f"{tr('generated', locale)}: {_stamp(locale)}", f"{len(rows)}"
    notice["A1"].font = Font(name="Tahoma", size=12, bold=True, color="B00020")
    for ref in ("A1", "A2", "A3"):
        notice[ref].data_type = "s"
    notice.column_dimensions["A"].width = 110
    out = io.BytesIO()
    workbook.save(out)
    return out.getvalue()


def pdf(rows: list[dict], locale: str, batch: bool) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.platypus import Image, LongTable, PageBreak, SimpleDocTemplate, Spacer, TableStyle
    from ng.batches.exports import pdf_kit
    font, para, rtl = pdf_kit(locale)
    out = io.BytesIO()
    page = landscape(A4) if batch else A4
    doc = SimpleDocTemplate(out, pagesize=page, rightMargin=28, leftMargin=28, topMargin=28, bottomMargin=34, title=tr("batch_title" if batch else "title", locale),
                            author="AccountingPlus")
    width = page[0] - 56
    flow = [para(tr("batch_title" if batch else "title", locale), heading=True, width=width), para(tr("warn", locale), width=width), para(f"{tr('generated', locale)}: {_stamp(locale)}", width=width),
            Spacer(1, 10)]
    style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EFF5")), ("LINEBELOW", (0, 0), (-1, 0), .8, colors.HexColor("#183B56")),
             ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F8FB")]), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("LEFTPADDING", (0, 0), (-1, -1), 6), ("RIGHTPADDING", (0, 0), (-1, -1), 6), ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]
    if not batch:
        for r in rows:
            data = [(tr("username", locale), r["username"]), (tr("password", locale), _password(r, locale)), (tr("isp", locale), r["isp"]), (tr("group", locale), r["group"]),
                    (tr("expires", locale), _expiry(r, locale)), (tr("protocols", locale), ", ".join(r["protocols"]) or tr("none", locale))]
            data += [(tr(k, locale), h) for k, hosts in (("l2tp1", r["l2tp"][:1]), ("l2tp2", r["l2tp"][1:2]), ("sstp1", r["sstp"][:1]), ("sstp2", r["sstp"][1:2])) for h in hosts]
            if r["openvpn"]:
                data.append((tr("ovpn", locale), r["profile_url"] or tr("ovpn_how", locale)))
            data.append((tr("link", locale), r["link"] or tr("no_link", locale)))
            cells = [[para(k, width=130), para(v, width=width - 190)] for k, v in data]
            if rtl:
                cells = [list(reversed(c)) for c in cells]
            table = LongTable(cells, colWidths=[width - 160, 160] if rtl else [160, width - 160], hAlign="RIGHT" if rtl else "LEFT")
            table.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, -1), .4, colors.HexColor("#C7D3DD")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                       ("BACKGROUND", (1 if rtl else 0, 0), (1 if rtl else 0, -1), colors.HexColor("#F5F8FB")),
                                       ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6), ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8)]))
            flow += [table, Spacer(1, 14)]
            png = _qr_png(r["link"])
            if png:
                flow += [para(tr("qr", locale), width=width), Image(io.BytesIO(png), width=130, height=130, hAlign="RIGHT" if rtl else "LEFT")]
    else:
        heads = ["username", "password", "expires", "protocols", "l2tp1", "sstp1", "link", "qr"]
        widths = [78, 90, 52, 96, 110, 110, 150, 56]
        scale = width / sum(widths)
        widths = [w * scale for w in widths]
        body = [[para(tr(h, locale), width=w - 10) for h, w in zip(heads, widths)]]
        for r in rows:
            png = _qr_png(r["link"])
            cells = [para(r["username"], width=widths[0] - 10), para(_password(r, locale), width=widths[1] - 10), para(_expiry(r, locale), width=widths[2] - 10),
                     para(", ".join(r["protocols"]) or tr("none", locale), width=widths[3] - 10),
                     para("\n".join(r["l2tp"]) or tr("none", locale), width=widths[4] - 10), para("\n".join(r["sstp"]) or tr("none", locale), width=widths[5] - 10),
                     para(r["link"] or tr("no_link", locale), width=widths[6] - 10), Image(io.BytesIO(png), width=46, height=46) if png else para(tr("none", locale), width=widths[7] - 10)]
            body.append(cells)
        if rtl:
            body = [list(reversed(row)) for row in body]
            widths = list(reversed(widths))
        table = LongTable(body, colWidths=widths, repeatRows=1, hAlign="RIGHT" if rtl else "LEFT")
        table.setStyle(TableStyle(style))
        flow.append(table)

    def footer(canvas, document):
        canvas.saveState()
        canvas.setFont(font, 8)
        canvas.drawString(28, 18, "AccountingPlus · " + tr("warn", "en"))
        canvas.drawRightString(page[0] - 28, 18, f"{tr('page', 'en')} {document.page}")
        canvas.restoreState()

    doc.build(flow, onFirstPage=footer, onLaterPages=footer)
    return out.getvalue()
