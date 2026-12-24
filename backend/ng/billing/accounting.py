"""ISP financial reporting: what each ISP was funded, sold, renewed and holds, over a period, from the append-only wallet ledger.

Everything here is read from the ledger (never recomputed from today's prices), so a price change never rewrites an old period. The reporting day is Asia/Tehran: a
period is [start, end) in Tehran time and the week starts on Saturday. Wallet transfers and funding are NOT sales: a sale is a charge for a new customer, a renewal is a
charge for a renewal; "net wallet movement" is the sum of every entry. There is no cost basis, so nothing here is called profit.
"""

from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import and_, case, func, or_, select

from ng.billing.wallet import CURRENCIES
from ng.domain.rbac import Denied
from ng.models import Customer, Group, MoneySettings, Reseller, WalletLedger
from ng.timeutil import aware, utcnow

TEHRAN = ZoneInfo("Asia/Tehran")
PERIODS = ("today", "yesterday", "this_week", "this_month", "last_month", "custom")


def period_bounds(name: str, now: datetime, date_from: str | None = None, date_to: str | None = None) -> tuple[datetime, datetime]:
    """[start, end) in UTC for a named period, computed on the Tehran calendar. `custom` takes inclusive Tehran dates (YYYY-MM-DD)."""
    local = now.astimezone(TEHRAN)
    day = local.replace(hour=0, minute=0, second=0, microsecond=0)
    if name == "today":
        start, end = day, day + timedelta(days=1)
    elif name == "yesterday":
        start, end = day - timedelta(days=1), day
    elif name == "this_week":
        start = day - timedelta(days=(day.weekday() - 5) % 7)                      # Saturday is the first day of the Iranian week
        end = start + timedelta(days=7)
    elif name == "this_month":
        start = day.replace(day=1)
        end = (start + timedelta(days=32)).replace(day=1)
    elif name == "last_month":
        end = day.replace(day=1)
        start = (end - timedelta(days=1)).replace(day=1)
    elif name == "custom":
        try:
            first = datetime.strptime(date_from or "", "%Y-%m-%d").replace(tzinfo=TEHRAN)
            last = datetime.strptime(date_to or date_from or "", "%Y-%m-%d").replace(tzinfo=TEHRAN)
        except ValueError:
            raise ValueError("date_invalid") from None
        if last < first or (last - first).days > 3660:
            raise ValueError("date_invalid")
        start, end = first, last + timedelta(days=1)
    else:
        raise ValueError("period_invalid")
    return start.astimezone(timezone.utc), end.astimezone(timezone.utc)


class AccountingService:
    def __init__(self, sessions, directory, wallet, clock=utcnow):
        self.sessions, self.directory, self.wallet, self.clock = sessions, directory, wallet, clock

    def isps(self, actor) -> list[dict]:
        """The ISPs this administrator may report on (for the selector), with the parent so the page can show the hierarchy."""
        self.directory._require(actor, "wallet.read")
        with self.sessions() as db:
            visible = self.wallet._visible(db, actor)
            return [{"id": r.id, "name": r.name, "parent_id": r.parent_id} for r in db.scalars(select(Reseller).order_by(Reseller.name)).all()
                    if visible is None or r.id in visible]

    def report(self, actor, *, period: str = "this_month", date_from: str | None = None, date_to: str | None = None, reseller_id: str | None = None,
               scope: str = "isp", group_id: str | None = None, operation: str | None = None) -> dict:
        self.directory._require(actor, "wallet.read")
        if operation not in (None, "", "create", "renew"):
            raise ValueError("operation_invalid")
        now = self.clock()
        start, end = period_bounds(period, now, date_from, date_to)
        with self.sessions() as db:
            visible = self.wallet._visible(db, actor)
            ids = self._isp_set(db, actor, visible, reseller_id, scope)
            names = {r.id: r.name for r in db.scalars(select(Reseller).where(Reseller.id.in_(ids or [""]))).all()}
            settings = db.get(MoneySettings, "default")
            narrowed = bool(group_id or operation)
            base = WalletLedger.reseller_id.in_(ids or [""])
            inside = and_(base, WalletLedger.created_at >= start, WalletLedger.created_at < end)
            if group_id:
                inside = and_(inside, WalletLedger.group_id == group_id)
            if operation:
                inside = and_(inside, WalletLedger.kind == "charge", WalletLedger.reason == operation)
            charge = WalletLedger.kind == "charge"
            rows = db.execute(select(
                WalletLedger.reseller_id,
                func.coalesce(func.sum(case((WalletLedger.kind == "transfer_in", WalletLedger.delta), else_=0)), 0),
                func.coalesce(func.sum(case((WalletLedger.kind == "admin_credit", WalletLedger.delta), else_=0)), 0),
                func.coalesce(func.sum(case((WalletLedger.kind == "transfer_out", -WalletLedger.delta), else_=0)), 0),
                func.coalesce(func.sum(case((and_(charge, WalletLedger.reason == "create"), -WalletLedger.delta), else_=0)), 0),
                func.coalesce(func.sum(case((and_(charge, WalletLedger.reason == "create"), 1), else_=0)), 0),
                func.coalesce(func.sum(case((and_(charge, WalletLedger.reason == "renew"), -WalletLedger.delta), else_=0)), 0),
                func.coalesce(func.sum(case((and_(charge, WalletLedger.reason == "renew"), 1), else_=0)), 0),
                func.coalesce(func.sum(case((or_(WalletLedger.kind.in_(("refund", "reversal")), and_(WalletLedger.kind == "adjustment", WalletLedger.delta < 0)), WalletLedger.delta), else_=0)), 0),
                func.coalesce(func.sum(WalletLedger.delta), 0), func.count(),
                func.coalesce(func.sum(case((and_(WalletLedger.kind == "adjustment", WalletLedger.delta > 0), WalletLedger.delta), else_=0)), 0),
            ).where(inside).group_by(WalletLedger.reseller_id)).all()
            moved = {r[0]: r[1:] for r in rows}
            # opening and closing are the wallet's own balance, so they ignore the group / type filters
            before = dict(db.execute(select(WalletLedger.reseller_id, func.coalesce(func.sum(WalletLedger.delta), 0)).where(
                base, WalletLedger.created_at < start).group_by(WalletLedger.reseller_id)).all())
            during = dict(db.execute(select(WalletLedger.reseller_id, func.coalesce(func.sum(WalletLedger.delta), 0)).where(
                base, WalletLedger.created_at >= start, WalletLedger.created_at < end).group_by(WalletLedger.reseller_id)).all())
            current = {r.id: int(r.wallet_units) for r in db.scalars(select(Reseller).where(Reseller.id.in_(ids or [""]))).all()}
            ledgered = dict(db.execute(select(WalletLedger.reseller_id, func.coalesce(func.sum(WalletLedger.delta), 0)).where(base).group_by(WalletLedger.reseller_id)).all())
            created = dict(db.execute(select(Customer.reseller_id, func.count()).where(
                Customer.reseller_id.in_(ids or [""]), Customer.created_at >= start, Customer.created_at < end).group_by(Customer.reseller_id)).all())
            now_db = now
            active = dict(db.execute(select(Customer.reseller_id, func.count()).where(
                Customer.reseller_id.in_(ids or [""]), Customer.status == "active", or_(Customer.expires_at.is_(None), Customer.expires_at >= now_db)).group_by(Customer.reseller_id)).all())
            expired = dict(db.execute(select(Customer.reseller_id, func.count()).where(
                Customer.reseller_id.in_(ids or [""]), Customer.expires_at.is_not(None), Customer.expires_at < now_db).group_by(Customer.reseller_id)).all())
            by_group = db.execute(select(
                WalletLedger.group_id, WalletLedger.group_name, WalletLedger.reason,
                func.coalesce(func.sum(-WalletLedger.delta), 0), func.count()).where(inside, charge).group_by(
                WalletLedger.group_id, WalletLedger.group_name, WalletLedger.reason)).all()
            out_rows, total = [], dict.fromkeys(_COLUMNS, 0)
            for ident in sorted(ids, key=lambda i: names.get(i, "")):
                m = moved.get(ident, (0,) * 11)
                opening = int(before.get(ident, 0))
                row = {"reseller_id": ident, "reseller": names.get(ident, ""), "opening_balance": opening,
                       "closing_balance": opening + int(during.get(ident, 0)), "funding_received": int(m[0]) + int(m[1]) + int(m[10]),
                       "transfers_received": int(m[0]), "admin_credits": int(m[1]), "manual_deposits": int(m[10]), "transfers_to_descendants": int(m[2]),
                       "new_sales": int(m[3]), "new_customers_billed": int(m[4]), "renewal_charges": int(m[5]), "renewals": int(m[6]),
                       "refunds_corrections": int(m[7]), "net_movement": int(m[8]), "entries": int(m[9]),
                       "new_customers": int(created.get(ident, 0)), "active_customers": int(active.get(ident, 0)), "expired_customers": int(expired.get(ident, 0)),
                       "current_balance": current.get(ident, 0), "unexplained": current.get(ident, 0) - int(ledgered.get(ident, 0))}
                out_rows.append(row)
                for key in _COLUMNS:
                    total[key] += row[key]
            groups = {}
            for gid, gname, reason, amount, count in by_group:
                entry = groups.setdefault(gid or "", {"group_id": gid, "group": gname or "", "sales": 0, "sales_count": 0, "renewal_charges": 0, "renewals": 0})
                if reason == "create":
                    entry["sales"], entry["sales_count"] = int(amount), int(count)
                elif reason == "renew":
                    entry["renewal_charges"], entry["renewals"] = int(amount), int(count)
            return {"period": period, "from": start.astimezone(TEHRAN).isoformat(timespec="seconds"), "to": end.astimezone(TEHRAN).isoformat(timespec="seconds"),
                    "timezone": "Asia/Tehran", "currency": settings.currency, "unit": CURRENCIES.get(settings.currency, ""), "scope": scope,
                    "filtered": narrowed, "rows": out_rows, "total": total, "by_group": sorted(groups.values(), key=lambda g: g["group"]),
                    "notes": ["wallet transfers and funding are not sales", "no cost basis: these are sales, charges and wallet movement, not profit"]}

    def _isp_set(self, db, actor, visible, reseller_id, scope):
        if scope == "all":
            if visible is not None:
                raise Denied("all_isps_owner_only")                       # all ISPs at once is for the Owner and GOD (anyone whose scope is the whole hierarchy)
            return {r for r in db.scalars(select(Reseller.id)).all()}
        if not reseller_id:
            raise ValueError("accounting_isp_required")
        if db.get(Reseller, reseller_id) is None:
            raise ValueError("reseller_missing")
        self.directory._check(actor, "wallet.read", reseller_id)
        ids = self.wallet._subtree(db, reseller_id) if scope == "subtree" else {reseller_id}
        return ids & visible if visible is not None else ids

    def activity(self, actor, *, period: str = "this_month", date_from: str | None = None, date_to: str | None = None, reseller_id: str | None = None,
                 scope: str = "isp", group_id: str | None = None, operation: str | None = None, kind: str | None = None, q: str | None = None,
                 page: int = 1, page_size: int = 50) -> dict:
        """The transactions behind a report (the drill-down): the same ISP set, period and filters, newest first, paginated."""
        start, end = period_bounds(period, self.clock(), date_from, date_to)
        return self.wallet.ledger(actor, reseller_id=reseller_id if scope != "all" else None, include_children=scope == "subtree", kind=kind, q=q,
                                  date_from=start, date_to=end, page=page, page_size=page_size, operation=operation, group_id=group_id)

    def activity_csv(self, actor, **filters) -> str:
        start, end = period_bounds(filters.get("period") or "this_month", self.clock(), filters.get("date_from"), filters.get("date_to"))
        scope = filters.get("scope") or "isp"
        return self.wallet.export_csv(actor, reseller_id=filters.get("reseller_id") if scope != "all" else None, include_children=scope == "subtree",
                                      kind=filters.get("kind"), q=filters.get("q"), date_from=start, date_to=end, operation=filters.get("operation"),
                                      group_id=filters.get("group_id"))


_COLUMNS = ("opening_balance", "closing_balance", "funding_received", "transfers_received", "admin_credits", "manual_deposits", "transfers_to_descendants", "new_sales",
            "new_customers_billed", "renewal_charges", "renewals", "refunds_corrections", "net_movement", "entries", "new_customers", "active_customers",
            "expired_customers", "current_balance")
