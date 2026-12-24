"""Reseller wallets as an append-only ledger.

Amounts are integers in the unit the Owner chose (rial or toman, never mixed, never floating point). The stored balance on
`resellers.wallet_units` is only ever changed together with a ledger row, in one transaction, by one atomic UPDATE that also
enforces the credit limit, so concurrent operations cannot overdraw a wallet or lose an update. Every posting carries an
idempotency key; repeating a key returns the original result and moves no money. A correction is a new reversing row.

Nothing here runs unless the Owner has chosen a currency and switched financial writes on. Both are off by default.
"""

import csv
import io
import re
import uuid
from datetime import datetime

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.exc import IntegrityError, OperationalError

from ng.db import is_contention
from ng.domain.rbac import Denied, owner_like, true_owner
from ng.models import Admin, Customer, MoneySettings, Reseller, WalletLedger
from ng.timeutil import aware, utcnow

CURRENCIES = {"IRR": "rial", "IRT": "toman"}
KINDS = ("adjustment", "admin_credit", "charge", "refund", "transfer_out", "transfer_in", "reversal")
REVERSIBLE = ("adjustment", "admin_credit", "charge", "refund")
MAX_AMOUNT = 10**13                          # far below 2**53, so the panel's JavaScript numbers stay exact
KEY = re.compile(r"^[A-Za-z0-9._:\-]{8,128}$")
REASON = re.compile(r"^[^\x00-\x1f]{1,64}$")


class InsufficientFunds(ValueError):
    def __init__(self):
        super().__init__("insufficient_funds")


class WalletService:
    def __init__(self, sessions, directory, clock=utcnow):
        self.sessions, self.directory, self.clock = sessions, directory, clock
        with self.sessions() as db:
            if db.get(MoneySettings, "default") is None:
                try:
                    db.add(MoneySettings(id="default", currency="", writes_enabled=0, charging_enabled=0, block_unpriced=1,
                                         updated_at=clock()))
                    db.commit()
                except IntegrityError:                           # another API worker starting at the same time created it first
                    db.rollback()

    # -- settings (Owner only)

    def settings(self, actor) -> dict:
        self._read_any(actor)
        with self.sessions() as db:
            return self._settings_view(db.get(MoneySettings, "default"), db)

    def configure(self, actor, currency: str | None = None, writes_enabled: bool | None = None,
                  charging_enabled: bool | None = None, block_unpriced: bool | None = None) -> dict:
        if not owner_like(actor):
            raise Denied("permission")                            # the currency and the charging switches: the Administrator or a GOD (Owner 2026-12-14)
        with self.sessions() as db:
            row = db.get(MoneySettings, "default", with_for_update=True)
            if currency is not None and currency != row.currency:
                if currency not in CURRENCIES:
                    raise ValueError("currency_invalid")
                if row.currency and self._currency_locked(db):
                    raise ValueError("currency_locked")          # history would change meaning
                row.currency = currency
            if writes_enabled is not None:
                if writes_enabled and not row.currency:
                    raise ValueError("currency_required")
                row.writes_enabled = 1 if writes_enabled else 0
                if not writes_enabled:
                    row.charging_enabled = 0
            if charging_enabled is not None:
                if charging_enabled and not (row.writes_enabled and row.currency):
                    raise ValueError("writes_required")
                row.charging_enabled = 1 if charging_enabled else 0
            if block_unpriced is not None:
                row.block_unpriced = 1 if block_unpriced else 0
            row.updated_by, row.updated_at = actor.id, self.clock()
            self.directory._audit(db, actor.id, "money.settings", "money", "default", {
                "currency": row.currency, "writes": bool(row.writes_enabled), "charging": bool(row.charging_enabled),
                "block_unpriced": bool(row.block_unpriced)})
            db.commit()
            return self._settings_view(row, db)

    def _currency_locked(self, db) -> bool:
        from ng.models import PriceRule
        return bool(db.scalar(select(func.count()).select_from(WalletLedger))) or bool(
            db.scalar(select(func.count()).select_from(PriceRule)))

    @staticmethod
    def _settings_view(row, db) -> dict:
        return {"currency": row.currency, "unit": CURRENCIES.get(row.currency, ""), "writes_enabled": bool(row.writes_enabled),
                "charging_enabled": bool(row.charging_enabled), "block_unpriced": bool(row.block_unpriced),
                "currency_locked": bool(row.currency) and (
                    bool(db.scalar(select(func.count()).select_from(WalletLedger)))
                    or _price_rules_exist(db))}

    # -- postings (always inside the caller's transaction)

    def post(self, db, *, reseller_id: str, delta: int, kind: str, reason: str, key: str, actor_id: str | None,
             actor_name: str = "", reference: str = "", memo: str = "", customer_id: str | None = None,
             customer_name: str = "", counterparty_id: str | None = None, reverses_id: str | None = None, context: dict | None = None):
        """Post one row. Returns (row, replayed). The caller commits; nothing is committed here. `context` freezes what a charge was for (group, operation, tariff line)."""
        settings = db.get(MoneySettings, "default")
        if not settings.writes_enabled or not settings.currency:
            raise ValueError("financial_writes_disabled")
        if kind not in KINDS:
            raise ValueError("ledger_kind")
        if not isinstance(delta, int) or isinstance(delta, bool) or delta == 0 or abs(delta) > MAX_AMOUNT:
            raise ValueError("amount_invalid")
        if not KEY.match(key or ""):
            raise ValueError("idempotency_key_invalid")
        reason = (reason or "").strip()
        if not REASON.match(reason):
            raise ValueError("reason_required")
        reference, memo = (reference or "").strip()[:128], (memo or "").strip()[:500]
        existing = db.scalar(select(WalletLedger).where(
            WalletLedger.reseller_id == reseller_id, WalletLedger.idempotency_key == key))
        if existing is not None:
            same = (existing.delta == delta and existing.kind == kind and existing.customer_id == customer_id
                    and existing.counterparty_id == counterparty_id and existing.reverses_id == reverses_id)
            if not same:
                raise ValueError("idempotency_conflict")
            return existing, True
        reseller = db.get(Reseller, reseller_id)
        if reseller is None:
            raise ValueError("reseller_missing")
        if reseller.status != "active":
            raise ValueError("reseller_inactive")
        guard = Reseller.id == reseller_id
        if delta < 0:      # one statement: the balance can never pass the credit limit, whatever else is running
            guard = and_(guard, Reseller.wallet_units + delta >= -Reseller.credit_limit)
        changed = db.execute(update(Reseller).where(guard).values(wallet_units=Reseller.wallet_units + delta)).rowcount
        if changed != 1:
            raise InsufficientFunds()
        balance = db.scalar(select(Reseller.wallet_units).where(Reseller.id == reseller_id))
        row = WalletLedger(
            id=str(uuid.uuid4()), reseller_id=reseller_id, delta=delta, balance_after=balance, reason=reason,
            created_at=self.clock(), kind=kind, reference=reference, memo=memo, idempotency_key=key, actor_id=actor_id,
            actor_name=actor_name[:64], customer_id=customer_id, customer_name=customer_name[:64],
            counterparty_id=counterparty_id, reverses_id=reverses_id, currency=settings.currency,
            **{k: v for k, v in (context or {}).items() if k in ("group_id", "group_name", "operation", "rule_id", "rule_version", "unit_amount", "quantity")})
        db.add(row)
        db.flush()                                     # a duplicate key racing in from another request fails here
        return row, False

    def _transact(self, operation):
        """Run a posting in its own transaction; if a duplicate key raced us, or PostgreSQL picked this transaction as a
        deadlock victim, run again: the retry returns the original posting or posts it afresh. Nothing half-done survives."""
        for attempt in range(3):
            try:
                with self.sessions() as db:
                    result = operation(db)
                    db.commit()
                    return result
            except IntegrityError:
                if attempt == 2:
                    raise
            except OperationalError as exc:
                if attempt == 2 or not is_contention(exc):
                    raise

    # -- operations

    @staticmethod
    def _not_own_wallet(actor, reseller_id: str) -> None:
        """Adjusting, limiting or reversing a wallet is done by whoever is ABOVE it (or by the Owner). An ISP administrator does it for its sub-ISPs, never for its own ISP:
        otherwise anyone holding `wallet.adjust` could credit itself, raise its own credit limit or take back its own charges."""
        if not owner_like(actor) and reseller_id == (getattr(actor, "home_reseller_id", None) or getattr(actor, "reseller_id", None)):
            raise Denied("own_wallet")

    @staticmethod
    def _backed(actor, delta: int) -> None:
        """Money enters the system only by an explicit Owner or GOD act (`admin_credit`, or an administrative `adjust`). An ISP administrator that may adjust a descendant's wallet may TAKE money
        away (a correction, a refund of a charge) but never ADD it out of nothing: it funds a descendant with `transfer`, which debits its own wallet, so the total never grows."""
        if isinstance(delta, int) and not isinstance(delta, bool) and delta > 0 and not owner_like(actor):
            raise Denied("unbacked_credit")

    def adjust(self, actor, reseller_id: str, delta: int, reason: str, key: str, reference: str = "", memo: str = "") -> dict:
        self.directory._check(actor, "wallet.adjust", reseller_id)
        self._not_own_wallet(actor, reseller_id)
        self._backed(actor, delta)

        def run(db):
            row, replayed = self.post(db, reseller_id=reseller_id, delta=delta, kind="adjustment", reason=reason, key=key,
                                      actor_id=actor.id, actor_name=actor.username, reference=reference, memo=memo)
            if not replayed:
                self.directory._audit(db, actor.id, "wallet.adjust", "reseller", reseller_id, {
                    "delta": delta, "balance_after": row.balance_after, "reason": row.reason, "reference": row.reference})
            return self._entry(db, row) | {"replayed": replayed}
        return self._transact(run)

    def admin_credit(self, actor, reseller_id: str, amount: int, reason: str, key: str, reference: str = "", memo: str = "") -> dict:
        """An administrative credit to ANY ISP, by the Owner or a GOD administrator: not a transfer, so no wallet is debited and the hierarchy does not matter. It is its
        own ledger kind (`admin_credit`), audited with the acting administrator, the target ISP, the amount and the reason, and it is never edited or erased."""
        if not owner_like(actor):
            raise Denied("permission")
        if not isinstance(amount, int) or isinstance(amount, bool) or not 0 < amount <= MAX_AMOUNT:
            raise ValueError("amount_invalid")

        def run(db):
            row, replayed = self.post(db, reseller_id=reseller_id, delta=amount, kind="admin_credit", reason=reason, key=key,
                                      actor_id=actor.id, actor_name=actor.username, reference=reference, memo=memo)
            if not replayed:
                self.directory._audit(db, actor.id, "wallet.admin_credit", "reseller", reseller_id, {
                    "amount": amount, "balance_after": row.balance_after, "reason": row.reason, "reference": row.reference,
                    "by": "owner" if true_owner(actor) else "god"})
            return self._entry(db, row) | {"replayed": replayed}
        return self._transact(run)

    def transfer(self, actor, from_id: str, to_id: str, amount: int, key: str, reference: str = "", memo: str = "") -> dict:
        self.directory._check(actor, "wallet.transfer", from_id)
        self.directory._check(actor, "wallet.transfer", to_id)
        if from_id == to_id:
            raise ValueError("transfer_same_wallet")
        if not isinstance(amount, int) or isinstance(amount, bool) or not 0 < amount <= MAX_AMOUNT:
            raise ValueError("amount_invalid")

        if not owner_like(actor) and from_id != (getattr(actor, "home_reseller_id", None) or getattr(actor, "reseller_id", None)):
            raise Denied("transfer_from_own_wallet_only")       # an ISP funds a descendant from its OWN balance, never from another wallet it can see

        def run(db):
            if from_id == to_id or from_id not in self._ancestors(db, to_id):
                raise ValueError("transfer_not_in_tree")     # money moves only DOWN the hierarchy: a parent funds a descendant; never up, never sideways
            # Lock both wallets in one fixed order, so two opposite transfers queue instead of deadlocking.
            db.execute(select(Reseller.id).where(Reseller.id.in_((from_id, to_id))).order_by(Reseller.id).with_for_update())
            names = {r.id: r.name for r in db.scalars(select(Reseller).where(Reseller.id.in_((from_id, to_id)))).all()}
            out_row, replayed = self.post(db, reseller_id=from_id, delta=-amount, kind="transfer_out", reason="transfer",
                                          key=key + ":out", actor_id=actor.id, actor_name=actor.username, reference=reference,
                                          memo=memo, counterparty_id=to_id)
            in_row, _ = self.post(db, reseller_id=to_id, delta=amount, kind="transfer_in", reason="transfer",
                                  key=key + ":in", actor_id=actor.id, actor_name=actor.username, reference=reference,
                                  memo=memo, counterparty_id=from_id)
            if not replayed:
                self.directory._audit(db, actor.id, "wallet.transfer", "reseller", from_id, {
                    "to": to_id, "amount": amount, "reference": reference})
            return {"out": self._entry(db, out_row), "in": self._entry(db, in_row), "replayed": replayed,
                    "from": names.get(from_id, ""), "to": names.get(to_id, "")}
        return self._transact(run)

    def reverse(self, actor, ledger_id: str, key: str, memo: str = "") -> dict:
        with self.sessions() as db:
            original = db.get(WalletLedger, ledger_id)
            if original is None:
                raise ValueError("ledger_missing")
            reseller_id = original.reseller_id
        self.directory._check(actor, "wallet.adjust", reseller_id)
        self._not_own_wallet(actor, reseller_id)

        def run(db):
            original = db.get(WalletLedger, ledger_id, with_for_update=True)      # parallel reversals of one entry queue here: on PostgreSQL the check below would otherwise pass for all of them and each would post a credit
            if original.kind not in REVERSIBLE:
                raise ValueError("not_reversible")
            if original.kind == "admin_credit" and not owner_like(actor):
                raise Denied("permission")                       # only the Administrator or a GOD undoes an administrative credit
            if not owner_like(actor) and (original.kind != "adjustment" or original.actor_id != actor.id):
                raise Denied("reversal_owner_only")              # an ISP administrator takes back only a correction of its OWN: reversing a charge, or an entry the Owner or another administrator made, would return money nobody paid in
            done = db.scalar(select(WalletLedger).where(WalletLedger.reverses_id == original.id))
            if done is not None:
                if done.idempotency_key == key:
                    return self._entry(db, done) | {"replayed": True}
                raise ValueError("already_reversed")
            row, replayed = self.post(db, reseller_id=original.reseller_id, delta=-original.delta, kind="reversal",
                                      reason="reversal", key=key, actor_id=actor.id, actor_name=actor.username,
                                      reference=original.reference, memo=memo or f"reverses {original.id}",
                                      customer_id=original.customer_id, customer_name=original.customer_name,
                                      reverses_id=original.id)
            if not replayed:
                self.directory._audit(db, actor.id, "wallet.reverse", "reseller", original.reseller_id, {
                    "reverses": original.id, "delta": row.delta, "balance_after": row.balance_after})
            return self._entry(db, row) | {"replayed": replayed}
        return self._transact(run)

    def set_credit_limit(self, actor, reseller_id: str, limit: int) -> dict:
        self.directory._check(actor, "wallet.adjust", reseller_id)
        self._not_own_wallet(actor, reseller_id)
        if not isinstance(limit, int) or isinstance(limit, bool) or not 0 <= limit <= MAX_AMOUNT:
            raise ValueError("amount_invalid")
        with self.sessions() as db:
            settings = db.get(MoneySettings, "default")
            if not settings.writes_enabled:
                raise ValueError("financial_writes_disabled")
            row = db.get(Reseller, reseller_id)
            if row is None:
                raise ValueError("reseller_missing")
            if limit > int(row.credit_limit or 0) and not owner_like(actor):
                raise Denied("credit_limit_owner_only")          # a credit limit is spending power that nobody has paid for: only the Owner (or GOD) extends it, a parent may lower it
            before, row.credit_limit = row.credit_limit, limit
            self.directory._audit(db, actor.id, "wallet.credit_limit", "reseller", reseller_id, {"from": before, "to": limit})
            db.commit()
            return self._account(row)

    # -- reading

    def accounts(self, actor, include_children: bool = True) -> list[dict]:
        self.directory._require(actor, "wallet.read")
        with self.sessions() as db:
            visible = self._visible(db, actor)
            rows = db.scalars(select(Reseller).order_by(Reseller.name)).all()
            return [self._account(row) for row in rows if visible is None or row.id in visible]

    def ledger(self, actor, reseller_id: str | None = None, include_children: bool = False, kind: str | None = None,
               q: str | None = None, customer_id: str | None = None, date_from: datetime | None = None,
               date_to: datetime | None = None, page: int = 1, page_size: int = 50, operation: str | None = None,
               group_id: str | None = None) -> dict:
        self.directory._require(actor, "wallet.read")
        page, page_size = max(1, int(page)), max(1, min(int(page_size), 200))
        with self.sessions() as db:
            query = self._ledger_query(db, actor, reseller_id, include_children, kind, q, customer_id, date_from, date_to, operation, group_id)
            total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
            offset = (page - 1) * page_size
            rows = db.scalars(query.order_by(WalletLedger.created_at.desc(), WalletLedger.id)           # the id breaks ties, so a page boundary never repeats or skips an entry
                              .limit(page_size).offset(offset)).all()
            items = [self._entry(db, row) for row in rows]
            for index, item in enumerate(items):
                item["row"] = offset + index + 1                                                        # the display row number of the filtered, sorted result (not a database id)
            return {"items": items, "total": int(total), "page": page, "page_size": page_size, "first_row": offset + 1}

    def export_csv(self, actor, **filters) -> str:
        self.directory._require(actor, "wallet.read")
        with self.sessions() as db:
            query = self._ledger_query(db, actor, filters.get("reseller_id"), filters.get("include_children", False),
                                       filters.get("kind"), filters.get("q"), filters.get("customer_id"),
                                       filters.get("date_from"), filters.get("date_to"), filters.get("operation"), filters.get("group_id"))
            rows = db.scalars(query.order_by(WalletLedger.created_at, WalletLedger.id).limit(50000)).all()
            names = {r.id: r.name for r in db.scalars(select(Reseller)).all()}
            buffer = io.StringIO()
            writer = csv.writer(buffer)
            writer.writerow(["no", "time_tehran", "reseller", "kind", "operation", "group", "amount", "balance_before", "balance_after", "currency", "reason",
                             "reference", "customer", "counterparty", "admin", "tariff_version", "memo", "entry_id"])
            for number, row in enumerate(rows, start=1):                                                # `no`: 1.. in the order of this file (oldest first), never the database id
                writer.writerow([_safe(v) for v in (
                    number, tehran(row.created_at), names.get(row.reseller_id, ""), row.kind, row.operation or "", row.group_name or "", row.delta,
                    int(row.balance_after) - int(row.delta), row.balance_after, row.currency, row.reason, row.reference, row.customer_name,
                    names.get(row.counterparty_id or "", ""), row.actor_name, row.rule_version or "", row.memo, row.id)])
            return buffer.getvalue()

    def summary(self, actor, reseller_id: str | None = None, include_children: bool = True,
                date_from: datetime | None = None, date_to: datetime | None = None) -> dict:
        self.directory._require(actor, "wallet.read")
        with self.sessions() as db:
            sub = self._ledger_query(db, actor, reseller_id, include_children, None, None, None, date_from, date_to).subquery()
            rows = db.execute(select(
                func.coalesce(func.sum(sub.c.delta).filter(sub.c.delta > 0), 0),
                func.coalesce(func.sum(sub.c.delta).filter(sub.c.delta < 0), 0),
                func.count())).one()
            by_kind = {kind: {"total": int(total or 0), "count": int(count)}
                       for kind, total, count in db.execute(
                           select(sub.c.kind, func.sum(sub.c.delta), func.count()).group_by(sub.c.kind)).all()}
            return {"credited": int(rows[0]), "debited": int(rows[1]), "entries": int(rows[2]), "by_kind": by_kind,
                    "currency": db.get(MoneySettings, "default").currency}

    def verify(self, actor) -> dict:
        """Every wallet in scope: the stored balance against the ledger. `unexplained` is what the ledger does not account for."""
        self.directory._require(actor, "wallet.read")
        with self.sessions() as db:
            visible = self._visible(db, actor)
            sums = dict(db.execute(select(WalletLedger.reseller_id, func.coalesce(func.sum(WalletLedger.delta), 0))
                                   .group_by(WalletLedger.reseller_id)).all())
            problems, checked = [], 0
            for row in db.scalars(select(Reseller).order_by(Reseller.name)).all():
                if visible is not None and row.id not in visible:
                    continue
                checked += 1
                unexplained = int(row.wallet_units) - int(sums.get(row.id, 0))
                over = int(row.wallet_units) < -int(row.credit_limit)
                if unexplained or over:
                    problems.append({"reseller_id": row.id, "name": row.name, "balance": int(row.wallet_units),
                                     "ledger_sum": int(sums.get(row.id, 0)), "unexplained": unexplained,
                                     "beyond_credit_limit": over})
            return {"checked": checked, "ok": not problems, "problems": problems}

    # -- helpers

    def _ledger_query(self, db, actor, reseller_id, include_children, kind, q, customer_id, date_from, date_to, operation=None, group_id=None):
        visible = self._visible(db, actor)
        query = select(WalletLedger)
        if reseller_id:
            self.directory._check(actor, "wallet.read", reseller_id)
            ids = self._subtree(db, reseller_id) if include_children else {reseller_id}
            if visible is not None:
                ids &= visible
            query = query.where(WalletLedger.reseller_id.in_(ids))
        elif visible is not None:
            query = query.where(WalletLedger.reseller_id.in_(visible))
        if kind:
            if kind not in KINDS:
                raise ValueError("ledger_kind")
            query = query.where(WalletLedger.kind == kind)
        if customer_id:
            query = query.where(WalletLedger.customer_id == customer_id)
        if operation:
            query = query.where(WalletLedger.operation == operation)
        if group_id:
            query = query.where(WalletLedger.group_id == group_id)
        if date_from:
            query = query.where(WalletLedger.created_at >= date_from)
        if date_to:
            query = query.where(WalletLedger.created_at < date_to)
        if q:
            like = "%" + q.strip().replace("%", "").replace("_", "")[:64] + "%"
            query = query.where(or_(WalletLedger.reference.ilike(like), WalletLedger.memo.ilike(like),
                                    WalletLedger.reason.ilike(like), WalletLedger.customer_name.ilike(like),
                                    WalletLedger.actor_name.ilike(like)))
        return query

    def _visible(self, db, actor):
        access = self.directory._access(db, actor)
        return None if access.reseller_ids is None else set(access.reseller_ids)

    def _read_any(self, actor) -> None:
        for permission in ("wallet.read", "pricing.read"):
            if self.directory._permits(actor, permission):
                return
        raise Denied("permission")

    @staticmethod
    def _ancestors(db, reseller_id: str) -> set[str]:
        out, cursor = set(), db.get(Reseller, reseller_id)
        while cursor is not None and cursor.id not in out:
            out.add(cursor.id)
            cursor = db.get(Reseller, cursor.parent_id) if cursor.parent_id else None
        return out

    @staticmethod
    def _subtree(db, reseller_id: str) -> set[str]:
        ids, frontier = {reseller_id}, {reseller_id}
        while frontier:
            frontier = set(db.scalars(select(Reseller.id).where(Reseller.parent_id.in_(frontier))).all()) - ids
            ids |= frontier
        return ids

    @staticmethod
    def _account(row) -> dict:
        balance, limit = int(row.wallet_units), int(row.credit_limit or 0)
        return {"reseller_id": row.id, "name": row.name, "parent_id": row.parent_id, "status": row.status,
                "balance": balance, "credit_limit": limit, "available": balance + limit, "debt": max(0, -balance)}

    @staticmethod
    def _entry(db, row) -> dict:
        names = {r.id: r.name for r in db.scalars(select(Reseller).where(
            Reseller.id.in_([x for x in (row.reseller_id, row.counterparty_id) if x]))).all()}
        reversed_by = db.scalar(select(WalletLedger.id).where(WalletLedger.reverses_id == row.id))
        return {"id": row.id, "reseller_id": row.reseller_id, "reseller": names.get(row.reseller_id, ""),
                "kind": row.kind, "delta": int(row.delta), "balance_after": int(row.balance_after), "currency": row.currency,
                "reason": row.reason, "reference": row.reference, "memo": row.memo, "idempotency_key": row.idempotency_key,
                "admin": row.actor_name, "customer_id": row.customer_id, "customer": row.customer_name,
                "counterparty": names.get(row.counterparty_id or "", ""), "reverses_id": row.reverses_id,
                "reversed_by": reversed_by, "created_at": aware(row.created_at).isoformat(),
                "created_at_tehran": tehran(row.created_at), "balance_before": int(row.balance_after) - int(row.delta),
                "group_id": row.group_id, "group": row.group_name or "", "operation": row.operation or "", "tariff_rule": row.rule_id,
                "tariff_version": row.rule_version, "unit_amount": row.unit_amount, "quantity": row.quantity,
                "status": "reversed" if reversed_by else ("reversal" if row.kind == "reversal" else "ok")}


def tehran(value) -> str:
    """A ledger time as Asia/Tehran wall-clock time (what the Owner reads), with its offset."""
    from zoneinfo import ZoneInfo
    return aware(value).astimezone(ZoneInfo("Asia/Tehran")).isoformat(timespec="seconds")


def _price_rules_exist(db) -> bool:
    try:
        from ng.models import PriceRule
    except ImportError:
        return False
    return bool(db.scalar(select(func.count()).select_from(PriceRule)))


def _safe(value):
    """A spreadsheet runs a cell that starts with = + - @, so such text is made harmless. Numbers stay numbers."""
    if isinstance(value, str) and value[:1] in {"=", "+", "-", "@", "\t", "\r"}:
        return "'" + value
    return value
