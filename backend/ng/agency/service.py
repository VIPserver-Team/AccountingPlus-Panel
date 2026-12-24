"""Multi-level agency: a rial wallet and an account QUOTA per agent, prices between a seller and each buyer, and the Telegram phone identity.

* Independent of the generic Wallet/Auto-Charge (`resellers.wallet_units`, `wallet_ledger`, `money_settings`): nothing here reads or changes them.
* Every posting is one transaction with an idempotency key; balances move only by guarded UPDATEs (never negative); history is append-only.
* GOD is the only source of free money and free quota. Everything else moves between an agent and its DIRECT upstream at the price the upstream set.
* The tree is `resellers.parent_id` (unlimited depth); scope is the Directory's own (`_in_scope`), enforced here, never by the client.
"""
import os
import uuid
from datetime import timedelta

from sqlalchemy import and_, func, select, update
from sqlalchemy.exc import IntegrityError

from ng.agency.phone import normalize
from ng.domain import group_catalog
from ng.domain.policy import customer_expiry, effective_traffic_quota
from ng.domain.rbac import Denied, owner_like
from ng.models import (AgencyPhoneChange, GroupAccess, Admin, AdminGrant, AgencyAccount, AgencyIdentity, AgencyPrice, AgencyQuota, AgencyQuotaEntry, AgencyWalletEntry, Customer,
                       Group, GroupAccess, Reseller, TelegramBinding, TelegramBot, TelegramCustomerBinding)
from ng.timeutil import aware, utcnow

MAX_AMOUNT = 10**12
MAX_QTY = 1_000_000
CUSTOMERS, ANY_AGENT = "customers", "*"


class AgencyError(ValueError):
    """A refusal with a stable code (the API answers it as 400 with that code)."""


def _int(value, low, high, code):
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise AgencyError(code)
    return value


class AgencyService:
    def __init__(self, sessions, directory, clock=utcnow):
        self.sessions, self.directory, self.clock = sessions, directory, clock

    # -- identity and scope ------------------------------------------------------------------------------------------------------------

    def top(self, db) -> str:
        """The Administrator's own row, the head of every agent. Made (and committed in its own transaction) the first time anything needs it, so its id is stable
        even when the caller only reads (a fresh install has none until then)."""
        row = group_catalog.owner_root(db)
        if row is None:
            with self.sessions() as other:
                group_catalog.ensure_owner_root(other)
                other.commit()
            row = group_catalog.owner_root(db)
        return row.id

    def own_id(self, db, actor) -> str:
        """The agent row this administrator acts as; GOD acts as the Owner's own row."""
        if owner_like(actor):
            return self.top(db)
        rid = actor.home_reseller_id or actor.reseller_id
        if not rid:
            raise Denied("no_agent")
        return rid

    def _need(self, actor, permission="resellers.edit"):
        if not owner_like(actor) and not self.directory._permits(actor, permission):
            raise Denied("permission")

    def _scoped(self, db, actor, rid, strict=False):
        """The agent row `rid` if the actor may act on it (strict: below the actor, not the actor itself)."""
        row = db.get(Reseller, rid)
        if row is None or not self.directory._in_scope(db, actor, rid):
            raise Denied("out_of_scope")
        if strict and not owner_like(actor) and rid == self.own_id(db, actor):
            raise Denied("not_below_you")
        return row

    @staticmethod
    def descendants(db, rid) -> set[str]:
        row = db.get(Reseller, rid)
        if row is not None and row.owner_root:          # the Administrator's row is the head of EVERY agent; top agents hang at parent_id NULL
            return set(db.scalars(select(Reseller.id)).all())
        ids, frontier = {rid}, {rid}
        while frontier:
            frontier = set(db.scalars(select(Reseller.id).where(Reseller.parent_id.in_(frontier))).all()) - ids
            ids |= frontier
        return ids

    def upstream(self, db, rid) -> str:
        """Who sells to `rid`: its parent agent, or the Owner's row when it hangs at the top."""
        row = db.get(Reseller, rid)
        return row.parent_id if row is not None and row.parent_id else self.top(db)

    @staticmethod
    def _is_god_row(db, rid) -> bool:
        row = db.get(Reseller, rid)
        return row is not None and bool(row.owner_root)

    # -- postings ----------------------------------------------------------------------------------------------------------------------

    def _lock(self, db, *ids):
        db.execute(select(Reseller.id).where(Reseller.id.in_(ids)).order_by(Reseller.id).with_for_update())

    @staticmethod
    def _grant_group(db, rid, group_id, actor):
        """Whoever holds quota of a group may put customers in it: the ISP-to-group access row (origin "agency") is made with the quota."""
        if db.get(GroupAccess, (group_id, rid)) is None:
            db.add(GroupAccess(group_id=group_id, reseller_id=rid, origin="agency", granted_by=actor.id if actor else None, granted_at=utcnow()))
            db.flush()

    @staticmethod
    def _ensure_account(db, rid):
        """An agent is ENROLLED in the quota model once it has an account row (made by the first wallet or quota posting)."""
        if db.get(AgencyAccount, rid) is None:
            db.add(AgencyAccount(reseller_id=rid, wallet=0))
            db.flush()

    def _wallet_post(self, db, rid, delta, kind, key, actor, reason="", counterparty=None, group_id=None, qty=None, unit=None, reverses=None):
        existing = db.scalar(select(AgencyWalletEntry).where(AgencyWalletEntry.reseller_id == rid, AgencyWalletEntry.idempotency_key == key))
        if existing is not None:
            if existing.delta != delta or existing.kind != kind:
                raise AgencyError("idempotency_conflict")
            return existing, True
        if db.get(Reseller, rid).status != "active":
            raise AgencyError("agent_inactive")
        self._ensure_account(db, rid)
        guard = AgencyAccount.reseller_id == rid
        if delta < 0:
            guard = and_(guard, AgencyAccount.wallet + delta >= 0)
        if db.execute(update(AgencyAccount).where(guard).values(wallet=AgencyAccount.wallet + delta)).rowcount != 1:
            raise AgencyError("insufficient_funds")
        balance = db.scalar(select(AgencyAccount.wallet).where(AgencyAccount.reseller_id == rid))
        row = AgencyWalletEntry(id=str(uuid.uuid4()), reseller_id=rid, delta=delta, balance_after=balance, kind=kind, reason=(reason or "")[:200],
                                counterparty_id=counterparty, group_id=group_id, quantity=qty, unit_price=unit, reverses_id=reverses, idempotency_key=key,
                                actor_id=actor.id if actor else None, actor_name=(actor.username if actor else "")[:64], created_at=self.clock())
        db.add(row)
        db.flush()
        return row, False

    def _quota_post(self, db, rid, group_id, delta, kind, key, actor, counterparty=None, customer_id=None, unit=None):
        existing = db.scalar(select(AgencyQuotaEntry).where(AgencyQuotaEntry.reseller_id == rid, AgencyQuotaEntry.idempotency_key == key))
        if existing is not None:
            if existing.delta != delta or existing.group_id != group_id:
                raise AgencyError("idempotency_conflict")
            return existing, True
        self._ensure_account(db, rid)
        if db.get(AgencyQuota, (rid, group_id)) is None:
            db.add(AgencyQuota(reseller_id=rid, group_id=group_id, quantity=0))
            db.flush()
        guard = and_(AgencyQuota.reseller_id == rid, AgencyQuota.group_id == group_id)
        if delta < 0:
            guard = and_(guard, AgencyQuota.quantity + delta >= 0)
        if db.execute(update(AgencyQuota).where(guard).values(quantity=AgencyQuota.quantity + delta)).rowcount != 1:
            raise AgencyError("insufficient_quota")
        balance = db.scalar(select(AgencyQuota.quantity).where(AgencyQuota.reseller_id == rid, AgencyQuota.group_id == group_id))
        row = AgencyQuotaEntry(id=str(uuid.uuid4()), reseller_id=rid, group_id=group_id, delta=delta, balance_after=balance, kind=kind, counterparty_id=counterparty,
                               customer_id=customer_id, unit_price=unit, idempotency_key=key, actor_id=actor.id if actor else None, created_at=self.clock())
        db.add(row)
        db.flush()
        return row, False

    def _run(self, work):
        with self.sessions() as db:
            try:
                result = work(db)
                db.commit()
                return result
            except IntegrityError:          # a duplicate key from a concurrent identical request: the first one won
                db.rollback()
                raise AgencyError("concurrent_retry")
            except Exception:
                db.rollback()
                raise

    BOT_GRANTS = ("telegram.use", "customers.read", "customers.create", "customers.renew", "customers.status", "customers.edit", "customers.config.share",
                  "customers.password.reveal", "groups.read", "resellers.read", "resellers.write", "sessions.read", "sessions.disconnect", "pricing.read", "wallet.read")

    def create_agent(self, actor, name, parent_id):
        """An agent managed only through Telegram: a real ISP row in the same tree the panel draws, and a login identity with no usable web password
        (random, never shown; the web panel stays closed until someone with the right sets one). Its grants never exceed the creator's own."""
        import secrets
        from ng.business.services import FAMILIES, describe
        from ng.domain.directory import reseller_protocols
        from ng.security.passwords import hash_admin_password
        name = (name or "").strip()
        if not 1 <= len(name) <= 128:
            raise AgencyError("name_invalid")
        if not owner_like(actor) and not self.directory._permits(actor, "resellers.create"):
            raise Denied("permission")
        with self.sessions() as db:
            parent = self._scoped(db, actor, parent_id)
            if db.scalar(select(Reseller.id).where(func.lower(Reseller.name) == name.lower())):
                raise AgencyError("agent_name_taken")
            top = bool(parent.owner_root)
            services = list(FAMILIES) if top else describe(reseller_protocols(db, parent.id))["services"]
            cap = parent.max_session_cap if parent.max_session_cap and parent.max_session_cap > 0 else 4
            boss = db.scalar(select(Admin.id).where((Admin.reseller_id == parent.id) | (Admin.home_reseller_id == parent.id)).order_by(Admin.created_at))
        made = self.directory.create_reseller(actor, name, None if top else parent_id, cap, None, None, services)
        with self.sessions() as db:
            ident = str(uuid.uuid4())
            db.add(Admin(id=ident, username="ag-" + uuid.uuid4().hex[:10], password_hash=hash_admin_password(secrets.token_urlsafe(32)), role="reseller_admin",
                         permissions_mode="explicit", reseller_id=made.id, home_reseller_id=made.id, parent_admin_id=boss or actor.id, status="active", created_at=utcnow()))
            db.flush()
            for grant in self.BOT_GRANTS:
                if owner_like(actor) or self.directory._permits(actor, grant):
                    db.add(AdminGrant(id=str(uuid.uuid4()), admin_id=ident, permission=grant))
            self.directory._audit(db, actor.id, "agency.agent.create", "reseller", made.id, {"name": name})
            db.commit()
        return {"id": made.id, "admin_id": ident}

    # -- wallet ------------------------------------------------------------------------------------------------------------------------

    def credit(self, actor, rid, amount, key, reason="wallet charge"):
        """GOD: new money, no balance needed. Any other agent: moves money from its OWN wallet to an agent below it."""
        self._need(actor)
        _int(amount, 1, MAX_AMOUNT, "amount_invalid")
        key = _key(key)

        def work(db):
            target = self._scoped(db, actor, rid, strict=True)
            me = self.own_id(db, actor)
            if owner_like(actor):
                self._lock(db, target.id)
                row, replay = self._wallet_post(db, target.id, amount, "god_credit", key, actor, reason)
                out = None
            else:
                if me not in self.descendants_up(db, target.id):
                    raise Denied("not_below_you")
                self._lock(db, me, target.id)
                out, replay = self._wallet_post(db, me, -amount, "transfer_out", key + ":out", actor, reason, counterparty=target.id)
                row, _ = self._wallet_post(db, target.id, amount, "transfer_in", key + ":in", actor, reason, counterparty=me)
            if not replay:
                self.directory._audit(db, actor.id, "agency.wallet.credit", "reseller", target.id, {"amount": amount, "kind": row.kind})
            return {"balance": row.balance_after, "replayed": replay, "entry_id": row.id}
        return self._run(work)

    def descendants_up(self, db, rid) -> set[str]:
        """`rid` and every agent above it."""
        out, cursor = set(), db.get(Reseller, rid)
        while cursor is not None and cursor.id not in out:
            out.add(cursor.id)
            cursor = db.get(Reseller, cursor.parent_id) if cursor.parent_id else None
        return out

    def recall(self, actor, rid, amount, key, reason):
        """Correct a wallet downwards. An agent takes money back from an agent below it into its own wallet; GOD removes it (a reasoned, audited adjustment)."""
        self._need(actor)
        _int(amount, 1, MAX_AMOUNT, "amount_invalid")
        key = _key(key)
        if not (reason or "").strip():
            raise AgencyError("reason_required")

        def work(db):
            target = self._scoped(db, actor, rid, strict=True)
            me = self.own_id(db, actor)
            if owner_like(actor):
                self._lock(db, target.id)
                row, replay = self._wallet_post(db, target.id, -amount, "adjust", key, actor, reason)
            else:
                if me not in self.descendants_up(db, target.id):
                    raise Denied("not_below_you")
                self._lock(db, me, target.id)
                row, replay = self._wallet_post(db, target.id, -amount, "transfer_out", key + ":out", actor, reason, counterparty=me)
                self._wallet_post(db, me, amount, "transfer_in", key + ":in", actor, reason, counterparty=target.id)
            if not replay:
                self.directory._audit(db, actor.id, "agency.wallet.recall", "reseller", target.id, {"amount": amount})
            return {"balance": row.balance_after, "replayed": replay}
        return self._run(work)

    # -- quota -------------------------------------------------------------------------------------------------------------------------

    def supply(self, actor, rid, group_id, quantity, key):
        """GOD only: grant account quota with no payment."""
        if not owner_like(actor):
            raise Denied("god_only")
        _int(quantity, 1, MAX_QTY, "quantity_invalid")
        key = _key(key)

        def work(db):
            target = self._scoped(db, actor, rid)
            if db.get(Group, group_id) is None:
                raise AgencyError("group_missing")
            self._lock(db, target.id)
            row, replay = self._quota_post(db, target.id, group_id, quantity, "god_supply", key, actor)
            self._grant_group(db, target.id, group_id, actor)
            if not replay:
                self.directory._audit(db, actor.id, "agency.quota.supply", "reseller", target.id, {"group_id": group_id, "quantity": quantity})
            return {"quantity": row.balance_after, "replayed": replay}
        return self._run(work)

    def set_price(self, actor, buyer_key, group_id, price, seller_id=None):
        """Set (or, with price None, withdraw) what the SELLER charges `buyer_key` for one account of a group. No row = not offered.
        The seller is the actor's own agent; GOD may set any seller's tariff. A non-GOD seller may only price a group it can itself buy."""
        self._need(actor)
        if price is not None:
            _int(price, 0, MAX_AMOUNT, "price_invalid")

        def work(db):
            seller = seller_id or self.own_id(db, actor)
            if seller_id and not owner_like(actor):
                if seller_id != self.own_id(db, actor):
                    raise Denied("not_your_tariff")
            self._scoped(db, actor, seller)
            if db.get(Group, group_id) is None:
                raise AgencyError("group_missing")
            if buyer_key not in (CUSTOMERS, ANY_AGENT):
                child = db.get(Reseller, buyer_key)
                if child is None or self.upstream(db, child.id) != seller:
                    raise AgencyError("buyer_not_direct")
            if price is not None and not self._is_god_row(db, seller) and self.buy_price(db, seller, group_id) is None:
                raise Denied("group_not_allowed_for_you")
            row = db.scalar(select(AgencyPrice).where(AgencyPrice.seller_id == seller, AgencyPrice.buyer_key == buyer_key, AgencyPrice.group_id == group_id))
            if price is None:
                if row is not None:
                    db.delete(row)
            elif row is None:
                db.add(AgencyPrice(id=str(uuid.uuid4()), seller_id=seller, buyer_key=buyer_key, group_id=group_id, price=price, updated_by=actor.id, updated_at=self.clock()))
            else:
                row.price, row.updated_by, row.updated_at = price, actor.id, self.clock()
            self.directory._audit(db, actor.id, "agency.price.set", "reseller", seller, {"buyer": buyer_key, "group_id": group_id, "price": price})
            return {"seller_id": seller, "buyer_key": buyer_key, "group_id": group_id, "price": price}
        return self._run(work)

    @staticmethod
    def buy_price(db, buyer_id, group_id):
        """What the buyer's direct upstream charges it for one account of the group (its own row first, then the "any agent" row), or None."""
        buyer = db.get(Reseller, buyer_id)
        seller = buyer.parent_id if buyer is not None and buyer.parent_id else None
        if seller is None:
            root = group_catalog.owner_root(db)
            if root is None:                              # no Administrator row yet: nothing can have been priced
                return None
            seller = root.id
        for key in (buyer_id, ANY_AGENT):
            row = db.scalar(select(AgencyPrice).where(AgencyPrice.seller_id == seller, AgencyPrice.buyer_key == key, AgencyPrice.group_id == group_id))
            if row is not None:
                return int(row.price)
        return None

    @staticmethod
    def retail_price(db, seller_id, group_id):
        row = db.scalar(select(AgencyPrice).where(AgencyPrice.seller_id == seller_id, AgencyPrice.buyer_key == CUSTOMERS, AgencyPrice.group_id == group_id))
        return None if row is None else int(row.price)

    def trade(self, actor, buyer_id, group_id, quantity, key):
        """Quota moves from a buyer's DIRECT upstream to the buyer, at the upstream's price for that buyer, with the matching wallet movement, atomically.
        Started by the seller (selling to a sub-agent) or by the buyer (buying from its upstream)."""
        self._need(actor)
        _int(quantity, 1, MAX_QTY, "quantity_invalid")
        key = _key(key)

        def work(db):
            buyer = self._scoped(db, actor, buyer_id)
            if buyer.owner_root:
                raise AgencyError("buyer_is_god")
            seller_id, me = self.upstream(db, buyer.id), self.own_id(db, actor)
            if me not in (buyer.id, seller_id):
                raise Denied("not_a_party")
            if db.get(Group, group_id) is None:
                raise AgencyError("group_missing")
            unit = self.buy_price(db, buyer.id, group_id)
            if unit is None:
                raise AgencyError("group_not_offered")
            total = unit * quantity
            god_seller = self._is_god_row(db, seller_id)
            self._lock(db, buyer.id, seller_id)
            note = f"quota {quantity} x {unit}"
            paid, replay = self._wallet_post(db, buyer.id, -total, "quota_buy", key + ":pay", actor, note, counterparty=seller_id, group_id=group_id, qty=quantity, unit=unit) if total else (None, False)
            if total:
                self._wallet_post(db, seller_id, total, "quota_sale", key + ":rev", actor, note, counterparty=buyer.id, group_id=group_id, qty=quantity, unit=unit)
            if not god_seller:
                self._quota_post(db, seller_id, group_id, -quantity, "sell", key + ":out", actor, counterparty=buyer.id, unit=unit)
            row, replay2 = self._quota_post(db, buyer.id, group_id, quantity, "buy", key + ":in", actor, counterparty=seller_id, unit=unit)
            self._grant_group(db, buyer.id, group_id, actor)
            if not (replay or replay2):
                self.directory._audit(db, actor.id, "agency.quota.trade", "reseller", buyer.id, {"seller": seller_id, "group_id": group_id, "quantity": quantity, "unit": unit})
            return {"quantity": row.balance_after, "total": total, "unit_price": unit, "replayed": replay or replay2}
        return self._run(work)

    @staticmethod
    def limited(db, actor, rid) -> bool:
        """Every non-GOD agent, old or new, needs quota to sell. Only GOD and the Owner's own row are exempt. (NG_AGENCY_QUOTA=0 exists for the generic unit tests only.)"""
        if os.environ.get("NG_AGENCY_QUOTA", "1") == "0":
            return False
        return not (owner_like(actor) or AgencyService._is_god_row(db, rid))

    def on_create(self, db, actor, reseller_id, group_id, new_id):
        """Called by the Directory INSIDE the customer-creation transaction: an enrolled, non-GOD agent spends one quota of the group, or the creation is refused
        and rolled back whole (nothing is taken, no customer is made). A retry never reaches here twice for one customer. GOD and agents not enrolled are unlimited."""
        if not self.limited(db, actor, reseller_id):
            return
        self._lock(db, reseller_id)
        self._quota_post(db, reseller_id, group_id, -1, "customer", "create:" + new_id, actor, customer_id=new_id, unit=self.retail_price(db, reseller_id, group_id))

    def on_renew(self, db, actor, customer, key, units=1):
        """Inside the renewal transaction: an agent spends `units` quota of the customer's group, or the renewal is refused and nothing changes."""
        if not self.limited(db, actor, customer.reseller_id):
            return
        if units is None:
            raise AgencyError("group_duration_missing")
        self._lock(db, customer.reseller_id)
        self._quota_post(db, customer.reseller_id, customer.group_id, -units, "customer", f"renew:{customer.id}:{key}"[:128], actor, customer_id=customer.id,
                         unit=self.retail_price(db, customer.reseller_id, customer.group_id))

    @staticmethod
    def volume_of(db, customer):
        """What the customer may use right now (None = unlimited): his own override, then his group."""
        group = db.get(Group, customer.group_id)
        return effective_traffic_quota(customer.quota_mode, customer.traffic_quota_bytes, group.traffic_quota_bytes, group.quota_mode)

    @staticmethod
    def guard_volume(actor, before, after):
        """An agent raises volume only by selling: never by editing, by "unlimited", or by moving the customer to a bigger group."""
        if os.environ.get("NG_AGENCY_QUOTA", "1") == "0" or owner_like(actor) or before is None:
            return
        if after is None or after > before:
            raise AgencyError("volume_by_purchase_only")

    @staticmethod
    def validity_end(customer, now):
        """When this customer stops working (None = never); a validity that starts at the first login is counted from now."""
        if customer.temp_extend_until is not None and aware(customer.temp_extend_until) > now:
            return aware(customer.temp_extend_until)                    # a temporary extension overrules every other date while it runs
        if customer.relative_seconds is not None and customer.first_login_at is None:
            fixed = customer_expiry(customer, now)[0]
            start = now + timedelta(seconds=customer.relative_seconds)
            return min(aware(fixed), start) if fixed is not None else start
        found = customer_expiry(customer, now)[0]
        return aware(found) if found is not None else None

    @staticmethod
    def guard_validity(actor, before, after):
        """However the dates are edited (absolute, relative, temporary, cleared), an agent never gives more time than was sold: that is a renewal."""
        if os.environ.get("NG_AGENCY_QUOTA", "1") == "0" or owner_like(actor) or before is None:
            return
        if after is None or after > before + timedelta(minutes=1):
            raise AgencyError("extend_by_renewal_only")

    @staticmethod
    def guard_create(actor, sold_for, relative_seconds, expires_at, now):
        """One quota is one account AS THE GROUP DEFINES IT (`sold_for` = the group's duration in seconds, or its fixed end date): a creation may be shorter (a trial), never longer. A group
        with no duration at all would hand out an everlasting account for one quota, so an agent cannot sell it until the Administrator sets its duration."""
        if os.environ.get("NG_AGENCY_QUOTA", "1") == "0" or owner_like(actor):
            return
        seconds, end = sold_for
        if seconds is None and end is None:
            raise AgencyError("group_duration_missing")
        latest = min(x for x in (now + timedelta(seconds=seconds) if seconds is not None else None, aware(end)) if x is not None)
        mine = min((x for x in (now + timedelta(seconds=relative_seconds) if relative_seconds is not None else None, aware(expires_at)) if x is not None), default=None)
        if mine is None or mine > latest + timedelta(minutes=1):
            raise AgencyError("extend_by_renewal_only")

    @staticmethod
    def units(amount, per_account) -> int:
        """How many accounts of the group a sale is worth: 90 days in a 30-day group is three, 25 GB in a 10 GB group is three. A group without that limit: one."""
        return max(1, -(-int(amount) // int(per_account))) if per_account and amount and amount > 0 else 1

    # -- views -------------------------------------------------------------------------------------------------------------------------

    def tree(self, actor):
        """Every agent the actor may see, flat with `parent_id` (the client draws the tree), with its wallet and counts. No phone numbers."""
        with self.sessions() as db:
            me, top = self.own_id(db, actor), self.top(db)              # first: on a fresh install this makes the Administrator row the tree hangs from
            access = self.directory._access(db, actor)
            rows = db.scalars(select(Reseller).order_by(Reseller.name)).all()
            ids = {r.id for r in rows if access.reseller_ids is None or r.id in access.reseller_ids}
            wallets = dict(db.execute(select(AgencyAccount.reseller_id, AgencyAccount.wallet)).all())
            users = dict(db.execute(select(Customer.reseller_id, func.count()).where(Customer.archived_at.is_(None)).group_by(Customer.reseller_id)).all())
            above = lambda r: None if r.owner_root else (r.parent_id or top) if (r.parent_id or top) in ids and (owner_like(actor) or r.parent_id) else None
            items = [{"id": r.id, "name": r.name, "parent_id": above(r), "status": r.status,
                      "wallet": int(wallets.get(r.id, 0)), "users": int(users.get(r.id, 0)), "is_god_row": bool(r.owner_root)}
                     for r in rows if r.id in ids and (owner_like(actor) or r.id != top)]
            return {"me": me, "items": items}

    def card(self, actor, rid):
        """The full profile of one agent. `phone` appears only for GOD, and for nobody else the key does not exist."""
        with self.sessions() as db:
            row = self._scoped(db, actor, rid)
            below = self.descendants(db, rid) - {rid}
            direct = db.scalars(select(Reseller.id).where((Reseller.parent_id == rid) | (Reseller.parent_id.is_(None) & (Reseller.owner_root == 0)) if row.owner_root else Reseller.parent_id == rid)).all()
            quotas = [{"group_id": g, "group": n, "quantity": int(q)} for g, n, q in db.execute(
                select(AgencyQuota.group_id, Group.name, AgencyQuota.quantity).join(Group, Group.id == AgencyQuota.group_id).where(AgencyQuota.reseller_id == rid)).all()]
            prices = lambda col, val: [{"group_id": p.group_id, "group": n, "buyer_key": p.buyer_key, "price": int(p.price)} for p, n in db.execute(
                select(AgencyPrice, Group.name).join(Group, Group.id == AgencyPrice.group_id).where(col == val)).all()]
            upstream = self.upstream(db, rid)
            buy = [{"group_id": p.group_id, "group": n, "price": int(p.price)} for p, n in db.execute(
                select(AgencyPrice, Group.name).join(Group, Group.id == AgencyPrice.group_id).where(
                    AgencyPrice.seller_id == upstream, AgencyPrice.buyer_key.in_((rid, ANY_AGENT)))).all()]
            admins = db.scalars(select(Admin).where((Admin.reseller_id == rid) | (Admin.home_reseller_id == rid))).all()
            bots = db.scalars(select(TelegramBot).where(TelegramBot.isp_id == rid)).all()
            data = {"id": row.id, "name": row.name, "status": row.status, "parent_id": row.parent_id, "upstream_id": upstream,
                    "upstream_name": getattr(db.get(Reseller, upstream), "name", ""), "wallet": int(db.scalar(select(AgencyAccount.wallet).where(AgencyAccount.reseller_id == rid)) or 0),
                    "quota": quotas, "users": int(db.scalar(select(func.count()).select_from(Customer).where(Customer.reseller_id == rid, Customer.archived_at.is_(None))) or 0),
                    "direct_agents": len(direct), "all_agents": len(below), "is_god_row": bool(row.owner_root),
                    "all_users": int(db.scalar(select(func.count()).select_from(Customer).where(Customer.reseller_id.in_(below | {rid}), Customer.archived_at.is_(None))) or 0), "buy_prices": buy, "sell_prices": prices(AgencyPrice.seller_id, rid),
                    "admins": [{"id": a.id, "username": a.username, "role": a.role, "status": a.status,
                                "assigned": sorted(db.scalars(select(AdminGrant.permission).where(AdminGrant.admin_id == a.id)).all())} for a in admins],
                    "bots": [{"id": b.id, "name": b.name, "username": b.username, "enabled": bool(b.enabled), "status": b.status} for b in bots]}
            if owner_like(actor):
                self._upgrade(db)
                data["phone"] = self._phones_of(db, [a.id for a in admins]) or None
            return data

    def ledger(self, actor, rid, kind="wallet", limit=100):
        with self.sessions() as db:
            self._scoped(db, actor, rid)
            model = AgencyWalletEntry if kind == "wallet" else AgencyQuotaEntry
            rows = db.scalars(select(model).where(model.reseller_id == rid).order_by(model.created_at.desc()).limit(min(max(int(limit), 1), 500))).all()
            return [{"id": r.id, "delta": int(r.delta), "balance_after": int(r.balance_after), "kind": r.kind, "at": r.created_at.isoformat(),
                     "counterparty_id": r.counterparty_id, "group_id": getattr(r, "group_id", None), "unit_price": getattr(r, "unit_price", None),
                     "reason": getattr(r, "reason", ""), "actor_id": r.actor_id} for r in rows]

    def report(self, actor, rid, days=30, subtree=True):
        """Money and sales of an agent (and, by default, everything below it) in the last `days` days, straight from the append-only ledgers. Never a phone number."""
        from datetime import timedelta
        from ng.models import AuditEvent, ShopOrder
        days = min(max(int(days), 1), 3650)
        with self.sessions() as db:
            self._scoped(db, actor, rid)
            ids = self.descendants(db, rid) if subtree else {rid}
            since = self.clock() - timedelta(days=days)
            wallet = {k: {"count": int(c), "sum": int(t or 0)} for k, c, t in db.execute(
                select(AgencyWalletEntry.kind, func.count(), func.sum(AgencyWalletEntry.delta)).where(AgencyWalletEntry.reseller_id.in_(ids), AgencyWalletEntry.created_at >= since).group_by(AgencyWalletEntry.kind)).all()}
            quota = {}
            for kind, gid, gname, c, q, money in db.execute(
                    select(AgencyQuotaEntry.kind, AgencyQuotaEntry.group_id, Group.name, func.count(), func.sum(AgencyQuotaEntry.delta), func.sum(AgencyQuotaEntry.unit_price * func.abs(AgencyQuotaEntry.delta)))
                    .join(Group, Group.id == AgencyQuotaEntry.group_id).where(AgencyQuotaEntry.reseller_id.in_(ids), AgencyQuotaEntry.created_at >= since)
                    .group_by(AgencyQuotaEntry.kind, AgencyQuotaEntry.group_id, Group.name)).all():
                quota.setdefault(kind, []).append({"group_id": gid, "group": gname, "count": int(c), "quantity": int(q or 0), "amount": int(money or 0)})
            orders = db.execute(select(func.count(), func.sum(ShopOrder.price)).where(ShopOrder.seller_id.in_(ids), ShopOrder.status == "approved", ShopOrder.decided_at >= since)).one()
            admin_ids = db.scalars(select(Admin.id).where(Admin.reseller_id.in_(ids) | Admin.home_reseller_id.in_(ids))).all()
            activity = {a: int(n) for a, n in db.execute(select(AuditEvent.action, func.count()).where(AuditEvent.actor_id.in_(admin_ids), AuditEvent.created_at >= since,
                                                          AuditEvent.action.like("agency.%") | AuditEvent.action.like("shop.%") | AuditEvent.action.like("customer.%")).group_by(AuditEvent.action)).all()} if admin_ids else {}
            return {"days": days, "wallet": wallet, "quota": quota, "bot_orders": {"count": int(orders[0] or 0), "amount": int(orders[1] or 0)}, "activity": activity,
                    "now": {"wallet": int(db.scalar(select(func.coalesce(func.sum(AgencyAccount.wallet), 0)).where(AgencyAccount.reseller_id.in_(ids))) or 0)}}

    def users(self, actor, rid, limit=30):
        """The customers of an agent and everything below it, inside the actor's scope."""
        with self.sessions() as db:
            self._scoped(db, actor, rid)
            ids = self.descendants(db, rid) & ({r for r in db.scalars(select(Reseller.id)).all()} if self.directory._access(db, actor).reseller_ids is None else set(self.directory._access(db, actor).reseller_ids))
            rows = db.execute(select(Customer.id, Customer.username, Customer.status, Reseller.name).join(Reseller, Reseller.id == Customer.reseller_id)
                              .where(Customer.reseller_id.in_(ids), Customer.archived_at.is_(None)).order_by(Customer.created_at.desc()).limit(min(max(int(limit), 1), 200))).all()
            total = int(db.scalar(select(func.count()).select_from(Customer).where(Customer.reseller_id.in_(ids), Customer.archived_at.is_(None))) or 0)
            return {"total": total, "items": [{"id": i, "username": u, "status": st, "agent": a} for i, u, st, a in rows]}

    DELEGABLE = ("customers.read", "customers.create", "customers.renew", "customers.status", "customers.edit", "customers.config.share", "groups.read",
                 "resellers.read", "resellers.write", "sessions.read", "sessions.disconnect", "telegram.use", "wallet.read", "pricing.read")

    def permissions(self, actor, rid):
        """Assigned and effective permissions of the agent's login, and which ones the actor may still hand out (never more than the actor holds, never GOD)."""
        with self.sessions() as db:
            self._scoped(db, actor, rid)
            admin = db.scalar(select(Admin).where((Admin.reseller_id == rid) | (Admin.home_reseller_id == rid)).order_by(Admin.created_at))
            if admin is None:
                return {"admin_id": None, "assigned": [], "effective": [], "delegable": []}
            assigned = sorted(db.scalars(select(AdminGrant.permission).where(AdminGrant.admin_id == admin.id)).all())
            effective = sorted(self.directory._access(db, admin).operations)
            return {"admin_id": admin.id, "username": admin.username, "assigned": assigned, "effective": effective,
                    "delegable": [p for p in self.DELEGABLE if owner_like(actor) or self.directory._permits(actor, p)]}

    def set_permission(self, actor, rid, permission, on):
        self._need(actor, "admins.permissions")
        if permission not in self.DELEGABLE:
            raise AgencyError("permission_not_delegable")
        view = self.permissions(actor, rid)
        if view["admin_id"] is None or rid == self._own(actor):
            raise Denied("not_below_you")
        if permission not in view["delegable"]:
            raise Denied("permission")
        keep = [(p, "") for p in view["assigned"] if p != permission]
        self.directory.replace_grants(actor, view["admin_id"], keep + ([(permission, "")] if on else []))      # the Directory re-checks the ceiling and the scope
        return self.permissions(actor, rid)

    def _own(self, actor):
        with self.sessions() as db:
            return self.own_id(db, actor)

    # -- phone identity (GOD only) -----------------------------------------------------------------------------------------------------

    # the number is stored encrypted in the secret store (`phone_ref`); searching uses an HMAC digest, so no plaintext column exists and a database dump alone shows no number
    def _digest(self, db, phone) -> str:
        import hashlib, hmac, json
        from ng.models import TelegramSettings
        row = db.get(TelegramSettings, "agency:phone_key")
        if row is None:
            ref = self.directory.secrets.put(os.urandom(32))
            row = TelegramSettings(key="agency:phone_key", value_json=json.dumps({"ref": ref}), updated_at=self.clock())
            db.add(row)
            db.flush()
        key = self.directory.secrets.get(json.loads(row.value_json)["ref"])
        return hmac.new(key, phone.encode(), hashlib.sha256).hexdigest()

    def _upgrade(self, db):
        """Schema-65 rows kept the number in the clear: encrypt each, set its digest and blank the plain column (once, idempotent)."""
        for row in db.scalars(select(AgencyIdentity).where(AgencyIdentity.phone.is_not(None), AgencyIdentity.phone_digest.is_(None))).all():
            row.phone_ref, row.phone_digest, row.phone = self.directory.secrets.put(row.phone.encode()), self._digest(db, row.phone), None
        db.flush()

    def _reveal(self, ref):
        return self.directory.secrets.get(ref).decode() if ref else ""

    def register_phone(self, telegram_user_id, contact_user_id, raw_phone, bot_id=None):
        """Store the number a Telegram user shared with the central bot. The contact must be the sender's own (contact.user_id == sender).
        A different number for an already registered person is only REQUESTED: nothing changes until GOD approves."""
        if not contact_user_id or str(contact_user_id) != str(telegram_user_id):
            raise AgencyError("contact_not_yours")
        phone = normalize(raw_phone, from_contact=True)

        def work(db):
            self._upgrade(db)
            digest = self._digest(db, phone)
            row = db.get(AgencyIdentity, str(telegram_user_id))
            if row is None:
                db.add(AgencyIdentity(telegram_user_id=str(telegram_user_id), phone_ref=self.directory.secrets.put(phone.encode()), phone_digest=digest,
                                      verified_at=self.clock(), via_bot_id=bot_id))
                return {"registered": True}
            if row.phone_digest == digest:
                return {"registered": True}
            pending = db.scalar(select(AgencyPhoneChange).where(AgencyPhoneChange.telegram_user_id == str(telegram_user_id), AgencyPhoneChange.status == "pending"))
            if pending is None:
                db.add(AgencyPhoneChange(id=uuid.uuid4().hex, telegram_user_id=str(telegram_user_id), new_ref=self.directory.secrets.put(phone.encode()), new_digest=digest, created_at=self.clock()))
            return {"registered": True, "change_requested": True}
        return self._run(work)

    def phone_changes(self, actor):
        """GOD only: the pending change requests (current and requested number, so GOD can decide)."""
        if not owner_like(actor):
            raise Denied("god_only")
        with self.sessions() as db:
            self._upgrade(db)
            db.commit()
            out = []
            for c in db.scalars(select(AgencyPhoneChange).where(AgencyPhoneChange.status == "pending").order_by(AgencyPhoneChange.created_at)).all():
                ident = db.get(AgencyIdentity, c.telegram_user_id)
                who = db.scalar(select(Admin.username).join(TelegramBinding, TelegramBinding.admin_id == Admin.id).where(TelegramBinding.telegram_user_id == c.telegram_user_id)) or \
                    db.scalar(select(Customer.username).join(TelegramCustomerBinding, TelegramCustomerBinding.customer_id == Customer.id).where(TelegramCustomerBinding.telegram_user_id == c.telegram_user_id)) or ""
                out.append({"id": c.id, "who": who, "current": self._reveal(ident.phone_ref) if ident else "", "requested": self._reveal(c.new_ref), "at": c.created_at.isoformat()})
            return {"items": out}

    def decide_phone_change(self, actor, change_id, approve):
        if not owner_like(actor):
            raise Denied("god_only")

        def work(db):
            c = db.get(AgencyPhoneChange, change_id, with_for_update=True)
            if c is None or c.status != "pending":
                raise AgencyError("change_not_pending")
            c.status, c.decided_by, c.decided_at = ("approved" if approve else "rejected"), actor.id, self.clock()
            if approve:
                ident = db.get(AgencyIdentity, c.telegram_user_id)
                old = ident.phone_ref
                ident.phone_ref, ident.phone_digest = c.new_ref, c.new_digest
                if old:
                    self.directory.secrets.delete(old)
            else:
                self.directory.secrets.delete(c.new_ref)
            self.directory._audit(db, actor.id, "agency.phone.change", "telegram_user", c.telegram_user_id, {"approved": bool(approve)})
            return {"status": c.status, "telegram_user_id": c.telegram_user_id}
        return self._run(work)

    def is_registered(self, telegram_user_id) -> bool:
        with self.sessions() as db:
            return db.get(AgencyIdentity, str(telegram_user_id)) is not None

    def _phones_of(self, db, admin_ids):
        users = db.scalars(select(TelegramBinding.telegram_user_id).where(TelegramBinding.admin_id.in_(admin_ids))).all() if admin_ids else []
        return [self._reveal(r) for r in db.scalars(select(AgencyIdentity.phone_ref).where(AgencyIdentity.telegram_user_id.in_(users))).all()] if users else []

    def customer_phones(self, actor, customer_id):
        """GOD only: the numbers registered by the Telegram identities bound to this customer."""
        if not owner_like(actor):
            raise Denied("god_only")
        with self.sessions() as db:
            self._upgrade(db)
            users = db.scalars(select(TelegramCustomerBinding.telegram_user_id).where(TelegramCustomerBinding.customer_id == customer_id, TelegramCustomerBinding.telegram_user_id.is_not(None))).all()
            phones = [self._reveal(r) for r in db.scalars(select(AgencyIdentity.phone_ref).where(AgencyIdentity.telegram_user_id.in_(users))).all()] if users else []
            self.directory._audit(db, actor.id, "agency.phone.view", "customer", customer_id, {})
            db.commit()
            return {"items": sorted(set(phones))}

    def phone_book(self, actor):
        """GOD only: every registered number with the account it belongs to, read from the one identity table (no second copy)."""
        if not owner_like(actor):
            raise Denied("god_only")
        with self.sessions() as db:
            self._upgrade(db)
            god_row = self.top(db)
            items, customers, resellers = [], {}, {}
            for ident in db.scalars(select(AgencyIdentity).order_by(AgencyIdentity.verified_at.desc())).all():
                phone, found = self._reveal(ident.phone_ref), False
                for admin in db.scalars(select(Admin).join(TelegramBinding, TelegramBinding.admin_id == Admin.id).where(TelegramBinding.telegram_user_id == ident.telegram_user_id)).unique().all():
                    rid = admin.home_reseller_id or admin.reseller_id or god_row
                    resellers.setdefault(rid, phone)
                    items.append({"kind": "agent", "id": rid, "name": admin.username, "owner": getattr(db.get(Reseller, rid), "name", ""), "phone": phone})
                    found = True
                for cust in db.scalars(select(Customer).join(TelegramCustomerBinding, TelegramCustomerBinding.customer_id == Customer.id).where(TelegramCustomerBinding.telegram_user_id == ident.telegram_user_id)).unique().all():
                    customers.setdefault(cust.id, phone)
                    items.append({"kind": "customer", "id": cust.id, "name": cust.username, "owner": getattr(db.get(Reseller, cust.reseller_id), "name", ""), "phone": phone})
                    found = True
                if not found:
                    items.append({"kind": "unlinked", "id": "", "name": "", "owner": "", "phone": phone})
            self.directory._audit(db, actor.id, "agency.phone.book", "phone", None, {"count": len(items)})
            db.commit()
            return {"items": items, "customers": customers, "resellers": resellers}


def _key(key) -> str:
    key = str(key or "").strip()
    if not 8 <= len(key) <= 100:
        raise AgencyError("idempotency_key_invalid")
    return key
