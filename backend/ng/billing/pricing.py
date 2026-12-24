"""Tariffs, price previews, and the gate that charges a customer operation inside its own transaction.

A tariff line is a `PriceRule`. Rules are never edited: a change is a new version that supersedes the old one, and every
state change is audited. Only `active` rules count, and only the Owner activates one, so a draft can never charge anyone.
Nothing is priced until the Owner has chosen a currency, and nothing is charged until the Owner turns charging on.

THE MODEL THE OWNER USES: one default price per GROUP (a rule that names a group and no ISP), and optionally a different price for one ISP + group
(a rule that names both). Each ISP pays the group default unless it has its own price for that group; neither means a clear error naming the ISP and the
group. The price does not depend on the service family, the duration or the quota: the group already says what the customer gets. A renewal uses the
group's price too unless a renewal-specific price exists. Older tariff lines that name no group (a service family, a duration, a quota) still apply, as a last
resort, so nothing that was priced becomes free or unpriced; a group price always wins over them.

Which legacy rule applies (an explicit policy, nothing inherited silently):
  1. a rule for the customer's OWN ISP (a group exception is a rule of that ISP that names the group), else
  2. the Owner's base rule (no ISP named), else the operation is unpriced.
A parent ISP's tariff, or any other ISP's, is never used for this ISP: a sub-ISP that has no tariff of its own falls back to the
Owner's base price until someone sets one for it. Among rules of the same reach the one that names more dimensions wins (group,
service family, duration, quota). Two equally good rules are an error, never a guess.
"""

import hashlib
import json
import re
import uuid
from datetime import timedelta

from sqlalchemy import func, select

from ng.billing.wallet import KEY, MAX_AMOUNT, InsufficientFunds
from ng.business.services import FAMILIES
from ng.billing.wallet import CURRENCIES
from ng.domain import group_catalog
from ng.domain.rbac import Denied, owner_like
from ng.models import BillingOperation, Group, MoneySettings, PriceRule, Reseller
from ng.timeutil import aware, utcnow

# Shahan SSH entitlement is independent of the existing tariff catalog.
PRICED_FAMILIES = {family: FAMILIES[family] for family in ("classic_vpn", "proxy", "wireguard")}

OPERATIONS = ("create", "renew")
UNLIMITED = -1


def days_of(seconds: int | None) -> int | None:
    """A whole number of days, or None: a renewal of 36 hours matches no per-duration tariff."""
    if seconds is None or seconds < 1 or seconds % 86400:
        return None
    return seconds // 86400


class PricingService:
    def __init__(self, sessions, directory, wallet, clock=utcnow):
        self.sessions, self.directory, self.wallet, self.clock = sessions, directory, wallet, clock

    # -- tariff management

    def rules(self, actor, status: str | None = None, reseller_id: str | None = None) -> list[dict]:
        self.directory._require(actor, "pricing.read")
        with self.sessions() as db:
            visible = self.wallet._visible(db, actor)
            query = select(PriceRule).order_by(PriceRule.created_at.desc())
            if status:
                query = query.where(PriceRule.status == status)
            if reseller_id:
                query = query.where(PriceRule.reseller_id == reseller_id)
            names = {r.id: r.name for r in db.scalars(select(Reseller)).all()}
            groups = {g.id: g.name for g in db.scalars(select(Group)).all()}
            out = []
            for row in db.scalars(query).all():
                if visible is not None and row.reseller_id is not None and row.reseller_id not in visible:
                    continue
                if visible is not None and row.reseller_id is None and not self.directory._permits(actor, "pricing.read"):
                    continue
                if row.group_id and not self.directory._group_visible(db, actor, row.group_id):
                    continue
                out.append(self._view(row, names, groups))
            return out

    def create_rule(self, actor, *, operation: str, amount: int, reseller_id: str | None = None, group_id: str | None = None,
                    protocol: str | None = None, service_family: str | None = None, duration_days: int | None = None, quota_bytes: int | None = None,
                    note: str = "", supersedes_id: str | None = None) -> dict:
        if service_family is not None:
            if protocol is not None and protocol != service_family:
                raise ValueError("price_protocol")
            protocol = service_family
        if reseller_id is None:
            if not owner_like(actor):
                raise Denied("permission")                       # a tariff for every ISP is the Owner's (or a GOD administrator's) alone
            self.directory._require(actor, "pricing.create")
        else:
            self.directory._check(actor, "pricing.create", reseller_id)
        if operation not in OPERATIONS:
            raise ValueError("price_operation")
        if not isinstance(amount, int) or isinstance(amount, bool) or not 0 <= amount <= MAX_AMOUNT:
            raise ValueError("amount_invalid")
        if protocol is not None and protocol not in PRICED_FAMILIES:
            raise ValueError("price_protocol")
        if duration_days is not None and not (isinstance(duration_days, int) and 1 <= duration_days <= 3650):
            raise ValueError("price_duration")
        if quota_bytes is not None and not (isinstance(quota_bytes, int) and (quota_bytes == UNLIMITED or quota_bytes >= 1)):
            raise ValueError("price_quota")
        with self.sessions() as db:
            settings = db.get(MoneySettings, "default")
            if not settings.currency:
                raise ValueError("currency_required")            # a price needs an explicit unit, rial or toman
            if group_id is not None:
                group = db.get(Group, group_id)
                if group is None or (reseller_id is not None and not group_catalog.usable(db, group.id, reseller_id)):
                    raise ValueError("price_group")                    # a group default (no ISP) is allowed for any group; an ISP price needs the group to be usable by that ISP
            version = 1
            if supersedes_id:
                old = db.get(PriceRule, supersedes_id)
                if old is None:
                    raise ValueError("price_rule_missing")
                if old.reseller_id is not None:
                    self.directory._check(actor, "pricing.create", old.reseller_id)
                elif not owner_like(actor):
                    raise Denied("permission")
                if _dims(old) != (reseller_id, group_id, protocol, operation, duration_days, quota_bytes):
                    raise ValueError("price_supersede_dimensions")   # a new version prices the same thing
                version = old.version + 1
            row = PriceRule(id=uuid.uuid4().hex, version=version, reseller_id=reseller_id, group_id=group_id,
                            protocol=protocol, operation=operation, duration_days=duration_days, quota_bytes=quota_bytes,
                            amount=amount, currency=settings.currency, status="draft", note=(note or "")[:240],
                            supersedes_id=supersedes_id, created_by=actor.id, created_at=self.clock())
            db.add(row)
            self.directory._audit(db, actor.id, "pricing.create", "price_rule", row.id, {
                "operation": operation, "amount": amount, "currency": settings.currency, "version": version,
                "reseller_id": reseller_id, "group_id": group_id, "duration_days": duration_days, "quota_bytes": quota_bytes})
            db.commit()
            return self._view(row, {}, {})

    def activate(self, actor, rule_id: str) -> dict:
        self._owner(actor)
        self.directory._require(actor, "pricing.activate")
        with self.sessions() as db:
            row = db.get(PriceRule, rule_id)
            if row is None:
                raise ValueError("price_rule_missing")
            if row.status != "draft":
                raise ValueError("price_not_draft")
            settings = db.get(MoneySettings, "default")
            if row.currency != settings.currency:
                raise ValueError("price_currency_mismatch")
            now = self.clock()
            clash = [r for r in db.scalars(select(PriceRule).where(
                PriceRule.status == "active", PriceRule.operation == row.operation)).all()
                if _dims(r) == _dims(row) and r.id != row.supersedes_id]
            if clash:
                raise ValueError("price_rule_overlap")           # retire it, or create a new version that supersedes it
            if row.supersedes_id:
                old = db.get(PriceRule, row.supersedes_id)
                if old is not None and old.status == "active":
                    old.status, old.retired_at, old.retired_by, old.effective_to = "retired", now, actor.id, now
            row.status, row.activated_at, row.activated_by, row.effective_from = "active", now, actor.id, now
            self.directory._audit(db, actor.id, "pricing.activate", "price_rule", row.id, {
                "amount": row.amount, "version": row.version, "supersedes": row.supersedes_id})
            db.commit()
            return self._view(row, {}, {})

    def retire(self, actor, rule_id: str) -> dict:
        self._owner(actor)
        self.directory._require(actor, "pricing.retire")
        with self.sessions() as db:
            row = db.get(PriceRule, rule_id)
            if row is None:
                raise ValueError("price_rule_missing")
            if row.status == "retired":
                return self._view(row, {}, {})
            now = self.clock()
            was_active = row.status == "active"
            row.status, row.retired_at, row.retired_by = "retired", now, actor.id
            if was_active:
                row.effective_to = now
            self.directory._audit(db, actor.id, "pricing.retire", "price_rule", row.id, {"version": row.version})
            db.commit()
            return self._view(row, {}, {})

    def history(self, actor, rule_id: str) -> list[dict]:
        self.directory._require(actor, "pricing.read")
        with self.sessions() as db:
            row = db.get(PriceRule, rule_id)
            if row is None:
                raise ValueError("price_rule_missing")
            if row.reseller_id is not None:
                self.directory._check(actor, "pricing.read", row.reseller_id)
            if row.group_id and not self.directory._group_visible(db, actor, row.group_id):
                raise Denied("out_of_scope")
            chain = [row]
            while chain[-1].supersedes_id:
                older = db.get(PriceRule, chain[-1].supersedes_id)
                if older is None:
                    break
                chain.append(older)
            newer = db.scalar(select(PriceRule).where(PriceRule.supersedes_id == rule_id))
            while newer is not None:
                chain.insert(0, newer)
                newer = db.scalar(select(PriceRule).where(PriceRule.supersedes_id == newer.id))
            return [self._view(r, {}, {}) for r in chain]

    # -- preview

    def quote(self, actor, reseller_id: str, operation: str, group_id: str | None = None, duration_days: int | None = None,
              quota_bytes: int | None = None, protocol: str | None = None, quantity: int = 1, service_family: str | None = None, _legacy_protocol: str | None = None) -> dict:
        if service_family is not None:
            if protocol is not None and protocol != service_family:
                raise ValueError("price_protocol")
            protocol = service_family
        if protocol is not None and protocol not in PRICED_FAMILIES:
            raise ValueError("price_protocol")
        # Internal operation previews use exactly the protocol passed by Directory's billing gate.
        # The public web contract remains service-family based; no alternative tariff resolution is introduced.
        if _legacy_protocol is not None:
            if protocol is not None or _legacy_protocol not in set().union(*PRICED_FAMILIES.values()):
                raise ValueError("price_protocol")
            protocol = _legacy_protocol
        group_id = group_id or None
        creating = self.directory._permits(actor, "customers.create")          # whoever may create a customer may see what it will cost (within their own ISP scope)
        renewing = operation == "renew" and self.directory._permits(actor, "customers.renew")
        preview_permission = "customers.create" if creating else "customers.renew" if renewing else "pricing.read"
        self.directory._check(actor, preview_permission if not self.directory._permits(actor, "pricing.read") else "pricing.read", reseller_id)
        if operation not in OPERATIONS or not 1 <= int(quantity) <= 10000:
            raise ValueError("price_operation")
        with self.sessions() as db:
            settings = db.get(MoneySettings, "default")
            if group_id is not None:
                group = db.get(Group, group_id)
                if group is None or not (owner_like(actor) or group_catalog.usable(db, group.id, reseller_id)) or not self.directory._group_visible(db, actor, group_id):
                    raise Denied("out_of_scope")
            reseller = db.get(Reseller, reseller_id)
            if reseller is None:
                raise ValueError("reseller_missing")
            account = self.wallet._account(reseller)
            money_visible = self.directory._permits(actor, "wallet.read") or creating or renewing
            out = {"operation": operation, "reseller_id": reseller_id, "reseller": reseller.name, "group": db.get(Group, group_id).name if group_id else "",
                   "quantity": int(quantity),
                   "currency": settings.currency, "unit": CURRENCIES.get(settings.currency, ""), "service_family": protocol, "charging_enabled": bool(settings.charging_enabled),
                   "writes_enabled": bool(settings.writes_enabled), "balance": account["balance"] if money_visible else None,
                   "available": account["available"] if money_visible else None, "rule": None, "unit_amount": None, "total": None,
                   "priced": False, "sufficient": None, "problem": None}
            out["blocking"] = not owner_like(actor)        # a missing price never stops the Administrator or GOD (BUG-016); the quote still says it is missing
            if not settings.currency:
                out["problem"] = "currency_required"
                return out
            try:
                rule = self.resolve(db, reseller_id, group_id, operation, duration_days, quota_bytes, protocol)
            except ValueError as exc:
                out["problem"] = str(exc)
                return out
            if rule is None:
                out["problem"] = "price_not_configured"
                return out
            total = rule.amount * int(quantity)
            out["source"] = _source(rule)
            out["explanation"] = self._explain(db, actor, rule, reseller_id, group_id, operation, duration_days, quota_bytes, protocol)
            out.update(rule={"id": rule.id, "version": rule.version, "reseller_id": rule.reseller_id,
                             "group_id": rule.group_id, "protocol": rule.protocol, "service_family": rule.protocol if rule.protocol in PRICED_FAMILIES else None,
                             "duration_days": rule.duration_days,
                             "quota_bytes": rule.quota_bytes},
                       unit_amount=rule.amount, total=total, priced=True, sufficient=(account["available"] >= total) if money_visible else None,
                       display_amounts=currency_amounts(total, rule.currency))
            if out["sufficient"] is False:
                out["problem"] = "insufficient_funds"
            return out

    def _explain(self, db, actor, chosen, reseller_id, group_id, operation, duration_days, quota_bytes, protocol) -> list[dict]:
        """Why this price: the rule that applies and, for the Owner only, the other rules that matched and lost. An ISP never sees the
        Owner's base price when its own tariff applies, and never sees any other ISP's tariff."""
        steps = [{"rule_id": chosen.id, "source": _source(chosen), "amount": int(chosen.amount), "selected": True}]
        if not owner_like(actor):
            return steps
        at = self.clock()
        for rule in db.scalars(select(PriceRule).where(PriceRule.status == "active", PriceRule.operation == operation)).all():
            if rule.id == chosen.id or (rule.reseller_id is not None and rule.reseller_id != reseller_id):
                continue
            if rule.effective_from is not None and aware(rule.effective_from) > at or rule.effective_to is not None and aware(rule.effective_to) <= at:
                continue
            match_protocol = protocol
            if rule.protocol in PRICED_FAMILIES and protocol not in PRICED_FAMILIES:
                match_protocol = next((name for name, engines in PRICED_FAMILIES.items() if protocol in engines), protocol)
            if any(want is not None and want != have for want, have in (
                    (rule.group_id, group_id), (rule.protocol, match_protocol), (rule.duration_days, duration_days), (rule.quota_bytes, quota_bytes))):
                continue
            steps.append({"rule_id": rule.id, "source": _source(rule), "amount": int(rule.amount), "selected": False,
                          "reason": "owner_base_not_used_when_isp_has_its_own" if rule.reseller_id is None else "less_specific"})
        return steps

    def effective_prices(self, actor, operation: str = "create") -> dict:
        """For every ISP the actor may see: the price that applies to each service family (any duration, quota and group) and where it
        comes from. A family with no own and no base price is unpriced. Nothing here is a ledger or a charge."""
        self.directory._require(actor, "pricing.read")
        if operation not in OPERATIONS:
            raise ValueError("price_operation")
        with self.sessions() as db:
            settings = db.get(MoneySettings, "default")
            visible = self.wallet._visible(db, actor)
            active = db.scalars(select(PriceRule).where(PriceRule.status == "active", PriceRule.operation == operation)).all()
            rows = []
            for isp in db.scalars(select(Reseller).order_by(Reseller.name)).all():
                if visible is not None and isp.id not in visible:
                    continue
                cells = {}
                for family in PRICED_FAMILIES:
                    try:
                        rule = self.resolve(db, isp.id, None, operation, None, None, family)
                    except ValueError as exc:
                        cells[family] = {"problem": str(exc)}
                        continue
                    own_extra = sum(1 for r in active if r.reseller_id == isp.id and (r.protocol in (None, family)) and r is not rule
                                    and (r.group_id or r.duration_days or r.quota_bytes is not None))
                    if rule is None:
                        cells[family] = {"amount": None, "source": None, "specific_rules": own_extra}
                        continue
                    shown = rule.reseller_id is not None or owner_like(actor) or self.directory._permits(actor, "pricing.read")
                    cells[family] = {"amount": int(rule.amount) if shown else None, "rule_id": rule.id, "source": _source(rule), "specific_rules": own_extra}
                rows.append({"reseller_id": isp.id, "reseller": isp.name, "parent_id": isp.parent_id, "families": cells})
            return {"operation": operation, "currency": settings.currency, "rows": rows,
                    "families": list(PRICED_FAMILIES), "charging_enabled": bool(settings.charging_enabled)}

    # -- the group price model: one default per group, an optional price per ISP and group

    def _validity_days(self, db, group) -> int | None:
        """The group's own validity in days (what a customer of this group gets), or None when the group sets none."""
        from ng.models import GroupAttribute
        seconds = group.relative_seconds
        if seconds is None:
            value = db.scalar(select(GroupAttribute.value).where(GroupAttribute.group_id == group.id, GroupAttribute.name == "rel_exp_date"))
            seconds = int(value) if value and str(value).isdigit() and int(value) else None
        return days_of(seconds)

    def _active_group_rule(self, db, group_id, reseller_id, operation="create"):
        rules = db.scalars(select(PriceRule).where(
            PriceRule.status == "active", PriceRule.operation == operation, PriceRule.group_id == group_id,
            PriceRule.reseller_id == reseller_id if reseller_id is not None else PriceRule.reseller_id.is_(None))).all()
        return rules

    def group_prices(self, actor) -> dict:
        """The Group Price List: every group the actor may see with its default price, its validity, and how many ISPs pay something else."""
        self.directory._require(actor, "pricing.read")
        with self.sessions() as db:
            settings = db.get(MoneySettings, "default")
            groups = [g for g in db.scalars(select(Group).order_by(Group.name)).all() if self.directory._group_visible(db, actor, g.id)]
            rows = []
            for group in groups:
                default = self._active_group_rule(db, group.id, None)
                overrides = db.scalar(select(func.count()).select_from(PriceRule).where(
                    PriceRule.status == "active", PriceRule.operation == "create", PriceRule.group_id == group.id, PriceRule.reseller_id.is_not(None))) or 0
                rows.append({"group_id": group.id, "group": group.name, "validity_days": self._validity_days(db, group),
                             "default_price": int(default[0].amount) if default else None, "default_rule_id": default[0].id if default else None,
                             "overrides": int(overrides), "conflict": len(default) > 1})
            return {"currency": settings.currency, "unit": CURRENCIES.get(settings.currency, ""), "items": rows,
                    "can_edit": owner_like(actor) and self.directory._permits(actor, "pricing.create")}

    def isp_prices(self, actor, reseller_id: str) -> dict:
        """The ISP Overrides view of one ISP: for every group it may use, the inherited default, its own price (if any) and the effective price it pays."""
        self.directory._check(actor, "pricing.read", reseller_id)
        with self.sessions() as db:
            settings = db.get(MoneySettings, "default")
            if db.get(Reseller, reseller_id) is None:
                raise ValueError("reseller_missing")
            rows = []
            for group in db.scalars(select(Group).order_by(Group.name)).all():
                if not group_catalog.usable(db, group.id, reseller_id) or not self.directory._group_visible(db, actor, group.id):
                    continue
                default = self._active_group_rule(db, group.id, None)
                own = self._active_group_rule(db, group.id, reseller_id)
                rows.append(self._price_row(group, default, own, self._validity_days(db, group)))
            return {"reseller_id": reseller_id, "currency": settings.currency, "unit": CURRENCIES.get(settings.currency, ""), "items": rows,
                    "can_edit": owner_like(actor) and self.directory._permits(actor, "pricing.create")}

    def overview(self, actor) -> dict:
        """What each ISP actually pays for each group, in one table (only the ISPs the actor may see)."""
        self.directory._require(actor, "pricing.read")
        with self.sessions() as db:
            visible = self.wallet._visible(db, actor)
            groups = [g for g in db.scalars(select(Group).order_by(Group.name)).all() if self.directory._group_visible(db, actor, g.id)]
            rules = db.scalars(select(PriceRule).where(PriceRule.status == "active", PriceRule.operation == "create", PriceRule.group_id.is_not(None))).all()
            default = {r.group_id: int(r.amount) for r in rules if r.reseller_id is None}
            own = {(r.reseller_id, r.group_id): int(r.amount) for r in rules if r.reseller_id is not None}
            out = []
            for isp in db.scalars(select(Reseller).order_by(Reseller.name)).all():
                if visible is not None and isp.id not in visible:
                    continue
                cells = {}
                for group in groups:
                    if not group_catalog.usable(db, group.id, isp.id):
                        continue
                    if (isp.id, group.id) in own:
                        cells[group.id] = {"amount": own[(isp.id, group.id)], "source": "override"}
                    elif group.id in default:
                        cells[group.id] = {"amount": default[group.id], "source": "default"}
                    else:
                        cells[group.id] = {"amount": None, "source": "none"}
                out.append({"reseller_id": isp.id, "reseller": isp.name, "cells": cells})
            return {"groups": [{"id": g.id, "name": g.name} for g in groups], "rows": out, "currency": db.get(MoneySettings, "default").currency}

    @staticmethod
    def _price_row(group, default, own, validity) -> dict:
        inherited = int(default[0].amount) if default else None
        custom = int(own[0].amount) if own else None
        effective = custom if custom is not None else inherited
        return {"group_id": group.id, "group": group.name, "validity_days": validity, "default_price": inherited, "custom_price": custom,
                "effective_price": effective, "source": "override" if custom is not None else ("default" if inherited is not None else "none")}

    def set_group_price(self, actor, group_id: str, amount: int, reseller_id: str | None = None, note: str = "") -> dict:
        """Set the group's default price (no ISP) or one ISP's own price for the group, in one step: the new version supersedes the old and is active at once. Only the
        Owner or a GOD administrator. Earlier versions stay in the history; nothing already charged changes."""
        if not owner_like(actor):
            raise Denied("permission")
        self.directory._require(actor, "pricing.create")
        if not isinstance(amount, int) or isinstance(amount, bool) or not 0 <= amount <= MAX_AMOUNT:
            raise ValueError("amount_invalid")
        with self.sessions() as db:
            settings = db.get(MoneySettings, "default")
            if not settings.currency:
                raise ValueError("currency_required")
            group = db.get(Group, group_id)
            if group is None:
                raise ValueError("price_group")
            if reseller_id is not None:
                if db.get(Reseller, reseller_id) is None:
                    raise ValueError("reseller_missing")
                if not group_catalog.usable(db, group.id, reseller_id):
                    raise ValueError("price_group")
            now = self.clock()
            old_rows = self._active_group_rule(db, group_id, reseller_id)             # the canonical rule, and any older line that named this group with other dimensions
            for old in old_rows:
                if old.amount == amount and len(old_rows) == 1 and old.duration_days is None and old.protocol is None and old.quota_bytes is None:
                    return self._view(old, {}, {}) | {"changed": False}
            version = max([r.version for r in old_rows] or [0]) + 1
            row = PriceRule(id=uuid.uuid4().hex, version=version, reseller_id=reseller_id, group_id=group_id, protocol=None, operation="create",
                            duration_days=None, quota_bytes=None, amount=amount, currency=settings.currency, status="active",
                            note=(note or "")[:240], supersedes_id=old_rows[0].id if old_rows else None, created_by=actor.id, created_at=now,
                            activated_by=actor.id, activated_at=now, effective_from=now)
            for old in old_rows:
                old.status, old.retired_at, old.retired_by, old.effective_to = "retired", now, actor.id, now
            db.add(row)
            self.directory._audit(db, actor.id, "pricing.group_price", "group" if reseller_id is None else "reseller", reseller_id or group_id, {
                "group_id": group_id, "reseller_id": reseller_id, "amount": amount, "version": version, "currency": settings.currency,
                "replaced": [r.id for r in old_rows]})
            db.commit()
            return self._view(row, {}, {}) | {"changed": True}

    def reset_isp_price(self, actor, group_id: str, reseller_id: str) -> dict:
        """Reset to the inherited price: retire this ISP's own price for the group (it pays the group default again). History is kept."""
        if not owner_like(actor):
            raise Denied("permission")
        self.directory._require(actor, "pricing.retire")
        with self.sessions() as db:
            rows = self._active_group_rule(db, group_id, reseller_id)
            now = self.clock()
            for old in rows:
                old.status, old.retired_at, old.retired_by, old.effective_to = "retired", now, actor.id, now
            self.directory._audit(db, actor.id, "pricing.group_price.reset", "reseller", reseller_id, {"group_id": group_id, "retired": [r.id for r in rows]})
            db.commit()
            return {"reset": len(rows)}

    def copy_rules(self, actor, source_reseller_id: str | None, target_reseller_id: str) -> dict:
        """Start an ISP's tariff from another list, explicitly: every ACTIVE rule of the source (the Owner's base list when the source is
        empty) that does not name a group becomes a DRAFT for the target. Nothing is active until the Owner activates it."""
        self._owner(actor)
        self.directory._require(actor, "pricing.create")
        with self.sessions() as db:
            settings = db.get(MoneySettings, "default")
            if not settings.currency:
                raise ValueError("currency_required")
            if db.get(Reseller, target_reseller_id) is None or (source_reseller_id and db.get(Reseller, source_reseller_id) is None):
                raise ValueError("reseller_missing")
            if source_reseller_id == target_reseller_id:
                raise ValueError("price_copy_same")
            taken = {_dims(r) for r in db.scalars(select(PriceRule).where(
                PriceRule.reseller_id == target_reseller_id, PriceRule.status.in_(("draft", "active")))).all()}
            made = skipped = 0
            for rule in db.scalars(select(PriceRule).where(PriceRule.status == "active", PriceRule.reseller_id == source_reseller_id)).all():
                if rule.group_id is not None:
                    continue
                dims = (target_reseller_id, None, rule.protocol, rule.operation, rule.duration_days, rule.quota_bytes)
                if dims in taken:
                    skipped += 1
                    continue
                db.add(PriceRule(id=uuid.uuid4().hex, version=1, reseller_id=target_reseller_id, group_id=None, protocol=rule.protocol,
                                 operation=rule.operation, duration_days=rule.duration_days, quota_bytes=rule.quota_bytes, amount=rule.amount,
                                 currency=settings.currency, status="draft", note=("copied from " + (source_reseller_id or "the Owner's base list"))[:240],
                                 created_by=actor.id, created_at=self.clock()))
                made += 1
            self.directory._audit(db, actor.id, "pricing.copy", "reseller", target_reseller_id, {"source": source_reseller_id, "drafts": made, "skipped": skipped})
            db.commit()
            return {"drafts": made, "skipped": skipped}

    def resolve(self, db, reseller_id, group_id, operation, duration_days, quota_bytes, protocol, at=None):
        at = at or self.clock()
        if group_id is not None:
            found = self._resolve_group(db, reseller_id, group_id, operation, duration_days, quota_bytes, protocol, at)
            if found is None and operation == "renew":
                found = self._resolve_group(db, reseller_id, group_id, "create", duration_days, quota_bytes, protocol, at)      # a renewal costs what the group costs
            if found is not None:
                return found
        return self._resolve_legacy(db, reseller_id, group_id, operation, duration_days, quota_bytes, protocol, at)

    def _resolve_group(self, db, reseller_id, group_id, operation, duration_days, quota_bytes, protocol, at):
        """The price of a group: this ISP's own price for it, else the group's default. Not a parent's, not a sibling's, not another group's."""
        for owner in (reseller_id, None):
            rules = [r for r in db.scalars(select(PriceRule).where(
                PriceRule.status == "active", PriceRule.operation == operation, PriceRule.group_id == group_id,
                PriceRule.reseller_id == owner if owner is not None else PriceRule.reseller_id.is_(None))).all()
                if (r.effective_from is None or aware(r.effective_from) <= at) and (r.effective_to is None or aware(r.effective_to) > at)]
            if not rules:
                continue
            if len(rules) == 1:
                return rules[0]
            fitting = [r for r in rules if all(want is None or want == have for want, have in (
                (r.protocol, protocol), (r.duration_days, duration_days), (r.quota_bytes, quota_bytes)))]          # several terms priced for one group (older data): the matching one
            best = max((sum(v is not None for v in (r.protocol, r.duration_days, r.quota_bytes)) for r in fitting), default=None)
            top = [r for r in fitting if sum(v is not None for v in (r.protocol, r.duration_days, r.quota_bytes)) == best]
            if len(top) == 1:
                return top[0]
            raise ValueError("price_ambiguous")
        return None

    def _resolve_legacy(self, db, reseller_id, group_id, operation, duration_days, quota_bytes, protocol, at):
        chain = [reseller_id] if db.get(Reseller, reseller_id) is not None else []          # the ISP itself; never a parent or a sibling
        best, tied = None, False
        for rule in db.scalars(select(PriceRule).where(PriceRule.status == "active", PriceRule.operation == operation, PriceRule.group_id.is_(None))).all():
            if rule.effective_from is not None and aware(rule.effective_from) > at:
                continue
            if rule.effective_to is not None and aware(rule.effective_to) <= at:
                continue
            if rule.reseller_id is not None and rule.reseller_id not in chain:
                continue
            match_protocol = protocol
            if rule.protocol in PRICED_FAMILIES and protocol not in PRICED_FAMILIES:
                match_protocol = next((name for name, engines in PRICED_FAMILIES.items() if protocol in engines), protocol)
            if any(want is not None and want != have for want, have in (
                    (rule.group_id, group_id), (rule.protocol, match_protocol), (rule.duration_days, duration_days),
                    (rule.quota_bytes, quota_bytes))):
                continue
            distance = chain.index(rule.reseller_id) if rule.reseller_id is not None else len(chain)
            specificity = sum(v is not None for v in (rule.group_id, rule.protocol, rule.duration_days, rule.quota_bytes))
            score = (distance, -specificity)
            if best is None or score < best[0]:
                best, tied = (score, rule), False
            elif score == best[0]:
                tied = True
        if tied:
            raise ValueError("price_ambiguous")
        return best[1] if best else None

    # -- helpers

    @staticmethod
    def _owner(actor) -> None:
        if not owner_like(actor):
            raise Denied("permission")

    @staticmethod
    def _view(row, names, groups) -> dict:
        iso = lambda v: aware(v).isoformat() if v else None
        return {"id": row.id, "version": row.version, "status": row.status, "operation": row.operation,
                "amount": int(row.amount), "currency": row.currency, "reseller_id": row.reseller_id,
                "reseller": names.get(row.reseller_id, "") if row.reseller_id else "",
                "group_id": row.group_id, "group": groups.get(row.group_id, "") if row.group_id else "",
                "protocol": row.protocol, "service_family": row.protocol if row.protocol in PRICED_FAMILIES else None,
                "legacy_protocol_price": row.protocol is not None and row.protocol not in PRICED_FAMILIES,
                "display_amounts": currency_amounts(int(row.amount), row.currency),
                "duration_days": row.duration_days, "quota_bytes": row.quota_bytes,
                "note": row.note, "supersedes_id": row.supersedes_id, "created_at": iso(row.created_at),
                "effective_from": iso(row.effective_from), "effective_to": iso(row.effective_to),
                "activated_at": iso(row.activated_at), "retired_at": iso(row.retired_at)}


def _source(rule) -> str:
    """Where a price comes from: a group exception of the ISP, the ISP's own tariff, or the Owner's base price."""
    if rule.reseller_id is None:
        return "group_default" if rule.group_id else "owner_base"
    return "isp_group" if rule.group_id else "isp"


def _dims(row):
    return (row.reseller_id, row.group_id, row.protocol, row.operation, row.duration_days, row.quota_bytes)


class _NoGate:
    replay = False
    customer_id = None

    def finish(self, *args, **kwargs):
        return None


NO_GATE = _NoGate()


class Billing:
    """Charges a customer operation in the same transaction as the operation. A failure of either undoes both."""

    def __init__(self, sessions, wallet: "WalletService", pricing: PricingService):  # noqa: F821
        self.sessions, self.wallet, self.pricing = sessions, wallet, pricing

    def begin(self, db, actor, kind: str, reseller_id: str, key: str | None, fingerprint: dict):
        settings = db.get(MoneySettings, "default")
        if not (settings.charging_enabled and settings.writes_enabled and settings.currency):
            return NO_GATE
        if not key or not KEY.match(key):
            raise ValueError("idempotency_key_required")
        fp = hashlib.sha256(json.dumps(fingerprint, sort_keys=True, default=str).encode()).hexdigest()
        existing = db.scalar(select(BillingOperation).where(
            BillingOperation.reseller_id == reseller_id, BillingOperation.idempotency_key == key))
        if existing is not None:
            if existing.fingerprint != fp or existing.kind != kind:
                raise ValueError("idempotency_conflict")
            return _ReplayGate(existing)
        return _Gate(self, db, actor, kind, reseller_id, key, fp, settings)


class _ReplayGate:
    replay = True

    def __init__(self, operation):
        self.customer_id, self.amount, self.ledger_id = operation.customer_id, operation.amount, operation.ledger_id

    def finish(self, *args, **kwargs):
        return None


class _Gate:
    replay = False
    customer_id = None

    def __init__(self, billing, db, actor, kind, reseller_id, key, fingerprint, settings):
        self.billing, self.db, self.actor, self.kind, self.reseller_id = billing, db, actor, kind, reseller_id
        self.key, self.fingerprint, self.settings = key, fingerprint, settings

    def finish(self, *, customer_id: str | None, customer_name: str, group, duration_days: int | None, quota_bytes: int | None,
               quantity: int = 1, reference: str = "", protocol: str | None = None, ref_id: str | None = None):
        """Price the operation and post the charge. Raises (so the caller's transaction rolls back) when it cannot."""
        if quantity < 1:
            return None
        rule = self.billing.pricing.resolve(self.db, self.reseller_id, group.id if group else None, self.kind,
                                            duration_days, quota_bytes, protocol)
        amount, ledger_id = 0, None
        if rule is None:
            from ng.domain.rbac import owner_like
            if self.settings.block_unpriced and not owner_like(self.actor):
                raise ValueError("price_not_configured")
        else:
            amount = rule.amount * quantity
            if amount > 0:
                row, _ = self.billing.wallet.post(
                    self.db, reseller_id=self.reseller_id, delta=-amount, kind="charge", reason=self.kind,
                    key="op:" + self.key, actor_id=self.actor.id, actor_name=self.actor.username, reference=reference,
                    memo=f"{self.kind} x{quantity} (tariff v{rule.version})", customer_id=customer_id,
                    customer_name=customer_name,
                    context={"group_id": group.id if group else None, "group_name": group.name if group else "", "operation": self.kind,
                             "rule_id": rule.id, "rule_version": rule.version, "unit_amount": int(rule.amount), "quantity": quantity})
                ledger_id = row.id
        self.db.add(BillingOperation(id=uuid.uuid4().hex, reseller_id=self.reseller_id, idempotency_key=self.key,
                                     kind=self.kind, fingerprint=self.fingerprint, customer_id=ref_id or customer_id,
                                     ledger_id=ledger_id, amount=amount, created_at=self.billing.pricing.clock()))
        self.db.flush()
        return amount


def currency_amounts(amount: int, currency: str) -> dict:
    """Exact integer rial and decimal-string toman display; never round or move money."""
    if currency not in {"IRR", "IRT"}:
        return {"rial": None, "toman": None}
    rial = amount * 10 if currency == "IRT" else amount
    sign = "-" if rial < 0 else ""
    whole, fraction = divmod(abs(rial), 10)
    return {"rial": rial, "toman": f"{sign}{whole}" + (f".{fraction}" if fraction else "")}
