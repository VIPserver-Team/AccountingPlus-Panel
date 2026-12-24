"""Narrow the existing Directory access result; never grant a Telegram role."""
import json
from dataclasses import replace

from ng.domain.directory import Directory
from ng.domain.rbac import Denied, owner_like
from ng.domain.ibsng_access import Access
from ng.models import Admin, TelegramBot

# Native permissions remain the ceiling for every customer, financial and session operation.
FEATURES = frozenset({"customers.read", "customers.create", "customers.status", "customers.renew",
    "customers.expiry", "customers.quota", "customers.group", "customers.password.change",
    "customers.password.reveal", "customers.config.share", "groups.read", "sessions.read", "pricing.read", "wallet.read",
    "ops.read", "ops.write", "resellers.read", "wallet.transfer", "wallet.adjust", "sessions.disconnect"})
DEFAULT_FEATURES = sorted(FEATURES - {"customers.password.reveal", "customers.password.change", "customers.config.share", "ops.read", "ops.write"})


def intersect(a, b):
    return b if a is None else a if b is None else a & b


class BotDirectory(Directory):
    def __init__(self, base, bot_id):
        super().__init__(base._sessions, base.secrets)
        self.base, self.bot_id = base, bot_id
        if base.billing is None:
            from ng.billing.wallet import WalletService
            from ng.billing.pricing import Billing, PricingService
            wallet = WalletService(base._sessions, base)
            base.billing = Billing(base._sessions, wallet, PricingService(base._sessions, base, wallet))
        self.billing = base.billing

    def _access(self, db, actor, _seen=None):
        empty = Access(frozenset(), set(), set(), set())
        bot = db.get(TelegramBot, self.bot_id)
        owner = db.get(Admin, bot.owner_admin_id) if bot and bot.owner_admin_id else None
        if owner is None or not self.base._admin_enabled(db, owner) or not self.base._admin_enabled(db, actor):
            return empty
        access, ceiling = self.base._access(db, actor), self.base._access(db, owner)
        if not access.allows("telegram.use") or not ceiling.allows("telegram.use"):
            return empty
        scope = ceiling.reseller_ids
        owner.is_god = self.base._holds_god(db, owner)
        if not owner_like(owner):
            home = bot.isp_id or owner.home_reseller_id or owner.reseller_id
            if home != (owner.home_reseller_id or owner.reseller_id): return empty
            if not home:
                return empty
            scope = intersect(scope, self.base._subtree(db, home))
        features = set(json.loads(bot.features_json)) | {"telegram.use"}
        operations = features if "*" in access.operations else features & access.operations
        if "*" not in ceiling.operations:
            operations &= ceiling.operations
        return replace(access, operations=frozenset(operations),
            reseller_ids=intersect(access.reseller_ids, scope),
            group_ids=intersect(access.group_ids, ceiling.group_ids), nas_ids=intersect(access.nas_ids, ceiling.nas_ids),
            restricted_users=access.restricted_users or ceiling.restricted_users,
            restricted_passwords=access.restricted_passwords or ceiling.restricted_passwords)
