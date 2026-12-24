ROLES = frozenset({"owner", "operator", "reseller_admin", "auditor"})

PERMISSIONS = {
    "owner": frozenset({"*"}),
    "operator": frozenset({
        "customers.read", "customers.write", "groups.read", "groups.write",
        "resellers.read", "resellers.write", "sessions.read", "sessions.disconnect",
        "nas.read", "nas.write", "audit.read",
    }),
    "reseller_admin": frozenset({
        "customers.read", "customers.write", "groups.read", "groups.write",
        "resellers.read", "resellers.write", "sessions.read", "sessions.disconnect",
    }),
    "auditor": frozenset({
        "customers.read", "groups.read", "resellers.read", "sessions.read",
        "nas.read", "audit.read",
    }),
}

GLOBAL_ROLES = frozenset({"owner", "operator"})
BACKUP_PERMISSIONS = frozenset({"backups.read", "backups.write", "backups.restore"})
WIREGUARD_PERMISSIONS = frozenset({"wireguard.read", "wireguard.write"})
RAS_PERMISSIONS = frozenset({"ras.read"})
CREDENTIAL_PERMISSIONS = frozenset({"customers.password.reveal"})
# Customer VPN configurations and the personal link. `customers.password.reveal` stays THE permission for seeing a recoverable plaintext password (the Owner's
# "credentials.view"); these four are about the configurations: see them, download the files, hand out a personal link, take a link back.
CONFIG_PERMISSIONS = frozenset({"customers.config.view", "customers.config.download", "customers.config.share", "customers.config.revoke", "customers.config.manage"})
# Credential-bearing exports (a PDF / an Excel file that carries the customers' real passwords) are each their OWN permission, on top of `customers.password.reveal`: nobody gets
# them from "Everything", and nobody who could only look at a password can take it away in a file.
EXPORT_PERMISSIONS = frozenset({"customers.export.credentials_pdf", "customers.export.credentials_xlsx"})
# Delegated administration of servers (B31): the Servers, Sanaei / Shahan panels and Tunnels pages. PRECISE names only and no broad ".write" entry in WRITE_OPERATIONS: nobody gets them from a
# role or from "Everything", they are always explicit grants (the Owner and GOD administrators pass everything). An ISP-scoped administrator also needs the server ASSIGNED to an ISP in their
# scope (`server_assignments`, set by the Owner); an administrator with no ISP limit needs only the permission. Write approval, installing software, revealing credentials, routing and
# bringing a tunnel up or down stay the Owner's (shared infrastructure), whoever holds these.
SERVER_PERMISSIONS = frozenset({"servers.read", "servers.create", "servers.edit", "servers.operate", "servers.delete"})
ADMIN_PERMISSIONS = frozenset({"admins.read", "admins.write"})
OPS_PERMISSIONS = frozenset({"ops.read", "ops.write"})
TELEGRAM_PERMISSIONS = frozenset({"telegram.read", "telegram.write", "telegram.use"})
# `clientapp.servers` (the published L2TP / SSTP / IKEv2 addresses) and `clientapp.guides` (the customer application and tutorial registry) are separate from `clientapp.write`.
CLIENTAPP_PERMISSIONS = frozenset({"clientapp.read", "clientapp.write"})
MONEY_PERMISSIONS = frozenset({"wallet.read", "wallet.adjust", "wallet.transfer", "pricing.read", "pricing.write"})
WRITE_OPERATIONS = {
    "customers.write": {"customers.create", "customers.edit", "customers.status", "customers.renew", "customers.password.change",
                        "customers.group", "customers.expiry", "customers.quota", "customers.sessions", "customers.services"},
    # editing a customer is split by what is changed; the older "edit" still stands for all five, so nobody loses what they had
    "customers.edit": {"customers.group", "customers.expiry", "customers.quota", "customers.sessions", "customers.services"},
    "groups.write": {"groups.create", "groups.edit", "groups.delete", "groups.policy"},
    "resellers.write": {"resellers.create", "resellers.edit", "resellers.services"},
    "admins.write": {"admins.create", "admins.edit", "admins.delete", "admins.permissions", "admins.password.change"},
    "pricing.write": {"pricing.create", "pricing.activate", "pricing.retire"},
    # RAS devices (NAS records) and the WireGuard inventory. These are records in AccountingPlus: none of them lets an administrator write
    # to a router. A router write still needs the Owner's per-target approval (`write_approved_at`), whoever holds these.
    "nas.write": {"nas.create", "nas.edit", "nas.status", "nas.delete"},
    "wireguard.write": {"wireguard.create", "wireguard.edit", "wireguard.delete", "wireguard.peers", "wireguard.sync"},
    # the customer application's published server addresses and its guide registry: part of "write" for whoever already had it, grantable on their own to anyone else
    "clientapp.write": {"clientapp.servers", "clientapp.guides"},
}
PRECISE_PERMISSIONS = frozenset().union(*WRITE_OPERATIONS.values()) | {"customers.archive", "customers.transfer", "reports.read"}


def expand_permissions(operations):
    result = set(operations)
    while True:
        before = len(result)
        for broad, precise in WRITE_OPERATIONS.items():
            if broad in result:
                result.update(precise)
        if len(result) == before:
            return frozenset(result)


NAMED_PERMISSIONS = frozenset().union(*(perms - {"*"} for perms in PERMISSIONS.values())) | BACKUP_PERMISSIONS | WIREGUARD_PERMISSIONS | RAS_PERMISSIONS | CREDENTIAL_PERMISSIONS | CONFIG_PERMISSIONS | EXPORT_PERMISSIONS | ADMIN_PERMISSIONS | OPS_PERMISSIONS | TELEGRAM_PERMISSIONS | CLIENTAPP_PERMISSIONS | MONEY_PERMISSIONS | PRECISE_PERMISSIONS | SERVER_PERMISSIONS


def allows(role: str, permission: str) -> bool:
    granted = PERMISSIONS.get(role, frozenset())
    return "*" in granted or permission in granted


def allows_any(role: str, grants: set[str], permission: str) -> bool:
    return allows(role, permission) or permission in grants or "*" in grants


class Denied(Exception):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


class Conflict(ValueError):
    """A stable public reason for an operation blocked by current state."""


OWNER_ROLE = "owner"


def true_owner(actor) -> bool:
    """The protected Owner identity itself. Granting or revoking GOD, and anything that protects the Owner, is this and nothing else."""
    return actor is not None and getattr(actor, "role", "") == OWNER_ROLE


def owner_like(actor) -> bool:
    """The Owner, or an administrator holding the GOD grant (`actor.is_god` is read from that grant on every request, so a revocation applies at once).
    This is what the operational modules (customers, groups, ISPs, pricing, wallets, WireGuard, Sanaei, tunnels, RAS) ask where they used to ask for the Owner."""
    return actor is not None and (getattr(actor, "role", "") == OWNER_ROLE or bool(getattr(actor, "is_god", False)))
