"""Map stored IBSng permission names onto AccountingPlus operations.

The original name and value stay on the grant row. Owner access does not consult
these rows. Revision 150 `canDo` returns immediately for GOD, so GOD is not
limited to a home ISP. A non-GOD administrator is limited to the home ISP
subtree. A missing home ISP stays fail-closed. `Restricted` limits users and
saved passwords to rows that record that administrator as owner.
"""

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from ng.domain.rbac import expand_permissions
from ng.models import Group, ImportLink, Reseller

# Credit permissions are intentionally absent. Credit stays retired.
OPERATION_MAP = {
    "GOD": frozenset({
        "customers.read", "customers.write", "customers.password.reveal", "customers.archive",
        "groups.read", "groups.write", "resellers.read",
        "sessions.read", "sessions.disconnect", "reports.read",
        "nas.read", "nas.write", "ras.read", "audit.read",
        "admins.read", "admins.write",
    }),
    "GET USER INFORMATION": frozenset({"customers.read", "groups.read", "resellers.read"}),
    "SEARCH USER": frozenset({"customers.read", "groups.read", "resellers.read"}),
    "ADD NEW USER": frozenset({"customers.create", "customers.read", "groups.read", "resellers.read"}),
    "CHANGE USER ATTRIBUTES": frozenset({"customers.edit", "customers.read"}),
    "CHANGE NORMAL USER ATTRIBUTES": frozenset({"customers.edit", "customers.read"}),
    "CHANGE INTERNET USER ATTRIBUTES": frozenset({"customers.edit", "customers.read"}),
    "CHANGE USER OWNER": frozenset({"customers.edit", "customers.read"}),
    "CHANGE USER RADIUS ATTRIBUTES": frozenset({"customers.edit", "customers.read"}),
    "CHANGE USER MULTILOGIN": frozenset({"customers.sessions", "customers.read"}),
    "RENEW USER": frozenset({"customers.renew", "customers.read"}),
    "RESET FIRST LOGIN": frozenset({"customers.renew", "customers.read"}),
    "SEE SAVED USERNAME PASSWORDS": frozenset({"customers.password.reveal", "customers.read"}),
    "DELETE USER": frozenset({"customers.archive", "customers.read"}),
    "CLEAR USER": frozenset({"customers.archive", "customers.read"}),
    "KILL USER": frozenset({"sessions.disconnect", "sessions.read"}),
    "SEE ONLINE USERS": frozenset({"sessions.read", "reports.read"}),
    "SEE ACCESSIBLE RAS ONLINE USERS": frozenset({"sessions.read"}),
    "SEE CONNECTION LOGS": frozenset({"sessions.read", "reports.read"}),
    "FULL ACCESS CONNECTION LOGS": frozenset({"sessions.read", "reports.read"}),
    "CHANGE GROUP": frozenset({"groups.edit", "groups.read", "resellers.read"}),
    "ADD NEW GROUP": frozenset({"groups.create", "groups.read", "resellers.read"}),
    "ACCESS ALL GROUPS": frozenset({"groups.read"}),
    "GROUP ACCESS": frozenset({"groups.read"}),
    "LIST RAS": frozenset({"nas.read", "ras.read"}),
    "GET RAS INFORMATION": frozenset({"nas.read", "ras.read"}),
    "CHANGE RAS": frozenset({"nas.write", "nas.read", "ras.read"}),
    "RAS ACCESS": frozenset({"nas.read", "ras.read"}),
    "SEE USER AUDIT LOGS": frozenset({"audit.read"}),
    "SEE CREDIT CHANGES": frozenset({"audit.read"}),
    "SEE ISP INFO": frozenset({"resellers.read"}),
    "LIMIT LOGIN ADDR": frozenset(),
    "SEE ADMIN INFO": frozenset({"admins.read"}),
    "ADD NEW ADMIN": frozenset({"admins.create", "admins.read"}),
    "CHANGE ADMIN INFO": frozenset({"admins.edit", "admins.read"}),
    "CHANGE ADMIN PASSWORD": frozenset({"admins.password.change", "admins.read"}),
    "CHANGE ADMIN PERMISSIONS": frozenset({"admins.permissions", "admins.read"}),
    "DELETE ADMIN": frozenset({"admins.delete", "admins.read"}),
}


CREDIT_NAMES = frozenset({
    "ALLOW NEGATIVE CREDIT CHANGE INPUT", "CHANGE CHARGE", "CHANGE USER CREDIT",
    "CHANGE USER DEPOSIT", "CHARGE ACCESS", "RECHARGE USER",
})


@dataclass(frozen=True)
class Access:
    operations: frozenset[str]
    reseller_ids: set[str] | None
    group_ids: set[str] | None
    nas_ids: set[str] | None
    restricted_users: bool = False
    restricted_passwords: bool = False

    def allows(self, permission: str) -> bool:
        return "*" in self.operations or permission in self.operations


def operations_for(grants: list[tuple[str, str]]) -> frozenset[str]:
    return _operations(grants) | expand_permissions(_dotted(grants))


def address_allowed(value: str, remote: str) -> bool:
    import ipaddress
    try:
        host = ipaddress.ip_address(remote)
    except ValueError:
        return False
    for token in _tokens(value):
        if "/" not in token:
            if token == remote:
                return True
            continue
        address, mask = token.split("/", 1)
        try:
            network = ipaddress.ip_network(f"{address}/{mask}", strict=False)
        except ValueError:
            continue
        if host in network:
            return True
    return False


def uses_ibsng_grants(grants: list[tuple[str, str]]) -> bool:
    return any(name in OPERATION_MAP for name, _value in grants)


def _tokens(value: str) -> list[str]:
    return [part.strip() for part in (value or "").replace(";", ",").split(",") if part.strip()]


def _subtree(db: Session, root: str) -> set[str]:
    found = {root}
    changed = True
    while changed:
        changed = False
        rows = db.scalars(select(Reseller.id).where(Reseller.parent_id.in_(found))).all()
        for item in rows:
            if item not in found:
                found.add(item)
                changed = True
    return found


def _operations(grants: list[tuple[str, str]]) -> frozenset[str]:
    found: set[str] = set()
    for name, _value in grants:
        found |= OPERATION_MAP.get(name, frozenset())
    return expand_permissions(found)


def _restricted(grants: list[tuple[str, str]], name: str) -> bool:
    return any(perm == name and value == "Restricted" for perm, value in grants)


def _group_ids(db: Session, grants: list[tuple[str, str]], reseller_ids: set[str] | None,
               god: bool, actor_id: str) -> set[str] | None:
    names = {name for name, _value in grants}
    if god or "ACCESS ALL GROUPS" in names:
        return None
    if reseller_ids is not None and not reseller_ids:
        return set()
    tokens: set[str] = set()
    for name, value in grants:
        if name == "GROUP ACCESS":
            tokens.update(_tokens(value))
    links = {
        row.local_id: row.source_id
        for row in db.scalars(select(ImportLink).where(ImportLink.source_table == "groups")).all()
    }
    allowed = set()
    from ng.domain import group_catalog
    visible = None if reseller_ids is None else group_catalog.visible_group_ids(db, reseller_ids)      # a group is in scope when an ISP in scope may use it
    for group in db.scalars(select(Group)).all():
        if visible is not None and group.id not in visible:
            continue
        source = links.get(group.id, "")
        if group.owner_admin_id == actor_id or group.id in tokens or group.name in tokens or source in tokens:
            allowed.add(group.id)
    return allowed


def _nas_ids(db: Session, grants: list[tuple[str, str]], god: bool) -> set[str] | None:
    names = {name for name, _value in grants}
    if god or "LIST RAS" in names or "GET RAS INFORMATION" in names:
        return None
    tokens: set[str] = set()
    for name, value in grants:
        if name == "RAS ACCESS":
            tokens.update(_tokens(value))
    if not tokens:
        return None
    links = {
        row.source_id: row.local_id
        for row in db.scalars(select(ImportLink).where(ImportLink.source_table == "ras")).all()
    }
    return {links[token] for token in tokens if token in links}


def _dotted(grants: list[tuple[str, str]]) -> frozenset[str]:
    return frozenset(name for name, _value in grants if "." in name and " " not in name)


def resolve(actor, grants: list[tuple[str, str]], db: Session, *, native_operations: frozenset[str], global_role: bool) -> Access:
    if actor.role == "owner":
        return Access(frozenset({"*"}), None, None, None)
    extra = expand_permissions(_dotted(grants))
    god = any(name == "GOD" for name, _value in grants)
    if god:
        return Access(frozenset({"*"}), None, None, None)          # GOD: every operation, the whole ISP hierarchy; the Owner-only protections are checked by identity, not by operation
    if uses_ibsng_grants(grants):
        home = actor.home_reseller_id or None
        reseller_ids = _subtree(db, home) if home else set()
        return Access(
            _operations(grants) | extra,
            reseller_ids,
            _group_ids(db, grants, reseller_ids, False, actor.id),
            _nas_ids(db, grants, False),
            _restricted(grants, "GET USER INFORMATION"),
            _restricted(grants, "SEE SAVED USERNAME PASSWORDS"),
        )
    operations = expand_permissions(native_operations) | extra
    if global_role or "*" in operations:
        return Access(operations, None, None, None)
    home = actor.reseller_id or (actor.home_reseller_id if actor.permissions_mode == "explicit" else None)
    if home:
        return Access(operations, _subtree(db, home), None, None)
    return Access(operations, set(), set(), set())
