"""Real removal of customers and of whole ISPs (Owner only). One preview, one confirmation, one transaction.

What stays out of reach: a customer with a live service (an open session, a WireGuard peer, a panel account that exists on a Sanaei
panel), an ISP with wallet or billing history (financial records are never deleted), and an ISP whose login owns a Telegram bot. Those are
refused and named; everything else goes, together with what hangs from it (history, tokens, quota counters, group settings) and the import
links that said where it came from, so a later import can create it again.
"""
import json
import uuid

from sqlalchemy import delete, func, select

from ng.models import (
    Admin, AuditEvent, BillingOperation, Base, Customer, CustomerCredential, Group, GroupAccess, ImportLink, PriceRule, RadiusSession, RasAssignment,
    Reseller, TelegramBot, WalletLedger, WgPeer, ClientSubscription, CustomerLink,
)
from ng.timeutil import utcnow

OPEN_STATES = ("reserved", "leased", "open", "uncertain", "closing")
CHUNK = 400


def _chunks(values, size=CHUNK):
    values = list(values)
    for start in range(0, len(values), size):
        yield values[start:start + size]


def purge_rows(db, table, column, values) -> None:
    """Delete the rows of `table` whose `column` is in `values`, first everything that points at them through a foreign key."""
    for chunk in _chunks(values):
        for other in Base.metadata.sorted_tables:
            if other is table:
                continue
            for fk in other.foreign_keys:
                if fk.column.table is table:
                    keys = [row[0] for row in db.execute(select(fk.column).where(column.in_(chunk)))]
                    purge_rows(db, other, fk.parent, keys)
        db.execute(delete(table).where(column.in_(chunk)))


# ---- customers ---------------------------------------------------------------------------------------------------------------

def customer_blockers(db, ids) -> dict:
    """customer id -> why it cannot be removed now."""
    refused = {}
    for chunk in _chunks(ids):
        for ident in db.scalars(select(RadiusSession.customer_id).where(RadiusSession.customer_id.in_(chunk), RadiusSession.state.in_(OPEN_STATES))).all():
            refused[ident] = "open_session"
        for ident in db.scalars(select(WgPeer.customer_id).where(WgPeer.customer_id.in_(chunk))).all():
            refused.setdefault(ident, "wireguard_peer")
        for ident in db.scalars(select(RasAssignment.customer_id).where(RasAssignment.customer_id.in_(chunk), RasAssignment.remote_id != "")).all():
            refused.setdefault(ident, "panel_account")
    return refused


def delete_customers(db, actor, ids, cleaned: bool = False) -> dict:
    """Remove the customers that have no live service. Returns {"deleted": n, "refused": [{username, reason}], "refs": [...]}; the caller commits
    and then deletes the sealed secrets named in `refs` (a failed commit must not lose them). `cleaned=True` is the one-click deletion
    (customer_removal.py): it has already taken the peers and panel accounts away and disconnected the sessions, so no live service blocks."""
    ids = list(dict.fromkeys(ids))
    rows = {row.id: row for chunk in _chunks(ids) for row in db.scalars(select(Customer).where(Customer.id.in_(chunk))).all()}
    refused = {} if cleaned else customer_blockers(db, list(rows))
    free = [ident for ident in rows if ident not in refused]
    refs, names = [], [rows[ident].username for ident in free]
    for chunk in _chunks(free):
        refs += [row.nt_hash_ref for row in db.scalars(select(Customer).where(Customer.id.in_(chunk)))]
        refs += [row.secret_ref for row in db.scalars(select(CustomerCredential).where(CustomerCredential.customer_id.in_(chunk)))]
        refs += [row.secret_ref for row in db.scalars(select(ClientSubscription).where(ClientSubscription.customer_id.in_(chunk)))]
        refs += [row.secret_ref for row in db.scalars(select(CustomerLink).where(CustomerLink.customer_id.in_(chunk)))]        # the personal link goes with its customer, at once
        db.execute(delete(CustomerLink).where(CustomerLink.customer_id.in_(chunk)))
        sessions = db.scalars(select(RadiusSession.id).where(RadiusSession.customer_id.in_(chunk))).all()
        for part in _chunks(sessions):
            db.execute(delete(ImportLink).where(ImportLink.local_table == "sessions", ImportLink.local_id.in_(part)))
        db.execute(delete(ImportLink).where(ImportLink.local_table == "customers", ImportLink.local_id.in_(chunk)))
    purge_rows(db, Customer.__table__, Customer.id, free)
    if free:
        db.add(AuditEvent(id=str(uuid.uuid4()), actor_id=actor.id, action="customer.delete", target_type="customer", target_id=None,
                          detail=json.dumps({"count": len(free), "usernames": names[:20]}), created_at=utcnow()))
    db.flush()
    return {"deleted": len(free), "refused": [{"username": rows[ident].username, "reason": reason} for ident, reason in refused.items() if ident in rows],
            "refs": [ref for ref in refs if ref]}


# ---- ISPs --------------------------------------------------------------------------------------------------------------------

def isp_branch(db, root: str) -> list[str]:
    """The ISP and every ISP below it, deepest first (so a child is always removed before its parent)."""
    levels, seen, frontier = [[root]], {root}, [root]
    while frontier:
        found = [child for chunk in _chunks(frontier) for child in db.scalars(select(Reseller.id).where(Reseller.parent_id.in_(chunk))).all() if child not in seen]
        seen.update(found)
        if found:
            levels.append(found)
        frontier = found
    return [ident for level in reversed(levels) for ident in level]


def isp_plan(db, root: str) -> dict:
    row = db.get(Reseller, root)
    if row is None:
        raise ValueError("reseller_missing")
    branch = isp_branch(db, root)
    names = {r.id: r.name for r in db.scalars(select(Reseller).where(Reseller.id.in_(branch)))}
    customers = db.scalars(select(Customer.id).where(Customer.reseller_id.in_(branch))).all()
    groups = db.scalars(select(Group.id).where(Group.reseller_id.in_(branch))).all()          # groups HOMED in the branch (ISP-private); catalog groups are not removed
    admins = db.scalars(select(Admin).where((Admin.reseller_id.in_(branch)) | (Admin.home_reseller_id.in_(branch)))).all()
    blockers = []
    owner_branch = bool(db.scalar(select(func.count()).select_from(Reseller).where(Reseller.id.in_(branch), Reseller.owner_root == 1)))
    for name, used in ([] if owner_branch else db.execute(select(Group.name, func.count()).select_from(Customer).join(Group, Group.id == Customer.group_id)
                                 .where(Group.id.in_(groups or [""]), Customer.reseller_id.not_in(list(branch))).group_by(Group.name)).all()):
        blockers.append({"kind": "group_used_outside", "group": name, "customers": int(used)})        # another ISP's customers still use a group homed here
    if db.scalar(select(func.count()).select_from(Reseller).where(Reseller.id.in_(branch), Reseller.owner_root == 1)):
        blockers.append({"kind": "owner_row_fixed"})
    for ident, reason in customer_blockers(db, customers).items():
        blockers.append({"kind": "customer_" + reason, "customer": db.get(Customer, ident).username})
    wallet = db.scalar(select(func.count()).select_from(WalletLedger).where(WalletLedger.reseller_id.in_(branch))) or 0
    billing = db.scalar(select(func.count()).select_from(BillingOperation).where(BillingOperation.reseller_id.in_(branch))) or 0
    if wallet or billing:
        blockers.append({"kind": "isp_has_financial_history", "rows": int(wallet + billing)})
    bots = db.scalars(select(TelegramBot.id).where(TelegramBot.owner_admin_id.in_([a.id for a in admins] or [""]))).all()
    if bots:
        blockers.append({"kind": "isp_has_telegram_bot", "bots": len(bots)})
    return {"isp": {"id": root, "name": row.name}, "sub_isps": [names[i] for i in branch if i != root], "customers": len(customers), "groups": len(groups),
            "logins": [a.username for a in admins], "blockers": blockers}


def delete_isp_branch(db, actor, root: str) -> dict:
    """Remove the ISP with its whole branch. Raises ValueError("isp_delete_blocked") when the plan has a blocker; the caller commits."""
    plan = isp_plan(db, root)
    if plan["blockers"]:
        raise ValueError("isp_delete_blocked")
    branch = isp_branch(db, root)
    customers = db.scalars(select(Customer.id).where(Customer.reseller_id.in_(branch))).all()
    removed = delete_customers(db, actor, customers)
    groups = db.scalars(select(Group.id).where(Group.reseller_id.in_(branch))).all()
    for chunk in _chunks(groups):
        db.execute(delete(ImportLink).where(ImportLink.local_table == "groups", ImportLink.local_id.in_(chunk)))
        db.execute(delete(GroupAccess).where(GroupAccess.group_id.in_(chunk)))
    for chunk in _chunks(list(branch)):                              # the branch's ISPs stop being allowed to use any group (the catalog groups stay)
        db.execute(delete(GroupAccess).where(GroupAccess.reseller_id.in_(chunk)))
    purge_rows(db, Group.__table__, Group.id, groups)
    admins = db.scalars(select(Admin.id).where((Admin.reseller_id.in_(branch)) | (Admin.home_reseller_id.in_(branch)))).all()
    for chunk in _chunks(admins):
        db.execute(delete(ImportLink).where(ImportLink.source_table.in_(("admin", "admins")), ImportLink.local_id.in_(chunk)))
    purge_rows(db, Admin.__table__, Admin.id, admins)
    for ident in branch:                                           # deepest first, one statement each
        db.execute(delete(ImportLink).where(ImportLink.source_table == "isp", ImportLink.local_id == ident))
        db.execute(delete(PriceRule).where(PriceRule.reseller_id == ident))
        purge_rows(db, Reseller.__table__, Reseller.id, [ident])
    db.add(AuditEvent(id=str(uuid.uuid4()), actor_id=actor.id, action="reseller.delete_branch", target_type="reseller", target_id=root,
                      detail=json.dumps({"name": plan["isp"]["name"], "sub_isps": len(plan["sub_isps"]), "customers": removed["deleted"],
                                         "groups": len(groups), "logins": len(admins)}), created_at=utcnow()))
    db.flush()
    return {"id": root, "deleted": True, "sub_isps": len(plan["sub_isps"]), "customers": removed["deleted"], "groups": len(groups), "logins": len(admins),
            "refs": removed["refs"]}
