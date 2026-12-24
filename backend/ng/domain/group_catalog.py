"""ONE group definition, MANY ISPs.

`groups` holds each logical group once. `group_access` says which ISPs may put customers in it. Customer ownership (`customers.reseller_id`) is a
separate fact: sharing a group never lets one ISP see or touch another ISP's customers, and withdrawing an ISP's access never moves, disables or
deletes a customer it already has (the group simply cannot be chosen again for that ISP).

A catalog group is homed at the Owner's own ISP row (`resellers.owner_root = 1`); a group an ISP administrator made for itself is homed at that ISP.
`groups.reseller_id` is therefore the group's HOME (who may edit the definition), never the list of ISPs that may use it.

Also here: the previewed, verified folding of the ISP-scoped copies an IBSng import made into one canonical group each.
"""
import hashlib
import json
import uuid
from collections import defaultdict

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from ng.models import (ChargeRule, Customer, Group, GroupAccess, GroupAttribute, GroupEgress, GroupMerge, ImportLink, PriceRule, Reseller)
from ng.timeutil import utcnow

# every column that makes up a group's POLICY (what a customer in it gets); identity, home, note and bookkeeping are not policy
POLICY_COLUMNS = ("session_cap", "traffic_quota_bytes", "online_time_quota_seconds", "idle_timeout_seconds", "session_timeout_seconds", "subservice_cap",
                  "daily_bytes", "weekly_bytes", "monthly_bytes", "daily_seconds", "weekly_seconds", "monthly_seconds", "renewal_bytes", "charge_provenance",
                  "permitted_ras", "proxy_endpoint_id", "wireguard_group_id", "relative_seconds", "protocols", "quota_mode")


class ConsolidationError(RuntimeError):
    """A verification failed: nothing was changed (the caller rolls the transaction back)."""


# ---- identity of the Owner's own ISP row -----------------------------------------------------------------------------------------------------

def owner_root(db: Session) -> Reseller | None:
    return db.scalar(select(Reseller).where(Reseller.owner_root == 1))


def ensure_owner_root(db: Session) -> Reseller:
    """The row that stands for the Owner itself and homes the catalog. Made only when something needs it; an existing one is never renamed or changed."""
    row = owner_root(db)
    if row is not None:
        return row
    from ng.business.services import FAMILIES
    name = next((item for item in ("Administrator", "Administrator (catalog)") if db.scalar(select(Reseller).where(Reseller.name == item)) is None), None)
    if name is None:
        raise ValueError("owner_row_name_taken")
    row = Reseller(id=str(uuid.uuid4()), parent_id=None, name=name, status="active", owner_root=1, max_session_cap=-1, wallet_units=0,
                   allowed_protocols=json.dumps(sorted(set().union(*FAMILIES.values()) | {"ssh"})), created_at=utcnow())
    db.add(row)
    db.flush()
    return row


# ---- the one-time authorization of what exists today ---------------------------------------------------------------------------------------

SEEDED = "group_access_seeded"


def seed_access_once(engine) -> int:
    """Authorize every existing assignment, ONCE: the group's own ISP and every ISP that already has customers in it, so schema 31 takes no group from
    any customer. Idempotent and guarded by a marker in `schema_meta`, so an Owner who later withdraws access is never re-seeded by a restart. It is
    not part of the migration because the deploy gate rehearses migrations and refuses rows in a table the old schema did not have."""
    from sqlalchemy import inspect, text
    from ng.migrate import schema_write

    with schema_write(engine) as connection:
        present = inspect(connection)
        if not all(present.has_table(name) for name in ("schema_meta", "groups", "customers", "group_access")):
            return 0
        if connection.execute(text("SELECT 1 FROM schema_meta WHERE key = :key"), {"key": SEEDED}).first():
            return 0
        table = GroupAccess.__table__
        have = {(row[0], row[1]) for row in connection.execute(select(table.c.group_id, table.c.reseller_id)).all()}
        wanted = [(gid, rid, "home") for gid, rid in connection.execute(text("SELECT id, reseller_id FROM groups")).all()]
        wanted += [(gid, rid, "migration") for gid, rid in connection.execute(text("SELECT DISTINCT group_id, reseller_id FROM customers")).all()]
        rows = []
        for gid, rid, origin in wanted:
            if (gid, rid) not in have:
                have.add((gid, rid))
                rows.append({"group_id": gid, "reseller_id": rid, "origin": origin, "granted_by": None, "granted_at": utcnow()})
        if rows:
            connection.execute(table.insert(), rows)
        connection.execute(text("INSERT INTO schema_meta (key, value) VALUES (:key, '1')"), {"key": SEEDED})
        return len(rows)


# ---- who may use a group ------------------------------------------------------------------------------------------------------------------------

def usable(db: Session, group_id: str, reseller_id: str) -> bool:
    """May this ISP put (new) customers in this group? The one rule every assignment path asks."""
    return db.scalar(select(func.count()).select_from(GroupAccess).where(GroupAccess.group_id == group_id, GroupAccess.reseller_id == reseller_id)) > 0


def access_ids(db: Session, group_id: str) -> set[str]:
    return set(db.scalars(select(GroupAccess.reseller_id).where(GroupAccess.group_id == group_id)).all())


def in_scope(db: Session, group: Group, scope: set[str] | None) -> bool:
    """Is the group visible to an administrator whose ISP scope is `scope` (None = everything)? Its home is in scope, or any ISP in scope may use it."""
    if scope is None or group.reseller_id in scope:
        return True
    return db.scalar(select(func.count()).select_from(GroupAccess).where(GroupAccess.group_id == group.id, GroupAccess.reseller_id.in_(scope))) > 0


def visible_group_ids(db: Session, scope: set[str] | None) -> set[str]:
    if scope is None:
        return set(db.scalars(select(Group.id)).all())
    if not scope:
        return set()
    home = set(db.scalars(select(Group.id).where(Group.reseller_id.in_(scope))).all())
    return home | set(db.scalars(select(GroupAccess.group_id).where(GroupAccess.reseller_id.in_(scope))).all())


def grant(db: Session, group_id: str, reseller_id: str, actor_id: str | None, origin: str = "owner") -> bool:
    if usable(db, group_id, reseller_id):
        return False
    db.add(GroupAccess(group_id=group_id, reseller_id=reseller_id, origin=origin, granted_by=actor_id, granted_at=utcnow()))
    db.flush()
    return True


def members_by_isp(db: Session, group_id: str) -> dict[str, int]:
    return {rid: int(n) for rid, n in db.execute(select(Customer.reseller_id, func.count()).where(Customer.group_id == group_id).group_by(Customer.reseller_id)).all()}


def isp_rows(db: Session) -> list[Reseller]:
    return list(db.scalars(select(Reseller).order_by(Reseller.name)).all())


def access_view(db: Session, group_id: str) -> dict:
    """Every ISP, whether it may use the group, and how many of ITS customers are in it (kept even when access is withdrawn)."""
    group = db.get(Group, group_id)
    if group is None:
        raise ValueError("group_missing")
    allowed = {row.reseller_id: row for row in db.scalars(select(GroupAccess).where(GroupAccess.group_id == group_id)).all()}
    counts = members_by_isp(db, group_id)
    isps = []
    for row in isp_rows(db):
        isps.append({"id": row.id, "name": row.name, "parent_id": row.parent_id, "owner_root": bool(row.owner_root), "status": row.status,
                     "allowed": row.id in allowed, "origin": allowed[row.id].origin if row.id in allowed else None,
                     "customers": counts.get(row.id, 0), "in_use_without_access": row.id not in allowed and counts.get(row.id, 0) > 0})
    home = db.get(Reseller, group.reseller_id)
    return {"group": {"id": group.id, "name": group.name, "reseller_id": group.reseller_id, "home_name": home.name if home else "", "catalog": bool(home and home.owner_root)},
            "members_total": sum(counts.values()), "authorized": sum(1 for item in isps if item["allowed"]), "isps": isps}


def set_access(db: Session, actor_id: str | None, group_id: str, reseller_ids: list[str]) -> dict:
    """Replace the set of ISPs that may use a group. Returns what changed and which withdrawn ISPs still have customers in it (they are kept)."""
    if db.get(Group, group_id) is None:
        raise ValueError("group_missing")
    wanted = set(reseller_ids)
    known = set(db.scalars(select(Reseller.id)).all())
    if not wanted <= known:
        raise ValueError("reseller_missing")
    have = access_ids(db, group_id)
    for rid in sorted(wanted - have):
        grant(db, group_id, rid, actor_id)
    removed = sorted(have - wanted)
    if removed:
        db.execute(delete(GroupAccess).where(GroupAccess.group_id == group_id, GroupAccess.reseller_id.in_(removed)))
    db.flush()
    counts = members_by_isp(db, group_id)
    names = {row.id: row.name for row in isp_rows(db)}
    return {"added": sorted(wanted - have), "removed": removed,
            "kept_customers": [{"id": rid, "name": names.get(rid, ""), "customers": counts[rid]} for rid in removed if counts.get(rid)]}


def reseller_groups_view(db: Session, reseller_id: str) -> dict:
    """The same mapping seen from one ISP: every group, whether this ISP may use it, and how many of its customers are in it."""
    isp = db.get(Reseller, reseller_id)
    if isp is None:
        raise ValueError("reseller_missing")
    allowed = set(db.scalars(select(GroupAccess.group_id).where(GroupAccess.reseller_id == reseller_id)).all())
    counts = {gid: int(n) for gid, n in db.execute(select(Customer.group_id, func.count()).where(Customer.reseller_id == reseller_id).group_by(Customer.group_id)).all()}
    homes = {row.id: row for row in isp_rows(db)}
    groups = []
    for row in db.scalars(select(Group).order_by(Group.name)).all():
        home = homes.get(row.reseller_id)
        groups.append({"id": row.id, "name": row.name, "catalog": bool(home and home.owner_root), "home_name": home.name if home else "", "allowed": row.id in allowed,
                       "customers": counts.get(row.id, 0), "in_use_without_access": row.id not in allowed and counts.get(row.id, 0) > 0})
    return {"isp": {"id": isp.id, "name": isp.name}, "allowed": len(allowed), "groups": groups}


def set_reseller_groups(db: Session, actor_id: str | None, reseller_id: str, group_ids: list[str]) -> dict:
    """Replace the set of groups one ISP may use. The same table as `set_access`; nothing else decides who may use a group."""
    if db.get(Reseller, reseller_id) is None:
        raise ValueError("reseller_missing")
    wanted = set(group_ids)
    if not wanted <= set(db.scalars(select(Group.id)).all()):
        raise ValueError("group_missing")
    have = set(db.scalars(select(GroupAccess.group_id).where(GroupAccess.reseller_id == reseller_id)).all())
    for gid in sorted(wanted - have):
        grant(db, gid, reseller_id, actor_id)
    removed = sorted(have - wanted)
    if removed:
        db.execute(delete(GroupAccess).where(GroupAccess.reseller_id == reseller_id, GroupAccess.group_id.in_(removed)))
    db.flush()
    counts = {gid: int(n) for gid, n in db.execute(select(Customer.group_id, func.count()).where(Customer.reseller_id == reseller_id).group_by(Customer.group_id)).all()}
    names = {row.id: row.name for row in db.scalars(select(Group)).all()}
    return {"added": sorted(wanted - have), "removed": removed,
            "kept_customers": [{"id": gid, "name": names.get(gid, ""), "customers": counts[gid]} for gid in removed if counts.get(gid)]}


def forget_group(db: Session, group_id: str) -> None:
    db.execute(delete(GroupAccess).where(GroupAccess.group_id == group_id))


def forget_reseller(db: Session, reseller_id: str) -> None:
    db.execute(delete(GroupAccess).where(GroupAccess.reseller_id == reseller_id))


# ---- folding ISP-scoped copies into one canonical group ----------------------------------------------------------------------------------

def fingerprint(db: Session, group: Group) -> str:
    """The effective definition of a group: every policy column plus its attributes, its ordered tunnels and its charge rules. Name and home excluded."""
    policy = {name: getattr(group, name) for name in POLICY_COLUMNS}
    attrs = sorted((a.name, a.value) for a in db.scalars(select(GroupAttribute).where(GroupAttribute.group_id == group.id)).all())
    egress = sorted((e.position, e.tunnel_id) for e in db.scalars(select(GroupEgress).where(GroupEgress.group_id == group.id)).all())
    rules = sorted((r.priority, r.bytes_per_unit) for r in db.scalars(select(ChargeRule).where(ChargeRule.group_id == group.id)).all())
    return hashlib.sha256(json.dumps([policy, attrs, egress, rules], sort_keys=True, default=str).encode()).hexdigest()


def _differences(db: Session, left: Group, right: Group) -> list[str]:
    out = [name for name in POLICY_COLUMNS if getattr(left, name) != getattr(right, name)]
    if sorted((a.name, a.value) for a in db.scalars(select(GroupAttribute).where(GroupAttribute.group_id == left.id)).all()) != \
            sorted((a.name, a.value) for a in db.scalars(select(GroupAttribute).where(GroupAttribute.group_id == right.id)).all()):
        out.append("attributes")
    if sorted((e.position, e.tunnel_id) for e in db.scalars(select(GroupEgress).where(GroupEgress.group_id == left.id)).all()) != \
            sorted((e.position, e.tunnel_id) for e in db.scalars(select(GroupEgress).where(GroupEgress.group_id == right.id)).all()):
        out.append("tunnels")
    if sorted((r.priority, r.bytes_per_unit) for r in db.scalars(select(ChargeRule).where(ChargeRule.group_id == left.id)).all()) != \
            sorted((r.priority, r.bytes_per_unit) for r in db.scalars(select(ChargeRule).where(ChargeRule.group_id == right.id)).all()):
        out.append("charge_rules")
    return out


def consolidation_plan(db: Session) -> dict:
    """Which ISP-scoped copies of one source group are the SAME group and can be folded into one. Authoritative key: the source IBSng group id (the
    import link), never the name. Copies with any difference in effective policy are NOT folded; each exception is listed with its reason."""
    links = {row.local_id: (row.batch_id, row.source_id) for row in db.scalars(select(ImportLink).where(ImportLink.local_table == "groups", ImportLink.source_table == "groups")).all()}
    root = owner_root(db)
    homes = {row.id: row for row in isp_rows(db)}
    counts = {gid: int(n) for gid, n in db.execute(select(Customer.group_id, func.count()).group_by(Customer.group_id)).all()}
    by_source: dict[tuple, list[Group]] = defaultdict(list)
    unlinked = []
    for group in db.scalars(select(Group).order_by(Group.created_at, Group.id)).all():
        link = links.get(group.id)
        if link is None:
            unlinked.append(group)
            continue
        by_source[(link[0], link[1].split("@")[0])].append(group)
    priced = {gid for (gid,) in db.execute(select(PriceRule.group_id).where(PriceRule.group_id.is_not(None))).all()}
    sets, exceptions, rehome = [], [], []
    for (batch_id, source), members in sorted(by_source.items(), key=lambda kv: kv[1][0].name):
        if len(members) < 2:
            only = members[0]
            if root is None or only.reseller_id != root.id:               # an imported group only one ISP used: still a catalog group, homed with the Owner
                taken = db.scalar(select(func.count()).select_from(Group).where(Group.reseller_id == (root.id if root else "-"), Group.name == only.name)) or 0
                entry = {"group_id": only.id, "name": only.name, "home": homes[only.reseller_id].name, "customers": counts.get(only.id, 0)}
                (exceptions if taken else rehome).append(entry if not taken else {**entry, "source_group_id": source, "problems": [{"group_id": only.id, "home": entry["home"], "differs_in": ["name_taken_at_owner"]}], "mergeable": False})
            continue
        ordered = sorted(members, key=lambda g: (g.reseller_id != (root.id if root else None), -counts.get(g.id, 0), g.created_at, g.id))
        canonical = ordered[0]
        rest = ordered[1:]
        problems = []
        for other in rest:
            diff = _differences(db, canonical, other)
            if diff:
                problems.append({"group_id": other.id, "home": homes[other.reseller_id].name, "differs_in": diff})
            if other.id in priced:
                problems.append({"group_id": other.id, "home": homes[other.reseller_id].name, "differs_in": ["price_rules"]})
        taken = db.scalar(select(func.count()).select_from(Group).where(Group.reseller_id == (root.id if root else "-"), Group.name == canonical.name, Group.id != canonical.id)) or 0
        if taken:
            problems.append({"group_id": canonical.id, "home": "Administrator", "differs_in": ["name_taken_at_owner"]})
        entry = {"source_group_id": source, "batch_id": batch_id, "name": canonical.name, "canonical_id": canonical.id,
                 "copies": [{"id": g.id, "home": homes[g.reseller_id].name, "customers": counts.get(g.id, 0), "canonical": g.id == canonical.id} for g in ordered],
                 "customers": sum(counts.get(g.id, 0) for g in ordered), "mergeable": not problems, "problems": problems}
        (sets if not problems else exceptions).append(entry)
    return {"groups_now": int(db.scalar(select(func.count()).select_from(Group)) or 0), "sets": sets, "exceptions": exceptions, "rehome": rehome,
            "groups_after": int(db.scalar(select(func.count()).select_from(Group)) or 0) - sum(len(s["copies"]) - 1 for s in sets),
            "folded_copies": sum(len(s["copies"]) - 1 for s in sets), "customers_affected": sum(s["customers"] for s in sets),
            "unlinked_groups": [{"id": g.id, "name": g.name} for g in unlinked]}


def _customer_state(db: Session) -> dict:
    """Per customer: a digest of EVERY column except the group, the digest of its group's definition, and its effective protocols."""
    from ng.business.services import effective_protocols, parse_protocols, reseller_protocols
    columns = [c.name for c in Customer.__table__.columns if c.name != "group_id"]
    cache: dict[str, str] = {}
    groups = {g.id: g for g in db.scalars(select(Group)).all()}
    state = {}
    db.info["reseller_protocols_cache"] = {}              # one ISP's service ceiling is worked out once, not once per customer
    for customer in db.scalars(select(Customer).order_by(Customer.id)).all():
        group = groups[customer.group_id]
        if group.id not in cache:
            cache[group.id] = fingerprint(db, group)
        own = hashlib.sha256(json.dumps([getattr(customer, name) for name in columns], default=str).encode()).hexdigest()
        legacy = parse_protocols(group.protocols) & reseller_protocols(db, group.reseller_id)       # the rule before the catalog: the group's own ISP's ceiling
        state[customer.id] = (own, cache[group.id], tuple(sorted(effective_protocols(db, customer, group))), group.session_cap, tuple(sorted(legacy)))
    db.info.pop("reseller_protocols_cache", None)
    return state


def consolidate(db: Session, actor_id: str | None) -> dict:
    """Fold every mergeable set into its canonical group and move single imported groups to the catalog, in the caller's transaction, and PROVE nothing a
    customer has changed: every customer row except its group id, its group definition, its effective protocols, and the protocols the old rule (group
    home ceiling) gave. Raises ConsolidationError otherwise (the caller rolls back). Idempotent: a second run finds nothing to do."""
    from sqlalchemy import update
    plan = consolidation_plan(db)
    customers_total = int(db.scalar(select(func.count()).select_from(Customer)) or 0)
    if not plan["sets"] and not plan["rehome"]:
        return {"folded": 0, "rehomed": 0, "groups_after": plan["groups_after"], "sets": [], "exceptions": plan["exceptions"], "verified": True, "customers": customers_total}
    before = _customer_state(db)
    root = ensure_owner_root(db)
    moved_total = 0
    for item in plan["sets"]:
        canonical = db.get(Group, item["canonical_id"])
        canon_fp = fingerprint(db, canonical)
        link_keys = {row.local_id: row.source_id for row in db.scalars(select(ImportLink).where(ImportLink.local_table == "groups", ImportLink.local_id.in_([c["id"] for c in item["copies"]]))).all()}
        for copy in item["copies"]:
            if copy["canonical"]:
                continue
            old = db.get(Group, copy["id"])
            for rid in access_ids(db, old.id):
                grant(db, canonical.id, rid, actor_id, "migration")
            for rid in db.scalars(select(Customer.reseller_id).where(Customer.group_id == old.id).distinct()).all():
                grant(db, canonical.id, rid, actor_id, "migration")                              # a customer's own ISP always keeps the right to its current group
            members = int(db.scalar(select(func.count()).select_from(Customer).where(Customer.group_id == old.id)) or 0)
            db.execute(update(Customer).where(Customer.group_id == old.id).values(group_id=canonical.id).execution_options(synchronize_session=False))
            db.execute(update(ImportLink).where(ImportLink.local_table == "groups", ImportLink.local_id == old.id).values(local_id=canonical.id).execution_options(synchronize_session=False))
            db.add(GroupMerge(old_group_id=old.id, canonical_group_id=canonical.id, old_reseller_id=old.reseller_id, old_name=old.name,
                              source_key=link_keys.get(old.id), fingerprint=canon_fp, customers_moved=members, merged_by=actor_id, merged_at=utcnow()))
            moved_total += members
            db.flush()
            for table in (GroupAccess, GroupAttribute, GroupEgress, ChargeRule):
                db.execute(delete(table).where(table.group_id == old.id))
            db.execute(delete(Group).where(Group.id == old.id))
            db.flush()
        canonical.reseller_id = root.id                                                           # the catalog is homed at the Owner's own row (who may EDIT it); use stays as granted
        db.flush()
    for item in plan["rehome"]:
        db.get(Group, item["group_id"]).reseller_id = root.id                                     # same group, same customers, same ISP access: only its home moves
    db.flush()
    db.expire_all()
    after = _customer_state(db)
    if set(before) != set(after):
        raise ConsolidationError("customers_changed")
    bad = [cid for cid in before if before[cid][:4] != after[cid][:4] or before[cid][4] != after[cid][2]]       # and today's effective set equals what the old rule gave
    if bad:
        raise ConsolidationError("customer_policy_changed:" + ",".join(bad[:5]))
    for item in plan["sets"]:
        if int(db.scalar(select(func.count()).select_from(Group).where(Group.id.in_([c["id"] for c in item["copies"]]))) or 0) != 1:
            raise ConsolidationError("copy_left_behind")
    return {"folded": plan["folded_copies"], "rehomed": len(plan["rehome"]), "groups_after": plan["groups_after"], "customers_moved": moved_total, "customers": len(after), "verified": True,
            "sets": [{"name": s["name"], "source_group_id": s["source_group_id"], "canonical_id": s["canonical_id"], "folded": len(s["copies"]) - 1, "customers": s["customers"]} for s in plan["sets"]],
            "rehomed_groups": [item["name"] for item in plan["rehome"]], "exceptions": plan["exceptions"]}
