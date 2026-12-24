"""Fill verified IBSng creator links. Missing source columns stay empty.

The source administrator is joined only when its username equals exactly one
imported administrator. That is the identifier the importer stored. Customer
and group owner columns are filled only when the source table has them.
"""

import uuid

from sqlalchemy import inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from ng.models import Admin, ImportLink


def plan_ownership(source_engine, db: Session) -> dict:
    source_admins = _source_admins(source_engine)
    isp_links = {
        row.source_id: row.local_id
        for row in db.scalars(select(ImportLink).where(ImportLink.source_table == "isp")).all()
    }
    local_by_name: dict[str, list[Admin]] = {}
    for row in db.scalars(select(Admin)).all():
        local_by_name.setdefault(row.username, []).append(row)
    resolved: dict[str, Admin] = {}
    unresolved = []
    for source in source_admins:
        matches = [
            row for row in local_by_name.get(source["username"], [])
            if row.role != "owner" and row.username != "owner"
        ]
        if len(matches) != 1:
            unresolved.append({
                "kind": "admin", "source_id": source["id"], "username": source["username"],
                "reason": "admin_match", "matches": len(matches),
            })
            continue
        resolved[source["id"]] = matches[0]
    actions = []
    conflicts = []
    desired_parent: dict[str, str | None] = {}
    for source in source_admins:
        local = resolved.get(source["id"])
        if local is None:
            continue
        creator = source["creator_id"]
        if creator is None:
            desired_parent[local.id] = None
        elif creator not in resolved:
            unresolved.append({
                "kind": "admin_parent", "source_id": source["id"], "username": source["username"],
                "reason": "creator_missing", "creator_id": creator,
            })
        elif resolved[creator].id == local.id:
            conflicts.append({"kind": "admin_parent", "username": source["username"], "reason": "self_parent"})
        else:
            desired_parent[local.id] = resolved[creator].id
    for local_id, parent_id in list(desired_parent.items()):
        if parent_id and _cycle(local_id, parent_id, desired_parent):
            conflicts.append({"kind": "admin_parent", "id": local_id, "reason": "cycle"})
            desired_parent.pop(local_id)
    for source in source_admins:
        local = resolved.get(source["id"])
        if local is None or local.id not in desired_parent:
            continue
        parent_id = desired_parent[local.id]
        if local.parent_admin_id not in {None, parent_id}:
            conflicts.append({
                "kind": "admin_parent", "username": local.username, "reason": "parent_differs",
            })
        elif local.parent_admin_id != parent_id:
            actions.append({"kind": "parent", "id": local.id, "parent_id": parent_id, "username": local.username})
        isp_id = source["isp_id"]
        if isp_id is None:
            continue
        home = isp_links.get(str(isp_id))
        if home is None:
            unresolved.append({
                "kind": "admin_home", "username": local.username, "reason": "isp_link", "source_isp_id": str(isp_id),
            })
        elif local.home_reseller_id not in {None, home}:
            conflicts.append({"kind": "admin_home", "username": local.username, "reason": "home_differs"})
        elif local.home_reseller_id != home:
            actions.append({"kind": "home", "id": local.id, "home_reseller_id": home, "username": local.username})
    link_actions, link_conflicts = _link_actions(db, resolved)
    actions.extend(link_actions)
    conflicts.extend(link_conflicts)
    customers = _missing_owner(source_engine, "users", "user")
    groups = _missing_owner(source_engine, "groups", "group")
    return {
        "actions": actions,
        "conflicts": conflicts,
        "unresolved": unresolved,
        "customers": customers,
        "groups": groups,
        "admins_resolved": len(resolved),
        "admins_source": len(source_admins),
    }


def apply_ownership(source_engine, sessions: sessionmaker) -> dict:
    with sessions() as db:
        report = plan_ownership(source_engine, db)
        parents = 0
        homes = 0
        links = 0
        for action in report["actions"]:
            if action["kind"] == "parent":
                admin = db.get(Admin, action["id"])
                if admin is None or admin.role == "owner" or admin.status == "active":
                    report["conflicts"].append({"kind": "admin_parent", "username": action["username"], "reason": "refused"})
                    continue
                admin.parent_admin_id = action["parent_id"]
                parents += 1
            elif action["kind"] == "home":
                admin = db.get(Admin, action["id"])
                if admin is None or admin.role == "owner" or admin.status == "active":
                    report["conflicts"].append({"kind": "admin_home", "username": action["username"], "reason": "refused"})
                    continue
                admin.home_reseller_id = action["home_reseller_id"]
                homes += 1
            elif action["kind"] == "link":
                db.add(ImportLink(
                    id=uuid.uuid4().hex, batch_id=action["batch_id"], source_table="admin",
                    source_id=action["source_id"], local_table="admins", local_id=action["id"],
                ))
                links += 1
        db.commit()
    report["applied"] = {"parents": parents, "homes": homes, "links": links}
    return report


def _source_admins(engine) -> list[dict]:
    statement = text("""
        SELECT admin_id, admin_username, admin_creator_id, admin_isp_id
        FROM admin ORDER BY admin_id
    """)
    rows = []
    with engine.connect() as connection:
        for admin_id, username, creator_id, isp_id in connection.execute(statement):
            rows.append({
                "id": str(admin_id),
                "username": str(username or ""),
                "creator_id": None if creator_id is None else str(creator_id),
                "isp_id": None if isp_id is None else int(isp_id),
            })
    return rows


def _link_actions(db: Session, resolved: dict[str, Admin]) -> tuple[list[dict], list[dict]]:
    existing = {
        row.source_id: row
        for row in db.scalars(select(ImportLink).where(ImportLink.source_table == "admin")).all()
    }
    batch_id = db.scalar(select(ImportLink.batch_id).where(ImportLink.source_table == "isp").limit(1))
    actions = []
    conflicts = []
    if batch_id is None:
        return actions, [{"kind": "admin_link", "reason": "batch_missing"}]
    for source_id, local in resolved.items():
        found = existing.get(source_id)
        if found is None:
            actions.append({
                "kind": "link", "id": local.id, "source_id": source_id, "batch_id": batch_id,
                "username": local.username,
            })
        elif found.local_id != local.id:
            conflicts.append({"kind": "admin_link", "username": local.username, "reason": "link_differs"})
    return actions, conflicts


def _cycle(local_id: str, parent_id: str, desired: dict[str, str | None]) -> bool:
    seen = {local_id}
    current = parent_id
    while current:
        if current in seen:
            return True
        seen.add(current)
        current = desired.get(current)
    return False


def _missing_owner(engine, table: str, kind: str) -> dict:
    with engine.connect() as connection:
        columns = {column["name"] for column in inspect(connection).get_columns(table)}
        total = int(connection.execute(text(f"SELECT count(*) FROM {table}")).scalar() or 0)
    owner_column = next((name for name in ("owner_id", "creator_id", "admin_id") if name in columns), "")
    return {"table": table, "kind": kind, "total": total, "owner_column": owner_column, "recovered": 0, "unresolved": total}
