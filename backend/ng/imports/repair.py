"""Repair credentials and admin scope from an isolated restored IBSng database.

The source engine is read-only. Customer status is not changed. Password values
are hashed or stored in the secret store and are not returned.
"""

import uuid

from sqlalchemy import select, text
from sqlalchemy.orm import sessionmaker

from ng.domain.credentials import remember_password
from ng.imports.parse import classify_password
from ng.models import Admin, AdminGrant, Customer, GroupAttribute, ImportLink
from ng.security.passwords import hash_password, nt_password_hash


def repair_from_source(source_engine, sessions: sessionmaker, secret_store) -> dict:
    passwords = _password_rows(source_engine)
    admins = _admin_rows(source_engine)
    attributes = _group_attributes(source_engine)
    counts = {
        "customers_rehashed": 0,
        "customers_unavailable": 0,
        "customers_unlinked": 0,
        "admins_rehashed": 0,
        "admins_unavailable": 0,
        "admin_permissions": 0,
        "group_attributes": 0,
    }
    with sessions() as db:
        links = {
            row.source_id: row.local_id
            for row in db.scalars(select(ImportLink).where(ImportLink.source_table == "users")).all()
        }
        group_links = {
            row.source_id: row.local_id
            for row in db.scalars(select(ImportLink).where(ImportLink.source_table == "groups")).all()
        }
        isp_links = {
            row.source_id: row.local_id
            for row in db.scalars(select(ImportLink).where(ImportLink.source_table == "isp")).all()
        }
        for source_id, username, kind, value in passwords:
            local_id = links.get(str(source_id))
            if local_id is None:
                counts["customers_unlinked"] += 1
                continue
            customer = db.get(Customer, local_id)
            if customer is None:
                counts["customers_unlinked"] += 1
                continue
            if kind == "plaintext" and value:
                customer.password_hash = hash_password(value)
                customer.nt_hash_ref = secret_store.put(nt_password_hash(value))
                remember_password(db, secret_store, customer.id, value)
                counts["customers_rehashed"] += 1
            elif kind == "ntlm" and value and len(value) == 32:
                customer.password_hash = "ibsng-reset-required"
                customer.nt_hash_ref = secret_store.put(bytes.fromhex(value))
                remember_password(db, secret_store, customer.id, None)
                counts["customers_unavailable"] += 1
            else:
                remember_password(db, secret_store, customer.id, None)
                counts["customers_unavailable"] += 1
        for admin in admins:
            if admin["username"] == "owner":
                continue
            row = db.scalar(select(Admin).where(Admin.username == admin["username"]))
            if row is None:
                continue
            isp_id = admin["isp_id"]
            row.home_reseller_id = isp_links.get("" if isp_id is None else str(isp_id))
            if admin["kind"] == "plaintext" and admin["password"]:
                row.password_hash = hash_password(admin["password"])
                counts["admins_rehashed"] += 1
            else:
                counts["admins_unavailable"] += 1
            for name, value in admin["perms"]:
                exists = db.scalar(select(AdminGrant).where(
                    AdminGrant.admin_id == row.id, AdminGrant.permission == name[:64]))
                if exists is None:
                    db.add(AdminGrant(
                        id=str(uuid.uuid4()), admin_id=row.id, permission=name[:64], perm_value=value[:2000],
                    ))
                    counts["admin_permissions"] += 1
        for source_id, name, value in attributes:
            group_id = group_links.get(str(source_id))
            if group_id is None or not name:
                continue
            exists = db.scalar(select(GroupAttribute).where(
                GroupAttribute.group_id == group_id, GroupAttribute.name == name[:64]))
            if exists is None:
                db.add(GroupAttribute(id=str(uuid.uuid4()), group_id=group_id, name=name[:64], value=value[:2000]))
                counts["group_attributes"] += 1
        db.commit()
    return counts


def _password_rows(engine) -> list[tuple]:
    statement = text("SELECT user_id, normal_username, normal_password FROM normal_users")
    rows = []
    with engine.connect() as connection:
        for row in connection.execute(statement):
            value = row[2] if row[2] is not None else ""
            rows.append((row[0], row[1], classify_password(value), value if classify_password(value) == "plaintext" else ""))
    return rows


def _admin_rows(engine) -> list[dict]:
    with engine.connect() as connection:
        admins = connection.execute(text(
            "SELECT admin_id, admin_username, admin_password, admin_isp_id FROM admin"
        )).all()
        perms = connection.execute(text("SELECT admin_id, perm_name, perm_value FROM admin_perms")).all()
    by_admin: dict[str, list[tuple[str, str]]] = {}
    for admin_id, name, value in perms:
        by_admin.setdefault(str(admin_id), []).append((str(name or ""), str(value or "")))
    rows = []
    for admin_id, username, password, isp_id in admins:
        value = password or ""
        kind = classify_password(value)
        rows.append({
            "username": str(username or ""),
            "isp_id": isp_id,
            "kind": kind,
            "password": value if kind == "plaintext" else "",
            "perms": by_admin.get(str(admin_id), []),
        })
    return rows


def _group_attributes(engine) -> list[tuple]:
    with engine.connect() as connection:
        return list(connection.execute(text(
            "SELECT group_id, attr_name, attr_value FROM group_attrs"
        )).all())
