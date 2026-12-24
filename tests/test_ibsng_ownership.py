"""Recovered IBSng creator links stay empty when the source has no owner column."""
import uuid

from sqlalchemy import func, select, text

from ng.db import create_schema, make_engine, make_sessions
from ng.imports.ownership import apply_ownership, plan_ownership
from ng.models import Admin, ImportBatch, ImportLink
from ng.security.passwords import hash_password


def _engines():
    source = make_engine("sqlite://")
    target = make_engine("sqlite://")
    with source.begin() as connection:
        connection.execute(text("""
            CREATE TABLE admin (
                admin_id INTEGER PRIMARY KEY,
                admin_username TEXT,
                admin_creator_id INTEGER,
                admin_isp_id INTEGER
            )
        """))
        connection.execute(text("""
            CREATE TABLE users (user_id INTEGER PRIMARY KEY, isp_id INTEGER, group_id INTEGER)
        """))
        connection.execute(text("""
            CREATE TABLE groups (group_id INTEGER PRIMARY KEY, group_name TEXT, isp_id INTEGER)
        """))
        connection.execute(text("INSERT INTO admin VALUES (0, 'system', NULL, 0)"))
        connection.execute(text("INSERT INTO admin VALUES (3, 'Ramin', 0, 0)"))
        connection.execute(text("INSERT INTO admin VALUES (13, 'ACC', 3, 0)"))
        connection.execute(text("INSERT INTO users VALUES (1, 0, 1), (2, 1, 2)"))
        connection.execute(text("INSERT INTO groups VALUES (1, '1M-1U', 2)"))
    create_schema(target)
    sessions = make_sessions(target)
    with sessions() as db:
        owner = Admin(
            id=str(uuid.uuid4()), username="owner", password_hash=hash_password("owner-password"),
            role="owner", status="active",
        )
        main = str(uuid.uuid4())
        system = Admin(
            id=str(uuid.uuid4()), username="system", password_hash=hash_password("1"),
            role="operator", status="disabled",
        )
        ramin = Admin(
            id=str(uuid.uuid4()), username="Ramin", password_hash=hash_password("1"),
            role="operator", status="disabled",
        )
        acc = Admin(
            id=str(uuid.uuid4()), username="ACC", password_hash=hash_password("1"),
            role="operator", status="disabled",
        )
        db.add_all([owner, system, ramin, acc])
        batch = ImportBatch(
            id=uuid.uuid4().hex, fingerprint=uuid.uuid4().hex, source_format="test",
            source_revision="150", status="applied", report="{}",
        )
        db.add(batch)
        db.add(ImportLink(
            id=uuid.uuid4().hex, batch_id=batch.id, source_table="isp", source_id="0",
            local_table="resellers", local_id=main,
        ))
        db.commit()
        ids = {"owner": owner.id, "system": system.id, "Ramin": ramin.id, "ACC": acc.id, "main": main}
    return source, sessions, ids


def test_backfill_recovers_parents_and_isp_zero_and_is_idempotent():
    source, sessions, ids = _engines()
    with sessions() as db:
        planned = plan_ownership(source, db)
    assert planned["customers"]["recovered"] == 0
    assert planned["customers"]["unresolved"] == 2
    assert planned["customers"]["owner_column"] == ""
    assert planned["groups"]["unresolved"] == 1
    assert planned["conflicts"] == []
    first = apply_ownership(source, sessions)
    assert first["applied"] == {"parents": 2, "homes": 3, "links": 3}
    with sessions() as db:
        system = db.get(Admin, ids["system"])
        ramin = db.get(Admin, ids["Ramin"])
        acc = db.get(Admin, ids["ACC"])
        owner = db.get(Admin, ids["owner"])
        assert system.parent_admin_id is None and system.home_reseller_id == ids["main"]
        assert ramin.parent_admin_id == system.id and ramin.home_reseller_id == ids["main"]
        assert acc.parent_admin_id == ramin.id and acc.status == "disabled"
        assert owner.parent_admin_id is None and owner.role == "owner" and owner.status == "active"
        links = db.scalar(select(func.count()).select_from(ImportLink).where(ImportLink.source_table == "admin"))
        assert links == 3
    second = apply_ownership(source, sessions)
    assert second["applied"] == {"parents": 0, "homes": 0, "links": 0}


def test_a_different_parent_is_not_overwritten():
    source, sessions, ids = _engines()
    with sessions() as db:
        acc = db.get(Admin, ids["ACC"])
        acc.parent_admin_id = ids["system"]
        db.commit()
    report = apply_ownership(source, sessions)
    assert any(item["reason"] == "parent_differs" for item in report["conflicts"])
    with sessions() as db:
        assert db.get(Admin, ids["ACC"]).parent_admin_id == ids["system"]
