"""Carry the access to customer configurations over to the administrators who already had it, ONCE.

Before the four `customers.config.*` permissions existed, the service popups followed the password rule: an administrator who could reveal saved passwords could open a
customer's configuration and take its WireGuard file. So that nobody loses what they had, every administrator who holds `customers.password.reveal` is granted
`customers.config.view` and `customers.config.download` explicitly. Nobody is granted share or revoke (new abilities the Owner gives by hand).

Marker-guarded in `schema_meta`, so an Owner who later removes one of them is never re-seeded by a restart; not part of the migration because the deploy gate rehearses
migrations and refuses rows in a table the old schema had (the same reason as `group_catalog.seed_access_once`).
"""
import uuid

from sqlalchemy import inspect, select, text

from ng.models import AdminGrant

SEEDED = "config_grants_seeded"
CARRIED = ("customers.config.view", "customers.config.download")


def seed_config_grants_once(engine) -> int:
    from ng.migrate import schema_write

    with schema_write(engine) as connection:
        present = inspect(connection)
        if not all(present.has_table(name) for name in ("schema_meta", "admin_grants")):
            return 0
        if connection.execute(text("SELECT 1 FROM schema_meta WHERE key = :key"), {"key": SEEDED}).first():
            return 0
        table = AdminGrant.__table__
        held: dict[str, set] = {}
        for admin_id, permission in connection.execute(select(table.c.admin_id, table.c.permission)).all():
            held.setdefault(admin_id, set()).add(permission)
        rows = [{"id": str(uuid.uuid4()), "admin_id": admin_id, "permission": name, "perm_value": ""}
                for admin_id, names in sorted(held.items()) if "customers.password.reveal" in names for name in CARRIED if name not in names]
        if rows:
            connection.execute(table.insert(), rows)
        connection.execute(text("INSERT INTO schema_meta (key, value) VALUES (:key, '1')"), {"key": SEEDED})
        return len(rows)
