"""Item 3 (Owner, 2026-12-14): AccountingPlus's Classic VPN customers (L2TP, SSTP, OpenVPN) as an IBSng revision 150 data file.

The file has the structure of the real IBSng backups AccountingPlus imports (a PostgreSQL plain-text dump with COPY blocks, the tables the importer reads):
`users` (user_id, isp_id, group_id, status, credits, creation_date), `normal_users` (user_id, normal_username, normal_password) and `user_attrs`
(abs_exp_date, rel_exp_date, first_login, multi_login, lock). It is restored into an IBSng database:
an ISP, group or customer keeps the IBSng id it was imported from (import links); one made in AccountingPlus gets a new id (item 3, v1.0.2) and
its ISP and group rows are written too. Only a customer whose password is not recoverable is listed as skipped.

Validation: the file reads back through AccountingPlus's own IBSng parser with the same customers (tests/test_ibsng_export.py). Restoring it into
a real IBSng has NOT been tried (no disposable IBSng exists); the operational IBSng stays read-only."""
from datetime import timezone

from sqlalchemy import select

from ng.business.services import effective_protocols
from ng.domain.credentials import read_password
from ng.models import Customer, CustomerCredential, Group, ImportLink, Reseller

CLASSIC = {"l2tp", "sstp", "openvpn"}
STATUS_PACKAGE = 0                      # IBSng users.status 0 = "package" (ng.imports.charges.SOURCE_STATUS)


def _value(value) -> str:
    if value is None:
        return "\\N"
    return str(value).replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def _copy(table: str, columns: list[str], rows: list[list]) -> str:
    body = "".join("\t".join(_value(v) for v in row) + "\n" for row in rows)
    return f"COPY public.{table} ({', '.join(columns)}) FROM stdin;\n{body}\\.\n\n"


def _unix(moment) -> int | None:
    if moment is None:
        return None
    return int((moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp())


def build(db, secrets, first_user_id: int = 1_000_000, first_isp_id: int = 900_000, first_group_id: int = 900_000, root_isp_id: int = 0) -> tuple[str, dict]:
    """(file text, report). Reads only; nothing in AccountingPlus or IBSng changes. Every Classic VPN customer is written: an ISP, group or customer
    that came from IBSng keeps its IBSng id; one made in AccountingPlus gets a new id from first_*_id upwards (never below an id already known), and
    its ISP and group rows are written too, parents first. The AccountingPlus root (Administrator) is IBSng's `Main` ISP (`root_isp_id`, normally 0)
    unless the import linked it."""
    links = {}
    for row in db.scalars(select(ImportLink).where(ImportLink.source_table.in_(("isp", "groups", "users")))).all():
        links[(row.source_table, row.local_id)] = row.source_id.split("@", 1)[0]
    resellers = {r.id: r for r in db.scalars(select(Reseller)).all()}
    root = next((r.id for r in resellers.values() if r.owner_root == 1), None)
    groups = {g.id: g for g in db.scalars(select(Group)).all()}

    def known(table):
        return {int(v) for (t, _local), v in links.items() if t == table and v.isdigit()}
    counter = {"users": max([first_user_id - 1, *known("users")]) + 1, "isp": max([first_isp_id - 1, *known("isp")]) + 1,
               "groups": max([first_group_id - 1, *known("groups")]) + 1}

    def fresh(table) -> str:
        counter[table] += 1
        return str(counter[table] - 1)
    isp_ids, group_ids, new_isps, new_groups, new_group_attrs = {}, {}, [], [], []

    def isp_of(reseller_id) -> str:
        if reseller_id not in isp_ids:
            linked = links.get(("isp", "owner" if reseller_id == root else reseller_id))
            if linked is not None or reseller_id == root or reseller_id not in resellers:
                isp_ids[reseller_id] = linked if linked is not None else str(root_isp_id)
            else:
                row = resellers[reseller_id]
                parent = isp_of(row.parent_id if row.parent_id in resellers else root)        # parents first
                isp_ids[reseller_id] = fresh("isp")
                new_isps.append([isp_ids[reseller_id], parent, row.name])
        return isp_ids[reseller_id]

    def group_of(group_id, customer_isp) -> str:
        linked = links.get(("groups", group_id))
        if linked is not None:
            return linked
        if group_id not in group_ids:
            group = groups[group_id]
            group_ids[group_id] = fresh("groups")
            new_groups.append([group_ids[group_id], group.name, isp_of(group.reseller_id) if group.reseller_id in resellers else customer_isp])
            for name, value in (("multi_login", group.session_cap), ("rel_exp_date", group.relative_seconds)):
                if value:
                    new_group_attrs.append([group_ids[group_id], name, str(value)])
        return group_ids[group_id]

    users, normal, attrs, skipped, new = [], [], [], [], 0
    for customer in db.scalars(select(Customer).order_by(Customer.created_at, Customer.username)).all():
        if customer.status in ("archived", "deleting"):
            continue
        if not effective_protocols(db, customer, groups.get(customer.group_id)) & CLASSIC:
            continue                                                        # only Classic VPN; a customer who also has Proxy/WireGuard/SSH is written for Classic only
        password = read_password(secrets, db.get(CustomerCredential, customer.id))
        if not password:
            skipped.append({"username": customer.username, "reason": "password_unavailable"})       # only an unrecoverable password keeps a customer out
            continue
        isp = isp_of(customer.reseller_id)
        group = group_of(customer.group_id, isp)
        user_id = links.get(("users", customer.id))
        if user_id is None:
            user_id, new = fresh("users"), new + 1
        created = customer.created_at
        users.append([user_id, isp, group, STATUS_PACKAGE, "0", created.strftime("%Y-%m-%d %H:%M:%S") if created else None])
        normal.append([user_id, customer.username, password])
        for name, value in (("abs_exp_date", _unix(customer.expires_at)), ("rel_exp_date", customer.relative_seconds),
                            ("first_login", _unix(customer.first_login_at)), ("multi_login", customer.session_cap_override),
                            ("lock", "AccountingPlus" if customer.status == "disabled" else None)):
            if value not in (None, "", 0):
                attrs.append([user_id, name, str(value)])
    text = ("-- AccountingPlus -> IBSng revision 150: Classic VPN customers (L2TP, SSTP, OpenVPN) with their ISPs and groups.\n"
            "-- Restore into the IBSng database after a backup of it. ISPs and groups made in AccountingPlus are created here with new ids\n"
            f"-- (from {first_isp_id} / {first_group_id}); the AccountingPlus root is IBSng's Main ISP (id {root_isp_id}) unless the import linked it.\n"
            "-- Only the columns below are written; IBSng's own defaults fill the rest.\n"
            + "".join(f"-- skipped: {item['username']} ({item['reason']})\n" for item in skipped)
            + "SET client_encoding = 'UTF8';\nBEGIN;\n\n"
            + (_copy("isp", ["isp_id", "isp_parent_id", "isp_name"], new_isps) if new_isps else "")
            + (_copy("groups", ["group_id", "group_name", "isp_id"], new_groups) if new_groups else "")
            + (_copy("group_attrs", ["group_id", "attr_name", "attr_value"], new_group_attrs) if new_group_attrs else "")
            + _copy("users", ["user_id", "isp_id", "group_id", "status", "credits", "creation_date"], users)
            + _copy("normal_users", ["user_id", "normal_username", "normal_password"], normal)
            + _copy("user_attrs", ["user_id", "attr_name", "attr_value"], attrs)
            + "COMMIT;\n")
    return text, {"customers": len(users), "skipped": skipped, "new_user_ids": new, "new_isps": len(new_isps), "new_groups": len(new_groups)}
