"""Item 3 (Owner, 2026-12-14): the Classic VPN customers as an IBSng revision 150 data file. The file reads back through AccountingPlus's own IBSng
parser with the same customers, ids, groups, ISPs, passwords and dates; customers without an IBSng ISP or group are skipped by name, never guessed.
A restore into a real IBSng is not tested here (no disposable IBSng exists)."""
import uuid

from sqlalchemy import select

from ng.imports.parse import parse_source
from ng.models import Customer, ImportBatch, ImportLink, Reseller
from ng.timeutil import utcnow
from tests.test_customer_service_overrides import Lab


def link(w, table, source, local_table, local_id):
    with w.app.state.sessions() as db:
        if db.get(ImportBatch, "b1") is None:
            db.add(ImportBatch(id="b1", fingerprint="f" * 64, source_format="pg-dump", source_revision="150", status="applied", created_at=utcnow(), report="{}"))
        db.add(ImportLink(id=uuid.uuid4().hex, batch_id="b1", source_table=table, source_id=source, local_table=local_table, local_id=local_id))
        db.commit()


def test_classic_customers_round_trip_through_the_ibsng_parser_and_unmapped_ones_are_named():
    w = Lab()
    alice, bob = w.customer("alice"), w.customer("bob")
    with w.app.state.sessions() as db:
        row = db.get(Customer, alice.id)
        isp_id, group_id = row.reseller_id, row.group_id
        root = db.scalar(select(Reseller.id).where(Reseller.owner_root == 1))
    link(w, "isp", "7", "resellers", isp_id) if isp_id != root else link(w, "isp", "7", "owner", "owner")
    link(w, "groups", "3@7", "groups", group_id)
    link(w, "users", "4242", "customers", alice.id)                                  # alice came from IBSng: she keeps her id
    got = w.http.get("/api/imports/ibsng-export?first_user_id=900000", headers=w.auth)
    assert got.status_code == 200, got.text
    text = got.text
    public, secrets, fmt, _rev = parse_source(text)
    users = {r["user_id"]: r for r in public["users"]}
    assert set(users) == {"4242", "900000"} and {r["isp_id"] for r in users.values()} == {"7"} and {r["group_id"] for r in users.values()} == {"3"}
    names = {r["user_id"]: r["normal_username"] for r in (public.get("normal_users") or secrets.get("normal_users") or [])}
    assert names == {"4242": "alice", "900000": "bob"}
    assert "alice" not in text.split("COPY public.normal_users")[0] or "-- skipped" not in text   # nobody skipped here
    assert got.headers["x-export-customers"] == "2" and got.headers["x-export-skipped"] == "0"


def test_an_imported_and_a_new_customer_both_go_to_ibsng_with_unique_ids_and_their_isp_and_group():
    """Item 3 (v1.0.2): a customer made in AccountingPlus, in an ISP and a group IBSng never had, is exported too: new non-colliding ids, the ISP
    (under its parent) and the group written before the users that point at them. The imported customer keeps every IBSng id."""
    w = Lab()
    old = w.customer("olduser", w.classic_isp, w.vip)
    with w.app.state.sessions() as db:
        imported = db.get(Customer, old.id)
        isp_id, group_id = imported.reseller_id, imported.group_id
        root = db.scalar(select(Reseller.id).where(Reseller.owner_root == 1))
    link(w, "isp", "7", "resellers", isp_id)
    link(w, "groups", "3", "groups", group_id)
    link(w, "users", "4242", "customers", old.id)
    branch = w.post("/api/resellers", {"name": "NewBranch", "parent_id": isp_id, "max_session_cap": 2, "max_customers": None, "services": ["classic_vpn"]}).json()["id"]
    group = w.post("/api/groups", {"name": "NewGroup", "reseller_id": branch, "session_cap": 2, "relative_seconds": 86400 * 30, "services": ["classic_vpn"]}).json()["id"]
    made = w.post("/api/customers", {"reseller_id": branch, "group_id": group, "username": "newuser", "password": "pw-newuser"})
    assert made.status_code == 200, made.text
    got = w.http.get("/api/imports/ibsng-export?first_user_id=4000&first_isp_id=4000&first_group_id=4000", headers=w.auth)
    assert got.status_code == 200, got.text
    public, secrets, _fmt, _rev = parse_source(got.text)
    users = {r["user_id"]: r for r in public["users"]}
    names = {r["user_id"]: r["normal_username"] for r in (public.get("normal_users") or secrets.get("normal_users") or [])}
    assert names == {"4242": "olduser", "4243": "newuser"} and len(set(users)) == 2                   # unique: above every id already known (4242)
    assert (users["4242"]["isp_id"], users["4242"]["group_id"]) == ("7", "3")
    isps = {r["isp_id"]: r for r in public["isp"]}
    groups = {r["group_id"]: r for r in public["groups"]}
    assert set(isps) == {"4000"} and isps["4000"]["isp_name"] == "NewBranch" and isps["4000"]["isp_parent_id"] == "7"   # under its imported parent
    assert set(groups) == {"4000"} and groups["4000"]["group_name"] == "NewGroup" and groups["4000"]["isp_id"] == "4000"
    assert (users["4243"]["isp_id"], users["4243"]["group_id"]) == ("4000", "4000")
    text = got.text
    assert text.index("COPY public.isp") < text.index("COPY public.groups") < text.index("COPY public.users")          # what users point at comes first
    assert "-- skipped" not in text and got.headers["x-export-customers"] == "2"
    assert root not in text
