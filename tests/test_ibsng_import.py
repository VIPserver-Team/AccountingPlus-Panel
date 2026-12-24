"""Synthetic IBSng backups. These tests do not contact IBSng or import a production dump."""
import json

from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.models import Customer, Group, ImportArchive, QuotaBucket, Reseller
from ng.security.passwords import verify_password

PLAINTEXT = "correct-horse"
RADIUS_SECRET = "radius-shared-secret-not-for-import"
NTLM = "0123456789abcdef0123456789abcdef"


def source():
    return json.dumps({
        "format": "ibsng-json",
        "revision": "150",
        "tables": {
            "isp": [
                {"isp_id": 1, "isp_name": "root-isp", "isp_locked": False, "isp_deposit": "25.00",
                 "isp_max_online_users_limit": -1, "isp_max_registered_users_limit": -1},
                {"isp_id": 2, "isp_parent_id": 1, "isp_name": "child-isp", "isp_locked": True,
                 "isp_deposit": "0.00", "isp_max_online_users_limit": 4},
            ],
            "groups": [
                {"group_id": 7, "group_name": "standard", "isp_id": 1, "status": "ACTIVE"},
            ],
            "group_attrs": [
                {"group_id": 7, "attr_name": "multi_login", "attr_value": "2"},
                {"group_id": 7, "attr_name": "traffic_periodic_accounting_monthly_limit", "attr_value": "1000"},
                {"group_id": 7, "attr_name": "idle_timeout", "attr_value": "600"},
            ],
            "users": [
                {"user_id": 10, "isp_id": 1, "group_id": 7, "credit": "15.50", "creation_date": "2020-01-02 03:04:05"},
                {"user_id": 11, "isp_id": 1, "group_id": 7, "credit": "0", "creation_date": "2020-01-02 03:04:05"},
                {"user_id": 12, "isp_id": 1, "group_id": 7, "credit": "0", "creation_date": "2020-01-02 03:04:05"},
                {"user_id": 13, "isp_id": 1, "group_id": 7, "credit": "0", "creation_date": "2020-01-02 03:04:05"},
                {"user_id": 14, "isp_id": 1, "group_id": 7, "credit": "0", "creation_date": "2020-01-02 03:04:05"},
            ],
            "normal_users": [
                {"user_id": 10, "normal_username": "plain.user", "normal_password": PLAINTEXT},
                {"user_id": 11, "normal_username": "md5.user", "normal_password": "$1$abcdefgh$not-a-real-hash"},
                {"user_id": 12, "normal_username": "ntlm.user", "normal_password": NTLM},
                {"user_id": 13, "normal_username": "short", "normal_password": "tiny"},
                {"user_id": 14, "normal_username": "bad name", "normal_password": PLAINTEXT},
            ],
            "user_attrs": [
                {"user_id": 10, "attr_name": "abs_exp_date", "attr_value": "1893456000"},
                {"user_id": 10, "attr_name": "traffic_periodic_accounting_monthly_limit", "attr_value": "4096"},
                {"user_id": 10, "attr_name": "traffic_periodic_accounting_monthly_usage", "attr_value": "100,40"},
            ],
            "ras": [
                {"ras_id": 3, "ras_description": "edge", "ras_ip": "198.51.100.10", "radius_secret": RADIUS_SECRET, "active": True},
            ],
            "connection_log": [
                {"connection_log_id": 1, "user_id": 10, "credit_used": "1.00", "login_time": "2020-02-01 00:00:00",
                 "logout_time": "2020-02-01 01:00:00", "successful": "t", "service": 1, "ras_id": 3},
                {"connection_log_id": 2, "user_id": 10, "login_time": "2020-02-02 00:00:00", "logout_time": None, "ras_id": 3},
            ],
            "connection_log_details": [
                {"connection_log_id": 1, "name": "bytes_in", "value": "30"},
                {"connection_log_id": 1, "name": "bytes_out", "value": "70"},
            ],
            "user_audit_log": [
                {"user_audit_log": 1, "object_id": 10, "attr_name": "group", "old_value": "a", "new_value": "b",
                 "change_time": "2020-03-01 00:00:00"},
                {"user_audit_log": 2, "object_id": 10, "attr_name": "normal_password", "old_value": "hidden",
                 "new_value": "hidden", "change_time": "2020-03-01 00:00:00"},
            ],
            "admin": [
                {"admin_id": 1, "admin_username": "owner", "admin_password": "$1$abcdefgh$admin", "admin_isp_id": 1},
                {"admin_id": 2, "admin_username": "desk", "admin_password": "1$1bcrypt-looking", "admin_isp_id": 1},
            ],
            "admin_perms": [
                {"admin_id": 2, "perm_name": "ADD NEW USER", "perm_value": "1"},
            ],
            "voip_users": [{"user_id": 10, "voip_username": "sip-user"}],
        },
    })


def approve(http, auth, batch, accept=True):
    """The Owner's path: rehearse the exact options on a disposable database, then apply with the approval phrase."""
    dry = http.post(f"/api/imports/{batch}/dry-run", headers=auth, json={})
    assert dry.status_code == 200, dry.text
    return http.post(f"/api/imports/{batch}/apply", headers=auth, json={"confirm": True, "approval": "import-customers", "accept_skips": accept})


def client():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    return http, {"Authorization": "Bearer " + token}, app


def test_import_previews_dry_run_and_requires_owner_approval():
    http, auth, app = client()
    before = http.app.state.imports._customer_count()
    uploaded = http.post("/api/imports", headers=auth, json={"source": source()})
    assert uploaded.status_code == 200
    body = uploaded.json()
    assert body["format"] == "ibsng-json"
    assert body["report"]["counts"]["customers"] == 5
    assert body["report"]["counts"]["isps"] == 2
    assert body["report"]["preview"]["groups"] == ["standard"]
    assert body["report"]["password_classes"]["plaintext"] == 3
    assert PLAINTEXT not in uploaded.text
    assert RADIUS_SECRET not in uploaded.text
    assert NTLM not in uploaded.text
    dry = http.post("/api/imports/" + body["id"] + "/dry-run", headers=auth, json={})
    assert dry.status_code == 200
    assert dry.json()["active_customers_unchanged"] is True
    assert dry.json()["disposable"] is True
    assert http.app.state.imports._customer_count() == before
    refused = http.post("/api/imports/" + body["id"] + "/apply", headers=auth, json={"confirm": True, "approval": "no"})
    assert refused.status_code == 400
    skipped = http.post("/api/imports/" + body["id"] + "/apply", headers=auth, json={"confirm": True, "approval": "import-customers"})
    assert skipped.status_code == 400 and skipped.json()["detail"] == "import_skips_unacknowledged"      # one customer cannot be imported: the Owner must say so
    applied = http.post("/api/imports/" + body["id"] + "/apply", headers=auth, json={
        "confirm": True, "approval": "import-customers", "accept_skips": True,
    })
    assert applied.status_code == 200, applied.text
    created = applied.json()["created"]
    assert created["customers"] == 4
    assert created["sessions"] == 1
    assert created["admins"] == 1
    assert applied.json()["credit_imported"] is False
    assert RADIUS_SECRET not in applied.text
    again = http.post("/api/imports", headers=auth, json={"source": source()})
    assert again.json()["id"] == body["id"]
    duplicate = http.post("/api/imports/" + body["id"] + "/apply", headers=auth, json={
        "confirm": True, "approval": "import-customers",
    })
    assert duplicate.status_code == 400
    with app.state.sessions() as db:
        plain = db.scalar(select(Customer).where(Customer.username == "plain.user"))
        hashed = db.scalar(select(Customer).where(Customer.username == "md5.user"))
        ntlm = db.scalar(select(Customer).where(Customer.username == "ntlm.user"))
        short = db.scalar(select(Customer).where(Customer.username == "short"))
        child = db.scalar(select(Reseller).where(Reseller.name == "child-isp"))
        archive = db.scalars(select(ImportArchive)).all()
        assert plain.status == "active" and plain.source_locked == 0          # Owner policy: enabled; expiry and usage are the file's
        assert verify_password(plain.password_hash, PLAINTEXT)
        assert plain.credit_units == 0 and plain.quota_mode is None and plain.traffic_quota_bytes is None
        assert plain.monthly_override_bytes == 4096
        assert plain.bytes_in == 100 and plain.bytes_out == 40
        pack = db.get(Group, plain.group_id)
        assert pack.monthly_bytes == 1000 and pack.traffic_quota_bytes is None and pack.renewal_bytes is None
        bucket = db.scalar(select(QuotaBucket).where(QuotaBucket.customer_id == plain.id, QuotaBucket.period == "monthly"))
        assert bucket.used == 140
        assert hashed.credit_units == 0 and hashed.status == "active"
        assert verify_password(hashed.password_hash, "whatever-password") is False
        assert app.state.imports.secrets.get(hashed.nt_hash_ref) != b"\x00" * 16          # no guessable NT hash: an enabled account without a credential cannot authenticate
        assert ntlm.status == "active" and ntlm.password_hash == "ibsng-reset-required"
        assert app.state.imports.secrets.get(ntlm.nt_hash_ref) == bytes.fromhex(NTLM)
        assert short.status == "active"
        assert verify_password(short.password_hash, "tiny")
        assert child.wallet_units == 0 and child.status == "disabled"     # a real reseller with no customers is kept (locked in the source, so disabled here)
        assert all(RADIUS_SECRET not in row.payload for row in archive)
        payloads = [json.loads(row.payload) for row in archive]
        assert any(item.get("credit") == "15.50" for item in payloads)
        assert any(item.get("deposit") == "25.00" for item in payloads)
    stored = b"".join(app.state.imports.secrets.get(name) for name in app.state.imports.secrets.names())
    assert RADIUS_SECRET.encode() not in stored
    from ng.models import CustomerCredential
    with app.state.sessions() as db:
        plain = db.scalar(select(Customer).where(Customer.username == "plain.user"))
        credential = db.get(CustomerCredential, plain.id)
    assert app.state.imports.secrets.get(credential.secret_ref).decode() == PLAINTEXT


def test_copy_format_and_duplicate_source_id():
    http, auth, app = client()
    raw = "\n".join([
        "COPY public.isp (isp_id, isp_name, isp_parent_id, isp_deposit) FROM stdin;",
        "1\troot-isp\t\\N\t0.00",
        "\\.",
        "COPY public.groups (group_id, group_name, isp_id) FROM stdin;",
        "7\tstandard\t1",
        "\\.",
        "COPY public.users (user_id, isp_id, group_id, credit) FROM stdin;",
        "10\t1\t7\t0",
        "\\.",
        "COPY public.normal_users (user_id, normal_username, normal_password) FROM stdin;",
        "10\tcopy.user\t" + PLAINTEXT,
        "\\.",
        "COPY public.ras (ras_id, ras_description, ras_ip, radius_secret) FROM stdin;",
        "3\tcopy-edge\t198.51.100.20\t" + RADIUS_SECRET,
        "\\.",
    ])
    uploaded = http.post("/api/imports", headers=auth, json={"source": raw})
    assert uploaded.status_code == 200
    assert uploaded.json()["format"] == "ibsng-copy"
    assert RADIUS_SECRET not in uploaded.text
    applied = approve(http, auth, uploaded.json()["id"])
    assert applied.status_code == 200 and applied.json()["created"]["customers"] == 1
    second_raw = raw.replace("198.51.100.20", "198.51.100.21").replace("copy-edge", "copy-edge-2")
    second = http.post("/api/imports", headers=auth, json={"source": second_raw})
    assert second.status_code == 200 and second.json()["id"] != uploaded.json()["id"]
    replay = approve(http, auth, second.json()["id"])
    assert replay.status_code == 200
    assert replay.json()["created"]["customers"] == 0
    assert any(item["kind"] == "duplicate_source" for item in replay.json()["conflicts"])
    with app.state.sessions() as db:
        assert db.scalar(select(Customer).where(Customer.username == "copy.user")) is not None


def test_restored_rows_map_charge_limits_and_keep_short_passwords():
    from ng.imports.pg_source import build_public
    public, secrets, policy = build_public({
        "isp": [{"isp_id": 1, "isp_name": "root", "isp_deposit": "4.00", "isp_locked": False}],
        "groups": [{"group_id": 1, "group_name": "pack", "isp_id": 1}, {"group_id": 2, "group_name": "open", "isp_id": 1}],
        "group_attrs": [
            {"group_id": 1, "attr_name": "charge", "attr_value": "3"},
            {"group_id": 1, "attr_name": "rel_exp_date", "attr_value": "2592000"},
            {"group_id": 2, "attr_name": "charge", "attr_value": "1"},
        ],
        "charges": [{"charge_id": 3, "attr_value": "2147483648"}, {"charge_id": 1, "attr_value": None}],
        "users": [{"user_id": 10, "group_id": 1, "credits": "{9.5}", "creation_date": "2020-01-01",
                   "nearest_exp_date": "2026-01-01 00:00:00", "first_login": None}],
        "normal_users": [
            {"user_id": 10, "normal_username": "kept.user", "password_class": "plaintext", "normal_password": "0012"},
            {"user_id": 11, "normal_username": "long.user", "password_class": "plaintext", "normal_password": "correct-horse"},
        ],
        "user_attrs": [],
        "ras": [{"ras_id": 1, "ras_description": "edge", "ras_ip": "198.51.100.9", "secret_present": True}],
        "connection_log": [],
        "admin": [{"admin_id": 2, "admin_username": "desk", "password_class": "md5crypt"}],
        "admin_perms": [],
        "audit_kept": [{"user_audit_log": 1, "object_id": 10, "attr_name": "group", "change_time": "2020-01-01"}],
        "audit_skipped": 4,
        "voip_users": 0,
    })
    limits = [row for row in public["group_attrs"] if row["attr_name"] == "traffic_periodic_accounting_monthly_limit"]
    assert limits == []
    assert public["charge_plans"]["1"]["basis"] == "renewal"
    assert public["charge_plans"]["1"]["bytes"] == 2147483648
    assert public["charge_plans"]["2"]["basis"] == "unlimited"
    assert any(row["attr_name"] == "rel_exp_date" and row["user_id"] == "10" for row in public["user_attrs"])
    assert any(row["attr_name"] == "abs_exp_date" for row in public["user_attrs"])
    assert secrets["users"]["11"]["value"] == "correct-horse"
    assert secrets["users"]["10"]["value"] == "0012"
    assert public["ras"][0]["secret_present"] == "1"
    assert "correct-horse" not in str(public)
    assert "0012" not in str(public)
    assert policy["limited_groups"] == 1 and policy["sensitive_audit_skipped"] == 4


def test_unknown_format_and_non_owner_are_refused():
    http, auth, app = client()
    rejected = http.post("/api/imports", headers=auth, json={"source": "not a backup"})
    assert rejected.status_code == 400
    app.state.directory.create_admin("viewer", "viewer-password", "operator")
    token = http.post("/api/login", json={"username": "viewer", "password": "viewer-password"}).json()["token"]
    denied = http.post("/api/imports", headers={"Authorization": "Bearer " + token}, json={"source": source()})
    assert denied.status_code == 403
