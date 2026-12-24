"""Native `.dump` backup and the Owner-only restore workflow. PostgreSQL itself is replaced by `FakePg` (a custom-format-looking file that
carries a table snapshot); the real pg_dump / pg_restore / database swap are rehearsed on the production host against disposable
databases, not here."""
from contextlib import contextmanager
import json
import os
import re
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.backup import dumpfile
from ng.backup.postgres import RETAINED, STAGING
from ng.backup.snapshot import json_snapshot, restore_json
from ng.db import create_schema, make_engine

HEADER = b"PGDMP\x01\x0e\x00\x04\x08\x01"


def toc(tables, extra=()):
    lines = ["; Archive created at 2026-11-05 10:00:00 UTC", ";     dbname: vpnplus_nextgen", ";     Dumped from database version: 16.15",
             ";     Dumped by pg_dump version: 16.15"]
    n = 200
    for name in tables:
        n += 2
        lines += [f"{n}; 1259 {n + 1000} TABLE public {name} vpnplus_nextgen", f"{n + 1}; 0 {n + 1000} TABLE DATA public {name} vpnplus_nextgen"]
    lines += list(extra)
    return "\n".join(lines) + "\n"


class FakePg:
    """Stands in for the PostgreSQL tools. The 'archive' is the custom-format magic followed by a JSON table snapshot."""
    RETAINED = RETAINED

    def __init__(self, tmp):
        self.tmp, self.engine, self.dbs, self.retained, self.log = tmp, None, {}, {}, []

    @contextmanager
    def exported_snapshot(self, engine):
        with engine.connect() as connection:
            yield connection, None

    def dump_to_file(self, url, path, *, snapshot):
        Path(path).write_bytes(HEADER + json_snapshot(self.engine))

    def list_archive(self, path):
        raw = Path(path).read_bytes()
        if b"TOC:" in raw[:40]:
            return raw.split(b"TOC:", 1)[1].decode()
        tables = json.loads(raw[len(HEADER):])["tables"]
        return toc(sorted(tables))

    def restore_path(self, url, path, staging, list_text=None, pattern=None):
        self.log.append(("restore", staging))
        file = self.tmp / (staging + ".sqlite")
        file.unlink(missing_ok=True)
        engine = make_engine("sqlite:///" + str(file))
        create_schema(engine)
        restore_json(engine, Path(path).read_bytes()[len(HEADER):])
        engine.dispose()
        self.dbs[staging] = file
        return "sqlite:///" + str(file)

    def drop_disposable(self, url, name, pattern=None):
        self.log.append(("drop", name))
        self.dbs.pop(name, None)
        self.retained.pop(name, None)

    def can_replace(self, url):
        return {"create_database": True, "owns_database": True}

    def swap_databases(self, url, promote, retire_as):
        self.log.append(("swap", promote, retire_as))
        self.retained[retire_as] = json_snapshot(self.engine)
        source = make_engine("sqlite:///" + str(self.dbs[promote])) if promote in self.dbs else None
        snapshot = json_snapshot(source) if source is not None else self.retained.pop(promote)
        if source is not None:
            source.dispose()
        restore_json(self.engine, snapshot)

    def retained_databases(self, url):
        return sorted(self.retained)


@pytest.fixture
def rig(tmp_path):
    app = create_app("sqlite:///" + str(tmp_path / "live.sqlite"), "radius-token", backup_dir=tmp_path / "backups")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    owner = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]}
    fake = FakePg(tmp_path)
    fake.engine = app.state.engine
    app.state.backups.pg = fake
    return http, owner, app, fake, tmp_path


def make_customer(http, owner, name):
    r = http.post("/api/resellers", headers=owner, json={"name": name + "-isp", "allowed_protocols": ["sstp"], "max_session_cap": 2}).json()["id"]
    g = http.post("/api/groups", headers=owner, json={"name": name + "-g", "reseller_id": r, "protocols": ["sstp"], "session_cap": 1}).json()["id"]
    made = http.post("/api/customers", headers=owner, json={"username": name, "password": "pw-" + name + "-x", "reseller_id": r, "group_id": g})
    assert made.status_code == 200, made.text
    return made.json()


def customers(http, owner):
    return http.get("/api/customers", headers=owner, params={"page_size": 100}).json()["total"]


def dump(http, owner):
    made = http.post("/api/backups/dump", headers=owner)
    assert made.status_code == 200, made.text
    return made.json()


def stage(http, owner, content, filename="p_test.dump"):
    return http.post("/api/restore/upload", headers=owner, params={"filename": filename}, content=content)


def test_a_dump_has_a_dated_name_honest_metadata_and_no_credentials(rig):
    http, owner, app, fake, tmp = rig
    make_customer(http, owner, "alice")
    made = dump(http, owner)
    assert re.fullmatch(r"accountingplus_\d{8}_\d{6}_s\d+\.dump", made["filename"]) and made["kind"] == "dump" and made["encrypted"] is False
    assert made["includes_secrets"] is False
    meta = http.get(f"/api/backups/{made['id']}/metadata", headers=owner).json()
    assert meta["dump_format"] == "pg_custom" and meta["schema_version"] and meta["counts"]["customers"] == 1 and meta["sha256_matches"] is True
    assert "secret store" in meta["excludes"] and meta["encrypted"] is False
    text = json.dumps(meta).lower()
    assert "password" not in text.replace("password hashes", "") and "postgresql://" not in text and "sqlite:///" not in text
    path = tmp / "backups" / made["filename"]
    assert oct(path.stat().st_mode & 0o777) == "0o600" and path.read_bytes().startswith(b"PGDMP")
    got = http.get(f"/api/backups/{made['id']}/download", headers=owner)
    assert got.status_code == 200 and got.content.startswith(b"PGDMP") and got.headers["cache-control"] == "no-store"
    assert made["filename"] in got.headers["content-disposition"]
    verified = http.post(f"/api/backups/{made['id']}/verify", headers=owner).json()
    assert verified["ok"] is True and verified["sha256"] == made["sha256"] and verified["counts"]["customers"] == 1


def test_a_dump_is_owner_only_and_a_changed_file_fails_its_check(rig):
    http, owner, app, fake, tmp = rig
    made = dump(http, owner)
    app.state.directory.create_admin("deputy", "deputy-password", "operator")
    ident = next(a["id"] for a in http.get("/api/admins", headers=owner).json()["items"] if a["username"] == "deputy")
    granted = http.post(f"/api/admins/{ident}/grants", headers=owner, json={"grants": [{"name": g} for g in ("backups.read", "backups.write", "backups.restore")]})
    assert granted.status_code == 200, granted.text                      # (the old call used a route that does not exist, so the deputy held nothing and the test proved nothing)
    deputy = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "deputy", "password": "deputy-password"}).json()["token"]}
    assert http.post("/api/backups/dump", headers=deputy).status_code == 403
    assert http.get(f"/api/backups/{made['id']}/download", headers=deputy).status_code == 403
    assert http.get(f"/api/backups/{made['id']}/metadata", headers=deputy).status_code == 403
    assert stage(http, deputy, HEADER + b"x" * 100).status_code == 403
    assert http.get(f"/api/backups/{made['id']}/download").status_code == 401
    (tmp / "backups" / made["filename"]).write_bytes(HEADER + b"tampered" * 20)
    assert http.post(f"/api/backups/{made['id']}/verify", headers=owner).json()["detail"] == "backup_integrity_failed"
    assert http.get(f"/api/backups/{made['id']}/download", headers=owner).json()["detail"] == "backup_integrity_failed"


def test_only_a_postgresql_custom_archive_of_our_own_is_accepted_for_restore(rig):
    http, owner, app, fake, tmp = rig
    ours = stage(http, owner, HEADER + json_snapshot(app.state.engine))
    assert ours.status_code == 200 and ours.json()["inspection"]["origin"] == "accountingplus" and ours.json()["inspection"]["format"] == "pg_custom"
    assert stage(http, owner, b"-- PostgreSQL database dump\nSET statement_timeout = 0;\nCREATE TABLE x ();\n" * 5).json()["detail"] == "dump_plain_sql_not_accepted"
    assert stage(http, owner, b"\x00\x01random bytes that are no archive" * 10).json()["detail"] == "dump_format_unknown"
    assert stage(http, owner, b"PGDMP\x01\x0e\x00\x04\x08\x03" + b"tar" * 40).json()["detail"] == "dump_format_unsupported"
    ibsng = stage(http, owner, HEADER + b"TOC:" + toc(["isp", "users", "normal_users", "ras", "groups", "admin"]).encode() + b"x" * 80)
    assert ibsng.json()["detail"] == "dump_is_ibsng_use_the_importer"                       # never restored over AccountingPlus
    code = toc(["schema_meta", "customers", "resellers", "admins"], ["500; 1255 17000 FUNCTION public evil() vpnplus_nextgen", "501; 2620 17001 TRIGGER public customers t vpnplus_nextgen"])
    assert stage(http, owner, HEADER + b"TOC:" + code.encode() + b"x" * 80).json()["detail"] == "dump_contains_executable_objects"
    other = toc(["schema_meta", "customers", "resellers", "admins"], ["600; 1259 18000 TABLE evil stuff vpnplus_nextgen", "601; 0 18000 TABLE DATA evil stuff vpnplus_nextgen"])
    assert stage(http, owner, HEADER + b"TOC:" + other.encode() + b"x" * 80).json()["detail"] == "dump_other_schemas"
    assert stage(http, owner, b"PGDMP").json()["detail"] == "dump_size_invalid"


def test_the_inspector_reads_the_real_pg_restore_list_format():
    sample = ("; Archive created at 2026-11-05 10:00:00 UTC\n;     dbname: vpnplus_nextgen\n;     TOC Entries: 6\n;     Dump Version: 1.15-0\n"
              ";     Format: CUSTOM\n;     Dumped from database version: 16.15 (Ubuntu 16.15-0ubuntu0.24.04.1)\n;     Dumped by pg_dump version: 16.15\n;\n;\n"
              "; Selected TOC Entries:\n;\n5; 2615 2200 SCHEMA - public pg_database_owner\n216; 1259 16390 TABLE public customers vpnplus_nextgen\n"
              "3412; 0 16390 TABLE DATA public customers vpnplus_nextgen\n3250; 2606 16400 CONSTRAINT public customers customers_pkey vpnplus_nextgen\n"
              "3251; 2606 16401 FK CONSTRAINT public sessions sessions_customer_id_fkey vpnplus_nextgen\n3300; 0 0 SEQUENCE SET public seq vpnplus_nextgen\n")
    parsed = dumpfile.parse_toc(sample)
    assert parsed["header"]["dbname"] == "vpnplus_nextgen" and parsed["header"]["dumped from database version"].startswith("16.15")
    types = [(e["type"], e["name"]) for e in parsed["entries"]]
    assert ("TABLE", "customers") in types and ("TABLE DATA", "customers") in types and ("FK CONSTRAINT", "sessions") in types
    assert ("SCHEMA", "pg_database_owner") not in types and all(e["type"] in dumpfile.NATIVE_ALLOWED for e in parsed["entries"])
    ibsng = "; dbname: ibs\n1; 1259 1 TABLE public users x\n2; 0 1 TABLE DATA public users x\n3; 1259 2 TABLE public isp x\n4; 1259 3 TABLE public normal_users x\n5; 1259 4 TABLE public ras x\n6; 1259 5 TABLE public groups x\n7; 1255 6 FUNCTION public f() x\n8; 2620 7 TRIGGER public users t x\n9; 1259 9 TABLE public sessions_secret x\n"
    info = {"_toc": dumpfile.parse_toc(ibsng)}
    keep = dumpfile.ibsng_list_text(info)
    assert "TABLE public users" in keep and "TABLE DATA public users" in keep and "FUNCTION" not in keep and "TRIGGER" not in keep and "sessions_secret" not in keep


def test_a_preview_restores_into_an_isolated_database_checks_it_and_leaves_production_alone(rig):
    http, owner, app, fake, tmp = rig
    make_customer(http, owner, "alice")
    made = dump(http, owner)
    make_customer(http, owner, "bob")                                                     # after the dump
    staged = http.post(f"/api/restore/from-backup/{made['id']}", headers=owner).json()
    assert staged["ready_to_apply"] is False and staged["confirm"]["phrase"] == "restore-production" and staged["confirm"]["token"] == staged["sha256"][:8]
    preview = http.post(f"/api/restore/{staged['id']}/preview", headers=owner).json()["preview"]
    assert preview["ok"] is True and preview["active_database_changed"] is False and preview["staging_dropped"] is True
    assert STAGING.fullmatch(preview["staging_database"]) and preview["diff"]["customers"] == {"now": 2, "after": 1}
    assert preview["owner_logins"] == 1 and preview["integrity_problems"] == [] and preview["secret_refs_missing"] == 0
    assert preview["schema"]["in_file"] == preview["schema"]["now"] and customers(http, owner) == 2          # nothing changed
    assert ("drop", preview["staging_database"]) in fake.log and not fake.dbs


def test_a_file_from_a_newer_or_unknown_schema_or_without_an_owner_or_with_orphans_is_not_ready(rig):
    http, owner, app, fake, tmp = rig
    snap = json.loads(json_snapshot(app.state.engine))
    def staged_preview(mutate):
        copy = json.loads(json.dumps(snap))
        mutate(copy)
        staged = stage(http, owner, HEADER + json.dumps(copy).encode()).json()
        return http.post(f"/api/restore/{staged['id']}/preview", headers=owner).json()["preview"]
    newer = staged_preview(lambda s: s["tables"]["schema_meta"][0].update(value="99"))
    assert newer["ok"] is False and "backup_incompatible" in newer["problems"]
    old = staged_preview(lambda s: s["tables"]["schema_meta"][0].update(value="1"))
    assert old["ok"] is False and "backup_incompatible" in old["problems"]
    no_owner = staged_preview(lambda s: s["tables"]["admins"].clear())
    assert "owner_missing_or_ambiguous" in no_owner["problems"]
    make_customer(http, owner, "alice")
    snap = json.loads(json_snapshot(app.state.engine))
    orphaned = staged_preview(lambda s: s["tables"]["customers"][0].update(group_id="no-such-group"))
    assert "referential_integrity" in orphaned["problems"] and orphaned["ok"] is False
    assert customers(http, owner) == 1


def test_missing_secret_files_block_the_restore_unless_the_owner_acknowledges_them(rig):
    http, owner, app, fake, tmp = rig
    made = make_customer(http, owner, "alice")
    snap = HEADER + json_snapshot(app.state.engine)
    staged = stage(http, owner, snap).json()
    for name in list(app.state.backups.secrets.names()):
        app.state.backups.secrets.delete(name)
    preview = http.post(f"/api/restore/{staged['id']}/preview", headers=owner).json()
    assert preview["preview"]["ok"] is True and preview["preview"]["secret_refs_missing"] >= 1
    body = {"confirm": "restore-production", "token": staged["sha256"][:8]}
    assert http.post(f"/api/restore/{staged['id']}/apply", headers=owner, json=body).json()["detail"] == "restore_secrets_missing"
    assert http.post(f"/api/restore/{staged['id']}/apply", headers=owner, json={**body, "acknowledge_missing_secrets": True}).status_code == 200
    assert customers(http, owner) == 1 and made


def test_a_production_replacement_needs_a_clean_preview_and_the_exact_confirmation(rig):
    http, owner, app, fake, tmp = rig
    make_customer(http, owner, "alice")
    staged = stage(http, owner, HEADER + json_snapshot(app.state.engine)).json()
    body = {"confirm": "restore-production", "token": staged["sha256"][:8]}
    assert http.post(f"/api/restore/{staged['id']}/apply", headers=owner, json=body).json()["detail"] == "restore_preview_required"
    http.post(f"/api/restore/{staged['id']}/preview", headers=owner)
    for wrong in ({**body, "confirm": "yes"}, {**body, "token": "deadbeef"}, {"confirm": "", "token": ""}):
        assert http.post(f"/api/restore/{staged['id']}/apply", headers=owner, json=wrong).json()["detail"] == "restore_confirmation_mismatch"
    assert not [e for e in fake.log if e[0] == "swap"] and customers(http, owner) == 1
    path = tmp / "backups" / "restore" / (staged["id"] + ".dump")
    path.write_bytes(path.read_bytes() + b"changed after the preview")
    assert http.post(f"/api/restore/{staged['id']}/apply", headers=owner, json=body).json()["detail"] == "backup_integrity_failed"


def test_apply_replaces_the_data_keeps_the_previous_database_and_a_safety_dump_and_can_be_rolled_back(rig):
    http, owner, app, fake, tmp = rig
    make_customer(http, owner, "alice")
    made = dump(http, owner)
    make_customer(http, owner, "bob")
    assert customers(http, owner) == 2
    staged = http.post(f"/api/restore/from-backup/{made['id']}", headers=owner).json()
    http.post(f"/api/restore/{staged['id']}/preview", headers=owner)
    done = http.post(f"/api/restore/{staged['id']}/apply", headers=owner, json={"confirm": "restore-production", "token": staged["sha256"][:8]})
    assert done.status_code == 200, done.text
    result = done.json()
    assert result["ok"] is True and RETAINED.fullmatch(result["previous_database"]) and result["counts"]["customers"] == 1
    assert (tmp / "backups" / result["safety_dump"]).read_bytes().startswith(b"PGDMP") and "prerestore" in result["safety_dump"]
    assert app.state.maintenance.is_set() is False
    assert customers(http, owner) == 1                                                   # bob is gone with the replaced database
    kinds = {r["kind"] for r in http.get("/api/backups", headers=owner).json()["items"]}
    assert "pre_restore" in kinds                                                        # the safety dump is listed in the restored database
    audit = [e["action"] for e in http.get("/api/audit", headers=owner).json()["items"]]
    assert "restore.apply" in audit
    assert http.get("/api/restore/retained", headers=owner).json()["items"] == [result["previous_database"]]
    back = http.post("/api/restore/rollback", headers=owner, json={"retained": result["previous_database"], "confirm": "restore-production"})
    assert back.status_code == 200 and customers(http, owner) == 2                        # bob is back
    assert http.post("/api/restore/rollback", headers=owner, json={"retained": "vpnplus_prerestore_" + "0" * 16, "confirm": "restore-production"}).json()["detail"] == "retained_missing"
    dropped = http.post("/api/restore/discard", headers=owner, json={"retained": back.json()["replaced_database_kept_as"], "confirm": "restore-production"})
    assert dropped.status_code == 200


def test_a_failed_verification_after_the_swap_puts_the_previous_database_back(rig):
    http, owner, app, fake, tmp = rig
    make_customer(http, owner, "alice")
    staged = stage(http, owner, HEADER + json_snapshot(app.state.engine)).json()
    http.post(f"/api/restore/{staged['id']}/preview", headers=owner)
    original = fake.swap_databases
    def break_first_swap(url, promote, retire_as):
        original(url, promote, retire_as)
        if STAGING.fullmatch(promote):
            with app.state.engine.begin() as c:
                c.exec_driver_sql("DELETE FROM customer_credentials")
                c.exec_driver_sql("DELETE FROM customers")                             # the promoted database does not match what was verified
    fake.swap_databases = break_first_swap
    make_customer(http, owner, "carol")
    refused = http.post(f"/api/restore/{staged['id']}/apply", headers=owner, json={"confirm": "restore-production", "token": staged["sha256"][:8]})
    assert refused.status_code == 400 and refused.json()["detail"] == "restore_verification_failed"
    assert customers(http, owner) == 2 and app.state.maintenance.is_set() is False        # alice and carol are back


def test_the_maintenance_gate_refuses_everything_but_the_restore_endpoints(rig):
    http, owner, app, fake, tmp = rig
    app.state.maintenance.set()
    try:
        assert http.get("/api/me", headers=owner).status_code == 503
        assert http.post("/api/customers", headers=owner, json={}).status_code == 503
        assert http.get("/api/restore/retained", headers=owner).status_code == 200
    finally:
        app.state.maintenance.clear()
    assert http.get("/api/me", headers=owner).status_code == 200


def test_without_postgresql_the_tools_refuse_instead_of_pretending(tmp_path):
    app = create_app("sqlite:///" + str(tmp_path / "x.sqlite"), "t", backup_dir=tmp_path / "b")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    owner = {"Authorization": "Bearer " + http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]}
    assert http.post("/api/backups/dump", headers=owner).json()["detail"] == "dump_requires_postgresql"


# ---- an IBSng .dump goes through the importer, never over AccountingPlus

def submit_dump(http, owner, app, content, filename="ibsng.dump"):
    """Upload an archive and return the finished job (the worker runs inline here; in production it is a thread)."""
    app.state.import_jobs.run_inline = True
    made = http.post("/api/imports/upload-dump", headers=owner, params={"filename": filename}, content=content)
    if made.status_code != 202:
        return made, None
    job = made.json()["job"]
    return made, http.get(f"/api/imports/uploads/{job['id']}", headers=owner).json()


def test_an_ibsng_dump_is_read_through_an_isolated_staging_database_and_dropped_again(rig, monkeypatch):
    from ng.imports import service as import_service
    from ng.imports.parse import parse_source
    from tests.test_ibsng_import import source
    http, owner, app, fake, tmp = rig
    calls = []
    def restore_path(url, path, staging, list_text=None, pattern=None):
        calls.append((staging, list_text, pattern))
        return "sqlite:///" + str(tmp / staging)
    fake.restore_path = restore_path
    fake.IBSNG_SOURCE = re.compile(r"vpnplus_ibsng_src_[0-9a-f]{8}")
    app.state.imports.pg = fake
    public, secrets, *_ = parse_source(source())
    monkeypatch.setattr(import_service, "read_database", lambda engine: (public, secrets, {"limited_groups": 0}))
    ibs = HEADER + b"TOC:" + toc(["isp", "users", "normal_users", "ras", "groups", "group_attrs", "charge_rules", "charge_rule_attrs", "user_attrs", "connection_log",
                                   "admin", "admin_perms", "user_audit_log", "voip_users", "payments"], ["900; 1255 1 FUNCTION public f() x"]).encode() + b"x" * 80
    made, job = submit_dump(http, owner, app, ibs, "p_2026-11-05.dump")
    assert made.status_code == 202, made.text
    assert job["stage"] == "done" and job["error"] is None and job["filename"] == "p_2026-11-05.dump"
    batch = http.get(f"/api/imports/{job['batch_id']}", headers=owner).json()
    assert batch["status"] == "previewed" and batch["format"] == "ibsng-postgres"
    source_info = batch["report"]["source"]
    assert source_info["format"] == "pg_custom" and source_info["server_version"].startswith("16.15") and len(source_info["sha256"]) == 64
    assert "payments" not in source_info["tables_restored"] and "isp" in source_info["tables_restored"]
    staging, listing, _ = calls[0]
    assert re.fullmatch(r"vpnplus_ibsng_src_[0-9a-f]{8}", staging)
    assert "FUNCTION" not in listing and "TABLE DATA public isp" in listing and "payments" not in listing        # only what the reader selects from
    assert ("drop", staging) in fake.log                                                                      # the staging database is always dropped
    assert not list((tmp / "backups" / "restore").glob("import-*"))                                            # the uploaded file is not kept
    assert http.get(f"/api/imports/{batch['id']}/plan", headers=owner).json()["customers"]["new"] >= 1
    assert http.get("/api/customers", headers=owner).json()["total"] == 0                                      # nothing was imported by receiving it
    listed = http.get("/api/imports/uploads", headers=owner).json()["items"]
    assert listed and listed[0]["id"] == job["id"]
    assert http.get("/api/imports/uploads/" + "0" * 32, headers=owner).status_code == 400                      # an unknown job is an error, not an empty answer


def test_an_accountingplus_dump_or_a_foreign_one_is_not_accepted_by_the_importer(rig):
    http, owner, app, fake, tmp = rig
    app.state.imports.pg = fake
    _, ours = submit_dump(http, owner, app, HEADER + json_snapshot(app.state.engine))
    assert ours["stage"] == "failed" and ours["error"] == "dump_is_accountingplus_use_restore"
    _, odd = submit_dump(http, owner, app, HEADER + b"TOC:" + toc(["a", "b"]).encode() + b"x" * 60)
    assert odd["stage"] == "failed" and odd["error"] == "dump_not_ibsng"
    _, partial = submit_dump(http, owner, app, HEADER + b"TOC:" + toc(["isp", "users", "normal_users", "ras"]).encode() + b"x" * 60)
    assert partial["stage"] == "failed" and partial["error"] == "import_source_incomplete"
    text_dump = http.post("/api/imports/upload-dump", headers=owner, content=b"-- PostgreSQL database dump\nCOPY public.isp (isp_id) FROM stdin;\n" * 4)
    assert text_dump.status_code == 400 and text_dump.json()["detail"] == "dump_plain_sql_not_accepted"        # refused at once, before any job exists
    empty = http.post("/api/imports/upload-dump", headers=owner, content=b"")
    assert empty.status_code == 400
    assert not list((tmp / "backups" / "restore").glob("import-*"))


def test_an_upload_is_a_background_job_one_at_a_time_and_a_dead_job_is_not_shown_as_running(rig):
    from ng.imports.uploads import UploadJobs
    http, owner, app, fake, tmp = rig
    fake.IBSNG_SOURCE = re.compile(r"vpnplus_ibsng_src_[0-9a-f]{8}")
    app.state.imports.pg = fake
    jobs = app.state.import_jobs
    assert jobs.run_inline is False                                                           # production default: a worker thread, the request returns at once
    # a job whose worker is gone (the API restarted) is reported as failed, its file and staging database cleaned
    leftover = tmp / "backups" / "restore" / "import-left"
    leftover.write_bytes(b"x")
    record = jobs._write({"id": "a" * 32, "filename": "x.dump", "size_bytes": 1, "stage": "restoring", "batch_id": None, "error": None,
                          "started_at": "2026-11-06T00:00:00+00:00", "finished_at": None, "path": str(leftover), "staging": "vpnplus_ibsng_src_deadbeef"})
    seen = http.get("/api/imports/uploads/" + "a" * 32, headers=owner).json()
    assert seen["stage"] == "failed" and seen["error"] == "import_interrupted" and not leftover.exists()
    assert ("drop", "vpnplus_ibsng_src_deadbeef") in fake.log
    # while one archive is being processed another is refused before its bytes are stored
    from test_import_jobs_workers import hold_lock
    other = hold_lock(jobs.directory, "b" * 32)                                                   # another API worker runs a job
    busy = http.post("/api/imports/upload-dump", headers=owner, content=HEADER + b"x" * 80)
    assert busy.status_code == 409 and busy.json()["detail"] == "import_busy"
    os.close(other)
    # not enough free disk: refused before anything is written
    original = UploadJobs.room_for
    import ng.imports.uploads as uploads
    uploads.RESERVE_BYTES = 1 << 62
    low = http.post("/api/imports/upload-dump", headers=owner, content=HEADER + b"x" * 80)
    uploads.RESERVE_BYTES = 1024 ** 3
    assert low.status_code == 400 and low.json()["detail"] == "disk_space_insufficient"
    assert not list((tmp / "backups" / "restore").glob("import-*"))
    # only the Owner may upload or look
    app.state.directory.create_admin("viewer", "viewer-password", "operator")
    token = http.post("/api/login", json={"username": "viewer", "password": "viewer-password"}).json()["token"]
    other = {"Authorization": "Bearer " + token}
    assert http.post("/api/imports/upload-dump", headers=other, content=HEADER + b"x" * 80).status_code == 403
    assert http.get("/api/imports/uploads", headers=other).status_code == 403


def test_a_large_upload_is_streamed_in_chunks_with_a_disk_check_and_an_absolute_cap(rig, monkeypatch):
    import ng.api.app as app_module
    http, owner, app, fake, tmp = rig
    fake.IBSNG_SOURCE = re.compile(r"vpnplus_ibsng_src_[0-9a-f]{8}")
    app.state.imports.pg = fake
    body = HEADER + b"x" * (6 * 1024 * 1024)
    def chunks():                                                                       # a browser sends a big file in pieces, not as one buffer
        for offset in range(0, len(body), 256 * 1024):
            yield body[offset:offset + 256 * 1024]
    # the disk fills while the archive is arriving: the write stops, nothing stays behind, no job exists
    monkeypatch.setattr(app_module, "IMPORT_DISK_CHECK_BYTES", 1024 * 1024)
    real = app_module.shutil.disk_usage
    calls = {"n": 0}
    def filling(path):
        calls["n"] += 1
        usage = real(path)
        return type(usage)(usage.total, usage.total, 1024 * 1024) if calls["n"] > 1 else usage            # plenty for the up-front check, then 1 MB left while it streams
    monkeypatch.setattr(app_module.shutil, "disk_usage", filling)
    full = http.post("/api/imports/upload-dump", headers=owner, content=chunks())
    assert full.status_code == 507 and full.json()["detail"] == "disk_space_insufficient"
    assert not list((tmp / "backups" / "restore").glob("import-*")) and http.get("/api/imports/uploads", headers=owner).json()["items"] == []
    monkeypatch.setattr(app_module.shutil, "disk_usage", real)
    # an absolute sanity cap
    monkeypatch.setattr(app_module, "IMPORT_MAX_BYTES", 1024 * 1024)
    big = http.post("/api/imports/upload-dump", headers=owner, content=chunks())
    assert big.status_code == 413 and big.json()["detail"] == "dump_size_invalid"
    assert not list((tmp / "backups" / "restore").glob("import-*"))
    # under both limits the same archive is accepted and its size recorded
    monkeypatch.setattr(app_module, "IMPORT_MAX_BYTES", 64 * 1024 ** 3)
    app.state.import_jobs.run_inline = True
    ok = http.post("/api/imports/upload-dump", headers=owner, content=chunks())
    assert ok.status_code == 202 and ok.json()["job"]["size_bytes"] == len(body)


def test_the_stale_cleanup_drops_only_what_the_importer_made_never_a_database_restored_by_hand(rig):
    import re
    from ng.imports.service import ImportService
    http, owner, app, fake, tmp = rig
    dropped = []
    class Pg:
        IBSNG_SOURCE = re.compile(r"vpnplus_ibsng_src_[0-9a-f]{8}")
        IMPORT_REHEARSAL = re.compile(r"vpnplus_import_[0-9a-f]{12}")
        def stale_import_databases(self, url):
            return ["vpnplus_import_aaaaaaaaaaaa", "vpnplus_ibsng_src_11111111", "vpnplus_ibsng_src_22222222"]
        def drop_disposable(self, url, name, pattern=None):
            assert pattern.fullmatch(name)
            dropped.append(name)
    service = ImportService(app.state.sessions, app.state.imports.secrets, type("E", (), {"dialect": type("D", (), {"name": "postgresql"})()})(), "postgresql://x/db", pg=Pg())
    assert sorted(service.purge_stale(["vpnplus_ibsng_src_22222222", "vpnplus_ibsng_src_99999999"])) == ["vpnplus_ibsng_src_22222222", "vpnplus_import_aaaaaaaaaaaa"]
    assert sorted(dropped) == ["vpnplus_ibsng_src_22222222", "vpnplus_import_aaaaaaaaaaaa"]                # `..._11111111` (restored by hand) was left alone
