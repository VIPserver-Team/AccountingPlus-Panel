"""Bulk management, server-to-server migration, daily backups and disaster recovery of Sanaei panels (Issue 3), against a stateful fake panel.

Proven: pagination-aware selection (a filter plus the count the Owner saw; a changed set is refused), bulk delete of hundreds of placements, migration that keeps each client's identity
(uuid / password / subscription id), verified before the source is touched, with per-user results, conflicts named, partial failure, interruption and retry, no double counting, unreachable
source falling back to its backup; backups (full, incremental, verified, integrity-checked, retention, daily and duplicate-safe, never in the audit or in a list); recovery from a backup of a
panel that is gone, without contacting it; the Owner-only and capability gates.
Not proven: a real 3x-ui panel (the fake implements the endpoints the adapter uses; a real run on a disposable panel is listed in the handoff)."""
import hashlib
import json
import uuid
from datetime import timedelta

import pytest

from ng.models import AuditEvent, Customer, RasAssignment, RasEndpoint, SanaeiBackup, TunnelServer
from ng.timeutil import utcnow
from tests.sanaei_stateful_panel import StatefulPanel
from tests.test_sanaei_routes import Setup
from tests.test_tunnels_service import World as World_clean


class Fleet(Setup):
    def __init__(self):
        super().__init__()
        self.a, self.b = StatefulPanel("a"), StatefulPanel("b")
        self.a_id = self.endpoint
        self.b_id = self.post("/api/ras", {"kind": "sanaei", "name": "sanaei-b", "endpoint": "https://panel-b.test/", "username": "admin", "password": "secret"}).json()["id"]
        self.panels = {self.a_id: self.a, self.b_id: self.b}
        self.app.state.ras.transport_for = lambda endpoint: self.panels[endpoint.id]
        self.app.state.jobs.inline = True
        for panel in (self.a, self.b):
            panel.add_inbound("ap-vless", "vless")
            panel.add_inbound("ap-trojan", "trojan")
        self.post(f"/api/ras/endpoint/{self.a_id}/assignments/{self.assignment}/remove")
        self.a.calls.clear()
        self.live(True)                                              # the Owner's switch for bulk changes to real panels; the tests of the gate itself switch it off

    def live(self, enabled):
        answer = self.http.put("/api/sanaei/live-operations", headers=self.auth, json={"enabled": enabled, "note": "test"})
        assert answer.status_code == 200 and answer.json()["enabled"] is enabled, answer.text

    def populate(self, count, prefix="u", protocol="vless", limit=None, panel=None, endpoint_id=None):
        panel, endpoint_id = panel or self.a, endpoint_id or self.a_id
        inbound = next(r for r in panel.inbounds if r["protocol"] == protocol)
        made = []
        with self.app.state.sessions() as db:
            template = db.get(Customer, self.customer["id"])
            columns = [c.key for c in Customer.__table__.columns]
            for n in range(count):
                row = Customer(**{c: getattr(template, c) for c in columns})
                row.id, row.username = uuid.uuid4().hex, f"{prefix}{n:05d}"
                db.add(row)
                db.flush()
                db.add(RasAssignment(id=uuid.uuid4().hex, endpoint_id=endpoint_id, customer_id=row.id, protocol=protocol, enabled=1, sync_state="ready", provisioning_state="ready",
                                     remote_email=row.username, remote_id=row.username, traffic_limit_bytes=limit, bytes_in=0, bytes_out=0, last_error=""))
                panel.seed_client(inbound, row.username, "AccountingPlus:" + row.id, totalGB=limit or 0)
                made.append(row.username)
            db.commit()
        return made

    def preview(self, action, selection, source=None, **body):
        answer = self.post(f"/api/ras/endpoint/{source or self.a_id}/bulk/preview", {"action": action, "selection": selection, **body})
        assert answer.status_code == 200, answer.text
        return answer.json()

    def run(self, job_id, retry=False):
        answer = self.post(f"/api/sanaei/jobs/{job_id}/{'retry' if retry else 'run'}")
        assert answer.status_code in (200, 202), answer.text
        return self.http.get(f"/api/sanaei/jobs/{job_id}?page_size=500", headers=self.auth).json()

    def filter(self, **f):
        total = self.http.get(f"/api/ras/endpoint/{self.a_id}/placements", params={**f, "page_size": 1}, headers=self.auth).json()["total"]
        return {"filter": f, "expected_count": total}

    def placements(self, endpoint_id, state="ready"):
        with self.app.state.sessions() as db:
            return db.query(RasAssignment).filter(RasAssignment.endpoint_id == endpoint_id, RasAssignment.sync_state == state).count()


@pytest.fixture
def f(monkeypatch):
    return Fleet()


# ----------------------------------------------------------------------------- selection across pages

def test_the_list_is_paged_and_filtered_on_the_server_and_select_all_matching_spans_the_pages(f):
    f.populate(2500, "bulk")
    f.populate(40, "tro", protocol="trojan")
    page = f.http.get(f"/api/ras/endpoint/{f.a_id}/placements", params={"page": 3, "page_size": 100}, headers=f.auth).json()
    assert page["total"] == 2540 and len(page["items"]) == 100 and page["items"][0]["username"] == "bulk00200"
    assert f.http.get(f"/api/ras/endpoint/{f.a_id}/placements", params={"q": "tro"}, headers=f.auth).json()["total"] == 40
    assert f.http.get(f"/api/ras/endpoint/{f.a_id}/placements", params={"protocol": "vless", "q": "bulk0001"}, headers=f.auth).json()["total"] == 10
    job = f.preview("delete", f.filter(q="bulk"))
    assert job["total"] == 2500 and job["counts"] == {"pending": 2500} and job["state"] == "preview"            # every match across all 25 pages, nothing typed by hand
    assert f.preview("delete", {"filter": {"q": "bulk"}, "expected_count": 2500, "exclude_ids": [page["items"][0]["id"]]})["total"] == 2499
    assert f.post(f"/api/ras/endpoint/{f.a_id}/bulk/preview", {"action": "delete", "selection": {"filter": {"q": "bulk"}, "expected_count": 2499}}).json()["detail"] == "selection_changed"
    assert f.post(f"/api/ras/endpoint/{f.a_id}/bulk/preview", {"action": "delete", "selection": {"filter": {"q": "nobody"}, "expected_count": 0}}).json()["detail"] == "selection_empty"
    assert f.preview("delete", {"ids": [i["id"] for i in page["items"][:7]]})["total"] == 7


def test_bulk_delete_of_hundreds_removes_the_panel_clients_and_keeps_the_customers(f):
    names = f.populate(500, "del")
    keep = f.populate(20, "keep")
    job = f.preview("delete", f.filter(q="del"))
    done = f.run(job["id"])
    assert done["state"] == "done" and done["counts"] == {"ok": 500}
    assert not (set(names) & f.a.emails()) and set(keep) <= f.a.emails()                                      # only the selected clients left the panel
    assert f.placements(f.a_id, "removed") == 501 and f.placements(f.a_id) >= 20          # the 500 plus the placement the rig itself retired
    with f.app.state.sessions() as db:
        assert db.query(Customer).filter(Customer.username.like("del%")).count() == 500                          # the customers are still central accounts


def test_a_bulk_delete_that_fails_for_some_users_reports_them_and_a_retry_finishes_it(f):
    f.populate(60, "d")
    f.a.down = False
    job = f.preview("delete", f.filter(q="d"))
    f.a.down = True
    first = f.run(job["id"])
    assert first["state"] == "partial" and first["counts"].get("failed") == 60 and first["counts"].get("ok", 0) == 0
    f.a.down = False
    again = f.run(job["id"], retry=True)
    assert again["state"] == "done" and again["counts"] == {"ok": 60}


# ----------------------------------------------------------------------------- migration

def test_migration_keeps_each_clients_identity_verifies_it_on_the_target_and_only_then_removes_the_source(f):
    names = f.populate(400, "m", limit=10 * 2**30)
    with f.app.state.sessions() as db:
        for row in db.query(RasAssignment).filter(RasAssignment.endpoint_id == f.a_id, RasAssignment.sync_state == "ready"):
            row.bytes_in, row.bytes_out = 2**30, 2**30                                                          # 2 GiB used of 10
        db.commit()
    before = {e: dict(f.a.find(e)[1]) for e in names}
    job = f.preview("migrate", f.filter(q="m"), target_id=f.b_id)
    assert job["total"] == 400 and job["counts"] == {"pending": 400}
    done = f.run(job["id"])
    assert done["state"] == "done" and done["counts"] == {"ok": 400} and all(i["detail"] == "moved_source_removed" for i in done["items"][:5])
    for email in names[::37]:
        _row, after = f.b.find(email)
        assert after["id"] == before[email]["id"] and after["subId"] == before[email]["subId"] and after["comment"] == before[email]["comment"]       # the identity is the same client
        assert after["totalGB"] == 8 * 2**30                                                                       # the limit is what was left, never more than the customer had
    assert not (set(names) & f.a.emails()) and set(names) <= f.b.emails()
    assert f.placements(f.b_id) == 400 and f.placements(f.a_id, "removed") == 401
    with f.app.state.sessions() as db:
        moved = db.query(RasAssignment).filter(RasAssignment.endpoint_id == f.b_id).first()
        assert moved.bytes_in == 0 and moved.bytes_out == 0 and moved.sync_state == "ready" and moved.enabled == 1        # the panel counters restart; the usage stays central: nothing is counted twice


def test_a_user_the_target_refuses_stays_on_the_source_untouched_and_a_retry_moves_it(f):
    names = f.populate(30, "p")
    f.b.refuse_add.add(names[3])
    done = f.run(f.preview("migrate", f.filter(q="p"), target_id=f.b_id)["id"])
    assert done["state"] == "partial" and done["counts"] == {"ok": 29, "failed": 1}
    bad = next(i for i in done["items"] if i["state"] == "failed")
    assert bad["username"] == names[3] and bad["code"] == "panel_rejected"
    assert names[3] in f.a.emails() and names[3] not in f.b.emails()                                          # nothing was removed from the source before the target worked
    f.b.refuse_add.clear()
    again = f.run(done["id"], retry=True)
    assert again["state"] == "done" and again["counts"] == {"ok": 30} and names[3] in f.b.emails() and names[3] not in f.a.emails()


def test_a_panel_that_rewrites_the_identity_is_caught_rolled_back_and_the_source_is_kept(f):
    names = f.populate(5, "r")
    f.b.rewrite_identity.add(names[1])
    done = f.run(f.preview("migrate", f.filter(q="r"), target_id=f.b_id)["id"])
    bad = next(i for i in done["items"] if i["username"] == names[1])
    assert bad["state"] == "failed" and bad["code"] == "client_identity_changed" and "uuid" in bad["detail"]
    assert names[1] not in f.b.emails() and names[1] in f.a.emails()                                           # what the migration created was removed again; the source is intact


def test_conflicts_are_named_before_anything_moves_and_are_not_run(f):
    names = f.populate(6, "c")
    other = next(r for r in f.b.inbounds if r["protocol"] == "vless")
    f.b.seed_client(other, names[0], "SomebodyElse")                                                         # a foreign client with the same email on the target
    stolen = f.a.find(names[1])[1]["id"]
    f.b.seed_client(other, "intruder", "SomebodyElse", uid=stolen)                                           # the same uuid under another email
    with f.app.state.sessions() as db:
        row = db.query(RasAssignment).filter(RasAssignment.remote_email == names[2], RasAssignment.endpoint_id == f.a_id).one()
        row.traffic_limit_bytes, row.bytes_in = 2**30, 2**30                                                    # the quota is already used up
        db.commit()
    f.b.inbounds[:] = [r for r in f.b.inbounds if r["protocol"] == "vless"]
    job = f.preview("migrate", f.filter(q="c"), target_id=f.b_id)
    codes = {i["username"]: i["code"] for i in job["items"]}
    assert codes[names[0]] == "duplicate_client_on_target" and codes[names[1]] == "uuid_conflict" and codes[names[2]] == "quota_exhausted"
    assert job["counts"]["conflict"] == 3 and job["counts"]["pending"] == 3
    done = f.run(job["id"])
    assert done["counts"] == {"ok": 3, "conflict": 3} and names[0] in f.a.emails() and names[1] in f.a.emails() and names[2] in f.a.emails()


def test_an_incompatible_target_has_no_inbound_for_the_protocol_and_the_user_is_not_moved(f):
    f.populate(3, "t", protocol="trojan")
    f.b.inbounds[:] = [r for r in f.b.inbounds if r["protocol"] == "vless"]
    job = f.preview("migrate", f.filter(q="t"), target_id=f.b_id)
    assert {i["code"] for i in job["items"]} == {"no_compatible_inbound"} and f.run(job["id"])["counts"] == {"conflict": 3}


def test_an_interrupted_migration_resumes_without_repeating_finished_users(f):
    f.populate(80, "i")
    job = f.preview("migrate", f.filter(q="i"), target_id=f.b_id)
    ops = f.app.state.sanaei_ops
    original = ops._move_one
    seen = []

    def dying(actor, jb, item_id, ident, customer_id, name, protocol, ctx):
        if len(seen) == 30:
            raise RuntimeError("the process died here")
        seen.append(name)
        return original(actor, jb, item_id, ident, customer_id, name, protocol, ctx)
    ops._move_one = dying
    f.post(f"/api/sanaei/jobs/{job['id']}/run")                                           # the run dies at the 31st user: the job row is left "running", the rest still pending
    ops._move_one = original
    mid = f.http.get(f"/api/sanaei/jobs/{job['id']}", headers=f.auth).json()
    assert mid["counts"] == {"ok": 30, "pending": 50}
    posts = len([c for c in f.b.calls if c[1] == "/panel/api/clients/add"])
    with f.app.state.sessions() as db:
        db.get(__import__("ng.models", fromlist=["SanaeiJob"]).SanaeiJob, job["id"]).updated_at = utcnow() - timedelta(minutes=5)                    # the dead run's claim is stale
        db.commit()
    done = f.run(job["id"])
    assert done["state"] == "done" and done["counts"] == {"ok": 80}
    assert len([c for c in f.b.calls if c[1] == "/panel/api/clients/add"]) == posts + 50                       # only the 50 that were not done were added


def test_a_client_already_on_the_target_with_the_same_identity_counts_as_done_not_as_a_duplicate(f):
    names = f.populate(3, "x")
    client = f.a.find(names[0])[1]
    f.b.seed_client(next(r for r in f.b.inbounds if r["protocol"] == "vless"), names[0], client["comment"], uid=client["id"], subId=client["subId"])
    job = f.preview("migrate", f.filter(q="x"), target_id=f.b_id)
    assert {i["username"]: i["code"] for i in job["items"]}[names[0]] == "already_on_target"
    assert f.run(job["id"])["counts"] == {"ok": 3}


# ----------------------------------------------------------------------------- backups

def backup(f, kind="manual"):
    answer = f.post(f"/api/ras/endpoint/{f.a_id}/backups")
    assert answer.status_code == 200, answer.text
    return answer.json()


def test_a_backup_is_versioned_compact_after_the_first_and_never_shows_a_secret(f):
    names = f.populate(300, "b")
    first = backup(f)
    assert first["ok"] and first["incremental"] is False and first["clients"] == 300 and first["changed"] == 300 and first["status"] == "complete"
    f.a.put_clients(f.a.inbounds[0], [dict(c, enable=False) if c["email"] == names[0] else c for c in f.a.clients(f.a.inbounds[0])])
    f.populate(5, "newb")
    second = backup(f)
    assert second["incremental"] is True and second["changed"] == 6 and second["size_bytes"] < first["size_bytes"] / 10                      # only what changed
    listing = f.http.get("/api/sanaei/backups", headers=f.auth).json()["items"]
    assert [b["incremental"] for b in listing] == [True, False] and listing[0]["clients"] == 305
    text = json.dumps(listing) + json.dumps(f.http.get("/api/audit", headers=f.auth).json())
    secret_values = [f.a.find(names[0])[1]["id"], f.a.find(names[1])[1]["subId"]]
    assert not any(v in text for v in secret_values)                                                             # no identity in a list or in the audit trail
    with f.app.state.sessions() as db:
        row = db.get(SanaeiBackup, second["id"])
        assert row.secret_ref and row.parent_id == first["id"] and row.version == 1


def test_the_stored_backup_is_sealed_so_no_identity_is_readable_at_rest_and_damage_is_caught(f):
    names = f.populate(12, "enc")
    made = backup(f)
    client = f.a.find(names[0])[1]
    with f.app.state.sessions() as db:
        row = db.get(SanaeiBackup, made["id"])
        ref, digest = row.secret_ref, row.sha256
    blob = f.app.state.directory.secrets.get(ref)                                       # exactly the bytes a file in the secret store would hold
    assert blob.startswith(b"NGCRD1") and hashlib.sha256(blob).hexdigest() == digest
    for secret in (client["id"], client["subId"], names[0], names[1], "AccountingPlus:", "vless"):
        assert secret.encode() not in blob, secret                                      # neither an identity, a username, the ownership mark nor even a protocol name
    report = f.post(f"/api/sanaei/backups/{made['id']}/verify").json()
    assert report["ok"] is True and {"check": "encrypted", "ok": True, "detail": "AES-GCM"} in report["checks"]
    damaged = bytearray(blob)
    damaged[-5] ^= 1                                                                    # one flipped bit, with the index hash recomputed to match: only the authentication tag can notice
    with f.app.state.sessions() as db:
        row = db.get(SanaeiBackup, made["id"])
        row.secret_ref, row.sha256 = f.app.state.directory.secrets.put(bytes(damaged)), hashlib.sha256(bytes(damaged)).hexdigest()
        db.commit()
    broken = f.post(f"/api/sanaei/backups/{made['id']}/verify").json()
    assert broken["ok"] is False and broken["checks"][0] == {"check": "hash", "ok": False, "detail": "backup_integrity_failed"}


def test_a_backup_written_before_sealing_stays_readable_and_is_shown_as_plaintext(f):
    f.populate(4, "old")
    made = backup(f)
    ops = f.app.state.sanaei_ops
    with f.app.state.sessions() as db:
        row = db.get(SanaeiBackup, made["id"])
        body = ops._open(f.app.state.directory.secrets.get(row.secret_ref))
        plain = json.dumps(body, sort_keys=True).encode()
        row.secret_ref, row.sha256 = f.app.state.directory.secrets.put(plain), hashlib.sha256(plain).hexdigest()
        db.commit()
    report = f.post(f"/api/sanaei/backups/{made['id']}/verify").json()
    assert report["ok"] is True and report["recoverable"] == 4
    assert {"check": "encrypted", "ok": False, "detail": "AES-GCM"} in report["checks"]


def test_without_the_platform_key_no_backup_is_written_and_the_job_says_why(f):
    f.populate(3, "nokey")
    f.app.state.sanaei_ops._key = None
    stored = set(f.app.state.directory.secrets.names())
    refused = f.post(f"/api/ras/endpoint/{f.a_id}/backups")
    assert refused.status_code == 400 and "backup_key_unavailable" in refused.text
    done = f.app.state.sanaei_ops.daily()
    assert done["taken"] == 0 and any(item["error"] == "backup_key_unavailable" for item in done["failed"])
    with f.app.state.sessions() as db:
        assert db.query(SanaeiBackup).filter(SanaeiBackup.status == "complete").count() == 0
    assert set(f.app.state.directory.secrets.names()) == stored                         # nothing, least of all a plaintext body, reached the secret store


def test_verify_checks_the_hash_the_chain_and_the_identities_without_contacting_the_panel(f):
    f.populate(20, "v")
    first = backup(f)
    f.populate(3, "vv")
    second = backup(f)
    f.a.calls.clear()
    report = f.post(f"/api/sanaei/backups/{second['id']}/verify").json()
    assert report["ok"] is True and report["complete"] is True and report["recoverable"] == 23 and report["unrecoverable"] == []
    assert {c["check"] for c in report["checks"]} >= {"hash", "format", "chain", "identities"} and f.a.calls == []
    assert "panel_admin_login" in report["not_recoverable"]                                                      # what a backup cannot give back is said, never claimed
    with f.app.state.sessions() as db:                                                                            # tampering is detected
        db.get(SanaeiBackup, first["id"]).sha256 = "0" * 64
        db.commit()
    broken = f.post(f"/api/sanaei/backups/{second['id']}/verify").json()
    assert broken["ok"] is False and {"check": "chain", "ok": False, "detail": "backup_integrity_failed"} in broken["checks"]      # a damaged link makes the whole chain untrusted


def test_a_backup_names_the_users_it_cannot_recover(f):
    names = f.populate(10, "g")
    f.a.put_clients(f.a.inbounds[0], [c for c in f.a.clients(f.a.inbounds[0]) if c["email"] != names[4]])      # a placement whose client is gone from the panel
    made = backup(f)
    assert made["status"] == "partial"
    report = f.post(f"/api/sanaei/backups/{made['id']}/verify").json()
    assert report["complete"] is False and report["recoverable"] == 9 and report["unrecoverable"] == [{"username": names[4], "protocol": "vless", "reason": "client_not_in_backup"}]


def test_the_daily_job_backs_up_each_panel_once_and_a_second_run_does_nothing(f):
    f.populate(10, "j")
    ops = f.app.state.ops
    first = ops.run_job("sanaei_backup", trigger="manual")
    assert first["status"] == "ok" and first["detail"]["taken"] == 2 and first["detail"]["skipped"] == 0
    again = ops.run_job("sanaei_backup", trigger="manual")
    assert again["detail"]["taken"] == 0 and again["detail"]["skipped"] == 2                                      # a duplicate execution adds no backup
    assert len(f.http.get("/api/sanaei/backups", headers=f.auth).json()["items"]) == 2
    with f.app.state.sessions() as db:
        assert db.query(AuditEvent).filter(AuditEvent.action == "sanaei.backup").count() == 2


def test_a_panel_that_cannot_be_reached_gets_a_failed_backup_row_not_a_silent_gap(f):
    f.populate(3, "w")
    f.a.down = True
    out = backup(f)
    assert out["ok"] is False and out["error"]
    assert f.http.get("/api/sanaei/backups", headers=f.auth).json()["items"][0]["status"] == "failed"


def test_the_daily_job_leaves_an_old_chain_whole_and_verifiable(f):                    # successful backups are never deleted automatically (see test_sanaei_backup_management.py)
    f.populate(5, "k")
    first = backup(f)                                                                                             # a full backup...
    chain = [first]
    for _ in range(3):
        chain.append(backup(f))                                                                                   # ...and incrementals on it
    with f.app.state.sessions() as db:
        rows = {r.id: r for r in db.query(SanaeiBackup).all()}
        old = utcnow() - timedelta(days=30)
        rows[first["id"]].taken_at = old                                                                          # the full one is old...
        rows[chain[1]["id"]].taken_at = old + timedelta(days=1)
        rows[chain[3]["id"]].taken_at = utcnow()                                                                  # ...but the newest increment still builds on it
        rows[chain[2]["id"]].taken_at = old + timedelta(days=2)
        db.commit()
    f.app.state.sanaei_ops.prune()
    with f.app.state.sessions() as db:
        kept = {r.id for r in db.query(SanaeiBackup).all()}
    assert first["id"] in kept and chain[3]["id"] in kept                                                         # the chain of a kept backup stays whole
    assert f.post(f"/api/sanaei/backups/{chain[3]['id']}/verify").json()["ok"] is True and f.post(f"/api/sanaei/backups/{chain[3]['id']}/verify").json()["recoverable"] == 5


# ----------------------------------------------------------------------------- disaster recovery

def test_recovery_from_a_backup_places_the_users_on_a_new_panel_without_ever_contacting_the_old_one(f):
    names = f.populate(120, "dr", limit=4 * 2**30)
    before = {e: dict(f.a.find(e)[1]) for e in names}
    made = backup(f)
    # the old panel's server dies and the Owner removes it from AccountingPlus
    f.a.down = True
    f.a.calls.clear()
    assert f.http.post(f"/api/ras/endpoint/{f.a_id}/detach", headers=f.auth, json={"confirm_name": "sanaei-lab"}).status_code == 200
    listing = f.http.get("/api/sanaei/backups", headers=f.auth).json()["items"]
    assert listing[0]["panel_exists"] is False and listing[0]["id"] == made["id"]
    plan = f.post(f"/api/sanaei/backups/{made['id']}/restore/preview", {"target_id": f.b_id, "selection": {"filter": {"q": "dr"}, "expected_count": 120}}).json()
    assert plan["kind"] == "restore" and plan["total"] == 120 and plan["counts"] == {"pending": 120}
    done = f.run(plan["id"])
    assert done["state"] == "done" and done["counts"] == {"ok": 120}
    for email in names[::11]:
        _row, after = f.b.find(email)
        assert after["id"] == before[email]["id"] and after["subId"] == before[email]["subId"]                  # the same identities, from the backup alone
    assert f.a.calls == [] and f.placements(f.b_id) == 120                                                        # the old panel was never contacted
    with f.app.state.sessions() as db:
        assert db.get(RasEndpoint, f.a_id) is None and db.query(Customer).filter(Customer.username.like("dr%")).count() == 120


def test_a_source_that_does_not_answer_falls_back_to_its_latest_backup_and_keeps_its_records(f):
    names = f.populate(15, "o")
    backup(f)
    f.a.down = True
    job = f.preview("migrate", f.filter(q="o"), target_id=f.b_id)
    done = f.run(job["id"])
    assert done["counts"] == {"ok": 15} and all(i["detail"] == "copied_source_kept" for i in done["items"])       # not removed from a panel that could not be asked
    assert set(names) <= f.b.emails()


def test_without_a_backup_an_unreachable_source_is_refused_instead_of_guessing(f):
    f.populate(3, "n")
    f.a.down = True
    answer = f.post(f"/api/ras/endpoint/{f.a_id}/bulk/preview", {"action": "migrate", "selection": f.filter(q="n"), "target_id": f.b_id})
    assert answer.status_code == 400 and answer.json()["detail"] == "source_unreachable_no_backup"


def test_recovery_reports_a_user_the_backup_cannot_restore_and_does_not_claim_completeness(f):
    names = f.populate(6, "q")
    f.a.put_clients(f.a.inbounds[0], [c for c in f.a.clients(f.a.inbounds[0]) if c["email"] != names[2]])
    made = backup(f)
    plan = f.post(f"/api/sanaei/backups/{made['id']}/restore/preview", {"target_id": f.b_id, "selection": {"filter": {"q": "q"}, "expected_count": 6}}).json()
    assert plan["total"] == 6 and plan["counts"] == {"pending": 5, "conflict": 1}                                    # the placement without a client is named, not silently dropped
    assert next(i for i in plan["items"] if i["state"] == "conflict")["code"] == "client_not_in_source" and f.run(plan["id"])["counts"] == {"ok": 5, "conflict": 1}
    assert f.post(f"/api/sanaei/backups/{made['id']}/verify").json()["complete"] is False


# ----------------------------------------------------------------------------- who may

def test_bulk_changes_to_real_panels_are_off_until_the_owner_switches_them_on(f):
    names = f.populate(6, "gate")
    f.live(False)
    f.a.calls.clear()
    delete = f.preview("delete", f.filter(q="gate"))
    move = f.preview("migrate", f.filter(q="gate"), target_id=f.b_id)
    assert delete["counts"]["pending"] == 6 and move["counts"]["pending"] == 6                                    # previews always work
    for job in (delete, move):
        refused = f.post(f"/api/sanaei/jobs/{job['id']}/run")
        assert refused.status_code == 400 and "live_operations_not_enabled" in refused.text, refused.text
        assert f.post(f"/api/sanaei/jobs/{job['id']}/retry").status_code == 400
    assert not [c for c in f.a.calls if c[0] in ("del", "add", "update")] and set(names) <= f.a.emails() and not (set(names) & f.b.emails())          # not one write reached a panel
    local = f.preview("delete", f.filter(q="gate"), local_only=True)                                               # forgetting locally never contacts a panel: allowed while off
    assert f.run(local["id"])["state"] == "done" and set(names) <= f.a.emails()
    f.live(True)
    f.populate(3, "gate2")
    live = f.preview("delete", f.filter(q="gate2"))
    assert f.run(live["id"])["state"] == "done" and not any(n.startswith("gate2") for n in f.a.emails())            # on: the same run now changes the panel
    audit = f.http.get("/api/audit?page_size=200", headers=f.auth).json()
    events = [e for e in (audit["items"] if isinstance(audit, dict) else audit) if e["action"] == "sanaei.live.switch"]
    assert len(events) >= 3


def test_the_live_switch_starts_off_on_a_new_installation():
    clean = World_clean()
    assert clean.http.get("/api/sanaei/live-operations", headers=clean.auth).json()["enabled"] is False


def test_the_live_switch_is_the_owners_alone(f):
    op = f.login("op", "op-password")
    f.live(False)
    assert f.http.put("/api/sanaei/live-operations", headers=op, json={"enabled": True}).status_code == 403
    assert f.http.get("/api/sanaei/live-operations", headers=op).status_code == 403
    assert f.http.get("/api/sanaei/live-operations", headers=f.auth).json()["enabled"] is False


def test_only_the_owner_may_use_any_of_it_and_a_missing_capability_is_named(f):
    f.populate(3, "z")
    op = f.login("op", "op-password")
    selection = f.filter(q="z")
    for answer in (f.http.get(f"/api/ras/endpoint/{f.a_id}/placements", headers=op), f.http.post(f"/api/ras/endpoint/{f.a_id}/backups", headers=op),
                   f.http.post(f"/api/ras/endpoint/{f.a_id}/bulk/preview", headers=op, json={"action": "delete", "selection": selection}), f.http.get("/api/sanaei/backups", headers=op)):
        assert answer.status_code in (401, 403)
    assert f.placements(f.a_id) == 3
    server = f.app.state.tunnels
    sid = f.server("srv", "root@198.51.100.50:22", "any")
    with f.app.state.sessions() as db:
        db.get(RasEndpoint, f.a_id).ssh_server_id = sid
        db.commit()
    assert f.http.put(f"/api/tunnels/servers/{sid}/capabilities", headers=f.auth, json={"granted": ["read_status"]}).status_code == 200
    refused = f.post(f"/api/ras/endpoint/{f.a_id}/bulk/preview", {"action": "migrate", "selection": selection, "target_id": f.b_id})
    assert refused.status_code == 400 and refused.json()["detail"] == "capability_missing:move_clients"
    assert f.post(f"/api/ras/endpoint/{f.a_id}/backups").json()["detail"] == "capability_missing:backup_restore"
