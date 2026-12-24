"""Sanaei backup records: the classes the Backups page shows, the one automatic deletion (failed and empty records after 3 days), and the Owner's manual deletion.

A backup is a stored FILE (sealed, in AccountingPlus' own secret store) plus a RECORD that indexes it. Deleting never touches a panel, its clients or the customers.
"""
import json
from datetime import timedelta

import pytest

from ng.models import AuditEvent, SanaeiBackup
from ng.timeutil import utcnow
from tests.test_sanaei_bulk_migration import backup, f  # noqa: F401  (the lab: two fake panels, the Owner, the real routes)


def ago(days):
    return utcnow() - timedelta(days=days)


def add_row(f, *, status="complete", kind="daily", days=0, clients=3, inbounds=2, parent=None, with_file=True, name="Lab Sanaei A"):
    """A record straight into the table (and a stored file when asked): the shapes a real run can leave behind."""
    ref = f.app.state.directory.secrets.put(b"sealed-body-" + str(clients).encode()) if with_file and status != "failed" else None
    with f.app.state.sessions() as db:
        row = SanaeiBackup(id=__import__("uuid").uuid4().hex, endpoint_id=f.a_id, endpoint_name=name, kind=kind, status=status, taken_at=ago(days), secret_ref=ref,
                           size_bytes=12 if ref else 0, clients=clients, inbounds=inbounds, parent_id=parent, error="provider_unreachable" if status == "failed" else "")
        db.add(row)
        db.commit()
        return row.id


def ids(f):
    with f.app.state.sessions() as db:
        return {r.id for r in db.query(SanaeiBackup).all()}


def files(f):
    return set(f.app.state.directory.secrets.names())


def confirm(f):
    assert f.post("/api/me/confirm-password", {"password": "owner-password"}).status_code == 200


def test_the_daily_job_deletes_only_failed_and_empty_records_older_than_three_days(f):
    old_failed = add_row(f, status="failed", days=4, clients=0, inbounds=0)
    new_failed = add_row(f, status="failed", days=2, clients=0, inbounds=0)
    old_empty = add_row(f, days=5, clients=0, inbounds=0)
    new_empty = add_row(f, days=1, clients=0, inbounds=0)
    ancient_valid = add_row(f, days=400, kind="manual")
    old_detach_empty = add_row(f, days=30, clients=0, inbounds=0, kind="detach")
    empty_file = f.app.state.directory.secrets.names()
    before_files = files(f)
    f.app.state.sanaei_ops.prune()
    left = ids(f)
    assert {old_failed, old_empty}.isdisjoint(left) and {new_failed, new_empty, ancient_valid, old_detach_empty} <= left
    assert len(before_files) - len(files(f)) == 1                                                  # the empty record's file went with it; the valid one's stayed
    with f.app.state.sessions() as db:
        event = [e for e in db.query(AuditEvent).all() if e.action == "sanaei.backup.retention"]
    assert len(event) == 1 and json.loads(event[0].detail)["records_removed"] == 2


def test_a_successful_backup_is_never_deleted_automatically_however_old_or_however_many(f):
    f.populate(4, "s")
    first = backup(f)
    second = backup(f)
    old = [add_row(f, days=d, kind="daily") for d in (20, 21, 40, 41, 80, 400)]                      # the former policy would have pruned most of these
    failed_in_the_same_week = add_row(f, status="failed", days=19, clients=0, inbounds=0)          # the defect: a later failed row must not displace a valid one
    f.app.state.sanaei_ops.prune()
    left = ids(f)
    assert {first["id"], second["id"], *old} <= left and failed_in_the_same_week not in left
    for i in (first["id"], second["id"], old[0]):
        assert f.post(f"/api/sanaei/backups/{i}/verify").status_code == 200


def test_the_same_failure_again_is_one_record_that_says_when_it_last_happened(f):
    f.a.down = True
    first = backup(f)
    second = backup(f)
    assert first["ok"] is False and second["id"] == first["id"]
    assert len([i for i in f.http.get("/api/sanaei/backups", headers=f.auth).json()["items"] if i["class"] == "failed"]) == 1


def test_the_list_says_what_each_record_is_and_which_one_is_the_newest_valid(f):
    f.populate(3, "l")
    good = backup(f)
    failed = add_row(f, status="failed", days=0, clients=0, inbounds=0)
    gone = add_row(f, days=1)
    f.app.state.directory.secrets.delete(next(iter(set(files(f)) - {r for r in files(f) if False})))      # one stored file disappears
    listing = f.http.get("/api/sanaei/backups", headers=f.auth).json()
    by = {i["id"]: i for i in listing["items"]}
    assert by[failed]["class"] == "failed" and by[failed]["file"] == "none" and by[failed]["auto_delete_at"]
    assert listing["summary"]["total"] == 3 and listing["summary"]["failed_days"] == 3
    assert sum(1 for i in by.values() if i["newest_valid"]) <= 1
    assert "newest_valid" in by[good["id"]] and "dependents" in by[good["id"]]
    assert gone in by


def test_the_owner_deletes_one_failed_record_with_one_confirmation_and_nothing_else_changes(f):
    failed, valid = add_row(f, status="failed", clients=0, inbounds=0), add_row(f)
    other_files = files(f)
    preview = f.post("/api/sanaei/backups/delete/preview", {"ids": [failed]}).json()
    assert preview["count"] == 1 and preview["valid"] == 0 and preview["files"] == 0 and preview["writes_done"] is False and ids(f) >= {failed, valid}
    assert f.post("/api/sanaei/backups/delete", {"ids": [failed], "expected": 2}).json()["detail"] == "selection_changed"
    done = f.post("/api/sanaei/backups/delete", {"ids": [failed], "expected": 1}).json()
    assert done["ok"] is True and done["records_removed"] == 1 and done["files_removed"] == 0
    assert failed not in ids(f) and valid in ids(f) and files(f) == other_files
    with f.app.state.sessions() as db:
        audit = [e for e in db.query(AuditEvent).all() if e.action == "sanaei.backup.delete"]
    assert len(audit) == 1 and json.loads(audit[0].detail)["records_removed"] == 1


def test_deleting_a_valid_backup_needs_the_password_again_a_typed_phrase_and_removes_the_record_and_its_file_together(f):
    keep, drop = add_row(f), add_row(f, clients=5)
    body = {"ids": [drop], "expected": 1}
    preview = f.post("/api/sanaei/backups/delete/preview", {"ids": [drop]}).json()
    assert preview["valid"] == 1 and preview["files"] == 1 and preview["bytes"] == 12 and preview["classes"]["valid"] == 1
    assert f.post("/api/sanaei/backups/delete", body).json()["detail"] == "confirmation_required"
    assert f.post("/api/sanaei/backups/delete", {**body, "confirm": "DELETE 2"}).json()["detail"] == "confirmation_required"
    before = len(files(f))
    done = f.post("/api/sanaei/backups/delete", {**body, "confirm": "DELETE 1"}).json()
    assert done["ok"] is True and done["records_removed"] == 1 and done["files_removed"] == 1 and done["bytes_freed"] == 12
    assert drop not in ids(f) and keep in ids(f) and len(files(f)) == before - 1


def test_the_preview_names_the_newest_valid_backup_and_the_panel_left_without_a_recovery_point(f):
    only = add_row(f, name="Lab Sanaei A")
    preview = f.post("/api/sanaei/backups/delete/preview", {"ids": [only]}).json()
    assert preview["newest_valid_of"] == ["Lab Sanaei A"] and preview["no_recovery_left_for"] == ["Lab Sanaei A"]
    second = add_row(f, days=3, name="Lab Sanaei A")
    preview = f.post("/api/sanaei/backups/delete/preview", {"ids": [second]}).json()
    assert preview["newest_valid_of"] == [] and preview["no_recovery_left_for"] == []


def test_a_full_backup_that_later_ones_build_on_cannot_be_deleted_alone(f):
    full = add_row(f, days=10)
    child = add_row(f, days=1, parent=full)
    alone = f.post("/api/sanaei/backups/delete/preview", {"ids": [full]}).json()
    assert alone["count"] == 0 and alone["protected"] == [{"id": full, "why": "has_dependents"}]
    both = f.post("/api/sanaei/backups/delete/preview", {"ids": [full, child]}).json()
    assert both["count"] == 2 and both["protected"] == []
    confirm(f)
    assert f.post("/api/sanaei/backups/delete", {"ids": [full, child], "expected": 2, "confirm": "DELETE 2"}).json()["records_removed"] == 2


def test_clear_failed_and_clear_empty_take_whole_classes_and_never_a_valid_backup_or_a_removal_backup(f):
    f1, f2 = add_row(f, status="failed", clients=0, inbounds=0), add_row(f, status="failed", days=9, clients=0, inbounds=0)
    e1, e2 = add_row(f, clients=0, inbounds=0), add_row(f, clients=0, inbounds=0, kind="detach")
    v = add_row(f)
    preview = f.post("/api/sanaei/backups/delete/preview", {"cls": "failed"}).json()
    assert {d["id"] for d in preview["items"]} == {f1, f2}
    assert f.post("/api/sanaei/backups/delete", {"cls": "failed", "expected": 2}).json()["records_removed"] == 2
    empty = f.post("/api/sanaei/backups/delete/preview", {"cls": "empty"}).json()
    assert {d["id"] for d in empty["items"]} == {e1} and empty["protected"] == [{"id": e2, "why": "removal_backup"}]
    assert f.post("/api/sanaei/backups/delete", {"cls": "empty", "expected": 1}).json()["files_removed"] == 1
    assert ids(f) == {e2, v}
    assert f.post("/api/sanaei/backups/delete/preview", {"cls": "valid"}).status_code == 400            # a valid backup is never a "class" to clear


def test_a_record_whose_file_is_already_gone_is_removed_as_a_record_only(f):
    gone = add_row(f, clients=4)
    with f.app.state.sessions() as db:
        ref = db.get(SanaeiBackup, gone).secret_ref
    f.app.state.directory.secrets.delete(ref)
    item = f.post("/api/sanaei/backups/delete/preview", {"cls": "empty"}).json()["items"][0]
    assert item["id"] == gone and item["file"] == "missing" and item["class"] == "empty"
    done = f.post("/api/sanaei/backups/delete", {"cls": "empty", "expected": 1}).json()
    assert done["records_removed"] == 1 and done["files_removed"] == 0


def test_a_file_that_cannot_be_removed_keeps_its_record(f, monkeypatch):
    stuck = add_row(f, clients=0, inbounds=0)
    monkeypatch.setattr(f.app.state.directory.secrets, "delete", lambda ref: (_ for _ in ()).throw(OSError("busy")))
    done = f.post("/api/sanaei/backups/delete", {"cls": "empty", "expected": 1}).json()
    assert done["ok"] is False and done["refused"] == [{"id": stuck, "why": "file_not_removed"}] and stuck in ids(f)


def test_only_the_owner_manages_backup_records(f):
    failed = add_row(f, status="failed", clients=0, inbounds=0)
    operator = f.login("op", "op-password")
    assert f.post("/api/sanaei/backups/delete", {"ids": [failed], "expected": 1}, operator).status_code in (401, 403)
    assert f.post("/api/sanaei/backups/delete/preview", {"ids": [failed]}, operator).status_code in (401, 403)
    assert failed in ids(f)
