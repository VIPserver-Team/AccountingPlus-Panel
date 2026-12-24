"""The real apply spent 12 minutes hashing 6,682 passwords before its first customer was counted, so the page showed "0 of 6687 customers" the whole time.
Hashing is now its own stage with its own counter, reported before the customer stage; a rehearsal (which does not hash) reports only customers."""
from sqlalchemy import select

from ng.imports import service as import_service
from ng.models import Admin
from tests.test_ibsng_import import client
from tests.test_ibsng_ownership_fix import shared_group_file
from tests.test_ibsng_owner_import import upload


def secrets_of(count):
    return {"users": {str(i): {"kind": "plaintext", "value": f"pw{i}-secret"} for i in range(count)}}


def test_hashing_reports_its_own_counter_from_zero_to_the_last_password(monkeypatch):
    monkeypatch.setattr(import_service, "hash_password", lambda value: "digest:" + value)
    secrets = secrets_of(250)
    secrets["users"]["300"] = {"kind": "plaintext", "value": "has a space"}          # never hashed
    secrets["users"]["301"] = {"kind": "ntlm", "value": "0" * 32}                   # not a plaintext password
    events = []
    digests = import_service._hash_passwords(secrets, {"users:0"}, lambda stage, **extra: events.append((stage, extra["done"], extra["total"])))
    assert events == [("hashing", done, 249) for done in (0, *range(25, 249, 25), 249)]                      # source 0 is already imported (249 left)
    assert [e[1] for e in events][:3] == [0, 25, 50] and events[-1] == ("hashing", 249, 249)
    assert len(digests) == 249 and digests["1"] == "digest:pw1-secret" and "0" not in digests and "300" not in digests


def test_nothing_to_hash_reports_nothing_and_a_missing_callback_still_works(monkeypatch):
    monkeypatch.setattr(import_service, "hash_password", lambda value: "digest:" + value)
    events = []
    assert import_service._hash_passwords({"users": {}}, set(), lambda stage, **extra: events.append(stage)) == {}
    assert events == []
    assert import_service._hash_passwords(secrets_of(3), set()) == {str(i): f"digest:pw{i}-secret" for i in range(3)}


def owner_of(app):
    with app.state.sessions() as db:
        owner = db.scalar(select(Admin).where(Admin.username == "owner"))
        db.expunge(owner)
    return owner


def test_apply_reports_the_hashing_stage_before_any_customer_and_a_rehearsal_does_not_hash():
    http, auth, app = client()
    batch = upload(http, auth, shared_group_file())
    owner = owner_of(app)
    rehearsal = []
    app.state.imports.dry_run(owner, batch, progress=lambda stage, **extra: rehearsal.append(stage))
    assert rehearsal and set(rehearsal) == {"customers"}                                  # a rehearsal uses fast stand-in digests: no hashing stage
    events = []
    app.state.imports.apply(owner, batch, True, "import-customers", True, progress=lambda stage, **extra: events.append((stage, extra.get("done"), extra.get("total"))))
    stages = [event[0] for event in events]
    assert events[0] == ("hashing", 0, 12)                                                # the first thing an apply reports: how many passwords it will hash
    first_customer = stages.index("customers")
    assert set(stages[:first_customer]) == {"hashing"} and set(stages[first_customer:]) == {"customers"}
    assert events[first_customer - 1] == ("hashing", 12, 12)                              # all hashed before the first customer is counted
    assert events[first_customer] == ("customers", 0, 12)
