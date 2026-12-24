"""The Owner's side of the global Multi-Login policy: settings, the customers it applies to, what it sees for one customer, and what it has recorded. Enforcing for every customer is
never a side effect: it needs the confirmation phrase."""
import pytest

from ng.domain import concurrency
from ng.models import Customer, RadiusSession
from ng.timeutil import utcnow
from test_client_api import World


@pytest.fixture()
def world(tmp_path):
    w = World(tmp_path)
    w.customer("alice")
    w.customer("bob")
    return w


def put(world, **body):
    return world.http.put("/api/concurrency", headers=world.admin, json={"mode": "off", "scope": "selected", **body})


def test_the_policy_is_off_and_empty_until_the_owner_turns_it_on(world):
    got = world.http.get("/api/concurrency", headers=world.admin).json()
    assert got["mode"] == "off" and got["scope"] == "selected" and got["selected"] == [] and got["report"]["counts"] == {"concurrency.would_deny": 0, "concurrency.denied": 0}
    assert got["confirm_phrase"] == concurrency.CONFIRM_ALL


def test_monitor_for_selected_customers_is_set_without_a_confirmation(world):
    assert put(world, mode="monitor").status_code == 200
    added = world.http.put("/api/concurrency/scope", headers=world.admin, json={"add": ["alice", "nobody"], "remove": []}).json()
    assert added["selected"] == ["alice"] and added["unknown"] == ["nobody"]
    removed = world.http.put("/api/concurrency/scope", headers=world.admin, json={"add": [], "remove": ["alice"]}).json()
    assert removed["selected"] == []


def test_enforcing_for_every_customer_needs_the_confirmation_phrase(world):
    refused = put(world, mode="enforce", scope="all")
    assert refused.status_code == 400 and "concurrency_confirmation_required" in refused.text
    assert world.http.get("/api/concurrency", headers=world.admin).json()["mode"] == "off"             # nothing changed
    assert put(world, mode="enforce", scope="all", confirm="yes please").status_code == 400
    ok = put(world, mode="enforce", scope="all", confirm=concurrency.CONFIRM_ALL)
    assert ok.status_code == 200 and ok.json()["mode"] == "enforce" and ok.json()["scope"] == "all"
    assert put(world, mode="enforce", scope="selected").status_code == 200                           # narrowing needs no confirmation


def test_values_are_validated(world):
    assert put(world, mode="kick").status_code == 400
    assert put(world, mode="monitor", scope="everyone").status_code == 400
    assert put(world, mode="monitor", stale_seconds=5).status_code == 400
    assert put(world, mode="monitor", hold_seconds=99999).status_code == 400
    good = put(world, mode="monitor", stale_seconds=300, evidence_seconds=120, hold_seconds=60).json()
    assert (good["stale_seconds"], good["evidence_seconds"], good["hold_seconds"]) == (300, 120, 60)


def test_only_an_owner_can_change_it(world):
    world.app.state.directory.create_admin("watcher", "watcher-password", "auditor", world.reseller)
    token = world.http.post("/api/login", json={"username": "watcher", "password": "watcher-password"}).json()["token"]
    watcher = {"Authorization": "Bearer " + token}
    assert world.http.put("/api/concurrency", headers=watcher, json={"mode": "monitor", "scope": "selected"}).status_code == 403
    assert world.http.put("/api/concurrency/scope", headers=watcher, json={"add": ["alice"], "remove": []}).status_code == 403
    assert world.http.get("/api/concurrency").status_code in (401, 403)


def test_the_customer_view_shows_what_the_policy_sees_and_the_report_what_it_did(world):
    put(world, mode="enforce")
    world.http.put("/api/concurrency/scope", headers=world.admin, json={"add": ["alice"], "remove": []})
    cid = world.customer_row("alice").id
    with world.app.state.sessions() as db:
        db.get(Customer, cid).session_cap_override = 1                       # an explicit override of 1 on a customer whose group says 1 too: still an override
        db.add(RadiusSession(id="r1", customer_id=cid, nas_id="n", boot_id=1, attempt_key="k", state="open", username="alice", last_event_at=utcnow(), started_at=utcnow(), access_protocol="sstp"))
        db.commit()
    seen = world.http.get(f"/api/customers/{cid}/concurrency", headers=world.admin).json()
    assert seen["in_scope"] is True and seen["mode"] == "enforce" and seen["active"][0]["kind"] == "radius"
    assert seen["count"] == 1 and seen["maximum"] == 1 and seen["complete"] is True and seen["coverage"]["classic"] == "authoritative"
    assert seen["effective"]["multi_login"]["value"] == 1 and seen["effective"]["multi_login"]["source"] == "customer"        # an override, even though it equals the group's value
    tokens = world.tokens("alice")
    listing = world.services(tokens)
    world.intent(tokens, listing["services"][0]["id"], listing["revision"])                  # refused: the allowance (1) is used
    report = world.http.get("/api/concurrency", headers=world.admin).json()["report"]
    assert report["counts"]["concurrency.denied"] == 0                                       # the legacy RADIUS cap answered first (the same words), so no policy event is written for it
    assert report["events"] == []
