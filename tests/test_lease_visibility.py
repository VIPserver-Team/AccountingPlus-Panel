"""A lease is not an online user, and what is done about one that nobody confirms.

The scenario is the production one: a customer (Ho3in) has an Access-Accept the router never followed with an Accounting-Start, and the Online Users page listed it as if
the customer were connected (state leased, no IP, no start time, 0 B). These tests pin down: what the primary list shows, how a pending lease is described, that the
automatic expiry never closes a session the router still lists or a lease of unknown age, that the Owner's cleanup rechecks everything atomically, and that a delayed
Accounting packet can neither be lost nor touch a newer session.
"""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from ng.models import AuditEvent, RadiusSession
from tests.test_lease_expiry import RADIUS, accounting, age, build, login, states


def listing(http, auth, **query):
    return http.get("/api/sessions", headers=auth, params={"open_only": "true", **query}).json()["items"]


def router_shows(app, *rows):
    """The router's own active list as the last good read saw it: rows are (acct_session_id, username)."""
    ids = {acct: name.lower() for acct, name in rows}
    view = {"at": datetime.now(timezone.utc), "age_seconds": 4, "ids": ids, "names": frozenset(ids.values())}
    app.state.management.router_view = lambda nas_id, max_age=90.0: view


def router_silent(app):
    app.state.management.router_view = lambda nas_id, max_age=90.0: None


def only_session(app):
    with app.state.sessions() as db:
        return db.scalar(select(RadiusSession))


def clear(http, auth, row, **over):
    body = {"confirm": True, "acct_session_id": row.acct_session_id, "leased_at": row.leased_at.isoformat() if row.leased_at else None, **over}
    return http.post(f"/api/sessions/{row.id}/lease/clear", headers=auth, json=body)


def diagnose(http, auth, row):
    return http.get(f"/api/sessions/{row.id}/lease", headers=auth).json()


def clear_leased_at(app):
    """Turn the lease into one from before the lease clock existed (what production's Ho3in lease is)."""
    with app.state.sessions() as db:
        db.scalar(select(RadiusSession)).leased_at = None
        db.commit()


# ============================================================================================================ what Online Users shows

def test_a_lease_is_not_listed_as_an_online_user_but_is_listed_as_pending_on_request():
    app, http, auth = build()
    login(http, 1)
    assert listing(http, auth) == []                                                           # the primary list: nobody is connected
    pending = listing(http, auth, include_pending=True)
    assert [(i["username"], i["state"], i["phase"]) for i in pending] == [("alice", "leased", "pending")]
    assert pending[0]["pending"]["verdict"] == "waiting" and pending[0]["started_at"] is None and pending[0]["framed_ip"] is None
    dashboard = http.get("/api/overview", headers=auth).json()
    assert dashboard["online_sessions"] == 0 and dashboard["online_customers"] == 0


def test_the_customer_is_online_only_when_the_router_confirmed_a_session():
    app, http, auth = build()
    granted = login(http, 1)
    customers = lambda **q: http.get("/api/customers", headers=auth, params=q).json()["items"]
    assert [c["online"] for c in customers()] == [False] and customers(presence="online") == [] and len(customers(presence="offline")) == 1
    record = http.get(f"/api/customers/{customers()[0]['id']}", headers=auth).json()
    assert record["online"] is False and record["online_sessions"] == [] and [s["state"] for s in record["pending_sessions"]] == ["leased"]
    assert accounting(http, "Start", 1, granted["class"], 1)["state"] == "open"
    assert [c["online"] for c in customers()] == [True] and len(customers(presence="online")) == 1
    established = listing(http, auth)
    assert [(i["phase"], i["state"]) for i in established] == [("established", "open")]
    assert http.get("/api/overview", headers=auth).json()["online_sessions"] == 1
    again = http.get(f"/api/customers/{customers()[0]['id']}", headers=auth).json()
    assert again["online"] is True and len(again["online_sessions"]) == 1 and again["pending_sessions"] == []


def test_uncertain_and_closing_sessions_are_still_listed_as_established():
    app, http, auth = build()
    granted = login(http, 1)
    accounting(http, "Start", 1, granted["class"], 1)
    with app.state.sessions() as db:
        db.scalar(select(RadiusSession)).state = "uncertain"
        db.commit()
    assert [(i["state"], i["phase"]) for i in listing(http, auth)] == [("uncertain", "established")]
    with app.state.sessions() as db:
        db.scalar(select(RadiusSession)).state = "closing"
        db.commit()
    assert [(i["state"], i["phase"]) for i in listing(http, auth)] == [("closing", "established")]


# ============================================================================================================ telling the three kinds of unconfirmed lease apart

def test_a_young_lease_is_waiting_an_old_one_abandoned_and_one_the_router_lists_is_live():
    app, http, auth = build()
    login(http, 1)
    router_silent(app)
    row = only_session(app)
    first = diagnose(http, auth, row)
    assert first["verdict"] == "waiting" and first["can_clear"] is False and first["reason"] == "within_window" and first["accounting_seen"] is False
    age(app, 10)
    row = only_session(app)
    old = diagnose(http, auth, row)
    assert old["verdict"] == "abandoned" and old["basis"] == "age" and old["can_clear"] is True and old["age_seconds"] >= 600 and old["router"]["consulted"] is False
    router_shows(app, ("s1", "alice"))
    live = diagnose(http, auth, row)
    assert live["verdict"] == "live_on_router" and live["can_clear"] is False and live["reason"] == "router_lists_it" and live["router"]["lists_it"] is True
    router_shows(app, ("other", "someone"))
    gone = diagnose(http, auth, row)
    assert gone["verdict"] == "abandoned" and gone["router"] == {"consulted": True, "lists_it": False, "read_age_seconds": 4}


def test_a_lease_from_before_the_clock_has_no_age_and_needs_the_routers_own_read_as_proof():
    app, http, auth = build()
    login(http, 1)
    clear_leased_at(app)
    row = only_session(app)
    router_silent(app)
    unknown = diagnose(http, auth, row)
    assert unknown["verdict"] == "unknown_age" and unknown["age_seconds"] is None and unknown["can_clear"] is False and unknown["reason"] == "needs_router_proof"
    router_shows(app, ("s1", "alice"))
    assert diagnose(http, auth, row)["verdict"] == "live_on_router"
    router_shows(app, ("zzz", "someone"))
    proven = diagnose(http, auth, row)
    assert proven["verdict"] == "abandoned" and proven["basis"] == "router_read" and proven["can_clear"] is True


def test_a_lease_without_an_acct_session_id_is_matched_by_user_name_on_the_router():
    app, http, auth = build()
    login(http, 1)
    with app.state.sessions() as db:
        db.scalar(select(RadiusSession)).acct_session_id = None
        db.commit()
    row = only_session(app)
    router_shows(app, ("abc", "Alice"))
    assert diagnose(http, auth, row)["router"]["lists_it"] is True                            # same user listed (case-insensitive): treated as live, not abandoned


def test_the_diagnostic_shows_the_owners_earlier_kick_attempts():
    app, http, auth = build()
    login(http, 1)
    row = only_session(app)
    with app.state.sessions() as db:
        app.state.directory._audit(db, None, "session.disconnect", "session", row.id, {"method": "radius", "result": "nak", "error_cause": 406})
        db.commit()
    attempts = diagnose(http, auth, row)["kick_attempts"]
    assert [(a["method"], a["result"], a["error_cause"]) for a in attempts] == [("radius", "nak", 406)]


# ============================================================================================================ the automatic expiry never closes what might be real

def test_the_automatic_expiry_leaves_a_stale_lease_the_router_still_lists():
    app, http, auth = build()
    login(http, 1)
    age(app, 10)
    router_shows(app, ("s1", "alice"))
    assert app.state.policy.expire_stale_leases() == 0 and states(app) == [("s1", "leased", None)]       # the Start was lost, the session is live
    assert login(http, 2)["reason"] == "session_cap"                                                        # and it keeps its seat
    router_shows(app, ("zzz", "someone"))
    assert app.state.policy.expire_stale_leases() == 1 and states(app) == [("s1", "closed", "lease_expired")]
    assert login(http, 3)["decision"] == "accept"


def test_a_stale_lease_does_not_block_a_reconnection_when_the_router_does_not_list_it():
    app, http, auth = build()
    login(http, 1)
    age(app, 10)
    router_silent(app)
    again = login(http, 2)
    assert again["decision"] == "accept"                                                                    # the cap of one was held by an abandoned lease: released under the lock
    assert states(app) == [("s1", "closed", "lease_expired"), ("s2", "leased", None)]


def test_a_lease_of_unknown_age_is_never_closed_by_the_expiry_or_by_a_login():
    app, http, auth = build()
    login(http, 1)
    clear_leased_at(app)
    router_shows(app, ("zzz", "someone"))
    assert app.state.policy.expire_stale_leases() == 0
    assert login(http, 2)["reason"] == "session_cap"
    assert states(app) == [("s1", "leased", None)]


# ============================================================================================================ the Owner's reviewed cleanup of one lease

def test_only_the_owner_may_read_the_diagnostic_or_clear_a_lease():
    app, http, auth = build()
    login(http, 1)
    age(app, 10)
    row = only_session(app)
    with app.state.sessions() as db:
        reseller_id = db.scalar(select(RadiusSession.customer_id))
    app.state.directory.create_admin("ops", "ops-password", "reseller_admin", http.get("/api/resellers", headers=auth).json()["items"][0]["id"])
    token = http.post("/api/login", json={"username": "ops", "password": "ops-password"}).json()["token"]
    other = {"Authorization": f"Bearer {token}"}
    assert http.get(f"/api/sessions/{row.id}/lease", headers=other).status_code == 403
    assert clear(http, other, row).status_code == 403
    assert http.get(f"/api/sessions/{row.id}/lease").status_code == 401
    assert states(app) == [("s1", "leased", None)]


def test_clearing_needs_confirmation_and_the_lease_the_owner_reviewed():
    app, http, auth = build()
    login(http, 1)
    age(app, 10)
    router_silent(app)
    row = only_session(app)
    unconfirmed = clear(http, auth, row, confirm=False)
    assert unconfirmed.status_code == 400 and unconfirmed.json()["detail"] == "lease_clear_not_confirmed"
    assert clear(http, auth, row, acct_session_id="another").json() == {"ok": False, "reason": "lease_changed", "state": "leased"}
    assert clear(http, auth, row, leased_at="2026-01-01T00:00:00+00:00").json()["reason"] == "lease_changed"
    assert states(app) == [("s1", "leased", None)]


def test_a_lease_is_cleared_only_when_the_evidence_says_abandoned_and_it_is_audited():
    app, http, auth = build()
    login(http, 1)
    router_silent(app)
    row = only_session(app)
    assert clear(http, auth, row).json()["reason"] == "within_window"                                        # too young: still waiting for the router
    age(app, 10)
    row = only_session(app)
    router_shows(app, ("s1", "alice"))
    assert clear(http, auth, row).json()["reason"] == "router_lists_it"                                      # the router has it: it is real
    router_silent(app)
    done = clear(http, auth, row).json()
    assert done == {"ok": True, "reason": "lease_cleared", "basis": "age", "state": "closed"}
    assert states(app) == [("s1", "closed", "lease_cleared")]
    with app.state.sessions() as db:
        event = db.scalar(select(AuditEvent).where(AuditEvent.action == "session.lease_cleared"))
        assert event.target_id == row.id and event.actor_id and '"username": "alice"' in event.detail and '"basis": "age"' in event.detail
    assert clear(http, auth, row).json()["reason"] == "not_an_unconfirmed_lease"                              # a second click closes nothing more


def test_a_lease_of_unknown_age_is_cleared_only_with_the_routers_read_as_proof():
    app, http, auth = build()
    login(http, 1)
    clear_leased_at(app)
    row = only_session(app)
    router_silent(app)
    assert clear(http, auth, row).json()["reason"] == "needs_router_proof"
    router_shows(app, ("s1", "alice"))
    assert clear(http, auth, row).json()["reason"] == "router_lists_it"
    router_shows(app, ("zzz", "someone"))
    assert clear(http, auth, row).json() == {"ok": True, "reason": "lease_cleared", "basis": "router_read", "state": "closed"}
    assert login(http, 2)["decision"] == "accept"


def test_a_session_confirmed_after_the_owner_looked_is_never_closed():
    app, http, auth = build()
    granted = login(http, 1)
    age(app, 10)
    router_silent(app)
    row = only_session(app)
    assert diagnose(http, auth, row)["can_clear"] is True                                                    # what the Owner reviewed
    assert accounting(http, "Start", 1, granted["class"], 1)["state"] == "open"                              # the router's Start arrives before the click
    result = clear(http, auth, row).json()
    assert result == {"ok": False, "reason": "not_an_unconfirmed_lease", "state": "open"}
    assert states(app) == [("s1", "open", None)]


def test_a_delayed_start_after_a_cleanup_brings_the_session_back_and_never_touches_a_newer_one():
    app, http, auth = build()
    old = login(http, 1)
    age(app, 10)
    router_silent(app)
    assert clear(http, auth, only_session(app)).json()["ok"] is True
    newer = login(http, 2)                                                                                   # the customer reconnected meanwhile
    assert newer["decision"] == "accept"
    assert accounting(http, "Start", 2, newer["class"], 1)["state"] == "open"
    late = accounting(http, "Start", 1, old["class"], 1, octets=500)                                         # the first attempt's Start finally arrives
    assert late["ok"] is True
    with app.state.sessions() as db:
        rows = {r.acct_session_id: r for r in db.scalars(select(RadiusSession)).all()}
    assert rows["s2"].state == "open" and rows["s2"].alarm is None and rows["s2"].disconnect_status == "none"       # the newer session is untouched
    assert rows["s1"].state == "open" and rows["s1"].alarm == "admission_exceeded" and rows["s1"].disconnect_status == "requested"     # the late one is accounted for, over the cap
    assert rows["s1"].billed_in == 500


def test_a_delayed_start_after_a_cleanup_with_room_under_the_cap_is_simply_restored():
    app, http, auth = build()
    old = login(http, 1)
    age(app, 10)
    router_silent(app)
    assert clear(http, auth, only_session(app)).json()["ok"] is True
    assert accounting(http, "Start", 1, old["class"], 1, octets=7)["ok"] is True
    with app.state.sessions() as db:
        row = db.scalar(select(RadiusSession))
    assert (row.state, row.close_reason, row.alarm, row.billed_in) == ("open", None, "late_start_after_lease_expiry", 7)
    assert listing(http, auth)[0]["phase"] == "established"


def test_the_access_accept_audit_now_names_the_lease_it_created():
    app, http, auth = build()
    login(http, 1)
    row = only_session(app)
    with app.state.sessions() as db:
        accepts = [e.detail for e in db.scalars(select(AuditEvent).where(AuditEvent.action == "radius.accept")).all()]
    assert accepts and f'"session": "{row.id}"' in accepts[-1]


def test_online_pages_count_scoped_rows_and_keep_pending_separate():
    app, http, auth = build()
    auth_response = login(http, 1)
    path = "/api/sessions"
    page = {"page": 1, "page_size": 1, "open_only": True, "include_pending": True}
    get = lambda **params: http.get(path, headers=auth, params={**page, **params}).json()
    assert get(phase="established") == {"items": [], "total": 0, "page": 1, "page_size": 1}
    pending = get(phase="pending", q="ALI")
    assert pending["total"] == 1 and pending["items"][0]["pending"]["verdict"] == "waiting"
    assert get(phase="pending", q="%")["total"] == 0
    assert get(phase="pending", ras="other-ras")["total"] == 0
    accounting(http, "Start", 1, auth_response["class"], 1)
    first = get(phase="established", protocol="unknown")
    assert first["total"] == 1 and first["items"][0]["username"] == "alice"
    assert get(phase="established", page=2) == {"items": [], "total": 1, "page": 2, "page_size": 1}
    assert get(phase="pending")["total"] == 0
    assert http.get(path, headers=auth, params={**page, "page_size": 201}).status_code == 422
