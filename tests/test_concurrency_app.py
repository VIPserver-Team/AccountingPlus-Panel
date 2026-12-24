"""The global Multi-Login policy as the customer app meets it: connect-intent and profile. Phones are separate app sign-ins; the policy decides at the moment the app asks to connect,
atomically with the profile hand-out. Simulated: no tunnel is opened; the evidence rows are what the observation jobs and the RADIUS engine write."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from ng.domain import concurrency
from ng.models import AuditEvent, ClientIntent, ClientSession, ConcurrencyScope, ConcurrencySettings, Customer, RadiusSession, WgPeer, WgPlacement
from ng.timeutil import utcnow
from test_client_api import World

PASSWORD = "Pa55-word"


@pytest.fixture()
def world(tmp_path):
    w = World(tmp_path)
    w.customer("alice", password=PASSWORD)
    w.customer("bob", password=PASSWORD)
    return w


def policy(world, mode, scope="selected", **windows):
    with world.app.state.sessions() as db:
        row = db.get(ConcurrencySettings, "default") or ConcurrencySettings(id="default")
        row.mode, row.scope = mode, scope
        for key, value in windows.items():
            setattr(row, key, value)
        db.merge(row)
        db.commit()


def choose(world, *names):
    with world.app.state.sessions() as db:
        for name in names:
            db.merge(ConcurrencyScope(customer_id=world.customer_row(name).id))
        db.commit()


def first_service(world, tokens):
    listing = world.services(tokens)
    return listing["services"][0]["id"], listing["revision"]


def connect(world, tokens):
    service, revision = first_service(world, tokens)
    return world.intent(tokens, service, revision), service, revision


def test_off_lets_two_phones_connect(world):
    a, b = world.tokens("alice", PASSWORD), world.tokens("alice", PASSWORD)
    decision_a, service, revision = connect(world, a)
    assert decision_a["state"] == "ALLOWED"
    assert world.profile(a, service, decision_a["intent_id"], revision).status_code == 200
    assert connect(world, b)[0]["state"] == "ALLOWED"


def test_enforce_refuses_the_extra_phone_when_the_allowance_is_used(world):
    policy(world, "enforce")
    choose(world, "alice")
    a, b = world.tokens("alice", PASSWORD), world.tokens("alice", PASSWORD)
    decision_a, service, revision = connect(world, a)
    assert world.profile(a, service, decision_a["intent_id"], revision).status_code == 200      # phone A is given a profile: that is an admission
    refused = connect(world, b)[0]
    assert refused["state"] == "ONLINE_LIMIT_REACHED" and refused["reason"] == concurrency.LIMIT_REACHED and refused["active"] == 1 and refused["maximum"] == 1
    with world.app.state.sessions() as db:
        rows = db.scalars(select(AuditEvent).where(AuditEvent.action == "concurrency.denied")).all()
        assert len(rows) == 1 and "app_admission" in rows[0].detail and "alice-password" not in rows[0].detail and PASSWORD not in rows[0].detail


def test_the_same_phone_may_reconnect_and_change_protocol(world):
    policy(world, "enforce")
    choose(world, "alice")
    a = world.tokens("alice", PASSWORD)
    decision, service, revision = connect(world, a)
    assert world.profile(a, service, decision["intent_id"], revision).status_code == 200
    again = connect(world, a)[0]                                     # its own admission is not another connection
    assert again["state"] == "ALLOWED"


def test_a_race_between_two_phones_is_decided_when_the_profile_is_handed_out(world):
    """Both phones were told yes at connect-intent (nothing was admitted yet); only one can then be given a profile."""
    policy(world, "enforce")
    choose(world, "alice")
    a, b = world.tokens("alice", PASSWORD), world.tokens("alice", PASSWORD)
    decision_a, service, revision = connect(world, a)
    decision_b = connect(world, b)[0]
    assert decision_a["state"] == "ALLOWED" and decision_b["state"] == "ALLOWED"
    assert world.profile(a, service, decision_a["intent_id"], revision).status_code == 200
    late = world.profile(b, service, decision_b["intent_id"], revision)
    assert late.status_code == 409 and late.json()["error"]["code"] == "ONLINE_LIMIT_REACHED" and late.json()["error"]["reason"] == concurrency.LIMIT_REACHED


def test_a_radius_session_and_a_wireguard_peer_use_the_allowance_of_two(world):
    """Multi-Login 2 (customer override): one Classic session and one live WireGuard peer fill it, and the app's request is the third connection."""
    policy(world, "enforce")
    choose(world, "alice")
    cid = world.customer_row("alice").id
    with world.app.state.sessions() as db:
        db.get(Customer, cid).session_cap_override = 2                                        # the legacy RADIUS cap alone would let this through: the refusal is the shared allowance's
        db.add(RadiusSession(id="r1", customer_id=cid, nas_id="n", boot_id=1, attempt_key="k", state="open", username="alice", last_event_at=utcnow(), started_at=utcnow(), access_protocol="sstp"))
        db.add(WgPeer(id="pw", name="alice", group_id="g", customer_id=cid, public_key="k", private_ref="r", tunnel_address="10.0.0.2/32", enabled=1, marker="mw"))
        db.flush()
        db.add(WgPlacement(id="plw", peer_id="pw", server_id="s", actual_state="present", handshake_seconds=15, observed_at=utcnow() - timedelta(seconds=5)))
        db.commit()
    refused = connect(world, world.tokens("alice", PASSWORD))[0]
    assert refused["state"] == "ONLINE_LIMIT_REACHED" and refused["reason"] == concurrency.LIMIT_REACHED and refused["active"] == 2 and refused["maximum"] == 2


def test_a_cap_of_two_admits_two_phones_and_refuses_the_third(world):
    policy(world, "enforce")
    choose(world, "alice")
    with world.app.state.sessions() as db:
        db.get(Customer, world.customer_row("alice").id).session_cap_override = 2
        db.commit()
    a, b, c = (world.tokens("alice", PASSWORD) for _ in range(3))
    decision_a, service, revision = connect(world, a)
    assert world.profile(a, service, decision_a["intent_id"], revision).status_code == 200
    decision_b = connect(world, b)[0]
    assert decision_b["state"] == "ALLOWED"                                               # 1 of 2 used
    assert world.profile(b, service, decision_b["intent_id"], revision).status_code == 200
    refused = connect(world, c)[0]
    assert refused["state"] == "ONLINE_LIMIT_REACHED" and refused["active"] == 2 and refused["maximum"] == 2


def test_a_cap_of_one_says_the_allowance_is_used_without_naming_a_device(world):
    """The existing RADIUS cap now answers in the same words, with the two numbers, so the app can word it. Policy off."""
    with world.app.state.sessions() as db:
        db.add(RadiusSession(id="r2", customer_id=world.customer_row("alice").id, nas_id="n", boot_id=1, attempt_key="k2", state="open", username="alice",
                             last_event_at=utcnow(), started_at=utcnow(), access_protocol="sstp"))
        db.commit()
    refused = connect(world, world.tokens("alice", PASSWORD))[0]
    assert refused["state"] == "ONLINE_LIMIT_REACHED" and refused["reason"] == concurrency.LIMIT_REACHED and refused["active"] == 1 and refused["maximum"] == 1


def test_monitor_never_refuses_but_records(world):
    policy(world, "monitor")
    choose(world, "alice")
    a, b = world.tokens("alice", PASSWORD), world.tokens("alice", PASSWORD)
    decision_a, service, revision = connect(world, a)
    world.profile(a, service, decision_a["intent_id"], revision)
    assert connect(world, b)[0]["state"] == "ALLOWED"
    with world.app.state.sessions() as db:
        assert len(db.scalars(select(AuditEvent).where(AuditEvent.action == "concurrency.would_deny")).all()) == 1


def test_a_customer_outside_the_selection_is_not_held_to_it(world):
    policy(world, "enforce")
    choose(world, "alice")
    a, b = world.tokens("bob", PASSWORD), world.tokens("bob", PASSWORD)
    decision_a, service, revision = connect(world, a)
    world.profile(a, service, decision_a["intent_id"], revision)
    assert connect(world, b)[0]["state"] == "ALLOWED"


def test_an_old_admission_stops_counting_after_the_hold(world):
    policy(world, "enforce", hold_seconds=30)
    choose(world, "alice")
    a, b = world.tokens("alice", PASSWORD), world.tokens("alice", PASSWORD)
    decision_a, service, revision = connect(world, a)
    world.profile(a, service, decision_a["intent_id"], revision)
    with world.app.state.sessions() as db:
        for row in db.scalars(select(ClientIntent)).all():
            row.used_at = utcnow() - timedelta(seconds=300)
        db.commit()
    assert connect(world, b)[0]["state"] == "ALLOWED"


def test_a_failure_of_the_policy_never_refuses_the_app(world, monkeypatch):
    policy(world, "enforce")
    choose(world, "alice")
    monkeypatch.setattr(concurrency, "evaluate", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("source down")))
    assert connect(world, world.tokens("alice", PASSWORD))[0]["state"] == "ALLOWED"


def test_the_decision_without_a_reason_is_unchanged_for_an_old_app(world):
    """An app that does not know `reason` sees the same decision states it always did."""
    decision, _service, _revision = connect(world, world.tokens("alice", PASSWORD))
    assert set(decision) == {"state", "intent_id", "expires_at", "revision", "missing_sources", "uncounted_sources"}


def test_the_asking_sign_ins_own_wireguard_use_is_not_a_second_device(world):
    """Unit-level, with a service map that includes a WireGuard service: a live WireGuard peer blocks another sign-in, but not the sign-in that was handed that very profile."""
    policy(world, "enforce")
    choose(world, "alice")
    cid = world.customer_row("alice").id
    a, b = world.tokens("alice", PASSWORD), world.tokens("alice", PASSWORD)
    with world.app.state.sessions() as db:
        sessions = db.scalars(select(ClientSession).where(ClientSession.customer_id == cid).order_by(ClientSession.created_at)).all()
        id_a, id_b = sessions[0].id, sessions[1].id
        db.add(WgPeer(id="pw", name="alice", group_id="g", customer_id=cid, public_key="k", private_ref="r", tunnel_address="10.0.0.2/32", enabled=1, marker="mw"))
        db.flush()
        db.add(WgPlacement(id="plw", peer_id="pw", server_id="s", actual_state="present", handshake_seconds=15, observed_at=utcnow() - timedelta(seconds=5)))
        db.add(ClientIntent(id="i1", session_id=id_a, service_id="wg-pw", revision="r", expires_at=utcnow(), used_at=utcnow() - timedelta(seconds=600)))
        db.commit()
        mapping = {"wg-pw": "wireguard", "sstp-main": "sstp"}
        mine = concurrency.evaluate(db, cid, utcnow(), channel="app", cap=1, protocol="sstp", own_client_session_id=id_a, protocols_by_service=mapping)
        other = concurrency.evaluate(db, cid, utcnow(), channel="app", cap=1, protocol="sstp", own_client_session_id=id_b, protocols_by_service=mapping)
    assert not mine.would_block                                       # phone A's own WireGuard (the old admission is outside the hold, the peer is its own)
    assert other.would_block and other.reason == concurrency.LIMIT_REACHED and other.active == 1


def test_an_issued_wireguard_profile_cannot_hide_another_peer(world):
    policy(world, "enforce")
    choose(world, "alice")
    cid = world.customer_row("alice").id
    world.tokens("alice", PASSWORD)
    now = utcnow()
    with world.app.state.sessions() as db:
        session = db.scalar(select(ClientSession).where(ClientSession.customer_id == cid))
        for number in (1, 2):
            db.add(WgPeer(id=f"peer-{number}", name=f"alice-{number}", group_id=f"group-{number}", customer_id=cid,
                          public_key=f"key-{number}", private_ref=f"ref-{number}", tunnel_address=f"10.0.{number}.2/32",
                          enabled=1, marker=f"marker-{number}"))
            db.flush()
            db.add(WgPlacement(id=f"placement-{number}", peer_id=f"peer-{number}", server_id=f"server-{number}",
                               actual_state="present", handshake_seconds=15, observed_at=now))
        db.add(ClientIntent(id="issued-first", session_id=session.id, service_id="wg-peer-1", revision="r",
                            expires_at=now, used_at=now - timedelta(seconds=60)))
        db.flush()
        verdict = concurrency.evaluate(db, cid, now, channel="app", cap=1, own_client_session_id=session.id)
        assert verdict.enforced
        assert [(item.kind, item.ref) for item in verdict.blockers] == [("wireguard", "peer-2")]


def test_repeat_profile_handouts_on_one_sign_in_reserve_one_place_for_that_service(world):
    policy(world, "enforce")
    choose(world, "alice")
    first = world.tokens("alice", PASSWORD)
    for _ in range(2):
        decision, service, revision = connect(world, first)
        assert world.profile(first, service, decision["intent_id"], revision).status_code == 200
    other = world.tokens("alice", PASSWORD)
    decision, _, _ = connect(world, other)
    assert decision["state"] == "ONLINE_LIMIT_REACHED" and decision["active"] == 1
