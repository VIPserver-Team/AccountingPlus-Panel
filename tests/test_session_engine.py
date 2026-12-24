from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256

from ng.domain.policy import AdmissionPolicy
from ng.sessions.engine import admit, handle_accounting, note_disconnect_result, note_silence, reconcile
from ng.sessions.memory import MemoryStore
from ng.sessions.types import AcctPacket, ObservedSession
from ng.sessions.usage import total_bytes

NOW = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)


def policy(cap=1, quota=None):
    return AdmissionPolicy("cust", True, None, session_cap=cap, traffic_quota_bytes=quota)


def packet(status, session_id="s1", when=NOW, octets=0, gigawords=0, packet_id=1, class_id="", out=0):
    return AcctPacket(status, "nas", "alice", session_id, when, octets, gigawords, out, 0,
                      authenticator_hex=f"a{packet_id}", packet_id=packet_id, class_id=class_id)


def test_concurrent_admission_cannot_pass_the_cap():
    store = MemoryStore()
    store.boots["nas"] = 1

    def once(index):
        return admit(store, policy(1), "nas", "alice", f"nas|alice|{index}", str(index), 1, NOW).ok

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(once, range(8)))
    assert results.count(True) == 1
    assert store.count_holding("cust") == 1


def test_called_station_names_the_protocol_and_a_port_type_does_not():
    store = MemoryStore()
    leased = admit(store, policy(), "nas", "alice", "k", "s1", 1, NOW).session
    started = handle_accounting(store, AcctPacket(
        "Start", "nas", "alice", "s1", NOW, class_id=leased.id, called_station_id="L2TP",
        nas_port_type="Virtual", service_type="Framed-User",
    ), policy())
    assert started.session.access_protocol == "l2tp"
    later = handle_accounting(store, packet("Interim-Update", packet_id=2, class_id=leased.id), policy())
    assert later.session.access_protocol == "l2tp"
    bare = MemoryStore()
    other = admit(bare, policy(), "nas", "alice", "k2", "s2", 1, NOW).session
    handle_accounting(bare, AcctPacket(
        "Start", "nas", "alice", "s2", NOW, class_id=other.id, nas_port_type="Virtual",
        service_type="Framed-User", called_station_id="192.0.2.55",
    ), policy())
    assert bare.sessions[other.id].access_protocol == ""


def test_silence_and_disconnect_ack_keep_the_seat():
    store = MemoryStore()
    leased = admit(store, policy(), "nas", "alice", "k", "s1", 1, NOW).session
    started = handle_accounting(store, packet("Start", class_id=leased.id), policy())
    assert started.session.state == "open" and started.session.holds_slot
    quiet = note_silence(store, started.session.id)
    assert quiet.session.state == "uncertain" and quiet.session.holds_slot
    acked = note_disconnect_result(store, started.session.id, "ack")
    assert acked.session.state == "closing" and acked.session.holds_slot
    assert acked.session.alarm == "disconnect_ack_waiting_for_stop"
    closed = handle_accounting(store, packet("Stop", class_id=leased.id, packet_id=9, when=NOW + timedelta(seconds=30)), policy())
    assert closed.session.state == "closed" and not closed.session.holds_slot


def test_duplicate_reorder_reset_and_gigawords():
    store = MemoryStore()
    leased = admit(store, policy(quota=2**32), "nas", "alice", "k", "s1", 1, NOW).session
    handle_accounting(store, packet("Start", class_id=leased.id, octets=0), policy(quota=2**32))
    handle_accounting(store, packet("Interim-Update", class_id=leased.id, octets=1000, packet_id=2,
                                    when=NOW + timedelta(seconds=10)), policy(quota=2**32))
    handle_accounting(store, packet("Interim-Update", class_id=leased.id, octets=1000, packet_id=2,
                                    when=NOW + timedelta(seconds=10)), policy(quota=2**32))
    late = handle_accounting(store, packet("Interim-Update", class_id=leased.id, octets=400, packet_id=3,
                                           when=NOW + timedelta(seconds=5)), policy(quota=2**32))
    assert late.session.billed_in == 1000
    wrapped = handle_accounting(store, packet("Interim-Update", class_id=leased.id, octets=5, gigawords=1, packet_id=4,
                                              when=NOW + timedelta(seconds=20)), policy(quota=2**32))
    assert wrapped.session.billed_in == total_bytes(5, 1)
    assert wrapped.disconnect_requested
    reset = handle_accounting(store, packet("Interim-Update", class_id=leased.id, octets=10, gigawords=0, packet_id=5,
                                            when=NOW + timedelta(seconds=30)), policy(quota=2**32 + 100000))
    assert reset.session.billed_in == total_bytes(5, 1) + 10
    assert reset.session.counter_generation == 2


def test_reboot_holds_seats_until_router_readback():
    store = MemoryStore()
    leased = admit(store, policy(), "nas", "alice", "k", "s1", 1, NOW).session
    handle_accounting(store, packet("Start", class_id=leased.id), policy())
    handle_accounting(store, packet("Accounting-Off", session_id="", packet_id=7), policy())
    holding = store.holding_for_nas("nas")
    assert len(holding) == 1 and holding[0].state == "uncertain" and holding[0].holds_slot
    failed = reconcile(store, "nas", [], False, lambda username: "cust")
    assert failed.reason == "reconcile_unavailable"
    assert store.holding_for_nas("nas")[0].state == "uncertain"
    reconcile(store, "nas", [], True, lambda username: "cust")
    assert store.count_holding("cust") == 0


def test_accounting_start_binds_the_single_eap_lease_and_drops_the_duplicate():
    store = MemoryStore()
    first = admit(store, policy(), "nas", "alice", "nas|alice|a", "", 1, NOW).session
    second = admit(store, policy(cap=2), "nas", "alice", "nas|alice|b", "", 1, NOW).session
    first.calling_station_id = second.calling_station_id = "10.1.1.1"
    started = handle_accounting(store, packet("Start", session_id="85400006"), policy(cap=2))
    assert started.session.id == first.id
    assert started.session.acct_session_id == "85400006"
    assert started.session.state == "open"
    assert store.count_holding("cust") == 1
    assert store.get(second.id).state == "closed"
    assert store.get(second.id).close_reason == "duplicate_lease"
    stopped = handle_accounting(store, packet(
        "Stop", session_id="85400006", octets=2058, out=4347, packet_id=2,
        when=NOW + timedelta(seconds=40)), policy(cap=2))
    assert stopped.session.id == first.id
    assert stopped.session.state == "closed"
    assert stopped.session.billed_in == 2058 and stopped.session.billed_out == 4347
    assert store.count_holding("cust") == 0


def test_missing_counters_are_not_a_measured_zero():
    store = MemoryStore()
    leased = admit(store, policy(quota=400), "nas", "alice", "k", "", 1, NOW).session
    handle_accounting(store, packet("Start", session_id="s-missing"), policy(quota=400))
    quiet = handle_accounting(store, AcctPacket(
        "Stop", "nas", "alice", "s-missing", NOW + timedelta(seconds=30),
        authenticator_hex="missing", packet_id=2, counters_present=False,
    ), policy(quota=400))
    assert quiet.session.id == leased.id
    assert quiet.session.alarm == "usage_unverified"
    assert quiet.session.billed_in == 0 and quiet.session.billed_out == 0
    assert store.usage.get("cust", [0, 0, 0])[0] == 0


def test_router_session_without_accounting_is_visible_and_not_invented_as_usage():
    store = MemoryStore()
    store.boots["nas"] = 1
    result = reconcile(store, "nas", [ObservedSession("live", "alice")], True, lambda username: "cust")
    assert "session_on_router_without_accounting" in result.alarms
    session = store.holding_for_nas("nas")[0]
    assert session.state == "uncertain" and session.billed_in == 0 and session.holds_slot


def test_accounting_with_another_username_does_not_mutate_the_bound_session():
    store = MemoryStore()
    leased = admit(store, policy(), "nas", "alice", "k", "s1", 1, NOW).session
    handle_accounting(store, packet("Start", class_id=leased.id), policy())
    wrong_user = AcctPacket("Stop", "nas", "bob", "s1", NOW + timedelta(seconds=30),
                           input_octets=123, class_id=leased.id)
    result = handle_accounting(store, wrong_user, policy())
    assert result.ok and result.reason == "ignored_user_mismatch"
    assert handle_accounting(store, wrong_user, policy()).duplicate
    assert store.sessions[leased.id].state == "open"
    assert store.sessions[leased.id].billed_in == 0


def test_same_nas_boot_event_with_new_transport_is_a_retransmission():
    store = MemoryStore()
    first = AcctPacket("Accounting-On", "nas", "", "", NOW, authenticator_hex="first", packet_id=4)
    retry = AcctPacket("Accounting-On", "nas", "", "", NOW, authenticator_hex="retry", packet_id=5)
    assert handle_accounting(store, first, None).ok
    boot = store.boot_id("nas")
    assert handle_accounting(store, retry, None).duplicate
    assert store.boot_id("nas") == boot


def test_exact_reboot_replay_recognizes_pre_upgrade_receipt():
    store = MemoryStore()
    store.boots["nas"] = 7
    event = AcctPacket("Accounting-Off", "nas", "", "", NOW, authenticator_hex="original", packet_id=4)
    legacy = f"Accounting-Off|nas|0||{NOW.isoformat()}|0|0|0|0|original|4"
    assert store.claim_packet(sha256(legacy.encode()).hexdigest(), "nas")
    assert handle_accounting(store, event, None).duplicate
    assert store.boot_id("nas") == 7
    assert len(store.packets) == 1
