"""Session state machine.

A seat stays reserved while a session is leased, open, uncertain, or closing.
Accounting silence changes open to uncertain and does not free the seat.
A Disconnect ACK changes the disconnect flag and does not free the seat.
The seat is released by Accounting-Stop, or by a successful RouterOS inventory
that proves that session is absent.

A lease is an admission nobody has confirmed yet. If the Access-Accept never
reaches the NAS (a lost reply, a client that gave up) no Accounting-Start ever
comes and nothing else would free the seat, so a lease that stays unconfirmed for
longer than the lease TTL is closed as ``lease_expired``. Only state ``leased``
is ever expired; the first Accounting packet turns a lease into ``open`` and ends
the lease clock for good. A packet that arrives for an expired lease proves the
NAS did build the session, so the session is brought back (see
``_revive_expired_lease``) instead of being ignored.
"""
import hashlib
import json
import uuid
from datetime import datetime, timedelta

from ng.domain.policy import UNLIMITED, cap_reached
from ng.radius.protocol import classify_access_protocol
from ng.sessions.types import (
    COUNTER_STATES, LEASE_CLEARED, LEASE_EXPIRED, AcctPacket, EngineResult, ObservedSession, SessionRecord,
)
from ng.sessions.usage import apply_counter, total_bytes
from ng.timeutil import aware


DEFAULT_LEASE_TTL = timedelta(seconds=180)


def new_id() -> str:
    return str(uuid.uuid4())


def lease_is_stale(session: SessionRecord, now: datetime, ttl: timedelta) -> bool:
    """An unconfirmed lease older than the TTL. Never true for any other state."""
    return session.state == "leased" and session.leased_at is not None and now - session.leased_at >= ttl


def is_expired_lease(session: SessionRecord) -> bool:
    """Closed as an unconfirmed lease (by the automatic expiry or by the Owner's cleanup) and never started: the only kind of closed session an Accounting packet
    may bring back. A packet that names it proves the router did build the session after all."""
    return session.state == "closed" and session.close_reason in {LEASE_EXPIRED, LEASE_CLEARED} and session.started_at is None


def attempt_key(nas_id: str, username: str, calling_station_id: str, acct_session_id: str,
                authenticator_hex: str) -> str:
    identity = acct_session_id or calling_station_id or authenticator_hex or new_id()
    return f"{nas_id}|{username}|{identity}"


def _wire_fingerprint(packet: AcctPacket, boot_id: int) -> str:
    body = "|".join((
        packet.status, packet.nas_id, str(boot_id), packet.acct_session_id,
        (packet.event_at.isoformat() if packet.event_timestamp_source == "nas" or not packet.authenticator_hex else ""),
        str(packet.input_octets), str(packet.input_gigawords),
        str(packet.output_octets), str(packet.output_gigawords),
        packet.authenticator_hex, str(packet.packet_id),
    ))
    return hashlib.sha256(body.encode()).hexdigest()


def _fingerprint(packet: AcctPacket, boot_id: int) -> str:
    if packet.event_timestamp_source != "nas":
        return _wire_fingerprint(packet, boot_id)
    # A NAS may change Acct-Delay-Time and Identifier on retry. The
    # authoritative event, counters and other effective attributes stay the same.
    epoch = aware(packet.event_at).isoformat()
    if packet.status in {"Accounting-On", "Accounting-Off"}:
        fields = ("nas-event", packet.nas_id, packet.status, epoch)
    else:
        fields = ("sample", packet.nas_id, boot_id, packet.status, epoch,
                  packet.username, packet.acct_session_id, packet.class_id,
                  packet.input_octets, packet.input_gigawords, packet.output_octets, packet.output_gigawords,
                  packet.counters_present, packet.input_gigawords_present, packet.output_gigawords_present,
                  packet.framed_ip, packet.calling_station_id, packet.called_station_id,
                  packet.nas_port_id, packet.connect_info, packet.nas_port_type, packet.service_type)
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()


def _apply_usage(session: SessionRecord, packet: AcctPacket) -> None:
    incoming = total_bytes(packet.input_octets, packet.input_gigawords)
    outgoing = total_bytes(packet.output_octets, packet.output_gigawords)
    billed_in, gen_in, generation, in_applied = apply_counter(
        session.billed_in, session.gen_in, session.counter_generation, incoming,
        packet.event_at, session.last_event_at, allow_reset=packet.event_timestamp_source == "nas",
        legacy_counter=not packet.input_gigawords_present)
    billed_out, gen_out, out_generation, out_applied = apply_counter(
        session.billed_out, session.gen_out, session.counter_generation, outgoing,
        packet.event_at, session.last_event_at, allow_reset=packet.event_timestamp_source == "nas",
        legacy_counter=not packet.output_gigawords_present)
    if in_applied and out_applied:
        session.billed_in, session.gen_in = billed_in, gen_in
        session.billed_out, session.gen_out = billed_out, gen_out
        session.counter_generation = max(generation, out_generation)
        session.last_event_at = packet.event_at
    elif packet.status == "Stop":
        session.alarm = "usage_unverified"
    if packet.framed_ip:
        session.framed_ip = packet.framed_ip
    _note_protocol(session, packet)


def admit(store, policy, nas_id: str, username: str, attempt: str, acct_session_id: str,
          boot_id: int, now: datetime, service_class: str = "master",
          calling_station_id: str = "", lease_ttl: timedelta | None = None, lease_veto=None, extra_gate=None) -> EngineResult:
    """`extra_gate`: an optional callable evaluated inside this transaction, after the customer's cap check passed, that returns a refusal reason or None. It exists for the
    single-active-connection policy (ng.domain.concurrency): it runs under the same customer row lock as the cap, so two simultaneous logins cannot both pass either rule."""
    with store.atomic():
        if not policy.allowed:
            return EngineResult(False, policy.deny_reason or "denied")
        existing = store.find_by_attempt(attempt)
        if existing and existing.holds_slot and existing.customer_id == policy.customer_id:
            if existing.state == "leased":
                existing.leased_at = now      # the NAS is still working on this very attempt: the lease is alive, so its clock restarts
                store.save(existing)
            return EngineResult(True, "reused", existing)
        cap = policy.session_cap if service_class == "master" else policy.subservice_cap
        if service_class != "master" and cap is None:
            return EngineResult(False, "subservice_not_configured")
        # Free this customer's abandoned leases first. They are closed and counted under the same customer row lock, in the same transaction, so a
        # stale lease can never block a login that the cap allows, and two logins still cannot both pass the cap.
        expired = _expire_customer_leases(store, policy.customer_id, now, lease_ttl, lease_veto) if lease_ttl else []
        _release_uncertain_same_station(store, policy.customer_id, service_class, calling_station_id, now)
        if cap_reached(store.count_holding(policy.customer_id, service_class), cap):
            return EngineResult(False, "session_cap", expired=expired)
        if extra_gate is not None:
            refusal = extra_gate()
            if refusal:
                return EngineResult(False, refusal, expired=expired)
        session = SessionRecord(
            id=new_id(), customer_id=policy.customer_id, nas_id=nas_id, boot_id=boot_id,
            acct_session_id=acct_session_id, attempt_key=attempt, state="leased",
            username=username, last_event_at=None,
            alarm=None if acct_session_id else "acct_session_id_missing",
            calling_station_id=calling_station_id, service_class=service_class, leased_at=now,
        )
        store.insert(session)
        return EngineResult(True, "leased", session, expired=expired)


def _expire(store, session: SessionRecord, now: datetime) -> None:
    _close(store, session, now, LEASE_EXPIRED)
    store.save(session)


def _expire_customer_leases(store, customer_id: str, now: datetime, ttl: timedelta, veto=None) -> list[SessionRecord]:
    """Close the customer's stale leases. Caller holds ``store.atomic()``; ``holding_for_customer`` takes the customer row lock.

    ``veto(session)`` is the evidence that a stale lease is NOT abandoned (the router's own active list shows the session): such a lease keeps its seat.
    """
    closed = []
    for seen in store.holding_for_customer(customer_id):
        if not lease_is_stale(seen, now, ttl):
            continue
        fresh = store.get_for_update(seen.id)        # decide on the database row, not on a copy this transaction may have read earlier
        if fresh is not None and lease_is_stale(fresh, now, ttl) and not (veto and veto(fresh)):
            _expire(store, fresh, now)
            closed.append(fresh)
    return closed


def expire_stale_leases(store, now: datetime, ttl: timedelta, limit: int = 200, veto=None) -> list[SessionRecord]:
    """Sweep: close every lease unconfirmed for ``ttl`` or longer, at most ``limit`` per call.

    Each lease is closed in its own short transaction, under the lock on its customer's row (the lock admission and accounting take), after being read
    again from the database: a lease that an Accounting-Start confirmed a moment ago is ``open`` by then and is left alone. Safe to run from several
    threads or processes at once; the second one finds the lease already closed. A lease the router still lists (``veto``) is left alone as well: a missing
    Accounting-Start does not by itself prove a session is gone.
    """
    with store.atomic():
        candidates = store.stale_leases(now - ttl, limit)
    closed = []
    for session_id, customer_id in candidates:
        with store.atomic():
            store.lock_customer(customer_id)
            fresh = store.get_for_update(session_id)
            if fresh is not None and lease_is_stale(fresh, now, ttl) and not (veto and veto(fresh)):
                _expire(store, fresh, now)
                closed.append(fresh)
    return closed


def clear_unconfirmed_lease(store, session_id: str, customer_id: str | None, now: datetime, allow, record=None) -> tuple[bool, str, SessionRecord | None]:
    """The Owner's targeted cleanup of ONE lease. Everything is decided inside one transaction under the customer row lock, on the row as the database holds it
    right now: ``allow(session)`` returns "" when the lease may be closed and otherwise the reason it may not (it changed, it was confirmed, the router lists it)."""
    with store.atomic():
        store.lock_customer(customer_id)
        fresh = store.get_for_update(session_id)
        if fresh is None:
            return False, "session_missing", None
        if fresh.state != "leased" or fresh.started_at is not None or fresh.last_event_at is not None:
            return False, "not_an_unconfirmed_lease", fresh
        reason = allow(fresh)
        if reason:
            return False, reason, fresh
        _close(store, fresh, now, LEASE_CLEARED)
        store.save(fresh)
        if record is not None:
            record(fresh)                    # still inside the transaction
        return True, "cleared", fresh


def _release_uncertain_same_station(store, customer_id: str, service_class: str,
                                    calling_station_id: str, now: datetime) -> None:
    """Same station may replace an uncertain seat. Silence alone does not close it."""
    if not calling_station_id:
        return
    for session in store.holding_for_customer(customer_id, service_class):
        if session.state == "uncertain" and session.calling_station_id == calling_station_id:
            _close(store, session, now, "replaced_uncertain_session")
            store.save(session)


def note_silence(store, session_id: str) -> EngineResult:
    """Accounting went quiet. The seat stays occupied."""
    with store.atomic():
        session = store.get(session_id)
        if session is None:
            return EngineResult(False, "missing")
        if session.state == "open":
            session.state = "uncertain"
            session.alarm = "accounting_silent"
            store.save(session)
        return EngineResult(True, session.state, session)


def note_disconnect_result(store, session_id: str, result: str, *, attempt_reserved: bool = False) -> EngineResult:
    """Keep the session's seat until accounting confirms closure."""
    if result not in {"ack", "nak", "timeout", "send_failed"}:
        raise ValueError("disconnect_result")
    with store.atomic():
        session = store.get(session_id)
        if session is None:
            return EngineResult(False, "missing")
        if session.state == "closed":
            return EngineResult(True, "closed", session)
        if result == "ack":
            session.state = "closing"
            session.disconnect_status = "acked"
            if session.alarm not in {"quota_exhausted", "expired", "usage_unverified", "disabled", "reseller_disabled"}:
                session.alarm = "disconnect_ack_waiting_for_stop"
        elif session.disconnect_status != "acked":
            if not attempt_reserved:
                session.disconnect_attempts += 1
            session.disconnect_status = result
            if session.disconnect_attempts >= 5:
                session.alarm = "disconnect_unconfirmed"
        store.save(session)
        return EngineResult(True, session.disconnect_status, session, disconnect_requested=True)


def handle_accounting(store, packet: AcctPacket, policy) -> EngineResult:
    with store.atomic():
        if packet.status in {"Accounting-On", "Accounting-Off"}:
            return _reboot(store, packet)
        if packet.status not in {"Start", "Interim-Update", "Stop"}:
            return EngineResult(False, "unknown_status")
        boot_id, existing = _resolve_session(store, packet)
        fingerprint = _fingerprint(packet, boot_id if existing is None else existing.boot_id)
        if not store.claim_packet(fingerprint, packet.nas_id):
            return EngineResult(True, "duplicate", existing, duplicate=True)
        if existing and packet.username and existing.username != packet.username:
            return EngineResult(True, "ignored_user_mismatch", alarms=["accounting_user_mismatch"])
        if existing and existing.last_event_at is not None and packet.event_at < existing.last_event_at:
            return EngineResult(True, "ignored_stale", existing)
        if boot_id == store.boot_id(packet.nas_id):
            store.mark_accounting_seen(packet.nas_id, boot_id)
        if existing and existing.state == "closed":
            if not is_expired_lease(existing):
                return EngineResult(True, "ignored_closed", existing, duplicate=True)
            _revive_expired_lease(store, existing, packet, policy)
        elif existing and packet.status == "Start" and existing.started_at is not None:
            return EngineResult(True, "duplicate_start", existing, duplicate=True)
        if existing is None:
            existing = _materialize(store, packet, policy, boot_id)
        _note_protocol(existing, packet)
        before_in, before_out = existing.billed_in, existing.billed_out
        if packet.counters_present:
            _apply_usage(existing, packet)
            if existing.customer_id:
                store.add_usage(existing.customer_id, existing.billed_in - before_in,
                                existing.billed_out - before_out, 0)
        elif packet.status in {"Interim-Update", "Stop"}:
            existing.alarm = "usage_unverified"
        if packet.status == "Start" or existing.state == "leased":
            existing.state = "open"
            if existing.started_at is None:
                existing.started_at = packet.event_at
        if packet.status == "Stop":
            _close(store, existing, packet.event_at, "accounting_stop")
            store.save(existing)
            return EngineResult(True, "closed", existing)
        disconnect = _enforce_limits(store, existing, policy, packet.event_at)
        store.save(existing)
        return EngineResult(True, existing.state, existing, disconnect_requested=disconnect,
                            alarms=[existing.alarm] if existing.alarm else [])


def reconcile(store, nas_id: str, observed: list[ObservedSession], inventory_ok: bool,
              username_owner) -> EngineResult:
    """username_owner(username) -> customer_id or None. Called inside the inventory result."""
    with store.atomic():
        if not inventory_ok:
            return EngineResult(False, "reconcile_unavailable", alarms=["reconcile_unavailable"])
        boot_id = store.boot_id(nas_id)
        present = {item.acct_session_id for item in observed if item.acct_session_id}
        proven = store.accounting_seen(nas_id, boot_id)
        alarms = []
        for session in store.holding_for_nas(nas_id):
            on_router = session.boot_id == boot_id and session.acct_session_id in present
            if on_router:
                if session.state == "uncertain":
                    session.state = "open"
                    session.alarm = None
                    store.save(session)
                continue
            if session.state in {"open", "uncertain", "closing"}:
                _close(store, session, session.last_event_at, "reconciled_absent")
                store.save(session)
                continue
            if session.state in {"leased", "reserved"} and (session.boot_id < boot_id or proven):
                _close(store, session, session.last_event_at, "reconciled_absent")
                store.save(session)
        known = {item.acct_session_id for item in store.sessions_for_boot(nas_id, boot_id)}
        for item in observed:
            if not item.acct_session_id or item.acct_session_id in known:
                continue
            customer_id = username_owner(item.username) if item.username else None
            alarm = "session_on_router_without_accounting"
            created = SessionRecord(
                id=new_id(), customer_id=customer_id, nas_id=nas_id, boot_id=boot_id,
                acct_session_id=item.acct_session_id, attempt_key=f"observed|{nas_id}|{item.acct_session_id}",
                state="uncertain", username=item.username, alarm=alarm,
            )
            store.insert(created)
            alarms.append(alarm)
        return EngineResult(True, "reconciled", alarms=alarms)


def _resolve_session(store, packet: AcctPacket):
    boot_id = store.boot_id(packet.nas_id)
    if packet.class_id:
        leased = store.get(packet.class_id)
        if (leased and leased.nas_id == packet.nas_id and leased.username == packet.username
                and (not leased.acct_session_id or leased.acct_session_id == packet.acct_session_id)):
            if packet.acct_session_id and not leased.acct_session_id:
                leased.acct_session_id = packet.acct_session_id
            return leased.boot_id, leased
    existing = store.find_session(packet.nas_id, boot_id, packet.acct_session_id) if packet.acct_session_id else None
    if existing:
        return existing.boot_id, existing
    if packet.acct_session_id:
        for session in store.holding_for_nas(packet.nas_id, acct_session_id=packet.acct_session_id):
            return session.boot_id, session
    bound = _bind_unassigned_lease(store, packet)
    if bound:
        return bound
    return boot_id, None


def _bind_unassigned_lease(store, packet: AcctPacket):
    """Attach Accounting to the EAP lease when the NAS does not echo Class.

    One unassigned lease for this user is the admission. Several leases from
    the same station are one admission; the extras are closed. Leases from
    different stations stay untouched so two real sessions are not merged.
    """
    if not packet.username or not packet.acct_session_id:
        return None
    candidates = store.holding_for_nas(packet.nas_id, unassigned_user=packet.username)
    if packet.calling_station_id:
        matched = [session for session in candidates if session.calling_station_id == packet.calling_station_id]
        if len(matched) == 1:
            candidates = matched
    if len(candidates) > 1 and len({session.calling_station_id for session in candidates}) == 1:
        chosen = candidates[0]
        for extra in candidates[1:]:
            _close(store, extra, packet.event_at, "duplicate_lease")
            store.save(extra)
        candidates = [chosen]
    if len(candidates) != 1:
        return None
    leased = candidates[0]
    leased.acct_session_id = packet.acct_session_id
    if leased.alarm == "acct_session_id_missing":
        leased.alarm = None
    return leased.boot_id, leased


def _revive_expired_lease(store, session: SessionRecord, packet: AcctPacket, policy) -> None:
    """An Accounting packet names a lease the sweeper had already closed: the NAS did build that session, so it is real and must be accounted for.

    The session row comes back as ``open`` (its bytes are billed once by the normal path; the duplicate-packet check ran before this). The seat is
    counted like any session that appears on the router without an admission (``_materialize``): if the customer meanwhile holds the cap with a newer
    session, this late one is flagged ``admission_exceeded`` and a disconnect is requested for it; the newer session is never touched.
    """
    over_cap = False
    if policy is not None and session.customer_id and policy.session_cap != UNLIMITED:
        over_cap = cap_reached(store.count_holding(session.customer_id, session.service_class), policy.session_cap)
    session.state = "open"
    session.stopped_at = None
    session.close_reason = None
    if session.started_at is None:
        session.started_at = packet.event_at
    session.alarm = "admission_exceeded" if over_cap else "late_start_after_lease_expiry"
    if over_cap:
        session.disconnect_status = "requested"


def _materialize(store, packet: AcctPacket, policy, boot_id: int) -> SessionRecord:
    customer_id = policy.customer_id if policy is not None else None
    alarm = None
    disconnect_status = "none"
    service_class = "master"
    cap = policy.session_cap if policy is not None else None
    if customer_id and cap != UNLIMITED and cap_reached(store.count_holding(customer_id, service_class), cap):
        alarm = "admission_exceeded"
        disconnect_status = "requested"
    session = SessionRecord(
        id=new_id(), customer_id=customer_id, nas_id=packet.nas_id, boot_id=boot_id,
        acct_session_id=packet.acct_session_id, attempt_key=f"acct|{packet.nas_id}|{packet.acct_session_id}",
        state="open", username=packet.username, started_at=packet.event_at,
        alarm=alarm, disconnect_status=disconnect_status,
        access_protocol=classify_access_protocol(
            called_station_id=packet.called_station_id, nas_port_id=packet.nas_port_id,
            connect_info=packet.connect_info, nas_port_type=packet.nas_port_type,
            service_type=packet.service_type,
        ),
    )
    store.insert(session)
    return session


def _note_protocol(session: SessionRecord, packet: AcctPacket) -> None:
    if session.access_protocol:
        return
    found = classify_access_protocol(
        called_station_id=packet.called_station_id, nas_port_id=packet.nas_port_id,
        connect_info=packet.connect_info, nas_port_type=packet.nas_port_type,
        service_type=packet.service_type,
    )
    if found:
        session.access_protocol = found


def _close(store, session: SessionRecord, when: datetime | None, reason: str) -> None:
    online = 0
    if session.started_at and when and when >= session.started_at:
        online = int((when - session.started_at).total_seconds())
    if session.customer_id and (session.billed_in or session.billed_out or online):
        # Billed counters were already added to the customer as deltas during apply.
        # Only the online-time total is accumulated at close.
        store.add_usage(session.customer_id, 0, 0, online)
    session.state = "closed"
    session.stopped_at = when
    session.close_reason = reason


def _enforce_limits(store, session: SessionRecord, policy, event_at: datetime) -> bool:
    if policy is None or not session.customer_id:
        return False
    if getattr(policy, "must_disconnect", False):
        if session.disconnect_status == "none":
            session.disconnect_status = "requested"
        session.alarm = getattr(policy, "deny_reason", None) or "policy"
        return True
    usage = store.customer_usage(session.customer_id)
    over_traffic = policy.traffic_quota_bytes is not None and (usage[0] + usage[1]) >= policy.traffic_quota_bytes
    elapsed = 0
    if session.started_at and event_at >= session.started_at:
        elapsed = int((event_at - session.started_at).total_seconds())
    over_time = (policy.online_time_quota_seconds is not None
                 and usage[2] + elapsed >= policy.online_time_quota_seconds)
    expired = policy.expires_at is not None and event_at >= policy.expires_at
    if over_traffic or over_time or expired:
        if session.disconnect_status == "none":
            session.disconnect_status = "requested"
        session.alarm = "quota_exhausted" if over_traffic or over_time else "expired"
        return True
    return session.disconnect_status == "requested"


def _reboot(store, packet: AcctPacket) -> EngineResult:
    fingerprint = _fingerprint(packet, 0)
    # Recognize an exact pre-upgrade replay before advancing the NAS epoch.
    if ((packet.event_timestamp_source == "nas" and store.has_receipt(_wire_fingerprint(packet, 0)))
            or not store.claim_packet(fingerprint, packet.nas_id)):
        return EngineResult(True, "duplicate", duplicate=True)
    boot_id = store.bump_boot(packet.nas_id)
    for session in store.holding_for_nas(packet.nas_id):
        if session.boot_id < boot_id and session.state != "closed":
            session.state = "uncertain"
            session.alarm = "nas_reboot"
            store.save(session)
    return EngineResult(True, "reboot", alarms=["nas_reboot"])
