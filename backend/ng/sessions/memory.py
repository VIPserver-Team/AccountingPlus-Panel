import threading
from contextlib import contextmanager

from ng.sessions.types import HOLDING_STATES, SessionRecord


class MemoryStore:
    def __init__(self):
        self._lock = threading.RLock()
        self.sessions: dict[str, SessionRecord] = {}
        self.packets: set[str] = set()
        self.boots: dict[str, int] = {}
        self.seen_boots: set[tuple[str, int]] = set()
        self.usage: dict[str, list[int]] = {}

    @contextmanager
    def atomic(self):
        with self._lock:
            yield self

    def lock_customer(self, customer_id: str | None) -> None:
        return None                       # atomic() already serialises everything

    def stale_leases(self, cutoff, limit: int = 200) -> list[tuple[str, str | None]]:
        stale = sorted((s for s in self.sessions.values() if s.state == "leased" and s.leased_at is not None and s.leased_at <= cutoff),
                       key=lambda s: s.leased_at)
        return [(s.id, s.customer_id) for s in stale[:limit]]

    def get_for_update(self, session_id: str) -> SessionRecord | None:
        return self.sessions.get(session_id)

    def count_holding(self, customer_id: str, service_class: str | None = None) -> int:
        return sum(1 for session in self.sessions.values()
                   if session.customer_id == customer_id and session.holds_slot
                   and (service_class is None or session.service_class == service_class))

    def holding_for_customer(self, customer_id: str, service_class: str | None = None) -> list[SessionRecord]:
        return [session for session in self.sessions.values()
                if session.customer_id == customer_id and session.holds_slot
                and (service_class is None or session.service_class == service_class)]

    def find_by_attempt(self, attempt: str) -> SessionRecord | None:
        for session in self.sessions.values():
            if session.attempt_key == attempt and session.holds_slot:
                return session
        return None

    def find_session(self, nas_id: str, boot_id: int, acct_session_id: str) -> SessionRecord | None:
        for session in self.sessions.values():
            if session.nas_id == nas_id and session.boot_id == boot_id and session.acct_session_id == acct_session_id:
                return session
        return None

    def open_by_address(self, nas_id: str, framed_ip: str) -> list[SessionRecord]:
        return [s for s in self.sessions.values() if framed_ip and s.nas_id == nas_id and s.framed_ip == framed_ip and s.holds_slot]

    def get(self, session_id: str) -> SessionRecord | None:
        return self.sessions.get(session_id)

    def insert(self, session: SessionRecord) -> None:
        self.sessions[session.id] = session

    def save(self, session: SessionRecord) -> None:
        self.sessions[session.id] = session

    def set_access_protocol(self, session_id: str, protocol: str) -> None:
        self.sessions[session_id].access_protocol = protocol

    def has_receipt(self, fingerprint: str) -> bool:
        return fingerprint in self.packets

    def claim_packet(self, fingerprint: str, nas_id: str) -> bool:
        if fingerprint in self.packets:
            return False
        self.packets.add(fingerprint)
        return True

    def boot_id(self, nas_id: str) -> int:
        return self.boots.setdefault(nas_id, 1)

    def bump_boot(self, nas_id: str) -> int:
        value = self.boot_id(nas_id) + 1
        self.boots[nas_id] = value
        return value

    def holding_for_nas(self, nas_id: str, *, acct_session_id: str | None = None,
                        unassigned_user: str | None = None):
        return [s for s in self.sessions.values() if s.nas_id == nas_id and s.state in HOLDING_STATES
                and (acct_session_id is None or s.acct_session_id == acct_session_id)
                and (unassigned_user is None or (s.state == "leased" and s.username == unassigned_user
                                                  and not s.acct_session_id))]

    def sessions_for_boot(self, nas_id: str, boot_id: int) -> list[SessionRecord]:
        return [session for session in self.sessions.values()
                if session.nas_id == nas_id and session.boot_id == boot_id]

    def accounting_seen(self, nas_id: str, boot_id: int) -> bool:
        return (nas_id, boot_id) in self.seen_boots

    def mark_accounting_seen(self, nas_id: str, boot_id: int) -> None:
        self.seen_boots.add((nas_id, boot_id))

    def add_usage(self, customer_id: str, bytes_in: int, bytes_out: int, online_seconds: int) -> None:
        bucket = self.usage.setdefault(customer_id, [0, 0, 0])
        bucket[0] += bytes_in
        bucket[1] += bytes_out
        bucket[2] += online_seconds

    def customer_usage(self, customer_id: str) -> tuple[int, int, int]:
        bucket = self.usage.get(customer_id, [0, 0, 0])
        return bucket[0], bucket[1], bucket[2]
