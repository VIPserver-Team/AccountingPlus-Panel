from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

HOLDING_STATES = frozenset({"reserved", "leased", "open", "uncertain", "closing"})
LEASE_EXPIRED = "lease_expired"        # close_reason of a lease that no Accounting-Start ever confirmed, closed by the automatic expiry
LEASE_CLEARED = "lease_cleared"        # the same, closed by the Owner's reviewed cleanup of one lease
ESTABLISHED_STATES = frozenset({"open", "uncertain", "closing"})      # a session the router really built (an Accounting-Start or a router read confirmed it); a lease is only a reservation
COUNTER_STATES = frozenset({"leased", "open", "uncertain", "closing"})


def holds_slot(state: str) -> bool:
    return state in HOLDING_STATES


@dataclass
class SessionRecord:
    id: str
    customer_id: str | None
    nas_id: str
    boot_id: int
    acct_session_id: str
    attempt_key: str
    state: str
    username: str = ""
    billed_in: int = 0
    billed_out: int = 0
    gen_in: int = 0
    gen_out: int = 0
    counter_generation: int = 1
    last_event_at: datetime | None = None
    started_at: datetime | None = None
    stopped_at: datetime | None = None
    close_reason: str | None = None
    alarm: str | None = None
    disconnect_status: str = "none"
    disconnect_attempts: int = 0
    framed_ip: str | None = None
    calling_station_id: str = ""
    service_class: str = "master"
    access_protocol: str = ""
    leased_at: datetime | None = None      # when the Access-Accept created this lease; the lease clock (None for a session that never was a lease)

    @property
    def holds_slot(self) -> bool:
        return self.customer_id is not None and holds_slot(self.state)


@dataclass(frozen=True)
class AcctPacket:
    status: str
    nas_id: str
    username: str
    acct_session_id: str
    event_at: datetime
    input_octets: int = 0
    input_gigawords: int = 0
    output_octets: int = 0
    output_gigawords: int = 0
    authenticator_hex: str = ""
    packet_id: int = 0
    class_id: str = ""
    framed_ip: str | None = None
    calling_station_id: str = ""
    counters_present: bool = True
    called_station_id: str = ""
    nas_port_id: str = ""
    connect_info: str = ""
    nas_port_type: str = ""
    service_type: str = ""
    event_timestamp_source: Literal["nas", "delay", "receive"] = "nas"
    input_gigawords_present: bool = True
    output_gigawords_present: bool = True


@dataclass(frozen=True)
class ObservedSession:
    acct_session_id: str
    username: str = ""


@dataclass
class EngineResult:
    ok: bool
    reason: str
    session: SessionRecord | None = None
    duplicate: bool = False
    disconnect_requested: bool = False
    alarms: list[str] = field(default_factory=list)
    expired: list[SessionRecord] = field(default_factory=list)      # unconfirmed leases this call closed on the way
