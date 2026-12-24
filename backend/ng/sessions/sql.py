import threading
from contextlib import contextmanager, nullcontext

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ng.models import Customer, Nas, PacketReceipt, RadiusSession
from ng.sessions.types import HOLDING_STATES, SessionRecord
from ng.timeutil import aware, utcnow


def _blank(value: str | None) -> str:
    return value or ""


def _record(row: RadiusSession) -> SessionRecord:
    return SessionRecord(
        id=row.id, customer_id=row.customer_id, nas_id=row.nas_id, boot_id=row.boot_id,
        acct_session_id=_blank(row.acct_session_id), attempt_key=row.attempt_key, state=row.state,
        username=row.username, billed_in=row.billed_in, billed_out=row.billed_out,
        gen_in=row.gen_in, gen_out=row.gen_out, counter_generation=row.counter_generation,
        last_event_at=aware(row.last_event_at), started_at=aware(row.started_at),
        stopped_at=aware(row.stopped_at), close_reason=row.close_reason, alarm=row.alarm,
        disconnect_status=row.disconnect_status, disconnect_attempts=row.disconnect_attempts,
        framed_ip=row.framed_ip, calling_station_id=row.calling_station_id or "",
        service_class=row.service_class or "master",
        access_protocol=row.access_protocol or "",
        leased_at=aware(row.leased_at),
    )


def _write(row: RadiusSession, session: SessionRecord) -> None:
    row.customer_id = session.customer_id or None
    row.boot_id = session.boot_id
    row.acct_session_id = session.acct_session_id or None
    row.attempt_key = session.attempt_key
    row.state = session.state
    row.username = session.username
    row.billed_in = session.billed_in
    row.billed_out = session.billed_out
    row.gen_in = session.gen_in
    row.gen_out = session.gen_out
    row.counter_generation = session.counter_generation
    row.last_event_at = session.last_event_at
    row.started_at = session.started_at
    row.stopped_at = session.stopped_at
    row.close_reason = session.close_reason
    row.alarm = session.alarm
    row.disconnect_status = session.disconnect_status
    row.disconnect_attempts = session.disconnect_attempts
    row.framed_ip = session.framed_ip
    row.calling_station_id = session.calling_station_id
    row.service_class = session.service_class or "master"
    row.access_protocol = session.access_protocol or ""
    row.leased_at = session.leased_at


class SqlStore:
    """One transaction per atomic() block.

    On PostgreSQL, routine packets use a shared transaction lock. NAS-wide
    maintenance and other session writers take the exclusive side of that lock.
    Routine packets also take a lock for their NAS/session identifier and lock
    the customer row before admission or billing. SQLite keeps its process mutex.
    """

    def __init__(self, session_factory):
        self._factory = session_factory
        self._local = threading.local()
        self._mutex = threading.RLock()
        bind = session_factory.kw.get("bind")
        self._postgres = bind is not None and bind.dialect.name == "postgresql"

    @contextmanager
    def atomic(self, *, parallel: bool = False):
        if getattr(self._local, "session", None) is not None:
            yield self
            return
        with (nullcontext() if self._postgres else self._mutex):
            db = self._factory()
            self._local.session = db
            self._local.locked_customers = set()
            self._local.read_sessions = {}
            try:
                with db.begin():
                    if self._postgres:
                        if parallel:
                            db.execute(text("SELECT pg_advisory_xact_lock_shared(1670405744, 2)"))
                        else:
                            db.execute(text("SELECT pg_advisory_xact_lock(1670405744, 2)"))
                    yield self
            finally:
                db.close()
                self._local.session = None
                self._local.locked_customers = None
                self._local.read_sessions = None

    @property
    def _db(self) -> Session:
        db = getattr(self._local, "session", None)
        if db is None:
            raise RuntimeError("store_outside_transaction")
        return db

    def lock_accounting_id(self, nas_id: str, accounting_id: str) -> None:
        """Protect the NAS-scoped session identity before reading or creating it."""
        if self._postgres and accounting_id:
            key = f"radius-session:{nas_id}:{accounting_id}"
            self._db.execute(select(func.pg_advisory_xact_lock(func.hashtextextended(key, 0))))

    def _lock_customer(self, customer_id: str | None) -> None:
        if not customer_id or self._db.get_bind().dialect.name != "postgresql" or customer_id in self._local.locked_customers:
            return
        # Lock the row and re-read it into the session in one statement. The customer is usually loaded earlier in the transaction (to evaluate the
        # policy); without populate_existing the later `customer.bytes_in += x` would add to that stale copy and overwrite what a concurrent transaction
        # (another API process, or the lease sweeper) had committed in between.
        self._db.scalar(select(Customer).where(Customer.id == customer_id).with_for_update().execution_options(populate_existing=True))
        self._local.locked_customers.add(customer_id)

    def lock_customer(self, customer_id: str | None) -> None:
        """The same row lock admission and accounting take; the lease sweeper takes it before it changes one of this customer's sessions."""
        self._lock_customer(customer_id)

    def lock_customer_by_username(self, username: str) -> Customer | None:
        """Resolve the customer and acquire the admission lock in the same query."""
        query = select(Customer).where(Customer.username == username)
        if self._db.get_bind().dialect.name != "postgresql":
            return self._db.scalar(query)
        row = self._db.scalar(query.with_for_update().execution_options(populate_existing=True))
        if row is not None:
            self._local.locked_customers.add(row.id)
        return row

    def stale_leases(self, cutoff, limit: int = 200) -> list[tuple[str, str | None]]:
        """(session id, customer id) of leases nobody confirmed since ``cutoff``, oldest first. A plain read: the sweeper re-checks each one under a lock."""
        rows = self._db.execute(
            select(RadiusSession.id, RadiusSession.customer_id)
            .where(RadiusSession.state == "leased", RadiusSession.leased_at.is_not(None), RadiusSession.leased_at <= cutoff)
            .order_by(RadiusSession.leased_at).limit(limit)).all()
        return [(row[0], row[1]) for row in rows]

    def get_for_update(self, session_id: str) -> SessionRecord | None:
        """Read one session under a row lock, fresh from the database (never the copy this transaction may have loaded earlier)."""
        query = select(RadiusSession).where(RadiusSession.id == session_id).execution_options(populate_existing=True)
        if self._db.get_bind().dialect.name == "postgresql":
            query = query.with_for_update()
        row = self._db.scalar(query)
        return _record(row) if row else None

    def _holding_customer(self, query, customer_id: str, service_class: str | None):
        self._lock_customer(customer_id)
        query = query.where(RadiusSession.customer_id == customer_id, RadiusSession.state.in_(HOLDING_STATES))
        if service_class is not None:
            query = query.where(func.coalesce(func.nullif(RadiusSession.service_class, ""), "master") == service_class)
        return query

    def count_holding(self, customer_id: str, service_class: str | None = None) -> int:
        query = self._holding_customer(select(func.count()).select_from(RadiusSession), customer_id, service_class)
        return self._db.scalar(query)

    def holding_for_customer(self, customer_id: str, service_class: str | None = None) -> list[SessionRecord]:
        query = self._holding_customer(select(RadiusSession), customer_id, service_class)
        return [_record(row) for row in self._db.scalars(query)]

    def find_by_attempt(self, attempt: str) -> SessionRecord | None:
        rows = self._db.scalars(select(RadiusSession).where(RadiusSession.attempt_key == attempt)).all()
        for row in rows:
            if row.state in HOLDING_STATES:
                return _record(row)
        return None

    def find_session(self, nas_id: str, boot_id: int, acct_session_id: str) -> SessionRecord | None:
        if not acct_session_id:
            return None
        row = self._db.scalar(select(RadiusSession).where(
            RadiusSession.nas_id == nas_id, RadiusSession.boot_id == boot_id,
            RadiusSession.acct_session_id == acct_session_id))
        return self._remember_session(row)

    def open_by_address(self, nas_id: str, framed_ip: str) -> list[SessionRecord]:
        """Sessions of one router that hold a slot and were given this address (for naming an IKEv2 session; a read)."""
        if not framed_ip:
            return []
        return [_record(row) for row in self._db.scalars(select(RadiusSession).where(
            RadiusSession.nas_id == nas_id, RadiusSession.framed_ip == framed_ip, RadiusSession.state.in_(HOLDING_STATES)))]

    def get(self, session_id: str) -> SessionRecord | None:
        return self._remember_session(self._db.get(RadiusSession, session_id))

    def _remember_session(self, row: RadiusSession | None) -> SessionRecord | None:
        if row is None:
            return None
        # The engine keeps a value copy. Retain the ORM row until commit so save()
        # can use the identity map instead of re-selecting the same session.
        self._local.read_sessions[row.id] = row
        return _record(row)

    def insert(self, session: SessionRecord) -> None:
        self._lock_customer(session.customer_id)
        row = RadiusSession(id=session.id, nas_id=session.nas_id)
        _write(row, session)
        self._db.add(row)
        self._db.flush()

    def save(self, session: SessionRecord) -> None:
        row = self._db.get(RadiusSession, session.id)
        if row is None:
            raise KeyError("session_missing")
        _write(row, session)
        self._db.flush()

    def set_access_protocol(self, session_id: str, protocol: str) -> None:
        """Change the one column and nothing else: unlike save(), it rewrites no counter, state or slot field, so it cannot race with accounting."""
        row = self._db.get(RadiusSession, session_id)
        if row is None:
            raise KeyError("session_missing")
        row.access_protocol = protocol
        self._db.flush()

    def has_receipt(self, fingerprint: str) -> bool:
        return self._db.get(PacketReceipt, fingerprint) is not None

    def claim_packet(self, fingerprint: str, nas_id: str) -> bool:
        values = {"fingerprint": fingerprint, "nas_id": nas_id, "received_at": utcnow()}
        if self._db.get_bind().dialect.name == "postgresql":
            query = pg_insert(PacketReceipt).values(**values).on_conflict_do_nothing(
                index_elements=[PacketReceipt.fingerprint],
            ).returning(PacketReceipt.fingerprint)
            return self._db.scalar(query) is not None
        if self._db.get(PacketReceipt, fingerprint) is not None:
            return False
        self._db.add(PacketReceipt(**values))
        return True

    def boot_id(self, nas_id: str) -> int:
        nas = self._db.get(Nas, nas_id)
        if nas is None:
            raise KeyError("nas_missing")
        return nas.boot_id

    def bump_boot(self, nas_id: str) -> int:
        nas = self._db.get(Nas, nas_id)
        if nas is None:
            raise KeyError("nas_missing")
        nas.boot_id += 1
        self._db.flush()
        return nas.boot_id

    def holding_for_nas(self, nas_id: str, *, acct_session_id: str | None = None,
                        unassigned_user: str | None = None) -> list[SessionRecord]:
        query = select(RadiusSession).where(RadiusSession.nas_id == nas_id, RadiusSession.state.in_(HOLDING_STATES))
        if acct_session_id is not None:
            query = query.where(RadiusSession.acct_session_id == acct_session_id)
        if unassigned_user is not None:
            query = query.where(RadiusSession.state == "leased", RadiusSession.username == unassigned_user,
                                RadiusSession.acct_session_id.is_(None))
        return [_record(row) for row in self._db.scalars(query)]

    def sessions_for_boot(self, nas_id: str, boot_id: int) -> list[SessionRecord]:
        rows = self._db.scalars(select(RadiusSession).where(
            RadiusSession.nas_id == nas_id, RadiusSession.boot_id == boot_id)).all()
        return [_record(row) for row in rows]

    def accounting_seen(self, nas_id: str, boot_id: int) -> bool:
        nas = self._db.get(Nas, nas_id)
        return bool(nas and nas.accounting_seen_boot == boot_id)

    def mark_accounting_seen(self, nas_id: str, boot_id: int) -> None:
        nas = self._db.get(Nas, nas_id)
        if nas is not None and nas.accounting_seen_boot != boot_id:
            nas.accounting_seen_boot = boot_id

    def add_usage(self, customer_id: str, bytes_in: int, bytes_out: int, online_seconds: int) -> None:
        self._lock_customer(customer_id)
        customer = self._db.get(Customer, customer_id)
        if customer is None:
            return
        customer.bytes_in += bytes_in
        customer.bytes_out += bytes_out
        customer.online_seconds += online_seconds

    def customer_usage(self, customer_id: str) -> tuple[int, int, int]:
        customer = self._db.get(Customer, customer_id)
        if customer is None:
            return 0, 0, 0
        return customer.bytes_in, customer.bytes_out, customer.online_seconds
