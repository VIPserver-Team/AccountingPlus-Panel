"""RADIUS policy decisions. FreeRADIUS is only a protocol gateway in front of this service."""
import hashlib
import json
import logging
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from threading import BoundedSemaphore

from sqlalchemy import delete, func, select

from ng.domain import concurrency, exclusive
from ng.domain.admission import evaluate_customer
from ng.domain.policy import SUPPORTED_AUTH, AdmissionPolicy
from ng.domain.quotas import apply_usage
from ng.domain.rbac import Conflict
from ng.models import AuditEvent, AuthReply, Customer, Group, Nas, RadiusDisconnectQueue, RadiusNativeSetting, RadiusSession
from ng.radius.clients import load_router_secret
from ng.radius.disconnect_packet import exchange_disconnect
from ng.security.mschap import (
    MschapAttempt, authenticator_response, verify_attempt, verify_derived_challenge,
)
from ng.security.passwords import verify_password
from ng.security.redact import safe_fields
from ng.sessions.engine import (
    DEFAULT_LEASE_TTL, admit, attempt_key, expire_stale_leases, handle_accounting, lease_is_stale, note_disconnect_result, reconcile,
)
from ng.sessions.annotate import annotate_ipsec_peers, annotate_protocol
from ng.sessions.types import AcctPacket, ObservedSession
from ng.timeutil import aware, utcnow

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class AuthRequest:
    username: str
    auth_type: str
    nas_ip: str
    password: str | None = None
    nas_identifier: str = ""
    acct_session_id: str = ""
    calling_station_id: str = ""
    authenticator_hex: str = ""
    protocol: str | None = None
    service_class: str = "master"
    mschap_auth_challenge: bytes | None = None
    mschap_peer_challenge: bytes | None = None
    mschap_nt_response: bytes | None = None
    mschap_derived_challenge: bytes | None = None
    include_nt_key: bool = False


class RadiusPolicy:
    def __init__(self, store, secret_store, interim_seconds: int = 120, lease_ttl_seconds: int | None = None):
        self.store = store
        self.secrets = secret_store
        self.interim_seconds = interim_seconds
        # How long an Access-Accept may stay unconfirmed by an Accounting-Start before the seat is taken back. 0 switches the expiry off.
        self.lease_ttl: timedelta | None = DEFAULT_LEASE_TTL if lease_ttl_seconds is None else (
            timedelta(seconds=lease_ttl_seconds) if lease_ttl_seconds > 0 else None)
        # Evidence that a stale lease is NOT abandoned (the router still lists the session). Set by the app once the router access exists; None = no such evidence.
        self.lease_veto = None
        # The default Argon2 hash uses 64 MiB. Bound the independent verifications per API process.
        self._pap_workers = BoundedSemaphore(2)

    def _pap_snapshot(self, request: AuthRequest) -> tuple[str | None, str | None]:
        if request.auth_type != "pap" or not request.password:
            return None, None
        with self.store.atomic(parallel=True):
            nas = self._nas(request.nas_ip)
            if nas is None or nas.status != "active":
                return None, None
            db = self.store._db
            if request.authenticator_hex:
                cached = db.get(AuthReply, _auth_fingerprint(nas.id, request))
                if cached is not None:
                    return None, cached.body
            password_hash = db.scalar(select(Customer.password_hash).where(
                Customer.username == request.username, Customer.status == "active"))
        return password_hash, None

    def authorize(self, request: AuthRequest) -> dict:
        password_hash, cached_body = self._pap_snapshot(request)
        if cached_body is not None:
            return json.loads(cached_body)
        pap_valid = False
        if password_hash:
            with self._pap_workers:
                pap_valid = verify_password(password_hash, request.password)

        now = utcnow()
        with self.store.atomic(parallel=True):
            nas = self._nas(request.nas_ip)
            if nas is None or nas.status != "active":
                # the FreeRADIUS client vouched for the packet, so the customer's own log may say which router refused it
                customer_id = self.store._db.scalar(select(Customer.id).where(Customer.username == request.username))
                self._audit(customer_id, "radius.reject", None,
                            {"reason": "unknown_nas", "username": request.username, "auth_type": request.auth_type, "session": None,
                             "nas": nas.name if nas is not None else request.nas_ip})
                return _reject("unknown_nas")
            self.store.lock_accounting_id(nas.id, request.acct_session_id)
            fingerprint = _auth_fingerprint(nas.id, request) if request.authenticator_hex else ""
            if fingerprint:
                db = self.store._db
                if db.get_bind().dialect.name == "postgresql":
                    # Serialize only identical requests, including rejects for unknown users.
                    # The transaction lock ends when the cached reply and admission commit together.
                    lock_key = int.from_bytes(bytes.fromhex(fingerprint[:16]), signed=True)
                    db.execute(select(func.pg_advisory_xact_lock(lock_key)))
                cached = self.store._db.get(AuthReply, fingerprint)
                if cached is not None:
                    return json.loads(cached.body)
            policy, customer = self._policy(request.username, request.protocol, now)
            if policy.allowed:
                if password_hash and customer.password_hash == password_hash:
                    reason = None if pap_valid else "bad_credentials"
                else:
                    # A password reset between the snapshot and the locked policy decision must win.
                    reason = self._verify(customer, request)
                if reason:
                    policy = replace(policy, allowed=False, deny_reason=reason)
            key = attempt_key(nas.id, request.username, request.calling_station_id,
                              request.acct_session_id, request.authenticator_hex)
            result = admit(self.store, policy, nas.id, request.username, key,
                           request.acct_session_id, nas.boot_id, now,
                           service_class=request.service_class or "master",
                           calling_station_id=request.calling_station_id, lease_ttl=self.lease_ttl, lease_veto=self.lease_veto,
                           extra_gate=self._concurrency_gate(policy, request, now))
            for gone in result.expired:
                self._audit_expired(gone, now)
            self._audit(policy.customer_id, "radius.accept" if result.ok else "radius.reject",
                        result.session.id if result.session else None,
                        {"reason": result.reason, "username": request.username, "auth_type": request.auth_type,
                         "session": result.session.id if result.session else None, "nas": nas.name})
            if not result.ok:
                reply = _reject(result.reason)
            else:
                reply = {
                    "decision": "accept",
                    "class": result.session.id,
                    "session_timeout": policy.session_timeout,
                    "idle_timeout": policy.idle_timeout,
                    "interim_seconds": self.interim_seconds,
                    "reason": result.reason,
                }
                if request.auth_type in {"mschapv2", "eap-mschapv2"} and request.mschap_nt_response and request.mschap_auth_challenge and request.mschap_peer_challenge:
                    nt_hash = self.secrets.get(customer.nt_hash_ref)
                    reply["mschap2_success"] = authenticator_response(
                        nt_hash, request.mschap_nt_response, request.mschap_peer_challenge,
                        request.mschap_auth_challenge, request.username)
                if request.include_nt_key and request.auth_type in {"mschapv2", "eap-mschapv2"}:
                    reply["nt_key_hex"] = self.secrets.get(customer.nt_hash_ref).hex()
            stored = {key: value for key, value in reply.items() if key != "nt_key_hex"}
            if fingerprint:
                self.store._db.add(AuthReply(fingerprint=fingerprint, body=json.dumps(stored), created_at=now))
            return reply

    def _concurrency_gate(self, policy, request, now):
        """The global Multi-Login rule (ng.domain.concurrency: the customer's effective cap shared by every protocol) as a gate inside the admission transaction. None when the policy is off, so the default path is untouched. A failure
        of the policy itself must never stop a customer from connecting: it is logged and the login proceeds (fail open)."""
        if not policy.allowed or not policy.customer_id or (request.service_class or "master") != "master":
            return None
        try:
            settings = concurrency.load(self.store._db)
        except Exception:                                      # noqa: BLE001 - the table may not exist on a database that is not migrated yet
            return None

        def gate():
            try:                                               # one service family at a time, whatever the Multi-Login mode is
                if exclusive.login_refused(self.store._db, policy.customer_id, now):
                    return exclusive.REFUSED
            except Exception:                                  # noqa: BLE001 - fail open, as below
                log.exception("the one-family rule could not be evaluated; the login proceeds")
            if settings.mode == "off":
                return None
            try:
                verdict = concurrency.evaluate(self.store._db, policy.customer_id, now, channel="radius", cap=policy.session_cap, protocol=request.protocol or "",
                                               calling_station=request.calling_station_id or "", settings=settings)
                concurrency.record(self.store._db, policy.customer_id, verdict, channel="radius", protocol=request.protocol or "")
                return "concurrency_limit_reached" if verdict.enforced else None
            except Exception:                                  # noqa: BLE001 - fail open: never refuse a login because the policy could not be evaluated
                log.exception("concurrency policy could not be evaluated; the login proceeds")
                return None
        return gate

    @contextmanager
    def _bucket_cache(self):
        """Scopes the per-transaction quota-bucket cache (ng.domain.quotas._find_bucket) to one accounting packet's session. The customer row lock the packet takes
        before it reads any bucket is what makes answering from memory safe; the cache is dropped with the transaction."""
        db = self.store._db
        db.info["bucket_cache"] = {"loaded": set(), "rows": {}}
        try:
            yield
        finally:
            db.info.pop("bucket_cache", None)

    def accounting(self, packet: AcctPacket, nas_ip: str) -> dict:
        kick = None
        routine = packet.status in {"Start", "Interim-Update", "Stop"}
        with self.store.atomic(parallel=routine), self._bucket_cache():
            # The receipt sweep (ng.radius.native.prune_receipts) deleted every receipt received before this moment, so an event older than it
            # can no longer be recognised as a duplicate: acknowledge it, change nothing. Read under the lock the sweep takes to move it.
            swept = self.store._db.scalar(select(RadiusNativeSetting.value).where(RadiusNativeSetting.key == "receipts_swept_before"))
            if swept and packet.event_at < aware(datetime.fromisoformat(swept)):
                return {"ok": True, "reason": "ignored_too_old", "duplicate": True, "disconnect_requested": False,
                        "state": None, "session_id": None, "alarm": None}
            nas = self._nas(nas_ip)
            if nas is None:
                return {"ok": False, "reason": "unknown_nas"}
            self.store.lock_accounting_id(nas.id, packet.acct_session_id)
            bound = AcctPacket(
                status=packet.status, nas_id=nas.id, username=packet.username,
                acct_session_id=packet.acct_session_id, event_at=packet.event_at,
                event_timestamp_source=packet.event_timestamp_source,
                input_gigawords_present=packet.input_gigawords_present, output_gigawords_present=packet.output_gigawords_present,
                input_octets=packet.input_octets, input_gigawords=packet.input_gigawords,
                output_octets=packet.output_octets, output_gigawords=packet.output_gigawords,
                authenticator_hex=packet.authenticator_hex, packet_id=packet.packet_id,
                class_id=packet.class_id, framed_ip=packet.framed_ip,
                calling_station_id=packet.calling_station_id,
                counters_present=packet.counters_present,
                called_station_id=packet.called_station_id, nas_port_id=packet.nas_port_id,
                connect_info=packet.connect_info, nas_port_type=packet.nas_port_type,
                service_type=packet.service_type,
            )
            policy, customer = self._policy(packet.username, None, packet.event_at)
            before = (customer.bytes_in, customer.bytes_out, customer.online_seconds) if customer is not None else (0, 0, 0)
            result = handle_accounting(self.store, bound, policy if customer is not None else None)
            if customer is not None and result.session and result.session.started_at and customer.first_login_at is None:
                customer.first_login_at = result.session.started_at
            if customer is not None:
                group = self.store._db.get(Group, customer.group_id)
                delta_bytes = (customer.bytes_in - before[0]) + (customer.bytes_out - before[1])
                delta_time = customer.online_seconds - before[2]
                settled = (apply_usage(self.store._db, customer, group, delta_bytes, delta_time, packet.event_at)
                           if delta_bytes or delta_time else None)
                if settled and result.session and result.session.state != "closed":
                    if result.session.disconnect_status == "none":
                        result.session.disconnect_status = "requested"
                    result.session.alarm = settled
                    self.store.save(result.session)
                    result.disconnect_requested = True
            payload = {
                "ok": result.ok, "reason": result.reason, "duplicate": result.duplicate,
                "disconnect_requested": result.disconnect_requested,
                "state": result.session.state if result.session else None,
                "session_id": result.session.id if result.session else None,
                "alarm": result.session.alarm if result.session else next(iter(result.alarms), None),
            }
            session = result.session
            if (nas.disconnect_port and result.disconnect_requested and not result.duplicate and session
                    and session.state != "closed" and session.acct_session_id
                    and session.disconnect_status != "acked"
                    and session.disconnect_attempts < 3):
                try:
                    secret = load_router_secret(self.secrets, nas.secret_ref)
                except Conflict as exc:
                    self._audit(session.customer_id, "radius.disconnect_unavailable", session.id,
                                {"session": session.id, "result": str(exc)})
                else:
                    session.disconnect_attempts += 1
                    self.store.save(session)
                    kick = (secret, session.username, session.acct_session_id,
                            nas_ip, nas.disconnect_port, session.id, session.customer_id)
        if kick:
            self._send_disconnect(kick)
        return payload

    def _send_disconnect(self, kick) -> str:
        """Send one reserved Disconnect-Request outside any transaction and record its result."""
        secret, username, acct_session_id, host, port, session_id, customer_id = kick
        cause = None
        try:
            reply = exchange_disconnect(secret, username, acct_session_id, host, port)
        except TimeoutError:
            status = "timeout"
        except (OSError, ValueError):
            status = "send_failed"
        else:
            status = "ack" if reply.code == 41 else "nak"
            cause = reply.error_cause
        with self.store.atomic():
            self.store.lock_customer(customer_id)
            note_disconnect_result(self.store, session_id, status, attempt_reserved=True)
            self._audit(customer_id, "radius.disconnect_result", session_id,
                        {"session": session_id, "result": status, "error_cause": cause})
        return status

    def disconnect_queued(self, session_id: str) -> str:
        """The native accounting path queued this session (ng_radius.accounting decided a disconnect, exactly where `accounting` above
        reserves one). Re-check the same conditions on the row as it is now, reserve the attempt, send, record. Run by the RADIUS agent."""
        kick = None
        with self.store.atomic(parallel=True):
            db = self.store._db
            db.execute(delete(RadiusDisconnectQueue).where(RadiusDisconnectQueue.session_id == session_id))
            row = db.get(RadiusSession, session_id)
            if row is None:
                return "missing"
            self.store.lock_customer(row.customer_id)
            session = self.store.get_for_update(session_id)
            nas = db.get(Nas, session.nas_id)
            if not (nas is not None and nas.disconnect_port and session.state != "closed" and session.acct_session_id
                    and session.disconnect_status != "acked" and session.disconnect_attempts < 3):
                return "skipped"
            try:
                secret = load_router_secret(self.secrets, nas.secret_ref)
            except Conflict as exc:
                self._audit(session.customer_id, "radius.disconnect_unavailable", session.id,
                            {"session": session.id, "result": str(exc)})
                return "unavailable"
            session.disconnect_attempts += 1
            self.store.save(session)
            kick = (secret, session.username, session.acct_session_id, nas.radius_source_address, nas.disconnect_port,
                    session.id, session.customer_id)
        return self._send_disconnect(kick)

    def current_class(self, username: str, nas_ip: str) -> dict:
        with self.store.atomic():
            nas = self._nas(nas_ip)
            if nas is None:
                return {"ok": False, "reason": "unknown_nas"}
            rows = [session for session in self.store.holding_for_nas(nas.id) if session.username == username]
            if len(rows) > 1 and self.lease_ttl:
                now = utcnow()
                rows = [session for session in rows if not lease_is_stale(session, now, self.lease_ttl)]       # an abandoned lease is not the session being asked about
            if len(rows) != 1:
                return {"ok": False, "reason": "not_one_session"}
            return {"ok": True, "class": rows[0].id, "interim_seconds": self.interim_seconds}

    def expire_stale_leases(self, limit: int = 200) -> int:
        """The periodic sweep (ops job ``lease_sweep``). Returns how many abandoned leases it closed."""
        if not self.lease_ttl:
            return 0
        now = utcnow()
        closed = expire_stale_leases(self.store, now, self.lease_ttl, limit, self.lease_veto)
        if closed:
            with self.store.atomic():
                for gone in closed:
                    self._audit_expired(gone, now)
        return len(closed)

    def _audit_expired(self, session, now) -> None:
        age = int((now - session.leased_at).total_seconds()) if session.leased_at else None
        self._audit(session.customer_id, "radius.lease_expired", session.id,
                    {"session": session.id, "username": session.username, "acct_session_id": session.acct_session_id, "age_seconds": age})

    def observe(self, nas_ip: str, sessions: list[ObservedSession], inventory_ok: bool) -> dict:
        with self.store.atomic():
            nas = self._nas(nas_ip)
            if nas is None:
                return {"ok": False, "reason": "unknown_nas"}

            def owner(username: str):
                customer = self.store._db.scalar(select(Customer).where(Customer.username == username))
                return customer.id if customer else None

            result = reconcile(self.store, nas.id, sessions, inventory_ok, owner)
            return {"ok": result.ok, "reason": result.reason, "alarms": result.alarms}

    def annotate_protocol(self, nas_ip: str, observed: list[dict]) -> dict:
        """Metadata only (see ng.sessions.annotate): sets the protocol of existing sessions of this NAS, changes nothing else."""
        with self.store.atomic():
            nas = self._nas(nas_ip)
            if nas is None:
                return {"ok": False, "reason": "unknown_nas"}
            results = annotate_protocol(self.store, nas.id, observed)
            return {"ok": True, "annotated": sum(1 for item in results if item["outcome"] == "annotated"), "results": results}

    def annotate_ipsec(self, nas_ip: str, peers: list[dict]) -> dict:
        """Metadata only: names IKEv2 sessions from the router's established IPsec peers (see ng.sessions.annotate.annotate_ipsec_peers)."""
        with self.store.atomic():
            nas = self._nas(nas_ip)
            if nas is None:
                return {"ok": False, "reason": "unknown_nas"}
            results = annotate_ipsec_peers(self.store, nas.id, peers)
            return {"ok": True, "annotated": sum(1 for item in results if item["outcome"] == "annotated"), "results": results}

    def disconnect_result(self, session_id: str, result: str) -> dict:
        outcome = note_disconnect_result(self.store, session_id, result)
        session = outcome.session
        return {"ok": outcome.ok, "reason": outcome.reason,
                "state": session.state if session else None,
                "holds_slot": bool(session and session.holds_slot),
                "alarm": session.alarm if session else None}

    def _nas(self, source: str) -> Nas | None:
        return self.store._db.scalar(select(Nas).where(Nas.radius_source_address == source))

    def _policy(self, username: str, protocol: str | None, now):
        db = self.store._db
        customer = self.store.lock_customer_by_username(username)
        if customer is None:
            return AdmissionPolicy(None, False, "unknown_user"), None
        group = db.get(Group, customer.group_id)
        # The identity map holds unmodified objects weakly: without a reference the group is collected when this returns, and the caller's own db.get(Group, ...)
        # (accounting, after the engine ran) reads the same row from the database a second time. Keep it for the life of the transaction's session.
        db.info.setdefault("held", []).append(group)
        return evaluate_customer(db, customer, group, now, interim_seconds=self.interim_seconds,
                                 protocol=protocol, reset_quota=True), customer

    def _verify(self, customer: Customer, request: AuthRequest) -> str | None:
        if request.auth_type not in SUPPORTED_AUTH:
            return "unsupported_auth"
        if request.auth_type == "pap":
            if not request.password or not verify_password(customer.password_hash, request.password):
                return "bad_credentials"
            return None
        if request.auth_type in {"mschapv2", "eap-mschapv2"}:
            nt_hash = self.secrets.get(customer.nt_hash_ref)
            if request.mschap_auth_challenge and request.mschap_peer_challenge and request.mschap_nt_response:
                attempt = MschapAttempt(request.mschap_auth_challenge, request.mschap_peer_challenge,
                                        request.mschap_nt_response, request.username)
                if not verify_attempt(attempt, nt_hash):
                    return "bad_credentials"
                return None
            if request.mschap_derived_challenge and request.mschap_nt_response:
                if not verify_derived_challenge(request.mschap_derived_challenge, nt_hash, request.mschap_nt_response):
                    return "bad_credentials"
                return None
            return "unsupported_auth"
        return "unsupported_auth"

    def _audit(self, customer_id, action, target_id, detail) -> None:
        self.store._db.add(AuditEvent(
            id=str(uuid.uuid4()), actor_id=None, action=action, target_type="customer",
            target_id=customer_id, detail=safe_fields(detail), created_at=utcnow()))


def _reject(reason: str) -> dict:
    return {"decision": "reject", "reply": "access_denied", "reason": reason}


def _auth_fingerprint(nas_id: str, request: AuthRequest) -> str:
    body = "|".join((nas_id, request.username, request.auth_type, request.acct_session_id,
                     request.calling_station_id, request.authenticator_hex))
    return hashlib.sha256(body.encode()).hexdigest()


def _credit_exhausted(db, customer: Customer, group: Group) -> bool:
    """Credit no longer admits or denies a session. The ledger rows stay for history."""
    return False
