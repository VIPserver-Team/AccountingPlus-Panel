import os
from dataclasses import replace

import csv
import hashlib
import io
import json
import threading
import re
import secrets
import time
import unicodedata
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from ng.business.secrets import SecretWrites
from ng.business.services import FAMILIES, active_families, compile_services, describe, effective_protocols, group_families, group_protocols, keep_families, own_protocols, reseller_protocols, set_customer_services
from ng.domain import group_catalog
from ng.billing.pricing import NO_GATE, days_of
from ng.domain import removal
from ng.domain import password_generator
from ng.domain.batch import MAX_EXPANSION, expand_usernames, generate_numeric_passwords
from ng.domain.credentials import read_password, remember_password
from ng.domain.policy import POLICY_PROTOCOLS, UNLIMITED, binding_quota, effective_traffic_quota, expiry_fields, parse_protocols, within_ceiling
from ng.domain.admission import evaluate_customer, policy_fields, preload_listing_policy
from ng.domain.ibsng_access import CREDIT_NAMES, OPERATION_MAP, address_allowed, operations_for, resolve
from ng.domain.rbac import GLOBAL_ROLES, NAMED_PERMISSIONS, PERMISSIONS, ROLES, Denied, owner_like, true_owner
from ng.domain.user_search import search_page
from ng.models import (
    Admin, AdminGrant, AdminPresence, AdminToken, AuditEvent, ChargeRule, CreationBatch, CreationMember,
    CreditLedger, Customer, CustomerBulkItem, CustomerCredential, Group, GroupAccess, GroupAttribute, ImportLink, Nas,
    QuotaBucket, RadiusSession, RasAssignment,
    Reseller, WalletLedger, WgPeer,
)
from ng.security.source import source_key
from ng.security.passwords import DUMMY_ADMIN_HASH, HashBusy, hash_admin_password, hashing_slot, hash_customer_password, nt_customer_password_hash, verify_password
from ng.radius.clients import validate_registration_address, validate_shared_secret
from ng.security.redact import safe_fields
from ng.sessions.types import ESTABLISHED_STATES, HOLDING_STATES
from ng.timeutil import aware, utcnow

USERNAME = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
ADMINISTRATOR = "Administrator"                       # the sign-in name of the one owner account of a new installation
RESERVED_ADMIN_NAMES = {"owner", "administrator"}     # no other administrator may take these, in any letter case
OWNER_LOGIN = re.compile(r"^[^\s\x00-\x1f\x7f]{1,64}$")          # the Owner's login name: 1-64 characters, no space or control character anywhere (the column is 64 wide)
CREDENTIAL_TRIES = 5                                             # wrong "current password" answers allowed per 15 minutes before the form locks
CREDENTIAL_WINDOW = 900
CREDENTIAL_MAX = 1024                                            # the same upper bound "type your password again" uses
_UNSET = object()
BULK_LIMIT = 500                  # customers one bulk request may touch


def customer_change_needs(*, status=None, renew_seconds=None, group_id=None, expires_at=None, clear_expiry=False, relative_seconds=None,
                          clear_relative=False, temp_extend_until=None, clear_temp=False, quota_mode=None, traffic_quota_bytes=None,
                          session_cap_override=_UNSET, services=_UNSET, accept_family_defaults=False) -> list[str]:
    """One permission for each kind of change to a customer; a combined request needs every one it uses."""
    needs = []
    if status is not None:
        needs.append("customers.status")
    if renew_seconds is not None:
        needs.append("customers.renew")
    if group_id is not None:
        needs.append("customers.group")
    if expires_at is not None or clear_expiry or relative_seconds is not None or clear_relative or temp_extend_until is not None or clear_temp:
        needs.append("customers.expiry")
    if quota_mode is not None or traffic_quota_bytes is not None:
        needs.append("customers.quota")
    if session_cap_override is not _UNSET:
        needs.append("customers.sessions")
    if services is not _UNSET or accept_family_defaults:
        needs.append("customers.services")
    return needs or ["customers.edit"]


class Directory:
    def __init__(self, sessions: sessionmaker, secret_store):
        self._fold_lock = threading.Lock()
        self._sessions = sessions
        self.secrets = secret_store
        from ng.agency.service import AgencyService
        self.renew_hook, self.agency = AgencyService(sessions, self).on_renew, AgencyService
        self.volume_of, self.volume_guard = AgencyService.volume_of, AgencyService.guard_volume
        self.quota_hook = AgencyService(sessions, self).on_create       # every Directory (API, Telegram runner, workers) spends agency quota inside the creation transaction
        self.billing = None            # set by the application; None, or charging switched off, means nothing is ever charged
        self.pending_status = None     # set by the application: callable(session row) -> the status of a pending lease for the Online Users list
        self._credential_fails: dict[str, list[float]] = {}     # per administrator, in memory: wrong current-password answers on the My Account form
        self._credential_lock = threading.Lock()
        self._login_failures: dict[str, list[float]] = {}       # per (name, address), per address and per name, in memory: wrong sign-in answers within LOGIN_WINDOW
        self.shared = None                                        # ng.shared_state.SharedState when several API workers run: the same counts, common to all of them
        self._known_seeded_at: dict[str, float] = {}
        self._login_lock = threading.Lock()
        self._known_addresses: dict[str, dict[str, None]] = {}  # per administrator: addresses it signed in from (newest last); seeded once from the audit, then kept here
        self._known_loaded: set[str] = set()

    def create_admin(self, username: str, password: str, role: str, reseller_id: str | None = None) -> Admin:
        if role not in ROLES:
            raise ValueError("role_invalid")
        if role in GLOBAL_ROLES and reseller_id is not None:
            raise ValueError("global_role_has_no_reseller")
        if role not in GLOBAL_ROLES and not reseller_id:
            raise ValueError("reseller_required")
        with self._session() as db:
            row = Admin(id=str(uuid.uuid4()), username=username, password_hash=hash_admin_password(password),
                        role=role, reseller_id=reseller_id, status="active", created_at=utcnow())
            db.add(row)
            self._audit(db, None, "admin.create", "admin", row.id, {"username": username, "role": role})
            db.commit()
            return row

    LOGIN_WINDOW = 900                     # seconds
    LOGIN_KNOWN_DAYS = 30                  # an address that signed in as this administrator within this many days is a known address

    def _login_keys(self, username: str, remote_addr: str | None) -> list[tuple[str, str, int]]:
        name, address = (username or "").casefold()[:128], source_key((remote_addr or "-")[:64])
        # Wrong answers allowed in the window: 8 per (name, address) and 100 per name. There is no per-address count: administrators of one ISP share an office address, and a count
        # that anyone on it can fill would lock them all out; what an address can do to a name is bounded by the two counts. The per-name cap is not a lock on the name: it refuses only
        # addresses that never signed in as this administrator (see `_login_throttled`). An address that cannot be told ("-") has no per-address key, because one key for every
        # unknown caller would be one limit for everybody.
        keys = [("name", f"n|{name}", 100)]
        if address != "-":
            keys = [("pair", f"p|{name}|{address}", 8)] + keys
        return keys

    def _login_throttled(self, username: str, remote_addr: str | None) -> bool:
        now = time.monotonic()
        name_full = False
        if self.shared is not None:
            for kind, key, limit in self._login_keys(username, remote_addr):
                if self.shared.count("login:" + key, self.LOGIN_WINDOW) >= limit:
                    if kind != "name":
                        return True
                    name_full = True
        else:
            with self._login_lock:
                for kind, key, limit in self._login_keys(username, remote_addr):
                    recent = [t for t in self._login_failures.get(key, []) if now - t < self.LOGIN_WINDOW]
                    self._login_failures[key] = recent
                    if len(recent) >= limit:
                        if kind != "name":
                            return True
                        name_full = True
        # Strangers have used up the name's allowance of wrong answers (many addresses, a few answers each). That must not lock the genuine administrator out,
        # who signs in from an address this administrator has used before: only first-time addresses wait for the window to pass.
        return name_full and not self._signed_in_before(username, remote_addr)

    LOGIN_KNOWN_CAP = 200

    def _signed_in_before(self, username: str, remote_addr: str | None) -> bool:
        address = source_key((remote_addr or "-")[:64])
        if address == "-":
            return False
        with self._session() as db:
            admin_id = db.scalar(select(Admin.id).where(Admin.username == username))
        if admin_id is None:
            return False
        now = time.monotonic()
        with self._login_lock:
            loaded = admin_id in self._known_loaded
            known = address in self._known_addresses.get(admin_id, {})
            stale = now - self._known_seeded_at.get(admin_id, 0.0) >= 30.0
            if not loaded or (not known and stale):
                self._known_loaded.add(admin_id)
                self._known_seeded_at[admin_id] = now
                reseed = True
            else:
                reseed = False
        if reseed:                                         # one read of the audit per administrator per 30 s at most (another worker may have signed this address in): a flood of wrong answers cannot make it a scan per request
            self._seed_known_addresses(admin_id)
        with self._login_lock:
            return address in self._known_addresses.get(admin_id, {})

    def _seed_known_addresses(self, admin_id: str) -> None:
        with self._session() as db:
            since = utcnow() - timedelta(days=self.LOGIN_KNOWN_DAYS)
            rows = db.scalars(select(AuditEvent.detail).where(
                AuditEvent.action == "admin.login", AuditEvent.target_id == admin_id, AuditEvent.created_at >= since
            ).order_by(AuditEvent.created_at.asc()).limit(self.LOGIN_KNOWN_CAP * 5)).all()
        for detail in rows:
            try:
                self._remember_address(admin_id, str(json.loads(detail or "{}").get("ip") or "-"))
            except ValueError:
                continue

    def _remember_address(self, admin_id: str, address: str) -> None:
        address = source_key(address[:64])
        if address == "-":
            return
        with self._login_lock:
            seen = self._known_addresses.setdefault(admin_id, {})
            seen.pop(address, None)
            seen[address] = None
            while len(seen) > self.LOGIN_KNOWN_CAP:
                seen.pop(next(iter(seen)))

    def _login_failed(self, username: str, remote_addr: str | None) -> None:
        if self.shared is not None:
            for _kind, key, _limit in self._login_keys(username, remote_addr):
                self.shared.add("login:" + key)
            return
        now = time.monotonic()
        with self._login_lock:
            for _kind, key, _limit in self._login_keys(username, remote_addr):
                self._login_failures.setdefault(key, []).append(now)
            if len(self._login_failures) > 5000:
                for key in [k for k, v in self._login_failures.items() if not v or now - v[-1] >= self.LOGIN_WINDOW][:2000]:
                    self._login_failures.pop(key, None)

    def _login_succeeded(self, username: str, remote_addr: str | None) -> None:
        if self.shared is not None:
            self.shared.clear("login:" + self._login_keys(username, remote_addr)[0][1])
            return
        with self._login_lock:
            self._login_failures.pop(self._login_keys(username, remote_addr)[0][1], None)

    def login(self, username: str, password: str, remote_addr: str | None = None) -> str:
        if self._login_throttled(username, remote_addr):
            raise Denied("rate_limited")                  # the same answer for a right and a wrong password while the window is full: nothing is learned from it
        with self._session() as db:
            admin = db.scalar(select(Admin).where(Admin.username == username))
            try:
                with hashing_slot():                                   # at most a few verifications at once (see ng.security.passwords)
                    if admin is None:
                        verify_password(DUMMY_ADMIN_HASH, password)          # unknown name: the same Argon2 work as a known one, so the response time does not tell them apart
                    right = admin is not None and admin.status == "active" and verify_password(admin.password_hash, password)
            except HashBusy:
                raise Denied("rate_limited") from None
            if not right:
                self._login_failed(username, remote_addr)
                self._audit(db, None, "admin.login_failed", "admin", None, {"username": username, "ip": (remote_addr or "")[:64]})
                db.commit()
                raise Denied("bad_credentials")
            if admin.role != "owner" and remote_addr:
                grant = db.scalar(select(AdminGrant).where(
                    AdminGrant.admin_id == admin.id, AdminGrant.permission == "LIMIT LOGIN ADDR"))
                if grant is not None and not address_allowed(grant.perm_value or "", remote_addr):
                    self._audit(db, admin.id, "admin.login_denied", "admin", admin.id, {"ip": (remote_addr or "")[:64]})
                    db.commit()
                    raise Denied("address_denied")
            if not self._admin_enabled(db, admin):
                raise Denied("bad_credentials")
            token = secrets.token_urlsafe(32)
            db.add(AdminToken(token_hash=_hash(token), admin_id=admin.id,
                              expires_at=utcnow() + timedelta(hours=12)))
            self._audit(db, admin.id, "admin.login", "admin", admin.id, {"ip": (remote_addr or "")[:64]})
            db.commit()
            self._login_succeeded(username, remote_addr)
            self._remember_address(admin.id, remote_addr or "-")
            return token

    def logout(self, token: str) -> None:
        """End the session this token belongs to (the panel's Sign out): the token stops working at once, instead of living on for its 12 hours."""
        with self._session() as db:
            row = db.scalar(select(AdminToken).where(AdminToken.token_hash == _hash(token)))
            if row is None:
                return
            from ng.models import AdminPresence
            db.execute(delete(AdminPresence).where(AdminPresence.token_hash == row.token_hash))
            self._audit(db, row.admin_id, "admin.logout", "admin", row.admin_id, {})
            db.delete(row)
            db.commit()

    def actor(self, token: str) -> Admin:
        with self._session() as db:
            row = db.scalar(select(AdminToken).where(AdminToken.token_hash == _hash(token)))
            if row is None:
                raise Denied("unauthenticated")
            expires = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=utcnow().tzinfo)
            if expires < utcnow():
                raise Denied("unauthenticated")
            admin = db.get(Admin, row.admin_id)
            if admin is None or admin.status != "active" or not self._admin_enabled(db, admin):
                raise Denied("unauthenticated")
            from ng.models import AdminPresence
            from ng.timeutil import aware
            presence = db.get(AdminPresence, row.token_hash)
            if presence is None:
                from sqlalchemy.dialects.postgresql import insert as pg_insert
                from sqlalchemy.dialects.sqlite import insert as sqlite_insert
                insert = pg_insert if db.bind.dialect.name == "postgresql" else sqlite_insert
                db.execute(insert(AdminPresence).values(token_hash=row.token_hash, admin_id=admin.id, last_seen_at=utcnow()).on_conflict_do_nothing())
                db.commit()
            elif utcnow() - aware(presence.last_seen_at) >= timedelta(seconds=60):
                presence.last_seen_at = utcnow()
                db.commit()
            god = admin.role != "owner" and self._holds_god(db, admin)
            db.expunge(admin)
            admin.is_god = god                                    # the GOD grant, read now: revoking it ends the access with the next request
            return admin

    @staticmethod
    def _holds_god(db, admin: Admin) -> bool:
        """GOD is a grant on an active administrator whose ISP chain and ancestor administrators are all active (the same liveness rule as any permission)."""
        return db.scalar(select(AdminGrant.id).where(AdminGrant.admin_id == admin.id, AdminGrant.permission == "GOD")) is not None

    def create_reseller(self, actor: Admin, name: str, parent_id: str | None, max_session_cap: int,
                        allowed_protocols: list[str] | None = None, max_customers: int | None = None, services: list[str] | None = None) -> Reseller:
        self._check(actor, "resellers.create", parent_id)
        if services is not None and allowed_protocols is not None:
            raise ValueError("services_protocols_conflict")
        protocols = compile_services(services) if services is not None else set(allowed_protocols or [])
        with self._session() as db:
            if parent_id:
                parent = db.get(Reseller, parent_id)
                if parent is None:
                    raise ValueError("parent_missing")
                self._check(actor, "resellers.create", parent.id)
                self._check_session_cap(db, None, parent, max_session_cap)
                if not protocols <= reseller_protocols(db, parent.id):
                    raise Denied("protocol_ceiling")
                self._check_customer_limit(parent, max_customers)
            row = Reseller(id=str(uuid.uuid4()), parent_id=parent_id, name=name, status="active",
                           max_customers=max_customers, max_session_cap=max_session_cap,
                           wallet_units=0, allowed_protocols=json.dumps(sorted(protocols)), created_at=utcnow())
            db.add(row)
            self._audit(db, actor.id, "reseller.create", "reseller", row.id, {"name": name})
            db.commit()
            return row

    def update_reseller(self, actor: Admin, reseller_id: str, name: str | None = None,
                        parent_id=_UNSET, max_session_cap: int | None = None,
                        max_customers=_UNSET, status: str | None = None,
                        allow_protocols: list[str] | None = None, services: list[str] | None = None) -> Reseller:
        self._check(actor, "resellers.edit", reseller_id)
        with self._session() as db:
            row = db.get(Reseller, reseller_id)
            if row is None or not self._in_scope(db, actor, row.id):
                raise Denied("out_of_scope")
            if row.owner_root and (name is not None and name.strip() != row.name or status not in {None, row.status}
                                   or (parent_id is not _UNSET and (parent_id or None) is not None)):
                raise ValueError("owner_row_fixed")             # the node that stands for the Owner keeps its place, name and state
            if parent_id is not _UNSET:
                self._place_reseller(db, actor, row, parent_id or None)
            parent = db.get(Reseller, row.parent_id) if row.parent_id else None
            if services is not None:
                self._require(actor, "resellers.services")
                if not owner_like(actor) and row.id == actor.reseller_id:
                    raise Denied("own_isp_services")                # an ISP's own service list is its ceiling, set by whoever is above it: it never raises its own
                if allow_protocols is not None:
                    raise ValueError("services_protocols_conflict")
                wanted = compile_services(services)
                if parent is not None and not wanted <= reseller_protocols(db, parent.id):
                    raise Denied(self._service_refusal(db, parent, wanted))       # names the service and the ISP that does not offer it
                row.allowed_protocols = json.dumps(sorted(wanted))
            added: list[str] = []
            if allow_protocols:
                if not owner_like(actor):
                    raise Denied("owner_only")                      # raising a ceiling is the Owner's decision; it never removes one
                wanted = set(allow_protocols)
                if not wanted <= set(POLICY_PROTOCOLS):
                    raise ValueError("protocols_invalid")
                if parent is not None and not wanted <= own_protocols(parent):
                    raise Denied("protocol_ceiling")
                current = parse_protocols(row.allowed_protocols)
                added = sorted(wanted - current)
                if added:
                    row.allowed_protocols = json.dumps(sorted(current | wanted))
            # A limit is judged only when it CHANGES. A form that sends the whole record back (the stored -1 "unlimited" of an imported ISP, a legacy value above
            # its parent's) must not have an unrelated edit, such as granting a service, refused for a number nobody touched.
            own_isp = not owner_like(actor) and row.id == (getattr(actor, "home_reseller_id", None) or getattr(actor, "reseller_id", None))
            if max_session_cap is not None and max_session_cap != row.max_session_cap:
                if own_isp and _raises_limit(row.max_session_cap, max_session_cap):
                    raise Denied("own_isp_limits")               # an ISP's own ceilings are set by whoever is above it: it may lower them, it never raises them
                self._check_session_cap(db, row, parent, max_session_cap)
                row.max_session_cap = max_session_cap
            if max_customers is not _UNSET and max_customers != row.max_customers:
                if own_isp and _raises_limit(row.max_customers, max_customers):
                    raise Denied("own_isp_limits")
                self._check_customer_limit(parent, max_customers)
                row.max_customers = max_customers
            if name is not None:
                cleaned = name.strip()
                if len(cleaned) < 2:
                    raise ValueError("name_invalid")
                row.name = cleaned
            if status is not None:
                if status not in {"active", "disabled"}:
                    raise ValueError("status_invalid")
                row.status = status
            self._audit(db, actor.id, "reseller.update", "reseller", row.id, {
                "name": row.name, "parent_id": row.parent_id or "", "status": row.status,
                **({"protocols_added": added} if added else {}),
            })
            db.commit()
            db.refresh(row)
            db.expunge(row)
            return row

    @staticmethod
    def _check_session_cap(db: Session, row: Reseller | None, parent: Reseller | None, cap: int) -> None:
        """An ISP's session limit (-1 = unlimited) against the real hierarchy: a finite number, never above its parent's limit, never below a child's.
        Every refusal names the ISP whose limit decides it, so the screen can say which field and which ISP (`reason:number:ISP name`, the name last)."""
        if cap != UNLIMITED and cap < 1:
            raise ValueError("session_cap_invalid")
        if parent is not None and not within_ceiling(cap, parent.max_session_cap):
            raise Denied(f"session_cap_above_parent:{parent.max_session_cap}:{parent.name}")
        if row is not None:
            above = sorted((child for child in db.scalars(select(Reseller).where(Reseller.parent_id == row.id)).all()
                            if not within_ceiling(child.max_session_cap, cap)), key=lambda child: child.name)
            if above:
                raise Denied(f"session_cap_below_child:{len(above)}:{above[0].name}")

    @staticmethod
    def _check_customer_limit(parent: Reseller | None, limit: int | None) -> None:
        if parent is not None and parent.max_customers is not None and limit is not None and limit > parent.max_customers:
            raise Denied(f"customer_limit_above_parent:{parent.max_customers}:{parent.name}")

    @staticmethod
    def _service_refusal(db: Session, parent: Reseller, wanted: set) -> str:
        """`isp_service_above_parent:<families>:<ISP>`: the families the parent chain does not offer, and the first ISP up the chain that is the one not offering them."""
        ceiling = reseller_protocols(db, parent.id)
        missing = [family for family, engines in FAMILIES.items() if engines & wanted and not engines & wanted <= ceiling]
        restricting, node, seen = parent.name, parent, set()
        while node is not None and node.id not in seen:
            seen.add(node.id)
            if node.status != "active" or (missing and not FAMILIES[missing[0]] <= own_protocols(node)):
                restricting = node.name                      # an inactive ISP offers nothing; otherwise the first one up the chain whose own list lacks the family
                break
            node = db.get(Reseller, node.parent_id) if node.parent_id else None
        return f"isp_service_above_parent:{','.join(missing)}:{restricting}"

    def _place_reseller(self, db: Session, actor: Admin, row: Reseller, parent_id: str | None) -> None:
        if parent_id == row.id or (parent_id and parent_id in self._subtree(db, row.id)):
            raise ValueError("cycle")
        if parent_id is None:
            if not owner_like(actor):
                raise Denied("out_of_scope")
            row.parent_id = None
            return
        parent = db.get(Reseller, parent_id)
        if parent is None or not self._in_scope(db, actor, parent.id):
            raise Denied("out_of_scope")
        self._check_session_cap(db, None, parent, row.max_session_cap)
        if not parse_protocols(row.allowed_protocols) <= own_protocols(parent):
            raise Denied("protocol_ceiling")
        self._check_customer_limit(parent, row.max_customers)
        row.parent_id = parent.id

    def create_group(self, actor: Admin, reseller_id: str, name: str, session_cap: int,
                     protocols: list[str] | None = None, traffic_quota_bytes: int | None = None,
                     online_time_quota_seconds: int | None = None,
                     idle_timeout_seconds: int | None = None,
                     session_timeout_seconds: int | None = None, services: list[str] | None = None,
                     relative_seconds: int | None = None, permitted_ras: list[str] | None = None,
                     proxy_endpoint_id: str | None = None, wireguard_group_id: str | None = None,
                     description: str | None = None, catalog: bool = False) -> Group:
        if catalog:
            if not owner_like(actor):
                raise Denied("permission")                    # only the Owner defines a group that other ISPs may use
        else:
            self._check(actor, "groups.create", reseller_id)
        with self._session() as db:
            if catalog:
                reseller_id = group_catalog.ensure_owner_root(db).id
            reseller = db.get(Reseller, reseller_id)
            if reseller is None:
                raise ValueError("reseller_missing")
            if not within_ceiling(session_cap, reseller.max_session_cap):
                raise Denied("ceiling")
            allowed = reseller_protocols(db, reseller.id)
            if services is not None:
                if protocols is not None:
                    raise ValueError("services_protocols_conflict")
                protocols = sorted(compile_services(services))
            if protocols is not None:
                chosen = set(protocols)
                if not chosen <= allowed:
                    raise Denied("protocol_ceiling")
            else:
                chosen = set(POLICY_PROTOCOLS) & allowed
            limited = traffic_quota_bytes is not None
            if limited and int(traffic_quota_bytes) < 1:
                raise ValueError("traffic_quota_bytes")
            row = Group(id=str(uuid.uuid4()), reseller_id=reseller_id, name=name, description=(description or "").strip()[:240] or None, session_cap=session_cap,
                        traffic_quota_bytes=int(traffic_quota_bytes) if limited else None,
                        quota_mode="limited" if limited else "unlimited",
                        online_time_quota_seconds=online_time_quota_seconds,
                        idle_timeout_seconds=idle_timeout_seconds, session_timeout_seconds=session_timeout_seconds,
                        protocols=json.dumps(sorted(chosen)), owner_admin_id=actor.id, created_at=utcnow())
            self._group_backend_policy(db, actor, row, relative_seconds, permitted_ras, proxy_endpoint_id, wireguard_group_id)
            db.add(row)
            db.flush()
            if not catalog:
                group_catalog.grant(db, row.id, reseller_id, actor.id, "home")        # an ISP-private group is usable by the ISP that made it, nobody else
            self._audit(db, actor.id, "group.create", "group", row.id, {"name": name, "session_cap": session_cap, "catalog": bool(catalog)})
            db.commit()
            return row

    BILLING_REFUSALS = frozenset({"insufficient_funds", "price_not_configured", "price_ambiguous", "financial_writes_disabled", "idempotency_conflict",
                                  "idempotency_key_required", "reseller_inactive"})

    def record_refusal(self, actor: Admin, operation: str, reseller_id: str | None, group_id: str | None, subject: str, code: str) -> None:
        """A billable operation that was refused (no price, not enough money, ...) leaves no ledger row because nothing moved; it is kept in the audit trail, written
        after the refused transaction is gone, so the ISP's history shows the attempt and its reason."""
        try:
            with self._session() as db:
                self._audit(db, actor.id, "billing.refused", "reseller", reseller_id, {"operation": operation, "group_id": group_id, "subject": subject[:64], "code": code})
                db.commit()
        except Exception:                                    # noqa: BLE001 - recording a refusal must never replace the refusal itself
            pass

    def create_customer(self, actor: Admin, reseller_id: str, group_id: str, username: str, password: str,
                        expires_at=None, relative_seconds: int | None = None,
                        session_cap_override: int | None = None, quota_mode: str | None = None,
                        traffic_quota_bytes: int | None = None, idempotency_key: str | None = None,
                        services: list[str] | None = None, status: str = "active") -> Customer:
        if not USERNAME.fullmatch(username or ""):
            raise ValueError("username_invalid")
        self._check(actor, "customers.create", reseller_id)
        password_hash = hash_customer_password(password)
        new_id = str(uuid.uuid4())
        with SecretWrites(self.secrets) as writes, self._session() as db:
            nt_ref = writes.put(nt_customer_password_hash(password))
            result = self._create_customer(db, actor, reseller_id, group_id, username, password, password_hash, nt_ref,
                                           new_id, expires_at, relative_seconds, session_cap_override, quota_mode,
                                           traffic_quota_bytes, idempotency_key, services, status, writes)
            if result is not None and result.id == new_id:
                writes.commit()
            return result

    def _create_customer(self, db, actor, reseller_id, group_id, username, password, password_hash, nt_ref, new_id,
                         expires_at, relative_seconds, session_cap_override, quota_mode, traffic_quota_bytes,
                         idempotency_key, services=None, status="active", secret_writes=None):
        group = db.get(Group, group_id)
        if group is None or not self._group_visible(db, actor, group.id):
            raise Denied("out_of_scope")
        if not owner_like(actor) and not group_catalog.usable(db, group.id, reseller_id):
            raise ValueError("group_not_allowed")
        if status not in {"active", "disabled"}:
            raise ValueError("status_invalid")
        relative_seconds, expires_at = self._validity_defaults(db, group, relative_seconds, expires_at)
        if relative_seconds is not None and relative_seconds < 1:
            raise ValueError("relative_seconds")
        mode = None if quota_mode in {None, "", "inherit"} else quota_mode
        if mode not in {None, "unlimited", "limited"}:
            raise ValueError("quota_mode")
        if mode == "limited" and (traffic_quota_bytes is None or int(traffic_quota_bytes) < 1):
            raise ValueError("traffic_quota_bytes")
        reseller = db.get(Reseller, reseller_id)
        ceiling = reseller.max_session_cap
        if session_cap_override is not None and (session_cap_override < 0 or not within_ceiling(session_cap_override, ceiling)):
            raise Denied("ceiling")
        self._check_customer_capacity(db, reseller_id, 1)
        gate = self._gate(db, actor, "create", reseller_id, idempotency_key or f"auto:create:{new_id}",
                          {"kind": "create", "reseller": reseller_id, "group": group_id, "username": username})
        if gate.replay:                                   # the same request again: return what it made, charge nothing
            again = db.get(Customer, gate.customer_id)
            if again is not None:
                return again
        if self.quota_hook is not None:
            self.agency.guard_create(actor, self._validity_defaults(db, group, None, None), relative_seconds, expires_at, utcnow())
            self.quota_hook(db, actor, reseller_id, group_id, new_id)          # agency: one account of the group's quota, in this same transaction
        row = Customer(id=new_id, reseller_id=reseller_id, group_id=group_id, username=username,
                       status=status, expires_at=expires_at, relative_seconds=relative_seconds,
                       session_cap_override=session_cap_override, credit_units=0,
                       quota_mode=mode, traffic_quota_bytes=int(traffic_quota_bytes) if mode == "limited" else None,
                       password_hash=password_hash, owner_admin_id=actor.id,
                       nt_hash_ref=nt_ref, bytes_in=0, bytes_out=0, online_seconds=0, created_at=utcnow())
        god = owner_like(actor)
        set_customer_services(db, row, group, services, ceiling_free=god)
        if god:
            self._keep_families(db, actor, row, group, group_families(row, group), "created by the Administrator/GOD")
        gate.finish(customer_id=row.id, customer_name=username, group=group, duration_days=days_of(relative_seconds),
                    quota_bytes=_quota_tier(row, group), protocol=_group_protocol(group))
        db.add(row)
        remember_password(db, secret_writes or self.secrets, row.id, password)
        from ng.portal.links import auto_link
        auto_link(db, secret_writes or self.secrets, row.id, actor.id)          # the personal link exists from the start (BUG-019)
        self._audit(db, actor.id, "customer.create", "customer", row.id, {"username": username})
        db.commit()
        return row

    def _keep_families(self, db, actor, customer, group, families, note) -> None:
        added = keep_families(db, actor, customer, group, families, note)
        if added:
            self._audit(db, actor.id, "customer.service_exception.keep", "customer", customer.id,      # automatic, unlike an exception granted on the customer's screen
                        {"families": added, "username": customer.username, "isp": customer.reseller_id, "note": note})

    def _gate(self, db, actor, kind, reseller_id, key, fingerprint):
        if self.billing is None:
            return NO_GATE
        return self.billing.begin(db, actor, kind, reseller_id, key, fingerprint)

    def set_password(self, actor: Admin, customer_id: str, password: str) -> None:
        password_hash = hash_customer_password(password)
        nt_ref = self.secrets.put(nt_customer_password_hash(password))
        with self._session() as db:
            customer = db.get(Customer, customer_id)
            self._demand_customer(db, actor, customer, "customers.password.change")
            customer.password_hash = password_hash
            customer.nt_hash_ref = nt_ref
            remember_password(db, self.secrets, customer.id, password)
            self._audit(db, actor.id, "customer.password", "customer", customer.id, {})
            db.commit()

    def rename_customer(self, actor: Admin, customer_id: str, username: str) -> dict:
        with self._session() as db:
            customer = db.get(Customer, customer_id, with_for_update=True)
            self._demand_customer(db, actor, customer, "customers.edit")
            if not USERNAME.fullmatch(username):
                raise ValueError("username_invalid")
            if username != customer.username:
                _not_deleting(customer)
                if (db.scalar(select(RasAssignment.id).where(RasAssignment.customer_id == customer_id).limit(1))
                    or db.scalar(select(WgPeer.id).where(WgPeer.customer_id == customer_id).limit(1))
                    or db.scalar(select(RadiusSession.id).where(RadiusSession.customer_id == customer_id,
                                                               RadiusSession.state.in_(HOLDING_STATES)).limit(1))):
                    raise ValueError("customer_provisioned")
                previous = customer.username
                customer.username = username
                self._audit(db, actor.id, "customer.rename", "customer", customer.id, {"from": previous, "to": username})
                db.commit()
            return {"id": customer_id, "username": username}

    def disable_customer(self, actor: Admin, customer_id: str) -> Customer:
        with self._session() as db:
            customer = db.get(Customer, customer_id)
            self._demand_customer(db, actor, customer, "customers.status")
            _not_deleting(customer)
            customer.status = "disabled"
            self._audit(db, actor.id, "customer.disable", "customer", customer.id, {})
            db.commit()
            db.refresh(customer)
            db.expunge(customer)
            return customer

    def customer_dependencies(self, actor: Admin, customer_id: str) -> dict:
        with self._session() as db:
            customer = db.get(Customer, customer_id)
            self._demand_customer(db, actor, customer, "customers.read")
            report = _dependency_report(db, customer.id)
            report["username"] = customer.username
            return report

    def archive_customer(self, actor: Admin, customer_id: str, reason: str, confirm: bool) -> Customer:
        if not confirm:
            raise ValueError("confirm_required")
        with self._session() as db:
            customer = db.get(Customer, customer_id)
            if not self._allows_any(db, actor, ("customers.archive", "customers.write")):
                raise Denied("permission")
            self._demand_customer(db, actor, customer, "customers.read")
            _not_deleting(customer)
            peers = db.scalar(select(func.count()).select_from(WgPeer).where(WgPeer.customer_id == customer.id))
            sessions = db.scalar(select(func.count()).select_from(RadiusSession).where(
                RadiusSession.customer_id == customer.id))
            customer.status = "archived"
            customer.archived_at = utcnow()
            customer.archive_reason = (reason or "operator")[:64]
            self._audit(db, actor.id, "customer.archive", "customer", customer.id, {
                "peers_kept": int(peers or 0), "sessions_kept": int(sessions or 0),
            })
            db.commit()
            db.refresh(customer)
            db.expunge(customer)
            return customer

    def bulk_customers(self, actor: Admin, ids: list[str], action: str,
                       renew_seconds: int | None, confirm: bool, idempotency_key: str | None = None) -> dict:
        if not confirm:
            raise ValueError("confirm_required")
        if action not in {"enable", "disable", "renew"} or not ids:
            raise ValueError("bulk_action")
        if action == "renew" and (renew_seconds is None or renew_seconds < 1):
            raise ValueError("renew_seconds")
        updated = 0
        with self._session() as db:
            for ident in ids:
                customer = db.get(Customer, ident)
                self._demand_customer(db, actor, customer, "customers.renew" if action == "renew" else "customers.status")
                if customer.status == "deleting":
                    continue                                              # being deleted: a bulk change never revives it
                if action == "enable":
                    customer.status = "active"
                    customer.archived_at = None
                    customer.archive_reason = None
                elif action == "disable":
                    if customer.status != "archived":
                        customer.status = "disabled"
                else:
                    gate = self._gate(db, actor, "renew", customer.reseller_id,
                                      f"{idempotency_key}:{customer.id}" if idempotency_key else None,
                                      {"kind": "renew", "customer": customer.id, "seconds": int(renew_seconds)})
                    if gate.replay:
                        continue
                    self.renew_hook(db, actor, customer, f"{idempotency_key}:{customer.id}" if idempotency_key else str(uuid.uuid4()),
                                    self._renewal_units(db, customer, renew_seconds))
                    _restart_renewal(db, customer, renew_seconds)
                    renewed_group = db.get(Group, customer.group_id)
                    gate.finish(customer_id=customer.id, customer_name=customer.username, group=renewed_group,
                                duration_days=days_of(int(renew_seconds)), quota_bytes=_quota_tier(customer, renewed_group),
                                protocol=_group_protocol(renewed_group))
                updated += 1
            self._audit(db, actor.id, "customer.bulk", "customer", None, {"action": action, "count": updated})
            db.commit()
        return {"updated": updated, "action": action}

    def bulk_edit_customers(self, actor: Admin, ids: list[str], change: dict, confirm: bool, preview: bool = False) -> dict:
        """Apply one change to many customers. Each customer goes through the same single-customer edit, so every scope and permission rule
        applies to each one, and the answer says exactly which customers changed and which were refused and why. `preview` writes nothing."""
        ids = list(dict.fromkeys(ids or []))
        if not ids or not change:
            raise ValueError("bulk_action")
        if len(ids) > BULK_LIMIT:
            raise ValueError("bulk_too_many")
        if not preview and not confirm:
            raise ValueError("confirm_required")
        needs = customer_change_needs(**change)
        results = []
        for ident in ids:
            with self._session() as db:
                customer = db.get(Customer, ident)
                name = customer.username if customer is not None and self._customer_visible(db, actor, customer) else None       # never the name of a customer outside the caller's scope
            try:
                if preview:
                    with self._session() as db:
                        self._demand_customer(db, actor, db.get(Customer, ident), needs[0])
                    for needed in needs[1:]:
                        self._require(actor, needed)
                else:
                    self.update_customer(actor, ident, **change)
                results.append({"id": ident, "username": name, "ok": True})
            except Denied as exc:
                results.append({"id": ident, "username": name, "ok": False, "error": exc.reason})
            except ValueError as exc:
                results.append({"id": ident, "username": name, "ok": False, "error": str(exc)})
        done = [row for row in results if row["ok"]]
        if not preview:
            with self._session() as db:
                self._audit(db, actor.id, "customer.bulk_edit", "customer", None,
                            {"fields": sorted(change), "requested": len(ids), "changed": len(done)})
                db.commit()
        return {"preview": preview, "requested": len(ids), "ok": len(done), "failed": len(results) - len(done),
                "needs": needs, "results": results[:200], "truncated": len(results) > 200,
                "changed_ids": [row["id"] for row in done] if not preview else []}

    def reassign_customers(self, actor: Admin, ids: list[str], reseller_id: str, group_id: str, confirm: bool, preview: bool = False) -> dict:
        """Move customers to another ISP and one of its groups. Only the Owner can, and only customers nothing is provisioned for
        (no panel account, WireGuard peer or open session), so no live service is orphaned. Nothing about a customer's credentials changes."""
        if not owner_like(actor):
            raise Denied("owner_only")
        ids = list(dict.fromkeys(ids or []))
        if not ids:
            raise ValueError("bulk_action")
        if len(ids) > BULK_LIMIT:
            raise ValueError("bulk_too_many")
        if not preview and not confirm:
            raise ValueError("confirm_required")
        with self._session() as db:
            isp = db.get(Reseller, reseller_id)
            group = db.get(Group, group_id)
            if isp is None or isp.status != "active":
                raise ValueError("reseller_missing")
            if group is None or not (owner_like(actor) or group_catalog.usable(db, group.id, isp.id)):
                raise ValueError("group_not_in_reseller")
            families = set(describe(group_protocols(db, group, isp.id))["services"])
            cap_ceiling = isp.max_session_cap
        results = []
        for ident in ids:
            with self._session() as db:
                customer = db.get(Customer, ident)
                if customer is None:
                    results.append({"id": ident, "username": None, "ok": False, "error": "customer_missing"})
                    continue
                name, problem = customer.username, None
                if customer.archived_at is not None or customer.status == "archived":
                    problem = "customer_archived"
                elif db.scalar(select(func.count()).select_from(RasAssignment).where(RasAssignment.customer_id == customer.id)) \
                        or db.scalar(select(func.count()).select_from(WgPeer).where(WgPeer.customer_id == customer.id)) \
                        or db.scalar(select(func.count()).select_from(RadiusSession).where(
                            RadiusSession.customer_id == customer.id, RadiusSession.state.in_(HOLDING_STATES))):
                    problem = "customer_provisioned"
                elif customer.services is not None and not owner_like(actor) and not set(json.loads(customer.services)) <= families:
                    problem = "service_override_conflict"             # the customer's own narrowing would exceed the new group (the Administrator/GOD keeps it: item 7)
                elif customer.session_cap_override is not None and not within_ceiling(customer.session_cap_override, cap_ceiling):
                    problem = "ceiling"
                if problem is None and not preview:
                    before = (customer.reseller_id, customer.group_id)
                    kept = active_families(db, customer, db.get(Group, customer.group_id)) if owner_like(actor) else set()
                    customer.reseller_id, customer.group_id, customer.owner_admin_id = isp.id, group.id, None
                    from ng.business.services import exceptions_of
                    if exceptions_of(customer):                      # an ISP exception belonged to the old ISP's policy: it does not follow the customer
                        self._audit(db, actor.id, "customer.service_exception.cleared", "customer", customer.id, {"reason": "isp_changed", "families": sorted(exceptions_of(customer))})
                        customer.service_exceptions = None
                    if kept:                                         # the Administrator/GOD move keeps every active service (item 7)
                        self._keep_families(db, actor, customer, group, kept | group_families(customer, group), "kept on an ISP move by the Administrator/GOD")
                    self._audit(db, actor.id, "customer.reassign", "customer", customer.id,
                                {"from_reseller": before[0], "from_group": before[1], "to_reseller": isp.id, "to_group": group.id})
                    db.commit()
                results.append({"id": ident, "username": name, "ok": problem is None, **({"error": problem} if problem else {})})
        ok = sum(1 for row in results if row["ok"])
        return {"preview": preview, "requested": len(ids), "ok": ok, "failed": len(results) - ok, "results": results[:200], "truncated": len(results) > 200}

    def export_customers(self, actor: Admin) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow([
            "username", "status", "group", "quota_mode", "effective_quota_bytes",
            "bytes_in", "bytes_out", "expires_at", "archived_at",
        ])
        page = 1
        while True:
            found = self.search_customers(actor, page=page, page_size=100)
            for item in found["items"]:
                writer.writerow([
                    item["username"], item["status"], item["group_name"], item["quota_mode"],
                    "" if item["effective_quota_bytes"] is None else item["effective_quota_bytes"],
                    item["bytes_in"], item["bytes_out"], item["expires_at"] or "", item["archived_at"] or "",
                ])
            if page * 100 >= found["total"]:
                break
            page += 1
        return buffer.getvalue()

    def register_nas(self, actor: Admin, name: str, radius_source_address: str,
                     management_address: str, shared_secret: str, status: str = "active", disconnect_port: int | None = None) -> Nas:
        # A RAS record is an entry in AccountingPlus; it writes nothing to a router. RAS inventory is not ISP-owned, so the permission is what
        # matters, not the administrator's ISP; an administrator limited to some RAS devices cannot add one they could not then see.
        self._require(actor, "nas.create")
        with self._session() as db:
            if self._access(db, actor).nas_ids is not None:
                raise Denied("out_of_scope")
        if status not in {"active", "disabled"}:
            raise ValueError("status_invalid")
        if disconnect_port is not None and (isinstance(disconnect_port, bool) or not isinstance(disconnect_port, int) or not 1 <= disconnect_port <= 65535):
            raise ValueError("disconnect_port_invalid")
        # The RAS shared secret is the Owner's own value: 1 to 128 printable ASCII characters, kept exactly, a short one only warned about by the caller.
        # It is not the customer password rule and not the administrator password rule.
        validate_shared_secret(shared_secret)
        radius_source_address = validate_registration_address(radius_source_address)
        name = name.strip() if isinstance(name, str) else ""
        if not name or len(name) > 128:
            raise ValueError("name_invalid")
        with self._session() as db:
            if db.scalar(select(Nas.id).where(Nas.name == name)):
                raise ValueError("ras_name_taken")
            if db.scalar(select(Nas.id).where(Nas.radius_source_address == radius_source_address)):
                raise ValueError("address_taken")
        ref = self.secrets.put(shared_secret.encode())
        with self._session() as db:
            row = Nas(id=str(uuid.uuid4()), name=name, status=status,
                      radius_source_address=radius_source_address, management_address=management_address, disconnect_port=disconnect_port,
                      secret_ref=ref, boot_id=1, accounting_seen_boot=0, created_at=utcnow())
            db.add(row)
            self._audit(db, actor.id, "nas.register", "nas", row.id, {"name": name, "source": radius_source_address, "status": status,
                                                                      **({"disconnect_port": disconnect_port} if disconnect_port else {})})
            db.commit()
            return row

    def list_resellers(self, actor: Admin) -> list[dict]:
        self._require(actor, "resellers.read")
        with self._session() as db:
            rows = db.scalars(select(Reseller).order_by(Reseller.name)).all()
            names = {row.id: row.name for row in rows}
            access = self._access(db, actor)
            items = []
            for row in rows:
                if not self._in_scope(db, actor, row.id):
                    continue
                view = _reseller_view(row)
                effective = describe(reseller_protocols(db, row.id))
                view["effective_services"] = effective["services"]
                view["effective_protocols"] = effective["effective_protocols"]
                view["effective_legacy_partial_services"] = effective["legacy_partial_services"]
                if self._permits(actor, "wallet.read"):
                    view["wallet_units"] = row.wallet_units
                view["parent_name"] = (names.get(row.parent_id) or "") if row.parent_id and self._in_scope(db, actor, row.parent_id) else ""
                customers = select(func.count()).select_from(Customer).where(Customer.reseller_id == row.id)
                groups = select(func.count()).select_from(GroupAccess).where(GroupAccess.reseller_id == row.id)
                if access.group_ids is not None:
                    customers = customers.where(Customer.group_id.in_(access.group_ids))
                    groups = groups.where(GroupAccess.group_id.in_(access.group_ids))
                if access.restricted_users:
                    customers = customers.where(Customer.owner_admin_id == actor.id)
                view["customers"] = int(db.scalar(customers) or 0)
                view["groups"] = int(db.scalar(groups) or 0)
                view["children"] = [child.name for child in rows if child.parent_id == row.id]
                admins = db.scalars(select(Admin).where(
                    (Admin.home_reseller_id == row.id) | (Admin.reseller_id == row.id)).order_by(Admin.username)).all()
                view["admins"] = [admin.username for admin in admins if self._admin_visible(db, actor, admin)]
                view["admin_count"] = len(view["admins"])
                items.append(view)
            return items

    def list_groups(self, actor: Admin) -> list[dict]:
        """The group catalog: ONE row per logical group, however many ISPs use it. What an administrator sees about a shared group is limited to its
        own scope: member counts and the list of authorized ISPs never include an ISP outside it."""
        self._require(actor, "groups.read")
        with self._session() as db:
            access = self._access(db, actor)
            scope = access.reseller_ids
            homes = {row.id: row for row in db.scalars(select(Reseller)).all()}
            allowed: dict[str, set[str]] = {}
            for gid, rid in db.execute(select(GroupAccess.group_id, GroupAccess.reseller_id)).all():
                allowed.setdefault(gid, set()).add(rid)
            members = select(Customer.group_id, func.count()).group_by(Customer.group_id)
            if scope is not None:
                members = members.where(Customer.reseller_id.in_(scope))
            if access.restricted_users:
                members = members.where(Customer.owner_admin_id == actor.id)
            counts = {gid: int(n) for gid, n in db.execute(members).all()}
            items = []
            for row in db.scalars(select(Group).order_by(Group.name)).all():
                if not self._group_visible(db, actor, row.id):
                    continue
                view = _group_view(row)
                effective = describe(group_protocols(db, row))
                view["effective_services"] = effective["services"]
                view["effective_protocols"] = effective["effective_protocols"]
                view["effective_legacy_partial_services"] = effective["legacy_partial_services"]
                view["customers"] = counts.get(row.id, 0)
                view["attributes"] = [
                    {"name": attr.name, "value": attr.value}
                    for attr in db.scalars(select(GroupAttribute).where(GroupAttribute.group_id == row.id).order_by(GroupAttribute.name)).all()
                ]
                home = homes.get(row.reseller_id)
                view["reseller_name"] = home.name if home else ""
                view["catalog"] = bool(home and home.owner_root)
                visible_isps = sorted((rid for rid in allowed.get(row.id, set()) if scope is None or rid in scope), key=lambda rid: homes[rid].name if rid in homes else "")
                view["isp_ids"] = visible_isps
                view["isp_count"] = len(visible_isps)
                view["isp_names"] = [homes[rid].name for rid in visible_isps if rid in homes][:8]
                items.append(view)
            return items

    # ---- group access: which ISPs may use a group (one table; the Owner alone changes it) ----------------------------------------------

    def _owner_only(self, actor: Admin) -> None:
        if actor is None or not owner_like(actor):
            raise Denied("permission")

    def group_access(self, actor: Admin, group_id: str) -> dict:
        self._owner_only(actor)
        with self._session() as db:
            return group_catalog.access_view(db, group_id)

    def set_group_access(self, actor: Admin, group_id: str, reseller_ids: list[str]) -> dict:
        self._owner_only(actor)
        with self._session() as db:
            changed = group_catalog.set_access(db, actor.id, group_id, list(reseller_ids))
            self._audit(db, actor.id, "group.access", "group", group_id, {"added": len(changed["added"]), "removed": len(changed["removed"]),
                                                                          "kept_customers": sum(item["customers"] for item in changed["kept_customers"])})
            db.commit()
            return {**changed, **group_catalog.access_view(db, group_id)}

    def reseller_groups(self, actor: Admin, reseller_id: str) -> dict:
        self._owner_only(actor)
        with self._session() as db:
            return group_catalog.reseller_groups_view(db, reseller_id)

    def set_reseller_groups(self, actor: Admin, reseller_id: str, group_ids: list[str]) -> dict:
        self._owner_only(actor)
        with self._session() as db:
            changed = group_catalog.set_reseller_groups(db, actor.id, reseller_id, list(group_ids))
            self._audit(db, actor.id, "reseller.groups", "reseller", reseller_id, {"added": len(changed["added"]), "removed": len(changed["removed"]),
                                                                                  "kept_customers": sum(item["customers"] for item in changed["kept_customers"])})
            db.commit()
            return {**changed, **group_catalog.reseller_groups_view(db, reseller_id)}

    def group_consolidation_preview(self, actor: Admin) -> dict:
        self._owner_only(actor)
        with self._session() as db:
            return group_catalog.consolidation_plan(db)

    def consolidate_groups(self, actor: Admin) -> dict:
        """Fold the ISP-scoped copies an import made into one catalog group each, in ONE transaction that is rolled back unless every customer is
        proven unchanged (row, group definition and effective protocols)."""
        self._owner_only(actor)
        if not self._fold_lock.acquire(blocking=False):
            raise ValueError("consolidation_busy")                    # a second request while one runs (a slow proxy invites a retry) must not start another
        try:
            with self._session() as db:
                try:
                    result = group_catalog.consolidate(db, actor.id)
                except group_catalog.ConsolidationError as exc:
                    db.rollback()
                    raise ValueError("consolidation_failed:" + str(exc)) from exc
                if result["folded"] or result.get("rehomed"):
                    self._audit(db, actor.id, "group.consolidate", "group", None, {"folded": result["folded"], "rehomed": result.get("rehomed", 0), "groups_after": result["groups_after"],
                                                                                   "customers_moved": result.get("customers_moved", 0)})
                db.commit()
                return result
        finally:
            self._fold_lock.release()

    def list_customers(self, actor: Admin, query: str | None = None, status: str | None = None,
                       group_id: str | None = None, quota_mode: str | None = None,
                       page: int = 1, page_size: int = 100) -> list[dict]:
        found = self.search_customers(
            actor, username=query, match="partial", status=None if status in {None, "", "all"} else status,
            group_id=None if group_id in {None, "", "all"} else group_id,
            quota_mode=None if quota_mode in {None, "", "all"} else quota_mode,
            page=page, page_size=page_size,
        )
        return found["items"]

    def search_customers(self, actor: Admin, **filters) -> dict:
        include_children = bool(filters.pop("include_children", False))
        with self._session() as db:
            access = self._access(db, actor)
            if not access.allows("customers.read"):
                raise Denied("permission")
            scope = access.reseller_ids
            if include_children and filters.get("reseller_id"):
                # one ISP and every ISP below it, still inside what this administrator may see
                parents = {}
                for ident, parent in db.execute(select(Reseller.id, Reseller.parent_id)).all():
                    parents.setdefault(parent, []).append(ident)
                subtree, frontier = {filters["reseller_id"]}, [filters["reseller_id"]]
                while frontier:
                    frontier = [child for ident in frontier for child in parents.get(ident, []) if child not in subtree]
                    subtree.update(frontier)
                scope = subtree if scope is None else subtree & scope
                filters["reseller_id"] = None
            requested = filters.get("group_id")
            if requested and access.group_ids is not None and requested not in access.group_ids:
                page_size = filters.get("page_size") or 12
                return {"items": [], "total": 0, "page": 1, "page_size": page_size}
            # Several ISPs and several groups in one search: always intersected with what this administrator may see (the scope is enforced here, not in the page)
            isp_ids, group_pick = filters.pop("isp_ids", None), filters.pop("group_ids_in", None)
            group_scope = access.group_ids
            if isp_ids:
                wanted = set(isp_ids)
                if include_children:
                    parents = {}
                    for ident, parent in db.execute(select(Reseller.id, Reseller.parent_id)).all():
                        parents.setdefault(parent, []).append(ident)
                    frontier = list(wanted)
                    while frontier:
                        frontier = [child for ident in frontier for child in parents.get(ident, []) if child not in wanted]
                        wanted.update(frontier)
                scope = wanted if scope is None else wanted & scope
            if group_pick:
                wanted_groups = set(group_pick)
                group_scope = wanted_groups if group_scope is None else wanted_groups & group_scope
            owner_id = actor.id if access.restricted_users else None
            return search_page(
                db, reseller_ids=scope, group_ids=group_scope,
                owner_admin_id=owner_id, **filters,
            )

    def update_customer(self, actor: Admin, customer_id: str, status: str | None = None,
                        group_id: str | None = None, expires_at=None, clear_expiry: bool = False,
                        renew_seconds: int | None = None, relative_seconds: int | None = None,
                        clear_relative: bool = False,                         temp_extend_until=None,
                        clear_temp: bool = False, quota_mode: str | None = None,
                        traffic_quota_bytes: int | None = None, idempotency_key: str | None = None,
                        services=_UNSET, accept_family_defaults: bool = False,
                        session_cap_override=_UNSET, renewal_job_id: str | None = None, paid_volume: bool = False) -> Customer:
        with self._session() as db:
            item = db.get(CustomerBulkItem, (renewal_job_id, customer_id), with_for_update=True) if renewal_job_id else None
            if renewal_job_id and (item is None or renew_seconds is None):
                raise ValueError("renewal_job_invalid")
            customer = db.get(Customer, customer_id, with_for_update=bool(renewal_job_id))
            needs = customer_change_needs(
                status=status, renew_seconds=renew_seconds, group_id=group_id, expires_at=expires_at, clear_expiry=clear_expiry,
                relative_seconds=relative_seconds, clear_relative=clear_relative, temp_extend_until=temp_extend_until, clear_temp=clear_temp,
                quota_mode=quota_mode, traffic_quota_bytes=traffic_quota_bytes, session_cap_override=session_cap_override,
                services=services, accept_family_defaults=accept_family_defaults)
            self._demand_customer(db, actor, customer, needs[0])
            for needed in needs[1:]:
                self._require(actor, needed)
            if item is not None and json.loads(item.detail_json).get("renewal_applied"):
                db.expunge(customer)
                return customer
            gate = NO_GATE
            if renew_seconds is not None:
                _not_deleting(customer)
                if renew_seconds < 1:
                    raise ValueError("renew_seconds")
                gate = self._gate(db, actor, "renew", customer.reseller_id, idempotency_key,
                                  {"kind": "renew", "customer": customer.id, "seconds": int(renew_seconds)})
                if gate.replay:                               # the same renewal again: already applied and charged once
                    db.refresh(customer)
                    db.expunge(customer)
                    return customer
            previous_status = customer.status
            volume_before, end_before = self.volume_of(db, customer), self.agency.validity_end(customer, utcnow())
            group_before = db.get(Group, customer.group_id)
            offer_before, override_before = _offer(group_before), customer.session_cap_override
            if status is not None:
                if status not in {"active", "disabled"}:
                    raise ValueError("status_invalid")
                _not_deleting(customer)
                customer.status = status
                if status == "active":
                    customer.archived_at = None
                    customer.archive_reason = None
            if group_id is not None and group_id != customer.group_id:
                group = db.get(Group, group_id)
                if group is None or not self._group_visible(db, actor, group.id):
                    raise Denied("out_of_scope")
                if not owner_like(actor) and not group_catalog.usable(db, group.id, customer.reseller_id):
                    raise ValueError("group_not_allowed")
                customer.group_id = group.id
                if owner_like(actor):
                    self._keep_families(db, actor, customer, group, group_families(customer, group), "group changed by the Administrator/GOD")
            current_group = db.get(Group, customer.group_id)
            if services is not _UNSET or accept_family_defaults:
                chosen_services = services if services is not _UNSET else (json.loads(customer.services) if customer.services is not None else None)
                set_customer_services(db, customer, current_group, chosen_services, accept_family_defaults=accept_family_defaults)
            if session_cap_override is not _UNSET:
                ceiling = db.get(Reseller, customer.reseller_id).max_session_cap
                if session_cap_override is not None and (session_cap_override < 0 or not within_ceiling(session_cap_override, ceiling)):
                    raise Denied("ceiling")
                customer.session_cap_override = session_cap_override
            if clear_expiry:
                customer.expires_at = None
            elif expires_at is not None:
                customer.expires_at = expires_at
            if renew_seconds is not None:
                if renew_seconds < 1:
                    raise ValueError("renew_seconds")
                self.renew_hook(db, actor, customer, idempotency_key or str(uuid.uuid4()),          # the group's quota, as many accounts as the time is worth, in this same transaction
                                self._renewal_units(db, customer, renew_seconds))
                _restart_renewal(db, customer, renew_seconds)
                renewed_group = db.get(Group, customer.group_id)
                gate.finish(customer_id=customer.id, customer_name=customer.username, group=renewed_group,
                            duration_days=days_of(int(renew_seconds)), quota_bytes=_quota_tier(customer, renewed_group),
                            protocol=_group_protocol(renewed_group))
            if clear_relative:
                customer.relative_seconds = None
            elif relative_seconds is not None:
                if relative_seconds < 1:
                    raise ValueError("relative_seconds")
                customer.relative_seconds = relative_seconds
            if clear_temp:
                customer.temp_extend_until = None
            elif temp_extend_until is not None:
                customer.temp_extend_until = temp_extend_until
            if quota_mode is not None:
                if quota_mode == "inherit":
                    customer.quota_mode = None
                    customer.traffic_quota_bytes = None
                elif quota_mode == "unlimited":
                    customer.quota_mode = "unlimited"
                    customer.traffic_quota_bytes = None
                elif quota_mode == "limited":
                    if traffic_quota_bytes is None or int(traffic_quota_bytes) < 1:
                        raise ValueError("traffic_quota_bytes")
                    customer.quota_mode = "limited"
                    customer.traffic_quota_bytes = int(traffic_quota_bytes)
                else:
                    raise ValueError("quota_mode")
            if renew_seconds is None:
                if paid_volume:                              # extra volume sold in the shop: it costs the agent one quota of the group, like a renewal
                    after = self.volume_of(db, customer)
                    self.renew_hook(db, actor, customer, idempotency_key or str(uuid.uuid4()),
                                    self.agency.units((after or 0) - (volume_before or 0), db.get(Group, customer.group_id).traffic_quota_bytes))
                else:
                    self.volume_guard(actor, volume_before, self.volume_of(db, customer))
                    if not owner_like(actor) and os.environ.get("NG_AGENCY_QUOTA", "1") != "0":          # nor a better group or more connections than the customer paid for
                        now_group = db.get(Group, customer.group_id)
                        cap = lambda override, group: group.session_cap if override is None else override
                        paid_for = offer_before["cap"] if override_before is None or _more_connections(override_before, offer_before["cap"]) else override_before
                        if (now_group.id != group_before.id and _offer_grew(offer_before, _offer(now_group))) or _more_connections(paid_for, cap(customer.session_cap_override, now_group)):
                            raise ValueError("upgrade_by_purchase_only")
                self.agency.guard_validity(actor, end_before, self.agency.validity_end(customer, utcnow()))
            if item is not None:
                item.detail_json = json.dumps({"renewal_applied": True, "renew_seconds": renew_seconds})
            self._audit(db, actor.id, "customer.update", "customer", customer.id,
                        {"status": customer.status, "group_id": customer.group_id,
                         "services": json.loads(customer.services) if customer.services is not None else None,
                         "legacy_service_exception": customer.legacy_protocol_ceiling is not None,
                         "renewed": renew_seconds is not None,
                         "disabled": previous_status != "disabled" and customer.status == "disabled"})
            db.commit()
            db.refresh(customer)
            db.expunge(customer)
            return customer

    def update_group(self, actor: Admin, group_id: str, session_cap: int | None = None,
                     traffic_quota_bytes: int | None = None, clear_traffic_quota: bool = False,
                     renewal_bytes: int | None = None, clear_renewal: bool = False,
                     online_time_quota_seconds: int | None = None, clear_time_quota: bool = False,
                     idle_timeout_seconds: int | None = None, clear_idle_timeout: bool = False,
                     session_timeout_seconds: int | None = None, clear_session_timeout: bool = False,
                     protocols: list[str] | None = None, rel_exp_date: str | None = None,
                     abs_exp_date: str | None = None, quota_mode: str | None = None,
                     services: list[str] | None = None, relative_seconds=_UNSET, permitted_ras=_UNSET,
                     proxy_endpoint_id=_UNSET, wireguard_group_id=_UNSET, description=_UNSET) -> Group:
        with self._session() as db:
            group = db.get(Group, group_id)
            if group is None or not self._group_visible(db, actor, group.id):
                raise Denied("out_of_scope")
            policy_only = (description is _UNSET and session_cap is None and traffic_quota_bytes is None and not clear_traffic_quota
                           and renewal_bytes is None and not clear_renewal and online_time_quota_seconds is None
                           and not clear_time_quota and idle_timeout_seconds is None and not clear_idle_timeout
                           and session_timeout_seconds is None and not clear_session_timeout
                           and rel_exp_date is None and abs_exp_date is None and quota_mode is None)
            self._check(actor, "groups.policy" if policy_only else "groups.edit", group.reseller_id)
            reseller = db.get(Reseller, group.reseller_id)
            offer_before = _offer(group)
            if description is not _UNSET:
                group.description = (description or "").strip()[:240] or None
            if session_cap is not None:
                if not within_ceiling(session_cap, reseller.max_session_cap):
                    raise Denied("ceiling")
                group.session_cap = session_cap
            if renewal_bytes is not None and traffic_quota_bytes is not None:
                raise ValueError("one_quota")
            if quota_mode == "unlimited":
                group.quota_mode = "unlimited"
                group.traffic_quota_bytes = None
            elif quota_mode == "limited" or traffic_quota_bytes is not None:
                amount = traffic_quota_bytes if traffic_quota_bytes is not None else group.traffic_quota_bytes
                if amount is None or int(amount) < 1:
                    raise ValueError("traffic_quota_bytes")
                group.quota_mode = "limited"
                group.traffic_quota_bytes = int(amount)
                group.renewal_bytes = None
            elif clear_traffic_quota:
                group.traffic_quota_bytes = None
            if clear_renewal:
                group.renewal_bytes = None
            elif renewal_bytes is not None:
                if renewal_bytes < 1:
                    raise ValueError("renewal_bytes")
                group.renewal_bytes = renewal_bytes
                group.traffic_quota_bytes = None
                group.quota_mode = None
            if clear_time_quota:
                group.online_time_quota_seconds = None
            elif online_time_quota_seconds is not None:
                if online_time_quota_seconds < 1:
                    raise ValueError("online_time_quota_seconds")
                group.online_time_quota_seconds = online_time_quota_seconds
            if clear_idle_timeout:
                group.idle_timeout_seconds = None
            elif idle_timeout_seconds is not None:
                if idle_timeout_seconds < 1:
                    raise ValueError("idle_timeout_seconds")
                group.idle_timeout_seconds = idle_timeout_seconds
            if clear_session_timeout:
                group.session_timeout_seconds = None
            elif session_timeout_seconds is not None:
                if session_timeout_seconds < 1:
                    raise ValueError("session_timeout_seconds")
                group.session_timeout_seconds = session_timeout_seconds
            if services is not None:
                if protocols is not None:
                    raise ValueError("services_protocols_conflict")
                protocols = sorted(compile_services(services))
            if protocols is not None:
                self._require(actor, "groups.policy")
                if not set(protocols) <= reseller_protocols(db, reseller.id):
                    raise Denied("protocol_ceiling")
                group.protocols = json.dumps(sorted(set(protocols)))
                _flag_excluded(db, group)
            if any(x is not _UNSET for x in (relative_seconds, permitted_ras, proxy_endpoint_id, wireguard_group_id)):
                self._require(actor, "groups.policy")
                self._group_backend_policy(db, actor, group, relative_seconds, permitted_ras, proxy_endpoint_id, wireguard_group_id)
            if rel_exp_date is not None and relative_seconds is _UNSET:
                group.relative_seconds = int(rel_exp_date) if rel_exp_date.strip() else None
                if group.relative_seconds is not None and group.relative_seconds < 1:
                    raise ValueError("relative_seconds")
            self._put_group_attribute(db, group.id, "rel_exp_date", rel_exp_date)
            self._put_group_attribute(db, group.id, "abs_exp_date", abs_exp_date)
            if not owner_like(actor) and os.environ.get("NG_AGENCY_QUOTA", "1") != "0" and _offer_grew(offer_before, _offer(group)):
                raise ValueError("group_offer_needs_god")         # an agent's own group gives his customers nothing more than what they paid for
            self._audit(db, actor.id, "group.update", "group", group.id, {"name": group.name,
                        "services": describe(parse_protocols(group.protocols))["services"],
                        "permitted_ras": group.permitted_ras, "proxy_endpoint_id": group.proxy_endpoint_id,
                        "wireguard_group_id": group.wireguard_group_id})
            db.commit()
            db.refresh(group)
            db.expunge(group)
            return group

    def list_admins(self, actor: Admin) -> list[dict]:
        with self._session() as db:
            if not owner_like(actor) and not self._access(db, actor).allows("admins.read"):
                raise Denied("permission")
            rows = db.scalars(select(Admin).order_by(Admin.username)).all()
            names = {item.id: item.name for item in db.scalars(select(Reseller)).all()}
            by_id = {item.id: item.username for item in rows}
            items = []
            for row in rows:
                if not self._admin_visible(db, actor, row):
                    continue
                items.append(self._admin_view(db, row, names, by_id))
            return items

    def admin_detail(self, actor: Admin, admin_id: str) -> dict:
        with self._session() as db:
            if not owner_like(actor) and not self._access(db, actor).allows("admins.read") and actor.id != admin_id:
                raise Denied("permission")
            row = db.get(Admin, admin_id)
            if row is None or not self._admin_visible(db, actor, row):
                raise Denied("out_of_scope")
            names = {item.id: item.name for item in db.scalars(select(Reseller)).all()}
            by_id = {item.id: item.username for item in db.scalars(select(Admin)).all()}
            view = self._admin_view(db, row, names, by_id)
            view["children"] = [
                {"id": child.id, "username": child.username, "status": child.status}
                for child in db.scalars(select(Admin).where(Admin.parent_admin_id == row.id).order_by(Admin.username)).all()
                if self._admin_visible(db, actor, child)
            ]
            return view

    def reveal_passwords(self, actor: Admin, ids: list[str] | None = None, batch_id: str | None = None,
                         *, visible_only: bool = False) -> dict:
        self._require(actor, "customers.password.reveal")
        with self._session() as db:
            chosen = list(ids or [])
            if batch_id:
                chosen = list(db.scalars(select(CreationMember.customer_id).where(
                    CreationMember.batch_id == batch_id)).all())
            if not chosen or len(chosen) > (MAX_EXPANSION if batch_id else 500):          # a whole batch can be exported at once (its size is bounded by the batch limit); a hand-picked list stays at 500
                raise ValueError("reveal_bounds")
            loaded = []
            access = self._access(db, actor)
            for ident in chosen:
                customer = db.get(Customer, ident)
                try:
                    self._demand_customer(db, actor, customer, "customers.read")
                    if access.restricted_passwords and customer.owner_admin_id != actor.id:
                        raise Denied("out_of_scope")
                except Denied as exc:
                    if visible_only and exc.reason == "out_of_scope":
                        continue
                    raise
                loaded.append(customer)
            items = []
            isps = {r.id: r.name for r in db.scalars(select(Reseller).where(Reseller.id.in_({c.reseller_id for c in loaded}))).all()}
            for customer in loaded:
                group = db.get(Group, customer.group_id)
                secret = read_password(self.secrets, db.get(CustomerCredential, customer.id))
                items.append({
                    "id": customer.id, "username": customer.username,
                    "group_name": group.name if group else "", "isp_name": isps.get(customer.reseller_id, ""),
                    "created_at": _iso(customer.created_at),
                    "available": secret is not None,
                    "password": secret,
                })
            self._audit(db, actor.id, "customer.password_reveal", "customer", None, {
                "count": len(items), "batch_id": batch_id or "", "usernames": [item["username"] for item in items][:50],      # who was looked at; never the passwords
            })
            db.commit()
            return {"items": items, "batch_id": batch_id or "", "ttl_seconds": REVEAL_TTL_SECONDS}

    def password_column(self, actor: Admin, ids: list[str]) -> dict:
        """The Customer Search `password` column (B36): per customer `{state, password}` for one page. It never fails the page: a customer the administrator may not see the password of
        (`restricted_passwords` and not the creator) is `restricted`, a customer whose only stored copy is the one-way hash is `unavailable`, every other one is `available` with the password.
        The permission is `customers.password.reveal`, the same as an explicit reveal. One audit event per page (`customer.password_column_view`: the count and the first 50 usernames, never a
        password), so a column that is on by default does not read as a thousand explicit reveals. The caller sets `Cache-Control: no-store` and passes `ttl_seconds` on."""
        self._require(actor, "customers.password.reveal")
        if len(ids) > 500:
            raise ValueError("reveal_bounds")
        with self._session() as db:
            access = self._access(db, actor)
            out, names = {}, []
            for ident in ids:
                customer = db.get(Customer, ident)
                if customer is None:
                    continue
                try:
                    self._demand_customer(db, actor, customer, "customers.read")
                    hidden = access.restricted_passwords and customer.owner_admin_id != actor.id
                except Denied:
                    hidden = True
                if hidden:
                    out[ident] = {"state": "restricted", "password": None}
                    continue
                secret = read_password(self.secrets, db.get(CustomerCredential, customer.id))
                out[ident] = {"state": "available" if secret is not None else "unavailable", "password": secret}
                names.append(customer.username)
            if out:
                self._audit(db, actor.id, "customer.password_column_view", "customer", None, {
                    "count": len(out), "available": len(names), "usernames": names[:50],               # who was looked at; never the passwords
                })
                db.commit()
            return {"items": out, "ttl_seconds": REVEAL_TTL_SECONDS}

    def preview_batch(self, actor: Admin, expression: str, reseller_id: str, group_id: str, mode: str = "atomic", password_policy: dict | None = None, **policy) -> dict:
        """What this exact request would do, before any customer or wallet operation: the usernames, the duplicates, how many would really be written under `mode`,
        the group's own policy and the price. The batch itself uses the same expansion, the same group and the same pricing call, so the two cannot disagree."""
        if mode not in {"atomic", "partial"}:
            raise ValueError("batch_mode")
        names = expand_usernames(expression)
        out = self.creation_preview(actor, reseller_id, group_id, names=names, mode=mode, expression=expression, **policy)
        if password_policy is not None:
            # the FORMAT and the size of the password space for exactly the customers that would be created: never a sample password
            described = password_generator.describe(password_policy, out["will_write"])
            out["password"] = described
            if described["problem"] == "password_space_too_small":
                out["ready"] = False
        return out

    def creation_preview(self, actor: Admin, reseller_id: str, group_id: str, names: list[str] | None = None, mode: str = "atomic",
                         expression: str | None = None, **policy) -> dict:
        """The one resolver behind both create forms (one customer: `names` is None; a batch: the expanded usernames). The group alone decides validity,
        quota, session cap and services (narrowed by the creating ISP's own ceiling); the tariff is the one the wallet will charge."""
        from ng.domain.creation_preview import group_policy
        self._check(actor, "customers.create", reseller_id)
        with self._session() as db:
            group = db.get(Group, group_id)
            if group is None or not self._group_visible(db, actor, group.id):
                raise Denied("out_of_scope")
            if not owner_like(actor) and not group_catalog.usable(db, group.id, reseller_id):
                raise ValueError("group_not_allowed")
            reseller = db.get(Reseller, reseller_id)
            existing = set(db.scalars(select(Customer.username).where(Customer.username.in_(names))).all()) if names else set()
            relative, default_expiry = self._validity_defaults(db, group, policy.get("relative_seconds"), None)
            count = len(names) if names is not None else 1
            fresh = count - len(existing)
            will_write = fresh if (names is None or mode == "partial" or not existing) else 0
            problem = None
            try:
                self._check_customer_capacity(db, reseller_id, will_write or fresh or 1)
            except (ValueError, Denied) as exc:
                problem = getattr(exc, "reason", None) or str(exc)
            quote = self.billing.pricing.quote(actor, reseller_id, "create", group_id=group_id,
                quantity=max(will_write, 1), duration_days=days_of(relative), _legacy_protocol=_group_protocol(group),
                quota_bytes=_quota_tier(Customer(quota_mode=policy.get("quota_mode"), traffic_quota_bytes=policy.get("traffic_quota_bytes"), bytes_in=0, bytes_out=0), group)) if self.billing else None
            out = {"reseller_id": reseller.id, "reseller": reseller.name, "group_id": group.id, "group": group.name,
                   "policy": group_policy(db, group, reseller_id, relative, default_expiry), "quote": quote, "mode": mode}
        blocked = bool(quote and quote["charging_enabled"] and quote["writes_enabled"] and quote.get("problem"))
        charging = bool(quote and quote["charging_enabled"] and quote["writes_enabled"])
        unit = quote["unit_amount"] if quote and quote.get("priced") else None
        charge = unit * will_write if unit is not None else None
        available = quote.get("available") if quote else None
        out.update({
            "currency": quote["currency"] if quote else "", "unit_amount": unit, "charge_total": charge, "charging": charging,
            "balance": quote.get("balance") if quote else None, "available": available,
            "after": (available - charge) if (charge is not None and available is not None and charging) else None,
            "problem": problem or (quote.get("problem") if blocked else None),
        })
        if names is not None:
            out.update({"expression": expression, "count": count, "first": names[0], "last": names[-1], "usernames": names,
                        "duplicates": sorted(existing), "duplicate_count": len(existing), "eligible": fresh, "will_write": will_write,
                        "ready": will_write > 0 and not blocked and problem is None})
        return out

    def create_batch(self, actor: Admin, *args, **kwargs) -> dict:
        from ng.batches.service import tracked_create
        return tracked_create(self, actor, args, kwargs)

    def _create_batch_impl(self, actor: Admin, expression: str, reseller_id: str, group_id: str,
                     password: str | None = None, password_length: int | None = None,
                     mode: str = "atomic", quota_mode: str | None = None,
                     traffic_quota_bytes: int | None = None, relative_seconds: int | None = None,
                     idempotency_key: str | None = None, services: list[str] | None = None,
                     status: str = "active", session_cap_override: int | None = None,
                     history_id: str | None = None, source: str = "web", comment: str = "", password_policy: dict | None = None) -> dict:
        names = expand_usernames(expression)
        if mode not in {"atomic", "partial"}:
            raise ValueError("batch_mode")
        self._check(actor, "customers.create", reseller_id)
        # ONE password for everybody (typed by the Owner, never stored in a policy), or a policy the backend generates from; the old `password_length` means "numeric, that long"
        policy = None
        if not password:
            policy = password_generator.parse(password_policy if password_policy is not None else {"mode": "numeric", "length": password_length or 4})
            if policy["mode"] == "same":
                raise ValueError("password_length")
        if password is not None:
            hash_customer_password(password)
        with SecretWrites(self.secrets) as writes, self._session() as db:
            db.scalar(select(CreationBatch).where(CreationBatch.id == history_id).with_for_update())
            group = db.get(Group, group_id)
            if group is None or not self._group_visible(db, actor, group.id):
                raise Denied("out_of_scope")
            if not group_catalog.usable(db, group.id, reseller_id):
                raise ValueError("group_not_allowed")
            if status not in {"active", "disabled"}:
                raise ValueError("status_invalid")
            if quota_mode not in {None, "", "inherit", "unlimited", "limited"}:
                raise ValueError("quota_mode")
            if quota_mode == "limited" and (traffic_quota_bytes is None or traffic_quota_bytes < 1):
                raise ValueError("traffic_quota_bytes")
            relative_seconds, default_expiry = self._validity_defaults(db, group, relative_seconds, None)
            if relative_seconds is not None and relative_seconds < 1:
                raise ValueError("relative_seconds")
            reseller = db.get(Reseller, reseller_id)
            if session_cap_override is not None and (session_cap_override < 0 or not within_ceiling(session_cap_override, reseller.max_session_cap)):
                raise Denied("ceiling")
            set_customer_services(db, Customer(), group, services)
            existing = set(db.scalars(select(Customer.username).where(Customer.username.in_(names))).all())
            self._check_customer_capacity(db, reseller_id, len(set(names) - existing))
            batch_id = history_id or uuid.uuid4().hex
            gate = self._gate(db, actor, "create", reseller_id, idempotency_key or f"auto:batch:{batch_id}",
                              {"kind": "batch", "reseller": reseller_id, "group": group_id, "expression": expression})
            if gate.replay:                                   # the same batch request again: nothing new, nothing charged
                return {"written": 0, "duplicates": [], "items": [], "batch_id": gate.customer_id or "", "replayed": True}
            if mode == "atomic" and existing:
                return {"written": 0, "duplicates": sorted(existing), "items": [], "batch_id": ""}
            to_write = [name for name in names if name not in existing]
            # generated now (secure randomness, distinct when the space allows) and BEFORE anything is charged: an impossible policy refuses the whole batch with nothing created
            fresh = {name: password for name in to_write} if password else dict(zip(to_write, password_generator.generate(policy, len(to_write))))
            probe = Customer(quota_mode=None if quota_mode in {None, "", "inherit"} else quota_mode,
                             traffic_quota_bytes=traffic_quota_bytes if quota_mode == "limited" else None,
                             bytes_in=0, bytes_out=0, renewal_used=0)
            gate.finish(customer_id=None, ref_id=batch_id, customer_name=f"batch of {len(to_write)}", group=group,
                        duration_days=days_of(relative_seconds), quota_bytes=_quota_tier(probe, group),
                        quantity=len(to_write), reference=batch_id, protocol=_group_protocol(group))
            batch = db.scalar(select(CreationBatch).where(CreationBatch.id == batch_id).with_for_update())
            if batch is None:
                raise ValueError("batch_receipt_missing")
            items = []
            for name in names:
                if name in existing:
                    continue
                secret = fresh[name]
                row = Customer(
                    id=str(uuid.uuid4()), reseller_id=reseller_id, group_id=group.id, username=name,
                    status=status, relative_seconds=relative_seconds, expires_at=default_expiry, credit_units=0, session_cap_override=session_cap_override,
                    services=json.dumps(sorted(set(services))) if services is not None else None,
                    quota_mode=None if quota_mode in {None, "", "inherit"} else quota_mode,
                    traffic_quota_bytes=traffic_quota_bytes if quota_mode == "limited" else None,
                    password_hash=hash_customer_password(secret), nt_hash_ref=writes.put(nt_customer_password_hash(secret)),
                    owner_admin_id=actor.id, bytes_in=0, bytes_out=0, online_seconds=0, created_at=utcnow(),
                )
                db.add(row)
                remember_password(db, writes, row.id, secret)
                db.add(CreationMember(id=uuid.uuid4().hex, batch_id=batch.id, customer_id=row.id))
                items.append({"id": row.id, "username": name, "password": secret, "group_name": group.name, "isp_name": reseller.name, "status": "created"})
            from ng.batches.service import complete
            complete(db, batch, names, items, existing)
            self._audit(db, actor.id, "customer.batch", "customer", batch.id, {
                "expression": expression, "written": len(items), "duplicates": len(existing),
            })
            batch_id = batch.id
            created_at = _iso(batch.created_at)
            group_name = group.name
            duplicate_names = sorted(existing)
            db.commit()
            writes.commit()
        return {
            "written": len(items), "duplicates": duplicate_names, "items": items,
            "batch_id": batch_id, "created_at": created_at, "group_name": group_name,
        }

    def save_admin(self, actor: Admin, username: str, password: str, role: str,
                   reseller_id: str | None = None, status: str = "active",
                   grants: list[tuple[str, str]] | None = None,
                   parent_admin_id: str | None = None) -> Admin:
        if not owner_like(actor) and not self._permits(actor, "admins.create"):
            raise Denied("permission")
        if (username or "").lower() in RESERVED_ADMIN_NAMES or role == "owner":
            raise ValueError("owner_protected")                   # one Administrator: no second owner, no look-alike name
        if role not in ROLES:
            raise ValueError("role_invalid")
        if status not in {"active", "disabled"}:
            raise ValueError("status_invalid")
        password_hash = hash_admin_password(password)
        with self._session() as db:
            if not owner_like(actor):
                if not reseller_id or not self._in_scope(db, actor, reseller_id):
                    raise Denied("out_of_scope")
                if not grants:
                    raise Denied("permission")
                self._accept_grants(db, actor, grants)
            if owner_like(actor) and grants is not None:
                self._accept_grants(db, actor, grants)
            if db.scalar(select(Admin).where(Admin.username == username)):
                raise ValueError("admin_exists")
            row = Admin(id=str(uuid.uuid4()), username=username, password_hash=password_hash,
                        role=role, reseller_id=reseller_id if role not in GLOBAL_ROLES else None,
                        home_reseller_id=reseller_id, parent_admin_id=actor.id, status=status, permissions_mode="explicit" if grants is not None else None,
                        created_at=utcnow())
            db.add(row)
            db.flush()
            if parent_admin_id:
                self._place_admin(db, actor, row, parent_admin_id)
            for name, value in grants or []:
                db.add(AdminGrant(id=str(uuid.uuid4()), admin_id=row.id, permission=name[:64], perm_value=(value or "")[:2000]))
            self._audit(db, actor.id, "admin.create", "admin", row.id, {"username": username, "role": role})
            db.commit()
            db.refresh(row)
            db.expunge(row)
            return row

    def admin_username_taken(self, actor: Admin, username: str) -> bool:
        if not owner_like(actor) and not self._permits(actor, "admins.create"):
            raise Denied("permission")
        with self._session() as db:
            return db.scalar(select(Admin.id).where(Admin.username == username)) is not None

    def discard_new_reseller(self, actor: Admin, reseller_id: str) -> None:
        """Undo the creation of an ISP that has nothing in it yet (its login could not be made). Anything with content is refused."""
        with self._session() as db:
            row = db.get(Reseller, reseller_id)
            if row is None or not self._in_scope(db, actor, reseller_id):
                return
            busy = (db.scalar(select(func.count()).select_from(Reseller).where(Reseller.parent_id == reseller_id))
                    or db.scalar(select(func.count()).select_from(Customer).where(Customer.reseller_id == reseller_id))
                    or db.scalar(select(func.count()).select_from(Group).where(Group.reseller_id == reseller_id))
                    or db.scalar(select(func.count()).select_from(Admin).where((Admin.reseller_id == reseller_id) | (Admin.home_reseller_id == reseller_id))))
            if busy:
                raise ValueError("reseller_not_empty")
            self._audit(db, actor.id, "reseller.discard", "reseller", reseller_id, {"name": row.name})
            db.delete(row)
            db.commit()

    def isp_delete_plan(self, actor: Admin, reseller_id: str) -> dict:
        if not owner_like(actor):
            raise Denied("owner_only")
        with self._session() as db:
            return removal.isp_plan(db, reseller_id)

    def delete_isp_branch(self, actor: Admin, reseller_id: str, confirm: bool) -> dict:
        """Owner only. The ISP, every ISP below it, their customers, groups and logins, in one transaction; refused with the reasons named when
        something has a live service, financial history or a Telegram bot."""
        if not owner_like(actor):
            raise Denied("owner_only")
        if not confirm:
            raise ValueError("confirm_required")
        with self._session() as db:
            result = removal.delete_isp_branch(db, actor, reseller_id)
            db.commit()
        for ref in result.pop("refs"):
            self.secrets.delete(ref)
        return result

    def delete_isp(self, actor: Admin, reseller_id: str) -> dict:
        """Remove an ISP that has nothing in it: no sub-ISP, customer, group or login, and no import or wallet history. Only the Owner."""
        if not owner_like(actor):
            raise Denied("owner_only")
        with self._session() as db:
            row = db.get(Reseller, reseller_id)
            if row is None:
                raise ValueError("reseller_missing")
            if row.owner_root:
                raise ValueError("owner_row_fixed")             # the Owner's own node is never deleted
            used = {
                "sub_isps": db.scalar(select(func.count()).select_from(Reseller).where(Reseller.parent_id == reseller_id)),
                "customers": db.scalar(select(func.count()).select_from(Customer).where(Customer.reseller_id == reseller_id)),
                "groups": db.scalar(select(func.count()).select_from(Group).where(Group.reseller_id == reseller_id)),
                "logins": db.scalar(select(func.count()).select_from(Admin).where((Admin.reseller_id == reseller_id) | (Admin.home_reseller_id == reseller_id))),
                "imported": db.scalar(select(func.count()).select_from(ImportLink).where(ImportLink.local_table == "resellers", ImportLink.local_id == reseller_id)),
                "wallet": db.scalar(select(func.count()).select_from(WalletLedger).where(WalletLedger.reseller_id == reseller_id)),
            }
            busy = {key: int(value) for key, value in used.items() if value}
            if busy:
                raise ValueError("reseller_not_empty:" + ",".join(sorted(busy)))
            self._audit(db, actor.id, "reseller.delete", "reseller", reseller_id, {"name": row.name})
            group_catalog.forget_reseller(db, reseller_id)
            db.flush()
            db.delete(row)
            db.commit()
            return {"id": reseller_id, "deleted": True}

    def change_own_credentials(self, actor: Admin, current_password: str, new_username: str | None = None, new_password: str | None = None) -> dict:
        """The primary Owner changes its OWN login name and/or password. It needs the current password even with a live session, five wrong answers in fifteen
        minutes lock the form, and nothing but the `username` and `password_hash` of this one row ever changes (id, role, grants, ISP root, every other
        administrator and every customer stay as they are). Every session of this administrator ends, so the next sign-in uses the new details; other
        administrators' sessions are untouched. The new password may be any non-empty text (no minimum length, no trimming) and is only ever stored as an
        Argon2 hash; neither it nor the current password reaches the audit log."""
        if not true_owner(actor):
            raise Denied("owner_only")
        if new_username is None and new_password is None:
            raise ValueError("nothing_to_change")
        if not isinstance(current_password, str) or not 1 <= len(current_password) <= CREDENTIAL_MAX:
            raise Denied("current_password_wrong")
        if new_username is not None:
            new_username = new_username.strip()
            if not OWNER_LOGIN.match(new_username) or any(unicodedata.category(c) == "Cf" for c in new_username):
                raise ValueError("login_name_invalid")                  # an invisible character (zero-width, bidi override) would make a name nobody can type
        if new_password is not None and not 1 <= len(new_password) <= CREDENTIAL_MAX:
            raise ValueError("new_password_invalid")
        now = time.monotonic()
        with self._credential_lock:
            tries = [t for t in self._credential_fails.get(actor.id, []) if now - t < CREDENTIAL_WINDOW]
            self._credential_fails[actor.id] = tries
            if len(tries) >= CREDENTIAL_TRIES:
                raise Denied("credential_form_locked")
        with self._session() as db:
            admin = db.get(Admin, actor.id)
            if admin is None or admin.role != "owner" or admin.status != "active":
                raise Denied("owner_only")
            if not verify_password(admin.password_hash, current_password):
                with self._credential_lock:
                    self._credential_fails.setdefault(actor.id, []).append(now)
                self._audit(db, admin.id, "admin.credentials.change_failed", "admin", admin.id, {"reason": "current_password_wrong"})
                db.commit()
                raise Denied("current_password_wrong")
            old_username = admin.username
            rename = new_username is not None and new_username != old_username
            rekey = new_password is not None and new_password != current_password
            if not rename and not rekey:
                raise ValueError("nothing_to_change")
            if rename:
                taken = db.scalar(select(Admin.id).where(func.lower(Admin.username) == new_username.lower(), Admin.id != admin.id))
                if taken is not None:
                    raise ValueError("admin_exists")                       # also refuses a name that differs from another login only by letter case
                admin.username = new_username
            if rekey:
                admin.password_hash = hash_admin_password(new_password)
            try:
                db.flush()
            except IntegrityError as exc:
                db.rollback()
                raise ValueError("admin_exists") from exc                  # a racing duplicate that the unique column caught
            # the proof, inside the same transaction: the stored login finds this row and the stored hash accepts the password it was made from
            found = db.scalar(select(Admin.id).where(Admin.username == admin.username))
            if found != admin.id or not verify_password(admin.password_hash, new_password if rekey else current_password):
                db.rollback()
                raise RuntimeError("credential_self_check_failed")
            ended = db.scalars(select(AdminToken.token_hash).where(AdminToken.admin_id == admin.id)).all()
            db.execute(delete(AdminPresence).where(AdminPresence.admin_id == admin.id))
            db.execute(delete(AdminToken).where(AdminToken.admin_id == admin.id))
            self._audit(db, admin.id, "admin.credentials.change", "admin", admin.id, {
                "username_changed": rename, "password_changed": rekey, "old_username": old_username, "new_username": admin.username,
                "sessions_ended": len(ended)})
            db.commit()
            with self._credential_lock:
                self._credential_fails.pop(actor.id, None)
            return {"username": admin.username, "username_changed": rename, "password_changed": rekey, "sessions_ended": len(ended)}

    def update_admin(self, actor: Admin, admin_id: str, status: str | None = None,
                     password: str | None = None, role: str | None = None,
                     home_reseller_id=_UNSET, parent_admin_id=_UNSET) -> dict:
        with self._session() as db:
            if not owner_like(actor) and not self._access(db, actor).allows("admins.password.change" if password is not None and status is None and role is None and home_reseller_id is _UNSET and parent_admin_id is _UNSET else "admins.edit"):
                raise Denied("permission")
            target = db.get(Admin, admin_id)
            if target is None or not self._admin_visible(db, actor, target):
                raise Denied("out_of_scope")
            if target.role == "owner" and (
                status == "disabled" or (role and role != "owner") or (home_reseller_id is not _UNSET and home_reseller_id)
            ):
                raise ValueError("owner_protected")
            if not true_owner(actor) and target.role == "owner":
                raise Denied("permission")
            if status is not None:
                if status not in {"active", "disabled"}:
                    raise ValueError("status_invalid")
                target.status = status
            if role is not None:
                if not true_owner(actor) or role not in ROLES or role == "owner":
                    raise ValueError("role_invalid")
                target.role = role
            if home_reseller_id is not _UNSET:
                if home_reseller_id and not self._in_scope(db, actor, home_reseller_id):
                    raise Denied("out_of_scope")
                target.home_reseller_id = home_reseller_id or None
            if role is not None or home_reseller_id is not _UNSET:
                target.reseller_id = None if target.role in GLOBAL_ROLES else target.home_reseller_id
            if parent_admin_id is not _UNSET:
                self._place_admin(db, actor, target, parent_admin_id or None)
            if password is not None:
                self._require(actor, "admins.password.change")
                if target.role == "owner":
                    raise ValueError("owner_password_via_account")         # the Owner's own login changes only through My Account, which asks for the current password
                target.password_hash = hash_admin_password(password)
                db.execute(delete(AdminToken).where(AdminToken.admin_id == target.id))       # a reset is usually done because the old password is no longer trusted: its sessions end now
            self._audit(db, actor.id, "admin.update", "admin", target.id, {"status": target.status, "role": target.role})
            db.commit()
            return {"id": target.id, "username": target.username, "status": target.status, "role": target.role}

    def replace_grants(self, actor: Admin, admin_id: str, grants: list[tuple[str, str]]) -> dict:
        with self._session() as db:
            if not owner_like(actor) and not self._access(db, actor).allows("admins.permissions"):
                raise Denied("permission")
            target = db.get(Admin, admin_id)
            if target is None or not self._admin_visible(db, actor, target) or target.role == "owner":
                raise Denied("out_of_scope")
            if actor.id == target.id and not owner_like(actor):
                raise Denied("permission")
            if actor.id == target.id and not true_owner(actor) and any(name == "GOD" for name, _value in grants):
                raise Denied("permission")                      # a GOD never grants or revokes its own GOD, by this route either (BUG-012)
            self._accept_grants(db, actor, grants)
            target.permissions_mode = "explicit"
            wants_god = any(name == "GOD" for name, _value in grants)
            for row in db.scalars(select(AdminGrant).where(AdminGrant.admin_id == target.id)).all():
                if row.permission == "GOD" and not wants_god:
                    continue                                    # an ordinary save never revokes GOD (only set_god does, and only the Owner)
                db.delete(row)
            db.flush()
            kept_god = db.scalar(select(AdminGrant.id).where(AdminGrant.admin_id == target.id, AdminGrant.permission == "GOD"))
            for name, value in grants:
                if name == "GOD" and kept_god is not None:
                    continue
                db.add(AdminGrant(
                    id=str(uuid.uuid4()), admin_id=target.id, permission=name[:64], perm_value=(value or "")[:2000],
                ))
            self._audit(db, actor.id, "admin.grant", "admin", target.id, {"count": len(grants)})
            db.commit()
            return {"id": target.id, "grants": len(grants)}

    def set_god(self, actor: Admin, admin_id: str, enabled: bool) -> dict:
        """Grant or revoke GOD. Only the Owner: not a GOD administrator, not for itself, never on the Owner's own login. The grant is the one source of truth (the same
        row the backend authorization reads on every request); nothing else about the administrator changes, so revoking restores exactly what it had before."""
        if not owner_like(actor):                      # the Administrator or a GOD administrator (BUG-012); the main account is protected below
            raise Denied("owner_only")
        with self._session() as db:
            target = db.get(Admin, admin_id)
            if target is None:
                raise Denied("out_of_scope")
            if target.role == "owner" or target.username == "owner":
                raise ValueError("owner_protected")
            if target.id == actor.id and not true_owner(actor):
                raise Denied("permission")                # a GOD never grants or revokes its own GOD
            held = db.scalar(select(AdminGrant).where(AdminGrant.admin_id == target.id, AdminGrant.permission == "GOD"))
            if enabled and held is None:
                db.add(AdminGrant(id=str(uuid.uuid4()), admin_id=target.id, permission="GOD", perm_value=""))
            elif not enabled and held is not None:
                db.delete(held)
            self._audit(db, actor.id, "admin.god.grant" if enabled else "admin.god.revoke", "admin", target.id, {"username": target.username})
            db.commit()
            return {"id": target.id, "username": target.username, "god": bool(enabled)}

    def delete_admin(self, actor: Admin, admin_id: str) -> dict:
        self._require(actor, "admins.delete")
        with self._session() as db:
            target = db.get(Admin, admin_id)
            if target is None or not self._admin_visible(db, actor, target):
                raise Denied("out_of_scope")
            if target.role == "owner" or target.username == "owner":
                raise ValueError("owner_protected")
            for grant in db.scalars(select(AdminGrant).where(AdminGrant.admin_id == target.id)).all():
                db.delete(grant)
            for token in db.scalars(select(AdminToken).where(AdminToken.admin_id == target.id)).all():
                db.delete(token)
            db.flush()
            ident = target.id
            self._audit(db, actor.id, "admin.delete", "admin", ident, {"username": target.username})
            db.delete(target)
            db.commit()
            return {"id": ident, "deleted": True}

    def profile(self, actor: Admin) -> dict:
        with self._session() as db:
            access = self._access(db, actor)
        if "*" in access.operations:
            names = sorted(NAMED_PERMISSIONS)
        else:
            names = sorted(access.operations)
        return {"id": actor.id, "username": actor.username, "role": actor.role, "permissions": names, "god": bool(getattr(actor, "is_god", False)),
                "isp_id": actor.home_reseller_id or actor.reseller_id}

    def overview(self, actor: Admin) -> dict:
        self._require(actor, "customers.read")
        with self._session() as db:
            access = self._access(db, actor)
            scope = access.reseller_ids
            if scope is not None and not scope:
                return {
                    "customers": 0, "active_customers": 0, "disabled_customers": 0, "archived_customers": 0,
                    "online_customers": 0, "online_sessions": 0, "groups": 0, "resellers": 0,
                    "bytes_in": 0, "bytes_out": 0, "auth_failures": 0, "active_nas": 0,
                }
            conditions = []
            if scope is not None:
                conditions.append(Customer.reseller_id.in_(scope))
            if access.group_ids is not None:
                conditions.append(Customer.group_id.in_(access.group_ids))
            if access.restricted_users:
                conditions.append(Customer.owner_admin_id == actor.id)
            def count(status=None):
                query = select(func.count()).select_from(Customer).where(*conditions)
                if status:
                    query = query.where(Customer.status == status)
                return int(db.scalar(query) or 0)
            counts = {"customers": count(), **{f"{status}_customers": count(status)
                      for status in ("active", "disabled", "archived")}}
            inbound, outbound = db.execute(select(func.coalesce(func.sum(Customer.bytes_in), 0),
                func.coalesce(func.sum(Customer.bytes_out), 0)).where(*conditions)).one()
            failures = select(func.count()).select_from(AuditEvent).where(AuditEvent.action == "radius.reject")
            if scope is not None or access.group_ids is not None or access.restricted_users:
                failures = failures.where(AuditEvent.target_type == "customer", AuditEvent.target_id.in_(
                    select(Customer.id).where(*conditions)))
            auth_failures = int(db.scalar(failures) or 0)
            nas_query = select(func.count()).select_from(Nas).where(Nas.status == "active")
            if access.nas_ids is not None:
                nas_query = nas_query.where(Nas.id.in_(access.nas_ids))
            active_nas = int(db.scalar(nas_query) or 0) if access.allows("nas.read") else 0
        sessions = self.list_sessions(actor, open_only=True)
        return {
            **counts,
            "online_customers": len({item["username"] for item in sessions}),
            "online_sessions": len(sessions),
            "groups": len(self.list_groups(actor)),
            "resellers": len(self.list_resellers(actor)),
            "bytes_in": int(inbound or 0),
            "bytes_out": int(outbound or 0),
            "auth_failures": auth_failures,
            "active_nas": active_nas,
        }

    def usage_report(self, actor: Admin, limit: int = 20) -> list[dict]:
        size = max(1, min(int(limit or 20), 50))
        return self.search_customers(actor, page=1, page_size=size, order="usage")["items"]

    def list_sessions(self, actor: Admin, open_only: bool = False, include_pending: bool = False, *,
                      page: int | None = None, page_size: int = 50, phase: str = "all",
                      isp: str = "", ras: str = "", protocol: str = "", query: str = ""):
        """Return the existing list or a page whose count uses the same scope and filters."""
        with self._session() as db:
            access = self._access(db, actor)
            if not access.allows("sessions.read"):
                raise Denied("permission")
            base = select(RadiusSession, Customer, Group, Reseller, Nas).join(
                Customer, Customer.id == RadiusSession.customer_id,
            ).join(Group, Group.id == Customer.group_id).join(
                Reseller, Reseller.id == Customer.reseller_id,
            ).join(Nas, Nas.id == RadiusSession.nas_id)
            if open_only:
                pending = ("reserved", "leased")
                if phase == "pending":
                    states = pending if include_pending else ()
                elif phase == "established":
                    states = ESTABLISHED_STATES
                else:
                    states = (*ESTABLISHED_STATES, *pending) if include_pending else ESTABLISHED_STATES
                base = base.where(RadiusSession.state.in_(states))
            for column, allowed in ((Customer.reseller_id, access.reseller_ids), (Customer.group_id, access.group_ids),
                                    (RadiusSession.nas_id, access.nas_ids)):
                if allowed is not None:
                    base = base.where(column.in_(allowed))
            if access.restricted_users:
                base = base.where(Customer.owner_admin_id == actor.id)
            if isp:
                base = base.where(Customer.reseller_id == isp)
            if ras:
                base = base.where(RadiusSession.nas_id == ras)
            if protocol:
                base = base.where(func.coalesce(RadiusSession.access_protocol, "") ==
                                  ("" if protocol == "unknown" else protocol))
            if query.strip():
                base = base.where(func.lower(RadiusSession.username).contains(query.strip().lower(), autoescape=True))
            total = None
            if page is not None:
                matching_ids = base.with_only_columns(RadiusSession.id).subquery()
                total = db.scalar(select(func.count()).select_from(matching_ids))
            ordered = base.order_by(RadiusSession.started_at.desc(), RadiusSession.id)
            if page is None:
                rows = db.execute(ordered.limit(5000 if open_only else 200)).all()
            else:
                rows = db.execute(ordered.limit(page_size).offset((page - 1) * page_size)).all()
            preload_listing_policy(db, {customer.id for _, customer, _, _, _ in rows})
            now = utcnow()
            decisions = {}
            items = []
            for row, customer, group, reseller, nas in rows:
                if customer.id not in decisions:
                    decisions[customer.id] = evaluate_customer(db, customer, group, now)
                item = _session_item(row, customer, group, reseller, nas, decisions[customer.id])
                if item["phase"] == "pending" and self.pending_status is not None:
                    item["pending"] = self.pending_status(row)
                items.append(item)
            if page is None:
                return items
            return {"items": items, "total": total, "page": page, "page_size": page_size}

    def session_for_disconnect(self, actor: Admin, session_id: str) -> RadiusSession:
        self._require(actor, "sessions.disconnect")
        with self._session() as db:
            row = db.get(RadiusSession, session_id)
            if row is None or row.state == "closed" or not row.acct_session_id or not row.customer_id:
                raise ValueError("session_missing")
            customer = db.get(Customer, row.customer_id)
            self._demand_customer(db, actor, customer, "sessions.read")
            access = self._access(db, actor)
            if access.nas_ids is not None and row.nas_id not in access.nas_ids:
                raise Denied("out_of_scope")
            db.expunge(row)
            return row

    def list_nas(self, actor: Admin) -> list[dict]:
        self._require(actor, "nas.read")
        with self._session() as db:
            access = self._access(db, actor)
            rows = db.scalars(select(Nas).order_by(Nas.name)).all()
            if access.nas_ids is not None:
                rows = [row for row in rows if row.id in access.nas_ids]
            return [{
                "id": row.id, "name": row.name, "status": row.status,
                "radius_source_address": row.radius_source_address,
                "management_address": row.management_address,
                "disconnect_port": row.disconnect_port, "routeros_major": row.routeros_major,
                "version_observed": row.version_observed, "identity_observed": row.identity_observed,
            } for row in rows]

    def list_audit(self, actor: Admin, limit: int = 100) -> list[dict]:
        self._require(actor, "audit.read")
        with self._session() as db:
            access = self._access(db, actor)
            # administrative events only: every RADIUS sign-in decision has its own place, the customer's "Connection attempts" (BUG-011)
            query = (select(AuditEvent).where(AuditEvent.action.not_in(CONNECTION_LOG_ACTIONS))
                     .order_by(AuditEvent.created_at.desc()).limit(min(limit, 200)))
            if access.reseller_ids is not None:        # scope in SQL: filtering the newest rows afterwards hid a scoped admin's own history
                query = query.where(AuditEvent.actor_id.in_(self._descendant_ids(db, actor.id) | {actor.id}))
            rows = db.scalars(query).all()
            actors = {item.id: item.username for item in db.scalars(select(Admin)).all()}
            # the customer an event is about: named (and linked) only when this administrator may see that customer today
            ids = {row.target_id for row in rows if row.target_type == "customer" and row.target_id}
            customers = {c.id: c for c in db.scalars(select(Customer).where(Customer.id.in_(ids))).all()} if ids else {}
            visible = {cid: c for cid, c in customers.items() if access.reseller_ids is None or c.reseller_id in access.reseller_ids}
            isps = {r.id: r.name for r in db.scalars(select(Reseller).where(Reseller.id.in_({c.reseller_id for c in visible.values()})))} if visible else {}
            out = []
            for row in rows:
                summary = _audit_summary(row.detail)
                customer = visible.get(row.target_id) if row.target_type == "customer" else None
                out.append({
                    "id": row.id, "action": row.action, "target_type": row.target_type,
                    "target_id": row.target_id, "detail": row.detail, "summary": summary,
                    "customer": {"id": customer.id, "username": customer.username, "isp": isps.get(customer.reseller_id, "")} if customer else None,
                    "actor_id": row.actor_id or "", "actor": actors.get(row.actor_id or "", ""),
                    "created_at": row.created_at.isoformat() if row.created_at else None,
                })
            return out

    def visible_customer(self, actor: Admin, customer_id: str) -> Customer:
        with self._session() as db:
            customer = db.get(Customer, customer_id)
            self._demand_customer(db, actor, customer, "customers.read")
            db.expunge(customer)
            return customer

    def customer_record(self, actor: Admin, customer_id: str) -> dict:
        with self._session() as db:
            customer = db.get(Customer, customer_id)
            self._demand_customer(db, actor, customer, "customers.read")
            group = db.get(Group, customer.group_id)
            online = db.scalar(select(RadiusSession.id).where(
                RadiusSession.customer_id == customer.id, RadiusSession.state.in_(tuple(ESTABLISHED_STATES)))) is not None
            now = utcnow()
            decision = evaluate_customer(db, customer, group, now)
            reseller = db.get(Reseller, customer.reseller_id)
            link = db.scalar(select(ImportLink).where(
                ImportLink.source_table == "users", ImportLink.local_table == "customers",
                ImportLink.local_id == customer.id))
            view = _customer_view(customer, group, online)
            view.update(describe(effective_protocols(db, customer, group)))
            view["service_override"] = json.loads(customer.services) if customer.services is not None else None
            view["isp_max_session_cap"] = decision.isp_max_session_cap
            view["admission"] = policy_fields(decision, customer, group, db)
            view.update(expiry_fields(customer, now))
            credential = db.get(CustomerCredential, customer.id)
            view["password_available"] = bool(
                credential and credential.availability == "available" and credential.secret_ref)
            view["source_id"] = link.source_id if link is not None else ""
            view["reseller_name"] = reseller.name if reseller else ""
            view["renewal_used"] = int(customer.renewal_used or 0)
            sessions = db.scalars(select(RadiusSession).where(
                RadiusSession.customer_id == customer.id).order_by(RadiusSession.started_at.desc()).limit(12)).all()
            view["sessions"] = [
                _session_item(row, customer, group, reseller, db.get(Nas, row.nas_id), decision)
                for row in sessions
            ]
            view["online_sessions"] = [item for item in view["sessions"] if item["phase"] == "established"]
            view["pending_sessions"] = [item for item in view["sessions"] if item["phase"] == "pending"]
            events = db.scalars(select(AuditEvent).where(
                AuditEvent.target_id == customer.id, AuditEvent.action.not_in(CONNECTION_LOG_ACTIONS)).order_by(AuditEvent.created_at.desc()).limit(30)).all()
            actors = {item.id: item.username for item in db.scalars(select(Admin)).all()}
            view["history"] = [_audit_public(row, actors) for row in events]
            attempts = db.scalars(select(AuditEvent).where(
                AuditEvent.target_id == customer.id, AuditEvent.action.in_(CONNECTION_LOG_ACTIONS)).order_by(AuditEvent.created_at.desc()).limit(50)).all()
            view["attempts"] = [_attempt_public(row) for row in attempts]
            return view

    def group_members(self, actor: Admin, group_id: str, page: int = 1, page_size: int = 12) -> dict:
        with self._session() as db:
            if not self._group_visible(db, actor, group_id):
                raise Denied("out_of_scope")
        return self.search_customers(actor, group_id=group_id, page=page, page_size=page_size)

    def delete_group(self, actor: Admin, group_id: str) -> dict:
        with self._session() as db:
            group = db.get(Group, group_id)
            if group is None or not self._group_visible(db, actor, group.id):
                raise Denied("out_of_scope")
            self._check(actor, "groups.delete", group.reseller_id)
            members = int(db.scalar(select(func.count()).select_from(Customer).where(Customer.group_id == group.id)) or 0)
            if members:
                raise ValueError("group_has_members")
            db.execute(delete(GroupAttribute).where(GroupAttribute.group_id == group.id))
            db.execute(delete(ChargeRule).where(ChargeRule.group_id == group.id))
            group_catalog.forget_group(db, group.id)
            db.execute(delete(ImportLink).where(ImportLink.local_table == "groups", ImportLink.local_id == group.id))
            db.flush()
            self._audit(db, actor.id, "group.delete", "group", group.id, {"name": group.name})
            db.delete(group)
            db.commit()
            return {"id": group_id, "deleted": True}

    def nas_limit(self, actor: Admin) -> set[str] | None:
        with self._session() as db:
            access = self._access(db, actor)
            if not access.allows("nas.read") and not access.allows("ras.read"):
                raise Denied("permission")
            return access.nas_ids

    def grant_permission(self, actor: Admin, admin_id: str, permission: str) -> None:
        self._require(actor, "admins.permissions")
        if permission not in NAMED_PERMISSIONS:
            raise ValueError("permission_invalid")
        if not self._permits(actor, permission):
            raise Denied("permission")
        with self._session() as db:
            target = db.get(Admin, admin_id)
            if target is None or not self._admin_visible(db, actor, target):
                raise Denied("out_of_scope")
            if actor.id == target.id and not true_owner(actor):
                raise Denied("permission")             # nobody but the Owner changes its own permissions, a GOD administrator included
            if target.reseller_id and not self._in_scope(db, actor, target.reseller_id):
                raise Denied("out_of_scope")
            if actor.role not in GLOBAL_ROLES and target.reseller_id is None:
                raise Denied("out_of_scope")
            exists = db.scalar(select(AdminGrant).where(
                AdminGrant.admin_id == admin_id, AdminGrant.permission == permission))
            if exists is None:
                db.add(AdminGrant(id=str(uuid.uuid4()), admin_id=admin_id, permission=permission))
            self._audit(db, actor.id, "admin.grant", "admin", admin_id, {"permission": permission})
            db.commit()

    def adjust_credit(self, actor: Admin, customer_id: str, delta: int, reason: str) -> int:
        """Credit adjustments are retired. `credit_ledger` remains readable history."""
        del actor, customer_id, delta, reason
        raise ValueError("credit_retired")

    def add_charge_rule(self, actor: Admin, group_id: str, bytes_per_unit: int, priority: int = 0) -> ChargeRule:
        if bytes_per_unit < 1:
            raise ValueError("bytes_per_unit")
        with self._session() as db:
            group = db.get(Group, group_id)
            if group is None:
                raise ValueError("group_missing")
            self._check(actor, "groups.write", group.reseller_id)
            row = ChargeRule(id=str(uuid.uuid4()), group_id=group.id, priority=priority,
                             bytes_per_unit=bytes_per_unit, created_at=utcnow())
            db.add(row)
            self._audit(db, actor.id, "charge_rule.create", "group", group.id,
                        {"bytes_per_unit": bytes_per_unit, "priority": priority})
            db.commit()
            db.refresh(row)
            db.expunge(row)
            return row

    def _require(self, actor: Admin, permission: str) -> None:
        if not self._permits(actor, permission):
            raise Denied("permission")

    def _check(self, actor: Admin, permission: str, reseller_id: str | None) -> None:
        if not self._permits(actor, permission):
            raise Denied("permission")
        if reseller_id is None:
            with self._session() as db:
                access = self._access(db, actor)
            if access.reseller_ids is not None:
                raise Denied("out_of_scope")
            return
        with self._session() as db:
            if not self._in_scope(db, actor, reseller_id):
                raise Denied("out_of_scope")

    def _admin_enabled(self, db, actor):
        seen = set()
        while actor is not None:
            if actor.id in seen or actor.status != "active":
                return False
            seen.add(actor.id)
            home = actor.home_reseller_id or actor.reseller_id
            isps = set()
            while home:
                isp = db.get(Reseller, home)
                if isp is None or isp.status != "active" or home in isps:
                    return False
                isps.add(home)
                home = isp.parent_id
            if owner_like(actor) or not actor.parent_admin_id:
                return True
            actor = db.get(Admin, actor.parent_admin_id)
        return False

    def _access(self, db: Session, actor: Admin, _seen=None):
        # Re-read status and permissions: outstanding tokens cannot bypass a disabled
        # ancestor or a revoked grant. Cycles and missing parents fail closed.
        actor = db.get(Admin, actor.id)
        seen = set(_seen or ())
        if actor is None or actor.id in seen:
            from ng.domain.ibsng_access import Access
            return Access(frozenset(), set(), set(), set())
        seen.add(actor.id)
        grants = [(r.permission, r.perm_value or "") for r in db.scalars(
            select(AdminGrant).where(AdminGrant.admin_id == actor.id)).all()]
        access = resolve(actor, grants, db,
                         native_operations=frozenset() if actor.permissions_mode == "explicit" else PERMISSIONS.get(actor.role, frozenset()),
                         global_role=actor.role in GLOBAL_ROLES and not (actor.permissions_mode == "explicit" and actor.home_reseller_id))
        if actor.status != "active":
            return replace(access, operations=frozenset(), reseller_ids=set(), group_ids=set(), nas_ids=set())
        god = any(name == "GOD" for name, _value in grants)
        if god:
            return access                                   # GOD: no parent ceiling and no ISP-branch limit (the Owner's own protections are checked by identity)
        if actor.role != "owner" and actor.parent_admin_id:
            parent = db.get(Admin, actor.parent_admin_id)
            if parent is None:
                return replace(access, operations=frozenset(), reseller_ids=set(), group_ids=set(), nas_ids=set())
            ceiling = self._access(db, parent, seen)
            def intersect(a, b):
                return b if a is None else a if b is None else a & b
            access = replace(access,
                operations=access.operations if "*" in ceiling.operations else access.operations & ceiling.operations,
                reseller_ids=intersect(access.reseller_ids, ceiling.reseller_ids),
                group_ids=intersect(access.group_ids, ceiling.group_ids),
                nas_ids=intersect(access.nas_ids, ceiling.nas_ids),
                restricted_users=access.restricted_users or ceiling.restricted_users,
                restricted_passwords=access.restricted_passwords or ceiling.restricted_passwords)
        home = actor.home_reseller_id or actor.reseller_id
        if home and not reseller_protocols(db, home):
            # An empty entitlement is valid; only disabled/missing ISP ancestry blocks administration.
            seen_isps = set()
            while home:
                isp = db.get(Reseller, home)
                if isp is None or isp.status != "active" or home in seen_isps:
                    return replace(access, operations=frozenset(), reseller_ids=set(), group_ids=set(), nas_ids=set())
                seen_isps.add(home)
                home = isp.parent_id
        return access

    def _allows_any(self, db: Session, actor: Admin, permissions: tuple[str, ...]) -> bool:
        access = self._access(db, actor)
        return any(access.allows(item) for item in permissions)

    def _permits(self, actor: Admin, permission: str) -> bool:
        with self._session() as db:
            return self._access(db, actor).allows(permission)

    def _in_scope(self, db: Session, actor: Admin, reseller_id: str) -> bool:
        access = self._access(db, actor)
        if access.reseller_ids is None:
            return True
        return reseller_id in access.reseller_ids

    def _group_visible(self, db: Session, actor: Admin, group_id: str) -> bool:
        """May this administrator see the group? Its home is in the administrator's scope, or an ISP in the scope may use it (one group, many ISPs)."""
        group = db.get(Group, group_id)
        access = self._access(db, actor)
        if group is None or not group_catalog.in_scope(db, group, access.reseller_ids):
            return False
        return access.group_ids is None or group_id in access.group_ids

    def _customer_visible(self, db: Session, actor: Admin, customer: Customer) -> bool:
        """Access to a customer is decided by the CUSTOMER's own ISP (plus a group restriction the administrator may carry), never by where its
        group is homed: a shared group must not let one ISP reach another ISP's customers, and must not hide an ISP's own."""
        access = self._access(db, actor)
        if access.reseller_ids is not None and customer.reseller_id not in access.reseller_ids:
            return False
        return access.group_ids is None or customer.group_id in access.group_ids

    def _demand_customer(self, db: Session, actor: Admin, customer: Customer | None, permission: str) -> None:
        if customer is None or not self._customer_visible(db, actor, customer):
            raise Denied("out_of_scope")
        access = self._access(db, actor)
        if access.restricted_users and customer.owner_admin_id != actor.id:
            raise Denied("out_of_scope")
        if not access.allows(permission):
            raise Denied("permission")

    def _renewal_units(self, db, customer, seconds):
        """What a renewal of this length is worth in accounts of the customer's group; None when the group has no duration to measure it with."""
        duration, _fixed_end = self._validity_defaults(db, db.get(Group, customer.group_id), None, None)
        return self.agency.units(seconds, duration) if duration else None

    def _validity_defaults(self, db, group, relative_seconds, expires_at):
        attributes = {a.name: a.value for a in db.scalars(select(GroupAttribute).where(
            GroupAttribute.group_id == group.id, GroupAttribute.name.in_(("rel_exp_date", "abs_exp_date")))).all()}
        if relative_seconds is None:
            relative_seconds = group.relative_seconds
            if relative_seconds is None and attributes.get("rel_exp_date", "").isdigit():
                relative_seconds = int(attributes["rel_exp_date"]) or None
        if expires_at is None and attributes.get("abs_exp_date", "").isdigit():
            stamp = int(attributes["abs_exp_date"])
            if stamp > 0:
                expires_at = datetime.fromtimestamp(stamp, timezone.utc)
        return relative_seconds, expires_at

    def _check_customer_capacity(self, db, reseller_id, quantity):
        ancestors, seen = [], set()
        while reseller_id:
            if reseller_id in seen:
                raise Denied("out_of_scope")
            seen.add(reseller_id)
            row = db.get(Reseller, reseller_id)
            if row is None or row.status != "active":
                raise Denied("out_of_scope")
            ancestors.append(row.id)
            reseller_id = row.parent_id
        for ident in sorted(ancestors):
            row = db.scalar(select(Reseller).where(Reseller.id == ident).with_for_update().execution_options(populate_existing=True))
            if row.max_customers is not None and self._subtree_customer_count(db, ident) + quantity > row.max_customers:
                raise Denied("customer_ceiling")

    def _group_backend_policy(self, db, actor, group, relative_seconds=_UNSET, permitted_ras=_UNSET,
                              proxy_endpoint_id=_UNSET, wireguard_group_id=_UNSET):
        from ng.models import RasEndpoint, WgGroup
        if relative_seconds is not _UNSET:
            if relative_seconds is not None and relative_seconds < 1:
                raise ValueError("relative_seconds")
            group.relative_seconds = relative_seconds
        if permitted_ras is not _UNSET:
            if permitted_ras is not None:
                for ref in permitted_ras:
                    kind, _, ident = ref.partition(":")
                    model = {"nas": Nas, "endpoint": RasEndpoint}.get(kind)
                    if model is None or db.get(model, ident) is None:
                        raise ValueError("ras_missing")
                    if kind == "nas" and self._access(db, actor).nas_ids is not None and ident not in self._access(db, actor).nas_ids:
                        raise Denied("out_of_scope")
                    if kind == "endpoint" and not owner_like(actor):
                        raise Denied("permission")  # existing panel inventory has no delegated branch owner
            group.permitted_ras = json.dumps(sorted(set(permitted_ras))) if permitted_ras is not None else None
        for field, value, model in (("proxy_endpoint_id", proxy_endpoint_id, RasEndpoint),
                                     ("wireguard_group_id", wireguard_group_id, WgGroup)):
            if value is _UNSET or (value is None and getattr(group, field) is None):
                continue
            if not owner_like(actor):
                raise Denied("permission")  # backend inventory remains Owner controlled
            backend = db.get(model, value, with_for_update=field == "wireguard_group_id") if value is not None else None
            if value is not None and backend is None:
                raise ValueError("backend_missing")
            if field == "proxy_endpoint_id" and backend is not None and backend.kind != "sanaei":
                raise ValueError("backend_kind")
            setattr(group, field, value)

    def _put_group_attribute(self, db: Session, group_id: str, name: str, value: str | None) -> None:
        if value is None:
            return
        existing = db.scalar(select(GroupAttribute).where(
            GroupAttribute.group_id == group_id, GroupAttribute.name == name))
        text = value.strip()
        if text == "":
            if existing is not None:
                db.delete(existing)
            return
        if existing is None:
            db.add(GroupAttribute(id=str(uuid.uuid4()), group_id=group_id, name=name, value=text[:2000]))
        else:
            existing.value = text[:2000]

    def _admin_view(self, db: Session, row: Admin, names: dict, by_id: dict) -> dict:
        grants = db.scalars(select(AdminGrant).where(AdminGrant.admin_id == row.id)).all()
        access = self._access(db, row)
        link = db.scalar(select(ImportLink).where(
            ImportLink.source_table == "admin", ImportLink.local_id == row.id))
        if row.role == "owner":
            parent_state = "owner"
        elif row.parent_admin_id:
            parent_state = "linked"
        elif link is not None:
            parent_state = "root"
        else:
            parent_state = "unresolved"
        owned_users = int(db.scalar(select(func.count()).select_from(Customer).where(Customer.owner_admin_id == row.id)) or 0)
        owned_groups = int(db.scalar(select(func.count()).select_from(Group).where(Group.owner_admin_id == row.id)) or 0)
        return {
            "id": row.id, "username": row.username, "role": row.role, "status": row.status,
            "reseller_id": row.reseller_id, "home_reseller_id": row.home_reseller_id,
            "home_reseller_name": names.get(row.home_reseller_id or "") or names.get(row.reseller_id or "") or "",
            "parent_admin_id": row.parent_admin_id,
            "parent_username": by_id.get(row.parent_admin_id or "", ""),
            "parent_state": parent_state,
            "source_id": link.source_id if link is not None else "",
            "owned_users": owned_users,
            "owned_groups": owned_groups,
            "owner": row.role == "owner",                               # the Owner is the row with the owner role: its login name can be changed
            "permissions": [{"name": grant.permission, "value": grant.perm_value or ""} for grant in grants],
            "permissions_mode": row.permissions_mode or "legacy",
            "god": any(grant.permission == "GOD" for grant in grants),
            "effective_reseller_ids": None if access.reseller_ids is None else sorted(access.reseller_ids),
            "effective_group_ids": None if access.group_ids is None else sorted(access.group_ids),
            "effective_nas_ids": None if access.nas_ids is None else sorted(access.nas_ids),
            "operations": ["*"] if "*" in access.operations else sorted(access.operations),
            "group_scope": None if access.group_ids is None else len(access.group_ids),
            "accessible_groups": [] if not access.group_ids else sorted(
                db.scalars(select(Group.name).where(Group.id.in_(access.group_ids))).all()
            ),
            "isp_scope": None if access.reseller_ids is None else len(access.reseller_ids),
            "restricted_users": access.restricted_users,
            "restricted_passwords": access.restricted_passwords,
            "child_admins": int(db.scalar(select(func.count()).select_from(Admin).where(
                Admin.parent_admin_id == row.id)) or 0),
            "password_reveal": "*" in access.operations or "customers.password.reveal" in access.operations,
        }

    def _place_admin(self, db: Session, actor: Admin, target: Admin, parent_id: str | None) -> None:
        if target.role == "owner" or target.username == "owner":
            raise ValueError("owner_protected")
        if parent_id == target.id or (parent_id and parent_id in self._descendant_ids(db, target.id)):
            raise ValueError("cycle")
        if parent_id is None:
            if not owner_like(actor):
                raise Denied("out_of_scope")
            target.parent_admin_id = None
            return
        parent = db.get(Admin, parent_id)
        if parent is None or not self._admin_visible(db, actor, parent):
            raise Denied("out_of_scope")
        if parent.role == "owner" and not owner_like(actor):
            raise Denied("out_of_scope")
        if parent.status != "active" and not owner_like(actor):
            raise Denied("out_of_scope")
        target.parent_admin_id = parent.id

    def _admin_visible(self, db: Session, actor: Admin, target: Admin) -> bool:
        if owner_like(actor):
            return True
        if target.role == "owner" or target.username == "owner":
            return False
        access = self._access(db, actor)
        if target.id != actor.id and not access.allows("admins.read"):
            return False
        if access.reseller_ids is None:
            return True
        if target.id == actor.id:
            return True
        home = target.home_reseller_id or target.reseller_id
        return bool(home and home in access.reseller_ids)

    def _descendant_ids(self, db: Session, root_id: str) -> set[str]:
        found: set[str] = set()
        frontier = {root_id}
        while frontier:
            rows = set(db.scalars(select(Admin.id).where(Admin.parent_admin_id.in_(frontier))).all())
            frontier = rows - found
            found |= frontier
        return found

    def _accept_grants(self, db: Session, actor: Admin, grants: list[tuple[str, str]]) -> None:
        access = self._access(db, actor)
        for name, value in grants:
            if name == "GOD" and not owner_like(actor):
                raise Denied("permission")                  # the Administrator or a GOD administrator grants GOD (BUG-012); an ordinary administrator never does
            if name in CREDIT_NAMES or name in {"DELETE ISP", "CHANGE ISP PAGE STYLE"}:
                if not owner_like(actor):
                    raise Denied("permission")
                continue
            if name not in OPERATION_MAP and name not in NAMED_PERMISSIONS:
                raise ValueError("permission_invalid")
            if owner_like(actor):
                continue
            if name == "GOD":
                raise Denied("permission")
            if name == "GROUP ACCESS":
                self._require_visible_groups(db, actor, value)
            if name == "RAS ACCESS" and access.nas_ids is not None:
                links = {
                    row.source_id: row.local_id
                    for row in db.scalars(select(ImportLink).where(ImportLink.source_table == "ras")).all()
                }
                for token in [part.strip() for part in (value or "").split(",") if part.strip()]:
                    if links.get(token, token) not in access.nas_ids:
                        raise Denied("out_of_scope")
        if not owner_like(actor):
            implied = operations_for([(name, value) for name, value in grants if name not in CREDIT_NAMES])
            if "*" not in access.operations and not implied <= access.operations:
                raise Denied("permission")

    def _require_visible_groups(self, db: Session, actor: Admin, value: str) -> None:
        tokens = [part.strip() for part in (value or "").replace(";", ",").split(",") if part.strip()]
        links = {
            row.local_id: row.source_id
            for row in db.scalars(select(ImportLink).where(ImportLink.source_table == "groups")).all()
        }
        for token in tokens:
            matched = False
            for group in db.scalars(select(Group)).all():
                source = links.get(group.id, "")
                if token in {group.id, group.name, source} and self._group_visible(db, actor, group.id):
                    matched = True
                    break
            if not matched:
                raise Denied("out_of_scope")

    def _subtree(self, db: Session, root: str) -> set[str]:
        found = {root}
        changed = True
        while changed:
            changed = False
            rows = db.scalars(select(Reseller.id).where(Reseller.parent_id.in_(found))).all()
            for item in rows:
                if item not in found:
                    found.add(item)
                    changed = True
        return found

    def _subtree_customer_count(self, db: Session, root: str) -> int:
        ids = self._subtree(db, root)
        return len(db.scalars(select(Customer.id).where(Customer.reseller_id.in_(ids))).all())

    def _session(self):
        return self._sessions()

    def _audit(self, db: Session, actor_id: str | None, action: str, target_type: str,
               target_id: str | None, detail: dict) -> None:
        db.add(AuditEvent(id=str(uuid.uuid4()), actor_id=actor_id, action=action, target_type=target_type,
                          target_id=target_id, detail=safe_fields(detail), created_at=utcnow()))


def _offer(group) -> dict:
    """What a group gives its customers, for the agency rule above."""
    return {"bytes": None if group.quota_mode == "unlimited" else group.traffic_quota_bytes, "days": group.relative_seconds, "cap": group.session_cap,
            "protocols": set(parse_protocols(group.protocols))}


def _more_connections(old, new) -> bool:
    """-1 means unlimited, so it is more than any number."""
    size = lambda cap: float("inf") if cap == -1 else (cap or 0)
    return size(new) > size(old)


def _offer_grew(old, new) -> bool:
    more = lambda a, b: (a is not None and b is None) or (a is not None and b is not None and b > a)
    return more(old["bytes"], new["bytes"]) or more(old["days"], new["days"]) or _more_connections(old["cap"], new["cap"]) or bool(new["protocols"] - old["protocols"])


def _raises_limit(old, new) -> bool:
    """True when `new` is a looser limit than `old`. None and -1 mean "unlimited"."""
    unlimited = lambda value: value is None or value == -1
    if unlimited(old):
        return False
    return unlimited(new) or new > old


def _not_deleting(customer) -> None:
    """A customer whose deletion has started (cleanup pending) can only be deleted: no status change, no archive, no re-enable."""
    if customer.status == "deleting":
        raise ValueError("customer_deleting")


def _iso(value):
    return value.isoformat() if value else None


def _quota_tier(customer, group) -> int:
    """The quota a tariff can name: the bytes of the allowance that binds this customer, or -1 for unlimited."""
    allowance = binding_quota(customer, group)[1] if group is not None else None
    return -1 if allowance is None else int(allowance)


def _group_protocol(group) -> str | None:
    """The one protocol a group allows, which is what a per-protocol tariff matches; a mixed group matches none."""
    allowed = parse_protocols(group.protocols) if group is not None else set()
    return next(iter(allowed)) if len(allowed) == 1 else None


def _restart_renewal(db, customer: Customer, renew_seconds: int) -> None:
    """An explicit renew clears the current charge-rule usage and restarts a relative clock."""
    customer.renew_seconds = int(renew_seconds)
    customer.renewed_at = utcnow()
    customer.renewal_used = 0
    if customer.relative_seconds:
        holding = db.scalar(select(RadiusSession.id).where(
            RadiusSession.customer_id == customer.id, RadiusSession.state.in_(HOLDING_STATES)))
        customer.first_login_at = utcnow() if holding else None


def _group_quota_mode(group: Group | None) -> str:
    if group is None:
        return "stored_open"
    if group.quota_mode in {"unlimited", "limited"}:
        return group.quota_mode
    if group.traffic_quota_bytes is not None:
        return "stored_limit"
    if group.renewal_bytes is not None:
        return "renewal"
    return "stored_open"


def _flag_excluded(db: Session, group: Group) -> None:
    """A removed protocol stays on the remote until an authorized removal. What a customer may still use is the customer's OWN entitlement (the group inside the ISP ceiling,
    then the customer's explicit per-family overrides), so a customer who was given a service by hand keeps it when the group stops offering it."""
    customers = {row.id: row for row in db.scalars(select(Customer).where(Customer.group_id == group.id)).all()}
    if not customers:
        return
    ids = list(customers)
    cache: dict = {}

    def allowed_for(customer_id):
        if customer_id not in cache:
            cache[customer_id] = effective_protocols(db, customers[customer_id], group)
        return cache[customer_id]

    for item in db.scalars(select(RasAssignment).where(RasAssignment.customer_id.in_(ids))).all():
        if item.protocol not in allowed_for(item.customer_id):
            item.policy_state = "excluded"
            item.last_error = "protocol_excluded"
        elif item.policy_state == "excluded":
            item.policy_state = ""
            if item.last_error == "protocol_excluded":
                item.last_error = ""
    for peer in db.scalars(select(WgPeer).where(WgPeer.customer_id.in_(ids))).all():
        if "wireguard" not in allowed_for(peer.customer_id):
            peer.policy_state = "excluded"
        elif peer.policy_state == "excluded":
            peer.policy_state = ""


def _allowance(customer: Customer, group: Group | None) -> int | None:
    if group is None:
        return effective_traffic_quota(customer.quota_mode, customer.traffic_quota_bytes, None)
    return binding_quota(customer, group)[1]


def _session_item(row, customer, group, reseller, nas, decision) -> dict:
    return {
        "id": row.id, "customer_id": row.customer_id, "username": row.username, "state": row.state,
        "reseller_id": customer.reseller_id, "nas_id": row.nas_id,                 # what the dashboard's numbers link to (filters on the Online Users page)
        "acct_session_id": row.acct_session_id, "billed_in": row.billed_in,
        "billed_out": row.billed_out, "framed_ip": row.framed_ip,
        "alarm": row.alarm, "close_reason": row.close_reason,
        "disconnect_status": row.disconnect_status,
        "started_at": row.started_at.isoformat() if row.started_at else None,
        "stopped_at": row.stopped_at.isoformat() if row.stopped_at else None,
        "group_name": group.name if group else "",
        "reseller_name": reseller.name if reseller else "",
        "nas_name": nas.name if nas else "",
        "access_protocol": row.access_protocol or "",
        "counters_reported": row.last_event_at is not None,              # False until the router has sent traffic counters (an Interim-Update); the zeros before that are "not reported", not "no traffic"
        "holds_slot": row.state in HOLDING_STATES,
        "phase": "established" if row.state in ESTABLISHED_STATES else ("pending" if row.state in {"reserved", "leased"} else "closed"),
        "leased_at": aware(row.leased_at).isoformat() if getattr(row, "leased_at", None) else None,
        "admission": policy_fields(decision, customer, group) if group is not None else {},
    }


# what RADIUS wrote about one customer's logins (both RADIUS paths): its own log on the customer page, apart from what administrators changed
CONNECTION_LOG_ACTIONS = ("radius.accept", "radius.reject", "radius.lease_expired", "concurrency.denied", "concurrency.would_deny")


AUDIT_SUMMARY_KEYS = ("username", "usernames", "name", "reason", "code", "error", "status", "state", "result", "ok", "enabled", "count", "protocol", "family", "changed")


def _audit_summary(detail: str) -> dict:
    """The few plain fields an Administrator reads on the Audit page (BUG-011): names, results and reasons, bounded. Never a key that could hold a secret."""
    try:
        data = json.loads(detail or "{}")
    except ValueError:
        return {}
    if not isinstance(data, dict):
        return {}
    out = {}
    for key in AUDIT_SUMMARY_KEYS:
        value = data.get(key)
        if value is None or value == "" or value == []:
            continue
        out[key] = value[:10] if isinstance(value, list) else str(value)[:120] if not isinstance(value, (bool, int, float)) else value
    return out


def _attempt_public(row: AuditEvent) -> dict:
    """One connection attempt as the customer page shows it: outcome, reason code, method and router. Only these fields leave the server (never a
    password: the RADIUS paths never write one)."""
    try:
        parsed = json.loads(row.detail or "{}")
    except json.JSONDecodeError:
        parsed = {}
    if not isinstance(parsed, dict):
        parsed = {}
    outcome = {"radius.accept": "accepted", "radius.reject": "rejected", "radius.lease_expired": "not_started",
               "concurrency.denied": "rejected", "concurrency.would_deny": "warning"}[row.action]
    reason = parsed.get("reason")
    if row.action.startswith("concurrency."):
        reason = "concurrency_limit_reached" if row.action == "concurrency.denied" else "concurrency_would_deny"
    elif row.action == "radius.lease_expired":
        reason = "lease_expired"
    text_or_none = lambda value: str(value)[:128] if value not in (None, "") else None
    return {"id": row.id, "created_at": row.created_at.isoformat() if row.created_at else None, "outcome": outcome,
            "reason": text_or_none(reason), "auth_type": text_or_none(parsed.get("auth_type")), "nas": text_or_none(parsed.get("nas")),
            "protocol": text_or_none(parsed.get("protocol")), "session": text_or_none(parsed.get("session"))}


def _audit_public(row: AuditEvent, actors: dict) -> dict:
    detail = row.detail or "{}"
    try:
        parsed = json.loads(detail)
    except json.JSONDecodeError:
        parsed = {}
    if not isinstance(parsed, dict):
        parsed = {}
    return {
        "id": row.id, "action": row.action, "actor": actors.get(row.actor_id or "", ""),
        "detail": safe_fields(parsed),
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }


def _customer_view(customer: Customer, group: Group | None, online: bool = False) -> dict:
    protocols = []
    if group is not None:
        try:
            parsed = json.loads(group.protocols or "[]")
            protocols = parsed if isinstance(parsed, list) else []
        except json.JSONDecodeError:
            protocols = []
    return {
        "id": customer.id, "username": customer.username, "status": customer.status,
        "created_at": _iso(customer.created_at),
        "reseller_id": customer.reseller_id, "group_id": customer.group_id,
        "group_name": group.name if group else "",
        "quota_mode": customer.quota_mode or "inherit",
        "customer_quota_bytes": customer.traffic_quota_bytes,
        "group_quota_bytes": group.traffic_quota_bytes if group else None,
        "effective_quota_bytes": _allowance(customer, group),
        "group_quota_mode": _group_quota_mode(group),
        "user_quota_mode": customer.quota_mode or "inherit",
        "traffic_quota_bytes": effective_traffic_quota(
            customer.quota_mode, customer.traffic_quota_bytes,
            group.traffic_quota_bytes if group else None,
            group.quota_mode if group else None),
        "quota_basis": binding_quota(customer, group)[0] if group else "unlimited",
        "source_status": customer.source_status,
        "group_session_cap": group.session_cap if group else None,
        "protocols": protocols,
        "bytes_in": customer.bytes_in, "bytes_out": customer.bytes_out,
        "online_seconds": customer.online_seconds,
        "expires_at": _iso(customer.expires_at), "relative_seconds": customer.relative_seconds,
        "first_login_at": _iso(customer.first_login_at),
        "renewed_at": _iso(customer.renewed_at), "renew_seconds": customer.renew_seconds,
        "monthly_expire_day": customer.monthly_expire_day,
        "temp_extend_until": _iso(customer.temp_extend_until),
        "session_cap_override": customer.session_cap_override, "online": online,
        "archived_at": _iso(customer.archived_at), "archive_reason": customer.archive_reason,
    }


REVEAL_TTL_SECONDS = 120                    # the page hides a revealed password again after this long (the server never keeps or re-serves it)


def _dependency_report(db, customer_id: str) -> dict:
    open_states = ("reserved", "leased", "open", "uncertain", "closing")
    open_sessions = int(db.scalar(select(func.count()).select_from(RadiusSession).where(
        RadiusSession.customer_id == customer_id, RadiusSession.state.in_(open_states))) or 0)
    closed_sessions = int(db.scalar(select(func.count()).select_from(RadiusSession).where(
        RadiusSession.customer_id == customer_id, RadiusSession.state == "closed")) or 0)
    peers = int(db.scalar(select(func.count()).select_from(WgPeer).where(WgPeer.customer_id == customer_id)) or 0)
    from ng.models import CustomerTopup, CustomerWalletEntry
    ledger = int(db.scalar(select(func.count()).select_from(CreditLedger).where(
        CreditLedger.customer_id == customer_id)) or 0) + int(db.scalar(select(func.count()).select_from(CustomerWalletEntry).where(
        CustomerWalletEntry.customer_id == customer_id)) or 0) + int(db.scalar(select(func.count()).select_from(CustomerTopup).where(
        CustomerTopup.customer_id == customer_id)) or 0)                     # a customer with wallet history is archived, never purged
    history = closed_sessions + ledger
    return {
        "open_sessions": open_sessions,
        "closed_sessions": closed_sessions,
        "peers": peers,
        "ledger_rows": ledger,
        "can_purge": open_sessions == 0 and peers == 0 and history == 0,
        "default_action": "purge" if open_sessions == 0 and peers == 0 and history == 0 else "archive",
        "router_peers_removed": False,
        "sessions_removed": False,
    }


def _group_view(group: Group) -> dict:
    lifetime = group.traffic_quota_bytes
    renewal = group.renewal_bytes
    if lifetime and renewal:
        basis, allowance = "mixed", lifetime
    elif renewal:
        basis, allowance = "renewal", renewal
    elif lifetime:
        basis, allowance = "lifetime", lifetime
    else:
        basis, allowance = "unlimited", None
    return {
        "id": group.id, "reseller_id": group.reseller_id, "name": group.name, "description": group.description or "",
        "session_cap": group.session_cap, "traffic_quota_bytes": group.traffic_quota_bytes,
        "quota_mode": group.quota_mode,
        "renewal_bytes": renewal, "quota_basis": basis, "allowance_bytes": allowance,
        "online_time_quota_seconds": group.online_time_quota_seconds,
        "idle_timeout_seconds": group.idle_timeout_seconds,
        "session_timeout_seconds": group.session_timeout_seconds,
        "protocols": group.protocols, **describe(parse_protocols(group.protocols)),
        "relative_seconds": group.relative_seconds,
        "permitted_ras": json.loads(group.permitted_ras) if group.permitted_ras is not None else None,
        "proxy_endpoint_id": group.proxy_endpoint_id, "wireguard_group_id": group.wireguard_group_id,
    }


def _reseller_view(row: Reseller) -> dict:
    return {
        "id": row.id, "parent_id": row.parent_id, "name": row.name, "status": row.status, "owner_root": bool(row.owner_root),
        "max_session_cap": row.max_session_cap, "max_customers": row.max_customers,
        "allowed_protocols": row.allowed_protocols, **describe(own_protocols(row)),
    }


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
