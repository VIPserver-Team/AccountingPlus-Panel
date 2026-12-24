"""Customer-facing API behind the Android contract (client API v1).

Customers authenticate with the password AccountingPlus already verifies (Argon2id). Client tokens are a separate
namespace: opaque, stored only as hashes, never accepted by the administrator API. Admission, quota inheritance, and
protocol policy come from the same `evaluate_customer` the RADIUS path uses, so the app can never promise more than
the server will admit. The whole API answers `CLIENT_API_DISABLED` until the Owner turns it on.
"""

import hashlib
import json
import logging
import re
import secrets as randomness
import uuid
from datetime import timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError

from ng.business.services import effective_protocols, backend_allowed
from ng.clientapi import delivery, devices
from ng.domain import concurrency, customer_configs, effective_policy, exclusive
from ng.clientapi.app_servers import L2TP_PSK, LISTED, PSK_TEXT, carry_health, clean_servers, enabled_servers, has_servers, l2tp_psk_ref, normalize_item, primary_host, profile_fields
from ng.clientapi.openvpn_manage import OpenVpnManager
from ng.clientapi.openvpn_profile import MAX_REMOTES
from ng.domain.admission import evaluate_customer, policy_fields
from ng.domain.credentials import read_password
from ng.domain.policy import binding_quota, cap_reached
from ng.domain.rbac import GLOBAL_ROLES, Denied
from ng.models import (ClientAdvancedUnlock, ConcurrencyScope, ConcurrencySettings, ClientIntent, ClientLimit, ClientRefresh, ClientSession, ClientSettings, Customer, OpsJob,
                       CustomerCredential, Group, RadiusSession)
from ng.security.passwords import HASHER, HashBusy, hash_password, hashing_slot, verify_password
from ng.security.source import source_key
from ng.sessions.types import HOLDING_STATES
from ng.timeutil import aware, utcnow

log = logging.getLogger(__name__)

ACCESS_TTL = 600
REFRESH_TTL = 7 * 86400
INTENT_TTL = 120
WINDOW = 300
# Sign-in limits count WRONG answers only, and only against what they guess at. Per window of WINDOW seconds: 5 wrong answers from one address for one name, and 40 for one name
# from any addresses (that one refuses only addresses that never signed in as the customer: see `_known_source`). There is deliberately NO address-wide count and no global one:
# customers of a mobile carrier share an address by the hundred, so a count that one of them can fill would lock the others out. What an address can do to a name is bounded by the two
# counts above; the request rate of one address is nginx's to cap (a CPU guard, far above one customer's traffic).
LOGIN_PAIR_FAILS, LOGIN_NAME_FAILS = 5, 40
REFRESH_MISS_FAILS = 60                 # refresh tokens this server never issued, per address and window
KNOWN_SOURCE_DAYS = 30
KNOWN_BASE = 1_000_000_000              # client_limits.window values from here up are "signed in from this address" marks (KNOWN_BASE + day number): the five-minute sweep never reaches them
# The Android app only accepts upper-case tokens here ("^[A-Z][A-Z0-9_]*$") and drops anything else.
POLICY_TOKENS = {"unlimited": "UNLIMITED", "lifetime": "LIFETIME", "renewal": "RENEWAL", "periodic": "PERIODIC"}
CLASSIC = ("l2tp", "sstp", "ikev2", "openvpn")
AUTHS = ("mschapv2", "eap-mschapv2")
ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
DUMMY = HASHER.hash(randomness.token_urlsafe(24))


class ClientError(Exception):
    def __init__(self, code: str, status: int = 400, reason: str | None = None):
        self.code, self.status, self.reason = code, status, reason
        super().__init__(code)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class _UnknownToken(Exception):
    """A refresh token this server did not issue."""


class ClientApi:
    def __init__(self, sessions, secrets, directory, clock=utcnow, environ=None, interim_seconds=120, wireguard=None):
        import os
        self.sessions, self.secrets, self.directory, self.clock = sessions, secrets, directory, clock
        self.wireguard = wireguard
        self.environ = environ if environ is not None else os.environ
        self.interim_seconds = interim_seconds
        self.openvpn = OpenVpnManager(self)
        with self.sessions() as db:
            if db.get(ClientSettings, "default") is None:
                # A new installation (or a clean-start reset) starts ON and OPEN to every eligible customer (Owner, BUG-005, 2026-12-13): sign-in still
                # checks the password, account status, expiry, quota, services and Multi-Login. Only a missing row gets these values: the Owner's saved
                # choice (off, or restricted to an allowlist) is kept across restarts and upgrades.
                try:
                    db.add(ClientSettings(id="default", enabled=1, config_revision=1, services_json="[]",
                                          secret_refs_json="{}", restricted=0, allowlist_json="[]", updated_at=clock()))
                    db.commit()
                except IntegrityError:                           # another API worker starting at the same time created it first
                    db.rollback()

    # -- Owner configuration

    def public_config(self, actor) -> dict:
        self._gate(actor, "clientapp.read")
        with self.sessions() as db:
            return self._public(db.get(ClientSettings, "default"))

    # -- one IPsec pre-shared key per L2TP subdomain (stored in the secret store; never logged, audited or returned except to reveal_l2tp_psk)

    def set_l2tp_psk(self, actor, hostname: str, psk: str) -> dict:
        self._gate(actor, "clientapp.write")
        hostname = str(hostname or "").strip().lower()
        if psk and not PSK_TEXT.fullmatch(psk):
            raise ValueError("invalid_ipsec_psk")
        with self.sessions() as db:
            row = db.get(ClientSettings, "default", with_for_update=True)
            hosts = {s["hostname"] for item in json.loads(row.services_json or "[]") if item.get("protocol") == "l2tp" for s in normalize_item(item).get("servers", [])}
            if hostname not in hosts:
                raise ValueError("l2tp_server_missing")
            refs = json.loads(row.secret_refs_json or "{}")
            old = refs.pop(L2TP_PSK + hostname, None)
            if psk:
                refs[L2TP_PSK + hostname] = self.secrets.put(psk.encode())
            row.secret_refs_json = json.dumps(refs)
            row.config_revision += 1                                              # the apps re-read the listing and get the new key
            row.updated_at = self.clock()
            self.directory._audit(db, actor.id, "clientapp.l2tp_psk", "client_app", hostname, {"hostname": hostname, "set": bool(psk)})
            db.commit()
            result = self._public(row)
        if old:
            self.secrets.delete(old)
        return result

    def reveal_l2tp_psk(self, actor, hostname: str) -> dict:
        self._gate(actor, "clientapp.write")
        with self.sessions() as db:
            row = db.get(ClientSettings, "default")
            ref = json.loads(row.secret_refs_json or "{}").get(L2TP_PSK + str(hostname or "").strip().lower())
            if not ref:
                raise ValueError("l2tp_psk_missing")
            self.directory._audit(db, actor.id, "clientapp.l2tp_psk_reveal", "client_app", hostname, {"hostname": hostname})
            db.commit()
        return {"hostname": hostname, "psk": self.secrets.get(ref).decode()}

    def save_config(self, actor, enabled: bool, services: list, l2tp_psk: str | None = None,
                    openvpn_template: dict | None = None, restricted: bool | None = None,
                    allowlist: list | None = None) -> dict:
        self._gate(actor, "clientapp.write")
        with self.sessions() as db:
            row = db.get(ClientSettings, "default")
            cleaned = self.openvpn.enforce(db, validate_services(services))      # an uploaded OpenVPN profile owns the openvpn service's endpoints
            before_items = json.loads(row.services_json or "[]")
            carry_health(cleaned, before_items)                                  # a server keeps its last health check across an edit of the list
            if _server_lists(cleaned) != _server_lists(before_items):
                self._gate(actor, "clientapp.servers")                           # published server addresses are their own permission (checked before anything is changed)
            if allowlist is not None:
                row.allowlist_json = json.dumps(self._resolve_allowlist(db, allowlist))
            if restricted is not None:
                row.restricted = 1 if restricted else 0
            refs = json.loads(row.secret_refs_json or "{}")
            have_psk = bool(refs.get("l2tp_psk")) if l2tp_psk is None else bool(l2tp_psk)
            have_template = bool(refs.get("openvpn_template")) if openvpn_template is None else bool(openvpn_template)
            if openvpn_template is not None and self.openvpn.managed(db):
                raise ValueError("openvpn_profile_managed")                      # the template comes from the uploaded profile, not from this call
            drop = []
            if l2tp_psk is not None:
                drop.append(refs.pop("l2tp_psk", None))
                if l2tp_psk:
                    refs["l2tp_psk"] = self.secrets.put(l2tp_psk.encode())
            if openvpn_template is not None:
                drop.append(refs.pop("openvpn_template", None))
                if openvpn_template:
                    validate_template(openvpn_template)
                    refs["openvpn_template"] = self.secrets.put(json.dumps(openvpn_template).encode())
            kept = {s["hostname"] for item in cleaned if item.get("protocol") == "l2tp" for s in normalize_item(item).get("servers", [])}
            for key in [key for key in refs if key.startswith(L2TP_PSK) and key[len(L2TP_PSK):] not in kept]:
                drop.append(refs.pop(key))                                        # a removed subdomain takes its key with it
            row.enabled = 1 if enabled else 0
            row.services_json = json.dumps(cleaned)
            row.secret_refs_json = json.dumps(refs)
            row.config_revision += 1
            row.updated_at = self.clock()
            self.directory._audit(db, actor.id, "clientapp.configure", "client_app", "default", {
                "enabled": bool(enabled), "services": len(cleaned), "psk_set": have_psk, "template_set": have_template,
                "restricted": bool(row.restricted), "allowlisted": len(json.loads(row.allowlist_json or "[]"))})
            db.commit()
            result = self._public(row)
        for ref in drop:
            if ref:
                self.secrets.delete(ref)
        return result

    # -- sign in

    def challenge(self, ip: str = "-") -> dict:
        """RETIRED (2026-11-18, the Owner cancelled the one-phone login rule): a client built for it may still ask for a challenge before it signs in, so the route keeps answering
        and nothing is ever bound to it. Public, rate limited, nothing about any customer."""
        self._require_enabled()
        # Nothing is bound to the nonce and no later call looks it up, so it is not stored: an anonymous caller cannot fill the database or any shared limit with it.
        return {"nonce": randomness.token_urlsafe(24), "expires_in": devices.CHALLENGE_TTL}

    def login(self, username: str, password: str, platform=None, app_version=None, device_name=None,
              ip: str = "-", device=None) -> dict:
        self._require_enabled()
        who = username.strip().casefold()
        ip = source_key(ip)                                            # the /64 for IPv6: one subscriber holds a whole /64
        pair = ("login-pair:" + ip + ":" + who, LOGIN_PAIR_FAILS)
        name = ("login-user:" + who, LOGIN_NAME_FAILS)
        try:
            return self._login(username, password, platform, app_version, device_name, ip, who, pair, name)
        except ClientError as exc:
            if exc.code == "INVALID_CREDENTIALS":
                self._bump(([pair] if ip != "-" else []) + [name])      # only wrong answers are counted, and only after the answer was checked
            raise

    def _login(self, username, password, platform, app_version, device_name, ip, who, pair, name) -> dict:
        with self.sessions() as db:
            customer = self._resolve(db, username)
            known = None                                                # does this address have a sign-in as this customer on record? looked up only when a limit is full

            def known_source() -> bool:
                nonlocal known
                if known is None:
                    known = customer is not None and self._known_source(db, customer.id, ip)
                return known

            if ip != "-" and self._blocked(db, [pair]):
                raise ClientError("RATE_LIMITED", 429)                 # this caller's own wrong answers for this name: nobody else is affected
            # The name-wide count can be filled by strangers (many addresses guessing one name). It refuses a first-time address and never a customer's own: an address that already
            # signed in as this customer is not made to wait.
            if self._blocked(db, [name]) and not known_source():
                raise ClientError("RATE_LIMITED", 429)
            permitted = customer is not None and self._permitted(db, customer.id)
            verified = False
            try:
                with hashing_slot():                          # at most a few verifications at once: a flood of sign-ins cannot hold dozens of 64 MiB hashes in memory
                    if customer is None or customer.status in ("archived", "deleting"):
                        try:
                            HASHER.verify(DUMMY, password)           # same cost for an unknown name
                        except Exception:
                            pass
                    else:
                        verified = verify_password(customer.password_hash, password)       # a real check even when the gate is closed: same cost, same answer
            except HashBusy:
                raise ClientError("RATE_LIMITED", 429) from None
            if verified and not permitted:
                # The app is restricted to an allowlist and this customer is not on it. The caller gets the plain wrong-password answer (nobody
                # learns who is on the list), but the Owner must be able to SEE that correct sign-ins are being turned away: no name, no password.
                allowed = len(json.loads(db.get(ClientSettings, "default").allowlist_json or "[]"))
                log.warning("client sign-in refused: correct credentials, but the app is restricted to an allowlist of %d customers", allowed)
                verified = False
            if not verified:
                raise ClientError("INVALID_CREDENTIALS", 401)
            tokens = self._issue(db, customer, platform, app_version, device_name, "client_api")
            # A right answer clears this address's wrong answers for this name (a typo does not linger); it never clears the address-wide or name-wide counts.
            if ip != "-":
                db.execute(delete(ClientLimit).where(ClientLimit.key == digest("login-pair:" + ip + ":" + who)))
            db.commit()
            customer_id = customer.id
        self._remember_source(customer_id, ip)
        return tokens

    def _issue(self, db, customer, platform, app_version, device_name, channel) -> dict:
        """A new app session for `customer` (the caller commits): the same session whichever way the customer proved who they are."""
        now = self.clock()
        access, refresh = "ca_" + randomness.token_urlsafe(32), "cr_" + randomness.token_urlsafe(32)
        ident = uuid.uuid4().hex
        self._housekeeping(db, now)
        db.add(ClientSession(
            id=ident, customer_id=customer.id, access_hash=digest(access),
            access_until=now + timedelta(seconds=ACCESS_TTL), refresh_until=now + timedelta(seconds=REFRESH_TTL),
            credential_version=digest(customer.password_hash), platform=_clip(platform, 32),
            app_version=_clip(app_version, 32), device_name=_clip(device_name, 64),
            created_at=now, last_seen_at=now))
        db.flush()                          # the session row must exist before a row that references it (PostgreSQL enforces this)
        db.add(ClientRefresh(token_hash=digest(refresh), session_id=ident))
        self.directory._audit(db, None, "client.login", "customer", customer.id, {"channel": channel, "platform": _clip(platform, 32) or ""})
        return {"access_token": access, "refresh_token": refresh, "token_type": "Bearer", "expires_in": ACCESS_TTL,
                "refresh_expires_in": REFRESH_TTL, "session_id": ident}

    def link_login(self, customer_id: str, platform=None, app_version=None, device_name=None, ip: str = "-", with_password: bool = False) -> dict:
        """Item 17: "Add to app" on the customer's personal page. The portal has already checked the link (active, not expired, its code when it has one, rate limits);
        this applies the app's own gate (on, allowlist) and opens the same session a password sign-in opens. No username or password travels."""
        self._require_enabled()
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            if customer is None or customer.status in ("archived", "deleting") or not self._permitted(db, customer.id):
                raise ClientError("INVALID_CREDENTIALS", 401)
            tokens = self._issue(db, customer, platform, app_version, device_name, "personal_link")
            # the app keeps signing itself in like after a password sign-in: the name always, the password only when the link itself shows it (the page does too)
            password = read_password(self.secrets, db.get(CustomerCredential, customer.id)) if with_password else None
            db.commit()
        self._remember_source(customer_id, source_key(ip))
        return {**tokens, "username": customer.username, "password": password}

    def _known_source(self, db, customer_id: str, ip: str) -> bool:
        """True when this address completed a sign-in as this customer within KNOWN_SOURCE_DAYS. One primary-key read; the mark is a one-way hash of customer and address."""
        if ip == "-":
            return False
        row = db.get(ClientLimit, digest("known|" + customer_id + "|" + ip))
        return row is not None and row.window >= KNOWN_BASE + int(self.clock().timestamp()) // 86400 - KNOWN_SOURCE_DAYS

    def _remember_source(self, customer_id: str, ip: str) -> None:
        """Best effort, after the sign-in committed: a failure here must never fail a sign-in."""
        if ip == "-":
            return
        today = KNOWN_BASE + int(self.clock().timestamp()) // 86400
        try:
            with self.sessions() as db:
                key = digest("known|" + customer_id + "|" + ip)
                row = db.get(ClientLimit, key)
                if row is None:
                    db.add(ClientLimit(key=key, window=today, count=1))
                else:
                    row.window = today
                if getattr(self, "_known_purged", None) != today:                                 # once a day per process: forget marks older than the window
                    db.execute(delete(ClientLimit).where(ClientLimit.window >= KNOWN_BASE, ClientLimit.window < today - KNOWN_SOURCE_DAYS))
                    self._known_purged = today
                db.commit()
        except Exception:                                                        # a raced insert, a locked database, a deadlock victim: the customer is signed in all the same
            log.warning("client known-address mark could not be stored; sign-in unaffected")

    def rotate(self, token: str, ip: str = "-", device=None) -> dict:
        self._require_enabled()
        try:
            return self._rotate(token)
        except _UnknownToken:
            # A token this server never issued costs the caller's own address only. A refresh token it did issue is never limited by anyone else's junk: there is no
            # shared budget that a flood of wrong tokens could use up, so a signed-in app keeps renewing its session whatever strangers send.
            if ip != "-":
                key = [("refresh-miss:" + source_key(ip), REFRESH_MISS_FAILS)]
                with self.sessions() as db:
                    if self._blocked(db, key):
                        raise ClientError("RATE_LIMITED", 429) from None
                self._bump(key)
            raise ClientError("INVALID_TOKEN", 401) from None

    def _rotate(self, token: str) -> dict:
        if not token.startswith("cr_") or len(token) > 160:
            raise _UnknownToken()
        now = self.clock()
        access, refresh = "ca_" + randomness.token_urlsafe(32), "cr_" + randomness.token_urlsafe(32)
        with self.sessions() as db:
            old = db.get(ClientRefresh, digest(token))
            session = db.get(ClientSession, old.session_id) if old is not None else None
            if old is None or session is None:
                raise _UnknownToken()
            if old.used_at is not None:                      # a spent token came back: assume it leaked, end the session
                session.revoked_at = now
                db.commit()
                raise ClientError("INVALID_TOKEN", 401)
            customer = db.get(Customer, session.customer_id)
            if (session.revoked_at is not None or aware(session.refresh_until) <= now or customer is None
                    or customer.status in ("archived", "deleting") or digest(customer.password_hash) != session.credential_version
                    or not self._permitted(db, customer.id)):
                raise ClientError("INVALID_TOKEN", 401)
            old.used_at = now
            db.add(ClientRefresh(token_hash=digest(refresh), session_id=session.id))
            session.access_hash = digest(access)
            session.access_until = now + timedelta(seconds=ACCESS_TTL)
            session.last_seen_at = now
            db.commit()
        return {"access_token": access, "refresh_token": refresh, "token_type": "Bearer", "expires_in": ACCESS_TTL}

    def authenticate(self, token: str) -> dict:
        self._require_enabled()
        if not token.startswith("ca_") or len(token) > 160:
            raise ClientError("INVALID_TOKEN", 401)
        now = self.clock()
        with self.sessions() as db:
            session = db.scalar(select(ClientSession).where(ClientSession.access_hash == digest(token)))
            if (session is None or session.revoked_at is not None or aware(session.access_until) <= now
                    or aware(session.refresh_until) <= now):
                raise ClientError("INVALID_TOKEN", 401)
            customer = db.get(Customer, session.customer_id)
            if (customer is None or customer.status in ("archived", "deleting")
                    or digest(customer.password_hash) != session.credential_version
                    or not self._permitted(db, customer.id)):
                raise ClientError("INVALID_TOKEN", 401)
            if now - aware(session.last_seen_at) > timedelta(seconds=60):
                session.last_seen_at = now
                db.commit()
            return {"id": session.id, "customer_id": session.customer_id}

    def revoke(self, session_id: str, customer_id: str | None = None) -> None:
        with self.sessions() as db:
            session = db.get(ClientSession, session_id)
            if session is None or (customer_id is not None and session.customer_id != customer_id):
                raise ClientError("SESSION_NOT_AVAILABLE", 404)
            session.revoked_at = self.clock()
            db.commit()

    # -- catalog

    def sync(self, session: dict, revision: str | None) -> dict:
        self._limited([("sync:" + session["id"], 120)])
        with self.sessions() as db:
            customer, snapshot = self._load(db, session)
            cfg = db.get(ClientSettings, "default")
            if revision == snapshot["revision"]:
                return {"unchanged": True, "revision": snapshot["revision"]}
            return {"unchanged": False, "revision": snapshot["revision"], "account": snapshot["account"],
                    "services": snapshot["services"], "config_revision": cfg.config_revision,
                    "updated_at": aware(cfg.updated_at).isoformat()}

    def services(self, session: dict) -> dict:
        self._limited([("sync:" + session["id"], 120)])
        with self.sessions() as db:
            _customer, snapshot = self._load(db, session)
        return {"revision": snapshot["revision"], "services": snapshot["services"]}

    def sessions_view(self, session: dict) -> dict:
        self._limited([("sync:" + session["id"], 120)])
        with self.sessions() as db:
            customer, snapshot = self._load(db, session)
            group = db.get(Group, customer.group_id)
            clients = db.scalars(select(ClientSession).where(ClientSession.customer_id == customer.id)
                                 .order_by(ClientSession.created_at.desc()).limit(20)).all()
            holding = db.scalars(select(RadiusSession).where(
                RadiusSession.customer_id == customer.id, RadiusSession.state.in_(HOLDING_STATES))).all()
            decision = evaluate_customer(db, customer, group, self.clock(), interim_seconds=self.interim_seconds,
                                         check_usage_unverified=False, check_online_cap=False, check_protocol=False)
            fields = policy_fields(decision, customer, group)
            basis, allowance, used = binding_quota(customer, group)
            vpn = [{"protocol": row.access_protocol or "classic", "source": "radius",
                    "connected_at": _iso(row.started_at), "state": "ONLINE"} for row in holding]
            admission = [{"service_id": item["id"], "protocol": item["protocol"], "state": "READY",
                          "missing_sources": [], "uncounted_sources": []} for item in snapshot["services"]]
            body = {
                "client_sessions": [{"id": row.id, "platform": row.platform, "app_version": row.app_version,
                                     "device_name": row.device_name, "created_at": _iso(row.created_at),
                                     "last_seen_at": _iso(row.last_seen_at), "revoked_at": _iso(row.revoked_at)}
                                    for row in clients],
                "vpn_sessions": {"state": "READY", "online_count": len(holding), "missing_sources": [],
                                 "sessions": vpn, "counting": "radius", "connections": self._connections(db, customer, snapshot, decision.session_cap)},
                "service_admission": admission,
                "usage": [{
                    "scope": "classic", "used_bytes": int(used or 0),
                    "quota_bytes": None if allowance is None else int(allowance),
                    "remaining_bytes": None if allowance is None else max(0, int(allowance) - int(used or 0)),
                    "quota_state": "NONE" if allowance is None else "SET",
                    "expires_at": fields["expires_at"], "expiry_state": "SET" if fields["expires_at"] else "NONE",
                    "policy": POLICY_TOKENS.get(basis), "state": "EXHAUSTED" if decision.deny_reason == "quota_exhausted" else "ACTIVE"}],
            }
            if allowance is not None:
                expired = decision.deny_reason == "expired"
                body["volume"] = {
                    "policy": "VOLUME_AND_EXPIRY", "quota_bytes": int(allowance), "used_bytes": int(used or 0),
                    "remaining_bytes": max(0, int(allowance) - int(used or 0)),
                    "state": "EXPIRED" if expired else ("EXHAUSTED" if decision.deny_reason == "quota_exhausted" else "ACTIVE"),
                    "expires_at": fields["expires_at"] or ""}
            return body

    # -- connect intent and profile

    def intent(self, session: dict, service_id: str, revision: str) -> dict:
        self._limited([("profile:" + session["id"], 60)])
        with self.sessions() as db:
            return self._decide(db, session, service_id, revision, reserve=True)

    def profile(self, session: dict, service_id: str, revision: str, reservation: str | None) -> dict:
        self._limited([("profile:" + session["id"], 60)])
        if not reservation:
            raise ClientError("CONNECT_INTENT_REQUIRED", 409)
        with self.sessions() as db:
            decision = self._decide(db, session, service_id, revision, reservation=reservation)
            if decision["state"] != "ALLOWED":
                raise ClientError(decision["state"], 409, decision.get("reason"))
            customer, snapshot = self._load(db, session)
            if snapshot["revision"] != revision:
                raise ClientError("PROFILE_REFRESH_REQUIRED", 409)
            cfg = db.get(ClientSettings, "default")
            extra = snapshot["extras"].get(service_id)
            if extra is not None:
                item = {"protocol": extra["protocol"]}
                if extra["protocol"] == "ssh":
                    secret = read_password(self.secrets, db.get(CustomerCredential, customer.id))
                    if secret is None or not extra.get("host"):
                        raise ClientError("SERVICE_NOT_READY", 409)
                    body = {"format": "ssh", "host": extra["host"], "port": extra["port"], "username": extra["username"], "password": secret}
                else:
                    body = self._extra_profile(extra)
            else:
                item = next(entry for entry in json.loads(cfg.services_json) if entry["id"] == service_id)
                secret = read_password(self.secrets, db.get(CustomerCredential, customer.id))
                if secret is None:
                    raise ClientError("SERVICE_NOT_READY", 409)
                body = self._build_profile(cfg, item, customer.username, secret)
            intent = db.get(ClientIntent, reservation)
            intent.used_at = self.clock()
            self.directory._audit(db, None, "client.profile", "customer", customer.id,
                                  {"channel": "client_api", "service": service_id, "protocol": item["protocol"]})
            db.commit()
        return {"version": 1, "service_id": service_id, "protocol": item["protocol"], "revision": revision,
                "profile": body}

    def _decide(self, db, session, service_id, revision, reserve=False, reservation=None) -> dict:
        # Compare the current policy and redeem the profile under the same
        # customer lock used by RADIUS admission.
        customer, snapshot = self._load(db, session, lock_customer=True)
        if snapshot["revision"] != revision:
            return {"state": "PROFILE_REFRESH_REQUIRED", "revision": snapshot["revision"]}
        status = snapshot["account"]["status"]
        if status == "DISABLED":
            return {"state": "ACCOUNT_DISABLED"}
        if status == "EXPIRED":
            return {"state": "ACCOUNT_EXPIRED"}
        service = next((item for item in snapshot["services"] if item["id"] == service_id), None)
        if service is None:
            return {"state": "SERVICE_NOT_AVAILABLE"}
        if snapshot["quota_exhausted"]:
            return {"state": "SERVICE_NOT_AVAILABLE"}
        if service["state"] != "READY":
            return {"state": "SERVICE_NOT_READY"}
        holding = db.scalar(select(func.count()).select_from(RadiusSession).where(
            RadiusSession.customer_id == customer.id, RadiusSession.state.in_(HOLDING_STATES))) or 0
        if cap_reached(int(holding), snapshot["account"]["max_online"]):
            return {"state": "ONLINE_LIMIT_REACHED", "reason": concurrency.LIMIT_REACHED, "active": int(holding), "maximum": snapshot["account"]["max_online"],
                    "missing_sources": [], "uncounted_sources": []}
        refused = self._single_connection(db, customer, session, service, snapshot)
        if refused is not None:
            db.commit()
            return refused
        now = self.clock()
        if reservation is not None:
            intent = db.get(ClientIntent, reservation, with_for_update=True, populate_existing=True)
            if (intent is None or intent.session_id != session["id"] or intent.service_id != service_id
                    or intent.revision != revision or intent.used_at is not None or aware(intent.expires_at) <= now):
                raise ClientError("CONNECT_INTENT_REQUIRED", 409)
            return {"state": "ALLOWED"}
        if not reserve:
            return {"state": "ALLOWED"}
        db.execute(delete(ClientIntent).where(ClientIntent.expires_at < now - timedelta(minutes=10)))
        ident = uuid.uuid4().hex
        expires = now + timedelta(seconds=INTENT_TTL)
        db.add(ClientIntent(id=ident, session_id=session["id"], service_id=service_id, revision=revision, expires_at=expires))
        db.commit()
        return {"state": "ALLOWED", "intent_id": ident, "expires_at": expires.isoformat(), "revision": revision,
                "missing_sources": [], "uncounted_sources": []}

    def _connections(self, db, customer, snapshot, cap: int) -> dict:
        """The allowance as the app may show it: active / maximum, and whether `active` is a real-time count (every family's reading is fresh, or the customer has none of that kind)."""
        try:
            seen = concurrency.current(db, customer.id, cap, self.clock(), {item["id"]: item["protocol"] for item in snapshot["services"]})
            return {"active": seen["count"], "maximum": cap, "complete": bool(seen["complete"])}
        except Exception:                                      # noqa: BLE001 - a number that cannot be computed is simply not shown
            log.exception("connection count could not be computed")
            return {"active": 0, "maximum": cap, "complete": False}

    def _single_connection(self, db, customer, session, service: dict, snapshot: dict):
        """The global Multi-Login policy (ng.domain.concurrency) for the app. Returns the refusal (the existing decision `ONLINE_LIMIT_REACHED` plus a `reason` and the two numbers: the contract is
        unchanged for an app that does not know them) or None. Off by default; `monitor` only writes what it would have refused. A failure of the policy never stops the app."""
        try:
            settings = concurrency.load(db)
            if settings.mode == "off":
                return None
            mapping = {item["id"]: item["protocol"] for item in snapshot["services"]}
            verdict = concurrency.evaluate(db, customer.id, self.clock(), channel="app", cap=snapshot["account"]["max_online"], protocol=service["protocol"],
                                           own_client_session_id=session["id"], protocols_by_service=mapping, settings=settings)
            if not verdict.would_block:
                return None
            concurrency.record(db, customer.id, verdict, channel="app", protocol=service["protocol"])
            if verdict.enforced:
                return {"state": "ONLINE_LIMIT_REACHED", "reason": verdict.reason, "active": verdict.active, "maximum": verdict.cap, "missing_sources": [], "uncounted_sources": []}
        except Exception:                                      # noqa: BLE001 - fail open: the policy could not be evaluated, the customer is not refused for that
            log.exception("concurrency policy could not be evaluated; the connect decision proceeds")
        return None

    # -- helpers

    def _load(self, db, session, *, lock_customer=False):
        customer = db.get(Customer, session["customer_id"], with_for_update=lock_customer,
                          populate_existing=lock_customer)
        if customer is None:
            raise ClientError("INVALID_TOKEN", 401)
        return customer, self._snapshot(db, customer)

    def _snapshot(self, db, customer) -> dict:
        now = self.clock()
        group = db.get(Group, customer.group_id)
        decision = evaluate_customer(db, customer, group, now, interim_seconds=self.interim_seconds,
                                     check_usage_unverified=False, check_online_cap=False, check_protocol=False)
        reason = decision.deny_reason
        if customer.status != "active" or reason in {"disabled", "reseller_disabled"}:
            status = "DISABLED"
        elif reason == "expired":
            status = "EXPIRED"
        else:
            status = "ACTIVE"
        try:
            allowed = effective_protocols(db, customer, group)
        except ValueError:
            allowed = set()
        cfg = db.get(ClientSettings, "default")
        refs = json.loads(cfg.secret_refs_json or "{}")
        password_ok = read_password(self.secrets, db.get(CustomerCredential, customer.id)) is not None
        services = []
        for item in json.loads(cfg.services_json):
            if not item.get("enabled", True) or item["protocol"] not in allowed:
                continue
            if not has_servers(item):
                continue                                                   # nothing to connect to: the service is not offered at all
            ready = password_ok and (item["protocol"] != "l2tp" or any(l2tp_psk_ref(refs, s["hostname"]) for s in enabled_servers(item))) and (
                item["protocol"] != "openvpn" or bool(refs.get("openvpn_template")))
            services.append({"id": item["id"], "protocol": item["protocol"], "label": item["label"],
                             "state": "READY" if ready else "PENDING"})
        extras = {}
        attached = [i for i in customer_configs.attached_items(db, self.secrets, customer) if i["protocol"] in allowed]          # an administrator's attachment is still bound by the group's entitlement
        for item in [*delivery.proxy_items(db, self.secrets, customer, allowed), *delivery.ssh_items(db, self.secrets, customer, allowed),
                     *delivery.wireguard_items(db, customer, allowed), *attached]:
            extras[item["id"]] = item
            services.append({key: item[key] for key in ("id", "protocol", "label", "state")})
        usable = status == "ACTIVE" and reason != "quota_exhausted" and any(s["state"] == "READY" for s in services)
        account = {"username": customer.username, "status": status,
                   "expires_at": decision.expires_at.isoformat() if decision.expires_at else None,
                   "max_online": decision.session_cap,
                   "service_state": "AVAILABLE" if usable else "SERVICE_UNAVAILABLE"}
        if decision.session_cap >= 1:          # the classic admission cap is the group cap, the customer override, and the ISP ceilings
            account["classic_max_online"] = decision.session_cap
            account["classic_cap_policy"] = "VPNPLUS_GROUP_CAP"
        # A proxy profile that changes (a new domain, TLS turned on, a rotated key) must change the revision, or a phone that recorded
        # a failure against the old one never tries the new one. A customer with no proxy link keeps the revision it always had.
        profiles = sorted(f"{key}:{digest(item.get('uri') or item.get('conf') or '')[:16]}" for key, item in extras.items() if item.get("uri") or item.get("conf"))
        profiles += sorted(f"{key}:{digest(item['host'] + ':' + str(item['port']) + ':' + item['username'])[:16]}" for key, item in extras.items() if item.get("protocol") == "ssh" and item.get("host"))
        revision = digest(json.dumps([account, services, cfg.config_revision, *([profiles] if profiles else [])], sort_keys=True))[:32]
        return {"account": account, "services": services, "revision": revision, "extras": extras,
                "quota_exhausted": reason == "quota_exhausted"}

    def _extra_profile(self, extra) -> dict:
        if extra.get("conf"):                                                      # a WireGuard configuration an administrator attached: handed out exactly as stored
            return {"format": "wg-quick", "config": extra["conf"]}
        if extra["protocol"] == "wireguard":
            if self.wireguard is None:
                raise ClientError("SERVICE_NOT_READY", 409)
            try:
                return {"format": "wg-quick", "config": self.wireguard.config_for(extra["peer_id"])["config"]}
            except (ValueError, KeyError):
                raise ClientError("SERVICE_NOT_READY", 409) from None
        return {"format": "proxy-uri", "protocol": extra["protocol"], "uri": extra["uri"]}

    def _build_profile(self, cfg, item, username, password) -> dict:
        refs = json.loads(cfg.secret_refs_json or "{}")
        protocol = item["protocol"]
        if protocol == "l2tp":
            servers = [{"hostname": s["hostname"], "psk": self.secrets.get(l2tp_psk_ref(refs, s["hostname"])).decode()}
                       for s in enabled_servers(item) if l2tp_psk_ref(refs, s["hostname"])]           # each subdomain with its own key; one without any key is not offered
            if not servers:
                raise ClientError("SERVICE_NOT_READY", 409)
            first = next((s for s in servers if s["hostname"] == primary_host(item)), servers[0])
            return {"hostname": first["hostname"], "port": item["port"], "auth": item["auth"], "username": username,
                    "password": password, "psk": first["psk"], "servers": servers}
        if protocol in LISTED:
            if not enabled_servers(item):
                raise ClientError("SERVICE_NOT_READY", 409)
            return {**profile_fields(item), "username": username, "password": password}
        template = json.loads(self.secrets.get(refs["openvpn_template"]).decode())
        return {"username": username, "password": password, "template": template, "endpoints": item["endpoints"]}

    def _permitted(self, db, customer_id: str) -> bool:
        row = db.get(ClientSettings, "default")
        if not row.restricted:
            return True
        return customer_id in json.loads(row.allowlist_json or "[]")

    def _resolve_allowlist(self, db, names: list) -> list[str]:
        if not isinstance(names, list) or len(names) > 50:
            raise ValueError("client_allowlist_invalid")
        ids = []
        for name in names:
            customer = db.scalar(select(Customer).where(Customer.username == str(name)))
            if customer is None or customer.status in ("archived", "deleting"):
                raise ValueError("client_allowlist_unknown_customer")
            if customer.id not in ids:
                ids.append(customer.id)
        return ids

    def _resolve(self, db, username: str):
        name = username.strip()
        if not name:
            return None
        customer = db.scalar(select(Customer).where(Customer.username == name))
        if customer is not None:
            return customer
        found = db.scalars(select(Customer).where(func.lower(Customer.username) == name.casefold()).limit(2)).all()
        return found[0] if len(found) == 1 else None            # an ambiguous spelling never picks a customer

    def _housekeeping(self, db, now) -> None:
        old = list(db.scalars(select(ClientSession.id).where(ClientSession.refresh_until <= now).limit(100)).all())
        if old:
            db.execute(delete(ClientIntent).where(ClientIntent.session_id.in_(old)))
            db.execute(delete(ClientRefresh).where(ClientRefresh.session_id.in_(old)))
            db.execute(delete(ClientSession).where(ClientSession.id.in_(old)))

    def _limited(self, keys) -> None:
        """Count one use of each key and refuse when any is over its limit. For authenticated, per-session keys only: an anonymous caller must never be able to
        fill a bucket that somebody else needs (see `_blocked` and `_bump`)."""
        if self._bump(keys):
            raise ClientError("RATE_LIMITED", 429)

    def _blocked(self, db, keys) -> bool:
        """Read-only: has any of these keys already reached its limit in this window?"""
        window = int(self.clock().timestamp()) // WINDOW
        for name, limit in keys:
            row = db.get(ClientLimit, digest(name))
            if row is not None and row.window == window and row.count >= limit:
                return True
        return False

    def _bump(self, keys) -> bool:
        """Add one to each key. Returns True when any key is now over its limit."""
        denied = False
        for attempt in (0, 1):
            window = int(self.clock().timestamp()) // WINDOW
            denied = False
            try:
                with self.sessions() as db:
                    for name, limit in sorted(keys):
                        key = digest(name)
                        row = db.get(ClientLimit, key)
                        if row is None:
                            db.add(ClientLimit(key=key, window=window, count=1))
                            count = 1
                        elif row.window != window:
                            row.window, row.count = window, 1
                            count = 1
                        else:
                            row.count += 1
                            count = row.count
                        denied = denied or count > limit
                    db.execute(delete(ClientLimit).where(ClientLimit.window < window - 1))
                    db.commit()
            except IntegrityError:
                if attempt == 0:
                    continue
            break
        return denied

    def require_enabled(self) -> None:
        with self.sessions() as db:
            if not db.get(ClientSettings, "default").enabled:
                raise ClientError("CLIENT_API_DISABLED", 503)

    _require_enabled = require_enabled

    # -- the single-active-VPN-connection policy (Owner side)

    def concurrency_view(self, actor) -> dict:
        from ng.ops.scope import read_scope
        self._gate(actor, "clientapp.read")
        with self.sessions() as db:
            settings = concurrency.load(db)
            job = db.get(OpsJob, "concurrency_control")
            scope = read_scope(job) if job else {}
            try:
                last_run = json.loads(job.last_detail or "{}") if job else {}
            except (TypeError, ValueError):
                last_run = {}
            scoped = bool(job and job.enabled and job.last_status == "ok" and "router_ids" in scope
                          and isinstance(last_run, dict) and last_run.get("scope") == scope)
            names = [name for (name,) in db.execute(select(Customer.username).join(ConcurrencyScope, ConcurrencyScope.customer_id == Customer.id).order_by(Customer.username)).all()]
            return {"mode": settings.mode, "scope": settings.scope, "stale_seconds": settings.stale_seconds, "evidence_seconds": settings.evidence_seconds,
                    "hold_seconds": settings.hold_seconds, "peer_control": settings.peer_control, "exclusive_family": exclusive.enabled(db), "families": concurrency.families(settings, scoped=scoped),
                    "selected": names, "report": concurrency.report(db, 50), "confirm_phrase": concurrency.CONFIRM_ALL}

    def concurrency_save(self, actor, body: dict) -> dict:
        """Mode (off / monitor / enforce), scope (selected / all) and the evidence windows. Enforcing for EVERY customer needs the explicit confirmation phrase: it is the Owner's decision,
        taken after the compatibility and impact report, and it is never a side effect of anything else."""
        self._gate(actor, "clientapp.write")
        mode, scope = body.get("mode"), body.get("scope")
        if mode not in concurrency.MODES or scope not in concurrency.SCOPES:
            raise ValueError("concurrency_policy_invalid")
        if mode == "enforce" and scope == "all" and body.get("confirm") != concurrency.CONFIRM_ALL:
            raise ValueError("concurrency_confirmation_required")
        peer_control = body.get("peer_control")
        if peer_control not in (None, "off", "on"):
            raise ValueError("concurrency_policy_invalid")
        windows = {}
        for key, (low, high) in concurrency.LIMITS.items():
            if key in body and body[key] is not None:
                value = int(body[key])
                if not low <= value <= high:
                    raise ValueError("concurrency_window_invalid")
                windows[key] = value
        with self.sessions() as db:
            row = db.get(ConcurrencySettings, "default")
            if row is None:
                row = ConcurrencySettings(id="default")
                db.add(row)
            before = {"mode": row.mode, "scope": row.scope, "peer_control": row.peer_control or "off"}
            row.mode, row.scope, row.updated_at, row.updated_by = mode, scope, self.clock(), actor.id
            if body.get("exclusive_family") is not None:
                before["exclusive_family"], row.exclusive_family = row.exclusive_family, int(bool(body["exclusive_family"]))
                windows = {**windows, "exclusive_family": row.exclusive_family}
            if peer_control is not None:
                row.peer_control = peer_control
            for key, value in windows.items():
                setattr(row, key, value)
            self.directory._audit(db, actor.id, "concurrency.settings", "client_app", "default", {"from": before, "to": {"mode": mode, "scope": scope, "peer_control": peer_control or before["peer_control"]}, **windows})
            db.commit()
        return self.concurrency_view(actor)

    def concurrency_scope(self, actor, add: list, remove: list) -> dict:
        """The customers the policy applies to while its scope is `selected` (the Owner's test customers), by user name."""
        self._gate(actor, "clientapp.write")
        with self.sessions() as db:
            missing = []
            for name in add[:200]:
                customer = db.scalar(select(Customer).where(Customer.username == str(name).strip()))
                if customer is None:
                    missing.append(str(name)[:64])
                elif db.get(ConcurrencyScope, customer.id) is None:
                    db.add(ConcurrencyScope(customer_id=customer.id, added_by=actor.id))
            for name in remove[:200]:
                customer = db.scalar(select(Customer).where(Customer.username == str(name).strip()))
                row = db.get(ConcurrencyScope, customer.id) if customer is not None else None
                if row is not None:
                    db.delete(row)
            self.directory._audit(db, actor.id, "concurrency.scope", "client_app", "default", {"added": len(add), "removed": len(remove), "unknown": len(missing)})
            db.commit()
        result = self.concurrency_view(actor)
        result["unknown"] = missing
        return result

    def concurrency_of(self, actor, customer_id: str) -> dict:
        """What the policy sees for one customer right now (RADIUS seats, WireGuard handshake, panel presence, the app's recent admissions), whatever the mode."""
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            self.directory._demand_customer(db, actor, customer, "customers.read")
            group = db.get(Group, customer.group_id)
            decision = evaluate_customer(db, customer, group, self.clock(), interim_seconds=self.interim_seconds, check_usage_unverified=False, check_online_cap=False, check_protocol=False)
            view = concurrency.current(db, customer_id, decision.session_cap, self.clock(), {})
            view["effective"] = effective_policy.describe(customer, group, decision.session_cap)
            return view

    # -- the app's hidden Advanced Profiles section: seven taps only reveal a password prompt; THIS decides ---------------------------------------------------------------------

    def advanced_unlock(self, session: dict, password) -> dict:
        """Verify the shared unlock password of the hidden Advanced Profiles section for the signed-in customer's own session (an expired customer's restricted session may ask too: it is not a
        subscription feature). The password is stored only as a salted hash; failures are rate limited per session, per account and globally, and audited without the value. A yes grants nothing on the
        backend: it only lets the app open its local profile tools."""
        self._limited([("adv-session:" + session["id"], 6), ("adv-account:" + session["customer_id"], 12), ("adv-all", 600)])
        text = password if isinstance(password, str) else ""
        with self.sessions() as db:
            row = db.get(ClientAdvancedUnlock, "default")
            if row is None:
                raise ClientError("ADVANCED_NOT_CONFIGURED", 503)
            ok = 1 <= len(text) <= 256 and verify_password(row.password_hash, text)
            self.directory._audit(db, None, "client.advanced_unlock" if ok else "client.advanced_unlock_failed", "customer", session["customer_id"], {"version": row.version})
            db.commit()
            version = row.version
        if not ok:
            raise ClientError("ADVANCED_PASSWORD_INVALID", 403)
        return {"ok": True, "version": version}

    def advanced_status(self, actor) -> dict:
        self._gate(actor, "clientapp.read")
        with self.sessions() as db:
            row = db.get(ClientAdvancedUnlock, "default")
            return {"configured": row is not None, "version": row.version if row else 0, "set_at": aware(row.set_at).isoformat() if row else None}

    def set_advanced_password(self, actor, password) -> dict:
        """The Owner sets (or rotates) the shared unlock password. It must be 8-128 characters; it is hashed at once and never stored, returned or logged in clear."""
        self._gate(actor, "clientapp.write")
        if not isinstance(password, str) or not (8 <= len(password) <= 128):
            raise ValueError("advanced_password_length")
        digest_value = hash_password(password)
        with self.sessions() as db:
            row = db.get(ClientAdvancedUnlock, "default")
            if row is None:
                row = ClientAdvancedUnlock(id="default", password_hash=digest_value, version=1, set_by=actor.id, set_at=self.clock())
                db.add(row)
            else:
                row.password_hash, row.version, row.set_by, row.set_at = digest_value, row.version + 1, actor.id, self.clock()
            self.directory._audit(db, actor.id, "clientapp.advanced_password_set", "client_app", "default", {"version": row.version})
            db.commit()
        return self.advanced_status(actor)

    def _gate(self, actor, permission: str) -> None:
        self.directory._require(actor, permission)
        if actor.role not in GLOBAL_ROLES:
            raise Denied("permission")

    def _public(self, row) -> dict:
        refs = json.loads(row.secret_refs_json or "{}")
        with self.sessions() as db:
            names = [customer.username for customer in db.scalars(select(Customer).where(
                Customer.id.in_(json.loads(row.allowlist_json or "[]")))).all()]
        return {"enabled": bool(row.enabled), "restricted": bool(row.restricted), "allowlist": sorted(names),
                "config_revision": row.config_revision,
                "services": [normalize_item(item) for item in json.loads(row.services_json)], "l2tp_psk_set": bool(refs.get("l2tp_psk")),
                "l2tp_psk_hosts": sorted(key[len(L2TP_PSK):] for key in refs if key.startswith(L2TP_PSK)),
                "openvpn_template_set": bool(refs.get("openvpn_template")),
                "updated_at": aware(row.updated_at).isoformat()}


def validate_services(services) -> list[dict]:
    if not isinstance(services, list) or len(services) > 20:
        raise ValueError("client_services_invalid")
    seen, cleaned = set(), []
    for raw in services:
        if not isinstance(raw, dict):
            raise ValueError("client_services_invalid")
        ident, protocol = str(raw.get("id", "")), raw.get("protocol")
        if not ID.match(ident) or ident in seen or protocol not in CLASSIC:
            raise ValueError("client_service_invalid")
        seen.add(ident)
        item = {"id": ident, "protocol": protocol, "label": str(raw.get("label") or ident)[:64],
                "enabled": bool(raw.get("enabled", True))}
        if protocol == "openvpn":
            item["endpoints"] = _endpoints(raw.get("endpoints"))
        elif protocol in LISTED:                                          # SSTP / IKEv2: a list of subdomains; ports, CA and authentication belong to the service
            if raw.get("auth") not in AUTHS:
                raise ValueError("client_service_invalid")
            item["auth"] = raw["auth"]
            if raw.get("ca_certificate"):                                 # optional (Owner 2026-12-14): a subdomain with a publicly trusted certificate needs none
                item["ca_certificate"] = _pem(raw["ca_certificate"])
            item["servers"] = clean_servers(raw, protocol)
        else:
            if raw.get("auth") not in AUTHS:
                raise ValueError("client_service_invalid")
            item["auth"] = raw["auth"]
            if protocol == "l2tp" and "servers" in raw:                       # an L2TP list: the app that predates lists keeps reading `hostname` (the first enabled server)
                item["servers"] = clean_servers(raw, "l2tp")
                item["hostname"], item["port"] = primary_host(item), _port(raw.get("port", 1701))
            else:
                item["hostname"], item["port"] = _host(raw.get("hostname")), _port(raw.get("port"))
        cleaned.append(item)
    return cleaned


def _server_lists(items) -> list:
    """The published server lists of a service list, with the fields an editor controls (not the health check): what a change to them is compared on."""
    out = []
    for item in items:
        item = normalize_item(item)
        if item.get("protocol") in ("l2tp", "sstp", "ikev2"):
            out.append((item.get("protocol"), [{k: v for k, v in s.items() if k != "health"} for s in item.get("servers", [])]))
    return sorted(out, key=lambda row: row[0])


def validate_template(template) -> None:
    ok = (isinstance(template, dict) and set(template) == {"directives", "inline"}
          and isinstance(template["directives"], list)
          and all(isinstance(row, list) and all(isinstance(cell, str) for cell in row) for row in template["directives"])
          and isinstance(template["inline"], dict) and all(isinstance(v, str) for v in template["inline"].values()))
    if not ok:
        raise ValueError("client_template_invalid")


def _endpoints(raw) -> list[dict]:
    if not isinstance(raw, list) or not raw or len(raw) > MAX_REMOTES:
        raise ValueError("client_service_invalid")
    out = []
    for index, row in enumerate(raw):
        if not isinstance(row, dict) or row.get("transport") not in {"udp", "tcp"}:
            raise ValueError("client_service_invalid")
        out.append({"id": str(row.get("id") or f"ep{index + 1}")[:32], "hostname": _host(row.get("hostname")),
                    "port": _port(row.get("port")), "transport": row["transport"],
                    "priority": int(row.get("priority", index)), "enabled": bool(row.get("enabled", True)),
                    "label": str(row.get("label") or "")[:64]})
    return out


def _host(value) -> str:
    if not isinstance(value, str) or not HOST.fullmatch(value):
        raise ValueError("client_service_invalid")
    return value


def _port(value) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        raise ValueError("client_service_invalid")
    return value


def _pem(value) -> str:
    if (not isinstance(value, str) or not value.strip().startswith("-----BEGIN CERTIFICATE-----")
            or "PRIVATE KEY" in value or len(value) > 20000):
        raise ValueError("client_service_invalid")
    return value.strip()


def _clip(value, size):
    return None if value is None else str(value)[:size]


def _iso(value):
    return aware(value).isoformat() if value else None
