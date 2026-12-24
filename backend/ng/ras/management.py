"""Managing a classic RAS over the MikroTik API-SSL from the central server: stored credentials, Test Connection, the scheduled read of /ppp active (which names each
session's protocol), and the Owner's per-session Kick.

The rules this module keeps:

* Owner only. Credentials are sealed in the secret store and never returned, logged or audited; a blank password on edit means "keep".
* RADIUS stays the authority on a session's life and on traffic. A router that is offline, slow or refusing changes nothing about any session: monitoring only ever
  sets the protocol of sessions that already exist (``ng.sessions.annotate``), never opens, closes or bills one.
* What is sent to a router is limited by ``ng.ras.mikrotik_api`` (an allowlist), whatever the account is allowed to do.
* A Kick removes ONE router entry that was matched to the selected session by its session id, its username and (when both sides know them) its address and caller id,
  re-checked immediately before the removal, and verified gone afterwards. It never acts on a username alone and never removes more than one entry. The session is
  not marked closed: it waits in "closing" for the router's own Accounting-Stop.
* Disconnect is RADIUS Disconnect-Request to the RAS on UDP 3799 (or the port saved on the RAS) by default and needs no router credentials. The API Kick is used only when
  the Owner explicitly chose it. One method per attempt, never both, and no fallback after an attempt that may have worked.
"""

import ipaddress
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from sqlalchemy import select

from ng.radius.native import publish_router_evidence
from ng.domain.rbac import Conflict, Denied, owner_like
from ng.models import Nas, NasManagement, RadiusSession
from ng.radius.clients import load_router_secret
from ng.radius.disconnect_packet import exchange_disconnect
from ng.ras import mikrotik_api as mt
from ng.ras.mikrotik_api import ApiError, Router, run_test, same_session_id
from ng.timeutil import aware, utcnow
from ng.wireguard import routeros_api as api

USERNAME = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
TLS_MODES = ("pin", "verify")
METHODS = ("auto", "api", "radius")
DEFAULT_DISCONNECT_PORT = 3799      # the router's /radius incoming port; used by the Disconnect button when a RAS has none saved
MAX_PASSWORD = 256
OK_WRITE_EVERY = 300          # seconds: a healthy router is written to the database at most this often
BACKOFF_FIRST, BACKOFF_MAX = 30, 300


def management_host(value) -> str:
    """The router's management address: one IPv4 host. Loopback, link-local, multicast and reserved addresses are refused, so this cannot be pointed at the server
    itself or at its neighbours."""
    text = str(value or "").strip()
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        raise ValueError("management_host_invalid") from None
    if str(ip) != text or ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
        raise ValueError("management_host_invalid")
    return text


def _iso(value):
    return aware(value).isoformat() if value else None


class ManagementService:
    def __init__(self, sessions, directory, policy, *, clock=utcnow, opener=None, fetch=None, workers=4, timeout=6.0, kick_timeout=8.0, stop_wait=4.0,
                 sleep=time.sleep, monotonic=time.monotonic, disconnect_sender=exchange_disconnect, host_check=management_host):
        self.sessions, self.directory, self.policy = sessions, directory, policy
        self.host_check = host_check                              # production refuses loopback and neighbours; only tests replace this
        self.clock, self.opener, self.fetch = clock, opener, fetch
        self.workers, self.timeout, self.kick_timeout, self.stop_wait = workers, timeout, kick_timeout, stop_wait
        self.sleep, self.monotonic, self.disconnect_sender = sleep, monotonic, disconnect_sender
        self._lock = threading.Lock()
        self._failures: dict[str, tuple[int, float]] = {}        # nas id -> (consecutive failures, do not try before this monotonic time)
        self._cache: dict[str, dict] = {}                         # nas id -> what the last good read saw
        self._busy: set[str] = set()
        self.shared = None                                        # ng.shared_state.SharedState with several API workers: the leader's reads, visible to the worker that serves a login

    # ------------------------------------------------------------------------------------------------------------------ views
    @staticmethod
    def _owner(actor) -> None:
        if not owner_like(actor):
            raise Denied("owner_only")

    def _evidence(self, nas_id: str) -> dict | None:
        """The last good read of the router's active list: this process's own, or, with several API workers, the newest of it and the one the leader published. The monitor runs
        in one worker; a login can be served by any, and the lease veto it consults must not depend on which."""
        with self._lock:
            local = self._cache.get(nas_id)
        if self.shared is None:
            return local
        got = self.shared.get("router-evidence:" + nas_id)
        if got is None:
            return local
        try:
            data = json.loads(got[1])
            seen = {"at": aware(datetime.fromisoformat(data["at"])), "sessions": int(data["sessions"]), "ids": dict(data["ids"]), "names": frozenset(data["names"])}
        except (ValueError, KeyError, TypeError):
            return local
        return seen if local is None or "ids" not in local or seen["at"] > local["at"] else local

    def _view(self, cfg: NasManagement | None, nas: Nas) -> dict:
        cached = self._evidence(nas.id) or {}
        if cfg is None:
            return {"configured": False, "host": nas.management_address, "api_port": 8729, "username": "", "password_set": False, "tls_mode": "pin", "tls_fingerprint": "",
                    "tls_fingerprint_display": "", "monitor_enabled": False, "kick_enabled": False, "disconnect_method": "auto", "disconnect_port": nas.disconnect_port,
                    "status": "not_configured", "status_at": None, "last_ok_at": None, "routeros_version": "", "identity": "", "monitoring": "unknown", "kick": "unknown",
                    "kick_verified_at": None, "router_sessions": None}
        fingerprint = cfg.tls_fingerprint or ""
        return {"configured": bool(cfg.enabled), "host": nas.management_address, "api_port": cfg.api_port, "username": cfg.username, "password_set": bool(cfg.secret_ref),
                "tls_mode": cfg.tls_mode, "tls_fingerprint": fingerprint, "tls_fingerprint_display": api.display_fingerprint(fingerprint) if len(fingerprint) == 64 else "",
                "monitor_enabled": bool(cfg.monitor_enabled), "kick_enabled": bool(cfg.kick_enabled), "disconnect_method": cfg.disconnect_method,
                "disconnect_port": nas.disconnect_port, "status": cfg.status, "status_at": _iso(cfg.status_at), "last_ok_at": _iso(cfg.last_ok_at),
                "routeros_version": cfg.routeros_version, "identity": cfg.identity, "monitoring": cfg.monitor_state or "unknown", "kick": cfg.kick_state or "unknown",
                "kick_verified_at": _iso(cfg.kick_verified_at), "router_sessions": cached.get("sessions")}

    def router_view(self, nas_id: str, max_age: float = 90.0) -> dict | None:
        """What the router's own active-session list showed on its last good read, when that read is recent enough to count as evidence, else None (the router was not
        asked, is silent, or the read is old). ``ids`` maps each listed Acct-Session-Id to its user name, ``names`` holds every listed user name (lower case)."""
        seen = self._evidence(nas_id)
        if not seen or "ids" not in seen:
            return None
        age = (self.clock() - seen["at"]).total_seconds()
        if age < 0 or age > max_age:
            return None
        return {"at": seen["at"], "age_seconds": int(age), "ids": dict(seen["ids"]), "names": seen["names"]}

    def get(self, actor, nas_id: str) -> dict:
        self._owner(actor)
        with self.sessions() as db:
            nas = db.get(Nas, nas_id)
            if nas is None:
                raise ValueError("not_found")
            return self._view(db.get(NasManagement, nas_id), nas)

    def summaries(self, actor) -> dict:
        """For the RAS list: the Owner sees each classic RAS's management state; nobody else sees that credentials exist."""
        if not owner_like(actor):
            return {}
        with self.sessions() as db:
            configs = {row.nas_id: row for row in db.scalars(select(NasManagement)).all()}
            nas_rows = db.scalars(select(Nas)).all()
            return {nas.id: self._view(configs.get(nas.id), nas) for nas in nas_rows}

    # ------------------------------------------------------------------------------------------------------------------ configuration
    def configure(self, actor, nas_id: str, body: dict) -> dict:
        self._owner(actor)
        state = {"old": None, "new": None}                               # sealed passwords: the replaced one goes after a good save, a new one after a failed save
        try:
            view = self._configure(actor, nas_id, body, state)
        except Exception:
            self._forget(state["new"])
            raise
        self._forget(state["old"])
        return view

    def _configure(self, actor, nas_id: str, body: dict, state: dict) -> dict:
        turning_on = []
        with self.sessions() as db:
            nas = db.get(Nas, nas_id)
            if nas is None:
                raise ValueError("not_found")
            cfg = db.get(NasManagement, nas_id)
            created = cfg is None
            if created:
                # column defaults only apply at flush; the live check below runs before it, so a first save must already hold the real defaults
                cfg = NasManagement(nas_id=nas_id, enabled=0, api_port=8729, username="", tls_mode="pin", tls_fingerprint="", monitor_enabled=0, kick_enabled=0,
                                    disconnect_method="auto", status="not_configured", routeros_version="", identity="", monitor_state="", kick_state="", updated_by="")
                db.add(cfg)
            changed, connection_changed = [], False
            if "api_port" in body and body["api_port"] is not None:
                port = body["api_port"]
                if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                    raise ValueError("management_port_invalid")
                if port != (cfg.api_port or 8729) or created:
                    changed.append("api_port")
                    connection_changed = connection_changed or port != cfg.api_port
                cfg.api_port = port
            if "username" in body and body["username"] is not None:
                user = str(body["username"]).strip()
                if not USERNAME.fullmatch(user):
                    raise ValueError("management_username_invalid")
                if user != cfg.username:
                    changed.append("username")
                    connection_changed = True
                cfg.username = user
            password = body.get("password")
            if password:                                                   # blank or missing keeps the stored one
                if not isinstance(password, str) or not 1 <= len(password) <= MAX_PASSWORD or any(ord(c) < 32 or ord(c) == 127 for c in password):
                    raise ValueError("management_password_invalid")
                state["old"] = cfg.secret_ref
                cfg.secret_ref = state["new"] = self.directory.secrets.put(password.encode())
                changed.append("password")
                connection_changed = True
            if "tls_mode" in body and body["tls_mode"] is not None:
                if body["tls_mode"] not in TLS_MODES:
                    raise ValueError("management_tls_mode_invalid")
                if body["tls_mode"] != cfg.tls_mode:
                    changed.append("tls_mode")
                    connection_changed = True
                cfg.tls_mode = body["tls_mode"]
            if "tls_fingerprint" in body and body["tls_fingerprint"] is not None:
                text = str(body["tls_fingerprint"]).strip()
                try:
                    fingerprint = api.normalize_fingerprint(text) if text else ""
                except ApiError:
                    raise ValueError("management_fingerprint_invalid") from None
                if fingerprint != cfg.tls_fingerprint:
                    changed.append("tls_fingerprint")
                    connection_changed = True
                cfg.tls_fingerprint = fingerprint
            if "disconnect_method" in body and body["disconnect_method"] is not None:
                if body["disconnect_method"] not in METHODS:
                    raise ValueError("management_method_invalid")
                if body["disconnect_method"] != cfg.disconnect_method:
                    changed.append("disconnect_method")
                cfg.disconnect_method = body["disconnect_method"]
            if "disconnect_port" in body:
                port = body["disconnect_port"]
                if port in (None, "", 0):
                    port = None
                elif not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                    raise ValueError("disconnect_port_invalid")
                if port != nas.disconnect_port:
                    changed.append("disconnect_port")
                nas.disconnect_port = port
            for flag, field in (("monitor_enabled", "monitor"), ("kick_enabled", "kick")):
                if flag in body and body[flag] is not None:
                    wanted = bool(body[flag])
                    if wanted and not getattr(cfg, flag):
                        turning_on.append(field)
                    if wanted != bool(getattr(cfg, flag)):
                        changed.append(flag)
                    setattr(cfg, flag, int(wanted))
            if not cfg.username or not cfg.secret_ref:
                if cfg.monitor_enabled or cfg.kick_enabled:
                    raise ValueError("management_credentials_required")
                cfg.enabled = 0
            else:
                cfg.enabled = 1
            if connection_changed:
                cfg.status, cfg.status_at, cfg.monitor_state, cfg.kick_state = "unknown", self.clock(), "", ""     # whatever was true of the old connection is not known of this one
                cfg.kick_verified_at = None
                with self._lock:
                    self._failures.pop(nas_id, None)
            if turning_on:
                self._require_working(db, nas, cfg, turning_on)
            cfg.updated_at, cfg.updated_by = self.clock(), str(getattr(actor, "username", ""))[:64]
            self.directory._audit(db, actor.id, "nas.management.configure", "nas", nas_id, {
                "name": nas.name, "changed": changed, "api_port": cfg.api_port, "username": cfg.username, "tls_mode": cfg.tls_mode, "pinned": bool(cfg.tls_fingerprint),
                "monitor": bool(cfg.monitor_enabled), "kick": bool(cfg.kick_enabled), "method": cfg.disconnect_method})
            db.commit()
            return self._view(cfg, nas)

    def _require_working(self, db, nas, cfg, features) -> None:
        """Turning monitoring or Kick on needs a connection that works now: the same non-destructive test as the button. Raises the reason as a code."""
        result = self._test_stored(nas, cfg)
        self._apply_result(cfg, result)
        status = result["status"]
        if status != "connected":
            raise ValueError("management_" + status)
        if "monitor" in features and result["monitoring"] != "available":
            raise ValueError("management_insufficient_permissions")
        if "kick" in features and result["kick"] == "unavailable":
            raise ValueError("management_kick_unavailable")

    def remove_credentials(self, actor, nas_id: str) -> dict:
        self._owner(actor)
        with self.sessions() as db:
            nas = db.get(Nas, nas_id)
            cfg = db.get(NasManagement, nas_id)
            if nas is None:
                raise ValueError("not_found")
            old_ref = cfg.secret_ref if cfg else None
            if cfg is not None:
                cfg.enabled = cfg.monitor_enabled = cfg.kick_enabled = 0
                cfg.secret_ref, cfg.username, cfg.tls_fingerprint = None, "", ""
                cfg.status, cfg.status_at, cfg.monitor_state, cfg.kick_state, cfg.kick_verified_at = "not_configured", self.clock(), "", "", None
                cfg.updated_at, cfg.updated_by = self.clock(), str(getattr(actor, "username", ""))[:64]
            self.directory._audit(db, actor.id, "nas.management.remove", "nas", nas_id, {"name": nas.name})
            db.commit()
            view = self._view(cfg, nas)
        self._forget(old_ref)
        with self._lock:
            self._failures.pop(nas_id, None)
            self._cache.pop(nas_id, None)
        if self.shared is not None:
            self.shared.drop("router-evidence:" + nas_id)
        return view

    def _forget(self, ref) -> None:
        if ref:
            try:
                self.directory.secrets.delete(ref)
            except Exception:                                              # an orphan sealed file is unreachable and harmless
                pass

    def forget_nas(self, nas_id: str) -> None:
        """A RAS is being deleted: its management row and sealed password go with it."""
        with self.sessions() as db:
            cfg = db.get(NasManagement, nas_id)
            ref = cfg.secret_ref if cfg else None
            if cfg is not None:
                db.delete(cfg)
                db.commit()
        self._forget(ref)

    # ------------------------------------------------------------------------------------------------------------------ test
    def _stored_connection(self, nas, cfg):
        if cfg is None or not cfg.username or not cfg.secret_ref:
            raise ValueError("management_credentials_required")
        host = self.host_check(nas.management_address)
        try:
            password = self.directory.secrets.get(cfg.secret_ref).decode()
            if not password:
                raise ValueError("empty_password")
        except (KeyError, OSError, ValueError):
            raise ValueError("management_credentials_required") from None
        return host, cfg.api_port or 8729, cfg.username, password, cfg.tls_mode, cfg.tls_fingerprint

    def _test_stored(self, nas, cfg) -> dict:
        host, port, user, password, mode, fingerprint = self._stored_connection(nas, cfg)
        return run_test(host, port, user, password, mode, fingerprint, timeout=self.timeout + 2, opener=self.opener, fetch=self.fetch)

    def _apply_result(self, cfg: NasManagement, result: dict) -> None:
        cfg.status, cfg.status_at = result["status"], self.clock()
        if result["status"] == "connected":
            cfg.last_ok_at = self.clock()
            cfg.routeros_version, cfg.identity = result["version"], result["identity"]
            cfg.monitor_state = result["monitoring"]
            cfg.kick_state = "verified" if (cfg.kick_verified_at and result["kick"] != "unavailable") else result["kick"]
        elif result["status"] == "insufficient_permissions":
            cfg.monitor_state, cfg.kick_state = "unavailable", "unavailable"

    def test(self, actor, params: dict) -> dict:
        """The Test API Connection button. Works on what the form holds (a RAS not saved yet has no id); a blank password with a RAS id uses the stored one."""
        self._owner(actor)
        nas_id = params.get("nas_id") or ""
        stored = nas = None
        if nas_id:
            with self.sessions() as db:
                nas = db.get(Nas, nas_id)
                if nas is None:
                    raise ValueError("not_found")
                stored = db.get(NasManagement, nas_id)
                db.expunge_all()
        host = self.host_check(params.get("host") or (nas.management_address if nas else ""))
        port = params.get("api_port", stored.api_port if stored else 8729)
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("management_port_invalid")
        password = params.get("password") or ""
        if not password and (stored is None or not stored.secret_ref):
            raise ValueError("management_credentials_required")             # nothing to log in with: say so before judging the other fields
        user = str(params.get("username") or (stored.username if stored else "")).strip()
        if not USERNAME.fullmatch(user):
            raise ValueError("management_username_invalid")
        if not password:
            try:
                password = self.directory.secrets.get(stored.secret_ref).decode()
            except Exception:
                raise ValueError("management_credentials_required") from None
        mode = params.get("tls_mode") or (stored.tls_mode if stored else "pin")
        if mode not in TLS_MODES:
            raise ValueError("management_tls_mode_invalid")
        fingerprint = str(params.get("tls_fingerprint") if params.get("tls_fingerprint") is not None else (stored.tls_fingerprint if stored else "")).strip()
        result = run_test(host, port, user, password, mode, fingerprint, timeout=self.timeout + 2, opener=self.opener, fetch=self.fetch)
        result["recorded"] = False
        if stored is not None and nas is not None and not params.get("password") and (host, port, user, mode, fingerprint.replace(":", "").lower()) == (
                self.host_check(nas.management_address), stored.api_port, stored.username, stored.tls_mode, stored.tls_fingerprint):
            with self.sessions() as db:
                cfg = db.get(NasManagement, nas_id)
                if cfg is not None:
                    self._apply_result(cfg, result)
                    if result["kick"] != "unavailable" and cfg.kick_state == "verified":
                        result["kick"] = "verified"
                    db.commit()
                    result["recorded"] = True
        return result

    def certificate(self, actor, host: str, port: int) -> dict:
        """The certificate a router presents, for the Owner to review and pin. No credential is sent."""
        self._owner(actor)
        host = self.host_check(host)
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("management_port_invalid")
        try:
            return (self.fetch or api.fetch_certificate)(host, port, self.timeout)
        except ApiError as error:
            raise ValueError("management_" + mt.STATUS_OF_CODE.get(str(error), "router_offline")) from None

    # ------------------------------------------------------------------------------------------------------------------ monitoring
    def poll_all(self) -> dict:
        """One pass over every router the Owner switched monitoring on for. Bounded concurrency, bounded timeouts, a failing router backs off and never delays or
        affects another."""
        with self.sessions() as db:
            ids = [row.nas_id for row in db.scalars(select(NasManagement).where(NasManagement.enabled == 1, NasManagement.monitor_enabled == 1)).all()]
        summary = {"routers": len(ids), "polled": 0, "ok": 0, "failed": 0, "skipped": 0, "annotated": 0}
        if not ids:
            return summary
        with ThreadPoolExecutor(max_workers=max(1, min(self.workers, len(ids)))) as pool:
            for outcome in pool.map(self._poll_safely, ids):
                summary[outcome["result"]] += 1
                summary["polled"] += 1 if outcome["result"] != "skipped" else 0
                summary["annotated"] += outcome.get("annotated", 0)
        return summary

    def _poll_safely(self, nas_id: str) -> dict:
        try:
            return self.poll_router(nas_id)
        except Exception:                                                   # one router's trouble, whatever it is, stays that router's
            self._note_failure(nas_id, "router_offline")
            return {"result": "failed"}

    def poll_router(self, nas_id: str) -> dict:
        with self._lock:
            failures = self._failures.get(nas_id)
            if nas_id in self._busy or (failures and self.monotonic() < failures[1]):
                return {"result": "skipped"}
            self._busy.add(nas_id)
        try:
            with self.sessions() as db:
                nas, cfg = db.get(Nas, nas_id), db.get(NasManagement, nas_id)
                if nas is None or cfg is None or not (cfg.enabled and cfg.monitor_enabled):
                    return {"result": "skipped"}
                try:
                    host, port, user, password, mode, fingerprint = self._stored_connection(nas, cfg)
                except ValueError:
                    self._record(db, cfg, "not_configured")
                    return {"result": "failed"}
                source = nas.radius_source_address
            try:
                router = Router.open(host, port, user, password, mode, fingerprint, timeout=self.timeout, retries=0, opener=self.opener)
                try:
                    rows = router.active_sessions()
                    peers = router.ipsec_peers()                                # IKEv2 is not in /ppp active; the router's established IPsec peers name it
                finally:
                    router.close()
            except ApiError as error:
                status = "insufficient_permissions" if getattr(error, "permission", False) else mt.STATUS_OF_CODE.get(str(error), "router_offline")
                self._note_failure(nas_id, status)
                return {"result": "failed"}
            items = [{"acct_session_id": row["session_id"], "username": row["name"], "service": row["service"], "address": row["address"], "caller_id": row["caller_id"]}
                     for row in rows if row["session_id"] and row["name"] and row["service"]]
            annotated = 0
            if items:
                answer = self.policy.annotate_protocol(source, items[:500])
                annotated = int(answer.get("annotated", 0)) if answer.get("ok") else 0
            if peers:
                answer = self.policy.annotate_ipsec(source, peers[:500])
                annotated += int(answer.get("annotated", 0)) if answer.get("ok") else 0
            with self._lock:
                self._failures.pop(nas_id, None)
                self._cache[nas_id] = {"at": self.clock(), "sessions": len(rows),
                                       "ids": {row["session_id"]: str(row["name"] or "").lower() for row in rows if row["session_id"]},
                                       "names": frozenset(str(row["name"]).lower() for row in rows if row["name"])}
                evidence = self._cache[nas_id]
            if self.shared is not None:
                self.shared.put("router-evidence:" + nas_id, json.dumps({"at": evidence["at"].isoformat(), "sessions": evidence["sessions"], "ids": evidence["ids"], "names": sorted(evidence["names"])}))
            publish_router_evidence(self.sessions, nas_id, evidence)        # the native RADIUS path's lease veto reads it from the database
            with self.sessions() as db:
                cfg = db.get(NasManagement, nas_id)
                if cfg is not None:
                    self._record(db, cfg, "connected", monitoring="available")
            return {"result": "ok", "annotated": annotated}
        finally:
            with self._lock:
                self._busy.discard(nas_id)

    def _note_failure(self, nas_id: str, status: str) -> None:
        with self._lock:
            count = (self._failures.get(nas_id) or (0, 0))[0] + 1
            self._failures[nas_id] = (count, self.monotonic() + min(BACKOFF_MAX, BACKOFF_FIRST * 2 ** (count - 1)))
        with self.sessions() as db:
            cfg = db.get(NasManagement, nas_id)
            if cfg is not None:
                self._record(db, cfg, status, monitoring="unavailable" if status == "insufficient_permissions" else None)

    def _record(self, db, cfg: NasManagement, status: str, monitoring: str | None = None) -> None:
        """Write the router's health only when it changed (or, for a healthy router, now and then): polling must not churn the database."""
        now = self.clock()
        changed = cfg.status != status or (monitoring is not None and cfg.monitor_state != monitoring)
        stale = status == "connected" and (cfg.last_ok_at is None or (now - aware(cfg.last_ok_at)).total_seconds() >= OK_WRITE_EVERY)
        if not (changed or stale):
            return
        cfg.status, cfg.status_at = status, now
        if monitoring is not None:
            cfg.monitor_state = monitoring
        if status == "connected":
            cfg.last_ok_at = now
        db.commit()

    # ------------------------------------------------------------------------------------------------------------------ disconnect
    @staticmethod
    def method_for(nas: Nas, cfg: NasManagement | None) -> tuple[str | None, str]:
        """(method, why-not). RADIUS Disconnect is the normal Kick ("auto" and "radius"): it needs the RAS's shared secret and nothing else. The router API is used only when
        the Owner explicitly chose it. There is no fallback from one to the other after an attempt."""
        if cfg is not None and cfg.disconnect_method == "api":
            ready = bool(cfg.enabled and cfg.kick_enabled and cfg.secret_ref)
            return ("api", "") if ready else (None, "disconnect_api_not_configured")
        return "radius", ""

    def disconnect(self, actor, session_id: str) -> dict:
        row = self.directory.session_for_disconnect(actor, session_id)          # permission, scope, and "the session is still there"
        with self.sessions() as db:
            nas = db.get(Nas, row.nas_id)
            cfg = db.get(NasManagement, row.nas_id)
            if nas is None:
                raise ValueError("disconnect_unavailable")
            method, why = self.method_for(nas, cfg)
            if method is None:
                raise ValueError(why)
            if method == "api":
                self._owner(actor)                                              # the router's management account is the Owner's alone
                connection = self._stored_connection(nas, cfg)
                nas_name = nas.name
            else:
                nas_name = nas.name
                secret_ref = nas.secret_ref
                host, port = nas.radius_source_address, nas.disconnect_port or DEFAULT_DISCONNECT_PORT
        if method == "radius":
            try:
                secret = load_router_secret(self.directory.secrets, secret_ref)
            except Conflict as exc:
                self._audit_disconnect(actor, row, {"method": "radius", "result": str(exc)})
                raise
            return self._disconnect_radius(actor, row, nas_name, secret, host, port)
        return self._kick_api(actor, row, nas_name, connection)

    def _disconnect_radius(self, actor, row, nas_name, secret, host, port) -> dict:
        """One authenticated Disconnect-Request to this RAS for this session. An ACK is not termination: the session waits in "closing" for the router's Accounting-Stop. A NAK or
        no answer changes nothing about the session (it stays online and can be tried again) and is reported as it was."""
        note = {"method": "radius", "nas": nas_name, "username": row.username, "port": port}
        try:
            reply = self.disconnect_sender(secret, row.username, row.acct_session_id, host, port)
        except (OSError, TimeoutError, ValueError) as exc:
            self._audit_disconnect(actor, row, {**note, "result": "no_answer"})
            raise ValueError("disconnect_failed") from exc
        code, cause = getattr(reply, "code", reply), getattr(reply, "error_cause", None)
        if code != 41:
            self._audit_disconnect(actor, row, {**note, "result": "nak", "error_cause": cause})
            return {"ok": False, "result": "nak", "method": "radius", "closed": False, "pending_stop": False, "error_cause": cause}
        self.policy.disconnect_result(row.id, "ack")
        self._audit_disconnect(actor, row, {**note, "result": "ack"})
        closed = self._wait_for_stop(row.id)
        return {"ok": True, "result": "ack", "method": "radius", "closed": closed, "pending_stop": not closed}

    def _audit_disconnect(self, actor, row, detail: dict) -> None:
        with self.sessions() as db:
            self.directory._audit(db, actor.id, "session.disconnect", "session", row.id, detail)
            db.commit()

    def _wait_for_stop(self, session_id: str) -> bool:
        """Give the router's Accounting-Stop a few seconds to arrive and close the session. True only when RADIUS accounting has actually closed it."""
        deadline = self.monotonic() + self.stop_wait
        while True:
            if self._session_state(session_id) == "closed":
                return True
            if self.monotonic() >= deadline:
                return False
            self.sleep(0.25)

    def _session_state(self, session_id: str) -> str:
        with self.sessions() as db:
            found = db.get(RadiusSession, session_id)
            return found.state if found else "closed"

    def _kick_api(self, actor, row, nas_name: str, connection) -> dict:
        host, port, user, password, mode, fingerprint = connection
        try:
            router = Router.open(host, port, user, password, mode, fingerprint, timeout=self.kick_timeout, retries=0, opener=self.opener)
        except ApiError as error:
            raise ValueError("management_" + mt.STATUS_OF_CODE.get(str(error), "router_offline")) from None
        item_id = ""
        try:
            try:
                listed = router.active_sessions()
                candidates = [entry for entry in listed if same_session_id(entry["session_id"], row.acct_session_id)]
                if not candidates:
                    if self._session_state(row.id) == "closed":                      # it ended on its own while the Owner was deciding
                        return {"ok": True, "result": "already_closed", "method": "api", "closed": True, "pending_stop": False}
                    raise ValueError("kick_not_found_on_router")
                if len(candidates) > 1:
                    raise ValueError("kick_ambiguous")
                target = candidates[0]
                if not self._consistent(target, row):
                    raise ValueError("kick_mismatch")
                again = router.session_by_id(target["id"])                           # never act on a router id read earlier without looking again
                if len(again) != 1 or not same_session_id(again[0]["session_id"], row.acct_session_id) or again[0]["name"] != row.username:
                    raise ValueError("kick_changed")
                item_id = target["id"]
                router.remove_session(item_id)
                gone = False
                deadline = self.monotonic() + 3.0
                while True:
                    left = router.session_by_id(item_id)
                    if not left or not same_session_id(left[0]["session_id"], row.acct_session_id):
                        gone = True
                        break
                    if self.monotonic() >= deadline:
                        break
                    self.sleep(0.25)
                if not gone:
                    raise ValueError("kick_not_terminated")
            except ApiError as error:
                if getattr(error, "permission", False):
                    raise ValueError("management_insufficient_permissions") from None
                raise ValueError("management_" + mt.STATUS_OF_CODE.get(str(error), "router_offline")) from None
        finally:
            router.close()
        # the router removed exactly this session. RADIUS stays the authority: the session waits in "closing" for the router's Accounting-Stop.
        self.policy.disconnect_result(row.id, "ack")
        with self.sessions() as db:
            cfg = db.get(NasManagement, row.nas_id)
            if cfg is not None:
                cfg.kick_state, cfg.kick_verified_at = "verified", self.clock()
            self.directory._audit(db, actor.id, "session.disconnect", "session", row.id, {
                "method": "api", "nas": nas_name, "username": row.username, "router_item": item_id, "result": "router_removed"})
            db.commit()
        closed = self._wait_for_stop(row.id)
        return {"ok": True, "result": "router_removed", "method": "api", "closed": closed, "pending_stop": not closed}

    @staticmethod
    def _consistent(target: dict, row) -> bool:
        """The username must agree, and the address and caller id too whenever both sides know them. Any disagreement means: not this session."""
        if target["name"] != row.username:
            return False
        if row.framed_ip and target["address"] and target["address"] != row.framed_ip:
            return False
        if row.calling_station_id and target["caller_id"] and target["caller_id"] != row.calling_station_id:
            return False
        return True
