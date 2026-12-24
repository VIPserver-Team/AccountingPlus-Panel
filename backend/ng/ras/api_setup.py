"""One-time secure API-SSL setup for a MikroTik, over SSH, with the same management username and password.

Why it exists: a router whose api-ssl has no certificate offers only anonymous ciphers, which AccountingPlus (TLS 1.2 or newer, certificate checked before any password
is sent) correctly refuses. This builds a small certificate chain ON the router (a CA of its own, and a server certificate for the management IP signed by that CA), binds the
server certificate to api-ssl, reads back the certificate the service really presents, pins it, and proves the API account works. It is explicitly Owner-authorised, never silent:

1. ``plan``   : learns the router's SSH identity (no credential used), shows it for the Owner's one-time confirmation, then READS the router (version, the api-ssl service, the
                certificates) and returns the exact changes it would make. It changes nothing.
2. ``apply``  : only with the Owner's confirmation of THAT plan (a hash of the router state it was made from; if the router changed, the Owner sees a new plan). Each step is
                checked by reading the router back. Any failure after a change rolls back only what this attempt created or changed.
3. ``rollback``: undoes only what a recorded setup changed (the binding it replaced and the certificates it created), for recovery or on request.

Why a CA (found on the first real run, RouterOS 6.49.23): signing the server certificate with no CA ended in ``failure: CA not found`` and nothing was bound. The sequence is
the one RouterOS 6 expects: create the CA, sign it, WAIT until it is a signed CA that holds a private key, create the server certificate (common name and subject alternative
name = the management IP), sign it WITH the CA (``ca=<the CA's real name>``), WAIT until it is genuinely signed, and only then bind it. Names are never assumed: after each
sign the certificate RouterOS really made is looked up (it may keep the template's name or get a suffix) and that real name is the one used from then on.

What it never does: touch PPP, RADIUS, routes, firewall, VPN servers, sessions, users, other services or any certificate that is not its own (``acctplus-api-ca``,
``acctplus-api-ssl``, with a numbered or underscore suffix); replace a certificate that is bound; skip TLS or SSH identity checks; or fall back to the plain API. The password is
never printed, logged, audited or put on a command line (see ng.ras.routeros_ssh).

RouterOS syntax note: only grammar shared by RouterOS 6 and 7 is used, every step is verified by reading state back, and the proof that matters is end to end (the TLS
handshake presents a certificate for the management IP, issued by the CA this attempt made, whose fingerprint the router also reports, and that fingerprint is then pinned).
"""

import hashlib
import hmac
import json
import re
import threading
import time
from datetime import datetime, timezone

from sqlalchemy import select

from ng.models import AuditEvent, Nas, NasManagement
from ng.ras import routeros_ssh as ssh
from ng.ras.mikrotik_api import run_test
from ng.timeutil import utcnow
from ng.wireguard import routeros_api as api

USERNAME = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
BEGIN, DONE, UNDONE = "ras.api_setup.begin", "ras.api_setup.done", "ras.api_setup.rolled_back"
TLS_PROBLEMS = {"tls_handshake_failed", "router_unreachable", "api_port_closed"}
FINGERPRINT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
SIGN_TIMEOUT = 120                                                   # a small router can take a while to make an RSA key


class SetupFailed(Exception):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(code)
        self.code, self.detail = code, detail


class Creds:
    def __init__(self, host, api_port, ssh_port, user, password):
        self.host, self.api_port, self.ssh_port, self.user, self.password = host, api_port, ssh_port, user, password


def _port(value, code):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ValueError(code)
    return value


def _truthy(value: str) -> bool:
    return str(value).strip().lower() in {"true", "yes"}


def _expired(text: str, now: datetime) -> bool:
    for pattern in ("%b/%d/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%b/%d/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(text.strip().lower().capitalize() if "/" in text else text.strip(), pattern).replace(tzinfo=timezone.utc) < now
        except ValueError:
            continue
    return False                                                    # an unreadable date is not proof of expiry


def _signed(row, now: datetime, *, ca: bool) -> bool:
    """Genuinely signed and usable: a fingerprint exists (a template has none until it is signed), it is not expired, and the router does not say the private key (or, for a
    CA, the authority flag) is missing. A flag this RouterOS does not report reads as unknown and is not held against the certificate; the end-to-end TLS check settles it."""
    if not row or not FINGERPRINT.fullmatch(row["fingerprint"]) or _expired(row["invalid_after"], now):
        return False
    if row.get("private_key", "") in {"false", "no"}:
        return False
    return not (ca and row.get("authority", "") in {"false", "no"})


class ApiSetup:
    def __init__(self, management, runner: ssh.SshRunner | None = None, *, sleep=time.sleep, polls: int = 30):
        self.m = management
        self.ssh = runner or ssh.SshRunner()
        self.sleep, self.polls = sleep, polls
        self._locks: dict[str, threading.Lock] = {}
        self._guard = threading.Lock()

    # ------------------------------------------------------------------------------------------------------------------ inputs
    def _lock(self, host: str) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(host, threading.Lock())

    def _creds(self, actor, params: dict) -> Creds:
        self.m._owner(actor)
        nas_id = params.get("nas_id") or ""
        nas = stored = None
        if nas_id:
            with self.m.sessions() as db:
                nas, stored = db.get(Nas, nas_id), db.get(NasManagement, nas_id)
                if nas is None:
                    raise ValueError("not_found")
                db.expunge_all()
        host = self.m.host_check(params.get("host") or (nas.management_address if nas else ""))
        api_port = _port(params.get("api_port", stored.api_port if stored else 8729), "management_port_invalid")
        ssh_port = _port(params.get("ssh_port", ssh.DEFAULT_PORT), "ssh_port_invalid")
        password = params.get("password") or ""
        if not password and (stored is None or not stored.secret_ref):
            raise ValueError("management_credentials_required")
        user = str(params.get("username") or (stored.username if stored else "")).strip()
        if not USERNAME.fullmatch(user):
            raise ValueError("management_username_invalid")
        if not password:
            try:
                password = self.m.directory.secrets.get(stored.secret_ref).decode()
            except Exception:
                raise ValueError("management_credentials_required") from None
        return Creds(host, api_port, ssh_port, user, password)

    # ------------------------------------------------------------------------------------------------------------------ the router
    def _read(self, c: Creds, key: ssh.HostKey, command: str, timeout=None) -> str:
        out = self.ssh.run(c.host, c.ssh_port, c.user, c.password, key, command, timeout)
        problem = ssh.router_error(out)
        if problem:
            raise ssh.SshError("router_command_failed", problem)
        return out

    def _do(self, c: Creds, key: ssh.HostKey, command: str, timeout=None) -> None:
        self._read(c, key, command, timeout)

    def _inspect(self, c: Creds, key: ssh.HostKey) -> dict:
        """One read-only login: version, identity, the api-ssl service and every certificate."""
        out = self.ssh.run(c.host, c.ssh_port, c.user, c.password, key, ssh.cmd_inspect())
        problem = ssh.router_error(out)
        if problem:
            if "no such item" in problem.lower() or "invalid internal item number" in problem.lower():
                raise SetupFailed("api_ssl_missing", problem)                 # the api-ssl entry is not there
            raise ssh.SshError("router_command_failed", problem)
        return ssh.parse_inspect(out)

    def _certificates(self, c: Creds, key: ssh.HostKey) -> list[dict]:
        return ssh.parse_certificates(self._read(c, key, ssh.cmd_certificates()))

    @staticmethod
    def _free(prefix: str, taken: set[str]) -> str | None:
        return next((n for n in [prefix] + [f"{prefix}-{k}" for k in range(2, 10)] if n not in taken), None)

    def _plan(self, c: Creds, key: ssh.HostKey, state: dict) -> tuple[dict, list]:
        now = utcnow()
        blockers, actions, commands = [], [], []
        service = state["service"]
        certs = {row["name"]: row for row in state["certificates"]}
        bound = service["certificate"] or "none"
        disabled = _truthy(service["disabled"])
        if str(service["port"]).strip() != str(c.api_port):
            blockers.append({"code": "api_ssl_port_differs", "detail": f'api-ssl listens on {service["port"]}, not {c.api_port}; enter that port'})
        if bound != "none":
            usable = _signed(certs.get(bound), now, ca=False)
            if not (usable and (ssh.OWNED_SERVER.fullmatch(bound) or disabled)):
                blockers.append({"code": "api_ssl_certificate_present", "detail": bound})        # it already has a certificate: setup never replaces what the Owner set
            # (this setup's own usable certificate already bound, or a usable one on a switched-off service: nothing to bind; the service may only need switching on)
        else:
            server = next((r for r in state["certificates"] if ssh.OWNED_SERVER.fullmatch(r["name"]) and _signed(r, now, ca=False)), None)
            if server:                                                  # a usable certificate from an earlier run: reuse it, never duplicate it
                actions.append({"kind": "bind_certificate", "from": bound, "to": server["name"], "reuse": True, "fingerprint": server["fingerprint"]})
                commands.append(ssh.cmd_bind(server["name"]))
            else:
                ca = next((r for r in state["certificates"] if ssh.OWNED_CA.fullmatch(r["name"]) and _signed(r, now, ca=True)), None)
                ca_name = ca["name"] if ca else self._free("acctplus-api-ca", set(certs))
                server_name = self._free("acctplus-api-ssl", set(certs))
                if ca_name is None or server_name is None:
                    blockers.append({"code": "no_free_certificate_name", "detail": ""})
                else:
                    if ca is None:
                        actions.append({"kind": "create_ca", "name": ca_name, "common_name": ca_name, "days_valid": ssh.DAYS_VALID_CA, "key_usage": ssh.KEY_USAGE_CA.split(",")})
                        actions.append({"kind": "sign_ca", "name": ca_name})
                        commands += [ssh.cmd_add_ca(ca_name), ssh.cmd_sign_ca(ca_name)]
                    actions.append({"kind": "create_certificate", "name": server_name, "common_name": c.host, "san": f"IP:{c.host}", "days_valid": ssh.DAYS_VALID,
                                    "key_usage": ssh.KEY_USAGE.split(",")})
                    actions.append({"kind": "sign_certificate", "name": server_name, "ca": ca_name, "ca_reuse": ca is not None})
                    actions.append({"kind": "bind_certificate", "from": bound, "to": server_name, "reuse": False})
                    commands += [ssh.cmd_add_certificate(server_name, c.host), ssh.cmd_sign_certificate(server_name, ca_name), ssh.cmd_bind(server_name)]
        if disabled and not blockers:
            actions.insert(0, {"kind": "enable_service"})
            commands.insert(0, ssh.cmd_enable(True))
        plan = {"host": c.host, "api_port": c.api_port, "ssh_port": c.ssh_port, "ssh_fingerprint": key.fingerprint, "ssh_legacy": key.legacy,
                "router": {"version": state["version"], "identity": state["identity"]},
                "service": {"certificate": bound, "disabled": disabled, "port": service["port"], "address": service["address"], "tls_version": service["tls-version"]},
                "other_certificates": sorted(certs)[:20], "actions": actions, "commands": commands}
        plan["hash"] = hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()
        return plan, blockers

    # ------------------------------------------------------------------------------------------------------------------ 1. plan (changes nothing)
    def plan(self, actor, params: dict) -> dict:
        c = self._creds(actor, params)
        with self._lock(c.host):
            try:
                key = self.ssh.probe_host_key(c.host, c.ssh_port)
            except ssh.SshError as error:
                return self._blocked(error)
            wanted = str(params.get("ssh_fingerprint") or "").strip()
            if not wanted:
                return {"step": "host_key", "host_key": key.public(), "ssh_port": c.ssh_port}
            if not hmac.compare_digest(wanted, key.fingerprint):
                return {"step": "blocked", "blocker": "ssh_host_key_changed", "detail": key.fingerprint}
            try:
                state = self._inspect(c, key)
            except ssh.SshError as error:
                return self._blocked(error)
            except SetupFailed as error:
                return {"step": "blocked", "blocker": error.code, "detail": error.detail}
            plan, blockers = self._plan(c, key, state)
            if blockers:
                return {"step": "blocked", "blocker": blockers[0]["code"], "detail": blockers[0]["detail"], "plan": plan}
            if not plan["actions"]:
                return {"step": "nothing_to_do", "plan": plan}
            return {"step": "plan", "plan": plan}

    @staticmethod
    def _blocked(error: ssh.SshError) -> dict:
        return {"step": "blocked", "blocker": error.args[0], "detail": error.detail}

    # ------------------------------------------------------------------------------------------------------------------ 2. apply (the Owner confirmed this plan)
    def apply(self, actor, params: dict) -> dict:
        c = self._creds(actor, params)
        wanted, plan_hash = str(params.get("ssh_fingerprint") or "").strip(), str(params.get("plan_hash") or "").strip()
        if params.get("confirm") is not True or not wanted or not plan_hash:
            raise ValueError("setup_not_confirmed")
        with self._lock(c.host):
            try:
                key = self.ssh.probe_host_key(c.host, c.ssh_port)
                if not hmac.compare_digest(wanted, key.fingerprint):
                    return {"step": "blocked", "blocker": "ssh_host_key_changed", "detail": key.fingerprint}
                state = self._inspect(c, key)
            except ssh.SshError as error:
                return self._blocked(error)
            except SetupFailed as error:
                return {"step": "blocked", "blocker": error.code, "detail": error.detail}
            plan, blockers = self._plan(c, key, state)
            if blockers:
                return {"step": "blocked", "blocker": blockers[0]["code"], "detail": blockers[0]["detail"]}
            if not hmac.compare_digest(plan["hash"], plan_hash):
                return {"step": "blocked", "blocker": "setup_plan_changed", "detail": "", "plan": plan}          # the router is not what the Owner confirmed
            if not plan["actions"]:
                return {"step": "nothing_to_do", "plan": plan}
            return self._execute(actor, c, key, state, plan)

    def _execute(self, actor, c: Creds, key: ssh.HostKey, state: dict, plan: dict) -> dict:
        acts = plan["actions"]
        kinds = {a["kind"] for a in acts}
        target = next((a["to"] for a in acts if a["kind"] == "bind_certificate"), "")
        # Everything of this setup's own that is already on the router. A rollback removes only what is NOT in this list, which is exactly what this attempt created.
        existing = sorted(row["name"] for row in state["certificates"] if ssh.OWNED_NAME.fullmatch(row["name"]))
        before = {row["name"] for row in state["certificates"]}
        record = {"host": c.host, "plan": plan["hash"], "certificate": target, "creating": [a["name"] for a in acts if a["kind"] in {"create_ca", "create_certificate"}],
                  "existing": existing, "previous_certificate": plan["service"]["certificate"], "previous_disabled": plan["service"]["disabled"],
                  "enabling": "enable_service" in kinds, "ssh_fingerprint": key.fingerprint}
        self._audit(actor, BEGIN, c.host, record)                      # the before-state is on record BEFORE the first change
        names = {"ca": next((a["ca"] for a in acts if a["kind"] == "sign_certificate" and a.get("ca_reuse")), ""), "server": "", "ca_cn": "", "fingerprint": ""}
        try:
            for action in acts:
                kind = action["kind"]
                if kind == "enable_service":
                    self._do(c, key, ssh.cmd_enable(True))
                    if _truthy(ssh.first_value(self._read(c, key, ssh.cmd_service("disabled")))):
                        raise SetupFailed("service_not_enabled")
                elif kind == "create_ca":
                    self._do(c, key, ssh.cmd_add_ca(action["name"]))
                elif kind == "sign_ca":
                    self._do(c, key, ssh.cmd_sign_ca(action["name"]), SIGN_TIMEOUT)
                    row = self._await_signed(c, key, cn=action["name"], expected=action["name"], before=before, ca=True)
                    names["ca"], names["ca_cn"] = row["name"], row["common_name"]
                elif kind == "create_certificate":
                    self._do(c, key, ssh.cmd_add_certificate(action["name"], c.host))
                elif kind == "sign_certificate":
                    self._do(c, key, ssh.cmd_sign_certificate(action["name"], names["ca"] or action["ca"]), SIGN_TIMEOUT)
                    row = self._await_signed(c, key, cn=c.host, expected=action["name"], before=before, ca=False)
                    names["server"], names["fingerprint"] = row["name"], row["fingerprint"]
                elif kind == "bind_certificate":
                    names["server"] = names["server"] or action["to"]
                    names["fingerprint"] = names["fingerprint"] or action.get("fingerprint", "")
                    self._do(c, key, ssh.cmd_bind(names["server"]))
                    if ssh.first_value(self._read(c, key, ssh.cmd_service("certificate"))) != names["server"]:
                        raise SetupFailed("binding_not_applied")
            if not names["ca_cn"] and names["ca"]:
                names["ca_cn"] = next((r["common_name"] for r in self._certificates(c, key) if r["name"] == names["ca"]), names["ca"])
            presented = self._presented(c)
            cross = self._cross_check(names["fingerprint"], presented)
            identity = self._identity(c, presented, names["ca_cn"], strict="create_certificate" in kinds)
            test = run_test(c.host, c.api_port, c.user, c.password, "pin", presented["fingerprint"], opener=self.m.opener, fetch=self.m.fetch)
            if test["status"] in {"certificate_failed", "tls_unavailable", "certificate_unpinned"}:
                raise SetupFailed("api_ssl_test_failed", test["status"])
        except Exception as error:                                      # whatever went wrong, this attempt's changes are undone; only the known failures are reported as such
            known = isinstance(error, (ssh.SshError, SetupFailed, api.ApiError))
            code = error.code if isinstance(error, SetupFailed) else (str(error) if known else "setup_internal_error")
            detail = getattr(error, "detail", "") if known else ""
            restored = self._undo(c, key, {**record, "server": names["server"], "ca": names["ca"]})
            self._audit(actor, UNDONE, c.host, {**record, "reason": code, "restored": restored})
            if not known:
                raise
            return {"step": "failed", "failure": code, "detail": detail, "rolled_back": True, "restored": restored}
        done = {**record, "ca": names["ca"], "server": names["server"], "api_fingerprint": presented["fingerprint"], "cross_checked": cross, "identity": identity, "status": test["status"]}
        self._audit(actor, DONE, c.host, done)
        return {"step": "done", "status": test["status"], "fingerprint": presented["fingerprint"], "fingerprint_display": api.display_fingerprint(presented["fingerprint"]),
                "cross_checked": cross, "identity": identity, "certificate": {"name": names["server"], "created": "create_certificate" in kinds, "ca": names["ca"],
                                                                                "ca_created": "create_ca" in kinds}, "actions": acts, "test": test}

    def _await_signed(self, c: Creds, key: ssh.HostKey, *, cn: str, expected: str, before: set[str], ca: bool) -> dict:
        """Wait until the router really holds the signed certificate and return ITS row, with the name RouterOS gave it. After a sign the template may keep its name or a signed
        copy may appear under another one, so the certificate is found by what it is (its common name; it did not exist when this attempt began; it is signed and has its
        private key) and never by an assumed name."""
        pattern = ssh.OWNED_CA if ca else ssh.OWNED_SERVER
        seen = []
        for attempt in range(self.polls):
            now = utcnow()
            rows = [r for r in self._certificates(c, key) if r["common_name"] == cn and (r["name"] == expected or r["name"] not in before)]
            ready = sorted((r for r in rows if _signed(r, now, ca=ca)), key=lambda r: r["name"] != expected)
            if ready:
                if not pattern.fullmatch(ready[0]["name"]):
                    raise SetupFailed("unexpected_certificate_name", ready[0]["name"])      # a name that is not this setup's own could not be referenced or removed safely
                return ready[0]
            seen = rows
            if attempt + 1 < self.polls:
                self.sleep(1)
        if any(FINGERPRINT.fullmatch(r["fingerprint"]) for r in seen):
            raise SetupFailed("ca_not_usable" if ca else "certificate_not_usable", "signed, but the router reports no private key" + (" or no authority flag" if ca else ""))
        raise SetupFailed("ca_not_ready" if ca else "certificate_not_ready")

    def _presented(self, c: Creds) -> dict:
        fetch = self.m.fetch or api.fetch_certificate
        last = "api_ssl_not_serving"
        for attempt in range(8):
            try:
                return fetch(c.host, c.api_port, self.m.timeout)
            except api.ApiError as error:
                last = str(error)
                if last not in TLS_PROBLEMS:
                    raise
                self.sleep(1.5)
        raise SetupFailed("api_ssl_not_serving", last)

    @staticmethod
    def _cross_check(router_fp: str, presented: dict) -> bool:
        """The certificate api-ssl presents must be the one the router says it holds. A router that reports no fingerprint cannot be cross-checked (reported as such)."""
        if not router_fp:
            return False
        shown = presented["fingerprint"] if len(router_fp) == 64 else presented.get("fingerprint_sha1", "")
        if not hmac.compare_digest(router_fp, shown):
            raise SetupFailed("certificate_mismatch")
        return True

    @staticmethod
    def _identity(c: Creds, presented: dict, ca_cn: str, *, strict: bool) -> dict:
        """The TLS identity the router really presents. It must be for the management IP (the subject alternative name; a certificate this attempt made must have one, an older
        one may rely on its common name), it must not be expired, and a certificate this attempt made must be issued by the CA this attempt used (not self-signed)."""
        san = [str(value) for value in presented.get("san") or []]
        subject, issuer = presented.get("subject") or "", presented.get("issuer") or ""
        if not (subject or san or issuer):
            raise SetupFailed("certificate_identity_unreadable")
        if (c.host not in san) if (san or strict) else (subject != c.host):
            raise SetupFailed("certificate_identity_mismatch", f"names {', '.join(san) or '-'}, subject {subject or '-'}")
        if presented.get("expired"):
            raise SetupFailed("certificate_expired")
        if strict and ca_cn and (issuer != ca_cn or presented.get("self_signed")):
            raise SetupFailed("certificate_issuer_mismatch", f"issuer {issuer or '-'}, expected {ca_cn}")
        return {"subject": subject, "san": san, "issuer": issuer, "self_signed": presented.get("self_signed"), "expires": presented.get("not_after") or ""}

    # ------------------------------------------------------------------------------------------------------------------ undo (only what an attempt created or changed)
    def _undo(self, c: Creds, key: ssh.HostKey, record: dict) -> dict:
        """Restore the binding THIS attempt replaced (only while api-ssl still points at a certificate this attempt created or chose), remove the certificates it created (only
        this setup's own names that did not exist when it began, only when nothing is bound to them: the server certificate first, then its CA), and switch the service off again
        if it was off. Everything else is left alone, and every change is read back."""
        out = {"binding": "unchanged", "certificate": "kept", "service": "unchanged", "errors": []}
        try:
            current = ssh.first_value(self._read(c, key, ssh.cmd_service("certificate")))
            rows = self._certificates(c, key)
            if "existing" in record:
                existing = set(record["existing"])
                mine = [r["name"] for r in rows if ssh.OWNED_NAME.fullmatch(r["name"]) and r["name"] not in existing]
            else:                                                       # a record from before the CA was part of the setup
                mine = [r["name"] for r in rows if record.get("creating") and r["name"] == record.get("certificate")]
            chosen = {name for name in (record.get("server"), record.get("certificate")) if name}
            if current != "none" and (current in mine or current in chosen):
                self._do(c, key, ssh.cmd_bind(record["previous_certificate"] or "none"))
                now = ssh.first_value(self._read(c, key, ssh.cmd_service("certificate")))
                out["binding"] = "restored" if now == (record["previous_certificate"] or "none") else "failed"
                current = now
            removable = [] if out["binding"] == "failed" else sorted((n for n in mine if n != current), key=lambda n: (0 if ssh.OWNED_SERVER.fullmatch(n) else 1, n))
            for name in removable:                                      # (nothing is removed while the service still uses what this attempt made: the chain stays whole)
                self._do(c, key, ssh.cmd_remove_certificate(name))
            if removable:
                left = {r["name"] for r in self._certificates(c, key)}
                out["certificate"] = "removed" if not (set(removable) & left) else "failed"
            if record.get("enabling") and record.get("previous_disabled"):
                self._do(c, key, ssh.cmd_enable(False))
                out["service"] = "disabled_again"
        except (ssh.SshError, SetupFailed) as error:
            out["errors"].append(str(error))
        return out

    # ------------------------------------------------------------------------------------------------------------------ 3. rollback (recovery, on request)
    def rollback(self, actor, params: dict) -> dict:
        c = self._creds(actor, params)
        wanted = str(params.get("ssh_fingerprint") or "").strip()
        if params.get("confirm") is not True or not wanted:
            raise ValueError("setup_not_confirmed")
        record = self._last_record(c.host)
        if record is None:
            return {"step": "nothing_to_do", "detail": "no_setup_recorded"}
        with self._lock(c.host):
            try:
                key = self.ssh.probe_host_key(c.host, c.ssh_port)
                if not hmac.compare_digest(wanted, key.fingerprint):
                    return {"step": "blocked", "blocker": "ssh_host_key_changed", "detail": key.fingerprint}
                restored = self._undo(c, key, record)
            except ssh.SshError as error:
                return self._blocked(error)
        self._audit(actor, UNDONE, c.host, {**record, "reason": "requested", "restored": restored})
        return {"step": "rolled_back", "restored": restored}

    def _last_record(self, host: str) -> dict | None:
        with self.m.sessions() as db:
            rows = db.scalars(select(AuditEvent).where(AuditEvent.target_type == "router", AuditEvent.target_id == host,
                                                       AuditEvent.action.in_([BEGIN, DONE, UNDONE])).order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())).all()
            for row in rows:
                if row.action == UNDONE:
                    return None                                          # the latest word is "already undone"
                try:
                    return json.loads(row.detail or "{}")
                except json.JSONDecodeError:
                    return None
        return None

    def _audit(self, actor, action: str, host: str, detail: dict) -> None:
        with self.m.sessions() as db:
            self.m.directory._audit(db, actor.id, action, "router", host, {**detail, "by": getattr(actor, "username", "")})
            db.commit()
