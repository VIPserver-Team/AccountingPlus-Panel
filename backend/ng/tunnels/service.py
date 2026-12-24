"""Tunnel servers, tunnels and their lifecycle. Everything that writes to a server is Owner-only and plan-first.

A server is registered without being contacted. It can be written to only after the Owner approves that exact server and
names the scope (the same gate WireGuard routers use), and never when the host is a registered router/NAS. Creating a tunnel records its ports and a token in
the secret store but touches no server; `preview` shows every step; `apply` runs them and proves real foreign egress before
the tunnel is READY.
"""
import json
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from sqlalchemy import func, select

from ng.domain.rbac import Denied, owner_like
from ng.domain.server_access import ensure_public_host
from ng.models import (
    AuditEvent, GroupEgress, RasEndpoint, RasInboundRoute, RasRoute, ServerDomain, ServerSetup, Tunnel, TunnelServer,
)
from ng import progress
from ng.ras import capabilities, sanaei_install
from ng.timeutil import utcnow
from ng.tunnels import diagnose as diagnostics
from ng.tunnels import engines as engine_registry
from ng.tunnels import firewall
from ng.tunnels import privilege
from ng.tunnels import frp_egress as frp
from ng.tunnels import ssh as sshlib

ROLES = ("source", "exit", "any")
BUSY_FOR = timedelta(minutes=15)             # a claimed apply/replace is presumed running this long, then presumed dead
HEALTH_FRESH = timedelta(minutes=5)            # a route may rely on a tunnel only if its traffic proof is this recent


PREFLIGHT = (
    ": pool-preflight; echo arch=$(uname -m); echo systemd=$(command -v systemctl >/dev/null && echo yes || echo no); "
    "echo curl=$(command -v curl >/dev/null && echo yes || echo no); echo python=$(command -v python3 >/dev/null && echo yes || echo no); "
    "echo sshd=$(command -v sshd >/dev/null && echo yes || echo no); echo ip=$(command -v ip >/dev/null && echo yes || echo no); "
    "echo disk_mb=$(df -Pm /opt 2>/dev/null | awk 'NR==2{print $4}'); "
    "echo github=$(curl -fsS -m 15 -o /dev/null -I https://github.com >/dev/null 2>&1 && echo yes || echo no); "
    "echo gre=$( (grep -qw ip_gre /proc/modules || modprobe -n ip_gre >/dev/null 2>&1) && echo yes || echo no); "
    "echo firewall=$( (ufw status 2>/dev/null | grep -qi '^Status: active' && echo ufw) || (iptables -S INPUT 2>/dev/null | head -1 | grep -q '^-P INPUT DROP' && echo iptables_drop) || echo none); "
    "echo ports=$(ss -H -ltnu 2>/dev/null | awk '{n=split($5,a,\":\"); print a[n]}' | sort -un | tr '\\n' ',')")
# what each engine needs from (source, exit): downloads from GitHub, python3 for the foreign SOCKS helper, kernel GRE, OpenSSH
NEEDS = {"frp_egress": {"github": "both"}, "backhaul": {"github": "both", "python": "exit"}, "chisel": {"github": "both"},
         "rathole": {"github": "both", "python": "exit"}, "gost": {"github": "both"},
         "gre": {"python": "exit", "gre": "both", "ip": "both"}, "reverse_tunnel": {"python": "exit", "sshd": "both"}}


class TunnelService:
    def __init__(self, sessions, secrets, directory, protected=None, runner_for=None, sleep=time.sleep, scanner=None):
        self.sessions = sessions
        self.secrets = secrets
        self.directory = directory
        self.protected = protected or (lambda host: "")
        self.runner_for = runner_for          # tests inject a fake: ssh_target -> run
        self.sleep = sleep
        self.scanner = scanner or sshlib.scan_host_key
        self.server_access = None             # delegated administration (ServerAccess), set by the app; without it only the Owner may operate servers

    # -- servers

    def list_servers(self, actor) -> list[dict]:
        self._gate(actor, "servers.read", read=True)
        with self.sessions() as db:
            seen = self.server_access.visible(actor, "server") if self.server_access is not None else None
            return [_server(row) for row in db.scalars(select(TunnelServer).order_by(TunnelServer.name)).all() if seen is None or row.id in seen]

    def register_server(self, actor, name: str, ssh_target: str | None = None, role: str = "any", note: str = "", *, host: str | None = None,
                        ssh_port: int = 22, ssh_user: str = "root", auth_kind: str | None = None, secret: str = "", host_fp: str = "",
                        location: str = "", authorize_routine: bool = False) -> dict:
        """Register a server. With a password or key the connection is tested first (against the host key the Owner confirmed) and
        the credential is stored only if the test passes. Without them it is the older kind that uses this host's own SSH setup."""
        self._gate(actor, "servers.create")
        if host is not None:
            self._external(actor, host)
        elif self.server_access is not None and not owner_like(actor):
            raise Denied("owner_only")                       # the older form logs in with THIS host's own SSH identity: the Owner's alone
        if self.server_access is not None and not owner_like(actor) and (auth_kind or "agent") not in ("password", "key"):
            raise Denied("owner_only")                       # "agent" is this host's own SSH identity too
        if host is None:                                       # the older form: user@host[:port], authenticated by this host's SSH setup
            host = self._host(ssh_target)
            ssh_user, ssh_port = (ssh_target.rsplit("@", 1)[0] if "@" in ssh_target else "root"), _port_of(ssh_target)
            auth_kind = auth_kind or "agent"
        auth_kind = auth_kind or "password"
        host = self._clean_host(host)
        self._check_connection_fields(ssh_port, ssh_user, auth_kind)
        if role not in ROLES or not 2 <= len(name or "") <= 64:
            raise ValueError("server_invalid")
        if self.protected(host):
            raise ValueError("target_protected")
        tested = None
        key_line = ""
        if auth_kind != "agent":
            if not secret:
                raise ValueError("credential_required")
            if auth_kind == "key":
                secret = sshlib.normalize_key(secret)
            tested = self._probe_with(host, int(ssh_port), ssh_user, auth_kind, secret, host_fp)
            if tested["status"] != "CONNECTED":
                raise ValueError("connection_" + tested["status"].lower())
            key_line = tested["host_key_line"]
        with self.sessions() as db:
            if db.scalar(select(TunnelServer.id).where(TunnelServer.host == host)):
                raise ValueError("host_registered")
            ref = self.secrets.put(secret.encode()) if secret else None
            row = TunnelServer(id=uuid.uuid4().hex, name=name, role=role, ssh_target=_target(ssh_user, host, int(ssh_port)), host=host,
                               note=note[:200], created_at=utcnow(), ssh_port=int(ssh_port), ssh_user=ssh_user, auth_kind=auth_kind,
                               credential_ref=ref, host_key=key_line, host_fp=host_fp if key_line else "", location=location[:64])
            if tested:
                row.last_test_at, row.last_test_ok, row.last_test_error, row.facts = utcnow(), 1, "", json.dumps(tested["facts"])
            if authorize_routine:
                if not owner_like(actor) or tested is None:
                    raise ValueError("authorize_requires_owner_and_tested_connection")          # the consent is the Owner's, given for a connection that was proven in this very step
                capabilities.grant(row, capabilities.ROUTINE, actor.username, "Routine management, authorised when the server was registered")
            db.add(row)
            self._audit(db, actor, "tunnel.server.register", row.id, {"name": name, "host": host, "role": role, "auth": auth_kind, "routine_authorised": bool(authorize_routine)})
            if self.server_access is not None:
                self.server_access.adopt(db, actor, "server", row.id)          # an ISP-limited administrator's new server belongs to their ISP
            db.commit()
            db.refresh(row)
            return _server(row)

    def probe(self, actor, *, host: str, ssh_port: int = 22, ssh_user: str = "root", auth_kind: str = "password", secret: str = "",
              host_fp: str = "") -> dict:
        """Test a connection before anything is saved. Step one (no fingerprint yet) only reads the server's host keys, so the
        credential is never offered to an unconfirmed key; step two, with the fingerprint the Owner confirmed, logs in."""
        self._gate(actor, "servers.create")
        self._external(actor, host)
        host = self._clean_host(host)
        self._check_connection_fields(ssh_port, ssh_user, auth_kind)
        if self.protected(host):
            raise ValueError("target_protected")
        if auth_kind == "key" and secret:
            secret = sshlib.normalize_key(secret)
        result = self._probe_with(host, int(ssh_port), ssh_user, auth_kind, secret, host_fp)
        result.pop("host_key_line", None)
        return result

    def test_server(self, actor, server_id: str) -> dict:
        """Run the connection test again on a saved server, with its stored credential and pinned key. Reads only."""
        self._gate(actor, "servers.operate", servers=[server_id])
        with self.sessions() as db:
            row = self._get(db, TunnelServer, server_id, "server_missing")
            if self.protected(row.host):
                raise ValueError("target_protected")
            run = self.make_runner(row, elevate=False)
            status, out = self._facts(run)
            row.last_test_at = utcnow()
            row.last_test_ok = int(status == "CONNECTED")
            row.last_test_error = "" if status == "CONNECTED" else status.lower()
            if status == "CONNECTED":
                row.facts = json.dumps(sshlib.parse_facts(out))
            self._audit(db, actor, "tunnel.server.test", row.id, {"name": row.name, "status": status})
            db.commit()
            db.refresh(row)
            return {"status": status, "facts": sshlib.parse_facts(out) if status == "CONNECTED" else {}, "server": _server(row)}

    def _probe_with(self, host, port, user, auth_kind, secret, host_fp) -> dict:
        if auth_kind == "agent":
            keys = []
            run = self.runner_for(_target(user, host, port)) if self.runner_for else sshlib.ServerRunner(host=host, port=port, user=user, auth_kind="agent")
            status, out = self._facts(run)
            return {"status": status, "fingerprints": [], "facts": sshlib.parse_facts(out) if status == "CONNECTED" else {}, "host_key_line": ""}
        keys = self.scanner(host, port)
        if not keys:
            return {"status": "UNREACHABLE", "fingerprints": [], "facts": {}, "host_key_line": ""}
        shown = [{"type": k["type"], "fp": k["fp"]} for k in keys]
        if not host_fp:
            return {"status": "HOST_KEY_REVIEW", "fingerprints": shown, "facts": {}, "host_key_line": ""}
        chosen = next((k for k in keys if k["fp"] == host_fp), None)
        if chosen is None:
            return {"status": "HOST_KEY_CHANGED", "fingerprints": shown, "facts": {}, "host_key_line": ""}
        line = sshlib.known_hosts_line(host, port, chosen)
        if not secret:
            return {"status": "CREDENTIAL_REQUIRED", "fingerprints": shown, "facts": {}, "host_key_line": line}
        probe_row = type("Probe", (), {"host": host, "ssh_port": port, "ssh_user": user, "auth_kind": auth_kind, "ssh_target": _target(user, host, port),
                                       "host_key": line, "credential_ref": None, "_secret": secret})()
        run = self.make_runner(probe_row, elevate=False)            # the test itself runs as the account it is testing: it is what discovers whether sudo works
        status, out = self._facts(run)
        return {"status": status, "fingerprints": shown, "facts": sshlib.parse_facts(out) if status == "CONNECTED" else {}, "host_key_line": line}

    def _facts(self, run) -> tuple[str, str]:
        """(status word, output) of the facts command. A runner built by ServerRunner keeps stderr to classify; a fake gives status only."""
        raw = getattr(run, "raw", None)
        if raw is not None:
            code, out, err = raw(sshlib.FACTS_COMMAND, 30)
            return sshlib.classify(code, err), out
        code, out = run(sshlib.FACTS_COMMAND, 30)
        return sshlib.classify(code, out if code else ""), out

    def make_runner(self, server, elevate: bool = True):
        """The runner for one server: the injected one in tests, otherwise ssh with its stored credential and pinned host key."""
        if self.runner_for is not None:
            run = self.runner_for(server.ssh_target)
        else:
            secret = getattr(server, "_secret", "")
            if not secret and getattr(server, "credential_ref", None):
                secret = self.secrets.get(server.credential_ref).decode()
            run = sshlib.ServerRunner(host=server.host, port=server.ssh_port, user=server.ssh_user, auth_kind=server.auth_kind,
                                      secret=secret, host_key=server.host_key)
        # A non-root SSH user runs every operation through an explicitly validated, non-interactive sudo (ng.tunnels.privilege); root is used as before.
        return privilege.elevated(run) if elevate and privilege.needs_elevation(getattr(server, "ssh_user", "root")) else run

    def update_server(self, actor, server_id: str, *, name=None, ssh_target=None, role=None, note=None, location=None, ssh_port=None,
                      ssh_user=None, auth_kind=None, secret=None, host_fp=None, host=None) -> dict:
        """Name, role, note and location change freely. Anything that changes how the server is reached (address, port, user,
        credential, host key) ends the write approval and, for a server a tunnel uses, is refused: replace the tunnel's end instead."""
        self._gate(actor, "servers.edit", servers=[server_id])
        with self.sessions() as db:
            row = self._get(db, TunnelServer, server_id, "server_missing")
            reach = any(v is not None for v in (ssh_target, ssh_port, ssh_user, auth_kind, secret, host_fp, host))
            if reach:
                if ssh_target is not None and host is None:
                    host = self._host(ssh_target)
                    ssh_user = ssh_target.rsplit("@", 1)[0] if "@" in ssh_target else row.ssh_user
                    ssh_port = _port_of(ssh_target)
                new_host = self._clean_host(host) if host is not None else row.host
                new_port = int(ssh_port if ssh_port is not None else row.ssh_port)
                # Changing WHO logs in or HOW (a different SSH user such as a sudo account instead of root, a new key or password) on the same machine at the same pinned host key
                # does not disturb the tunnels that run on it. Moving to another address or port does: replace the tunnel's end instead.
                if (new_host, new_port) != (row.host, row.ssh_port) and self._tunnels_on(db, row.id):
                    raise ValueError("server_in_use")
                new_user = ssh_user if ssh_user is not None else row.ssh_user
                new_kind = auth_kind if auth_kind is not None else row.auth_kind
                if not owner_like(actor) and new_kind == "agent":
                    raise Denied("owner_only")                   # this host's own SSH identity is never lent to a delegated administrator
                self._external(actor, new_host)
                self._check_connection_fields(new_port, new_user, new_kind)
                if self.protected(new_host):
                    raise ValueError("target_protected")
                if db.scalar(select(TunnelServer.id).where(TunnelServer.host == new_host, TunnelServer.id != row.id)):
                    raise ValueError("host_registered")
                key_line, fp, ref, facts = row.host_key, row.host_fp, row.credential_ref, row.facts
                if new_kind != "agent":
                    new_secret = secret if secret else (self.secrets.get(row.credential_ref).decode() if row.credential_ref else "")
                    if not new_secret:
                        raise ValueError("credential_required")
                    if new_kind == "key":
                        new_secret = sshlib.normalize_key(new_secret)
                    machine_changed = (new_host, new_port) != (row.host, row.ssh_port)
                    pin = host_fp or (None if machine_changed or not row.host_fp else row.host_fp)
                    tested = self._probe_with(new_host, new_port, new_user, new_kind, new_secret, pin or "")
                    if tested["status"] != "CONNECTED":
                        raise ValueError("connection_" + tested["status"].lower())
                    key_line, fp, facts = tested["host_key_line"], pin, json.dumps(tested["facts"])
                    if secret or row.credential_ref is None:
                        if row.credential_ref:
                            self.secrets.delete(row.credential_ref)
                        ref = self.secrets.put(new_secret.encode())
                moved = (new_host, new_port) != (row.host, row.ssh_port) or bool(row.host_key and key_line != row.host_key)
                row.host, row.ssh_port, row.ssh_user, row.auth_kind = new_host, new_port, new_user, new_kind
                row.ssh_target = _target(new_user, new_host, new_port)
                row.host_key, row.host_fp, row.credential_ref, row.facts = key_line, fp or "", ref, facts
                row.last_test_at, row.last_test_ok, row.last_test_error = utcnow(), 1, ""
                # A different machine (address, port or pinned host key) does not inherit the earlier approval. The same machine reached by another user or credential keeps it: the Owner
                # approved THIS server, and the pinned host key is what proves it is the same one.
                if moved:
                    row.write_approved_at, row.write_approved_by, row.write_scope, row.capabilities = None, "", "", ""
            if name is not None:
                if not 2 <= len(name) <= 64:
                    raise ValueError("server_invalid")
                row.name = name
            if role is not None:
                if role not in ROLES:
                    raise ValueError("server_invalid")
                row.role = role
            if note is not None:
                row.note = note[:200]
            if location is not None:
                row.location = location[:64]
            self._audit(db, actor, "tunnel.server.update", row.id, {"name": row.name, "reach_changed": reach})
            db.commit()
            db.refresh(row)
            return _server(row)

    def remove_server(self, actor, server_id: str) -> dict:
        self._gate(actor, "servers.delete", servers=[server_id])
        with self.sessions() as db:
            row = self._get(db, TunnelServer, server_id, "server_missing")
            if self._tunnels_on(db, row.id):
                raise ValueError("server_in_use")
            if db.scalar(select(func.count()).select_from(RasEndpoint).where(RasEndpoint.ssh_server_id == row.id)):
                raise ValueError("server_in_use")                       # a Sanaei panel is reached through it
            if row.credential_ref:
                self.secrets.delete(row.credential_ref)
            db.delete(row)
            if self.server_access is not None:
                self.server_access.forget(db, "server", server_id)
            self._audit(db, actor, "tunnel.server.remove", server_id, {"name": row.name})
            db.commit()
        return {"ok": True}

    def approve_writes(self, actor, server_id: str, scope: str, confirm_name: str) -> dict:
        self._owner(actor)
        scope = (scope or "").strip()
        if not 8 <= len(scope) <= 200:
            raise ValueError("scope_required")
        with self.sessions() as db:
            row = self._get(db, TunnelServer, server_id, "server_missing")
            if confirm_name != row.name:
                raise ValueError("confirmation_mismatch")
            if self.protected(row.host):
                raise ValueError("target_protected")
            capabilities.grant(row, capabilities.ROUTINE, actor.username, scope)
            self._audit(db, actor, "tunnel.server.approve_writes", row.id, {"name": row.name, "scope": scope})
            db.commit()
            db.refresh(row)
            return _server(row)

    def get_capabilities(self, actor, server_id: str) -> dict:
        self._gate(actor, "servers.read", servers=[server_id], read=True)
        with self.sessions() as db:
            row = self._get(db, TunnelServer, server_id, "server_missing")
            return {**capabilities.view(row), "privilege": json.loads(row.facts or "{}").get("elevation", "unknown") if row.facts else "unknown"}

    def set_capabilities(self, actor, server_id: str, wanted: list) -> dict:
        """The Owner narrows or widens the routine capabilities of ONE server. An empty list is the same as revoking. Nothing outside the routine set can be granted here."""
        self._owner(actor)
        unknown = [c for c in wanted if c not in capabilities.ROUTINE]
        if unknown:
            raise ValueError("capability_unknown")
        with self.sessions() as db:
            row = self._get(db, TunnelServer, server_id, "server_missing")
            if self.protected(row.host):
                raise ValueError("target_protected")
            if wanted:
                capabilities.grant(row, wanted, actor.username)
            else:
                capabilities.revoke_all(row)
            self._audit(db, actor, "tunnel.server.capabilities", row.id, {"name": row.name, "granted": sorted(set(wanted))})
            db.commit()
            return capabilities.view(row)

    def revoke_writes(self, actor, server_id: str) -> dict:
        self._owner(actor)
        with self.sessions() as db:
            row = self._get(db, TunnelServer, server_id, "server_missing")
            capabilities.revoke_all(row)
            self._audit(db, actor, "tunnel.server.revoke_writes", row.id, {"name": row.name})
            db.commit()
            db.refresh(row)
            return _server(row)

    # -- tunnels

    def list_tunnels(self, actor) -> list[dict]:
        self._gate(actor, "servers.read", read=True)
        with self.sessions() as db:
            seen = self.server_access.visible(actor, "server") if self.server_access is not None else None
            return [self._view(db, row) for row in db.scalars(select(Tunnel).order_by(Tunnel.name)).all()
                    if seen is None or (row.source_id in seen and row.exit_id in seen)]

    def get_tunnel(self, actor, tunnel_id: str) -> dict:
        self._gate(actor, "servers.read", tunnels=[tunnel_id], read=True)
        with self.sessions() as db:
            return self._view(db, self._get(db, Tunnel, tunnel_id, "tunnel_missing"))

    def create_tunnel(self, actor, name: str, source_id: str, exit_id: str, engine: str = "frp_egress", distance: int = 100,
                      ping_check: bool = True) -> dict:
        """Record the tunnel, its ports and its token. No server is contacted."""
        self._gate(actor, "servers.edit", servers=[source_id, exit_id])
        if not 2 <= len(name or "") <= 64:
            raise ValueError("tunnel_invalid")
        engine_registry.get(engine)
        if type(distance) is not int or not 1 <= distance <= 1000:
            raise ValueError("invalid_distance")
        with self.sessions() as db:
            source, exit_ = self._get(db, TunnelServer, source_id, "server_missing"), self._get(db, TunnelServer, exit_id, "server_missing")
            if source.id == exit_.id or source.host == exit_.host:
                raise ValueError("egress_requires_separate_hosts")
            if source.role == "exit" or exit_.role == "source":
                raise ValueError("server_role_mismatch")
            if db.scalar(select(Tunnel.id).where(Tunnel.name == name)):
                raise ValueError("tunnel_name_taken")
            ident = uuid.uuid4().hex
            control, proxy = frp.allocate(ident, self._occupied(db, {source.id, exit_.id}))
            ref = self.secrets.put(frp.new_token().encode())
            row = Tunnel(id=ident, name=name, engine=engine, source_id=source.id, exit_id=exit_.id, control_port=control,
                         proxy_port=proxy, token_ref=ref, state="planned", distance=distance, ping_check=int(bool(ping_check)),
                         created_at=utcnow(), updated_at=utcnow())
            db.add(row)
            self._audit(db, actor, "tunnel.create", ident, {"name": name, "source": source.name, "exit": exit_.name, "engine": engine})
            db.commit()
            db.refresh(row)
            return self._view(db, row)

    def set_preference(self, actor, tunnel_id: str, distance: int | None = None, ping_check: bool | None = None, check_interval: int | None = None,
                       fail_threshold: int | None = None, recover_threshold: int | None = None) -> dict:
        """Distance orders the tunnels of one server (1 is preferred); a tunnel with Ping Check off is kept out of automatic selection. The check policy is how often
        the real path is checked, how many failed checks in a row take it out of service and how many good ones bring it back."""
        self._gate(actor, "servers.edit", tunnels=[tunnel_id])
        if distance is not None and (type(distance) is not int or not 1 <= distance <= 1000):
            raise ValueError("invalid_distance")
        for value, low, high, error in ((check_interval, 10, 3600, "invalid_check_interval"), (fail_threshold, 1, 20, "invalid_fail_threshold"),
                                        (recover_threshold, 1, 100, "invalid_recover_threshold")):
            if value is not None and (type(value) is not int or not low <= value <= high):
                raise ValueError(error)
        with self.sessions() as db:
            row = self._get(db, Tunnel, tunnel_id, "tunnel_missing")
            if row.state == "removed":
                raise ValueError("tunnel_missing")
            if distance is not None:
                row.distance = distance
                db.flush()
                self.resort_followers(db, row.source_id, row.exit_id)
            if ping_check is not None:
                row.ping_check = int(bool(ping_check))
            if check_interval is not None:
                row.check_interval = check_interval
            if fail_threshold is not None:
                row.fail_threshold = fail_threshold
            if recover_threshold is not None:
                row.recover_threshold = recover_threshold
            self._audit(db, actor, "tunnel.preference", row.id, {"name": row.name, "distance": row.distance, "ping_check": bool(row.ping_check),
                                                                  "check_interval": row.check_interval, "fail_threshold": row.fail_threshold,
                                                                  "recover_threshold": row.recover_threshold})
            db.commit()
            db.refresh(row)
            return self._view(db, row)

    def resort_followers(self, db, source_id: str, exit_id: str) -> None:
        """What follows a pair's Distance order (a One-Click panel's inbound routes and default outbound) lists its tunnels in that order: after a Distance changes the list is
        sorted again, by Distance then name, among the tunnels of this pair only. A group's own list (the Owner's chosen order) is never touched; nothing is restarted."""
        pair = {r.id: (r.distance, r.name) for r in db.scalars(select(Tunnel).where(Tunnel.source_id == source_id, Tunnel.exit_id == exit_id, Tunnel.state != "removed")).all()}
        if not pair:
            return

        def sorted_list(raw: str) -> str | None:
            ids = json.loads(raw or "[]")
            slots = [n for n, ident in enumerate(ids) if ident in pair]
            if len(slots) < 2:
                return None
            ordered = sorted((ids[n] for n in slots), key=lambda ident: pair[ident])             # this pair's tunnels trade places among their own slots; other tunnels keep theirs
            result = list(ids)
            for n, ident in zip(slots, ordered):
                result[n] = ident
            return json.dumps(result) if result != ids else None

        for route in db.scalars(select(RasInboundRoute).where(RasInboundRoute.candidates != "", RasInboundRoute.managed_by == "oneclick")).all():
            new = sorted_list(route.candidates)
            if new is not None:
                route.candidates = new
        for endpoint in db.scalars(select(RasEndpoint).where(RasEndpoint.route_candidates != "")).all():
            new = sorted_list(endpoint.route_candidates)
            if new is not None:
                endpoint.route_candidates = new

    def pool_plan(self, actor, source_id: str, exit_id: str, engines: list) -> list[dict]:
        """Validate a request to run several engines between one server pair, and every gate that could stop it. Contacts nothing."""
        self._owner(actor)
        if not engines or len(engines) > len(engine_registry.REGISTRY):
            raise ValueError("engines_required")
        items, seen = [], set()
        for entry in engines:
            engine = str((entry or {}).get("engine") or "")
            engine_registry.get(engine)
            if engine in seen:
                raise ValueError("engine_duplicate")
            seen.add(engine)
            distance = (entry or {}).get("distance", 100)
            if type(distance) is not int or not 1 <= distance <= 1000:
                raise ValueError("invalid_distance")
            items.append({"engine": engine, "distance": distance, "ping_check": bool((entry or {}).get("ping_check", True))})
        with self.sessions() as db:
            source, exit_ = self._get(db, TunnelServer, source_id, "server_missing"), self._get(db, TunnelServer, exit_id, "server_missing")
            if source.id == exit_.id or source.host == exit_.host:
                raise ValueError("egress_requires_separate_hosts")
            if source.role == "exit" or exit_.role == "source":
                raise ValueError("server_role_mismatch")
            self._require_gates(source, exit_)
        return items

    def pool_preflight(self, actor, source_id: str, exit_id: str, engines: list) -> dict:
        """What stands in the way of installing these engines on this pair: each server's architecture, disk, GitHub reachability, listening
        ports and the extras an engine needs (python3, kernel GRE, OpenSSH). Reads only; nothing is written to either server."""
        self._owner(actor)
        items = self.pool_plan(actor, source_id, exit_id, engines)
        with self.sessions() as db:
            source, exit_ = db.get(TunnelServer, source_id), db.get(TunnelServer, exit_id)
            runs = {"source": self._run(source), "exit": self._run(exit_)}
            taken = self._occupied(db, {source.id, exit_.id})
        facts = {}
        for side, run in runs.items():
            status, out = run(PREFLIGHT, 60)
            parsed = dict(line.split("=", 1) for line in (out or "").splitlines() if "=" in line and not line.startswith(":"))
            facts[side] = {"reachable": status == 0 and "arch" in parsed, **parsed}
            ports = {int(p) for p in parsed.get("ports", "").split(",") if p.strip().isdigit()}
            facts[side]["listening"] = sorted(ports)
            facts[side]["in_tunnel_range"] = sorted(p for p in ports if frp.CONTROL_BASE <= p < frp.CONTROL_BASE + frp.PORT_SPAN or frp.PROXY_BASE <= p < frp.PROXY_BASE + frp.PORT_SPAN)
        report = []
        for item in items:
            blocking, warnings = [], []
            for side in ("source", "exit"):
                f = facts[side]
                if not f["reachable"]:
                    blocking.append(f"{side}_unreachable")
                    continue
                if f.get("arch") != "x86_64":
                    blocking.append(f"{side}_not_x86_64")
                if f.get("systemd") != "yes":
                    blocking.append(f"{side}_no_systemd")
                if f.get("curl") != "yes":
                    blocking.append(f"{side}_no_curl")
                if f.get("disk_mb", "").isdigit() and int(f["disk_mb"]) < 300:
                    blocking.append(f"{side}_low_disk")
                for need, where in NEEDS.get(item["engine"], {}).items():
                    if where in ("both", side) and f.get(need) != "yes":
                        (warnings if need == "github" else blocking).append(f"{side}_missing_{need}")
            if facts["source"].get("firewall", "none") not in {"none", ""}:                       # the exit must reach the control port; no firewall rule is changed for the Owner
                warnings.append("source_firewall_active:" + facts["source"]["firewall"])
            report.append({"engine": item["engine"], "ok": not blocking, "blocking": blocking, "warnings": warnings})
        return {"hosts": facts, "engines": report, "ports_claimed_by_tunnels": sorted(taken), "writes_done": False}

    def pool_install(self, actor, source_id: str, exit_id: str, engines: list) -> dict:
        """One operation for a server pair: a tunnel for each chosen engine, each installed and proven on its own (ports allocated apart
        from every other tunnel on these hosts). A tunnel that already exists is checked, not reinstalled. One engine failing leaves
        the others as they are; the result says, per engine, what happened."""
        items = self.pool_plan(actor, source_id, exit_id, engines)
        results = []
        for item in items:
            engine = item["engine"]
            progress.note(engine, "running", "installing and proving foreign egress")
            entry = {"engine": engine, "distance": item["distance"], "ping_check": item["ping_check"], "ok": False, "reason": "",
                     "tunnel_id": "", "name": "", "state": "", "observed_exit_ip": ""}
            try:
                with self.sessions() as db:
                    existing = db.scalar(select(Tunnel).where(Tunnel.source_id == source_id, Tunnel.exit_id == exit_id, Tunnel.engine == engine,
                                                              Tunnel.state != "removed"))
                    if existing is None:
                        source, exit_ = db.get(TunnelServer, source_id), db.get(TunnelServer, exit_id)
                        base, name, n = f"{source.name}-{exit_.name}-{engine}"[:60], None, 1
                        name = base
                        while db.scalar(select(Tunnel.id).where(Tunnel.name == name)):
                            n += 1
                            name = f"{base}-{n}"
                        existing_id, existing_state = None, ""
                    else:
                        name, existing_id, existing_state = existing.name, existing.id, existing.state
                if existing_id is None:
                    made = self.create_tunnel(actor, name, source_id, exit_id, engine, item["distance"], item["ping_check"])
                    existing_id, existing_state = made["id"], "planned"
                else:
                    self.set_preference(actor, existing_id, item["distance"], item["ping_check"])
                if existing_state in {"ready", "stopped"}:
                    done = self.health(actor, existing_id)
                else:
                    done = self.apply(actor, existing_id, name)
                tunnel = done.get("tunnel") or self.get_tunnel(actor, existing_id)
                entry.update(ok=bool(done.get("ok")), reason=str(done.get("reason") or ""), tunnel_id=existing_id, name=name,
                             state=tunnel["state"], observed_exit_ip=tunnel["observed_exit_ip"])
            except ValueError as exc:
                entry["reason"] = str(exc)[:120]
            progress.note(engine, "ok" if entry["ok"] else "failed", entry["reason"] or entry["observed_exit_ip"])
            results.append(entry)
        return {"ok": all(r["ok"] for r in results), "reason": "" if all(r["ok"] for r in results) else "some_engines_failed", "results": results}

    def preview(self, actor, tunnel_id: str) -> dict:
        """The exact steps and every gate that would stop them. Contacts nothing."""
        self._gate(actor, "servers.read", tunnels=[tunnel_id], read=True)
        with self.sessions() as db:
            row = self._get(db, Tunnel, tunnel_id, "tunnel_missing")
            source, exit_ = db.get(TunnelServer, row.source_id), db.get(TunnelServer, row.exit_id)
            spec = self._spec(row, source, exit_, secret=False)
            return {"tunnel": self._view(db, row), "steps": engine_registry.get(row.engine).plan(spec), "writes_done": False, "gates": self._gates(source, exit_)}

    def apply(self, actor, tunnel_id: str, confirm_name: str) -> dict:
        """Install both ends, then prove real foreign egress. READY only on that proof; a failed first install is rolled back."""
        self._owner(actor)
        with self.sessions() as db:
            row = self._get(db, Tunnel, tunnel_id, "tunnel_missing")
            if confirm_name != row.name:
                raise ValueError("confirmation_mismatch")
            source, exit_ = db.get(TunnelServer, row.source_id), db.get(TunnelServer, row.exit_id)
            self._require_gates(source, exit_)
            self._claim(db, row, {"planned", "failed", "degraded"})
            try:
                spec = self._spec(row, source, exit_)
                runs = (self._run(source), self._run(exit_))
                engine = engine_registry.get(row.engine)
                blocked = self._firewall_for(row, source, exit_, runs)             # only the allow rules this tunnel needs, read back, before anything is installed
                if blocked:
                    outcome = None
                    row.state, row.last_error = "failed", blocked[:200]
                    result = {"ok": False, "reason": blocked, "rolled_back": [], "rollback_failed": [], "live_qualified": False}
                else:
                    outcome = engine.install(runs[0], runs[1], spec, fresh=row.revision == 0)
                    result = {"ok": outcome.ok, "reason": outcome.reason, "rolled_back": outcome.rolled_back,
                              "rollback_failed": outcome.rollback_failed, "live_qualified": False}
                    if not outcome.ok:
                        row.state, row.last_error = "failed", outcome.reason[:200]
                    else:
                        verdict = engine.health(runs[0], runs[1], spec, sleep=self.sleep)
                        self._record_health(row, verdict)
                        result.update(ok=verdict.ok, reason=verdict.reason, checks=verdict.checks)
            except Exception:
                row.state, row.last_error = "failed", "unexpected_error"
                db.commit()
                raise
            row.revision, row.updated_at = row.revision + 1, utcnow()
            self._audit(db, actor, "tunnel.apply", row.id, {"name": row.name, "ok": result["ok"], "reason": result["reason"]})
            db.commit()
            db.refresh(row)
            result["tunnel"] = self._view(db, row)
            return result

    def health(self, actor, tunnel_id: str) -> dict:
        def work(db, row, source, exit_, spec, runs):
            verdict = engine_registry.get(row.engine).health(runs[0], runs[1], spec, sleep=self.sleep)
            self._record_health(row, verdict)
            return {"ok": verdict.ok, "reason": verdict.reason, "checks": verdict.checks}
        return self._operate(actor, tunnel_id, "health", work, {"ready", "degraded", "stopped"})

    def check_path(self, actor, tunnel_id: str, *, force: bool = False) -> dict:
        """One light check of this tunnel's real path, counted the way a router counts check-gateway pings. A path in service goes out after `fail_threshold` failed
        checks in a row and, once out, comes back only after `recover_threshold` good ones in a row confirmed by the full proof; one blip changes nothing. Nothing is
        written to a server. Skipped while the tunnel's own interval has not passed (unless forced)."""
        self._gate(actor, "servers.operate", tunnels=[tunnel_id])
        with self.sessions() as db:
            row = self._get(db, Tunnel, tunnel_id, "tunnel_missing")
            if row.state not in {"ready", "degraded"}:
                return {"checked": False, "reason": "tunnel_not_in_service", "state": row.state}
            now = utcnow()
            if not force and row.probed_at is not None and (now - _aware(row.probed_at)).total_seconds() < row.check_interval:
                return {"checked": False, "reason": "not_due", "state": row.state}
            source, exit_ = db.get(TunnelServer, row.source_id), db.get(TunnelServer, row.exit_id)
            self._require_gates(source, exit_)
            spec = self._spec(row, source, exit_)
            engine = engine_registry.get(row.engine)
            try:
                verdict = engine.probe(self._run(source), self._run(exit_), spec, row.observed_ip)
            except (OSError, ValueError) as exc:                      # a server that cannot even be asked cannot prove the path
                verdict = frp.Health(False, "probe_unavailable:" + type(exc).__name__, {})
            row.probed_at = now
            before = row.state
            if verdict.ok:
                row.ok_streak, row.fail_streak = row.ok_streak + 1, 0
                if row.state == "ready":
                    row.health_ok, row.health_at = 1, now              # still in service: the proof stays fresh
                    row.last_error = ""
            else:
                row.fail_streak, row.ok_streak = row.fail_streak + 1, 0
                row.last_error = verdict.reason[:200]
                if row.state == "ready" and row.fail_streak >= row.fail_threshold:
                    row.state, row.health_ok = "degraded", 0
            if row.state == "degraded" and row.ok_streak >= row.recover_threshold:          # stable again: one full proof before it is trusted
                full = engine.health(self._run(source), self._run(exit_), spec, sleep=self.sleep)
                self._record_health(row, full)
                if not full.ok:
                    row.ok_streak = 0
            if row.state != before:
                self._audit(db, actor, "tunnel.path_up" if row.state == "ready" else "tunnel.path_down", row.id,
                            {"name": row.name, "reason": row.last_error, "fail_streak": row.fail_streak, "ok_streak": row.ok_streak})
            db.commit()
            return {"checked": True, "ok": verdict.ok, "reason": verdict.reason, "state": row.state, "changed": row.state != before,
                    "fail_streak": row.fail_streak, "ok_streak": row.ok_streak}

    def status(self, actor, tunnel_id: str) -> dict:
        return self._operate(actor, tunnel_id, "status",
                             lambda db, row, s, e, spec, runs: {"ok": True, **engine_registry.get(row.engine).status(runs[0], runs[1], spec)},
                             {"ready", "degraded", "stopped"}, audit=False)

    def stop(self, actor, tunnel_id: str) -> dict:
        def work(db, row, source, exit_, spec, runs):
            out = engine_registry.get(row.engine).stop(runs[0], runs[1], spec)
            if out.ok:
                row.state, row.health_ok, row.last_error = "stopped", 0, ""
            else:
                row.last_error = out.reason
            return {"ok": out.ok, "reason": out.reason}
        return self._operate(actor, tunnel_id, "stop", work, {"ready", "degraded", "stopped"})

    def diagnose(self, actor, tunnel_id: str) -> dict:
        """A read-only look at one tunnel on both servers (see tunnels/diagnose.py). Writes, stops and restarts nothing."""
        def work(db, row, source, exit_, spec, runs):
            units = engine_registry.get(row.engine).unit_names(spec)
            return {"ok": True, "reason": "", "engine": row.engine, "name": row.name,
                    **diagnostics.run(runs[0], runs[1], spec, units, source.host, exit_.host)}
        return self._operate(actor, tunnel_id, "diagnose", work, {"ready", "degraded", "stopped"})

    def start(self, actor, tunnel_id: str) -> dict:
        return self._resume(actor, tunnel_id, "start", "start")

    def restart(self, actor, tunnel_id: str) -> dict:
        return self._resume(actor, tunnel_id, "restart", "restart")

    def _resume(self, actor, tunnel_id, action, call) -> dict:
        def work(db, row, source, exit_, spec, runs):
            engine = engine_registry.get(row.engine)
            out = getattr(engine, call)(runs[0], runs[1], spec)
            if not out.ok:
                row.last_error = out.reason
                return {"ok": False, "reason": out.reason}
            verdict = engine.health(runs[0], runs[1], spec, sleep=self.sleep)         # running is not READY: egress must be proven again
            self._record_health(row, verdict)
            return {"ok": verdict.ok, "reason": verdict.reason, "checks": verdict.checks}
        return self._operate(actor, tunnel_id, action, work, {"ready", "degraded", "stopped"})

    def remove(self, actor, tunnel_id: str, confirm_name: str) -> dict:
        self._owner(actor)
        with self.sessions() as db:
            row = self._get(db, Tunnel, tunnel_id, "tunnel_missing")
            if row.state == "planned":                       # never applied: nothing exists on any server, so no server is contacted
                if confirm_name != row.name:
                    raise ValueError("confirmation_mismatch")
                if db.scalar(select(func.count()).select_from(RasRoute).where(RasRoute.tunnel_id == row.id)):
                    raise ValueError("tunnel_in_use")
                if row.token_ref:
                    self.secrets.delete(row.token_ref)
                row.token_ref, row.state = None, "removed"
                self._audit(db, actor, "tunnel.remove", row.id, {"name": row.name, "ok": True, "reason": "never_applied"})
                db.commit()
                db.refresh(row)
                return {"ok": True, "reason": "", "tunnel": self._view(db, row)}

        def work(db, row, source, exit_, spec, runs):
            if confirm_name != row.name:
                raise ValueError("confirmation_mismatch")
            if db.scalar(select(func.count()).select_from(RasRoute).where(RasRoute.tunnel_id == row.id)):
                raise ValueError("tunnel_in_use")
            out = engine_registry.get(row.engine).remove(runs[0], runs[1], spec)
            reason = out.reason
            if out.ok:
                reason = self._firewall_free(row.id, runs)
            if out.ok and not reason:
                if row.token_ref:
                    self.secrets.delete(row.token_ref)
                row.token_ref, row.state, row.health_ok, row.last_error = None, "removed", 0, ""
            else:
                row.last_error = reason
            return {"ok": out.ok and not reason, "reason": reason}
        return self._operate(actor, tunnel_id, "remove", work, {"ready", "degraded", "stopped", "failed"})

    def replace_exit(self, actor, tunnel_id: str, new_exit_id: str, confirm_name: str) -> dict:
        """Move the foreign end to another registered server. The source keeps its certificate, token and ports."""
        self._owner(actor)
        with self.sessions() as db:
            row = self._get(db, Tunnel, tunnel_id, "tunnel_missing")
            if confirm_name != row.name:
                raise ValueError("confirmation_mismatch")
            if not engine_registry.get(row.engine).can_move_exit:
                raise ValueError("engine_operation_unsupported")
            source, old = db.get(TunnelServer, row.source_id), db.get(TunnelServer, row.exit_id)
            new = self._get(db, TunnelServer, new_exit_id, "server_missing")
            if new.id in {source.id, old.id} or new.host in {source.host, old.host}:
                raise ValueError("egress_requires_separate_hosts")
            if new.role == "source":
                raise ValueError("server_role_mismatch")
            self._require_gates(source, new)
            previous = row.state
            self._claim(db, row, {"ready", "degraded", "stopped"})
            try:
                spec = self._spec(row, source, old)
                run_old = self._run(old) if old.write_approved_at else None
                if run_old is not None and run_old("true", 15)[0] == 255:
                    run_old = None                                        # the old end does not answer: replace without it
                outcome = frp.move_exit(self._run(source), run_old, self._run(new), spec, new_host=new.host, sleep=self.sleep)
                result = {"ok": outcome.ok, "reason": outcome.reason, "rolled_back": outcome.rolled_back,
                          "old_end_cleaned": outcome.ok and run_old is not None}
                if outcome.ok:
                    row.exit_id, row.last_error = new.id, ""
                    self._firewall_free(row.id, (self._run(source), None))             # the source accepted the old exit's address; it now accepts the new one
                    self._firewall_for(row, source, new, (self._run(source), self._run(new)))
                    verdict = frp.health(self._run(source), self._run(new), frp.replace(spec, exit_host=new.host), sleep=self.sleep)
                    self._record_health(row, verdict)
                else:
                    row.state, row.last_error = previous, outcome.reason[:200]          # the tunnel stays as it was on its old end
            except Exception:
                row.state, row.last_error = "degraded", "unexpected_error"
                db.commit()
                raise
            row.revision, row.updated_at = row.revision + 1, utcnow()
            self._audit(db, actor, "tunnel.replace_exit", row.id, {"name": row.name, "new_exit": new.name, "ok": outcome.ok,
                                                                    "reason": outcome.reason})
            db.commit()
            db.refresh(row)
            result["tunnel"] = self._view(db, row)
            return result

    # -- clean-up: remove tunnels and servers in one step

    def cleanup_plan(self, actor, tunnel_ids=None, server_ids=None, everything: bool = False) -> dict:
        """What a clean-up would remove and what stops it, read only. Nothing is contacted."""
        self._owner(actor)
        with self.sessions() as db:
            return self._cleanup_plan(db, tunnel_ids, server_ids, everything)

    def _cleanup_plan(self, db, tunnel_ids, server_ids, everything) -> dict:
        servers = {row.id: row for row in db.scalars(select(TunnelServer).order_by(TunnelServer.name)).all()}
        tunnels = db.scalars(select(Tunnel).order_by(Tunnel.name)).all()
        if everything:
            want_servers, want_tunnels = set(servers), {row.id for row in tunnels}
        else:
            want_servers = {ident for ident in (server_ids or []) if ident in servers}
            want_tunnels = ({ident for ident in (tunnel_ids or [])} & {row.id for row in tunnels}) | {
                row.id for row in tunnels if row.source_id in want_servers or row.exit_id in want_servers}
        items, blockers = [], []
        for row in tunnels:
            if row.id not in want_tunnels:
                continue
            source, exit_ = servers[row.source_id], servers[row.exit_id]
            routes = ((db.scalar(select(func.count()).select_from(RasRoute).where(RasRoute.tunnel_id == row.id)) or 0)
                      + (db.scalar(select(func.count()).select_from(RasInboundRoute).where(RasInboundRoute.tunnel_id == row.id)) or 0)
                      + (db.scalar(select(func.count()).select_from(RasEndpoint).where(RasEndpoint.route_tunnel_id == row.id)) or 0))
            links = db.scalar(select(func.count()).select_from(GroupEgress).where(GroupEgress.tunnel_id == row.id)) or 0
            touches = row.state not in {"planned", "removed"}
            busy = row.state == "applying" and utcnow() - _aware(row.updated_at) < BUSY_FOR
            items.append({"id": row.id, "name": row.name, "engine": row.engine, "state": row.state, "routes": routes, "group_links": links,
                          "source": {"id": source.id, "name": source.name, "host": source.host}, "exit": {"id": exit_.id, "name": exit_.name, "host": exit_.host},
                          "contacts_servers": touches, "busy": busy})
            if routes:
                blockers.append({"kind": "tunnel_in_use", "tunnel_id": row.id, "tunnel": row.name, "routes": routes})
            if busy:
                blockers.append({"kind": "tunnel_busy", "tunnel_id": row.id, "tunnel": row.name})
        server_items = []
        for ident in sorted(want_servers, key=lambda i: servers[i].name):
            row = servers[ident]
            panels = db.scalar(select(func.count()).select_from(RasEndpoint).where(RasEndpoint.ssh_server_id == row.id)) or 0
            outside = db.scalar(select(func.count()).select_from(Tunnel).where(
                Tunnel.state != "removed", Tunnel.id.not_in(want_tunnels or {""}), (Tunnel.source_id == row.id) | (Tunnel.exit_id == row.id))) or 0
            server_items.append({"id": row.id, "name": row.name, "host": row.host, "role": row.role, "panels": panels, "other_tunnels": outside,
                                 "write_approved": row.write_approved_at is not None})
            if panels:
                blockers.append({"kind": "server_has_panel", "server_id": row.id, "server": row.name, "panels": panels})
            if outside:
                blockers.append({"kind": "server_has_other_tunnels", "server_id": row.id, "server": row.name, "tunnels": outside})
        touched = {ident for item in items if item["contacts_servers"] for ident in (item["source"]["id"], item["exit"]["id"])}
        return {"tunnels": items, "servers": server_items, "blockers": blockers,
                "gates": {"servers": [{"name": servers[i].name, "write_approved": servers[i].write_approved_at is not None,
                                       "protected": bool(self.protected(servers[i].host))} for i in sorted(touched, key=lambda i: servers[i].name)]}}

    def cleanup(self, actor, tunnel_ids=None, server_ids=None, everything: bool = False, remote: bool = True, force: bool = True) -> dict:
        """Remove the chosen tunnels, then the chosen servers, in one go.

        A tunnel that was installed on its servers is taken off them first (the engine's own ownership-checked removal, so only what that
        tunnel put there goes), several at a time. A tunnel that never reached a server, or is already removed, is only a record. Where the
        servers cannot or may not be contacted (remote operations off, no write approval, unreachable, files not provably ours): with
        `force` the record is removed anyway and the result lists what may still be on which server; without it the tunnel stays, marked
        failed. Tunnels that a route still uses, and servers that a Sanaei panel uses, are never removed here."""
        self._owner(actor)
        results = {"tunnels": [], "servers": [], "left_behind": []}
        with self.sessions() as db:
            plan = self._cleanup_plan(db, tunnel_ids, server_ids, everything)
            blocked = {b["tunnel_id"] for b in plan["blockers"] if b["kind"] in {"tunnel_in_use", "tunnel_busy"}}
            work = []
            for item in plan["tunnels"]:
                if item["id"] in blocked:
                    results["tunnels"].append({"name": item["name"], "outcome": "blocked", "reason": "tunnel_in_use" if item["routes"] else "tunnel_busy"})
                    continue
                row = db.get(Tunnel, item["id"])
                if not item["contacts_servers"]:
                    work.append({"id": row.id, "name": row.name, "contact": False})
                    continue
                source, exit_ = db.get(TunnelServer, row.source_id), db.get(TunnelServer, row.exit_id)
                allowed = bool(remote) and all(
                    server.write_approved_at is not None and not self.protected(server.host) for server in (source, exit_))
                entry = {"id": row.id, "name": row.name, "contact": allowed, "hosts": [source.name, exit_.name]}
                if allowed:
                    entry.update(engine=row.engine, spec=self._spec(row, source, exit_), runs=(self._run(source), self._run(exit_)))
                else:
                    entry["why"] = "contact_not_requested" if not remote else "write_not_approved"
                work.append(entry)
        # the network part, several tunnels at a time (no database is touched in these threads)
        def teardown(entry):
            try:
                out = engine_registry.get(entry["engine"]).remove(entry["runs"][0], entry["runs"][1], entry["spec"])
                if not out.ok:
                    return entry["id"], False, out.reason or "egress_cleanup_failed"
                left = self._firewall_free(entry["id"], entry["runs"])             # the rules this tunnel added go with it
                return entry["id"], not left, left
            except Exception as exc:                                    # noqa: BLE001 - one unreachable server must not stop the rest
                return entry["id"], False, ("remote_error:" + type(exc).__name__)[:80]
        outcomes = {}
        remote_jobs = [entry for entry in work if entry["contact"]]
        if remote_jobs:
            progress.note("remove_from_servers", "running", f"{len(remote_jobs)} tunnels")
            with ThreadPoolExecutor(max_workers=min(4, len(remote_jobs))) as pool:
                for ident, ok, reason in pool.map(teardown, remote_jobs):
                    outcomes[ident] = (ok, reason)
                    progress.note("tunnel_removed_from_servers" if ok else "tunnel_not_removed_from_servers", "done" if ok else "failed", f"{ident[:8]} {reason}")
        with self.sessions() as db:
            for entry in work:
                row = db.get(Tunnel, entry["id"])
                if row is None:
                    continue
                ok, reason = outcomes.get(entry["id"], (None, entry.get("why", "")))
                if entry["contact"] and not ok and not force:
                    row.state, row.last_error = "failed", reason[:200]
                    self._audit(db, actor, "tunnel.cleanup", row.id, {"name": row.name, "ok": False, "reason": reason})
                    results["tunnels"].append({"name": row.name, "outcome": "failed", "reason": reason})
                    continue
                if not entry["contact"] and "why" in entry and not force:
                    results["tunnels"].append({"name": row.name, "outcome": "failed", "reason": entry["why"]})
                    continue
                left = entry["contact"] is False and "why" in entry or (entry["contact"] and not ok)
                self._purge(db, actor, row, reason if left else "")
                outcome = "record_only" if left else ("removed" if entry["contact"] else "purged")
                results["tunnels"].append({"name": entry["name"], "outcome": outcome, "reason": reason if left else ""})
                if left:
                    results["left_behind"].append({"tunnel": entry["name"], "servers": entry.get("hosts", []), "reason": reason or entry.get("why", "")})
            db.commit()
        with self.sessions() as db:
            for item in plan["servers"]:
                row = db.get(TunnelServer, item["id"])
                if row is None:
                    continue
                if db.scalar(select(func.count()).select_from(RasEndpoint).where(RasEndpoint.ssh_server_id == row.id)):
                    results["servers"].append({"name": row.name, "outcome": "kept", "reason": "server_has_panel"})
                    continue
                if self._tunnels_on(db, row.id):
                    results["servers"].append({"name": row.name, "outcome": "kept", "reason": "server_has_tunnels"})
                    continue
                for model in (ServerDomain, ServerSetup):
                    for extra in db.scalars(select(model).where(model.server_id == row.id)).all():
                        db.delete(extra)
                if row.credential_ref:
                    self.secrets.delete(row.credential_ref)
                self._audit(db, actor, "tunnel.server.remove", row.id, {"name": row.name, "via": "cleanup"})
                db.delete(row)
                results["servers"].append({"name": row.name, "outcome": "removed", "reason": ""})
            db.commit()
            # a tunnel that was removed earlier only remains as a record; none is left behind for a server that is now gone
        failed = [item for item in results["tunnels"] if item["outcome"] in {"failed", "blocked"}] + [item for item in results["servers"] if item["outcome"] == "kept"]
        results.update({"ok": not failed, "reason": "" if not failed else (failed[0]["reason"] or "cleanup_incomplete"),
                        "counts": {"tunnels_removed": sum(1 for i in results["tunnels"] if i["outcome"] in {"removed", "purged", "record_only"}),
                                   "servers_removed": sum(1 for i in results["servers"] if i["outcome"] == "removed"),
                                   "not_done": len(failed), "left_on_servers": len(results["left_behind"])}})
        return results

    def _purge(self, db, actor, row, note: str) -> None:
        """Delete a tunnel's record and what hangs from it. Its token goes from the secret store."""
        if row.token_ref:
            self.secrets.delete(row.token_ref)
        for link in db.scalars(select(GroupEgress).where(GroupEgress.tunnel_id == row.id)).all():
            db.delete(link)
        for setup in db.scalars(select(ServerSetup).where(ServerSetup.tunnel_id == row.id)).all():
            setup.tunnel_id = None
        self._audit(db, actor, "tunnel.cleanup", row.id, {"name": row.name, "ok": True, "reason": note[:120]})
        db.delete(row)

    def _claim(self, db, row, allowed) -> None:
        """Mark a long operation as running so a second request cannot start the same one; a stale claim is taken over."""
        if row.state == "applying":
            if utcnow() - _aware(row.updated_at) < BUSY_FOR:
                raise ValueError("tunnel_busy")
        elif row.state not in allowed:
            raise ValueError("tunnel_state_invalid")
        row.state, row.updated_at = "applying", utcnow()
        db.commit()

    def update_tunnel(self, actor, tunnel_id: str, *, name: str | None = None) -> dict:
        """Edit what can change without touching a server. Ports, token and the two ends are fixed: replace the end instead."""
        self._gate(actor, "servers.edit", tunnels=[tunnel_id])
        with self.sessions() as db:
            row = self._get(db, Tunnel, tunnel_id, "tunnel_missing")
            if name is not None:
                if not 2 <= len(name) <= 64:
                    raise ValueError("tunnel_invalid")
                if db.scalar(select(Tunnel.id).where(Tunnel.name == name, Tunnel.id != row.id)):
                    raise ValueError("tunnel_name_taken")
                row.name = name
            self._audit(db, actor, "tunnel.update", row.id, {"name": row.name})
            db.commit()
            db.refresh(row)
            return self._view(db, row)

    def preflight(self, actor, tunnel_id: str, action: str, confirm_name: str | None = None, new_exit_id: str | None = None) -> None:
        """Every check that needs no server, so a refusal is immediate instead of a failed background job."""
        self._owner(actor)
        needs = {"apply": {"planned", "failed", "degraded"}, "health": {"ready", "degraded", "stopped"}, "start": {"ready", "degraded", "stopped"},
                 "stop": {"ready", "degraded", "stopped"}, "restart": {"ready", "degraded", "stopped"}, "diagnose": {"ready", "degraded", "stopped"},
                 "remove": {"planned", "ready", "degraded", "stopped", "failed"}, "replace-exit": {"ready", "degraded", "stopped"}}
        if action not in needs:
            raise ValueError("action_unknown")
        with self.sessions() as db:
            row = self._get(db, Tunnel, tunnel_id, "tunnel_missing")
            if action in {"apply", "remove", "replace-exit"} and confirm_name != row.name:
                raise ValueError("confirmation_mismatch")
            if row.state not in needs[action] and not (action in {"apply", "replace-exit"} and row.state == "applying"):
                raise ValueError("tunnel_state_invalid")
            if action == "remove" and row.state == "planned":
                return
            source, exit_ = db.get(TunnelServer, row.source_id), db.get(TunnelServer, row.exit_id)
            servers = [source, exit_]
            if action == "replace-exit":
                new = self._get(db, TunnelServer, new_exit_id or "", "server_missing")
                servers = [source, new]
            self._require_gates(*servers)

    def engines(self) -> list[dict]:
        """What can be created: FRP, the six legacy egress engines, and (listed, not offered) the legacy engines that were never egress engines."""
        return engine_registry.catalog()

    # -- what the route layer needs

    def route_target(self, tunnel_id: str, db=None) -> dict:
        """Whether a tunnel can carry a route right now: ready, with a traffic proof newer than five minutes.

        A caller in the middle of its own transaction passes its session, so the answer reflects that session and no second one is opened.
        """
        if db is None:
            with self.sessions() as own:
                return self.route_target(tunnel_id, own)
        row = db.get(Tunnel, tunnel_id)
        if row is None or row.state == "removed":
            return {"ready": False, "reason": "tunnel_missing"}
        if not row.enabled:
            return {"ready": False, "proxy_port": row.proxy_port, "reason": "tunnel_disabled"}          # disabled by the Owner: never selected, never carries (a route on it fails closed)
        fresh = row.health_at is not None and utcnow() - _aware(row.health_at) <= HEALTH_FRESH
        ok = row.state == "ready" and bool(row.health_ok) and fresh
        return {"ready": ok, "proxy_port": row.proxy_port, "reason": "" if ok else
                "tunnel_health_stale" if row.state == "ready" and row.health_ok else "tunnel_not_ready"}

    # -- internals

    def _operate(self, actor, tunnel_id, action, work, states, audit=True) -> dict:
        self._owner(actor)
        with self.sessions() as db:
            row = self._get(db, Tunnel, tunnel_id, "tunnel_missing")
            if row.state not in states:
                raise ValueError("tunnel_state_invalid")
            source, exit_ = db.get(TunnelServer, row.source_id), db.get(TunnelServer, row.exit_id)
            self._require_gates(source, exit_)
            spec = self._spec(row, source, exit_)
            result = work(db, row, source, exit_, spec, (self._run(source), self._run(exit_)))
            row.updated_at = utcnow()
            if audit:
                self._audit(db, actor, "tunnel." + action, row.id, {"name": row.name, "ok": result.get("ok"), "reason": result.get("reason", "")})
            db.commit()
            db.refresh(row)
            result["tunnel"] = self._view(db, row)
            return result

    def _record_health(self, row, verdict) -> None:
        row.health_ok, row.health_at = int(verdict.ok), utcnow()
        row.health_checks = json.dumps(verdict.checks)
        row.observed_ip = str(verdict.checks.get("observed_exit_ip", ""))[:64]
        row.state = "ready" if verdict.ok else "degraded"
        row.last_error = "" if verdict.ok else verdict.reason[:200]

    def _firewall_for(self, row, source, exit_, runs) -> str:
        """Add the allow rules this tunnel needs on each end and read them back. "" when in force or no firewall is active; otherwise the reason. A server whose
        firewall state cannot be read is not a reason to stop: the end-to-end proof that follows decides."""
        wanted = firewall.tunnel_rules(row.engine, row.id, row.control_port, source.host, exit_.host)
        for side, run in (("source", runs[0]), ("exit", runs[1])):
            if not wanted[side]:
                continue
            status, out = run(firewall.ensure_command(wanted[side]), 60)
            parsed = firewall.parse(out)
            if status != 0 and "mode" not in parsed:
                continue
            ok, why = firewall.judge(parsed, len(wanted[side]))
            if not ok and why != "firewall_state_unreadable":
                return f"{why}:{side}"
        return ""

    def _firewall_free(self, tunnel_id: str, runs) -> str:
        """Remove the rules this tunnel owns on both ends (only those carrying its comment). "" when none is left, else the reason."""
        owner = firewall.owner_id("tun", tunnel_id)
        for run in runs:
            if run is None:
                continue
            status, out = run(firewall.remove_command(owner), 60)
            parsed = firewall.parse(out)
            if status != 0 or parsed.get("left", 0) != 0:
                return "firewall_rule_remains"
        return ""

    def _spec(self, row, source, exit_, secret=True) -> frp.Spec:
        token = self.secrets.get(row.token_ref).decode() if secret and row.token_ref else ""
        return frp.Spec(row.id, source.host, exit_.host, row.control_port, row.proxy_port, token)

    def _run(self, server):
        return self.make_runner(server)

    def _clean_host(self, host: str) -> str:
        host = (host or "").strip()
        if not sshlib.HOST.fullmatch(host):
            raise ValueError("host_invalid")
        return host

    def _check_connection_fields(self, port, user, auth_kind) -> None:
        try:
            ok = 1 <= int(port) <= 65535
        except (TypeError, ValueError):
            ok = False
        if not ok:
            raise ValueError("ssh_port_invalid")
        if not sshlib.USER.fullmatch(user or ""):
            raise ValueError("ssh_user_invalid")
        if auth_kind not in {"password", "key", "agent"}:
            raise ValueError("auth_kind_invalid")

    def _gates(self, *servers) -> dict:
        return {"servers": [{"name": s.name, "write_approved": s.write_approved_at is not None, "protected": bool(self.protected(s.host))}
                            for s in servers]}

    def _require_gates(self, *servers) -> None:
        for server in servers:
            if self.protected(server.host):
                raise ValueError("target_protected")
            if server.write_approved_at is None:
                raise ValueError("write_not_approved")

    def _occupied(self, db, server_ids) -> set:
        ports = set()
        for row in db.scalars(select(Tunnel).where(Tunnel.state != "removed")).all():
            if row.source_id in server_ids or row.exit_id in server_ids:
                ports |= {row.control_port, row.proxy_port}
        return ports

    def _tunnels_on(self, db, server_id) -> int:
        return db.scalar(select(func.count()).select_from(Tunnel).where(
            Tunnel.state != "removed", (Tunnel.source_id == server_id) | (Tunnel.exit_id == server_id))) or 0

    def _view(self, db, row) -> dict:
        source, exit_ = db.get(TunnelServer, row.source_id), db.get(TunnelServer, row.exit_id)
        try:
            checks = json.loads(row.health_checks) if row.health_checks else {}
        except ValueError:
            checks = {}
        return {"id": row.id, "name": row.name, "engine": row.engine, "state": row.state, "last_error": row.last_error,
                "source": {"id": source.id, "name": source.name, "host": source.host},
                "exit": {"id": exit_.id, "name": exit_.name, "host": exit_.host},
                "control_port": row.control_port, "proxy_port": row.proxy_port, "health_ok": bool(row.health_ok),
                "distance": row.distance, "ping_check": bool(row.ping_check), "enabled": bool(row.enabled),
                "check_interval": row.check_interval, "fail_threshold": row.fail_threshold, "recover_threshold": row.recover_threshold,
                "fail_streak": row.fail_streak, "ok_streak": row.ok_streak, "probed_at": row.probed_at.isoformat() if row.probed_at else None,
                "path": "up" if row.state == "ready" and row.health_ok else ("down" if row.state in {"degraded", "failed"} else "idle"),
                "health_at": row.health_at.isoformat() if row.health_at else None, "health_checks": checks,
                "observed_exit_ip": row.observed_ip, "revision": row.revision, "live_qualified": False,
                "routes": db.scalar(select(func.count()).select_from(RasRoute).where(RasRoute.tunnel_id == row.id)) or 0}

    def _host(self, ssh_target: str) -> str:
        if not sanaei_install.SSH_TARGET.fullmatch(ssh_target or ""):
            raise ValueError("ssh_target_invalid")
        host = ssh_target.rsplit("@", 1)[-1].split(":")[0]
        if not sanaei_install.HOST.fullmatch(host):
            raise ValueError("host_invalid")
        return host

    def _get(self, db, model, ident, error):
        row = db.get(model, ident)
        if row is None:
            raise ValueError(error)
        return row

    def _owner(self, actor) -> None:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")

    def _gate(self, actor, permission: str, *, servers=(), tunnels=(), read: bool = False) -> None:
        """Delegated administration (B31): the Owner, or an administrator with `permission` whose scope covers every server involved (a tunnel needs both of its ends). Without the access
        service (older wiring) this is the old rule: reading needs `ras.read`, everything else the Owner."""
        if self.server_access is None:
            return self._read(actor) if read else self._owner(actor)
        targets = [("server", ident) for ident in servers if ident]
        if tunnels:
            with self.sessions() as db:
                for ident in tunnels:
                    row = db.get(Tunnel, ident)
                    if row is None:
                        raise ValueError("tunnel_missing")
                    targets += [("server", row.source_id), ("server", row.exit_id)]
        self.server_access.authorize(actor, permission, targets, legacy_read=read)

    def _external(self, actor, host: str) -> None:
        if actor is not None and not owner_like(actor):
            ensure_public_host(host)

    def _read(self, actor) -> None:
        if actor is None:
            raise Denied("permission")
        self.directory._require(actor, "ras.read")

    def _audit(self, db, actor, action, target_id, detail) -> None:
        db.add(AuditEvent(id=str(uuid.uuid4()), actor_id=actor.id, action=action, target_type="tunnel", target_id=target_id,
                          detail=json.dumps(detail), created_at=utcnow()))


def _aware(moment):
    return moment if moment.tzinfo else moment.replace(tzinfo=utcnow().tzinfo)


def _port_of(ssh_target: str) -> int:
    tail = ssh_target.rsplit("@", 1)[-1]
    return int(tail.split(":", 1)[1]) if ":" in tail and tail.split(":", 1)[1].isdigit() else 22


def _target(user: str, host: str, port: int) -> str:
    return f"{user}@{host}" + (f":{port}" if int(port) != 22 else "")


def _server(row) -> dict:
    try:
        facts = json.loads(row.facts) if row.facts else {}
    except ValueError:
        facts = {}
    return {"id": row.id, "name": row.name, "role": row.role, "host": row.host, "ssh_target": row.ssh_target, "note": row.note,
            "location": row.location, "ssh_port": row.ssh_port, "ssh_user": row.ssh_user, "auth_kind": row.auth_kind,
            "has_credential": bool(row.credential_ref), "host_fp": row.host_fp, "facts": facts,
            "last_test": {"at": row.last_test_at.isoformat() if row.last_test_at else None, "ok": bool(row.last_test_ok), "error": row.last_test_error},
            "write_approved": row.write_approved_at is not None, "write_approved_by": row.write_approved_by,
            "write_scope": row.write_scope, "capabilities": capabilities.view(row), "created_at": row.created_at.isoformat() if row.created_at else None}
