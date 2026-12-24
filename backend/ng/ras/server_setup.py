"""A registered server's public domain and TLS certificate, and (further down) One-Click Setup.

One service for every server: nothing here knows a host name or a customer. The Owner authorizes a server once (the write approval
on Server Management); after that a domain, its certificate, its protocol inbounds and its egress are set up and kept true from
here, and the same code runs again for any later server, domain change or renewal. DNS is only read.
"""

import contextvars
import hashlib
import json
import shlex
import socket
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from sqlalchemy import func, select

from ng.coordination import HeldLock
from ng import progress
from ng.ras import capabilities
from ng.tunnels.pool import server_pool
from ng.business.services import effective_protocols, backend_allowed
from ng.models import (Admin, AuditEvent, Customer, Group, GroupEgress, RasAssignment, RasEndpoint, RasInboundRoute, RasRoute, RemoteSetting, ServerDomain, ServerSetup, Tunnel,
                       TunnelServer)
from ng.ras import sanaei_operation
from ng.ras import certs, sanaei, sanaei_install, sanaei_routing
from ng.timeutil import aware, utcnow
from ng.tunnels import engines as engine_registry
from ng.tunnels import firewall

FAILED_TESTS = ("renewal_test", "renewal_dry_run")   # last_error values of a renewal test that failed (the second is what runs before the fix recorded)
EGRESS_MAX = 8                                 # a primary and up to seven backups (all seven engines of one pair, plus another tunnel)
SHARED_PORTS = range(20000, 20100)             # the same range the panel's own account inbounds use; a port in use is never taken


PANEL_PARALLEL = 4                  # item 20: at most this many panels provisioned at once for one customer

class ServerSetupService:
    resolver = staticmethod(socket.getaddrinfo)                  # tests replace it; DNS is only ever resolved, never written
    connect = staticmethod(socket.create_connection)             # reachability of a listener from here; tests replace it
    inline = False                                               # tests run background provisioning in the caller's thread
    sleep = staticmethod(time.sleep)

    def __init__(self, ras):
        self.ras = ras
        self._locks, self._guard = {}, threading.Lock()
        self._running: set[str] = set()                          # servers whose One-Click Setup is running in this process

    # -- access

    def _gate(self, actor, server_id: str, *, write: bool) -> None:
        """The Owner, a registered server that is not a router, the remote switch, and (to change anything) the server's own write approval."""
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            server = db.get(TunnelServer, server_id)
            if server is None:
                raise ValueError("server_missing")
            if self.ras._protected_host(server.host):
                raise ValueError("target_protected")
            if write and not capabilities.allows(server, "install_components"):
                raise ValueError(capabilities.missing(server, "install_components"))
        if self.ras.tunnels is None:
            raise ValueError("server_missing")

    @staticmethod
    def certs_fqdn(domain: str) -> str:
        """The domain as it will be used, or the refusal; checked before a job is queued so a typo is an immediate answer."""
        return certs.fqdn(domain)

    def _runner(self, server_id: str):
        with self.ras.sessions() as db:
            server = db.get(TunnelServer, server_id)
            snapshot = type("S", (), {k: getattr(server, k) for k in (
                "host", "ssh_port", "ssh_user", "auth_kind", "ssh_target", "host_key", "credential_ref")})()
        return sanaei_operation.shared_ssh(self.ras.tunnels.make_runner(snapshot))

    def _panel_endpoints(self, server_id: str) -> list:
        with self.ras.sessions() as db:
            rows = db.scalars(select(RasEndpoint).where(RasEndpoint.kind == "sanaei", RasEndpoint.ssh_server_id == server_id)).all()
            for row in rows:
                db.expunge(row)
        return list(rows)

    def _audit(self, actor, action: str, server_id: str, detail: dict) -> None:
        with self.ras.sessions() as db:
            self.ras.directory._audit(db, actor.id, action, "tunnel_server", server_id, detail)
            db.commit()

    # -- reading

    def domain_view(self, actor, server_id: str) -> dict:
        """What is recorded for the server's domain. Reads the database only."""
        self.ras._permit(actor)
        with self.ras.sessions() as db:
            if db.get(TunnelServer, server_id) is None:
                raise ValueError("server_missing")
            return _view(db.get(ServerDomain, server_id), self._panel_names(db, server_id))

    def _panel_names(self, db, server_id: str) -> list[str]:
        return [row.name for row in db.scalars(select(RasEndpoint).where(RasEndpoint.ssh_server_id == server_id)).all()]

    def domain_check(self, actor, server_id: str, domain: str) -> dict:
        """Everything that decides whether a certificate can be issued, without changing anything: what DNS shows, and what the
        server has (certbot, ports 80/443, outbound reach to the CA, an existing certificate). Reads only."""
        self._gate(actor, server_id, write=False)
        domain = certs.fqdn(domain)
        with self.ras.sessions() as db:
            host = db.get(TunnelServer, server_id).host
        dns = certs.dns_check(domain, host, self.resolver)
        run = self._runner(server_id)
        found = certs.preflight(run, domain)
        have = certs.status(run, domain) if found["facts"].get("cert") == "present" else None
        return {"domain": domain, "server_host": host, "dns": dns, "preflight": found, "certificate": have,
                "ready": bool(dns["ok"] and found["ok"]), "writes_done": False}

    # -- changing

    def domain_setup(self, actor, server_id: str, domain: str, email: str = "") -> dict:
        """Point the server at `domain`: DNS must already resolve to it; a trusted certificate is obtained (or kept), renewal is scheduled
        and proven, and the TLS inbounds that exist are moved to the domain. A failure at any step keeps what already works."""
        self._gate(actor, server_id, write=True)
        domain = certs.fqdn(domain)
        with self.ras.sessions() as db:
            host = db.get(TunnelServer, server_id).host
        progress.note("dns", detail=f"{domain} must resolve to {host}")
        dns = certs.dns_check(domain, host, self.resolver)
        if not dns["ok"]:
            self._record_failure(server_id, domain, "dns_blocked", dns["reason"], dns["addresses"])
            self._audit(actor, "server.domain.setup", server_id, {"domain": domain, "ok": False, "reason": dns["reason"]})
            return {"ok": False, "reason": dns["reason"], "domain": domain, "dns": dns}
        with self.ras.sessions() as db:                                   # a rate-limited domain is not asked again within the hour
            last = db.get(ServerDomain, server_id)
            held = bool(last and last.domain == domain and last.state == "failed" and last.last_error == "acme_rate_limited"
                        and last.checked_at and (utcnow() - aware(last.checked_at)).total_seconds() < 3600)
        if held:
            return {"ok": False, "reason": "acme_rate_limited", "domain": domain, "dns": dns}
        run = self._runner(server_id)
        outcome = certs.issue(run, domain, email, sleep=self.sleep)
        if not outcome.ok:
            if outcome.status.get("ok") and outcome.reason.startswith("renewal_test"):
                self._record_untested(server_id, domain, outcome.status, dns["addresses"], outcome.reason)       # the certificate is good; the record says so, and that renewal is not proven
            else:
                self._record_failure(server_id, domain, "failed", outcome.reason, dns["addresses"])
            self._audit(actor, "server.domain.setup", server_id, {"domain": domain, "ok": False, "reason": outcome.reason, "repaired": outcome.repaired})
            return {"ok": False, "reason": outcome.reason, "domain": domain, "dns": dns, "log_tail": outcome.log_tail,
                    "certificate": _certificate_facts(outcome.status)}
        self._record_success(server_id, domain, outcome.status, dns["addresses"], outcome.warning, outcome.renewal_tested)
        progress.note("inbounds", detail="moving TLS inbounds to the domain")
        applied = self._apply_tls(server_id, domain)
        self._audit(actor, "server.domain.setup", server_id, {"domain": domain, "ok": True, "reused": outcome.reused, "renewal_tested": outcome.renewal_tested,
                                                              "inbounds": applied["updated"], "days_left": outcome.status["days_left"], "repaired": outcome.repaired})
        with self.ras.sessions() as db:
            view = _view(db.get(ServerDomain, server_id), self._panel_names(db, server_id))
        return {"ok": True, "reason": "", "warning": outcome.warning, "domain": domain, "reused": outcome.reused, "inbounds_updated": applied["updated"],
                "inbound_errors": applied["errors"], "renewal_tested": outcome.renewal_tested, "repaired": outcome.repaired, **view}

    def domain_refresh(self, actor, server_id: str) -> dict:
        """Read the certificate and its renewal wiring from the server again and record them. Reads the server, writes only our record."""
        self._gate(actor, server_id, write=False)
        with self.ras.sessions() as db:
            row = db.get(ServerDomain, server_id)
            if row is None:
                raise ValueError("domain_missing")
            domain = row.domain
        found = certs.status(self._runner(server_id), domain)
        with self.ras.sessions() as db:
            row = db.get(ServerDomain, server_id)
            now = utcnow()
            row.checked_at = now
            if found.get("reason") == "server_unreachable":
                row.last_error = "server_unreachable"                       # the certificate itself is not known to be bad
            else:
                _apply_status(row, found, now)                              # a failed renewal test stays failed here: only a passing test clears it
            db.commit()
            return _view(row, self._panel_names(db, server_id))

    # -- records

    def _row(self, db, server_id: str, domain: str) -> ServerDomain:
        row = db.get(ServerDomain, server_id)
        if row is None:
            row = ServerDomain(server_id=server_id, domain=domain)
            db.add(row)
        return row

    def _record_failure(self, server_id: str, domain: str, state: str, reason: str, addresses: list) -> None:
        with self.ras.sessions() as db:
            row = db.get(ServerDomain, server_id)
            now = utcnow()
            if row is None:                                               # first attempt: the failure is the record
                row = self._row(db, server_id, domain)
                row.state, row.last_error = state, reason[:200]
            else:                                                         # a working domain stays as it is; only the failed attempt is noted
                row.last_error = f"{domain}: {reason}"[:200] if row.domain != domain else reason[:200]
                if row.domain == domain and row.state != "active":
                    row.state = state
            row.dns_addresses = json.dumps(addresses) if row.domain == domain else row.dns_addresses
            row.checked_at, row.updated_at = now, now
            db.commit()

    def _record_success(self, server_id: str, domain: str, found: dict, addresses: list, warning: str = "", tested: bool | None = True) -> None:
        with self.ras.sessions() as db:
            row = self._row(db, server_id, domain)
            row.domain = domain
            now = utcnow()
            row.dns_addresses, row.checked_at, row.updated_at = json.dumps(addresses), now, now
            _apply_status(row, found, now, tested)
            row.last_error = warning[:200]                              # a warning is shown beside an active certificate
            db.commit()

    def _record_untested(self, server_id: str, domain: str, found: dict, addresses: list, reason: str) -> None:
        """The certificate is real and trusted but its renewal test failed: the certificate facts are recorded (so the Owner sees what is true), renewal is
        marked failed, and a domain that was not yet working stays not working, so nothing that needs a proven certificate is built on it."""
        with self.ras.sessions() as db:
            row = self._row(db, server_id, domain)
            now = utcnow()
            working = row.domain == domain and row.state in {"active", "expiring"}
            row.domain = domain
            row.dns_addresses, row.checked_at, row.updated_at = json.dumps(addresses), now, now
            row.issuer = found.get("issuer", "")[:200]
            row.not_after = datetime.fromisoformat(found["not_after"]) if found.get("not_after") else None
            row.renewal, row.renewal_checked_at, row.last_error = "failed", now, reason[:200]
            if not working:
                row.state = "failed"
            db.commit()

    def _apply_tls(self, server_id: str, domain: str) -> dict:
        """Serve every TLS inbound of ours that uses another domain with this one's certificate (a domain change)."""
        certificate, key = certs.paths(domain)
        updated, errors = [], []
        for endpoint in self._panel_endpoints(server_id):
            try:
                client = self.ras._client(endpoint)
                for row in client.inbound_summaries():
                    if row["owned"] and row["security"] == "tls" and (row["tls_domain"] != domain or row["tls_certificate"] != certificate):
                        client.set_inbound_tls(row["id"], {"domain": domain, "certificate": certificate, "key": key})
                        updated.append(row["remark"])
            except (sanaei.PanelError, ValueError) as exc:
                errors.append(str(exc)[:120])
        return {"updated": updated, "errors": errors}

    # -- One-Click Setup

    def setup_view(self, actor, server_id: str) -> dict:
        """What the last One-Click Setup left on this server, and what it was asked for. Reads the database only."""
        self.ras._permit(actor)
        with self.ras.sessions() as db:
            if db.get(TunnelServer, server_id) is None:
                raise ValueError("server_missing")
            row = db.get(ServerSetup, server_id)
            if row is None:
                return {"configured": False, "state": "new", "protocols": [], "available": [], "steps": [], "tunnel_id": None, "last_error": "",
                        "requested": {"domain": "", "email": ""}, "protocol_states": [], "traffic": {"mode": "direct", "tunnels": [], "active_id": None}}
            steps = json.loads(row.steps or "[]")
            request = _request_of(steps)
            state = row.state
            if _in_flight(steps):                                           # a run that never wrote its end: still running, or cut off
                state = "running" if server_id in self._running else "interrupted"
            return {"configured": True, "state": state, "protocols": json.loads(row.protocols or "[]"), "available": _available(row),
                    "tunnel_id": row.tunnel_id, "steps": steps, "last_error": row.last_error,
                    "requested": {"domain": request.get("domain", ""), "email": request.get("email", "")},
                    "protocol_states": _protocol_states(steps), "traffic": self._traffic_view(db, server_id, request.get("tunnel_ids") or ([row.tunnel_id] if row.tunnel_id else [])),
                    "last_run_at": aware(row.last_run_at).isoformat() if row.last_run_at else "",
                    "last_ok_at": aware(row.last_ok_at).isoformat() if row.last_ok_at else ""}

    def _traffic_view(self, db, server_id: str, ids: list) -> dict:
        """Which tunnel carries this server's Sanaei traffic now, and the others in Distance order as standby or out of service. Reads the database only."""
        rows = [db.get(Tunnel, ident) for ident in ids]
        rows = sorted((r for r in rows if r is not None and r.state != "removed"), key=lambda r: (r.distance, r.name))
        if not rows:
            return {"mode": "direct", "tunnels": [], "active_id": None}
        wanted = {r.id for r in rows}
        endpoints = [e.id for e in db.scalars(select(RasEndpoint).where(RasEndpoint.ssh_server_id == server_id, RasEndpoint.kind == "sanaei")).all()]
        carried: dict[str, int] = {}
        for route in db.scalars(select(RasInboundRoute).where(RasInboundRoute.endpoint_id.in_(endpoints), RasInboundRoute.candidates != "",
                                                              RasInboundRoute.managed_by == "oneclick")).all() if endpoints else []:
            if set(json.loads(route.candidates)) == wanted and route.state != "blocked" and route.tunnel_id in wanted:
                carried[route.tunnel_id] = carried.get(route.tunnel_id, 0) + 1
        active = max(carried, key=carried.get) if carried else None
        out = []
        for r in rows:
            up = r.state == "ready" and bool(r.health_ok)
            out.append({"id": r.id, "name": r.name, "engine": r.engine, "state": r.state, "distance": r.distance, "path": "up" if up else "down",
                        "role": "disabled" if not r.enabled else "active" if r.id == active else ("standby" if up and bool(r.ping_check) else "down"),
                        "enabled": bool(r.enabled),
                        "destination": db.get(TunnelServer, r.exit_id).name, "exit_ip": r.observed_ip, "ping_check": bool(r.ping_check),
                        "fail_streak": r.fail_streak, "ok_streak": r.ok_streak, "fail_threshold": r.fail_threshold, "recover_threshold": r.recover_threshold,
                        "probed_at": aware(r.probed_at).isoformat() if r.probed_at else ""})
        return {"mode": "tunnels", "tunnels": out, "active_id": active}

    def normalize(self, server_id: str, params: dict) -> dict:
        """The request as it will be carried out: what the Owner entered, completed from what this server remembers so that running it
        again re-converges, and every reason it cannot be carried out yet (`blockers`, in the order they are fixed). Contacts nothing.
        An entered domain is never replaced by an empty one, and a protocol that needs TLS is never planned without a domain."""
        with self.ras.sessions() as db:
            previous = db.get(ServerSetup, server_id)
            current = db.get(ServerDomain, server_id)
            saved = _request_of(json.loads(previous.steps or "[]")) if previous else {}
            kept_protocols = json.loads(previous.protocols or "[]") if previous else []
            kept_tunnel = previous.tunnel_id if previous else None
            kept_domain = str(saved.get("domain") or (current.domain if current else ""))
            kept_email = str(saved.get("email") or "")
        blockers: list[dict] = []
        protocols = list(params.get("protocols") or kept_protocols or sanaei_install.PROXY_PROTOCOLS)
        if len(protocols) != len(set(protocols)) or not set(protocols) <= set(sanaei_install.PROXY_PROTOCOLS):
            blockers.append(_blocker("unsupported_protocol_selected"))
        if "tunnel_ids" in params:
            wanted_tunnels = [str(x) for x in (params.get("tunnel_ids") or [])]
        elif "tunnel_id" in params:
            wanted_tunnels = [str(params["tunnel_id"])] if params.get("tunnel_id") else []
        else:
            wanted_tunnels = [str(x) for x in (saved.get("tunnel_ids") or ([kept_tunnel] if kept_tunnel else []))]
        tunnel_ids: list[str] = []
        if wanted_tunnels:
            with self.ras.sessions() as db:
                rows = []
                for ident in dict.fromkeys(wanted_tunnels):
                    tunnel = db.get(Tunnel, ident)
                    if tunnel is None or tunnel.state == "removed":
                        blockers.append(_blocker("tunnel_missing"))
                    elif tunnel.source_id != server_id:
                        blockers.append(_blocker("tunnel_not_for_server"))
                    else:
                        rows.append((tunnel.distance, tunnel.name, tunnel.id))
                tunnel_ids = [ident for _d, _n, ident in sorted(rows)]          # Distance order, ties by name: the order traffic prefers them
        tunnel_id = tunnel_ids[0] if tunnel_ids else None
        email = str(params.get("email") or kept_email)
        if email and not certs.EMAIL.match(email):
            blockers.append(_blocker("acme_email_invalid"))
        entered = str(params.get("domain") or "").strip()
        candidate, domain, source = entered or kept_domain, "", "none"
        if candidate:
            source = "entered" if entered else "remembered"
            try:
                domain = certs.fqdn(candidate)
            except certs.CertRefused as exc:
                blockers.append(_blocker(str(exc)))
        tls_protocols = [x for x in protocols if x in sanaei.TLS_REQUIRED]
        if tls_protocols and not candidate:
            blockers.append(_blocker("domain_required_for_tls", {"protocols": ", ".join(tls_protocols)}))
        return {"protocols": protocols, "domain": domain, "domain_source": source, "email": email, "tunnel_id": tunnel_id or None, "tunnel_ids": tunnel_ids,
                "tls_protocols": tls_protocols, "management_port": params.get("management_port"), "web_base_path": params.get("web_base_path"),
                "install_source": params.get("install_source") or None, "blockers": blockers}

    def setup_plan(self, actor, server_id: str, params: dict) -> dict:
        """What One-Click Setup would do for this server and what stands in its way: the effective domain, DNS, the certificate action,
        the tunnel, and for each protocol whether an existing inbound is reused or a new one created. It reads (DNS, the panel's own inbound
        list) and writes nothing."""
        self._gate_read_only(actor, server_id)
        plan = self._plan(server_id, params, read_panel=True)
        if not plan["server_write_approved"]:
            plan["blockers"].append(_blocker("write_not_approved", {"server": plan["source"]["name"]}))
        return plan

    def ensure_runnable(self, server_id: str, params: dict) -> dict:
        """The refusal that happens before anything is queued: the first thing in the way, as its code. Local checks only."""
        if server_id in self._running:
            raise ValueError("setup_already_running")
        plan = self._plan(server_id, params, read_panel=False)
        if plan["blockers"]:
            raise ValueError(plan["blockers"][0]["code"])
        return plan

    def _plan(self, server_id: str, params: dict, *, read_panel: bool, check_server: bool = True) -> dict:
        p = self.normalize(server_id, params)
        blockers, warnings = list(p["blockers"]), []
        with self.ras.sessions() as db:
            server = db.get(TunnelServer, server_id)
            source = {"id": server.id, "name": server.name, "host": server.host}
            approved = capabilities.allows(server, "install_components")
            privilege_facts = {}
            if server.facts:
                try:
                    privilege_facts = json.loads(server.facts)
                except ValueError:
                    privilege_facts = {}
            if privilege_facts.get("elevation") == "none":                           # the SSH user cannot become root through a non-interactive sudo: say exactly what is missing
                blockers.append(_blocker(privilege_facts.get("reason") or "sudo_failed", {"server": server.name, "user": server.ssh_user}))
            panels = self._panel_names(db, server_id)
            record = db.get(ServerDomain, server_id)
            record_view = None if record is None else {"domain": record.domain, "state": record.state, "not_after": aware(record.not_after)}
            named = {s.host: {"id": s.id, "name": s.name, "host": s.host} for s in db.scalars(select(TunnelServer)).all()}
            tunnel_views = []
            for ident in p["tunnel_ids"]:
                tunnel = db.get(Tunnel, ident)
                exit_row = db.get(TunnelServer, tunnel.exit_id)
                tunnel_views.append({"id": tunnel.id, "name": tunnel.name, "engine": tunnel.engine, "state": tunnel.state, "distance": tunnel.distance,
                                     "destination": {"id": exit_row.id, "name": exit_row.name, "host": exit_row.host}})
        tunnel_view = tunnel_views[0] if tunnel_views else None
        if tunnel_views and not any(v["state"] == "ready" for v in tunnel_views):
            blockers.append(_blocker("tunnel_not_ready", {"tunnel": tunnel_views[0]["name"], "state": tunnel_views[0]["state"]}))
        # the public TLS endpoint is the server that runs Sanaei: clients connect to it, whatever the tunnel does with their traffic afterwards
        certificate, dns = {"action": "none", "domain": p["domain"]}, None
        if p["domain"]:
            left = _days_left(record_view, p["domain"])
            reuse = left is not None and left > certs.RENEW_WARNING_DAYS
            certificate = {"action": "reuse" if reuse else "issue", "domain": p["domain"], **({"days_left": left} if reuse else {})}
            dns = certs.dns_check(p["domain"], source["host"], self.resolver)
            if not dns["ok"]:
                found = self._dns_problem(dns, p["domain"], source, tunnel_view, named)
                (warnings if reuse else blockers).append(found)
            if record_view and record_view["state"] in {"active", "expiring"} and record_view["domain"] != p["domain"]:
                warnings.append(_blocker("domain_change", {"from": record_view["domain"], "to": p["domain"]}))
            if read_panel and check_server and not blockers and self.remote_ready():          # a request that is already refused does not touch the server
                found_blockers, found_warnings, have = self._server_check(server_id, p["domain"])
                blockers += found_blockers
                warnings += found_warnings
                if have and have.get("ok") and have["days_left"] > certs.RENEW_WARNING_DAYS and certificate["action"] == "issue":
                    certificate = {"action": "reuse", "domain": p["domain"], "days_left": have["days_left"], "source": "server"}    # the server already has a good one
        listed, panel_read = [], False
        if read_panel and panels:
            try:
                listed = self.ras._client(self._panel_endpoints(server_id)[0]).inbound_summaries()
                panel_read = True
            except (sanaei.PanelError, ValueError, OSError):
                warnings.append(_blocker("panel_not_readable"))
        busy = {int(r["port"]) for r in listed if r.get("port")}
        protocol_plan = []
        for protocol in p["protocols"]:
            if protocol not in sanaei_install.PROXY_PROTOCOLS:
                continue
            tls = protocol in sanaei.TLS_REQUIRED
            existing = next((r for r in listed if r["remark"] == sanaei.MANUAL + protocol and r["owned"]), None)
            if existing is not None:
                if existing["protocol"] != protocol:
                    action = "blocked"
                    blockers.append(_blocker("inbound_protocol_mismatch", {"protocol": protocol, "found": str(existing["protocol"])}))
                elif tls and (existing["security"] != "tls" or (p["domain"] and existing["tls_domain"] != p["domain"])):
                    action = "move_to_tls"
                else:
                    action = "reuse"
                protocol_plan.append({"protocol": protocol, "action": action, "port": existing["port"], "tls": tls})
                continue
            port = next((c for c in SHARED_PORTS if c not in busy), None) if panel_read else None
            if panel_read and port is None:
                blockers.append(_blocker("no_free_port", {"protocol": protocol}))
            if port is not None:
                busy.add(port)
            protocol_plan.append({"protocol": protocol, "action": "create", "port": port, "tls": tls})
        steps = [{"step": "connect", "detail": "ssh to the server with the stored credential and pinned host key"},
                 {"step": "panel", "detail": "adopt the registered Sanaei panel" if panels else "install Sanaei 3.9.0 (pinned, checked), then register it"}]
        if p["domain"]:
            steps.append({"step": "domain", "detail": f"{p['domain']}: DNS check, certificate, renewal"})
        steps.append({"step": "inbounds", "detail": "one shared inbound per protocol: " + ", ".join(p["protocols"])
                      + (" (Trojan only with the certificate)" if "trojan" in p["protocols"] else "")})
        steps.append({"step": "routes", "detail": ("every shared inbound leaves through the lowest-Distance tunnel that is in service, and follows the next one by itself; fail closed" if len(p["tunnel_ids"]) > 1
                                                          else "every shared inbound leaves through the tunnel; fail closed") if p["tunnel_ids"] else "no tunnel: traffic leaves directly"})
        steps.append({"step": "verify", "detail": "panel login, Xray running, each inbound enabled and listening, the TLS handshake, the tunnel route"})
        return {"protocols": p["protocols"], "domain": p["domain"], "domain_source": p["domain_source"], "email": p["email"], "tunnel_id": p["tunnel_id"],
                "tunnel_ids": p["tunnel_ids"], "source": source, "tls_endpoint": source, "tunnel": tunnel_view, "tunnels": tunnel_views,
                "destination": tunnel_view["destination"] if tunnel_view else None, "traffic": "tunnels" if tunnel_views else "direct", "dns": dns, "certificate": certificate,
                "panel": {"action": "adopt" if panels else "install", "name": panels[0] if panels else ""}, "protocol_plan": protocol_plan,
                "blockers": blockers, "warnings": warnings, "steps": steps, "server_write_approved": approved,
                "writes_done": False}

    def _server_check(self, server_id: str, domain: str) -> tuple[list[dict], list[dict], dict | None]:
        """What the certificate needs from the server itself, read before anything is installed (read-only SSH): root, a package manager, port 80 free (and
        who holds it), the CA reachable, and the certificate the server already has. A server that cannot be read now is only a warning here; the run tests
        the connection again."""
        try:
            run = self._runner(server_id)
            found = certs.preflight(run, domain)
            have = certs.status(run, domain) if found["facts"].get("cert") == "present" else None
        except Exception:                                                  # advisory: a preview never fails because a server did not answer
            return [], [_blocker("server_not_read")], None
        if "server_unreachable" in found["blocking"]:
            return [], [_blocker("server_not_read")], None

        def blocker(item: str) -> dict:
            code, _, detail = item.partition(":")
            return _blocker(code, {"process": detail} if detail else None)
        return [blocker(x) for x in found["blocking"]], [blocker(x) for x in found["warnings"]], have

    @staticmethod
    def _dns_problem(dns: dict, domain: str, source: dict, tunnel: dict | None, named: dict) -> dict:
        """Why DNS is not right, in terms of this setup: a domain that points at the tunnel's foreign exit (or any other registered server)
        instead of the server that runs Sanaei is called out by name, because that is the usual topology mistake."""
        code = dns["reason"]
        detail = {"domain": domain, "found": ", ".join(dns["addresses"]), "expected": dns["expected"], "server": source["name"]}
        if code == "dns_points_elsewhere":
            other = next((named[a] for a in dns["addresses"] if a in named and a != source["host"]), None)
            if other is not None:
                code = "dns_points_to_destination" if tunnel is not None and tunnel["destination"]["id"] == other["id"] else "dns_points_to_other_server"
                detail["other"] = other["name"]
        return _blocker(code, detail)

    # -- One page: tunnels, domain, Sanaei, in one approved run

    def one_click_plan(self, actor, server_id: str, body: dict) -> dict:
        """The whole change in one list: the servers that need the Owner's permission, each tunnel (reused or created, with its Distance), and Sanaei's own plan (domain, DNS,
        certificate, inbounds). Reads only (DNS and the panel's own inbound list); writes nothing and never starts anything."""
        self._gate_read_only(actor, server_id)
        rows, blockers, warnings, seen = [], [], [], set()
        with self.ras.sessions() as db:
            source = db.get(TunnelServer, server_id)
            source_view = {"id": source.id, "name": source.name, "host": source.host, "role": source.role, "approved": source.write_approved_at is not None}
            servers = {source.id: source_view}
            for index, entry in enumerate(body.get("tunnels") or []):
                exit_id, engine = str((entry or {}).get("exit_id") or ""), str((entry or {}).get("engine") or "")
                distance = (entry or {}).get("distance", index + 1)
                exit_row = db.get(TunnelServer, exit_id)
                code = ""
                if exit_row is None:
                    code = "server_missing"
                elif exit_row.id == source.id or exit_row.host == source.host:
                    code = "egress_requires_separate_hosts"
                elif exit_row.role == "source" or source.role == "exit":
                    code = "server_role_mismatch"
                elif self.ras._protected_host(exit_row.host):
                    code = "target_protected"
                if not code:
                    try:
                        if engine_registry.get(engine).describe()["state"] != "available":
                            code = "engine_unsupported"
                    except ValueError:
                        code = "engine_unsupported"
                if not code and (type(distance) is not int or not 1 <= distance <= 1000):
                    code = "invalid_distance"
                if not code and (exit_id, engine) in seen:
                    code = "entry_duplicate"
                if code:
                    blockers.append(_blocker(code, {"row": index + 1}))
                    continue
                seen.add((exit_id, engine))
                servers[exit_row.id] = {"id": exit_row.id, "name": exit_row.name, "host": exit_row.host, "role": exit_row.role, "approved": exit_row.write_approved_at is not None}
                found = db.scalar(select(Tunnel).where(Tunnel.source_id == source.id, Tunnel.exit_id == exit_row.id, Tunnel.engine == engine, Tunnel.state != "removed"))
                rows.append({"exit": servers[exit_row.id], "engine": engine, "distance": distance,
                             "action": "create" if found is None else ("reuse" if found.state == "ready" else "repair"),
                             "tunnel_id": found.id if found else "", "name": found.name if found else "", "state": found.state if found else ""})
            if len({r["distance"] for r in rows}) < len(rows):
                warnings.append(_blocker("distance_tie"))
        setup = self._plan(server_id, {"domain": body.get("domain") or "", "protocols": body.get("protocols"), "email": body.get("email") or "", "tunnel_ids": []},
                           read_panel=True, check_server=not blockers)
        blockers += setup["blockers"]
        warnings += setup["warnings"]
        needs = [v["name"] for v in servers.values() if not v["approved"]]
        return {"source": source_view, "servers": list(servers.values()), "needs_approval": needs, "tunnels": rows,
                "traffic": "tunnels" if rows else "direct", "sanaei": setup, "blockers": blockers, "warnings": warnings, "writes_done": False}

    def ensure_one_click(self, actor, server_id: str, body: dict) -> dict:
        """The refusal that happens before anything is queued: the first blocker as its code, or the servers whose permission was not given."""
        if server_id in self._running:
            raise ValueError("setup_already_running")
        plan = self.one_click_plan(actor, server_id, body)
        if plan["blockers"]:
            raise ValueError(plan["blockers"][0]["code"])
        confirmed = set(body.get("confirm_servers") or [])
        if not set(plan["needs_approval"]) <= confirmed:
            raise ValueError("approval_required")
        return plan

    @sanaei_operation.batched
    def one_click(self, actor, server_id: str, body: dict) -> dict:
        """Everything the Owner approved, in order, as one run that can be repeated: permission for the listed servers, each tunnel installed and proven (a failed tunnel
        leaves every other one alone), then Sanaei (panel, domain and certificate, inbounds) attached to the tunnels that are in service, ordered by Distance. READY only
        when every step succeeded; a retry reuses whatever already works."""
        plan = self.ensure_one_click(actor, server_id, body)
        scope = ("one-click setup: " + ", ".join(sorted({v["name"] for v in plan["servers"]})))[:200]
        by_id = {v["id"]: v for v in plan["servers"]}
        for server in plan["servers"]:
            if not server["approved"]:
                progress.note("approve", status="running", detail=server["name"])
                self.ras.tunnels.approve_writes(actor, server["id"], scope, server["name"])
        blocked = self._certificate_gate(actor, server_id, plan, body)
        if blocked is not None:                                                 # a predictable certificate blocker stops the run before anything is installed
            self._audit(actor, "server.one_click", server_id, {"state": "failed", "tunnels": [], "domain": plan["sanaei"]["domain"], "setup": "failed",
                                                               "stopped_before_install": blocked["reason"]})
            return {"ok": False, "state": "failed", "tunnels": [], "setup": blocked, "approved": [v["name"] for v in plan["servers"] if not v["approved"]]}
        results: list[dict] = []
        groups: dict[str, list[dict]] = {}
        for row in plan["tunnels"]:
            groups.setdefault(row["exit"]["id"], []).append(row)
        for exit_id, rows in groups.items():
            progress.note("tunnels", status="running", detail=by_id[exit_id]["name"])
            try:
                done = self.ras.tunnels.pool_install(actor, server_id, exit_id, [{"engine": r["engine"], "distance": r["distance"]} for r in rows])
                outcome = {r["engine"]: r for r in done["results"]}
            except (ValueError, sanaei.PanelError) as exc:                       # this destination failed as a whole; the others carry on
                outcome = {r["engine"]: {"ok": False, "reason": str(exc)[:120], "tunnel_id": r["tunnel_id"], "name": r["name"], "state": r["state"], "observed_exit_ip": ""} for r in rows}
            for r in rows:
                got = outcome.get(r["engine"], {})
                results.append({"destination": by_id[exit_id]["name"], "engine": r["engine"], "distance": r["distance"], "ok": bool(got.get("ok")), "reason": got.get("reason", ""),
                                "tunnel_id": got.get("tunnel_id", ""), "name": got.get("name", ""), "state": got.get("state", ""), "observed_exit_ip": got.get("observed_exit_ip", "")})
        ready_ids = [r["tunnel_id"] for r in results if r["ok"] and r["tunnel_id"]]
        setup_result: dict
        if plan["tunnels"] and not ready_ids:
            setup_result = {"ok": False, "state": "skipped", "reason": "no_tunnel_ready", "steps": [], "protocol_states": []}
            progress.note("sanaei", status="blocked", detail="no_tunnel_ready")
        else:
            progress.note("sanaei", status="running", detail=plan["sanaei"]["domain"] or "no domain")
            setup_result = self.setup(actor, server_id, {"domain": body.get("domain") or "", "protocols": body.get("protocols"), "email": body.get("email") or "", "tunnel_ids": ready_ids,
                                                             **({"install_source": body["install_source"]} if body.get("install_source") else {})})
        tunnels_ok = all(r["ok"] for r in results)
        state = "ready" if tunnels_ok and setup_result.get("state") == "ready" else ("failed" if setup_result.get("state") in {"failed", "skipped"} else "partial")
        self._audit(actor, "server.one_click", server_id, {"state": state, "tunnels": [{"to": r["destination"], "engine": r["engine"], "ok": r["ok"]} for r in results],
                                                           "domain": plan["sanaei"]["domain"], "setup": setup_result.get("state", "")})
        return {"ok": state == "ready", "state": state, "tunnels": results, "setup": setup_result, "approved": [v["name"] for v in plan["servers"] if not v["approved"]]}

    def _certificate_gate(self, actor, server_id: str, plan: dict, body: dict) -> dict | None:
        """Before the first tunnel is installed: when a certificate has to be requested, prove the challenge works (port 80 opened for it if a firewall is
        active, then the same HTTP-01 challenge against the CA's test service). A blocker found here costs nothing and leaves the server as it was; the
        result is recorded like any run, so the Owner sees the exact stage and reason. None when there is nothing to stop."""
        domain = plan["sanaei"]["domain"]
        if not domain or plan["sanaei"]["certificate"]["action"] != "issue":
            return None
        progress.note("certificate", status="running", detail=domain)
        steps: list[dict] = [{"step": "request", "status": "running", "domain": domain, "email": plan["sanaei"]["email"], "tunnel_id": None, "tunnel_ids": [],
                              "protocols": list(plan["sanaei"]["protocols"]), "detail": domain + " · " + ", ".join(plan["sanaei"]["protocols"])}]

        def note(step: str, status: str, detail: str = "", log: str = "") -> bool:
            steps.append({"step": step, "status": status, "detail": detail[:200], **({"log": log[-500:]} if log else {})})
            return status == "ok"

        p = self.normalize(server_id, {"domain": domain, "protocols": plan["sanaei"]["protocols"], "email": plan["sanaei"]["email"], "tunnel_ids": []})
        reason, tail = "", ""
        try:
            run = self._runner(server_id)
            self._firewall_step(server_id, [80], note, "firewall:certificate")
            progress.note("certificate_probe", detail="the challenge against the CA's test service")
            installed = certs._install_certbot(run)
            if installed:
                reason = installed
            else:
                probe = certs.challenge_probe(run, domain, plan["sanaei"]["email"])
                reason, tail = ("" if probe["ok"] else probe["reason"]), probe["tail"]
        except Exception:                                                     # a gate that cannot run never blocks: the connect and domain steps will say what is true
            return None
        if not reason:
            return None
        note("certificate", "blocked", reason, tail)
        return self._finish(server_id, actor, p, steps, [], None, {})

    def _gate_read_only(self, actor, server_id: str) -> None:
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            if db.get(TunnelServer, server_id) is None:
                raise ValueError("server_missing")

    @sanaei_operation.batched
    def setup(self, actor, server_id: str, params: dict, *, manage_firewall: bool = True, bind_loopback: bool = False) -> dict:
        """Bring a registered server to the state the Owner asked for: panel, domain and certificate, one shared inbound per protocol,
        routes through the chosen tunnel, and a check of what is really serving. Every step checks before it writes, so a second run changes
        nothing; a step that is blocked leaves the others running and is named in the result. The request is written first, so a run that is
        cut off can be repeated with the same domain, protocols and tunnel."""
        self._gate(actor, server_id, write=True)
        with self._guard:
            if server_id in self._running:
                raise ValueError("setup_already_running")
            self._running.add(server_id)
        try:
            plan = self._plan(server_id, params, read_panel=False)
            if plan["blockers"]:
                raise ValueError(plan["blockers"][0]["code"])
            normalized=self.normalize(server_id, params)
            normalized["manage_firewall"]=manage_firewall
            normalized["bind_loopback"]=bind_loopback
            return self._run(actor, server_id, normalized)
        finally:
            with self._guard:
                self._running.discard(server_id)

    def _run(self, actor, server_id: str, p: dict) -> dict:
        with self.ras.sessions() as db:
            server = db.get(TunnelServer, server_id)
            host, scope = server.host, server.write_scope
            last = db.get(ServerSetup, server_id)
            previous = json.loads(last.steps or "[]") if last is not None else []
        request = {"step": "request", "status": "running", "domain": p["domain"], "email": p["email"], "tunnel_id": p["tunnel_id"],
                   "tunnel_ids": p["tunnel_ids"], "protocols": p["protocols"], "detail": (p["domain"] or "no domain") + " · " + ", ".join(p["protocols"])}
        steps: list[dict] = [request]
        carried = [dict(s, carried=True) for s in previous if s.get("step", "").startswith("inbound:") and s.get("status") == "ok"]

        def save() -> None:
            names = {s["step"] for s in steps}
            self._save_steps(server_id, steps + [s for s in carried if s["step"] not in names])

        def note(step: str, status: str, detail: str = "", log: str = "") -> bool:
            steps.append({"step": step, "status": status, "detail": detail[:200], **({"log": log[-500:]} if log else {})})
            progress.note(step, status=status, detail=detail)
            save()
            return status == "ok"

        save()
        ready: list[str] = []
        verified: dict = {}
        endpoint = None
        try:
            found = self.ras.tunnels.test_server(actor, server_id)
            if found["status"] != "CONNECTED":
                note("connect", "failed", "server_" + found["status"].lower())
                return self._finish(server_id, actor, p, steps, ready, endpoint, verified)
            note("connect", "ok", found["facts"].get("os", ""))
            endpoints = self._panel_endpoints(server_id)
            if not endpoints:
                if found["facts"].get("sanaei") == "unowned":
                    note("panel", "failed", "existing_panel_needs_credentials")      # an unknown panel's password is never reset
                    return self._finish(server_id, actor, p, steps, ready, endpoint, verified)
                installed = self.ras.install_on_server(actor, server_id, {
                    "bind_loopback": p.get("bind_loopback", False),
                    "confirm_host": host, "scope": ("one-click setup: " + (scope or "authorized server"))[:200],
                    **({"management_port": int(p["management_port"])} if p["management_port"] else {}),
                    **({"web_base_path": p["web_base_path"]} if p["web_base_path"] else {}),
                    **({"install_source": p["install_source"]} if p.get("install_source") else {})})
                if not installed.get("ok"):
                    note("panel", "failed", installed.get("reason", "install_failed"))
                    return self._finish(server_id, actor, p, steps, ready, endpoint, verified)
                note("panel", "ok", "installed and registered")
                endpoints = self._panel_endpoints(server_id)
            else:
                self.ras._client(endpoints[0]).health()                                  # a real login, not just a registry entry
                note("panel", "ok", "adopted " + endpoints[0].name)
            endpoint = endpoints[0]
            if p["domain"] and p.get("manage_firewall", True):
                self._firewall_step(server_id, [80], note, "firewall:certificate")          # the certificate challenge arrives on port 80
            self._domain_step(actor, server_id, p, note)
            ready = self._inbound_step(actor, server_id, endpoint, p, note)
            if p.get("manage_firewall", True):
                self._firewall_step(server_id, self._inbound_ports(endpoint, ready), note, "firewall:inbounds")
            self._route_step(actor, server_id, endpoint, p, ready, note)
            verified = self._verify_step(server_id, endpoint, p, ready, note)
        except (sanaei.PanelError, ValueError) as exc:
            note("error", "failed", str(exc))
        except Exception as exc:                                                        # a run is never left marked as running
            note("error", "failed", "unexpected_" + type(exc).__name__)
        return self._finish(server_id, actor, p, steps, ready, endpoint, verified)

    def _inbound_ports(self, endpoint, protocols: list[str]) -> list[int]:
        """The ports the shared inbounds of these protocols listen on (read from the panel)."""
        try:
            listed = {r["remark"]: r for r in self.ras._client(endpoint).inbound_summaries()}
        except (sanaei.PanelError, ValueError):
            return []
        return [int(listed[sanaei.MANUAL + x]["port"]) for x in protocols if listed.get(sanaei.MANUAL + x, {}).get("port")]

    def _firewall_step(self, server_id: str, ports: list[int], note, label: str) -> None:
        """Allow these public ports through the server's firewall when one is active, with rules that carry our comment, read back and checked for order.
        No active firewall means nothing to open; a firewall that cannot be read leaves the proof to the reachability check that follows."""
        if not ports:
            return
        try:
            rules = firewall.sanaei_rules(server_id, ports)
            status, out = self._runner(server_id)(firewall.ensure_command(rules), 60)
        except (ValueError, OSError) as exc:
            note(label, "skipped", "firewall_unchecked:" + type(exc).__name__)
            return
        parsed = firewall.parse(out)
        if "mode" not in parsed:
            note(label, "skipped", "firewall_unchecked")
            return
        ok, why = firewall.judge(parsed, len(rules))
        ports_text = ", ".join(str(p) for p in sorted(set(ports)))
        note(label, "ok" if ok else "failed", (("no active firewall" if why == "no_active_firewall" else f"{why}: tcp {ports_text} allowed") if ok else why))

    def _save_steps(self, server_id: str, steps: list) -> None:
        """The ledger of the run so far. It replaces nothing else: the last result's state and selection stay until the run ends."""
        with self.ras.sessions() as db:
            row = db.get(ServerSetup, server_id)
            if row is None:
                row = ServerSetup(server_id=server_id)
                db.add(row)
            row.steps, row.last_run_at = json.dumps(steps), utcnow()
            db.commit()

    def _domain_step(self, actor, server_id, p, note) -> None:
        if not p["domain"]:
            note("domain", "skipped", "not_needed")
            return
        result = self.domain_setup(actor, server_id, p["domain"], p["email"])
        if result["ok"]:
            note("domain", "ok", f"{p['domain']} · {result['days_left']} days · renewal " + ("tested" if result.get("renewal_tested") else "unproven")
                 + (" · " + result["warning"] if result.get("warning") else ""))
        else:
            note("domain", "blocked", result["reason"], result.get("log_tail", ""))

    def _inbound_step(self, actor, server_id, endpoint, p, note) -> list[str]:
        listed = self.ras._client(endpoint).inbound_summaries()
        with self.ras.sessions() as db:
            material = tls_material(db, server_id)
        busy = {int(r["port"]) for r in listed if r.get("port")} | self._listening_ports(server_id)
        ready = []
        for protocol in p["protocols"]:
            status, detail = self._ensure_inbound(actor, endpoint, protocol, protocol, material, listed, busy)
            note("inbound:" + protocol, status, detail)
            if status == "ok":
                ready.append(protocol)
        return ready

    def _ensure_inbound(self, actor, endpoint, protocol: str, name: str, material, listed: list, busy: set) -> tuple[str, str]:
        """The shared inbound `ap-<name>` of `protocol`: found, moved to TLS if it needs it, or created on a free port. (status, detail).
        An existing inbound is never replaced or recreated; one that is not what its name says is reported, not touched."""
        needs_tls = protocol in sanaei.TLS_REQUIRED
        existing = next((r for r in listed if r["remark"] == sanaei.MANUAL + name and r["owned"]), None)
        if needs_tls and material is None:
            return "blocked", "domain_certificate_required"
        try:
            if existing is not None:
                if existing["protocol"] != protocol:
                    return "failed", "inbound_protocol_mismatch"
                if needs_tls and (existing["security"] != "tls" or existing["tls_domain"] != material["domain"]
                                  or existing["tls_certificate"] != material["certificate"]):
                    self.ras.set_inbound_tls(actor, endpoint.id, existing["id"])
                    return "ok", f"port {existing['port']} moved to TLS"
                return "ok", f"port {existing['port']} present"
            port = next((c for c in SHARED_PORTS if c not in busy), None)
            if port is None:
                return "failed", "no_free_port"
            self.ras.add_inbound(actor, endpoint.id, protocol, port, name, "tcp", tls=needs_tls)
            busy.add(port)
            return "ok", f"port {port} created"
        except (sanaei.PanelError, ValueError) as exc:
            return "failed", str(exc)

    def _route_step(self, actor, server_id, endpoint, p, ready, note) -> None:
        ids = p["tunnel_ids"]
        if not ids:
            note("routes", "skipped", "no tunnel")
            return
        if not ready:
            note("routes", "skipped", "no inbound")
            return
        # every tunnel of the group is proven now, so the standbys are known good before they are needed; the first in service (Distance order) carries
        proofs, exit_ip = {}, ""
        for tunnel_id in ids:
            try:
                answer = self.ras.tunnels.health(actor, tunnel_id)
                proofs[tunnel_id] = bool(answer.get("ok"))
                exit_ip = exit_ip or str(answer.get("checks", {}).get("observed_exit_ip", "")) if proofs[tunnel_id] else exit_ip
            except (ValueError, sanaei.PanelError):
                proofs[tunnel_id] = False
            proofs[tunnel_id] = proofs[tunnel_id] and bool(self.ras.tunnels.route_target(tunnel_id)["reason"] != "tunnel_disabled")      # a tunnel the Owner disabled is never the one that carries
        first = next((t for t in ids if proofs[t]), None)
        self._adopt_policy(actor, endpoint, ids, proofs, first, note)
        inbounds = {r["remark"]: r for r in self.ras._client(endpoint).inbound_summaries()}
        for protocol in ready:
            ref = inbounds[sanaei.MANUAL + protocol]["id"]
            with self.ras.sessions() as db:
                route = db.scalar(select(RasInboundRoute).where(RasInboundRoute.endpoint_id == endpoint.id, RasInboundRoute.inbound_ref == ref))
                held = route.tunnel_id if route is not None and route.mode == "TUNNEL" and route.tunnel_id in ids and proofs.get(route.tunnel_id) else None
                current = held or first or ids[0]                                         # a route already on a working tunnel is not moved by a re-run
                same = (route is not None and route.mode == "TUNNEL" and route.tunnel_id == current and route.state == "applied"
                        and json.loads(route.candidates or "[]") == ids)
            if not same:
                self.ras.set_inbound_route(actor, endpoint.id, ref, "TUNNEL", current, candidates=ids)
        try:
            attached = self.ras.inherit_routes(actor, endpoint.id)               # every other inbound of ours follows the same tunnel group
        except (sanaei.PanelError, ValueError) as exc:
            note("routes:inherit", "failed", str(exc))
            attached = []
        if attached:
            note("routes:inherit", "ok", f"{len(attached)} more inbound(s) now follow the tunnel group")
        if first is None:
            note("routes", "blocked", "tunnel_not_healthy")
            return
        result = self.ras.sync_endpoint(actor, endpoint.id)
        bad = [r["detail"] for r in result.get("results", []) if not r.get("ok", True)]
        note("routes", "failed" if bad else "ok", ", ".join(bad) if bad else f"{len(ready)} inbound(s) leave through the tunnel · exit {exit_ip}")

    def _adopt_policy(self, actor, endpoint, ids: list[str], proofs: dict, first, note) -> None:
        """The panel's default outbound becomes the Owner's tunnel group, in Distance order: the dedicated inbounds follow it, and so do the shared ones, by themselves.
        A single default route the Owner chose by hand is theirs: it is kept and said so, never silently replaced."""
        with self.ras.sessions() as db:
            row = db.get(RasEndpoint, endpoint.id)
            manual = bool(row.route_mode) and not row.route_candidates
            held = row.route_tunnel_id if row.route_tunnel_id in ids and proofs.get(row.route_tunnel_id) else None
        if manual:
            note("routes:default", "ok", "kept the Owner's own default route")
            return
        self.ras.set_default_route(actor, endpoint.id, "TUNNEL", held or first or ids[0], candidates=ids)
        note("routes:default", "ok", f"the panel's default outbound follows {len(ids)} tunnel(s) in Distance order")

    def _routing_proof(self, client, endpoint_id: str, template: dict | None, row: dict, route, target: dict) -> str:
        """Why this inbound's traffic is not provably on its tunnel, or "". Read back from the live Xray template: exactly one rule for the inbound's tag, selecting
        the owned loopback outbound that points at the tunnel's proxy port, and that tunnel passes its traffic proof (so the exit is the foreign one)."""
        if template is None:
            return "routing_unreadable"
        key = sanaei_routing.outbound_tag(_route_key(endpoint_id, row["id"]))
        try:
            rules = sanaei_routing._rules_of(template, row["tag"])
        except ValueError:
            return "route_rule_conflict"
        outbound = next((x for x in template.get("outbounds", []) if x.get("tag") == key), None)
        port = (((outbound or {}).get("settings") or {}).get("servers") or [{}])[0].get("port")
        if len(rules) != 1 or rules[0].get("outboundTag") != key or outbound is None:
            return "route_not_in_force"
        if not target.get("ready"):
            return "tunnel_path_unproven"
        if port != target.get("proxy_port"):
            return "route_points_elsewhere"
        return ""

    def _record_verification(self, endpoint_id: str, ok: bool, reason: str) -> None:
        """The panel's honest status: `verified` only when the proof above held, otherwise `unverified` with the first thing that did not."""
        with self.ras.sessions() as db:
            row = db.get(RasEndpoint, endpoint_id)
            if row is None:
                return
            row.qualification = "verified" if ok else "unverified"
            row.last_error = "" if ok else reason[:200]
            if ok:
                row.verified_at = utcnow()
            db.commit()

    def verify_panel(self, actor, endpoint_id: str) -> dict | None:
        """Prove an installed panel again (the Test button): its login, each shared inbound, Xray, the tunnel routes read back from the live template and the
        listening ports. Reads only. None for a panel that One-Click did not install (nothing recorded to prove it against)."""
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            endpoint = db.get(RasEndpoint, endpoint_id)
            setup = db.get(ServerSetup, endpoint.ssh_server_id) if endpoint is not None and endpoint.ssh_server_id else None
            if endpoint is None or endpoint.kind != "sanaei" or setup is None:
                return None
            db.expunge(endpoint)
            server_id, steps = endpoint.ssh_server_id, json.loads(setup.steps or "[]")
        request = _request_of(steps)
        ready = sorted(s["step"].split(":", 1)[1] for s in steps if s.get("step", "").startswith("inbound:") and s.get("status") == "ok")
        p = {"tunnel_ids": request.get("tunnel_ids") or [], "protocols": request.get("protocols") or ready, "domain": request.get("domain", "")}
        seen: list[dict] = []

        def note(step, status, detail="", log=""):
            seen.append({"step": step, "status": status, "detail": detail})
            return status == "ok"

        try:
            states = self._verify_step(server_id, endpoint, p, ready, note)
        except (sanaei.PanelError, ValueError) as exc:
            states, seen = {}, [{"step": "verify", "status": "failed", "detail": str(exc)}]
        problems = [f"{name}: {state[1]}" for name, state in states.items() if state[1]] or ([seen[-1]["detail"]] if seen and seen[-1]["status"] != "ok" else [])
        if not states and not problems:
            problems = ["no_inbound_to_verify"]
        self._record_verification(endpoint_id, not problems, problems[0] if problems else "")
        return {"ok": not problems, "state": "verified" if not problems else "unverified", "reasons": problems,
                "inbounds": {name: {"state": state[0], "reason": state[1]} for name, state in states.items()}}

    def _verify_step(self, server_id, endpoint, p, ready, note) -> dict:
        """What is really serving, per protocol: enabled in the panel, Xray running, TLS where required with the right certificate, the tunnel
        route applied, the port listening on the server, a real TLS handshake with the domain's certificate, and the port reachable from here.
        A protocol is `verified` only when all of that holds; otherwise it is `configured` with the first thing that does not. Reads only."""
        client = self.ras._client(endpoint)
        health = client.health()
        xray = ((health.get("xray") or {}).get("state") or "") if isinstance(health, dict) else ""
        listed = {r["remark"]: r for r in client.inbound_summaries()}
        with self.ras.sessions() as db:
            routes = {r.inbound_ref: r for r in db.scalars(select(RasInboundRoute).where(RasInboundRoute.endpoint_id == endpoint.id)).all()}
            material = tls_material(db, server_id)
            host = db.get(TunnelServer, server_id).host
        listening = self._listening(server_id)
        run = self._runner(server_id)
        template = None
        if p["tunnel_ids"]:
            try:
                template = client.xray_template()["xraySetting"]
            except (sanaei.PanelError, ValueError, KeyError):
                template = None
        states: dict = {}
        for protocol in ready:
            row, tls = listed.get(sanaei.MANUAL + protocol), protocol in sanaei.TLS_REQUIRED
            if row is None or not row["enable"]:
                reason = "disabled_in_panel"
            elif xray not in {"", "running"}:
                reason = "xray_" + xray
            elif tls and row["security"] != "tls":
                reason = "without_tls"
            elif tls and material is not None and row["tls_domain"] != material["domain"]:
                reason = "tls_domain_mismatch"
            elif p["tunnel_ids"] and (routes.get(row["id"]) is None or routes[row["id"]].state != "applied"):
                reason = "route_not_applied"
            elif p["tunnel_ids"] and (why := self._routing_proof(client, endpoint.id, template, row, routes[row["id"]],
                                                                 self.ras.tunnels.route_target(routes[row["id"]].tunnel_id))):
                reason = why
            elif listening is None:
                reason = "verification_unavailable"
            elif int(row["port"]) not in listening:
                reason = "not_listening"
            elif tls and material is not None and not self._tls_handshake(run, int(row["port"]), material["domain"]):
                reason = "tls_handshake_failed"
            elif not self._reachable(host, int(row["port"])):
                reason = "unreachable_from_panel"
            else:
                reason = ""
            states[protocol] = ("configured", reason) if reason else ("verified", "")
        problems = [f"{name}: {state[1]}" for name, state in states.items() if state[1]]
        note("verify", "failed" if problems else "ok", "; ".join(problems) if problems else f"xray {xray or 'unknown'} · {len(states)} inbound(s) verified")
        return states

    def _tls_handshake(self, run, port: int, domain: str) -> bool:
        """A real TLS handshake with the listener from the server itself: the certificate it presents must be trusted, unexpired and valid for the domain."""
        d = shlex.quote(domain)
        status, out = run(f"echo | timeout 15 openssl s_client -connect 127.0.0.1:{int(port)} -servername {d} -verify_hostname {d} 2>&1 "
                          "| grep -E 'Verify return code|Verification'; true", 30)
        return status == 0 and ("Verify return code: 0" in (out or "") or "Verification: OK" in (out or ""))

    def _reachable(self, host: str, port: int) -> bool:
        try:
            sock = self.connect((host, int(port)), timeout=5)
        except OSError:
            return False
        try:
            sock.close()
        except OSError:
            pass
        return True

    def _listening(self, server_id: str) -> set[int] | None:
        """Ports the server itself is listening on (read only); None when it could not be read."""
        status, out = self._runner(server_id)("ss -H -ltnu 2>/dev/null | awk '{print $5}'", 20)
        if status != 0:
            return None
        return {int(token.rsplit(":", 1)[-1]) for token in (out or "").split() if token.rsplit(":", 1)[-1].isdigit()}

    def _listening_ports(self, server_id: str) -> set[int]:
        """The same, for choosing a port: a new inbound never takes one that another service holds."""
        return self._listening(server_id) or set()

    def _finish(self, server_id, actor, p, steps, ready, endpoint, verified) -> dict:
        wanted = list(p["protocols"])
        problems = [s for s in steps if s["status"] in {"failed", "blocked"}]
        states = {x: _protocol_state(x, steps, verified) for x in wanted}
        steps[0] = dict(steps[0], status="ok")                                         # the request ledger entry: the run ended
        steps.extend({"step": "protocol:" + x, "status": "info", "state": state, "detail": reason} for x, (state, reason) in states.items())
        state = "ready" if not problems and all(s == "verified" for s, _ in states.values()) else (
            "failed" if any(s["step"] in {"connect", "panel", "error", "certificate"} for s in problems) else "partial")
        now = utcnow()
        weak = next((f"protocol:{x}: {reason}" for x, (s, reason) in states.items() if s != "verified" and reason), "")
        if endpoint is not None:
            self._record_verification(endpoint.id, state == "ready", (problems[0]["step"] + ": " + problems[0]["detail"]) if problems else weak or "not_verified")
        with self.ras.sessions() as db:
            row = db.get(ServerSetup, server_id)
            if row is None:
                row = ServerSetup(server_id=server_id)
                db.add(row)
            row.protocols, row.tunnel_id, row.state = json.dumps(p["protocols"]), p["tunnel_id"], state       # the selection; what is usable is in the steps
            row.steps = json.dumps(steps)
            row.last_error = (problems[0]["step"] + ": " + problems[0]["detail"])[:200] if problems else weak[:200]
            row.last_run_at = now
            if state == "ready":
                row.last_ok_at = now
            self.ras.directory._audit(db, actor.id, "server.setup", "tunnel_server", server_id, {
                "state": state, "protocols": sorted(ready), "verified": sorted(x for x, (s, _) in states.items() if s == "verified"),
                "domain": p["domain"], "tunnel": p["tunnel_id"] or "", "problems": [s["step"] for s in problems]})
            db.commit()
        try:
            self.ras.tunnels.test_server(actor, server_id)              # the Servers page shows what the last test saw: refresh it now the run is over, so it never says "Not installed" next to a working panel
        except (ValueError, OSError, sanaei.PanelError):
            pass
        return {"ok": state == "ready", "reason": "" if state == "ready" else state, "state": state, "steps": steps, "protocols": sorted(ready),
                "protocol_states": [{"protocol": x, "state": s, "reason": reason} for x, (s, reason) in states.items()],
                "domain": p["domain"], "tunnel_id": p["tunnel_id"], "panel": endpoint.name if endpoint is not None else ""}

    # -- the customer follows the group

    def _system_actor(self):
        with self.ras.sessions() as db:
            owner = db.scalar(select(Admin).where(Admin.role == "owner", Admin.status == "active").order_by(Admin.created_at))
            if owner is not None:
                db.expunge(owner)
            return owner

    def _ready_setups(self) -> list[tuple[str, set[str]]]:
        with self.ras.sessions() as db:
            rows = db.scalars(select(ServerSetup).where(ServerSetup.state.in_(("ready", "partial")))).all()
            names = {r.server_id: db.get(TunnelServer, r.server_id).name for r in rows}
            return sorted(((r.server_id, set(_available(r))) for r in rows), key=lambda item: names[item[0]])

    def provision_later(self, customer_id: str) -> None:
        """After a customer is created or changed: make the panels match the group, off the request. Best effort, never raises."""
        if not self._ready_setups():
            return
        if self.inline:
            self._provision_quietly(customer_id)
        else:
            threading.Thread(target=self._provision_quietly, args=(customer_id,), name="provision", daemon=True).start()

    def _provision_quietly(self, customer_id: str) -> None:
        try:
            owner = self._system_actor()
            if owner is not None:
                self.provision_customer(owner, customer_id)
        except Exception:                                                      # noqa: BLE001 - the customer save already succeeded
            pass

    @sanaei_operation.batched
    def provision_customer(self, actor, customer_id: str) -> dict:
        """Make one customer's accounts on every ready server match the customer's group: an account on the shared inbound of each
        permitted protocol, none for a protocol the group dropped, disabled (not deleted) while the customer is disabled. One
        customer, one panel client; the same convergence the periodic sync uses."""
        self.ras._owner(actor)
        with self._guard:
            lock = self._locks.setdefault(customer_id, threading.Lock())
        # the thread lock keeps this process to one provisioning per customer; the held lock does the same across API workers (a save served by one worker, the queue drained by another)
        with lock, HeldLock(self.ras.sessions.kw.get("bind"), "provision:" + customer_id, blocking=True, timeout=300):
            with self.ras.sessions() as db:
                customer = db.get(Customer, customer_id)
                if customer is None:
                    raise ValueError("customer_missing")
                group = db.get(Group, customer.group_id)
                allowed = effective_protocols(db, customer, group) & set(sanaei_install.PROXY_PROTOCOLS)
                active = customer.status == "active" and customer.archived_at is None
            work = [(server_id, endpoint, allowed & ready if active else set()) for server_id, ready in self._ready_setups() for endpoint in self._panel_endpoints(server_id)]
            # item 20: different panels at the same time (each its own client); one panel stays one request at a time. Each task runs in a copy of this context, so
            # inside a batch operation (a provisioning chunk) every panel keeps its one session and inventory across the chunk's customers.
            bind = self.ras.sessions.kw.get("bind")
            if len(work) > 1 and getattr(getattr(bind, "dialect", None), "name", "") == "postgresql":
                with ThreadPoolExecutor(max_workers=min(len(work), PANEL_PARALLEL), thread_name_prefix="panel") as pool:
                    report = list(pool.map(lambda item: contextvars.copy_context().run(self._provision_on, actor, item[0], item[1], customer_id, item[2], active), work))
            else:
                report = [self._provision_on(actor, server_id, endpoint, customer_id, wanted, active) for server_id, endpoint, wanted in work]
            if report:
                with self.ras.sessions() as db:
                    self.ras.directory._audit(db, actor.id, "server.provision", "customer", customer_id, {
                        "protocols": sorted(allowed), "results": [{k: r[k] for k in ("endpoint", "added", "removed", "moved", "ok")} for r in report]})
                    db.commit()
            return {"ok": all(r["ok"] for r in report), "customer_id": customer_id, "servers": report}

    def _provision_on(self, actor, server_id: str, endpoint, customer_id: str, wanted: set[str], may_add: bool) -> dict:
        """One customer on one panel. With no egress list on the group the account sits on the default shared inbound of each protocol;
        with one, on the inbound that follows the group's tunnels on this server (made on first use), and the account moves when the list
        changes. A group whose tunnels are all on other servers is not served here."""
        added, removed, moved, errors = [], [], [], []
        with self.ras.sessions() as db:
            customer = db.get(Customer, customer_id)
            accounting_group = db.get(Group, customer.group_id)
            group_allowed = effective_protocols(db, customer, accounting_group)
            if not backend_allowed(accounting_group, "endpoint", endpoint.id):
                wanted = set()
                group_allowed = set()
                may_add = False
            listed_tunnels = [row.tunnel_id for row in db.scalars(select(GroupEgress).where(GroupEgress.group_id == customer.group_id)
                                                                  .order_by(GroupEgress.position)).all()]
            local = [t for t in listed_tunnels if (tunnel := db.get(Tunnel, t)) is not None and tunnel.state != "removed" and tunnel.source_id == server_id]
            current = {r.protocol: (r.id, r.inbound_ref) for r in db.scalars(select(RasAssignment).where(
                RasAssignment.endpoint_id == endpoint.id, RasAssignment.customer_id == customer_id, RasAssignment.sync_state != "removed")).all()}
        wanted &= group_allowed
        served = not listed_tunnels or bool(local)
        inbounds = {r["remark"]: r for r in self.ras._client(endpoint).inbound_summaries() if r["owned"]}
        for protocol in sorted(wanted if served else set()):
            if local:
                row, reason = self._policy_inbound(actor, server_id, endpoint, protocol, local)
            else:
                row, reason = inbounds.get(sanaei.MANUAL + protocol), "inbound_missing"
            if row is None:
                errors.append(f"{protocol}:{reason}")
                continue
            held = current.get(protocol)
            try:
                if held is not None and held[1] and held[1] != str(row["id"]):                      # the group's egress changed: move the account
                    self.ras.remove_assignment(actor, endpoint.id, held[0])
                    held = None
                    moved.append(protocol)
                if held is None:
                    self.ras.assign(actor, endpoint.id, customer_id, protocol, str(row["id"]))
                    if protocol not in moved:
                        added.append(protocol)
            except (ValueError, sanaei.PanelError) as exc:
                errors.append(f"{protocol}:{exc}")
        for protocol, (ident, _ref) in current.items():
            if protocol in sanaei_install.PROXY_PROTOCOLS and (protocol not in group_allowed or (may_add and not served)):    # dropped by the group, or not served here
                self.ras.remove_assignment(actor, endpoint.id, ident)
                removed.append(protocol)
        synced = self.ras.sync_endpoint(actor, endpoint.id, customer_id) if (added or removed or moved or current) else {"ok": True}
        if not synced.get("ok", True):
            bad = [r for r in (synced.get("results") or []) if isinstance(r, dict) and r.get("ok") is False and r.get("id")]
            if bad:                                                      # name the engine and its own reason, not a generic "partial"
                with self.ras.sessions() as db:
                    names = {a.id: a.protocol for a in db.scalars(select(RasAssignment).where(RasAssignment.id.in_([r["id"] for r in bad]))).all()}
                errors.extend(f"{names.get(r['id'], 'sync')}:{r.get('detail')}" for r in bad)
            else:
                errors.append("sync:" + str(synced.get("detail")))
        return {"endpoint": endpoint.name, "added": added, "removed": removed, "moved": moved, "errors": errors, "ok": not errors}

    # -- egress: the tunnels of a group, in order

    @staticmethod
    def policy_key(tunnel_ids: list[str]) -> str:
        return hashlib.sha256(",".join(tunnel_ids).encode()).hexdigest()[:6]

    def _ready(self, actor, tunnel_id: str, cache: dict) -> bool:
        """Whether a tunnel can carry a route right now, after refreshing its traffic proof (once per pass)."""
        if tunnel_id not in cache:
            with self.ras.sessions() as db:
                row = db.get(Tunnel, tunnel_id)
                eligible = row is not None and bool(row.ping_check)               # Ping Check off: kept out of automatic selection
            if not eligible:
                cache[tunnel_id] = False
                return False
            try:
                self.ras.tunnels.health(actor, tunnel_id)
            except (ValueError, sanaei.PanelError):
                pass                                                              # a tunnel that cannot even be probed is not ready
            cache[tunnel_id] = bool(self.ras.tunnels.route_target(tunnel_id)["ready"])
        return cache[tunnel_id]

    def _first_ready(self, actor, candidates: list[str], cache: dict) -> str | None:
        return next((t for t in candidates if self._ready(actor, t, cache)), None)

    def _policy_inbound(self, actor, server_id: str, endpoint, protocol: str, local: list[str]) -> tuple[dict | None, str]:
        """The shared inbound of `protocol` that follows this ordered tunnel list on this server. It is created on first use, with its
        route set and applied before any customer is put on it; when no tunnel is ready the route stays on the primary and fails closed."""
        name = f"{protocol}-{self.policy_key(local)}"
        client = self.ras._client(endpoint)
        listed = client.inbound_summaries()
        if getattr(client, "_batch", False) and not any(r["remark"] == sanaei.MANUAL + name for r in listed):
            client._listed = None                                   # about to create it: decide on a fresh inventory, never a chunk-old one (item 20)
            listed = client.inbound_summaries()
        with self.ras.sessions() as db:
            material = tls_material(db, server_id)
        busy = {int(r["port"]) for r in listed if r.get("port")} | self._listening_ports(server_id)
        status, detail = self._ensure_inbound(actor, endpoint, protocol, name, material, listed, busy)
        if status != "ok":
            return None, detail
        row = next((r for r in self.ras._client(endpoint).inbound_summaries() if r["remark"] == sanaei.MANUAL + name), None)
        if row is None:
            return None, "inbound_readback_failed"
        with self.ras.sessions() as db:
            route = db.scalar(select(RasInboundRoute).where(RasInboundRoute.endpoint_id == endpoint.id, RasInboundRoute.inbound_ref == row["id"]))
            fresh = route is None
            if fresh:
                chosen = self._first_ready(actor, local, {}) or local[0]
                route = RasInboundRoute(id=uuid.uuid4().hex, endpoint_id=endpoint.id, inbound_ref=row["id"], mode="TUNNEL", tunnel_id=chosen,
                                        state="pending", candidates=json.dumps(local), switched_at=utcnow(), created_at=utcnow())
                db.add(route)
                db.commit()
        if fresh:
            self.ras.sync_inbound_routes(actor, endpoint.id, managed_only=True)               # the route is in force before the first customer
        return row, ""

    def egress_view(self, actor, group_id: str) -> dict:
        """A group's tunnels in order, each one's state, and where its managed inbounds are routed now."""
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            if db.get(Group, group_id) is None:
                raise ValueError("group_missing")
            ids = [row.tunnel_id for row in db.scalars(select(GroupEgress).where(GroupEgress.group_id == group_id).order_by(GroupEgress.position)).all()]
            tunnels, names = [], {}
            for position, ident in enumerate(ids):
                tunnel = db.get(Tunnel, ident)
                names[ident] = tunnel.name if tunnel else ident
                tunnels.append({"position": position + 1, "id": ident, "name": names[ident], "state": tunnel.state if tunnel else "missing",
                                "source": db.get(TunnelServer, tunnel.source_id).name if tunnel else "", "exit": db.get(TunnelServer, tunnel.exit_id).name if tunnel else "",
                                "ready": bool(tunnel and self.ras.tunnels.route_target(ident, db)["ready"]), "observed_exit_ip": tunnel.observed_ip if tunnel else ""})
            serving = []
            for route in db.scalars(select(RasInboundRoute).where(RasInboundRoute.candidates != "", RasInboundRoute.managed_by != "oneclick")).all():
                candidates = json.loads(route.candidates)
                if not candidates or not set(candidates) <= set(ids):
                    continue
                if candidates != [t for t in ids if t in candidates]:
                    continue
                serving.append({"endpoint": db.get(RasEndpoint, route.endpoint_id).name, "inbound_ref": route.inbound_ref,
                                "tunnel_id": route.tunnel_id, "tunnel": names.get(route.tunnel_id, route.tunnel_id), "state": route.state,
                                "on_backup": route.tunnel_id != candidates[0], "last_error": route.last_error})
        return {"group_id": group_id, "tunnel_ids": ids, "tunnels": tunnels, "serving": serving}

    def pool_order(self, source_id: str, exit_id: str) -> list[str]:
        """The usable tunnels of one server pair in Distance order (ties by name), those with Ping Check on."""
        with self.ras.sessions() as db:
            rows = db.scalars(select(Tunnel).where(Tunnel.source_id == source_id, Tunnel.exit_id == exit_id,
                                                   Tunnel.state.in_(("ready", "degraded", "stopped")), Tunnel.ping_check == 1, Tunnel.enabled == 1)
                              .order_by(Tunnel.distance, Tunnel.name)).all()
            return [row.id for row in rows]

    def set_group_egress(self, actor, group_id: str, tunnel_ids: list[str], pool: dict | None = None) -> dict:
        """The Owner's choice of a group's tunnels, primary first (or a server pair's pool, in Distance order). Customers of the group
        are moved to follow it in the background."""
        self.ras._owner(actor)
        ids = self.pool_order(pool["source_id"], pool["exit_id"]) if pool else list(tunnel_ids or [])
        if pool and not ids:
            raise ValueError("pool_empty")
        if len(ids) > EGRESS_MAX or len(ids) != len(set(ids)):
            raise ValueError("egress_invalid")
        with self.ras.sessions() as db:
            if db.get(Group, group_id) is None:
                raise ValueError("group_missing")
            for ident in ids:
                tunnel = db.get(Tunnel, ident)
                if tunnel is None or tunnel.state == "removed":
                    raise ValueError("tunnel_missing")
            for row in db.scalars(select(GroupEgress).where(GroupEgress.group_id == group_id)).all():
                db.delete(row)
            db.flush()
            for position, ident in enumerate(ids):
                db.add(GroupEgress(group_id=group_id, position=position, tunnel_id=ident))
            self.ras.directory._audit(db, actor.id, "group.egress", "group", group_id, {"tunnels": ids})
            db.commit()
        self.provision_group_later(group_id)
        return self.egress_view(actor, group_id)

    def pool_view(self, actor, source_id: str, exit_id: str) -> dict:
        """The tunnels of one server pair with their Distance, health and which carries traffic now, and the failover history."""
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            source, exit_ = db.get(TunnelServer, source_id), db.get(TunnelServer, exit_id)
            if source is None or exit_ is None:
                raise ValueError("server_missing")
            rows = db.scalars(select(Tunnel).where(Tunnel.source_id == source_id, Tunnel.exit_id == exit_id, Tunnel.state != "removed")
                              .order_by(Tunnel.distance, Tunnel.name)).all()
            ids = {row.id for row in rows}
            carrying = {route.tunnel_id for route in db.scalars(select(RasInboundRoute).where(RasInboundRoute.candidates != "")).all()
                        if route.tunnel_id in ids}                                   # (both kinds: it is what carries traffic)
            names = {row.id: row.name for row in db.scalars(select(Tunnel)).all()}
            tunnels = [{"id": row.id, "name": row.name, "engine": row.engine, "state": row.state, "distance": row.distance,
                        "ping_check": bool(row.ping_check), "enabled": bool(row.enabled), "health_ok": bool(row.health_ok), "observed_exit_ip": row.observed_ip,
                        "health_at": aware(row.health_at).isoformat() if row.health_at else "", "last_error": row.last_error,
                        "ready": bool(self.ras.tunnels.route_target(row.id, db)["ready"]), "carrying": row.id in carrying,
                        "control_port": row.control_port, "proxy_port": row.proxy_port} for row in rows]
            history = []
            for event in db.scalars(select(AuditEvent).where(AuditEvent.action == "ras.egress.failover").order_by(AuditEvent.created_at.desc()).limit(200)).all():
                detail = json.loads(event.detail or "{}")
                if detail.get("from") in ids or detail.get("to") in ids:
                    history.append({"at": aware(event.created_at).isoformat(), "from": names.get(detail.get("from"), detail.get("from")),
                                    "to": names.get(detail.get("to"), detail.get("to"))})
                if len(history) >= 20:
                    break
            return {"source": {"id": source.id, "name": source.name, "host": source.host}, "exit": {"id": exit_.id, "name": exit_.name, "host": exit_.host},
                    "tunnels": tunnels, "carrying": sorted(carrying), "history": history}

    def provision_group_later(self, group_id: str) -> None:
        """After a group's protocols or tunnels change: bring its customers along, off the request. Best effort."""
        if not self._ready_setups():
            return
        if self.inline:
            self._provision_group_quietly(group_id)
        else:
            threading.Thread(target=self._provision_group_quietly, args=(group_id,), name="provision-group", daemon=True).start()

    def _provision_group_quietly(self, group_id: str) -> None:
        try:
            owner = self._system_actor()
            if owner is not None:
                self.provision_group(owner, group_id)
        except Exception:                                                      # noqa: BLE001 - the group change already succeeded
            pass

    # -- the Owner's Enable / Disable and Move Up / Down of one tunnel (nothing is removed, stopped or restarted)

    def _carriers(self, db, tunnel_id: str) -> dict:
        """What carries traffic through this tunnel now: routes that follow an ordered list (with the alternatives each has), and routes pinned to it by hand."""
        followers = []
        for route in db.scalars(select(RasInboundRoute).where(RasInboundRoute.tunnel_id == tunnel_id, RasInboundRoute.candidates != "")).all():
            followers.append(json.loads(route.candidates))
        for endpoint in db.scalars(select(RasEndpoint).where(RasEndpoint.route_tunnel_id == tunnel_id, RasEndpoint.route_candidates != "")).all():
            followers.append(json.loads(endpoint.route_candidates))
        pinned = db.scalar(select(func.count()).select_from(RasInboundRoute).where(RasInboundRoute.tunnel_id == tunnel_id, RasInboundRoute.candidates == "")) or 0
        pinned += db.scalar(select(func.count()).select_from(RasRoute).where(RasRoute.tunnel_id == tunnel_id, RasRoute.inherited == 0)) or 0
        return {"followers": followers, "pinned": int(pinned)}

    def set_tunnel_enabled(self, actor, tunnel_id: str, enabled: bool, force: bool = False) -> dict:
        """Disable: the tunnel stays installed and configured but is never selected and never carries. If it carries traffic, that moves to the next enabled tunnel whose real
        path is in service BEFORE this answers; with none to take over it is refused (a warning, nothing changed) unless `force`, and then the inbounds close: never direct.
        Enable: the tunnel is checked on its real path and returns to the Distance order by itself (its failback thresholds apply as for any tunnel)."""
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            row = db.get(Tunnel, tunnel_id)
            if row is None or row.state == "removed":
                raise ValueError("tunnel_missing")
            was = bool(row.enabled)
            carriers = self._carriers(db, tunnel_id)
            name = row.name
        if bool(enabled) == was:
            return {"ok": True, "enabled": was, "changed": False, "switched": 0}
        if not enabled:
            wanted_move = bool(carriers["followers"] or carriers["pinned"])
            if wanted_move and not force:
                stuck = carriers["pinned"] + sum(1 for ids in carriers["followers"] if not any(other != tunnel_id and self.ras.tunnels.route_target(other)["ready"] for other in ids))
                if stuck:
                    return {"ok": False, "reason": "no_healthy_alternative", "enabled": True, "changed": False, "affected": stuck, "warning": "traffic_would_stop_never_direct"}
        with self.ras.sessions() as db:
            db.get(Tunnel, tunnel_id).enabled = int(bool(enabled))
            self.ras.directory._audit(db, actor.id, "tunnel.enable" if enabled else "tunnel.disable", "tunnel", tunnel_id, {"name": name, "force": bool(force)})
            db.commit()
        result = {"ok": True, "enabled": bool(enabled), "changed": True, "switched": 0, "healthy": None, "errors": []}
        if enabled:
            if self.remote_ready():
                try:
                    result["healthy"] = bool(self.ras.tunnels.health(actor, tunnel_id).get("ok"))      # a real proof before it is selected again
                except (ValueError, sanaei.PanelError):
                    result["healthy"] = False
        if self.remote_ready():
            moved = self.egress_failover(actor)
            result["switched"], result["errors"] = moved.get("switched", 0), moved.get("errors", [])
        if not enabled and carriers["followers"] and result["errors"]:
            with self.ras.sessions() as db:                                     # the move did not complete: it is not disabled, and the answer says so
                db.get(Tunnel, tunnel_id).enabled = 1
                db.commit()
            return {"ok": False, "reason": "switch_failed", "enabled": True, "changed": False, "errors": result["errors"]}
        if not enabled:
            with self.ras.sessions() as db:
                left = self._carriers(db, tunnel_id)
            result["closed"] = bool(left["followers"] or left["pinned"])      # still on it: there was nowhere to go, the inbounds fail closed (never direct)
        return result

    def move_tunnel(self, actor, tunnel_id: str, direction: str) -> dict:
        """One step up or down in the Distance order of this tunnel's server pair. The pair is renumbered 1..n so no two tunnels share a Distance; other pairs are not touched,
        nothing is restarted. What follows the Distance order is sorted again and the failover pass puts the traffic on the first enabled tunnel in service."""
        self.ras._owner(actor)
        if direction not in {"up", "down"}:
            raise ValueError("invalid_direction")
        with self.ras.sessions() as db:
            row = db.get(Tunnel, tunnel_id)
            if row is None or row.state == "removed":
                raise ValueError("tunnel_missing")
            rows = sorted(db.scalars(select(Tunnel).where(Tunnel.source_id == row.source_id, Tunnel.exit_id == row.exit_id, Tunnel.state != "removed")).all(),
                          key=lambda r: (r.distance, r.name))
            i = next(n for n, r in enumerate(rows) if r.id == tunnel_id)
            j = i - 1 if direction == "up" else i + 1
            if not 0 <= j < len(rows):
                return {"ok": True, "moved": False, "reason": "already_first" if direction == "up" else "already_last",
                        "order": [{"id": r.id, "name": r.name, "distance": r.distance} for r in rows]}
            rows[i], rows[j] = rows[j], rows[i]
            for position, item in enumerate(rows, start=1):
                item.distance = position
            db.flush()
            self.ras.tunnels.resort_followers(db, row.source_id, row.exit_id)
            self.ras.directory._audit(db, actor.id, "tunnel.move", "tunnel", tunnel_id, {"name": row.name, "direction": direction, "order": [r.name for r in rows]})
            order = [{"id": r.id, "name": r.name, "distance": r.distance} for r in rows]
            db.commit()
        result = {"ok": True, "moved": True, "order": order, "switched": 0, "errors": []}
        if self.remote_ready():
            moved = self.egress_failover(actor)
            result["switched"], result["errors"] = moved.get("switched", 0), moved.get("errors", [])
        return result

    # -- the panel follows its server's tunnels (Owner's switch, OFF until approved)
    AUTO_GROUP_KEY = "follow_tunnels"
    LEGACY_AUTO_GROUP_KEY = "auto_tunnel_group"

    def auto_group_view(self) -> dict:
        with self.ras.sessions() as db:
            row = db.get(RemoteSetting, self.AUTO_GROUP_KEY) or db.get(RemoteSetting, self.LEGACY_AUTO_GROUP_KEY)
        return {"enabled": bool(row and row.enabled), "changed_by": row.changed_by if row else "", "changed_at": row.changed_at.isoformat() if row and row.changed_at else None}

    def set_auto_group(self, actor, enabled: bool) -> dict:
        """The Owner's switch for \"a panel follows its server's tunnels\". Off: nothing changes. On: a panel that follows (one-click or adopted) keeps the list of its server's tunnels in Distance order."""
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            row = db.get(RemoteSetting, self.AUTO_GROUP_KEY) or db.get(RemoteSetting, self.LEGACY_AUTO_GROUP_KEY) or RemoteSetting(id=self.AUTO_GROUP_KEY)
            row.id = self.AUTO_GROUP_KEY
            db.add(row)
            row.enabled, row.changed_by, row.changed_at = int(bool(enabled)), actor.username[:64], utcnow()
            self.ras.directory._audit(db, actor.id, "sanaei.auto_group.switch", "sanaei", self.AUTO_GROUP_KEY, {"enabled": bool(enabled)})
            db.commit()
        return self.auto_group_view()

    def refresh_followers(self, source_id: str | None = None) -> list[str]:
        """Panels with a tunnel group follow their server's tunnels: after a tunnel was added, removed, enabled, disabled or moved the list is made equal to the server's pool. Reads and
        writes the database only; the failover pass that follows moves the traffic (never direct: with no usable tunnel the list is left as it is and the route fails closed)."""
        if not self.auto_group_view()["enabled"]:
            return []
        changed = []
        with self.ras.sessions() as db:
            query = select(RasEndpoint).where(RasEndpoint.kind == "sanaei", RasEndpoint.ssh_server_id.is_not(None), RasEndpoint.route_candidates != "")
            if source_id:
                query = query.where(RasEndpoint.ssh_server_id == source_id)
            for endpoint in db.scalars(query).all():
                pool = [t.id for t in server_pool(db, endpoint.ssh_server_id)]
                if not pool or pool == json.loads(endpoint.route_candidates or "[]"):
                    continue
                endpoint.route_candidates = json.dumps(pool)
                for route in db.scalars(select(RasInboundRoute).where(RasInboundRoute.endpoint_id == endpoint.id, RasInboundRoute.managed_by == "oneclick", RasInboundRoute.candidates != "")).all():
                    route.candidates = json.dumps(pool)
                changed.append(endpoint.id)
                self.ras.directory._audit(db, None, "sanaei.auto_group.refresh", "ras_endpoint", endpoint.id, {"tunnels": pool})
            db.commit()
        return changed

    def follow_server_tunnels(self, actor, endpoint_id: str) -> dict:
        """Adopt ONE panel: its default outbound and its shared inbounds follow every usable tunnel of its server, in Distance order, from now on. A single route the Owner chose by hand is theirs
        and is never replaced here."""
        self.ras._owner(actor)
        if not self.auto_group_view()["enabled"]:
            raise ValueError("auto_group_off")
        with self.ras.sessions() as db:
            endpoint = self.ras._sanaei_endpoint(db, endpoint_id)
            if not endpoint.ssh_server_id:
                raise ValueError("panel_has_no_server")
            if endpoint.route_mode and not endpoint.route_candidates:
                raise ValueError("manual_route_kept")
            pool = [t.id for t in server_pool(db, endpoint.ssh_server_id)]
        if not pool:
            raise ValueError("pool_empty")
        first = self._first_ready(actor, pool, {}) or pool[0]
        self.ras.set_default_route(actor, endpoint_id, "TUNNEL", first, candidates=pool)
        attached = self.ras.inherit_routes(actor, endpoint_id)
        return {"endpoint_id": endpoint_id, "tunnels": pool, "carrying": first, "attached_inbounds": attached}

    def egress_failover(self, actor) -> dict:
        """Distance + Check Ping, as a router does it: every tunnel a managed route lists is checked on its real path (each at its own interval, all of them, so the
        standbys stay proven), and every route is kept on the FIRST tunnel in its Distance order whose path is in service. A tunnel leaves service only after its
        failed-checks threshold and comes back only after its recovery threshold, so one blip moves nothing and a flapping primary does not take traffic back.
        With none in service the route stays where it is and fails closed: never direct."""
        self.ras._owner(actor)
        self.refresh_followers()                                                      # a panel that follows its server's tunnels has the current list before the pass reads it
        with self.ras.sessions() as db:
            managed = [(r.id, r.endpoint_id, r.tunnel_id, json.loads(r.candidates), aware(r.switched_at)) for r in
                       db.scalars(select(RasInboundRoute).where(RasInboundRoute.candidates != "")).all()]
            policies = [(e.id, e.route_tunnel_id, json.loads(e.route_candidates)) for e in
                        db.scalars(select(RasEndpoint).where(RasEndpoint.route_candidates != "")).all()]       # a panel's default outbound that follows a tunnel group
        if not managed and not policies:
            return {"routes": 0, "switched": 0, "blocked": 0}
        checked, errors = 0, []
        for tunnel_id in sorted({t for _r, _e, _c, candidates, _s in managed for t in candidates} | {t for _e, _c, candidates in policies for t in candidates}):
            try:
                checked += int(self.ras.tunnels.check_path(actor, tunnel_id).get("checked", False))
            except (ValueError, sanaei.PanelError) as exc:                      # a tunnel that cannot be checked is not in service
                errors.append(f"{tunnel_id[:6]}:{str(exc)[:60]}")
        cache: dict = {}

        def in_service(tunnel_id: str) -> bool:
            if tunnel_id not in cache:
                with self.ras.sessions() as db:
                    row = db.get(Tunnel, tunnel_id)
                    eligible = row is not None and bool(row.ping_check)           # Ping Check off: kept out of automatic selection
                cache[tunnel_id] = eligible and bool(self.ras.tunnels.route_target(tunnel_id)["ready"])
            return cache[tunnel_id]

        switched, blocked, endpoints = [], 0, set()
        for route_id, endpoint_id, current, candidates, _since in managed:
            endpoints.add(endpoint_id)
            desired = next((t for t in candidates if in_service(t)), None)
            if desired is None:
                blocked += 1
                continue
            if desired == current:
                continue
            with self.ras.sessions() as db:
                route = db.get(RasInboundRoute, route_id)
                route.tunnel_id, route.last_error, route.switched_at = desired, "", utcnow()
                if route.state != "blocked":
                    route.state = "pending"                                          # a blocked route keeps its mark: the sync reopens the inbound it closed
                self.ras.directory._audit(db, actor.id, "ras.egress.failover", "ras_endpoint", endpoint_id,
                                          {"inbound": route.inbound_ref, "from": current, "to": desired,
                                           "kind": "failback" if candidates.index(desired) < (candidates.index(current) if current in candidates else len(candidates)) else "failover"})
                db.commit()
            switched.append(route_id)
        moved_defaults = []
        for endpoint_id, current, candidates in policies:                          # the panel's default outbound: same rule, same thresholds, never direct
            endpoints.add(endpoint_id)
            desired = next((t for t in candidates if in_service(t)), None)
            if desired is None:
                blocked += 1
            elif desired != current:
                with self.ras.sessions() as db:
                    row = db.get(RasEndpoint, endpoint_id)
                    row.route_tunnel_id = desired
                    self.ras.directory._audit(db, actor.id, "ras.egress.failover", "ras_endpoint", endpoint_id,
                                              {"inbound": "default", "from": current, "to": desired,
                                               "kind": "failback" if candidates.index(desired) < (candidates.index(current) if current in candidates else len(candidates)) else "failover"})
                    db.commit()
                moved_defaults.append(endpoint_id)
        for endpoint_id, _current, _candidates in policies:
            try:
                self.ras.inherit_routes(actor, endpoint_id)                         # an inbound created since (even outside AccountingPlus's own forms) is attached too
            except (ValueError, sanaei.PanelError) as exc:
                errors.append(str(exc)[:80])
        for endpoint_id in endpoints:
            try:
                self.ras.sync_inbound_routes(actor, endpoint_id, managed_only=True)
            except (ValueError, sanaei.PanelError) as exc:
                errors.append(str(exc)[:80])
        for endpoint_id in moved_defaults:
            with self.ras.sessions() as db:
                dedicated = db.scalar(select(RasRoute.id).join(RasAssignment, RasAssignment.id == RasRoute.assignment_id)
                                      .where(RasAssignment.endpoint_id == endpoint_id, RasRoute.inherited == 1))
            if dedicated is not None:                                               # dedicated inbounds follow the default: apply the move to them
                try:
                    self.ras.sync_endpoint(actor, endpoint_id)
                except (ValueError, sanaei.PanelError) as exc:
                    errors.append(str(exc)[:80])
        return {"routes": len(managed), "policies": len(policies), "switched": len(switched) + len(moved_defaults), "blocked": blocked, "checked": checked, "errors": errors}

    def provision_group(self, actor, group_id: str, limit: int = 500) -> dict:
        """Provision every active member of a group (a backfill the Owner asks for; changes to one customer do this on their own)."""
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            if db.get(Group, group_id) is None:
                raise ValueError("group_missing")
            ids = db.scalars(select(Customer.id).where(Customer.group_id == group_id, Customer.status == "active",
                                                       Customer.archived_at.is_(None)).order_by(Customer.username).limit(limit)).all()
        done = failed = 0
        for ident in ids:
            progress.note("customer", detail=f"{done + failed + 1}/{len(ids)}")
            outcome = self.provision_customer(actor, ident)
            done, failed = done + int(outcome["ok"]), failed + int(not outcome["ok"])
        return {"ok": failed == 0, "customers": len(ids), "provisioned": done, "failed": failed, "limited_to": limit}

    # -- certificate monitoring (called by the scheduler)

    def remote_ready(self) -> bool:
        """True when this deployment can contact servers at all: the tunnel service exists (there is no global switch)."""
        return self.ras.tunnels is not None

    def refresh_certificates(self, actor) -> dict:
        """Re-read every server's certificate from the server and record it; the health check turns what it finds into alerts."""
        with self.ras.sessions() as db:
            ids = [r.server_id for r in db.scalars(select(ServerDomain)).all()]
        result = {"checked": 0, "failed": 0}
        for server_id in ids:
            try:
                self.domain_refresh(actor, server_id)
                result["checked"] += 1
            except (ValueError, sanaei.PanelError):
                result["failed"] += 1
        return result


def _route_key(endpoint_id: str, inbound_ref: str) -> str:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"acctplus:{endpoint_id}:{inbound_ref}").hex       # the same key the panel route uses (ras.service._inbound_route_key)


def _blocker(code: str, detail: dict | None = None) -> dict:
    return {"code": code, "detail": detail or {}}


def _request_of(steps: list) -> dict:
    """What the last One-Click Setup was asked for (its first ledger entry): the domain, protocols and tunnel, remembered for a safe retry."""
    return next((s for s in steps if s.get("step") == "request"), {})


def _in_flight(steps: list) -> bool:
    return bool(steps) and steps[0].get("step") == "request" and steps[0].get("status") == "running"


def _protocol_states(steps: list) -> list[dict]:
    return [{"protocol": s["step"].split(":", 1)[1], "state": s.get("state", ""), "reason": s.get("detail", "")}
            for s in steps if s.get("step", "").startswith("protocol:")]


def _protocol_state(protocol: str, steps: list, verified: dict) -> tuple[str, str]:
    """not_configured | pending (a prerequisite is missing) | failed | configured (made, not proven) | verified (proven serving)."""
    inbound = next((s for s in steps if s["step"] == "inbound:" + protocol), None)
    if inbound is None:
        return "not_configured", "run_stopped"
    if inbound["status"] == "blocked":
        return "pending", inbound["detail"]
    if inbound["status"] != "ok":
        return "failed", inbound["detail"]
    return verified.get(protocol, ("configured", "verification_unavailable"))


def _days_left(record: dict | None, domain: str) -> int | None:
    """Days the recorded certificate for exactly this domain still has, or None when there is no working record of it."""
    if not record or record["domain"] != domain or record["state"] not in {"active", "expiring"} or record["not_after"] is None:
        return None
    return (record["not_after"] - datetime.now(timezone.utc)).days


def _available(row: ServerSetup) -> list[str]:
    """The protocols whose shared inbound the last run found usable: what customers can be placed on."""
    steps = json.loads(row.steps or "[]")
    return sorted(item["step"].split(":", 1)[1] for item in steps if item.get("step", "").startswith("inbound:") and item.get("status") == "ok")


def _apply_status(row: ServerDomain, found: dict, now: datetime, tested="keep") -> None:
    """Record what the server shows. `tested`: True (the renewal test passed), False (it failed), None (it could not run), or "keep" (a read of the server,
    which cannot run the test: what the last test found stands, and a failed test is cleared only by a passing one)."""
    row.issuer = found.get("issuer", "")[:200]
    row.not_after = datetime.fromisoformat(found["not_after"]) if found.get("not_after") else None
    wired = bool(found.get("renewal", {}).get("scheduled"))
    held = tested == "keep" and wired and (row.renewal == "failed" or not row.renewal) and str(row.last_error or "").startswith(FAILED_TESTS)
    if not wired:
        renewal = "failed"
    elif held or tested is False:
        renewal = "failed"
    elif tested is True:
        renewal = "scheduled"
    elif tested is None:
        renewal = "unproven"
    else:
        renewal = row.renewal if row.renewal in {"scheduled", "unproven"} else "unproven"
    row.renewal, row.renewal_checked_at = renewal, now
    if not found.get("ok"):
        row.state, row.last_error = "failed", found.get("reason", "certificate_invalid")
    elif held:
        return
    elif found["days_left"] < certs.RENEW_WARNING_DAYS or not wired:
        row.state, row.last_error = "expiring", "" if wired else "renewal_not_scheduled"
    else:
        row.state, row.last_error = "active", ""


def _certificate_facts(found: dict) -> dict:
    """The certificate as it stands, for a failed run's answer: what is true of it even though the run stopped."""
    if not found.get("present"):
        return {}
    return {"issuer": found.get("issuer", ""), "not_after": found.get("not_after", ""), "days_left": found.get("days_left"), "ok": bool(found.get("ok")),
            "renewal": {k: found.get("renewal", {}).get(k) for k in ("timer", "hook_state", "configured", "managed", "scheduled", "conf_problems")}}


def _view(row: ServerDomain | None, panels: list[str]) -> dict:
    if row is None:
        return {"configured": False, "panels": panels}
    not_after = aware(row.not_after)
    left = None if not_after is None else (not_after - datetime.now(timezone.utc)).days
    return {"configured": True, "domain": row.domain, "state": row.state, "dns_addresses": json.loads(row.dns_addresses or "[]"),
            "issuer": row.issuer, "not_after": not_after.isoformat() if not_after else "", "days_left": left,
            "renewal": row.renewal, "renewal_checked_at": aware(row.renewal_checked_at).isoformat() if row.renewal_checked_at else "",
            "checked_at": aware(row.checked_at).isoformat() if row.checked_at else "", "last_error": row.last_error,
            "ready": row.state in {"active", "expiring"}, "panels": panels}


def tls_material(db, server_id: str | None) -> dict | None:
    """The certificate files a TLS inbound on this server uses, or None while the server has no working certificate."""
    row = db.get(ServerDomain, server_id) if server_id else None
    if row is None or row.state not in {"active", "expiring"}:
        return None
    certificate, key = certs.paths(row.domain)
    return {"domain": row.domain, "certificate": certificate, "key": key}
