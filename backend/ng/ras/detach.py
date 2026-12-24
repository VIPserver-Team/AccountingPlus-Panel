"""Removing a Sanaei server from AccountingPlus: always possible, never silent about the remote side.

Two different things share the word "delete", and this module keeps them apart:

* DETACH (the default, local only): AccountingPlus forgets the server. Its recovery information is archived first (encrypted, in the secret store: the server and panel records, the
  stored credentials, every customer placement with its identifiers and counters, the routes and the tunnel records), then the records and everything that pointed at them are removed
  in one step: customer placements (the customers themselves stay), routes, tunnel records, set-up and domain rows, delegated access, group pins, the stored credentials. The server is
  never contacted, so a server that is switched off, gone or unreachable does not prevent it, and nothing on it is touched.
* DESTROY REMOTE (explicit, opt-in): in addition, ask the existing decommission flow to remove what this deployment installed on the server (the panel it installed, certificates,
  tunnels, firewall rules). It needs the server to answer; when it cannot, the result says so and the local removal still completes.

One typed confirmation (the exact server name) covers exactly the scope the preview showed. The operation is idempotent: running it again after a partial run finishes what is left, and
for a server that is already gone it answers "already removed". Customers are never deleted from the central database.
"""
import hashlib
import json
from datetime import datetime

from sqlalchemy import delete, func, inspect, select, update

from ng.models import (AuditEvent, Group, RasAssignment, RasEndpoint, RasInboundRoute, RasRoute, RemoteJob, ServerDomain, ServerSetup, Tunnel, TunnelServer)
from ng.security import vault
from ng.timeutil import utcnow

ARCHIVE_ACTION = "server.detach"
KEEPS = ("customers_and_their_central_accounts", "remote_server_and_everything_on_it", "radius_and_vpn_services", "other_servers_and_panels")


def _row(row) -> dict:
    """A row as plain JSON: every column, datetimes as text. No secret is in a row (credentials are references), so nothing is leaked by this alone."""
    out = {}
    for column in inspect(type(row)).columns:
        value = getattr(row, column.key)
        out[column.key] = value.isoformat() if isinstance(value, datetime) else value
    return out


class ServerDetachService:
    def __init__(self, ras, decommission=None, credential_key: bytes | None = None):
        self.ras, self.decommission = ras, decommission
        # The archive holds the server's and the panels' saved logins so a removal can be undone by hand: it is sealed (AES-GCM, key derived from the platform backup key) before it
        # reaches the secret store, whose files are only protected by their mode. No key, no removal (nothing is ever archived in plaintext).
        self._key = vault.derive_key(credential_key, b"server-archives") if credential_key else None

    @property
    def tunnels(self):
        return self.ras.tunnels

    # ---------------------------------------------------------------------------------------------------------------- what would happen
    def preview(self, actor, server_id: str) -> dict:
        """Read only, from AccountingPlus' own records (the server is not contacted): what the detach removes here, what the optional remote removal adds, what always stays."""
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            server = db.get(TunnelServer, server_id)
            if server is None:
                return {"already_removed": True, "server": {"id": server_id, "name": ""}, "local": {}, "remote": {}, "keeps": list(KEEPS), "blockers": []}
            panels = db.scalars(select(RasEndpoint).where(RasEndpoint.ssh_server_id == server_id)).all()
            panel_ids = [p.id for p in panels]
            tunnels = db.scalars(select(Tunnel).where((Tunnel.source_id == server_id) | (Tunnel.exit_id == server_id))).all()
            tunnel_ids = [t.id for t in tunnels]
            placements = db.scalar(select(func.count()).select_from(RasAssignment).where(RasAssignment.endpoint_id.in_(panel_ids or [""]))) or 0
            customers = db.scalar(select(func.count(func.distinct(RasAssignment.customer_id))).where(RasAssignment.endpoint_id.in_(panel_ids or [""]))) or 0
            other_routes = (db.scalar(select(func.count()).select_from(RasRoute).where(RasRoute.tunnel_id.in_(tunnel_ids or [""]))) or 0) \
                + (db.scalar(select(func.count()).select_from(RasInboundRoute).where(RasInboundRoute.tunnel_id.in_(tunnel_ids or [""]))) or 0)
            running = db.scalar(select(func.count()).select_from(RemoteJob).where(RemoteJob.target_id == server_id, RemoteJob.state.in_(("queued", "running")))) or 0
            view = {"id": server.id, "name": server.name, "host": server.host, "role": server.role}
            local = {"server_record": 1, "panels": [{"id": p.id, "name": p.name} for p in panels], "customer_placements": int(placements), "customers_affected": int(customers),
                     "tunnels": [{"id": t.id, "name": t.name, "engine": t.engine, "state": t.state} for t in tunnels], "routes_cleared": int(other_routes),
                     "pinned_groups": int(db.scalar(select(func.count()).select_from(Group).where(Group.proxy_endpoint_id.in_(panel_ids or [""]))) or 0),
                     "stored_credentials": int(bool(server.credential_ref)) + sum(1 for p in panels if p.credential_ref), "running_jobs": int(running)}
        warnings = [{"code": "job_running", "detail": str(running)}] if running else []
        return {"already_removed": False, "server": view, "local": local, "keeps": list(KEEPS), "blockers": [], "warnings": warnings,
                "remote": {"optional": True, "default": False,
                           "scope": ["panel_installed_by_this_deployment", "certificates", "tunnels_on_both_ends", "firewall_rules_of_ours", "service_files_of_ours"],
                           "needs_reachable_server": True, "never_touches": ["ssh_and_host_keys", "default_route", "operating_system_and_packages", "firewall_rules_not_ours", "other_users_files"]},
                "writes_done": False}

    # ---------------------------------------------------------------------------------------------------------------- doing it
    def run(self, actor, server_id: str, confirm_name: str, destroy_remote: bool = False) -> dict:
        self.ras._owner(actor)
        steps: list[dict] = []

        def note(step: str, status: str, detail: str = "") -> None:
            steps.append({"step": step, "status": status, "detail": detail[:300]})

        plan = self.preview(actor, server_id)
        if plan["already_removed"]:
            return {"ok": True, "already_removed": True, "steps": [{"step": "check", "status": "ok", "detail": "already removed"}], "remote": {"requested": bool(destroy_remote), "done": False}}
        if confirm_name != plan["server"]["name"]:
            raise ValueError("confirmation_mismatch")
        note("check", "ok", f"{len(plan['local']['panels'])} panel(s), {plan['local']['customer_placements']} placement(s), {len(plan['local']['tunnels'])} tunnel record(s)")
        archive = self._archive(actor, server_id)
        note("archive", "ok", f"{archive['rows']} record(s), sha256 {archive['sha256'][:12]}, stored encrypted")
        self._release_placements(actor, server_id)
        note("placements", "ok", "customer placements, routes and group pins released (customers kept)")
        remote = {"requested": bool(destroy_remote), "done": False, "reason": "", "steps": []}
        if destroy_remote:
            remote = self._destroy_remote(actor, server_id, confirm_name)
            note("remote", "ok" if remote["done"] else "failed", remote["reason"] or "removed what this deployment installed")
        else:
            note("remote", "skipped", "the server was not contacted")
        removed = self._remove_records(actor, server_id)
        note("records", "ok", removed)
        self._audit(actor, {"name": plan["server"]["name"], "archive": archive["ref"], "sha256": archive["sha256"], "destroy_remote": bool(destroy_remote),
                            "remote_done": remote["done"], "placements": plan["local"]["customer_placements"]}, server_id)
        return {"ok": True, "already_removed": False, "steps": steps, "archive": {"ref": archive["ref"], "sha256": archive["sha256"], "rows": archive["rows"]}, "remote": remote}

    # ---------------------------------------------------------------------------------------------------------------- one panel (kept server, or a panel reached by URL)
    def preview_panel(self, actor, endpoint_id: str) -> dict:
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            panel = db.get(RasEndpoint, endpoint_id)
            if panel is None:
                return {"already_removed": True, "panel": {"id": endpoint_id, "name": ""}, "local": {}, "keeps": list(KEEPS), "blockers": []}
            placements = db.scalar(select(func.count()).select_from(RasAssignment).where(RasAssignment.endpoint_id == endpoint_id)) or 0
            customers = db.scalar(select(func.count(func.distinct(RasAssignment.customer_id))).where(RasAssignment.endpoint_id == endpoint_id)) or 0
            return {"already_removed": False, "panel": {"id": panel.id, "name": panel.name, "kind": panel.kind, "server_id": panel.ssh_server_id}, "blockers": [], "keeps": list(KEEPS),
                    "local": {"panels": [{"id": panel.id, "name": panel.name}], "customer_placements": int(placements), "customers_affected": int(customers), "tunnels": [], "routes_cleared": 0,
                              "pinned_groups": int(db.scalar(select(func.count()).select_from(Group).where(Group.proxy_endpoint_id == endpoint_id)) or 0),
                              "stored_credentials": int(bool(panel.credential_ref)), "running_jobs": 0}, "writes_done": False}

    def run_panel(self, actor, endpoint_id: str, confirm_name: str) -> dict:
        """Remove ONE panel record from AccountingPlus (its server record stays): archive, release its customer placements, delete it. The panel itself is never contacted."""
        self.ras._owner(actor)
        plan = self.preview_panel(actor, endpoint_id)
        if plan["already_removed"]:
            return {"ok": True, "already_removed": True, "steps": [{"step": "check", "status": "ok", "detail": "already removed"}], "remote": {"requested": False, "done": False}}
        if confirm_name != plan["panel"]["name"]:
            raise ValueError("confirmation_mismatch")
        archive = self._archive(actor, None, [endpoint_id])
        self._release_placements(actor, None, [endpoint_id])
        with self.ras.sessions() as db:
            panel = db.get(RasEndpoint, endpoint_id)
            if panel is not None:
                if self.ras.server_access is not None:
                    self.ras.server_access.forget(db, "panel", panel.id)
                if panel.credential_ref and self.ras.directory.secrets is not None:
                    try:
                        self.ras.directory.secrets.delete(panel.credential_ref)
                    except Exception:                                       # noqa: BLE001
                        pass
                self.ras.directory._audit(db, actor.id, "ras.endpoint.delete", "ras_endpoint", panel.id, {"name": panel.name, "kind": panel.kind, "via": "detach"})
                db.delete(panel)
            db.commit()
        self._audit(actor, {"name": plan["panel"]["name"], "archive": archive["ref"], "sha256": archive["sha256"], "destroy_remote": False, "remote_done": False,
                            "placements": plan["local"]["customer_placements"], "scope": "panel"}, endpoint_id)
        return {"ok": True, "already_removed": False, "steps": [{"step": "check", "status": "ok", "detail": ""}, {"step": "archive", "status": "ok", "detail": archive["sha256"][:12]},
                                                              {"step": "placements", "status": "ok", "detail": ""}, {"step": "remote", "status": "skipped", "detail": "the panel was not contacted"},
                                                              {"step": "records", "status": "ok", "detail": plan["panel"]["name"]}],
                "archive": {"ref": archive["ref"], "sha256": archive["sha256"], "rows": archive["rows"]}, "remote": {"requested": False, "done": False}}

    # ---------------------------------------------------------------------------------------------------------------- the pieces
    def _secret(self, ref):
        if not ref or self.ras.directory.secrets is None:
            return None
        try:
            return self.ras.directory.secrets.get(ref).decode("utf-8", "replace")
        except Exception:                                                  # noqa: BLE001 - an unreadable secret is simply not archived
            return None

    def _archive(self, actor, server_id: str | None, panel_ids: list | None = None) -> dict:
        """Everything needed to understand (and, by hand, to rebuild) what was removed, before anything is. Encrypted by the secret store; its reference is named in the audit event."""
        with self.ras.sessions() as db:
            server = db.get(TunnelServer, server_id) if server_id else None
            panels = db.scalars(select(RasEndpoint).where(RasEndpoint.id.in_(panel_ids) if panel_ids is not None else RasEndpoint.ssh_server_id == server_id)).all()
            panel_ids = [p.id for p in panels]
            assignments = db.scalars(select(RasAssignment).where(RasAssignment.endpoint_id.in_(panel_ids or [""]))).all()
            tunnels = db.scalars(select(Tunnel).where((Tunnel.source_id == server_id) | (Tunnel.exit_id == server_id))).all() if server_id else []
            body = {"version": 1, "taken_at": utcnow().isoformat(), "server": _row(server) if server else None, "server_credential": self._secret(server.credential_ref) if server else None,
                    "panels": [{**_row(p), "panel_login": self._secret(p.credential_ref)} for p in panels],
                    "assignments": [_row(a) for a in assignments],
                    "routes": [_row(r) for r in db.scalars(select(RasRoute).where(RasRoute.assignment_id.in_([a.id for a in assignments] or [""]))).all()],
                    "inbound_routes": [_row(r) for r in db.scalars(select(RasInboundRoute).where(RasInboundRoute.endpoint_id.in_(panel_ids or [""]))).all()],
                    "tunnels": [{k: v for k, v in _row(t).items() if k != "token_ref"} for t in tunnels],
                    "server_setup": [_row(r) for r in db.scalars(select(ServerSetup).where(ServerSetup.server_id == server_id)).all()] if server_id else [],
                    "server_domains": [_row(r) for r in db.scalars(select(ServerDomain).where(ServerDomain.server_id == server_id)).all()] if server_id else [],
                    "pinned_groups": [g.id for g in db.scalars(select(Group).where(Group.proxy_endpoint_id.in_(panel_ids or [""]))).all()]}
        if self._key is None:
            raise ValueError("archive_key_unavailable")
        data = vault.seal_json(self._key, json.loads(json.dumps(body, default=str)))
        ref = self.ras.directory.secrets.put(data)
        rows = len(body["assignments"]) + len(body["panels"]) + len(body["tunnels"]) + 1
        return {"ref": ref, "sha256": hashlib.sha256(data).hexdigest(), "rows": rows}

    def _release_placements(self, actor, server_id: str | None, panel_ids: list | None = None) -> None:
        """Take the customer placements, routes and group pins off the server's panels in one transaction. The customers stay; only their place on this panel goes."""
        with self.ras.sessions() as db:
            if panel_ids is None:
                panel_ids = [p.id for p in db.scalars(select(RasEndpoint).where(RasEndpoint.ssh_server_id == server_id)).all()]
            tunnel_ids = [t.id for t in db.scalars(select(Tunnel).where((Tunnel.source_id == server_id) | (Tunnel.exit_id == server_id))).all()] if server_id else []
            assignment_ids = select(RasAssignment.id).where(RasAssignment.endpoint_id.in_(panel_ids or [""]))
            refs = [r for r in db.scalars(select(RasAssignment.subscription_ref).where(RasAssignment.endpoint_id.in_(panel_ids or [""]))).all() if r]
            db.execute(delete(RasRoute).where((RasRoute.assignment_id.in_(assignment_ids)) | (RasRoute.tunnel_id.in_(tunnel_ids or [""]))))
            db.execute(delete(RasInboundRoute).where((RasInboundRoute.endpoint_id.in_(panel_ids or [""])) | (RasInboundRoute.tunnel_id.in_(tunnel_ids or [""]))))
            db.execute(delete(RasAssignment).where(RasAssignment.endpoint_id.in_(panel_ids or [""])))
            db.execute(update(Group).where(Group.proxy_endpoint_id.in_(panel_ids or [""])).values(proxy_endpoint_id=None))
            if tunnel_ids:                                                  # another panel that followed a tunnel of this server falls back to "no route" (fail closed), never to a dead one
                db.execute(update(RasEndpoint).where(RasEndpoint.route_tunnel_id.in_(tunnel_ids)).values(route_tunnel_id=None, route_mode="", route_candidates=""))
            db.commit()
        for ref in refs:
            try:
                self.ras.directory.secrets.delete(ref)
            except Exception:                                               # noqa: BLE001 - an orphan secret file is unreachable
                pass

    def _destroy_remote(self, actor, server_id: str, confirm_name: str) -> dict:
        """The opt-in part: the existing decommission (marker-checked removal of what this deployment installed, proof, then forget). Its failure never stops the local removal."""
        out = {"requested": True, "done": False, "reason": "", "steps": []}
        if self.decommission is None:
            out["reason"] = "decommission_unavailable"
            return out
        try:
            plan = self.decommission.preview(actor, server_id)
            if plan["blockers"]:
                out["reason"] = plan["blockers"][0]["code"]
                return out
            done = self.decommission.run(actor, server_id, confirm_name)
            out.update(done=bool(done.get("ok")), reason=done.get("reason", ""), steps=done.get("steps", []))
        except (ValueError, OSError) as exc:
            out["reason"] = str(exc)[:80] or type(exc).__name__
        return out

    def _remove_records(self, actor, server_id: str) -> str:
        """Whatever still exists of the server and what hangs from it, removed locally (idempotent: parts a remote decommission already removed are simply absent)."""
        with self.ras.sessions() as db:
            server = db.get(TunnelServer, server_id)
            panels = db.scalars(select(RasEndpoint).where(RasEndpoint.ssh_server_id == server_id)).all()
            for panel in panels:
                db.execute(delete(RasRoute).where(RasRoute.assignment_id.in_(select(RasAssignment.id).where(RasAssignment.endpoint_id == panel.id))))
                db.execute(delete(RasInboundRoute).where(RasInboundRoute.endpoint_id == panel.id))
                db.execute(delete(RasAssignment).where(RasAssignment.endpoint_id == panel.id))
                if self.ras.server_access is not None:
                    self.ras.server_access.forget(db, "panel", panel.id)
                if panel.credential_ref and self.ras.directory.secrets is not None:
                    try:
                        self.ras.directory.secrets.delete(panel.credential_ref)
                    except Exception:                                       # noqa: BLE001
                        pass
                self.ras.directory._audit(db, actor.id, "ras.endpoint.delete", "ras_endpoint", panel.id, {"name": panel.name, "kind": panel.kind, "via": "detach"})
                db.delete(panel)
            db.flush()
            for tunnel in db.scalars(select(Tunnel).where((Tunnel.source_id == server_id) | (Tunnel.exit_id == server_id))).all():
                self.tunnels._purge(db, actor, tunnel, "detached")
            db.flush()
            for model in (ServerSetup, ServerDomain):
                db.execute(delete(model).where(model.server_id == server_id))
            db.execute(update(RemoteJob).where(RemoteJob.target_id == server_id, RemoteJob.kind != "server_detach", RemoteJob.state.in_(("queued", "running"))).values(state="interrupted", error="server_detached", finished_at=utcnow()))
            if self.ras.server_access is not None:
                self.ras.server_access.forget(db, "server", server_id)
            name = "already gone"
            if server is not None:
                name = server.name
                if server.credential_ref and self.ras.directory.secrets is not None:
                    try:
                        self.ras.directory.secrets.delete(server.credential_ref)
                    except Exception:                                       # noqa: BLE001
                        pass
                self.ras.directory._audit(db, actor.id, "tunnel.server.remove", "tunnel_server", server_id, {"name": server.name, "via": "detach"})
                db.delete(server)
            db.commit()
        return f"server '{name}', {len(panels)} panel(s) and their records removed from AccountingPlus"

    def _audit(self, actor, detail: dict, server_id: str) -> None:
        with self.ras.sessions() as db:
            self.ras.directory._audit(db, actor.id, ARCHIVE_ACTION, "tunnel_server", server_id, detail)
            db.commit()

    # ---------------------------------------------------------------------------------------------------------------- reading an archive back
    def archive_file(self, actor, ref: str) -> bytes:
        """The archive a detach stored. Only a reference that one of its own audit events names can be read; no other secret is reachable here."""
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            for row in db.scalars(select(AuditEvent).where(AuditEvent.action == ARCHIVE_ACTION)).all():
                try:
                    if json.loads(row.detail or "{}").get("archive") == ref:
                        break
                except ValueError:
                    continue
            else:
                raise ValueError("archive_missing")
        blob = self.ras.directory.secrets.get(ref)
        if not vault.is_sealed(blob):                                              # an archive written before sealing existed
            return blob
        if self._key is None:
            raise ValueError("archive_key_unavailable")
        try:
            return json.dumps(vault.open_json(self._key, blob), sort_keys=True).encode()          # decrypted only for the Owner's own authenticated, audited download
        except ValueError:
            raise ValueError("archive_unreadable") from None
