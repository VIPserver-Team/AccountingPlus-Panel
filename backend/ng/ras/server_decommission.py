"""Taking a registered server back: remove what this deployment installed on it, prove the server is clean, then forget it.

One operation for the Owner ("Delete server" on the Servers page, the same call for a test server): read what is on the server, say exactly what would go and what
stays, and after one confirmation do it in an order that can always be stopped and repeated:

  1. read the server (and the other end of each of its tunnels) and refuse when ownership is uncertain or a customer is still placed on its panel;
  2. back up the small files this deployment owns, encrypted in the secret store, hash-checked, before anything is removed;
  3. remove the Sanaei panel this deployment installed (marker-checked), then its certificate lineages, then the panel's records;
  4. remove the tunnels (each engine's own ownership-checked removal) and the firewall rules carrying our comment;
  5. read the server again: nothing of ours may be left, the default route and the SSH daemon must be as they were;
  6. only then delete the server's record and its stored credential.

A step that cannot be proven stops the operation and leaves the server's record in place with the reason; nothing is removed on a guess. Operating-system
packages, users, SSH, host keys, routes and every firewall rule that is not ours are never touched (see `tunnels/decommission.py`).
"""
import json

from sqlalchemy import func, select

from ng import progress
from ng.models import (AuditEvent, RasAssignment, RasEndpoint, RasInboundRoute, RasRoute, ServerDomain, ServerSetup, Tunnel, TunnelServer)
from ng.timeutil import utcnow
from ng.tunnels import decommission as plan_of
from ng.tunnels import firewall

KEEPS = ("ssh_and_host_keys", "default_route_and_networking", "operating_system_and_packages", "firewall_rules_not_ours", "customers_isps_ras_radius_data")
BACKUP_ACTION = "tunnel.server.backup"


class ServerDecommissionService:
    def __init__(self, ras):
        self.ras = ras

    # -- helpers

    @property
    def tunnels(self):
        return self.ras.tunnels

    def _snapshot(self, row):
        return type("S", (), {k: getattr(row, k) for k in ("host", "ssh_port", "ssh_user", "auth_kind", "ssh_target", "host_key", "credential_ref")})()

    def _run_for(self, server_id: str):
        with self.ras.sessions() as db:
            row = db.get(TunnelServer, server_id)
            return self.tunnels.make_runner(self._snapshot(row))

    def _read(self, server_id: str) -> tuple[dict | None, str]:
        """The inventory of a server, or (None, reason). Read only; needs the remote switch, not the write approval."""
        try:
            run = self._run_for(server_id)
            status, out = run(plan_of.inventory_command(), 60)
        except (OSError, ValueError) as exc:
            return None, ("server_unreachable:" + type(exc).__name__)[:80]
        if status != 0 or "sanaei_state=" not in (out or ""):
            return None, "server_unreachable" if status in (255, 124) else "inventory_unreadable"
        return plan_of.parse(out), ""

    def _audit(self, actor, action: str, server_id: str, detail: dict) -> None:
        with self.ras.sessions() as db:
            self.ras.directory._audit(db, actor.id, action, "tunnel_server", server_id, detail)
            db.commit()

    # -- what would happen

    def preview(self, actor, server_id: str, *, read_server: bool = True) -> dict:
        """What this server holds that the deployment owns, what would be removed, what stays, and what stops it. Reads the server (never writes)."""
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            server = db.get(TunnelServer, server_id)
            if server is None:
                raise ValueError("server_missing")
            if self.ras._protected_host(server.host):
                raise ValueError("target_protected")
            tunnels = [t for t in db.scalars(select(Tunnel).where((Tunnel.source_id == server_id) | (Tunnel.exit_id == server_id))).all()]
            names = {s.id: s for s in db.scalars(select(TunnelServer)).all()}
            panels = db.scalars(select(RasEndpoint).where(RasEndpoint.kind == "sanaei", RasEndpoint.ssh_server_id == server_id)).all()
            own_panels = {p.id for p in panels}
            tunnel_view = []
            for t in tunnels:
                peer = names[t.exit_id if t.source_id == server_id else t.source_id]
                external = ((db.scalar(select(func.count()).select_from(RasRoute).where(RasRoute.tunnel_id == t.id)) or 0)
                            + (db.scalar(select(func.count()).select_from(RasInboundRoute).where(
                                RasInboundRoute.tunnel_id == t.id, RasInboundRoute.endpoint_id.not_in(own_panels or {""}))) or 0))
                tunnel_view.append({"id": t.id, "name": t.name, "engine": t.engine, "state": t.state, "peer": peer.name, "peer_id": peer.id,
                                    "peer_write_approved": peer.write_approved_at is not None, "used_elsewhere": external,
                                    "touches_servers": t.state not in {"planned", "removed"}})
            panel_view = [{"id": p.id, "name": p.name, "assignments": db.scalar(select(func.count()).select_from(RasAssignment).where(
                RasAssignment.endpoint_id == p.id, RasAssignment.sync_state != "removed")) or 0} for p in panels]          # a removed assignment is only history
            view = {"id": server.id, "name": server.name, "host": server.host, "role": server.role, "write_approved": server.write_approved_at is not None}
        blockers: list[dict] = []
        warnings: list[dict] = []
        for item in panel_view:
            if item["assignments"]:
                blockers.append({"code": "panel_has_customers", "detail": item["name"], "count": item["assignments"]})
        for item in tunnel_view:
            if item["used_elsewhere"]:
                blockers.append({"code": "tunnel_in_use", "detail": item["name"], "count": item["used_elsewhere"]})
        inventory, error = (None, "")
        if read_server:
            inventory, error = self._read(server_id)
        if error:
            blockers.append({"code": error.split(":")[0], "detail": error})
        removal = {"sanaei": False, "certificates": [], "tunnels": len([t for t in tunnel_view if t["state"] != "removed"]), "firewall_rules": 0,
                   "units": [], "directories": []}
        if inventory is not None:
            state = inventory["sanaei_state"]
            if state == "unowned":
                blockers.append({"code": "sanaei_not_ours", "detail": "x-ui exists without this deployment's marker"})
            elif state not in {"none"} and not inventory["sanaei_owned"]:
                blockers.append({"code": "sanaei_state_unknown", "detail": state})
            removal.update(sanaei=inventory["sanaei_owned"], certificates=inventory["certs"], firewall_rules=len(inventory["firewall_rules"]),
                           units=inventory["units"], directories=inventory["dirs"])
            if inventory["live_connections"]:
                warnings.append({"code": "live_connections", "detail": str(inventory["live_connections"])})
            if inventory["live_connections"] is None and inventory["xui_active"]:
                warnings.append({"code": "live_connections_unknown", "detail": ""})
        touches = [t for t in tunnel_view if t["touches_servers"]]
        if touches or (inventory and inventory["sanaei_owned"]):
            if not view["write_approved"]:
                blockers.append({"code": "write_not_approved", "detail": view["name"]})
            for t in touches:
                if not t["peer_write_approved"]:
                    blockers.append({"code": "write_not_approved", "detail": t["peer"]})
        return {"server": view, "tunnels": tunnel_view, "panels": panel_view, "inventory": inventory, "removal": removal, "keeps": list(KEEPS),
                "blockers": blockers, "warnings": warnings, "writes_done": False}

    # -- doing it

    def run(self, actor, server_id: str, confirm_name: str) -> dict:
        """The whole operation (a background job). Stops at the first step that cannot be proven; the result lists every step."""
        self.ras._owner(actor)
        steps: list[dict] = []

        def note(step: str, status: str, detail: str = "") -> bool:
            steps.append({"step": step, "status": status, "detail": detail[:300]})
            progress.note(step, status=status, detail=detail)
            return status == "ok"

        def stop(reason: str, **extra) -> dict:
            self._audit(actor, "tunnel.server.decommission", server_id, {"ok": False, "reason": reason})
            return {"ok": False, "reason": reason, "steps": steps, **extra}

        plan = self.preview(actor, server_id)
        if confirm_name != plan["server"]["name"]:
            raise ValueError("confirmation_mismatch")
        if plan["blockers"]:
            note("check", "blocked", plan["blockers"][0]["code"])
            return stop(plan["blockers"][0]["code"], blockers=plan["blockers"])
        before = plan["inventory"]
        note("check", "ok", f"{len(plan['tunnels'])} tunnel(s), {len(plan['panels'])} panel(s)")
        peers = sorted({t["peer_id"] for t in plan["tunnels"] if t["touches_servers"]} - {server_id})
        # 2. backups first: this server and the other end of each tunnel
        backups, befores = [], {server_id: before}
        for ident in [server_id, *peers]:
            if ident not in befores:
                befores[ident], error = self._read(ident)
                if befores[ident] is None:
                    note("check", "blocked", error)
                    return stop(error.split(":")[0] or "server_unreachable")
            result = self._backup(actor, ident)
            backups.append(result)
            if not note("backup:" + result["server"], "ok" if result["ok"] else "failed", result["detail"]):
                return stop(result["reason"], backups=backups)
        # 3. the panel this deployment installed, then its records
        if before["sanaei_owned"]:
            run = self._run_for(server_id)
            status, out = run(plan_of.remove_sanaei_command(), 180)
            facts = dict(line.split("=", 1) for line in (out or "").splitlines() if "=" in line and not line.startswith(":"))
            if status != 0 or facts.get("removed") != "yes":
                note("sanaei", "failed", "owned=" + facts.get("owned", "?"))
                return stop("sanaei_removal_failed", backups=backups)
            left = [line.split("=", 1)[1] for line in (out or "").splitlines() if line.startswith("cert_left=")]
            note("sanaei", "ok", "removed" + (" · certificate left: " + ", ".join(left) if left else ""))
        else:
            note("sanaei", "skipped", "none installed by this deployment")
        self._forget_panels(actor, server_id)
        note("panel_records", "ok", "removed")
        # 4. the tunnels, from both ends, and the firewall rules that carried our comment
        ids = [t["id"] for t in plan["tunnels"]]
        if ids:
            done = self.tunnels.cleanup(actor, tunnel_ids=ids, remote=True, force=False)
            failed = [t for t in done["tunnels"] if t["outcome"] in {"failed", "blocked"}]
            if failed:
                note("tunnels", "failed", f"{failed[0]['name']}: {failed[0]['reason']}")
                return stop("tunnel_removal_failed", backups=backups, tunnels=done["tunnels"])
            note("tunnels", "ok", ", ".join(f"{t['name']}={t['outcome']}" for t in done["tunnels"]))
        else:
            note("tunnels", "skipped", "none")
        swept, unproven = 0, []
        for ident in [server_id, *peers]:                                         # what earlier tunnels left behind that no record names, by positive ownership only
            status, out = self._run_for(ident)(plan_of.sweep_command(), 240)
            if status != 0:
                note("orphans", "failed", "sweep_failed")
                return stop("orphan_sweep_failed", backups=backups)
            swept += int(next((x.split("=", 1)[1] for x in out.splitlines() if x.startswith("swept=")), "0") or 0)
            unproven += [x.split("=", 1)[1] for x in out.splitlines() if x.startswith("unproven=")]
        note("orphans", "ok", f"{swept} leftover service file(s) and folder(s) removed" + (f"; ownership not proven, left: {', '.join(unproven)[:200]}" if unproven else ""))
        for ident in [server_id, *peers]:
            self._run_for(ident)(plan_of.tidy_command(), 30)                      # only directories that are already empty
            status, out = self._run_for(ident)(firewall.remove_command(), 60)
            parsed = firewall.parse(out)
            if status != 0 or parsed.get("left", 1) != 0:
                note("firewall", "failed", "rules of ours remain")
                return stop("firewall_rules_remain", backups=backups)
        note("firewall", "ok", "no rule of ours remains")
        # 5. the servers, read again
        problems: list[str] = []
        for ident in [server_id, *peers]:
            after, error = self._read(ident)
            if after is None:
                problems.append(f"{ident[:8]}:{error}")
                continue
            problems.extend(plan_of.leftovers(befores[ident], after))
        if problems:
            note("verify", "failed", ", ".join(problems)[:280])
            return stop("server_not_clean", backups=backups, left=problems)
        note("verify", "ok", "no unit, directory, panel or firewall rule of ours remains; route and SSH unchanged")
        # 6. the record
        gone = self.tunnels.cleanup(actor, server_ids=[server_id], remote=False, force=False)
        server_state = next((s for s in gone["servers"] if s["outcome"] != "removed"), None)
        if server_state:
            note("record", "failed", server_state["reason"])
            return stop(server_state["reason"] or "server_kept", backups=backups)
        note("record", "ok", "server and its stored credential removed")
        self._audit(actor, "tunnel.server.decommission", server_id, {"ok": True, "backups": [b["ref_hint"] for b in backups]})
        return {"ok": True, "reason": "", "steps": steps, "backups": [{k: b[k] for k in ("server", "files", "bytes", "sha256", "ref_hint")} for b in backups]}

    def _backup(self, actor, server_id: str) -> dict:
        """Read, hash-check and store (encrypted) what this deployment owns on one server. A server with nothing of ours yields an empty, successful backup."""
        with self.ras.sessions() as db:
            name = db.get(TunnelServer, server_id).name
        out = {"server": name, "ok": False, "reason": "", "detail": "", "files": 0, "bytes": 0, "sha256": "", "ref_hint": ""}
        try:
            run = self._run_for(server_id)
            status, text = run(plan_of.backup_command(), 120)
            chunks: list[str] = []
            if status == 0 and "files=0" not in text:
                size = int(next((line.split("=", 1)[1] for line in text.splitlines() if line.startswith("bytes=")), "0") or 0)
                try:
                    for index in range(-(-size // plan_of.CHUNK)):
                        code, part = run(plan_of.backup_chunk_command(index), 60)
                        line = next((x for x in (part or "").splitlines() if x.startswith("chunk=")), "")
                        if code != 0 or not line:
                            status = 1
                            break
                        chunks.append(line[6:])
                finally:
                    run(plan_of.backup_done_command(), 30)                          # the copy under /run never outlives the read
            elif status == 0:
                run(plan_of.backup_done_command(), 30)
        except (OSError, ValueError) as exc:
            out.update(reason="backup_failed", detail=type(exc).__name__)
            return out
        if status != 0:
            out.update(reason="backup_failed", detail="server_error")
            return out
        verdict = plan_of.read_backup(text, chunks)
        if not verdict["ok"]:
            out.update(reason=verdict["reason"], detail=verdict["reason"])
            return out
        if verdict["files"] == 0:
            out.update(ok=True, detail="nothing of ours on the server")
            return out
        ref = self.tunnels.secrets.put(verdict["data"])
        out.update(ok=True, files=verdict["files"], bytes=len(verdict["data"]), sha256=verdict["sha256"], ref_hint=ref,
                   detail=f"{verdict['files']} file(s), {len(verdict['data'])} bytes, sha256 {verdict['sha256'][:12]}, stored encrypted")
        self._audit(actor, BACKUP_ACTION, server_id, {"server": name, "ref": ref, "sha256": verdict["sha256"], "files": verdict["files"],
                                                      "bytes": len(verdict["data"]), "names": verdict["names"][:200]})
        return out

    def _forget_panels(self, actor, server_id: str) -> None:
        """Delete the Sanaei panel records of this server (its routes and stored login too). Refuses nothing: customers were checked before."""
        with self.ras.sessions() as db:
            for panel in db.scalars(select(RasEndpoint).where(RasEndpoint.kind == "sanaei", RasEndpoint.ssh_server_id == server_id)).all():
                for route in db.scalars(select(RasInboundRoute).where(RasInboundRoute.endpoint_id == panel.id)).all():
                    db.delete(route)
                for old in db.scalars(select(RasAssignment).where(RasAssignment.endpoint_id == panel.id, RasAssignment.sync_state == "removed")).all():
                    for route in db.scalars(select(RasRoute).where(RasRoute.assignment_id == old.id)).all():
                        db.delete(route)
                    db.flush()
                    db.delete(old)                                          # the tombstone of an account that was already deleted from the panel
                db.flush()
                self.ras.directory._audit(db, actor.id, "ras.endpoint.delete", "ras_endpoint", panel.id, {"name": panel.name, "kind": panel.kind, "via": "decommission"})
                if panel.credential_ref and self.ras.directory.secrets is not None:
                    try:
                        self.ras.directory.secrets.delete(panel.credential_ref)
                    except Exception:                                       # noqa: BLE001 - an orphan secret file is unreachable
                        pass
                db.delete(panel)
            for model in (ServerSetup, ServerDomain):
                for row in db.scalars(select(model).where(model.server_id == server_id)).all():
                    db.delete(row)
            db.commit()

    def backup_file(self, actor, ref: str) -> bytes:
        """The bytes of a backup this service stored. Only a reference named by one of its audit events can be read; no other secret is reachable here."""
        self.ras._owner(actor)
        with self.ras.sessions() as db:
            for row in db.scalars(select(AuditEvent).where(AuditEvent.action == BACKUP_ACTION)).all():
                try:
                    if json.loads(row.detail or "{}").get("ref") == ref:
                        break
                except ValueError:
                    continue
            else:
                raise ValueError("backup_missing")
        return self.tunnels.secrets.get(ref)
