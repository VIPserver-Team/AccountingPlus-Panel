"""Delegated administration of servers (handoff B31/B32): who may read, create, edit, operate and delete which server or panel.

The rule, in one place:
* The Owner and GOD administrators pass everything.
* Everyone else needs the precise permission (`servers.read|create|edit|operate|delete`, always explicit grants, see rbac.SERVER_PERMISSIONS). The older `ras.read` keeps reading every panel,
  server and tunnel ONLY for an administrator with no ISP limit (a global operator). An ISP-limited administrator holding `ras.read` (for example an imported IBSng administrator, whose RAS
  access is about NAS devices) gets no server data through it: the assignment rules apply to them like to everyone else.
* An administrator with an ISP limit also needs the server ASSIGNED to an ISP inside their scope (`server_assignments`, set by the Owner). A server with no assignment is the Owner's alone. An
  administrator with no ISP limit needs only the permission.
* A server created by an ISP-limited administrator is assigned to their ISP at once, in the same transaction, so they do not lose what they just made.
* A refusal says which of the three it is: `permission` (not granted), `server_not_assigned` (not this administrator's server), or, from the services, `write_not_approved`
  (the Owner's per-server write approval). There is no global switch for contacting servers: these checks are the whole authorization.
* What stays the Owner's whatever is granted: approving or revoking write access to a server, installing software, revealing credentials, routing and inbounds, bringing a tunnel up or down,
  wiping everything. They are shared infrastructure.
"""
import uuid

from sqlalchemy import delete, select

from ng.domain.rbac import Denied, owner_like
from ng.models import RasEndpoint, Reseller, ServerAssignment, Tunnel, TunnelServer
from ng.timeutil import utcnow

KINDS = {"server": TunnelServer, "panel": RasEndpoint}


class ServerAccess:
    def __init__(self, sessions, directory):
        self.sessions = sessions
        self.directory = directory

    # ------------------------------------------------------------------------------------------------------------------- decisions

    def _scope(self, db, actor):
        """The ISPs the administrator may act in: None = no ISP limit."""
        return self.directory._access(db, actor).reseller_ids

    def _assigned(self, db, kind: str, target_id: str) -> set[str]:
        return set(db.scalars(select(ServerAssignment.reseller_id).where(ServerAssignment.kind == kind, ServerAssignment.target_id == target_id)).all())

    def limited(self, actor) -> bool:
        """True for an administrator with an ISP limit who is not the Owner or GOD."""
        if actor is None or owner_like(actor):
            return False
        with self.sessions() as db:
            return self._scope(db, actor) is not None

    def _legacy_global(self, actor) -> bool:
        """The older `ras.read` reads everything, but only for an administrator with no ISP limit."""
        return self.directory._permits(actor, "ras.read") and not self.limited(actor)

    def authorize(self, actor, permission: str, targets=(), *, legacy_read: bool = False) -> None:
        """Allow, or raise Denied(`permission` | `server_not_assigned`). `targets` are (kind, id) pairs; every one must be inside the administrator's scope."""
        if actor is None:
            raise Denied("permission")
        if owner_like(actor):
            return
        if legacy_read and self._legacy_global(actor):
            return
        if not self.directory._permits(actor, permission):
            raise Denied("permission")
        with self.sessions() as db:
            scope = self._scope(db, actor)
            if scope is None:
                return
            if not scope:
                raise Denied("server_not_assigned")                          # an ISP-limited administrator with no ISP in scope owns nothing
            for kind, ident in targets:
                if not self._assigned(db, kind, ident) & scope:
                    raise Denied("server_not_assigned")

    def visible(self, actor, kind: str):
        """The ids of the servers of this kind the administrator may see, or None for all of them."""
        if actor is None:
            raise Denied("permission")
        if owner_like(actor) or self._legacy_global(actor):
            return None
        if not self.directory._permits(actor, "servers.read"):
            raise Denied("permission")
        with self.sessions() as db:
            scope = self._scope(db, actor)
            if scope is None:
                return None
            if not scope:
                return set()
            return set(db.scalars(select(ServerAssignment.target_id).where(ServerAssignment.kind == kind, ServerAssignment.reseller_id.in_(scope))).all())

    def sees_target(self, actor, target_type: str, target_id: str) -> bool:
        """May this administrator see the remote job of this target? The Owner and an unlimited reader (`ras.read`, no ISP limit): every job. An ISP-limited administrator with `servers.read`: the
        jobs of the servers and panels assigned to them, and of a tunnel whose both ends are; never a job of anything else (cleanup, imports, unknown targets)."""
        if actor is None:
            return False
        if owner_like(actor) or self._legacy_global(actor):
            return True
        kind = {"server": "server", "tunnel_server": "server", "panel": "panel", "ras_endpoint": "panel", "tunnel": "tunnel"}.get(target_type)
        if kind is None:
            return False
        try:
            if kind == "tunnel":
                seen = self.visible(actor, "server")
                with self.sessions() as db:
                    row = db.get(Tunnel, target_id)
                    return row is not None and (seen is None or (row.source_id in seen and row.exit_id in seen))
            seen = self.visible(actor, kind)
        except Denied:
            return False
        return seen is None or target_id in seen

    # ------------------------------------------------------------------------------------------------------------------- assignments

    def adopt(self, db, actor, kind: str, target_id: str) -> None:
        """A server just created by an ISP-limited administrator belongs to their ISP (inside the caller's transaction). The Owner's and an unlimited administrator's servers stay unassigned."""
        if owner_like(actor):
            return
        if self._scope(db, actor) is None:
            return
        home = getattr(actor, "home_reseller_id", None) or getattr(actor, "reseller_id", None)
        if home and db.get(Reseller, home) is not None:
            db.add(ServerAssignment(id=uuid.uuid4().hex, kind=kind, target_id=target_id, reseller_id=home, created_by=actor.id, created_at=utcnow()))

    def forget(self, db, kind: str, target_id: str) -> None:
        """A removed server leaves no assignment behind."""
        db.execute(delete(ServerAssignment).where(ServerAssignment.kind == kind, ServerAssignment.target_id == target_id))

    def assignments(self, actor) -> list[dict]:
        self._owner(actor)
        with self.sessions() as db:
            isps = {r.id: r.name for r in db.scalars(select(Reseller)).all()}
            rows = db.scalars(select(ServerAssignment)).all()
            by = {}
            for row in rows:
                by.setdefault((row.kind, row.target_id), []).append({"id": row.reseller_id, "name": isps.get(row.reseller_id, "")})
            items = []
            for kind, model in KINDS.items():
                for target in db.scalars(select(model).order_by(model.name)).all():
                    items.append({"kind": kind, "id": target.id, "name": target.name, "isps": sorted(by.get((kind, target.id), []), key=lambda i: i["name"])})
            return items

    def _conflicts(self, db, kind: str, target_id: str, before: set, after: set) -> list[dict]:
        """What would stop working if this server's ISPs changed from `before` to `after`: dependencies between servers.
        * a panel reached THROUGH a server (its SSH server) is only usable by an ISP that also has that server;
        * a tunnel is only usable by an ISP that has BOTH of its ends."""
        found = []
        if kind == "server":
            for panel in db.scalars(select(RasEndpoint).where(RasEndpoint.ssh_server_id == target_id)).all():
                lost = sorted((self._assigned(db, "panel", panel.id)) - after)
                if lost:
                    found.append({"code": "panel_uses_server", "kind": "panel", "id": panel.id, "name": panel.name, "reseller_ids": lost})
            for tunnel in db.scalars(select(Tunnel).where((Tunnel.source_id == target_id) | (Tunnel.exit_id == target_id))).all():
                other = tunnel.exit_id if tunnel.source_id == target_id else tunnel.source_id
                lost = sorted((before & self._assigned(db, "server", other)) - after)
                if lost:
                    found.append({"code": "tunnel_uses_server", "kind": "tunnel", "id": tunnel.id, "name": tunnel.name, "reseller_ids": lost})
        elif kind == "panel":
            panel = db.get(RasEndpoint, target_id)
            if panel is not None and panel.ssh_server_id:
                server = db.get(TunnelServer, panel.ssh_server_id)
                missing = sorted(after - self._assigned(db, "server", panel.ssh_server_id))
                if missing:
                    found.append({"code": "panel_needs_server", "kind": "server", "id": panel.ssh_server_id, "name": server.name if server else "", "reseller_ids": missing})
        return found

    def set_isps(self, actor, kind: str, target_id: str, reseller_ids, *, confirm: bool = False) -> dict:
        """Replace the ISPs a server belongs to (Owner only). An empty list takes it back to the Owner alone. When the change would leave a dependent unusable (a panel reached through this
        server, a tunnel with this end, or a panel whose SSH server does not belong to the new ISP) nothing is changed and the conflicts are returned (`applied: false`); the same request with
        `confirm: true` applies it anyway."""
        self._owner(actor)
        if kind not in KINDS or not isinstance(reseller_ids, (list, tuple)) or len(reseller_ids) > 200:
            raise ValueError("assignment_invalid")
        wanted = list(dict.fromkeys(str(r) for r in reseller_ids))
        with self.sessions() as db:
            target = db.get(KINDS[kind], target_id)
            if target is None:
                raise ValueError("server_missing")
            known = set(db.scalars(select(Reseller.id).where(Reseller.id.in_(wanted))).all()) if wanted else set()
            if known != set(wanted):
                raise ValueError("isp_missing")
            before = self._assigned(db, kind, target_id)
            conflicts = self._conflicts(db, kind, target_id, before, set(wanted))
            if conflicts and not confirm:
                return {"applied": False, "kind": kind, "id": target_id, "reseller_ids": sorted(before), "conflicts": conflicts}
            self.forget(db, kind, target_id)
            db.flush()
            for ident in wanted:
                db.add(ServerAssignment(id=uuid.uuid4().hex, kind=kind, target_id=target_id, reseller_id=ident, created_by=actor.id, created_at=utcnow()))
            self.directory._audit(db, actor.id, "server.assignment", kind, target_id, {"name": target.name, "before": sorted(before), "after": sorted(wanted), "conflicts_confirmed": len(conflicts)})
            db.commit()
        return {"applied": True, "kind": kind, "id": target_id, "reseller_ids": wanted, "conflicts": conflicts}

    def mine(self, actor) -> dict:
        """What this administrator may do with servers, for the panel to show or hide its pages."""
        if actor is None:
            raise Denied("permission")
        everything = owner_like(actor)
        permits = {p: everything or self.directory._permits(actor, p) for p in ("servers.read", "servers.create", "servers.edit", "servers.operate", "servers.delete", "ras.read")}
        with self.sessions() as db:
            scope = None if everything else self._scope(db, actor)
        out = {"permissions": sorted(p for p, ok in permits.items() if ok), "owner": everything, "scope": "all" if scope is None or everything else "assigned",
               "read_all": everything or (permits["ras.read"] and scope is None)}      # the older read permission sees every server only for an administrator with no ISP limit
        if out["scope"] == "assigned":
            try:
                out["servers"] = sorted(self.visible(actor, "server") or [])
                out["panels"] = sorted(self.visible(actor, "panel") or [])
            except Denied:                                                      # no read permission at all
                out["servers"], out["panels"] = [], []
        return out

    @staticmethod
    def _owner(actor) -> None:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")


def ensure_public_host(host: str) -> None:
    """A delegated administrator may point the API at an Internet host only: never loopback, a private, link-local, multicast or reserved address (or a name that resolves to one). The API host must
    not become a way to probe the machine's own network. The Owner is not limited by this."""
    import ipaddress
    import socket
    text = (host or "").strip().strip("[]")
    try:
        addresses = [ipaddress.ip_address(text)]
    except ValueError:
        try:
            addresses = [ipaddress.ip_address(info[4][0]) for info in socket.getaddrinfo(text, None)]
        except (OSError, UnicodeError):
            raise ValueError("target_protected") from None
    if not addresses or any(not a.is_global or a.is_multicast or a.is_reserved for a in addresses):          # not global = loopback, private, link-local, carrier NAT (100.64/10), documentation
        raise ValueError("target_protected")


def ensure_public_url(value: str) -> None:
    """The same rule for a panel address given as a URL (or host:port)."""
    from urllib.parse import urlparse
    text = (value or "").strip()
    host = urlparse(text).hostname if "://" in text else text.split("/")[0].rsplit(":", 1)[0] if text.count(":") <= 1 else text
    ensure_public_host(host or "")
