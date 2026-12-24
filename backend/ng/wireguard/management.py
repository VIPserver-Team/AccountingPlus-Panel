"""WireGuard-only compatibility methods on the existing desired-state service.

Pool, DNS and shared identity semantics come from VPN-Plus 1c5b12f. No second
customer database, worker, network bootstrap, or automatic DNS writer is introduced.
"""
import ipaddress
import json
import re
import socket
import uuid

from sqlalchemy import func, select, text

from ng.domain.rbac import Denied, owner_like
from ng.business.services import effective_protocols
from ng.models import Customer, Group, WgGroup, WgMember, WgPeer, WgPlacement, WgServer
from ng.timeutil import utcnow
from ng.wireguard.legacy.pool_capacity import summarize, parse_pool
from ng.wireguard.legacy.group_dns import project_dns
from ng.security import vault
from ng.wireguard import routeros_api
from ng.wireguard.api_router import ApiRouter
from ng.wireguard.router import SshRouter, NAME


class WireGuardManagement:
    def reconcile_all(self, actor):
        self._permit(actor, "wireguard.sync")
        with self.sessions() as db:
            ids = list(db.scalars(select(WgGroup.id)).all())
        result = {"ok": 0, "failed": 0}
        for gid in ids:
            try:
                report = self.sync_group(actor, gid)
                result["ok" if all(r.get("ok") for r in report["servers"]) else "failed"] += 1
            except (ValueError, KeyError):
                result["failed"] += 1
        return result

    def _allocation_lock(self, db):
        # The single guard row is made on first use, not by the migration: the deploy rehearsal requires a table the backup did not
        # have to be empty after migrating. UPDATE takes a row lock in PostgreSQL and a write lock in SQLite before reading allocations.
        db.execute(text("INSERT INTO wg_allocation_guard(id, revision) VALUES (1, 0) ON CONFLICT (id) DO NOTHING"))
        db.execute(text("UPDATE wg_allocation_guard SET revision=revision+1 WHERE id=1"))

    def _owner(self, actor):
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")

    def _validate_port(self, value):
        if type(value) is not int or not 1 <= value <= 65535:
            raise ValueError("listen_port_invalid")

    def _delivery_settings(self, domain, dns, allowed_ips):
        domain = domain.strip().lower().rstrip(".")
        if domain:
            if len(domain) > 253 or "." not in domain or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in domain.split(".")):
                raise ValueError("group_domain_invalid")
            try:
                ipaddress.ip_address(domain)
            except ValueError:
                pass
            else:
                raise ValueError("group_domain_required")
        try:
            dns = [str(ipaddress.ip_address(v)) for v in (dns or [])]
            allowed_ips = [str(ipaddress.ip_network(v, strict=True)) for v in (allowed_ips if allowed_ips is not None else ["0.0.0.0/0"])]
        except ValueError:
            raise ValueError("delivery_settings_invalid") from None
        if not allowed_ips or len(allowed_ips) > 32 or len(dns) > 8:
            raise ValueError("delivery_settings_invalid")
        return domain, dns, allowed_ips

    def _available_node(self, db, sid, group_id=None):
        server = db.get(WgServer, sid)
        if server is None:
            raise ValueError("server_missing")
        memberships = db.scalars(select(WgMember).where(WgMember.server_id == sid)).all()
        if any(m.group_id != group_id for m in memberships):
            raise ValueError("server_already_in_group")
        return server

    def _gateway(self, group):
        subnet = group["subnet"] if isinstance(group, dict) else group.subnet
        mode = group.get("address_mode") if isinstance(group, dict) else group.address_mode
        net = ipaddress.ip_network(subnet)
        return str(next(net.hosts())) + ("/32" if mode == "routed_hosts" else "/" + str(net.prefixlen))

    def _group_view(self, db, group):
        members = db.scalars(select(WgMember).where(WgMember.group_id == group.id)).all()
        active = [m for m in members if m.active]
        peers = db.scalars(select(WgPeer).where(WgPeer.group_id == group.id)).all()
        nodes = []
        for m in members:
            server = db.get(WgServer, m.server_id)
            nodes.append({"server_id": m.server_id, "name": server.name, "status": server.status,
                          "active": bool(m.active), "replaces_server_id": m.replaces_server_id,
                          "routes_approved": m.routes_approved_at is not None})
        ready = bool(active) and all(db.get(WgServer, m.server_id).status == "ready" for m in active)
        servers_ready = sum(1 for m in active if db.get(WgServer, m.server_id).status == "ready")
        return {"id": group.id, "name": group.name, "subnet": group.subnet, "listen_port": group.listen_port,
                "public_key": group.public_key, "server_ids": [m.server_id for m in active], "members": nodes,
                "endpoint_domain": group.endpoint_domain, "dns": json.loads(group.dns_json),
                "allowed_ips": json.loads(group.allowed_ips_json), "enabled": bool(group.enabled),
                "address_mode": group.address_mode, "gateway": self._gateway(group),
                "peer_count": len(peers), "servers_total": len(active), "servers_ready": servers_ready,
                "pool": summarize(parse_pool(group.subnet), [p.tunnel_address for p in peers]),
                "status": ("disabled" if not group.enabled else "needs_endpoint" if group.address_mode == "routed_hosts" and not group.endpoint_domain else "ready" if ready else "needs_sync"),
                "automatic_failover": False, "live_qualified": False,
                "quota_enforcement": "unavailable", "usage_scope": "per_node_observation"}

    def update_group(self, actor, group_id, *, name=None, endpoint_domain=None, dns=None, allowed_ips=None, enabled=None, listen_port=None):
        self._permit(actor, "wireguard.edit")
        with self.sessions() as db:
            self._allocation_lock(db)
            group = db.get(WgGroup, group_id, with_for_update=True)
            if group is None:
                raise ValueError("group_missing")
            domain, dns, allowed_ips = self._delivery_settings(group.endpoint_domain if endpoint_domain is None else endpoint_domain,
                json.loads(group.dns_json) if dns is None else dns, json.loads(group.allowed_ips_json) if allowed_ips is None else allowed_ips)
            if listen_port is not None:
                self._validate_port(listen_port)
                if group.listen_port != listen_port:
                    raise ValueError("group_port_change_requires_migration_plan")
            group.endpoint_domain, group.dns_json, group.allowed_ips_json = domain, json.dumps(dns), json.dumps(allowed_ips)
            if name is not None:
                name = name.strip()
                if not name or len(name) > 64:
                    raise ValueError("group_name_invalid")
                group.name = name
            if enabled is not None and bool(group.enabled) != enabled:
                group.enabled = int(enabled)
                for m in db.scalars(select(WgMember).where(WgMember.group_id == group_id, WgMember.active == 1)).all():
                    db.get(WgServer, m.server_id).status = "needs_sync"
            self._audit(db, actor.id, "wireguard.group.update", group_id, {"endpoint_domain": domain, "enabled": bool(group.enabled)})
            db.commit()
            return self._group_view(db, group)

    def _group_delete_plan(self, db, group):
        # Retired memberships still record router resources and may own a shared identity.
        servers = db.scalar(select(func.count()).select_from(WgMember).where(WgMember.group_id == group.id))
        peers = db.scalar(select(func.count()).select_from(WgPeer).where(WgPeer.group_id == group.id))
        policies = db.scalar(select(func.count()).select_from(Group).where(Group.wireguard_group_id == group.id))
        customers = db.scalar(select(func.count()).select_from(Customer).where(
            Customer.group_id.in_(select(Group.id).where(Group.wireguard_group_id == group.id))
            | Customer.id.in_(select(WgPeer.customer_id).where(WgPeer.group_id == group.id))))
        default_in_use = False
        if not (servers or peers or policies) and db.scalar(select(func.count()).select_from(WgGroup)) == 1:
            unmapped = db.execute(select(Customer, Group).join(Group, Customer.group_id == Group.id)
                                  .where(Customer.status == "active", Group.wireguard_group_id.is_(None)))
            default_in_use = any("wireguard" in effective_protocols(db, customer, policy) for customer, policy in unmapped)
        return {"servers": servers, "peers": peers, "customer_groups": policies, "customers": customers,
                "default_in_use": default_in_use, "can_delete": not (servers or peers or policies or default_in_use)}

    def group_delete_plan(self, actor, group_id):
        self._permit(actor, "wireguard.delete")
        with self.sessions() as db:
            group = db.get(WgGroup, group_id)
            if group is None:
                raise ValueError("group_missing")
            return self._group_delete_plan(db, group)

    def delete_group(self, actor, group_id, *, confirm):
        self._permit(actor, "wireguard.delete")
        if not confirm:
            raise ValueError("confirm_required")
        with self.sessions() as db:
            self._allocation_lock(db)
            group = db.get(WgGroup, group_id, with_for_update=True)
            if group is None:
                raise ValueError("group_missing")
            if not self._group_delete_plan(db, group)["can_delete"]:
                raise ValueError("wireguard_group_in_use")
            ref = group.private_ref
            self._audit(db, actor.id, "wireguard.group.delete", group_id, {"name": group.name})
            db.delete(group)
            db.commit()
        self.secrets.delete(ref)
        return {"deleted": True}

    def attach_server(self, actor, group_id, sid, replaces=None):
        self._permit(actor, "wireguard.edit")
        with self.sessions() as db:
            self._allocation_lock(db)
            group = db.get(WgGroup, group_id)
            if group is None:
                raise ValueError("group_missing")
            self._available_node(db, sid, group_id)
            if replaces and (replaces == sid or replaces not in self._member_ids(db, group_id)):
                raise ValueError("replacement_invalid")
            member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == sid))
            if member and not member.active:
                raise ValueError("retired_member_requires_cleanup")
            if member is None:
                member = WgMember(id=uuid.uuid4().hex, group_id=group_id, server_id=sid, replaces_server_id=replaces)
                db.add(member)
            elif member.replaces_server_id != replaces:
                raise ValueError("replacement_invalid")
            peer_ids = list(db.scalars(select(WgPeer.id).where(WgPeer.group_id == group_id, WgPeer.scoped_router_id.is_(None))).all())
            existing = set(db.scalars(select(WgPlacement.peer_id).where(WgPlacement.server_id == sid)).all())
            for pid in peer_ids:
                if pid not in existing:
                    db.add(WgPlacement(id=uuid.uuid4().hex, peer_id=pid, server_id=sid, actual_state="pending"))
            self._audit(db, actor.id, "wireguard.group.attach", group_id, {"server_id": sid, "replaces": replaces})
            db.commit()
            return {**self._group_view(db, group), "peers": len(peer_ids), "next": "preview, approve this node and its host routes, configure, verify, then cut over"}

    def cutover(self, actor, group_id, replacement_id):
        self._owner(actor)
        with self.sessions() as db:
            member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == replacement_id, WgMember.active == 1))
            if member is None or not member.replaces_server_id:
                raise ValueError("replacement_invalid")
            old_id = member.replaces_server_id
        # A live read-only check is required at cutover; stored READY is insufficient.
        self.configure_node(actor, group_id, replacement_id, verify_only=True)
        # Explicit Owner cutover retires only the old group's peers/routes after the replacement is verified.
        cleanup = self.rollback_server(actor, group_id, old_id, dry_run=False, remove_interface=False)
        if not cleanup.get("ok"):
            raise ValueError("old_node_cleanup_not_verified")
        with self.sessions() as db:
            old = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == old_id))
            old.active = 0
            member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == replacement_id))
            member.replaces_server_id = None
            self._audit(db, actor.id, "wireguard.group.cutover", group_id, {"old": old_id, "new": replacement_id, "old_owned_peers_removed": True})
            db.commit()
        return {"ok": True, "retired_server_id": old_id, "old_interface_cleanup_pending": True, "old_peers_removed": True, "dns_update_required": True}

    def detach_server(self, actor, group_id, sid):
        self._owner(actor)
        with self.sessions() as db:
            member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == sid))
            if member is None or not member.active:
                raise ValueError("server_not_in_group")
            if len(self._member_ids(db, group_id)) <= 1:
                raise ValueError("last_node_requires_service_migration")
        cleanup = self.rollback_server(actor, group_id, sid, dry_run=False, remove_interface=False)
        if not cleanup.get("ok"):
            raise ValueError("old_node_cleanup_not_verified")
        with self.sessions() as db:
            member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == sid))
            member.active = 0  # Keep placement history; release still checks every recorded node.
            self._audit(db, actor.id, "wireguard.group.detach", group_id, {"server_id": sid, "owned_peers_removed": True})
            db.commit()
        return {"ok": True, "interface_cleanup_pending": True, "dns_update_required": True}

    def approve_routes(self, actor, group_id, sid):
        self._owner(actor)
        with self.sessions() as db:
            member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == sid, WgMember.active == 1))
            if member is None:
                raise ValueError("server_not_in_group")
            server = db.get(WgServer, sid)
            if server.write_approved_at is None:
                raise ValueError("write_not_approved")
            member.routes_approved_at, member.routes_approved_by = utcnow(), actor.username
            group = db.get(WgGroup, group_id)
            self._audit(db, actor.id, "wireguard.group.approve_host_routes", group_id,
                        {"server_id": sid, "pool": group.subnet, "scope": "owned peer /32 routes via this WireGuard interface only"})
            db.commit()
        return {"ok": True, "scope": "owned peer /32 routes only", "writes_done": False}

    def configure_node(self, actor, group_id, sid, verify_only=False):
        self._permit(actor, "wireguard.sync")
        with self.sessions() as db:
            group = db.get(WgGroup, group_id)
            if group is None or sid not in self._member_ids(db, group_id):
                raise ValueError("server_not_in_group")
            server = db.get(WgServer, sid)
            member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == sid))
            target = {"id": sid, "name": server.name, "ssh_target": server.ssh_target, "interface_name": server.interface_name,
                      "marker": server.marker, "status": server.status, "approved": server.write_approved_at is not None,
                      "routes_approved": member.routes_approved_at is not None}
            desired = {"id": group.id, "subnet": group.subnet, "public_key": group.public_key,
                       "listen_port": group.listen_port, "address_mode": group.address_mode, "gateway": self._gateway(group)}
            plans = [{"id": p.id, "public_key": p.public_key, "tunnel_address": p.tunnel_address, "marker": p.marker,
                      "enabled": self._want_enabled(db, p)} for p in db.scalars(select(WgPeer).where(WgPeer.group_id == group_id, WgPeer.scoped_router_id.is_(None))).all()]
            private = self.secrets.get(group.private_ref).decode()
        from ng.wireguard.keys import public_from_private
        if public_from_private(private) != desired["public_key"]:
            raise ValueError("group_identity_mismatch")
        if server.status == "disabled":
            raise ValueError("server_disabled")
        if not verify_only:
            return self._sync_server(desired, private, target, plans)
        if not target["approved"] or (desired["address_mode"] == "routed_hosts" and not target["routes_approved"]):
            raise ValueError("write_not_approved")
        router = self.router_for(type("Target", (), target)())
        state = router.read()
        issues = self._resource_drift(desired, target, state)
        with self.sessions() as db:
            current = db.get(WgServer, sid)
            report = self._apply_observation(db, current, state)
            current.status = "needs_sync" if issues or report["drift"] else "ready"
            db.commit()
        if issues or report["drift"]:
            raise ValueError("replacement_not_ready")
        return {"ok": True}

    def _resource_drift(self, group, server, state):
        name, marker = server["interface_name"], server["marker"]
        matches = [i for i in state.get("interfaces", []) if i.get("name") == name and i.get("comment") == marker]
        issues = []
        if len(matches) != 1 or matches[0].get("public-key") != group["public_key"] or str(matches[0].get("listen-port")) != str(group["listen_port"]):
            issues.append("interface_identity")
        if not any(a.get("comment") == marker and a.get("interface") == name and a.get("address") == self._gateway(group) for a in state.get("addresses", [])):
            issues.append("gateway_address")
        if group.get("address_mode") == "routed_hosts":
            with self.sessions() as db:
                peers = db.scalars(select(WgPeer).where(WgPeer.group_id == group["id"], WgPeer.scoped_router_id.is_(None))).all()
            for p in peers:
                matches = [r for r in state.get("routes", []) if r.get("comment") == p.marker]
                if len(matches) != 1 or matches[0].get("dst-address") != p.tunnel_address + "/32" or matches[0].get("gateway") != name or matches[0].get("disabled") in {"true", "yes"}:
                    issues.append("peer_route:" + p.id)
        return issues

    def _collision_blockers(self, group, wanted, server, state):
        blockers = []
        name, marker = server["interface_name"], server["marker"]
        net = ipaddress.ip_network(group["subnet"])
        if sum(r.get("comment") == marker for r in state.get("interfaces", [])) > 1:
            blockers.append("duplicate_interface_marker")
        for row in state.get("interfaces", []):
            if row.get("comment") == marker and row.get("name") != name:
                blockers.append("interface_marker_elsewhere")
        for row in state.get("addresses", []):
            if row.get("comment") == marker and (row.get("interface") != name or row.get("address") != group["gateway"]):
                blockers.append("owned_address_drift_requires_review")
            if row.get("interface") == name and row.get("comment") != marker:
                blockers.append("unowned_interface_address")
        for row in state.get("peers", []):
            pm = row.get("comment")
            if pm in wanted:
                if row.get("interface") != name:
                    blockers.append("peer_marker_elsewhere")
                if sum(p.get("comment") == pm for p in state.get("peers", [])) != 1:
                    blockers.append("duplicate_peer_marker")
                continue
            for value in str(row.get("allowed-address", "")).split(","):
                try:
                    other = ipaddress.ip_network(value.strip(), strict=False)
                    if other.version == 4 and other.overlaps(net):
                        blockers.append("foreign_peer_pool_overlap")
                except ValueError:
                    continue
            if row.get("public-key") in {w["public_key"] for w in wanted.values()}:
                blockers.append("foreign_peer_key_conflict")
        for row in state.get("routes", []):
            try:
                route_net = ipaddress.ip_network(row.get("dst-address", ""), strict=False)
            except ValueError:
                continue
            own = row.get("comment") in wanted and row.get("gateway") == name
            if row.get("comment") in wanted and (not own or row.get("dst-address") != wanted[row["comment"]]["address"]):
                blockers.append("route_ownership_conflict")
            connected = row.get("gateway") == name and row.get("dynamic") in {"yes", "true"}
            if route_net.version == 4 and route_net.prefixlen and route_net.overlaps(net) and not own and not connected:
                blockers.append("route_pool_overlap")
        return blockers

    def check_dns(self, actor, group_id, resolver=None):
        self._permit(actor, "wireguard.read")
        with self.sessions() as db:
            group = db.get(WgGroup, group_id)
            if group is None:
                raise ValueError("group_missing")
            domain = group.endpoint_domain
            members = []
            for sid in self._member_ids(db, group_id):
                server = db.get(WgServer, sid)
                try:
                    ips = [str(ipaddress.ip_address(server.endpoint))]
                except ValueError:
                    ips = []  # Never substitute a management address for a public endpoint.
                members.append({"member_id": sid, "name": server.name, "ips": ips})
        resolved = []
        error = False
        try:
            if not domain:
                raise OSError()
            for row in (resolver or socket.getaddrinfo)(domain, None, socket.AF_UNSPEC, socket.SOCK_DGRAM):
                resolved.append(str(ipaddress.ip_address(row[4][0])))
        except (OSError, ValueError):
            error = True
        result = project_dns({"resolved_ipv4": [ip for ip in resolved if ":" not in ip],
                              "resolved_ipv6": [ip for ip in resolved if ":" in ip],
                              "checked_at": utcnow().isoformat(), "error": error}, members, domain)
        return {**result, "automatic_failover": False, "udp_reachability": "not_verified", "client_endpoint_refresh": "requires_client_reconnect_or_supported_refresh"}

    def _authenticated_router(self, server):
        # Re-read by id: sync/preview targets intentionally contain no credentials.
        with self.sessions() as db:
            row = db.get(WgServer, server.id)
            ref, target, transport = row.ssh_credential_ref, row.ssh_target, row.transport or "ssh"
        if transport == "api":
            return ApiRouter(self._api_config(ref), opener=self.api_opener)
        if not ref:
            return SshRouter(target)
        from ng.wireguard.ssh_credentials import RouterCredentialRunner as ServerRunner
        config = json.loads(self.secrets.get(ref).decode())
        runner = (self.runner_factory or ServerRunner)(**config)
        return SshRouter(target, runner=runner)

    def connection(self, actor, *, host, port=22, user="admin", auth_kind="password", secret="", host_fp="", server_id=None):
        self._owner(actor)
        from ng.tunnels.ssh import HOST, USER, known_hosts_line, normalize_key, scan_host_key
        if not HOST.fullmatch(host) or not USER.fullmatch(user) or not 1 <= port <= 65535 or auth_kind not in {"password", "key", "agent"}:
            raise ValueError("ssh_target_invalid")
        from ng.wireguard.ssh_credentials import RouterCredentialRunner as ServerRunner
        keys = (self.scanner or scan_host_key)(host, port)
        if not host_fp:
            return {"status": "HOST_KEY_REVIEW", "fingerprints": [{"type": k["type"], "fp": k["fp"]} for k in keys], "writes_done": False}
        key = next((k for k in keys if k["fp"] == host_fp), None)
        if key is None:
            return {"status": "HOST_KEY_CHANGED", "writes_done": False}
        if auth_kind == "key":
            secret = normalize_key(secret)
        config = {"host": host, "port": port, "user": user, "auth_kind": auth_kind, "secret": secret, "host_key": known_hosts_line(host, port, key)}
        if server_id:
            with self.sessions() as db:
                saved = db.get(WgServer, server_id)
                if saved is None:
                    raise ValueError("server_missing")
                if db.scalar(select(WgMember.id).where(WgMember.server_id == server_id)):
                    if saved.ssh_target != f"{user}@{host}":
                        raise ValueError("management_target_change_requires_replacement")
                    if saved.ssh_credential_ref:
                        prior = json.loads(self.secrets.get(saved.ssh_credential_ref).decode())
                        if prior["port"] != port or prior["host_key"] != config["host_key"]:
                            raise ValueError("management_target_change_requires_replacement")
        runner = (self.runner_factory or ServerRunner)(**config)
        router = SshRouter(f"{user}@{host}", runner=runner)
        try:
            identity, version = router.identity()
        except ValueError:
            return {"status": "ERROR", "error": "router_connection_failed", "writes_done": False}
        if server_id:
            with self.sessions() as db:
                row = db.get(WgServer, server_id)
                if row is None:
                    raise ValueError("server_missing")
                old = row.ssh_credential_ref
                row.ssh_credential_ref = self.secrets.put(json.dumps(config).encode())
                row.transport = "ssh"
                row.ssh_target = f"{user}@{host}"
                row.identity, row.routeros_version = identity, version
                row.write_approved_at, row.write_approved_by, row.write_scope = None, "", ""
                row.status = "online"
                for m in db.scalars(select(WgMember).where(WgMember.server_id == server_id)).all():
                    m.routes_approved_at, m.routes_approved_by = None, ""
                self._audit(db, actor.id, "wireguard.server.connection", server_id, {"host": host, "port": port, "fingerprint": host_fp})
                db.commit()
                if old:
                    self.secrets.delete(old)
        return {"status": "CONNECTED", "identity": identity, "routeros_version": version, "writes_done": False, "credential_saved": bool(server_id)}

    # -- RouterOS API-SSL management (no SSH)

    def _api_config(self, ref):
        if not ref:
            raise ValueError("api_credential_missing")
        if self.credential_key is None:
            raise ValueError("credential_vault_unavailable")
        return vault.open_json(self.credential_key, self.secrets.get(ref))

    def api_connection(self, actor, *, host, port=routeros_api.DEFAULT_PORT, user, password, tls_mode="pin", cert_fp="", timeout=10,
                       server_id=None, save=False, name=None, endpoint=None, interface_name=None, listen_port=None):
        """Test (and optionally save) a MikroTik that is managed through the RouterOS API over TLS. Owner only; never uses SSH.

        1. `tls_mode="pin"`: without `cert_fp` the router's certificate is only READ and returned for the Owner to review (no credential is sent).
           With the reviewed fingerprint the connection must present exactly that certificate or nothing is sent.
           `tls_mode="verify"`: the certificate must chain to a trusted CA and match the host.
        2. Login, then read-only detection (identity, RouterOS version, whether WireGuard answers). Nothing is configured.
        3. With `save`, the credential is sealed (AES-GCM) into the secret store and the router is registered or updated. A saved
           connection grants no router write: the Owner's per-router approval is still required, and a changed target ends it.
        """
        self._owner(actor)
        from ng.tunnels.ssh import HOST, USER
        if (not HOST.fullmatch(host or "") or not USER.fullmatch(user or "") or type(port) is not int or not 1 <= port <= 65535
                or tls_mode not in {"pin", "verify"} or not isinstance(password, str) or not 1 <= len(password) <= 256
                or type(timeout) not in {int, float} or not 2 <= timeout <= 30):
            raise ValueError("api_target_invalid")
        certificate = None
        pin = ""
        if tls_mode == "pin":
            try:
                certificate = (self.cert_fetcher or routeros_api.fetch_certificate)(host, port, timeout)
            except ValueError as exc:
                return {"status": "ERROR", "error": str(exc), "hint": _API_HINTS.get(str(exc), ""), "writes_done": False}
            if not cert_fp:
                return {"status": "CERT_REVIEW", "certificate": certificate, "writes_done": False}
            try:
                pin = routeros_api.normalize_fingerprint(cert_fp)
            except ValueError:
                raise ValueError("api_target_invalid") from None
            if pin != certificate["fingerprint"]:
                return {"status": "CERT_CHANGED", "certificate": certificate, "writes_done": False}
        config = {"transport": "api", "host": host, "port": port, "user": user, "password": password, "tls_mode": tls_mode,
                  "cert_fp": pin, "timeout": timeout, "retries": 2}
        router = ApiRouter(config, opener=self.api_opener)
        try:
            found = router.probe()
        except ValueError as exc:
            code = str(exc)
            return {"status": "ERROR", "error": code, "hint": _API_HINTS.get(code, ""), "writes_done": False}
        from ng.wireguard.service import _capability
        capability = _capability(found["routeros_version"])
        result = {"status": "CONNECTED", "identity": found["identity"], "routeros_version": found["routeros_version"], "board": found["board"],
                  "capability": capability, "wireguard_available": found["wireguard_available"],
                  "wireguard_interfaces": found["wireguard_interfaces"], "tls_mode": tls_mode,
                  "certificate": certificate, "writes_done": False, "credential_saved": False, "ssh_used": False}
        if capability["wireguard"] is False or not found["wireguard_available"]:
            result["status"] = "CONNECTED_UNSUPPORTED"
        if not save:
            return result
        if result["status"] != "CONNECTED":
            raise ValueError("routeros_unsupported")
        if self.credential_key is None:
            raise ValueError("credential_vault_unavailable")
        label = f"{user}@{host}:{port}"
        sealed = vault.seal_json(self.credential_key, config)
        if server_id:
            with self.sessions() as db:
                row = db.get(WgServer, server_id)
                if row is None:
                    raise ValueError("server_missing")
                previous = None
                if row.transport == "api" and row.ssh_credential_ref:
                    previous = self._api_config(row.ssh_credential_ref)
                same_target = previous is not None and (previous["host"], previous["port"], previous["user"], previous.get("cert_fp", ""), previous.get("tls_mode")) == (host, port, user, pin, tls_mode)
                if db.scalar(select(WgMember.id).where(WgMember.server_id == server_id)) and not same_target:
                    raise ValueError("management_target_change_requires_replacement")
                old = row.ssh_credential_ref
                row.ssh_credential_ref = self.secrets.put(sealed)
                row.transport, row.ssh_target = "api", label
                row.identity, row.routeros_version = found["identity"], found["routeros_version"]
                row.status, row.last_error = "online", ""
                if not same_target:
                    row.write_approved_at, row.write_approved_by, row.write_scope = None, "", ""
                    for m in db.scalars(select(WgMember).where(WgMember.server_id == server_id)).all():
                        m.routes_approved_at, m.routes_approved_by = None, ""
                self._audit(db, actor.id, "wireguard.server.api_connection", server_id, {
                    "host": host, "port": port, "user": user, "tls_mode": tls_mode, "fingerprint": pin, "approval_kept": same_target})
                db.commit()
                if old:
                    self.secrets.delete(old)
            result.update(credential_saved=True, server_id=server_id)
            return result
        if not name or not re.fullmatch(r"[A-Za-z0-9.-]{1,128}", endpoint or "") or not NAME.fullmatch(interface_name or "") \
                or type(listen_port) is not int or not 1 <= listen_port <= 65535:
            raise ValueError("server_fields_invalid")
        self._permit(actor, "wireguard.create")
        ident = uuid.uuid4().hex
        with self.sessions() as db:
            if db.scalar(select(WgServer.id).where(WgServer.name == name)):
                raise ValueError("server_name_taken")
            db.add(WgServer(id=ident, name=name, ssh_target=label, endpoint=endpoint, interface_name=interface_name, listen_port=listen_port,
                            marker="acctplus-wg-if:" + ident, status="online", created_at=utcnow(), transport="api",
                            identity=found["identity"], routeros_version=found["routeros_version"],
                            ssh_credential_ref=self.secrets.put(sealed)))
            self._audit(db, actor.id, "wireguard.server.add", ident, {"name": name, "endpoint": endpoint, "transport": "api"})
            self._audit(db, actor.id, "wireguard.server.api_connection", ident, {
                "host": host, "port": port, "user": user, "tls_mode": tls_mode, "fingerprint": pin, "approval_kept": False})
            db.commit()
        result.update(credential_saved=True, server_id=ident)
        return result

    def api_prerequisites(self, actor, source_address: str = "") -> dict:
        """What the Owner sets up ONCE on the router before API-SSL can work. AccountingPlus never does this for them."""
        self._permit(actor, "wireguard.read")
        source = source_address.strip() if re.fullmatch(r"[0-9a-fA-F:.]{2,45}(?:/\d{1,3})?", source_address.strip()) else "<ACCOUNTINGPLUS-SERVER-ADDRESS>/32"
        return {"steps": _prerequisite_steps(source), "ssh_required": False, "plaintext_api": "not supported"}


_API_HINTS = {
    "api_port_closed": "The router refused the connection: api-ssl is not enabled or its address list/firewall blocks this server.",
    "router_unreachable": "No answer from the router: check the address, the port and the firewall rule that admits this server.",
    "tls_handshake_failed": "TLS failed: api-ssl has no certificate assigned (RouterOS then offers an unverifiable anonymous cipher) or TLS 1.2 is unavailable.",
    "tls_certificate_untrusted": "The certificate is not trusted: pin its fingerprint instead, or assign a certificate that chains to a trusted CA and names this host.",
    "tls_pin_mismatch": "The router presented a different certificate than the one you approved. Nothing was sent.",
    "api_login_failed": "The router rejected the user name or password (or the user is not allowed from this address).",
    "router_command_failed": "The router refused a read-only command: the user's group needs the api and read policies.",
}


def _prerequisite_steps(source: str) -> list[dict]:
    return [
        {"id": "certificate", "title": "Give api-ssl a certificate",
         "why": "Without one RouterOS offers an anonymous cipher that cannot be verified. A self-signed certificate is fine: AccountingPlus pins its fingerprint.",
         "commands": ["/certificate add name=acctplus-api common-name=<router-address> days-valid=1825 key-usage=digital-signature,key-encipherment,tls-server",
                      "/certificate sign acctplus-api"]},
        {"id": "service", "title": "Enable api-ssl only for the AccountingPlus server",
         "why": "The service listens only to the address you list; the plaintext api service stays disabled.",
         "commands": ["/ip service set api-ssl certificate=acctplus-api port=8729 address=" + source + " disabled=no", "/ip service set api disabled=yes"]},
        {"id": "firewall", "title": "Admit the API port from that address only (if you filter input)",
         "why": "Use your existing input chain; add this rule before the final drop. This is a suggestion; AccountingPlus never changes your firewall.",
         "commands": ["/ip firewall filter add chain=input protocol=tcp dst-port=8729 src-address=" + source + " action=accept comment=acctplus-api place-before=0"]},
        {"id": "user", "title": "Create a dedicated least-privilege user",
         "why": "The WireGuard manager reads and edits WireGuard and its own addresses and routes. It does not need ssh, ftp, winbox, reboot, policy, password, sensitive or test.",
         "commands": ["/user group add name=acctplus-wg policy=api,read,write,!local,!telnet,!ssh,!ftp,!reboot,!policy,!test,!winbox,!password,!web,!sniff,!sensitive,!romon",
                      "/user add name=acctplus-api group=acctplus-wg password=<long-random-password> address=" + source]},
        {"id": "ssh", "title": "SSH can stay disabled", "why": "AccountingPlus does not use SSH to manage this router.", "commands": []},
    ]
