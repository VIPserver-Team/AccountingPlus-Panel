"""Desired WireGuard state, owned reconciliation, and client configuration."""

import ipaddress
import json
import re
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select, update

from ng.business.services import effective_protocols, backend_allowed
from ng.domain.admission import evaluate_customer
from ng.domain import concurrency, shared_usage
from ng.domain.rbac import Denied, owner_like
from ng.models import AuditEvent, Customer, Group, Reseller, WgGroup, WgMember, WgPeer, WgPlacement, WgServer
from ng.timeutil import aware, utcnow
from ng.wireguard.keys import generate_keypair, public_from_private
from ng.wireguard.management import WireGuardManagement
from ng.wireguard.prepare import WireGuardPrepare
from ng.wireguard.legacy.pool_capacity import parse_pool
from ng.wireguard.legacy.resources import allocate_resources
from ng.wireguard.router import NAME, SshRouter, interface_script, parse_handshake, peer_script


class WireGuardService(WireGuardPrepare, WireGuardManagement):
    def __init__(self, sessions, secrets, directory, keygen=None, router_for=None, credential_key=None):
        self.sessions = sessions
        self.secrets = secrets
        self.directory = directory
        self.keygen = keygen or generate_keypair
        self.router_for = router_for or self._authenticated_router
        self.scanner = None
        self.runner_factory = None
        self.credential_key = credential_key        # 32 bytes; wraps RouterOS API credentials before they reach the secret store
        self.api_opener = None                       # tests: a replacement for the TLS API session opener
        self.cert_fetcher = None                     # tests: a replacement for reading the router's certificate

    def list_servers(self, actor) -> list[dict]:
        self._permit(actor, "wireguard.read")
        with self.sessions() as db:
            return [self.server_view(db, row) for row in db.scalars(select(WgServer).order_by(WgServer.name)).all()]

    def list_groups(self, actor) -> list[dict]:
        self._permit(actor, "wireguard.read")
        with self.sessions() as db:
            groups = db.scalars(select(WgGroup).order_by(WgGroup.name)).all()
            return [self._group_view(db, row) for row in groups]

    def list_peers(self, actor) -> list[dict]:
        self._permit(actor, "wireguard.read")
        with self.sessions() as db:
            peers = db.scalars(select(WgPeer).order_by(WgPeer.name)).all()
            groups = {g.id: g.name for g in db.scalars(select(WgGroup)).all()}
            names = {c.id: c.username for c in db.scalars(select(Customer).where(Customer.id.in_([p.customer_id for p in peers if p.customer_id]))).all()} if peers else {}
            out = []
            for row in peers:
                view = _peer(row, self._placements(db, row.id))
                view["username"] = names.get(row.customer_id) or row.name
                view["group_name"] = groups.get(row.group_id, "")
                view["status"] = ("expired" if _past(row.expires_at) else "disabled" if not row.enabled else
                                  "enabled" if self._want_enabled(db, row) else "suspended")
                out.append(view)
            return out

    def add_server(self, actor, name: str, ssh_target: str, endpoint: str, interface_name: str, listen_port: int) -> dict:
        self._permit(actor, "wireguard.create")
        if not 1 <= listen_port <= 65535:
            raise ValueError("listen_port_invalid")
        SshRouter(ssh_target)
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,128}", endpoint) or not NAME.fullmatch(interface_name):
            raise ValueError("server_fields_invalid")
        ident = uuid.uuid4().hex
        row = WgServer(
            id=ident, name=name, ssh_target=ssh_target, endpoint=endpoint, interface_name=interface_name,
            listen_port=listen_port, marker="acctplus-wg-if:" + ident, status="unknown", created_at=utcnow(), transport="ssh",
        )
        with self.sessions() as db:
            db.add(row)
            self._audit(db, actor.id, "wireguard.server.add", ident, {"name": name, "endpoint": endpoint})
            db.commit()
            db.refresh(row)
            db.expunge(row)
        self._probe(row)
        with self.sessions() as db:
            saved = db.get(WgServer, ident)
            db.expunge(saved)
        return _server(saved)

    def add_group(self, actor, name: str, subnet: str | None, listen_port: int, server_ids: list[str],
                  endpoint_domain: str = "", dns=None, allowed_ips=None) -> dict:
        self._permit(actor, "wireguard.create")
        self._validate_port(listen_port)
        endpoint_domain, dns, allowed_ips = self._delivery_settings(endpoint_domain, dns, allowed_ips)
        ref = None
        try:
            with self.sessions() as db:
                self._allocation_lock(db)
                used = list(db.scalars(select(WgGroup.subnet)).all())
                subnet = subnet or allocate_resources(occupied_networks=used)["pool"]
                network = parse_pool(subnet)
                if network.prefixlen != 18 or not network.subnet_of(ipaddress.ip_network("10.200.0.0/16")):
                    raise ValueError("group_pool_must_be_10_200_slash18")
                if any(network.overlaps(ipaddress.ip_network(other)) for other in used):
                    raise ValueError("overlapping_group_pools")
                for sid in set(server_ids):
                    self._available_node(db, sid)
                private, public = self.keygen()
                if public_from_private(private) != public or db.scalar(select(WgGroup.id).where(WgGroup.public_key == public)):
                    raise ValueError("group_identity_conflict")
                ident = uuid.uuid4().hex
                ref = self.secrets.put(private.encode())
                row = WgGroup(id=ident, name=name, subnet=str(network), listen_port=listen_port,
                              public_key=public, private_ref=ref, endpoint_domain=endpoint_domain,
                              dns_json=json.dumps(dns), allowed_ips_json=json.dumps(allowed_ips),
                              address_mode="routed_hosts", created_at=utcnow())
                db.add(row)
                db.flush()
                for sid in set(server_ids):
                    db.add(WgMember(id=uuid.uuid4().hex, group_id=ident, server_id=sid))
                self._audit(db, actor.id, "wireguard.group.add", ident, {"name": name, "servers": len(set(server_ids)), "pool": str(network)})
                db.commit()
                return self._group_view(db, row)
        except Exception:
            if ref:
                self.secrets.delete(ref)
            raise

    def add_peer(self, actor, group_id: str, name: str, customer_id: str | None, expires_at: datetime | None, sync: bool = True, *, scoped_router_id=None) -> dict:
        self._permit(actor, "wireguard.peers")
        ref = None
        try:
            with self.sessions() as db:
                self._allocation_lock(db)
                if customer_id is not None:
                    customer = db.get(Customer, customer_id)
                    if customer is None:
                        raise ValueError("customer_missing")
                    if customer.status == "deleting":
                        raise ValueError("customer_deleting")         # its deletion has started: nothing new is provisioned
                    self.directory.visible_customer(actor, customer.id)
                    accounting = db.get(Group, customer.group_id)
                    if accounting is None or "wireguard" not in effective_protocols(db, customer, accounting) or not backend_allowed(accounting, "wireguard", group_id):
                        raise ValueError("protocol_excluded")
                    existing = db.scalar(select(WgPeer).where(WgPeer.group_id == group_id, WgPeer.customer_id == customer_id))
                    if existing is not None:
                        if scoped_router_id is not None and existing.scoped_router_id != scoped_router_id:
                            raise ValueError("execution_scope_invalid_target")
                        return _peer(existing, self._placements(db, existing.id))
                group = db.get(WgGroup, group_id)
                if group is None:
                    raise ValueError("group_missing")
                member_ids = self._member_ids(db, group.id)
                if scoped_router_id is not None:
                    router = db.get(WgServer, scoped_router_id)
                    if scoped_router_id not in member_ids or not router or router.transport != "api" or router.status == "disabled":
                        raise ValueError("execution_scope_invalid_target")
                    member_ids = [scoped_router_id]
                    sync = False
                private, public = self.keygen()
                address = self._allocate(db, group)
                ref = self.secrets.put(private.encode())
                ident = uuid.uuid4().hex
                row = WgPeer(id=ident, name=name, group_id=group.id, customer_id=customer_id, public_key=public,
                             private_ref=ref, tunnel_address=address, enabled=1, expires_at=expires_at,
                             marker="acctplus-wg:" + ident, created_at=utcnow(), scoped_router_id=scoped_router_id)
                db.add(row)
                db.flush()
                for sid in member_ids:
                    db.add(WgPlacement(id=uuid.uuid4().hex, peer_id=ident, server_id=sid, actual_state="pending"))
                self._audit(db, actor.id, "wireguard.peer.add", ident, {"name": name, "address": address})
                db.commit()
        except Exception:
            if ref:
                self.secrets.delete(ref)
            raise
        report = self.sync_group(actor, group_id) if sync else {"ok": True, "deferred": True}      # a bulk caller syncs the group once for all of its new peers
        view = self._one_peer(ident)                          # after the sync, so the placements say what the routers now hold
        view["sync"] = report
        return view

    def set_peer(self, actor, peer_id: str, enabled: bool | None, expires_at: datetime | None, clear_expiry: bool) -> dict:
        self._permit(actor, "wireguard.peers")
        with self.sessions() as db:
            row = db.get(WgPeer, peer_id)
            if row is None:
                raise ValueError("peer_missing")
            if enabled is not None:
                row.enabled = 1 if enabled else 0
            if clear_expiry:
                row.expires_at = None
            elif expires_at is not None:
                row.expires_at = expires_at
            group_id = row.group_id
            scoped = row.scoped_router_id is not None
            self._audit(db, actor.id, "wireguard.peer.update", peer_id, {"enabled": bool(row.enabled)})
            db.commit()
        report = {"ok": True, "deferred": True} if scoped else self.sync_group(actor, group_id)
        view = self._one_peer(peer_id)
        view["sync"] = report
        return view

    def remove_peer(self, actor, peer_id: str) -> dict:
        self._permit(actor, "wireguard.peers")
        with self.sessions() as db:
            row = db.get(WgPeer, peer_id)
            if row is None:
                raise ValueError("peer_missing")
            marker, group_id, private_ref, tunnel_address = row.marker, row.group_id, row.private_ref, row.tunnel_address
            server_ids = list(db.scalars(select(WgPlacement.server_id).where(WgPlacement.peer_id == peer_id)).all())
        for server_id in server_ids:
            server, _group, _private = self._server_bundle(server_id, group_id)
            if server.write_approved_at is None:
                with self.sessions() as db:
                    state = db.scalars(select(WgPlacement.actual_state).where(
                        WgPlacement.peer_id == peer_id, WgPlacement.server_id == server_id)).first()
                if state == "pending":
                    continue                                    # it was never written there
                self._placement_error(peer_id, server_id, "write_not_approved")
                raise ValueError("write_not_approved")
            try:
                router = self.router_for(server)
                # Preflight refuses marker ambiguity or a marker moved to another interface.
                before = router.read()
                matches = [r for r in before.get("peers", []) if r.get("comment") == marker]
                if len(matches) > 1 or any(r.get("interface") != server.interface_name for r in matches):
                    raise ValueError("peer_ownership_conflict")
                with self.sessions() as db:
                    group = db.get(WgGroup, group_id)
                    member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == server_id))
                    host_routes = group.address_mode == "routed_hosts"
                    if host_routes and (member is None or member.routes_approved_at is None):
                        raise ValueError("routing_not_approved")
                route_rows = [r for r in before.get("routes", []) if r.get("comment") == marker]
                if any(r.get("gateway") != server.interface_name or r.get("dst-address") != tunnel_address + "/32" for r in route_rows) or len(route_rows) > 1:
                    raise ValueError("route_ownership_conflict")
                router.remove_peer(marker)
                if host_routes:
                    router.remove_route(marker)
                after = router.read()
                if any(r.get("comment") == marker for r in after.get("peers", []) + after.get("routes", [])):
                    raise ValueError("removal_readback_failed")
            except ValueError as exc:
                self._placement_error(peer_id, server_id, str(exc))
                raise
        with self.sessions() as db:
            db.execute(delete(WgPlacement).where(WgPlacement.peer_id == peer_id))
            row = db.get(WgPeer, peer_id)
            db.delete(row)
            self.secrets.delete(private_ref)
            self._audit(db, actor.id, "wireguard.peer.remove", peer_id, {})
            db.commit()
        return {"ok": True}

    def sync_group(self, actor, group_id: str, dry_run: bool = False) -> dict:
        if dry_run:
            return self.preview_group(actor, group_id)
        self._permit(actor, "wireguard.sync")
        with self.sessions() as db:
            group = db.get(WgGroup, group_id)
            if group is None:
                raise ValueError("group_missing")
            server_ids = self._member_ids(db, group.id)
            peers = db.scalars(select(WgPeer).where(WgPeer.group_id == group.id, WgPeer.scoped_router_id.is_(None))).all()
            private = self.secrets.get(group.private_ref).decode()
            group_view = {"subnet": group.subnet, "listen_port": group.listen_port, "public_key": group.public_key, "address_mode": group.address_mode, "enabled": bool(group.enabled), "id": group.id}
            plans = []
            for peer in peers:
                plans.append({
                    "id": peer.id, "public_key": peer.public_key, "tunnel_address": peer.tunnel_address,
                    "marker": peer.marker, "enabled": self._want_enabled(db, peer),
                })
        results = []
        for server_id in server_ids:
            with self.sessions() as db:
                server = db.get(WgServer, server_id)
                server_view = {"id": server.id, "interface_name": server.interface_name, "marker": server.marker,
                               "ssh_target": server.ssh_target, "status": server.status, "name": server.name,
                               "approved": server.write_approved_at is not None}
            if server_view["status"] == "disabled":
                results.append({"id": server_view["id"], "ok": False, "error": "server_disabled"})
                continue
            with self.sessions() as db:
                member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == server_id))
                server_view["routes_approved"] = member.routes_approved_at is not None
            results.append(self._sync_server(group_view, private, server_view, plans))
        return {"servers": results}

    def switch_customer(self, actor, customer_id: str) -> bool:
        """Switch ONE customer's existing peers on or off, on every group router, to what they should be now: one owned-peer lookup and at most one write per router, where a group sync
        rewrites every peer of the group. True when every router answered; a peer that is missing or not as recorded is left to the group sync (False)."""
        self._permit(actor, "wireguard.sync")
        with self.sessions() as db:
            peers = [(p.id, p.group_id, {"public_key": p.public_key, "allowed_address": p.tunnel_address + "/32", "marker": p.marker}, self._want_enabled(db, p))
                     for p in db.scalars(select(WgPeer).where(WgPeer.customer_id == customer_id, WgPeer.scoped_router_id.is_(None))).all()]
            servers = {group: [{"id": s.id, "interface_name": s.interface_name, "marker": s.marker, "ssh_target": s.ssh_target, "name": s.name} for s in db.scalars(
                select(WgServer).where(WgServer.id.in_(self._member_ids(db, group)), WgServer.status != "disabled", WgServer.write_approved_at.is_not(None))).all()] for group in {p[1] for p in peers}}
        done = True
        for peer_id, group, spec, enabled in peers:
            for server in servers[group]:
                try:
                    router = self.router_for(type("Target", (), server)())
                    if not hasattr(router, "set_peer_enabled"):
                        return False
                    router.set_peer_enabled({**spec, "interface": server["interface_name"]}, enabled)
                except ValueError:
                    done = False
                    continue
                with self.sessions() as db:
                    db.execute(update(WgPlacement).where(WgPlacement.peer_id == peer_id, WgPlacement.server_id == server["id"]).values(actual_state="enabled" if enabled else "disabled"))
                    db.commit()
        return done

    def readback(self, actor, server_id: str, state: dict) -> dict:
        self._permit(actor, "wireguard.sync")
        with self.sessions() as db:
            server = db.get(WgServer, server_id)
            if server is None:
                raise ValueError("server_missing")
            report = self._apply_observation(db, server, state)
            if state.get("identity"):
                server.identity = str(state["identity"])[:120]
            if state.get("routeros_version"):
                server.routeros_version = str(state["routeros_version"])[:40]
            server.status = "online"
            server.last_error = ""
            self._audit(db, actor.id, "wireguard.readback", server_id, {"drift": report["drift"]})
            db.commit()
            self._merge_usage(db)
        return report

    def commands(self, actor, server_id: str) -> dict:
        self._permit(actor, "wireguard.sync")
        self._owner(actor)  # Contains the group private key; inventory permissions cannot export it.
        with self.sessions() as db:
            server = db.get(WgServer, server_id)
            if server is None:
                raise ValueError("server_missing")
            memberships = db.scalars(select(WgMember).where(WgMember.server_id == server.id)).all()
            parts = []
            for membership in memberships:
                group = db.get(WgGroup, membership.group_id)
                private = self.secrets.get(group.private_ref).decode()
                network = ipaddress.ip_network(group.subnet, strict=False)
                gateway = self._gateway(group)
                parts.append(interface_script({
                    "name": server.interface_name, "listen_port": group.listen_port, "marker": server.marker,
                    "public_key": group.public_key, "private_key": private, "address": gateway,
                }))
                for peer in db.scalars(select(WgPeer).where(WgPeer.group_id == group.id, WgPeer.scoped_router_id.is_(None))).all():
                    parts.append(peer_script({
                        "interface": server.interface_name, "public_key": peer.public_key,
                        "allowed_address": peer.tunnel_address + "/32", "marker": peer.marker,
                        "disabled": not self._want_enabled(db, peer),
                    }))
        return {"script": "\n".join(parts)}

    def config(self, actor, peer_id: str) -> dict:
        self._permit(actor, "wireguard.read")
        self._owner(actor)
        return self.config_for(peer_id)

    def config_for(self, peer_id: str, *, include_qr: bool = True) -> dict:
        """Legacy group-level delivery when a domain is set; old node profiles remain compatible."""
        with self.sessions() as db:
            peer = db.get(WgPeer, peer_id)
            group = db.get(WgGroup, peer.group_id) if peer else None
            if peer is None or group is None:
                raise ValueError("peer_missing")
            if not self._want_enabled(db, peer):
                raise ValueError("config_not_ready")
            private = self.secrets.get(peer.private_ref).decode()
            if public_from_private(private) != peer.public_key:
                raise ValueError("credential_identity_mismatch")
            nodes = []
            for sid in self._member_ids(db, group.id):
                server = db.get(WgServer, sid)
                place = db.scalar(select(WgPlacement).where(WgPlacement.peer_id == peer.id, WgPlacement.server_id == sid))
                state = place.actual_state if place and not place.drift and not place.last_error else "pending"
                if group.address_mode == "routed_hosts" and server.status != "ready":
                    state = "pending"
                nodes.append({"server_id": sid, "name": server.name, "endpoint": f"{server.endpoint}:{group.listen_port}", "state": state})
            if group.address_mode == "routed_hosts" and not group.endpoint_domain:
                raise ValueError("group_endpoint_required")
            targets = nodes
            if group.endpoint_domain:
                targets = [{"server_id": group.id, "name": group.name, "endpoint": f"{group.endpoint_domain}:{group.listen_port}",
                            "state": "enabled" if any(n["state"] == "enabled" for n in nodes) else "pending"}]
            profiles = []
            for target in sorted(targets, key=lambda n: n["name"]):
                lines = ["[Interface]", f"PrivateKey = {private}", f"Address = {peer.tunnel_address}/32"]
                dns = json.loads(group.dns_json)
                if dns:
                    lines.append("DNS = " + ", ".join(dns))
                lines += ["", "[Peer]", f"PublicKey = {group.public_key}", f"Endpoint = {target['endpoint']}",
                          "AllowedIPs = " + ", ".join(json.loads(group.allowed_ips_json)), "PersistentKeepalive = 25", ""]
                conf = "\n".join(lines)
                profiles.append({**target, "config": conf, "qr_png_base64": _qr(conf) if include_qr else None})
        first = next((p for p in profiles if p["state"] == "enabled"), None)
        return {"config": first["config"] if first else "", "qr_png_base64": first["qr_png_base64"] if first else None,
                "servers": len(nodes), "profiles": profiles, "shared_endpoint": bool(group.endpoint_domain),
                "automatic_failover": False}

    def telegram_managed_candidates(self, actor) -> list[dict]:
        self._owner(actor)
        from ng.telegram.vpn_profiles import import_wireguard, validate_wireguard
        items = []
        for peer in self.list_peers(actor):
            if peer["status"] != "enabled":
                continue
            try:
                bundle = self.config_for(peer["id"], include_qr=False)
                targets = []
                for target in bundle["profiles"]:
                    if target["state"] != "enabled":
                        continue
                    validate_wireguard(import_wireguard(target["config"]))
                    targets.append({"id": target["server_id"], "name": target["name"]})
            except (KeyError, OSError, ValueError):
                continue
            if targets:
                items.append({"peer_id": peer["id"], **{field: peer[field] for field in
                    ("name", "username", "group_name", "tunnel_address")}, "targets": targets})
        return items

    def _sync_server(self, group, private: str, server, plans) -> dict:
        if not server.get("approved"):
            return {"server_id": server["id"], "ok": False, "error": "write_not_approved"}      # no contact with the router at all
        if public_from_private(private) != group["public_key"]:
            return {"server_id": server["id"], "ok": False, "error": "group_identity_mismatch"}
        router = self.router_for(type("Target", (), server)())
        try:
            cap = _capability(router.identity()[1])
        except ValueError as exc:
            self._server_error(server["id"], str(exc))
            return {"server_id": server["id"], "ok": False, "error": str(exc)}
        if cap["wireguard"] is not True:
            return {"server_id": server["id"], "ok": False, "error": "routeros_unsupported"}
        network = ipaddress.ip_network(group["subnet"], strict=False)
        gateway = self._gateway(group)
        try:
            # The preview and the apply use the same collision checks. No write happens on a blocker.
            target = dict(server, routes_approved=server.get("routes_approved", False))
            before = self._plan_server({**group, "gateway": gateway},
                {p["marker"]: {"public_key": p["public_key"], "address": p["tunnel_address"] + "/32", "enabled": p["enabled"]} for p in plans}, target)
            if not before.get("ok") or before.get("blockers"):
                error = (before.get("blockers") or [before.get("error", "preflight_failed")])[0]
                # Keep the existing public error code for an unowned name.
                if error == "interface_name_taken":
                    error = "interface_unowned"
                raise ValueError(error)
            # Persist uncertainty BEFORE the first router mutation. Failed readback must never free an IP.
            with self.sessions() as db:
                db.execute(update(WgPlacement).where(WgPlacement.server_id == server["id"],
                    WgPlacement.peer_id.in_([p["id"] for p in plans])).values(actual_state="provisioning", last_error="readback_pending"))
                db.commit()
            router.ensure_interface({
                "name": server["interface_name"], "listen_port": group["listen_port"], "marker": server["marker"],
                "public_key": group["public_key"], "private_key": private, "address": gateway,
            })
            labels = self._labels([p["marker"] for p in plans]) if cap.get("peer_name") else {}
            for peer in plans:
                if group.get("address_mode") == "routed_hosts":
                    router.ensure_route({"marker": peer["marker"], "address": peer["tunnel_address"] + "/32", "interface": server["interface_name"]})
                router.ensure_peer({
                    "interface": server["interface_name"], "public_key": peer["public_key"],
                    "allowed_address": peer["tunnel_address"] + "/32", "marker": peer["marker"],
                    "disabled": not peer["enabled"], "label": labels.get(peer["marker"], ""),
                })
            state = router.read()
        except ValueError as exc:
            self._server_error(server["id"], str(exc))
            return {"server_id": server["id"], "ok": False, "error": str(exc)}
        with self.sessions() as db:
            current = db.get(WgServer, server["id"])
            current.last_error = ""
            report = self._apply_observation(db, current, state)
            issues = self._resource_drift(group, server, state)
            report["resource_drift"] = issues
            report["drift"] += len(issues)
            report["peer_labels"] = "username" if cap.get("peer_name") else "unsupported_routeros"          # below RouterOS 7.15 a peer has no name field
            current.status = "ready" if report["drift"] == 0 else "needs_sync"
            db.commit()
            self._merge_usage(db)
        return {"server_id": server["id"], "ok": report["drift"] == 0, **report}

    def _apply_observation(self, db, server, state: dict, peer_ids=None) -> dict:
        named = bool(_capability(server.routeros_version or "").get("peer_name"))
        owned = {}
        for row in state.get("peers", []):
            marker = row.get("comment", "")
            if marker.startswith("acctplus-wg:") and row.get("interface") == server.interface_name:
                owned.setdefault(marker, []).append(row)
        drift = 0
        query = select(WgPeer).where(WgPeer.group_id.in_(
            select(WgMember.group_id).where(WgMember.server_id == server.id)))
        if peer_ids is not None:
            query = query.where(WgPeer.id.in_(peer_ids))
        peers = db.scalars(query).all()
        labels = {peer.id: self.peer_label(db, peer) for peer in peers} if named else {}        # read before any placement changes in this session
        for peer in peers:
            matches = owned.get(peer.marker, [])
            placement = db.scalars(select(WgPlacement).where(
                WgPlacement.peer_id == peer.id, WgPlacement.server_id == server.id)).first()
            if placement is None:
                continue
            member = db.scalar(select(WgMember).where(WgMember.group_id == peer.group_id, WgMember.server_id == server.id))
            want = self._want_enabled(db, peer) and bool(member and member.active)
            observed_at = utcnow()
            if not matches:
                placement.actual_state = "missing"
                placement.presence_reset_at = observed_at
                placement.handshake_seconds = None
                placement.drift = "missing_on_router" if member and member.active else ""
            elif len(matches) > 1:
                placement.actual_state = "duplicate"
                placement.drift = "duplicate"
            else:
                actual = matches[0]
                disabled = actual.get("disabled") in {"true", "yes"}
                placement.actual_state = "disabled" if disabled else "enabled"
                problems = []
                if actual.get("interface") != server.interface_name:
                    problems.append("interface")
                if actual.get("public-key") != peer.public_key:
                    problems.append("public_key")
                if actual.get("allowed-address") != peer.tunnel_address + "/32":
                    problems.append("address")
                if disabled == want:
                    problems.append("enabled")
                if named and actual.get("name", "") != labels.get(peer.id, ""):
                    problems.append("label")
                placement.drift = ",".join(problems)
                handshake = parse_handshake(str(actual.get("last-handshake", "")))
                if disabled:
                    placement.presence_reset_at = observed_at
                reset_at = aware(placement.presence_reset_at)
                if disabled or (handshake is not None and reset_at and observed_at - timedelta(seconds=handshake) <= reset_at):
                    handshake = None
                placement.handshake_seconds = handshake
                placement.rx_bytes = int(actual.get("rx") or 0)
                placement.tx_bytes = int(actual.get("tx") or 0)
                if peer.customer_id:                                   # the peer's traffic is part of the customer's shared usage: merged after this observation is committed (`_merge_usage`)
                    db.info.setdefault("wg_usage", []).append((placement.id, peer.customer_id, placement.rx_bytes, placement.tx_bytes))
            if placement.drift:
                drift += 1
            placement.last_error = ""
            placement.observed_at = observed_at
        return {"drift": drift, "owned_peers": len(owned)}

    @staticmethod
    def _merge_usage(db) -> None:
        """Merge the readings an observation collected into the customers' shared usage. It runs after the observation's own changes are committed, so the merge (a compare-and-set on each peer's
        baseline) never flushes half of them, and a reading that was already merged by another observer is not added twice."""
        readings = db.info.pop("wg_usage", [])
        for placement_id, customer_id, rx, tx in readings:
            placement = db.get(WgPlacement, placement_id)
            if placement is not None:
                shared_usage.merge_placement(db, placement, customer_id, rx, tx)
        if readings:
            db.commit()

    @staticmethod
    def peer_label(db, peer) -> str:
        """What the router shows for this peer: exactly the AccountingPlus customer's username (a peer without a customer: its own name)."""
        customer = db.get(Customer, peer.customer_id) if peer.customer_id else None
        return customer.username if customer is not None else peer.name

    def _labels(self, markers) -> dict:
        with self.sessions() as db:
            rows = db.scalars(select(WgPeer).where(WgPeer.marker.in_(list(markers)))).all() if markers else []
            return {peer.marker: self.peer_label(db, peer) for peer in rows}

    def _want_enabled(self, db, peer) -> bool:
        return self._want_why(db, peer)[0]

    def _want_why(self, db, peer, *, preview_scope=None) -> tuple[bool, str]:
        """Whether the peer should be enabled on the routers, and the first reason it should not be ("" while wanted on). The enforcement preview uses this same function."""
        backend_group = db.get(WgGroup, peer.group_id)
        if not peer.enabled:
            return False, "peer_off"
        if backend_group is None or not backend_group.enabled:
            return False, "wireguard_group_off"
        if peer.policy_state == "excluded":
            return False, "policy_excluded"
        if _past(peer.expires_at):
            return False, "peer_expired"
        if peer.customer_id is None:
            return True, ""
        customer = db.get(Customer, peer.customer_id)
        if customer is None:
            return False, "customer_missing"
        if customer.status != "active":
            return False, "disabled"
        if not _reseller_active(db, customer.reseller_id):
            return False, "reseller_disabled"
        group = db.get(Group, customer.group_id)
        if group is None or "wireguard" not in effective_protocols(db, customer, group):
            return False, "protocol_not_offered"
        from ng.domain.exclusive import switched_off
        if switched_off(db, customer.id, "wireguard"):
            return False, "connected_through_another_type"
        if not backend_allowed(group, "wireguard", peer.group_id):
            return False, "server_not_allowed"
        decision = evaluate_customer(
            db, customer, group, utcnow(), check_usage_unverified=False,
            check_online_cap=False, check_protocol=False)
        if not decision.allowed:
            return False, decision.deny_reason or "denied"
        if concurrency.capacity_denies(db, customer.id, decision.session_cap, utcnow(), "wireguard", peer.id,
                                       preview_scope=preview_scope):
            return False, "multi_login_capacity"
        return True, ""

    def _allocate(self, db, group) -> str:
        network = ipaddress.ip_network(group.subnet, strict=False)
        used = {ipaddress.ip_address(row) for row in db.scalars(
            select(WgPeer.tunnel_address).where(WgPeer.group_id == group.id)).all()}
        hosts = list(network.hosts())
        for host in hosts[1:]:
            if host not in used:
                return str(host)
        raise ValueError("subnet_full")

    def observe(self, actor, server_id: str) -> dict:
        self._permit(actor, "wireguard.read")
        with self.sessions() as db:
            server = db.get(WgServer, server_id)
            if server is None:
                raise ValueError("server_missing")
            db.expunge(server)
        state = self.router_for(server).read()
        with self.sessions() as db:
            current = db.get(WgServer, server.id)
            report = self._apply_observation(db, current, state)
            issues = []
            for gid in db.scalars(select(WgMember.group_id).where(WgMember.server_id == server_id, WgMember.active == 1)).all():
                group = db.get(WgGroup, gid)
                issues.extend(self._resource_drift({"id": gid, "subnet": group.subnet, "listen_port": group.listen_port,
                    "public_key": group.public_key, "address_mode": group.address_mode},
                    {"interface_name": current.interface_name, "marker": current.marker}, state))
            report["resource_drift"] = issues
            report["drift"] += len(issues)
            current.status = "ready" if report["drift"] == 0 else "needs_sync"
            current.last_error = ""
            db.commit()
            self._merge_usage(db)
        return report

    def scoped_run(self, actor, server_id: str, peer_ids: list[str], *, reconcile: bool, require_owned_peer: bool = False) -> dict:
        """Observe only selected placements, or converge their peer and host route on one router."""
        self._permit(actor, "wireguard.sync" if reconcile else "wireguard.read")
        if not peer_ids:
            raise ValueError("execution_scope_required")
        with self.sessions() as db:
            server = db.get(WgServer, server_id, with_for_update=True)
            if server is None or server.transport != "api" or server.status == "disabled":
                raise ValueError("execution_scope_invalid_target")
            records = db.execute(select(WgPeer, WgGroup, WgMember).join(
                WgGroup, WgPeer.group_id == WgGroup.id).join(WgMember, WgMember.group_id == WgGroup.id)
                .join(WgPlacement, (WgPlacement.peer_id == WgPeer.id) & (WgPlacement.server_id == WgMember.server_id))
                .where(WgPeer.id.in_(peer_ids), WgMember.server_id == server_id, WgMember.active == 1)).all()
            if ({peer.id for peer, _, _ in records} != set(peer_ids)
                    or any(peer.scoped_router_id not in (None, server_id) for peer, _, _ in records)):
                raise ValueError("execution_scope_unbound")
            router = self.router_for(server)
            state = router.read()
            if require_owned_peer:
                for peer, group, _ in records:
                    self._scoped_peer_plan(db, server, peer, group, state)
                    if not any(row.get("comment") == peer.marker for row in state["peers"]):
                        raise ValueError("scoped_peer_ownership_mismatch")
            if reconcile:
                if not server.write_approved_at or any(not member.routes_approved_at for _, _, member in records):
                    raise ValueError("write_not_approved")
                if len({peer.tunnel_address for peer, _, _ in records}) != len(records):
                    raise ValueError("scoped_peer_collision")
                actions = [self._scoped_peer_plan(db, server, peer, group, state) for peer, group, _ in records]
                for peer_change, route_change in actions:
                    if route_change:
                        router.ensure_route(route_change)
                    if peer_change:
                        router.ensure_peer(peer_change)
                if any(change or route for change, route in actions):
                    state = router.read()
                remaining = [self._scoped_peer_plan(db, server, peer, group, state) for peer, group, _ in records]
                if any(change or route for change, route in remaining):
                    raise ValueError("wireguard_readback_mismatch")
            report = self._apply_observation(db, server, state, peer_ids)
            db.commit()
            self._merge_usage(db)
        return report

    def enforce_capacity(self, actor, server_id: str, peer_id: str, customer_id: str) -> dict:
        """Reconcile only the enable bit of the selected customer's existing peer."""
        self._permit(actor, "wireguard.sync")
        with self.sessions() as db:
            server = db.get(WgServer, server_id, with_for_update=True)
            peer = db.get(WgPeer, peer_id)
            if (server is None or server.transport != "api" or server.status == "disabled"
                    or server.write_approved_at is None or peer is None or peer.customer_id != customer_id
                    or peer.scoped_router_id != server_id):
                raise ValueError("execution_scope_invalid_target")
            member = db.scalar(select(WgMember).where(WgMember.group_id == peer.group_id, WgMember.server_id == server_id))
            if member is None or not member.active or not member.routes_approved_at:
                raise ValueError("write_not_approved")
            if db.get(Customer, customer_id, with_for_update=True) is None:
                raise ValueError("execution_scope_unbound")
            enabled, reason = self._want_why(db, peer)
            router = self.router_for(server)
            changed = router.set_peer_enabled({"marker": peer.marker, "interface": server.interface_name,
                                               "public_key": peer.public_key, "allowed_address": peer.tunnel_address + "/32"}, enabled)
            if changed:
                self._apply_observation(db, server, router.read(), [peer_id])
                self.directory._audit(db, actor.id, "wireguard.capacity_tick", "customer", customer_id,
                                      {"router_id": server_id, "peer_id": peer_id, "enabled": enabled, "reason": reason})
                db.commit()
                self._merge_usage(db)
            return {"changed": changed, "enabled": enabled, "reason": reason}

    def _scoped_peer_plan(self, db, server, peer, group, state):
        interface = server.interface_name
        owned = [row for row in state["interfaces"] if row.get("name") == interface or row.get("comment") == server.marker]
        if (len(owned) != 1 or owned[0].get("name") != interface or owned[0].get("comment") != server.marker
                or owned[0].get("public-key") != group.public_key or str(owned[0].get("listen-port")) != str(group.listen_port)
                or owned[0].get("disabled") in {"true", "yes"}):
            raise ValueError("scoped_interface_mismatch")
        if not any(row.get("comment") == server.marker and row.get("interface") == interface
                   and row.get("address") == self._gateway(group) and row.get("disabled") not in {"true", "yes"} for row in state["addresses"]):
            raise ValueError("scoped_gateway_mismatch")
        host = ipaddress.IPv4Address(peer.tunnel_address)
        address = f"{host}/32"
        if host not in ipaddress.ip_network(group.subnet):
            raise ValueError("scoped_address_outside_pool")
        label = self.peer_label(db, peer) if _capability(server.routeros_version).get("peer_name") else ""
        matches = [row for row in state["peers"] if row.get("comment") == peer.marker]
        if len(matches) > 1 or any((row.get("interface"), row.get("public-key"), row.get("allowed-address")) !=
                                  (interface, peer.public_key, address) for row in matches):
            raise ValueError("scoped_peer_ownership_mismatch")
        for row in state["peers"]:
            if row.get("comment") == peer.marker:
                continue
            if row.get("public-key") == peer.public_key or (label and row.get("name") == label):
                raise ValueError("scoped_peer_collision")
            if row.get("interface") == interface and any(host in ipaddress.ip_network(cidr.strip(), strict=False)
                    for cidr in row.get("allowed-address", "").split(",") if cidr.strip()):
                raise ValueError("scoped_peer_collision")
        routes = [row for row in state["routes"] if row.get("comment") == peer.marker]
        if len(routes) > 1 or any((row.get("dst-address"), row.get("gateway")) != (address, interface) for row in routes):
            raise ValueError("scoped_route_ownership_mismatch")
        if group.address_mode == "routed_hosts" and any(row.get("dst-address") == address and row.get("comment") != peer.marker
                                                      for row in state["routes"]):
            raise ValueError("scoped_route_collision")
        route_change = None
        if group.address_mode == "routed_hosts" and (not routes or routes[0].get("disabled") in {"true", "yes"}):
            route_change = {"marker": peer.marker, "address": address, "interface": interface}
        disabled = not self._want_enabled(db, peer)
        if matches and (matches[0].get("disabled") in {"true", "yes"}) == disabled and (not label or matches[0].get("name") == label):
            return None, route_change
        return {"marker": peer.marker, "interface": interface, "allowed_address": address, "public_key": peer.public_key,
                "disabled": disabled, "label": label}, route_change

    def check(self, actor, server_id: str) -> dict:
        self._permit(actor, "wireguard.read")
        with self.sessions() as db:
            server = db.get(WgServer, server_id)
            if server is None:
                raise ValueError("server_missing")
            db.expunge(server)
        try:
            identity, version = self.router_for(server).identity()
        except ValueError as exc:
            self._server_error(server.id, str(exc))
            return {"ok": False, "error": str(exc), "identity": "", "routeros_version": ""}
        with self.sessions() as db:
            current = db.get(WgServer, server.id)
            current.identity = identity
            current.routeros_version = version
            if current.status not in ("ready", "needs_sync"):         # reaching the router says nothing about drift: only a sync or an observation does
                current.status = "online"
            current.last_error = ""
            db.commit()
        return {"ok": True, "error": "", "identity": identity, "routeros_version": version}

    def _probe(self, server) -> None:
        try:
            identity, version = self.router_for(server).identity()
        except ValueError as exc:
            self._server_error(server.id, str(exc))
            return
        with self.sessions() as db:
            current = db.get(WgServer, server.id)
            current.identity = identity
            current.routeros_version = version
            current.status = "online"
            current.last_error = ""
            db.commit()

    def _server_bundle(self, server_id, group_id):
        with self.sessions() as db:
            server = db.get(WgServer, server_id)
            group = db.get(WgGroup, group_id)
            private = self.secrets.get(group.private_ref).decode()
            db.expunge(server)
            db.expunge(group)
            return server, group, private

    def _member_ids(self, db, group_id) -> list[str]:
        return list(db.scalars(select(WgMember.server_id).where(WgMember.group_id == group_id, WgMember.active == 1)).all())

    def _placements(self, db, peer_id) -> list[dict]:
        rows = db.scalars(select(WgPlacement).where(WgPlacement.peer_id == peer_id)).all()
        return [_placement(row) for row in rows]

    def _one_peer(self, peer_id) -> dict:
        with self.sessions() as db:
            row = db.get(WgPeer, peer_id)
            placements = self._placements(db, peer_id)
            db.expunge(row)
            return _peer(row, placements)

    def _placement_error(self, peer_id, server_id, error: str) -> None:
        with self.sessions() as db:
            row = db.scalars(select(WgPlacement).where(
                WgPlacement.peer_id == peer_id, WgPlacement.server_id == server_id)).first()
            if row is not None:
                row.last_error = error[:200]
                db.commit()

    def record_error(self, server_id, error: str) -> None:
        self._server_error(server_id, error)

    def _server_error(self, server_id, error: str) -> None:
        with self.sessions() as db:
            row = db.get(WgServer, server_id)
            if row is not None:
                row.status = "unreachable"
                row.last_error = error[:200]
                db.commit()

    # -- one-click preparation, preview, approval and node replacement

    def approve_writes(self, actor, server_id: str, scope: str, confirm_name: str) -> dict:
        """Only the Owner can approve a router for writes, naming exactly what may be written."""
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        scope = (scope or "").strip()
        if not 8 <= len(scope) <= 200:
            raise ValueError("scope_required")
        with self.sessions() as db:
            row = db.get(WgServer, server_id)
            if row is None:
                raise ValueError("server_missing")
            if confirm_name != row.name:
                raise ValueError("confirmation_mismatch")
            row.write_approved_at, row.write_approved_by, row.write_scope = utcnow(), actor.username[:64], scope
            self._audit(db, actor.id, "wireguard.server.approve_writes", server_id, {"name": row.name, "scope": scope})
            db.commit()
            db.refresh(row)
            db.expunge(row)
        return _server(row)

    def revoke_writes(self, actor, server_id: str) -> dict:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        with self.sessions() as db:
            row = db.get(WgServer, server_id)
            if row is None:
                raise ValueError("server_missing")
            row.write_approved_at, row.write_approved_by, row.write_scope = None, "", ""
            self._audit(db, actor.id, "wireguard.server.revoke_writes", server_id, {"name": row.name})
            db.commit()
            db.refresh(row)
            db.expunge(row)
        return _server(row)

    def update_server(self, actor, server_id: str, *, name=None, ssh_target=None, endpoint=None, interface_name=None,
                      listen_port=None) -> dict:
        """Change a router's address or management target. A different management target is a different router: its write approval ends."""
        self._permit(actor, "wireguard.edit")
        if ssh_target is not None:
            with self.sessions() as db:
                current = db.get(WgServer, server_id)
                if current is not None and current.transport == "api":
                    raise ValueError("management_change_uses_api_connection")       # an API-managed router changes only through its API connection
            SshRouter(ssh_target)                                                    # validates the target
        if endpoint is not None and not re.fullmatch(r"[A-Za-z0-9.-]{1,128}", endpoint):
            raise ValueError("endpoint_invalid")
        if interface_name is not None and not NAME.fullmatch(interface_name):
            raise ValueError("interface_invalid")
        if listen_port is not None and not 1 <= int(listen_port) <= 65535:
            raise ValueError("listen_port_invalid")
        with self.sessions() as db:
            row = db.get(WgServer, server_id)
            if row is None:
                raise ValueError("server_missing")
            memberships = db.scalars(select(WgMember).where(WgMember.server_id == server_id)).all()
            if memberships and ssh_target is not None and ssh_target != row.ssh_target:
                raise ValueError("management_target_change_requires_replacement")
            if memberships and listen_port is not None and any(db.get(WgGroup, m.group_id).listen_port != listen_port for m in memberships):
                raise ValueError("group_port_change_requires_migration_plan")
            changed = {}
            for key, value in (("name", name), ("ssh_target", ssh_target), ("endpoint", endpoint),
                               ("interface_name", interface_name), ("listen_port", listen_port)):
                if value is not None and getattr(row, key) != value:
                    changed[key] = value
                    setattr(row, key, value)
            if {"ssh_target", "interface_name", "listen_port"} & set(changed):
                row.status, row.last_error = "unknown", ""
                for placement in db.scalars(select(WgPlacement).where(WgPlacement.server_id == server_id)).all():
                    placement.actual_state, placement.drift = "pending", ""
            if {"ssh_target", "interface_name", "listen_port"} & set(changed):
                row.write_approved_at, row.write_approved_by, row.write_scope = None, "", ""
                for m in db.scalars(select(WgMember).where(WgMember.server_id == server_id)).all():
                    m.routes_approved_at, m.routes_approved_by = None, ""
            if "ssh_target" in changed and row.ssh_credential_ref:
                self.secrets.delete(row.ssh_credential_ref)
                row.ssh_credential_ref = None
            self._audit(db, actor.id, "wireguard.server.update", server_id, {"fields": sorted(changed)})
            db.commit()
            db.refresh(row)
            db.expunge(row)
        return _server(row)

    def replace_server(self, actor, group_id: str, old_server_id: str, new_server_id: str) -> dict:
        # Stage only. The old member stays until verified, explicitly authorized cutover.
        return self.attach_server(actor, group_id, new_server_id, replaces=old_server_id)

    def suggest_subnet(self, actor, base: str = "10.200.0.0/16", prefix: int = 18) -> dict:
        """The next free /prefix inside `base` that no existing group uses. Router addresses are checked by the preview."""
        self._permit(actor, "wireguard.read")
        network = ipaddress.ip_network(base, strict=False)
        if str(network) != "10.200.0.0/16" or prefix != 18:
            raise ValueError("subnet_invalid")
        with self.sessions() as db:
            used = [ipaddress.ip_network(s, strict=False) for s in db.scalars(select(WgGroup.subnet)).all()]
        for candidate in network.subnets(new_prefix=prefix):
            if not any(candidate.overlaps(other) for other in used):
                return {"subnet": str(candidate), "base": str(network)}
        raise ValueError("no_free_subnet")

    def one_click_prepare(self, actor, server_id: str, group_name: str | None = None, base: str = "10.200.0.0/16") -> dict:
        """Everything short of a router write: detect the router, pick a subnet, create the group, show the plan."""
        self._permit(actor, "wireguard.create")
        checked = self.check(actor, server_id)
        if not checked["ok"]:
            return {"ok": False, "error": checked["error"], "step": "detect"}
        if _capability(checked["routeros_version"])["wireguard"] is False:
            return {"ok": False, "error": "routeros_unsupported", "step": "detect"}
        with self.sessions() as db:
            server = db.get(WgServer, server_id)
            existing = db.scalars(select(WgMember.group_id).where(WgMember.server_id == server_id)).first()
            name, port = server.name, server.listen_port
        if existing is None:
            subnet = self.suggest_subnet(actor, base)["subnet"]
            group = self.add_group(actor, group_name or f"wg-{name}", subnet, port, [server_id])
            group_id = group["id"]
        else:
            group_id = existing
        return {"ok": True, "group_id": group_id, "preview": self.preview_group(actor, group_id), "writes_done": False,
                "next": "review the preview, have the Owner approve this router, then sync"}

    def preview_group(self, actor, group_id: str) -> dict:
        """What a sync would do on every member router, computed from a read-only look. Nothing is written."""
        self._permit(actor, "wireguard.read")
        with self.sessions() as db:
            group = db.get(WgGroup, group_id)
            if group is None:
                raise ValueError("group_missing")
            network = ipaddress.ip_network(group.subnet, strict=False)
            gateway = self._gateway(group)
            view = {"id": group.id, "subnet": group.subnet, "listen_port": group.listen_port, "public_key": group.public_key, "gateway": gateway, "address_mode": group.address_mode}
            wanted = {p.marker: {"public_key": p.public_key, "address": p.tunnel_address + "/32", "enabled": self._want_enabled(db, p)}
                      for p in db.scalars(select(WgPeer).where(WgPeer.group_id == group.id, WgPeer.scoped_router_id.is_(None))).all()}
            servers = [db.get(WgServer, sid) for sid in self._member_ids(db, group.id)]
            targets = [{"id": s.id, "name": s.name, "ssh_target": s.ssh_target, "interface_name": s.interface_name,
                        "marker": s.marker, "status": s.status, "approved": s.write_approved_at is not None,
                        "routes_approved": db.scalar(select(WgMember.routes_approved_at).where(WgMember.group_id == group_id, WgMember.server_id == s.id)) is not None}
                       for s in servers if s is not None]
        return {"group_id": group_id, "writes_done": False,
                "servers": [self._plan_server(view, wanted, target) for target in targets]}

    def _plan_server(self, group, wanted: dict, server: dict) -> dict:
        out = {"server_id": server["id"], "name": server["name"], "write_approved": server["approved"]}
        try:
            router = self.router_for(type("Target", (), server)())
            identity, version = router.identity()
            state = router.read()
        except ValueError as exc:
            return {**out, "ok": False, "error": str(exc)}
        cap = _capability(version)
        out.update(identity=identity, routeros_version=version, capability=cap)
        if cap["wireguard"] is not True:
            return {**out, "ok": False, "error": "routeros_unsupported"}
        name = server["interface_name"]
        blockers = []
        interface = next((row for row in state.get("interfaces", []) if row.get("name") == name), None)
        if interface is None:
            interface_action = "create"
        elif interface.get("comment") != server["marker"]:
            interface_action = "taken"                                  # an interface of that name exists and is not ours: never touched
            blockers.append("interface_name_taken")
        elif (str(interface.get("listen-port", group["listen_port"])) != str(group["listen_port"])
              or interface.get("public-key") != group["public_key"]):
            interface_action = "update"
        else:
            interface_action = "ok"
        if any(row.get("name") != name and str(row.get("listen-port", "")) == str(group["listen_port"])
               for row in state.get("interfaces", [])):
            blockers.append("listen_port_conflict")
        addresses = state.get("addresses", [])
        has_gateway = any(row.get("interface") == name and row.get("address") == group["gateway"] for row in addresses)
        network = ipaddress.ip_network(group["subnet"], strict=False)
        conflicts = []
        for row in addresses:
            try:
                other = ipaddress.ip_network(str(row.get("address", "")).split("%")[0], strict=False)
            except ValueError:
                continue
            if row.get("interface") != name and other.version == 4 and other.overlaps(network):
                conflicts.append({"interface": row.get("interface", ""), "address": row.get("address", "")})
        # Only peers on this server's own interface are this group's business. A peer on any other interface, ours or not, is
        # never read as drift and never touched. Sync adds and updates; it does not remove, so strays are listed, not removed.
        owned, elsewhere, foreign = {}, 0, 0
        for row in state.get("peers", []):
            marker = row.get("comment", "")
            if row.get("interface") != name:
                elsewhere += 1
            elif marker.startswith("acctplus-wg:"):
                owned.setdefault(marker, []).append(row)
            else:
                foreign += 1
        add, update, ok = [], [], 0
        labels = self._labels(list(wanted)) if cap.get("peer_name") else {}
        for marker, want in wanted.items():
            rows = owned.get(marker)
            if not rows:
                add.append(marker)
                continue
            actual = rows[0]
            disabled = actual.get("disabled") in {"true", "yes"}
            if (len(rows) > 1 or actual.get("public-key") != want["public_key"]
                    or actual.get("allowed-address") != want["address"] or disabled == want["enabled"]
                    or (cap.get("peer_name") and actual.get("name", "") != labels.get(marker, ""))):
                update.append(marker)
            else:
                ok += 1
        stray = [marker for marker in owned if marker not in wanted]
        if conflicts:
            blockers.append("address_conflict")
        with self.sessions() as db:
            protected = {peer.marker: {"public_key": peer.public_key, "address": peer.tunnel_address + "/32"}
                         for peer in db.scalars(select(WgPeer).where(
                             WgPeer.group_id == group.get("id"), WgPeer.scoped_router_id == server["id"]))}
        if any(row.get("comment") in protected and (row.get("public-key"), row.get("allowed-address")) !=
               (protected[row["comment"]]["public_key"], protected[row["comment"]]["address"])
               for row in state.get("peers", [])):
            blockers.append("scoped_peer_ownership_mismatch")
        blockers.extend(self._collision_blockers(group, {**wanted, **protected}, server, state))
        route_plan = []
        if group.get("address_mode") == "routed_hosts":
            route_plan = [{"destination": want["address"], "gateway": name, "marker": marker}
                          for marker, want in wanted.items()]
            if not server.get("routes_approved"):
                blockers.append("routing_not_approved")
        if not server["approved"]:
            blockers.append("write_not_approved")
        return {**out, "ok": True, "interface": {"name": name, "action": interface_action, "gateway_address": "ok" if has_gateway else "add"},
                "peers": {"add": add, "update": update, "unchanged": ok, "stray_owned_untouched": stray,
                          "other_interfaces_untouched": elsewhere, "foreign_untouched": foreign},
                "address_conflicts": conflicts, "routing_changes": route_plan, "blockers": list(dict.fromkeys(blockers)), "would_write": not blockers}

    def rollback_server(self, actor, group_id: str, server_id: str, *, dry_run: bool = True, remove_interface: bool = True) -> dict:
        """Take this group's objects back off one router: its peers (by marker), then its interface and gateway address, the
        interface only while no peer at all is left on it. Anything not provably this group's is left alone. Placements go
        back to pending so a later sync can apply the group again."""
        self._permit(actor, "wireguard.sync")
        with self.sessions() as db:
            group = db.get(WgGroup, group_id)
            server = db.get(WgServer, server_id)
            if group is None:
                raise ValueError("group_missing")
            if server is None or server_id not in self._member_ids(db, group_id):
                raise ValueError("server_not_in_group")
            markers = [p.marker for p in db.scalars(select(WgPeer).where(WgPeer.group_id == group_id)).all()]
            target = type("Target", (), {"id": server.id, "name": server.name, "ssh_target": server.ssh_target,
                                         "interface_name": server.interface_name, "marker": server.marker})()
            approved = server.write_approved_at is not None
        if not dry_run and not approved:
            raise ValueError("write_not_approved")
        if not dry_run and group.address_mode == "routed_hosts":
            with self.sessions() as db:
                member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == server_id))
                if member.routes_approved_at is None:
                    raise ValueError("routing_not_approved")
        router = self.router_for(target)
        state = router.read()
        present = [row.get("comment") for row in state.get("peers", []) if row.get("comment") in markers and row.get("interface") == target.interface_name]
        route_markers = []
        if group.address_mode == "routed_hosts":
            route_markers = [r.get("comment") for r in state.get("routes", []) if r.get("comment") in markers and r.get("gateway") == target.interface_name]
            if any(r.get("comment") in markers and r.get("gateway") != target.interface_name for r in state.get("routes", [])):
                raise ValueError("route_ownership_conflict")
        if any(sum(r.get("comment") == m for r in state.get("peers", [])) > 1 for m in present):
            raise ValueError("peer_ownership_conflict")
        mine = next((row for row in state.get("interfaces", []) if row.get("name") == target.interface_name and row.get("comment") == target.marker), None)
        left = [row for row in state.get("peers", []) if row.get("interface") == target.interface_name and row.get("comment") not in markers]
        interface = ("absent" if mine is None and not any(r.get("name") == target.interface_name for r in state.get("interfaces", []))
                     else "not_ours" if mine is None else "keep_foreign_peers" if left or not remove_interface else "remove")
        plan = {"group_id": group_id, "server_id": server_id, "peers": present, "interface": interface,
                "peers_left_on_interface": len(left), "writes_done": False}
        if dry_run:
            return plan
        try:
            for marker in sorted(set(present + route_markers)):
                router.remove_peer(marker)
                if group.address_mode == "routed_hosts":
                    router.remove_route(marker)
            if interface == "remove":
                router.remove_interface(target.marker, target.interface_name)
            after = router.read()
        except ValueError as exc:
            self._server_error(server_id, str(exc))
            return {**plan, "ok": False, "error": str(exc)}
        remaining_rows = after.get("peers", []) + (after.get("routes", []) if group.address_mode == "routed_hosts" else [])
        remaining = [row.get("comment") for row in remaining_rows if row.get("comment") in markers]
        gone = interface != "remove" or not any(r.get("name") == target.interface_name and r.get("comment") == target.marker
                                                for r in after.get("interfaces", []))
        with self.sessions() as db:
            peer_ids = list(db.scalars(select(WgPeer.id).where(WgPeer.group_id == group_id)).all())
            for placement in db.scalars(select(WgPlacement).where(WgPlacement.server_id == server_id, WgPlacement.peer_id.in_(peer_ids))).all() if peer_ids else []:
                placement.actual_state, placement.drift, placement.last_error = "pending", "", ""
            self._audit(db, actor.id, "wireguard.group.rollback_server", group_id,
                        {"server_id": server_id, "peers": len(present), "interface": interface, "remaining": len(remaining)})
            db.commit()
        return {**plan, "ok": not remaining and gone, "writes_done": True, "remaining": remaining}

    def profiles_for(self, peer_id: str) -> list[dict]:
        return self.config_for(peer_id)["profiles"]

    def _permit(self, actor, permission: str) -> None:
        if actor is None:
            raise Denied("permission")
        # Router inventory is global; a branch-scoped grant cannot reveal another ISP's keys.
        self.directory._check(actor, permission, None)

    def _audit(self, db, actor_id, action, target_id, detail) -> None:
        db.add(AuditEvent(id=str(uuid.uuid4()), actor_id=actor_id, action=action, target_type="wireguard",
                          target_id=target_id, detail=json.dumps(detail), created_at=utcnow()))


def _reseller_active(db, reseller_id) -> bool:
    seen = set()
    while reseller_id and reseller_id not in seen:
        seen.add(reseller_id)
        reseller = db.get(Reseller, reseller_id)
        if reseller is None or reseller.status != "active":
            return False
        reseller_id = reseller.parent_id
    return True


def _past(value) -> bool:
    if value is None:
        return False
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value <= utcnow()


def _capability(version: str) -> dict:
    """WireGuard needs RouterOS 7. An unreadable version is reported as unknown, not as unsupported."""
    match = re.match(r"\s*(\d+)\.(\d+)", version or "")
    if not match:
        return {"known": False, "wireguard": None, "reason": "version_unknown"}
    major, minor = int(match.group(1)), int(match.group(2))
    # a peer can carry a native `name` from RouterOS 7.15; it is where the customer's username goes (the comment stays the internal ownership marker)
    return {"known": True, "wireguard": major >= 7, "major": major, "peer_name": (major, minor) >= (7, 15), "reason": "" if major >= 7 else "routeros_6_has_no_wireguard"}


def _server(row) -> dict:
    return {"id": row.id, "name": row.name, "endpoint": row.endpoint, "ssh_target": row.ssh_target,
            "identity": row.identity, "routeros_version": row.routeros_version, "status": row.status,
            "interface_name": row.interface_name, "listen_port": row.listen_port, "marker": row.marker,
            "last_error": row.last_error, "write_approved": row.write_approved_at is not None,
            "write_approved_by": row.write_approved_by or "", "write_scope": row.write_scope or "",
            "capability": _capability(row.routeros_version), "credential_set": bool(row.ssh_credential_ref),
            "transport": row.transport or "ssh", "management": row.ssh_target, "ssh_required": (row.transport or "ssh") == "ssh",
            "live_qualified": False}


def _group(row, server_ids) -> dict:
    return {"id": row.id, "name": row.name, "subnet": row.subnet, "listen_port": row.listen_port,
            "public_key": row.public_key, "server_ids": server_ids}


def _peer(row, placements) -> dict:
    return {"id": row.id, "name": row.name, "group_id": row.group_id, "customer_id": row.customer_id,
            "public_key": row.public_key, "tunnel_address": row.tunnel_address, "enabled": bool(row.enabled),
            "expires_at": row.expires_at.isoformat() if row.expires_at else None, "marker": row.marker,
            "scoped_router_id": row.scoped_router_id,
            "placements": placements}


def _placement(row) -> dict:
    return {"server_id": row.server_id, "actual_state": row.actual_state, "drift": row.drift,
            "handshake_seconds": row.handshake_seconds, "rx_bytes": row.rx_bytes, "tx_bytes": row.tx_bytes,
            "last_error": row.last_error, "observed_at": row.observed_at.isoformat() if row.observed_at else None}


def _qr(text: str) -> str | None:
    # Local generation only: no subscription or private key is sent to a QR web service.
    import base64
    try:
        import io
        import qrcode
        from qrcode.image.pure import PyPNGImage
    except ImportError:                        # the `wireguard` extra is not installed on this server: use its own qrencode, as before
        return _qr_binary(text)
    code = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=4)
    code.add_data(text)
    code.make(fit=True)
    output = io.BytesIO()
    code.make_image(image_factory=PyPNGImage).save(output)
    return base64.b64encode(output.getvalue()).decode()


def _qr_binary(text: str) -> str | None:
    import base64
    import shutil
    import subprocess
    if not shutil.which("qrencode"):
        return None
    result = subprocess.run(["qrencode", "-t", "PNG", "-o", "-"], input=text.encode(), capture_output=True, timeout=5, check=False)
    if result.returncode or not result.stdout:
        return None
    return base64.b64encode(result.stdout).decode()
