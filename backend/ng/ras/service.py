"""One inventory for Classic RADIUS, WireGuard, Sanaei, and Shahan.

Classic NAS rows and WireGuard servers stay in their existing tables.
Sanaei and Shahan can be registered here without a protocol adapter.
"""

import base64
import ipaddress
import json
import re
import secrets as _random
import time
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import delete, func, or_, select

from ng.ras import sanaei_mirror, capabilities
from ng.business.services import effective_protocols, backend_allowed
from ng.domain.admission import evaluate_customer
from ng.domain import concurrency, shared_usage
from ng.domain.credentials import read_password
from ng.domain.policy import effective_traffic_quota, quota_translation
from ng.domain.rbac import Denied, owner_like, true_owner
from ng.domain.server_access import ensure_public_url
from ng.models import (
    AdminGrant, Customer, CustomerCredential, Group, Nas, NasManagement, RadiusSession, RasAssignment, RasEndpoint, RasInboundRoute, RasRoute, Tunnel,
    ServerDomain, ServerSetup, TunnelServer, WgMember, WgPeer, WgPlacement, WgServer,
)
from ng.radius import clients as rc
from ng.ras import sanaei_operation
from ng.ras import sanaei, sanaei_install, sanaei_routing, shahan
from ng import progress
from ng.ras.server_setup import tls_material
from ng.ras.transport import HttpsTransport, SshCurlTransport
from ng.ras.sanaei import PanelError, online_state
from ng.timeutil import aware, utcnow
from ng.tunnels.pool import server_pool

KINDS = frozenset({"sanaei", "shahan"})
AUTH_METHODS = frozenset({"admin_password", "api_token"})       # how a panel is reached; only Shahan has the second
OWNERSHIP_REFUSALS = {"remote_username_unowned", "remote_ownership_mismatch", "remote_user_missing", "remote_user_renamed"}       # audited when AccountingPlus declines to touch an account


# Failures of the panel itself (login, reachability) end a sync; a failure of one client is recorded on its assignment
PANEL_LEVEL_ERRORS = {"provider_unreachable", "csrf_token_not_found", "authentication_failed"}
MAX_CONSECUTIVE_FAILURES = 5


class RasService:
    def __init__(self, sessions, wireguard, secrets=None, directory=None, transport_for=None):
        self.sessions = sessions
        self.wireguard = wireguard
        self.secrets = secrets
        self.directory = directory
        self.transport_for = transport_for
        self.tunnels = None                              # the tunnel service, set by the app; routes through a tunnel need it
        self.server_access = None                        # delegated administration of panels (ServerAccess), set by the app; without it only the Owner may operate panels
        self.radius_sync = None                          # FreeRADIUS/firewall activation state for classic RAS records, set by the app
        self.management = None                           # MikroTik API management (credentials, monitoring, Kick), set by the app
        self.setup = None                                # One-Click Setup (it proves an installed panel on request), set by the app

    def list_devices(self, actor) -> list[dict]:
        legacy = self.directory._permits(actor, "ras.read")
        seen = None
        if self.server_access is not None:                              # panels follow the assignment rules for everyone but the Owner and unlimited readers
            try:
                seen = self.server_access.visible(actor, "panel")
            except Denied:
                if not legacy:
                    raise
                seen = set()                                            # an ISP-limited holder of the older ras.read: their NAS devices, no panels
        elif not legacy:
            raise Denied("permission")
        limited = self.server_access is not None and self.server_access.limited(actor)
        allowed = self.directory.nas_limit(actor) if legacy else set()
        sync = self.radius_sync.context() if self.radius_sync is not None else None
        managed = self.management.summaries(actor) if self.management is not None else {}        # empty unless the actor is the Owner
        with self.sessions() as db:
            items = []
            for row in db.scalars(select(Nas).order_by(Nas.name)).all():
                if allowed is not None and row.id not in allowed:
                    continue
                customers = db.scalar(select(func.count(func.distinct(RadiusSession.customer_id))).where(
                    RadiusSession.nas_id == row.id, RadiusSession.customer_id.is_not(None)))
                items.append({
                    "id": row.id, "kind": "classic", "name": row.name, "endpoint": row.management_address,
                    "radius_source_address": row.radius_source_address, "disconnect_port": row.disconnect_port,      # the RAS IP and the saved Kick port, for the compact list
                    "status": row.status, "customers": int(customers or 0),
                    "capabilities": ["radius-auth", "radius-accounting", "disconnect"],
                    "protocols": ["sstp", "l2tp", "openvpn", "ikev2"],
                    "source": "nas", "operational": row.status == "active",
                    "health": "registered" if row.status == "active" else row.status,
                    "live_qualified": row.status == "active",
                    "provisioning": "registered" if row.status == "active" else row.status,
                    "sync_state": "radius",
                    "radius": self.radius_sync.row_state(row, sync) if sync is not None else None,
                    "management": managed.get(row.id),
                    "online_known": None,
                })
            for row in db.scalars(select(WgServer).order_by(WgServer.name)).all():
                if allowed is not None:
                    continue
                if limited and not self.directory._permits(actor, "wireguard.read"):
                    continue                                              # router inventory (keys) is not part of an ISP administrator's NAS view
                customers = db.scalar(select(func.count(func.distinct(WgPeer.customer_id))).join(
                    WgPlacement, WgPlacement.peer_id == WgPeer.id).where(
                    WgPlacement.server_id == row.id, WgPeer.customer_id.is_not(None)))
                groups = list(db.scalars(select(WgMember.group_id).where(WgMember.server_id == row.id)).all())
                items.append({
                    "id": row.id, "kind": "wireguard", "name": row.name, "endpoint": row.endpoint,
                    "status": row.status, "customers": int(customers or 0),
                    "capabilities": ["peers", "groups", "config", "readback", "sync"],
                    "protocols": ["wireguard"],
                    "source": "wireguard", "last_error": row.last_error, "group_ids": groups,
                    "operational": False,
                    "health": "connected" if row.status == "online" else (row.status or "unknown"),
                    "live_qualified": False,
                    "provisioning": "fixture" if row.status == "online" else row.status,
                    "sync_state": row.status or "unknown",
                    "online_known": None,
                })
            for row in db.scalars(select(RasEndpoint).order_by(RasEndpoint.name)).all():
                if seen is not None and row.id not in seen:
                    continue
                if allowed is not None and legacy:
                    continue
                token_mode = self._auth_of(row) == "api_token"
                matrix = sanaei.CAPABILITIES if row.kind == "sanaei" else shahan.API_CAPABILITIES if token_mode else shahan.CAPABILITIES
                customers = db.scalar(select(func.count(func.distinct(RasAssignment.customer_id))).where(
                    RasAssignment.endpoint_id == row.id))
                online = db.scalar(select(func.count()).select_from(RasAssignment).where(
                    RasAssignment.endpoint_id == row.id, RasAssignment.online_state == "online"))
                items.append({
                    "id": row.id, "kind": row.kind, "name": row.name, "endpoint": row.endpoint,
                    "status": row.status, "customers": int(customers or 0),
                    "capabilities": list(matrix["operations"]),
                    "unavailable": list(matrix["unavailable"]),
                    "protocols": list(matrix["protocols"]),
                    "source": "endpoint", "operational": False,
                    "health": "not_live_qualified",
                    "live_qualified": False,
                    "provisioning": self._token_word(row, "provisioning") if token_mode else row.qualification or "unverified",
                    "sync_state": self._token_word(row, "sync") if token_mode else row.qualification or "unverified",
                    **(self._token_view(row) if token_mode else {"auth": "admin_password"} if row.kind == "shahan" else {}),
                    "online_known": int(online or 0) if row.kind == "sanaei" else None,
                    "last_error": row.last_error or "",
                    "ssh_server_id": row.ssh_server_id, "origin": row.origin, "has_credential": bool(row.credential_ref),
                    "default_route": {"mode": row.route_mode or "", "tunnel_id": row.route_tunnel_id, "candidates": json.loads(row.route_candidates or "[]")},
                    **(self._panel_overview(db, row) if row.kind == "sanaei" else {}),
                })
        return items

    def _panel_overview(self, db, row) -> dict:
        """What the Sanaei page shows without a single remote call: the protocols One-Click left serving, the tunnel group in Distance order with each tunnel's
        proven state, which one carries the traffic now (and whether that is a backup), and the panel's honest health: verified and every route applied, or why not."""
        steps = []
        setup = db.get(ServerSetup, row.ssh_server_id) if row.ssh_server_id else None
        if setup is not None:
            steps = json.loads(setup.steps or "[]")
        protocols = [{"protocol": s["step"].split(":", 1)[1], "state": s.get("state", ""), "reason": s.get("detail", "")}
                     for s in steps if s.get("step", "").startswith("protocol:")]
        routes = db.scalars(select(RasInboundRoute).where(RasInboundRoute.endpoint_id == row.id, RasInboundRoute.candidates != "")).all()
        ids = json.loads(row.route_candidates or "[]") or (json.loads(routes[0].candidates) if routes else [])
        carrying = (routes[0].tunnel_id if routes else None) or (row.route_tunnel_id if ids else None)
        group = []
        for position, ident in enumerate(ids):
            tunnel = db.get(Tunnel, ident)
            if tunnel is None:
                continue
            group.append({"id": ident, "name": tunnel.name, "engine": tunnel.engine, "distance": tunnel.distance, "state": tunnel.state, "position": position + 1,
                          "ready": bool(self.tunnels.route_target(ident, db)["ready"]) if self.tunnels is not None else False})
        bad = next((r for r in routes if r.state in {"blocked", "failed"}), None)
        server = db.get(TunnelServer, row.ssh_server_id) if row.ssh_server_id else None
        try:
            facts = json.loads(server.facts) if server is not None and server.facts else {}
        except ValueError:
            facts = {}
        install_state = str(facts.get("sanaei") or "")
        service_active = facts.get("xui_active") if "xui_active" in facts else None          # what the last connection test saw on the server: never a live call here
        if row.qualification != "verified":
            health, why = "unverified", row.last_error or ""
        elif bad is not None:
            health, why = "degraded", bad.last_error or bad.state
        elif install_state.startswith("marker_only:"):
            health, why = "degraded", "sanaei_removed_outside"
        elif service_active is False and install_state.startswith("ready:"):
            health, why = "degraded", "service_stopped"
        elif row.last_error:
            health, why = "degraded", row.last_error                  # verified once, but the latest contact failed (e.g. provider_unreachable): never "ok" on a stale verification
        else:
            health, why = "ok", ""
        pool = [{"id": t.id, "name": t.name, "engine": t.engine, "distance": t.distance} for t in server_pool(db, row.ssh_server_id)] if row.ssh_server_id else []
        return {"protocols_installed": protocols, "tunnel_group": group, "carrying_id": carrying or "", "server_tunnels": pool, "follows_server_tunnels": bool(row.route_candidates),
                "manual_route": bool(row.route_mode and not row.route_candidates),
                "carrying_name": next((g["name"] for g in group if g["id"] == carrying), ""),
                "on_backup": bool(ids and carrying and carrying != ids[0]),
                "health_state": health, "health_reason": why, "verified_at": row.verified_at.isoformat() if row.verified_at else "",
                "server_install_state": install_state, "service_active": service_active,
                "server_checked_at": aware(server.last_test_at).isoformat() if server is not None and server.last_test_at else "",
                "setup_state": setup.state if setup is not None else ""}

    def add_endpoint(self, actor, kind: str, name: str, endpoint: str = "", username: str = "", password: str = "", *,
                     ssh_server_id: str | None = None, panel_port: int | None = None, web_base_path: str = "", origin: str = "existing",
                     auth: str = "admin_password", token: str = "", api_url: str = "") -> dict:
        """Register a panel. By URL it must be HTTPS. A panel without TLS is registered through a registered server instead and is
        then reached over SSH on its own loopback address. A Shahan panel may instead be registered with an API token (`auth="api_token"`):
        the token is sealed in the secret store like a password and nothing is sent to the panel until it is tested."""
        if self.server_access is None:
            self._owner(actor)
        else:
            self.server_access.authorize(actor, "servers.create", [("server", ssh_server_id)] if ssh_server_id else [])      # the SSH server it is reached through must be this administrator's too
            self._external(actor, endpoint)
        if kind not in KINDS or not 2 <= len(name or "") <= 128 or auth not in AUTH_METHODS:
            raise ValueError("ras_invalid")
        if auth == "api_token" and (username or password or ssh_server_id):
            raise ValueError("ras_invalid")                                  # one method at a time
        endpoint = self._panel_address(kind, endpoint, username, password or token, ssh_server_id, panel_port, web_base_path)
        ref = None
        if auth == "api_token":
            if self.secrets is None:
                raise ValueError("ras_credential")
            ref = self.secrets.put(json.dumps(self._api_secret(kind, endpoint, token, api_url)).encode())
        elif username or password:
            if not username or not password or self.secrets is None:
                raise ValueError("ras_credential")
            ref = self.secrets.put(json.dumps({"username": username, "password": password}).encode())
        with self.sessions() as db:
            if ssh_server_id and db.get(TunnelServer, ssh_server_id) is None:
                raise ValueError("server_missing")
            if db.scalar(select(RasEndpoint.id).where(RasEndpoint.name == name)):
                raise ValueError("name_taken")
            row = RasEndpoint(
                id=uuid.uuid4().hex, kind=kind, name=name, endpoint=endpoint[:255],
                status="unverified" if ref else "not_configured", credential_ref=ref,
                last_error="", qualification="unverified", created_at=utcnow(), ssh_server_id=ssh_server_id or None, origin=origin,
            )
            db.add(row)
            if self.server_access is not None:
                self.server_access.adopt(db, actor, "panel", row.id)             # an ISP-limited administrator's new panel belongs to their ISP
            self.directory._audit(db, actor.id, "ras.endpoint.add", "ras_endpoint", row.id, {"kind": kind, "name": name, "via_ssh": bool(ssh_server_id), "auth": auth})
            db.commit()
            db.refresh(row)
            db.expunge(row)
        return {"id": row.id, "kind": row.kind, "name": row.name, "status": row.status, "auth": auth,
                "live_qualified": False}

    def _stored(self, row) -> dict:
        """The sealed credential of a panel (`{"username", "password"}`, or `{"auth": "api_token", "token", "api_url"}`), or {} when there is none or it cannot be read."""
        if not row.credential_ref or self.secrets is None:
            return {}
        try:
            return json.loads(self.secrets.get(row.credential_ref).decode())
        except Exception:
            return {}

    def _auth_of(self, row) -> str:
        return "api_token" if row.kind == "shahan" and self._stored(row).get("auth") == "api_token" else "admin_password"

    @staticmethod
    def _state(row) -> dict:
        """What has been PROVED about an API-token panel (`api_state`): {"auth", "read", "write", "metrics"}, each with its time and result. {} = nothing."""
        try:
            value = json.loads(getattr(row, "api_state", "") or "{}")
        except ValueError:
            return {}
        return value if isinstance(value, dict) else {}

    def _record_api(self, row, **parts) -> None:
        state = self._state(row)
        state.update(parts)
        row.api_state = json.dumps(state, separators=(",", ":"))

    def _api_view(self, row) -> dict:
        """The separate states the page shows. Each is true only for what a real answer proved; none follows from another: a good `serverinfo` is API authentication and
        read-only health, nothing more. Customer write is the disposable-user test; sync needs read AND write; provisioning needs the ownership marker too."""
        state = self._state(row)
        auth, read, write = state.get("auth") or {}, state.get("read") or {}, state.get("write") or {}
        alive = bool(auth.get("ok"))
        can_read, can_write = alive and bool(read.get("ok")), alive and bool(write.get("ok"))
        return {"auth": auth, "read": read, "write": write, "metrics": state.get("metrics") or {},
                "ready": {"api": alive, "health": alive and bool(state.get("metrics")), "customer_read": can_read, "customer_write": can_write,
                          "sync": can_read and can_write, "provisioning": can_read and can_write and bool(write.get("marker")) and row.status != "disabled"}}

    def _token_view(self, row) -> dict:
        view = self._api_view(row)
        return {"auth": "api_token", "api": view, "api_verified": bool(view["ready"]["api"] and not (view["auth"] or {}).get("mock"))}

    def _token_word(self, row, which: str) -> str:
        ready = self._api_view(row)["ready"]
        return "ready" if ready["provisioning" if which == "provisioning" else "sync"] else "api_only"

    @staticmethod
    def _has_placements(db, row) -> bool:
        return bool(db.scalar(select(func.count()).select_from(RasAssignment).where(RasAssignment.endpoint_id == row.id, RasAssignment.sync_state != "removed")))

    @staticmethod
    def _api_secret(kind: str, endpoint: str, token: str, api_url: str = "") -> dict:
        """What is sealed for an API token, checked the way everything saved is: Shahan only, a plain token, an https panel, an API address on the panel's own host."""
        if kind != "shahan":
            raise ValueError("ras_invalid")
        if not isinstance(token, str) or not shahan.TOKEN.fullmatch(token):
            raise ValueError("api_token_format")
        urls = shahan.api_urls(endpoint, api_url or "")
        return {"auth": "api_token", "token": token, "api_url": urls[0] if (api_url or "").strip() else ""}

    def _panel_address(self, kind, endpoint, username, password, ssh_server_id, panel_port, web_base_path) -> str:
        """The address a panel is reached at, checked the same way when it is registered and when it is tested first."""
        if ssh_server_id:
            if kind != "sanaei":
                raise ValueError("ras_invalid")
            base = (web_base_path or "").strip("/")
            if not (panel_port and 1 <= int(panel_port) <= 65535) or (base and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", base)):
                raise ValueError("panel_address_invalid")
            return f"http://127.0.0.1:{int(panel_port)}/{base}".rstrip("/") + ("/" if base else "")
        if (username or password) and not endpoint.lower().startswith("https://"):
            raise ValueError("endpoint_must_be_https")                      # a login is never sent to a plain-HTTP address
        return endpoint

    def probe_panel(self, actor, kind: str, endpoint: str = "", username: str = "", password: str = "", *,
                    ssh_server_id: str | None = None, panel_port: int | None = None, web_base_path: str = "",
                    auth: str = "admin_password", token: str = "", api_url: str = "") -> dict:
        """Log in to a panel with the credential that is about to be saved. Nothing is stored; the same transports and the same
        remote-operations switch apply as for a saved panel. With an API token the probe is one read-only `serverinfo` call."""
        if self.server_access is None:
            self._owner(actor)
        else:
            self.server_access.authorize(actor, "servers.create", [("server", ssh_server_id)] if ssh_server_id else [])
            self._external(actor, endpoint)
        if kind not in KINDS or auth not in AUTH_METHODS:
            raise ValueError("ras_invalid")
        if auth == "api_token":
            if username or password or ssh_server_id:
                raise ValueError("ras_invalid")
            if not token:
                raise ValueError("ras_credential")
            endpoint = self._panel_address(kind, endpoint, "", token, None, None, "")
            sealed = self._api_secret(kind, endpoint, token, api_url)
            client = self._client(RasEndpoint(id="probe", kind=kind, name="probe", endpoint=endpoint[:255]), sealed)
            return {"ok": True, "kind": kind, "detail": "authenticated", "auth": "api_token", "resources": _public_health(client.health())}
        if not username or not password:
            raise ValueError("ras_credential")
        endpoint = self._panel_address(kind, endpoint, username, password, ssh_server_id, panel_port, web_base_path)
        if ssh_server_id:
            with self.sessions() as db:
                if db.get(TunnelServer, ssh_server_id) is None:
                    raise ValueError("server_missing")
        draft = RasEndpoint(id="probe", kind=kind, name="probe", endpoint=endpoint[:255], ssh_server_id=ssh_server_id or None)
        health = self._client(draft, {"username": username, "password": password}).health()
        return {"ok": True, "kind": kind, "detail": "authenticated", "resources": _public_health(health)}

    @sanaei_operation.batched
    def test(self, actor, source: str, ident: str) -> dict:
        self._permit(actor, source, ident)
        if source == "wireguard":
            result = self.wireguard.check(actor, ident)
            result["kind"] = "wireguard"
            return result
        if source in {"classic", "nas"}:
            with self.sessions() as db:
                row = db.get(Nas, ident)
                if row is None:
                    raise ValueError("ras_missing")
                return {"ok": True, "kind": "classic", "status": row.status,
                        "detail": "registered; this test does not open a management session"}
        if source == "endpoint":
            result = self._endpoint_call(actor, ident, "test")
            if result.get("ok") and self.setup is not None:
                proof = self.setup.verify_panel(actor, ident)           # an installed panel is proven, not just logged in to
                if proof is not None:
                    result["verification"] = proof
                    result["verified"] = bool(proof["ok"])
            return result
        raise ValueError("ras_invalid")

    def assign(self, actor, ident: str, customer_id: str, protocol: str, inbound_ref: str | None = None,
               traffic_limit_bytes: int | None = None) -> dict:
        self._permit(actor, "endpoint", ident)
        if inbound_ref or traffic_limit_bytes is not None:
            self._owner(actor)                                 # choosing an inbound or a limit is the Owner's decision
            if traffic_limit_bytes is not None and not (isinstance(traffic_limit_bytes, int) and 0 <= traffic_limit_bytes <= 10 * 1024**4):
                raise ValueError("traffic_limit_invalid")
            if inbound_ref and not re.fullmatch(r"[0-9]{1,9}", str(inbound_ref)):
                raise ValueError("inbound_invalid")
        with self.sessions() as db:
            row = db.get(RasEndpoint, ident, with_for_update=True)
            customer = db.get(Customer, customer_id)
            if row is None or customer is None:
                raise ValueError("ras_missing")
            if customer.status == "deleting":
                raise ValueError("customer_deleting")                  # its deletion has started: nothing new is provisioned
            token_mode = self._auth_of(row) == "api_token"
            matrix = sanaei.CAPABILITIES if row.kind == "sanaei" else shahan.API_CAPABILITIES if token_mode else shahan.CAPABILITIES
            if protocol not in matrix["protocols"]:
                raise ValueError("unsupported_protocol")
            self.directory.visible_customer(actor, customer.id)
            if not self.directory._permits(actor, "customers.edit"):
                raise Denied("permission")
            group = db.get(Group, customer.group_id)
            if group is None or protocol not in effective_protocols(db, customer, group) or not backend_allowed(group, "endpoint", row.id):
                raise ValueError("protocol_excluded")
            if token_mode:
                view = self._api_view(row)
                if not (view["ready"]["customer_write"] and view["write"].get("marker")):
                    raise ValueError("api_write_unverified")                 # a token panel takes customers only after its disposable-user test has passed
                if not shahan.API_USERNAME.fullmatch(customer.username):
                    raise ValueError("api_username_invalid")
                clash = db.scalar(select(RasAssignment.id).join(Customer, Customer.id == RasAssignment.customer_id).where(
                    RasAssignment.endpoint_id == row.id, RasAssignment.sync_state != "removed", Customer.id != customer.id,
                    func.lower(Customer.username) == customer.username.lower()))
                if clash:
                    raise ValueError("remote_username_collision")            # the panel's accounts are one namespace (and may ignore case)
            existing = db.scalar(select(RasAssignment).where(
                RasAssignment.endpoint_id == row.id, RasAssignment.customer_id == customer.id,
                RasAssignment.protocol == protocol))
            if inbound_ref and row.kind != "sanaei":
                raise ValueError("inbound_invalid")
            if existing is None:
                existing = RasAssignment(
                    id=uuid.uuid4().hex, endpoint_id=row.id, customer_id=customer.id,
                    protocol=protocol, enabled=1, sync_state="pending_authorization",
                    remote_email=customer.username, remote_id="", provisioning_state="pending",
                    online_state="unknown", bytes_in=0, bytes_out=0, last_error="",
                    sync_revision=0, created_at=utcnow(), inbound_ref=str(inbound_ref or ""),
                    traffic_limit_bytes=traffic_limit_bytes,
                )
                db.add(existing)
            elif existing.sync_state == "removed":                       # assigned again after a removal: a fresh start
                existing.enabled, existing.sync_state, existing.provisioning_state = 1, "pending_authorization", "pending"
                existing.last_error, existing.remote_id, existing.inbound_ref = "", "", str(inbound_ref or "")
                existing.traffic_limit_bytes = traffic_limit_bytes
            else:
                if inbound_ref and existing.inbound_ref != str(inbound_ref):
                    raise ValueError("inbound_locked")             # moving a customer between inbounds is remove and assign again
                if traffic_limit_bytes is not None:
                    existing.traffic_limit_bytes = traffic_limit_bytes
            db.commit()
            kept = db.scalar(select(func.count()).select_from(Customer).where(Customer.id == customer.id))
            return {"id": existing.id, "sync_state": existing.sync_state, "customer_kept": int(kept or 0) == 1,
                    "live_qualified": False}

    def for_customer(self, actor, customer_id: str) -> list[dict]:
        self.directory.visible_customer(actor, customer_id)
        with self.sessions() as db:
            rows = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == customer_id)).all()
            items = []
            for item in rows:
                endpoint = db.get(RasEndpoint, item.endpoint_id)
                items.append(self._assignment_view(db, item, endpoint))
            for peer in db.scalars(select(WgPeer).where(WgPeer.customer_id == customer_id)).all():
                placements = db.scalars(select(WgPlacement).where(WgPlacement.peer_id == peer.id)).all()
                items.append({
                    "id": peer.id, "server": "", "kind": "wireguard", "protocol": "wireguard",
                    "state": "enabled" if peer.enabled else "disabled",
                    "provisioning_state": peer.policy_state or "local",
                    "online_state": "unknown",
                    "bytes_in": sum(int(item.rx_bytes or 0) for item in placements),
                    "bytes_out": sum(int(item.tx_bytes or 0) for item in placements),
                    "last_error": "protocol_excluded" if peer.policy_state == "excluded" else "",
                    "policy_state": peer.policy_state or "",
                    "usage_scope": "wireguard_observation",
                    "enforcement": "unavailable",
                    "subscription_available": False, "live_qualified": False,
                })
            return items

    # -- Sanaei installation on an authorized server (plan first; execution needs the Owner and this exact host)

    install_runner_for = None            # tests inject a fake; production uses ssh

    def local_copy_status(self, actor) -> dict:
        """The pinned Sanaei release kept on this server (what the local install source sends). Read-only."""
        self._permit(actor)
        return sanaei_mirror.status()

    def local_copy_gate(self, actor) -> None:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")

    def local_copy_fetch(self, actor) -> dict:
        """Download the pinned release from the official GitHub release ONTO THIS SERVER, verify every file against its pinned hash, keep it."""
        self.local_copy_gate(actor)
        progress.note("fetch", detail=f"downloading Sanaei {sanaei_mirror.TAG} from the official release")
        try:
            out = sanaei_mirror.fetch()
        except (OSError, ValueError) as exc:
            reason = str(exc) if "sanaei_mirror" in str(exc) else "github_unreachable"
            out = {**sanaei_mirror.status(), "ok": False, "reason": reason}
        else:
            out = {**out, "ok": out["ready"], "reason": "" if out["ready"] else "sanaei_local_copy_missing"}
        with self.sessions() as db:
            self.directory._audit(db, actor.id, "ras.sanaei.local_copy", "system", "sanaei", {"ok": out["ok"], "reason": out["reason"], "version": sanaei_mirror.VERSION})
            db.commit()
        return out

    def install_preview(self, actor, params: dict) -> dict:
        self._permit(actor)
        result = sanaei_install.plan(params)
        result["protected"] = self._protected_host(result["host"])
        return result

    def _ssh_gate(self, actor, params: dict, host: str):
        """Owner, the exact host typed back, a stated scope, never a registered router/NAS."""
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        if params.get("confirm_host") != host:
            raise ValueError("confirmation_mismatch")
        if len((params.get("scope") or "").strip()) < 8:
            raise ValueError("scope_required")
        if self._protected_host(host):
            raise ValueError("target_protected")
        return self.install_runner_for or sanaei_install.SshRunner

    def install_sanaei(self, actor, params: dict) -> dict:
        p = sanaei_install.normalize(params)
        runner = self._ssh_gate(actor, params, p["host"])(p["ssh_target"])
        outcome, creds = sanaei_install.install(runner, p)
        with self.sessions() as db:
            self.directory._audit(db, actor.id, "ras.sanaei.install", "ras_install", p["host"], {
                "host": p["host"], "ok": outcome.ok, "reason": outcome.reason, "reused": outcome.reused, "source": p["source"],
                "rolled_back": outcome.rolled_back, "scope": params["scope"].strip()[:200]})
            db.commit()
        answer = {"ok": outcome.ok, "reason": outcome.reason, "host": p["host"], "live_qualified": False, "reused": outcome.reused,
                  "rolled_back": outcome.rolled_back, "management_port": outcome.management_port,
                  "web_base_path": outcome.web_base_path, "log_tail": outcome.log_tail if not outcome.ok else ""}
        if outcome.ok:
            answer.update(creds)                                           # shown once; the panel has no TLS yet, so it is not registered
            answer["next"] = "give the panel a certificate, then register it with these credentials"
        return answer

    def sanaei_recover(self, actor, params: dict) -> dict:
        """Read an installed panel's public identity (never a password) so registration can resume after a partial install."""
        target, host = sanaei_install.target_of(params)
        runner = self._ssh_gate(actor, params, host)(target)
        found = sanaei_install.recover_identity(runner)
        with self.sessions() as db:
            self.directory._audit(db, actor.id, "ras.sanaei.recover", "ras_install", host, {"host": host, "found": found is not None})
            db.commit()
        return {"ok": found is not None, "host": host, "identity": found, "reason": "" if found else "identity_unavailable"}

    def sanaei_port_preview(self, actor, params: dict) -> dict:
        self._permit(actor)
        plan = sanaei_install.port_plan(params)
        plan["protected"] = self._protected_host(plan["host"])
        return plan

    def sanaei_change_port(self, actor, params: dict) -> dict:
        """Move the panel's management port; a failure after the change puts the old port back. The login password is used
        for the local proof only and is never stored or logged."""
        plan = sanaei_install.port_plan(params)
        runner = self._ssh_gate(actor, params, plan["host"])(params["ssh_target"])
        outcome = sanaei_install.change_port(runner, params)
        with self.sessions() as db:
            self.directory._audit(db, actor.id, "ras.sanaei.change_port", "ras_install", plan["host"], {
                "host": plan["host"], "ok": outcome.ok, "reason": outcome.reason, "from": plan["old_port"], "to": plan["new_port"],
                "rolled_back": outcome.rolled_back, "scope": params["scope"].strip()[:200]})
            db.commit()
        return {"ok": outcome.ok, "reason": outcome.reason, "port": outcome.port, "rolled_back": outcome.rolled_back,
                "host": plan["host"], "live_qualified": False}

    def install_preview_for_server(self, actor, server_id: str, params: dict) -> dict:
        """The plan to install Sanaei on a registered server, with the credentials hidden. Contacts nothing."""
        self._permit(actor)
        if self.server_access is not None:
            self.server_access.authorize(actor, "servers.read", [("server", server_id)], legacy_read=True)
        with self.sessions() as db:
            server = db.get(TunnelServer, server_id)
            if server is None:
                raise ValueError("server_missing")
            target, host = server.ssh_target, server.host
            approved = capabilities.allows(server, "install_components")
        plan = sanaei_install.plan({**params, "ssh_target": target})
        plan.update(protected=self._protected_host(host), server_write_approved=approved,
                    registers_panel="the panel is registered here and reached over SSH on its loopback address")
        return plan

    def install_gate(self, actor, server_id: str, params: dict) -> None:
        """Every check that does not need the server to answer, so a refusal is immediate and not a failed job."""
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        with self.sessions() as db:
            server = db.get(TunnelServer, server_id)
            if server is None:
                raise ValueError("server_missing")
            host, approved = server.host, server.write_approved_at is not None
        if not approved:
            raise ValueError("write_not_approved")
        self._ssh_gate(actor, params, host)
        sanaei_install.normalize({**params, "ssh_target": "x@" + host})

    @sanaei_operation.batched
    def install_on_server(self, actor, server_id: str, params: dict) -> dict:
        """Install Sanaei on a registered server (run as a background job). The generated panel login goes straight into the secret
        store with the new panel entry; it is not returned. Needs the Owner, the host typed back, a scope, the server's own write
        approval and the remote switch."""
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        with self.sessions() as db:
            server = db.get(TunnelServer, server_id)
            if server is None:
                raise ValueError("server_missing")
            host, target, label = server.host, server.ssh_target, server.name
            approved = capabilities.allows(server, "install_components")
            snapshot = type("S", (), {k: getattr(server, k) for k in ("host", "ssh_port", "ssh_user", "auth_kind", "ssh_target", "host_key", "credential_ref")})()
        if not approved:
            raise ValueError("write_not_approved")
        if self.tunnels is None:
            raise ValueError("server_missing")
        self._ssh_gate(actor, params, host)
        run = self.install_runner_for(target) if self.install_runner_for else self.tunnels.make_runner(snapshot)
        run = sanaei_operation.shared_ssh(run)
        p = sanaei_install.normalize({**params, "ssh_target": target})
        progress.note("start", detail=f"Sanaei {p['version']} on {host} from " + ("the AccountingPlus local copy" if p["source"] == "local" else "GitHub"))
        install_started=time.perf_counter()
        outcome, creds = sanaei_install.install(run, p)
        installation_seconds=time.perf_counter()-install_started
        with self.sessions() as db:
            self.directory._audit(db, actor.id, "ras.sanaei.install", "ras_install", host, {
                "host": host, "ok": outcome.ok, "reason": outcome.reason, "reused": outcome.reused, "source": p["source"],
                "rolled_back": outcome.rolled_back, "scope": params["scope"].strip()[:200]})
            db.commit()
        answer = {"ok": outcome.ok, "reason": outcome.reason, "host": host, "reused": outcome.reused, "rolled_back": outcome.rolled_back, "source": p["source"],
                  "version": p["version"],
                  "management_port": outcome.management_port, "log_tail": outcome.log_tail if not outcome.ok else "", "live_qualified": False, "timings": {"installation_seconds": round(installation_seconds, 4)}}
        if not outcome.ok:
            return answer
        progress.note("register", detail="storing the panel login and registering the panel")
        registration_started=time.perf_counter()
        endpoint = self._register_installed(db_server_id=server_id, label=label, port=outcome.management_port, base=outcome.web_base_path, creds=creds)
        answer["timings"]["registration_seconds"]=round(time.perf_counter()-registration_started,4)
        return {**answer, "endpoint_id": endpoint["id"], "endpoint_name": endpoint["name"], "next": "test the panel, then assign customers"}

    def _register_installed(self, *, db_server_id: str, label: str, port: int, base: str, creds: dict) -> dict:
        blob = json.dumps({"username": creds["admin_username"], "password": creds["admin_password"]}).encode()
        url = f"http://127.0.0.1:{port}/{base}/"
        with self.sessions() as db:
            row = db.scalar(select(RasEndpoint).where(RasEndpoint.ssh_server_id == db_server_id, RasEndpoint.kind == "sanaei"))
            if row is None:
                name = f"{label}-sanaei"
                while db.scalar(select(RasEndpoint.id).where(RasEndpoint.name == name)):
                    name += "-2"
                row = RasEndpoint(id=uuid.uuid4().hex, kind="sanaei", name=name, created_at=utcnow(), ssh_server_id=db_server_id)
                db.add(row)
            if row.credential_ref:
                self.secrets.delete(row.credential_ref)
            row.endpoint, row.credential_ref, row.origin = url, self.secrets.put(blob), "installed"
            row.status, row.last_error, row.qualification = "unverified", "", "unverified"
            db.commit()
            return {"id": row.id, "name": row.name}

    def reveal_credentials(self, actor, ident: str) -> dict:
        """The panel's own login, for the Owner who needs to open the panel directly. Audited; never part of a list or a job result."""
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        with self.sessions() as db:
            row = self._sanaei_endpoint(db, ident)
            if not row.credential_ref:
                raise ValueError("ras_credential")
            blob = json.loads(self.secrets.get(row.credential_ref).decode())
            self.directory._audit(db, actor.id, "ras.endpoint.reveal", "ras_endpoint", row.id, {"name": row.name})
            db.commit()
            return {"username": blob["username"], "password": blob["password"], "endpoint": row.endpoint, "via_server": row.ssh_server_id}

    def set_default_route(self, actor, ident: str, mode: str, tunnel_id: str | None = None, candidates: list[str] | None = None) -> dict:
        """Where every dedicated inbound of this panel leaves: direct, or through a tunnel. Empty mode = no default. `candidates` is the ordered tunnel list
        (lowest Distance first) the default then follows by itself: the failover pass keeps it on the first tunnel whose real path is in service."""
        self._owner(actor)
        if mode not in {"", *sanaei_routing.MODES}:
            raise ValueError("route_mode_invalid")
        with self.sessions() as db:
            row = self._sanaei_endpoint(db, ident)
            if mode == "TUNNEL":
                tunnel = db.get(Tunnel, tunnel_id or "")
                if tunnel is None or tunnel.state == "removed":
                    raise ValueError("tunnel_missing")
            elif tunnel_id or candidates:
                raise ValueError("route_mode_invalid")
            if candidates:
                if tunnel_id not in candidates or len(candidates) != len(set(candidates)):
                    raise ValueError("route_mode_invalid")
                for other in candidates:
                    found = db.get(Tunnel, other)
                    if found is None or found.state == "removed":
                        raise ValueError("tunnel_missing")
            row.route_mode, row.route_tunnel_id = mode, tunnel_id if mode == "TUNNEL" else None
            row.route_candidates = json.dumps(list(candidates)) if candidates else ""
            self.directory._audit(db, actor.id, "ras.route.default", "ras_endpoint", row.id, {"mode": mode, "tunnel_id": tunnel_id, "group": len(candidates or [])})
            db.commit()
            return {"endpoint_id": row.id, "mode": row.route_mode, "tunnel_id": row.route_tunnel_id, "candidates": list(candidates or []),
                    "next": "the next sync applies it to every dedicated inbound, and fails closed while the tunnel is not ready"}

    def inherit_routes(self, actor, ident: str) -> list[str]:
        """A panel with a group policy (route_candidates) gives every inbound of ours that has no route of its own (ap-*) that policy: the same ordered tunnel
        list, following by itself, never direct. Ports, clients and identities are not touched. Returns the inbounds that were attached now."""
        self._owner(actor)
        with self.sessions() as db:
            endpoint = self._sanaei_endpoint(db, ident)
            candidates = json.loads(endpoint.route_candidates or "[]")
            if not candidates:
                return []
            current = endpoint.route_tunnel_id if endpoint.route_tunnel_id in candidates else candidates[0]
            have = set(db.scalars(select(RasInboundRoute.inbound_ref).where(RasInboundRoute.endpoint_id == endpoint.id)).all())
            made = []
            for row in self._client(endpoint).inbound_summaries():
                if row["manual"] and row["id"] not in have and not _GROUP_INBOUND.match(row["remark"]):
                    db.add(RasInboundRoute(id=uuid.uuid4().hex, endpoint_id=endpoint.id, inbound_ref=row["id"], mode="TUNNEL", tunnel_id=current, state="pending",
                                           candidates=json.dumps(candidates), switched_at=utcnow(), managed_by="oneclick", created_at=utcnow()))
                    made.append(row["id"])
            if made:
                self.directory._audit(db, actor.id, "ras.inbound.inherit", "ras_endpoint", ident, {"inbounds": made, "tunnel_id": current})
            db.commit()
        if made:
            self.sync_inbound_routes(actor, ident, managed_only=True)
        return made

    def _reconcile_default_route(self, db, endpoint) -> None:
        """Make each dedicated assignment's route row follow the panel's default, unless the Owner chose a route for it."""
        assignments = db.scalars(select(RasAssignment).where(RasAssignment.endpoint_id == endpoint.id, RasAssignment.inbound_ref == "",
                                                                  RasAssignment.sync_state != "removed")).all()
        ids = [a.id for a in assignments]
        rows = {r.assignment_id: r for r in db.scalars(select(RasRoute).where(RasRoute.assignment_id.in_(ids))).all()} if ids else {}
        for item in assignments:
            current = rows.get(item.id)
            if current is not None and not current.inherited:
                continue
            if endpoint.route_mode:
                if current is None:
                    db.add(RasRoute(id=uuid.uuid4().hex, assignment_id=item.id, mode=endpoint.route_mode, tunnel_id=endpoint.route_tunnel_id,
                                    state="pending", inherited=1, created_at=utcnow()))
                elif (current.mode, current.tunnel_id) != (endpoint.route_mode, endpoint.route_tunnel_id) or current.state == "removing":
                    current.mode, current.tunnel_id, current.state, current.last_error = endpoint.route_mode, endpoint.route_tunnel_id, "pending", ""
            elif current is not None:
                if current.applied_at is None and current.state != "blocked":
                    db.delete(current)
                else:
                    current.state = "removing"
        db.flush()

    def _protected_host(self, host: str) -> str:
        """A registered router, NAS or WireGuard node is never an installation target."""
        with self.sessions() as db:
            known = {str(a) for a in db.scalars(select(Nas.radius_source_address)).all() if a}
            known |= {str(a) for a in db.scalars(select(Nas.management_address)).all() if a}
            for server in db.scalars(select(WgServer)).all():
                known |= {server.endpoint, server.ssh_target.rsplit("@", 1)[-1].split(":")[0]}
        return "registered_router_or_nas" if host in known else ""

    def sync_endpoint(self, actor, ident: str, customer_id: str | None = None, *, scoped=False) -> dict:
        """Converge the panel with AccountingPlus. With `customer_id` only that customer's accounts are touched (routes are left as they are)."""
        return self._endpoint_call(actor, ident, "sync", customer_id, scoped=scoped)

    def remove_assignment(self, actor, ident: str, assignment_id: str) -> dict:
        self._permit(actor, "endpoint", ident)
        with self.sessions() as db:
            endpoint = db.get(RasEndpoint, ident, with_for_update=True)
            row = db.get(RasAssignment, assignment_id)
            if endpoint is None or row is None or row.endpoint_id != endpoint.id:
                raise ValueError("ras_missing")
            if row.sync_state == "removed":
                return {"ok": True, "detail": "removed", "customer_kept": True,
                        "remote_deleted": row.last_error != "remote_cleanup_unverified", "live_qualified": False}
            self.directory.visible_customer(actor, row.customer_id)
            self.directory._require(actor, "customers.edit")
            customer = db.get(Customer, row.customer_id)
            if endpoint.kind not in {"sanaei", "shahan"}:
                raise shahan.PanelError("provider_delete_unqualified")
            client = self._client(endpoint)
            if endpoint.kind == "sanaei" and row.inbound_ref:
                client.delete_client(row.remote_email or customer.username, "AccountingPlus:" + customer.id)      # the shared inbound stays
            elif endpoint.kind == "sanaei":
                route = db.scalar(select(RasRoute).where(RasRoute.assignment_id == row.id))
                if route is not None:
                    inbound = client.inbound_of(customer.id)
                    if inbound is not None:
                        # Before the inbound goes: a native delete can strip a rule's inbound and leave it global.
                        client.update_xray(lambda c: sanaei_routing.remove_route(c, _inbound_tag(inbound), row.id))
                    db.delete(route)
                client.remove_remote(row.remote_email or customer.username, "acct-" + customer.id)
            elif isinstance(client, shahan.ShahanApiClient):
                if row.remote_id:                                    # never provisioned = nothing on the panel to remove
                    client.remove(row.remote_email or customer.username, row.remote_id)       # only the account AccountingPlus created, by the id it recorded
            else:
                client.delete(row.remote_email or customer.username, "AccountingPlus:" + customer.id)   # only if it carries our marker
            row.enabled = 0
            row.sync_state = "removed"
            row.provisioning_state = "removed"
            row.last_error = ""
            row.last_readback = utcnow()
            secret_ref, row.subscription_ref = row.subscription_ref, None
            self.directory._audit(db, actor.id, "ras.remove_assignment", "ras_assignment", row.id, {
                "endpoint": endpoint.id, "customer_id": customer.id, "remote_deleted": True,
            })
            db.commit()
            self._forget_secret(secret_ref)
            return {"ok": True, "live_qualified": False, "detail": "removed", "customer_kept": True}

    def abandon_assignment(self, actor, ident: str, assignment_id: str) -> dict:
        """Retire a local placement when its unreachable panel cannot confirm cleanup."""
        if not owner_like(actor):
            raise Denied("owner_only")
        with self.sessions() as db:
            endpoint = db.get(RasEndpoint, ident, with_for_update=True)
            row = db.get(RasAssignment, assignment_id)
            if endpoint is None or row is None or row.endpoint_id != ident:
                raise ValueError("ras_missing")
            if row.sync_state != "removed":
                db.execute(delete(RasRoute).where(RasRoute.assignment_id == row.id))
                secret_ref, row.subscription_ref = row.subscription_ref, None
                row.enabled, row.sync_state, row.provisioning_state = 0, "removed", "removed"
                row.last_error, row.online_state = "remote_cleanup_unverified", "unknown"
                self.directory._audit(db, actor.id, "ras.abandon_assignment", "ras_assignment", row.id, {
                    "endpoint": ident, "customer_id": row.customer_id, "remote_deleted": False,
                })
                db.commit()
                self._forget_secret(secret_ref)
            return {"ok": True, "detail": "removed", "customer_kept": True, "live_qualified": False,
                    "remote_deleted": row.last_error != "remote_cleanup_unverified"}

    def _forget_secret(self, ref):
        if ref and self.secrets is not None:
            try:
                self.secrets.delete(ref)
            except OSError:
                pass

    def reveal_subscription(self, actor, assignment_id: str, customer_id: str | None = None) -> dict:
        self.directory._require(actor, "customers.password.reveal")
        with self.sessions() as db:
            row = db.get(RasAssignment, assignment_id)
            if row is None or row.sync_state == "removed" or not row.subscription_ref or self.secrets is None:
                raise ValueError("subscription_unavailable")
            if customer_id and row.customer_id != customer_id:
                raise Denied("out_of_scope")
            self.directory.visible_customer(actor, row.customer_id)
            customer = db.get(Customer, row.customer_id)
            group = db.get(Group, customer.group_id) if customer else None
            if group is None or row.protocol not in effective_protocols(db, customer, group) or not backend_allowed(group, "endpoint", row.endpoint_id) or row.policy_state == "excluded":
                raise ValueError("protocol_excluded")
            value = self.secrets.get(row.subscription_ref).decode()
            return {"subscription": value, "live_qualified": False}

    @sanaei_operation.batched
    def _endpoint_call(self, actor, ident: str, action: str, only_customer: str | None = None, *, scoped=False) -> dict:
        if only_customer is None:
            self._gate_panel(actor, "servers.operate", ident)
        else:
            self._permit(actor, "endpoint", ident)
            self.directory.visible_customer(actor, only_customer)
            self.directory._require(actor, "customers.edit")
        with self.sessions() as db:
            row = db.get(RasEndpoint, ident, with_for_update=True)
            if row is None:
                raise ValueError("ras_missing")
            if action == "test" and not row.credential_ref:
                return {
                    "ok": False, "kind": row.kind, "status": row.status, "action": action,
                    "live_qualified": False, "detail": "not_configured",
                }
            wanted = [RasAssignment.endpoint_id == row.id, RasAssignment.sync_state != "removed"]
            if only_customer:
                wanted.append(RasAssignment.customer_id == only_customer)
            if scoped and (row.kind != "sanaei" or not only_customer):
                return {"ok": False, "detail": "execution_scope_invalid_target"}
            if scoped:
                selection = db.scalars(select(RasAssignment).where(*wanted)).all()
                if not selection or any(not item.inbound_ref or item.policy_state == "excluded" for item in selection):
                    return {"ok": False, "detail": "execution_scope_unsupported_assignment"}
            token_mode = row.kind == "shahan" and self._auth_of(row) == "api_token"
            stamp = utcnow().isoformat()
            try:
                client = self._client(row)
                if action == "test":
                    health = client.health()
                    row.last_error = ""
                    if row.qualification != "verified":
                        row.qualification = "mock_checked" if self.transport_for else "api_checked" if isinstance(client, shahan.ShahanApiClient) else "unverified"
                    if isinstance(client, shahan.ShahanApiClient):
                        mock = bool(self.transport_for)
                        try:
                            read = {"ok": client.probe_read(), "at": stamp, "mock": mock}
                        except (shahan.PanelError, ValueError) as exc:
                            read = {"ok": False, "at": stamp, "mock": mock, "error": str(exc)[:80]}
                        self._record_api(row, auth={"ok": True, "at": stamp, "mock": mock}, read=read, metrics={key: health[key] for key in ("cpu", "memory", "disk")})
                    db.commit()
                    return {
                        "ok": True, "kind": row.kind, "status": row.status, "action": action,
                        "live_qualified": False, "detail": "authenticated",
                        "resources": _public_health(health),
                    }
                results, failed, streak = [], 0, 0
                if row.kind == "sanaei" and not only_customer:
                    self._reconcile_default_route(db, row)
                    for outcome in self._sync_inbound_routes(db, row, client):
                        results.append(outcome)
                        failed += 0 if outcome["ok"] else 1
                if scoped:
                    customer = db.get(Customer, only_customer)
                    if customer is None or customer.archived_at is not None:
                        return {"ok": False, "detail": "execution_scope_invalid_target"}
                    refs = {}
                    for item in selection:
                        refs.setdefault(item.remote_email or customer.username, set()).add(str(item.inbound_ref))
                    for email, inbounds in refs.items():
                        record = client.client_record(email)
                        if record and ((record.get("client") or {}).get("comment") != "AccountingPlus:" + customer.id
                                       or not {str(value) for value in record.get("inboundIds", [])} <= inbounds):
                            return {"ok": False, "detail": "remote_ownership_mismatch"}
                assignments = db.scalars(select(RasAssignment).where(*wanted)).all()
                for item in assignments:
                    try:
                        results.append(self._sync_one(db, actor, row, item, client))
                        streak = 0
                    except (PanelError, shahan.PanelError, ValueError) as exc:
                        reason = str(exc)[:200]
                        if reason in PANEL_LEVEL_ERRORS:
                            raise                              # the panel itself is unusable: nothing else will work
                        item.sync_state, item.last_error = "error", reason
                        if item.provisioning_state != "ready":
                            item.provisioning_state = "error"
                        results.append({"id": item.id, "detail": reason, "ok": False, "live_qualified": False, **({"panel_message": exc.message} if getattr(exc, "message", "") else {})})
                        failed, streak = failed + 1, streak + 1
                        if streak >= MAX_CONSECUTIVE_FAILURES:
                            break                              # the panel is failing every call: stop hammering it
                row.last_error = "repeated_failures" if streak >= MAX_CONSECUTIVE_FAILURES else ""
                if row.qualification != "verified":
                    row.qualification = "mock_checked" if self.transport_for else "unverified"
                self.directory._audit(db, actor.id, "ras.sync", "ras_endpoint", row.id, {
                    "count": len(results), "failed": failed, "results": [item["detail"] for item in results],
                })
                db.commit()
                return {
                    "ok": failed == 0, "kind": row.kind, "status": row.status, "action": action,
                    "live_qualified": False, "detail": "synchronized" if not failed else "partial",
                    "failed": failed, "results": results,
                }
            except (PanelError, shahan.PanelError, ValueError) as exc:
                row.last_error = str(exc)[:200]
                if token_mode and action == "test":
                    self._record_api(row, auth={"ok": False, "at": stamp, "mock": bool(self.transport_for), "error": str(exc)[:80]})
                if action != "test":
                    for item in db.scalars(select(RasAssignment).where(*wanted)).all():
                        if item.provisioning_state != "ready":
                            item.last_error = row.last_error
                            item.provisioning_state = "error"
                            item.sync_state = "error"
                db.commit()
                return {
                    "ok": False, "kind": row.kind, "status": row.status, "action": action,
                    "live_qualified": False, "detail": str(exc),
                }

    def tick_customer(self, actor, ident: str, customer_id: str, *, scoped=False, strict_presence=False) -> dict:
        """A light, frequent reconcile of ONE customer's panel clients in shared inbounds (the Multi-Login controller's tick, and the on-demand read for tests). In this panel a customer has ONE
        client (its email) attached to every protocol inbound, so: read that client once (online state, traffic), merge its traffic into the customer's shared usage once, then switch the
        client on or off only when its desired state differs. Nothing is created, no link or secret is rewritten and no other customer is touched. The desired state already contains the
        Multi-Login admission control and the shared quota."""
        self._permit(actor, "endpoint", ident)
        with self.sessions() as db:
            endpoint = db.get(RasEndpoint, ident)
            if endpoint is None or endpoint.kind != "sanaei":
                raise ValueError("ras_missing")
            if not endpoint.credential_ref:
                return {"ok": False, "detail": "not_configured"}
            customer = db.get(Customer, customer_id, with_for_update=scoped)
            group = db.get(Group, customer.group_id) if customer else None
            if customer is None or group is None:
                raise ValueError("customer_missing")
            allowed = effective_protocols(db, customer, group) if backend_allowed(group, "endpoint", endpoint.id) else set()
            items = sorted((row for row in db.scalars(select(RasAssignment).where(
                RasAssignment.endpoint_id == endpoint.id, RasAssignment.customer_id == customer.id, RasAssignment.sync_state != "removed", RasAssignment.provisioning_state == "ready")).all()
                if row.inbound_ref and row.protocol in allowed), key=lambda row: row.id)
            if scoped and not items:
                return {"ok": False, "detail": "execution_scope_unsupported_assignment"}
            clients = {}
            for item in items:
                clients.setdefault(item.remote_email or customer.username, []).append(item)
            try:
                panel = self._client(endpoint)
                reads, merged_in, merged_out = {}, 0, 0
                for email, rows in clients.items():                   # pass 1: what the panel says now (every client before any decision, so the online count is complete)
                    if scoped:
                        record = panel.client_record(email)
                        if (not record or (record.get("client") or {}).get("comment") != "AccountingPlus:" + customer.id
                                or {str(value) for value in record.get("inboundIds", [])} != {str(item.inbound_ref) for item in rows}):
                            raise PanelError("remote_ownership_mismatch")
                    observed = panel.observe(email, require_traffic=True) if strict_presence else panel.observe(email)
                    up, down = int(observed.get("up") or 0), int(observed.get("down") or 0)
                    observed_at = utcnow()
                    for item in rows:
                        item.bytes_in, item.bytes_out, item.last_readback = up, down, observed_at
                        self._apply_proxy_presence(item, observed, observed_at)
                    db.flush()
                    added = shared_usage.merge_assignment(db, rows[0], up, down)             # once per client
                    merged_in, merged_out = merged_in + added[0], merged_out + added[1]
                    reads[email] = observed
                db.refresh(customer)
                changed, audited = [], []
                for email, rows in clients.items():                   # pass 2: the desired state of the client, with those readings
                    decisions = [self.desired_state_why(db, customer, group, item) for item in rows]
                    enabled = any(flag for flag, _, _ in decisions)
                    expiry_ms = decisions[0][1]
                    reason = next((why for _, _, why in decisions if why), "") if not enabled else ""
                    observed = reads[email]
                    if bool(observed.get("enabled")) != enabled or int(observed.get("expiry_ms") or 0) != expiry_ms:
                        ownership = {"owned_inbounds": {row.inbound_ref for row in rows}} if strict_presence else {}
                        panel.ensure_client(email, rows[0].inbound_ref, enabled, expiry_ms, rows[0].traffic_limit_bytes,
                                            "AccountingPlus:" + customer.id, **ownership)
                        changed_at = utcnow()
                        if not enabled:
                            for item in rows:
                                item.online_state, item.presence_reset_at = "unknown", changed_at
                        change = {"client": "proxy", "enabled": enabled}
                        changed.append(change)
                        audited.append({**change, "reason": reason})
                if changed:
                    self.directory._audit(db, actor.id, "ras.capacity_tick", "customer", customer.id, {"endpoint": endpoint.id, "changed": audited})
                db.commit()
                return {"ok": True, "detail": "ticked", "clients": len(clients), "changed": changed, "merged_in_bytes": merged_in, "merged_out_bytes": merged_out,
                        "online": [email for email, rows in clients.items() if rows[0].online_state == "online"]}
            except (PanelError, ValueError) as exc:
                db.rollback()
                return {"ok": False, "detail": str(exc)[:200], "panel_message": getattr(exc, "message", "")}

    def tick_isolated_xray(self, actor, endpoint_id: str, customer_id: str) -> dict:
        from ng.ras import isolated_xray

        self._permit(actor, "endpoint", endpoint_id)
        with self.sessions() as db:
            endpoint = db.get(RasEndpoint, endpoint_id)
            customer = db.get(Customer, customer_id, with_for_update=True)
            group = db.get(Group, customer.group_id) if customer else None
            if (endpoint is None or endpoint.kind != "isolated_xray" or customer is None
                    or group is None or customer.archived_at is not None):
                raise ValueError("execution_scope_invalid_target")
            assignments = db.scalars(select(RasAssignment).where(
                RasAssignment.endpoint_id == endpoint_id, RasAssignment.sync_state != "removed")).all()
            if len(assignments) != 1:
                raise ValueError("isolated_xray_ownership_mismatch")
            item = assignments[0]
            if (item.customer_id != customer_id or item.protocol != "vless" or item.inbound_ref != "isolated"
                    or item.provisioning_state != "ready"):
                raise ValueError("isolated_xray_ownership_mismatch")
            binding = {"panel_id": endpoint_id, "customer_id": customer_id, "assignment_id": item.id}
            wanted, expiry, reason = self.desired_state_why(db, customer, group, item)
            hard_block = not wanted and reason != "multi_login_capacity"
            if hard_block:
                observed = isolated_xray.request("reconcile", binding, enabled=False, expiry_ms=expiry)
            else:
                observed = isolated_xray.request("observe", binding)
            item.bytes_in, item.bytes_out = observed["up"], observed["down"]
            item.online_state = "online" if observed["enabled"] and observed["online"] else "unknown"
            item.last_readback = utcnow()
            db.flush()
            shared_usage.merge_assignment(db, item, item.bytes_in, item.bytes_out)
            db.refresh(customer)
            wanted, expiry, reason = self.desired_state_why(db, customer, group, item)
            if not hard_block or observed["enabled"]:
                observed = isolated_xray.request("reconcile", binding, enabled=wanted, expiry_ms=expiry)
            if observed["enabled"] != wanted:
                raise ValueError("isolated_xray_operation_failed")
            item.bytes_in, item.bytes_out = observed["up"], observed["down"]
            item.online_state = "online" if observed["enabled"] and observed["online"] else "unknown"
            item.last_readback = utcnow()
            db.flush()
            shared_usage.merge_assignment(db, item, item.bytes_in, item.bytes_out)
            changes = []
            if observed["changed"]:
                changes.append({"client": "isolated_xray", "enabled": observed["enabled"], "reason": reason})
                self.directory._audit(db, actor.id, "ras.isolated_xray_capacity", "customer", customer_id,
                                      {"binding": binding, "changed": changes, "verified_by": "owned_process_readback",
                                       "accounting_complete": observed["accounting_complete"]})
            db.commit()
            return {"ok": True, "changed": changes}

    def proxy_presence(self) -> dict:
        """READ-ONLY presence of every proxy client: one inbound list per Sanaei panel (its clientStats carry lastOnline), applied with the same rule as a
        customer tick. No client, inbound or setting is written on any panel; only online_state / last_readback here change."""
        read, failed = 0, []
        with self.sessions() as db:
            endpoints = db.scalars(select(RasEndpoint).where(RasEndpoint.kind == "sanaei", RasEndpoint.credential_ref.is_not(None))).all()
            for endpoint in endpoints:
                rows = db.execute(select(RasAssignment, Customer.username).join(Customer, Customer.id == RasAssignment.customer_id).where(
                    RasAssignment.endpoint_id == endpoint.id, RasAssignment.sync_state != "removed", RasAssignment.enabled == 1)).all()
                if not rows:
                    continue
                try:
                    stats = {stat.get("email"): stat for inbound in self._client(endpoint).inbounds() for stat in (inbound.get("clientStats") or [])}
                except (PanelError, ValueError, OSError):
                    failed.append(endpoint.name)
                    continue
                now = utcnow()
                for item, username in rows:
                    stat = stats.get(item.remote_email or username)
                    if stat is not None:
                        self._apply_proxy_presence(item, {"enabled": stat.get("enable", True), "last_online": stat.get("lastOnline")}, now)
                        item.last_readback = now
                        read += 1
                db.commit()
        return {"panels": len(endpoints), "read": read, "failed": failed}

    @staticmethod
    def _apply_proxy_presence(item, observed, observed_at):
        if not observed.get("enabled"):
            item.online_state, item.presence_reset_at = "unknown", observed_at
            return
        seen = observed.get("last_online")
        reset_at = aware(item.presence_reset_at)
        item.online_state = ("unknown" if reset_at and isinstance(seen, int) and seen <= int(reset_at.timestamp() * 1000)
                             else online_state(seen, int(observed_at.timestamp() * 1000)))

    def client_shape(self, actor, ident: str, customer_id: str) -> dict:
        """Read-only diagnostics: the SHAPE (field names, value types, the non-secret values) of the panel's record of ONE customer's client. Never a uuid, password, auth or subscription id."""
        self._permit(actor, "endpoint", ident)
        with self.sessions() as db:
            endpoint = db.get(RasEndpoint, ident)
            if endpoint is None or endpoint.kind != "sanaei":
                raise ValueError("ras_missing")
            if not endpoint.credential_ref:
                return {"ok": False, "detail": "not_configured"}
            customer = db.get(Customer, customer_id)
            if customer is None:
                raise ValueError("customer_missing")
            email = db.scalar(select(RasAssignment.remote_email).where(RasAssignment.endpoint_id == endpoint.id, RasAssignment.customer_id == customer.id,
                                                                         RasAssignment.sync_state != "removed")) or customer.username
            try:
                return {"ok": True, **self._client(endpoint).client_shape(email)}
            except (PanelError, ValueError) as exc:
                return {"ok": False, "detail": str(exc)[:200], "panel_message": getattr(exc, "message", "")}

    def _sync_one(self, db, actor, endpoint, item, client) -> dict:
        customer = db.get(Customer, item.customer_id)
        if customer is None:
            raise ValueError("customer_missing")
        group = db.get(Group, customer.group_id)
        allowed = effective_protocols(db, customer, group) if backend_allowed(group, "endpoint", endpoint.id) else set()
        effective = effective_traffic_quota(
            customer.quota_mode, customer.traffic_quota_bytes,
            group.traffic_quota_bytes if group else None, group.quota_mode if group else None)
        translation = quota_translation(endpoint.kind, effective)
        if item.protocol not in allowed:
            item.policy_state = "excluded"
            item.last_error = "protocol_excluded"
            return {
                "id": item.id, "detail": "protocol_excluded", "customer_kept": True,
                "remote_unchanged": True, "live_qualified": False, "quota": translation,
            }
        email = item.remote_email or customer.username
        remote_ident = email
        if endpoint.kind == "shahan":
            detail, remote_ident = self._sync_shahan(db, client, customer, group, item, email, actor)
            if not isinstance(client, shahan.ShahanApiClient):
                item.online_state = "unknown"
            item.bytes_in = 0
            item.bytes_out = 0
        else:
            enabled, expiry_ms = self.desired_state(db, customer, group, item)
            limit = item.traffic_limit_bytes
            route = db.scalar(select(RasRoute).where(RasRoute.assignment_id == item.id))
            if item.inbound_ref:                                   # a chosen shared inbound: only this customer's client is touched
                detail = client.ensure_client(email, item.inbound_ref, enabled, expiry_ms, limit, "AccountingPlus:" + customer.id)
            elif route is None:
                detail = client.provision(customer.id, item.protocol, enabled, expiry_ms, email, limit)
            else:
                detail = self._sync_routed(db, client, customer, item, route, enabled, expiry_ms, email, limit)
            observed = client.observe(email)
            item.bytes_in = int(observed.get("up") or 0)
            item.bytes_out = int(observed.get("down") or 0)
            self._apply_proxy_presence(item, observed, utcnow())
            db.flush()
            if _primary_of_client(db, item, email):                # ONE client is attached to every protocol inbound and has ONE counter: it is merged once, not once per protocol
                shared_usage.merge_assignment(db, item, item.bytes_in, item.bytes_out)         # the panel client's traffic joins the customer's shared usage (the difference only)
            server = db.get(TunnelServer, endpoint.ssh_server_id) if endpoint.ssh_server_id else None
            material = tls_material(db, endpoint.ssh_server_id)
            link = _public_link(client.subscription(email, item.protocol), material["domain"] if material else (server.host if server else ""))
            if link and not _public_host(_link_host(link)):
                raise PanelError("link_not_public")                 # a loopback or private address never reaches a client
            if link and self.secrets is not None and (not item.subscription_ref or self.secrets.get(item.subscription_ref).decode()!=link):
                if item.subscription_ref:
                    self.secrets.delete(item.subscription_ref)
                item.subscription_ref = self.secrets.put(link.encode())
        item.remote_id = remote_ident
        item.remote_email = email
        item.provisioning_state = "ready"
        item.sync_state = "ready"
        item.last_error = ""
        item.sync_revision = int(item.sync_revision or 0) + 1
        item.last_readback = utcnow()
        if item.policy_state == "excluded":
            item.policy_state = ""
        return {
            "id": item.id, "detail": detail, "customer_kept": True, "live_qualified": False,
            "quota": translation,
        }

    def _sync_routed(self, db, client, customer, item, route, enabled, expiry_ms, email, limit=None) -> str:
        """Provision an assignment that has a route. Traffic must never flow before its route exists, and a tunnel that is
        not ready must never fall back to a direct exit: the inbound is switched off and the sync reports the reason."""
        existing = client.inbound_of(customer.id)
        if route.state == "removing":
            if existing is not None:
                client.update_xray(lambda c: sanaei_routing.remove_route(c, _inbound_tag(existing), item.id))
            db.delete(route)
            detail = client.provision(customer.id, item.protocol, enabled, expiry_ms, email, limit)
            if existing is not None and bool(existing.get("enable", True)) != bool(enabled):
                client.set_inbound_enabled(existing["id"], bool(enabled))      # a blocked route left it off; with no route it follows the customer
            return detail
        proxy = None
        if route.mode == "TUNNEL":
            target = self.tunnels.route_target(route.tunnel_id, db) if self.tunnels is not None else {"ready": False, "reason": "tunnel_unavailable"}
            if not target["ready"]:
                route.state, route.last_error = "blocked", target["reason"]
                if existing is not None and existing.get("enable", True):
                    client.set_inbound_enabled(existing["id"], False)
                raise PanelError("route_" + target["reason"])
            proxy = target["proxy_port"]
        created = existing is None
        if created:
            client.provision(customer.id, item.protocol, False, expiry_ms, email, limit)        # created switched off
            existing = client.inbound_of(customer.id)
            if existing is None:
                raise PanelError("route_inbound_missing")
        tag = _inbound_tag(existing)
        client.update_xray(lambda c: sanaei_routing.apply_route(c, tag, item.id, route.mode, proxy))
        detail = client.provision(customer.id, item.protocol, enabled, expiry_ms, email, limit)
        if bool(existing.get("enable", True)) != bool(enabled):
            client.set_inbound_enabled(existing["id"], bool(enabled))
        route.state, route.last_error, route.applied_at = "applied", "", utcnow()
        return "created" if created else detail

    def _placement_customers(self, db, actor, ident):
        access = self.directory._access(db, actor)
        if not access.allows("customers.read"):
            return []
        query = select(RasAssignment, Customer).join(Customer, Customer.id == RasAssignment.customer_id).where(
            RasAssignment.endpoint_id == ident)
        if access.reseller_ids is not None:
            query = query.where(Customer.reseller_id.in_(access.reseller_ids))
        if access.group_ids is not None:
            query = query.where(Customer.group_id.in_(access.group_ids))
        if access.restricted_users:
            query = query.where(Customer.owner_admin_id == actor.id)
        return db.execute(query.order_by(Customer.username)).all()

    def assignments(self, actor, ident: str) -> list[dict]:
        """Every customer placed on one panel, with what the Owner needs to run it: inbound, limit, route, state, usage."""
        self._permit(actor, "endpoint", ident)
        with self.sessions() as db:
            endpoint = db.get(RasEndpoint, ident)
            if endpoint is None:
                raise ValueError("ras_missing")
            rows = self._placement_customers(db, actor, ident)
            routes = {r.assignment_id: r for r in db.scalars(select(RasRoute).join(RasAssignment, RasAssignment.id == RasRoute.assignment_id).where(
                RasAssignment.endpoint_id == ident)).all()}
            out = []
            for item, customer in rows:
                route = routes.get(item.id)
                out.append({
                    "id": item.id, "customer_id": customer.id, "username": customer.username, "protocol": item.protocol,
                    "inbound_ref": item.inbound_ref or "", "traffic_limit_bytes": item.traffic_limit_bytes, "enabled": bool(item.enabled),
                    "sync_state": item.sync_state, "provisioning_state": item.provisioning_state, "online_state": item.online_state,
                    "bytes_in": int(item.bytes_in or 0), "bytes_out": int(item.bytes_out or 0), "last_error": item.last_error or "",
                    "last_readback": item.last_readback.isoformat() if item.last_readback else None,
                    "subscription_available": bool(item.subscription_ref), "removed": item.sync_state == "removed",
                    "route": {"mode": route.mode, "tunnel_id": route.tunnel_id, "state": route.state, "inherited": bool(route.inherited),
                              "last_error": route.last_error} if route else None,
                })
            return out

    def routes(self, actor, ident: str) -> list[dict]:
        self._permit(actor, "endpoint", ident)
        with self.sessions() as db:
            self._sanaei_endpoint(db, ident)
            rows = db.execute(select(RasRoute, RasAssignment).join(RasAssignment, RasAssignment.id == RasRoute.assignment_id)
                              .where(RasAssignment.endpoint_id == ident)).all()
            return [_route_view(route, item) for route, item in rows]

    def set_route(self, actor, ident: str, assignment_id: str, mode: str, tunnel_id: str | None = None) -> dict:
        """Choose where one assignment's traffic leaves. Recorded only; the next sync applies it (and fails closed)."""
        self._owner(actor)
        if mode not in sanaei_routing.MODES:
            raise ValueError("route_mode_invalid")
        with self.sessions() as db:
            item = self._route_assignment(db, ident, assignment_id)
            if mode == "TUNNEL":
                tunnel = db.get(Tunnel, tunnel_id or "")
                if tunnel is None or tunnel.state == "removed":
                    raise ValueError("tunnel_missing")
            elif tunnel_id:
                raise ValueError("route_mode_invalid")
            route = db.scalar(select(RasRoute).where(RasRoute.assignment_id == item.id))
            if route is None:
                route = RasRoute(id=uuid.uuid4().hex, assignment_id=item.id, created_at=utcnow())
                db.add(route)
            route.mode, route.tunnel_id, route.state, route.last_error = mode, tunnel_id if mode == "TUNNEL" else None, "pending", ""
            route.inherited = 0
            self.directory._audit(db, actor.id, "ras.route.set", "ras_assignment", item.id, {"mode": mode, "tunnel_id": tunnel_id})
            db.commit()
            db.refresh(route)
            return _route_view(route, item)

    def clear_route(self, actor, ident: str, assignment_id: str) -> dict:
        """Take the route off. A route the panel already carries is removed there on the next sync, then forgotten."""
        self._owner(actor)
        with self.sessions() as db:
            item = self._route_assignment(db, ident, assignment_id)
            route = db.scalar(select(RasRoute).where(RasRoute.assignment_id == item.id))
            if route is None:
                raise ValueError("route_missing")
            endpoint = db.get(RasEndpoint, ident)
            if endpoint.route_mode and not route.inherited:                       # the panel has a default: go back to following it
                route.mode, route.tunnel_id, route.inherited, route.state, route.last_error = (
                    endpoint.route_mode, endpoint.route_tunnel_id, 1, "pending", "")
                self.directory._audit(db, actor.id, "ras.route.clear", "ras_assignment", item.id, {"outcome": "follows_default"})
                db.commit()
                return {"ok": True, "outcome": "follows_default"}
            if route.applied_at is None and route.state != "blocked":
                db.delete(route)
                outcome = "forgotten"
            else:
                route.state, outcome = "removing", "removal_pending"
            self.directory._audit(db, actor.id, "ras.route.clear", "ras_assignment", item.id, {"outcome": outcome})
            db.commit()
            return {"ok": True, "outcome": outcome}

    def route_preview(self, actor, ident: str, assignment_id: str, mode: str, tunnel_id: str | None = None) -> dict:
        """What this route would change in the panel's Xray template. Reads the panel; writes nothing."""
        self._permit(actor, "endpoint", ident)
        if mode not in sanaei_routing.MODES:
            raise ValueError("route_mode_invalid")
        with self.sessions() as db:
            item = self._route_assignment(db, ident, assignment_id)
            endpoint = db.get(RasEndpoint, ident)
            tunnel = db.get(Tunnel, tunnel_id or "") if mode == "TUNNEL" else None
            if mode == "TUNNEL" and (tunnel is None or tunnel.state == "removed"):
                raise ValueError("tunnel_missing")
            target = self.tunnels.route_target(tunnel.id, db) if tunnel is not None and self.tunnels is not None else None
            answer = {"assignment_id": item.id, "mode": mode, "tunnel_id": tunnel_id, "writes_done": False,
                      "outbound_tag": sanaei_routing.outbound_tag(item.id) if mode == "TUNNEL" else "",
                      "tunnel_ready": bool(target and target["ready"]), "tunnel_reason": (target or {}).get("reason", ""),
                      "fails_closed": mode == "TUNNEL" and not (target and target["ready"]),
                      "order": ["create the inbound switched off if it does not exist", "write the route into the Xray template",
                                "read the template back", "enable the inbound only after the route is proven"]}
            client = self._client(endpoint)
            customer = db.get(Customer, item.customer_id)
            inbound = client.inbound_of(customer.id)
            if inbound is None:
                return {**answer, "previewable": False, "reason": "inbound_not_created_yet"}
            tag = _inbound_tag(inbound)
            before = client.xray_template()["xraySetting"]
            after = sanaei_routing.apply_route(before, tag, item.id, mode, tunnel.proxy_port if tunnel else None)
            return {**answer, "previewable": True, **sanaei_routing.describe(before, after, tag, item.id)}

    # -- inbound discovery and management (a panel's own inbounds are read-only to us; ap-* ones are ours)

    def _panel(self, actor, ident, *, write: bool):
        if write:
            self._owner(actor)
        else:
            self._gate_panel(actor, "servers.read", ident, read=True)
        with self.sessions() as db:
            endpoint = self._sanaei_endpoint(db, ident)
            db.expunge(endpoint)
        return endpoint, self._client(endpoint)

    def inbounds(self, actor, ident: str) -> list[dict]:
        """Read the panel's inbounds (discovery/readback). Settings and keys are never returned."""
        endpoint, client = self._panel(actor, ident, write=False)
        rows = client.inbound_summaries()
        with self.sessions() as db:
            counts = dict(db.execute(select(RasAssignment.inbound_ref, func.count()).where(
                RasAssignment.endpoint_id == ident, RasAssignment.inbound_ref != "", RasAssignment.sync_state != "removed"
            ).group_by(RasAssignment.inbound_ref)).all())
            routes = {r.inbound_ref: r for r in db.scalars(select(RasInboundRoute).where(RasInboundRoute.endpoint_id == ident)).all()}
        for row in rows:
            row["assigned"] = int(counts.get(row["id"], 0))
            route = routes.get(row["id"])
            row["route"] = {"mode": route.mode, "tunnel_id": route.tunnel_id, "state": route.state, "last_error": route.last_error,
                            "candidates": json.loads(route.candidates) if route.candidates else []} if route else None
        return rows

    def add_inbound(self, actor, ident: str, protocol: str, port: int, name: str, network: str = "tcp", tls: bool = False) -> dict:
        endpoint, client = self._panel(actor, ident, write=True)
        material = None
        if tls or protocol in sanaei.TLS_REQUIRED:                  # served with the server's own certificate, once it has one
            with self.sessions() as db:
                material = tls_material(db, endpoint.ssh_server_id)
            if material is None:
                raise ValueError("domain_certificate_required")
        made = client.add_inbound(protocol, port, name, network, material)
        with self.sessions() as db:
            self.directory._audit(db, actor.id, "ras.inbound.add", "ras_endpoint", ident, {"protocol": protocol, "port": port, "remark": made["remark"], "tls": bool(material)})
            db.commit()
        return made

    def set_inbound_tls(self, actor, ident: str, inbound_ref: str) -> dict:
        """Serve one of our inbounds with the server's certificate, in place: same id, port, clients and routing tag."""
        endpoint, client = self._panel(actor, ident, write=True)
        row = self._owned_inbound(client, inbound_ref)
        with self.sessions() as db:
            material = tls_material(db, endpoint.ssh_server_id)
        if material is None:
            raise ValueError("domain_certificate_required")
        outcome = client.set_inbound_tls(row["id"], material)
        with self.sessions() as db:
            self.directory._audit(db, actor.id, "ras.inbound.tls", "ras_endpoint", ident,
                                  {"inbound": row["remark"], "domain": material["domain"], "outcome": outcome})
            db.commit()
        return {"id": row["id"], "outcome": outcome, "tls_domain": material["domain"]}

    def _owned_inbound(self, client, inbound_ref):
        row = next((r for r in client.inbound_summaries() if r["id"] == str(inbound_ref)), None)
        if row is None:
            raise ValueError("inbound_missing")
        if not row["owned"]:
            raise ValueError("inbound_not_owned")                   # a panel's own inbound is never switched, routed or deleted from here
        return row

    def set_inbound_enabled(self, actor, ident: str, inbound_ref: str, enabled: bool) -> dict:
        endpoint, client = self._panel(actor, ident, write=True)
        row = self._owned_inbound(client, inbound_ref)
        client.set_inbound_enabled(row["id"], bool(enabled))
        with self.sessions() as db:
            self.directory._audit(db, actor.id, "ras.inbound.enable", "ras_endpoint", ident, {"inbound": row["remark"], "enabled": bool(enabled)})
            db.commit()
        return {"id": row["id"], "enable": bool(enabled)}

    def delete_inbound(self, actor, ident: str, inbound_ref: str, confirm_remark: str) -> dict:
        endpoint, client = self._panel(actor, ident, write=True)
        row = self._owned_inbound(client, inbound_ref)
        if confirm_remark != row["remark"]:
            raise ValueError("confirmation_mismatch")
        if row["remark"].startswith("acct-"):
            raise ValueError("inbound_dedicated")                     # a customer's own inbound goes with its assignment
        with self.sessions() as db:
            if db.scalar(select(func.count()).select_from(RasAssignment).where(
                    RasAssignment.endpoint_id == ident, RasAssignment.inbound_ref == row["id"], RasAssignment.sync_state != "removed")):
                raise ValueError("inbound_in_use")
        if row["clients"]:
            raise ValueError("inbound_has_clients")
        with self.sessions() as db:
            route = db.scalar(select(RasInboundRoute).where(RasInboundRoute.endpoint_id == ident, RasInboundRoute.inbound_ref == row["id"]))
        if route is not None:                                         # the rule goes first: a native delete can leave it global
            client.update_xray(lambda c: sanaei_routing.remove_route(c, row["tag"], _inbound_route_key(ident, row["id"])))
        client.delete_inbound(row["id"])
        with self.sessions() as db:
            if route is not None:
                db.delete(db.get(RasInboundRoute, route.id))
            self.directory._audit(db, actor.id, "ras.inbound.delete", "ras_endpoint", ident, {"inbound": row["remark"]})
            db.commit()
        return {"ok": True}

    def set_inbound_route(self, actor, ident: str, inbound_ref: str, mode: str, tunnel_id: str | None = None, candidates: list[str] | None = None) -> dict:
        """Where the traffic of one of our inbounds leaves. Recorded now, applied (and failing closed) by the next sync. `candidates` is the ordered tunnel list
        (lowest Distance first) the route then follows by itself: the failover pass keeps it on the first tunnel whose real path is in service."""
        self._owner(actor)
        if mode not in sanaei_routing.MODES:
            raise ValueError("route_mode_invalid")
        with self.sessions() as db:
            self._sanaei_endpoint(db, ident)
            if mode == "TUNNEL":
                tunnel = db.get(Tunnel, tunnel_id or "")
                if tunnel is None or tunnel.state == "removed":
                    raise ValueError("tunnel_missing")
            elif tunnel_id or candidates:
                raise ValueError("route_mode_invalid")
            if candidates:
                if tunnel_id not in candidates or len(candidates) != len(set(candidates)):
                    raise ValueError("route_mode_invalid")
                for other in candidates:
                    found = db.get(Tunnel, other)
                    if found is None or found.state == "removed":
                        raise ValueError("tunnel_missing")
            route = db.scalar(select(RasInboundRoute).where(RasInboundRoute.endpoint_id == ident, RasInboundRoute.inbound_ref == str(inbound_ref)))
            if route is None:
                route = RasInboundRoute(id=uuid.uuid4().hex, endpoint_id=ident, inbound_ref=str(inbound_ref), created_at=utcnow())
                db.add(route)
            route.mode, route.tunnel_id, route.state, route.last_error = mode, tunnel_id if mode == "TUNNEL" else None, "pending", ""
            route.candidates = json.dumps(list(candidates)) if candidates else ""
            route.managed_by = "oneclick" if candidates else ""
            if candidates:
                route.switched_at = utcnow()
            self.directory._audit(db, actor.id, "ras.inbound.route", "ras_endpoint", ident, {"inbound": str(inbound_ref), "mode": mode, "tunnel_id": tunnel_id})
            db.commit()
            return {"inbound": str(inbound_ref), "mode": mode, "tunnel_id": route.tunnel_id, "state": route.state}

    def clear_inbound_route(self, actor, ident: str, inbound_ref: str) -> dict:
        self._owner(actor)
        with self.sessions() as db:
            route = db.scalar(select(RasInboundRoute).where(RasInboundRoute.endpoint_id == ident, RasInboundRoute.inbound_ref == str(inbound_ref)))
            if route is None:
                raise ValueError("route_missing")
            if route.applied_at is None and route.state != "blocked":
                db.delete(route)
                outcome = "forgotten"
            else:
                route.state, outcome = "removing", "removal_pending"
            self.directory._audit(db, actor.id, "ras.inbound.route.clear", "ras_endpoint", ident, {"inbound": str(inbound_ref), "outcome": outcome})
            db.commit()
            return {"ok": True, "outcome": outcome}

    def sync_inbound_routes(self, actor, ident: str, managed_only: bool = False) -> list[dict]:
        """Apply the routes of an endpoint's shared inbounds (and only those: no customer is touched). `managed_only` limits it to the
        routes that follow a group's ordered tunnel list."""
        self._permit(actor, "endpoint", ident)
        with self.sessions() as db:
            row = self._sanaei_endpoint(db, ident)
            client = self._client(row)
            results = self._sync_inbound_routes(db, row, client, managed_only)
            db.commit()
            return results

    def _sync_inbound_routes(self, db, endpoint, client, managed_only: bool = False) -> list[dict]:
        """Apply the routes of our shared inbounds before any customer is touched. A tunnel that is not ready switches the inbound off."""
        results = []
        routes = db.scalars(select(RasInboundRoute).where(RasInboundRoute.endpoint_id == endpoint.id)).all()
        if managed_only:
            routes = [route for route in routes if route.candidates]
        if not routes:
            return results
        rows = {r["id"]: r for r in client.inbound_summaries()}
        for route in routes:
            row = rows.get(route.inbound_ref)
            key = _inbound_route_key(endpoint.id, route.inbound_ref)
            try:
                if row is None:
                    raise PanelError("inbound_missing")
                if not row["owned"]:
                    raise PanelError("inbound_not_owned")
                if route.state == "removing":
                    client.update_xray(lambda c: sanaei_routing.remove_route(c, row["tag"], key))
                    db.delete(route)
                    results.append({"id": route.id, "detail": "inbound_route_removed", "ok": True})
                    continue
                proxy = None
                if route.mode == "TUNNEL":
                    target = self.tunnels.route_target(route.tunnel_id, db) if self.tunnels is not None else {"ready": False, "reason": "tunnel_unavailable"}
                    if not target["ready"]:
                        route.state, route.last_error = "blocked", target["reason"]
                        if row["enable"]:
                            client.set_inbound_enabled(row["id"], False)       # fail closed
                        raise PanelError("route_" + target["reason"])
                    proxy = target["proxy_port"]
                client.update_xray(lambda c: sanaei_routing.apply_route(c, row["tag"], key, route.mode, proxy))
                if route.state == "blocked" and not row["enable"]:
                    client.set_inbound_enabled(row["id"], True)               # we switched it off; the route is proven again
                route.state, route.last_error, route.applied_at = "applied", "", utcnow()
                results.append({"id": route.id, "detail": "inbound_route_applied", "ok": True})
            except (PanelError, ValueError) as exc:
                route.last_error = str(exc)[:200]
                if route.state != "blocked":
                    route.state = "failed"
                results.append({"id": route.id, "detail": str(exc)[:200], "ok": False})
        return results

    def set_assignment_limit(self, actor, ident: str, assignment_id: str, limit: int) -> dict:
        """The traffic limit written to the panel's client for this assignment (0 = unlimited). Applied by the next sync."""
        self._owner(actor)
        if not (isinstance(limit, int) and 0 <= limit <= 10 * 1024**4):
            raise ValueError("traffic_limit_invalid")
        with self.sessions() as db:
            item = self._route_assignment(db, ident, assignment_id)
            item.traffic_limit_bytes = limit
            self.directory._audit(db, actor.id, "ras.assignment.limit", "ras_assignment", item.id, {"limit": limit})
            db.commit()
            return {"assignment_id": item.id, "traffic_limit_bytes": limit, "next": "the next sync writes it to the panel and reads it back"}

    def _sanaei_endpoint(self, db, ident):
        endpoint = db.get(RasEndpoint, ident)
        if endpoint is None:
            raise ValueError("ras_missing")
        if endpoint.kind != "sanaei":
            raise ValueError("route_unsupported")
        return endpoint

    def _route_assignment(self, db, ident, assignment_id):
        self._sanaei_endpoint(db, ident)
        item = db.get(RasAssignment, assignment_id)
        if item is None or item.endpoint_id != ident:
            raise ValueError("ras_missing")
        return item

    def _owner(self, actor) -> None:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")

    def _gate_panel(self, actor, permission: str, ident: str | None, *, read: bool = False) -> None:
        """Delegated administration of one Sanaei / Shahan panel (B31): the Owner, or an administrator with `permission` whose scope covers the panel. Without the access service it is the old
        rule (`ras.read` for reading, the Owner for everything else)."""
        if self.server_access is None:
            return self._permit(actor) if read else self._owner(actor)
        targets = [("panel", ident)] if ident else []
        if ident and not read:                                          # a panel reached through an SSH server uses that server's stored login: it must be this administrator's too
            with self.sessions() as db:
                through = db.scalar(select(RasEndpoint.ssh_server_id).where(RasEndpoint.id == ident))
            if through:
                targets.append(("server", through))
        self.server_access.authorize(actor, permission, targets, legacy_read=read)

    def _external(self, actor, address: str) -> None:
        if actor is not None and not owner_like(actor) and address:
            ensure_public_url(address)

    def _sync_shahan(self, db, client, customer, group, item, email, actor=None) -> tuple[str, str]:
        """Converge one owned Shahan user to the customer's lifecycle and prove it by reading it back.

        The service password is the customer's recoverable one; with none there is nothing to set, so the assignment
        errors instead of inventing a password. The panel's own numeric id is kept as the remote id and must match from
        then on. A panel user without our ownership marker is never touched.
        """
        enabled, expiry_ms = self.desired_state(db, customer, group, item)
        password = read_password(self.secrets, db.get(CustomerCredential, customer.id)) if self.secrets is not None else None
        if password is None:
            raise shahan.PanelError("password_unavailable")
        decision = evaluate_customer(db, customer, group, utcnow(), check_usage_unverified=False, check_online_cap=False,
                                     check_protocol=False)
        devices = max(1, min(int(decision.session_cap or 1), 100))
        if isinstance(client, shahan.ShahanApiClient):
            return self._sync_shahan_api(db, client, customer, item, email, actor, password, enabled, expiry_ms, devices)
        days = None
        if expiry_ms:
            days = max(1, min(36500, -(-(expiry_ms // 1000 - int(utcnow().timestamp())) // 86400)))
        owner = "AccountingPlus:" + customer.id
        known = item.remote_id if item.remote_id and item.remote_id.isdigit() else None
        existed = client.read(email) is not None
        user = client.converge(email, password, owner, days, devices, enabled, remote_id=known)
        try:
            links = client.subscription_links(user)
        except shahan.PanelError:
            links = []
        if links and self.secrets is not None:
            if item.subscription_ref:
                self.secrets.delete(item.subscription_ref)
            item.subscription_ref = self.secrets.put("\n".join(links).encode())
        return ("synchronized" if existed else "created"), user.ident

    def _sync_shahan_api(self, db, client, customer, item, email, actor, password, enabled, expiry_ms, devices) -> tuple[str, str]:
        """The API-token flow. Ownership is the panel's numeric user id kept in `item.remote_id`: an account that was already on the panel is never adopted. Before the
        create is sent, a random marker is saved as `pending:<marker>` (and committed): if the answer is lost, the next sync finds the account by that marker."""
        finish, days = shahan.first_connection_terms(expiry_ms, customer.relative_seconds)       # a real date, or the panel's first-connection mode (see there)
        limit = int(item.traffic_limit_bytes or 0)
        traffic_mb = -(-limit // (1024 * 1024)) if limit > 0 and client.quota_ok else None          # the panel's own unit is MB (its documentation; proved by the disposable-user test)
        if not item.remote_id:
            item.remote_id = "pending:" + _random.token_hex(12)
            db.commit()
        marker = item.remote_id[len("pending:"):] if item.remote_id.startswith("pending:") else None
        try:
            user, outcome = client.reconcile(email, password, remote_id=item.remote_id, marker=marker, finishdate=finish, devices=devices, enabled=enabled, traffic_mb=traffic_mb, days=days)
        except shahan.PanelError as exc:
            if str(exc) in OWNERSHIP_REFUSALS and actor is not None:
                self.directory._audit(db, actor.id, "ras.api.ownership_refused", "ras_assignment", item.id,
                                      {"endpoint": item.endpoint_id, "customer_id": customer.id, "code": str(exc)})
            raise
        if outcome in {"created", "recovered"} and actor is not None:
            self.directory._audit(db, actor.id, "ras.api.user_" + outcome, "ras_assignment", item.id,
                                  {"endpoint": item.endpoint_id, "customer_id": customer.id, "remote_id": user.ident})
        try:
            names = client.online_names()
        except (shahan.PanelError, ValueError):
            names = None                                             # the online list is a convenience: its failure never fails a sync
        item.online_state = "unknown" if names is None else "online" if email in names else "offline"
        links = client.subscription_links(user)
        if links and self.secrets is not None:
            if item.subscription_ref:
                self.secrets.delete(item.subscription_ref)
            item.subscription_ref = self.secrets.put("\n".join(links).encode())
        return ("created" if outcome in {"created", "recovered"} else "synchronized"), user.ident

    def api_canary(self, actor, ident: str, confirm: str, login_check=None) -> dict:
        """The disposable-user test of an API-token panel: ONE user made for the test goes through create, a duplicate create, edit, password, suspend, unsuspend
        and delete, and is always removed again. The Owner types the panel's name to start it; nothing else on the panel is read for a change or touched.
        Only a full pass enables customer writing for this token."""
        self._owner(actor)
        with self.sessions() as db:
            row = db.get(RasEndpoint, ident, with_for_update=True)
            if row is None or row.kind != "shahan":
                raise ValueError("ras_missing")
            if self._auth_of(row) != "api_token":
                raise ValueError("ras_invalid")
            if (confirm or "").strip() != row.name:
                raise ValueError("confirm_mismatch")
            stamp, mock = utcnow(), bool(self.transport_for)
            client = self._client(row)                               # the token must be accepted before anything is made
            name = "apcanary" + _random.token_hex(6)
            password = _random.token_urlsafe(18).replace("-", "a").replace("_", "b")
            result = client.canary(name, _random.token_hex(12), stamp.date(), password, login_check)
            write = {"ok": bool(result["ok"]), "at": stamp.isoformat(), "mock": mock, "marker": bool(result["marker"]), "quota": bool(result["quota"]),
                     "steps": result["steps"], "details": result["details"], "cleaned": bool(result["cleaned"])}
            self._record_api(row, write=write)
            self.directory._audit(db, actor.id, "ras.api.canary", "ras_endpoint", row.id,
                                  {"name": row.name, "ok": write["ok"], "steps": result["steps"], "details": result["details"], "marker": write["marker"], "quota": write["quota"],
                                   "cleaned": write["cleaned"], "test_username": name})
            db.commit()
            return {"ok": write["ok"], "steps": write["steps"], "details": write["details"], "marker": write["marker"], "quota": write["quota"], "cleaned": write["cleaned"], "test_username": name,
                    "detail": "canary_passed" if write["ok"] else "canary_failed", "api": self._api_view(row)}

    def panel_users(self, actor, ident: str, q: str = "") -> dict:
        """The Owner's read-only list of the users on an API-token panel, marked managed (an assignment holds its id) or not. Passwords are never read into the result.
        An account that is not managed here is never changed by AccountingPlus."""
        self._gate_panel(actor, "servers.operate", ident)
        with self.sessions() as db:
            row = db.get(RasEndpoint, ident)
            if row is None or row.kind != "shahan":
                raise ValueError("ras_missing")
            if self._auth_of(row) != "api_token":
                raise ValueError("ras_invalid")
            users = self._client(row).list_users()
            managed = {a.remote_id for a in db.scalars(select(RasAssignment).where(RasAssignment.endpoint_id == row.id, RasAssignment.sync_state != "removed")).all() if (a.remote_id or "").isdigit()}
        needle = (q or "").strip().lower()
        shown = [{**user, "managed": user["id"] in managed} for user in users if not needle or needle in user["username"].lower()]
        return {"ok": True, "total": len(users), "shown": min(len(shown), 200), "items": shown[:200], "managed": sum(1 for user in users if user["id"] in managed)}

    def desired_state(self, db, customer, group, item) -> tuple[bool, int]:
        """What the panel client should be: on only while the assignment, the customer, and the ISP chain are active.

        The traffic quota IS part of this (since schema 49): the panel client's traffic is merged into the customer's shared usage, and a customer whose shared quota is used up gets the client
        switched off at the next sync. The expiry is the customer's effective expiry, in milliseconds.
        """
        wanted, expiry, _why = self.desired_state_why(db, customer, group, item)
        return wanted, expiry

    def desired_state_why(self, db, customer, group, item, *, preview_scope=None) -> tuple[bool, int, str]:
        """`desired_state` and the first reason the client is wanted OFF ("" while it is wanted on). The enforcement preview uses this same function, so what it reports is what a sync would do."""
        decision = evaluate_customer(db, customer, group, utcnow(), check_usage_unverified=False,
                                     check_online_cap=False, check_protocol=False)
        live = decision.deny_reason not in {"disabled", "reseller_disabled", "expired", "quota_exhausted"}          # the shared quota (Classic + Proxy + WireGuard) switches the client off when it is used up
        expiry = int(decision.expires_at.timestamp() * 1000) if decision.expires_at else 0
        why = ""
        if not item.enabled:
            why = "assignment_off"
        elif not live:
            why = decision.deny_reason
        elif item.protocol not in effective_protocols(db, customer, group):
            why = "protocol_not_offered"
        elif not backend_allowed(group, "endpoint", item.endpoint_id):
            why = "server_not_allowed"
        else:
            from ng.domain.exclusive import switched_off
            if switched_off(db, customer.id, "proxy"):
                why = "connected_through_another_type"
        wanted = not why
        # Global Multi-Login, admission control (off unless the Owner turned it on): while the customer's allowance is used up by OTHER connections, this IDLE client stays off on the panel
        # so it cannot start one more. A client that is online right now is never switched off by this.
        if wanted and concurrency.capacity_denies(db, customer.id, decision.session_cap, utcnow(), "proxy", concurrency.client_key(item, customer.username),
                                                preview_scope=preview_scope):
            wanted, why = False, "multi_login_capacity"
        return wanted, expiry, why

    def drift(self, actor, ident: str) -> dict:
        """Compare one Sanaei panel with the desired state. Read only: it lists inbounds and changes nothing."""
        self._gate_panel(actor, "servers.operate", ident, read=True)
        with self.sessions() as db:
            endpoint = db.get(RasEndpoint, ident)
            if endpoint is None:
                raise ValueError("ras_missing")
            if endpoint.kind != "sanaei":
                return {"ok": False, "detail": "drift_unsupported", "kind": endpoint.kind, "live_qualified": False}
            if not endpoint.credential_ref:
                return {"ok": False, "detail": "not_configured", "kind": endpoint.kind, "live_qualified": False}
            try:
                listed = self._client(endpoint).inbounds()
            except (PanelError, ValueError) as exc:
                return {"ok": False, "detail": str(exc), "kind": endpoint.kind, "live_qualified": False}
            remote = {row.get("remark"): row for row in listed if str(row.get("remark") or "").startswith("acct-")}
            missing, mismatched, wanted, shared = [], [], set(), {}
            rows = db.scalars(select(RasAssignment).where(
                RasAssignment.endpoint_id == endpoint.id, RasAssignment.provisioning_state != "removed")).all()
            for item in rows:
                customer = db.get(Customer, item.customer_id)
                group = db.get(Group, customer.group_id) if customer else None
                if customer is None or group is None:
                    continue
                remark = "acct-" + customer.id
                wanted.add(remark)
                if item.protocol not in effective_protocols(db, customer, group) or not backend_allowed(group, "endpoint", endpoint.id) or item.provisioning_state != "ready":
                    continue                                   # not provisioned yet, or excluded: nothing to compare
                if item.inbound_ref:                           # a shared inbound: there is no per-customer inbound to look for; the inbound's client count is compared below
                    shared.setdefault(str(item.inbound_ref), set()).add(item.remote_email or customer.username)
                    continue
                row = remote.get(remark)
                enabled, expiry = self.desired_state(db, customer, group, item)
                if row is None:
                    missing.append({"assignment": item.id, "username": customer.username})
                    continue
                problems = []
                client_state = _first_client(row)           # the client entry is what sync changes, not the inbound
                if client_state is None:
                    problems.append("settings")
                else:
                    if bool(client_state.get("enable")) != enabled:
                        problems.append("enabled")
                    if int(client_state.get("expiryTime") or 0) != expiry:
                        problems.append("expiry")
                if problems:
                    mismatched.append({"assignment": item.id, "username": customer.username, "fields": problems})
            panel_inbounds = {str(row.get("id")): sanaei.summarize(row) for row in listed}
            for ref, emails in sorted(shared.items()):         # a shared inbound holds one client per customer: fewer than assigned means a customer's client is missing
                seen = panel_inbounds.get(ref)
                if seen is None:
                    mismatched.append({"inbound": ref, "fields": ["inbound_missing"], "assigned": len(emails)})
                elif seen["clients"] != len(emails):
                    mismatched.append({"inbound": ref, "remark": seen["remark"], "fields": ["clients"], "assigned": len(emails), "panel": seen["clients"]})
            orphans = sorted(remark for remark in remote if remark not in wanted)
            return {"ok": True, "kind": endpoint.kind, "checked": len(wanted) + len(shared), "missing": missing,
                    "mismatched": mismatched, "orphans": orphans, "drift": len(missing) + len(mismatched) + len(orphans),
                    "live_qualified": False}

    def contactable(self, row) -> bool:
        """True when this endpoint can be reached at all: a supported panel kind (or a test transport), or the local Xray pilot's socket."""
        if row is not None and row.kind == "isolated_xray":
            from ng.ras.isolated_xray import socket_path
            return socket_path() is not None
        return row is not None and (self.transport_for is not None or row.kind in KINDS)

    def _client(self, row, creds: dict | None = None):
        if row.kind == "sanaei" and creds is None:
            key = (id(self), row.id, row.endpoint, row.credential_ref, row.ssh_server_id)
            return sanaei_operation.cached(key, lambda: self._new_client(row))
        return self._new_client(row, creds)

    def _new_client(self, row, creds: dict | None = None):
        if creds is None:
            if not row.credential_ref or self.secrets is None:
                raise ValueError("ras_credential")
            creds = json.loads(self.secrets.get(row.credential_ref).decode())
        transport = self.transport_for(row) if self.transport_for else None
        if transport is None and row.kind in KINDS:
            if row.ssh_server_id:                              # a panel without TLS: through its own server, on its loopback address
                with self.sessions() as db:
                    server = db.get(TunnelServer, row.ssh_server_id)
                    if server is None or self.tunnels is None:
                        raise ValueError("server_missing")
                    run = self.tunnels.make_runner(server)
                transport = SshCurlTransport(sanaei_operation.shared_ssh(run) if row.kind == "sanaei" else run, row.endpoint)
            else:
                transport = sanaei_operation.https_transport(row.endpoint) if row.kind == "sanaei" else HttpsTransport(row.endpoint)
        if transport is None:
            raise ValueError("ras_invalid")                                  # an unsupported panel kind
        if row.kind == "shahan" and creds.get("auth") == "api_token":
            client = shahan.ShahanApiClient(transport, row.endpoint, creds.get("api_url") or "")
            write = self._state(row).get("write") or {}
            client.writes_enabled, client.quota_ok = bool(write.get("ok")), bool(write.get("quota"))        # nothing is written until the disposable-user test has passed on this token
            client.login_token(creds["token"])
            return client
        if row.kind == "sanaei":
            client = sanaei.SanaeiClient(transport)
        else:
            client = shahan.ShahanClient(transport)
        client.login(creds["username"], creds["password"])
        return client

    def _assignment_view(self, db, item, endpoint) -> dict:
        return {
            "id": item.id,
            "server": endpoint.name if endpoint else "",
            "kind": endpoint.kind if endpoint else "",
            "protocol": item.protocol,
            "state": item.sync_state,
            "provisioning_state": item.provisioning_state,
            "online_state": item.online_state,
            "bytes_in": int(item.bytes_in or 0),
            "bytes_out": int(item.bytes_out or 0),
            "last_error": item.last_error or "",
            "subscription_available": bool(item.subscription_ref),
            "policy_state": item.policy_state or "",
            "usage_scope": "panel_observation" if endpoint and endpoint.kind == "sanaei" else "unavailable",
            "enforcement": "unavailable",
            "live_qualified": False,
        }

    def detail(self, actor, source: str, ident: str) -> dict:
        self._permit(actor, source, ident)
        with self.sessions() as db:
            row = self._row(db, source, ident)
            if isinstance(row, Nas):
                sessions = db.scalars(select(RadiusSession).where(RadiusSession.nas_id == row.id, RadiusSession.state != "closed")
                                      .order_by(RadiusSession.started_at.desc()).limit(50)).all()
                return {
                    "id": row.id, "kind": "classic", "source": "nas", "name": row.name,
                    "status": row.status, "operational": row.status == "active",
                    "provisioning": "registered" if row.status == "active" else row.status,
                    "last_error": "",
                    "resources": {
                        "identity": row.identity_observed or "",
                        "version": row.version_observed or "",
                        "disconnect_port": row.disconnect_port,
                    },
                    # what the edit form shows; the shared secret itself is never returned, only that one is stored
                    "fields": {"name": row.name, "radius_source_address": row.radius_source_address, "management_address": row.management_address,
                               "status": row.status, "secret_set": bool(row.secret_ref), "disconnect_port": row.disconnect_port},
                    "assignments": [{"username": item.username, "state": item.state} for item in sessions],
                    "radius": self.radius_sync.row_state(row, self.radius_sync.context()) if self.radius_sync is not None else None,
                }
            if isinstance(row, WgServer):
                assignments = []
                if self.directory._permits(actor, "wireguard.read"):
                    peers = db.execute(select(WgPeer, WgPlacement, Customer.username).join(
                        WgPlacement, WgPlacement.peer_id == WgPeer.id).outerjoin(
                        Customer, Customer.id == WgPeer.customer_id).where(WgPlacement.server_id == row.id)).all()
                    for peer, placement, username in peers:
                        assignments.append({
                            "username": username or peer.name, "state": "enabled" if peer.enabled else "disabled",
                            "actual_state": placement.actual_state, "drift": placement.drift or "",
                            "handshake_seconds": placement.handshake_seconds,
                            "bytes_in": int(placement.rx_bytes or 0), "bytes_out": int(placement.tx_bytes or 0),
                            "observed_at": placement.observed_at.isoformat() if placement.observed_at else None,
                            "last_error": placement.last_error or "",
                        })
                return {
                    "id": row.id, "kind": "wireguard", "source": "wireguard", "name": row.name,
                    "status": row.status, "operational": False, "live_qualified": False,
                    "health": "connected" if row.status == "online" else (row.status or "unknown"),
                    "provisioning": "observed" if any(peer["observed_at"] for peer in assignments) else row.status,
                    "last_error": row.last_error,
                    "resources": {"identity": row.identity, "version": row.routeros_version},
                    "assignments": assignments,
                }
            token_mode = self._auth_of(row) == "api_token"
            matrix = sanaei.CAPABILITIES if row.kind == "sanaei" else shahan.API_CAPABILITIES if token_mode else shahan.CAPABILITIES
            rows = self._placement_customers(db, actor, row.id)
            assignments = []
            for item, customer in rows:
                assignments.append({
                    "id": item.id,
                    "username": customer.username if customer else "",
                    "state": item.sync_state, "protocol": item.protocol,
                    "provisioning_state": item.provisioning_state,
                    "online_state": item.online_state,
                    "bytes_in": int(item.bytes_in or 0),
                    "bytes_out": int(item.bytes_out or 0),
                    "last_error": item.last_error or "",
                    "subscription_available": bool(item.subscription_ref),
                })
            fields = {"name": row.name, "endpoint": row.endpoint, "status": row.status, "credentials_set": bool(row.credential_ref), "username": ""}
            if row.kind == "shahan":
                fields.update(auth="api_token" if token_mode else "admin_password", api_url="")
            if row.credential_ref and self.secrets is not None and owner_like(actor):
                stored = self._stored(row)
                fields["username"] = str(stored.get("username") or "")           # the login name only; the password and the token never leave the store
                if token_mode:
                    fields["api_url"] = str(stored.get("api_url") or "")
            return {
                "id": row.id, "kind": row.kind, "source": "endpoint", "name": row.name,
                "status": row.status, "operational": False, "live_qualified": False,
                "provisioning": self._token_word(row, "provisioning") if token_mode else row.qualification or "unverified",
                **(self._token_view(row) if token_mode else {}),
                "last_error": row.last_error or "",
                "capabilities": list(matrix["operations"]),
                "unavailable": list(matrix["unavailable"]),
                "fields": fields,
                "resources": {}, "assignments": assignments,
            }

    def update(self, actor, source: str, ident: str, name: str | None = None,
               endpoint: str | None = None, status: str | None = None, radius_source_address: str | None = None,
               shared_secret: str | None = None, username: str | None = None, password: str | None = None, disconnect_port: int | None = None,
               auth: str | None = None, token: str | None = None, api_url: str | None = None) -> dict:
        """Change any field the Add form has. A secret or password left blank (or omitted) is KEPT: a blank is never "erase". Nothing here writes to a
        router, to FreeRADIUS or to a panel; changing a secret or an address here does not change the other side."""
        self._permit(actor, source, ident)
        if source == "endpoint" and endpoint:
            self._external(actor, endpoint)
        if status not in {None, "active", "disabled"}:
            raise ValueError("status_invalid")
        if disconnect_port is not None and (isinstance(disconnect_port, bool) or not isinstance(disconnect_port, int) or not 0 <= disconnect_port <= 65535):
            raise ValueError("disconnect_port_invalid")
        if auth not in {None, *AUTH_METHODS}:
            raise ValueError("ras_invalid")
        token = token if token else None
        shared_secret = shared_secret if shared_secret else None
        password = password if password else None
        username = username.strip() if username and username.strip() else None
        old_refs: list[str] = []
        with self.sessions() as db:
            row = self._row(db, source, ident)
            api_row = isinstance(row, RasEndpoint) and row.kind == "shahan"
            stored = self._stored(row) if api_row else {}
            was_token = stored.get("auth") == "api_token"
            # an API-token change: a new token, a new API address, the switch to the method, or a moved panel (its pinned API address belonged to the old host)
            api_change = api_row and (token is not None or api_url is not None or auth == "api_token" or (was_token and endpoint is not None and endpoint[:255] != row.endpoint))
            if (auth is not None or token is not None or api_url is not None) and not api_row:
                raise ValueError("ras_invalid")
            if api_change and (username is not None or password is not None):
                raise ValueError("ras_invalid")                                  # one method at a time
            wants_edit = (bool(name) or endpoint is not None or radius_source_address is not None or shared_secret is not None
                          or username is not None or password is not None or api_change or (disconnect_port is not None and isinstance(row, Nas)))
            self._authorize(actor, row, edit=wants_edit, status=status is not None)
            changed: list[str] = []
            endpoint_was = row.endpoint if isinstance(row, RasEndpoint) else ""
            if name and name[:64] != row.name:
                if db.scalar(select(type(row).id).where(type(row).name == name[:64], type(row).id != row.id)):
                    raise ValueError("ras_name_taken")
                row.name = name[:64]
                changed.append("name")
            if endpoint is not None and isinstance(row, RasEndpoint):
                if endpoint[:255] != row.endpoint:
                    if row.credential_ref and not row.ssh_server_id and not endpoint.lower().startswith("https://"):
                        raise ValueError("endpoint_must_be_https")               # a login is never sent to a plain-HTTP address (as when it was registered)
                    row.endpoint = endpoint[:255]
                    changed.append("endpoint")
                    if row.status != "disabled":
                        row.status = "not_configured"
            if endpoint is not None and isinstance(row, Nas) and endpoint.strip() and endpoint.strip()[:64] != row.management_address:
                row.management_address = endpoint.strip()[:64]
                changed.append("management_address")
            if radius_source_address is not None and isinstance(row, Nas):
                address = radius_source_address.strip()
                if address != row.radius_source_address:
                    address = rc.validate_registration_address(address)             # one IPv4 host, as when the record was created
                if address != row.radius_source_address:
                    if db.scalar(select(Nas.id).where(Nas.radius_source_address == address, Nas.id != row.id)):
                        raise ValueError("address_taken")
                    if db.scalar(select(func.count()).select_from(RadiusSession).where(RadiusSession.nas_id == row.id, RadiusSession.state != "closed")):
                        raise ValueError("address_in_use")                       # its open sessions would keep reporting from the old address and be turned away
                    row.radius_source_address = address
                    changed.append("radius_source_address")
            if disconnect_port is not None and isinstance(row, Nas):
                wanted_port = disconnect_port or None                           # 0 clears: the Disconnect button then uses 3799 and automatic disconnects stop
                if wanted_port != row.disconnect_port:
                    row.disconnect_port = wanted_port
                    changed.append("disconnect_port")
            if shared_secret is not None and isinstance(row, Nas):
                rc.validate_shared_secret(shared_secret)                       # the same rule as when the record was created: technical limits only
                if self.directory.secrets is None:
                    raise ValueError("secret_store_unavailable")
                old_refs.append(row.secret_ref)
                row.secret_ref = self.directory.secrets.put(shared_secret.encode())
                changed.append("shared_secret")
            if api_change:
                if self.secrets is None:
                    raise ValueError("secret_store_unavailable")
                new_token = token or (stored.get("token") if was_token else "")
                if not new_token:
                    raise ValueError("ras_credential")                          # switching to a token needs one
                if not was_token and self._has_placements(db, row):
                    raise ValueError("auth_switch_blocked")                      # accounts made one way are not managed the other way: the customers placed here would be stranded
                keep = stored.get("api_url", "") if was_token and not (endpoint is not None and endpoint[:255] != endpoint_was) else ""
                sealed = self._api_secret(row.kind, row.endpoint, new_token, api_url if api_url is not None else keep)
                if row.credential_ref:
                    old_refs.append(row.credential_ref)
                row.credential_ref = self.secrets.put(json.dumps(sealed).encode())
                changed.append("credentials")
                row.qualification = "unverified"
                row.api_state = ""                                               # a new token or address proves nothing yet: authentication, read and the write test are done again
                row.last_error = ""
                if row.status != "disabled":
                    row.status = "unverified"
            elif (username is not None or password is not None) and isinstance(row, RasEndpoint):
                if self.secrets is None:
                    raise ValueError("secret_store_unavailable")
                if was_token and self._has_placements(db, row):
                    raise ValueError("auth_switch_blocked")
                stored = {}
                if row.credential_ref:
                    try:
                        stored = json.loads(self.secrets.get(row.credential_ref).decode())
                    except Exception:
                        stored = {}
                new_user, new_password = username or stored.get("username") or "", password or stored.get("password") or ""
                if not new_user or not new_password:
                    raise ValueError("ras_credential")                          # one half alone cannot make a login: the other half must already be stored
                if not row.ssh_server_id and not (endpoint if endpoint is not None else row.endpoint).lower().startswith("https://"):
                    raise ValueError("endpoint_must_be_https")
                if row.credential_ref:
                    old_refs.append(row.credential_ref)
                row.credential_ref = self.secrets.put(json.dumps({"username": new_user, "password": new_password}).encode())
                changed.append("credentials")
                row.api_state = ""
                row.qualification = "unverified"
                row.last_error = ""
                if row.status != "disabled":
                    row.status = "unverified"
            if status == "disabled":
                if row.status != "disabled":
                    changed.append("status")
                row.status = "disabled"
            elif status == "active" and row.status == "disabled":
                changed.append("status")
                if isinstance(row, RasEndpoint):
                    row.status = "not_configured"
                elif isinstance(row, WgServer):
                    row.status = "unknown"
                else:
                    row.status = "active"
            if isinstance(row, Nas):
                self.directory._audit(db, actor.id, "nas.update", "nas", row.id,
                                      {"name": row.name, "status": row.status, "changed": changed,
                                       **({"radius_source_address": row.radius_source_address} if "radius_source_address" in changed else {}),
                                       **({"disconnect_port": row.disconnect_port} if "disconnect_port" in changed else {})})
                if "shared_secret" in changed:
                    self.directory._audit(db, actor.id, "nas.secret_change", "nas", row.id, {"name": row.name})          # that it changed, never the value
            elif isinstance(row, RasEndpoint) and changed:
                self.directory._audit(db, actor.id, "ras.endpoint.update", "ras_endpoint", row.id, {"name": row.name, "changed": changed})
            db.commit()
            result = {"id": row.id, "status": row.status, "name": row.name, "changed": changed, "secret_changed": "shared_secret" in changed,
                      "credentials_changed": "credentials" in changed,
                      "warnings": rc.secret_warnings(shared_secret) if "shared_secret" in changed else []}
            if isinstance(row, Nas) and self.radius_sync is not None:
                ctx = self.radius_sync.context()
                if changed and (row.id in ctx["selected"] or row.id in ctx["active"] or row.status == "active"):
                    # the Owner's save reaches FreeRADIUS by itself (a new secret, address or an enabled router); a disabled router stays as FreeRADIUS has it
                    result["radius_activation"] = self.radius_sync.auto_activate(actor, include=[row.id] if row.status == "active" else [])
                    ctx = self.radius_sync.context()
                result["radius"] = self.radius_sync.row_state(row, ctx)
        for ref in old_refs:                                                     # after the commit: a failed commit must not lose the secret that is still in use
            try:
                (self.directory.secrets if isinstance(row, Nas) else self.secrets).delete(ref)
            except Exception:
                pass                                                             # an orphan file in the store is harmless and unreachable
        return result

    @staticmethod
    def _endpoint_blockers(db, ident):
        blockers = []
        for kind, model, conditions in (
            ("assignments", RasAssignment, (RasAssignment.endpoint_id == ident, RasAssignment.sync_state != "removed")),
            ("inbound_routes", RasInboundRoute, (RasInboundRoute.endpoint_id == ident,)),
        ):
            count = db.scalar(select(func.count()).select_from(model).where(*conditions))
            if count:
                blockers.append({"kind": kind, "count": int(count)})
        return blockers

    def delete_plan(self, actor, source: str, ident: str) -> dict:
        """What deleting this record would do, for the confirmation dialog. Changes nothing."""
        self._permit(actor, source, ident)
        with self.sessions() as db:
            row = self._row(db, source, ident)
            self._authorize(actor, row, delete=True)
            plan = {"id": row.id, "source": source, "name": row.name, "status": row.status, "identity": {}, "blockers": [], "kept": [], "outcome": "remove",
                    "affected": []}
            if isinstance(row, Nas):
                plan["kind"] = "classic"
                plan["identity"] = {"radius_source_address": row.radius_source_address, "management_address": row.management_address}
                open_rows = db.scalars(select(RadiusSession).where(RadiusSession.nas_id == row.id, RadiusSession.state != "closed")
                                       .order_by(RadiusSession.started_at.desc()).limit(10)).all()
                open_count = db.scalar(select(func.count()).select_from(RadiusSession).where(RadiusSession.nas_id == row.id, RadiusSession.state != "closed")) or 0
                if open_count:
                    plan["blockers"].append({"kind": "open_sessions", "count": int(open_count)})
                    plan["affected"] = [item.username for item in open_rows if item.username]
                if self.radius_sync is not None:
                    plan["radius"] = self.radius_sync.row_state(row, self.radius_sync.context())     # the Owner's deletion then removes the client (RadiusSync.auto_activate)
                refs = self._nas_references(db, row.id)
                for key in ("history_sessions", "groups", "admin_grants"):
                    if refs[key]:
                        plan["kept"].append({"kind": key, "count": refs[key]})
            elif isinstance(row, WgServer):
                plan["kind"] = "wireguard"
                plan["identity"] = {"endpoint": row.endpoint}
                placed = db.scalar(select(func.count()).select_from(WgPlacement).where(WgPlacement.server_id == row.id)) or 0
                if placed:
                    plan["blockers"].append({"kind": "wireguard_peers", "count": int(placed)})
            else:
                plan["kind"] = row.kind
                plan["identity"] = {"endpoint": row.endpoint}
                plan["blockers"] = self._endpoint_blockers(db, row.id)
            if plan["blockers"]:
                plan["outcome"] = "blocked"
            elif plan["kept"]:
                plan["outcome"] = "disable"                    # the record stays, switched off: history and settings that point at it are not deleted
            plan["can_disable"] = row.status != "disabled"
            return plan

    def remove(self, actor, source: str, ident: str) -> dict:
        self._permit(actor, source, ident)
        with self.sessions() as db:
            row = self._row(db, source, ident)
            self._authorize(actor, row, delete=True)
            if isinstance(row, Nas):
                open_count = db.scalar(select(func.count()).select_from(RadiusSession).where(
                    RadiusSession.nas_id == row.id, RadiusSession.state != "closed"))
                if open_count:
                    raise ValueError("ras_in_use")
                if self._nas_referenced(db, row.id):
                    # it has history or is named by a group or an administrator: keep the record, switched off
                    row.status = "disabled"
                    self.directory._audit(db, actor.id, "nas.disable", "nas", row.id, {"name": row.name, "reason": "referenced"})
                    db.commit()
                    return {"ok": True, "removed": False, "status": "disabled", "kept": "referenced"}
                ref = row.secret_ref
                gone = row.id
                managed = db.get(NasManagement, row.id)                       # its management row (and sealed password) go with it, before the RAS itself
                managed_ref = managed.secret_ref if managed is not None else None
                if managed is not None:
                    db.delete(managed)
                    db.flush()
                self.directory._audit(db, actor.id, "nas.delete", "nas", row.id, {"name": row.name})
                db.delete(row)
                db.commit()
                activation = None
                if self.radius_sync is not None:
                    try:
                        self.radius_sync.forget_deleted(gone)
                        activation = self.radius_sync.auto_activate(actor)      # the Owner's deletion takes the FreeRADIUS client and firewall rule away too
                    except Exception:
                        pass
                if managed_ref and self.directory.secrets is not None:
                    try:
                        self.directory.secrets.delete(managed_ref)
                    except Exception:
                        pass
                try:
                    if self.directory.secrets is not None and ref:
                        self.directory.secrets.delete(ref)
                except Exception:           # the record is gone; an orphan secret file is harmless and never reachable
                    pass
                return {"ok": True, "removed": True, "radius_activation": activation}
            if isinstance(row, WgServer):
                placed = db.scalar(select(func.count()).select_from(WgPlacement).where(WgPlacement.server_id == row.id))
                if placed:
                    raise ValueError("ras_in_use")
                db.execute(delete(WgMember).where(WgMember.server_id == row.id))
                self.directory._audit(db, actor.id, "wireguard.server.delete", "wg_server", row.id, {"name": row.name})
                db.delete(row)
                db.commit()
                return {"ok": True, "removed": True, "router_interface_kept": True}
            row = db.get(RasEndpoint, row.id, with_for_update=True)
            if row is None:
                raise ValueError("ras_missing")
            if self._endpoint_blockers(db, row.id):
                raise ValueError("ras_in_use")
            retired = select(RasAssignment.id).where(RasAssignment.endpoint_id == row.id,
                                                      RasAssignment.sync_state == "removed")
            db.execute(delete(RasRoute).where(RasRoute.assignment_id.in_(retired)))
            refs = [ref for ref in db.scalars(select(RasAssignment.subscription_ref).where(
                RasAssignment.id.in_(retired))) if ref]
            db.execute(delete(RasAssignment).where(RasAssignment.id.in_(retired)))
            refs.append(row.credential_ref)
            self.directory._audit(db, actor.id, "ras.endpoint.delete", "ras_endpoint", row.id, {"name": row.name, "kind": row.kind})
            if self.server_access is not None:
                self.server_access.forget(db, "panel", row.id)
            db.delete(row)
            db.commit()
            for ref in refs:
                self._forget_secret(ref)
            return {"ok": True, "removed": True, "customers_deleted": 0}

    def _authorize(self, actor, row, *, edit: bool = False, status: bool = False, delete: bool = False) -> None:
        """Changing or removing a record needs the matching permission for that kind of record; viewing is not enough. A combined request
        needs every permission it uses. None of these writes to a router."""
        if isinstance(row, Nas):
            for needed, wanted in (("nas.edit", edit), ("nas.status", status), ("nas.delete", delete)):
                if wanted:
                    self.directory._require(actor, needed)
            allowed = self.directory.nas_limit(actor)
            if allowed is not None and row.id not in allowed:
                raise Denied("out_of_scope")
        elif isinstance(row, WgServer):
            for needed, wanted in (("wireguard.edit", edit or status), ("wireguard.delete", delete)):
                if wanted:
                    self.wireguard._permit(actor, needed)           # router inventory is global and holds keys; the WireGuard rules apply
        else:
            self._gate_panel(actor, "servers.delete" if delete else "servers.edit", row.id)       # a panel record holds credentials and provisions customers

    def _nas_references(self, db, nas_id: str) -> dict:
        history = int(db.scalar(select(func.count()).select_from(RadiusSession).where(RadiusSession.nas_id == nas_id)) or 0)
        needle = f"nas:{nas_id}"
        groups = sum(1 for value in db.scalars(select(Group.permitted_ras).where(Group.permitted_ras.is_not(None))).all() if needle in (value or ""))
        grants = int(db.scalar(select(func.count()).select_from(AdminGrant).where(AdminGrant.perm_value.like(f"%{nas_id}%"))) or 0)
        return {"history_sessions": history, "groups": groups, "admin_grants": grants}

    def _nas_referenced(self, db, nas_id: str) -> bool:
        return any(self._nas_references(db, nas_id).values())

    def _row(self, db, source: str, ident: str):
        model = {"wireguard": WgServer, "endpoint": RasEndpoint}.get(source, Nas if source in {"nas", "classic"} else None)
        if model is None:
            raise ValueError("ras_invalid")
        row = db.get(model, ident)
        if row is None:
            raise ValueError("ras_missing")
        return row

    def _permit(self, actor, source: str | None = None, ident: str | None = None) -> None:
        if source == "endpoint" and ident and self.server_access is not None:
            return self.server_access.authorize(actor, "servers.read", [("panel", ident)], legacy_read=True)
        self.directory._require(actor, "ras.read")


_GROUP_INBOUND = re.compile(r"^ap-(vless|vmess|trojan|shadowsocks)-[0-9a-f]{6}$")      # a group's own inbound (ap-<protocol>-<policy key>): its route is the group's, never the panel's


def _inbound_route_key(endpoint_id: str, inbound_ref: str) -> str:
    return uuid.uuid5(uuid.NAMESPACE_URL, f"acctplus:{endpoint_id}:{inbound_ref}").hex


def _inbound_tag(row: dict) -> str:
    tag = row.get("tag")
    if not isinstance(tag, str) or not tag:
        raise PanelError("route_inbound_tag_missing")
    return tag


def _route_view(route, item) -> dict:
    return {"assignment_id": route.assignment_id, "customer_id": item.customer_id, "protocol": item.protocol, "mode": route.mode,
            "inherited": bool(route.inherited), "tunnel_id": route.tunnel_id, "state": route.state, "last_error": route.last_error,
            "applied_at": route.applied_at.isoformat() if route.applied_at else None}


def _first_client(inbound) -> dict | None:
    try:
        clients = sanaei._object(inbound.get("settings")).get("clients") or []
    except AttributeError:
        return None
    return clients[0] if clients and isinstance(clients[0], dict) else None


_LOOPBACK = {"localhost", "127.0.0.1", "::1"}


def _public_link(link: str, host: str) -> str:
    """A panel reached over SSH on its loopback builds its links with that loopback name. A client needs the server's own
    address instead. Only a loopback host is replaced; any other host in the link is left as the panel wrote it."""
    if not link or not host:
        return link
    shown = f"[{host}]" if ":" in host else host
    try:
        if link.startswith("vmess://"):
            body = json.loads(base64.b64decode(link[8:] + "=" * (-len(link[8:]) % 4)))
            if not isinstance(body, dict) or body.get("add") not in _LOOPBACK:
                return link
            body["add"] = host
            return "vmess://" + base64.b64encode(json.dumps(body, separators=(",", ":")).encode()).decode()
        parts = urlsplit(link)
        if parts.hostname not in _LOOPBACK:
            return link
        userinfo, at, _hostport = parts.netloc.rpartition("@")
        port = f":{parts.port}" if parts.port else ""
        return urlunsplit(parts._replace(netloc=f"{userinfo}{at}{shown}{port}"))
    except ValueError:
        return link


def _link_host(link: str) -> str:
    try:
        if link.startswith("vmess://"):
            body = json.loads(base64.b64decode(link[8:] + "=" * (-len(link[8:]) % 4)))
            return str(body.get("add") or "") if isinstance(body, dict) else ""
        return urlsplit(link).hostname or ""
    except ValueError:
        return ""


_INTERNAL = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/8", "224.0.0.0/4",
    "fc00::/7", "fe80::/10", "::1/128", "::/128", "ff00::/8"))


def _public_host(host: str) -> bool:
    """False for a name or address a client outside the server could never use: empty, loopback, private (RFC 1918/4193), CGNAT,
    link-local. The documentation ranges are not on any real network and are allowed, so lab addresses still work."""
    if not host or host in _LOOPBACK or host.endswith(".localhost"):
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return True
    return not any(address in network for network in _INTERNAL if network.version == address.version)


def _public_health(health) -> dict:
    if not isinstance(health, dict):
        return {}
    allowed = {"panelVersion", "authenticated", "apiUrl", "cpu", "memory", "disk"}
    return {key: health[key] for key in allowed if key in health}


def _primary_of_client(db, item, email: str) -> bool:
    """Is `item` the assignment through which its panel client's traffic is merged? One client (one email) is attached to every protocol inbound and has one counter, so only the assignment
    with the lowest id of that client merges it."""
    first = db.scalar(select(func.min(RasAssignment.id)).where(
        RasAssignment.endpoint_id == item.endpoint_id, RasAssignment.customer_id == item.customer_id, RasAssignment.sync_state != "removed",
        or_(RasAssignment.remote_email == email, RasAssignment.remote_email.is_(None))))
    return first is None or first == item.id
