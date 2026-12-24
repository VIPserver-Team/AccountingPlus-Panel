"""Proxy and WireGuard services for the customer app, and revocable subscription links.

A service is offered only when its backend has finished provisioning: a proxy assignment needs a stored link whose
scheme matches the protocol, and a WireGuard peer needs a router readback that shows it enabled. The group's protocol
policy still decides which protocols a customer may see. Panels and routers are never contacted from here.
"""

import base64
import hashlib
import json
import re
import secrets as randomness
import socket
from urllib.parse import urlsplit
from datetime import timedelta

from sqlalchemy import select

from ng.business.services import effective_protocols, backend_allowed
from ng.domain.admission import evaluate_customer
from ng.domain.rbac import Denied
from ng.models import (ClientSubscription, Customer, Group, RasAssignment, RasEndpoint, WgPeer, WgPlacement, WgGroup, WgMember, WgServer)
from ng.timeutil import utcnow

PROXY_SCHEMES = {"vless": "vless://", "vmess": "vmess://", "trojan": "trojan://", "shadowsocks": "ss://"}
SSH_HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_SAME_HOST: dict = {}


def proxy_items(db, secrets, customer, allowed: set) -> list[dict]:
    """Proxy services of one customer. Each item carries `uri` only when it is ready to hand out."""
    items = []
    rows = db.scalars(select(RasAssignment).where(
        RasAssignment.customer_id == customer.id, RasAssignment.enabled == 1,
        RasAssignment.protocol.in_(tuple(PROXY_SCHEMES))).order_by(RasAssignment.created_at)).all()
    for row in rows:
        if row.protocol not in allowed or row.policy_state == "excluded":
            continue
        if not backend_allowed(db.get(Group, customer.group_id), "endpoint", row.endpoint_id):
            continue
        endpoint = db.get(RasEndpoint, row.endpoint_id)
        uri = _link(secrets, row)
        ready = (row.provisioning_state == "ready" and uri is not None
                 and uri.startswith(PROXY_SCHEMES[row.protocol]))
        items.append({
            "id": "px-" + row.id, "protocol": row.protocol, "state": "READY" if ready else "PENDING",
            "label": f"{endpoint.name if endpoint else 'Proxy'} {row.protocol}", "uri": uri if ready else None})
    return items


def ssh_items(db, secrets, customer, allowed: set) -> list[dict]:
    """SSH services (a Shahan panel account) of one customer. An item is READY only when AccountingPlus created the account and read it back (`ready`), and the panel's own delivery link
    names a host and port that belong to that panel. The login handed out is the account AccountingPlus made: the assignment's remote name and the customer's own password (read when
    the profile is delivered, never kept here). A link whose host is not the panel's own is never trusted: the customer's password would go to it."""
    if "ssh" not in allowed:
        return []
    group = db.get(Group, customer.group_id)
    items = []
    rows = db.scalars(select(RasAssignment).join(RasEndpoint, RasEndpoint.id == RasAssignment.endpoint_id).where(
        RasAssignment.customer_id == customer.id, RasAssignment.enabled == 1, RasAssignment.protocol == "ssh",
        RasAssignment.sync_state != "removed", RasEndpoint.kind == "shahan").order_by(RasAssignment.created_at)).all()
    for row in rows:
        if row.policy_state == "excluded" or not backend_allowed(group, "endpoint", row.endpoint_id):
            continue
        endpoint = db.get(RasEndpoint, row.endpoint_id)
        target = ssh_target(_link(secrets, row), endpoint.endpoint if endpoint else "")
        ready = row.provisioning_state == "ready" and row.sync_state == "ready" and target is not None and bool(row.remote_email)
        items.append({"id": "ssh-" + row.id, "protocol": "ssh", "state": "READY" if ready else "PENDING",
                      "label": f"SSH {endpoint.name if endpoint else ''}".strip(),
                      "host": target[0] if ready else None, "port": target[1] if ready else None, "username": row.remote_email if ready else None})
    return items


def ssh_target(links: str | None, panel_url: str):
    """(host, port) from the panel's `ssh://user:pass@host:port#tag` link, or None. The login inside the link is ignored. The host must be the panel's own host name or an address that
    host name resolves to (checked once per ten minutes), so a tampered link cannot redirect a customer's password."""
    if not links:
        return None
    line = next((x.strip() for x in links.splitlines() if x.strip().startswith("ssh://")), "")
    if not line:
        return None
    try:
        parsed = urlsplit(line)
        host, port = (parsed.hostname or ""), (parsed.port or 22)
    except ValueError:
        return None
    panel_host = (urlsplit(panel_url or "").hostname or "").lower()
    if not SSH_HOST.fullmatch(host) and ":" not in host or not 1 <= port <= 65535 or not panel_host:
        return None
    return (host, port) if _same_host(host.lower(), panel_host) else None


def _same_host(host: str, panel_host: str) -> bool:
    if host == panel_host:
        return True
    key = (host, panel_host)
    cached = _SAME_HOST.get(key)
    if cached and cached[1] > utcnow().timestamp():
        return cached[0]
    try:
        theirs = {info[4][0] for info in socket.getaddrinfo(host, None)}
        ours = {info[4][0] for info in socket.getaddrinfo(panel_host, None)}
        same = bool(theirs & ours)
    except OSError:
        same = False
    _SAME_HOST[key] = (same, utcnow().timestamp() + 600)
    return same


def wireguard_items(db, customer, allowed: set) -> list[dict]:
    if "wireguard" not in allowed:
        return []
    items = []
    for peer in db.scalars(select(WgPeer).where(WgPeer.customer_id == customer.id).order_by(WgPeer.created_at)).all():
        if peer.policy_state == "excluded" or not backend_allowed(db.get(Group, customer.group_id), "wireguard", peer.group_id):
            continue
        states = db.scalars(select(WgPlacement.actual_state).where(WgPlacement.peer_id == peer.id,
            WgPlacement.drift == "", WgPlacement.last_error == "")).all()
        backend_group = db.get(WgGroup, peer.group_id)
        ready = bool(peer.enabled) and bool(backend_group and backend_group.enabled) and "enabled" in states
        if backend_group and backend_group.address_mode == "routed_hosts":
            ready = ready and bool(backend_group.endpoint_domain) and bool(db.scalar(
                select(WgPlacement.id).join(WgMember, WgMember.server_id == WgPlacement.server_id)
                .join(WgServer, WgServer.id == WgPlacement.server_id).where(WgPlacement.peer_id == peer.id,
                    WgPlacement.actual_state == "enabled", WgPlacement.drift == "", WgPlacement.last_error == "",
                    WgMember.group_id == peer.group_id, WgMember.active == 1, WgServer.status == "ready")))
        items.append({"id": "wg-" + peer.id, "protocol": "wireguard", "label": "WireGuard",
                      "state": "READY" if ready else "PENDING", "peer_id": peer.id})
    return items


def _link(secrets, row):
    if not row.subscription_ref:
        return None
    try:
        return secrets.get(row.subscription_ref).decode().strip()
    except KeyError:
        return None


class SubscriptionDelivery:
    """Per-customer subscription token: random, revocable, stored hashed for lookup and in the secret store to re-show."""

    def __init__(self, sessions, secrets, directory, limiter, clock=utcnow, wireguard=None):
        self.sessions, self.secrets, self.directory, self.limiter, self.clock = sessions, secrets, directory, limiter, clock
        self.wireguard = wireguard

    def _may_reveal(self, actor, customer_id: str) -> None:
        """Same rule as a password reveal: permission, the administrator's scope, and owned-customer restriction."""
        self.directory._require(actor, "customers.password.reveal")
        customer = self.directory.visible_customer(actor, customer_id)
        with self.directory._session() as db:
            if self.directory._access(db, actor).restricted_passwords and customer.owner_admin_id != actor.id:
                raise Denied("out_of_scope")

    def issue(self, actor, customer_id: str, rotate: bool = False) -> dict:
        self._may_reveal(actor, customer_id)
        with self.sessions() as db:
            row = db.get(ClientSubscription, customer_id)
            token = None
            if row is not None and row.revoked_at is None and not rotate:
                try:
                    token = self.secrets.get(row.secret_ref).decode()
                except KeyError:
                    token = None                                    # the stored token was lost: issue a new one
            if token is None:
                token = randomness.token_urlsafe(32)
                ref = self.secrets.put(token.encode())
                old = None
                if row is None:
                    db.add(ClientSubscription(customer_id=customer_id, token_hash=_digest(token), secret_ref=ref,
                                              generation=1, created_at=self.clock()))
                else:
                    old = row.secret_ref
                    row.token_hash, row.secret_ref, row.generation = _digest(token), ref, row.generation + 1
                    row.created_at, row.revoked_at = self.clock(), None
                self.directory._audit(db, actor.id, "delivery.subscription_issue", "customer", customer_id,
                                      {"rotated": row is not None})
                db.commit()
                if old:
                    self.secrets.delete(old)
            else:
                self.directory._audit(db, actor.id, "delivery.subscription_reveal", "customer", customer_id, {})
                db.commit()
        return {"path": "/api/sub/" + token, "token_set": True}

    def revoke(self, actor, customer_id: str) -> dict:
        self._may_reveal(actor, customer_id)
        with self.sessions() as db:
            row = db.get(ClientSubscription, customer_id)
            if row is None or row.revoked_at is not None:
                return {"revoked": False}
            row.revoked_at = self.clock()
            self.directory._audit(db, actor.id, "delivery.subscription_revoke", "customer", customer_id, {})
            db.commit()
        return {"revoked": True}

    def _throttle(self, token: str) -> None:
        """A live token is limited per token only. Unknown tokens share one miss budget, so a flood of random tokens
        (the link is anonymous) answers 429 to the flood and never to a real subscriber."""
        digest = _digest(token)
        with self.sessions() as db:
            known = db.scalar(select(ClientSubscription.customer_id).where(
                ClientSubscription.token_hash == digest, ClientSubscription.revoked_at.is_(None))) is not None
        self.limiter([("sub:" + digest[:32], 60)] if known else [("sub-miss", 600)])

    def fetch(self, token: str) -> tuple[str, dict]:
        """The subscription body for a token, or ValueError('not_found'). Every refusal looks the same."""
        self._throttle(token)
        with self.sessions() as db:
            row = db.scalar(select(ClientSubscription).where(
                ClientSubscription.token_hash == _digest(token), ClientSubscription.revoked_at.is_(None)))
            customer = db.get(Customer, row.customer_id) if row is not None else None
            if customer is None or customer.status != "active":
                raise ValueError("not_found")
            group = db.get(Group, customer.group_id)
            decision = evaluate_customer(db, customer, group, self.clock(), check_usage_unverified=False,
                                         check_online_cap=False, check_protocol=False)
            if decision.deny_reason in {"disabled", "reseller_disabled", "expired"}:
                raise ValueError("not_found")
            try:
                allowed = effective_protocols(db, customer, group)
            except ValueError:
                allowed = set()
            uris = [item["uri"] for item in proxy_items(db, self.secrets, customer, allowed) if item["uri"]]
            if not uris:
                raise ValueError("not_found")
            expire = int(decision.expires_at.timestamp()) if decision.expires_at else 0
        body = base64.b64encode("\n".join(uris).encode()).decode()
        return body, {"Subscription-Userinfo": f"upload=0; download=0; total=0; expire={expire}",
                      "Profile-Update-Interval": "12"}


    def manifest(self, token: str) -> dict:
        """One stable document per customer: the proxy subscription, and every ready WireGuard node as its own profile.

        The WireGuard profiles are independent: the client picks one. No transparent fail-over between nodes is promised.
        """
        self._throttle(token)
        with self.sessions() as db:
            row = db.scalar(select(ClientSubscription).where(
                ClientSubscription.token_hash == _digest(token), ClientSubscription.revoked_at.is_(None)))
            customer = db.get(Customer, row.customer_id) if row is not None else None
            if customer is None or customer.status != "active":
                raise ValueError("not_found")
            group = db.get(Group, customer.group_id)
            decision = evaluate_customer(db, customer, group, self.clock(), check_usage_unverified=False,
                                         check_online_cap=False, check_protocol=False)
            if decision.deny_reason in {"disabled", "reseller_disabled", "expired"}:
                raise ValueError("not_found")
            try:
                allowed = effective_protocols(db, customer, group)
            except ValueError:
                allowed = set()
            proxies = len([item for item in proxy_items(db, self.secrets, customer, allowed) if item["uri"]])
            peers = [p.id for p in db.scalars(select(WgPeer).where(WgPeer.customer_id == customer.id)).all()
                     if "wireguard" in allowed and backend_allowed(group, "wireguard", p.group_id) and p.policy_state != "excluded" and p.enabled]
            username = customer.username
            expire = int(decision.expires_at.timestamp()) if decision.expires_at else 0
        profiles = []
        if self.wireguard is not None:
            for peer_id in peers:
                try:
                    peer_profiles = self.wireguard.profiles_for(peer_id)
                except ValueError:
                    continue
                for profile in peer_profiles:
                    if profile["state"] == "enabled":                   # a router readback has seen it enabled
                        profiles.append({"service_id": "wg-" + peer_id, "node": profile["name"], "endpoint": profile["endpoint"], "config": profile["config"],
                                         "qr_png_base64": profile["qr_png_base64"]})
        if not proxies and not profiles:
            raise ValueError("not_found")
        return {"format": "accountingplus-subscription", "version": 1,
                "user": {"username": username, "status": "active", "expires_at": expire or None},
                "proxy": {"subscription": f"/api/sub/{token}", "links": proxies}, "wireguard": profiles,
                "note": "a configured group domain delivers one shared-identity WireGuard profile; automatic endpoint failover is not guaranteed"}


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()
