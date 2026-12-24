"""What a customer ALREADY has: Classic VPN (account, server addresses, an existing OpenVPN profile), WireGuard (the provisioned configuration and QR for each server) and
Sanaei / Proxy (the provisioned links and their QR, and the customer's existing subscription link). ONE builder, `snapshot`, serves the Customers page popups (an administrator)
and the customer's personal page (the link holder): both read the live service engines on every request, so nothing is a stored copy and a service added or removed later
shows up (or disappears) by itself.

Strictly a read: building it never creates, rotates or changes anything (no key, no UUID, no password, no subscription, no peer, no panel account, no inbound, no charge).
Who may look is the configuration permissions: `customers.config.view` to see, `customers.config.download` to take a file, and the plaintext password (and the shared L2TP key)
only with `customers.password.reveal`; all inside the administrator's own customer scope and owned-customers restriction. The answer is never cached (the route sets no-store)
and never stored; the audit trail keeps who looked at which customer and which service, never a secret.
"""

import json

from sqlalchemy import select

from ng.business.services import FAMILIES, backend_allowed, effective_protocols
from ng.clientapi import endpoint_assignment
from ng.clientapi.app_servers import IKEV2_PORT, L2TP_PORT, SSTP_PORT, normalize_item
from ng.domain.credentials import read_password
from ng.models import (
    ClientSettings, ClientSubscription, Customer, CustomerCredential, Group, RasAssignment, RasEndpoint, Reseller, WgGroup, WgPeer,
)

SERVICES = ("classic_vpn", "wireguard", "proxy")

# How to connect by hand when no importable profile exists (a genuine QR import format exists only for WireGuard and the Sanaei links): which client, which fields.
INSTRUCTIONS = {
    "l2tp": "l2tp_steps", "sstp": "sstp_steps", "openvpn": "openvpn_steps", "ikev2": "ikev2_steps",
}


def render_ovpn(template: dict, endpoints: list[dict]) -> str:
    """The Owner's uploaded profile as a file again: its (already validated) directives, one `remote` per enabled endpoint, and its inline blocks. The customer's own
    username and password are NOT written into it (the client asks for them: `auth-user-pass`)."""
    lines = [" ".join(row) for row in template.get("directives", [])]
    for e in endpoints:
        if e.get("enabled", True):
            lines.append(f"remote {e['hostname']} {e['port']} {e.get('transport', 'udp')}")
    for name, body in template.get("inline", {}).items():
        lines += [f"<{name}>", body, f"</{name}>"]
    return "\n".join(lines) + "\n"


def can_reveal(access, actor, customer) -> bool:
    """The plaintext password (and the shared L2TP key): the credential permission, inside the owned-customers restriction."""
    return access.allows("customers.password.reveal") and (not access.restricted_passwords or customer.owner_admin_id == actor.id)


class ServiceDetails:
    def __init__(self, sessions, directory, wireguard, subscriptions, secrets):
        self.sessions, self.directory, self.wireguard, self.subscriptions, self.secrets = sessions, directory, wireguard, subscriptions, secrets

    # -- an administrator's popup

    def can_reveal(self, access, actor, customer) -> bool:
        return can_reveal(access, actor, customer)

    def view(self, actor, customer_id: str, service: str) -> dict:
        if service not in SERVICES:
            raise ValueError("service_invalid")
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            self.directory._demand_customer(db, actor, customer, "customers.config.view")        # permission + the administrator's own customers
            access = self.directory._access(db, actor)
            reveal = self.can_reveal(access, actor, customer)
            group = db.get(Group, customer.group_id)
            allowed = effective_protocols(db, customer, group)
            isp = db.get(Reseller, customer.reseller_id)
            out = {"service": service, "customer": {"id": customer.id, "username": customer.username, "status": customer.status,
                                                     "isp": isp.name if isp else "", "group": group.name if group else ""},
                   "can": {"download": access.allows("customers.config.download"), "password": reveal}}
            body = self.snapshot(db, customer, group, allowed, service, include_secret=reveal)
            out.update(body)
            self.directory._audit(db, actor.id, "customer.service_view", "customer", customer.id,
                                  {"service": service, "username": customer.username, "items": len(body.get("items", []))})
            db.commit()
            return out

    def download(self, actor, customer_id: str, kind: str, ref: str = "", index: int = 0) -> tuple[str, str]:
        """One existing configuration file: a WireGuard `.conf` (`ref` = the peer, `index` = the server) or the Owner's OpenVPN profile. Built from what is stored; nothing is generated."""
        if kind not in {"wireguard", "openvpn"}:
            raise ValueError("service_invalid")
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            self.directory._demand_customer(db, actor, customer, "customers.config.view")
            self.directory._demand_customer(db, actor, customer, "customers.config.download")
            group = db.get(Group, customer.group_id)
            allowed = effective_protocols(db, customer, group)
            name, text = self.file_of(db, customer, allowed, kind, ref, index)
            self.directory._audit(db, actor.id, "customer.config_download", "customer", customer.id, {"kind": kind, "username": customer.username})
            db.commit()
            return name, text

    # -- the one builder (an administrator's popup AND the customer's personal page)

    def snapshot(self, db, customer, group, allowed, service: str, include_secret: bool = False, include_psk: bool = False, for_customer: bool = False) -> dict:
        """`include_secret`: the customer's own password. `include_psk`: the Owner's SHARED L2TP/IPsec key, which an administrator's popup never carries (it is every customer's
        key, not this customer's); only the customer's own page, when the Owner let it show credentials, prints it (the Android app hands the same key to the customer)."""
        if service == "classic_vpn":
            return self._classic(db, customer, group, allowed, include_secret, include_psk, for_customer)
        return {"wireguard": self._wireguard, "proxy": self._proxy}[service](db, customer, group, allowed, include_secret)

    def file_of(self, db, customer, allowed, kind: str, ref: str = "", index: int = 0) -> tuple[str, str]:
        base = "".join(c if c.isalnum() or c in "._-" else "_" for c in customer.username) or "customer"
        if kind == "wireguard":
            if "wireguard" not in allowed:
                raise ValueError("config_not_available")
            peer = db.get(WgPeer, ref) if ref else db.scalar(select(WgPeer).where(WgPeer.customer_id == customer.id).order_by(WgPeer.created_at))
            if peer is None or peer.customer_id != customer.id:
                raise ValueError("config_not_available")
            profiles = self.wireguard.config_for(peer.id)["profiles"]               # builds the text from the stored key; changes nothing
            if not 0 <= index < len(profiles):
                raise ValueError("config_not_available")
            server = "".join(c if c.isalnum() or c in "._-" else "_" for c in profiles[index]["name"])
            return f"{base}-{server}.conf", profiles[index]["config"]
        cfg = db.get(ClientSettings, "default")
        refs = json.loads(cfg.secret_refs_json or "{}") if cfg is not None else {}
        if "openvpn" not in allowed or "openvpn_template" not in refs:
            raise ValueError("config_not_available")
        item = next((normalize_item(i) for i in json.loads(cfg.services_json or "[]") if i.get("protocol") == "openvpn" and i.get("enabled", True)), None)
        if item is None:
            raise ValueError("config_not_available")
        template = json.loads(self.secrets.get(refs["openvpn_template"]).decode())
        return f"{base}.ovpn", render_ovpn(template, item.get("endpoints", []))

    # -- Classic VPN: the account and where to connect

    def _classic(self, db, customer, group, allowed, include_secret, include_psk=False, for_customer=False) -> dict:
        secret = read_password(self.secrets, db.get(CustomerCredential, customer.id))
        protocols = sorted(allowed & FAMILIES["classic_vpn"])
        row = db.get(ClientSettings, "default")
        refs = json.loads(row.secret_refs_json or "{}") if row is not None else {}
        services = [normalize_item(item) for item in json.loads(row.services_json or "[]")] if row is not None else []
        items = []
        given = endpoint_assignment.assign(db, customer.id, set(protocols))             # the customer's two L2TP / two SSTP addresses: stored, stable (the caller commits)
        for item in services:
            if not item.get("enabled", True) or item.get("protocol") not in protocols:
                continue
            protocol = item["protocol"]
            if protocol == "openvpn":
                addresses = [{"host": e["hostname"], "port": e["port"], "transport": e["transport"]} for e in item.get("endpoints", []) if e.get("enabled", True)]
            elif "servers" in item:
                port = (item.get("port") or L2TP_PORT) if protocol == "l2tp" else None
                addresses = [{"host": s["hostname"], "port": port, "transport": ""} for s in item.get("servers", []) if s.get("enabled", True)]
            else:
                addresses = [{"host": item.get("hostname", ""), "port": item.get("port"), "transport": ""}]
            entry = {"id": item["id"], "label": item.get("label", ""), "protocol": protocol, "auth": item.get("auth", ""), "addresses": addresses,
                     "steps": INSTRUCTIONS.get(protocol, ""), "profile": None, "psk": None,
                     "port": {"l2tp": item.get("port") or L2TP_PORT, "sstp": SSTP_PORT, "ikev2": IKEV2_PORT}.get(protocol),
                     "ca_pem": item.get("ca_certificate") if for_customer and protocol in ("sstp", "ikev2") else None}   # a PUBLIC certificate, for the customer's own device only
            if protocol in given:
                entry["assigned"], entry["shortage"], entry["published"] = given[protocol]["servers"], given[protocol]["shortage"], given[protocol]["published"]
            if protocol == "ikev2":                                                        # the identity each IKEv2 server must prove (its own name, unless an approved one is set)
                entry["identities"] = {s["hostname"]: s.get("remote_id") or s["hostname"] for s in item.get("servers", []) if s.get("enabled", True)}
            if protocol == "openvpn" and "openvpn_template" in refs:
                entry["profile"] = {"kind": "openvpn", "available": True}                    # the Owner's uploaded file: downloaded through its own permission
            if protocol == "l2tp" and include_psk:
                from ng.clientapi.app_servers import l2tp_psk_ref
                def key_of(host):
                    try:
                        return self.secrets.get(l2tp_psk_ref(refs, host)).decode() if l2tp_psk_ref(refs, host) else None
                    except KeyError:
                        return None
                entry["psk"] = key_of("")                                          # the shared key, when one is set
                for server in entry.get("assigned") or []:
                    server["psk"] = key_of(server["host"])                         # each subdomain's own key (else the shared one)
            items.append(entry)
        return {"username": customer.username, "password": secret if include_secret else None, "password_available": secret is not None,
                "password_hidden": secret is not None and not include_secret, "protocols": protocols, "items": items,
                "status": "ok" if protocols else "not_enabled"}

    # -- WireGuard: the configuration already provisioned for each server (read, never regenerated)

    def _wireguard(self, db, customer, group, allowed, include_secret=False) -> dict:
        peers = db.scalars(select(WgPeer).where(WgPeer.customer_id == customer.id).order_by(WgPeer.created_at)).all()
        items = []
        for peer in peers:
            wg_group = db.get(WgGroup, peer.group_id)
            entry = {"peer_id": peer.id, "group": wg_group.name if wg_group else "", "address": peer.tunnel_address, "enabled": bool(peer.enabled),
                     "status": "ok", "reason": "", "profiles": [], "shared_endpoint": False}
            try:
                delivered = self.wireguard.config_for(peer.id)               # builds the text from the stored key; changes nothing
                entry["profiles"] = [{"name": p["name"], "endpoint": p["endpoint"], "state": p["state"], "config": p["config"], "qr_png_base64": p["qr_png_base64"]}
                                     for p in delivered["profiles"]]
                entry["shared_endpoint"] = bool(delivered.get("shared_endpoint"))
            except ValueError as exc:                                         # config_not_ready, group_endpoint_required, ...: the real reason, not an empty box
                entry["status"], entry["reason"] = "unavailable", str(exc)
            items.append(entry)
        return {"username": customer.username, "items": items, "status": "ok" if items else "not_provisioned",
                "allowed": "wireguard" in allowed}

    # -- Sanaei / Proxy: the links already provisioned, and the existing subscription link

    def _proxy(self, db, customer, group, allowed, include_secret=False) -> dict:
        from ng.wireguard.service import _qr
        rows = db.execute(select(RasAssignment, RasEndpoint).join(RasEndpoint, RasEndpoint.id == RasAssignment.endpoint_id).where(
            RasAssignment.customer_id == customer.id, RasAssignment.sync_state != "removed", RasEndpoint.kind == "sanaei")
            .order_by(RasEndpoint.name, RasAssignment.protocol)).all()
        items = []
        for assignment, endpoint in rows:
            link, reason = None, assignment.last_error or ""
            if not assignment.subscription_ref:
                reason = reason or "link_not_available_yet"
            elif assignment.protocol not in allowed or not backend_allowed(group, "endpoint", assignment.endpoint_id) or assignment.policy_state == "excluded":
                reason = "protocol_excluded"
            else:
                try:
                    link = self.secrets.get(assignment.subscription_ref).decode()
                except KeyError:
                    reason = "link_lost"
            items.append({"assignment_id": assignment.id, "panel": endpoint.name, "protocol": assignment.protocol, "state": assignment.provisioning_state,
                          "sync": assignment.sync_state, "ready": bool(assignment.enabled) and assignment.provisioning_state == "ready"
                          and assignment.sync_state in {"ready", "synced"},
                          "online": assignment.online_state, "reason": reason, "link": link,
                          "qr_png_base64": _qr(link) if link else None})
        subscription = db.get(ClientSubscription, customer.id)
        token_path = None
        if subscription is not None and subscription.revoked_at is None:         # only an existing one: viewing never issues or rotates a subscription
            try:
                token_path = "/api/sub/" + self.secrets.get(subscription.secret_ref).decode()
            except KeyError:
                token_path = None
        return {"username": customer.username, "items": items, "subscription_path": token_path,
                "status": "ok" if items else "not_provisioned", "allowed": bool(allowed & FAMILIES["proxy"])}
