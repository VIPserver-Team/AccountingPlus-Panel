"""VPN configurations an authorized administrator ATTACHES to one existing customer (Customers -> Manage VPN configurations).

An attached configuration belongs to the customer's canonical record (never a new customer) and is delivered through that customer's own authorized account: it appears on the personal link and in
the app's service list for as long as the customer's subscription allows managed services. It is NOT an AccountingPlus-provisioned account: the server it points at may be external, so nothing here claims
AccountingPlus counts its traffic or can enforce its expiry, and removing the attachment deletes only this row and its sealed text, never a panel client, a WireGuard peer or any other server-side object.
Locally imported profiles on a phone are a different thing and never come here.

Every operation needs `customers.config.manage` (the Owner / GOD always) and the customer inside the administrator's scope; reading the text back (QR, copy) is audited. The text is sealed in the secret store.
"""
import json
import re
import uuid
from urllib.parse import urlsplit

from sqlalchemy import select

from ng.domain.rbac import Denied
from ng.models import Customer, CustomerConfig
from ng.timeutil import aware, utcnow

PROXY_SCHEMES = {"vless": "vless", "vmess": "vmess", "trojan": "trojan", "ss": "shadowsocks"}
MAX_TEXT = 64 * 1024
MAX_PER_CUSTOMER = 20
HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$|^\[?[0-9A-Fa-f:.]{2,45}\]?$")
KEY = re.compile(r"^[A-Za-z0-9+/]{43}=$")
# What the customer's APP can take into its service list (a proxy link or a WireGuard file). The rest (an OpenVPN profile, a subscription address, SSTP / IKEv2 connection details) is stored and shown
# on the customer's personal link only: the app has no list entry for it, and nothing here pretends otherwise.
DELIVERED = frozenset({"vless", "vmess", "trojan", "shadowsocks", "wireguard"})
QR_CAPABLE = frozenset({"vless", "vmess", "trojan", "shadowsocks", "wireguard", "subscription"})
# SSTP and IKEv2 are entered as connection details (a form in the panel) and kept as one small JSON document: only these keys, nothing else
CONNECTION_KEYS = {"sstp": {"kind", "server", "port", "username", "password", "tls_name", "ca_pem"}, "ikev2": {"kind", "server", "remote_id", "username", "password", "ca_pem"}}


def _connection(kind: str, data: dict) -> tuple[str, dict]:
    """SSTP / IKEv2 connection details: a server, the customer's own credentials, optionally a TLS name / remote ID and a CA certificate. The summary never carries the password."""
    code = f"config_bad_{kind}"
    if not isinstance(data, dict) or set(data) - CONNECTION_KEYS[kind]:
        raise ValueError(code)
    server = str(data.get("server") or "").strip()
    user, password = str(data.get("username") or "").strip(), str(data.get("password") or "")
    if not HOST.fullmatch(server) or not user or not password or len(user) > 128 or len(password) > 256:
        raise ValueError(code)
    port = None
    if kind == "sstp":
        try:
            port = int(data.get("port") or 443)
        except (TypeError, ValueError):
            raise ValueError(code) from None
        if not 1 <= port <= 65535:
            raise ValueError(code)
    for key in ("tls_name", "remote_id"):
        value = str(data.get(key) or "").strip()
        if len(value) > 253 or any(ch.isspace() for ch in value) or any(ord(ch) < 32 for ch in value):
            raise ValueError(code)
    ca = str(data.get("ca_pem") or "").strip()
    if ca and ("BEGIN CERTIFICATE" not in ca or "PRIVATE KEY" in ca or len(ca) > 16 * 1024):
        raise ValueError(code)                                                   # a CA certificate only: never a private key, and bounded
    return kind, {"server": f"{server}:{port}" if port else server, "username": user}


def readable(protocol: str, text: str) -> str:
    """How the customer's own page (and the administrator's Show / Copy) presents a configuration: SSTP / IKEv2 details as labelled lines, everything else as it is."""
    if protocol not in CONNECTION_KEYS:
        return text
    try:
        data = json.loads(text)
    except ValueError:
        return text
    lines = [f"Server: {data.get('server', '')}"]
    if protocol == "sstp":
        lines.append(f"Port: {data.get('port') or 443}")
    if data.get("remote_id"):
        lines.append(f"Remote ID: {data['remote_id']}")
    if data.get("tls_name"):
        lines.append(f"Certificate name: {data['tls_name']}")
    lines += [f"Username: {data.get('username', '')}", f"Password: {data.get('password', '')}"]
    if data.get("ca_pem"):
        lines += ["CA certificate:", str(data["ca_pem"]).strip()]
    return "\n".join(lines)


def classify(text: str) -> tuple[str, dict]:
    """(protocol, non-secret summary) of a configuration text, or ValueError(code). Only what can be told from the text itself: nothing is contacted."""
    body = (text or "").strip()
    if not body or len(body) > MAX_TEXT:
        raise ValueError("config_empty" if not body else "config_too_large")
    lower = body.lower()
    scheme = body.split("://", 1)[0].lower() if "://" in body.split("\n", 1)[0] else ""
    if scheme in PROXY_SCHEMES:
        if "\n" in body.strip():
            raise ValueError("config_one_link")
        parts = urlsplit(body)
        host = parts.hostname or ""
        port = parts.port
        if scheme == "vmess":
            return "vmess", {"server": "(base64 link)", "transport": "vmess"} if not host else {"server": f"{host}:{port}"}
        if not HOST.fullmatch(host) or not port or not (1 <= port <= 65535):
            if scheme == "ss" and "@" not in body:
                return "shadowsocks", {"server": "(encoded link)"}
            raise ValueError("config_bad_link")
        return PROXY_SCHEMES[scheme], {"server": f"{host}:{port}"}
    if "[interface]" in lower:
        keys = {}
        for raw in body.splitlines():
            name, sep, value = raw.partition("=")
            if sep:
                keys[name.strip().lower()] = value.strip()
        if not KEY.match(keys.get("privatekey", "")) or not KEY.match(keys.get("publickey", "")):
            raise ValueError("config_bad_wireguard")
        endpoint = keys.get("endpoint", "")
        if not endpoint:
            raise ValueError("config_bad_wireguard")
        if any(word in lower for word in ("postup", "predown", "postdown", "preup", "saveconfig")):
            raise ValueError("config_unsafe")
        return "wireguard", {"server": endpoint, "address": keys.get("address", "")}
    if re.search(r"(^|\n)\s*client\b", lower) and "remote" in lower and "<ca>" in lower:
        if re.search(r"(^|\n)\s*(server|push|dh|tls-server|script-security|up|down|plugin)\b", lower):
            raise ValueError("config_unsafe")
        remote = re.search(r"(?im)^\s*remote\s+(\S+)\s*(\d+)?", body)
        return "openvpn", {"server": f"{remote.group(1)}:{remote.group(2) or 1194}" if remote else ""}
    if body.startswith("{"):
        try:
            data = json.loads(body)
        except ValueError:
            raise ValueError("config_unrecognized") from None
        kind = data.get("kind") if isinstance(data, dict) else None
        if kind in CONNECTION_KEYS:
            return _connection(kind, data)
        raise ValueError("config_unrecognized")
    if scheme in ("https", "http"):                                              # a proxy SUBSCRIPTION address: one https URL (the host is all that is shown; the token in it stays sealed)
        parts = urlsplit(body)
        if "\n" in body or scheme != "https" or not HOST.fullmatch(parts.hostname or "") or parts.username or parts.password:
            raise ValueError("config_bad_subscription")
        return "subscription", {"server": parts.hostname + (f":{parts.port}" if parts.port else "")}
    raise ValueError("config_unrecognized")


class CustomerConfigs:
    def __init__(self, sessions, directory, secrets):
        self.sessions, self.directory, self.secrets = sessions, directory, secrets

    def _customer(self, db, actor, customer_id: str, permission: str = "customers.config.manage") -> Customer:
        customer = db.get(Customer, customer_id)
        self.directory._demand_customer(db, actor, customer, permission)
        if customer.status in ("archived", "deleting"):
            raise ValueError("customer_missing")
        return customer

    @staticmethod
    def _view(row) -> dict:
        return {"id": row.id, "customer_id": row.customer_id, "protocol": row.protocol, "name": row.name, "summary": json.loads(row.summary_json or "{}"), "source": row.source,
                "enabled": bool(row.enabled), "created_at": aware(row.created_at).isoformat(), "updated_at": aware(row.updated_at).isoformat(),
                "delivered": row.protocol in DELIVERED}                          # the app's service list takes proxies and WireGuard; the rest is stored and shown on the personal link (OpenVPN is downloadable)

    def list(self, actor, customer_id: str) -> dict:
        with self.sessions() as db:
            customer = self._customer(db, actor, customer_id)
            rows = db.scalars(select(CustomerConfig).where(CustomerConfig.customer_id == customer.id).order_by(CustomerConfig.created_at)).all()
            return {"customer": customer.username, "items": [self._view(r) for r in rows],
                    "note": "attached_not_counted"}

    def add(self, actor, customer_id: str, text: str, name: str | None = None) -> dict:
        protocol, summary = classify(text)
        with self.sessions() as db:
            customer = self._customer(db, actor, customer_id)
            held = db.scalars(select(CustomerConfig.id).where(CustomerConfig.customer_id == customer.id)).all()
            if len(held) >= MAX_PER_CUSTOMER:
                raise ValueError("config_too_many")
            title = (name or "").strip()[:60] or f"{protocol} {summary.get('server', '')}".strip()[:60]
            ref = self.secrets.put(text.strip().encode())
            now = utcnow()
            row = CustomerConfig(id=uuid.uuid4().hex[:24], customer_id=customer.id, protocol=protocol, name=title, secret_ref=ref, summary_json=json.dumps(summary), source="external",
                                 enabled=1, created_by=actor.id, created_at=now, updated_at=now)
            db.add(row)
            self.directory._audit(db, actor.id, "customer.config_attach", "customer", customer.id, {"config": row.id, "protocol": protocol})
            try:
                db.commit()
            except Exception:
                self.secrets.delete(ref)
                raise
            return self._view(row)

    def update(self, actor, customer_id: str, config_id: str, name: str | None = None, text: str | None = None, enabled: bool | None = None) -> dict:
        new_protocol = new_summary = None
        if text is not None:
            new_protocol, new_summary = classify(text)
        with self.sessions() as db:
            customer = self._customer(db, actor, customer_id)
            row = db.get(CustomerConfig, config_id)
            if row is None or row.customer_id != customer.id:
                raise ValueError("config_missing")
            old_ref = None
            if name is not None:
                row.name = name.strip()[:60] or row.name
            if enabled is not None:
                row.enabled = 1 if enabled else 0
            if text is not None:
                if new_protocol != row.protocol:
                    raise ValueError("config_protocol_change")                   # a different protocol is a different configuration: remove and add
                old_ref, row.secret_ref = row.secret_ref, self.secrets.put(text.strip().encode())
                row.summary_json = json.dumps(new_summary)
            row.updated_at = utcnow()
            self.directory._audit(db, actor.id, "customer.config_update", "customer", customer.id, {"config": row.id, "text_changed": text is not None})
            db.commit()
            if old_ref:
                self.secrets.delete(old_ref)
            return self._view(row)

    def remove(self, actor, customer_id: str, config_id: str) -> dict:
        with self.sessions() as db:
            customer = self._customer(db, actor, customer_id)
            row = db.get(CustomerConfig, config_id)
            if row is None or row.customer_id != customer.id:
                raise ValueError("config_missing")
            ref = row.secret_ref
            db.delete(row)
            self.directory._audit(db, actor.id, "customer.config_remove", "customer", customer.id, {"config": config_id})
            db.commit()
        self.secrets.delete(ref)                                                 # only this configuration's own sealed text: nothing on any server is touched
        return self.list(actor, customer_id)

    def reveal(self, actor, customer_id: str, config_id: str) -> dict:
        """The configuration text itself (for the QR and Copy). Audited; the response is never cached."""
        with self.sessions() as db:
            customer = self._customer(db, actor, customer_id)
            row = db.get(CustomerConfig, config_id)
            if row is None or row.customer_id != customer.id:
                raise ValueError("config_missing")
            text = self.secrets.get(row.secret_ref).decode()
            self.directory._audit(db, actor.id, "customer.config_reveal", "customer", customer.id, {"config": row.id})
            db.commit()
            return {"id": row.id, "protocol": row.protocol, "name": row.name, "text": text, "readable": readable(row.protocol, text), "qr": row.protocol in QR_CAPABLE}


def attached_items(db, secrets, customer) -> list[dict]:
    """The attached configurations the customer's app may be given: proxy links and WireGuard, enabled ones. Same shape as the other `extras` of the client API snapshot."""
    items = []
    for row in db.scalars(select(CustomerConfig).where(CustomerConfig.customer_id == customer.id, CustomerConfig.enabled == 1, CustomerConfig.protocol.in_(sorted(DELIVERED)))
                          .order_by(CustomerConfig.created_at)).all():
        try:
            text = secrets.get(row.secret_ref).decode()
        except Exception:                                                         # a missing sealed text is a configuration that cannot be handed out, never a failure of the whole list
            continue
        item = {"id": "cx-" + row.id, "protocol": row.protocol, "label": row.name, "state": "READY"}
        item.update({"conf": text} if row.protocol == "wireguard" else {"uri": text})
        items.append(item)
    return items
