"""The server lists of the customer app's SSTP and IKEv2 services: only SUBDOMAINS.

The Owner adds subdomains and nothing else. The ports are fixed (SSTP 443; IKEv2 UDP 500, with 4500 for NAT-T chosen by the IKEv2 engine), the certificate
authority and the authentication method belong to the service (the approved configuration that already exists), and the identity a server must prove is
its own subdomain (the SSTP TLS name, the IKEv2 remote ID). Nothing here weakens that: the app still verifies the certificate chain and the identity.

Stored shape of an `sstp` / `ikev2` entry of `client_settings.services_json`:
    {"id", "protocol", "label", "enabled", "auth", "ca_certificate",
     "servers": [{"hostname": "s1.example.com", "enabled": true}, ...]}
An entry written before this model (one `hostname`, `port`, `server_name` / `remote_id`) is read as a list with that one server; where its identity differs from
its hostname (an IP address with a TLS name, the live SSTP entry) the identity is kept on the server as `server_name` / `remote_id`, so nothing that works today
changes until the Owner edits the list. OpenVPN is not here: its remotes come from the uploaded `.ovpn`.
"""

import ipaddress
import re

SSTP_PORT = 443
IKEV2_PORT = 500
L2TP_PORT = 1701
LISTED = ("sstp", "ikev2")
SERVER_LISTS = ("l2tp", "sstp", "ikev2")          # the protocols that carry a list of published server addresses (L2TP and SSTP: two per customer)
MAX_SERVERS = 20
HOST = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_IDENTITY = {"sstp": "server_name", "ikev2": "remote_id"}


def identity_key(protocol: str) -> str:
    return _IDENTITY[protocol]


def is_ip(host: str) -> bool:
    return bool(IPV4.match(host))


# Addresses that are the Owner's own infrastructure or no address at all: never published to customers (management networks, tunnels, loopback, link-local, multicast).
_INTERNAL = tuple(ipaddress.ip_network(n) for n in ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
                                                    "240.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"))


def is_internal_address(address) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip.version == net.version and ip in net for net in _INTERNAL)


def _host(value) -> str:
    if not isinstance(value, str) or not HOST.fullmatch(value.strip()):
        raise ValueError("client_service_invalid")
    host = value.strip().lower()
    if is_ip(host):
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            raise ValueError("client_service_invalid") from None
        if is_internal_address(address):                               # a customer-facing list never names internal infrastructure (private, loopback, link-local, ...)
            raise ValueError("private_address")
    elif host in {"localhost"} or host.endswith((".local", ".internal", ".lan", ".localdomain")):
        raise ValueError("private_address")
    return host


def _server(raw, protocol: str) -> dict:
    """One validated server: a subdomain (or an address: always for L2TP, which has no TLS identity to prove; for SSTP / IKEv2 only with an approved identity), its on/off switch,
    an optional display label and weight, and an identity override only when given. `health` is never taken from a submission (see `carry_health`)."""
    if not isinstance(raw, dict):
        raise ValueError("client_service_invalid")
    host = _host(raw.get("hostname"))
    key = _IDENTITY.get(protocol)
    given = raw.get(key) if key else None
    identity = None
    if given not in (None, ""):
        if not isinstance(given, str) or len(given) > 253 or not HOST.fullmatch(given.strip()):
            raise ValueError("client_service_invalid")
        if given.strip().lower() != host:
            identity = given.strip().lower()
    if key and is_ip(host) and identity is None:
        raise ValueError("client_service_invalid")                     # an address proves nothing: it needs the approved identity, a subdomain does not
    out = {"hostname": host, "enabled": bool(raw.get("enabled", True))}
    label = raw.get("label")
    if label not in (None, ""):
        if not isinstance(label, str) or len(label.strip()) > 64 or any(ord(c) < 32 for c in label):
            raise ValueError("client_service_invalid")
        out["label"] = label.strip()
    weight = raw.get("weight", 1)
    if isinstance(weight, bool) or not isinstance(weight, int) or not 1 <= weight <= 100:
        raise ValueError("client_service_invalid")
    if weight != 1:
        out["weight"] = weight
    if identity:
        out[key] = identity
    return out


def clean_servers(raw: dict, protocol: str) -> list[dict]:
    """The validated server list of an entry the Owner (or a script) submitted, in the new or the old shape."""
    if "port" in raw and raw["port"] is not None:                      # a legacy port is ignored (the ports are fixed) but a nonsense one is still refused
        port = raw["port"]
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ValueError("client_service_invalid")
    if "servers" in raw:
        servers = raw["servers"]
        if not isinstance(servers, list) or len(servers) > MAX_SERVERS:
            raise ValueError("client_service_invalid")
        cleaned = [_server(item, protocol) for item in servers]
    elif protocol == "l2tp":
        cleaned = [_server({"hostname": raw.get("hostname"), "enabled": True}, protocol)]       # the old shape: one host
    else:
        key = _IDENTITY[protocol]
        if not raw.get(key):
            raise ValueError("client_service_invalid")                  # the old shape always carried its identity
        cleaned = [_server({k: raw[k] for k in ("hostname", "enabled", key) if k in raw}, protocol)]       # (the entry's own `label` is the SERVICE's name, not a server label)
    if len({s["hostname"] for s in cleaned}) != len(cleaned):
        raise ValueError("client_service_invalid")
    return cleaned


def normalize_item(item: dict) -> dict:
    """A stored sstp/ikev2 entry in the new shape (an old-shape entry becomes a list of one); any other entry is returned unchanged."""
    protocol = item.get("protocol")
    if protocol == "l2tp" and "servers" not in item:
        host = str(item.get("hostname", "")).strip().lower()
        server = {"hostname": host, "enabled": True, **({"health": item["health"]} if isinstance(item.get("health"), dict) else {})}
        return {**{k: v for k, v in item.items() if k != "health"}, "servers": [server] if host else []}        # an L2TP entry written before lists: its one host, shown as a list of one
    if protocol not in LISTED or "servers" in item:
        return item
    key = _IDENTITY[protocol]
    host = str(item.get("hostname", "")).strip().lower()
    server = {"hostname": host, "enabled": True}
    if isinstance(item.get("health"), dict):
        server["health"] = item["health"]
    identity = str(item.get(key) or "").strip().lower()
    if identity and identity != host:
        server[key] = identity
    out = {k: v for k, v in item.items() if k not in ("hostname", "port", "server_name", "remote_id", "health")}
    out["servers"] = [server] if host else []
    return out


L2TP_PSK = "l2tp_psk@"                          # secret_refs key prefix: one IPsec pre-shared key per L2TP subdomain (the bare "l2tp_psk" is the shared fallback)
PSK_TEXT = __import__("re").compile(r"[!#-&(-\[\]-~]{6,128}")       # printable ASCII, no space, quote, apostrophe or backslash


def l2tp_psk_ref(refs: dict, hostname: str):
    """The secret-store reference of the key for this L2TP subdomain: its own, else the shared one, else None."""
    return refs.get(L2TP_PSK + hostname) or refs.get("l2tp_psk")


def enabled_servers(item: dict) -> list[dict]:
    return [s for s in normalize_item(item).get("servers", []) if s.get("enabled", True)]


def profile_fields(item: dict) -> dict:
    """What the app is told about the servers of [item]: the first enabled one in the old fields (apps that predate lists keep working) and the whole list."""
    protocol = item["protocol"]
    key = _IDENTITY[protocol]
    servers = enabled_servers(item)
    first = servers[0]
    endpoints = [{"hostname": s["hostname"], **({key: s[key]} if key in s else {})} for s in servers]
    fields = {"hostname": first["hostname"], "port": SSTP_PORT if protocol == "sstp" else IKEV2_PORT, "auth": item["auth"],
              key: first.get(key) or first["hostname"], "ca_certificate": item.get("ca_certificate") or "", "endpoints": endpoints}
    return fields


def has_servers(item: dict) -> bool:
    """Is there anything to connect to? (An SSTP / IKEv2 entry needs an enabled server; an L2TP entry with a list needs one too; an old single-host L2TP entry always has its host.)"""
    if item.get("protocol") in LISTED or (item.get("protocol") == "l2tp" and "servers" in item):
        return bool(enabled_servers(item))
    return True


def primary_host(item: dict) -> str:
    """The host an app that predates lists keeps using: the first enabled server (or, with none enabled, the first one, so the stored entry stays well-formed)."""
    servers = normalize_item(item).get("servers", [])
    on = [s for s in servers if s.get("enabled", True)]
    return (on or servers or [{"hostname": item.get("hostname", "")}])[0]["hostname"]


def carry_health(new_items: list[dict], old_items: list[dict]) -> None:
    """A server keeps its last health check across an edit of the list (the check is the server's own fact, never the editor's): matched by protocol and hostname."""
    known = {(i.get("protocol"), s["hostname"]): s["health"] for i in old_items for s in normalize_item(i).get("servers", []) if isinstance(s.get("health"), dict)}
    for item in new_items:
        for server in item.get("servers", []):
            health = known.get((item.get("protocol"), server["hostname"]))
            if health:
                server["health"] = health
