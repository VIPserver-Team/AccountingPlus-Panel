"""Owner-entered WireGuard profiles for the Telegram emergency VPN: strict validation, public views, secret split.

Everything here is pure (no I/O). A profile is stored as a PUBLIC part (shown in the panel and written to the privileged helper's
desired-state file) and a SECRET part (private key, pre-shared key) that is sealed in the existing credential
vault and never returned by any API. Values reach the helper only after passing these validators, and the helper validates them again
before it builds a single command, so nothing here ever reaches a shell.
"""
import base64
import binascii
import configparser
import ipaddress
import re

HOST = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
DEFAULT_DNS = "1.1.1.1"
METHODS = ("direct", "wireguard")
VPN_METHODS = ("wireguard",)
LABELS = {"direct": "Direct", "wireguard": "WireGuard"}


def public_address(value: str) -> bool:
    """True for a globally routable address. A private/reserved DNS answer is a national block page, never a Telegram address."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


class Invalid(ValueError):
    """The message is a stable public code (shown in the panel as is)."""


def _text(value) -> str:
    return value.strip() if isinstance(value, str) else ""


def _key(value, code: str) -> str:
    value = _text(value)
    try:
        if len(value) != 44 or len(base64.b64decode(value, validate=True)) != 32:
            raise Invalid(code)
    except (binascii.Error, ValueError):
        raise Invalid(code) from None
    return value


def _host(value, code: str) -> str:
    raw = _text(value)
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        if not HOST.fullmatch(raw) or raw.replace(".", "").isdigit():       # a name, not a malformed address
            raise Invalid(code) from None
        return raw.lower()
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local or (ip.version == 4 and int(ip) >> 28 == 0xF):
        raise Invalid(code)
    return str(ip)


def _port(value, code: str) -> int:
    if type(value) is not int or not 1 <= value <= 65535:
        raise Invalid(code)
    return value


def _cidrs(value, code: str, limit=16, interface=False) -> list[str]:
    parts = [p.strip() for p in _text(value).replace(" ", ",").split(",") if p.strip()]
    if not parts or len(parts) > limit:
        raise Invalid(code)
    out = []
    for part in parts:
        try:
            net = ipaddress.ip_interface(part) if interface else ipaddress.ip_network(part, strict=False)
        except ValueError:
            raise Invalid(code) from None
        out.append(str(net))
    return out


def _dns(value, code="invalid_dns") -> list[str]:
    parts = [p.strip() for p in _text(value).replace(" ", ",").split(",") if p.strip()]
    if not parts or len(parts) > 3:
        raise Invalid(code)
    out = []
    for part in parts:
        try:
            ip = ipaddress.ip_address(part)
        except ValueError:
            raise Invalid(code) from None
        if ip.version != 4 or ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            raise Invalid(code)                                           # the connector resolves with IPv4 queries
        out.append(str(ip))
    return out


def _int(value, low: int, high: int, default: int, code: str) -> int:
    if value is None or value == "":
        return default
    if type(value) is not int or not low <= value <= high:
        raise Invalid(code)
    return value


# ---- WireGuard

def import_wireguard(configuration: str) -> dict:
    """Translate a single-peer configuration. Only fields consumed by the helper are accepted."""
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#",),
                                       empty_lines_in_values=False)
    try:
        if not configuration or len(configuration) > 8192:
            raise ValueError
        parser.read_string(configuration)
        if set(parser.sections()) != {"Interface", "Peer"} or parser.defaults():
            raise ValueError
        interface, peer = parser["Interface"], parser["Peer"]
        if set(interface) - {"privatekey", "address", "dns", "mtu"} or set(peer) - {
            "publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive",
        }:
            raise ValueError
        host, port = peer["endpoint"].rsplit(":", 1)
        if ":" in host and not (host.startswith("[") and host.endswith("]")):
            raise ValueError
        return {
            "endpoint_host": host, "endpoint_port": int(port), "private_key": interface["privatekey"],
            "tunnel_address": interface["address"], "dns": interface.get("dns"), "mtu": interface.getint("mtu"),
            "server_public_key": peer["publickey"], "preshared_key": peer.get("presharedkey"),
            "clear_preshared_key": "presharedkey" not in peer, "allowed_ips": peer["allowedips"],
            "persistent_keepalive": peer.getint("persistentkeepalive"),
        }
    except (configparser.Error, KeyError, ValueError):
        raise Invalid("invalid_wireguard_config") from None

def validate_wireguard(fields: dict, existing: dict | None = None) -> tuple[dict, dict]:
    """(public, secrets). A blank private key / pre-shared key keeps the stored one (the panel never has them to send back)."""
    existing = existing or {}
    private = _text(fields.get("private_key")) or existing.get("private_key") or ""
    if not private:
        raise Invalid("wireguard_private_key_required")
    private = _key(private, "invalid_wireguard_private_key")
    peer = _key(fields.get("server_public_key"), "invalid_wireguard_server_public_key")
    if private == peer:
        raise Invalid("wireguard_keys_must_differ")
    psk = _text(fields.get("preshared_key")) or existing.get("preshared_key") or ""
    if fields.get("clear_preshared_key"):
        psk = ""
    if psk:
        psk = _key(psk, "invalid_wireguard_preshared_key")
    host = _host(fields.get("endpoint_host"), "invalid_wireguard_endpoint_host")
    port = _port(fields.get("endpoint_port"), "invalid_wireguard_endpoint_port")
    addresses = _cidrs(fields.get("tunnel_address"), "invalid_wireguard_tunnel_address", limit=2, interface=True)
    allowed = _cidrs(fields.get("allowed_ips"), "invalid_wireguard_allowed_ips")
    public = {
        "endpoint_host": host, "endpoint_port": port, "server_public_key": peer, "tunnel_address": ",".join(addresses),
        "allowed_ips": ",".join(allowed), "dns": ",".join(_dns(DEFAULT_DNS if fields.get("dns") is None else fields["dns"])),
        "mtu": _int(fields.get("mtu"), 1200, 1500, 1280, "invalid_wireguard_mtu"),
        "persistent_keepalive": _int(fields.get("persistent_keepalive"), 0, 600, 25, "invalid_wireguard_keepalive"),
        "has_preshared_key": bool(psk),
    }
    secrets = {"private_key": private, **({"preshared_key": psk} if psk else {})}
    return public, secrets


VALIDATORS = {"wireguard": validate_wireguard}


def revalidate(method: str, public: dict, secrets: dict) -> tuple[dict, dict]:
    """The helper's own check of what it was given: the stored public part plus the opened secrets, as one field set."""
    if method not in VPN_METHODS:
        raise Invalid("unknown_method")
    return validate_wireguard({**public, "private_key": secrets.get("private_key"),
                               "preshared_key": secrets.get("preshared_key")})


def public_view(public: dict, has_secret: bool) -> dict:
    """What the panel may show: the public part and which secrets exist, never a secret."""
    out = dict(public)
    out["configured"] = bool(has_secret)
    out["has_private_key"] = bool(has_secret)
    return out


def default_policy() -> list[dict]:
    return [{"id": "direct", "enabled": True}, {"id": "wireguard", "enabled": False}]


def validate_policy(items) -> list[dict]:
    """An ordered list (highest priority first) holding each method exactly once."""
    if not isinstance(items, list) or len(items) != len(METHODS):
        raise Invalid("invalid_policy")
    seen, out = set(), []
    for item in items:
        ident = item.get("id") if isinstance(item, dict) else None
        if ident not in METHODS or ident in seen or type(item.get("enabled")) is not bool:
            raise Invalid("invalid_policy")
        seen.add(ident)
        out.append({"id": ident, "enabled": item["enabled"]})
    return out
