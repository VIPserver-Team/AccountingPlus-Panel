"""RADIUS client registration for RAS records: the rules, the rendered FreeRADIUS file, and the bundle the server-side agent applies.

Pure functions, no I/O. Three separate things are decided here and nowhere else:

* the RAS shared secret rule (``validate_shared_secret``): the Owner's own value, 1 to 128 printable ASCII characters, kept byte for byte. A short secret
  is allowed and only warned about (``secret_warnings``). This is not the customer password rule and not the administrator password rule;
* which addresses may be written into the FreeRADIUS client list and the firewall (``validate_client_address``): one unicast IPv4 host, never a network;
* the text of the managed ``ng-clients.conf`` and the digests that tell the panel whether the server has what the panel intends.

The server-side agent (``deploy/ubuntu/radius-sync/vpnplus-radius-sync``) re-checks everything with its own copy of these rules: it never trusts the
panel's staged file. ``tests/test_radius_sync_agent.py`` runs both on the same inputs and requires identical output.
"""

import hashlib
import hmac
import ipaddress
import json
import re

from ng.domain.rbac import Conflict

SECRET_MIN = 1
SECRET_MAX = 128
SECRET_RECOMMENDED = 16
RADIUS_PORTS = (1812, 1813)
MAX_CLIENTS = 64
BUNDLE_VERSION = 1
MESSAGE_AUTHENTICATOR = "yes"            # required, as for the dedicated MikroTik. Never relaxed by this code; see docs/deploy/RADIUS-SYNC.md

# The only sequences the FreeRADIUS file format cannot carry exactly. Measured on FreeRADIUS 3.2.5 (docs/deploy/RADIUS-SYNC.md): "${" makes the server reject
# the file and "$ENV{" is silently read as a DIFFERENT secret. Everything else tested (quotes, backslashes, spaces, # % { } = and a lone $) is kept exactly.
_FORBIDDEN_IN_SECRET: tuple[str, ...] = ("${", "$ENV{")


def validate_shared_secret(secret) -> None:
    """Accept the Owner's own value. The only limits are technical: 1 to 128 characters, printable ASCII (a secret travels as text in the config file and
    on the router's command line), and nothing the FreeRADIUS file format cannot carry exactly. Length is NOT a strength rule."""
    if not isinstance(secret, str) or not SECRET_MIN <= len(secret) <= SECRET_MAX:
        raise ValueError("secret_length")
    if any(not 0x20 <= ord(character) <= 0x7E for character in secret) or any(bad in secret for bad in _FORBIDDEN_IN_SECRET):
        raise ValueError("secret_characters")


def load_router_secret(store, ref: str) -> bytes:
    """Load the same shared secret accepted by client registration."""
    try:
        value = store.get(ref)
    except (KeyError, FileNotFoundError):
        raise Conflict("router_secret_missing") from None
    except OSError:
        raise Conflict("router_secret_unavailable") from None
    try:
        validate_shared_secret(value.decode("ascii"))
    except ValueError:
        raise Conflict("router_secret_invalid") from None
    return value


def secret_warnings(secret) -> list[str]:
    """Advice, never a refusal. Empty for a secret that is long enough."""
    found: list[str] = []
    if isinstance(secret, str) and secret:
        if len(secret) < SECRET_RECOMMENDED:
            found.append("short_secret")
        if secret != secret.strip():
            found.append("secret_edge_space")
    return found


def validate_registration_address(address) -> str:
    """The RADIUS source address of a RAS record: one IPv4 host address. The router puts it in the packet (NAS-IP-Address) and the server matches on it."""
    text = address.strip() if isinstance(address, str) else ""
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        raise ValueError("address_invalid") from None
    if str(ip) != text or ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip in ipaddress.IPv4Network("0.0.0.0/8"):
        raise ValueError("address_invalid")
    return text


def validate_client_address(address) -> str:
    """Stricter: an address that may be written into the FreeRADIUS client list and allowed through the firewall. Loopback is served by the static
    localhost client already; link-local addresses never appear as a routed packet source."""
    text = validate_registration_address(address)
    ip = ipaddress.IPv4Address(text)
    if ip.is_loopback:
        raise ValueError("address_loopback")
    if ip.is_link_local:
        raise ValueError("address_invalid")
    return text


def client_label(name: str, ident: str) -> str:
    """The name of the ``client`` block: only characters FreeRADIUS accepts in it, made unique by the record id."""
    clean = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(name))[:40].strip("_") or "ras"
    return "ng_%s_%s" % (clean, re.sub(r"[^0-9A-Za-z]", "", str(ident))[:8])


def fr_quote(secret: str) -> str:
    """The secret as a FreeRADIUS quoted string that reads back to exactly the same bytes."""
    return '"' + secret.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_client(spec: dict, *, mask: bool = False) -> str:
    label = client_label(spec["name"], spec["id"])
    secret = "<hidden>" if mask else fr_quote(spec["secret"])
    return (
        "client %s {\n"
        "\tipaddr = %s\n"
        "\tsecret = %s\n"
        "\trequire_message_authenticator = %s\n"
        "\tlimit_proxy_state = yes\n"
        "\tnas_type = other\n"
        "}\n" % (label, spec["address"], secret, MESSAGE_AUTHENTICATOR)
    )


HEADER = (
    "# Managed by AccountingPlus (RAS > RADIUS activation). Do not edit by hand: the next activation rewrites this file.\n"
    "# Clients defined in clients.conf are not listed here and are never changed by it.\n"
)


def render_file(specs: list[dict], *, mask: bool = False) -> str:
    ordered = sorted(specs, key=lambda spec: (spec["address"], spec["id"]))
    return HEADER + "".join("\n" + render_client(spec, mask=mask) for spec in ordered)


def canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def bundle_digest(body: dict) -> str:
    return hashlib.sha256(canonical(body)).hexdigest()


def client_digest(salt: bytes, spec: dict) -> str:
    """Tells whether the server holds exactly this client (label, address, secret, flags) without the file ever carrying the secret in the clear:
    a keyed digest, the key being a random file shared only by the panel and the agent."""
    message = "\0".join((client_label(spec["name"], spec["id"]), spec["address"], spec["secret"], MESSAGE_AUTHENTICATOR)).encode()
    return hmac.new(salt, message, hashlib.sha256).hexdigest()


def static_digest(salt: bytes, address: str, secret: str) -> str:
    """Same keyed digest the agent publishes for a static FreeRADIUS client: "this address uses this secret". Equal digests mean the record and the server agree; neither side
    ever prints the secret."""
    return hmac.new(salt, "\0".join(("static", address, secret)).encode(), hashlib.sha256).hexdigest()
