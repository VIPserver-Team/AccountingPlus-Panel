"""The network address of the caller, as far as the API may trust it.

Behind the local nginx every TCP peer is 127.0.0.1, so the real address can only come from a header nginx sets. A header is believed only when the
TCP peer is that loopback proxy (or the operator says so with NG_TRUST_PROXY=1 for a proxy on another host); anyone who can reach the API directly gets
the address of their own connection and cannot choose another one. `X-Real-IP` wins; otherwise the LAST `X-Forwarded-For` entry, which is the one
the proxy itself added (an earlier entry is whatever the caller sent).

Returns "-" when no trustworthy address exists. Every per-address limit must treat "-" as "unknown source", never as one shared source: a limit keyed on "-"
would be one limit for every caller, and one stranger could use it up for all of them."""
import ipaddress
import os

LOOPBACK = frozenset({"127.0.0.1", "::1"})
UNKNOWN = "-"


def _valid(value: str | None) -> str | None:
    try:
        address = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None
    return str(getattr(address, "ipv4_mapped", None) or address)               # "::ffff:1.2.3.4" is the IPv4 address 1.2.3.4


def source_key(address: str) -> str:
    """What a per-source limit is keyed on: the address itself for IPv4, the /64 for IPv6. One subscriber holds a whole /64 (a phone, a home line), so counting single IPv6
    addresses would give anyone with a /64 as many fresh limits as it likes."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return address
    return str(ipaddress.ip_network(f"{parsed}/64", strict=False).network_address) + "/64" if parsed.version == 6 else address


def client_address(request) -> str:
    peer = request.client.host if request.client else ""
    if peer in LOOPBACK or os.environ.get("NG_TRUST_PROXY") == "1":
        forwarded = request.headers.get("x-forwarded-for", "").split(",")[-1]
        return _valid(request.headers.get("x-real-ip")) or _valid(forwarded) or UNKNOWN      # a proxy that sends nothing: unknown, not "the proxy"
    return _valid(peer) or UNKNOWN
