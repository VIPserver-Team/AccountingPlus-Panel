"""Command plans for the Telegram emergency VPN. Pure: nothing here runs a command or touches the system.

Each VPN method lives in its OWN network namespace. The host's routing table, rules, DNS, firewall and default route are never part
of a plan; `violations()` proves that for every plan the helper is about to run (and the tests prove it for hostile profiles too).

  wireguard   the interface is created in the host namespace (so its UDP socket uses the host's uplink), then moved into the
              namespace `tgvpn-wg`; addresses, routes and the pre-shared secret material exist only inside it. Nothing else of the host
              can use the tunnel, and if the tunnel is down there is no other route in the namespace, so nothing leaks.
"""
import ipaddress
from dataclasses import dataclass, field

NAMESPACES = {"wireguard": "tgvpn-wg"}
WG_IF = "tgwg0"


@dataclass
class Step:
    argv: list[str]
    tolerate: bool = False                            # idempotent cleanup: failing is fine
    timeout: float = 20.0


@dataclass
class Plan:
    method: str
    netns: str
    up: list[Step]
    down: list[Step]
    files: dict = field(default_factory=dict)         # name -> text. These hold secrets: written 0600 under a root-only tmpfs, never logged
    dns: list[str] = field(default_factory=list)
    interfaces: tuple = ()

    def __repr__(self) -> str:                        # a plan can hold secrets in `files`; it never prints them
        return f"Plan({self.method}, ns={self.netns}, steps={len(self.up)}+{len(self.down)}, files={sorted(self.files)})"


def _ip(*args, **kw) -> Step:
    return Step(["ip", *args], **kw)


def _cidr_family_flag(cidr: str) -> list[str]:
    return ["-6"] if ipaddress.ip_network(cidr, strict=False).version == 6 else []


def _endpoint(ip: str, port: int) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


# ---- WireGuard

def wireguard_plan(public: dict, secrets: dict, endpoint_ip: str) -> Plan:
    ns = NAMESPACES["wireguard"]
    ipaddress.ip_address(endpoint_ip)                 # the helper resolves a name first; the plan only ever holds an address
    conf = ["[Interface]", f"PrivateKey = {secrets['private_key']}", "[Peer]", f"PublicKey = {public['server_public_key']}"]
    if secrets.get("preshared_key"):
        conf.append(f"PresharedKey = {secrets['preshared_key']}")
    conf += [f"Endpoint = {_endpoint(endpoint_ip, public['endpoint_port'])}", f"AllowedIPs = {public['allowed_ips']}"]
    if public.get("persistent_keepalive"):
        conf.append(f"PersistentKeepalive = {public['persistent_keepalive']}")
    up = [
        _ip("netns", "add", ns),
        _ip("link", "add", WG_IF, "type", "wireguard"),
        _ip("link", "set", WG_IF, "netns", ns),                               # the UDP socket stays in the host namespace
        Step(["ip", "netns", "exec", ns, "wg", "setconf", WG_IF, "@wg.conf"]),
    ]
    up += [_ip("-n", ns, *_cidr_family_flag(a), "addr", "add", a, "dev", WG_IF) for a in public["tunnel_address"].split(",")]
    up += [_ip("-n", ns, "link", "set", "lo", "up"), _ip("-n", ns, "link", "set", WG_IF, "mtu", str(public["mtu"]), "up")]
    up += [_ip("-n", ns, *_cidr_family_flag(a), "route", "add", a, "dev", WG_IF) for a in public["allowed_ips"].split(",")]
    down = [_ip("netns", "del", ns, tolerate=True), _ip("link", "del", WG_IF, tolerate=True)]
    return Plan("wireguard", ns, up, down, files={"wg.conf": "\n".join(conf) + "\n"}, dns=public["dns"].split(","), interfaces=(WG_IF,))


# ---- containment: what a plan is allowed to do

def violations(plan: Plan) -> list[str]:
    """Everything a plan does that is not confined to its own namespace and interfaces. An empty list means contained."""
    own_ns, own_if, found = {plan.netns}, set(plan.interfaces), []
    for step in [*plan.up, *plan.down]:
        a = step.argv
        text = " ".join(a)
        if a[0] != "ip" or len(a) < 3:
            found.append(text)
            continue
        rest = a[1:]
        if rest[0] == "-n":
            if rest[1] not in own_ns or rest[2] in {"netns"}:
                found.append(text)
            continue
        verb = rest[:2]
        if verb in (["netns", "add"], ["netns", "del"]):
            ok = rest[2] in own_ns and len(rest) == 3
        elif verb == ["netns", "exec"]:
            ok = rest[2] in own_ns and len(rest) >= 4 and rest[3] in {"wg", "ip"}
        elif verb == ["link", "add"]:
            ok = rest[2] in own_if and "type" in rest and ("netns" not in rest or rest[rest.index("netns") + 1] in own_ns)
        elif verb == ["link", "set"]:
            ok = rest[2] in own_if and ("netns" not in rest or rest[rest.index("netns") + 1] in own_ns)
        elif verb == ["link", "del"]:
            ok = rest[2] in own_if
        elif verb == ["addr", "add"]:
            ok = "dev" in rest and rest[rest.index("dev") + 1] in own_if
        else:
            ok = False                                                           # ip route / ip rule / sysctl-like changes in the host namespace
        if not ok:
            found.append(text)
    return found


def resolve_argv(argv: list[str], workdir: str) -> list[str]:
    """Resolve @name to a file in the plan's private directory."""
    return [f"{workdir}/{part[1:]}" if part.startswith("@") else part for part in argv]
