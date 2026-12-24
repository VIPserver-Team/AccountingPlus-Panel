"""Owned RouterOS WireGuard changes. A peer or interface without our marker is never selected."""

import ipaddress
import os
import re
import subprocess

MARKER = re.compile(r"acctplus-wg(?:-if)?:[0-9a-f]{32}")
PUBLIC_KEY = re.compile(r"^[A-Za-z0-9+/]{43}=$")
NAME = re.compile(r"acctplus-[a-z0-9-]{1,24}")


def parse_rows(blob: str) -> list[dict]:
    if ".id=" not in blob:
        return [fields for line in blob.splitlines() if (fields := _pairs(line))]
    rows = []
    for chunk in blob.split(".id="):
        if not chunk.strip():
            continue
        fields = _pairs(".id=" + chunk)
        if fields:
            rows.append(fields)
    return rows


def _pairs(blob: str) -> dict:
    fields = {}
    for part in blob.split(";"):
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        fields[key.lstrip(".").strip()] = value.strip()
    return fields


def parse_handshake(value: str) -> int | None:
    value = (value or "").strip()
    if not value or value == "never":
        return None
    if ":" in value and value.replace(":", "").isdigit():
        parts = [int(part) for part in value.split(":")]
        if len(parts) == 3:
            return parts[0] * 3600 + parts[1] * 60 + parts[2]
    total = 0
    number = ""
    units = {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}
    seen = False
    for char in value:
        if char.isdigit():
            number += char
            continue
        if char in units and number:
            total += int(number) * units[char]
            number = ""
            seen = True
            continue
        return None
    return total if seen else None


class MemoryRouter:
    """In-process router used by tests. It keeps foreign peers and only edits owned markers."""

    def __init__(self):
        self.interfaces = []
        self.addresses = []
        self.peers = []
        self.foreign = []
        self.routes = []

    def identity(self) -> tuple[str, str]:
        return "memory", "7.25 (simulated)"

    def read(self) -> dict:
        return {"interfaces": list(self.interfaces), "addresses": list(self.addresses),
                "peers": list(self.peers) + list(self.foreign), "routes": list(self.routes)}

    def ensure_interface(self, spec: dict) -> None:
        _check_marker(spec["marker"])
        _check_name(spec["name"])
        owned = [row for row in self.interfaces if row.get("comment") == spec["marker"]]
        same_name = [row for row in self.interfaces if row.get("name") == spec["name"]]
        if same_name and not owned:
            raise ValueError("interface_unowned")
        if owned:
            owned[0].update({"name": spec["name"], "listen-port": str(spec["listen_port"]), "public-key": spec["public_key"]})
        if not owned:
            self.interfaces.append({
                "name": spec["name"], "listen-port": str(spec["listen_port"]), "mtu": "1380",
                "comment": spec["marker"], "public-key": spec["public_key"],
            })
            self.addresses.append({
                "address": spec["address"], "interface": spec["name"], "comment": spec["marker"],
            })

    def ensure_route(self, spec):
        _check_route(spec)
        rows = [r for r in self.routes if r.get("comment") == spec["marker"]]
        if not rows:
            self.routes.append({"comment": spec["marker"], "dst-address": spec["address"], "gateway": spec["interface"], "disabled": "false"})
        elif len(rows) != 1 or rows[0].get("dst-address") != spec["address"] or rows[0].get("gateway") != spec["interface"]:
            raise ValueError("route_ownership_conflict")
        else:
            rows[0]["disabled"] = "false"

    def remove_route(self, marker):
        _check_marker(marker)
        self.routes = [r for r in self.routes if r.get("comment") != marker]

    def ensure_peer(self, spec: dict) -> None:
        _check_marker(spec["marker"])
        if not PUBLIC_KEY.fullmatch(spec["public_key"]):
            raise ValueError("public_key_invalid")
        owned = [row for row in self.peers if row.get("comment") == spec["marker"]]
        values = {
            "interface": spec["interface"], "public-key": spec["public_key"],
            "allowed-address": spec["allowed_address"], "comment": spec["marker"],
            **({"name": peer_label(spec)} if peer_label(spec) else {}),
            "disabled": "true" if spec["disabled"] else "false",
            "last-handshake": spec.get("last-handshake", "never"),
            "rx": str(spec.get("rx", 0)), "tx": str(spec.get("tx", 0)),
        }
        if owned:
            owned[0].update(values)
        else:
            self.peers.append(values)

    def remove_peer(self, marker: str) -> None:
        _check_marker(marker)
        self.peers = [row for row in self.peers if row.get("comment") != marker]

    def remove_interface(self, marker: str, name: str) -> None:
        """Remove the interface and its gateway address only if this marker owns it and no peer is left on it."""
        _check_marker(marker)
        _check_name(name)
        owned = [row for row in self.interfaces if row.get("comment") == marker]
        if len(owned) == 1 and not any(row.get("interface") == name for row in self.peers + self.foreign):
            self.addresses = [row for row in self.addresses if row.get("comment") != marker]
            self.interfaces = [row for row in self.interfaces if row.get("comment") != marker]


class SshRouter:
    def __init__(self, target: str, runner=None):
        if not re.fullmatch(r"[A-Za-z0-9_.:@-]{1,128}", target):
            raise ValueError("ssh_target_invalid")
        self.target, self.runner = target, runner

    def read(self) -> dict:
        text = self._run(
            ':put [/interface wireguard print as-value]; :put "----"; '
            ':put [/interface wireguard peers print as-value]; :put "----"; '
            ':put [/ip address print as-value]; :put "----"; '
            ':foreach i in=[/interface wireguard peers find] do={ :put ("comment=" . '
            '[/interface wireguard peers get $i comment] . ";rx=" . [/interface wireguard peers get $i rx] . '
            '";tx=" . [/interface wireguard peers get $i tx] . ";last-handshake=" . '
            '[/interface wireguard peers get $i last-handshake]) }; :put "----"; :put [/ip route print as-value]'
        )
        parts = text.split("----")
        peers = parse_rows(parts[1] if len(parts) > 1 else "")
        by_comment = {row.get("comment"): row for row in peers}
        for row in parse_rows(parts[3] if len(parts) > 3 else ""):
            current = by_comment.get(row.get("comment"))
            if current is not None:
                current.update({key: value for key, value in row.items() if key != "comment"})
        return {
            "interfaces": parse_rows(parts[0] if parts else ""),
            "peers": peers,
            "addresses": parse_rows(parts[2] if len(parts) > 2 else ""),
            "routes": parse_rows(parts[4] if len(parts) > 4 else ""),
        }

    def ensure_interface(self, spec: dict) -> None:
        self._run(interface_script(spec))

    def ensure_peer(self, spec: dict) -> None:
        self._run(peer_script(spec))

    def remove_peer(self, marker: str) -> None:
        self._run(remove_script(marker))

    def remove_interface(self, marker: str, name: str) -> None:
        self._run(remove_interface_script(marker, name))

    def ensure_route(self, spec):
        self._run(route_script(spec))

    def remove_route(self, marker):
        self._run(remove_route_script(marker))

    def identity(self) -> tuple[str, str]:
        text = self._run(":put [/system identity get name]; :put [/system resource get version]")
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if len(lines) < 2:
            raise ValueError("router_unreachable")
        return lines[0], lines[1]

    def _run(self, script: str) -> str:
        try:
            # RouterOS receives the script on stdin: group private keys are never process arguments.
            if self.runner is not None:
                code, out, err = self.runner.raw("", 25, script + "\n")
            else:
                framed = ':put "ACCTPLUS-WG-BEGIN";\n' + script + '\n:put "ACCTPLUS-WG-END";\n/quit\n'
                result = subprocess.run(_ssh_argv(self.target), input=framed,
                                        capture_output=True, text=True, timeout=25, check=False)
                code, out, err = result.returncode, result.stdout, result.stderr
                clean = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", out).replace("\r", "")
                lines = clean.splitlines()
                try:
                    start = next(i for i, line in enumerate(lines) if line.strip() == "ACCTPLUS-WG-BEGIN")
                    end = next(i for i, line in enumerate(lines) if i > start and line.strip() == "ACCTPLUS-WG-END")
                except StopIteration:
                    raise ValueError("router_readback_failed") from None
                out = "\n".join(lines[start+1:end])
        except (OSError, subprocess.TimeoutExpired):
            raise ValueError("router_unreachable") from None
        if code or any(v in out.lower() for v in ("failure:", "syntax error", "expected end", "bad command", "not enough permissions", "input does not match")):
            raise ValueError("router_command_failed")
        # Never propagate a RouterOS terminal echo containing a private key.
        return "\n".join(line for line in out.splitlines() if "private-key" not in line.lower())


def _ssh_argv(target: str) -> list[str]:
    argv = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes"]
    key = os.environ.get("NG_ROUTER_SSH_KEY", "")
    hosts = os.environ.get("NG_ROUTER_KNOWN_HOSTS", "")
    if key:
        if not re.fullmatch(r"[A-Za-z0-9_./-]{1,180}", key):
            raise ValueError("router_unreachable")
        argv.extend(["-i", key])
    if hosts:
        if not re.fullmatch(r"[A-Za-z0-9_./-]{1,180}", hosts):
            raise ValueError("router_unreachable")
        argv.extend(["-o", "UserKnownHostsFile=" + hosts, "-o", "StrictHostKeyChecking=yes"])
    argv.append(target)
    return argv


def interface_script(spec: dict) -> str:
    _check_marker(spec["marker"])
    _check_name(spec["name"])
    if not PUBLIC_KEY.fullmatch(spec["public_key"]) or not PUBLIC_KEY.fullmatch(spec["private_key"]):
        raise ValueError("key_invalid")
    _check_address(spec["address"])
    if not 1 <= int(spec["listen_port"]) <= 65535:
        raise ValueError("listen_port_invalid")
    marker, name = spec["marker"], spec["name"]
    return (
        f':local n [/interface wireguard find where comment="{marker}"]; '
        f':if ([:len $n] = 0) do={{ /interface wireguard add name={name} listen-port={int(spec["listen_port"])} '
        f'mtu=1380 comment="{marker}" }}; '
        f':set n [/interface wireguard find where comment="{marker}"]; '
        f':if ([:len $n] = 1) do={{ /interface wireguard set $n private-key="{spec["private_key"]}" listen-port={int(spec["listen_port"])} }}; '
        f':local a [/ip address find where comment="{marker}"]; '
        f':if ([:len $a] = 0) do={{ /ip address add address={spec["address"]} interface={name} comment="{marker}" }}'
    )


def peer_script(spec: dict) -> str:
    _check_marker(spec["marker"])
    _check_name(spec["interface"])
    _check_address(spec["allowed_address"])
    if not PUBLIC_KEY.fullmatch(spec["public_key"]):
        raise ValueError("public_key_invalid")
    marker = spec["marker"]
    disabled = "yes" if spec["disabled"] else "no"
    label = peer_label(spec)
    named = f' name="{label}"' if label else ""
    return (
        f':local n [/interface wireguard peers find where comment="{marker}"]; '
        f':if ([:len $n] = 0) do={{ /interface wireguard peers add interface={spec["interface"]} '
        f'public-key="{spec["public_key"]}" allowed-address={spec["allowed_address"]} '
        f'comment="{marker}" persistent-keepalive=25s disabled={disabled}{named} }} '
        f'else={{ :if ([:len $n] = 1) do={{ /interface wireguard peers set $n disabled={disabled} '
        f'public-key="{spec["public_key"]}" allowed-address={spec["allowed_address"]}{named} }} }}'
    )


LABEL = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")


def peer_label(spec: dict) -> str:
    """The customer's username to show as the peer's native name, or '' (no label for this router or an unusual name). Usernames are limited to this
    character set, so the value is safe inside a RouterOS string."""
    label = str(spec.get("label") or "")
    return label if LABEL.fullmatch(label) else ""


def remove_script(marker: str) -> str:
    _check_marker(marker)
    return (
        f':local n [/interface wireguard peers find where comment="{marker}"]; '
        f':if ([:len $n] = 1) do={{ /interface wireguard peers remove $n }}'
    )


def remove_interface_script(marker: str, name: str) -> str:
    """Take back the interface and gateway address this marker created, but only while no peer at all is left on the interface.

    Nested `:if` only (the form the creation scripts already use on RouterOS 7.25), no `&&`.
    """
    _check_marker(marker)
    _check_name(name)
    return (
        f':local name "{name}"; :local i [/interface wireguard find where comment="{marker}"]; '
        f':if ([:len $i] = 1) do={{ :if ([:len [/interface wireguard peers find where interface=$name]] = 0) do={{ '
        f':local a [/ip address find where comment="{marker}"]; '
        f':if ([:len $a] = 1) do={{ /ip address remove $a }}; /interface wireguard remove $i }} }}'
    )


def _check_marker(marker: str) -> None:
    if not MARKER.fullmatch(marker):
        raise ValueError("marker_invalid")


def _check_name(name: str) -> None:
    if not NAME.fullmatch(name):
        raise ValueError("interface_name_invalid")


def _check_address(value):
    try:
        if str(ipaddress.ip_interface(value)) != value or ipaddress.ip_interface(value).version != 4:
            raise ValueError()
    except ValueError:
        raise ValueError("address_invalid") from None


def _check_route(spec):
    _check_marker(spec["marker"])
    _check_name(spec["interface"])
    _check_address(spec["address"])
    if not spec["address"].endswith("/32"):
        raise ValueError("host_route_required")


def route_script(spec):
    _check_route(spec)
    marker, address, interface = spec["marker"], spec["address"], spec["interface"]
    return (f':local n [/ip route find where comment="{marker}"]; '
            f':if ([:len $n] = 0) do={{ /ip route add dst-address={address} gateway={interface} comment="{marker}" }} '
            f'else={{ :if ([:len $n] = 1) do={{ /ip route set $n disabled=no }} }}')


def remove_route_script(marker):
    _check_marker(marker)
    return (f':local n [/ip route find where comment="{marker}"]; '
            f':if ([:len $n] = 1) do={{ /ip route remove $n }}')
