"""The RouterOS API-SSL transport for the WireGuard manager. Same contract as `SshRouter` and `MemoryRouter`, no SSH anywhere.

Ownership rules are unchanged: every write finds its object by the marker in the object's comment, acts only when exactly one
object carries that marker, and never touches an object without our marker. API credentials do not widen what may be written:
the service still requires the Owner's per-router approval, a preview without conflicts, and the host-route approval.
"""

import re

from ng.wireguard import routeros_api
from ng.wireguard.router import PUBLIC_KEY, _check_address, _check_marker, _check_name, _check_route, peer_label

SENSITIVE = {"private-key", "preshared-key", "password"}

# Everything the preparation may CREATE on a router besides the WireGuard interface, its address, peers and peer routes (which have their own methods above).
# One object kind per menu, with the exact fields it may carry, and a comment that proves AccountingPlus made it. Nothing is ever edited in place and nothing without
# this comment is ever removed.
OWNED_COMMENT = re.compile(r"acctplus-wg-if:[0-9a-f]{32}:(?:input|forward-in|forward-out|nat|lb-users|egress)")
ADD_FIELDS = {
    "/ip/firewall/filter": {"chain", "protocol", "dst-port", "action", "in-interface", "out-interface", "comment", "place-before"},
    "/ip/firewall/nat": {"chain", "src-address", "action", "comment", "place-before"},
    "/ip/firewall/address-list": {"list", "address", "comment"},
    "/routing/rule": {"src-address", "interface", "action", "table", "disabled", "comment"},
}
# What the preparation reads to understand the router's own design (read-only; secrets are dropped from every row).
SNAPSHOT_MENUS = ("/ip/route", "/ip/address", "/interface", "/routing/rule", "/routing/table", "/ip/firewall/mangle", "/ip/firewall/nat", "/ip/firewall/filter",
                  "/ip/firewall/raw", "/ip/pool", "/ppp/profile", "/ip/settings", "/ip/firewall/connection/tracking", "/interface/wireguard", "/interface/wireguard/peers",
                  "/ip/dhcp-server/network")
OPTIONAL_MENUS = {"/routing/table", "/ip/firewall/raw", "/ppp/profile", "/ip/dhcp-server/network", "/ip/pool", "/ip/firewall/connection/tracking"}   # absent or unreadable is fine
LIST_NAME = re.compile(r"[A-Za-z0-9 _.:-]{1,64}")
ROW_ID = re.compile(r"\*[0-9A-Fa-f]{1,16}")


def _clean(row: dict) -> dict:
    out = {}
    for key, value in row.items():
        if key in SENSITIVE:
            continue                                  # a key the router happens to return is dropped here, before it can be stored or logged
        out[key.lstrip(".") if key == ".id" else key] = value
    return out


class ApiRouter:
    def __init__(self, config: dict, opener=None):
        for key in ("host", "port", "user", "password"):
            if key not in config:
                raise ValueError("api_credential_incomplete")
        self.config = config
        self.opener = opener or routeros_api.open_session

    # -- plumbing

    @staticmethod
    def _row(row: dict) -> dict:
        return {k: v for k, v in row.items() if k not in SENSITIVE}

    def _open(self):
        cfg = self.config
        try:
            return self.opener(cfg["host"], int(cfg["port"]), cfg["user"], cfg["password"], cfg.get("tls_mode", "pin"),
                               cfg.get("cert_fp", ""), float(cfg.get("timeout", 10)), int(cfg.get("retries", 2)))
        except routeros_api.ApiError as exc:
            raise ValueError(str(exc)) from None
        except OSError:
            raise ValueError("router_unreachable") from None

    def _run(self, work):
        api = self._open()
        try:
            return work(api)
        except routeros_api.ApiError as exc:
            raise ValueError(str(exc)) from None
        except OSError:
            raise ValueError("router_unreachable") from None
        finally:
            api.close()

    @staticmethod
    def _owned(api, path: str, marker: str) -> list[dict]:
        return [_clean(r) for r in api.talk([path + "/print", "?comment=" + marker])]

    # -- the common contract

    def identity(self) -> tuple[str, str]:
        def work(api):
            name = api.talk(["/system/identity/print"])
            resource = api.talk(["/system/resource/print"])
            if not name or not resource or not resource[0].get("version"):
                raise ValueError("router_unreachable")
            return name[0].get("name", ""), resource[0]["version"]
        return self._run(work)

    def probe(self) -> dict:
        """Read-only detection used by Test Connection: identity, version, board and whether WireGuard answers."""
        def work(api):
            name = api.talk(["/system/identity/print"])
            resource = (api.talk(["/system/resource/print"]) or [{}])[0]
            try:
                interfaces = api.talk(["/interface/wireguard/print"])
                wireguard = True
            except routeros_api.ApiError:
                interfaces, wireguard = [], False
            return {"identity": name[0].get("name", "") if name else "", "routeros_version": resource.get("version", ""),
                    "board": resource.get("board-name", ""), "architecture": resource.get("architecture-name", ""),
                    "wireguard_available": wireguard, "wireguard_interfaces": len(interfaces)}
        return self._run(work)

    def read(self) -> dict:
        def work(api):
            return {
                "interfaces": [_clean(r) for r in api.talk(["/interface/wireguard/print"])],
                "peers": [_clean(r) for r in api.talk(["/interface/wireguard/peers/print"])],
                "addresses": [_clean(r) for r in api.talk(["/ip/address/print"])],
                "routes": [_clean(r) for r in api.talk(["/ip/route/print"])],
            }
        return self._run(work)

    def snapshot(self) -> dict:
        """A read-only picture of the router's own routing and firewall design, with the raw RouterOS ids kept (`.id`). Secrets never enter it."""
        def work(api):
            out = {}
            for path in SNAPSHOT_MENUS:
                try:
                    out[path] = [self._row(r) for r in api.talk([path + "/print"])]
                except routeros_api.ApiError as exc:
                    if path not in OPTIONAL_MENUS:
                        raise ValueError("insufficient_permissions" if getattr(exc, "permission", False) else str(exc)) from None
                    out[path] = []
            out["/ip/firewall/address-list"] = [self._row(r) for r in api.talk(["/ip/firewall/address-list/print", "?list=LB-USERS"])]
            # address lists the router's own policy rules depend on, read by name (bounded): destination overrides and the sources of marks/jumps
            wanted = set()
            for r in out["/ip/firewall/mangle"]:
                if r.get("chain") == "prerouting" and r.get("action") in ("mark-routing", "jump") and str(r.get("disabled", "false")).lower() not in ("true", "yes"):
                    for key in ("dst-address-list", "src-address-list"):
                        name = r.get(key, "")
                        if name and not name.startswith("!") and name != "LB-USERS" and LIST_NAME.fullmatch(name):
                            wanted.add(name)
            if len(wanted) > 16:
                raise ValueError("destination_policy_requires_review")
            out["policy_address_lists"] = {name: [self._row(r) for r in api.talk(["/ip/firewall/address-list/print", "?list=" + name])] for name in sorted(wanted)}
            return out
        return self._run(work)

    def add_owned(self, path: str, fields: dict) -> str:
        """Create ONE object this preparation owns and return its router id. The menu, the field names and the comment are checked before anything is sent."""
        allowed = ADD_FIELDS.get(path)
        comment = fields.get("comment", "")
        if allowed is None or set(fields) - allowed or not OWNED_COMMENT.fullmatch(comment):
            raise ValueError("write_scope_refused")
        if path == "/ip/firewall/address-list" and fields.get("list") != "LB-USERS":
            raise ValueError("write_scope_refused")
        if path == "/routing/rule" and (fields.get("action") != "lookup-only-in-table" or fields.get("disabled") != "false"):
            raise ValueError("write_scope_refused")
        if "place-before" in fields and not ROW_ID.fullmatch(fields["place-before"]):
            raise ValueError("write_scope_refused")

        def work(api):
            if self._owned(api, path, comment):
                raise ValueError("owned_object_exists")
            api.talk([path + "/add"] + [f"={k}={v}" for k, v in fields.items()])
            found = self._owned_raw(api, path, comment)
            if len(found) != 1:
                raise ValueError("router_readback_failed")
            return found[0][".id"]
        return self._run(work)

    def remove_owned(self, path: str, comment: str) -> bool:
        """Remove the one object that carries this owned comment. Never an object without it, never more than one."""
        if path not in ADD_FIELDS or not OWNED_COMMENT.fullmatch(comment):
            raise ValueError("write_scope_refused")

        def work(api):
            found = self._owned_raw(api, path, comment)
            if len(found) != 1:
                return False
            api.talk([path + "/remove", "=.id=" + found[0][".id"]])
            return not self._owned_raw(api, path, comment)
        return self._run(work)

    def _owned_raw(self, api, path: str, comment: str) -> list[dict]:
        return [self._row(r) for r in api.talk([path + "/print", "?comment=" + comment])]

    def ensure_interface(self, spec: dict) -> None:
        marker, name = spec["marker"], spec["name"]
        _check_marker(marker)
        _check_name(name)
        if not PUBLIC_KEY.fullmatch(spec["public_key"]) or not PUBLIC_KEY.fullmatch(spec["private_key"]):
            raise ValueError("key_invalid")
        _check_address(spec["address"])
        port = int(spec["listen_port"])
        if not 1 <= port <= 65535:
            raise ValueError("listen_port_invalid")

        def work(api):
            owned = self._owned(api, "/interface/wireguard", marker)
            if len(owned) > 1:
                raise ValueError("duplicate_interface_marker")
            if not owned:
                if api.talk(["/interface/wireguard/print", "?name=" + name]):
                    raise ValueError("interface_unowned")             # an interface of that name that is not ours is never touched
                api.talk(["/interface/wireguard/add", "=name=" + name, f"=listen-port={port}", "=mtu=1380", "=comment=" + marker])
                owned = self._owned(api, "/interface/wireguard", marker)
            if len(owned) != 1:
                raise ValueError("router_readback_failed")
            api.talk(["/interface/wireguard/set", "=.id=" + owned[0]["id"], "=private-key=" + spec["private_key"], f"=listen-port={port}"])
            if not self._owned(api, "/ip/address", marker):
                api.talk(["/ip/address/add", "=address=" + spec["address"], "=interface=" + name, "=comment=" + marker])
        self._run(work)

    def ensure_peer(self, spec: dict) -> None:
        marker = spec["marker"]
        _check_marker(marker)
        _check_name(spec["interface"])
        _check_address(spec["allowed_address"])
        if not PUBLIC_KEY.fullmatch(spec["public_key"]):
            raise ValueError("public_key_invalid")
        disabled = "yes" if spec["disabled"] else "no"
        label = peer_label(spec)
        name = ["=name=" + label] if label else []                    # the customer's username as the peer's native name (RouterOS 7.15+); the comment stays the marker

        def work(api):
            owned = self._owned(api, "/interface/wireguard/peers", marker)
            if len(owned) > 1:
                raise ValueError("duplicate_peer_marker")
            if not owned:
                api.talk(["/interface/wireguard/peers/add", "=interface=" + spec["interface"], "=public-key=" + spec["public_key"],
                          "=allowed-address=" + spec["allowed_address"], "=comment=" + marker, "=persistent-keepalive=25s", "=disabled=" + disabled, *name])
            else:
                api.talk(["/interface/wireguard/peers/set", "=.id=" + owned[0]["id"], "=disabled=" + disabled,
                          "=public-key=" + spec["public_key"], "=allowed-address=" + spec["allowed_address"], *name])
        self._run(work)

    def set_peer_enabled(self, spec: dict, enabled: bool) -> bool:
        """Toggle an existing owned peer; do not provision it or rewrite its configuration."""
        marker = spec["marker"]
        _check_marker(marker)
        path = "/interface/wireguard/peers"

        def checked(api):
            rows = self._owned(api, path, marker)
            expected = (spec["interface"], spec["public_key"], spec["allowed_address"])
            if len(rows) != 1 or tuple(rows[0].get(key) for key in ("interface", "public-key", "allowed-address")) != expected:
                raise ValueError("scoped_peer_ownership_mismatch")
            return rows[0]

        def work(api):
            peer = checked(api)
            if (peer.get("disabled") not in {"yes", "true"}) == enabled:
                return False
            api.talk([path + "/set", "=.id=" + peer["id"], "=disabled=" + ("no" if enabled else "yes")])
            if (checked(api).get("disabled") not in {"yes", "true"}) != enabled:
                raise ValueError("wireguard_readback_mismatch")
            return True

        return self._run(work)

    def remove_peer(self, marker: str) -> None:
        _check_marker(marker)

        def work(api):
            owned = self._owned(api, "/interface/wireguard/peers", marker)
            if len(owned) == 1:
                api.talk(["/interface/wireguard/peers/remove", "=.id=" + owned[0]["id"]])
        self._run(work)

    def remove_interface(self, marker: str, name: str) -> None:
        """Take back the interface and gateway address this marker created, but only while no peer at all is left on the interface."""
        _check_marker(marker)
        _check_name(name)

        def work(api):
            owned = self._owned(api, "/interface/wireguard", marker)
            if len(owned) != 1 or api.talk(["/interface/wireguard/peers/print", "?interface=" + name]):
                return
            address = self._owned(api, "/ip/address", marker)
            if len(address) == 1:
                api.talk(["/ip/address/remove", "=.id=" + address[0]["id"]])
            api.talk(["/interface/wireguard/remove", "=.id=" + owned[0]["id"]])
        self._run(work)

    def ensure_route(self, spec: dict) -> None:
        _check_route(spec)
        marker, address, interface = spec["marker"], spec["address"], spec["interface"]

        def work(api):
            owned = self._owned(api, "/ip/route", marker)
            if not owned:
                api.talk(["/ip/route/add", "=dst-address=" + address, "=gateway=" + interface, "=comment=" + marker])
            elif len(owned) == 1:
                api.talk(["/ip/route/set", "=.id=" + owned[0]["id"], "=disabled=no"])
        self._run(work)

    def remove_route(self, marker: str) -> None:
        _check_marker(marker)

        def work(api):
            owned = self._owned(api, "/ip/route", marker)
            if len(owned) == 1:
                api.talk(["/ip/route/remove", "=.id=" + owned[0]["id"]])
        self._run(work)
