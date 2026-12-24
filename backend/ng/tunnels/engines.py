"""The engines a tunnel can run on, behind the one contract the tunnel service uses (plan, install, health, status, stop, start,
restart, remove).

`frp_egress` is this deployment's own FRP module, untouched. The other six (Backhaul, Chisel, Rathole, GOST, GRE, Reverse Tunnel)
are the legacy VPN-Plus egress engines, vendored in `legacy/` as they were; they are driven here through the server runner (see
`legacy/runner_client.py`) and their desired-state object is built from the tunnel's own row (ports, token, hosts). Every engine
keeps the same fail-closed meaning of READY: the address seen through the Iran server's loopback SOCKS port must be the foreign
exit's own address. Nothing is called live-qualified until its real data path has been run on real servers.
"""
import importlib
import time
from types import SimpleNamespace

from ng.tunnels import frp_egress as frp
from ng.tunnels.legacy.runner_client import RunnerClient

IP_URL = "https://api.ipify.org"
HEALTH_ATTEMPTS = 3
# A tunnel is READY only if it also moves real bytes, and at a speed customers can use. A few bytes proved the address, not that traffic
# flows: in the first real run, engines that completed 1 MB only in 5 to 8 seconds (about 1 Mbps) still failed the phone's 1.5 MB
# download, while the one that took 0.9 seconds passed. So the proof is 1 MB within four seconds, about 2 Mbps.
BULK_URL = "https://speed.cloudflare.com/__down?bytes=1000000"
BULK_MIN = 950_000
BULK_SECONDS = 4
BULK_COMMAND = ("env -u ALL_PROXY -u all_proxy -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy curl -sS --max-time " + str(BULK_SECONDS) +
                " --noproxy '' --socks5-hostname 127.0.0.1:{port} -o /dev/null -w '%{{size_download}} %{{time_total}}' {url}")


# id -> (name, module, class, version module, transport note, encrypted)
LEGACY = {
    "backhaul": ("Backhaul", "backhaul_egress", "BackhaulEgressEngine", "backhaul", "TCP; the transport itself is not encrypted", False),
    "chisel": ("Chisel (TLS)", "chisel_egress", "ChiselEgressEngine", "chisel", "reverse SOCKS over TLS with a pinned key", True),
    "rathole": ("Rathole", "rathole_egress", "RatholeEgressEngine", "rathole", "TCP with Noise authentication and encryption", True),
    "gost": ("GOST", "gost_egress", "GostEgressEngine", "gost", "SOCKS over TLS with a pinned certificate", True),
    "gre": ("GRE", "gre_egress", "GREEgressEngine", None, "GRE on an owned private /30; no encryption or authentication", False),
    "reverse_tunnel": ("Reverse Tunnel", "reverse_egress", "ReverseEgressEngine", None, "restricted OpenSSH remote forward", True),
}


def quick_probe(source, spec, units: list[str], expected_ip: str = "") -> frp.Health:
    """One light check of the REAL path, cheap enough to repeat every few seconds (the equivalent of a router's check-gateway ping): the tunnel's service is
    active on the Iran server, and one small fetch through its loopback SOCKS port comes back from the foreign exit. The exit is not proven by pinging its public
    address: the fetch has to cross this tunnel, and when the exit's address was recorded at install it has to match it. The heavier proof (bulk transfer) is
    run when a tunnel is installed, tested by hand, or about to be trusted again after an outage."""
    checks = {"source_service_active": False, "socks_proxy_ready": False, "foreign_egress_verified": False}
    if not all(source(f"systemctl is-active --quiet {name}", 15)[0] == 0 for name in units):
        return frp.Health(False, "egress_service_not_active", checks)
    checks["source_service_active"] = True
    code, text = source(frp.c_ip(IP_URL, spec.proxy), 25)
    seen = frp._ip(text) if code == 0 else None
    if seen is None:
        return frp.Health(False, "egress_proxied_internet_failed", checks)
    checks.update(socks_proxy_ready=True, observed_exit_ip=str(seen), probe_target=IP_URL)
    if expected_ip and str(seen) != expected_ip:
        return frp.Health(False, "egress_public_identity_mismatch", checks)
    checks["foreign_egress_verified"] = True
    return frp.Health(True, "", checks)


class FrpEngine:
    """This deployment's own FRP engine, called exactly as before."""

    id, name = "frp_egress", "FRP"
    can_move_exit = True
    plan = staticmethod(frp.plan)
    status = staticmethod(frp.status)
    stop = staticmethod(frp.stop)
    start = staticmethod(frp.start)
    restart = staticmethod(frp.restart)
    remove = staticmethod(frp.remove)

    @staticmethod
    def install(source, exit_, spec, fresh: bool = True):
        return frp.install(source, exit_, spec)

    @staticmethod
    def unit_names(spec) -> dict:
        unit = frp.layout(spec).unit
        return {"source": [unit], "exit": [unit]}

    @staticmethod
    def health(source, exit_, spec, *, sleep=time.sleep):
        return frp.health(source, exit_, spec, sleep=sleep)

    @staticmethod
    def probe(source, exit_, spec, expected_ip: str = ""):
        return quick_probe(source, spec, [frp.layout(spec).unit], expected_ip)

    def describe(self) -> dict:
        return {"id": self.id, "name": self.name, "state": "available", "purpose": "internet egress: Iran server to foreign exit",
                "transport": "tcp", "encrypted": True, "version": frp.RELEASE_VERSION, "live_qualified": False,
                "operations": ["preview", "install", "health", "start", "stop", "restart", "remove", "replace_exit", "rename"],
                "notes": "SOCKS5 on the Iran server's loopback, reached through a TLS control channel from the foreign server. UDP is not carried."}


class LegacyEngine:
    can_move_exit = False

    def __init__(self, engine_id: str):
        self.id = engine_id
        self.name, self._module, self._class, self._versioned, self._transport, self._encrypted = LEGACY[engine_id]

    # -- the vendored engine and its desired-state object

    def _module_obj(self):
        return importlib.import_module("ng.tunnels.legacy." + self._module)

    def _engine(self):
        return getattr(self._module_obj(), self._class)()

    def _version(self) -> str:
        return getattr(importlib.import_module("ng.tunnels.legacy." + self._versioned), "RELEASE_VERSION", "") if self._versioned else ""

    @staticmethod
    def _desired(spec):
        """What the legacy engines read: the tunnel's id and ports (listen = the proxy on the source, remote = the control port)."""
        return SimpleNamespace(exit_id=spec.tunnel_id, listen_port=spec.proxy, remote_port=spec.control, transport="tcp",
                               auth_token=spec.token, source=SimpleNamespace(host=spec.source_host), exit=SimpleNamespace(host=spec.exit_host))

    @staticmethod
    def _clients(source, exit_):
        return RunnerClient(source), RunnerClient(exit_)

    # -- the contract

    def describe(self) -> dict:
        version = self._version()
        return {"id": self.id, "name": self.name, "state": "available", "purpose": "internet egress: Iran server to foreign exit",
                "transport": "tcp", "encrypted": self._encrypted, "version": version, "live_qualified": False,
                "operations": ["preview", "install", "health", "start", "stop", "restart", "remove"],
                "notes": f"{self._transport}. The legacy VPN-Plus egress engine, driven through this panel's server runner; UDP is not carried. "
                         "Not yet run on a real server from this panel."}

    def plan(self, spec) -> list[dict]:
        p = self._module_obj().layout(self._desired(spec))
        version = self._version()
        return [
            {"host": "both", "step": "preflight", "detail": f"ownership of {p['directory']} and its systemd units; ports {p['control']} (source, public) "
                                                              f"and {p['proxy']} (source, loopback) must be free"},
            {"host": "both", "step": "download", "detail": f"{self.name}{' ' + version if version else ''}: the pinned release over HTTPS, or the system's own tools"},
            {"host": "both", "step": "configure", "detail": f"owned files in {p['directory']} (mode 0600, secrets travel on stdin), systemd units "
                                                            f"{p['unit']}* on each host, enabled and started"},
            {"host": "both", "step": "health", "detail": "the address seen through the source's loopback SOCKS port must equal the exit's own public address"},
            {"host": "both", "step": "rollback", "detail": "a first install that fails removes only what this tunnel's id owns (ownership-checked)"},
        ]

    def install(self, source, exit_, spec, fresh: bool = True):
        s, e = self._clients(source, exit_)
        desired = self._desired(spec)
        if not fresh:                                                                # a re-apply: the running binary cannot be overwritten ("Text file busy")
            try:
                self._engine().stop(s, e, desired)                                   # ownership-checked, so it stops only this tunnel's own services
            except (OSError, ValueError):
                pass
        try:
            outcome = self._engine().install(s, e, desired)
        except (OSError, ValueError) as exc:                                        # a transport or write failure mid-install
            outcome = SimpleNamespace(success=False, reason=("egress_install_error:" + type(exc).__name__)[:80])
        if outcome.success:
            return frp.Outcome(True)
        rolled, failed = [], []
        if fresh:                                                                    # never undo a tunnel that once worked
            try:
                undone = self._engine().remove(s, e, desired)                        # ownership-checked: removes only what this id owns
                (rolled if undone.success else failed).extend(["source", "exit"])
            except (OSError, ValueError):
                failed.extend(["source", "exit"])
        return frp.Outcome(False, outcome.reason or "egress_install_failed", rolled_back=rolled, rollback_failed=failed)

    def health(self, source, exit_, spec, *, sleep=time.sleep):
        s, e = self._clients(source, exit_)
        desired = self._desired(spec)
        result = None
        for attempt in range(HEALTH_ATTEMPTS):
            result = self._engine().health(s, e, desired)
            if result.success or result.reason == "egress_service_not_active":
                break
            if attempt + 1 < HEALTH_ATTEMPTS:
                sleep((1.0, 2.0, 4.0)[attempt])                                      # a fresh transport needs a moment to carry traffic
        checks = dict(result.checks or {})
        checks.setdefault("foreign_egress_verified", bool(result.success))
        if result.success:
            code, text = source(frp.c_ip(IP_URL, spec.proxy), 30)                    # one more real fetch through the proxy, to show the address
            seen = frp._ip(text) if code == 0 else None
            checks.update(observed_exit_ip=str(seen) if seen else "", health_target=IP_URL)
            size, seconds = self._bulk(source, spec.proxy)
            checks.update(bulk_bytes=size, bulk_seconds=seconds, bulk_transfer_verified=size >= BULK_MIN)
            if size < BULK_MIN:                                                      # the address came through, real traffic does not
                return frp.Health(False, "egress_bulk_transfer_failed", checks)
        return frp.Health(bool(result.success), "" if result.success else (result.reason or "egress_traffic_not_verified"), checks)

    def probe(self, source, exit_, spec, expected_ip: str = ""):
        return quick_probe(source, spec, self.unit_names(spec)["source"], expected_ip)

    @staticmethod
    def _bulk(source, port: int) -> tuple[int, float]:
        """Bytes and seconds of one real download through the source's loopback SOCKS port; (0, 0.0) when it stalls or fails."""
        _code, text = source(BULK_COMMAND.format(port=port, url=BULK_URL), 30)
        parts = (text or "").strip().split()
        try:
            return int(parts[-2]), float(parts[-1])
        except (ValueError, IndexError):
            return 0, 0.0

    def status(self, source, exit_, spec) -> dict:
        module, desired = self._module_obj(), self._desired(spec)
        units = self.unit_names(spec)
        active = lambda run, side: all(run(f"systemctl is-active --quiet {name}", 15)[0] == 0 for name in units[side])
        return {"source_service_active": active(source, "source"), "exit_service_active": active(exit_, "exit")}

    def unit_names(self, spec) -> dict:
        module, desired = self._module_obj(), self._desired(spec)
        side = lambda is_source: list(module.units(desired, is_source)) if hasattr(module, "units") else [module.layout(desired)["unit"]]
        return {"source": side(True), "exit": side(False)}

    def _operation(self, name, source, exit_, spec):
        s, e = self._clients(source, exit_)
        outcome = getattr(self._engine(), name)(s, e, self._desired(spec))
        return frp.Outcome(bool(outcome.success), "" if outcome.success else (outcome.reason or "egress_operation_failed"))

    def stop(self, source, exit_, spec):
        return self._operation("stop", source, exit_, spec)

    def start(self, source, exit_, spec):
        return self._operation("start", source, exit_, spec)

    def restart(self, source, exit_, spec):
        return self._operation("restart", source, exit_, spec)

    def remove(self, source, exit_, spec):
        return self._operation("remove", source, exit_, spec)


REGISTRY = {"frp_egress": FrpEngine(), **{engine_id: LegacyEngine(engine_id) for engine_id in LEGACY}}


def get(engine_id: str):
    try:
        return REGISTRY[engine_id]
    except KeyError:
        raise ValueError("engine_unsupported") from None


def catalog() -> list[dict]:
    """What can be created. The two legacy engines that were never part of the approved egress set stay listed, and not offered."""
    items = [engine.describe() for engine in REGISTRY.values()]
    items.append({"id": "wstunnel", "name": "WSTunnel", "state": "not_ported", "purpose": "port forwarding in the legacy panel, not an egress engine",
                  "live_qualified": False, "operations": [], "notes": "outside the legacy panel's approved egress set"})
    items.append({"id": "spoof_tunnel", "name": "Spoof Tunnel", "state": "unsupported", "purpose": "emergency", "live_qualified": False, "operations": [],
                  "notes": "kept unsupported in the legacy panel as well; never offered"})
    return items
