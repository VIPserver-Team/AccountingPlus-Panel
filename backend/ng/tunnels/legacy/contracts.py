# Vendored from the legacy VPN-Plus panel (backend/tunnels/contracts.py at 1c5b12f). Only import lines and the on-server
# namespace (vpnplus-* -> acctplus-*) differ from the original.
"""Generic TunnelEngine contracts (Phase 2F), directly analogous to
backend/provisioning/contracts.py's BackendLifecycleProvider - a plugin
architecture per engine, never hardcoded into generic core.

    TunnelEngineAdapter
        |-- BackhaulEngine        (real project, github.com/Musixal/Backhaul)
        |-- WireGuardEngine       (native kernel module + wg-tools)
        |-- GREEngine             (native iproute2, no install needed)
        |-- RatholeEngine         (real project, github.com/rathole-org/rathole)
        |-- FRPEngine             (real project, github.com/fatedier/frp)
        |-- ReverseTunnelEngine   (native SSH remote port forwarding)
        |-- SpoofTunnelEngine     (optional, unqualified - see catalog notes)
        `-- (future engines register the same way)

Nothing here performs SSH/network I/O - see backend/tunnels/engines/<id>.py
for each engine's own real install/configure/health logic (built only
once that engine is actually live-qualified; every engine ships as an
UnqualifiedEngine scaffold, backend/tunnels/engines/base.py, until then).
"""
from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class TunnelEngineCapabilities:
    """What THIS specific engine adapter has actually proven, never more
    than what real qualification confirmed (same rule as
    BackendCapabilities) - an engine with real capabilities set here
    must be QUALIFIED or PARTIALLY_QUALIFIED in the catalog, never
    DOCUMENTED/PLANNED/UNSUPPORTED (enforced in
    backend.tunnels.catalog.TunnelEngineCatalogEntry.__post_init__)."""
    transports: tuple[str, ...] = ()  # e.g. ('tcp', 'udp', 'ws', 'wss')
    # Whether ONE source-side install of this engine can itself fan out
    # to multiple Exits (some engines multiplex natively); False just
    # means "one engine instance per Exit", which Accounting-Plus's own
    # Exit Pool already supports regardless of this flag (see
    # docs/tunnels/TUNNEL-ENGINE-ARCHITECTURE.md).
    multi_exit: bool = False
    install: bool = False
    configure: bool = False
    start: bool = False
    stop: bool = False
    restart: bool = False
    health: bool = False
    port_change: bool = False
    repair: bool = False
    remove: bool = False
    rollback: bool = False

    def supports(self, transport: str) -> bool:
        return transport in self.transports


@dataclass(frozen=True)
class TunnelEndpoint:
    """One side (Source or Exit) of a tunnel - reuses the same SSH
    access shape as backend.provisioning.contracts.PreparedServer, kept
    separate so a TunnelEngineAdapter never has to know about Backend/
    Server-inventory internals. The real secret is resolved by the
    caller (root job consumer) and passed here only as an opaque
    already-authenticated paramiko-style credential, never a reference
    string."""
    host: str
    ssh_port: int
    ssh_username: str


@dataclass(frozen=True)
class TunnelDesired:
    """One Tunnel Exit's desired configuration - the async job queue's
    input to a TunnelEngineAdapter.install()/configure(), mirroring
    LifecycleDesired's role for Provider users. `listen_port`/
    `remote_port` name-match `cp_backend_exits.primary_port`/
    `remote_port` (Multi-Endpoint phase) - a future job-wiring layer
    maps primary_port -> listen_port when building this from a real
    Exit row. `auth_token` is Accounting-Plus-generated (mirrors
    backend.backends.zero_touch generating admin_username/password
    before installing) - every engine live-qualified so far
    (FRP/Backhaul) uses a shared-secret token for its control channel."""
    exit_id: str
    engine_id: str
    source: TunnelEndpoint
    exit: TunnelEndpoint
    transport: str | None
    listen_port: int | None
    remote_port: int | None
    auth_token: str
    fallback_ports: tuple[int, ...] = ()
    enabled: bool = True
    revision: int = 1


@dataclass(frozen=True)
class TunnelOutcome:
    """Provider-agnostic result for every mutating engine operation -
    never claims success the operation did not itself verify (mirrors
    backend.backends.install.InstallOutcome's honesty rule)."""
    success: bool
    reason: str | None = None
    listen_port: int | None = None
    remote_port: int | None = None
    log_tail: str = ''


@dataclass(frozen=True)
class TunnelHealthResult:
    success: bool
    reason: str | None = None
    handshake_confirmed: bool = False
    latency_ms: float | None = None
    checks: dict = field(default_factory=dict)


class TunnelEngineAdapter(Protocol):
    """One implementation per catalog `engine_id`. An adapter with no
    real qualification evidence yet MUST be an UnqualifiedEngine
    (backend.tunnels.engines.base) that refuses every operation rather
    than guessing a command sequence - the exact same rule
    BackendLifecycleProvider scaffolds already follow.

    Every method takes two ALREADY-CONNECTED paramiko.SSHClient objects
    (source_client, exit_client) - mirroring exactly how
    backend.backends.install.run() connects once and passes a bare
    `client` into a Provider's own `install(client, params)` function;
    here two connections are needed (Source and Exit) instead of one.
    Connection/secret-resolution happens in the caller (the future
    root-privileged tunnel_setup job, mirroring backend.backends.
    zero_touch.run()) - an adapter never resolves or stores a secret
    itself."""
    capabilities: TunnelEngineCapabilities

    def install(self, source_client, exit_client, desired: TunnelDesired) -> TunnelOutcome: ...
    def configure(self, source_client, exit_client, desired: TunnelDesired) -> TunnelOutcome: ...
    def start(self, source_client, exit_client, desired: TunnelDesired) -> TunnelOutcome: ...
    def stop(self, source_client, exit_client, desired: TunnelDesired) -> TunnelOutcome: ...
    def restart(self, source_client, exit_client, desired: TunnelDesired) -> TunnelOutcome: ...
    def health(self, source_client, exit_client, desired: TunnelDesired) -> TunnelHealthResult: ...
    def change_port(self, source_client, exit_client, desired: TunnelDesired) -> TunnelOutcome: ...
    def repair(self, source_client, exit_client, desired: TunnelDesired) -> TunnelOutcome: ...
    def remove(self, source_client, exit_client, desired: TunnelDesired) -> TunnelOutcome: ...
