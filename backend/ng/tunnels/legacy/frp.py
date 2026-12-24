# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/frp.py at 1c5b12f). Only import lines and the on-server
# namespace (vpnplus-* -> acctplus-*) differ from the original.
"""FRP (https://github.com/fatedier/frp) - real adapter class. QUALIFIED:
every operation below encodes the exact command sequence live-proven in
docs/tunnels/FRP-INSTALL-DISCOVERY.md (Phase 2F), narrowed to exactly
what was tested - `capabilities` never claims more than that (only
`tcp` transport, no multi-exit fan-out, no `remove` - a full clean
uninstall was never tested, only process/service stop). This adapter
class itself was then live-verified end to end against the same two
Lab VMs (systemd-based install/health/repair/change_port/stop, not the
qualification pass's manual nohup) - that pass caught two real bugs
this docstring records: `frps.toml` must NOT have a `[server]` section
header (frps 0.71.0 rejects it with `json: unknown field "server"` -
Backhaul's TOML genuinely does use `[server]`/`[client]`, don't copy
that convention onto FRP), and `systemctl restart` returns before the
new process reaches "active" (`_wait_active()` below polls before
trusting any restart/start exit code).

Runs from the root-privileged panel operation consumer (mirrors
backend.backends.zero_touch/install.py exactly) - every method takes
two ALREADY-CONNECTED paramiko.SSHClient objects; this module never
resolves a secret or opens a connection itself. Real, pinned release
(v0.71.0, the exact version qualified) - never `latest`, matching the
same pinning discipline already used for every Provider installer.
"""
import shlex

from .contracts import TunnelEngineCapabilities, TunnelOutcome, TunnelHealthResult

RELEASE_VERSION = '0.71.0'
INSTALL_DIR = '/opt/acctplus-frp'
CONTROL_PORT = 7000  # frps bindPort - an internal implementation detail, never user-facing

CAPABILITIES = TunnelEngineCapabilities(
    transports=('tcp',), multi_exit=False,
    install=True, configure=True, start=True, stop=True, restart=True,
    health=True, port_change=True, repair=True, remove=False, rollback=True,
)


def _exec(client, cmd, timeout=60):
    _, stdout, _ = client.exec_command(cmd, timeout=timeout, get_pty=False)
    status = stdout.channel.recv_exit_status()
    out = stdout.read(65536).decode('utf-8', errors='replace')
    return status, out


def _wait_active(client, unit, attempts=5, delay=1):
    """A `systemctl restart` returns before the new process has settled
    - a real, live-caught race (this adapter's own verification pass hit
    `is-active` mid-restart and saw a false-negative "inactive"). Never
    trust a bare restart/start exit code alone; poll briefly for the
    unit to actually reach `active` before reporting success."""
    cmd = f'for i in $(seq 1 {attempts}); do systemctl is-active --quiet {unit} && exit 0; sleep {delay}; done; exit 1'
    status, _ = _exec(client, cmd, timeout=attempts * delay + 10)
    return status == 0


def _download_cmd():
    url = f'https://github.com/fatedier/frp/releases/download/v{RELEASE_VERSION}/frp_{RELEASE_VERSION}_linux_amd64.tar.gz'
    return (
        f'mkdir -p {INSTALL_DIR} && cd {INSTALL_DIR} && '
        f'curl -fsSL -o frp.tar.gz {shlex.quote(url)} && '
        f'tar xzf frp.tar.gz --strip-components=1 && rm -f frp.tar.gz'
    )


def _server_toml(desired):
    # No [server] section header - FRP's top-level frps.toml settings are
    # bare keys (confirmed live: a [server] header makes frps 0.71.0
    # reject the file with "json: unknown field \"server\"" - a real bug
    # caught during this adapter's own live verification pass, not
    # present in the exact config proven in FRP-INSTALL-DISCOVERY.md).
    return (
        f'bindPort = {CONTROL_PORT}\n'
        'auth.method = "token"\n'
        f'auth.token = "{desired.auth_token}"\n'
    )


def _client_toml(desired):
    return (
        f'serverAddr = "{desired.exit.host}"\n'
        f'serverPort = {CONTROL_PORT}\n'
        'auth.method = "token"\n'
        f'auth.token = "{desired.auth_token}"\n\n'
        '[[proxies]]\n'
        f'name = "exit-{desired.exit_id}"\n'
        'type = "tcp"\n'
        'localIP = "127.0.0.1"\n'
        f'localPort = {desired.listen_port}\n'
        f'remotePort = {desired.remote_port}\n'
    )


def _unit(binary, config_name, description):
    # StartLimitIntervalSec=0 (Phase 2G.2, found during live dual-VM
    # operator-lifecycle verification): without it, systemd's own
    # default crash-loop protection (5 starts / 10s) can trip after a
    # handful of legitimate operator actions in quick succession
    # (Restart, then Change Port, then a Change-Port rollback each
    # restart this unit) and leave the service in start-limit-hit -
    # permanently down until a manual `systemctl reset-failed`, with no
    # code-level indication anything is wrong. Accounting-Plus's own
    # per-Exit job lock (store.begin_tunnel_operation) already prevents
    # true overlapping operations; systemd's own crash-loop guard is
    # redundant here and, at its default settings, actively harmful to
    # normal operator use of this feature.
    return (
        '[Unit]\n'
        f'Description={description}\n'
        'After=network-online.target\n'
        'Wants=network-online.target\n'
        'StartLimitIntervalSec=0\n\n'
        '[Service]\n'
        'Type=simple\n'
        f'WorkingDirectory={INSTALL_DIR}\n'
        f'ExecStart={INSTALL_DIR}/{binary} -c {INSTALL_DIR}/{config_name}\n'
        'Restart=always\n'
        'RestartSec=2\n\n'
        '[Install]\n'
        'WantedBy=multi-user.target\n'
    )


def _write_file(client, path, content):
    # printf %s avoids any shell interpretation of the heredoc body;
    # config values are all Accounting-Plus-generated (host/token/ports),
    # never operator-typed free text, so this is not an injection concern,
    # but quoting the whole payload once is still the honest way to do it.
    return _exec(client, f'cat > {shlex.quote(path)} <<\'VPNPLUS_EOF\'\n{content}\nVPNPLUS_EOF\n')


class FRPEngine:
    engine_id = 'FRP'
    capabilities = CAPABILITIES

    def install(self, source_client, exit_client, desired):
        # AUTO must be resolved before any remote change; never render None.
        if any(type(port) is not int or not 1 <= port <= 65535
               for port in (desired.listen_port, desired.remote_port)):
            return TunnelOutcome(False, reason='tunnel_ports_required')
        for client in (exit_client, source_client):
            status, out = _exec(client, _download_cmd(), timeout=60)
            if status != 0:
                return TunnelOutcome(False, reason='install_download_failed', log_tail=out[-2000:])
        outcome = self.configure(source_client, exit_client, desired)
        if not outcome.success:
            return outcome
        return self.start(source_client, exit_client, desired)

    def configure(self, source_client, exit_client, desired):
        # AUTO must be resolved before any remote change; never render None.
        if any(type(port) is not int or not 1 <= port <= 65535
               for port in (desired.listen_port, desired.remote_port)):
            return TunnelOutcome(False, reason='tunnel_ports_required')
        _write_file(exit_client, f'{INSTALL_DIR}/frps.toml', _server_toml(desired))
        _write_file(exit_client, '/etc/systemd/system/vpnplus-frp-exit.service', _unit('frps', 'frps.toml', 'VPN-Plus FRP tunnel (Exit/server side)'))
        _write_file(source_client, f'{INSTALL_DIR}/frpc.toml', _client_toml(desired))
        _write_file(source_client, '/etc/systemd/system/vpnplus-frp-source.service', _unit('frpc', 'frpc.toml', 'VPN-Plus FRP tunnel (Source/client side)'))
        for client in (exit_client, source_client):
            status, out = _exec(client, 'systemctl daemon-reload')
            if status != 0:
                return TunnelOutcome(False, reason='systemd_reload_failed', log_tail=out[-2000:])
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def start(self, source_client, exit_client, desired):
        status_e, out_e = _exec(exit_client, 'systemctl enable --now vpnplus-frp-exit')
        status_s, out_s = _exec(source_client, 'systemctl enable --now vpnplus-frp-source')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_start_failed', log_tail=(out_e + out_s)[-2000:])
        if not (_wait_active(exit_client, 'vpnplus-frp-exit') and _wait_active(source_client, 'vpnplus-frp-source')):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def stop(self, source_client, exit_client, desired):
        status_s, out_s = _exec(source_client, 'systemctl stop vpnplus-frp-source')
        status_e, out_e = _exec(exit_client, 'systemctl stop vpnplus-frp-exit')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_stop_failed', log_tail=(out_e + out_s)[-2000:])
        return TunnelOutcome(True)

    def restart(self, source_client, exit_client, desired):
        # Real qualification order: restart the Exit (server) first, then
        # the Source (client) - frpc auto-reconnects on its own even
        # without a restart, but restarting both was proven live and is
        # the safer default for a real port/token change to take effect
        # on both sides at once.
        status_e, out_e = _exec(exit_client, 'systemctl restart vpnplus-frp-exit')
        status_s, out_s = _exec(source_client, 'systemctl restart vpnplus-frp-source')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_restart_failed', log_tail=(out_e + out_s)[-2000:])
        if not (_wait_active(exit_client, 'vpnplus-frp-exit') and _wait_active(source_client, 'vpnplus-frp-source')):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def health(self, source_client, exit_client, desired):
        status_e, out_e = _exec(exit_client, 'systemctl is-active vpnplus-frp-exit')
        status_s, out_s = _exec(source_client, 'systemctl is-active vpnplus-frp-source')
        exit_active = out_e.strip() == 'active'
        source_active = out_s.strip() == 'active'
        if not (exit_active and source_active):
            return TunnelHealthResult(False, reason='service_not_active',
                                       checks={'exit_active': exit_active, 'source_active': source_active})
        # Real qualification finding: a successful login is the only
        # trustworthy live signal frpc's own log gives (see
        # FRP-INSTALL-DISCOVERY.md) - `journalctl` reads the same
        # StandardOutput a systemd service writes.
        status_l, out_l = _exec(source_client, 'journalctl -u vpnplus-frp-source -n 20 --no-pager')
        handshake = 'login to server success' in out_l
        return TunnelHealthResult(handshake, reason=None if handshake else 'no_recent_successful_login',
                                   handshake_confirmed=handshake,
                                   checks={'exit_active': True, 'source_active': True})

    def change_port(self, source_client, exit_client, desired):
        # AUTO must be resolved before any remote change; never render None.
        if any(type(port) is not int or not 1 <= port <= 65535
               for port in (desired.listen_port, desired.remote_port)):
            return TunnelOutcome(False, reason='tunnel_ports_required')
        # Real qualification finding: remotePort is a client-side
        # (frpc.toml) setting for a TCP proxy - only the Source side
        # needs rewriting/restarting; the Exit's frps.toml never
        # mentions per-proxy ports at all.
        _write_file(source_client, f'{INSTALL_DIR}/frpc.toml', _client_toml(desired))
        status, out = _exec(source_client, 'systemctl restart vpnplus-frp-source')
        if status != 0:
            return TunnelOutcome(False, reason='port_change_restart_failed', log_tail=out[-2000:])
        if not _wait_active(source_client, 'vpnplus-frp-source'):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def repair(self, source_client, exit_client, desired):
        # AUTO must be resolved before any remote change; never render None.
        if any(type(port) is not int or not 1 <= port <= 65535
               for port in (desired.listen_port, desired.remote_port)):
            return TunnelOutcome(False, reason='tunnel_ports_required')
        # Real qualification finding: re-writing both configs and
        # restarting both services is exactly the rollback sequence
        # proven live (restore known-good config -> restart -> recover).
        # `reset-failed` (Phase 2G.2 live-verification finding) clears
        # any pre-existing systemd start-limit-hit lockout from BEFORE
        # this unit file carried StartLimitIntervalSec=0 - defensive
        # belt-and-suspenders for an already-deployed unit predating the
        # fix; harmless (a no-op) on a unit that was never rate-limited.
        for client, unit in ((exit_client, 'vpnplus-frp-exit'), (source_client, 'vpnplus-frp-source')):
            _exec(client, f'systemctl reset-failed {unit}')
        outcome = self.configure(source_client, exit_client, desired)
        if not outcome.success:
            return outcome
        return self.restart(source_client, exit_client, desired)

    def remove(self, source_client, exit_client, desired):
        raise NotImplementedError('frp_remove_not_yet_qualified')
