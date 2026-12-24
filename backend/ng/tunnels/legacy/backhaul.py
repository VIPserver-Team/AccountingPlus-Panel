# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/backhaul.py at 1c5b12f). Only import lines and the on-server
# namespace (vpnplus-* -> acctplus-*) differ from the original.
"""Backhaul (https://github.com/Musixal/Backhaul) - real adapter class.
QUALIFIED: every operation below encodes the exact command sequence
live-proven in docs/tunnels/BACKHAUL-INSTALL-DISCOVERY.md (Phase 2F),
narrowed to exactly what was tested - only `tcp` transport, no
multi-exit fan-out, no `remove`. Exit runs `[server]` (publicly
reachable, exposes the forwarded port), Source runs `[client]` (dials
out) - confirmed from the real field semantics, not the README's own
"[server]# Local, IRAN" example comment (see the discovery doc for why
that comment does not apply to this project's Source/Exit split).

This adapter class was live-verified end to end against the same two
Lab VMs (systemd-based install/health/repair/change_port/stop, not the
qualification pass's manual nohup) - the config format needed no
correction (unlike FRP's, see backend.tunnels.engines.frp's own
docstring), but the same restart-settle race applies here too
(`_wait_active()` below polls before trusting any restart/start exit
code).

Runs from the root-privileged panel operation consumer, same calling
convention as backend.tunnels.engines.frp - every method takes two
ALREADY-CONNECTED paramiko.SSHClient objects; this module never
resolves a secret or opens a connection itself. Real, pinned release
(v0.7.2, the exact version qualified).
"""
import shlex

from .contracts import TunnelEngineCapabilities, TunnelOutcome, TunnelHealthResult

RELEASE_VERSION = '0.7.2'
INSTALL_DIR = '/opt/acctplus-backhaul'
CONTROL_PORT = 3080  # server bind_addr port - an internal implementation detail, never user-facing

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
    - see the identical, live-caught race documented in
    backend.tunnels.engines.frp._wait_active. Never trust a bare
    restart/start exit code alone."""
    cmd = f'for i in $(seq 1 {attempts}); do systemctl is-active --quiet {unit} && exit 0; sleep {delay}; done; exit 1'
    status, _ = _exec(client, cmd, timeout=attempts * delay + 10)
    return status == 0


def _download_cmd():
    url = f'https://github.com/Musixal/Backhaul/releases/download/v{RELEASE_VERSION}/backhaul_linux_amd64.tar.gz'
    return (
        f'mkdir -p {INSTALL_DIR} && cd {INSTALL_DIR} && '
        f'curl -fsSL -o backhaul.tar.gz {shlex.quote(url)} && '
        f'tar xzf backhaul.tar.gz && rm -f backhaul.tar.gz'
    )


def _server_toml(desired):
    # Exit side: listens on CONTROL_PORT for the control channel, and
    # forwards remote_port through the tunnel to the Source's own
    # listen_port on its own loopback - the real, live-proven mapping
    # (see BACKHAUL-INSTALL-DISCOVERY.md): "<remote_port>=127.0.0.1:<listen_port>".
    return (
        '[server]\n'
        f'bind_addr = "0.0.0.0:{CONTROL_PORT}"\n'
        'transport = "tcp"\n'
        f'token = "{desired.auth_token}"\n'
        'log_level = "info"\n'
        'web_port = 0\n'
        'ports = [\n'
        f'  "{desired.remote_port}=127.0.0.1:{desired.listen_port}",\n'
        ']\n'
    )


def _client_toml(desired):
    return (
        '[client]\n'
        f'remote_addr = "{desired.exit.host}:{CONTROL_PORT}"\n'
        'transport = "tcp"\n'
        f'token = "{desired.auth_token}"\n'
        'log_level = "info"\n'
    )


def _unit(config_name, description):
    # StartLimitIntervalSec=0 - see backend.tunnels.engines.frp._unit's
    # own docstring (Phase 2G.2 live-verification finding, identical
    # fix applies here): without it, systemd's default crash-loop
    # protection can trip after a handful of legitimate operator
    # actions in quick succession and leave the unit start-limit-hit.
    return (
        '[Unit]\n'
        f'Description={description}\n'
        'After=network-online.target\n'
        'Wants=network-online.target\n'
        'StartLimitIntervalSec=0\n\n'
        '[Service]\n'
        'Type=simple\n'
        f'WorkingDirectory={INSTALL_DIR}\n'
        f'ExecStart={INSTALL_DIR}/backhaul -c {INSTALL_DIR}/{config_name}\n'
        'Restart=always\n'
        'RestartSec=2\n\n'
        '[Install]\n'
        'WantedBy=multi-user.target\n'
    )


def _write_file(client, path, content):
    return _exec(client, f'cat > {shlex.quote(path)} <<\'VPNPLUS_EOF\'\n{content}\nVPNPLUS_EOF\n')


class BackhaulEngine:
    engine_id = 'BACKHAUL'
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
        _write_file(exit_client, f'{INSTALL_DIR}/server.toml', _server_toml(desired))
        _write_file(exit_client, '/etc/systemd/system/vpnplus-backhaul-exit.service', _unit('server.toml', 'VPN-Plus Backhaul tunnel (Exit/server side)'))
        _write_file(source_client, f'{INSTALL_DIR}/client.toml', _client_toml(desired))
        _write_file(source_client, '/etc/systemd/system/vpnplus-backhaul-source.service', _unit('client.toml', 'VPN-Plus Backhaul tunnel (Source/client side)'))
        for client in (exit_client, source_client):
            status, out = _exec(client, 'systemctl daemon-reload')
            if status != 0:
                return TunnelOutcome(False, reason='systemd_reload_failed', log_tail=out[-2000:])
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def start(self, source_client, exit_client, desired):
        # Real qualification order: the server (Exit) must be listening
        # before the client (Source) dials out, matching every live test
        # sequence in BACKHAUL-INSTALL-DISCOVERY.md.
        status_e, out_e = _exec(exit_client, 'systemctl enable --now vpnplus-backhaul-exit')
        status_s, out_s = _exec(source_client, 'systemctl enable --now vpnplus-backhaul-source')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_start_failed', log_tail=(out_e + out_s)[-2000:])
        if not (_wait_active(exit_client, 'vpnplus-backhaul-exit') and _wait_active(source_client, 'vpnplus-backhaul-source')):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def stop(self, source_client, exit_client, desired):
        status_s, out_s = _exec(source_client, 'systemctl stop vpnplus-backhaul-source')
        status_e, out_e = _exec(exit_client, 'systemctl stop vpnplus-backhaul-exit')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_stop_failed', log_tail=(out_e + out_s)[-2000:])
        return TunnelOutcome(True)

    def restart(self, source_client, exit_client, desired):
        status_e, out_e = _exec(exit_client, 'systemctl restart vpnplus-backhaul-exit')
        status_s, out_s = _exec(source_client, 'systemctl restart vpnplus-backhaul-source')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_restart_failed', log_tail=(out_e + out_s)[-2000:])
        if not (_wait_active(exit_client, 'vpnplus-backhaul-exit') and _wait_active(source_client, 'vpnplus-backhaul-source')):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def health(self, source_client, exit_client, desired):
        status_e, out_e = _exec(exit_client, 'systemctl is-active vpnplus-backhaul-exit')
        status_s, out_s = _exec(source_client, 'systemctl is-active vpnplus-backhaul-source')
        exit_active = out_e.strip() == 'active'
        source_active = out_s.strip() == 'active'
        if not (exit_active and source_active):
            return TunnelHealthResult(False, reason='service_not_active',
                                       checks={'exit_active': exit_active, 'source_active': source_active})
        # Real qualification finding (see BACKHAUL-INSTALL-DISCOVERY.md):
        # a bad-auth failure looks identical to a generic network error in
        # Backhaul's own logs (repeating EOF, no distinct message) -
        # unlike FRP, this can only confirm a *recent* successful
        # handshake, never distinguish *why* one is currently missing.
        status_l, out_l = _exec(source_client, 'journalctl -u vpnplus-backhaul-source -n 20 --no-pager')
        handshake = 'control channel established successfully' in out_l
        return TunnelHealthResult(handshake, reason=None if handshake else 'no_recent_successful_handshake',
                                   handshake_confirmed=handshake,
                                   checks={'exit_active': True, 'source_active': True})

    def change_port(self, source_client, exit_client, desired):
        # AUTO must be resolved before any remote change; never render None.
        if any(type(port) is not int or not 1 <= port <= 65535
               for port in (desired.listen_port, desired.remote_port)):
            return TunnelOutcome(False, reason='tunnel_ports_required')
        # Real qualification finding: the ports= mapping is a
        # server-side (Exit) setting - only the Exit needs rewriting/
        # restarting; the client reconnects on its own (proven live).
        _write_file(exit_client, f'{INSTALL_DIR}/server.toml', _server_toml(desired))
        status, out = _exec(exit_client, 'systemctl restart vpnplus-backhaul-exit')
        if status != 0:
            return TunnelOutcome(False, reason='port_change_restart_failed', log_tail=out[-2000:])
        if not _wait_active(exit_client, 'vpnplus-backhaul-exit'):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def repair(self, source_client, exit_client, desired):
        # AUTO must be resolved before any remote change; never render None.
        if any(type(port) is not int or not 1 <= port <= 65535
               for port in (desired.listen_port, desired.remote_port)):
            return TunnelOutcome(False, reason='tunnel_ports_required')
        # `reset-failed` - see frp.py's own repair() docstring (Phase
        # 2G.2 live-verification finding, identical defensive fix).
        for client, unit in ((exit_client, 'vpnplus-backhaul-exit'), (source_client, 'vpnplus-backhaul-source')):
            _exec(client, f'systemctl reset-failed {unit}')
        outcome = self.configure(source_client, exit_client, desired)
        if not outcome.success:
            return outcome
        return self.restart(source_client, exit_client, desired)

    def remove(self, source_client, exit_client, desired):
        raise NotImplementedError('backhaul_remove_not_yet_qualified')
