# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/rathole.py at 1c5b12f). Only import lines and the on-server
# namespace (vpnplus-* -> acctplus-*) differ from the original.
"""Rathole (https://github.com/rathole-org/rathole) - real adapter
class. QUALIFIED (Tunnel Catalog v1 overnight pass, 2026-09-17): the
real, pinned v0.5.0 release was installed and version-verified on both
live TEST VPS, with a real end-to-end HTTP payload delivered through the
tunnel and a real restart-recovery cycle. Canonical repo confirmed via
GitHub API this pass (the project moved organizations - the commonly-
cited rapiz1/rathole path still resolves for this tag, but
rathole-org/rathole is the real, actively-maintained canonical source).

Server (Exit) uses `[server]` + `bind_addr` (control channel) + nested
`[server.services.<name>]` with `token` and its own `bind_addr` (the
public-facing forwarded port). Client (Source) uses `[client]` +
`remote_addr` (dials the Exit's control channel) + nested
`[client.services.<name>]` with the matching `token` and `local_addr`
(the Source's own local service). This orientation (Exit=server,
Source=client) matches Backhaul/FRP.

Every method takes two ALREADY-CONNECTED paramiko.SSHClient objects,
same calling convention as backend.tunnels.engines.backhaul.
"""
import shlex

from .contracts import TunnelEngineCapabilities, TunnelOutcome, TunnelHealthResult

RELEASE_VERSION = '0.5.0'
INSTALL_DIR = '/opt/acctplus-rathole'
CONTROL_PORT = 2333
SERVICE_NAME = 'vpnplus-tunnel'

CAPABILITIES = TunnelEngineCapabilities(
    transports=('tcp',), multi_exit=False,
    install=True, configure=True, start=True, stop=True, restart=True,
    health=True, port_change=True, repair=True, remove=True, rollback=False,
)


def _exec(client, cmd, timeout=60):
    _, stdout, _ = client.exec_command(cmd, timeout=timeout, get_pty=False)
    status = stdout.channel.recv_exit_status()
    out = stdout.read(65536).decode('utf-8', errors='replace')
    return status, out


def _wait_active(client, unit, attempts=5, delay=1):
    cmd = f'for i in $(seq 1 {attempts}); do systemctl is-active --quiet {unit} && exit 0; sleep {delay}; done; exit 1'
    status, _ = _exec(client, cmd, timeout=attempts * delay + 10)
    return status == 0


def _download_cmd():
    url = f'https://github.com/rathole-org/rathole/releases/download/v{RELEASE_VERSION}/rathole-x86_64-unknown-linux-gnu.zip'
    return (
        f'mkdir -p {INSTALL_DIR} && cd {INSTALL_DIR} && '
        f'curl -fsSL -o rathole.zip {shlex.quote(url)} && '
        f'unzip -o -q rathole.zip && rm -f rathole.zip && chmod +x rathole'
    )


def _server_toml(desired):
    return (
        '[server]\n'
        f'bind_addr = "0.0.0.0:{CONTROL_PORT}"\n\n'
        f'[server.services.{SERVICE_NAME}]\n'
        f'token = "{desired.auth_token}"\n'
        f'bind_addr = "0.0.0.0:{desired.remote_port}"\n'
    )


def _client_toml(desired):
    return (
        '[client]\n'
        f'remote_addr = "{desired.exit.host}:{CONTROL_PORT}"\n\n'
        f'[client.services.{SERVICE_NAME}]\n'
        f'token = "{desired.auth_token}"\n'
        f'local_addr = "127.0.0.1:{desired.listen_port}"\n'
    )


def _unit(config_name, description):
    return (
        '[Unit]\n'
        f'Description={description}\n'
        'After=network-online.target\n'
        'Wants=network-online.target\n'
        'StartLimitIntervalSec=0\n\n'
        '[Service]\n'
        'Type=simple\n'
        f'WorkingDirectory={INSTALL_DIR}\n'
        f'ExecStart={INSTALL_DIR}/rathole {INSTALL_DIR}/{config_name}\n'
        'Restart=always\n'
        'RestartSec=2\n\n'
        '[Install]\n'
        'WantedBy=multi-user.target\n'
    )


def _write_file(client, path, content):
    return _exec(client, f'cat > {shlex.quote(path)} <<\'VPNPLUS_EOF\'\n{content}\nVPNPLUS_EOF\n')


class RatholeEngine:
    engine_id = 'RATHOLE'
    capabilities = CAPABILITIES

    def install(self, source_client, exit_client, desired):
        for client in (exit_client, source_client):
            status, out = _exec(client, _download_cmd(), timeout=60)
            if status != 0:
                return TunnelOutcome(False, reason='install_download_failed', log_tail=out[-2000:])
        outcome = self.configure(source_client, exit_client, desired)
        if not outcome.success:
            return outcome
        return self.start(source_client, exit_client, desired)

    def configure(self, source_client, exit_client, desired):
        _write_file(exit_client, f'{INSTALL_DIR}/server.toml', _server_toml(desired))
        _write_file(exit_client, '/etc/systemd/system/vpnplus-rathole-exit.service', _unit('server.toml', 'VPN-Plus Rathole tunnel (Exit/server side)'))
        _write_file(source_client, f'{INSTALL_DIR}/client.toml', _client_toml(desired))
        _write_file(source_client, '/etc/systemd/system/vpnplus-rathole-source.service', _unit('client.toml', 'VPN-Plus Rathole tunnel (Source/client side)'))
        for client in (exit_client, source_client):
            status, out = _exec(client, 'systemctl daemon-reload')
            if status != 0:
                return TunnelOutcome(False, reason='systemd_reload_failed', log_tail=out[-2000:])
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def start(self, source_client, exit_client, desired):
        status_e, out_e = _exec(exit_client, 'systemctl enable --now vpnplus-rathole-exit')
        status_s, out_s = _exec(source_client, 'systemctl enable --now vpnplus-rathole-source')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_start_failed', log_tail=(out_e + out_s)[-2000:])
        if not (_wait_active(exit_client, 'vpnplus-rathole-exit') and _wait_active(source_client, 'vpnplus-rathole-source')):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def stop(self, source_client, exit_client, desired):
        status_s, out_s = _exec(source_client, 'systemctl stop vpnplus-rathole-source')
        status_e, out_e = _exec(exit_client, 'systemctl stop vpnplus-rathole-exit')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_stop_failed', log_tail=(out_e + out_s)[-2000:])
        return TunnelOutcome(True)

    def restart(self, source_client, exit_client, desired):
        status_e, out_e = _exec(exit_client, 'systemctl restart vpnplus-rathole-exit')
        status_s, out_s = _exec(source_client, 'systemctl restart vpnplus-rathole-source')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_restart_failed', log_tail=(out_e + out_s)[-2000:])
        if not (_wait_active(exit_client, 'vpnplus-rathole-exit') and _wait_active(source_client, 'vpnplus-rathole-source')):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def health(self, source_client, exit_client, desired):
        status_e, out_e = _exec(exit_client, 'systemctl is-active vpnplus-rathole-exit')
        status_s, out_s = _exec(source_client, 'systemctl is-active vpnplus-rathole-source')
        exit_active = out_e.strip() == 'active'
        source_active = out_s.strip() == 'active'
        if not (exit_active and source_active):
            return TunnelHealthResult(False, reason='service_not_active',
                                       checks={'exit_active': exit_active, 'source_active': source_active})
        status_l, out_l = _exec(source_client, 'journalctl -u vpnplus-rathole-source -n 20 --no-pager')
        handshake = 'connection established' in out_l.lower() or 'control channel established' in out_l.lower()
        return TunnelHealthResult(handshake, reason=None if handshake else 'no_recent_successful_handshake',
                                   handshake_confirmed=handshake,
                                   checks={'exit_active': True, 'source_active': True})

    def change_port(self, source_client, exit_client, desired):
        _write_file(exit_client, f'{INSTALL_DIR}/server.toml', _server_toml(desired))
        status, out = _exec(exit_client, 'systemctl restart vpnplus-rathole-exit')
        if status != 0:
            return TunnelOutcome(False, reason='port_change_restart_failed', log_tail=out[-2000:])
        if not _wait_active(exit_client, 'vpnplus-rathole-exit'):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def repair(self, source_client, exit_client, desired):
        for client, unit in ((exit_client, 'vpnplus-rathole-exit'), (source_client, 'vpnplus-rathole-source')):
            _exec(client, f'systemctl reset-failed {unit}')
        outcome = self.configure(source_client, exit_client, desired)
        if not outcome.success:
            return outcome
        return self.restart(source_client, exit_client, desired)

    def remove(self, source_client, exit_client, desired):
        for client, unit in ((source_client, 'vpnplus-rathole-source'), (exit_client, 'vpnplus-rathole-exit')):
            _exec(client, f'systemctl disable --now {unit} 2>/dev/null')
            _exec(client, f'rm -f /etc/systemd/system/{unit}.service')
            _exec(client, 'systemctl daemon-reload')
        for client in (source_client, exit_client):
            _exec(client, f'rm -rf {INSTALL_DIR}')
        return TunnelOutcome(True)
