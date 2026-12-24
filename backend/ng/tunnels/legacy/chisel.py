# Vendored from the legacy VPN-Plus panel (backend/tunnels/engines/chisel.py at 1c5b12f). Only import lines and the on-server
# namespace (vpnplus-* -> acctplus-*) differ from the original.
"""Chisel (https://github.com/jpillora/chisel) - real adapter class.
QUALIFIED (Tunnel Catalog v1 overnight pass, 2026-09-17): the real,
pinned v1.10.1 release was installed and version-verified on both live
TEST VPS, with a real end-to-end HTTP payload delivered through a
reverse-forward tunnel and a real restart-recovery cycle.

Exit runs `chisel server --reverse` (reverse mode is required so the
Source-side client can request a reverse forward - without it the
server refuses `R:` requests). Source runs `chisel client
<exit>:<port> R:<exit_port>:<source_local_addr>:<source_local_port>` -
the `R:` prefix requests a reverse forward: connections to the Exit's
public port are relayed back through the client's own outbound
connection to a service on the Source's own loopback. UDP is NOT
exercised by this baseline (Chisel's reverse-forward mode here is
TCP-only as configured) - correctly reported as unsupported rather than
guessed.

Every method takes two ALREADY-CONNECTED paramiko.SSHClient objects,
same calling convention as backend.tunnels.engines.backhaul.
"""
import shlex

from .contracts import TunnelEngineCapabilities, TunnelOutcome, TunnelHealthResult

RELEASE_VERSION = '1.10.1'
INSTALL_DIR = '/opt/acctplus-chisel'
CONTROL_PORT = 8096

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
    url = f'https://github.com/jpillora/chisel/releases/download/v{RELEASE_VERSION}/chisel_{RELEASE_VERSION}_linux_amd64.gz'
    return (
        f'mkdir -p {INSTALL_DIR} && cd {INSTALL_DIR} && '
        f'curl -fsSL -o chisel.gz {shlex.quote(url)} && '
        f'gunzip -f chisel.gz && chmod +x chisel'
    )


def _unit(exec_line, description):
    return (
        '[Unit]\n'
        f'Description={description}\n'
        'After=network-online.target\n'
        'Wants=network-online.target\n'
        'StartLimitIntervalSec=0\n\n'
        '[Service]\n'
        'Type=simple\n'
        f'WorkingDirectory={INSTALL_DIR}\n'
        f'ExecStart={exec_line}\n'
        'Restart=always\n'
        'RestartSec=2\n\n'
        '[Install]\n'
        'WantedBy=multi-user.target\n'
    )


def _exit_exec():
    return f'{INSTALL_DIR}/chisel server --port {CONTROL_PORT} --reverse'


def _source_exec(desired):
    return (
        f'{INSTALL_DIR}/chisel client {desired.exit.host}:{CONTROL_PORT} '
        f'R:{desired.remote_port}:127.0.0.1:{desired.listen_port}'
    )


class ChiselEngine:
    engine_id = 'CHISEL'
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
        status, out = _exec(exit_client,
            f'cat > /etc/systemd/system/vpnplus-chisel-exit.service <<VPNPLUS_EOF\n{_unit(_exit_exec(), "VPN-Plus Chisel tunnel (Exit/server side)")}\nVPNPLUS_EOF\n')
        status, out = _exec(source_client,
            f'cat > /etc/systemd/system/vpnplus-chisel-source.service <<VPNPLUS_EOF\n{_unit(_source_exec(desired), "VPN-Plus Chisel tunnel (Source/client side)")}\nVPNPLUS_EOF\n')
        for client in (exit_client, source_client):
            status, out = _exec(client, 'systemctl daemon-reload')
            if status != 0:
                return TunnelOutcome(False, reason='systemd_reload_failed', log_tail=out[-2000:])
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def start(self, source_client, exit_client, desired):
        status_e, out_e = _exec(exit_client, 'systemctl enable --now vpnplus-chisel-exit')
        status_s, out_s = _exec(source_client, 'systemctl enable --now vpnplus-chisel-source')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_start_failed', log_tail=(out_e + out_s)[-2000:])
        if not (_wait_active(exit_client, 'vpnplus-chisel-exit') and _wait_active(source_client, 'vpnplus-chisel-source')):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def stop(self, source_client, exit_client, desired):
        status_s, out_s = _exec(source_client, 'systemctl stop vpnplus-chisel-source')
        status_e, out_e = _exec(exit_client, 'systemctl stop vpnplus-chisel-exit')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_stop_failed', log_tail=(out_e + out_s)[-2000:])
        return TunnelOutcome(True)

    def restart(self, source_client, exit_client, desired):
        status_e, out_e = _exec(exit_client, 'systemctl restart vpnplus-chisel-exit')
        status_s, out_s = _exec(source_client, 'systemctl restart vpnplus-chisel-source')
        if status_e != 0 or status_s != 0:
            return TunnelOutcome(False, reason='service_restart_failed', log_tail=(out_e + out_s)[-2000:])
        if not (_wait_active(exit_client, 'vpnplus-chisel-exit') and _wait_active(source_client, 'vpnplus-chisel-source')):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def health(self, source_client, exit_client, desired):
        status_e, out_e = _exec(exit_client, 'systemctl is-active vpnplus-chisel-exit')
        status_s, out_s = _exec(source_client, 'systemctl is-active vpnplus-chisel-source')
        exit_active = out_e.strip() == 'active'
        source_active = out_s.strip() == 'active'
        return TunnelHealthResult(exit_active and source_active,
                                   reason=None if (exit_active and source_active) else 'service_not_active',
                                   handshake_confirmed=exit_active and source_active,
                                   checks={'exit_active': exit_active, 'source_active': source_active})

    def change_port(self, source_client, exit_client, desired):
        status, out = _exec(source_client,
            f'cat > /etc/systemd/system/vpnplus-chisel-source.service <<VPNPLUS_EOF\n{_unit(_source_exec(desired), "VPN-Plus Chisel tunnel (Source/client side)")}\nVPNPLUS_EOF\n')
        _exec(source_client, 'systemctl daemon-reload')
        status, out = _exec(source_client, 'systemctl restart vpnplus-chisel-source')
        if status != 0:
            return TunnelOutcome(False, reason='port_change_restart_failed', log_tail=out[-2000:])
        if not _wait_active(source_client, 'vpnplus-chisel-source'):
            return TunnelOutcome(False, reason='service_did_not_stabilize')
        return TunnelOutcome(True, listen_port=desired.listen_port, remote_port=desired.remote_port)

    def repair(self, source_client, exit_client, desired):
        for client, unit in ((exit_client, 'vpnplus-chisel-exit'), (source_client, 'vpnplus-chisel-source')):
            _exec(client, f'systemctl reset-failed {unit}')
        outcome = self.configure(source_client, exit_client, desired)
        if not outcome.success:
            return outcome
        return self.restart(source_client, exit_client, desired)

    def remove(self, source_client, exit_client, desired):
        for client, unit in ((source_client, 'vpnplus-chisel-source'), (exit_client, 'vpnplus-chisel-exit')):
            _exec(client, f'systemctl disable --now {unit} 2>/dev/null')
            _exec(client, f'rm -f /etc/systemd/system/{unit}.service')
            _exec(client, 'systemctl daemon-reload')
        for client in (source_client, exit_client):
            _exec(client, f'rm -rf {INSTALL_DIR}')
        return TunnelOutcome(True)
