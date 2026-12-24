"""The SSH runner the gateway uses: the same host-key pinning and credential handling as every other runner (`tunnels.ssh.ServerRunner`), with room for a panel's
assets (the normal runner stops at 256 KB) and, when `NG_GATEWAY_SSH_MUX=1`, one persistent connection per server so a page of thirty requests does not open thirty
SSH sessions. Multiplexing stays OFF by default until it has been checked on a real server (a control master must not keep a caller's pipes open)."""
import os
import shutil
import subprocess
import tempfile

from ng.tunnels.ssh import ServerRunner

LIMIT = 16 * 1024 * 1024
_control_dir: str | None = None


def _control() -> str:
    global _control_dir
    if _control_dir is None or not os.path.isdir(_control_dir):
        _control_dir = tempfile.mkdtemp(prefix="ng-gw-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)      # mkdtemp: owner-only
    return _control_dir


class GatewayRunner(ServerRunner):
    def raw(self, command: str, timeout: int = 60, stdin: str | None = None) -> tuple[int, str, str]:
        workdir = tempfile.mkdtemp(prefix="ng-ssh-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        try:
            argv, env = self._argv(workdir, command)
            try:
                done = subprocess.run(argv, input=stdin if stdin is not None else "", capture_output=True, text=True, env=env, timeout=timeout + 20, check=False)
            except (OSError, subprocess.TimeoutExpired):
                return 255, "", "timed out"
            return done.returncode, (done.stdout or "")[:LIMIT], (done.stderr or "")[:4096]
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def _argv(self, workdir: str, command: str) -> tuple[list[str], dict]:
        argv, env = super()._argv(workdir, command)
        if os.environ.get("NG_GATEWAY_SSH_MUX") == "1":
            argv = argv[:-2] + ["-o", "ControlMaster=auto", "-o", f"ControlPath={_control()}/%C", "-o", "ControlPersist=120"] + argv[-2:]
        return argv, env
