"""No test and no browser lab reaches a real network.

Until 2026-12-11 a global remote-operations switch (off in tests and in the lab) kept every panel, router and server call from leaving the
machine. That switch is gone: authorization is the role and permission checks of each operation. So an operation that is not given a fake
transport or runner would really connect. `block()` refuses every outbound TCP connection and every `ssh` / `ssh-keyscan` to anything but
loopback at once, exactly as an unreachable host would be; loopback stays allowed (a test may aim at a closed local port).
"""
import ipaddress
import socket
import subprocess

_create_connection = socket.create_connection
_run = subprocess.run
_SSH = {"ssh", "ssh-keyscan", "scp"}


def _loopback(host) -> bool:
    host = str(host or "").strip("[]")
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _ssh_target(argv) -> str:
    """The host an ssh-family command would contact: the first non-option argument (user@host) or, for ssh-keyscan, the last one."""
    args = [str(a) for a in argv[1:]]
    if str(argv[0]).endswith("ssh-keyscan"):
        return args[-1] if args else ""
    skip = {"-o", "-p", "-i", "-F", "-l", "-P", "-J", "-L", "-R", "-D", "-W", "-S", "-E", "-c", "-m", "-b", "-e"}
    index = 0
    while index < len(args):
        if args[index] in skip:
            index += 2
            continue
        if args[index].startswith("-"):
            index += 1
            continue
        return args[index].rsplit("@", 1)[-1].split(":")[0]
    return ""


def block(setattr_) -> None:
    """Install the refusal with `setattr_(object, name, value)` (pytest's monkeypatch.setattr, or plain setattr in the lab)."""
    def create_connection(address, *args, **kwargs):
        if not _loopback(address[0]):
            raise ConnectionRefusedError(f"tests do not reach {address[0]}")
        return _create_connection(address, *args, **kwargs)

    def run(argv, *args, **kwargs):
        if isinstance(argv, (list, tuple)) and argv and str(argv[0]).rsplit("/", 1)[-1] in _SSH and "-G" not in argv:
            target = _ssh_target(argv)
            if target and not _loopback(target):
                text = kwargs.get("text") or kwargs.get("universal_newlines") or kwargs.get("encoding")
                message = f"ssh: connect to host {target} port 22: Connection refused (tests do not reach the network)\n"
                return subprocess.CompletedProcess(argv, 255, "" if text else b"", message if text else message.encode())
        return _run(argv, *args, **kwargs)

    setattr_(socket, "create_connection", create_connection)
    setattr_(subprocess, "run", run)
