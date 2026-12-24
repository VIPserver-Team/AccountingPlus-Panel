"""Reaching a registered server over SSH with the credential the Owner entered, and a pinned host key.

The Owner types a password or pastes a private key once; it goes to the secret store and is never returned or logged. Before
that, Test Connection shows the server's host key fingerprint and the Owner confirms it (as in the legacy form); from then on
the pinned key is the only key accepted (StrictHostKeyChecking=yes against a private known_hosts), so a changed key is refused,
not trusted. The credential is handed to ssh in a private temporary directory on tmpfs that is removed afterwards: a key as
a 0600 file, a password through an SSH_ASKPASS helper that reads it from the environment. Nothing secret is on a command line.
"""
import base64
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import tempfile

from ng.tunnels import privilege

HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
USER = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
KEY_TYPES = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")
OUTPUT_LIMIT = 256 * 1024

FACTS_COMMAND = (
    ': facts; echo "os=$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"; echo "arch=$(uname -m)"; echo "uid=$(id -u)"; '
    'for t in curl systemctl ss openssl tar sha256sum python3; do command -v $t >/dev/null 2>&1 && echo "tool_$t=yes" || echo "tool_$t=no"; done; '
    'if [ -f /var/lib/acctplus-sanaei/state ]; then s=$(cat /var/lib/acctplus-sanaei/state); '
    'case "$s" in ready:*) [ -e /usr/local/x-ui/x-ui ] || s="marker_only:$s";; esac; echo "sanaei=$s"; '
    'elif [ -e /usr/local/x-ui/x-ui ]; then echo sanaei=unowned; else echo sanaei=none; fi; '
    'echo "xui_active=$(systemctl is-active x-ui 2>/dev/null)"' + privilege.PROBE)


class SshError(ValueError):
    pass


def fingerprint(key_b64: str) -> str:
    digest = hashlib.sha256(base64.b64decode(key_b64.encode(), validate=True)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")


def parse_scan(text: str) -> list[dict]:
    """Host keys from `ssh-keyscan` output. Anything that is not a key line of a known type is ignored."""
    keys, seen = [], set()
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 3 or line.startswith("#") or parts[1] not in KEY_TYPES:
            continue
        try:
            fp = fingerprint(parts[2])
        except ValueError:
            continue
        if fp not in seen:
            seen.add(fp)
            keys.append({"type": parts[1], "key": parts[2], "fp": fp})
    return keys


def scan_host_key(host: str, port: int, timeout: int = 10) -> list[dict]:
    if not HOST.fullmatch(host) or not 1 <= int(port) <= 65535:
        raise SshError("host_invalid")
    try:
        done = subprocess.run(["ssh-keyscan", "-T", str(timeout), "-p", str(int(port)), "-t", "ed25519,ecdsa,rsa", host],
                              capture_output=True, text=True, timeout=timeout + 10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return []
    return parse_scan(done.stdout)


def known_hosts_line(host: str, port: int, key: dict) -> str:
    return f"{host if int(port) == 22 else f'[{host}]:{int(port)}'} {key['type']} {key['key']}"


def normalize_key(text: str) -> str:
    text = (text or "").replace("\r\n", "\n").strip()
    if "PRIVATE KEY" not in text or len(text) > 16384:
        raise SshError("private_key_invalid")
    return text + "\n"


class ServerRunner:
    """`run(command, timeout, stdin) -> (exit_status, output)` for one server. ssh exits 255 when it cannot connect."""

    def __init__(self, *, host: str, port: int, user: str, auth_kind: str, secret: str = "", host_key: str = ""):
        if not HOST.fullmatch(host or "") or not 1 <= int(port) <= 65535 or not USER.fullmatch(user or ""):
            raise SshError("ssh_target_invalid")
        if auth_kind not in {"password", "key", "agent"}:
            raise SshError("auth_kind_invalid")
        if auth_kind != "agent" and (not secret or not host_key):
            raise SshError("credential_or_host_key_missing")        # a password or key is never sent to a host key nobody confirmed
        self.host, self.port, self.user, self.auth_kind, self.secret, self.host_key = host, int(port), user, auth_kind, secret, host_key

    def __call__(self, command: str, timeout: int = 60, stdin: str | None = None) -> tuple[int, str]:
        status, out, err = self.raw(command, timeout, stdin)
        return status, (out if status == 0 else out + err)

    def raw(self, command: str, timeout: int = 60, stdin: str | None = None) -> tuple[int, str, str]:
        workdir = tempfile.mkdtemp(prefix="ng-ssh-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        try:
            argv, env = self._argv(workdir, command)
            try:
                done = subprocess.run(argv, input=stdin if stdin is not None else "", capture_output=True, text=True, env=env,
                                      timeout=timeout + 20, check=False)
            except (OSError, subprocess.TimeoutExpired):
                return 255, "", "timed out"
            return done.returncode, (done.stdout or "")[:OUTPUT_LIMIT], (done.stderr or "")[:4096]
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def put(self, local: str, remote: str, timeout: int = 600) -> tuple[int, str]:
        """Copy one local file to the server byte for byte over this connection (the stdin of `cat`), for artifacts the server must not fetch itself."""
        workdir = tempfile.mkdtemp(prefix="ng-ssh-", dir="/dev/shm" if os.path.isdir("/dev/shm") else None)
        try:
            argv, env = self._argv(workdir, f"umask 077; cat > {shlex.quote(remote)}")
            with open(local, "rb") as source:
                done = subprocess.run(argv, stdin=source, capture_output=True, env=env, timeout=timeout + 20, check=False)
            return done.returncode, (done.stderr or b"").decode(errors="replace")[:4096]
        except (OSError, subprocess.TimeoutExpired):
            return 255, "timed out"
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

    def _argv(self, workdir: str, command: str) -> tuple[list[str], dict]:
        argv = ["ssh", "-F", "/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=10",
                "-o", "ServerAliveCountMax=3", "-p", str(self.port)]
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/")}
        if self.auth_kind == "agent":
            argv = ["ssh", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15", "-p", str(self.port)]
            env = dict(os.environ)
        else:
            known = os.path.join(workdir, "known_hosts")
            with open(known, "w", encoding="utf-8") as handle:
                handle.write(self.host_key.strip() + "\n")
            argv += ["-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}", "-o", "GlobalKnownHostsFile=/dev/null"]
            if self.auth_kind == "key":
                keyfile = os.path.join(workdir, "id")
                descriptor = os.open(keyfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write(normalize_key(self.secret))
                argv += ["-i", keyfile, "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no"]
            else:
                helper = os.path.join(workdir, "askpass")
                descriptor = os.open(helper, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write('#!/bin/sh\nprintf \'%s\\n\' "$NG_SSH_PASSWORD"\n')
                argv += ["-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1", "-o", "PubkeyAuthentication=no",
                         "-o", "PreferredAuthentications=password,keyboard-interactive"]
                env.update(SSH_ASKPASS=helper, SSH_ASKPASS_REQUIRE="force", DISPLAY="none:0", NG_SSH_PASSWORD=self.secret)
        argv += [f"{self.user}@{self.host}", command]
        return argv, env


def classify(status: int, err: str) -> str:
    """The status words of the legacy server form: CONNECTED, AUTH_FAILED, UNREACHABLE, HOST_KEY_CHANGED, ERROR."""
    if status == 0:
        return "CONNECTED"
    text = (err or "").lower()
    if "host key verification failed" in text or "identification has changed" in text:
        return "HOST_KEY_CHANGED"
    if "permission denied" in text or "authentication failed" in text:
        return "AUTH_FAILED"
    if any(word in text for word in ("refused", "timed out", "no route", "could not resolve", "unreachable", "connection closed", "reset by peer")):
        return "UNREACHABLE"
    return "ERROR"


def parse_facts(text: str) -> dict:
    facts = {}
    for line in (text or "").splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            facts[key.strip()] = value.strip()
    tools = {k[5:]: v == "yes" for k, v in facts.items() if k.startswith("tool_")}
    return {"os": facts.get("os", ""), "arch": facts.get("arch", ""), "root": facts.get("uid") == "0", "tools": tools,
            "sanaei": facts.get("sanaei", "unknown"), "xui_active": facts.get("xui_active", "") == "active", **privilege.from_facts(facts)}
