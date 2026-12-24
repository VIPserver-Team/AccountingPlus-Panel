"""Pinned credentials adapter for the original RouterOS SSH session.

No shell command arguments contain a WireGuard key. RouterOS exec/shell fallback
is the original implementation, with its output tracing disabled.
"""
import base64

from ng.wireguard.legacy.routeros_session import RouterOSSession, load_private_key


class RouterCredentialRunner:
    def __init__(self, *, host, port, user, auth_kind, secret="", host_key=""):
        self.host, self.port, self.user = host, int(port), user
        self.auth_kind, self.secret, self.host_key = auth_kind, secret, host_key

    def raw(self, command, timeout=25, stdin=None):
        import paramiko
        try:
            fields = self.host_key.split()
            if len(fields) != 3:
                raise ValueError("host_key_required")
            client = paramiko.SSHClient()
            pinned = paramiko.PKey.from_type_string(fields[1], base64.b64decode(fields[2], validate=True))
            client.get_host_keys().add(self.host if self.port == 22 else f"[{self.host}]:{self.port}", fields[1], pinned)
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
            key = load_private_key(self.secret) if self.auth_kind == "key" else None
            client.connect(hostname=self.host, port=self.port, username=self.user,
                           password=self.secret if self.auth_kind == "password" else None, pkey=key,
                           allow_agent=self.auth_kind == "agent", look_for_keys=self.auth_kind == "agent",
                           timeout=timeout, banner_timeout=timeout, auth_timeout=timeout)
            session = RouterOSSession(client, "pinned")
            try:
                out = session.run(stdin if stdin is not None else command, timeout=timeout)
                return 0, out, ""
            finally:
                session.close()
        except Exception:
            # Library exceptions can include server responses; only a stable error crosses this boundary.
            if 'client' in locals():
                client.close()
            return 255, "", "router_connection_failed"
