# Reused from backend/provisioning/mikrotik_ssh.py at 1c5b12f; output tracing disabled.
import re
import time
FAILURE_REASONS = (
    'ssh_dns_failure', 'ssh_timeout', 'ssh_connection_refused', 'ssh_auth_failed',
    'ssh_host_key_changed', 'ssh_validation_failed', 'ssh_unreachable',
    # SSH public-key authentication (first-class alongside password):
    'ssh_public_key_rejected',      # the router refused this key for this user
    'ssh_private_key_invalid',      # the supplied private key could not be parsed
    'ssh_key_passphrase_required',  # key is encrypted and no passphrase was supplied
    'ssh_key_passphrase_invalid',   # key is encrypted and the passphrase is wrong
    'ssh_connection_dropped',       # TCP opened then the router closed it: typically /ip service
                                    # available-from (or a firewall rule) rejecting this source address
)

PROMPT_RE = re.compile(r'\[[^\n\]]+\]\s*>\s*$')

ANSI_RE = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]')

class RouterSSHError(Exception):
    def __init__(self, reason):
        if reason not in FAILURE_REASONS:
            reason = 'ssh_validation_failed'
        self.reason = reason
        super().__init__(reason)

class RouterOSSession:
    def __init__(self, client, fingerprint):
        self.client = client
        self.host_key_fingerprint = fingerprint
        self._channel = None
        self._exec_works = False

    def close(self):
        if self._channel is not None:
            try:
                self._channel.close()
            except Exception:
                pass
            self._channel = None
        self.client.close()

    def _cli_error(self, text):
        lowered = text.lower()
        return any(token in lowered for token in (
            'syntax error', 'expected end of command', 'bad command name', 'failure:',
            'bad parameter', 'no such item', 'invalid internal item'))

    def _clean(self, text):
        return ANSI_RE.sub('', text).replace('\r', '')

    def _has_prompt(self, text):
        return bool(PROMPT_RE.search(self._clean(text).rstrip()))

    def _exec(self, command, timeout):
        stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
        out = stdout.read(2 * 1024 * 1024)
        err = stderr.read(4096)
        stdout.channel.recv_exit_status()
        return out.decode('utf-8', errors='replace'), err.decode('utf-8', errors='replace')

    def _recv_until_prompt(self, timeout):
        buf = ''
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self._channel.recv_ready():
                chunk = self._channel.recv(8192)
                if not chunk:
                    break
                buf += chunk.decode('utf-8', errors='replace')
                if '-- more --' in buf.lower():
                    self._channel.send(' ')
                    continue
                if self._has_prompt(buf):
                    return buf
            else:
                time.sleep(0.15)
        return buf

    def _ensure_shell(self, timeout=20):
        if self._channel is not None and getattr(self._channel, 'closed', False) is not True:
            return
        self._channel = self.client.invoke_shell(term='vt100', width=200, height=50)
        self._channel.settimeout(timeout)
        banner = self._recv_until_prompt(timeout)
        if not self._has_prompt(banner):
            raise RouterSSHError('ssh_validation_failed')

    def _shell(self, command, timeout):
        self._ensure_shell(timeout=min(20, timeout))
        self._channel.send(command + '\r')
        buf = self._recv_until_prompt(timeout)
        text = self._clean(buf)
        lines = [line.rstrip() for line in text.split('\n')]
        if lines and command[:20] in lines[0]:
            lines = lines[1:]
        if lines and PROMPT_RE.search(lines[-1].strip()):
            lines = lines[:-1]
        return '\n'.join(lines)

    def _trace(self, via, text):
        # AccountingPlus never logs RouterOS output or credentials.
        pass

    def run(self, command, timeout=60):
        text, err = self._exec(command, timeout)
        combined = text + err
        if self._cli_error(combined):
            raise RouterSSHError('ssh_validation_failed')
        if text.strip():
            self._exec_works = True
            self._trace('exec', text)
            return text
        if command.startswith(':put') and self._exec_works:
            self._trace('exec', text)
            return text
        if not command.startswith((':put', ':foreach', '/system', '/certificate print')):
            self._trace('exec', text)
            return text
        text = self._shell(command, timeout)
        if self._cli_error(text):
            raise RouterSSHError('ssh_validation_failed')
        self._trace('shell', text)
        if not text.strip():
            raise RouterSSHError('ssh_validation_failed')
        return text

    def put(self, expression, timeout=30):
        return self.run(':put [' + expression + ']', timeout=timeout).strip()

    def get_file(self, name):
        sftp = self.client.open_sftp()
        try:
            with sftp.open(name, 'rb') as handle:
                return handle.read(64 * 1024)
        finally:
            sftp.close()

    def remove_file(self, name):
        try:
            self.run('/file remove [find where name=' + quote(name) + ']')
        except RouterSSHError:
            pass

def _is_encrypted_key(text):
    """True when the key text is passphrase-protected (PEM 'ENCRYPTED' markers or an OpenSSH key whose
    cipher is not 'none'). Used only to choose the precise error; never parses or logs key material."""
    import base64
    if 'ENCRYPTED' in text:
        return True
    if 'BEGIN OPENSSH PRIVATE KEY' in text:
        try:
            body = ''.join(l for l in text.splitlines() if l and not l.startswith('-----'))
            blob = base64.b64decode(body)
            magic = b'openssh-key-v1\x00'
            if blob.startswith(magic):
                length = int.from_bytes(blob[len(magic):len(magic) + 4], 'big')
                return blob[len(magic) + 4:len(magic) + 4 + length] != b'none'
        except Exception:
            return False
    return False

def load_private_key(text, passphrase=None):
    """Parse an Ed25519 / RSA / ECDSA private key (DSA is deliberately unsupported), with an optional
    passphrase. Raises RouterSSHError with a precise reason; never echoes any key material."""
    import io
    import paramiko
    if not isinstance(text, str) or not text.strip():
        raise RouterSSHError('ssh_private_key_invalid')
    encrypted = _is_encrypted_key(text)
    if encrypted and not passphrase:
        raise RouterSSHError('ssh_key_passphrase_required')
    for cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return cls.from_private_key(io.StringIO(text), password=passphrase or None)
        except paramiko.PasswordRequiredException:
            raise RouterSSHError('ssh_key_passphrase_required') from None
        except Exception:
            continue
    raise RouterSSHError('ssh_key_passphrase_invalid' if encrypted else 'ssh_private_key_invalid')
