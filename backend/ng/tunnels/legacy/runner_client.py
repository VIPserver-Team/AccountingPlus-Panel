"""The SSH client the legacy engines were written against (`exec_command`, `open_sftp`), over this deployment's server runner.

A runner is `run(command, timeout, stdin=None) -> (exit_status, output)`: it already carries the stored credential, the pinned
host key and the Owner's authorization, so nothing here opens a connection of its own. File content goes through stdin (never a
command line), and a missing file raises an OSError with errno ENOENT, which is what the engines test for.
"""
import base64
import errno
import shlex
from types import SimpleNamespace


class _Channel:
    def __init__(self, status: int):
        self._status = status

    def recv_exit_status(self) -> int:
        return self._status


class _Stdout:
    def __init__(self, status: int, text: str):
        self.channel, self._data = _Channel(status), (text or "").encode("utf-8", "replace")

    def read(self, count: int = -1) -> bytes:
        return self._data if count is None or count < 0 else self._data[:count]


class _Stderr:
    def read(self, count: int = -1) -> bytes:
        return b""


class _Reader:
    def __init__(self, data: bytes):
        self._data = data

    def read(self, count: int = -1) -> bytes:
        return self._data if count is None or count < 0 else self._data[:count]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Writer:
    """Collects writes and puts the file on the server, mode 0600, when it is closed."""

    def __init__(self, run, path: str):
        self._run, self._path, self._parts = run, path, []

    def write(self, data) -> int:
        self._parts.append(data if isinstance(data, str) else bytes(data).decode("utf-8"))
        return len(data)

    def close(self) -> None:
        status, out = self._run(f"umask 077; cat > {shlex.quote(self._path)}", 120, "".join(self._parts))
        if status != 0:
            raise OSError(errno.EIO, "remote write failed", self._path)

    def __enter__(self):
        return self

    def __exit__(self, kind, value, trace):
        if kind is None:
            self.close()
        return False


class _Sftp:
    def __init__(self, run):
        self._run = run

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def _check(self, status: int, path: str) -> None:
        if status != 0:
            raise OSError(errno.EIO, "remote operation failed", path)

    def stat(self, path: str):
        q = shlex.quote(path)
        status, out = self._run(f"if [ ! -e {q} ]; then exit 3; fi; wc -c < {q}", 30)
        if status == 3:
            raise FileNotFoundError(errno.ENOENT, "no such file", path)
        self._check(status, path)
        return SimpleNamespace(st_size=int((out or "0").strip().splitlines()[-1] or 0))

    def open(self, path: str, mode: str = "r"):
        if "w" in mode or "a" in mode:
            return _Writer(self._run, path)
        q = shlex.quote(path)
        status, out = self._run(f"if [ ! -e {q} ]; then exit 3; fi; base64 < {q} | tr -d '\\n'", 60)
        if status == 3:
            raise FileNotFoundError(errno.ENOENT, "no such file", path)
        self._check(status, path)
        return _Reader(base64.b64decode((out or "").strip() or ""))

    def chmod(self, path: str, mode: int) -> None:
        self._check(self._run(f"chmod {mode:o} {shlex.quote(path)}", 30)[0], path)

    def posix_rename(self, source: str, target: str) -> None:
        self._check(self._run(f"mv -f -- {shlex.quote(source)} {shlex.quote(target)}", 30)[0], source)

    def remove(self, path: str) -> None:
        self._check(self._run(f"rm -f -- {shlex.quote(path)}", 30)[0], path)


class RunnerClient:
    def __init__(self, run):
        self.run = run

    def exec_command(self, command: str, timeout: int = 60, get_pty: bool = False, **_):
        status, out = self.run(command, int(timeout or 60))
        return None, _Stdout(status, out), _Stderr()

    def open_sftp(self) -> _Sftp:
        return _Sftp(self.run)
