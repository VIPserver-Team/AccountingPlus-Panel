import os
import uuid
from pathlib import Path


class MemorySecretStore:
    def __init__(self):
        self._values: dict[str, bytes] = {}

    def put(self, data: bytes) -> str:
        ref = str(uuid.uuid4())
        self._values[ref] = bytes(data)
        return ref

    def get(self, ref: str) -> bytes:
        try:
            return self._values[ref]
        except KeyError as exc:
            raise KeyError("secret_missing") from exc

    def delete(self, ref: str) -> None:
        self._values.pop(ref, None)

    def names(self) -> list[str]:
        return sorted(self._values)


class FileSecretStore:
    """Mode 0700 directory, mode 0600 files. The ref is the file name."""

    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    def put(self, data: bytes) -> str:
        ref = str(uuid.uuid4())
        path = self.root / ref
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        descriptor = os.open(path, flags, 0o600)
        try:
            os.write(descriptor, bytes(data))
        finally:
            os.close(descriptor)
        self._give_to_directory_owner(path)
        return ref

    def _give_to_directory_owner(self, path: Path) -> None:
        """A root writer must not leave a 0600 file the service user cannot read."""
        if os.geteuid() != 0:
            return
        directory = self.root.stat()
        os.chown(path, directory.st_uid, directory.st_gid)

    def get(self, ref: str) -> bytes:
        if not ref or "/" in ref or ref in {".", ".."}:
            raise KeyError("secret_missing")
        path = self.root / ref
        if not path.is_file():
            raise KeyError("secret_missing")
        return path.read_bytes()

    def delete(self, ref: str) -> None:
        if not ref or "/" in ref or ref in {".", ".."}:
            return
        path = self.root / ref
        if path.is_file():
            path.unlink()

    def names(self) -> list[str]:
        return sorted(path.name for path in self.root.iterdir() if path.is_file() and path.name not in {".", ".."})
