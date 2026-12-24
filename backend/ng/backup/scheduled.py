"""One scheduled backup cycle. A disabled schedule exits without touching the database contents."""

import os
from pathlib import Path

from ng.backup.service import BackupService
from ng.db import create_schema, make_engine, make_sessions
from ng.domain.directory import Directory
from ng.security.secrets import FileSecretStore


def build_service() -> BackupService:
    url = Path(os.environ.get("NG_DATABASE_FILE", "/etc/vpnplus-nextgen/database.url")).read_text().strip()
    engine = make_engine(url)
    create_schema(engine)
    sessions = make_sessions(engine)
    secrets = FileSecretStore(Path(os.environ.get("NG_SECRET_DIR", "/var/lib/vpnplus-nextgen/secrets")))
    return BackupService(
        engine, sessions, secrets,
        Path(os.environ.get("NG_BACKUP_DIR", "/var/lib/vpnplus-nextgen/backups")),
        Path(os.environ.get("NG_BACKUP_KEY", "/etc/vpnplus-nextgen/backup.key")),
        url, Path(os.environ.get("NG_CONFIG_DIR", "/etc/vpnplus-nextgen")),
        Directory(sessions, secrets),
    )


def main() -> None:
    result = build_service().run_scheduled()
    print(result["reason"] if not result["ran"] else "created")


if __name__ == "__main__":
    main()
