"""Register one NAS. The shared secret is read from a file and is not printed."""

import sys
from pathlib import Path

from sqlalchemy import select

from ng.db import make_engine, make_sessions
from ng.domain.directory import Directory
from ng.models import Admin, Nas
from ng.security.secrets import FileSecretStore

ETC = Path("/etc/vpnplus-nextgen")
SECRET_DIR = Path("/var/lib/vpnplus-nextgen/secrets")


def main() -> None:
    name, address, secret_path = sys.argv[1], sys.argv[2], sys.argv[3]
    secret = Path(secret_path).read_text().strip()
    engine = make_engine((ETC / "database.url").read_text().strip())
    sessions = make_sessions(engine)
    directory = Directory(sessions, FileSecretStore(SECRET_DIR))
    with sessions() as db:
        owner = db.scalar(select(Admin).where(Admin.role == "owner").order_by(Admin.created_at).limit(1))     # by role: the Owner may have renamed the login
        existing = db.scalar(select(Nas).where(Nas.radius_source_address == address))
        if owner is None:
            raise SystemExit("owner_missing")
        db.expunge(owner)
    if existing is None:
        directory.register_nas(owner, name, address, address, secret)
    print("NAS_OK")


if __name__ == "__main__":
    main()
