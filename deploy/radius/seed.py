"""Create the localhost lab records. Passwords are read from files and are not printed."""

from pathlib import Path

from sqlalchemy import select

from ng.db import create_schema, make_engine, make_sessions
from ng.domain.directory import Directory
from ng.models import Admin, Customer, Nas
from ng.security.secrets import FileSecretStore

ETC = Path("/etc/vpnplus-nextgen")
SECRET_DIR = Path("/var/lib/vpnplus-nextgen/secrets")


def main() -> None:
    url = (ETC / "database.url").read_text().strip()
    owner_password = (ETC / "owner.password").read_text().strip()
    user_password = (ETC / "radtest.password").read_text().strip()
    radius_secret = (ETC / "localhost.secret").read_text().strip()
    engine = make_engine(url)
    create_schema(engine)
    sessions = make_sessions(engine)
    directory = Directory(sessions, FileSecretStore(SECRET_DIR))
    with sessions() as db:
        owner = db.scalar(select(Admin).where(Admin.role == "owner").order_by(Admin.created_at).limit(1))     # by role: the Owner may have renamed the login
        if owner is not None:
            db.expunge(owner)
    if owner is None:
        owner = directory.create_admin("owner", owner_password, "owner")
    with sessions() as db:
        existing = db.scalar(select(Customer).where(Customer.username == "ng-pap"))
        nas = db.scalar(select(Nas).where(Nas.radius_source_address == "127.0.0.1"))
    if existing is None:
        reseller = directory.create_reseller(owner, "lab", None, 1, ["sstp"])
        group = directory.create_group(owner, reseller.id, "lab-sstp", 1, ["sstp"])
        directory.create_customer(owner, reseller.id, group.id, "ng-pap", user_password)
    if nas is None:
        directory.register_nas(owner, "localhost", "127.0.0.1", "127.0.0.1", radius_secret)
    print("SEED_OK")


if __name__ == "__main__":
    main()
