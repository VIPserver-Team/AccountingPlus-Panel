"""Every customer has their personal link from the start (BUG-019, Owner 2026-12-13): it is issued with the customer, and an idempotent backfill gives one to
every customer that has none (older and imported customers). Same link as an administrator would issue: 256 random bits in the URL fragment (/c#<token>), looked up
by its SHA-256, sealed in the secret store so it can be copied again, no expiry, no access code. The page shows the customer's own password (the Owner's choice).

    python -m ng.portal.links backfill        give a link to every customer without one (safe to run again: customers that have one are skipped)
"""
import hashlib
import json
import secrets as randomness
import sys

from sqlalchemy import select

from ng.models import AuditEvent, Customer, CustomerLink
from ng.timeutil import utcnow


def has_link(db, customer_id: str) -> bool:
    now = utcnow()
    for row in db.scalars(select(CustomerLink).where(CustomerLink.customer_id == customer_id, CustomerLink.revoked_at.is_(None))).all():
        if row.expires_at is None or row.expires_at > now:
            return True
    return False


def auto_link(db, store, customer_id: str, created_by: str) -> bool:
    """Add the customer's link to this transaction unless an active one exists. `store` may be a SecretWrites batch (its file goes away if the transaction does)."""
    if has_link(db, customer_id):
        return False
    token = randomness.token_urlsafe(32)
    db.add(AuditEvent(id=str(__import__("uuid").uuid4()), actor_id=created_by, action="customer.link.create", target_type="customer", target_id=customer_id,
                      detail=json.dumps({"auto": True, "show_password": True}), created_at=utcnow()))        # never the token
    db.add(CustomerLink(id=randomness.token_hex(16), customer_id=customer_id, token_hash=hashlib.sha256(token.encode()).hexdigest(), secret_ref=store.put(token.encode()),
                        created_by=created_by, created_at=utcnow(), expires_at=None, show_password=1, code_hash=None, code_failures=0, access_count=0))
    return True


def backfill(sessions, store, created_by: str, chunk: int = 200) -> dict:
    """Give a link to every active or disabled customer that has none; committed in chunks, so a stop part-way loses nothing and a second run finishes the rest."""
    made = 0
    with sessions() as db:
        ids = list(db.scalars(select(Customer.id).where(Customer.status.notin_(("archived", "deleting")))).all())
    for start in range(0, len(ids), chunk):
        with sessions() as db:
            added = sum(1 for cid in ids[start:start + chunk] if auto_link(db, store, cid, created_by))
            db.commit()
            made += added
    return {"customers": len(ids), "links_created": made}


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv != ["backfill"]:
        print(__doc__)
        return 2
    from ng.db import make_sessions
    from ng.ops.reset_installation import STATE, _engine, _owner
    from ng.security.secrets import FileSecretStore
    engine = _engine()
    sessions = make_sessions(engine)
    print(json.dumps(backfill(sessions, FileSecretStore(STATE / "secrets"), _owner(sessions).id)))
    engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(main())
