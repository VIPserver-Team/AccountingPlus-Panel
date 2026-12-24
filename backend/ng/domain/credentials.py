"""Recoverable customer passwords.

Argon2id and the NT hash stay the authentication copies. The secret store holds
the original text so an authorized administrator can display or print it.
Ordinary list, export, and audit paths never read that secret.
"""

from ng.models import CustomerCredential


def remember_password(db, secret_store, customer_id: str, password: str | None) -> None:
    row = db.get(CustomerCredential, customer_id)
    if password:
        ref = secret_store.put(password.encode())
        if row is None:
            db.add(CustomerCredential(customer_id=customer_id, secret_ref=ref, availability="available"))
        else:
            row.secret_ref = ref
            row.availability = "available"
        return
    if row is None:
        db.add(CustomerCredential(customer_id=customer_id, secret_ref=None, availability="unavailable"))
    else:
        row.secret_ref = None
        row.availability = "unavailable"


def read_password(secret_store, row: CustomerCredential | None) -> str | None:
    if row is None or row.availability != "available" or not row.secret_ref:
        return None
    return secret_store.get(row.secret_ref).decode()
