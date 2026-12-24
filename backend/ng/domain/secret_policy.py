"""Who may read which secret, and how (handoff B33): ONE table.

It describes what the routes already enforce and `tests/test_secret_policy.py` pins it: every permission named here exists in the catalog, every route exists, every audit action is emitted by
the code, and the routes that answer with a secret are `no-store`. A route that serves a stored secret and is not listed here is a defect. Nothing here is a second implementation: the checks
stay where they are (`Directory.reveal_passwords`, `Directory.password_column`, `ServiceDetails`, `CustomerConfigs`, `CredentialExports`).

The shared rules:
* The password a customer has is whatever the Owner chose, one to 128 characters with no composition rule (pinned by `tests/test_customer_passwords.py`), so legacy short numeric passwords stay valid.
* A password is recoverable only while its encrypted copy is stored. A customer whose only copy is the one-way hash is `unavailable`: nothing is invented, reset or replaced.
* Every scope check is re-done on the server on every call. `restricted_passwords` limits an administrator to the customers they created; the page-level routes then mask only the other rows.
* Audit rows name who looked at how many customers and the first usernames, never a secret.
* Nothing that carries a secret is cached: `Cache-Control: no-store`.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Secret:
    name: str
    permissions: tuple[str, ...]          # ALL are required (the Owner and GOD administrators always pass)
    scope: str                            # who is in range
    audit: tuple[str, ...]                # the audit actions the routes write
    fresh_password: bool                  # the administrator must re-type their own password shortly before
    routes: tuple[str, ...]               # "METHOD path": the routes that can answer with this secret


OWN = "the administrator's own customers; with `restricted_passwords` only the customers they created"

POLICY = (
    Secret("customer_password", ("customers.password.reveal",), OWN,
           ("customer.password_reveal", "customer.password_column_view", "customer.batch_credentials_once"), False,
           ("POST /api/customers/credentials", "POST /api/customers/advanced/search", "GET /api/customers/{customer_id}/service-details/{service}", "POST /api/customers/batch")),
    Secret("customer_config_text", ("customers.config.manage",), OWN, ("customer.config_reveal",), False,
           ("GET /api/customers/{customer_id}/configs/{config_id}/text",)),
    Secret("service_configuration", ("customers.config.view",), OWN, (), False,
           ("GET /api/customers/{customer_id}/service-details/{service}",)),
    Secret("service_configuration_file", ("customers.config.view", "customers.config.download"), OWN, (), False,
           ("GET /api/customers/{customer_id}/config-file",)),
    Secret("credential_export", ("customers.password.reveal",), OWN, ("customer.credentials_export",), True,
           ("POST /api/customers/credentials",)),             # the PDF/Excel variants additionally need customers.export.credentials_pdf / _xlsx (see credential_exports.PERMISSION)
)

# What no response carries, ever: a stored recoverable password only through the routes above; never in lists, search rows without the column, CSV exports, logs or audit rows.
EXPORT_NEVER = ("password",)
