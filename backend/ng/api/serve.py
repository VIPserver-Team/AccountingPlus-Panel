"""Local API process. It listens on 127.0.0.1 only.

``NG_API_WORKERS`` (default 1) is the number of worker processes. One is exactly the single process this always was. More than one: uvicorn's supervisor starts the workers on one
shared socket and restarts a worker that dies; every worker builds its own application through ``create`` below; one of them (see ng.coordination.Leadership) runs the scheduler and
the other singleton background work, and the PostgreSQL pool of each is sized so that all of them together stay inside the server's connection limit (ng.api.budget).
"""

import os
from pathlib import Path

import uvicorn

from ng.api import budget
from ng.api.accesslog import log_config
from ng.api.app import create_app
from ng.security.secrets import FileSecretStore


def create():
    """One worker's application, built from the environment. uvicorn calls this in every worker process (``factory=True``); ``main`` calls it once for a single process."""
    url = Path(os.environ.get("NG_DATABASE_FILE", "/etc/vpnplus-nextgen/database.url")).read_text().strip()
    token = Path(os.environ.get("NG_RADIUS_TOKEN_FILE", "/etc/vpnplus-nextgen/radius.token")).read_text().strip()
    secrets = FileSecretStore(Path(os.environ.get("NG_SECRET_DIR", "/var/lib/vpnplus-nextgen/secrets")))
    return create_app(
        url, token, secrets,
        Path(os.environ.get("NG_BACKUP_DIR", "/var/lib/vpnplus-nextgen/backups")),
        Path(os.environ.get("NG_BACKUP_KEY", "/etc/vpnplus-nextgen/backup.key")),
        Path(os.environ.get("NG_CONFIG_DIR", "/etc/vpnplus-nextgen")),
        ops_background=os.environ.get("NG_OPS_BACKGROUND", "1") == "1",
        radius_rest_accounting=os.environ.get("NG_RADIUS_REST_ACCOUNTING", "0") == "1",
    )


def main() -> None:
    workers = int(os.environ.get("NG_API_WORKERS", "1"))
    if workers < 1:
        raise SystemExit("NG_API_WORKERS must be 1 or more")
    host, port = "127.0.0.1", int(os.environ.get("NG_API_PORT", "8080"))
    if workers == 1:
        uvicorn.run(create(), host=host, port=port, log_level="info", log_config=log_config())
        return
    url = Path(os.environ.get("NG_DATABASE_FILE", "/etc/vpnplus-nextgen/database.url")).read_text().strip()
    try:
        chosen = budget.apply_environment(url, workers)          # refuses to start workers the database cannot serve; exports the pool size each worker reads
    except budget.BudgetError as error:
        raise SystemExit(str(error))
    if chosen is not None:
        print(chosen.table(), flush=True)
    uvicorn.run("ng.api.serve:create", factory=True, workers=workers, host=host, port=port, log_level="info", log_config=log_config(),
                timeout_graceful_shutdown=int(os.environ.get("NG_GRACEFUL_SECONDS", "20")))


if __name__ == "__main__":
    main()
