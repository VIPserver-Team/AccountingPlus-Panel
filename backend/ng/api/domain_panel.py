"""Domain & SSL page of the panel. The API runs unprivileged: it never touches nginx, certbot or the certificates. It writes one small request for a
fixed action into /var/lib/vpnplus-nextgen/domain-ops; the root agent installed by the installer (accountingplus-domain-agent.path) checks
it again and runs the same code as `vip`, then writes result.json and status.json, which this page reads."""
import json
import os
import re
import secrets
import time
from pathlib import Path

from fastapi import Depends
from pydantic import BaseModel, Field

from ng.domain.rbac import Denied, owner_like

OPS = Path(os.environ.get("NG_DOMAIN_OPS_DIR", "/var/lib/vpnplus-nextgen/domain-ops"))
ACTIONS = {"status", "set_reserved", "activate_reserved", "promote_reserved", "set_backup", "renew", "autorenew_on", "autorenew_off"}
DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


class DomainRequest(BaseModel):
    value: str | None = Field(default=None, max_length=253)
    keep_old: bool = False


def _read(name):
    try:
        return json.loads((OPS / name).read_text())
    except (OSError, ValueError):
        return None


def view(actor):
    if not owner_like(actor):
        raise Denied("owner_only")
    return {"installed": OPS.is_dir(), "status": _read("status.json"), "last": _read("result.json"), "pending": (OPS / "request.json").exists()}


def request(actor, action, body: DomainRequest):
    if not owner_like(actor):
        raise Denied("owner_only")
    if action not in ACTIONS:
        raise ValueError("unknown_action")
    if not OPS.is_dir():
        raise ValueError("domain_agent_not_installed")                 # an installation made before v1.1.0-rc.3: vip > Update installs it
    value = (body.value or "").strip().lower()
    if value and not DOMAIN.fullmatch(value):
        raise ValueError("domain_invalid")
    if (OPS / "request.json").exists():
        raise ValueError("domain_request_pending")
    job = {"id": secrets.token_hex(8), "action": action, "value": value, "keep_old": bool(body.keep_old), "at": time.time()}
    tmp = OPS / (".request." + job["id"])
    tmp.write_text(json.dumps(job))
    os.replace(tmp, OPS / "request.json")
    return {"id": job["id"], "pending": True}


def register(app, actor, guard):
    @app.get("/api/system/domains")
    def domains_view(current=Depends(actor)):
        return guard(lambda: view(current))

    @app.post("/api/system/domains/{action}")
    def domains_request(action: str, body: DomainRequest, current=Depends(actor)):
        return guard(lambda: request(current, action, body))
