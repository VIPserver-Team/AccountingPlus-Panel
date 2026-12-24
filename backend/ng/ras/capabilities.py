"""What the Owner authorised on ONE registered server, kept with the server so routine operations do not ask again.

A grant is scoped to the exact server it was given for (it is stored on that server's record and lost if the machine changes: another address, port or pinned host key), to the Owner
role (every route that uses it is Owner-gated), and to the named capabilities below. It is never a universal root grant: it does not give AccountingPlus any operating-system privilege,
does not touch SSH settings, does not bypass the host-key pin, the remote switch, RBAC or the credential checks, and the one destructive capability (removing the server's record) is not
part of it: that always takes the typed server name.

Servers approved before this existed (`write_approved_at` set, no capability list) keep exactly what that approval always meant: every routine capability.
"""
import json
from datetime import datetime

from ng.timeutil import utcnow

ROUTINE = ("read_status", "sync_clients", "manage_clients", "move_clients", "manage_inbounds", "install_components", "backup_restore")
DESTRUCTIVE = ("remove_server_record",)
ALL = ROUTINE + DESTRUCTIVE


def _load(server) -> dict:
    try:
        data = json.loads(getattr(server, "capabilities", "") or "{}")
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def granted(server) -> set:
    """The capabilities in force for this server. Legacy approvals (approved, no list) count as all routine ones; an unapproved server has none."""
    if getattr(server, "write_approved_at", None) is None:
        return set()
    data = _load(server)
    if "granted" in data:
        return {c for c in data["granted"] if c in ROUTINE}
    return set(ROUTINE)


def allows(server, capability: str) -> bool:
    return capability in granted(server)


def missing(server, capability: str) -> str:
    """The refusal code when `capability` is not in force: `write_not_approved` for a server never approved (the older word the screens already explain), else
    `capability_missing:<name>` so the Owner is told exactly which authorisation to add."""
    if allows(server, capability):
        return ""
    return "write_not_approved" if getattr(server, "write_approved_at", None) is None else "capability_missing:" + capability


def grant(server, capabilities, by: str, scope: str = "") -> None:
    chosen = [c for c in capabilities if c in ROUTINE]
    server.write_approved_at = server.write_approved_at or utcnow()
    server.write_approved_by = by[:64]
    server.write_scope = (scope or server.write_scope or "Routine management of this server")[:200]
    server.capabilities = json.dumps({"granted": sorted(set(chosen)), "at": utcnow().isoformat(), "by": by[:64]})


def revoke_all(server) -> None:
    server.write_approved_at, server.write_approved_by, server.write_scope, server.capabilities = None, "", "", ""


def view(server) -> dict:
    data = _load(server)
    return {"granted": sorted(granted(server)), "routine": list(ROUTINE), "destructive": list(DESTRUCTIVE), "by": data.get("by") or getattr(server, "write_approved_by", ""),
            "at": data.get("at") or (server.write_approved_at.isoformat() if isinstance(getattr(server, "write_approved_at", None), datetime) else None)}
