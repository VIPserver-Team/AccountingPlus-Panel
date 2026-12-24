"""The Owner's manual restart of the central FreeRADIUS service ("Restart FreeRADIUS - All RAS").

FreeRADIUS runs once, centrally, on the AccountingPlus server and answers every RAS. A restart is therefore a GLOBAL service action, not something done to one MikroTik,
and it is deliberately NOT a way to repair session records (a stale lease is corrected by ng.sessions.leases; a restart would change nothing about it).

The panel never holds root and has no way to run a command. It does only three things here:

* READ the state of the service: ``systemctl is-active freeradius`` (a read-only question any user may ask) and which UDP ports are bound (``/proc/net/udp``);
* WRITE one small request file into the shared directory the root-owned agent (deploy/ubuntu/radius-sync) watches. The request is ``{"action": "restart"}`` plus an id
  and a time: it carries no command, path, unit name or argument, and the agent refuses anything else;
* RECORD the request and the agent's reported outcome in the audit trail.

The agent validates the FreeRADIUS configuration first (an invalid one is never restarted into), restarts only the unit ``freeradius``, and verifies it is active and
listening on UDP 1812 and 1813. Concurrent restarts are impossible (the request file is created exclusively and only one can exist, and an activation in progress holds it
too), and a restart cannot be requested again within a minute of the last one.
"""
import json
import os
import re
import subprocess
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select

from ng.domain.rbac import Denied, owner_like
from ng.models import AuditEvent, RadiusSession
from ng.sessions.types import ESTABLISHED_STATES
from ng.timeutil import aware, utcnow

PORTS = (1812, 1813)
MIN_INTERVAL = 60                  # seconds between two restart requests
PENDING_STALE = 300                # a request nobody has picked up for this long means the agent is not running
REQUEST_ID = re.compile(r"^[0-9a-f]{32}$")
OUTCOMES = {"ok", "config_invalid", "restart_failed", "not_listening", "refused", "failed"}


class RadiusControl:
    def __init__(self, sessions, directory, sync_dir, *, run=subprocess.run, proc_net="/proc/net", clock=utcnow, min_interval: int = MIN_INTERVAL):
        self.sessions, self.directory, self.dir = sessions, directory, Path(sync_dir)
        self.run, self.proc_net, self.clock, self.min_interval = run, proc_net, clock, min_interval
        self._lock = threading.Lock()

    # ---- what is on the server
    @staticmethod
    def _owner(actor) -> None:
        if not owner_like(actor):
            raise Denied("owner_only")

    def _read(self, name: str):
        try:
            data = json.loads((self.dir / name).read_text())
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def service_state(self) -> dict:
        """The live state: is the unit active, and are UDP 1812 and 1813 bound. None means it could not be asked (not a Linux server with systemd)."""
        try:
            answer = self.run(["systemctl", "is-active", "freeradius"], capture_output=True, text=True, timeout=5)
            active = answer.stdout.strip() == "active"
        except (OSError, subprocess.SubprocessError):
            active = None
        seen = set()
        for name in ("udp", "udp6"):
            try:
                lines = Path(self.proc_net, name).read_text(errors="replace").splitlines()[1:]
            except OSError:
                continue
            for line in lines:
                fields = line.split()
                if len(fields) > 3 and fields[3] == "07" and ":" in fields[1]:
                    try:
                        seen.add(int(fields[1].rsplit(":", 1)[1], 16))
                    except ValueError:
                        continue
        return {"active": active, "listening": {str(port): port in seen for port in PORTS}}

    def helper(self) -> dict:
        active = self._read("active.json") or {}
        installed = bool(active.get("helper_version"))
        return {"installed": installed, "version": str(active.get("helper_version") or ""), "restart_capable": installed and "restart" in (active.get("capabilities") or [])}

    def _pending(self) -> dict | None:
        path = self.dir / "request.json"
        try:
            age = max(0, int((self.clock() - datetime.fromtimestamp(path.stat().st_mtime, timezone.utc)).total_seconds()))
        except OSError:
            return None
        request = self._read("request.json") or {}
        return {"action": str(request.get("action") or "unknown"), "request_id": str(request.get("request_id") or ""), "age_seconds": age, "stale": age > PENDING_STALE}

    def _session_counts(self, db) -> dict:
        established = int(db.scalar(select(func.count()).select_from(RadiusSession).where(RadiusSession.state.in_(tuple(ESTABLISHED_STATES)))) or 0)
        pending = int(db.scalar(select(func.count()).select_from(RadiusSession).where(RadiusSession.state.in_(("leased", "reserved")))) or 0)
        return {"open": established, "pending": pending}

    def _last_request_at(self, db) -> datetime | None:
        row = db.scalar(select(AuditEvent).where(AuditEvent.action == "radius.restart.requested").order_by(AuditEvent.created_at.desc()).limit(1))
        return aware(row.created_at) if row is not None else None

    def _last_result(self, db) -> dict | None:
        """The agent's report of the latest restart, with the request recorded in the audit trail the first time it is seen."""
        result = self._read("restart-result.json")
        if not result or not REQUEST_ID.match(str(result.get("request_id") or "")) or result.get("status") not in OUTCOMES:
            return None
        public = {key: result.get(key) for key in ("request_id", "status", "code", "step", "message", "active_before", "active_after", "listening", "requested_by", "finished_at")}
        public["message"] = str(public["message"] or "")[:800]
        if db.scalar(select(AuditEvent.id).where(AuditEvent.action == "radius.restart.result", AuditEvent.target_id == public["request_id"]).limit(1)) is None:
            self.directory._audit(db, None, "radius.restart.result", "radius", public["request_id"], {
                "status": public["status"], "code": public["code"], "step": public["step"], "active_before": public["active_before"], "active_after": public["active_after"],
                "listening": public["listening"], "by": str(public["requested_by"] or "")})
            db.commit()
        return public

    # ---- the Owner's view and action
    def status(self, actor) -> dict:
        self._owner(actor)
        with self.sessions() as db:
            counts = self._session_counts(db)
            last_at = self._last_request_at(db)
            last = self._last_result(db)
        wait = 0
        if last_at is not None:
            wait = max(0, int(self.min_interval - (self.clock() - last_at).total_seconds()))
        return {"service": self.service_state(), "helper": self.helper(), "sessions": counts,
                "restart": {"pending": self._pending(), "last": last, "wait_seconds": wait, "min_interval_seconds": self.min_interval}}

    def restart(self, actor, params: dict) -> dict:
        self._owner(actor)
        if params.get("confirm") is not True:
            raise ValueError("restart_not_confirmed")
        helper = self.helper()
        if not helper["installed"]:
            raise ValueError("agent_not_installed")
        if not helper["restart_capable"]:
            raise ValueError("agent_needs_update")
        with self._lock:
            if self._pending() is not None:
                raise ValueError("request_pending")              # a request (this one, or an activation) is already waiting for the agent: the clearest answer first
            with self.sessions() as db:
                last_at = self._last_request_at(db)
                if last_at is not None and (self.clock() - last_at).total_seconds() < self.min_interval:
                    raise ValueError("restart_too_soon")
                counts = self._session_counts(db)
            request_id = uuid.uuid4().hex
            state = self.service_state()
            body = {"version": 1, "action": "restart", "request_id": request_id, "requested_at": self.clock().strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "requested_by": str(getattr(actor, "username", ""))[:64]}
            self._publish(body)
            with self.sessions() as db:
                self.directory._audit(db, actor.id, "radius.restart.requested", "radius", request_id, {
                    "open_sessions": counts["open"], "pending_leases": counts["pending"], "freeradius_active_before": state["active"], "listening_before": state["listening"],
                    "by": str(getattr(actor, "username", ""))})
                db.commit()
        return {"requested": True, "request_id": request_id, "sessions": counts, "service": state}

    def _publish(self, body: dict) -> None:
        """Create the request file EXCLUSIVELY: if any request (this one, or an activation) is already waiting for the agent, nothing is written."""
        try:
            self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            handle, temp = tempfile.mkstemp(dir=self.dir, prefix=".tmp-")
        except OSError:
            raise ValueError("sync_dir_unavailable") from None
        try:
            with os.fdopen(handle, "w") as out:
                out.write(json.dumps(body, sort_keys=True))
            os.chmod(temp, 0o644)
            try:
                os.link(temp, self.dir / "request.json")             # fails if the file exists: two restarts, or a restart during an activation, cannot both be queued
            except FileExistsError:
                raise ValueError("request_pending") from None
        finally:
            try:
                os.unlink(temp)
            except OSError:
                pass
