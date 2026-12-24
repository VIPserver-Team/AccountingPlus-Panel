"""AccountingPlus RADIUS agent: the part of the native RADIUS path that must not run inside a packet's transaction.

- Sends the Disconnect-Requests ng_radius.accounting queued (radius_disconnect_queue, woken by NOTIFY ng_radius_disconnect),
  with the same checks, attempt reservation and result recording as the Python path (RadiusPolicy.disconnect_queued).
- Repairs credentials that bypassed the in-transaction sync (ng.radius.native.reconcile_credentials).
- Writes a heartbeat the status command and the health checks read.

It is a separate service from the API: an API restart does not touch RADIUS, and an agent restart only delays disconnects.
Run: python -m ng.radius.agent          Status: python -m ng.radius.agent status
"""
import json
import logging
import os
import select as select_module
import signal
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from sqlalchemy import text

from ng.db import make_engine, make_sessions
from ng.radius import native
from ng.radius.service import RadiusPolicy
from ng.security.secrets import FileSecretStore
from ng.sessions.sql import SqlStore
from ng.timeutil import utcnow

log = logging.getLogger("ng.radius.agent")

WAKE_SECONDS = 5.0
RECONCILE_SECONDS = 60.0
PRUNE_SECONDS = 300.0
HEARTBEAT_SECONDS = 30.0
SENDERS = 4


def _url() -> str:
    return Path(os.environ.get("NG_DATABASE_FILE", "/etc/vpnplus-nextgen/database.url")).read_text().strip()


def _secrets() -> FileSecretStore:
    return FileSecretStore(Path(os.environ.get("NG_SECRET_DIR", "/var/lib/vpnplus-nextgen/secrets")))


class Agent:
    def __init__(self, url: str, secrets, *, pool_size: int = SENDERS + 2):
        self.engine = make_engine(url)
        self.sessions = make_sessions(self.engine)
        self.secrets = secrets
        self.policy = RadiusPolicy(SqlStore(self.sessions), secrets)
        self.url = url
        self.stop = threading.Event()
        self.pending: set[str] = set()
        self.lock = threading.Lock()

    def drain(self, senders: ThreadPoolExecutor, limit: int = 200) -> int:
        with self.engine.connect() as connection:
            ids = [row[0] for row in connection.execute(text(
                "SELECT session_id FROM radius_disconnect_queue ORDER BY requested_at LIMIT :n"), {"n": limit})]
        started = 0
        for session_id in ids:
            with self.lock:
                if session_id in self.pending:
                    continue
                self.pending.add(session_id)
            senders.submit(self._send, session_id)
            started += 1
        return started

    def _send(self, session_id: str) -> None:
        try:
            outcome = self.policy.disconnect_queued(session_id)
            log.info("disconnect %s: %s", session_id, outcome)
        except Exception:                                   # noqa: BLE001 - one session must not stop the agent
            log.exception("disconnect %s failed", session_id)
        finally:
            with self.lock:
                self.pending.discard(session_id)

    def heartbeat(self) -> None:
        with self.engine.begin() as connection:
            native._put(connection, "agent_heartbeat", json.dumps({"at": utcnow().isoformat(), "pid": os.getpid()}))

    def run(self) -> None:
        listener = self.engine.raw_connection()
        listener.driver_connection.autocommit = True
        listener.driver_connection.execute("LISTEN ng_radius_disconnect")
        last_reconcile = last_beat = last_prune = 0.0
        with ThreadPoolExecutor(max_workers=SENDERS) as senders:
            while not self.stop.is_set():
                now = time.monotonic()
                try:
                    if now - last_beat >= HEARTBEAT_SECONDS:
                        self.heartbeat()
                        last_beat = now
                    if now - last_reconcile >= RECONCILE_SECONDS:
                        result = native.reconcile_credentials(self.sessions, self.secrets)
                        if result["written"] or result["missing_secret"]:
                            log.info("credentials reconciled: %s", result)
                        last_reconcile = now
                    if now - last_prune >= PRUNE_SECONDS:
                        result = native.prune_receipts(self.engine, native.retention_hours(self.engine))
                        if result["deleted"]:
                            log.info("receipts pruned: %s", result)
                        last_prune = now
                    self.drain(senders)
                except Exception:                           # noqa: BLE001 - keep serving; the database may be restarting
                    log.exception("agent cycle failed")
                    time.sleep(2)
                ready, _, _ = select_module.select([listener.driver_connection.fileno()], [], [], WAKE_SECONDS)
                if ready:
                    for _ in listener.driver_connection.notifies(timeout=0):
                        pass
        listener.close()


def status(url: str) -> dict:
    engine = make_engine(url)
    with engine.connect() as connection:
        out = {}
        out["functions"] = connection.execute(text("SELECT to_regprocedure('ng_radius.version()') IS NOT NULL")).scalar()
        if out["functions"]:
            out["version"] = connection.execute(text("SELECT ng_radius.version()")).scalar()
        settings = dict(connection.execute(text("SELECT key, value FROM radius_native_settings")).all())
        out["sql_digest_current"] = connection.execute(text(
            "SELECT obj_description(oid, 'pg_namespace') FROM pg_namespace WHERE nspname = 'ng_radius'")).scalar() == native.sql_digest()
        out["interim_seconds"] = settings.get("interim_seconds")
        out["lease_ttl_seconds"] = settings.get("lease_ttl_seconds")
        out["agent_heartbeat"] = json.loads(settings["agent_heartbeat"]) if settings.get("agent_heartbeat") else None
        out["queue"] = connection.execute(text("SELECT count(*) FROM radius_disconnect_queue")).scalar()
        out["receipt_retention_hours"] = settings.get("receipt_retention_hours")
        out["receipts"] = {"rows_estimate": int(connection.execute(text("SELECT reltuples FROM pg_class WHERE relname = 'packet_receipts'")).scalar() or 0),
                           "oldest": connection.execute(text("SELECT min(received_at) FROM packet_receipts")).scalar(),
                           "size": connection.execute(text("SELECT pg_size_pretty(pg_total_relation_size('packet_receipts'))")).scalar(),
                           "last_sweep": json.loads(settings["receipt_retention"]) if settings.get("receipt_retention") else None}
        out["customers_without_credential"] = connection.execute(text(
            "SELECT count(*) FROM customers c LEFT JOIN radius_credentials r ON r.customer_id = c.id "
            "WHERE r.customer_id IS NULL OR r.nt_hash_ref <> c.nt_hash_ref")).scalar()
        out["role_can_execute"] = connection.execute(text(
            "SELECT CASE WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :r) "
            "THEN has_function_privilege(:r, 'ng_radius.health()', 'EXECUTE') END"), {"r": native.ROLE}).scalar() if out["functions"] else None
    engine.dispose()
    return out


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if argv[:1] == ["status"]:
        print(json.dumps(status(_url()), indent=2, default=str))
        return 0
    if argv[:1] == ["audit-credentials"]:
        agent = Agent(_url(), _secrets())
        print(json.dumps(native.audit_credentials(agent.sessions, agent.secrets)))
        return 0
    if argv[:1] == ["prune-receipts"]:
        engine = make_engine(_url())
        print(json.dumps(native.prune_receipts(engine, native.retention_hours(engine), dry_run="--dry-run" in argv), default=str))
        return 0
    if argv[:1] == ["reconcile"]:
        agent = Agent(_url(), _secrets())
        print(json.dumps(native.reconcile_credentials(agent.sessions, agent.secrets, limit=1_000_000)))
        return 0
    agent = Agent(_url(), _secrets())
    signal.signal(signal.SIGTERM, lambda *_: agent.stop.set())
    signal.signal(signal.SIGINT, lambda *_: agent.stop.set())
    log.info("RADIUS agent started")
    agent.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
