"""Local health checks. Each reads the database only and returns the conditions that are true right now.

No check contacts a router, a panel, or Telegram, so they are safe to run every minute. A condition that stops
being true is resolved by the caller, which owns the alert rows.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select

from ng.models import (BackupSchedule, Nas, RasAssignment, RasEndpoint, RasInboundRoute, RadiusSession, Reseller, ServerDomain,
                       Tunnel, WalletLedger, WgPlacement, WgServer)
from ng.timeutil import aware

KINDS = (
    "backup_stale", "backup_failed", "nas_sessions_silent", "ras_endpoint_error", "ras_assignment_error",
    "wireguard_error", "wireguard_drift", "server_certificate", "egress_blocked", "egress_backup",
)


# Raised by the `wallet_verify` job, never by `collect`, so the minute-by-minute health job cannot resolve them.
WALLET_KINDS = ("wallet_mismatch", "wallet_overdrawn")


@dataclass(frozen=True)
class Finding:
    kind: str
    subject_type: str
    subject_id: str
    severity: str
    message: str


def collect(db, now: datetime, interim_seconds: int = 120) -> list[Finding]:
    return [*_backup(db, now), *_silent_sessions(db, now, interim_seconds), *_endpoints(db), *_assignments(db),
            *_wireguard(db), *_certificates(db, now), *_egress(db)]


def wallet_findings(db) -> list[Finding]:
    """A stored wallet balance must equal its ledger and never pass its credit limit; either failing is a data fault."""
    sums = dict(db.execute(select(WalletLedger.reseller_id, func.coalesce(func.sum(WalletLedger.delta), 0))
                           .group_by(WalletLedger.reseller_id)).all())
    found = []
    for row in db.scalars(select(Reseller).order_by(Reseller.name)).all():
        balance, ledger = int(row.wallet_units), int(sums.get(row.id, 0))
        if balance != ledger:
            found.append(Finding("wallet_mismatch", "reseller", row.id, "critical",
                                 f"{row.name}: the stored balance differs from the ledger by {balance - ledger}."))
        elif balance < -int(row.credit_limit or 0):
            found.append(Finding("wallet_overdrawn", "reseller", row.id, "critical",
                                 f"{row.name}: the balance is past the credit limit."))
    return found


def _certificates(db, now: datetime) -> list[Finding]:
    """A server certificate that is failing, about to expire, or whose renewal is not working. A domain still waiting on DNS is not one."""
    found = []
    for row in db.scalars(select(ServerDomain).order_by(ServerDomain.domain)).all():
        expires = aware(row.not_after)
        days = None if expires is None else (expires - now).days
        if row.state == "failed" and expires is not None:
            found.append(Finding("server_certificate", "server", row.server_id, "critical",
                                 f"{row.domain}: the certificate has a problem ({row.last_error or 'unknown'})."))
        elif row.state == "expiring" or (days is not None and days < 14):
            found.append(Finding("server_certificate", "server", row.server_id, "warning",
                                 f"{row.domain}: {days if days is not None else '?'} days left and renewal is not confirmed."))
        elif row.renewal == "failed":                         # a working certificate whose renewal test failed or whose wiring broke: surfaced before it can expire
            found.append(Finding("server_certificate", "server", row.server_id, "warning",
                                 f"{row.domain}: automatic renewal is not working ({row.last_error or 'renewal check failed'})."))
    return found


def _egress(db) -> list[Finding]:
    """Group-managed routes: one with no ready tunnel (its inbound is closed, never direct), and one serving through a backup tunnel."""
    import json
    found = []
    names = {row.id: row.name for row in db.scalars(select(Tunnel)).all()}
    for route in db.scalars(select(RasInboundRoute).where(RasInboundRoute.candidates != "")).all():
        candidates = json.loads(route.candidates)
        if route.state in {"blocked", "failed"}:
            found.append(Finding("egress_blocked", "ras_inbound_route", route.id, "critical",
                                 f"A group's inbound has no ready tunnel and is closed ({route.last_error or route.state})."))
        elif candidates and route.tunnel_id != candidates[0]:
            found.append(Finding("egress_backup", "ras_inbound_route", route.id, "warning",
                                 f"A group's inbound is serving through the backup tunnel {names.get(route.tunnel_id, '?')}; "
                                 f"the primary {names.get(candidates[0], '?')} is not ready."))
    return found


def _backup(db, now: datetime) -> list[Finding]:
    row = db.get(BackupSchedule, "default")
    if row is None or not row.enabled:
        return []
    found = []
    if row.last_error:
        found.append(Finding("backup_failed", "backup", "schedule", "critical",
                             "The last scheduled backup failed: " + row.last_error[:120]))
    done = aware(row.last_completed_at)
    limit = timedelta(hours=row.interval_hours * 2 + 1)
    if done is None:
        found.append(Finding("backup_stale", "backup", "schedule", "warning",
                             "The backup schedule is on but no backup has completed."))
    elif now - done > limit:
        hours = int((now - done).total_seconds() // 3600)
        found.append(Finding("backup_stale", "backup", "schedule", "warning",
                             f"The last completed backup is {hours} hours old."))
    return found


def _silent_sessions(db, now: datetime, interim_seconds: int) -> list[Finding]:
    silence = max(interim_seconds * 5, 600)
    cutoff = now - timedelta(seconds=silence)
    rows = db.execute(
        select(RadiusSession.nas_id, func.count()).where(
            RadiusSession.state.in_(("open", "uncertain")),
            RadiusSession.last_event_at.is_not(None), RadiusSession.last_event_at < cutoff,
        ).group_by(RadiusSession.nas_id)
    ).all()
    found = []
    for nas_id, count in rows:
        nas = db.get(Nas, nas_id)
        name = nas.name if nas is not None else nas_id
        found.append(Finding("nas_sessions_silent", "nas", nas_id, "warning",
                             f"{name}: {count} sessions sent nothing for over {silence // 60} minutes."))
    return found


def _endpoints(db) -> list[Finding]:
    found = []
    for row in db.scalars(select(RasEndpoint).where(RasEndpoint.last_error != "")).all():
        found.append(Finding("ras_endpoint_error", "ras_endpoint", row.id, "warning",
                             f"{row.name}: {row.last_error[:120]}"))
    return found


def _assignments(db) -> list[Finding]:
    rows = db.execute(
        select(RasAssignment.endpoint_id, func.count()).where(
            RasAssignment.enabled == 1,
            (RasAssignment.provisioning_state == "error") | (RasAssignment.sync_state == "error"),
        ).group_by(RasAssignment.endpoint_id)
    ).all()
    found = []
    for endpoint_id, count in rows:
        endpoint = db.get(RasEndpoint, endpoint_id)
        name = endpoint.name if endpoint is not None else endpoint_id
        found.append(Finding("ras_assignment_error", "ras_endpoint", endpoint_id, "warning",
                             f"{name}: {count} service assignments are in error."))
    return found


def _wireguard(db) -> list[Finding]:
    found = []
    for row in db.scalars(select(WgServer)).all():
        if row.status == "disabled":
            continue
        if row.status == "unreachable" or row.last_error:
            severity = "critical" if row.status == "unreachable" else "warning"
            found.append(Finding("wireguard_error", "wg_server", row.id, severity,
                                 f"{row.name}: {(row.last_error or row.status)[:120]}"))
    rows = db.execute(select(WgPlacement.server_id, func.count()).where(WgPlacement.drift != "")
                      .group_by(WgPlacement.server_id)).all()
    for server_id, count in rows:
        server = db.get(WgServer, server_id)
        if server is None or server.status == "disabled":
            continue
        found.append(Finding("wireguard_drift", "wg_server", server_id, "warning",
                             f"{server.name}: {count} peers differ from the router."))
    return found
