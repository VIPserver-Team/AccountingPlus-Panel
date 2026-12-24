"""Read-only preview of what the quota / expiry / status enforcement of the non-RADIUS services would do (Owner request 2026-11-30).

Classic VPN (SSTP, L2TP, OpenVPN, IKEv2) is enforced at admission and by the accounting loop. Sanaei / Shahan clients and WireGuard peers are switched off or on by a SYNC (the jobs
`ras_reconcile` and `wireguard_reconcile`, or the Sync buttons). Those jobs are OFF by default and have never run in production, so before the Owner turns them on he needs to see, in advance,
exactly which customers' services a run would switch off or on now and why. This module answers that and changes NOTHING: no remote connection, no write, no audit row, no job started.

It does not guess: the wanted state comes from the very functions the sync uses (`RasService.desired_state_why`, `WireGuardService._want_why`). What it cannot know it says so:
* a Sanaei / Shahan client's present state on the panel is not stored, so for the Proxy family it lists who WOULD BE WANTED OFF (a run is idempotent: a client already off stays off) and when each
  placement was last read back;
* a WireGuard peer's state on the routers is the last observation, with its age; a peer never observed is `unknown`.
"""
from datetime import timedelta

from sqlalchemy import select

from ng.domain.rbac import Denied, owner_like
from ng.models import Customer, Group, OpsJob, RasAssignment, RasEndpoint, WgPeer, WgPlacement, WgServer
from ng.timeutil import aware, utcnow

LIFECYCLE_JOBS = ("ras_reconcile", "ras_drift", "wireguard_observe", "wireguard_reconcile", "concurrency_control")
STALE = timedelta(hours=1)
ITEM_LIMIT = 200


def _iso(value):
    return aware(value).isoformat() if value else None


class EnforcementPreview:
    def __init__(self, sessions, ras, wireguard, clock=utcnow):
        self.sessions, self.ras, self.wireguard, self.clock = sessions, ras, wireguard, clock

    def preview(self, actor, limit: int = ITEM_LIMIT) -> dict:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")                                          # it names customers across every ISP
        limit = max(1, min(int(limit or ITEM_LIMIT), 1000))
        now = self.clock()
        with self.sessions() as db:
            jobs = self._jobs(db)
            proxy = self._proxy(db, limit)
            wg = self._wireguard(db, limit, now)
        warnings = []
        enabled = {j["name"] for j in jobs if j["enabled"]}
        if not enabled & {"ras_reconcile", "wireguard_reconcile"}:
            warnings.append({"code": "enforcement_jobs_off", "detail": "ras_reconcile and wireguard_reconcile are off: nothing is switched off or on automatically; only the Sync buttons apply the state"})
        for family, block in (("proxy", proxy), ("wireguard", wg)):
            total, off = block["summary"]["total"], block["summary"]["wanted_off"]
            if total >= 10 and off * 5 > total:
                warnings.append({"code": "many_off", "family": family, "detail": f"{off} of {total} would be switched off (more than a fifth): check the reasons before enabling"})
        if wg["summary"]["never_observed"]:
            warnings.append({"code": "wireguard_never_observed", "detail": f"{wg['summary']['never_observed']} peers were never observed: their present state is unknown until wireguard_observe has run"})
        return {"read_only": True, "generated_at": now.isoformat(), "jobs": jobs, "proxy": proxy, "wireguard": wg, "warnings": warnings,
                "classic": "Classic VPN is enforced at admission and by accounting (a customer over quota or expired is refused and disconnected); it is not part of this preview."}

    @staticmethod
    def _jobs(db) -> list[dict]:
        rows = {row.name: row for row in db.scalars(select(OpsJob).where(OpsJob.name.in_(LIFECYCLE_JOBS))).all()}
        return [{"name": name, "enabled": bool(rows[name].enabled), "interval_seconds": rows[name].interval_seconds, "last_status": rows[name].last_status or "never",
                 "last_finished_at": _iso(rows[name].last_finished_at)} for name in LIFECYCLE_JOBS if name in rows]

    def _proxy(self, db, limit: int) -> dict:
        endpoints = {row.id: row for row in db.scalars(select(RasEndpoint)).all()}
        reasons, items, total, off = {}, [], 0, 0
        for item in db.scalars(select(RasAssignment).where(RasAssignment.sync_state != "removed").order_by(RasAssignment.endpoint_id, RasAssignment.customer_id)).all():
            customer = db.get(Customer, item.customer_id)
            group = db.get(Group, customer.group_id) if customer else None
            endpoint = endpoints.get(item.endpoint_id)
            if customer is None or group is None or endpoint is None:
                continue
            wanted, expiry_ms, why = self.ras.desired_state_why(db, customer, group, item)
            total += 1
            if wanted:
                continue
            off += 1
            reasons[why] = reasons.get(why, 0) + 1
            if len(items) < limit:
                items.append({"customer": customer.username, "customer_id": customer.id, "panel": endpoint.name, "panel_id": endpoint.id, "kind": endpoint.kind, "protocol": item.protocol,
                              "wanted": "off", "reason": why, "last_readback": _iso(item.last_readback), "expires_at": _iso(customer.expires_at)})
        return {"summary": {"total": total, "wanted_on": total - off, "wanted_off": off, "reasons": reasons, "shown": len(items),
                            "note": "the present state on the panel is not stored: a client already off stays off, a run only changes what differs"}, "items": items}

    def _wireguard(self, db, limit: int, now) -> dict:
        servers = {row.id: row.name for row in db.scalars(select(WgServer)).all()}
        placements = {}
        for row in db.scalars(select(WgPlacement)).all():
            placements.setdefault(row.peer_id, []).append(row)
        counts = {"would_switch_off": 0, "would_switch_on": 0, "in_sync": 0, "unknown": 0}
        reasons, items, total, off, never = {}, [], 0, 0, 0
        for peer in db.scalars(select(WgPeer).where(WgPeer.customer_id.is_not(None)).order_by(WgPeer.customer_id)).all():
            wanted, why = self.wireguard._want_why(db, peer)
            rows = placements.get(peer.id, [])
            states = {r.actual_state for r in rows}
            observed = [aware(r.observed_at) for r in rows if r.observed_at]
            latest = max(observed) if observed else None
            if not rows or not observed:
                present = "unknown"
                never += 1
            elif "enabled" in states:
                present = "on"
            elif states <= {"disabled"}:
                present = "off"
            else:
                present = "unknown"
            total += 1
            off += 0 if wanted else 1
            if not wanted:
                reasons[why] = reasons.get(why, 0) + 1
            change = ("would_switch_off" if (not wanted and present == "on") else "would_switch_on" if (wanted and present == "off")
                      else "unknown" if present == "unknown" else "in_sync")
            counts[change] += 1
            if change != "in_sync" and (not wanted or change == "would_switch_on") and len(items) < limit:
                customer = db.get(Customer, peer.customer_id)
                items.append({"customer": customer.username if customer else "", "customer_id": peer.customer_id, "peer": peer.name, "peer_id": peer.id,
                              "servers": sorted({servers.get(r.server_id, "") for r in rows}), "wanted": "on" if wanted else "off", "present": present, "change": change, "reason": why,
                              "observed_at": _iso(latest), "stale": bool(latest is not None and now - latest > STALE)})
        return {"summary": {"total": total, "wanted_on": total - off, "wanted_off": off, "reasons": reasons, "never_observed": never, **counts, "shown": len(items),
                            "note": "present = the last observation of the routers (see observed_at); a run reads them again before changing anything"}, "items": items}
