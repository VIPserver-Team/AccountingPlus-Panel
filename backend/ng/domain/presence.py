"""Live presence of the non-RADIUS families, from evidence only (Owner request 2026-11-30): who is connected through WireGuard or a Sanaei / Shahan panel right now.

Classic VPN presence is the router's own accounting (established RADIUS sessions). WireGuard and Proxy have no sessions; the only evidence is what the last observation of the routers (a peer's
latest handshake) or the last read-back of a panel (the account's last-online time) said, and it ages. So every answer carries its freshness and nothing is claimed beyond it:
* online  = the evidence says connected AND it is recent (WireGuard: handshake within 3 minutes, observed within 10; Proxy: a panel read-back within 10 minutes says online);
* offline = a recent observation exists and does not say online;
* unknown = never observed, or the last observation is older than the window (reported separately as `stale` and `never_observed`, never as offline).
Counts are per CUSTOMER (one customer on two peers is one customer) inside the administrator's scope. This never writes and never connects anywhere: it reads what the observation and sync jobs stored.
"""
from datetime import timedelta

from sqlalchemy import select

from ng.domain.user_search import LIVE_HANDSHAKE_SECONDS, LIVE_OBSERVATION_AGE
from ng.models import Customer, RasAssignment, RasEndpoint, WgPeer, WgPlacement, WgServer
from ng.timeutil import aware, utcnow

FAMILIES = ("wireguard", "proxy")


def _scope(access, actor_id, reseller_id):
    conditions = []
    if access.reseller_ids is not None:
        conditions.append(Customer.reseller_id.in_(access.reseller_ids))
    if access.group_ids is not None:
        conditions.append(Customer.group_id.in_(access.group_ids))
    if access.restricted_users:
        conditions.append(Customer.owner_admin_id == actor_id)
    if reseller_id:
        conditions.append(Customer.reseller_id == reseller_id)
    return conditions


def _summary(per_customer: dict, window: timedelta, source: str) -> dict:
    """per_customer: id -> {"online": bool, "seen": datetime | None (newest observation), "fresh": bool}"""
    online = sum(1 for v in per_customer.values() if v["online"])
    offline = sum(1 for v in per_customer.values() if v["fresh"] and not v["online"])
    never = sum(1 for v in per_customer.values() if v["seen"] is None)
    stale = sum(1 for v in per_customer.values() if v["seen"] is not None and not v["fresh"])
    seen = [v["seen"] for v in per_customer.values() if v["seen"] is not None]
    status = "available" if (online or offline) else ("stale" if stale else "no_observation")
    return {"status": status, "source": source, "customers": len(per_customer), "online": online, "offline": offline, "unknown": stale + never, "stale": stale, "never_observed": never,
            "newest_observation": max(seen).isoformat() if seen else None, "oldest_observation": min(seen).isoformat() if seen else None, "window_seconds": int(window.total_seconds())}


def family_presence(db, access, actor_id, *, reseller_id=None, now=None) -> dict:
    now = now or utcnow()
    window = LIVE_OBSERVATION_AGE
    fresh_after = now - window
    scope = _scope(access, actor_id, reseller_id)
    wg: dict = {}
    for customer_id, handshake, observed in db.execute(
            select(WgPeer.customer_id, WgPlacement.handshake_seconds, WgPlacement.observed_at).select_from(WgPeer).join(Customer, Customer.id == WgPeer.customer_id)
            .outerjoin(WgPlacement, WgPlacement.peer_id == WgPeer.id).where(WgPeer.customer_id.is_not(None), WgPeer.enabled == 1, *scope)).all():
        entry = wg.setdefault(customer_id, {"online": False, "seen": None, "fresh": False})
        if observed is None:
            continue
        observed = aware(observed)
        if entry["seen"] is None or observed > entry["seen"]:
            entry["seen"] = observed
        if observed >= fresh_after:
            entry["fresh"] = True
            if handshake is not None and handshake <= LIVE_HANDSHAKE_SECONDS:
                entry["online"] = True
    proxy: dict = {}
    for customer_id, state, readback in db.execute(
            select(RasAssignment.customer_id, RasAssignment.online_state, RasAssignment.last_readback).select_from(RasAssignment).join(Customer, Customer.id == RasAssignment.customer_id)
            .where(RasAssignment.sync_state != "removed", RasAssignment.enabled == 1, *scope)).all():
        entry = proxy.setdefault(customer_id, {"online": False, "seen": None, "fresh": False})
        if readback is None or state not in ("online", "offline"):
            continue                                                            # a read-back that could not tell (state unknown) is no evidence either way
        readback = aware(readback)
        if entry["seen"] is None or readback > entry["seen"]:
            entry["seen"] = readback
        if readback >= fresh_after:
            entry["fresh"] = True
            if state == "online":
                entry["online"] = True
    return {"wireguard": _summary(wg, window, "wireguard_handshake"), "proxy": _summary(proxy, window, "panel_readback"),
            "observed_at": now.isoformat(), "note": "Evidence of the last observation of the routers and the last read-back of the panels, with its age; it is not a live session list."}


def online_list(db, access, actor_id, *, now=None) -> list[dict]:
    """The customers the evidence says are connected NOW through WireGuard or a proxy panel (same windows as family_presence), one row per customer and family, inside scope."""
    now = now or utcnow()
    fresh_after = now - LIVE_OBSERVATION_AGE
    scope = _scope(access, actor_id, None)
    rows: dict = {}
    for cid, username, server, address, handshake, observed in db.execute(
            select(Customer.id, Customer.username, WgServer.name, WgPeer.tunnel_address, WgPlacement.handshake_seconds, WgPlacement.observed_at)
            .select_from(WgPeer).join(Customer, Customer.id == WgPeer.customer_id).join(WgPlacement, WgPlacement.peer_id == WgPeer.id)
            .join(WgServer, WgServer.id == WgPlacement.server_id)
            .where(WgPeer.enabled == 1, WgPlacement.observed_at >= fresh_after, WgPlacement.handshake_seconds <= LIVE_HANDSHAKE_SECONDS, *scope)).all():
        row = rows.setdefault((cid, "wireguard"), {"customer_id": cid, "username": username, "family": "wireguard", "where": set(), "detail": set(), "seen_at": None})
        row["where"].add(server); row["detail"].add(address or "")
        seen = aware(observed) - timedelta(seconds=handshake or 0)
        row["seen_at"] = max(row["seen_at"] or seen, seen)
    for cid, username, panel, protocol, readback in db.execute(
            select(Customer.id, Customer.username, RasEndpoint.name, RasAssignment.protocol, RasAssignment.last_readback)
            .select_from(RasAssignment).join(Customer, Customer.id == RasAssignment.customer_id).join(RasEndpoint, RasEndpoint.id == RasAssignment.endpoint_id)
            .where(RasAssignment.online_state == "online", RasAssignment.sync_state != "removed", RasAssignment.enabled == 1, RasAssignment.last_readback >= fresh_after, *scope)).all():
        row = rows.setdefault((cid, "proxy"), {"customer_id": cid, "username": username, "family": "proxy", "where": set(), "detail": set(), "seen_at": None})
        row["where"].add(panel); row["detail"].add(protocol)
        seen = aware(readback)
        row["seen_at"] = max(row["seen_at"] or seen, seen)
    return sorted(({**row, "where": sorted(row["where"]), "detail": sorted(d for d in row["detail"] if d), "seen_at": row["seen_at"].isoformat()}
                   for row in rows.values()), key=lambda row: (row["family"], row["username"]))
