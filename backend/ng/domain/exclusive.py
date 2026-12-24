"""One service FAMILY at a time (Owner 2026-12-18/19): Classic VPN, WireGuard and Proxy are never in use together by one customer. This is not the device limit: how many connections of the
SAME family are allowed stays the group's / customer's session cap (ng.domain.concurrency and the RADIUS seat count).

* Classic VPN: RADIUS asks before every connection, so it is REFUSED (`other_family_active`) while WireGuard or Proxy is live (`login_refused`; native twin: ng_radius.exclusive_gate).
* WireGuard, Proxy: no login step exists. The idle backend is switched off on the router / panel while another family is live (`switched_off`, read by every sync; the lifecycle job applies a
  change within about a minute).
* Both got in during that delay: the one that started FIRST stays, the later one is cut, and only when the evidence proves both were in use at the same moment (a handshake or a panel read AFTER
  the other one started). An old handshake of a connection the customer has just left never cuts the new one.

Evidence and its limits: a RADIUS session with recent accounting; a WireGuard handshake younger than 180 s (WireGuard has no disconnect message); a panel's last-online within its 90 s window, read at
most 180 s ago. So somebody who leaves WireGuard / Proxy can be refused on Classic for up to about three minutes, unless the VIPServer app asked for a Classic profile just before (an announced switch)."""
import json
from collections import namedtuple
from datetime import timedelta

from sqlalchemy import select

from ng.domain import concurrency
from ng.models import ClientIntent, ClientSession, ClientSettings, ConcurrencySettings, PresenceEvent, RadiusNativeSetting, RadiusSession
from ng.timeutil import aware, utcnow

REFUSED = "other_family_active"
EVIDENCE_SECONDS, SWITCH_SECONDS = 180, 120
PANEL_WINDOW = timedelta(seconds=90)         # a panel "online" means: seen within this long before the read
SKEW = timedelta(seconds=15)
ORDER = ("classic_vpn", "wireguard", "proxy")          # who stays when two started at the same moment
Live = namedtuple("Live", "started proven")            # since when, and the last moment it was certainly in use


def enabled(db) -> bool:
    row = db.get(ConcurrencySettings, "default")
    return bool(row.exclusive_family) if row is not None and row.exclusive_family is not None else True


def _classic(db, customer_id, now):
    """The open Classic VPN sessions whose accounting is recent: three Interim periods, at least three minutes."""
    raw = db.scalar(select(RadiusNativeSetting.value).where(RadiusNativeSetting.key == "interim_seconds"))
    fresh = now - timedelta(seconds=max(180, 3 * int(raw))) if raw and str(raw).isdigit() else now - timedelta(seconds=180)
    rows = [(aware(a or b), aware(b)) for a, b in db.execute(select(RadiusSession.started_at, RadiusSession.last_event_at).where(
        RadiusSession.customer_id == customer_id, RadiusSession.state == "open", RadiusSession.last_event_at.is_not(None))).all()]
    return [row for row in rows if row[1] >= fresh]


def live(db, customer_id, now=None) -> dict:
    now = now or utcnow()
    out = {}
    if classic := _classic(db, customer_id, now):
        out["classic_vpn"] = Live(min(a for a, _ in classic), max(b for _, b in classic))
    since = {family: aware(at) for family, at in db.execute(select(PresenceEvent.family, PresenceEvent.started_at).where(
        PresenceEvent.customer_id == customer_id, PresenceEvent.ended_at.is_(None))).all()}
    if seen := concurrency.wireguard_evidence(db, customer_id, now, EVIDENCE_SECONDS):
        moment = max(item.since for item in seen)
        out["wireguard"] = Live(min(since.get("wireguard", moment), moment), moment)
    if seen := concurrency.proxy_evidence(db, customer_id, now, EVIDENCE_SECONDS):
        moment = max(item.since for item in seen) - PANEL_WINDOW
        out["proxy"] = Live(min(since.get("proxy", moment), moment), moment)
    return out


def live_families(db, customer_id, now=None) -> set[str]:
    return set(live(db, customer_id, now))


def off_families(db, customer_id, now=None) -> set[str]:
    """The families that must not be usable now: every idle one while another is live, and the later one of two that are proven to overlap."""
    if customer_id is None or not enabled(db):
        return set()
    seen = live(db, customer_id, now)
    if not seen:
        return set()
    out = set(ORDER) - set(seen)
    first = min(seen, key=lambda f: (seen[f].started, ORDER.index(f)))
    out |= {f for f in seen if f != first and seen[first].proven > seen[f].started + SKEW}
    return out


def switched_off(db, customer_id, family, now=None) -> bool:
    return family in off_families(db, customer_id, now)


def login_refused(db, customer_id, now=None) -> bool:
    """May a Classic VPN login NOT start? Never while Classic is already the live family (then the session cap decides), never right after the customer's own app announced a switch to Classic."""
    now = now or utcnow()
    if not enabled(db) or _classic(db, customer_id, now):
        return False
    row = db.get(ClientSettings, "default")
    classic = [item.get("id") for item in json.loads(row.services_json or "[]") if item.get("id") and concurrency.family(item.get("protocol")) == "classic"] if row is not None else []
    if classic and db.scalar(select(ClientIntent.id).join(ClientSession, ClientIntent.session_id == ClientSession.id).where(
            ClientSession.customer_id == customer_id, ClientIntent.service_id.in_(classic), ClientIntent.used_at >= now - timedelta(seconds=SWITCH_SECONDS)).limit(1)) is not None:
        return False
    return bool(concurrency.wireguard_evidence(db, customer_id, now, EVIDENCE_SECONDS) or concurrency.proxy_evidence(db, customer_id, now, EVIDENCE_SECONDS))
