"""Global Multi-Login: one shared allowance of simultaneous VPN connections per customer, across every protocol (the Owner's rule, 2026-11-18, final directive).

The allowance is the customer's EFFECTIVE Multi-Login: the customer's explicit override when there is one, otherwise the group's value (then tightened by the ISP ceilings): the same number
the RADIUS session engine has always enforced for Classic VPN (`ng.domain.policy.session_cap`). It is NOT calculated per protocol: a Multi-Login of 2 allows one L2TP and one WireGuard
connection, and refuses a third of any kind. It has nothing to do with which phone the app is installed on.

What each source can really tell us (docs/client/MULTI-LOGIN.md has the full per-protocol assessment):
* RADIUS sessions (L2TP, SSTP, OpenVPN, IKEv2 through a MikroTik NAS): AUTHORITATIVE. AccountingPlus answers the Access-Request itself, so the extra connection can really be refused
  before it exists, atomically (the customer row is locked while the seats are counted).
* WireGuard: a router handshake is observed evidence of one peer identity. RouterOS does not ask AccountingPlus when authenticating the key. An explicitly scoped controller can
  disable excess peers after a poll. Two devices sharing one key still look like one roaming peer.
* Panel protocols: Sanaei's lastOnline supplies observed presence for one client identity. The scoped controller can disable that client after a poll.
* The app's own admissions: when the customer's app asks to connect and receives a profile, that is a connection about to appear. It counts only until the connection it produced becomes
  visible in its own source (a RADIUS seat, a live WireGuard peer, an online panel account): it is never counted twice.

The policy is OFF by default. Monitor records decisions without refusing anyone. In enforce mode, RADIUS and app admissions can be refused immediately. The selected-scope controller
can revoke excess RouterOS and Sanaei identities after observation. A live RADIUS lease wins a race against a remote identity because this controller cannot disconnect a Classic session.
Evidence ages out rather than keeping a seat open indefinitely.
"""
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy import select

from ng.models import (AuditEvent, ClientIntent, ClientSession, ClientSettings, ConcurrencyScope, ConcurrencySettings, Customer, OpsJob, RasAssignment, RadiusSession, WgPeer, WgPlacement)
from ng.ops.scope import read_scope
from ng.sessions.types import HOLDING_STATES
from ng.timeutil import aware, utcnow

MODES = ("off", "monitor", "enforce")
SCOPES = ("selected", "all")
CONFIRM_ALL = "ENFORCE_FOR_ALL_CUSTOMERS"        # the phrase the Owner's request must carry to apply the policy to every customer
LIVE_HANDSHAKE_SECONDS = 180                      # a WireGuard peer that shook hands this recently is in use (the same definition as the Online Users list)
DEFAULTS = {"mode": "off", "scope": "selected", "stale_seconds": 600, "evidence_seconds": 180, "hold_seconds": 120}
LIMITS = {"stale_seconds": (120, 86400), "evidence_seconds": (60, 3600), "hold_seconds": (30, 600)}
FAMILY = {"l2tp": "classic", "sstp": "classic", "openvpn": "classic", "ikev2": "classic", "classic": "classic", "wireguard": "wireguard",
          "vless": "proxy", "vmess": "proxy", "trojan": "proxy", "shadowsocks": "proxy"}
UNLIMITED = -1
LIMIT_REACHED = "SIMULTANEOUS_LIMIT_REACHED"       # the account's simultaneous-connection allowance is used up (the one reason the app is given)


def family(protocol: str | None) -> str:
    return FAMILY.get((protocol or "").lower(), "classic")


@dataclass(frozen=True)
class Settings:
    mode: str = "off"
    scope: str = "selected"
    stale_seconds: int = 600
    evidence_seconds: int = 180
    hold_seconds: int = 120
    peer_control: str = "off"        # "on": idle WireGuard peers / panel clients of a customer whose allowance is full are switched off by the normal sync


@dataclass(frozen=True)
class Blocker:
    """One connection that uses part of the customer's allowance."""
    kind: str                       # radius | wireguard | proxy | app_admission
    protocol: str
    state: str
    age_seconds: int | None
    since: datetime | None = None    # when it began / was last seen alive, when the source says so (used to match an admission with the connection it produced)
    ref: str = ""                    # the WireGuard peer / panel assignment this is, so capacity control can tell a live peer from an idle one (never sent to a client)

    def public(self) -> dict:
        return {"kind": self.kind, "protocol": self.protocol, "state": self.state, "age_seconds": self.age_seconds}


@dataclass
class Verdict:
    mode: str = "off"
    applies: bool = False
    blockers: list = field(default_factory=list)      # the connections counted against the allowance
    cap: int = 1                                       # the customer's effective Multi-Login (-1 = unlimited)

    @property
    def active(self) -> int:
        return len(self.blockers)

    @property
    def would_block(self) -> bool:
        return self.applies and self.cap != UNLIMITED and self.active >= self.cap

    @property
    def enforced(self) -> bool:
        return self.mode == "enforce" and self.would_block

    @property
    def reason(self) -> str | None:
        return LIMIT_REACHED if self.would_block else None


# ---- settings

def load(db) -> Settings:
    row = db.get(ConcurrencySettings, "default")
    if row is None:
        return Settings()
    return Settings(row.mode if row.mode in MODES else "off", row.scope if row.scope in SCOPES else "selected",
                    int(row.stale_seconds or DEFAULTS["stale_seconds"]), int(row.evidence_seconds or DEFAULTS["evidence_seconds"]), int(row.hold_seconds or DEFAULTS["hold_seconds"]),
                    "on" if getattr(row, "peer_control", "off") == "on" else "off")


def applies_to(db, settings: Settings, customer_id: str) -> bool:
    if settings.mode == "off":
        return False
    if settings.scope == "all":
        return True
    return db.get(ConcurrencyScope, customer_id) is not None


# ---- evidence (each source separately, so the report can show them)

SKEW = timedelta(seconds=5)           # clock difference tolerated when matching an admission with the connection it produced


def _age(now: datetime, then) -> int | None:
    then = aware(then)
    return None if then is None else max(0, int((now - then).total_seconds()))


def radius_evidence(db, customer_id: str, now: datetime, stale_seconds: int, calling_station: str = "") -> list[Blocker]:
    """Sessions AccountingPlus itself holds a seat for. A session that has been silent for longer than the stale window stops counting here (it keeps its own RADIUS seat: the session
    engine never treats a missing Stop as a disconnection, and this policy does not weaken that)."""
    out = []
    rows = db.scalars(select(RadiusSession).where(RadiusSession.customer_id == customer_id, RadiusSession.state.in_(tuple(HOLDING_STATES)))
                      .order_by(RadiusSession.id)).all()      # a fixed order: the native path (ng_radius.concurrency_gate) lists them the same way
    for row in rows:
        reference = row.last_event_at or row.started_at or getattr(row, "leased_at", None)
        age = _age(now, reference)
        if age is not None and age > stale_seconds:
            continue
        if row.state == "uncertain" and calling_station and row.calling_station_id == calling_station:
            continue                                       # the same station reconnecting: the session engine replaces that seat itself
        out.append(Blocker("radius", row.access_protocol or "classic", row.state, age, aware(row.started_at or getattr(row, "leased_at", None))))
    return out


def wireguard_evidence(db, customer_id: str, now: datetime, evidence_seconds: int) -> list[Blocker]:
    """A peer whose last handshake, corrected for the time since the router was read, is recent. Evidence read longer ago than the window is not used. ONE peer is ONE connection:
    two devices sharing a peer's key cannot be told apart (a peer roams between endpoints)."""
    seen = {}
    rows = db.execute(select(WgPlacement, WgPeer).join(WgPeer, WgPlacement.peer_id == WgPeer.id).where(
        WgPeer.customer_id == customer_id, WgPeer.enabled == 1, WgPlacement.handshake_seconds.is_not(None)).order_by(WgPlacement.id)).all()
    for placement, peer in rows:
        if placement.actual_state in {"disabled", "missing", "duplicate"}:
            continue
        read_age = _age(now, placement.observed_at)
        if read_age is None or read_age > evidence_seconds:
            continue
        handshake_age = int(placement.handshake_seconds) + read_age
        if handshake_age <= LIVE_HANDSHAKE_SECONDS and (peer.id not in seen or handshake_age < seen[peer.id].age_seconds):
            seen[peer.id] = Blocker("wireguard", "wireguard", "handshake", handshake_age,
                                    now - timedelta(seconds=handshake_age), peer.id)
    return list(seen.values())


def client_key(row, username: str) -> str:
    """The identity of a panel client. In this panel ONE client per customer (its email) is attached to every protocol inbound, so VLESS, VMess, Trojan and Shadowsocks share ONE
    online flag, ONE `lastOnline` and ONE traffic counter: they are the same client, not four."""
    return f"{row.endpoint_id}:{row.remote_email or username}"


def proxy_evidence(db, customer_id: str, now: datetime, evidence_seconds: int) -> list[Blocker]:
    """One place per panel CLIENT that is online. The panel cannot tell which protocol, or how many devices, are using a client: any number of connections through the same client is one place."""
    username = db.scalar(select(Customer.username).where(Customer.id == customer_id)) or ""
    seen = {}
    rows = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == customer_id, RasAssignment.online_state == "online", RasAssignment.sync_state != "removed").order_by(RasAssignment.id)).all()
    for row in rows:
        read_age = _age(now, row.last_readback)
        if read_age is None or read_age > evidence_seconds:
            continue
        key = client_key(row, username)
        if key not in seen or read_age < seen[key].age_seconds:
            seen[key] = Blocker("proxy", "proxy", "online", read_age, aware(row.last_readback), key)
    return list(seen.values())


def admission_evidence(db, customer_id: str, now: datetime, hold_seconds: int, replacing_intent_id: str | None,
                       protocols_by_service: dict, families: set | None = None) -> list[Blocker]:
    """Recent profile reservations, with repeat handouts of the same service on one sign-in collapsed."""
    out = {}
    horizon = now - timedelta(seconds=hold_seconds)
    rows = db.execute(select(ClientIntent, ClientSession).join(ClientSession, ClientIntent.session_id == ClientSession.id).where(
        ClientSession.customer_id == customer_id, ClientIntent.used_at >= horizon)
        .order_by(ClientIntent.used_at.desc(), ClientIntent.id.desc())).all()
    for intent, session in rows:
        used = aware(intent.used_at)
        key = session.id, intent.service_id
        if used is None or used < horizon or key in out:
            continue
        protocol = protocols_by_service.get(intent.service_id, "")
        if families is not None and family(protocol) not in families:
            continue
        out[key] = (intent.id, Blocker("app_admission", protocol or "unknown", "profile_issued", _age(now, used), used))
    return [item for intent_id, item in out.values() if intent_id != replacing_intent_id]


def unmatched_admissions(pending: list, observed: list) -> list:
    """The admissions whose connection has not become visible yet. One observed connection of the same family that appeared after an admission accounts for it, and is used once:
    this is what keeps a single connection from being counted twice (once as the profile the app was given, once as the session it produced)."""
    free = sorted((item for item in observed if item.since is not None), key=lambda item: item.since)
    out = []
    for admission in sorted(pending, key=lambda item: item.since or datetime.min):
        match = next((item for item in free if admission.since is not None and item.since >= admission.since - SKEW), None)
        if match is None:
            out.append(admission)
        else:
            free.remove(match)
    return out


def service_protocols(db, customer_id: str) -> dict:
    """{service id: protocol} for everything the app can hand this customer, built the way the app builds its own list (`ng.clientapi.service._snapshot`): the Owner's Classic services by their
    configured id, a panel client as `px-<assignment id>`, a WireGuard peer as `wg-<peer id>`. Without it an admission cannot be recognised as the same connection a router or a panel
    later reports, and one connection would count twice until the admission's hold ran out."""
    out: dict = {}
    row = db.get(ClientSettings, "default")
    for item in json.loads(row.services_json or "[]") if row is not None else []:
        if item.get("id") and item.get("protocol"):
            out[item["id"]] = item["protocol"]
    for item in db.scalars(select(RasAssignment).where(RasAssignment.customer_id == customer_id)).all():
        out["px-" + item.id] = item.protocol
    for peer in db.scalars(select(WgPeer).where(WgPeer.customer_id == customer_id)).all():
        out["wg-" + peer.id] = "wireguard"
    return out


def occupancy(db, customer_id: str, now: datetime, settings: Settings, *, channel: str, calling_station: str = "", own_client_session_id: str | None = None,
              protocols_by_service: dict | None = None) -> list[Blocker]:
    """Every connection that currently uses the customer's allowance, each counted once, across all families."""
    mapping = {**service_protocols(db, customer_id), **(protocols_by_service or {})}          # a caller that knows better (the app, with its own list) wins
    radius = radius_evidence(db, customer_id, now, settings.stale_seconds, calling_station if channel == "radius" else "")
    wireguard = wireguard_evidence(db, customer_id, now, settings.evidence_seconds)
    proxy = proxy_evidence(db, customer_id, now, settings.evidence_seconds)
    replacing = _latest_profile(db, customer_id, own_client_session_id) if channel == "app" and own_client_session_id else None
    if replacing is not None:
        wireguard, proxy = _exclude_replaced_credential(db, customer_id, replacing, wireguard, proxy)
    pending = admission_evidence(db, customer_id, now, settings.hold_seconds, replacing.id if replacing else None,
                                 mapping, families={"wireguard", "proxy"} if channel == "radius" else None)
    observed = {"classic": radius, "wireguard": wireguard, "proxy": proxy}
    waiting = []
    for name, seen in observed.items():
        waiting += unmatched_admissions([item for item in pending if family(item.protocol) == name], seen)
    return radius + wireguard + proxy + waiting


# ---- the decision

def evaluate(db, customer_id: str, now: datetime | None = None, *, channel: str, cap: int, protocol: str = "", calling_station: str = "",
             own_client_session_id: str | None = None, protocols_by_service: dict | None = None, settings: Settings | None = None) -> Verdict:
    """`channel` is `radius` (an Access-Request) or `app` (the app asked to connect); `cap` is the customer's effective Multi-Login (-1 = unlimited). Never raises for a missing
    source: it returns what it could see."""
    now = now or utcnow()
    settings = settings or load(db)
    if not applies_to(db, settings, customer_id):
        return Verdict(settings.mode, False, [], cap)
    return Verdict(settings.mode, True, occupancy(db, customer_id, now, settings, channel=channel, calling_station=calling_station,
                                                  own_client_session_id=own_client_session_id, protocols_by_service=protocols_by_service), cap)


def _latest_profile(db, customer_id: str, session_id: str) -> ClientIntent | None:
    return db.scalar(select(ClientIntent).join(ClientSession, ClientIntent.session_id == ClientSession.id).where(
        ClientSession.customer_id == customer_id, ClientIntent.session_id == session_id, ClientIntent.used_at.is_not(None))
        .order_by(ClientIntent.used_at.desc(), ClientIntent.id.desc()).limit(1))


def _exclude_replaced_credential(db, customer_id: str, intent: ClientIntent, wireguard: list, proxy: list) -> tuple[list, list]:
    """Allow one credential to be replaced. A sign-in never owns a whole provider family."""
    service_id = intent.service_id
    if service_id.startswith("wg-"):
        wireguard = [item for item in wireguard if item.ref != service_id.removeprefix("wg-")]
    elif service_id.startswith("px-"):
        assignment = db.get(RasAssignment, service_id.removeprefix("px-"))
        if assignment is not None and assignment.customer_id == customer_id:
            customer = db.get(Customer, customer_id)
            key = client_key(assignment, customer.username if customer else "")
            proxy = [item for item in proxy if item.ref != key]
    return wireguard, proxy


def record(db, customer_id: str, verdict: Verdict, *, channel: str, protocol: str = "") -> None:
    """Write what the policy decided when it WOULD refuse (monitor) or DID refuse (enforce). Sanitized: ids, kinds, protocol names, ages and the two numbers only; no address, name or secret."""
    if not verdict.would_block:
        return
    action = "concurrency.denied" if verdict.enforced else "concurrency.would_deny"
    db.add(AuditEvent(id=_uuid(), actor_id=None, action=action, target_type="customer", target_id=customer_id, created_at=utcnow(),
                      detail=json.dumps({"channel": channel, "protocol": protocol or "", "mode": verdict.mode, "reason": verdict.reason, "active": verdict.active, "maximum": verdict.cap,
                                         "blockers": [item.public() for item in verdict.blockers][:12]}, sort_keys=True)))


def _uuid() -> str:
    import uuid
    return str(uuid.uuid4())


# ---- admission control for the families the network cannot refuse (WireGuard, panel protocols)

def _execution_target(db, scope, customer_id: str, kind: str, ref: str) -> bool:
    if customer_id not in scope.get("customer_ids", []):
        return False
    if kind == "wireguard":
        peer = db.get(WgPeer, ref)
        return bool(peer and peer.customer_id == customer_id and peer.scoped_router_id
                    and scope.get("peer_ids") == [ref] and scope.get("router_ids") == [peer.scoped_router_id])
    if kind == "proxy":
        return ref.partition(":")[0] in scope.get("panel_ids", [])
    return False


def capacity_denies(db, customer_id: str, cap: int, now: datetime, kind: str, ref: str,
                    *, preview_scope: dict | None = None) -> bool:
    """Rank observed identities for the selected controller. RADIUS reservations win races because this job cannot disconnect them.
    When two remote identities arrive before a poll, prefer WireGuard, then Proxy. An idle identity is held off while the allowance is full.
    """
    settings = load(db)
    if settings.mode != "enforce" or settings.peer_control != "on" or cap == UNLIMITED or not applies_to(db, settings, customer_id):
        return False
    job = db.get(OpsJob, "concurrency_control")
    scope = preview_scope
    if scope is None and job is not None and job.enabled:
        scope = read_scope(job)
    if scope is None:
        if kind != "proxy":                                   # preserve the legacy Proxy-only sync when the scheduled controller is off
            return False
        used = occupancy(db, customer_id, now, settings, channel="status")
        return len(used) >= cap and not any((item.kind, item.ref) == (kind, ref) for item in used)
    if settings.scope != "selected" or not _execution_target(db, scope, customer_id, kind, ref):
        return False
    used = occupancy(db, customer_id, now, settings, channel="status")
    if len(used) < cap:
        return False
    if "router_ids" not in scope:
        return kind == "proxy" and not any((item.kind, item.ref) == (kind, ref) for item in used)
    priority = {"radius": 0, "app_admission": 1, "wireguard": 2, "proxy": 3}
    admitted = sorted(used, key=lambda item: (priority[item.kind], item.ref))[:cap]
    return not any((item.kind, item.ref) == (kind, ref) for item in admitted)


def families(settings: Settings, scoped: bool = False) -> list[dict]:
    """What is genuinely enforced per family under the CURRENT settings, in the words the Owner's panel shows. Never `enforced` for a family that is only observed."""
    enforcing = settings.mode == "enforce"
    controlled = enforcing and settings.peer_control == "on"
    scoped = scoped and controlled and settings.scope == "selected"
    return [
        {"id": "classic", "protocols": ["l2tp", "sstp", "openvpn", "ikev2"], "detection": "radius_accounting",
         "method": "radius_reject", "enforced": enforcing, "verified": "lab_real_tunnels_same_family_only"},
        {"id": "wireguard", "protocols": ["wireguard"], "detection": "router_handshake",
         "method": "scoped_reconcile" if scoped else "none", "enforced": scoped, "excluded": not scoped,
         "verified": "scoped_observation" if scoped else "not_enforced"},
        {"id": "proxy", "protocols": ["vless", "vmess", "trojan", "shadowsocks"], "detection": "panel_online",
         "method": "scoped_reconcile" if scoped else "peer_control" if controlled else "none", "enforced": controlled,
         "verified": "scoped_observation" if scoped else "simulated_only"},
    ]


# ---- how far the numbers can be trusted

def coverage(db, customer_id: str, now: datetime, settings: Settings) -> dict:
    """Per family: how the connection count of THIS customer is known. `authoritative` = AccountingPlus itself holds the seats (RADIUS); `fresh` = a router/panel reading inside the evidence
    window; `stale` = such a reading exists but is too old to count (the live number is NOT known); `none` = the customer has nothing of that kind."""
    out = {"classic": "authoritative"}
    peers = db.execute(select(WgPlacement).join(WgPeer, WgPlacement.peer_id == WgPeer.id).where(WgPeer.customer_id == customer_id, WgPeer.enabled == 1)).scalars().all()
    if not peers:
        out["wireguard"] = "none"
    else:
        out["wireguard"] = "fresh" if all((_age(now, row.observed_at) is not None and _age(now, row.observed_at) <= settings.evidence_seconds) for row in peers) else "stale"
    rows = db.scalars(select(RasAssignment).where(RasAssignment.customer_id == customer_id, RasAssignment.sync_state != "removed", RasAssignment.enabled == 1)).all()
    if not rows:
        out["proxy"] = "none"
    else:
        out["proxy"] = "fresh" if all((_age(now, row.last_readback) is not None and _age(now, row.last_readback) <= settings.evidence_seconds) for row in rows) else "stale"
    return out


# ---- the Owner's side

def current(db, customer_id: str, cap: int, now: datetime | None = None, protocols_by_service: dict | None = None) -> dict:
    """What the policy sees for ONE customer right now, whatever the mode: for the customer page, the app and tests. `complete` is true only when every family's count is known
    (nothing of that kind, or a reading inside the evidence window); a number from an incomplete count must not be presented as real-time."""
    now = now or utcnow()
    settings = load(db)
    active = occupancy(db, customer_id, now, settings, channel="status", protocols_by_service=protocols_by_service)
    seen = coverage(db, customer_id, now, settings)
    return {"mode": settings.mode, "scope": settings.scope, "in_scope": applies_to(db, settings, customer_id), "active": [item.public() for item in active],
            "count": len(active), "maximum": cap, "coverage": seen, "complete": "stale" not in seen.values(), "peer_control": settings.peer_control}


def report(db, limit: int = 50) -> dict:
    rows = db.scalars(select(AuditEvent).where(AuditEvent.action.in_(("concurrency.would_deny", "concurrency.denied"))).order_by(AuditEvent.created_at.desc()).limit(limit)).all()
    events = []
    counts = {"concurrency.would_deny": 0, "concurrency.denied": 0}
    for row in rows:
        try:
            detail = json.loads(row.detail or "{}")
        except json.JSONDecodeError:
            detail = {}
        counts[row.action] += 1
        events.append({"at": aware(row.created_at).isoformat(), "action": row.action, "customer_id": row.target_id, "channel": detail.get("channel"),
                       "protocol": detail.get("protocol"), "reason": detail.get("reason"), "active": detail.get("active"), "maximum": detail.get("maximum"),
                       "blockers": detail.get("blockers", [])})
    return {"counts": counts, "events": events}
