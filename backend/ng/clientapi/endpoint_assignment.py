"""Two published L2TP and two published SSTP server addresses for each customer: chosen from the Owner's own list, at random, and then KEPT.

* The pool is the Owner's published list (`client_settings.services_json`, the same list the Android app uses): enabled servers only. A disabled or removed server is never given.
* The pick is cryptographically random (`secrets.SystemRandom`), weighted by the server's optional weight (1..100), two DISTINCT servers per protocol, and prefers servers that
  the last health check did not mark `down` (a down server is used only to fill a slot nothing else can).
* The pick is stored (`customer_endpoints`), so a refresh, the exports and the admin popup show the same two hosts. A stored host is replaced only when it left the published list
  (removed or disabled), and only that slot; a server that merely turned `down` keeps its customers until the Owner explicitly moves them (`release`).
* With fewer than two eligible servers the customer gets what exists and the shortage is reported, never an invented host.

Display data only: nothing here touches a router, creates a RADIUS user or changes routing.
"""
import json
import secrets
import socket

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError

from ng.clientapi.app_servers import SERVER_LISTS, enabled_servers, is_internal_address
from ng.models import ClientSettings, CustomerEndpoint
from ng.timeutil import utcnow

PROTOCOLS = ("l2tp", "sstp")
SLOTS = 2
_RANDOM = secrets.SystemRandom()


def published(db) -> dict[str, list[dict]]:
    """{protocol: enabled published servers} for the protocols that have a list and are switched on."""
    row = db.get(ClientSettings, "default")
    out: dict[str, list[dict]] = {}
    for item in json.loads(row.services_json or "[]") if row is not None else []:
        if item.get("protocol") in SERVER_LISTS and item.get("enabled", True):
            out[item["protocol"]] = enabled_servers(item)
    return out


def _pick(pool: list[dict], count: int, taken: set[str]) -> list[dict]:
    """`count` servers from `pool` without repeats and without those in `taken`, each draw weighted by the server's weight."""
    pool = [s for s in pool if s["hostname"] not in taken]
    chosen: list[dict] = []
    while pool and len(chosen) < count:
        weights = [max(1, int(s.get("weight", 1))) for s in pool]
        point = _RANDOM.randrange(sum(weights))
        for index, weight in enumerate(weights):
            if point < weight:
                chosen.append(pool.pop(index))
                break
            point -= weight
    return chosen


def _healthy(server: dict) -> bool:
    return (server.get("health") or {}).get("state") != "down"


def assign(db, customer_id: str, protocols) -> dict[str, dict]:
    """The customer's addresses for each of `protocols` that has a published list: stored rows kept while valid, missing or invalid slots filled. The caller commits.
    Returns {protocol: {"servers": [{"host", "label"}], "shortage": n, "published": n}}."""
    lists = published(db)
    out: dict[str, dict] = {}
    for protocol in PROTOCOLS:
        if protocol not in protocols:
            continue
        servers = lists.get(protocol, [])
        by_host = {s["hostname"]: s for s in servers}
        rows = {r.slot: r for r in db.scalars(select(CustomerEndpoint).where(CustomerEndpoint.customer_id == customer_id, CustomerEndpoint.protocol == protocol)).all()}
        keep = {slot: r for slot, r in rows.items() if r.hostname in by_host and slot in range(1, SLOTS + 1)}
        for slot, row in rows.items():
            if slot not in keep:
                db.delete(row)                                                     # its host left the published list: only this slot is replaced
        need = [slot for slot in range(1, SLOTS + 1) if slot not in keep]
        taken = {r.hostname for r in keep.values()}
        if need and len(taken) < len(by_host):
            good = [s for s in servers if _healthy(s)]
            picks = _pick(good, len(need), taken)
            if len(picks) < len(need):
                picks += _pick([s for s in servers if not _healthy(s)], len(need) - len(picks), taken | {p["hostname"] for p in picks})
            made = []
            for slot, server in zip(need, picks):
                row = CustomerEndpoint(customer_id=customer_id, protocol=protocol, slot=slot, hostname=server["hostname"], assigned_at=utcnow())
                db.add(row)
                made.append((slot, row))
            try:
                with db.begin_nested():
                    db.flush()
            except IntegrityError:                                                 # another request filled the same slot first: use what it stored
                for _slot, row in made:
                    db.expunge(row)
                rows = {r.slot: r for r in db.scalars(select(CustomerEndpoint).where(CustomerEndpoint.customer_id == customer_id, CustomerEndpoint.protocol == protocol)).all()}
                keep = {slot: r for slot, r in rows.items() if r.hostname in by_host}
            else:
                keep.update(dict(made))
        else:
            db.flush()
        hosts = [keep[slot].hostname for slot in sorted(keep)]
        out[protocol] = {"servers": [{"host": h, "label": by_host[h].get("label", "")} for h in hosts], "shortage": SLOTS - len(hosts), "published": len(servers)}
    return out


def assigned(db, customer_id: str, protocol: str) -> list[str]:
    """What is stored for a customer (read only; used by tests and reports)."""
    return [r.hostname for r in db.scalars(select(CustomerEndpoint).where(CustomerEndpoint.customer_id == customer_id, CustomerEndpoint.protocol == protocol)
                                           .order_by(CustomerEndpoint.slot)).all()]


def release(db, protocol: str, hostname: str) -> int:
    """The Owner moves every customer off one server (it is unreachable): their slot is emptied and refilled from the healthy rest the next time the customer's page, export or popup
    is built. Returns how many customers were released. The caller commits."""
    result = db.execute(delete(CustomerEndpoint).where(CustomerEndpoint.protocol == protocol, CustomerEndpoint.hostname == hostname.lower()))
    return int(result.rowcount or 0)


# ---- the Owner's reachability check of the published servers (honest about what it can and cannot prove)

def probe(protocol: str, hostname: str, timeout: float = 4.0) -> dict:
    """up | down | unknown with a detail code. SSTP is a TCP service (443): a connection proves it. L2TP is UDP/IPsec: no connection can prove it, so a name that resolves to a
    public address is only `unknown` with `dns_ok_udp_not_verifiable`. A name that resolves to a private address is never contacted."""
    now = utcnow().isoformat()
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except OSError:
        return {"state": "down", "detail": "dns_failed", "checked_at": now}
    addresses = sorted({info[4][0] for info in infos})
    if not addresses or any(is_internal_address(a) for a in addresses):
        return {"state": "down", "detail": "resolves_to_private_address", "checked_at": now}
    if protocol != "sstp":
        return {"state": "unknown", "detail": "dns_ok_udp_not_verifiable", "checked_at": now}
    for address in addresses[:3]:
        try:
            with socket.create_connection((address, 443), timeout=timeout):
                return {"state": "up", "detail": "tcp_443_open", "checked_at": now}
        except OSError:
            continue
    return {"state": "down", "detail": "tcp_443_unreachable", "checked_at": now}


class PublishedServers:
    """The Owner's actions on the published L2TP / SSTP lists beyond editing them: check them and move customers off a dead one."""

    probe = staticmethod(probe)

    def __init__(self, sessions, directory, gate):
        self.sessions, self.directory, self.gate = sessions, directory, gate

    def check(self, actor, protocols=None) -> dict:
        """Probe every published L2TP / SSTP / IKEv2 server and remember the answer on the server's own entry. The service-list revision is NOT bumped: a health check is not a
        change customers must re-sync. (An entry that predates lists keeps its answer on the entry itself; `normalize_item` hands it to the one server it stands for.)"""
        self.gate(actor, "clientapp.servers")
        results = []
        with self.sessions() as db:
            row = db.get(ClientSettings, "default")
            items = json.loads(row.services_json or "[]")
            for item in items:
                if item.get("protocol") not in SERVER_LISTS or (protocols and item["protocol"] not in protocols):
                    continue
                for target in (item["servers"] if "servers" in item else [item]):
                    if not target.get("hostname"):
                        continue
                    target["health"] = self.probe(item["protocol"], target["hostname"])
                    results.append({"protocol": item["protocol"], "hostname": target["hostname"], **target["health"]})
            row.services_json = json.dumps(items)
            self.directory._audit(db, actor.id, "clientapp.servers.check", "client_app", "default", {"checked": len(results), "down": sum(1 for r in results if r["state"] == "down")})
            db.commit()
        return {"results": results}

    def release(self, actor, protocol: str, hostname: str) -> dict:
        self.gate(actor, "clientapp.servers")
        if protocol not in PROTOCOLS or not isinstance(hostname, str) or not hostname:
            raise ValueError("client_service_invalid")
        with self.sessions() as db:
            moved = release(db, protocol, hostname)
            self.directory._audit(db, actor.id, "clientapp.servers.release", "client_app", "default", {"protocol": protocol, "hostname": hostname.lower(), "customers": moved})
            db.commit()
        return {"protocol": protocol, "hostname": hostname.lower(), "released": moved}
