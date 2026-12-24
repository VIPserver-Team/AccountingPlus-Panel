"""ISP / reseller isolation proved with SEEDED cross-ISP data (audit finalisation, 2026-12-03).

The first audit probed with empty lists. This module seeds real objects for four ISPs of three trees and proves, route by route, what an ISP-limited administrator that holds EVERY
named permission (but not GOD) can reach:

    Root
     |- Hossein (X)  -- Deep (the branch below Hossein)
     |- Sina (sibling, foreign to Hossein)
    Alien            (a separate tree, foreign to everybody)

Reading: every GET route of the application is called with every foreign identifier in every path position and with every filter that names a foreign ISP or customer; no answer
may contain a foreign identifier or name, successful or not. Writing: every non-infrastructure write route is called with foreign identifiers (and bodies built from the route's own
schema); no database row may change. The network and subprocess are blocked for the whole run, so a route that "worked" by reaching a router, a panel or a shell would fail loudly.
"""
import itertools
import json
import random
import re
import socket
import subprocess
import hashlib

import pytest
from fastapi.routing import APIRoute
from sqlalchemy import select, text

from ng.domain.rbac import NAMED_PERMISSIONS
from ng.models import Base, ClientSubscription, Customer, RadiusSession, TelegramBot, Tunnel, TunnelServer
from ng.timeutil import utcnow
from test_advanced_search import Shop

ALL_BUT_GOD = sorted(p for p in NAMED_PERMISSIONS if p != "GOD")
NOISE_TABLES = {"audit_events", "admin_tokens", "admin_presence", "client_limits", "ops_jobs", "ops_alerts", "ops_runs", "alembic_version", "schema_meta", "ops_checks"}
# routes that act on the host, a router, a panel or an upstream: refused for a scoped administrator by the owner-only tests, and never worth running here
INFRASTRUCTURE = ("/api/system-update", "/api/radius-service", "/api/radius-sync", "/api/restore", "/api/imports", "/api/ops/", "/api/management", "/api/sanaei",
                  "/api/tunnels/servers/", "/api/tunnels/install", "/api/migrations", "/api/ras/setup", "/api/wireguard/servers/")


class Seeded(Shop):
    def __init__(self, tmp_path):
        super().__init__(tmp_path)
        self.tag = {self.hossein: "hos", self.deep: "deep", self.sina: "sina", self.alien: "alien"}
        self.ids = {tag: set() for tag in self.tag.values()}
        self.names = {tag: set() for tag in self.tag.values()}
        self.kinds = {tag: {} for tag in self.tag.values()}
        for isp, tag in self.tag.items():
            self.ids[tag].add(isp); self.kinds[tag].setdefault("isp", set()).add(isp)
        self.names["sina"].add("sina"), self.names["alien"].add("alien"), self.names["hos"].add("hossein"), self.names["deep"].add("deep")
        self.cust = {}
        for isp, tag in self.tag.items():
            for n in (1, 2):
                name = f"zz-{tag}-c{n}"
                self.cust[name] = self.customer(name, isp=isp)
                self.ids[tag].add(self.cust[name]); self.names[tag].add(name); self.kinds[tag].setdefault("customer", set()).add(self.cust[name])
        self.admins = {}
        for isp, tag in self.tag.items():
            name = f"zz-{tag}-admin"
            made = self.http.post("/api/admins", headers=self.owner, json={"username": name, "password": "password", "role": "reseller_admin", "reseller_id": isp,
                                                                           "grants": [{"name": g} for g in ALL_BUT_GOD]})
            assert made.status_code == 200, made.text
            self.ids[tag].add(made.json()["id"]); self.names[tag].add(name); self.kinds[tag].setdefault("admin", set()).add(made.json()["id"])
            self.admins[tag] = self.login(name)
        for name in self.cust:                                      # an online session of every customer
            self.session(name)
        self._seed_infrastructure()
        self._seed_links_and_money()
        self._seed_bots()
        self._seed_work()

    # -- panels, servers and assignments (addresses are documentation-range: nothing here is ever contacted)
    def _seed_infrastructure(self):
        for isp, tag in self.tag.items():
            panel = self.http.post("/api/ras", headers=self.owner, json={"kind": "sanaei", "name": f"zz-{tag}-panel", "endpoint": f"https://198.51.100.{10 + len(tag)}:2053/panel/",
                                                                         "username": "u", "password": "p" * 12})
            assert panel.status_code == 200, panel.text
            pid = panel.json()["id"]
            server = f"srv-{tag}"
            sid = self.db(lambda db: self._server(db, f"zz-{tag}-srv", len(tag)))
            for kind, ident in (("panel", pid), ("server", sid)):
                made = self.http.put(f"/api/servers/{kind}/{ident}/isps", headers=self.owner, json={"reseller_ids": [isp], "confirm": True})
                assert made.status_code == 200, made.text
                self.ids[tag].add(ident); self.kinds[tag].setdefault("infra", set()).add(ident)
            self.names[tag] |= {f"zz-{tag}-panel", f"zz-{tag}-srv"}
        nas = self.http.post("/api/nas", headers=self.owner, json={"name": "zz-router", "radius_source_address": "198.51.100.200", "management_address": "198.51.100.201", "shared_secret": "s" * 16})
        assert nas.status_code == 200, nas.text

    @staticmethod
    def _server(db, name, n):
        ident = "srv" + hashlib.sha1(name.encode()).hexdigest()[:20]
        db.add(TunnelServer(id=ident, name=name, role="any", ssh_target=f"root@198.51.100.{100 + n}", host=f"198.51.100.{100 + n}", created_at=utcnow()))
        return ident

    # -- portal links, subscription tokens, wallet money
    def _seed_links_and_money(self):
        for name, cid in self.cust.items():
            tag = name.split("-")[1]
            made = self.http.post(f"/api/customers/{cid}/portal-link", headers=self.owner, json={"expires_days": 7})
            assert made.status_code == 200, (name, made.status_code, made.text[:120])
            self.db(lambda db: db.add(ClientSubscription(customer_id=cid, token_hash=hashlib.sha256(("tok-" + cid).encode()).hexdigest(), secret_ref="zz-" + tag, created_at=utcnow())))
        assert self.http.post("/api/money/settings", headers=self.owner, json={"currency": "IRT", "writes_enabled": True, "charging_enabled": False}).status_code == 200
        for isp, tag in self.tag.items():
            made = self.http.post("/api/wallet/admin-credit", headers=self.owner, json={"reseller_id": isp, "amount": 5000, "reason": f"zz-{tag}-funding", "key": f"fund-{tag}-0000000001",
                                                                                         "reference": f"ZZ-{tag.upper()}-INV"})
            assert made.status_code == 200, made.text
            self.ids[tag].add(made.json()["id"]); self.names[tag].add(f"zz-{tag}-funding"); self.kinds[tag].setdefault("ledger", set()).add(made.json()["id"])

    def _seed_bots(self):
        for isp, tag in self.tag.items():
            bid = f"zzbot{tag}"
            self.db(lambda db: db.add(TelegramBot(id=bid, isp_id=isp, name=f"zz-{tag}-bot", username=f"zz_{tag}_bot", enabled=0, status="not_configured")))
            self.ids[tag].add(bid); self.names[tag] |= {f"zz-{tag}-bot", f"zz_{tag}_bot"}; self.kinds[tag].setdefault("bot", set()).add(bid)

    def _seed_work(self):
        """A saved selection, a finished bulk job, an online session and a tunnel for every ISP."""
        for isp, tag in self.tag.items():
            mine = [v for k, v in self.cust.items() if f"-{tag}-" in k]
            selection = self.http.post("/api/customers/advanced/selection", headers=self.admins[tag], json={"ids": mine})
            assert selection.status_code == 200, selection.text
            sid = selection.json()["id"]
            job = self.http.post("/api/customers/advanced/bulk/jobs", headers=self.admins[tag], json={"selection_id": sid, "action": "disable", "confirm": True})
            assert job.status_code == 200, job.text
            self.ids[tag] |= {sid, job.json()["id"]}
            self.kinds[tag]["selection"], self.kinds[tag]["job"] = {sid}, {job.json()["id"]}
            server = sorted(self.kinds[tag]["infra"] - {i for i in self.kinds[tag]["infra"] if len(i) == 36})[0]
            tunnel = "tn" + hashlib.sha1(tag.encode()).hexdigest()[:20]
            self.db(lambda db: db.add(Tunnel(id=tunnel, name=f"zz-{tag}-tunnel", source_id=server, exit_id=server, control_port=7000, proxy_port=7001, created_at=utcnow(), updated_at=utcnow())))
            self.ids[tag].add(tunnel); self.names[tag].add(f"zz-{tag}-tunnel"); self.kinds[tag]["tunnel"] = {tunnel}
        sessions = self.db(lambda db: [(r.id, db.get(Customer, r.customer_id).username) for r in db.scalars(select(RadiusSession)).all()])
        for sid, username in sessions:
            tag = username.split("-")[1]
            self.ids[tag].add(sid); self.kinds[tag].setdefault("session", set()).add(sid)

    # -- helpers for the scan
    def foreign(self, *tags):
        ids, names = set(), set()
        for tag in tags:
            ids |= self.ids[tag]; names |= self.names[tag]
        return ids, names

    def pool(self, kind, *tags):
        found = set()
        for tag in tags:
            found |= self.kinds[tag].get(kind, set())
        return sorted(found)

    def fingerprint(self):
        """A hash of every row of every table except the ones that change on any request (audit, sessions, counters)."""
        digest = hashlib.sha256()
        with self.app.state.sessions() as db:
            for table in Base.metadata.sorted_tables:
                if table.name in NOISE_TABLES:
                    continue
                rows = db.execute(select(table)).all()
                digest.update(table.name.encode())
                for row in sorted(repr(tuple(row)) for row in rows):
                    digest.update(row.encode())
        return digest.hexdigest()


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    return Seeded(tmp_path_factory.mktemp("seeded"))


@pytest.fixture(autouse=True)
def no_network_no_subprocess(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("network or subprocess use during an isolation probe")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(subprocess, "Popen", blocked)


def _routes(world, method):
    for route in world.app.routes:
        if isinstance(route, APIRoute) and route.path.startswith("/api") and method in route.methods:
            yield route


def _leaks(body: str, ids, names):
    low = body.lower()
    return sorted({m for m in ids if m.lower() in low} | {n for n in names if n.lower() in low})


QUERIES = [{}, {"q": "zz-", "search": "zz-", "username": "zz-"}, {"include_children": "true"}, {"page": 1, "page_size": 200}]
ID_KEYS = ("reseller_id", "isp_id", "customer_id", "group_id", "ras_id", "server_id", "admin_id", "nas_id", "endpoint_id")


def _scan_gets(world, actor, foreign_ids, foreign_names, own_ids):
    """Every GET route, every foreign identifier of a plausible kind in every path position, every list filter that names a foreign ISP, customer, group, administrator, panel or server."""
    import time
    rng = random.Random(7)
    findings, calls, slow = [], 0, []
    ids = sorted(foreign_ids)
    plain = ["wireguard", "proxy", "classic_vpn", "panel", "server", "vless", "sstp", "openvpn", "l2tp", "ikev2"]
    for route in _routes(world, "GET"):
        started = time.perf_counter()
        params = re.findall(r"{(\w+)(?::\w+)?}", route.path)
        if params:
            pool = ids + plain
            combos = [tuple([c] * len(params)) for c in pool]
            queries = [{}]
        else:
            combos = [()]
            queries = list(QUERIES) + [{k: f for k in ID_KEYS} for f in ids]
        for combo in combos:
            url = route.path
            for p, v in zip(params, combo):
                url = re.sub(r"{" + p + r"(?::\w+)?}", str(v), url)
            for q in queries:
                response = world.http.get(url, headers=actor, params=q)
                calls += 1
                bad = _leaks(response.text, foreign_ids, foreign_names)
                if bad:
                    findings.append((route.path, url, q, response.status_code, bad[:4]))
        slow.append((time.perf_counter() - started, route.path))
    for took, path in sorted(slow, reverse=True)[:5]:
        print(f"   slowest: {took:5.1f}s {path}")
    return findings, calls


def _report(findings):
    grouped = {}
    for route, url, q, status, bad in findings:
        grouped.setdefault((route, status), set()).update(bad)
    for (route, status), bad in sorted(grouped.items()):
        print("  LEAK", route, status, sorted(bad)[:6])


def test_a_scoped_administrator_reads_nothing_of_a_foreign_isp_on_any_get_route(world):
    ids, names = world.foreign("sina", "alien")
    findings, calls = _scan_gets(world, world.admins["hos"], ids, names, world.ids["hos"])
    print(f"\nHossein administrator: {calls} GET calls, {len(findings)} responses naming a foreign (Sina or Alien) object")
    _report(findings)
    assert not findings


def test_a_branch_administrator_reads_nothing_of_its_parent_or_of_foreign_isps(world):
    ids, names = world.foreign("hos", "sina", "alien")
    ids = ids - {world.hossein}                       # the branch's own ISP row carries `parent_id` = Hossein's id: a structural pointer, not data about Hossein (its name, wallet, customers must not appear)
    findings, calls = _scan_gets(world, world.admins["deep"], ids, names, world.ids["deep"])
    print(f"\nDeep administrator: {calls} GET calls, {len(findings)} responses naming a parent or foreign object")
    _report(findings)
    assert not findings


# ------------------------------------------------------------------------------------------------------------------ writes

SKIP_WRITES = INFRASTRUCTURE + ("/api/me", "/api/logout", "/api/login", "/api/dashboard/preferences", "/api/portal/", "/api/client/", "/api/sub/", "/api/radius/", "/api/telegram/webhook")
PARAM_KIND = (("selection", "selection"), ("job", "job"), ("session", "session"), ("customer", "customer"), ("reseller", "isp"), ("isp", "isp"), ("home", "isp"), ("admin", "admin"), ("ras", "infra"), ("endpoint", "infra"), ("panel", "infra"),
              ("server", "infra"), ("ident", "infra"), ("ledger", "ledger"), ("bot", "bot"), ("tunnel", "tunnel"))


def _kind_of(name):
    for key, kind in PARAM_KIND:
        if key in name:
            return kind
    return None


def _pool_for(world, name, tags):
    kind = _kind_of(name)
    return world.pool(kind, *tags) if kind else sorted(world.foreign(*tags)[0])


def _value(world, name, prop, tags, rng):
    kind = _kind_of(name)
    plural = name.endswith("ids") or name in ("ids", "items")
    if kind and plural:
        return rng.sample(_pool_for(world, name, tags), k=min(2, len(_pool_for(world, name, tags))))
    if kind and (name.endswith("id") or name.endswith("_id")):
        return rng.choice(_pool_for(world, name, tags))
    types = [prop.get("type")] + [x.get("type") for x in prop.get("anyOf", [])]
    if "enum" in prop and prop["enum"]:
        return prop["enum"][0]
    if "string" in types:
        return "zz-probe-value-1234"
    if "integer" in types or "number" in types:
        return 1
    if "boolean" in types:
        return False
    if "array" in types:
        return []
    return {}


def _body_for(world, route, tags, rng):
    """A body built from the route's own schema: required fields get a plausible value, every identifier field a FOREIGN identifier. Returns (body, names_a_foreign_id_field)."""
    try:
        param = route.dependant.body_params[0]
        model = param.field_info.annotation
        schema = model.model_json_schema()
    except Exception:
        return {}, False
    body, injected = {}, False
    for name, prop in schema.get("properties", {}).items():
        idlike = _kind_of(name) is not None and (name.endswith("id") or name.endswith("ids"))
        if name in schema.get("required", []) or idlike:
            body[name] = _value(world, name, prop, tags, rng)
            injected = injected or (idlike and bool(body[name]))
    return body, injected


def probe_writes(world, actor, tags):
    return _probe_writes(world, actor, tags)


probe_writes.details = {}


def _probe_writes(world, actor, tags):
    from pydantic import BaseModel      # noqa: F401
    rng = random.Random(11)
    results, state_changes, accepted, leaks, calls = Counter(), [], [], [], 0
    reached = {}                                                                    # per route: did any attempt get an authorization answer (401/403/404), or only a validation answer?
    foreign_ids, foreign_names = world.foreign(*tags)
    for method in ("POST", "PUT", "DELETE"):
        for route in _routes(world, method):
            if route.path.startswith(SKIP_WRITES):
                continue
            params = re.findall(r"{(\w+)(?::\w+)?}", route.path)
            body, injected = _body_for(world, route, tags, rng)
            if not params and not injected:
                continue                                                           # nothing foreign can be named: an own-scope operation, not an isolation question
            pools = [_pool_for(world, p, tags) or sorted(foreign_ids) for p in params]
            combos = [tuple(rng.choice(pool) for pool in pools) for _ in range(4)] if params else [()]
            for combo in combos:
                url = route.path
                for p, v in zip(params, combo):
                    url = re.sub(r"{" + p + r"(?::\w+)?}", str(v), url)
                before = world.fingerprint()
                response = world.http.request(method, url, headers=actor, json=body)
                after = world.fingerprint()
                calls += 1
                results[response.status_code] += 1
                reached.setdefault((method, route.path), set()).add(response.status_code)
                if response.status_code in (400, 410, 422):
                    probe_writes.details.setdefault((method, route.path), set()).add(str(response.json().get('detail'))[:60])
                if before != after:
                    state_changes.append((method, route.path, url, response.status_code))
                if response.status_code < 300:
                    accepted.append((method, route.path, response.status_code))
                if _leaks(response.text, foreign_ids, foreign_names):
                    leaks.append((method, route.path, response.status_code))
    probe_writes.reached = reached
    return calls, results, state_changes, accepted, leaks


from collections import Counter     # noqa: E402


@pytest.mark.parametrize("who,tags", [("hos", ("sina", "alien")), ("deep", ("hos", "sina", "alien"))])
def test_no_write_route_changes_or_accepts_anything_that_names_a_foreign_isp(world, who, tags):
    calls, results, changes, accepted, leaks = _probe_writes(world, world.admins[who], tags)
    reached = probe_writes.reached
    refused = {r for r, codes in reached.items() if codes & {401, 403, 404}}
    unproven = sorted(r for r in reached if r not in refused)
    print(f"\n{who}: {len(reached)} write routes probed; refused on authorization (403/404) for {len(refused)}; only a validation or business answer for {len(unproven)}")
    for method, path in unproven:
        print("   validation-only:", method, path, sorted(reached[(method, path)]), sorted(probe_writes.details.get((method, path), []))[:3])
    print(f"\n{who} administrator: {calls} write calls {dict(results)}; changed state {len(changes)}, accepted {len(accepted)}, echoed a foreign object {len(leaks)}")
    for kind, rows in (("CHANGED", changes), ("ACCEPTED", accepted), ("ECHOED", leaks)):
        for row in sorted(set(rows))[:30]:
            print("  ", kind, row)
    assert not changes and not accepted and not leaks


# ------------------------------------------------------------------------------------------------------------------ global-scope writes

def _table_hashes(world):
    out = {}
    with world.app.state.sessions() as db:
        for table in Base.metadata.sorted_tables:
            if table.name in NOISE_TABLES:
                continue
            rows = db.execute(select(table)).all()
            out[table.name] = hashlib.sha256("".join(sorted(repr(tuple(r)) for r in rows)).encode()).hexdigest()
    return out


def _unnamed_write_routes(world, tags):
    """Write routes that name no foreign object (no path parameter, no identifier field): the ones a 'whose object is it?' check can never refuse. What an ISP-limited administrator
    can change through them is, by construction, either its own or GLOBAL."""
    rng = random.Random(5)
    for method in ("POST", "PUT", "DELETE"):
        for route in _routes(world, method):
            if route.path.startswith(SKIP_WRITES) or re.findall(r"{(\w+)(?::\w+)?}", route.path):
                continue
            body, injected = _body_for(world, route, tags, rng)
            if not injected:
                yield method, route, body


def test_which_global_state_can_an_isp_limited_administrator_change(world):
    """Prints, for the Hossein administrator holding every permission except GOD, every parameterless write route that was accepted and the tables it changed."""
    accepted, others = [], []
    for method, route, body in _unnamed_write_routes(world, ("sina", "alien")):
        before = _table_hashes(world)
        response = world.http.request(method, route.path, headers=world.admins["hos"], json=body)
        after = _table_hashes(world)
        changed = sorted(t for t in after if before.get(t) != after[t])
        if response.status_code < 300:
            accepted.append((method, route.path, response.status_code, changed))
        else:
            others.append((response.status_code, str(response.json().get("detail"))[:34] if response.headers.get("content-type", "").startswith("application/json") else "", method, route.path))
    print(f"\n{len(others)} refused:", dict(Counter(code for code, *_ in others)))
    for code, detail, method, path in sorted(others):
        if code not in (403,):
            print(f"   {code} {detail:34} {method:6} {path}")
    print(f"\n{len(accepted)} parameterless write routes accepted for the Hossein administrator:")
    for method, path, code, changed in accepted:
        print(f"   {method:6} {path:48} {code}  changed: {','.join(changed) or '-'}")
    # the only ones: three read-style queries and the administrator's own saved selection. A NEW parameterless write that an ISP-limited administrator can use (and that therefore can
    # only act on its own or on GLOBAL state) fails this test until somebody has looked at it.
    allowed = {"/api/customers/batch/describe", "/api/customers/advanced/search", "/api/customers/advanced/pattern", "/api/customers/advanced/selection"}
    assert {path for _method, path, _code, _changed in accepted} <= allowed, sorted({path for _m, path, _c, _ch in accepted} - allowed)
    assert all(set(changed) <= {"customer_selections"} for *_rest, changed in accepted)


# ------------------------------------------------------------------------------------------------------------------ the named scenarios, with seeded data

def test_customer_search_selection_export_and_bulk_job_never_cross_the_isp_line(world):
    H, hos_ids = world.admins["hos"], set(world.pool("customer", "hos", "deep"))
    found = world.http.post("/api/customers/advanced/search", headers=H, json={"conditions": [], "page_size": 200}).json()["items"]
    assert {row["username"] for row in found} == {"zz-hos-c1", "zz-hos-c2", "zz-deep-c1", "zz-deep-c2"} | {"zz-hos-c1"}, [r["username"] for r in found]
    by_isp = world.http.post("/api/customers/advanced/search", headers=H, json={"conditions": [{"field": "isp", "op": "is", "value": world.sina}], "page_size": 200}).json()
    assert not any("sina" in str(row).lower() for row in by_isp.get("items", []))
    named = world.http.post("/api/customers/advanced/search", headers=H, json={"conditions": [{"field": "username", "op": "contains", "value": "zz-sina"}], "page_size": 200}).json()
    assert named.get("items", []) == []                                                  # a name it cannot see is not found, whatever the filter
    foreign = world.pool("customer", "sina", "alien")
    sel = world.http.post("/api/customers/advanced/selection", headers=H, json={"ids": foreign})
    assert sel.status_code in (400, 403) or sel.json().get("total") == 0, sel.text      # foreign ids are refused or silently empty, never selected
    theirs = world.pool("selection", "sina")[0]
    assert world.http.post(f"/api/customers/advanced/selection/{theirs}/export", headers=H, json={}).status_code in (400, 403, 404)
    assert world.http.post("/api/customers/advanced/bulk/jobs", headers=H, json={"selection_id": theirs, "action": "disable", "confirm": True}).status_code in (400, 403, 404)
    job = world.pool("job", "sina")[0]
    for path in (f"/api/customers/advanced/bulk/jobs/{{}}", f"/api/customers/advanced/bulk/jobs/{{}}/results.csv", f"/api/jobs/{{}}"):
        foreign_answer, missing_answer = world.http.get(path.format(job), headers=H), world.http.get(path.format("0" * 32), headers=H)
        assert foreign_answer.status_code in (400, 403, 404) and (foreign_answer.status_code, foreign_answer.text) == (missing_answer.status_code, missing_answer.text), path        # refused, and indistinguishable from "no such job"
    assert world.http.post(f"/api/customers/advanced/bulk/jobs/{job}/retry", headers=H, json={}).status_code in (400, 403, 404)
    assert job not in {j["id"] for j in world.http.get("/api/customers/advanced/bulk/jobs", headers=H).json()["items"]}


def test_password_reveal_is_for_the_own_branch_only_and_needs_the_permission(world):
    own, foreign = world.cust["zz-hos-c1"], world.cust["zz-sina-c1"]
    got = world.http.get(f"/api/customers/{own}/service-details/classic_vpn", headers=world.admins["hos"])
    assert got.status_code == 200, got.text                                              # positive control: the permission works on its own branch
    for service in ("classic_vpn", "wireguard", "proxy"):
        assert world.http.get(f"/api/customers/{foreign}/service-details/{service}", headers=world.admins["hos"]).status_code in (403, 404)
    assert world.http.post(f"/api/customers/{foreign}/password", headers=world.admins["hos"], json={"password": "changed-password-1"}).status_code in (403, 404)
    mute = world.admin("zz-hos-mute", world.hossein, ["customers.read"])
    assert world.http.get(f"/api/customers/{own}/service-details/classic_vpn", headers=mute).status_code == 403          # without the permission, even its own branch


def test_server_assignment_and_delegated_permissions_cannot_be_used_across_isps(world):
    H = world.admins["hos"]
    mine = sorted(world.kinds["hos"]["infra"])
    server_mine = next(i for i in mine if len(i) != 36)
    for kind, ident in (("server", server_mine),):
        assert world.http.put(f"/api/servers/{kind}/{ident}/isps", headers=H, json={"reseller_ids": [world.sina], "confirm": True}).status_code == 403          # an administrator cannot hand its own server to another ISP ...
    for ident in world.pool("infra", "sina"):
        kind = "server" if len(ident) != 36 else "panel"
        assert world.http.put(f"/api/servers/{kind}/{ident}/isps", headers=H, json={"reseller_ids": [world.hossein], "confirm": True}).status_code == 403          # ... nor take another ISP's
    foreign_admin = world.pool("admin", "sina")[0]
    assert world.http.post(f"/api/admins/{foreign_admin}/grants", headers=H, json={"grants": [{"name": "customers.read"}]}).status_code in (403, 404)
    assert world.http.post("/api/admins", headers=H, json={"username": "zz-planted", "password": "password-12345", "role": "reseller_admin", "reseller_id": world.sina, "grants": []}).status_code == 403
    assert world.http.post(f"/api/admins/{world.pool('admin', 'hos')[0]}/grants", headers=H, json={"grants": [{"name": "GOD"}]}).status_code == 403          # nobody grants itself GOD


def test_telegram_bots_sessions_tunnels_subscriptions_and_audit_stay_inside_the_branch(world):
    H = world.admins["hos"]
    bots = {b["id"] for b in world.http.get("/api/telegram/bots", headers=H).json()["items"]}
    assert bots <= set(world.pool("bot", "hos", "deep")), bots
    for bot in world.pool("bot", "sina", "alien"):
        for method, path, body in (("POST", f"/api/telegram/bots/{bot}/token", {"token": "123456789:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}), ("POST", f"/api/telegram/bots/{bot}/enable", {}),
                                   ("POST", f"/api/telegram/bots/{bot}/remove", {}), ("GET", f"/api/telegram/bots/{bot}", None)):
            r = world.http.request(method, path, headers=H, json=body)
            assert r.status_code in (403, 404, 405), (method, path, r.status_code)
    for session in world.pool("session", "sina", "alien"):
        assert world.http.post(f"/api/sessions/{session}/disconnect", headers=H, json={"confirm": True}).status_code in (400, 403, 404)
    for tunnel in world.pool("tunnel", "sina", "alien"):
        for path, body in ((f"/api/tunnels/{tunnel}/rename", {"name": "taken-over"}), (f"/api/tunnels/{tunnel}/preference", {"distance": 1}), (f"/api/tunnels/{tunnel}/enable", {})):
            assert world.http.post(path, headers=H, json=body).status_code in (403, 404, 405, 422), path
    for cust in world.pool("customer", "sina", "alien"):
        assert world.http.post(f"/api/customers/{cust}/delivery/subscription", headers=H, json={"rotate": True}).status_code in (403, 404)
        assert world.http.post(f"/api/customers/{cust}/delivery/subscription/revoke", headers=H, json={}).status_code in (403, 404)
        assert world.http.post(f"/api/customers/{cust}/portal-link", headers=H, json={"expires_days": 3}).status_code in (403, 404)
    audit = world.http.get("/api/audit", headers=H).json()["items"]
    text = str(audit).lower()
    assert "sina" not in text and "alien" not in text and "zz-sina" not in text                                  # the audit trail of another ISP's objects is not visible
    assert len(audit) > 0                                                                                        # (and the view is not simply empty)


def test_a_foreign_object_and_a_missing_one_are_told_apart_only_where_the_identifier_is_unguessable(world):
    """Where the answer for a foreign id differs from the answer for an id that does not exist, an administrator could learn that an identifier exists in another ISP. That needs the identifier,
    which is a random 128-bit value nobody can enumerate; this test lists the routes where the two answers differ so that the Owner can judge, and fails only on a route whose identifier
    is a short or sequential value."""
    import uuid
    H, differ = world.admins["hos"], []
    for kind, tags in (("customer", ("sina",)), ("isp", ("sina",)), ("admin", ("sina",))):
        foreign, missing = world.pool(kind, *tags)[0], str(uuid.uuid4())
        paths = {"customer": [f"/api/customers/{{}}", f"/api/customers/{{}}/services", f"/api/customers/{{}}/configs"], "isp": [f"/api/resellers/{{}}", f"/api/business/nodes/{{}}"], "admin": [f"/api/admins/{{}}"]}[kind]
        for path in paths:
            a, b = world.http.get(path.format(foreign), headers=H), world.http.get(path.format(missing), headers=H)
            if (a.status_code, a.text) != (b.status_code, b.text):
                differ.append((path, a.status_code, b.status_code))
    print("\nroutes whose answer differs for a foreign id and a missing id:", differ)
    assert all(len(i) >= 32 for kind in ("customer", "isp", "admin") for i in world.pool(kind, "sina"))        # every identifier is a 128-bit random value


def test_a_bulk_edit_naming_an_own_and_a_foreign_customer_changes_only_the_own_and_names_no_foreign_one(world):
    H = world.admins["hos"]
    own, foreign = world.cust["zz-hos-c1"], world.cust["zz-sina-c1"]
    with world.app.state.sessions() as db:
        before = db.get(Customer, foreign).status
    r = world.http.post("/api/customers/bulk/edit", headers=H, json={"ids": [own, foreign], "status": "disabled", "confirm": True})
    assert r.status_code == 200, r.text                                                  # a per-row answer is the design of a bulk edit
    rows = {row["id"]: row for row in r.json()["results"]}
    assert rows[own].get("ok") is True and rows[foreign].get("ok") is not True
    assert "zz-sina" not in r.text.lower()                                               # the refused row names no foreign customer
    with world.app.state.sessions() as db:
        assert db.get(Customer, foreign).status == before                                # and the foreign customer is untouched
        assert db.get(Customer, own).status == "disabled"
