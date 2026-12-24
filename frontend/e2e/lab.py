"""Disposable acceptance lab for the browser end-to-end suite (frontend/e2e/run.py).

A synthetic AccountingPlus: the real FastAPI application on a throw-away SQLite file, seeded with an ISP hierarchy, groups, customers, three routers
(TEST-NET addresses, so a Disconnect can never reach a real device) and open sessions, plus one administrator per role the suite tests. The built panel
(`frontend/dist`) is served by the same process, so the browser tests exercise exactly the files that production serves.

Nothing here talks to production, IBSng, a router, FreeRADIUS or a real VPN server. It prints one JSON line, `LAB-READY {...}`, when it is listening.
usage: python frontend/e2e/lab.py --port 8765
"""
import argparse
import json
import os
import pathlib
import sys
import tempfile
from datetime import timedelta

ROOT = pathlib.Path(__file__).resolve().parents[2]
# NG_LAB_BACKEND points at another checkout (for example the backend release candidate) whose real application and test fixtures the lab should run; the panel (dist) is still this repository's.
BACKEND = pathlib.Path(os.environ.get("NG_LAB_BACKEND", str(ROOT))).resolve()
sys.path.insert(0, str(BACKEND / "backend"))
sys.path.insert(0, str(BACKEND / "tests"))

import uvicorn                                                    # noqa: E402
from fastapi.responses import FileResponse                        # noqa: E402
from sqlalchemy import select                                     # noqa: E402

import test_advanced_search as tas                                # noqa: E402  (the Shop fixture: ISPs, groups, customers, admins through the real API)
from ng.models import Customer, Nas, RadiusSession               # noqa: E402
from ng.timeutil import utcnow                                    # noqa: E402

CUSTOMER_WORK = ["customers.read", "customers.create", "customers.group", "customers.expiry", "customers.quota", "customers.sessions", "customers.services",
                 "customers.status", "customers.renew", "customers.password.change", "sessions.read", "sessions.disconnect", "groups.read", "resellers.read", "pricing.read"]
ROLES = {                                                         # name -> (ISP key on the shop, grants)
    "deskhos": ("hossein", CUSTOMER_WORK),                        # an ISP administrator: the day-to-day customer work of its own branch
    "viewer1": ("hossein", ["customers.read", "sessions.read", "groups.read"]),                       # an operator who may only look
    "quotaonly": ("hossein", ["customers.read", "customers.quota"]),
    "legacyedit": ("hossein", ["customers.read", "customers.edit"]),
    "adminpw": ("hossein", ["admins.password.change"]),
    "tgwrite": ("hossein", ["customers.read", "telegram.read", "telegram.write", "telegram.use"]),    # may manage and use its own ISP's bot
    "tgread": ("sina", ["customers.read", "telegram.read"]),                                          # may see a bot, never change it
}
OWNER = ("owner", "owner-password")
ADMIN_PASSWORD = "password"                                       # the Shop's own default for the administrators it creates
# the response headers proposed for production (docs/ui/CODEX-HANDOFF-2026-11-22.md, H6); `--csp` serves the panel with them so the whole suite proves the build works under them
INLINE_THEME_SCRIPT_HASH = "sha256-57naHMraLPs+qXHoMNEskFoKDlPW1gDzN82tcAveso8="              # the one inline script of index.html (theme before first paint); tests pin it
SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'self'; script-src 'self' '" + INLINE_THEME_SCRIPT_HASH + "'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; "
                                "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'"),
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def build(folder: pathlib.Path):
    real = tas.create_app
    tas.create_app = lambda url, token, config_dir=None: real("sqlite:///" + os.path.join(folder, "lab.db"), token, config_dir=config_dir)
    shop = tas.Shop(folder)
    for prefix, isp, group, count in (("ali", shop.hossein, shop.vip, 14), ("sara", shop.sina, shop.basic, 11), ("deep", shop.deep, shop.vip, 6), ("zed", shop.alien, shop.basic, 5)):
        shop.many(prefix, 1, count, isp=isp, group=group)
    shop.set("ali003", status="disabled")

    def routers(db):
        for ident, name, source, management in (("nas-ho3in", "MIK-Ho3in", "192.0.2.1", "192.0.2.2"), ("nas-tehran", "MIK-Tehran", "192.0.2.11", "192.0.2.12"), ("nas-shiraz", "MIK-Shiraz", "192.0.2.21", "192.0.2.22")):
            db.add(Nas(id=ident, name=name, radius_source_address=source, management_address=management, secret_ref="x", disconnect_port=3799, routeros_major=7))
    shop.db(routers)
    plan = (("ali001", "nas-ho3in", "sstp"), ("ali002", "nas-ho3in", "l2tp"), ("ali004", "nas-tehran", "openvpn"), ("sara001", "nas-tehran", "l2tp"), ("sara002", "nas-shiraz", "sstp"),
            ("deep001", "nas-shiraz", "ikev2"), ("deep002", "nas-ho3in", None), ("zed001", "nas-tehran", "sstp"), ("zed002", "nas-shiraz", "openvpn"), ("ali005", "nas-tehran", "sstp"))

    def sessions(db):
        for n, (name, nas, protocol) in enumerate(plan, 1):
            customer = db.scalar(select(Customer).where(Customer.username == name))
            at = utcnow() - timedelta(minutes=7 * n)
            db.add(RadiusSession(id=f"q{n}-{name}", customer_id=customer.id, nas_id=nas, boot_id=1, acct_session_id=f"qa{n}", attempt_key=f"qk{n}-{name}", state="open", username=name,
                                 access_protocol=protocol, started_at=at, last_event_at=utcnow(), framed_ip=f"10.20.0.{n + 10}", billed_in=n * 12_000_000, billed_out=n * 90_000_000))
    shop.db(sessions)

    def attempts(db):                                             # ali001's connection log: what RADIUS decided for its logins (Customer Details > Connection attempts)
        from ng.models import AuditEvent
        customer = db.scalar(select(Customer).where(Customer.username == "ali001"))
        for n, (action, reason, method, nas) in enumerate((("radius.reject", "bad_credentials", "mschapv2", "MIK-Ho3in"), ("radius.reject", "unknown_nas", "pap", "198.51.100.7"),
                                                            ("radius.reject", "auth_method_unsupported", "chap", "MIK-Tehran"), ("radius.lease_expired", None, None, None),
                                                            ("radius.accept", "leased", "eap-mschapv2", "MIK-Ho3in"))):
            detail = {"session": None, "username": "ali001"} if action == "radius.lease_expired" else {"auth_type": method, "nas": nas, "reason": reason, "session": None, "username": "ali001"}
            db.add(AuditEvent(id=f"lab-attempt-{n}", actor_id=None, action=action, target_type="customer", target_id=customer.id, detail=json.dumps(detail, sort_keys=True),
                              created_at=utcnow() - timedelta(minutes=50 - 10 * n)))
    shop.db(attempts)
    for name, (isp, grants) in ROLES.items():
        shop.admin(name, getattr(shop, isp), grants)
    return shop


class FakePanels:
    """In-process Shahan and 3x-ui (Sanaei) panels for the lab, so the browser can drive the whole panel workflow (probe, add, test, provision, subscription, sync, routes)
    against the real application code. They are the backend's own test fakes (tests/test_shahan_native.py FakePanel, tests/panel_fakes.py FullPanel): MOCKS. A run against them
    proves what the screens send and show; it says nothing about a live provider (the backend itself reports such a check as `mock_checked`, never as live-qualified).

    Only the lab hosts `<anything starting with shahan or sanaei>.lab.test` are answered (administrator `admin` / password `secret`); every other address goes to the real transport,
    which the lab's network guard (tests/network_guard.py) refuses for any non-loopback host, so the lab can never reach a real host.
    `<lab folder>/panels-control.json` (written by a scenario) can take a host down: {"down": ["shahan.lab.test"]}."""
    CREDENTIALS = ("admin", "secret")
    TOKEN = "lab-shahan-token-7f3a"                       # the API token the lab's fake Shahan panel accepts

    def __init__(self, folder, ras):
        self.folder, self.ras, self.panels, self.api = pathlib.Path(folder), ras, {}, {}
        ras.transport_for = self.transport_for

    @staticmethod
    def host(row):
        from urllib.parse import urlparse
        return (urlparse(row.endpoint or "").hostname or "").lower()

    def lab_host(self, row):
        host = self.host(row)
        return host.endswith(".lab.test") and host.split(".")[0].rstrip("0123456789") in ("shahan", "sanaei")

    def down(self, host):
        try:
            return host in json.loads((self.folder / "panels-control.json").read_text()).get("down", [])
        except (OSError, ValueError):
            return False

    def transport_for(self, row):
        if not self.lab_host(row):
            return None
        host = self.host(row)
        if host not in self.panels:
            if host.startswith("shahan"):
                from test_shahan_native import FakePanel
                self.panels[host] = FakePanel(admin=self.CREDENTIALS)
            else:
                from tests.panel_fakes import FullPanel
                self.panels[host] = FullPanel()
        panel = self.panels[host]

        def call(method, path, form=None, json_body=None, headers=None, query=None, root=False):
            panel.down = self.down(host)
            if host.startswith("shahan") and path.endswith("apiV1/api.php"):          # the token API (apiV1): a MOCK that answers serverinfo for the lab token only
                if panel.down:
                    return 500, {}, ""
                from shahan_api_fake import FakeShahanApi
                api = self.api.setdefault(host, FakeShahanApi(token=self.TOKEN))
                return api(method, path, form=form, json_body=json_body, headers=headers, query=query, root=root)
            if host.startswith("sanaei") and path == "/login" and form and (form.get("username"), form.get("password")) != self.CREDENTIALS:
                return 200, {"success": False, "msg": "wrong username or password"}, ""
            return panel(method, path, form=form, json_body=json_body, headers=headers, query=query, root=root)
        return call


def seed_delegation(shop) -> dict:
    """Lab-only and ON DEMAND (a scenario asks for it, so no earlier scenario sees these rows): the data for delegated server administration (B31). Three tunnel servers and three panels (one
    assigned to ISP Hossein, one to ISP Sina, one the Admin's alone), a second Hossein server and a tunnel between the two, and four ISP administrators: `srvedit` (every servers.* permission),
    `srvread` (servers.read only), `srvlegacy` (the older ras.read only) and `srvsina` (servers.read in the other ISP). Panels use public IP addresses: a delegated administrator is refused private
    ones, and nothing here is ever contacted. Returns the ids. An older backend without the feature answers {"supported": false}."""
    import uuid
    from ng.models import TunnelServer
    if getattr(shop, "_delegation", None):
        return shop._delegation
    if shop.http.get("/api/servers/access", headers=shop.owner).status_code == 404:
        shop._delegation = {"supported": False}
        return shop._delegation

    def server(name, n):
        ident = uuid.uuid4().hex
        def add(db):
            db.add(TunnelServer(id=ident, name=name, role="any", ssh_target=f"root@198.51.100.{n}", host=f"198.51.100.{n}", created_at=utcnow()))
        shop.db(add)
        return ident

    def panel(name, url):
        made = shop.http.post("/api/ras", headers=shop.owner, json={"kind": "sanaei", "name": name, "endpoint": url, "username": "lab", "password": "lab-panel-password"})
        assert made.status_code == 200, made.text
        return made.json()["id"]

    def assign(kind, ident, *isps):
        done = shop.http.put(f"/api/servers/{kind}/{ident}/isps", headers=shop.owner, json={"reseller_ids": list(isps), "confirm": True})
        assert done.status_code == 200 and done.json()["applied"], done.text

    ids = {"supported": True, "isps": {"hossein": shop.hossein, "sina": shop.sina}, "servers": {}, "panels": {}}
    for key, name, n, isp in (("hossein", "lab-srv-hossein", 21, shop.hossein), ("hossein2", "lab-srv-hossein-2", 22, shop.hossein), ("sina", "lab-srv-sina", 23, shop.sina), ("owner", "lab-srv-owner", 24, None)):
        ids["servers"][key] = server(name, n)
        if isp:
            assign("server", ids["servers"][key], isp)
    for key, name, url, isp in (("hossein", "Lab Panel Hossein", "https://8.8.8.8:2053/hos/", shop.hossein), ("sina", "Lab Panel Sina", "https://1.1.1.1:2053/sin/", shop.sina), ("owner", "Lab Panel Admin", "https://9.9.9.9:2053/own/", None)):
        ids["panels"][key] = panel(name, url)
        if isp:
            assign("panel", ids["panels"][key], isp)
    tunnel = shop.http.post("/api/tunnels", headers=shop.owner, json={"name": "lab-tunnel-hossein", "source_id": ids["servers"]["hossein"], "exit_id": ids["servers"]["hossein2"]})
    assert tunnel.status_code == 200, tunnel.text
    ids["tunnel"] = tunnel.json()["id"]
    for name, isp, grants in (("srvedit", shop.hossein, ["customers.read", "servers.read", "servers.create", "servers.edit", "servers.operate", "servers.delete"]),
                              ("srvread", shop.hossein, ["customers.read", "servers.read"]), ("srvlegacy", shop.hossein, ["customers.read", "ras.read"]),
                              ("srvsina", shop.sina, ["customers.read", "servers.read"])):
        shop.admin(name, isp, grants)
    ids["admins"] = ["srvedit", "srvread", "srvlegacy", "srvsina"]
    shop._delegation = ids
    return ids


def seed_servers_many(shop) -> dict:
    """Lab-only and ON DEMAND: a long Servers list shaped like the real TEST (an Iran application server with a connected panel, an Iran proxy with Sanaei installed and no panel, foreign exits, a stopped
    panel, one removed outside AccountingPlus, one never tested, one with a very long name), padded with more rows so the page scrolls. Rows are written directly; nothing is ever contacted. Idempotent."""
    import uuid

    from ng.models import RasEndpoint, TunnelServer
    if getattr(shop, "_servers_many", None):
        return shop._servers_many
    kinds = [  # name, role, location, tested ok, sanaei fact, x-ui active, has panel
        ("App", "source", "Iran", True, "ready:v2", True, True), ("Proxy", "source", "Iran", True, "ready:v2", True, False),
        ("OUT", "exit", "Germany", True, "none", False, False), ("Frankfurt-exit-01", "exit", "Germany", True, "none", False, False),
        ("Stopped-panel", "source", "Iran", True, "ready:v2", False, False), ("Removed-outside", "source", "Iran", True, "marker_only:v2", False, False),
        ("Never-tested", "any", "", False, "", False, False), ("Unreachable-edge", "source", "Iran", False, "none", False, False),
        ("A-server-with-a-deliberately-very-long-name-to-check-that-the-row-and-its-menu-stay-tidy", "source", "Tehran, Iran", True, "none", False, False),
    ]
    for n in range(len(kinds), 40):
        kinds.append((f"Lab-server-{n:02d}", "source" if n % 3 else "exit", "Iran" if n % 3 else "Netherlands", n % 7 != 0, "none", False, False))
    ids = {}

    def rows(db):
        for n, (name, role, location, ok, fact, active, _panel) in enumerate(kinds, 1):
            ident = "sm-" + uuid.uuid4().hex[:10]
            ids[name] = ident
            db.add(TunnelServer(id=ident, name=name, role=role, ssh_target=f"root@198.51.100.{n}", host=f"198.51.100.{n}", location=location, created_at=utcnow(),
                                last_test_at=utcnow() if (ok or n % 2) else None, last_test_ok=int(ok), facts=json.dumps({"sanaei": fact, "xui_active": active}) if fact else ""))
    shop.db(rows)
    for name, _role, _loc, _ok, _fact, _active, panel in kinds:
        if panel:
            made = shop.http.post("/api/ras", headers=shop.owner, json={"kind": "sanaei", "name": name + " panel", "endpoint": "https://9.9.9.9:2053/many/", "username": "lab", "password": "lab-panel-password"})
            assert made.status_code == 200, made.text
            shop.db(lambda db, pid=made.json()["id"], sid=ids[name]: setattr(db.get(RasEndpoint, pid), "ssh_server_id", sid))
    shop._servers_many = {"ready": True, "count": len(kinds), "servers": ids}
    return shop._servers_many


def seed_release_frontend(shop):
    """Create isolated customer and observation rows for the v0.1.4 browser workflows."""
    from dataclasses import replace

    from ng.models import Admin, CustomerCredential, RasAssignment, RasEndpoint, WgGroup, WgPeer, WgPlacement, WgServer

    if getattr(shop, "_release_frontend", False):
        return {"ready": True}
    shop.admin("v014-reader", shop.hossein, ["customers.read", "customers.password.reveal", "sessions.read"])
    customers = {name: shop.customer("v014-" + name) for name in ("fresh", "stale", "never", "offline")}
    now = utcnow()

    def rows(db):
        reader = db.scalar(select(Admin).where(Admin.username == "v014-reader"))
        for name in ("fresh", "never"):
            db.get(Customer, customers[name]).owner_admin_id = reader.id
        credential = db.get(CustomerCredential, customers["never"])
        credential.secret_ref = None
        credential.availability = "unavailable"
        db.get(Customer, customers["stale"]).expires_at = now - timedelta(days=1)
        db.get(Customer, customers["offline"]).bytes_in = 110 * 1024 ** 3
        db.add(RasEndpoint(id="v014-panel", kind="sanaei", name="Fixture Panel", endpoint="https://192.0.2.8", status="unverified"))
        db.add(WgGroup(id="v014-group", name="Fixture Router Group", subnet="10.77.1.0/24", listen_port=51820, public_key="fixture", private_ref="fixture"))
        db.add(WgServer(id="v014-router", name="Fixture Router", ssh_target="fixture@192.0.2.9", endpoint="192.0.2.9", status="ready",
                        interface_name="wg-fixture", listen_port=51820, marker="fixture"))
        for index, (name, customer) in enumerate(customers.items(), 2):
            seen = None if name == "never" else now - timedelta(minutes=45 if name == "stale" else 1)
            state = "unknown" if name == "never" else "offline" if name == "offline" else "online"
            db.add(RasAssignment(id="v014-as-" + name, endpoint_id="v014-panel", customer_id=customer, protocol="vless", enabled=1, sync_state="ready", online_state=state, last_readback=seen))
            peer = "v014-peer-" + name
            db.add(WgPeer(id=peer, name=peer, group_id="v014-group", customer_id=customer, public_key=peer, private_ref="fixture",
                          tunnel_address=f"10.77.1.{index}", enabled=1, marker=peer))
            db.add(WgPlacement(id="v014-place-" + name, peer_id=peer, server_id="v014-router", actual_state="enabled",
                               handshake_seconds=500 if name == "offline" else 10, observed_at=seen))

    shop.db(rows)
    original = shop.app.state.directory._access

    def access(db, actor, _seen=None):
        decision = original(db, actor, _seen)
        return replace(decision, restricted_passwords=True) if actor.username == "v014-reader" else decision

    shop.app.state.directory._access = access
    shop._release_frontend = True
    return {"ready": True}


def serve_panel(app, dist: pathlib.Path, headers=None, hooks=None):
    """The built panel from the same process: real files by path, the single-page index for any other non-API path (what nginx does in production).
    A thin ASGI wrapper (the application has already served requests while it was seeded, so it can no longer take middleware)."""
    index = dist / "index.html"
    root = dist.resolve()

    async def wrapped(scope, receive, send):
        if scope["type"] == "http":
            path = scope["path"]
            if hooks and path in hooks:                                      # lab-only helpers a scenario may call (never part of the application)
                import asyncio
                from starlette.responses import JSONResponse
                body = await asyncio.get_running_loop().run_in_executor(None, hooks[path])         # in a worker thread: the seeding calls the application through its own test client
                return await JSONResponse(body)(scope, receive, send)
            if not (path.startswith("/api/") or path == "/healthz" or path.startswith("/docs") or path == "/openapi.json"):
                candidate = (root / path.lstrip("/")).resolve()
                target = candidate if path != "/" and candidate.is_file() and root in candidate.parents else index
                return await FileResponse(target, headers=headers or {})(scope, receive, send)
        return await app(scope, receive, send)
    return wrapped


def seed_sanaei(shop) -> dict:
    """Two fake-panel Sanaei servers with a few hundred placements (long usernames, every provisioning state, an identity-changed error, big counters) so the browser can check every
    Sanaei screen at real sizes. Rows are written directly; the panels themselves are the backend's FullPanel fakes, so nothing real is ever contacted."""
    import uuid

    from ng.models import RasAssignment, RasEndpoint, ServerSetup, Tunnel, TunnelServer

    state = getattr(shop, "_sanaei_load", None)
    if state:
        return state
    ids = {}
    for key, name, host in (("a", "Frankfurt Sanaei with a deliberately long server name", "sanaei1.lab.test"), ("b", "Amsterdam Sanaei", "sanaei2.lab.test")):
        made = shop.http.post("/api/ras", headers=shop.owner, json={"kind": "sanaei", "name": name, "endpoint": f"https://{host}:2053/", "username": "admin", "password": "secret"})
        assert made.status_code == 200, made.text
        ids[key] = made.json()["id"]
    template = shop.customer("sx-template")

    def rows(db):
        for n, (name, user) in enumerate((("Frankfurt install server with a deliberately long name", "root"), ("Berlin non-root server", "deploy")), 1):
            db.add(TunnelServer(id=f"sx-server-{n}", name=name, role="any", ssh_target=f"{user}@198.51.100.{20 + n}", host=f"198.51.100.{20 + n}", ssh_user=user, created_at=utcnow(),
                                write_approved_at=utcnow(), write_approved_by="owner"))
        db.flush()
        for n, (name, state, distance) in enumerate((("egress-with-a-very-long-descriptive-name-frankfurt-to-berlin", "ready", 1), ("egress-backup", "degraded", 2)), 1):
            db.add(Tunnel(id=f"sx-tunnel-{n}", name=name, engine="frp_egress", source_id="sx-server-1", exit_id="sx-server-2", control_port=7000 + n, proxy_port=8000 + n, state=state,
                          distance=distance, last_error="" if state == "ready" else "health_check_failed", created_at=utcnow(), updated_at=utcnow()))
        db.flush()
        panel = db.get(RasEndpoint, ids["a"])                                      # as on the real TEST: installed by One-Click on a server, four protocols, a two-tunnel group, the last contact failed
        panel.ssh_server_id, panel.qualification, panel.verified_at = "sx-server-1", "verified", utcnow()
        panel.route_mode, panel.route_tunnel_id, panel.route_candidates, panel.last_error = "TUNNEL", "sx-tunnel-1", json.dumps(["sx-tunnel-1", "sx-tunnel-2"]), "provider_unreachable"
        db.add(ServerSetup(server_id="sx-server-1", protocols=json.dumps(["vless", "vmess", "trojan", "shadowsocks"]), tunnel_id="sx-tunnel-1", state="ready",
                           steps=json.dumps([{"step": "protocol:" + name, "state": "verified"} for name in ("vless", "vmess", "trojan", "shadowsocks")])))
        base = db.get(Customer, template)
        columns = [c.key for c in Customer.__table__.columns]
        states = ("ready",) * 7 + ("error", "pending", "ready")
        for endpoint, tag, count in ((ids["a"], "", 320), (ids["b"], "b-", 14)):
            for n in range(count):
                row = Customer(**{c: getattr(base, c) for c in columns})
                row.id = uuid.uuid4().hex
                row.username = ("customer-with-a-rather-long-username-" if n % 9 == 0 else "cust-") + tag + f"{n:05d}"
                db.add(row)
                db.flush()
                state = states[n % len(states)]
                db.add(RasAssignment(id=uuid.uuid4().hex, endpoint_id=endpoint, customer_id=row.id, protocol=("vless", "vmess", "trojan", "shadowsocks")[n % 4], enabled=1,
                                     sync_state=state, provisioning_state=state, remote_email=row.username, remote_id=row.username,
                                     traffic_limit_bytes=(n % 5) * 5 * 1024 ** 3 or None, bytes_in=n * 3_100_000, bytes_out=n * 41_000_000,
                                     last_error="client_identity_changed: fields: uuid, subId" if state == "error" else ""))
        # backup records of the three kinds the Backups page tells apart (a failed attempt, an empty backup, a record whose file is gone): rows only, no stored file
        from datetime import timedelta

        from ng.models import SanaeiBackup
        sealed = shop.app.state.directory.secrets.put(b"lab sealed backup body")                       # a stored file for the one successful record
        db.add(SanaeiBackup(id=uuid.uuid4().hex, endpoint_id=ids["a"], endpoint_name="Frankfurt Sanaei with a deliberately long server name", kind="daily", status="complete",
                            taken_at=utcnow() - timedelta(days=1), clients=320, inbounds=4, secret_ref=sealed, size_bytes=22, sha256="0" * 64))
        for n, (status, clients, error) in enumerate((("failed", 0, "provider_unreachable"), ("complete", 0, ""), ("failed", 0, "provider_unreachable"))):
            db.add(SanaeiBackup(id=uuid.uuid4().hex, endpoint_id=ids["a"], endpoint_name="Frankfurt Sanaei with a deliberately long server name", kind="daily", status=status,
                                taken_at=utcnow() - timedelta(hours=2 + n), clients=clients, inbounds=0, error=error))
    shop.db(rows)
    shop._sanaei_load = {"ready": True, "panels": ids}
    return shop._sanaei_load


def seed_wireguard(shop) -> dict:
    """Two WireGuard router records, one group and a handful of peers (long names, one disabled, one with an error) written directly: no router is ever contacted. They let the browser
    check the WireGuard page's server, group and peer lists at real sizes."""
    from sqlalchemy import select

    from ng.models import WgGroup, WgMember, WgPeer, WgServer

    state = getattr(shop, "_wg_load", None)
    if state:
        return state

    def rows(db):
        servers = []
        for n, (name, status, error) in enumerate((("Server016-ALI-Wireguard-01 with a deliberately long router name", "ready", ""), ("Router-2", "unknown", "provider_unreachable")), 1):
            row = WgServer(id=f"wg-lab-server-{n}", name=name, ssh_target=f"admin@203.0.113.{10 + n}:8729", endpoint=f"203.0.113.{10 + n}", status=status, interface_name=f"wg-lab-{n}",
                           listen_port=51820, marker=f"lab-marker-{n}", last_error=error, transport="api", write_approved_at=utcnow(), write_approved_by="owner")
            db.add(row)
            servers.append(row)
        group = WgGroup(id="wg-lab-group", name="Lab group with a deliberately long descriptive name", subnet="10.200.7.0/24", listen_port=51820, public_key="A" * 43 + "=", private_ref="0" * 36,
                        endpoint_domain="vpn.long-domain-name-for-the-lab.example.test")
        db.add(group)
        db.flush()
        for row in servers:
            db.add(WgMember(id=f"wg-lab-member-{row.id[-1]}", group_id=group.id, server_id=row.id))
        customers = list(db.scalars(select(Customer).limit(6)))
        for n, customer in enumerate(customers, 1):
            db.add(WgPeer(id=f"wg-lab-peer-{n}", name=("peer-with-a-rather-long-name-" if n % 2 else "peer-") + f"{n:03d}", group_id=group.id, customer_id=customer.id,
                          public_key=chr(64 + n) * 43 + "=", private_ref=f"{n}" * 36, tunnel_address=f"10.200.7.{n + 1}", enabled=0 if n == 3 else 1,
                          policy_state="error" if n == 4 else "", marker=f"lab-peer-marker-{n}"))
    shop.db(rows)
    shop._wg_load = {"ready": True}
    return shop._wg_load


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--dist", default=str(ROOT / "frontend/dist"))
    parser.add_argument("--csp", action="store_true", help="serve the panel with the proposed security headers (CSP, nosniff, frame deny, no referrer)")
    args = parser.parse_args()
    folder = pathlib.Path(tempfile.mkdtemp(prefix="ap-e2e-"))
    run_dir, spool = folder / "tgvpn-run", folder / "tgvpn-spool"                    # where the application looks for the emergency VPN helper: nothing is ever there, so the lab always shows "helper not running"
    run_dir.mkdir(); spool.mkdir()
    os.environ["NG_TGVPN_RUN"], os.environ["NG_TGVPN_SPOOL"] = str(run_dir), str(spool)
    android = folder / "android"                                                     # a stand-in Android release (two small files) for the download card
    android.mkdir()
    import hashlib, json as _json
    listed = []
    for name, abi, blob in (("VPN-Plus-Android-9.9.9.apk", "universal", b"PK lab universal"), ("VPN-Plus-Android-9.9.9-arm64-v8a.apk", "arm64-v8a", b"PK lab arm64")):
        (android / name).write_bytes(blob)
        listed.append({"name": name, "abi": abi, "size": len(blob), "sha256": hashlib.sha256(blob).hexdigest()})
    (android / "release.json").write_text(_json.dumps({"package": "net.vipserver.vpnplus", "version_name": "9.9.9", "version_code": 99, "released_at": "2026-12-05",
                                                        "signer_sha256": "ab" * 32, "signer_dn": "CN=lab", "files": listed}))
    os.environ["NG_ANDROID_RELEASE_DIR"] = str(android)
    sys.path.insert(0, str(BACKEND))
    try:                                                                             # the lab is synthetic: nothing it runs reaches a real network
        from tests.network_guard import block
        block(setattr)
    except ImportError:                                                              # an older backend has no guard (it still had the remote switch)
        pass
    shop = build(folder)
    try:
        sys.path.insert(0, str(BACKEND))                                             # `tests.panel_fakes` is imported as a package
        FakePanels(folder, shop.app.state.ras)
    except Exception as exc:                                                         # an older backend has no such fakes: the panel scenarios skip themselves
        print("LAB-NOTE fake panels unavailable: " + repr(exc)[:200], file=sys.stderr, flush=True)
    def fresh(seed):
        """A scenario earlier in the suite may end every Owner session (My account): sign the lab's own Owner in again before a seed uses the API through `shop.owner`."""
        def run():
            shop.owner = shop.login(*OWNER)
            return seed(shop)
        return run

    hooks = {"/__lab/seed-delegation": fresh(seed_delegation), "/__lab/seed-release-frontend": fresh(seed_release_frontend), "/__lab/seed-sanaei": fresh(seed_sanaei), "/__lab/seed-servers-many": fresh(seed_servers_many), "/__lab/seed-wireguard": fresh(seed_wireguard)}
    asgi = serve_panel(shop.app, pathlib.Path(args.dist), SECURITY_HEADERS if args.csp else None, hooks=hooks)
    info = {"base": f"http://127.0.0.1:{args.port}", "owner": list(OWNER), "admins": {name: [name, ADMIN_PASSWORD] for name in ROLES},
            "isps": {"root": shop.root, "hossein": shop.hossein, "sina": shop.sina, "deep": shop.deep, "alien": shop.alien},
            "groups": {"vip": shop.vip, "basic": shop.basic, "private": shop.private}, "folder": str(folder), "csp": bool(args.csp)}
    print("LAB-READY " + json.dumps(info), flush=True)
    uvicorn.run(asgi, host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
