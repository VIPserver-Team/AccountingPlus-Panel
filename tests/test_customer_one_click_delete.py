"""One-click customer deletion: the server removes the customer's own WireGuard peers and panel accounts, then the record. Fakes only (memory
routers, a stateful 3x-ui panel); no real router or server is contacted."""
import pytest
from sqlalchemy import select

from ng.models import AuditEvent, Customer, RadiusSession, RasAssignment, WgPeer, WgPlacement, WgServer
from tests.panel_fakes import FullPanel
from tests.test_wireguard import approve, client
from tests.wireguard_fakes import legacy_group


class World:
    def __init__(self):
        self.http, self.auth, self.routers = client()
        self.app = self.http.app
        self.panels = {}
        self.app.state.ras.transport_for = lambda endpoint: self.panels.setdefault(endpoint.id, FullPanel())
        protocols = ["wireguard", "vless", "vmess", "trojan", "shadowsocks"]
        self.isp = self.post("/api/resellers", {"name": "Lab", "max_session_cap": 4, "allowed_protocols": protocols}).json()["id"]
        self.group = self.post("/api/groups", {"reseller_id": self.isp, "name": "Lab", "session_cap": 1, "protocols": protocols}).json()["id"]
        self.servers = [self.post("/api/wireguard/servers", {"name": n, "ssh_target": n + ".example", "endpoint": "203.0.113." + str(10 + i),
                                                              "listen_port": 51820}).json() for i, n in enumerate(("r1", "r2"))]
        for server in self.servers:
            approve(self.http, self.auth, server)
        self.wg = legacy_group(self.http, {"name": "main", "subnet": "10.66.5.0/24", "listen_port": 51820, "server_ids": [s["id"] for s in self.servers]})
        self.panel_ids = [self.post("/api/ras", {"kind": "sanaei", "name": n, "endpoint": f"https://{n}.example", "username": "panel", "password": "panel-secret"}).json()["id"]
                          for n in ("p1", "p2")]
        self.inbounds = {pid: self.post(f"/api/ras/endpoint/{pid}/inbounds", {"protocol": "vless", "port": 20443, "name": "main"}).json()["id"] for pid in self.panel_ids}

    def post(self, path, body=None):
        return self.http.post(path, headers=self.auth, json=body or {})

    def customer(self, name, wireguard=False, panels=(), protocols=("vless",)):
        row = self.post("/api/customers", {"reseller_id": self.isp, "group_id": self.group, "username": name, "password": "pw-" + name}).json()
        if wireguard:
            made = self.post("/api/wireguard/peers", {"group_id": self.wg["id"], "name": name, "customer_id": row["id"]})
            assert made.status_code == 200, made.text
        for index in panels:
            pid = self.panel_ids[index]
            for protocol in protocols:
                done = self.post(f"/api/ras/endpoint/{pid}/assignments", {"customer_id": row["id"], "protocol": protocol, "inbound_ref": self.inbounds[pid]})
                assert done.status_code == 200, done.text
            assert self.post(f"/api/ras/endpoint/{pid}/sync").json()["ok"] is True
        return row

    def delete(self, *customers, who=None):
        return self.http.post("/api/customers/delete", headers=who or self.auth, json={"ids": [c["id"] for c in customers], "confirm": True})

    def gone(self, customer) -> bool:
        with self.app.state.sessions() as db:
            return db.get(Customer, customer["id"]) is None

    def status(self, customer):
        with self.app.state.sessions() as db:
            row = db.get(Customer, customer["id"])
            return row.status if row else None

    def router_peers(self):
        return {sid: sorted(p["comment"] for p in r.peers) for sid, r in self.routers.items()}

    def rows(self, model):
        with self.app.state.sessions() as db:
            return db.scalars(select(model)).all()


@pytest.fixture
def w(monkeypatch):
    return World()


# ------------------------------------------------------------------------------------------------------------------ the happy paths

def test_a_customer_with_one_peer_on_two_routers_is_deleted_with_one_call_and_the_peers_are_gone_from_both(w):
    alice, bob = w.customer("alice", wireguard=True), w.customer("bob", wireguard=True)
    foreign = {"comment": "alice", "public-key": "x" * 43 + "=", "allowed-address": "10.9.0.9/32", "interface": "other", "disabled": "false"}
    w.routers[w.servers[0]["id"]].foreign.append(foreign)                    # a hand-made peer that merely has the same name
    assert all(len(r.peers) == 2 for r in w.routers.values())
    out = w.delete(alice)
    assert out.status_code == 200 and out.json()["deleted"] == 1 and out.json()["pending"] == []
    assert w.gone(alice) and not w.gone(bob)
    mine = {p["comment"] for p in w.rows(WgPeer) and [{"comment": p.marker} for p in w.rows(WgPeer)]}
    assert len(mine) == 1                                                    # bob's peer only
    for sid, router in w.routers.items():
        assert len(router.peers) == 1 and router.peers[0]["comment"].startswith("acctplus-wg:")      # bob's, still there on each router
    assert foreign in w.routers[w.servers[0]["id"]].foreign                  # the same-named manual peer was not ours: untouched
    assert not [p for p in w.rows(WgPlacement) if p.peer_id not in {x.id for x in w.rows(WgPeer)}]
    assert len(w.rows(WgServer)) == 2                                        # the routers themselves stay


def test_a_customer_with_wireguard_and_several_panel_protocols_leaves_nothing_behind_and_shared_infrastructure_stays(w):
    alice = w.customer("alice", wireguard=True, panels=(0, 1), protocols=("vless", "vmess", "trojan"))
    carol = w.customer("carol", panels=(0,), protocols=("vless",))
    for panel in w.panels.values():
        assert "alice" in panel.clients
    refs = [a.subscription_ref for a in w.rows(RasAssignment) if a.customer_id == alice["id"] and a.subscription_ref]
    out = w.delete(alice).json()
    assert out["deleted"] == 1 and out["pending"] == []
    for panel in w.panels.values():
        assert "alice" not in panel.clients and [i for i in panel.inbounds if i["remark"] == "ap-main"]       # the shared inbound survives
    assert "carol" in w.panels[w.panel_ids[0]].clients and w.gone(alice) and not w.gone(carol)
    assert not [a for a in w.rows(RasAssignment) if a.customer_id == alice["id"]]
    assert not [p for p in w.rows(WgPeer) if p.customer_id == alice["id"]]
    assert all(not r.peers for r in w.routers.values())
    assert all(ref not in w.app.state.directory.secrets.names() for ref in refs)
    trail = [a.action for a in w.rows(AuditEvent)]
    assert {"customer.delete_started", "customer.delete_done", "customer.delete"} <= set(trail)


def test_a_customer_with_no_backend_assignments_is_deleted_immediately_and_unknown_ids_are_harmless(w):
    plain = w.customer("plain")
    other = w.customer("other", wireguard=True)
    out = w.http.post("/api/customers/delete", headers=w.auth, json={"ids": [plain["id"], "no-such-id"], "confirm": True}).json()
    assert out["deleted"] == 2 and out["pending"] == []                      # an id that is already gone is "deleted": the call is idempotent
    assert w.gone(plain) and not w.gone(other) and all(len(r.peers) == 1 for r in w.routers.values())


def test_a_session_that_is_open_gets_one_disconnect_and_the_customer_is_still_deleted(w):
    alice = w.customer("alice")
    with w.app.state.sessions() as db:
        db.add(RadiusSession(id="s" * 36, customer_id=alice["id"], nas_id="n", boot_id=1, acct_session_id="x", attempt_key="x", state="open", username="alice"))
        db.commit()
    asked = []

    class Management:
        def disconnect(self, actor, session_id):
            asked.append(session_id)
            return {"ok": True}

    w.app.state.removal.management = Management()
    out = w.delete(alice).json()
    assert asked == ["s" * 36] and out["deleted"] == 1 and out["results"][0]["sessions_left"] == 0 and w.gone(alice)
    again = w.customer("again")
    with w.app.state.sessions() as db:
        db.add(RadiusSession(id="t" * 36, customer_id=again["id"], nas_id="n", boot_id=1, acct_session_id="y", attempt_key="y", state="open", username="again"))
        db.commit()

    class Down:
        def disconnect(self, actor, session_id):
            raise ValueError("disconnect_failed")

    w.app.state.removal.management = Down()
    out = w.delete(again).json()
    assert out["deleted"] == 1 and out["results"][0]["sessions_left"] == 1 and w.gone(again)       # reported, never a reason to keep the account


# ------------------------------------------------------------------------------------------------------------- failures and retry

def test_an_unreachable_router_leaves_a_recoverable_pending_deletion_that_a_retry_finishes(w):
    alice = w.customer("alice", wireguard=True)
    broken = w.routers[w.servers[1]["id"]]
    real_read = broken.read

    def down():
        raise ValueError("router_unreachable")                              # what the RouterOS API adapter raises for a connection failure

    broken.read = down
    out = w.delete(alice).json()
    assert out["deleted"] == 0 and len(out["pending"]) == 1
    failed = out["pending"][0]["failed"]
    assert failed == [{"kind": "wireguard", "target": "r2", "detail": "router_unreachable"}]          # only the router that said no is named
    assert not w.gone(alice) and w.status(alice) == "deleting"
    with w.app.state.policy.store.atomic():
        from ng.timeutil import utcnow
        decision, _customer = w.app.state.policy._policy("alice", None, utcnow())
    assert decision.allowed is False and decision.deny_reason == "disabled"                                                # nor a new VPN session
    assert w.post("/api/customers/" + alice["id"], {"status": "active"}).json()["detail"] == "customer_deleting"
    assert w.post("/api/wireguard/peers", {"group_id": w.wg["id"], "name": "again", "customer_id": alice["id"]}).json()["detail"] == "customer_deleting"
    assert w.post(f"/api/ras/endpoint/{w.panel_ids[0]}/assignments", {"customer_id": alice["id"], "protocol": "vless"}).json()["detail"] == "customer_deleting"
    listed = w.http.get("/api/customers", headers=w.auth, params={"status": "deleting"}).json()
    assert listed["total"] == 1 and listed["items"][0]["status"] == "deleting"
    assert "delete_pending" in " ".join(a.action for a in w.rows(AuditEvent))
    broken.read = real_read
    again = w.delete(alice).json()
    assert again["deleted"] == 1 and again["pending"] == [] and w.gone(alice)
    assert all(not r.peers for r in w.routers.values())


def test_an_unreachable_panel_keeps_the_customer_and_a_partial_cleanup_resumes_without_touching_what_is_done(w):
    alice = w.customer("alice", wireguard=True, panels=(0, 1), protocols=("vless", "vmess"))
    w.panels[w.panel_ids[1]].down = True
    out = w.delete(alice).json()
    assert out["deleted"] == 0 and [f["kind"] for f in out["pending"][0]["failed"]] == ["sanaei", "sanaei"] or out["pending"][0]["failed"]
    assert {f["target"] for f in out["pending"][0]["failed"]} == {"p2"}
    assert "alice" not in w.panels[w.panel_ids[0]].clients and all(not r.peers for r in w.routers.values())       # the reachable parts are already done
    assert not w.gone(alice) and w.status(alice) == "deleting"
    events_before = len(w.panels[w.panel_ids[0]].events)
    w.panels[w.panel_ids[1]].down = False
    again = w.delete(alice).json()
    assert again["deleted"] == 1 and w.gone(alice) and "alice" not in w.panels[w.panel_ids[1]].clients
    assert len(w.panels[w.panel_ids[0]].events) == events_before             # the first panel was not contacted again


def test_a_router_without_write_approval_is_named_and_the_customer_waits(w):
    alice = w.customer("alice", wireguard=True)
    with w.app.state.sessions() as db:
        db.get(WgServer, w.servers[0]["id"]).write_approved_at = None
        db.commit()
    out = w.delete(alice).json()
    assert out["pending"][0]["failed"][0]["detail"] == "write_not_approved" and not w.gone(alice)


def test_a_panel_client_that_is_not_ours_is_never_removed_and_keeps_the_customer_pending(w):
    alice = w.customer("alice", panels=(0,))
    w.panels[w.panel_ids[0]].clients["alice"]["client"]["comment"] = "hand-made"
    out = w.delete(alice).json()
    assert out["pending"][0]["failed"][0]["detail"] == "remote_ownership_mismatch" and "alice" in w.panels[w.panel_ids[0]].clients and not w.gone(alice)


# ------------------------------------------------------------------------------------------------------------- scope and permissions

def test_bulk_deletion_touches_exactly_the_selected_customers(w):
    first, second, third, kept = (w.customer(n, wireguard=True, panels=(0,)) for n in ("c1", "c2", "c3", "kept"))
    w.panels[w.panel_ids[0]].clients["c2"]["client"]["comment"] = "hand-made"           # one of the three cannot be cleaned
    out = w.delete(first, second, third).json()
    assert out["deleted"] == 2 and [p["username"] for p in out["pending"]] == ["c2"]
    assert w.gone(first) and w.gone(third) and not w.gone(second) and not w.gone(kept)
    assert w.status(kept) == "active" and "kept" in w.panels[w.panel_ids[0]].clients
    assert {p.customer_id for p in w.rows(WgPeer)} == {kept["id"]}           # c2's peer is already gone (cleanup resumes from there), kept's is untouched


def test_only_the_owner_can_delete_and_the_old_blockers_and_confirmation_questions_are_gone(w):
    alice = w.customer("alice", wireguard=True)
    w.app.state.directory.create_admin("op", "op-password", "operator")
    op = {"Authorization": "Bearer " + w.http.post("/api/login", json={"username": "op", "password": "op-password"}).json()["token"]}
    assert w.delete(alice, who=op).status_code == 403 and not w.gone(alice)
    assert w.http.post("/api/customers/delete", headers=w.auth, json={"ids": [alice["id"]]}).json()["detail"] == "confirm_required"
    assert w.http.post("/api/customers/delete", headers=w.auth, json={"ids": [], "confirm": True}).json()["detail"] == "nothing_selected"
    assert w.delete(alice).json()["deleted"] == 1 and w.gone(alice)           # a customer with a live WireGuard peer no longer blocks


def test_the_purge_route_uses_the_same_cleanup(w):
    alice = w.customer("alice", wireguard=True)
    done = w.post(f"/api/customers/{alice['id']}/purge", {"confirm": True}).json()
    assert done["purged"] is True and done["state"] == "deleted" and w.gone(alice) and all(not r.peers for r in w.routers.values())


def test_a_customer_whose_deletion_has_started_cannot_log_in_to_the_app_or_keep_using_a_token(tmp_path):
    from tests.test_client_api import World as AppWorld
    app = AppWorld(tmp_path)
    ident = app.customer("zed")
    tokens = app.tokens("zed")
    assert app.http.get("/api/client/v1/sync", headers=app.auth(tokens)).status_code == 200
    with app.app.state.sessions() as db:
        db.get(Customer, ident).status = "deleting"
        db.commit()
    assert app.login("zed").status_code == 401
    assert app.http.get("/api/client/v1/sync", headers=app.auth(tokens)).status_code == 401
    assert app.http.post("/api/client/v1/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401


def test_a_failure_is_reported_as_a_code_never_as_router_or_panel_text():
    from ng.domain.customer_removal import reason
    assert reason(ValueError("router_unreachable")) == "router_unreachable" and reason(ValueError("write_not_approved")) == "write_not_approved"
    assert reason(OSError("10.0.0.1 secret-text")) == "unreachable" and reason(TimeoutError()) == "unreachable"
    assert reason(ValueError("no such item 10.0.0.1 token=abc")) == "failed" and reason(RuntimeError("x" * 500)) == "failed"
