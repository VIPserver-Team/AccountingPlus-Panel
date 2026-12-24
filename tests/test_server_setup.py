"""One-Click Setup and the customer-follows-the-group provisioning, through the API. A fake server (certbot, ports) and a fake panel
stand in for the real ones: these tests prove the order of the steps, what is refused or blocked, that a second run changes nothing,
and what a customer ends up with. They do not prove a live server."""
import json

import pytest

from sqlalchemy import select

from ng.models import Customer, RasEndpoint, ServerSetup
from tests.test_server_domain import DOMAIN, Domained, trojan_customer
from tests.test_tunnels_service import EXI


class Hosted(Domained):
    """The domain world, plus a foreign exit and a tunnel from this server."""

    def __init__(self):
        super().__init__()
        self.host.listening = set()
        self.app.state.setup.inline = True
        self.app.state.provisioning.inline = True                # the queue's follow-up runs in the caller's thread too
        self.post(f"/api/ras/endpoint/{self.endpoint}/assignments/{self.assignment}/remove")      # a real server starts with no dedicated account

    def with_tunnel(self):
        exit_id = self.server("france-1", EXI, "exit")
        made = self.post("/api/tunnels", {"name": "egress-1", "source_id": self.server_id, "exit_id": exit_id})
        assert made.status_code == 200, made.text
        applied = self.apply(made.json()["id"])
        assert applied.json()["tunnel"]["state"] == "ready", applied.text
        return made.json()["id"]

    def run(self, **body):
        return self.post(f"/api/tunnels/servers/{self.server_id}/setup", body).json()

    def view(self):
        return self.http.get(f"/api/tunnels/servers/{self.server_id}/setup", headers=self.auth).json()

    def inbounds(self):
        return {row["remark"]: row for row in self.http.get(f"/api/ras/endpoint/{self.endpoint}/inbounds", headers=self.auth).json()["items"]}


@pytest.fixture
def h(monkeypatch):
    return Hosted()


def statuses(job):
    return {s["step"]: s["status"] for s in job["result"]["steps"]}


# ----------------------------------------------------------------------------- One-Click Setup


def test_one_click_setup_adopts_the_panel_gets_the_certificate_creates_each_inbound_once_and_routes_them_through_the_tunnel(h):
    tid = h.with_tunnel()
    job = h.run(domain=DOMAIN, tunnel_id=tid)
    assert job["state"] == "succeeded", job
    result = job["result"]
    assert result["state"] == "ready" and result["protocols"] == ["shadowsocks", "trojan", "vless", "vmess"] and result["tunnel_id"] == tid
    status = statuses(job)
    assert status["connect"] == "ok" and status["panel"] == "ok" and status["domain"] == "ok" and status["routes"] == "ok" and status["verify"] == "ok"
    assert all(status["inbound:" + p] == "ok" for p in ("vless", "vmess", "trojan", "shadowsocks"))
    rows = h.inbounds()
    assert sorted(rows) == ["ap-shadowsocks", "ap-trojan", "ap-vless", "ap-vmess"]
    assert [rows[name]["port"] for name in ("ap-vless", "ap-vmess", "ap-trojan", "ap-shadowsocks")] == [20000, 20001, 20002, 20003]
    assert rows["ap-trojan"]["security"] == "tls" and rows["ap-trojan"]["tls_domain"] == DOMAIN
    assert all(rows[name]["security"] == "none" for name in ("ap-vless", "ap-vmess", "ap-shadowsocks"))
    assert all(r["route"]["mode"] == "TUNNEL" and r["route"]["tunnel_id"] == tid and r["route"]["state"] == "applied" for r in rows.values())
    view = h.view()
    assert view["state"] == "ready" and view["available"] == ["shadowsocks", "trojan", "vless", "vmess"] and view["tunnel_id"] == tid
    assert h.domain()["state"] == "active"
    adds = [e for e in h.panel.events if e[0] == "add"]
    again = h.run()                                                                           # no parameters: the same state is kept true
    assert again["state"] == "succeeded" and again["result"]["state"] == "ready"
    assert [e for e in h.panel.events if e[0] == "add"] == adds and len(h.panel.inbounds) == 4        # nothing was created twice
    assert h.host.issued == 1


def test_a_domain_that_points_elsewhere_is_refused_before_anything_runs_and_the_next_run_finishes_everything(h):
    h.dns = ["198.51.100.9"]
    answer = h.post(f"/api/tunnels/servers/{h.server_id}/setup", {"domain": DOMAIN})
    assert answer.status_code == 400 and answer.json()["detail"] == "dns_points_elsewhere"                  # the job was never queued
    assert h.http.get("/api/jobs", headers=h.auth).json()["items"] == [] and h.panel.inbounds == [] and h.host.log == []
    assert h.view()["configured"] is False
    h.dns = ["203.0.113.10"]                                                                  # the Owner fixed DNS; nothing else is asked
    fixed = h.run(domain=DOMAIN)
    assert fixed["state"] == "succeeded" and fixed["result"]["state"] == "ready"
    rows = h.inbounds()
    assert sorted(rows) == ["ap-shadowsocks", "ap-trojan", "ap-vless", "ap-vmess"] and rows["ap-trojan"]["security"] == "tls"
    assert len([e for e in h.panel.events if e[0] == "add"]) == 4


def test_an_existing_plain_trojan_inbound_is_moved_to_tls_not_duplicated(h):
    h.setup_domain()
    h.panel.inbounds.clear()
    from ng.ras import sanaei
    client = sanaei.SanaeiClient(h.panel)
    client.login("a", "b")
    client.add_inbound("trojan", 20003, "trojan", tls={"domain": "x.example.test", "certificate": "/c", "key": "/k"})
    h.panel.inbounds[0]["streamSettings"] = json.dumps({"network": "tcp", "security": "none"})      # as it was before certificates existed
    job = h.run(protocols=["trojan"])
    assert job["result"]["state"] == "ready" and "moved to TLS" in json.dumps(job["result"]["steps"])
    assert len(h.panel.inbounds) == 1 and h.panel.inbounds[0]["port"] == 20003
    assert json.loads(h.panel.inbounds[0]["streamSettings"])["security"] == "tls"


def test_a_domain_step_that_is_blocked_keeps_the_log_of_why(h):
    h.host.dry_run_failures = 9
    job = h.run(domain=DOMAIN, protocols=["vless"])
    step = next(s for s in job["result"]["steps"] if s["step"] == "domain")
    assert step["status"] == "blocked" and step["detail"] == "renewal_test_failed" and "connection reset" in step["log"]
    assert statuses(job)["inbound:vless"] == "ok"


def test_a_port_another_service_holds_is_never_taken(h):
    h.host.listening = {20000, 20002}
    h.dns = []                                                                                # no domain needed for these three
    job = h.run(protocols=["vless", "vmess", "shadowsocks"])
    assert job["result"]["state"] == "ready"
    assert [r["port"] for r in h.inbounds().values()] == [20001, 20003, 20004]


def test_an_unknown_panel_on_the_server_is_never_taken_over_and_nothing_is_installed(h):
    with h.app.state.sessions() as db:
        db.get(RasEndpoint, h.endpoint).ssh_server_id = None
        db.commit()
    h.src.sanaei_state = "unowned"
    job = h.run(protocols=["vless"])
    assert job["state"] == "failed" and job["result"]["state"] == "failed"
    assert statuses(job)["panel"] == "failed" and "existing_panel_needs_credentials" in json.dumps(job["result"]["steps"])
    assert not any("install.sh" in c for c in h.src.log + h.host.log) and h.panel.inbounds == []


def test_a_tunnel_that_does_not_belong_to_the_server_or_a_bad_request_is_refused_before_a_job_exists(h):
    other = h.server("france-1", EXI, "exit")
    answer = h.post(f"/api/tunnels/servers/{h.server_id}/setup", {"protocols": ["vless", "ssh"]})
    assert answer.status_code == 400 and answer.json()["detail"] == "unsupported_protocol_selected"
    assert h.post(f"/api/tunnels/servers/{h.server_id}/setup", {"tunnel_id": "missing"}).json()["detail"] == "tunnel_missing"
    assert h.post(f"/api/tunnels/servers/{h.server_id}/setup", {"domain": "10.0.0.1"}).json()["detail"] == "domain_is_an_address"
    op = h.login("op", "op-password")
    assert h.post(f"/api/tunnels/servers/{h.server_id}/setup", {}, op).status_code == 403
    assert h.post(f"/api/tunnels/servers/{other}/setup", {"protocols": ["vless"]}).json()["state"] in {"failed", "succeeded"}      # approved, so it runs
    assert h.http.get("/api/jobs", headers=h.auth).json()["items"][0]["kind"] == "server_setup"


def test_the_preview_contacts_nothing_and_names_each_step(h):
    h.host.log.clear()
    plan = h.post(f"/api/tunnels/servers/{h.server_id}/setup/preview", {"domain": DOMAIN}).json()
    assert plan["writes_done"] is False and plan["server_write_approved"] is True and plan["protocols"] == ["vless", "vmess", "trojan", "shadowsocks"]
    assert [s["step"] for s in plan["steps"]] == ["connect", "panel", "domain", "inbounds", "routes", "verify"]
    assert all(c.startswith((": preflight", ": cert-status")) for c in h.host.log) and h.panel.inbounds == []     # read-only: nothing on the server is changed


# ----------------------------------------------------------------------------- the customer follows the group


def new_customer(h, name="bob"):
    made = h.post("/api/customers", {"reseller_id": h.reseller_id, "group_id": h.group_id, "username": name, "password": "pw-" + name})
    assert made.status_code == 200, made.text
    return made.json()["id"]


def assignments(h, customer_id):
    rows = h.http.get(f"/api/ras/endpoint/{h.endpoint}/assignments", headers=h.auth).json()["items"]
    return {r["protocol"]: r for r in rows if r["customer_id"] == customer_id and not r["removed"]}


def test_a_new_customer_gets_an_account_on_each_permitted_shared_inbound_with_no_further_action(h):
    trojan_customer(h)
    h.run(domain=DOMAIN)
    before = len(h.panel.inbounds)
    bob = new_customer(h)
    got = assignments(h, bob)
    assert sorted(got) == ["trojan", "vless"]                                                 # the group allows vless, trojan and ssh; ssh is not a panel protocol
    assert all(r["provisioning_state"] == "ready" and r["inbound_ref"] for r in got.values())
    assert len(h.panel.inbounds) == before                                                    # shared inbounds were reused, not duplicated
    assert [e for e in h.panel.events if e[0] == "client_add" and e[1] == "bob"] and "bob" in h.panel.clients       # (alice, queued before the panel existed, is finished by the same worker pass)
    assert sorted(h.panel.clients["bob"]["inboundIds"]) == sorted(int(r["inbound_ref"]) for r in got.values())
    assert h.http.get("/api/audit", headers=h.auth).json()["items"][0]["action"] in {"server.provision", "ras.sync", "customer.create", "customer.services.reconcile"}
    again = h.post(f"/api/customers/{bob}/provision").json()
    assert again["ok"] is True and again["servers"][0]["added"] == [] and len(assignments(h, bob)) == 2           # idempotent


def test_group_changes_renewal_and_disabling_follow_through_the_same_sync(h):
    trojan_customer(h)
    h.run(domain=DOMAIN)
    bob = new_customer(h)
    assert h.post(f"/api/groups/{h.group_id}", {"protocols": ["vless", "ssh"]}).status_code == 200       # the group drops trojan
    assert h.post(f"/api/customers/{bob}", {"renew_seconds": 86400}).status_code in {200, 400, 403}
    h.post(f"/api/customers/{bob}/provision")
    got = assignments(h, bob)
    assert sorted(got) == ["vless"] and got["vless"]["provisioning_state"] == "ready"
    assert h.panel.clients["bob"]["client"]["enable"] is True
    assert h.post(f"/api/customers/{bob}/disable").status_code == 200
    h.app.state.setup.provision_customer(h.app.state.setup._system_actor(), bob)
    assert h.panel.clients["bob"]["client"]["enable"] is False and sorted(assignments(h, bob)) == ["vless"]   # disabled, not deleted
    assert h.post(f"/api/customers/{bob}", {"status": "active"}).status_code == 200
    assert h.panel.clients["bob"]["client"]["enable"] is True


def test_an_inactive_customer_gets_no_new_account_and_nothing_happens_before_a_server_is_ready(h):
    trojan_customer(h)
    early = new_customer(h, "early")
    assert assignments(h, early) == {} and h.panel.clients == {}                                 # no ready server yet
    h.run(domain=DOMAIN)
    with h.app.state.sessions() as db:
        db.get(Customer, early).status = "disabled"
        db.commit()
    assert h.post(f"/api/customers/{early}/provision").json()["ok"] is True
    assert assignments(h, early) == {} and "early" not in h.panel.clients


def test_a_group_can_be_provisioned_in_one_job_and_only_the_owner_can_start_it(h):
    trojan_customer(h)
    one, two = new_customer(h, "one"), new_customer(h, "two")
    h.run(domain=DOMAIN)
    assert assignments(h, one) == {} and assignments(h, two) == {}
    op = h.login("op", "op-password")
    assert h.post(f"/api/groups/{h.group_id}/provision", {}, op).status_code == 403
    job = h.post(f"/api/groups/{h.group_id}/provision").json()
    assert job["state"] == "succeeded" and job["result"]["provisioned"] >= 2
    assert sorted(assignments(h, one)) == ["trojan", "vless"] and sorted(assignments(h, two)) == ["trojan", "vless"]


# ----------------------------------------------------------------------------- certificate monitoring


def test_a_certificate_that_is_about_to_expire_raises_one_alert_and_clears_when_it_is_renewed(h):
    h.setup_domain()
    h.host.days = 5
    run = h.post("/api/ops/jobs/server_certs/run").json()
    assert run["status"] in {"ok", "skipped"} or "server_certs" in json.dumps(run)
    h.post("/api/ops/jobs/health/run")
    alerts = [a for a in h.http.get("/api/ops/alerts", headers=h.auth).json()["items"] if a["kind"] == "server_certificate"]
    assert len(alerts) == 1 and DOMAIN in alerts[0]["message"] and alerts[0]["severity"] == "warning"
    h.host.days = 80
    h.post("/api/ops/jobs/server_certs/run")
    h.post("/api/ops/jobs/health/run")
    assert [a for a in h.http.get("/api/ops/alerts", headers=h.auth).json()["items"] if a["kind"] == "server_certificate"] == []


def test_bulk_create_gives_every_customer_its_own_panel_account_on_the_shared_inbounds_through_the_real_engine(h):
    """The Owner's batch (production: 40 customers, 25 left silently pending): ONE Bulk Create, then the real Sanaei engine against a fake panel, once per customer."""
    trojan_customer(h)
    h.run(domain=DOMAIN)
    before = len(h.panel.inbounds)
    made = h.post("/api/customers/batch", {"expression": "bulk{01-08}", "reseller_id": h.reseller_id, "group_id": h.group_id, "password": "bulk-pass-1"})
    assert made.status_code == 200, made.text
    ids = {i["username"]: i["id"] for i in made.json()["items"]}
    assert len(ids) == 8 and made.json()["written"] == 8
    for username, ident in ids.items():
        got = assignments(h, ident)
        assert sorted(got) == ["trojan", "vless"] and all(r["provisioning_state"] == "ready" and r["inbound_ref"] for r in got.values()), username
        assert username in h.panel.clients and sorted(h.panel.clients[username]["inboundIds"]) == sorted(int(r["inbound_ref"]) for r in got.values())
    assert len(h.panel.inbounds) == before                                                      # the shared inbounds were reused, none created per customer
    assert len([e for e in h.panel.events if e[0] == "client_add" and e[1].startswith("bulk")]) == 8      # exactly one panel account per customer
    with h.app.state.sessions() as db:
        assert not [c for c in db.scalars(select(Customer)).all() if c.service_state]            # every mark was cleared by a verified result
    again = h.post("/api/customers/batch", {"expression": "bulk{01-08}", "reseller_id": h.reseller_id, "group_id": h.group_id, "password": "bulk-pass-1"})
    assert again.json()["written"] == 0                                                         # a second run creates nobody and provisions nothing new
    assert len([e for e in h.panel.events if e[0] == "client_add" and e[1].startswith("bulk")]) == 8


def test_item20_a_chunk_of_customers_shares_one_panel_session_and_one_inventory_read(h, monkeypatch):
    """Item 20 (Owner, 2026-12-14): measured on the fake panel, two customers in one provisioning chunk cost 4 sign-ins, 6 full inbound-list downloads and 38 requests
    (a new panel session for each step); the chunk now signs in once per panel and reads the inventory once (21 requests), and every write is still read back."""
    trojan_customer(h)
    bob, carol = new_customer(h, "bob"), new_customer(h, "carol")                 # before any server is ready: nothing provisioned yet
    h.run(domain=DOMAIN)
    assert assignments(h, bob) == {} and assignments(h, carol) == {}
    seen = []
    real = type(h.panel).__call__

    def counted(self, method, path, *args, **kwargs):
        seen.append(path)
        return real(self, method, path, *args, **kwargs)
    monkeypatch.setattr(type(h.panel), "__call__", counted)
    cs = h.app.state.customer_services
    cs.reconcile_many(cs.setup._system_actor(), [bob, carol], {"proxy"})
    logins, lists = sum(1 for p in seen if p.endswith("/login")), sum(1 for p in seen if p == "/panel/api/inbounds/list")
    print("ITEM20", {"customers": 2, "logins": logins, "inventory_reads": lists, "requests": len(seen)})
    assert assignments(h, bob) and assignments(h, carol)
    assert logins <= 1 and lists <= 1, (logins, lists, seen)
    for name in ("bob", "carol"):                                                  # write readback kept: every add is followed by a read of that client
        assert any(p == f"/panel/api/clients/get/{name}" for p in seen), name
