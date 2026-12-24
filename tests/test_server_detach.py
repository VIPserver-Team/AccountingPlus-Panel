"""Removing a server from AccountingPlus (Issues 4 and 6): always possible, local by default, archived first, and never silent about the remote side.

What is proven here: an unreachable server with customers, tunnels and routes still goes; the server is not contacted unless the Owner asks for remote removal; customers stay in the
central database; nothing dangles (placements, routes, tunnel records, group pins, set-up rows, delegated access); the archive holds what is needed to rebuild by hand and is
readable only by the Owner through a reference its own audit event names; a wrong name changes nothing; only the Owner may do it; the same call twice is harmless.
Not proven: a real server (the fixtures are the in-process fakes the rest of the suite uses)."""
import json

import pytest

from ng.models import AuditEvent, Customer, Group, RasAssignment, RasEndpoint, RasInboundRoute, RasRoute, ServerAssignment, ServerDomain, ServerSetup, Tunnel, TunnelServer
from tests.test_server_domain import Domained
from tests.test_tunnels_service import EXI, SRC


class Down:
    """A server that is switched off: every command raises, like a refused or timed-out SSH connection."""
    log: list = []

    def __call__(self, *args, **kwargs):
        raise OSError("connection timed out")


class Lab(Domained):
    def __init__(self):
        super().__init__()
        self.exit_id = self.server("france-1", EXI, "exit")
        made = self.post("/api/tunnels", {"name": "egress-1", "source_id": self.server_id, "exit_id": self.exit_id})
        assert made.status_code == 200, made.text
        self.tunnel_id = made.json()["id"]
        assert self.post(f"/api/ras/endpoint/{self.endpoint}/assignments/{self.assignment}/route", {"mode": "TUNNEL", "tunnel_id": self.tunnel_id}).status_code == 200
        with self.app.state.sessions() as db:
            db.get(Group, self.group_id).proxy_endpoint_id = self.endpoint
            db.add(ServerAssignment(id="sa-server", kind="server", target_id=self.server_id, reseller_id=self.reseller_id))
            db.add(ServerAssignment(id="sa-panel", kind="panel", target_id=self.endpoint, reseller_id=self.reseller_id))
            db.commit()

    def preview(self, server_id=None):
        return self.post(f"/api/tunnels/servers/{server_id or self.server_id}/detach/preview")

    def detach(self, name="iran-1", destroy=False, server_id=None, auth=None):
        return self.http.post(f"/api/tunnels/servers/{server_id or self.server_id}/detach", headers=auth or self.auth, json={"confirm_name": name, "destroy_remote": destroy})

    def result(self, answer):
        assert answer.status_code in (200, 202), answer.text
        job = self.http.get("/api/jobs/" + answer.json()["id"], headers=self.auth).json()
        return job["result"] if job.get("result") is not None else job

    def counts(self):
        with self.app.state.sessions() as db:
            return {"servers": db.query(TunnelServer).count(), "panels": db.query(RasEndpoint).count(), "assignments": db.query(RasAssignment).count(),
                    "tunnels": db.query(Tunnel).count(), "routes": db.query(RasRoute).count() + db.query(RasInboundRoute).count(), "customers": db.query(Customer).count()}


@pytest.fixture
def lab(monkeypatch):
    return Lab()


def test_the_preview_counts_what_goes_what_stays_and_contacts_nothing(lab):
    before = len(lab.host.log)
    plan = lab.preview().json()
    assert plan["server"]["name"] == "iran-1" and plan["blockers"] == [] and plan["writes_done"] is False
    assert plan["local"]["customer_placements"] == 1 and plan["local"]["customers_affected"] == 1 and len(plan["local"]["panels"]) == 1
    assert [t["name"] for t in plan["local"]["tunnels"]] == ["egress-1"] and plan["local"]["routes_cleared"] == 1 and plan["local"]["pinned_groups"] == 1
    assert plan["remote"]["optional"] is True and plan["remote"]["default"] is False and "customers_and_their_central_accounts" in plan["keeps"]
    assert len(lab.host.log) == before and lab.counts()["servers"] == 2


def test_an_unreachable_server_with_customers_tunnels_and_routes_is_removed_locally_without_being_contacted(lab):
    lab.hosts[SRC] = Down()
    lab.hosts[EXI] = Down()
    done = lab.result(lab.detach())
    assert done["ok"] is True and done["already_removed"] is False and done["remote"]["requested"] is False and done["remote"]["done"] is False
    assert [s["step"] for s in done["steps"]] == ["check", "archive", "placements", "remote", "records"] and done["steps"][3]["status"] == "skipped"
    after = lab.counts()
    assert after == {"servers": 1, "panels": 0, "assignments": 0, "tunnels": 0, "routes": 0, "customers": after["customers"]} and after["customers"] >= 1
    with lab.app.state.sessions() as db:                                                   # nothing dangles
        assert db.get(Customer, lab.customer["id"]) is not None and db.get(Group, lab.group_id).proxy_endpoint_id is None
        assert db.query(ServerSetup).count() == 0 and db.query(ServerDomain).count() == 0
        assert db.query(ServerAssignment).filter(ServerAssignment.target_id.in_([lab.server_id, lab.endpoint])).count() == 0
        assert db.get(TunnelServer, lab.exit_id) is not None                               # the other server is not touched


def test_the_archive_holds_what_is_needed_to_rebuild_and_only_the_owner_can_read_it_through_its_own_reference(lab):
    done = lab.result(lab.detach())
    ref = done["archive"]["ref"]
    got = lab.http.get("/api/tunnels/server-archives/" + ref, headers=lab.auth)
    assert got.status_code == 200 and got.headers["cache-control"] == "no-store"
    body = got.json()
    assert body["server"]["name"] == "iran-1" and body["panels"][0]["name"] == "sanaei-lab" and body["panels"][0]["panel_login"]          # the stored panel login travels, encrypted at rest
    assert [a["customer_id"] for a in body["assignments"]] == [lab.customer["id"]] and body["tunnels"][0]["name"] == "egress-1" and "token_ref" not in body["tunnels"][0]
    stored = lab.app.state.directory.secrets.get(ref)                                                      # what the secret store really holds: sealed, not readable
    login = body["panels"][0]["panel_login"]
    assert stored.startswith(b"NGCRD1") and b"iran-1" not in stored and b"sanaei-lab" not in stored
    assert all(str(value).encode() not in stored for value in (login.values() if isinstance(login, dict) else [login]) if len(str(value)) > 3)
    assert body["pinned_groups"] == [lab.group_id] and len(body["routes"]) == 1
    assert lab.http.get("/api/tunnels/server-archives/" + "0" * 36, headers=lab.auth).status_code == 400          # a reference no detach event names is unreachable
    assert lab.http.get("/api/tunnels/server-archives/" + ref).status_code == 401
    with lab.app.state.sessions() as db:
        event = [json.loads(e.detail) for e in db.query(AuditEvent).filter(AuditEvent.action == "server.detach").all()]
    assert len(event) == 1 and event[0]["archive"] == ref and event[0]["destroy_remote"] is False and event[0]["name"] == "iran-1"
    assert "secret" not in json.dumps(event[0]) and "password" not in json.dumps(event[0])                   # the audit line carries no credential


def test_a_wrong_name_changes_nothing_and_the_same_call_twice_is_harmless(lab):
    before = lab.counts()
    assert lab.detach(name="iran-2").status_code == 400
    assert lab.counts() == before
    lab.result(lab.detach())
    again = lab.result(lab.detach())
    assert again["ok"] is True and again["already_removed"] is True


def test_only_the_owner_can_detach_a_server(lab):
    lab.app.state.directory.create_admin("isp-admin", "isp-admin-password-1", "reseller_admin", lab.reseller_id)
    isp = lab.login("isp-admin", "isp-admin-password-1")
    before = lab.counts()
    assert lab.detach(auth=isp).status_code in (401, 403)
    assert lab.http.post(f"/api/tunnels/servers/{lab.server_id}/detach/preview", headers=isp).status_code in (401, 403)
    assert lab.counts() == before


def test_remote_removal_is_only_attempted_when_asked_and_an_unreachable_server_does_not_stop_the_local_removal(lab):
    lab.hosts[SRC] = Down()
    lab.hosts[EXI] = Down()
    done = lab.result(lab.detach(destroy=True))
    assert done["ok"] is True and done["remote"]["requested"] is True and done["remote"]["done"] is False and done["remote"]["reason"] in {"server_unreachable", "write_not_approved"}
    assert next(s for s in done["steps"] if s["step"] == "remote")["status"] == "failed"
    assert lab.counts()["servers"] == 1 and lab.counts()["panels"] == 0 and lab.counts()["assignments"] == 0


def test_a_server_with_a_panel_that_has_many_customers_is_not_blocked(lab):
    with lab.app.state.sessions() as db:
        template = db.get(Customer, lab.customer["id"])
        for n in range(300):
            row = Customer(**{c.key: getattr(template, c.key) for c in Customer.__table__.columns})
            row.id, row.username = f"bulk{n:04d}".ljust(32, "0")[:32], f"bulk{n:04d}"
            db.add(row)
            db.flush()
            db.add(RasAssignment(id=f"asg{n:04d}".ljust(32, "0")[:32], endpoint_id=lab.endpoint, customer_id=row.id, protocol="vless"))
        db.commit()
    assert lab.preview().json()["local"]["customer_placements"] == 301
    assert lab.result(lab.detach())["ok"] is True
    assert lab.counts()["assignments"] == 0 and lab.counts()["customers"] >= 301


def test_one_panel_can_be_removed_while_its_server_stays_and_the_panel_is_never_contacted(lab):
    lab.hosts[SRC] = Down()
    plan = lab.post(f"/api/ras/endpoint/{lab.endpoint}/detach/preview").json()
    assert plan["panel"]["name"] == "sanaei-lab" and plan["local"]["customer_placements"] == 1 and plan["local"]["pinned_groups"] == 1
    assert lab.http.post(f"/api/ras/endpoint/{lab.endpoint}/detach", headers=lab.auth, json={"confirm_name": "wrong"}).status_code == 400
    answer = lab.http.post(f"/api/ras/endpoint/{lab.endpoint}/detach", headers=lab.auth, json={"confirm_name": "sanaei-lab"})
    done = lab.result(answer)
    assert done["ok"] is True and done["remote"]["requested"] is False
    after = lab.counts()
    assert after["panels"] == 0 and after["assignments"] == 0 and after["servers"] == 2 and after["tunnels"] == 1 and after["customers"] >= 1       # the servers and the tunnel stay
    with lab.app.state.sessions() as db:
        assert db.get(Group, lab.group_id).proxy_endpoint_id is None
    again = lab.result(lab.http.post(f"/api/ras/endpoint/{lab.endpoint}/detach", headers=lab.auth, json={"confirm_name": "sanaei-lab"}))
    assert again["already_removed"] is True
