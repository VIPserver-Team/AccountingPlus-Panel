"""Taking a test server back, end to end: the real shell scripts run against a scratch root per server (stand-in tools), with the engines replaced by one that writes
files under the same names real engines use. What is proven: the order, the refusals, the backup before any removal, what stays, and the proof that a server is clean.
Not proven: any real distribution's tools or a real server; that is the first real run."""
import io
import json
import tarfile

import pytest

from ng.models import AuditEvent, Customer, RasAssignment, RasEndpoint, ServerDomain, ServerSetup, Tunnel, TunnelServer
from ng.tunnels import engines as engine_registry
from ng.tunnels import firewall as fw
from ng.tunnels import frp_egress as frp
from tests.sandbox_tools import SandboxHost
from tests.test_server_scripts import leftovers_of_old_tunnels
from tests.test_server_domain import Domained
from tests.test_tunnel_pool import FakeEngine
from tests.test_tunnels_service import EXI, SRC


class SandboxEngine(FakeEngine):
    """An engine that leaves, on both servers, the kind of files real engines leave: a directory under /opt/acctplus-* and a systemd unit."""

    fail_remove = False

    def _paths(self, spec):
        return f'"$ACCT_ROOT/opt/acctplus-{self.id}-egress/{spec.tunnel_id}"', f'"$ACCT_ROOT/etc/systemd/system/acctplus-{self.id}-{spec.tunnel_id[:8]}.service"'

    def install(self, source, exit_, spec, fresh=True):
        directory, unit = self._paths(spec)
        for run in (source, exit_):
            run(f"mkdir -p {directory} && echo cfg > {directory}/config && echo unit > {unit}", 20)
        return super().install(source, exit_, spec, fresh)

    def remove(self, source, exit_, spec):
        if self.fail_remove:
            return frp.Outcome(False, "egress_cleanup_failed")
        directory, unit = self._paths(spec)
        for run in (source, exit_):
            run(f"rm -rf {directory}; rm -f {unit}", 20)
        return super().remove(source, exit_, spec)


class Lab(Domained):
    def __init__(self, tmp, **tad):
        super().__init__()
        self.tad = SandboxHost(tmp / "tad", **{"ufw_active": True, **tad})
        self.vds = SandboxHost(tmp / "vds")
        self.hosts[SRC], self.hosts[EXI] = self.tad, self.vds
        self.tad.install_sanaei(domains=("v4b.example.com",))
        self.vds_id = self.server("france-1", EXI, "exit")
        self.post(f"/api/ras/endpoint/{self.endpoint}/assignments/{self.assignment}/remove")      # a test panel with no customer on it
        with self.app.state.sessions() as db:
            db.get(RasEndpoint, self.endpoint).credential_ref = None
            db.commit()

    def pool(self, *engines):
        made = self.post("/api/tunnels/pool", {"source_id": self.server_id, "exit_id": self.vds_id, "engines": [{"engine": e, "distance": i + 1, "ping_check": True} for i, e in enumerate(engines)]})
        assert made.status_code in (200, 202), made.text
        return made.json()

    def preview(self, server_id=None):
        return self.post(f"/api/tunnels/servers/{server_id or self.server_id}/decommission/preview")

    def decommission(self, server_id=None, name="iran-1"):
        return self.post(f"/api/tunnels/servers/{server_id or self.server_id}/decommission", {"confirm_name": name})

    def result(self, answer):
        assert answer.status_code in (200, 202), answer.text
        job = self.http.get("/api/jobs/" + answer.json()["id"], headers=self.auth).json()
        return job["result"] if job.get("result") is not None else job


@pytest.fixture
def lab(monkeypatch, tmp_path):
    for name in ("backhaul", "chisel"):
        monkeypatch.setitem(engine_registry.REGISTRY, name, SandboxEngine(name, ip="198.51.100.20"))
    return Lab(tmp_path)


def ours(host):
    return sorted(n for n in host.tree() if "acctplus" in n or "x-ui" in n or "letsencrypt" in n)


UNRELATED = {"etc/ssh/sshd_config", "home/other/notes.txt"}


def test_the_preview_reads_the_server_names_everything_and_writes_nothing(lab):
    lab.pool("backhaul", "chisel")
    before_tad, before_vds = lab.tad.tree(), lab.vds.tree()
    plan = lab.preview().json()
    assert plan["writes_done"] is False and plan["blockers"] == [] and plan["server"]["name"] == "iran-1"
    assert sorted(t["engine"] for t in plan["tunnels"]) == ["backhaul", "chisel"] and plan["removal"]["sanaei"] is True
    assert plan["removal"]["certificates"] == ["v4b.example.com"] and plan["inventory"]["sanaei_owned"] and "default_route_and_networking" in plan["keeps"]
    assert plan["inventory"]["xui_ports"] == [20001, 20002]
    assert lab.tad.tree() == before_tad and lab.vds.tree() == before_vds


def test_one_confirmation_backs_up_removes_everything_of_ours_proves_it_and_forgets_the_server(lab):
    lab.pool("backhaul", "chisel")
    ids = [t.id for t in _tunnels(lab)]
    leftovers_of_old_tunnels(lab.tad)                                                # services and folders of earlier tunnels whose records are gone
    assert ours(lab.tad) and ours(lab.vds)
    rules = fw.sanaei_rules(lab.server_id, [20001])
    lab.tad("" + fw.ensure_command(rules))                                       # a rule of ours that a Sanaei setup added
    assert any("acctplus" in line for line in _ufw(lab.tad))
    done = lab.result(lab.decommission())
    assert done["ok"] is True, done
    assert [s["step"] for s in done["steps"]] == ["check", "backup:iran-1", "backup:france-1", "sanaei", "panel_records", "tunnels", "orphans", "firewall", "verify", "record"]
    assert all(s["status"] in {"ok", "skipped"} for s in done["steps"])
    # nothing of ours is left on either server; everything else is exactly where it was
    assert ours(lab.tad) == [] and ours(lab.vds) == []
    assert UNRELATED <= lab.tad.tree() and UNRELATED <= lab.vds.tree()
    assert _ufw(lab.tad) == ["22/tcp ALLOW Anywhere"]
    assert (lab.tad.root / "run" / "route").read_text().startswith("default via")
    # the records: server, panel, tunnels, credential; customers and the other server stay
    with lab.app.state.sessions() as db:
        assert db.get(TunnelServer, lab.server_id) is None and db.get(RasEndpoint, lab.endpoint) is None
        assert db.get(TunnelServer, lab.vds_id) is not None and all(db.get(Tunnel, i) is None for i in ids)
        assert db.query(ServerSetup).count() == 0 and db.query(ServerDomain).count() == 0
        assert db.query(Customer).count() >= 1
    # the backup of what was removed: stored, hash-checked, readable by the Owner only through a reference an audit event names
    with lab.app.state.sessions() as db:
        events = [json.loads(e.detail) for e in db.query(AuditEvent).filter(AuditEvent.action == "tunnel.server.backup").all()]
    assert {e["server"] for e in events} == {"iran-1", "france-1"} and all(len(e["sha256"]) == 64 for e in events)
    mine = next(e for e in events if e["server"] == "iran-1")
    got = lab.http.get("/api/tunnels/server-backups/" + mine["ref"], headers=lab.auth)
    assert got.status_code == 200 and got.headers["content-type"] == "application/gzip"
    tar = tarfile.open(fileobj=io.BytesIO(got.content), mode="r:gz")
    assert "var/lib/acctplus-sanaei/state" in tar.getnames() and "etc/x-ui/x-ui.db" in tar.getnames()
    assert lab.http.get("/api/tunnels/server-backups/" + lab.app.state.tunnels.secrets.put(b"another secret"), headers=lab.auth).status_code == 400
    # the other server is now a clean, registered, reusable one and can be taken back too
    again = lab.result(lab.decommission(lab.vds_id, "france-1"))
    assert again["ok"] is True and [s["status"] for s in again["steps"] if s["step"] == "sanaei"] == ["skipped"]
    with lab.app.state.sessions() as db:
        assert db.query(TunnelServer).count() == 0


def _tunnels(lab):
    with lab.app.state.sessions() as db:
        return db.query(Tunnel).all()


def _ufw(host):
    return [r["line"] for r in json.loads((host.root / "fw" / "ufw.json").read_text())["rules"]]


def test_a_customer_still_placed_on_the_panel_stops_everything_before_any_server_is_touched(lab):
    lab.post(f"/api/ras/endpoint/{lab.endpoint}/assignments", {"customer_id": _any_customer(lab), "protocol": "vless"})
    lab.tad.log.clear()
    answer = lab.decommission()
    assert answer.status_code == 400 and answer.json()["detail"] == "panel_has_customers"
    before = lab.tad.tree()
    assert all(entry.startswith((": inventory", ": firewall-list")) or entry.startswith(": ") for entry in lab.tad.log) and lab.tad.tree() == before


def _any_customer(lab):
    with lab.app.state.sessions() as db:
        return db.query(Customer).first().id


def test_a_panel_this_deployment_did_not_install_is_never_removed(lab):
    (lab.tad.root / "var/lib/acctplus-sanaei/state").unlink()
    answer = lab.decommission()
    assert answer.status_code == 400 and answer.json()["detail"] == "sanaei_not_ours"
    assert (lab.tad.root / "usr/local/x-ui/x-ui").exists()


def test_the_name_is_typed_back_and_a_server_that_cannot_be_written_to_is_not_started(lab):
    assert lab.decommission(name="wrong").json()["detail"] == "confirmation_mismatch"
    lab.pool("backhaul")
    lab.post(f"/api/tunnels/servers/{lab.vds_id}/revoke-writes")
    answer = lab.decommission()
    assert answer.status_code == 400 and answer.json()["detail"] == "write_not_approved"
    assert ours(lab.tad) and ours(lab.vds)


def test_a_backup_that_cannot_be_proven_stops_before_the_first_removal(lab):
    (lab.tad.bin / "sha256sum").unlink()                                       # the hash tool is gone: the backup cannot be verified
    done = lab.result(lab.decommission())
    assert done["ok"] is False and done["reason"] in {"backup_hash_mismatch", "backup_failed", "backup_unreadable"}
    assert (lab.tad.root / "usr/local/x-ui/x-ui").exists() and (lab.tad.root / "var/lib/acctplus-sanaei/state").exists()
    with lab.app.state.sessions() as db:
        assert db.get(TunnelServer, lab.server_id) is not None and db.get(RasEndpoint, lab.endpoint) is not None


def test_a_tunnel_that_will_not_come_off_keeps_the_server_record_and_says_which(lab, monkeypatch):
    lab.pool("backhaul")
    monkeypatch.setattr(engine_registry.REGISTRY["backhaul"], "fail_remove", True)
    done = lab.result(lab.decommission())
    assert done["ok"] is False and done["reason"] == "tunnel_removal_failed"
    assert next(s for s in done["steps"] if s["step"] == "tunnels")["status"] == "failed"
    with lab.app.state.sessions() as db:
        assert db.get(TunnelServer, lab.server_id) is not None and len(db.query(Tunnel).all()) == 1
    monkeypatch.setattr(engine_registry.REGISTRY["backhaul"], "fail_remove", False)
    assert lab.result(lab.decommission())["ok"] is True                         # repeatable: the retry finishes it


def test_a_server_where_something_of_ours_survives_is_not_declared_clean(lab, monkeypatch):
    lab.pool("backhaul")
    original = engine_registry.REGISTRY["backhaul"].remove

    def forgetful(source, exit_, spec):                                        # claims success but leaves its unit behind
        out = original(source, exit_, spec)
        source(f'echo stray > "$ACCT_ROOT/etc/systemd/system/acctplus-backhaul-{spec.tunnel_id[:8]}.service"', 20)
        return out
    monkeypatch.setattr(engine_registry.REGISTRY["backhaul"], "remove", forgetful)
    done = lab.result(lab.decommission())
    assert done["ok"] is False and done["reason"] == "server_not_clean" and any(item.startswith("unit:") for item in done["left"])
    with lab.app.state.sessions() as db:
        assert db.get(TunnelServer, lab.server_id) is not None


# ----------------------------------------------------------------------------- the firewall rules of a tunnel


def test_a_tunnel_opens_only_its_control_port_to_its_exit_and_closes_it_with_the_tunnel(lab):
    lab.pool("backhaul")
    tunnel = _tunnels(lab)[0]
    expected = f"{tunnel.control_port}/tcp ALLOW 198.51.100.20 # acctplus:tun-{tunnel.id[:12]}"
    assert _ufw(lab.tad) == ["22/tcp ALLOW Anywhere", expected] and _ufw(lab.vds) == ["22/tcp ALLOW Anywhere"]
    assert lab.pool("backhaul") is not None and _ufw(lab.tad).count(expected) == 1                 # a second install adds nothing
    removed = lab.post(f"/api/tunnels/{tunnel.id}/remove", {"confirm_name": tunnel.name})
    assert removed.status_code == 200 and removed.json()["ok"] is True
    assert _ufw(lab.tad) == ["22/tcp ALLOW Anywhere"]


def test_a_firewall_that_would_block_the_tunnel_stops_the_install_before_anything_is_installed(lab):
    (lab.tad.root / "run" / "ufw.refuse").write_text("1")
    lab.pool("chisel")
    tunnel = _tunnels(lab)[0]
    assert tunnel.state == "failed" and tunnel.last_error.startswith("firewall_rule_not_in_force")
    assert ours(lab.tad) == [p for p in ours(lab.tad) if "x-ui" in p or "letsencrypt" in p or "acctplus-sanaei" in p]          # no tunnel file was written
    assert engine_registry.REGISTRY["chisel"].log == []


def test_a_server_without_an_active_firewall_gets_no_rule(lab, tmp_path):
    lab.tad = SandboxHost(tmp_path / "tad2", ufw_active=False)
    lab.hosts[SRC] = lab.tad
    lab.pool("backhaul")
    assert _ufw(lab.tad) == ["22/tcp ALLOW Anywhere"] and _tunnels(lab)[0].state == "ready"


def test_a_leftover_that_is_not_provably_ours_is_never_removed_and_the_server_is_not_declared_clean(lab):
    lab.pool("backhaul")
    lab.tad.write("opt/acctplus-egress/87654321-0000-0000-0000-000000000000/owner", "some-other-id")             # a folder in our namespace whose marker is not its own id
    done = lab.result(lab.decommission())
    assert done["ok"] is False and done["reason"] == "server_not_clean" and any(item == "directory:/opt/acctplus-egress" for item in done["left"])
    assert (lab.tad.root / "opt/acctplus-egress/87654321-0000-0000-0000-000000000000/owner").exists()           # kept, and reported
    orphan_step = next(s for s in done["steps"] if s["step"] == "orphans")
    assert "ownership not proven" in orphan_step["detail"] and "87654321" in orphan_step["detail"]               # the step names which one
    with lab.app.state.sessions() as db:
        assert db.get(TunnelServer, lab.server_id) is not None                                                   # the record stays until the Owner decides
