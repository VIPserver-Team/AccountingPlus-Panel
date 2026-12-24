"""The seven egress engines behind one tunnel service: the shims the legacy engines run on, the adapter's mapping, the one-operation pool
install for a server pair, Distance and Ping Check, and a pool feeding the existing group failover. Engines other than FRP are replaced
by an in-memory engine where a real server would be needed; what is proven here is the integration, never a live data path."""
import errno
import io
import json
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from ng.tunnels import engines as engine_registry
from ng.tunnels import frp_egress as frp
from ng.tunnels.legacy import keys
from ng.tunnels.legacy.runner_client import RunnerClient
from tests.test_group_egress import Egress, key, ready_world
from tests.test_server_domain import DOMAIN, trojan_customer
from tests.test_server_setup import new_customer
from tests.test_tunnels_service import EXI, SRC, World

LEGACY_IDS = ("backhaul", "chisel", "rathole", "gost", "gre", "reverse_tunnel")


class FakeEngine:
    """An engine whose 'servers' are a set of installed tunnel ids; it can be told to fail or to break."""

    can_move_exit = False

    def __init__(self, engine_id, ip="198.51.100.77"):
        self.id, self.name, self.ip = engine_id, engine_id, ip
        self.installed, self.broken, self.fail_install, self.log = set(), set(), False, []

    def describe(self):
        return {"id": self.id, "name": self.name, "state": "available", "operations": ["install"], "live_qualified": False}

    def plan(self, spec):
        return [{"step": "install " + self.id}]

    def unit_names(self, spec):
        return {"source": [f"acctplus-{self.id}-{spec.tunnel_id[:6]}"], "exit": [f"acctplus-{self.id}-{spec.tunnel_id[:6]}", f"acctplus-{self.id}-{spec.tunnel_id[:6]}-socks"]}

    def install(self, source, exit_, spec, fresh=True):
        self.log.append(("install", spec.tunnel_id, fresh))
        if self.fail_install:
            return frp.Outcome(False, "egress_download_failed", rolled_back=["source", "exit"] if fresh else [])
        self.installed.add(spec.tunnel_id)
        return frp.Outcome(True)

    def health(self, source, exit_, spec, *, sleep=None):
        self.log.append(("health", spec.tunnel_id))
        ok = spec.tunnel_id in self.installed and spec.tunnel_id not in self.broken
        return frp.Health(ok, "" if ok else "egress_service_not_active", {"observed_exit_ip": self.ip, "foreign_egress_verified": ok})

    def probe(self, source, exit_, spec, expected_ip=""):
        self.log.append(("probe", spec.tunnel_id))
        ok = spec.tunnel_id in self.installed and spec.tunnel_id not in self.broken
        return frp.Health(ok, "" if ok else "egress_service_not_active", {"observed_exit_ip": self.ip, "foreign_egress_verified": ok})

    def status(self, source, exit_, spec):
        return {"source_service_active": spec.tunnel_id in self.installed}

    def stop(self, source, exit_, spec):
        self.installed.discard(spec.tunnel_id)
        return frp.Outcome(True)

    def start(self, source, exit_, spec):
        self.installed.add(spec.tunnel_id)
        return frp.Outcome(True)

    restart = start

    def remove(self, source, exit_, spec):
        self.installed.discard(spec.tunnel_id)
        return frp.Outcome(True)


@pytest.fixture
def fakes(monkeypatch):
    made = {name: FakeEngine(name, ip=f"198.51.100.{70 + i}") for i, name in enumerate(LEGACY_IDS)}
    for name, engine in made.items():
        monkeypatch.setitem(engine_registry.REGISTRY, name, engine)
    return made


@pytest.fixture
def w(monkeypatch, fakes):
    world = World()
    world.app.state.jobs.inline = True
    world.src_id = world.server("iran-1", SRC, "source")
    world.exit_id = world.server("france-1", EXI, "exit")
    return world


def pool(w, engines, **kw):
    return w.post("/api/tunnels/pool", {"source_id": w.src_id, "exit_id": w.exit_id, "engines": engines, **kw})


def tunnels(w):
    return {t["engine"]: t for t in w.http.get("/api/tunnels", headers=w.auth).json()["items"]}


# ----------------------------------------------------------------------------- the shims the legacy engines run on


class LocalRunner:
    """Runs the commands on this machine, so the SSH shim is checked against a real shell."""

    def __call__(self, command, timeout=60, stdin=None):
        done = subprocess.run(["sh", "-c", command], input=stdin or "", capture_output=True, text=True, timeout=timeout)
        return done.returncode, done.stdout + (done.stderr if done.returncode else "")


def test_the_ssh_shim_reads_writes_and_reports_a_missing_file_the_way_the_engines_expect(tmp_path):
    from ng.tunnels.legacy.frp_egress import write
    client = RunnerClient(LocalRunner())
    path = str(tmp_path / "a" / "owner")
    (tmp_path / "a").mkdir()
    with client.open_sftp() as sftp:
        with pytest.raises(OSError) as missing:
            sftp.stat(path)
        assert missing.value.errno == errno.ENOENT
        with pytest.raises(OSError) as absent:
            sftp.open(path, "rb")
        assert absent.value.errno == errno.ENOENT
    write(client, path, "first")                                                      # the legacy helper: stat, backup, .new, chmod, rename
    write(client, path, "second\nline two")
    with client.open_sftp() as sftp:
        assert sftp.open(path, "rb").read() == b"second\nline two" and sftp.stat(path).st_size == len("second\nline two")
    assert oct((tmp_path / "a" / "owner").stat().st_mode & 0o777) == "0o600" and len(list((tmp_path / "a").glob("owner.rollback-*"))) == 1
    _stdin, stdout, stderr = client.exec_command("echo hello; exit 3", timeout=10)
    status, out = stdout.channel.recv_exit_status(), stdout.read().decode()
    assert status == 3 and out == "hello\n"


def test_secrets_reach_the_server_on_stdin_never_in_the_command(tmp_path):
    seen = []

    def run(command, timeout=60, stdin=None):
        seen.append((command, stdin))
        return 0, ""
    with RunnerClient(run).open_sftp() as sftp:
        with sftp.open("/opt/x/token", "w") as out:
            out.write("s3cr3t-token-value")
    assert seen[0][1] == "s3cr3t-token-value" and "s3cr3t" not in seen[0][0]


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs OpenSSH")
def test_the_key_shims_match_the_standards_the_engines_rely_on():
    alice = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")      # RFC 7748 section 6.1
    public = keys.X25519PrivateKey.from_private_bytes(alice).public_key().public_bytes(keys.Encoding.Raw, keys.PublicFormat.Raw)
    assert public.hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    generated = keys.X25519PrivateKey.generate()
    assert len(generated.private_bytes(keys.Encoding.Raw, keys.PrivateFormat.Raw, keys.NoEncryption())) == 32
    for kind, bits, head, name in ((keys.ECDSAKey, 256, "BEGIN EC PRIVATE KEY", "ecdsa-sha2-nistp256"), (keys.RSAKey, 2048, "BEGIN RSA PRIVATE KEY", "ssh-rsa")):
        made = kind.generate(bits)
        out = io.StringIO()
        made.write_private_key(out)
        again = kind.from_private_key(io.StringIO(out.getvalue()))
        assert head in out.getvalue() and made.get_name() == name and again.get_base64() == made.get_base64() and made.asbytes()


# ----------------------------------------------------------------------------- the adapter


@pytest.mark.parametrize("engine_id", LEGACY_IDS)
def test_each_legacy_engine_is_given_the_tunnels_own_ports_hosts_and_namespace(engine_id):
    engine = engine_registry.LegacyEngine(engine_id)
    spec = frp.Spec(tunnel_id="4cc043d0711b4695b4e91a582cf1d4a3", source_host="203.0.113.10", exit_host="198.51.100.20", control=31234, proxy=41234, token="t" * 43)
    layout = engine._module_obj().layout(engine._desired(spec))
    assert (layout["control"], layout["proxy"]) == (31234, 41234)                                  # the ports the service allocated, not new ones
    assert layout["directory"].startswith("/opt/acctplus-") and "vpnplus" not in layout["directory"] + layout["unit"]
    steps = engine.plan(spec)
    assert [s["step"] for s in steps] == ["preflight", "download", "configure", "health", "rollback"] and "31234" in steps[0]["detail"]
    assert "t" * 43 not in json.dumps(steps)
    info = engine.describe()
    assert info["state"] == "available" and info["live_qualified"] is False and "replace_exit" not in info["operations"]


def test_a_failed_first_install_is_rolled_back_by_the_engines_own_ownership_checked_remove_and_a_working_tunnel_is_never_undone(monkeypatch):
    engine = engine_registry.LegacyEngine("gost")
    calls = []

    class Stub:
        def install(self, s, e, desired):
            calls.append("install")
            return SimpleNamespace(success=False, reason="egress_download_failed")

        def remove(self, s, e, desired):
            calls.append("remove")
            return SimpleNamespace(success=True, reason=None)

        def stop(self, s, e, desired):
            calls.append("stop")
            return SimpleNamespace(success=True, reason=None)
    monkeypatch.setattr(engine, "_engine", lambda: Stub())
    spec = frp.Spec(tunnel_id="4cc043d0711b4695b4e91a582cf1d4a3", source_host="203.0.113.10", exit_host="198.51.100.20", control=31234, proxy=41234, token="t" * 43)
    first = engine.install(lambda *a, **k: (0, ""), lambda *a, **k: (0, ""), spec, fresh=True)
    assert not first.ok and first.reason == "egress_download_failed" and calls == ["install", "remove"] and first.rolled_back == ["source", "exit"]
    calls.clear()
    again = engine.install(lambda *a, **k: (0, ""), lambda *a, **k: (0, ""), spec, fresh=False)
    assert not again.ok and again.rolled_back == [] and calls == ["stop", "install"]    # a re-apply stops its own running services first, and never undoes anything


def test_health_for_a_legacy_engine_proves_the_address_and_real_bytes_and_never_invents_either(monkeypatch):
    engine = engine_registry.LegacyEngine("rathole")
    spec = frp.Spec(tunnel_id="4cc043d0711b4695b4e91a582cf1d4a3", source_host="203.0.113.10", exit_host="198.51.100.20", control=31234, proxy=41234, token="t")

    def source(bulk):
        return lambda command, timeout=0, stdin=None: (0, bulk) if "speed.cloudflare.com" in command else (0, "198.51.100.20\n")

    def stub(verdicts):
        class Engine:
            def health(self, s, e, desired):
                return next(verdicts)
        monkeypatch.setattr(engine, "_engine", lambda: Engine())
    stub(iter([SimpleNamespace(success=False, reason="egress_traffic_not_verified", checks={}),
               SimpleNamespace(success=True, reason=None, checks={"foreign_egress_verified": True})]))
    sleeps = []
    seen = engine.health(source("1000000 0.8"), lambda *a, **k: (0, ""), spec, sleep=sleeps.append)
    assert seen.ok and seen.checks["observed_exit_ip"] == "198.51.100.20" and sleeps == [1.0]                        # one retry, then proven
    assert seen.checks["bulk_bytes"] == 1_000_000 and seen.checks["bulk_transfer_verified"] is True
    stub(iter([SimpleNamespace(success=True, reason=None, checks={})]))
    stalled = engine.health(source("32768 6.01"), lambda *a, **k: (0, ""), spec, sleep=lambda s: None)               # the address passed, the bytes stalled
    assert not stalled.ok and stalled.reason == "egress_bulk_transfer_failed" and stalled.checks["bulk_bytes"] == 32768 and stalled.checks["bulk_transfer_verified"] is False
    stub(iter([SimpleNamespace(success=True, reason=None, checks={})]))
    slow = engine.health(source("640000 4.00"), lambda *a, **k: (28, ""), spec, sleep=lambda s: None)                  # about 1 Mbps: cut off at four seconds
    assert not slow.ok and slow.reason == "egress_bulk_transfer_failed" and slow.checks["bulk_bytes"] == 640000
    assert "--max-time 4 " in engine_registry.BULK_COMMAND and engine_registry.BULK_SECONDS == 4
    stub(iter([SimpleNamespace(success=True, reason=None, checks={})]))
    silent = engine.health(lambda *a, **k: (28, "curl: (28) timed out"), lambda *a, **k: (0, ""), spec, sleep=lambda s: None)
    assert not silent.ok and silent.reason == "egress_bulk_transfer_failed" and silent.checks["bulk_bytes"] == 0


# ----------------------------------------------------------------------------- pool install, Distance and Ping Check


def test_a_pool_installs_each_chosen_engine_once_with_its_own_ports_and_distance_and_a_rerun_only_checks_them(w, fakes):
    job = pool(w, [{"engine": "frp_egress", "distance": 1}, {"engine": "gost", "distance": 2}, {"engine": "backhaul", "distance": 3, "ping_check": False}]).json()
    assert job["state"] == "succeeded" and job["kind"] == "tunnel_pool", job
    assert [r["engine"] for r in job["result"]["results"]] == ["frp_egress", "gost", "backhaul"] and all(r["ok"] for r in job["result"]["results"])
    assert [s["step"] for s in job["steps"]].count("gost") == 2 and {s["status"] for s in job["steps"] if s["step"] == "gost"} == {"running", "ok"}
    rows = tunnels(w)
    assert set(rows) == {"frp_egress", "gost", "backhaul"} and rows["frp_egress"]["state"] == "ready"
    assert [rows[e]["distance"] for e in ("frp_egress", "gost", "backhaul")] == [1, 2, 3] and rows["backhaul"]["ping_check"] is False
    ports = [p for t in rows.values() for p in (t["control_port"], t["proxy_port"])]
    assert len(ports) == len(set(ports)) == 6                                                        # no two tunnels on this pair share a port
    assert rows["gost"]["observed_exit_ip"] == fakes["gost"].ip and rows["gost"]["name"] == "iran-1-france-1-gost"
    installs = [e for e in fakes["gost"].log if e[0] == "install"]
    again = pool(w, [{"engine": "gost", "distance": 5}, {"engine": "backhaul", "distance": 6}]).json()
    assert again["state"] == "succeeded" and len(tunnels(w)) == 3                                    # reused, not duplicated
    assert [e for e in fakes["gost"].log if e[0] == "install"] == installs and tunnels(w)["gost"]["distance"] == 5
    audit = [a["action"] for a in w.http.get("/api/audit", headers=w.auth).json()["items"]]
    assert audit.count("tunnel.create") == 3 and "tunnel.apply" in audit


def test_the_preflight_names_what_blocks_each_engine_and_writes_nothing(w, fakes):
    w.hosts[EXI].preflight = dict(w.hosts[EXI].preflight, python="no", gre="no", github="no")
    w.hosts[SRC].preflight = dict(w.hosts[SRC].preflight, ports="22,31000,41000,60000", sshd="no")
    before = len(w.hosts[SRC].log) + len(w.hosts[EXI].log)
    report = w.post("/api/tunnels/pool/preflight", {"source_id": w.src_id, "exit_id": w.exit_id,
                                                     "engines": [{"engine": e} for e in ("frp_egress", "gost", "backhaul", "gre", "reverse_tunnel")]}).json()
    by = {r["engine"]: r for r in report["engines"]}
    assert report["writes_done"] is False and tunnels(w) == {}
    assert by["frp_egress"]["ok"] and by["frp_egress"]["warnings"] == ["exit_missing_github"]                 # downloads may fail from the exit, but nothing blocks yet
    assert by["backhaul"]["blocking"] == ["exit_missing_python"] and by["gre"]["blocking"] == ["exit_missing_python", "exit_missing_gre"]
    assert by["reverse_tunnel"]["blocking"] == ["source_missing_sshd", "exit_missing_python"] and by["gost"]["ok"]
    assert report["hosts"]["source"]["listening"] == [22, 31000, 41000, 60000] and report["hosts"]["source"]["in_tunnel_range"] == [31000, 41000]
    assert len(w.hosts[SRC].log) + len(w.hosts[EXI].log) == before + 2                                           # one read per server, nothing else
    assert w.post("/api/tunnels/pool/preflight", {"source_id": w.src_id, "exit_id": w.exit_id, "engines": [{"engine": "gost"}]}, w.login("op", "op-password")).status_code == 403


def test_one_engine_failing_leaves_the_others_installed_and_says_which_and_why(w, fakes):
    fakes["gost"].fail_install = True
    job = pool(w, [{"engine": "gost", "distance": 1}, {"engine": "rathole", "distance": 2}]).json()
    assert job["state"] == "failed" and job["error"] == "some_engines_failed"
    by = {r["engine"]: r for r in job["result"]["results"]}
    assert by["gost"]["ok"] is False and by["gost"]["reason"] == "egress_download_failed" and by["gost"]["state"] == "failed"
    assert by["rathole"]["ok"] is True and tunnels(w)["rathole"]["state"] == "ready"
    assert ("install", by["gost"]["tunnel_id"], True) in fakes["gost"].log                           # a first install: the engine rolled back what it made


def test_pool_refusals_are_immediate_and_nothing_is_created(w):
    op = w.login("op", "op-password")
    assert pool_as(w, op, [{"engine": "gost"}]).status_code == 403
    for engines, detail in (([], "engines_required"), ([{"engine": "nope"}], "engine_unsupported"), ([{"engine": "gost"}, {"engine": "gost"}], "engine_duplicate"),
                            ([{"engine": "gost", "distance": 0}], "invalid_distance"), ([{"engine": "gost", "distance": 1001}], "invalid_distance")):
        assert pool(w, engines).json()["detail"] == detail
    other = w.server("germany-1", "root@198.51.100.40", "exit", approve=False)
    assert w.post("/api/tunnels/pool", {"source_id": w.src_id, "exit_id": other, "engines": [{"engine": "gost"}]}).json()["detail"] == "write_not_approved"
    assert w.post("/api/tunnels/pool", {"source_id": w.src_id, "exit_id": w.src_id, "engines": [{"engine": "gost"}]}).json()["detail"] == "egress_requires_separate_hosts"
    assert tunnels(w) == {} and w.http.get("/api/jobs", headers=w.auth).json()["items"] == []


def pool_as(w, auth, engines):
    return w.post("/api/tunnels/pool", {"source_id": w.src_id, "exit_id": w.exit_id, "engines": engines}, auth)


def test_distance_and_ping_check_are_set_per_tunnel_and_the_pool_view_orders_by_distance(w, fakes):
    pool(w, [{"engine": "gost", "distance": 30}, {"engine": "rathole", "distance": 10}, {"engine": "chisel", "distance": 20}])
    view = w.http.get(f"/api/tunnels/pool?source_id={w.src_id}&exit_id={w.exit_id}", headers=w.auth).json()
    assert [t["engine"] for t in view["tunnels"]] == ["rathole", "chisel", "gost"] and all(t["ready"] is False or t["state"] == "ready" for t in view["tunnels"])
    gost = tunnels(w)["gost"]["id"]
    changed = w.post(f"/api/tunnels/{gost}/preference", {"distance": 1, "ping_check": False}).json()
    assert changed["distance"] == 1 and changed["ping_check"] is False
    view = w.http.get(f"/api/tunnels/pool?source_id={w.src_id}&exit_id={w.exit_id}", headers=w.auth).json()
    assert [t["engine"] for t in view["tunnels"]][0] == "gost" and view["history"] == [] and view["carrying"] == []
    assert w.post(f"/api/tunnels/{gost}/preference", {"distance": 0}).json()["detail"] == "invalid_distance"
    assert w.post(f"/api/tunnels/{gost}/preference", {"distance": 5}, w.login("op", "op-password")).status_code == 403
    assert w.http.get(f"/api/tunnels/pool?source_id={w.src_id}&exit_id={w.exit_id}", headers=w.login("op", "op-password")).status_code == 403


def test_a_legacy_engine_tunnel_keeps_the_lifecycle_the_service_already_has(w, fakes):
    pool(w, [{"engine": "gost"}])
    tid = tunnels(w)["gost"]["id"]
    assert w.post(f"/api/tunnels/{tid}/jobs/stop", {}).json()["state"] == "succeeded" and tunnels(w)["gost"]["state"] == "stopped"
    assert w.post(f"/api/tunnels/{tid}/jobs/start", {}).json()["state"] == "succeeded" and tunnels(w)["gost"]["state"] == "ready"
    assert w.post(f"/api/tunnels/{tid}/jobs/replace-exit", {"new_exit_id": w.exit_id, "confirm_name": tunnels(w)["gost"]["name"]}).json()["state"] == "failed"
    preview = w.http.get(f"/api/tunnels/{tid}/preview", headers=w.auth).json()
    assert preview["steps"] == [{"step": "install gost"}] and preview["writes_done"] is False
    assert w.post(f"/api/tunnels/{tid}/jobs/remove", {"confirm_name": tunnels(w)["gost"]["name"]}).json()["state"] == "succeeded"
    assert "gost" not in tunnels(w) or tunnels(w)["gost"]["state"] == "removed"


# ----------------------------------------------------------------------------- the pool feeding the existing group failover


def test_a_pool_feeds_the_group_in_distance_order_and_the_existing_failover_follows_it_skipping_ping_check_off(monkeypatch, fakes):
    e = Egress()
    t1 = e.with_tunnel()                                                              # FRP "001"-style tunnel on the pair: Distance 100
    pooled = e.post("/api/tunnels/pool", {"source_id": e.server_id, "exit_id": next(s for s in e.http.get("/api/tunnels/servers", headers=e.auth).json()["items"]
                                                                                   if s["name"] == "france-1")["id"],
                                          "engines": [{"engine": "gost", "distance": 10}, {"engine": "backhaul", "distance": 20, "ping_check": False}]}).json()
    assert pooled["state"] == "succeeded", pooled
    trojan_customer(e)
    assert e.run(domain=DOMAIN, tunnel_id=t1)["result"]["state"] == "ready"
    new_customer(e)
    exit_id = next(s for s in e.http.get("/api/tunnels/servers", headers=e.auth).json()["items"] if s["name"] == "france-1")["id"]
    view = e.post(f"/api/groups/{e.group_id}/egress", {"pool": {"source_id": e.server_id, "exit_id": exit_id}}).json()
    gost = next(t for t in e.http.get("/api/tunnels", headers=e.auth).json()["items"] if t["engine"] == "gost")["id"]
    assert view["tunnel_ids"] == [gost, t1]                                           # Distance 10 first, then 100; Ping Check off is left out
    k = key(gost, t1)
    ref = str(e.panel_inbounds()[f"ap-vless-{k}"]["id"])
    assert e.routes()[ref] == (gost, "applied", [gost, t1])
    fakes["gost"].broken.add(gost)                                                    # the preferred engine fails
    assert e.passes(3)["switched"] == 2 and e.routes()[ref][0] == t1
    fakes["gost"].broken.discard(gost)
    assert e.passes(9)["switched"] == 0                                               # recovered, but not yet stable
    assert e.passes(1)["switched"] == 2 and e.routes()[ref][:2] == (gost, "applied")
    pool_view = e.http.get(f"/api/tunnels/pool?source_id={e.server_id}&exit_id={exit_id}", headers=e.auth).json()
    assert [h["to"] for h in pool_view["history"]] == ["iran-1-france-1-gost", "egress-1"] or len(pool_view["history"]) == 4
    assert gost in pool_view["carrying"] and e.post(f"/api/groups/{e.group_id}/egress", {"pool": {"source_id": e.server_id, "exit_id": e.server_id}}).json()["detail"] == "pool_empty"


def test_the_foreign_side_helper_tries_ipv4_first_and_still_refuses_non_public_addresses(monkeypatch):
    import asyncio
    import socket as sock
    from ng.tunnels.legacy import egress_socks
    v6 = lambda ip: (sock.AF_INET6, 1, 6, "", (ip, 443, 0, 0))
    v4 = lambda ip: (sock.AF_INET, 1, 6, "", (ip, 443))
    answers = [v6("2606:4700:7::da"), v6("2a06:98c1:58::da"), v4("162.159.140.220"), v4("10.0.0.5"), v6("fe80::1")]
    monkeypatch.setattr(sock, "getaddrinfo", lambda *a, **k: answers)
    works, tried, timeouts = {"162.159.140.220"}, [], []

    async def fake_open(host, port, family=None):
        tried.append(host)
        if host not in works:
            raise OSError("Network is unreachable")
        return "reader", "writer"

    real_wait = asyncio.wait_for

    async def watching(awaitable, timeout):
        timeouts.append(timeout)
        return await real_wait(awaitable, timeout)
    monkeypatch.setattr(asyncio, "open_connection", fake_open)
    monkeypatch.setattr(asyncio, "wait_for", watching)
    assert asyncio.run(egress_socks.destination("speed.cloudflare.com", 443)) == ("reader", "writer")
    assert tried == ["162.159.140.220"] and timeouts == [5]                    # IPv4 first: the dead IPv6 route is never waited on; 5 s per address
    assert "10.0.0.5" not in tried and "fe80::1" not in tried                   # private and link-local answers are never connected to
    tried.clear()
    works.clear()                                                              # the IPv4 address is down: IPv6 is still tried afterwards, in the resolver's order
    with pytest.raises(OSError, match="destination_unreachable"):
        asyncio.run(egress_socks.destination("speed.cloudflare.com", 443))
    assert tried == ["162.159.140.220", "2606:4700:7::da", "2a06:98c1:58::da"]
    monkeypatch.setattr(sock, "getaddrinfo", lambda *a, **k: [v4("10.0.0.5")])
    with pytest.raises(ValueError, match="internet_destination_required"):
        asyncio.run(egress_socks.destination("internal.example", 443))
