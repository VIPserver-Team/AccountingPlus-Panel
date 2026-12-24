"""Diagnose: a read-only look at one tunnel on both servers. What is proven here is that it only asks, redacts, parses and explains; what
a real server answers is shown by running it on one."""
import re

import pytest

from ng.tunnels import diagnose, frp_egress as frp
from tests.test_tunnel_pool import FakeEngine, LEGACY_IDS, fakes, pool, tunnels, w  # noqa: F401  (fixtures)
from tests.test_tunnels_service import EXI, SRC

@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(diagnose, "SETTLE", 0)


TOKEN = "tok-" + "x" * 40
SPEC = frp.Spec(tunnel_id="4cc043d0711b4695b4e91a582cf1d4a3", source_host="203.0.113.10", exit_host="198.51.100.20", control=31234, proxy=41234, token=TOKEN)
UNITS = {"source": ["acctplus-gost-egress-4cc043d0"], "exit": ["acctplus-gost-egress-4cc043d0"]}
WRITES = re.compile(r"(\brm\b|\bmv\b|\bcp\b|\btee\b|\bmkdir\b|\bchmod\b|\bchown\b|\bkill\b|\breboot\b|systemctl +(start|stop|restart|enable|disable|daemon-reload)"
                    r"|\biptables\b|sysctl +-w|\bip +(link|addr|route|tunnel) +(add|del|set)|>\s*/(?!dev/null)|\bsed +-i\b|\bapt\b|\bpip\b)")


def scripted(timing=None, journal="", restarts=0, ping_loss=False, log=None):
    """A server that answers each diagnostic command by its tag."""
    timing = timing or {}

    def run(command, timeout=60, stdin=None):
        if log is not None:
            log.append(command)
        tag = command.split(";", 1)[0].removeprefix(": ").strip()
        if tag == "diag-unit":
            return 0, f"ActiveState=active\nSubState=running\nNRestarts={restarts}\nMainPID=812\n"
        if tag == "diag-journal":
            return 0, journal
        if tag == "diag-tcp":
            return 0, "ESTAB 0 0 203.0.113.10:31234 198.51.100.20:51000 cubic rtt:190/4 cwnd:10 retrans:0/37"
        if tag == "diag-snmp":
            return 0, "InSegs=100\nOutSegs=90\nRetransSegs=5\nInErrs=0"
        if tag == "diag-links":
            return 0, "lo 65536 UP\neth0 1500 UP"
        if tag == "diag-ping":
            return 0, "2 packets transmitted, 0 received, 100% packet loss" if ping_loss and "-s 1452" in command else "2 packets transmitted, 2 received, 0% packet loss"
        if tag == "diag-dns":
            return 0, "2606:4700::6810:84e5 STREAM speed.cloudflare.com\n104.16.132.229 STREAM"
        if tag == "diag-ipv6":
            return 0, "RTNETLINK answers: Network is unreachable"
        if tag == "diag-family":
            return 0, "0.03 0.20 100000" if " -4 " in command else "0.10 0.30 100000"
        if tag == "diag-order":
            return 0, "resolve 0.02\n2606:4700:7::da ok 0.09\n162.159.140.220 ok 0.07"
        if tag == "diag-during":
            return 0, "ESTAB 0 0 203.0.113.10:31234 198.51.100.20:51000 cubic rtt:90/4 cwnd:12 retrans:0/3"
        if tag == "diag-linkstats":
            return 0, ""
        if tag == "diag-curl":
            secure = "https://speed.cloudflare.com" in command                                                 # not "https" anywhere: the proxy variables name it too
            key = ("name_https" if secure else "name_http") if "--socks5-hostname" in command else "local" if "--socks5 " in command else "direct"
            return 0, timing.get(key, "0.01 0.05 0.20 0.30 1.20 3000000 2500000")
        raise AssertionError("unexpected command: " + command[:100])
    return run


def test_diagnose_asks_only_reads_clips_and_never_shows_the_token():
    asked = []
    long_log = ("token=" + TOKEN + " handshake ok\n") * 200
    result = diagnose.run(scripted(journal=long_log, log=asked), scripted(journal="exit log", log=asked), SPEC, UNITS, "203.0.113.10", "198.51.100.20")
    assert asked and not [c for c in asked if WRITES.search(c)]                                             # not one command writes, stops or restarts anything
    assert result["writes_done"] is False and TOKEN not in str(result) and "[REDACTED]" in result["source"]["journal:acctplus-gost-egress-4cc043d0"]["text"]
    assert len(result["source"]["journal:acctplus-gost-egress-4cc043d0"]["text"]) <= 1300
    assert {"unit:acctplus-gost-egress-4cc043d0", "tcp", "snmp", "links", "ping:1200", "ping:1372", "ping:1452"} <= set(result["source"])
    assert {"dns", "ipv6", "ipv4_only", "ipv6_only", "helper_order"} <= set(result["exit"]) and result["ports"] == {"control": 31234, "proxy": 41234}
    assert "2606:4700:7::da ok" in result["exit"]["helper_order"]["text"] and set(result["during_transfer"]) == {"source", "exit", "download"}
    assert "ESTAB" in result["during_transfer"]["source"]["tcp"] and result["during_transfer"]["download"]["bytes"] == 3000000
    got = result["downloads"]["via_tunnel_name_https"]
    assert got == {"lookup_s": 0.01, "connect_s": 0.05, "tls_s": 0.2, "first_byte_s": 0.3, "total_s": 1.2, "bytes": 3000000, "bytes_per_s": 2500000}
    assert set(result["downloads"]) == {"via_tunnel_name_https", "via_tunnel_name_http", "via_tunnel_local_lookup_https", "direct_from_exit_https"}
    assert result["hints"] == []                                                                            # a healthy tunnel produces no accusations


def test_the_hints_name_a_stall_a_restarting_service_a_lossy_path_and_a_resolution_difference():
    stalled = {"name_https": "0.02 0.9 1.3 4.8 20.00 32768 1638", "name_http": "0.02 0.4 0.4 0.9 3.10 3000000 967741", "local": "0.01 0.05 0.2 0.3 1.9 3000000 1578947"}
    result = diagnose.run(scripted(timing=stalled, restarts=3, ping_loss=True), scripted(ping_loss=True), SPEC, UNITS, "203.0.113.10", "198.51.100.20")
    text = " | ".join(result["hints"])
    assert "restarted 3 times" in text and "full-size packets of 1452 bytes" in text
    assert "through the tunnel only 32768 of 3000000 bytes arrived (stalled)" in text and "slow connect phase" not in text      # it did connect: it stopped mid-transfer
    late = diagnose.run(scripted(timing={"name_https": "0.02 8.00 8.40 9.00 11.00 3000000 272727"}), scripted(), SPEC, UNITS, "a", "b")
    assert any("slow connect phase" in h for h in late["hints"])                                            # the first byte took most of the time
    assert "a lookup done on this server works but a lookup done at the exit does not" in text
    assert "plain HTTP through the tunnel works but HTTPS does not" in text
    broken = diagnose.run(scripted(timing={"direct": "curl: (28) Operation timed out"}), scripted(timing={"direct": "curl: (28) Operation timed out"}), SPEC, UNITS, "a", "b")
    assert broken["downloads"]["direct_from_exit_https"] == {"error": "curl: (28) Operation timed out"}
    assert any("the exit's own download did not finish" in h for h in broken["hints"])
    slow = diagnose.run(scripted(timing={"name_https": "0.02 0.1 0.3 0.5 9.00 3000000 333333", "direct": "0.01 0.05 0.2 0.3 0.50 3000000 6000000"}),
                        scripted(timing={"direct": "0.01 0.05 0.2 0.3 0.50 3000000 6000000"}), SPEC, UNITS, "a", "b")
    assert any("more than six times slower" in h for h in slow["hints"])


def test_a_huge_log_cannot_break_the_stored_result():
    import json
    huge = "line of log output that is rather long and repeated\n" * 4000
    result = diagnose.run(scripted(journal=huge), scripted(journal=huge), {"tunnel_id": 1} and SPEC, {"source": [f"unit-{i}" for i in range(4)], "exit": [f"unit-{i}" for i in range(4)]}, "a", "b")
    assert len(json.dumps(result)) <= diagnose.RESULT_LIMIT and json.loads(json.dumps(result))["writes_done"] is False


class DiagHost:
    """The base fake host, plus the diagnostic commands."""

    def __init__(self, base, **answers):
        self.base, self.answers, self.log = base, answers, []
        self.__dict__["run"] = scripted(**answers, log=self.log)

    def __call__(self, command, timeout=60, stdin=None):
        if command.startswith(": diag-"):
            return self.run(command, timeout, stdin)
        return self.base(command, timeout, stdin)

    def __getattr__(self, name):
        return getattr(self.base, name)


def test_the_diagnose_job_runs_through_the_existing_route_owner_only_and_leaves_an_audit_trail(w, fakes):
    pool(w, [{"engine": "gost", "distance": 1}])
    tid = tunnels(w)["gost"]["id"]
    w.hosts[SRC], w.hosts[EXI] = DiagHost(w.hosts[SRC], restarts=2), DiagHost(w.hosts[EXI])
    job = w.post(f"/api/tunnels/{tid}/jobs/diagnose", {}).json()
    assert job["state"] == "succeeded" and job["kind"] == "tunnel_diagnose", job
    result = job["result"]
    assert result["engine"] == "gost" and result["writes_done"] is False and "unit:acctplus-gost-" + tid[:6] in result["source"]
    assert any("restarted 2 times" in h for h in result["hints"]) and set(result["downloads"]) >= {"via_tunnel_name_https", "direct_from_exit_https"}
    assert not [c for c in w.hosts[SRC].log + w.hosts[EXI].log if WRITES.search(c)]
    assert "tunnel.diagnose" in [a["action"] for a in w.http.get("/api/audit", headers=w.auth).json()["items"]]
    assert w.post(f"/api/tunnels/{tid}/jobs/diagnose", {}, w.login("op", "op-password")).status_code == 403
    w.app.state.tunnels.runner_for = None                                        # the production SSH path: no switch stands in front of it
    started = w.post(f"/api/tunnels/{tid}/jobs/diagnose", {})
    assert started.status_code == 200 and "remote_not_authorized" not in started.text


def test_a_tunnel_that_was_never_installed_is_refused_at_once(w, fakes):
    with w.app.state.sessions() as db:
        from ng.models import Tunnel
        row = Tunnel(id="a" * 32, name="never-applied", engine="gost", source_id=w.src_id, exit_id=w.exit_id, control_port=33000, proxy_port=43000,
                     state="planned")
        db.add(row)
        db.commit()
    assert w.post(f"/api/tunnels/{'a' * 32}/jobs/diagnose", {}).json()["detail"] == "tunnel_state_invalid"
