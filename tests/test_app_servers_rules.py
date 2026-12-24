"""The panel's "Customer app servers" input must accept and refuse exactly the subdomains the server accepts and refuses (the server only says
`client_service_invalid`, never why). Both run on the same cases; a difference fails here. Needs `node` (skipped without it)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from ng.clientapi.app_servers import MAX_SERVERS, clean_servers

MODULE = (Path(__file__).resolve().parents[1] / "frontend/src/appServers.js").as_uri()
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")

LONG = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 61                      # 253 characters, legal
EXISTING = ["s1.example.test", "s2.example.test"]
CASES = [(value, EXISTING) for value in [
    "s3.example.test", "S3.Example.Test", "  s3.example.test  ", "a", "ab", "a.b", "s-3.example-test.com", "s3.example.test.", LONG, LONG + "e",
    "", " ", "bad host", "bad_host.example", "-s3.example", "s3.example-", "s3..example", "s3.example.test/x", "s3.example.test:443", "https://s3.example.test",
    "203.0.113.7", "0.0.0.0", "999.1.1.1", "1.2.3", "s3.例.test", "s3.example.test\n", "S1.EXAMPLE.TEST", "s2.example.test ",
]] + [("s3.example.test", [f"h{i}.example.test" for i in range(MAX_SERVERS)]), ("s3.example.test", [f"h{i}.example.test" for i in range(MAX_SERVERS - 1)])]


def run_node(code, payload):
    out = subprocess.run(["node", "--input-type=module", "-e", f'import * as m from "{MODULE}"; const input = JSON.parse(await new Promise(r => {{ let s = ""; process.stdin.on("data", d => s += d); process.stdin.on("end", () => r(s)) }})); {code}'],
                         input=json.dumps(payload), capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def server_accepts(value, existing):
    try:
        clean_servers({"servers": [{"hostname": h} for h in existing] + [{"hostname": value}]}, "sstp")
        return True
    except ValueError:
        return False


def test_the_input_and_the_server_accept_and_refuse_exactly_the_same_subdomains():
    got = run_node('console.log(JSON.stringify(input.map(([v, e]) => m.hostProblem(v, e))))', CASES)
    disagreements = [(value, len(existing), problem) for (value, existing), problem in zip(CASES, got) if (problem is None) != server_accepts(value, existing)]
    assert not disagreements, disagreements
    assert sum(server_accepts(v, e) for v, e in CASES) >= 8 and sum(not server_accepts(v, e) for v, e in CASES) >= 15       # both sides are really exercised


def test_the_reason_given_is_the_right_one():
    cases = [("", []), ("bad host", []), ("203.0.113.7", []), ("s1.example.test", ["S1.example.test"]), ("s3.example.test", [f"h{i}.example.test" for i in range(MAX_SERVERS)]), ("s3.example.test", [])]
    got = run_node('console.log(JSON.stringify(input.map(([v, e]) => m.hostProblem(v, e))))', cases)
    assert got == ["empty", "invalid", "ip", "duplicate", "too_many", None]


def test_what_is_added_is_trimmed_and_lower_case_exactly_as_the_server_stores_it():
    got = run_node('console.log(JSON.stringify([m.normalizeHost("  S1.Example.TEST "), m.normalizeHost(null)]))', {})
    assert got == ["s1.example.test", ""]
    stored = clean_servers({"servers": [{"hostname": "  S1.Example.TEST "}]}, "sstp")
    assert stored == [{"hostname": "s1.example.test", "enabled": True}]


def test_the_service_whose_list_is_edited_is_found_by_its_protocol():
    got = run_node('console.log(JSON.stringify([m.indexOfProtocol(input, "sstp"), m.indexOfProtocol(input, "ikev2"), m.indexOfProtocol(input, "wireguard")]))',
                   [{"protocol": "l2tp"}, {"protocol": "sstp"}, {"protocol": "ikev2"}, {"protocol": "openvpn"}])
    assert got == [1, 2, -1]


L2TP_CASES = ["198.51.100.7", "203.0.113.9", "8.8.8.8", "10.1.2.3", "10.255.255.255", "100.64.0.1", "100.127.255.255", "100.128.0.1", "127.0.0.1", "169.254.1.1", "172.15.255.255", "172.16.0.1", "172.31.255.255",
              "172.32.0.1", "192.168.0.10", "192.167.1.1", "224.0.0.1", "240.0.0.1", "255.255.255.255", "0.0.0.0", "999.1.1.1", "localhost", "router.local", "host.internal", "l1.example.test", "198.51.100.7 "]


def l2tp_server_accepts(value):
    try:
        clean_servers({"servers": [{"hostname": value}]}, "l2tp")
        return True
    except ValueError:
        return False


def test_l2tp_accepts_public_addresses_and_refuses_internal_ones_exactly_like_the_server():
    got = run_node('console.log(JSON.stringify(input.map((v) => m.hostProblem(v, [], "l2tp"))))', L2TP_CASES)
    disagreements = [(value, problem) for value, problem in zip(L2TP_CASES, got) if (problem is None) != l2tp_server_accepts(value)]
    assert not disagreements, disagreements
    assert sum(l2tp_server_accepts(v) for v in L2TP_CASES) >= 8 and sum(not l2tp_server_accepts(v) for v in L2TP_CASES) >= 12
    assert dict(zip(L2TP_CASES, got))["10.1.2.3"] == "private" and dict(zip(L2TP_CASES, got))["198.51.100.7"] is None
