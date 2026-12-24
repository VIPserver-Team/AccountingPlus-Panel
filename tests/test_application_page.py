"""The unified Application page works on a copy of the customer app's service list and publishes it through the EXISTING endpoints. Its staging rules run here under node on the
real configuration the server returns, and the result is sent back the way the page sends it: the server must accept it, deliver the fixed protocol ports, keep every other
service untouched, and bump the settings revision only when something is published. Needs `node` (skipped without it)."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from tests.test_app_servers_lists import L2TP, OPENVPN, PEM, config, lists, profile, save, world  # noqa: F401  (the fixture and the helpers)
from tests.test_openvpn_profile import ovpn

MODULE = (Path(__file__).resolve().parents[1] / "frontend/src/applicationRules.js").as_uri()
pytestmark = pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")


def rules(code, payload):
    program = (f'import * as m from "{MODULE}"; const input = JSON.parse(await new Promise(r => {{ let s = ""; process.stdin.on("data", d => s += d); process.stdin.on("end", () => r(s)) }})); {code}')
    out = subprocess.run(["node", "--input-type=module", "-e", program], input=json.dumps(payload), capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def put_like_the_page(w, rows, enabled=True):
    """Exactly what the page sends on Publish: the whole working copy, with the customer API's on/off switch as read."""
    return w.http.put("/api/client-app/config", headers=w.admin, json={"enabled": enabled, "services": rows})


def revision(w):
    return config(w)["config_revision"]


STAGE = '''
const rows = input.rows; const log = [];
for (const step of input.steps) {
  const [op, protocol, a, b] = step;
  if (op === "add") log.push(m.stageAdd(rows, protocol, a));
  if (op === "edit") log.push(m.stageEdit(rows, protocol, a, b));
  if (op === "toggle") { m.stageToggle(rows, protocol, a); log.push(null); }
  if (op === "remove") { m.stageRemove(rows, protocol, a); log.push(null); }
}
console.log(JSON.stringify({ rows, log, changes: m.describeChanges(input.published, rows) }));
'''


def test_staged_edits_become_a_list_the_server_accepts_with_the_protocol_ports_and_nothing_else_changes(world):
    assert save(world, lists(sstp=("s1.example.test", "s2.example.test"), ikev2=("ikv.example.test", "ike2.example.test"))).status_code == 200
    published = config(world)
    before = revision(world)
    steps = [["add", "sstp", "S3.Example.Test"], ["edit", "sstp", 1, "s9.example.test"], ["toggle", "ikev2", 1], ["remove", "sstp", 0], ["add", "sstp", "203.0.113.7"]]
    staged = rules(STAGE, {"rows": published["services"], "published": published["services"], "steps": steps})
    assert staged["log"] == [None, None, None, None, "ip"]                                    # the IP address is refused with its reason and not staged
    assert staged["changes"] == [
        {"protocol": "sstp", "host": "s9.example.test", "kind": "added"}, {"protocol": "sstp", "host": "s3.example.test", "kind": "added"},
        {"protocol": "sstp", "host": "s1.example.test", "kind": "removed"}, {"protocol": "sstp", "host": "s2.example.test", "kind": "removed"},
        {"protocol": "ikev2", "host": "ike2.example.test", "kind": "disabled"}]
    assert revision(world) == before                                                         # staging alone published nothing
    answer = put_like_the_page(world, staged["rows"], enabled=published["enabled"])
    assert answer.status_code == 200, answer.text
    assert revision(world) == before + 1
    now = {s["protocol"]: s for s in config(world)["services"]}
    assert [s["hostname"] for s in now["sstp"]["servers"]] == ["s9.example.test", "s3.example.test"]
    assert [(s["hostname"], s["enabled"]) for s in now["ikev2"]["servers"]] == [("ikv.example.test", True), ("ike2.example.test", False)]
    # what the customer app receives: the fixed ports, the first enabled server in the old fields, and exactly the enabled servers as endpoints
    sstp, ikev2 = profile(world, "sstp"), profile(world, "ikev2-main")
    assert (sstp["hostname"], sstp["port"], sstp["server_name"]) == ("s9.example.test", 443, "s9.example.test")
    assert [e["hostname"] for e in sstp["endpoints"]] == ["s9.example.test", "s3.example.test"]
    assert (ikev2["hostname"], ikev2["port"]) == ("ikv.example.test", 500) and [e["hostname"] for e in ikev2["endpoints"]] == ["ikv.example.test"]
    # the services the page does not edit came through untouched
    after = {s["id"]: s for s in config(world)["services"]}
    assert (after["l2tp-main"]["hostname"], after["l2tp-main"]["port"]) == (L2TP["hostname"], L2TP["port"])
    assert after["ovpn-main"]["protocol"] == "openvpn" and after["ovpn-main"]["endpoints"][0]["hostname"] == OPENVPN["endpoints"][0]["hostname"]


def test_editing_an_old_style_entry_to_a_subdomain_drops_the_address_identity_and_keeps_its_switch(world):
    # production's SSTP entry is one address with an approved TLS name; editing it to a subdomain makes the subdomain its own identity
    published = config(world)
    assert published["services"][0]["servers"][0]["hostname"] == "203.0.113.246" and published["services"][0]["servers"][0]["server_name"] == "s1.example.test"
    staged = rules(STAGE, {"rows": published["services"], "published": published["services"], "steps": [["edit", "sstp", 0, "s7.example.test"]]})
    assert staged["log"] == [None] and staged["rows"][0]["servers"] == [{"hostname": "s7.example.test", "enabled": True}]
    assert put_like_the_page(world, staged["rows"]).status_code == 200
    sstp = profile(world, "sstp")
    assert (sstp["hostname"], sstp["server_name"], sstp["port"]) == ("s7.example.test", "s7.example.test", 443)


def test_reading_everything_the_page_reads_changes_nothing_that_customers_see(world):
    before = revision(world)
    services = world.services(world.tokens())["revision"]
    for _ in range(3):
        assert world.http.get("/api/client-app/config", headers=world.admin).status_code == 200
        assert world.http.get("/api/client-app/openvpn-profile", headers=world.admin).status_code == 200
        assert world.http.post("/api/client-app/openvpn-profile/validate", headers=world.admin, json={"content": ovpn().decode(), "filename": "x.ovpn"}).status_code == 200
    assert revision(world) == before                                                         # loading the page and checking a file published nothing
    assert world.services(world.tokens())["revision"] == services


def test_the_settings_revision_moves_on_every_publish_so_a_stale_page_is_detected(world):
    loaded = revision(world)
    assert put_like_the_page(world, config(world)["services"]).status_code == 200            # "another administrator" publishes
    assert revision(world) == loaded + 1 and revision(world) != loaded                       # the page's pre-publish read sees a different revision and publishes nothing


def test_an_uploaded_profile_replaces_the_remotes_and_the_page_reads_the_same_hosts(world):
    first = ovpn(remotes=["o1.example.test", "o2.example.test"]).decode()
    second = ovpn(remotes=["o1.example.test", "o3.example.test", "O4.example.test"], port=443).decode()
    checked = world.http.post("/api/client-app/openvpn-profile/validate", headers=world.admin, json={"content": first, "filename": "a.ovpn"}).json()
    assert checked["ok"] and [r["hostname"] for r in checked["remotes"]] == ["o1.example.test", "o2.example.test"]
    assert world.http.put("/api/client-app/openvpn-profile", headers=world.admin, json={"content": first, "filename": "a.ovpn"}).status_code == 200
    status = world.http.get("/api/client-app/openvpn-profile", headers=world.admin).json()
    assert rules("console.log(JSON.stringify(m.remoteHosts(input)))", status) == ["o1.example.test", "o2.example.test"]
    assert "BEGIN" not in json.dumps(status)                                                  # no certificate or key text ever reaches the browser
    revision_before = revision(world)
    assert world.http.put("/api/client-app/openvpn-profile", headers=world.admin, json={"content": second, "filename": "b.ovpn"}).status_code == 200
    replaced = world.http.get("/api/client-app/openvpn-profile", headers=world.admin).json()
    assert rules("console.log(JSON.stringify(m.remoteHosts(input)))", replaced) == ["o1.example.test", "o3.example.test", "o4.example.test"]
    assert revision(world) == revision_before + 1 and replaced["revision"] == status["revision"] + 1
    # the same file again publishes nothing new
    again = world.http.put("/api/client-app/openvpn-profile", headers=world.admin, json={"content": second, "filename": "b.ovpn"}).json()
    assert again["unchanged"] is True and revision(world) == revision_before + 1


def test_the_page_knows_which_services_it_edits_and_shows_the_rest_read_only():
    rows = lists() + [{"id": "x", "protocol": "pptp", "label": "PPTP", "hostname": "l.example.test", "port": 1723, "auth": "mschapv2", "enabled": False}]
    other = rules("console.log(JSON.stringify(m.otherServices(input)))", rows)
    assert [o["id"] for o in other] == ["x"] and other[0]["enabled"] is False                  # L2TP is a list the page edits now; only a service it does not know stays read-only
    assert rules("console.log(JSON.stringify(m.counts(input, 'sstp')))", lists(sstp=("a.example.test", "b.example.test"), off=("b.example.test",))) == {"total": 2, "enabled": 1}


def test_the_first_subdomain_creates_its_service_without_a_certificate_and_the_app_receives_it(world):
    """Owner 2026-12-14: with no SSTP / IKEv2 / L2TP service yet, typing a subdomain is enough; no certificate is needed first."""
    assert save(world, [OPENVPN]).status_code == 200
    published = config(world)
    steps = [["add", "sstp", "s1.example.test"], ["add", "ikev2", "ike1.example.test"], ["add", "l2tp", "l2tp1.example.test"]]
    staged = rules(STAGE, {"rows": published["services"], "published": published["services"], "steps": steps})
    assert staged["log"] == [None, None, None]
    answer = put_like_the_page(world, staged["rows"], enabled=published["enabled"])
    assert answer.status_code == 200, answer.text
    now = {s["protocol"]: s for s in config(world)["services"]}
    assert [s["hostname"] for s in now["sstp"]["servers"]] == ["s1.example.test"] and "ca_certificate" not in now["sstp"]
    assert [s["hostname"] for s in now["l2tp"]["servers"]] == ["l2tp1.example.test"] and now["l2tp"]["port"] == 1701
    sstp = profile(world, "sstp")
    assert (sstp["hostname"], sstp["port"], sstp["ca_certificate"]) == ("s1.example.test", 443, "")
