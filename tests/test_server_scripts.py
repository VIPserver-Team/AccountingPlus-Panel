"""The shell scripts that touch a server's firewall and remove what this deployment installed, run for real (`sh -c`) against a scratch root with stand-in tools.

What is proven here is the text of the scripts and their ownership logic: only rules with our comment are added or removed, a rule that is not ours and every
file that is not ours survive, a panel without our marker is never removed, and a backup is hash-checked. What is not proven here is any real distribution's
`ufw`/`iptables`/`certbot` behaviour; that is the first real run.
"""
import json
import tarfile
import io

import pytest

from ng.tunnels import decommission as dec
from ng.tunnels import firewall as fw
from tests.sandbox_tools import SandboxHost

TUN = fw.owner_id("tun", "a" * 32)
SRV = fw.owner_id("srv", "b" * 32)


def run(host, command):
    status, out = host(command, 60)
    return status, out


def take_backup(host):
    """The backup the way the service takes it: prepare, read the chunks, remove the copy."""
    status, prepared = run(host, dec.backup_command())
    chunks = []
    if status == 0 and "files=0" not in prepared:
        size = int(next(line.split("=", 1)[1] for line in prepared.splitlines() if line.startswith("bytes=")))
        for index in range(-(-size // dec.CHUNK)):
            code, part = run(host, dec.backup_chunk_command(index))
            assert code == 0
            chunks.append(next(line[6:] for line in part.splitlines() if line.startswith("chunk=")))
    run(host, dec.backup_done_command())
    return prepared, chunks


def rules(host):
    return json.loads((host.root / "fw" / "iptables.json").read_text())["rules"]


def ufw_lines(host):
    return [r["line"] for r in json.loads((host.root / "fw" / "ufw.json").read_text())["rules"]]


# ----------------------------------------------------------------------------- firewall rules


def test_no_active_firewall_means_no_rule_and_it_is_a_success(tmp_path):
    host = SandboxHost(tmp_path)                                             # ufw present but inactive, iptables policy ACCEPT
    status, out = run(host, fw.ensure_command([fw.rule(TUN, "tcp", 30001, "198.51.100.20")]))
    parsed = fw.parse(out)
    assert status == 0 and parsed["mode"] == "none" and fw.judge(parsed, 1) == (True, "no_active_firewall")
    assert ufw_lines(host) == ["22/tcp ALLOW Anywhere"] and rules(host) == []


def test_ufw_gets_one_narrow_rule_with_our_comment_idempotently(tmp_path):
    host = SandboxHost(tmp_path, ufw_active=True)
    command = fw.ensure_command([fw.rule(TUN, "tcp", 30001, "198.51.100.20")])
    for _ in range(2):                                                       # a second run adds nothing
        status, out = run(host, command)
        assert status == 0 and fw.judge(fw.parse(out), 1) == (True, "ufw"), out
    assert ufw_lines(host) == ["22/tcp ALLOW Anywhere", f"30001/tcp ALLOW 198.51.100.20 # acctplus:{TUN}"]


def test_iptables_drop_policy_gets_the_rule_first_a_boot_unit_and_the_order_is_checked(tmp_path):
    host = SandboxHost(tmp_path, tools=("systemctl", "iptables"), iptables_policy="DROP")
    command = fw.ensure_command([fw.rule(SRV, "tcp", 20001), fw.rule(SRV, "tcp", 20002)])
    status, out = run(host, command)
    parsed = fw.parse(out)
    assert status == 0 and fw.judge(parsed, 2) == (True, "iptables") and parsed["order"] == "ok", out
    now = rules(host)
    assert now[0].endswith(f"--comment acctplus:{SRV} -j ACCEPT") and "--dport 20002" in now[0] or "--dport 20001" in now[0]
    assert now[-1] == "-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT" and len(now) == 3         # the SSH rule is still there and nothing is duplicated
    unit = (host.root / "etc/systemd/system" / f"acctplus-fw-{SRV}.service").read_text()
    assert unit.count("ExecStart=") == 2 and unit.count("ExecStop=") == 2 and "WantedBy=multi-user.target" in unit
    assert f"acctplus-fw-{SRV}.service" in (host.root / "run" / "enabled").read_text()
    run(host, command)
    assert len(rules(host)) == 3                                             # idempotent


def test_a_rule_that_cannot_be_proven_is_reported_not_assumed(tmp_path):
    host = SandboxHost(tmp_path, tools=("systemctl", "iptables"), iptables_policy="DROP")
    (host.root / "fw" / "iptables.json").write_text(json.dumps({"policy": "DROP", "rules": []}))
    verdict = fw.judge({"mode": "iptables", "verified": 0, "rules": [("tcp:1:any", False)], "order": "missing"}, 1)
    assert verdict == (False, "firewall_rule_not_in_force")
    assert fw.judge({"mode": "iptables", "verified": 1, "rules": [("tcp:1:any", True)], "order": "after_block"}, 1) == (False, "firewall_rule_after_block")
    assert fw.judge({}, 1) == (False, "firewall_state_unreadable")


def test_removal_takes_only_rules_with_our_comment_and_leaves_the_rest(tmp_path):
    host = SandboxHost(tmp_path, tools=("systemctl", "iptables", "ufw"), ufw_active=True)
    run(host, fw.ensure_command([fw.rule(TUN, "tcp", 30001, "198.51.100.20"), fw.rule(fw.owner_id("tun", "c" * 32), "tcp", 30002, "198.51.100.20")]))
    assert len(ufw_lines(host)) == 3
    status, out = run(host, fw.remove_command(TUN))
    parsed = fw.parse(out)
    assert status == 0 and parsed["left"] == 0 and parsed["removed"] == 1
    assert ufw_lines(host) == ["22/tcp ALLOW Anywhere", f"30002/tcp ALLOW 198.51.100.20 # acctplus:{fw.owner_id('tun', 'c' * 32)}"]
    status, out = run(host, fw.remove_command())                             # every rule of ours
    assert fw.parse(out)["left"] == 0 and ufw_lines(host) == ["22/tcp ALLOW Anywhere"]


def test_iptables_removal_deletes_the_rule_and_the_boot_unit(tmp_path):
    host = SandboxHost(tmp_path, tools=("systemctl", "iptables"), iptables_policy="DROP")
    run(host, fw.ensure_command([fw.rule(SRV, "tcp", 20001)]))
    status, out = run(host, fw.remove_command(SRV))
    assert status == 0 and fw.parse(out)["left"] == 0 and rules(host) == ["-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"]
    assert not (host.root / "etc/systemd/system" / f"acctplus-fw-{SRV}.service").exists()


def test_rules_are_refused_unless_narrow_and_owned():
    for bad in (("tcp", 0, "1.2.3.4"), ("tcp", 70000, "1.2.3.4"), ("tcp", 80, "1.2.3.0/24"), ("tcp", 80, "::1"), ("udp", 80, None), ("gre", 80, "1.2.3.4"), ("gre", None, None)):
        with pytest.raises(fw.FirewallRefused):
            fw.rule(TUN, *bad)
    with pytest.raises(fw.FirewallRefused):
        fw.rule("tun-NOT HEX", "tcp", 80)
    with pytest.raises(fw.FirewallRefused):
        fw.remove_command("tun-x; rm -rf /")                                 # the owner word is never free text


def test_a_tunnel_needs_only_the_control_port_from_its_own_exit():
    one = fw.tunnel_rules("backhaul", "a" * 32, 30001, "203.0.113.10", "198.51.100.20")
    assert one == {"source": [fw.rule(TUN, "tcp", 30001, "198.51.100.20")], "exit": []}
    assert fw.tunnel_rules("reverse_tunnel", "a" * 32, 30001, "203.0.113.10", "198.51.100.20") == {"source": [], "exit": []}
    gre = fw.tunnel_rules("gre", "a" * 32, 30001, "203.0.113.10", "198.51.100.20")
    assert gre["source"][0]["proto"] == "gre" and gre["exit"][0]["source"] == "203.0.113.10"


# ----------------------------------------------------------------------------- reading a server


def test_the_inventory_names_what_is_ours_and_changes_nothing(tmp_path):
    host = SandboxHost(tmp_path, ufw_active=True)
    host.install_sanaei(domains=("v4b.example.com",))
    host.write("etc/systemd/system/acctplus-egress-abc.service", "unit")
    host.write("opt/acctplus-egress/abc/frps.toml", "cfg")
    host.write("run/ss_established", "0 0 203.0.113.10:20001 5.6.7.8:5555\n0 0 127.0.0.1:20001 127.0.0.1:6000\n0 0 203.0.113.10:22 9.9.9.9:1\n")
    before = host.tree()
    status, out = run(host, dec.inventory_command())
    seen = dec.parse(out)
    assert status == 0 and host.tree() == before
    assert seen["sanaei_owned"] and seen["xui_active"] and seen["xui_inbounds"] == 2 and seen["xui_ports"] == [20001, 20002]
    assert seen["live_connections"] == 1                                    # only the external connection to an inbound port counts
    assert seen["units"] == ["acctplus-egress-abc.service"] and seen["dirs"] == ["/opt/acctplus-egress"] and seen["certs"] == ["v4b.example.com"]
    assert seen["default_route"].startswith("default via") and seen["sshd_listening"] == 1


def test_a_panel_without_our_marker_is_unowned_and_a_clean_server_is_none(tmp_path):
    host = SandboxHost(tmp_path)
    assert dec.parse(run(host, dec.inventory_command())[1])["sanaei_state"] == "none"
    host.write("usr/local/x-ui/x-ui", "someone else's")
    seen = dec.parse(run(host, dec.inventory_command())[1])
    assert seen["sanaei_state"] == "unowned" and not seen["sanaei_owned"]


# ----------------------------------------------------------------------------- backup


def test_the_backup_holds_the_small_owned_files_and_is_hash_checked(tmp_path):
    host = SandboxHost(tmp_path)
    host.install_sanaei(domains=("v4b.example.com",))
    host.write("opt/acctplus-egress/abc/frps.toml", "cfg")
    host.write("opt/acctplus-egress/abc/frps", "b" * (1500 * 1024))         # a program: over 1 MB, not backed up
    out, chunks = take_backup(host)
    got = dec.read_backup(out, chunks)
    assert got["ok"], got
    assert not (host.root / "run" / "acctplus-backup.tgz").exists()                       # the copy under /run never outlives the read
    names = set(got["names"])
    assert "etc/x-ui/x-ui.db" in names and "var/lib/acctplus-sanaei/state" in names and "opt/acctplus-egress/abc/frps.toml" in names
    assert "etc/letsencrypt/archive/v4b.example.com/privkey1.pem" in names and "etc/systemd/system/x-ui.service" in names
    assert not any(n.endswith("xray-linux-amd64") or n.endswith("/frps") for n in names)
    assert "home/other/notes.txt" not in names and "etc/ssh/sshd_config" not in names
    tar = tarfile.open(fileobj=io.BytesIO(got["data"]), mode="r:gz")
    assert tar.extractfile("var/lib/acctplus-sanaei/state").read() == b"ready:3.9.0"
    assert dec.read_backup(out.replace("sha256=", "sha256=0"), chunks)["reason"] == "backup_hash_mismatch"          # a damaged hash is refused
    assert dec.read_backup(out, ["AAAA" + chunks[0]] + chunks[1:])["ok"] is False
    assert dec.read_backup(out, chunks[:-1])["ok"] is False or len(chunks) == 1


def test_a_server_with_nothing_of_ours_has_an_empty_successful_backup(tmp_path):
    host = SandboxHost(tmp_path)
    got = dec.read_backup(*take_backup(host))
    assert got["ok"] and got["files"] == 0


# ----------------------------------------------------------------------------- removing the panel


def test_the_panel_this_deployment_installed_goes_with_its_certificate_and_nothing_else(tmp_path):
    host = SandboxHost(tmp_path, ufw_active=True)
    host.install_sanaei(domains=("v4b.example.com",))
    host.write("usr/local/other-app/run", "another program")
    host.write("etc/letsencrypt/live/unrelated.example.org/fullchain.pem", "not ours")
    status, out = run(host, dec.remove_sanaei_command())
    assert status == 0 and "owned=yes" in out and "removed=yes" in out and "cert_left" not in out
    left = host.tree()
    assert not any(n.startswith(("usr/local/x-ui", "etc/x-ui", "var/lib/acctplus-sanaei")) for n in left)
    assert "etc/systemd/system/x-ui.service" not in left and "usr/bin/x-ui" not in left and "etc/letsencrypt/live/v4b.example.com/fullchain.pem" not in left
    assert {"usr/local/other-app/run", "etc/letsencrypt/live/unrelated.example.org/fullchain.pem", "etc/ssh/sshd_config", "home/other/notes.txt"} <= left
    assert not (host.root / "run" / "x-ui.active").exists()                   # stopped
    again = run(host, dec.remove_sanaei_command())                            # a second run on a clean server refuses and changes nothing
    assert again[0] == 3 and "owned=no" in again[1] and host.tree() == left


def test_a_panel_without_our_marker_is_never_removed(tmp_path):
    host = SandboxHost(tmp_path)
    host.write("usr/local/x-ui/x-ui", "owner's own panel")
    host.write("etc/x-ui/x-ui.db", "db")
    before = host.tree()
    status, out = run(host, dec.remove_sanaei_command())
    assert status == 3 and "owned=no" in out and host.tree() == before


def test_a_certificate_certbot_cannot_delete_is_reported_and_kept(tmp_path):
    host = SandboxHost(tmp_path)
    host.install_sanaei(domains=("v4b.example.com",))
    host.write("run/certbot.fail")
    status, out = run(host, dec.remove_sanaei_command())
    assert status == 0 and "cert_left=v4b.example.com" in out and (host.root / "etc/letsencrypt/live/v4b.example.com/fullchain.pem").exists()


def test_a_server_is_clean_only_when_nothing_of_ours_is_left_and_the_route_and_ssh_are_as_before(tmp_path):
    host = SandboxHost(tmp_path, ufw_active=True)
    host.install_sanaei()
    host.write("opt/acctplus-egress/abc/cfg", "x")
    before = dec.parse(run(host, dec.inventory_command())[1])
    assert dec.leftovers(before, before)                                      # a server that still has our things is not clean
    run(host, dec.remove_sanaei_command())
    import shutil
    shutil.rmtree(host.root / "opt/acctplus-egress")
    after = dec.parse(run(host, dec.inventory_command())[1])
    assert dec.leftovers(before, after) == []
    (host.root / "run" / "route").write_text("default via 192.0.2.99 dev eth1\n")
    assert dec.leftovers(before, dec.parse(run(host, dec.inventory_command())[1])) == ["default_route_changed"]


def test_a_backup_larger_than_one_read_comes_back_in_chunks_and_still_verifies(tmp_path, monkeypatch):
    monkeypatch.setattr(dec, "CHUNK", 1000)
    host = SandboxHost(tmp_path)
    host.install_sanaei()
    import os
    host.write("opt/acctplus-egress/abc/random.bin", "x")
    (host.root / "opt/acctplus-egress/abc/random.bin").write_bytes(os.urandom(300_000))   # incompressible, so several chunks
    out, chunks = take_backup(host)
    assert len(chunks) > 3
    assert dec.read_backup(out, chunks)["ok"]


# ----------------------------------------------------------------------------- leftovers of earlier tunnels


def leftovers_of_old_tunnels(host):
    """What earlier tunnels (their records gone) leave: services, an engine's `.rollback-*` copy of a unit, a GRE route unit with its proxy, folders with their owner marker."""
    old, other = "6d5ce977-3e66-490d-b52c-fc341c627a73", "ca3fa7e7-5a64-415b-a5cb-233cac30f135"
    host.write(f"etc/systemd/system/acctplus-backhaul-egress-{old}.service", f"ExecStart=/opt/acctplus-backhaul-egress/{old}/backhaul\n")
    host.write(f"etc/systemd/system/acctplus-backhaul-egress-{old}.service.rollback-" + "a" * 32, f"ExecStart=/opt/acctplus-backhaul-egress/{old}/backhaul\n")
    host.write(f"etc/systemd/system/acctplus-gre-egress-{other}.service", f"ExecStop=/usr/bin/python3 /opt/acctplus-gre-egress/{other}/network.py down\n")
    host.write(f"etc/systemd/system/acctplus-gre-egress-{other}-proxy.service", f"Requires=acctplus-gre-egress-{other}.service\nExecStart=/usr/bin/python3 /opt/acctplus-gre-egress/{other}/bridge.py\n")
    host.write(f"opt/acctplus-backhaul-egress/{old}/owner", old)
    host.write(f"opt/acctplus-backhaul-egress/{old}/config.toml", "x")
    host.write(f"opt/acctplus-gre-egress/{other}/owner", other)
    for unit in (f"acctplus-gre-egress-{other}", f"acctplus-gre-egress-{other}-proxy", f"acctplus-backhaul-egress-{old}"):
        host.write(f"run/{unit}.active", "1")
    return old, other


def test_the_sweep_removes_old_tunnel_leftovers_by_positive_ownership_stopping_services_first_and_leaves_what_is_not_proven(tmp_path):
    host = SandboxHost(tmp_path)
    old, other = leftovers_of_old_tunnels(host)
    host.write("etc/systemd/system/acctplus-notours.service", "ExecStart=/usr/bin/something-else\n")                  # our prefix, but nothing points into our namespace
    host.write("etc/systemd/system/acctplus-fw-srv-aaaaaaaaaaaa.service", "ExecStart=/bin/sh -c 'iptables -I INPUT'\n")      # a firewall unit: the firewall step's, not the sweep's
    host.write("opt/acctplus-egress/12345678-0000-0000-0000-000000000000/owner", "some-other-id")                         # a folder whose marker is not its own id
    host.write("etc/systemd/system/other-app.service", "ExecStart=/opt/other-app/run\n")
    host.write("opt/other-app/file", "not ours")
    status, out = run(host, dec.sweep_command())
    assert status == 0 and "swept=" in out
    assert "unproven=" + str(host.root / "etc/systemd/system/acctplus-notours.service") in out and "12345678-0000" in out
    left = host.tree()
    assert not any(n.startswith("etc/systemd/system/acctplus-") for n in left if "notours" not in n and "-fw-" not in n)
    assert not any(f"opt/acctplus-backhaul-egress/{old}" in n or f"opt/acctplus-gre-egress/{other}" in n for n in left)
    assert {"etc/systemd/system/acctplus-notours.service", "etc/systemd/system/acctplus-fw-srv-aaaaaaaaaaaa.service", "etc/systemd/system/other-app.service", "opt/other-app/file",
            "opt/acctplus-egress/12345678-0000-0000-0000-000000000000/owner"} <= left
    assert not (host.root / "run" / f"acctplus-gre-egress-{other}.active").exists()                 # stopped before anything was deleted
    seen = (host.root / "run" / "systemctl.log").read_text().splitlines()
    stops = [line for line in seen if line.startswith("stop ")]
    assert stops.index(f"stop acctplus-gre-egress-{other}-proxy.service") < stops.index(f"stop acctplus-gre-egress-{other}.service")        # the proxy goes before its route unit


def test_a_gre_interface_left_on_the_server_is_seen_by_the_inventory_and_stops_a_clean_verdict(tmp_path):
    host = SandboxHost(tmp_path)
    host.write("run/links", "1: lo: <LOOPBACK>\n2: eth0: <UP>\n7: vpg0123456789@NONE: <POINTOPOINT>\n")
    seen = dec.parse(run(host, dec.inventory_command())[1])
    assert seen["links"] == ["vpg0123456789"]
    assert dec.leftovers(seen, seen) == ["link:vpg0123456789"]
