"""The installer for the activation agent, run for real against a scratch directory with stand-in tools (no root, no systemd, no real FreeRADIUS).

What must hold: a dry run changes nothing; installing adds exactly one line to radiusd.conf and never touches clients.conf; a failed FreeRADIUS check puts
radiusd.conf back; nothing is restarted and no firewall rule is added; and uninstalling takes the line, the units and the chain out again."""
import hashlib
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from radius_sync_fakes import CHAIN, Server  # noqa: E402

SOURCE = Path(__file__).resolve().parents[1] / "deploy" / "ubuntu" / "radius-sync"


class Install:
    def __init__(self):
        self.server = Server(include=False)
        (self.server.fr / "ng-clients.conf").unlink()
        self.root = self.server.root
        self.pkg = self.root / "pkg"
        self.pkg.mkdir()
        for name in ("install.sh", "vpnplus-radius-sync.service", "vpnplus-radius-sync.path", "vpnplus-radius-sync-restore.service"):
            shutil.copy(SOURCE / name, self.pkg / name)
        stub = self.pkg / "vpnplus-radius-sync"
        stub.write_text('#!/bin/sh\necho "$@" >> "%s"\n' % (self.root / "agent-calls.txt"))      # the agent itself is tested in test_radius_sync_agent.py
        stub.chmod(0o755)
        self.units, self.binfile = self.root / "units", self.root / "sbin" / "vpnplus-radius-sync"
        self.units.mkdir()
        self.binfile.parent.mkdir()
        self.state, self.sync = self.root / "state", self.root / "sync"

    def run(self, *flags):
        env = dict(os.environ, PATH=str(self.server.bin) + os.pathsep + os.environ["PATH"], FAKE_STATE=str(self.server.fake_state), TEST_NOROOT="1",
                   FR=str(self.server.fr), SYNC=str(self.sync), STATE=str(self.state), UNITS=str(self.units), BIN=str(self.binfile),
                   API_USER=os.environ.get("USER", "root"), FR_GROUP=self.server.group)
        return subprocess.run(["sh", str(self.pkg / "install.sh"), *flags], capture_output=True, text=True, env=env, timeout=60)

    def tree(self):
        out = {}
        for path in sorted(self.root.rglob("*")):
            if path.is_file() and "fake-state" not in path.name and path.parent != self.pkg:
                out[str(path.relative_to(self.root))] = hashlib.sha256(path.read_bytes()).hexdigest()
        return out

    def radiusd(self):
        return (self.server.fr / "radiusd.conf").read_text()


def test_a_dry_run_changes_nothing_and_says_what_it_would_do():
    inst = Install()
    before, calls = inst.tree(), inst.server.fake()["log"]
    done = inst.run()
    assert done.returncode == 0, done.stderr
    assert "DRY-RUN" in done.stdout and "would" in done.stdout and "Nothing was changed" in done.stdout
    assert inst.tree() == before and inst.server.fake()["log"] == calls
    assert not inst.binfile.exists() and not list(inst.units.iterdir())


def test_installing_adds_exactly_one_include_line_and_touches_nothing_else_that_exists():
    inst = Install()
    original, static = inst.radiusd(), inst.server.static_hash()
    done = inst.run("--apply")
    assert done.returncode == 0, done.stderr + done.stdout
    after = inst.radiusd()
    assert after.splitlines() == [line for original_line in original.splitlines() for line in
                                  ([original_line, "$INCLUDE ng-clients.conf"] if original_line == "$INCLUDE clients.conf" else [original_line])]
    assert after.count("$INCLUDE ng-clients.conf") == 1 and after.index("$INCLUDE clients.conf") < after.index("$INCLUDE ng-clients.conf")
    assert inst.server.static_hash() == static                                                  # clients.conf is byte for byte what it was
    backup = next((inst.state / "install-backup").iterdir()) / "radiusd.conf"
    assert backup.read_text() == original                                                       # the rollback copy is the original
    managed = inst.server.fr / "ng-clients.conf"
    assert managed.read_text().count("client ") == 0 and stat.S_IMODE(managed.stat().st_mode) == 0o640       # header only: no client, nothing activated
    assert stat.S_IMODE(inst.binfile.stat().st_mode) == 0o755 and sorted(p.name for p in inst.units.iterdir()) == [
        "vpnplus-radius-sync-restore.service", "vpnplus-radius-sync.path", "vpnplus-radius-sync.service"]
    assert stat.S_IMODE(inst.sync.stat().st_mode) == 0o700 and (inst.sync / "staged").is_dir() and stat.S_IMODE(inst.state.stat().st_mode) == 0o700
    assert (inst.root / "agent-calls.txt").read_text().startswith("inspect")                   # it took one reading and applied nothing


def test_installing_never_restarts_freeradius_or_touches_the_firewall():
    inst = Install()
    assert inst.run("--apply").returncode == 0
    assert inst.server.fake()["restarts"] == 0 and inst.server.calls("iptables") == [] and inst.server.calls("iptables-restore") == []
    verbs = [entry[1] for entry in inst.server.calls("systemctl")]
    assert "restart" not in verbs and "reload" not in verbs and "stop" not in verbs
    assert inst.server.input_rules() == __import__("radius_sync_fakes").BASELINE and inst.server.chain_rules() == []


def test_installing_twice_does_not_add_the_line_twice():
    inst = Install()
    assert inst.run("--apply").returncode == 0
    first = inst.radiusd()
    assert inst.run("--apply").returncode == 0
    assert inst.radiusd() == first and inst.radiusd().count("$INCLUDE ng-clients.conf") == 1


def test_a_failed_freeradius_check_restores_radiusd_conf_and_enables_nothing():
    inst = Install()
    original = inst.radiusd()
    inst.server.set_fake(reject_config=True)
    done = inst.run("--apply")
    assert done.returncode != 0 and "restored" in done.stderr
    assert inst.radiusd() == original
    assert not list(inst.units.iterdir())                                                      # no unit was installed
    assert not any(entry[1] in ("enable", "daemon-reload") for entry in inst.server.calls("systemctl"))
    assert inst.server.fake()["restarts"] == 0 and inst.server.calls("iptables") == []


def test_it_refuses_to_install_when_there_is_no_clients_include_to_follow():
    inst = Install()
    (inst.server.fr / "radiusd.conf").write_text("prefix = /etc\n")
    done = inst.run("--apply")
    assert done.returncode != 0 and "not installing" in done.stderr
    assert inst.radiusd() == "prefix = /etc\n" and not inst.binfile.exists()


def test_uninstalling_removes_the_line_the_units_and_the_chain_and_keeps_clients_conf():
    inst = Install()
    assert inst.run("--apply").returncode == 0
    inst.server.set_fake(chains={CHAIN: [{"rule": "-A %s -s 203.0.113.9/32 -p udp -m udp --dport 1812 -j ACCEPT" % CHAIN, "pkts": 0, "bytes": 0}]},
                         input=__import__("radius_sync_fakes").BASELINE + ["-A INPUT -p udp -m udp --dport 1812:1813 -j %s" % CHAIN])
    static = inst.server.static_hash()
    done = inst.run("--uninstall")
    assert done.returncode == 0, done.stderr
    assert "$INCLUDE ng-clients.conf" not in inst.radiusd() and "$INCLUDE clients.conf" in inst.radiusd()
    assert not inst.binfile.exists() and not list(inst.units.iterdir())
    assert inst.server.chain_rules() == [] and CHAIN not in " ".join(inst.server.input_rules())
    assert inst.server.static_hash() == static and (inst.server.fr / "ng-clients.conf").exists()      # the managed file is left for the Owner to look at
    assert inst.server.fake()["restarts"] == 0


def test_the_units_do_not_set_user_explicitly_because_that_breaks_the_freeradius_check_under_this_hardening():
    # Measured on the server: User=root together with ProtectKernelModules=yes and NoNewPrivileges=yes leaves the process without the capability FreeRADIUS needs
    # to switch to its own user, so "freeradius -Cx" fails inside the unit while it passes from a shell. Root is the default for a system service anyway.
    for name in ("vpnplus-radius-sync.service", "vpnplus-radius-sync-restore.service"):
        lines = [line.strip() for line in (SOURCE / name).read_text().splitlines() if line.strip() and not line.strip().startswith("#")]
        assert not any(line.startswith("User=") or line.startswith("Group=") for line in lines), name
        assert "NoNewPrivileges=yes" in lines and "ProtectSystem=strict" in lines, name              # the hardening itself is kept
