"""The installer for the read-only PPP session reader, run for real against a scratch directory (no root, no systemd, no router).

What must hold: a dry run changes nothing; installing makes a key for this reader only, an EMPTY router list and the units, and does NOT start the timer; a host key
is pinned only when its fingerprint equals the one the Owner supplied; the timer cannot be enabled without a router and a pinned key; and removal keeps the key."""
import json
import os
import pathlib
import shutil
import stat
import subprocess
import tempfile

from ng.radius import ppp_collector as pc

SOURCE = pathlib.Path(__file__).resolve().parents[1] / "deploy" / "ubuntu" / "ppp-collector"


class Install:
    def __init__(self):
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="ng-ppp-install-"))
        self.pkg, self.units, self.state, self.app, self.bin = (self.root / n for n in ("pkg", "units", "state", "app", "bin"))
        for directory in (self.pkg, self.units, self.bin, self.app / "backend" / "ng" / "radius"):
            directory.mkdir(parents=True)
        (self.app / "backend" / "ng" / "radius" / "ppp_collector.py").write_text("# deployed\n")
        for name in ("install.sh", "vpnplus-ppp-collector.service", "vpnplus-ppp-collector.timer"):
            shutil.copy(SOURCE / name, self.pkg / name)
        self.log = self.root / "systemctl.log"
        self._script("systemctl", '#!/bin/sh\necho "$@" >> "%s"\n' % self.log)
        # a router's RSA host key: a real key pair, so the fingerprint handling is the real one
        host = self.root / "host_key"
        subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(host)], check=True)
        key = " ".join(host.with_suffix(".pub").read_text().split()[:2])
        self.fingerprint = subprocess.run(["ssh-keygen", "-lf", str(host) + ".pub", "-E", "sha256"], capture_output=True, text=True, check=True).stdout.split()[1]
        self._script("ssh-keyscan", '#!/bin/sh\n[ -n "$FAKE_NO_KEY" ] && exit 1\necho "192.0.2.10 %s"\n' % key)

    def _script(self, name, body):
        path = self.bin / name
        path.write_text(body)
        path.chmod(0o755)

    def run(self, *args, extra=None):
        env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"], TEST_NOROOT="1", STATE=str(self.state), UNITS=str(self.units),
                   APP_USER=os.environ.get("USER", "root"), APP_DIR=str(self.app), **(extra or {}))
        return subprocess.run(["sh", str(self.pkg / "install.sh"), *args], capture_output=True, text=True, env=env, timeout=120)

    def systemctl_calls(self):
        return self.log.read_text().splitlines() if self.log.exists() else []


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


def test_a_dry_run_changes_nothing():
    inst = Install()
    done = inst.run()
    assert done.returncode == 0, done.stderr
    assert "DRY-RUN" in done.stdout and "would" in done.stdout
    assert not inst.state.exists() and not list(inst.units.iterdir()) and inst.systemctl_calls() == []


def test_installing_makes_a_key_for_this_reader_an_empty_router_list_and_the_units_but_does_not_start_anything():
    inst = Install()
    done = inst.run("--apply")
    assert done.returncode == 0, done.stderr + done.stdout
    assert mode(inst.state) == 0o700 and mode(inst.state / "id_rsa") == 0o600
    described = subprocess.run(["ssh-keygen", "-lf", str(inst.state / "id_rsa.pub")], capture_output=True, text=True).stdout
    assert described.startswith("4096 ") and "vpnplus-ppp-collector" in described and "(RSA)" in described
    assert (inst.state / "id_rsa.pub").read_text().strip() in done.stdout                         # the public key to give the router is printed
    assert json.loads((inst.state / "routers.json").read_text())["routers"] == [] and mode(inst.state / "routers.json") == 0o600
    assert pc.load_config(inst.state / "routers.json")["routers"] == []                          # the template is a valid configuration
    assert sorted(p.name for p in inst.units.iterdir()) == ["vpnplus-ppp-collector.service", "vpnplus-ppp-collector.timer"]
    assert inst.systemctl_calls() == ["daemon-reload"]                                           # nothing enabled, nothing started
    assert "NOT running" in done.stdout


def test_installing_again_keeps_the_key_and_the_owners_router_list():
    inst = Install()
    assert inst.run("--apply").returncode == 0
    key = (inst.state / "id_rsa").read_bytes()
    (inst.state / "routers.json").write_text('{"routers": [{"name": "kept"}]}')
    assert inst.run("--apply").returncode == 0
    assert (inst.state / "id_rsa").read_bytes() == key and "kept" in (inst.state / "routers.json").read_text()


def test_it_refuses_to_install_before_the_reader_is_deployed():
    inst = Install()
    (inst.app / "backend" / "ng" / "radius" / "ppp_collector.py").unlink()
    done = inst.run("--apply")
    assert done.returncode != 0 and "deploy the panel code first" in done.stderr
    assert not inst.state.exists() and not list(inst.units.iterdir())


def test_a_host_key_is_pinned_only_when_its_fingerprint_is_the_one_the_owner_supplied():
    inst = Install()
    assert inst.run("--apply").returncode == 0
    wrong = inst.run("--pin-host-key", "192.0.2.10", "22", "SHA256:" + "A" * 43)
    assert wrong.returncode != 0 and "FINGERPRINTS DIFFER" in wrong.stderr
    assert not (inst.state / "known_hosts").exists() or (inst.state / "known_hosts").read_text() == ""
    assert inst.fingerprint in wrong.stdout                                                      # it shows what the router presented, so the Owner can compare
    right = inst.run("--pin-host-key", "192.0.2.10", "22", inst.fingerprint)
    assert right.returncode == 0, right.stderr
    assert mode(inst.state / "known_hosts") == 0o600 and "192.0.2.10 ssh-rsa" in (inst.state / "known_hosts").read_text()
    bare = inst.run("--pin-host-key", "192.0.2.10", "22", inst.fingerprint.removeprefix("SHA256:"))      # the prefix is optional
    assert bare.returncode == 0
    missing = inst.run("--pin-host-key", "192.0.2.10", "22", inst.fingerprint, extra={"FAKE_NO_KEY": "1"})
    assert missing.returncode != 0 and "could not read an RSA host key" in missing.stderr
    assert inst.run("--pin-host-key", "192.0.2.10").returncode == 2


def test_the_timer_cannot_be_enabled_without_a_router_and_a_pinned_host_key():
    inst = Install()
    assert inst.run("--apply").returncode == 0
    assert inst.run("--enable").returncode != 0 and "no pinned host key" in inst.run("--enable").stderr
    assert inst.run("--pin-host-key", "192.0.2.10", "22", inst.fingerprint).returncode == 0
    assert inst.run("--enable").returncode != 0 and "no enabled router" in inst.run("--enable").stderr
    entry = {"name": "r", "nas_ip": "192.0.2.10", "user": "ng-ro", "key": str(inst.state / "id_rsa"), "known_hosts": str(inst.state / "known_hosts")}
    (inst.state / "routers.json").write_text(json.dumps({"routers": [dict(entry, enabled=False)]}))
    assert inst.run("--enable").returncode != 0                                                  # a disabled entry does not count
    (inst.state / "routers.json").write_text(json.dumps({"routers": [entry]}))
    done = inst.run("--enable")
    assert done.returncode == 0 and "enable --now vpnplus-ppp-collector.timer" in inst.systemctl_calls()
    assert inst.run("--disable").returncode == 0 and "disable --now vpnplus-ppp-collector.timer" in inst.systemctl_calls()


def test_uninstalling_removes_the_units_and_keeps_the_key_and_the_list():
    inst = Install()
    assert inst.run("--apply").returncode == 0
    key = (inst.state / "id_rsa").read_bytes()
    done = inst.run("--uninstall")
    assert done.returncode == 0 and not list(inst.units.iterdir())
    assert (inst.state / "id_rsa").read_bytes() == key and (inst.state / "routers.json").exists() and "Kept" in done.stdout


def test_the_service_runs_as_the_application_user_with_the_narrowest_write_access_and_the_timer_every_ten_seconds():
    service = [line.strip() for line in (SOURCE / "vpnplus-ppp-collector.service").read_text().splitlines() if line.strip() and not line.strip().startswith("#")]
    assert "User=deployer" in service and "Type=oneshot" in service and "NoNewPrivileges=yes" in service and "ProtectSystem=strict" in service
    assert "ReadWritePaths=/var/lib/vpnplus-nextgen/ppp-collector" in service and not any(line == "User=root" for line in service)
    assert any(line.startswith("ExecStart=") and line.endswith("-m ng.radius.ppp_collector") for line in service)
    timer = (SOURCE / "vpnplus-ppp-collector.timer").read_text()
    assert "OnUnitActiveSec=10s" in timer and "Unit=vpnplus-ppp-collector.service" in timer
