"""Sanaei installation (legacy procedure, ported): plan first, Owner approval of the exact host, nothing contacted otherwise."""
import pytest
from fastapi.testclient import TestClient

from ng.api.app import create_app
from ng.ras import sanaei_install
from ng.ras.sanaei_install import InstallRefused, install, plan

TARGET = "root@198.51.100.7"


class Runner:
    def __init__(self, ready_after=1, fail=None, state="none"):
        self.calls, self.ready_after, self.polls, self.fail, self.state = [], ready_after, 0, fail, state

    def __call__(self, command, timeout):
        self.calls.append(command)
        if command.startswith(": probe"):
            return 0, self.state + "\n"
        if command.startswith(": mark"):
            return (1, "") if self.fail == "mark" else (0, "")
        if command.startswith(": undo"):
            return 0, ""
        if command.startswith("export XUI_NONINTERACTIVE"):
            return (1, "checksum FAILED") if self.fail == "install" else (0, "downloading\ninstallation finished\n")
        if "x-ui setting" in command:
            return (1, "") if self.fail == "configure" else (0, "")
        if command.startswith("systemctl restart"):
            return (1, "") if self.fail == "restart" else (0, "")
        if command.startswith("JAR=$(mktemp)"):
            self.polls += 1
            return 0, '{"success": true}' if self.polls >= self.ready_after and self.fail != "ready" else ""
        return (1, "") if self.fail == "components" else (0, "")


def test_the_plan_pins_the_installer_hides_the_credentials_and_contacts_nothing():
    out = plan({"ssh_target": TARGET, "admin_username": "adminsecret", "admin_password": "pw-very-secret"})
    text = repr(out)
    assert "pw-very-secret" not in text and "adminsecret" not in text and "[REDACTED]" in text
    assert sanaei_install.INSTALLER_COMMIT in text and sanaei_install.INSTALLER_SHA256 in text
    assert out["writes_done"] is False and out["version"] == "3.9.0" and out["host"] == "198.51.100.7"
    assert [s["step"] for s in out["steps"]] == ["probe", "mark_installing", "install", "configure", "restart", "ready", "components", "mark_ready"]
    assert "stops and disables" in out["rollback"] and "reconfigured, not reinstalled" in out["idempotent"]
    assert "none" in out["tls"]


@pytest.mark.parametrize("change,reason", [
    ({"ssh_target": "bad target"}, "ssh_target_invalid"), ({"provider_version": "9.9.9"}, "unsupported_sanaei_install_version"),
    ({"protocols": ["vless", "wireguard"]}, "unsupported_protocol_selected"), ({"protocols": ["vless", "vless"]}, "unsupported_protocol_selected"),
    ({"management_port": 80}, "management_port_invalid"), ({"web_base_path": "../x"}, "web_base_path_invalid")])
def test_bad_input_is_refused_before_anything_is_built(change, reason):
    with pytest.raises(InstallRefused, match=reason):
        plan({"ssh_target": TARGET, **change})


def test_the_steps_run_in_order_then_a_real_login_is_polled_until_it_works():
    runner = Runner(ready_after=3)
    outcome, creds = install(runner, {"ssh_target": TARGET}, sleep=lambda s: None)
    assert outcome.ok and runner.polls == 3 and outcome.management_port == 2053
    kinds = [("state" if c.startswith(": probe") else "mark" if c.startswith(": mark") else "install" if c.startswith("export")
              else "configure" if "x-ui setting" in c else "restart" if c.startswith("systemctl")
              else "probe" if c.startswith("JAR=") else "components") for c in runner.calls]
    assert kinds == ["state", "mark", "install", "configure", "restart", "probe", "probe", "probe", "components", "mark"]
    assert "installing:3.9.0" in runner.calls[1] and "ready:3.9.0" in runner.calls[-1]
    assert creds["admin_password"] and creds["admin_password"] not in outcome.log_tail


@pytest.mark.parametrize("fail,reason", [("install", "install_script_failed"), ("configure", "post_install_setting_failed"),
                                         ("restart", "restart_after_setting_failed"), ("ready", "management_service_not_ready_after_install"),
                                         ("components", "sanaei_native_component_missing")])
def test_every_failure_has_its_own_reason_and_leaks_no_credentials(fail, reason):
    outcome, creds = install(Runner(fail=fail), {"ssh_target": TARGET}, sleep=lambda s: None)
    assert outcome.ok is False and outcome.reason == reason
    assert creds["admin_password"] not in outcome.log_tail


def test_a_failed_first_install_stops_the_service_it_started_and_can_be_retried():
    runner = Runner(fail="configure")
    outcome, _ = install(runner, {"ssh_target": TARGET}, sleep=lambda s: None)
    assert outcome.reason == "post_install_setting_failed" and outcome.rolled_back == "service_stopped"
    assert any(c.startswith(": undo") for c in runner.calls) and not any(c.startswith(": mark") and "ready:" in c for c in runner.calls)      # no ready marker was written
    retry, _ = install(Runner(state="installing:3.9.0"), {"ssh_target": TARGET}, sleep=lambda s: None)
    assert retry.ok and retry.reused is False                              # the half-made installation is ours: the installer runs again


def test_a_second_install_of_the_same_version_only_reconfigures():
    runner = Runner(state="ready:3.9.0")
    outcome, creds = install(runner, {"ssh_target": TARGET}, sleep=lambda s: None)
    assert outcome.ok and outcome.reused is True
    assert not any(c.startswith("export XUI_NONINTERACTIVE") for c in runner.calls)         # the installer script did not run again
    assert any("x-ui setting" in c for c in runner.calls) and creds["admin_password"]


def test_an_installation_that_is_not_ours_is_refused_unless_adopted_and_a_failure_there_undoes_nothing():
    runner = Runner(state="unowned")
    outcome, _ = install(runner, {"ssh_target": TARGET}, sleep=lambda s: None)
    assert (outcome.ok, outcome.reason) == (False, "existing_installation_unowned") and len(runner.calls) == 1
    adopted = Runner(state="unowned", fail="configure")
    out, _ = install(adopted, {"ssh_target": TARGET, "adopt_existing": True}, sleep=lambda s: None)
    assert out.reason == "post_install_setting_failed" and out.rolled_back == "" and not any(c.startswith(": undo") for c in adopted.calls)
    assert install(Runner(state="ready:3.8.0"), {"ssh_target": TARGET}, sleep=lambda s: None)[0].reason == "installed_version_differs"
    assert install(Runner(state="garbage"), {"ssh_target": TARGET}, sleep=lambda s: None)[0].reason == "install_state_unreadable"


class Host:
    """The panel's own CLI and a login that works only on the port it is configured to."""

    def __init__(self, port=2053, fail_new_login=False, fail_revert=False, busy=()):
        self.port, self.fail_new_login, self.fail_revert, self.busy, self.calls = port, fail_new_login, fail_revert, set(busy), []
        self.original = port

    def __call__(self, command, timeout):
        self.calls.append(command)
        if command.startswith("cd /usr/local/x-ui && ./x-ui setting -show"):
            return 0, f"port: {self.port}\nwebBasePath: /abc123xyz/\nusername: hidden\n"
        if command.startswith("python3 -"):
            return 0, "admin42\n"
        if command.startswith("ss -lnt"):
            return 0, "\n".join(f"0.0.0.0:{p}" for p in self.busy)
        if "x-ui setting -port" in command:
            self.port = int(command.rsplit(" ", 1)[-1])
            if self.fail_revert and self.port == self.original:
                return 1, ""
            return 0, "set port successfully"
        if command.startswith("systemctl restart"):
            return 0, ""
        if command.startswith("JAR="):
            on_new = self.port != self.original
            works = not (on_new and self.fail_new_login)
            return 0, ('{"success": true}' if works and f":{self.port}/" in command else "")
        raise AssertionError(command[:80])


def test_identity_recovery_reads_only_public_fields():
    got = sanaei_install.recover_identity(Host(port=2087))
    assert got == {"admin_username": "admin42", "management_port": 2087, "web_base_path": "abc123xyz"}
    assert "password" not in repr(got)


def test_the_management_port_moves_and_a_real_login_proves_it():
    host = Host()
    out = sanaei_install.change_port(host, {"ssh_target": TARGET, "old_port": 2053, "new_port": 2096, "web_base_path": "abc123xyz",
                                            "admin_username": "u", "admin_password": "p"}, sleep=lambda s: None)
    assert (out.ok, out.port, out.rolled_back) == (True, 2096, False) and host.port == 2096


def test_a_port_change_that_cannot_log_in_puts_the_old_port_back():
    host = Host(fail_new_login=True)
    params = {"ssh_target": TARGET, "old_port": 2053, "new_port": 2096, "web_base_path": "abc123xyz", "admin_username": "u", "admin_password": "pw-secret-9x"}
    out = sanaei_install.change_port(host, params, sleep=lambda s: None)
    assert (out.ok, out.reason, out.rolled_back, out.port) == (False, "new_port_login_failed", True, 2053) and host.port == 2053
    stuck = sanaei_install.change_port(Host(fail_new_login=True, fail_revert=True), params, sleep=lambda s: None)
    assert stuck.rolled_back is False and stuck.reason == "new_port_login_failed"          # reported, never hidden
    taken = sanaei_install.change_port(Host(busy=[2096]), params, sleep=lambda s: None)
    assert taken.reason == "management_port_in_use" and taken.port == 2053


@pytest.mark.parametrize("change,reason", [({"new_port": 2053}, "management_port_invalid"), ({"new_port": 80}, "management_port_invalid"),
                                           ({"web_base_path": "../"}, "web_base_path_invalid"), ({"admin_password": ""}, "admin_credentials_required")])
def test_bad_port_change_input_is_refused(change, reason):
    with pytest.raises(InstallRefused, match=reason):
        sanaei_install.port_plan({"ssh_target": TARGET, "old_port": 2053, "new_port": 2096, "web_base_path": "abc123xyz",
                                  "admin_username": "u", "admin_password": "p", **change})


def world():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    app.state.directory.create_admin("ops", "ops-password", "operator")
    def auth(name, pw): return {"Authorization": "Bearer " + http.post("/api/login", json={"username": name, "password": pw}).json()["token"]}
    return http, app, auth("owner", "owner-password"), auth("ops", "ops-password")


def test_through_the_api_only_the_owner_installs_only_the_confirmed_host_and_never_a_registered_router():
    http, app, owner, ops = world()
    body = {"ssh_target": TARGET, "confirm_host": "198.51.100.7", "scope": "install the panel on this lab server"}
    assert http.post("/api/sanaei/install/preview", headers=owner, json={"ssh_target": TARGET}).json()["writes_done"] is False
    assert http.post("/api/sanaei/install", headers=ops, json=body).status_code == 403
    tried = http.post("/api/sanaei/install", headers=owner, json=body).json()                                  # no runner: the production SSH path
    assert tried["ok"] is False and "remote_not_authorized" not in str(tried)                                  # it really tried; the test network refused it
    runner = Runner()
    app.state.ras.install_runner_for = lambda target: runner
    assert http.post("/api/sanaei/install", headers=owner, json={**body, "confirm_host": "other.example"}).json()["detail"] == "confirmation_mismatch"
    assert http.post("/api/sanaei/install", headers=owner, json={**body, "scope": "x"}).json()["detail"] == "scope_required"
    assert runner.calls == []
    http.post("/api/wireguard/servers", headers=owner, json={"name": "edge", "ssh_target": "acctplus@198.51.100.7", "endpoint": "198.51.100.7"})
    assert http.post("/api/sanaei/install", headers=owner, json=body).json()["detail"] == "target_protected"          # a registered router
    assert runner.calls == []


def test_a_successful_install_returns_the_credentials_once_and_audits_without_them(monkeypatch):
    http, app, owner, ops = world()
    runner = Runner()
    app.state.ras.install_runner_for = lambda target: runner
    import ng.ras.sanaei_install as module
    monkeypatch.setattr(module.time, "sleep", lambda s: None)
    body = {"ssh_target": TARGET, "confirm_host": "198.51.100.7", "scope": "install the panel on this lab server"}
    done = http.post("/api/sanaei/install", headers=owner, json=body).json()
    assert done["ok"] is True and done["live_qualified"] is False and done["admin_password"] and done["management_port"] == 2053
    audit = [row for row in http.get("/api/audit", headers=owner).json()["items"] if row["action"] == "ras.sanaei.install"]
    assert len(audit) == 1 and done["admin_password"] not in audit[0]["detail"] and "198.51.100.7" in audit[0]["detail"]
    assert http.get("/api/ras", headers=owner).json()["items"] == [] or all(i["kind"] != "sanaei" for i in http.get("/api/ras", headers=owner).json()["items"])


PORT = {"ssh_target": TARGET, "old_port": 2053, "new_port": 2096, "web_base_path": "abc123xyz", "admin_username": "u", "admin_password": "pw-secret-9x"}
OK_SCOPE = {"confirm_host": "198.51.100.7", "scope": "change the lab panel port"}


def test_recover_and_port_change_use_the_same_gates_as_install_and_never_log_the_password(monkeypatch):
    import ng.ras.sanaei_install as module
    monkeypatch.setattr(module.time, "sleep", lambda s: None)
    http, app, owner, ops = world()
    assert http.post("/api/sanaei/port/preview", headers=owner, json=PORT).json()["writes_done"] is False
    assert http.post("/api/sanaei/port", headers=ops, json={**PORT, **OK_SCOPE}).status_code == 403
    tried = http.post("/api/sanaei/port", headers=owner, json={**PORT, **OK_SCOPE}).json()
    assert tried["ok"] is False and "remote_not_authorized" not in str(tried)                                  # no switch: the real SSH path ran and was refused
    host = Host()
    app.state.ras.install_runner_for = lambda target: host
    assert http.post("/api/sanaei/port", headers=owner, json={**PORT, "confirm_host": "other.example", "scope": "change the lab panel port"}).json()["detail"] == "confirmation_mismatch"
    assert host.calls == []
    moved = http.post("/api/sanaei/port", headers=owner, json={**PORT, **OK_SCOPE}).json()
    assert moved["ok"] is True and moved["port"] == 2096
    recovered = http.post("/api/sanaei/recover", headers=owner, json={"ssh_target": TARGET, **OK_SCOPE}).json()
    assert recovered["identity"]["admin_username"] == "admin42" and "password" not in str(recovered)
    trail = str([row for row in http.get("/api/audit", headers=owner).json()["items"] if row["action"].startswith("ras.sanaei")])
    assert "ras.sanaei.change_port" in trail and "ras.sanaei.recover" in trail and PORT["admin_password"] not in trail
    http.post("/api/wireguard/servers", headers=owner, json={"name": "edge", "ssh_target": "acctplus@198.51.100.7", "endpoint": "198.51.100.7"})
    assert http.post("/api/sanaei/recover", headers=owner, json={"ssh_target": TARGET, **OK_SCOPE}).json()["detail"] == "target_protected"


def _sanaei_probe_fragment(command, tmp_path):
    """The part of a probe command that reads the marker, pointed at a scratch directory instead of /var/lib and /usr/local."""
    import re
    part = re.search(r"if \[ -f /var/lib/acctplus-sanaei/state \].*?fi", command, re.S).group(0) if "/var/lib/acctplus-sanaei/state" in command else command
    return (part.replace("/var/lib/acctplus-sanaei", str(tmp_path / "state")).replace("/usr/local/x-ui/x-ui", str(tmp_path / "x-ui")))


@pytest.mark.parametrize("marker,binary,expected", [
    ("ready:3.9.0", True, "ready:3.9.0"),
    ("ready:3.9.0", False, "marker_only:ready:3.9.0"),            # x-ui removed outside AccountingPlus: the marker stays behind
    ("installing:3.9.0", False, "installing:3.9.0"),                # a first install that never got as far as the binary keeps its own word
    (None, True, "unowned"),
    (None, False, "none"),
])
def test_the_shell_probes_agree_a_marker_without_the_installation_is_marker_only(tmp_path, marker, binary, expected):
    import subprocess
    from ng.tunnels import ssh
    (tmp_path / "state").mkdir()
    if marker:
        (tmp_path / "state" / "state").write_text(marker)
    if binary:
        (tmp_path / "x-ui").write_text("")
    install_probe = _sanaei_probe_fragment(sanaei_install._probe().replace(": probe; ", ""), tmp_path).replace("|| systemctl cat x-ui >/dev/null 2>&1", "")
    facts_probe = _sanaei_probe_fragment(ssh.FACTS_COMMAND, tmp_path)
    got_install = subprocess.run(["/bin/sh", "-c", install_probe], capture_output=True, text=True).stdout.strip()
    got_facts = subprocess.run(["/bin/sh", "-c", facts_probe.replace('echo "sanaei=$s"', 'echo "$s"').replace("echo sanaei=unowned", "echo unowned").replace("echo sanaei=none", "echo none")], capture_output=True, text=True).stdout.strip()
    assert got_install == expected and got_facts == expected


def test_an_installation_that_left_only_its_marker_is_installed_again_not_reused():
    runner = Runner(state="marker_only:ready:3.9.0")
    outcome, _creds = install(runner, {"ssh_target": TARGET})
    assert outcome.ok and outcome.reused is False
    assert any(c.startswith("export XUI_NONINTERACTIVE") for c in runner.calls)                          # the installer ran: reuse would only have configured a missing x-ui


# ---- two sources: the verified local copy on this AccountingPlus server (sent over SSH) and the official GitHub installer

import hashlib
import io
import tarfile

from ng.ras import sanaei_mirror


@pytest.fixture
def mirror(tmp_path, monkeypatch):
    """A local copy whose pinned hashes are those of small stand-in files (the real archives are 80 MB)."""
    monkeypatch.setenv("NG_SANAEI_MIRROR", str(tmp_path / "mirror"))
    archive = tmp_path / "x-ui-linux-amd64.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        data = b"#!/bin/sh\n"
        info = tarfile.TarInfo("x-ui/x-ui")
        info.size, info.mode = len(data), 0o755
        tar.addfile(info, io.BytesIO(data))
    blobs = {"x-ui-linux-amd64.tar.gz": archive.read_bytes(), "x-ui-linux-arm64.tar.gz": b"arm64 archive", "LICENSE": b"GPL-3.0"}
    monkeypatch.setattr(sanaei_mirror, "FILES", {name: hashlib.sha256(blob).hexdigest() for name, blob in blobs.items()})

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def opener(url, timeout):
        name = url.rsplit("/", 1)[-1]
        return Response(blobs[name])
    return {"blobs": blobs, "opener": opener}


class LocalRunner(Runner):
    """The fake server for the local source: it reports its machine type and receives the archive byte for byte (`put`)."""

    def __init__(self, machine="x86_64", target_exit=0, **kw):
        super().__init__(**kw)
        self.machine, self.target_exit, self.received = machine, target_exit, {}

    def put(self, local, remote, timeout):
        self.received[remote] = open(local, "rb").read()
        return 0, ""

    def __call__(self, command, timeout):
        if command.startswith(": arch"):
            self.calls.append(command)
            return 0, self.machine + "\n"
        if command.startswith("set -e; f="):
            self.calls.append(command)
            if self.target_exit:
                return self.target_exit, "sanaei_archive_checksum_mismatch"
            return 0, "x-ui v3.9.0 installation finished (AccountingPlus local copy)\n"
        if command.startswith(": restore"):
            self.calls.append(command)
            return 0, ""
        return super().__call__(command, timeout)


def test_the_local_copy_is_fetched_once_verified_and_a_corrupt_file_is_refused(mirror, monkeypatch):
    out = sanaei_mirror.fetch(opener=mirror["opener"])
    assert out["ready"] and sorted(out["fetched"]) == sorted(mirror["blobs"]) and out["arches"] == ["amd64", "arm64"]
    assert sanaei_mirror.fetch(opener=mirror["opener"])["fetched"] == []                        # nothing downloaded twice
    monkeypatch.setattr(sanaei_mirror, "FILES", {**sanaei_mirror.FILES, "LICENSE": "0" * 64})   # upstream changed under the pin
    with pytest.raises(ValueError, match="checksum_mismatch"):
        sanaei_mirror.fetch(opener=mirror["opener"])
    assert "LICENSE" not in [p.name for p in sanaei_mirror.root().iterdir() if not p.name.startswith(".")] or not sanaei_mirror.status()["files"]["LICENSE"]


def test_a_bundle_round_trips_and_only_the_pinned_names_are_taken(mirror, tmp_path, monkeypatch):
    sanaei_mirror.fetch(opener=mirror["opener"])
    made = sanaei_mirror.bundle(str(tmp_path / "bundle.tar"))
    assert made["version"] == "3.9.0"
    monkeypatch.setenv("NG_SANAEI_MIRROR", str(tmp_path / "other"))
    with tarfile.open(tmp_path / "bundle.tar", "a") as tar:
        extra = b"rm -rf /"
        info = tarfile.TarInfo("sanaei-v3.9.0/evil.sh")
        info.size = len(extra)
        tar.addfile(info, io.BytesIO(extra))
    out = sanaei_mirror.import_bundle(str(tmp_path / "bundle.tar"))
    assert out["ready"] and "evil.sh" not in out["imported"] and not (sanaei_mirror.root() / "evil.sh").exists()


def test_the_local_source_sends_the_verified_archive_over_ssh_and_never_reaches_github(mirror):
    sanaei_mirror.fetch(opener=mirror["opener"])
    runner = LocalRunner()
    outcome, creds = install(runner, {"ssh_target": TARGET}, sleep=lambda s: None)     # the default when a local copy exists
    assert outcome.ok, outcome
    (remote, sent), = runner.received.items()
    assert sent == mirror["blobs"]["x-ui-linux-amd64.tar.gz"] and remote.startswith("/tmp/acctplus-xui-")
    script = next(c for c in runner.calls if c.startswith("set -e; f="))
    assert sanaei_mirror.FILES["x-ui-linux-amd64.tar.gz"] in script and "sha256sum -c" in script and "xray-linux-amd64" in script
    assert not any("github" in c for c in runner.calls)
    assert any("x-ui setting" in c for c in runner.calls) and runner.calls[-1].startswith(": mark") and "ready:3.9.0" in runner.calls[-1]


@pytest.mark.parametrize("machine,reason", [("armv7l", "unsupported_architecture"), ("x86_64", "sanaei_archive_checksum_mismatch")])
def test_an_unsupported_machine_or_a_bad_archive_on_the_target_is_refused_cleanly(mirror, machine, reason):
    sanaei_mirror.fetch(opener=mirror["opener"])
    runner = LocalRunner(machine=machine, target_exit=98 if machine == "x86_64" else 0)
    outcome, _ = install(runner, {"ssh_target": TARGET, "install_source": "local"}, sleep=lambda s: None)
    assert not outcome.ok and outcome.reason == reason
    if machine == "x86_64":
        assert outcome.rolled_back == "service_stopped"


def test_the_local_source_without_a_local_copy_is_refused_before_contacting_the_server(tmp_path, monkeypatch):
    monkeypatch.setenv("NG_SANAEI_MIRROR", str(tmp_path / "empty"))
    with pytest.raises(InstallRefused, match="sanaei_local_copy_missing"):
        plan({"ssh_target": TARGET, "install_source": "local"})
    assert plan({"ssh_target": TARGET})["source"] == "github"                       # no local copy: the GitHub installer is the default


def test_a_reinstall_replaces_the_files_and_a_failure_puts_the_previous_ones_back(mirror):
    sanaei_mirror.fetch(opener=mirror["opener"])
    ok = LocalRunner(state="ready:3.9.0")
    outcome, _ = install(ok, {"ssh_target": TARGET, "reinstall": True}, sleep=lambda s: None)
    assert outcome.ok and not outcome.reused and any(c.startswith("set -e; f=") for c in ok.calls) and "rm -rf /usr/local/x-ui.previous" in ok.calls
    broken = LocalRunner(state="ready:3.9.0", target_exit=99)
    outcome, _ = install(broken, {"ssh_target": TARGET, "reinstall": True}, sleep=lambda s: None)
    assert outcome.reason == "sanaei_archive_incomplete" and outcome.rolled_back == "previous_files_restored"
    assert any(c.startswith(": restore") for c in broken.calls) and not any(c.startswith(": undo") for c in broken.calls)
    plain = LocalRunner(state="ready:3.9.0")
    outcome, _ = install(plain, {"ssh_target": TARGET}, sleep=lambda s: None)
    assert outcome.reused and not plain.received                                   # without reinstall: reconfigured only


def test_the_github_source_says_when_github_cannot_be_reached(tmp_path, monkeypatch):
    monkeypatch.setenv("NG_SANAEI_MIRROR", str(tmp_path / "empty"))

    class Offline(Runner):
        def __call__(self, command, timeout):
            if command.startswith("export XUI_NONINTERACTIVE"):
                self.calls.append(command)
                assert "https://github.com/MHSanaei/3x-ui" in command and sanaei_install.INSTALLER_SHA256 in command
                return 97, "github_unreachable"
            return super().__call__(command, timeout)
    runner = Offline()
    outcome, _ = install(runner, {"ssh_target": TARGET, "install_source": "github"}, sleep=lambda s: None)
    assert outcome.reason == "github_unreachable" and outcome.rolled_back == "service_stopped"
