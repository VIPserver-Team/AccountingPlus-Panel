"""rotate-local-secret: one new secret in every loopback place, nothing else touched, never printed, and put back on any failure."""
import os
import stat
import subprocess
import sys
from pathlib import Path

TOOL = Path(__file__).resolve().parents[1] / "deploy" / "ubuntu" / "radius-sync" / "rotate-local-secret"
OLD = "OldLoopbackSecretValue1234567890abcd"
ROUTER = "RouterSecretMustNeverChange0987654321"
CLIENTS = """# stock header
client localhost {
\tipaddr = 127.0.0.1
\t#secret = ignored-comment-secret
\tsecret = %s
\trequire_message_authenticator = yes
\tlimit {
\t\tmax_connections = 16
\t}
}

client localhost_ipv6 {
\tipv6addr\t= ::1
\tsecret\t\t= %s
}

client accountingplus_mikrotik {
\tipaddr = 203.0.113.246
\tsecret = %s
}
""" % (OLD, OLD, ROUTER)

PY = sys.executable
FAKES = {
    # validates unless the file says INVALID; the fake "server" only knows what the last reload copied
    "freeradius": "import sys,os\nd=sys.argv[sys.argv.index('-d')+1]\nsys.exit(1 if 'INVALID' in open(os.path.join(d,'clients.conf')).read() else 0)\n",
    "systemctl": "import sys,os,shutil\nst=os.environ['FAKE_STATE']\nif sys.argv[1]=='is-active':\n    print('active')\nelif not (os.environ.get('FAKE_NO_RELOAD')=='2' or (os.environ.get('FAKE_NO_RELOAD')=='1' and sys.argv[1]=='reload')):\n    shutil.copy(os.path.join(os.environ['FAKE_FR'],'clients.conf'),os.path.join(st,'loaded.conf'))\n",
    "radclient": "import sys,os\nst=os.environ['FAKE_STATE']\nsecret=open(sys.argv[sys.argv.index('-S')+1]).read().strip()\nloaded=open(os.path.join(st,'loaded.conf')).read()\nprint('Received Access-Reject Id 1' if secret in loaded else 'No reply from server for ID 1')\nsys.exit(0 if secret in loaded else 1)\n",
}


def world(tmp_path, secret_file=True):
    fr, state, bin_ = tmp_path / "fr", tmp_path / "state", tmp_path / "bin"
    for d in (fr, state, bin_):
        d.mkdir()
    (fr / "clients.conf").write_text(CLIENTS)
    os.chmod(fr / "clients.conf", 0o640)
    (state / "loaded.conf").write_text(CLIENTS)
    for name, body in FAKES.items():
        (bin_ / name).write_text("#!%s\n%s" % (PY, body))
        os.chmod(bin_ / name, 0o755)
    secret = tmp_path / "localhost.secret"
    if secret_file:
        secret.write_text(OLD + "\n")
        os.chmod(secret, 0o640)
    return fr, state, bin_, secret


def run(tmp_path, *extra, env=None, **world_kw):
    fr, state, bin_, secret = world(tmp_path, **world_kw)
    cmd = [PY, str(TOOL), "--fr-dir", str(fr), "--secret-file", str(secret), "--freeradius", str(bin_ / "freeradius"), "--radclient", str(bin_ / "radclient"),
           "--systemctl", str(bin_ / "systemctl"), "--settle", "0", *extra]
    done = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, FAKE_STATE=str(state), FAKE_FR=str(fr), **(env or {})), timeout=60)
    return done, fr, state, secret


def test_dry_run_changes_nothing(tmp_path):
    done, fr, state, secret = run(tmp_path)
    assert done.returncode == 0 and "dry run" in done.stdout
    assert (fr / "clients.conf").read_text() == CLIENTS and secret.read_text() == OLD + "\n"


def test_apply_rotates_every_loopback_place_and_nothing_else_and_prints_no_secret(tmp_path):
    done, fr, state, secret = run(tmp_path, "--apply")
    assert done.returncode == 0, done.stdout + done.stderr
    text, new = (fr / "clients.conf").read_text(), secret.read_text().strip()
    assert len(new) == 40 and new != OLD and new.isalnum()
    assert OLD not in text and text.count(new) == 2                                           # both loopback clients, the same new secret
    assert ROUTER in text and "client accountingplus_mikrotik {\n\tipaddr = 203.0.113.246\n\tsecret = %s\n}" % ROUTER in text
    assert "#secret = ignored-comment-secret" in text and "\tlimit {\n\t\tmax_connections = 16\n\t}" in text
    assert stat.S_IMODE(os.stat(fr / "clients.conf").st_mode) == 0o640 and stat.S_IMODE(os.stat(secret).st_mode) == 0o640
    for forbidden in (OLD, new, ROUTER):
        assert forbidden not in done.stdout + done.stderr                                        # never printed
    assert new in (state / "loaded.conf").read_text() and "old secret answered: False" in done.stdout


def test_a_config_that_does_not_validate_is_put_back_byte_for_byte_and_never_activated(tmp_path):
    fr, state, bin_, secret = world(tmp_path)
    # the edit itself cannot be made invalid from outside, so make the fake validator fail once the rotation wrote the new text
    (bin_ / "freeradius").write_text("#!%s\nimport sys,os\nd=sys.argv[sys.argv.index('-d')+1]\nsys.exit(0 if 'OldLoopbackSecretValue' in open(os.path.join(d,'clients.conf')).read() else 1)\n" % PY)
    cmd = [PY, str(TOOL), "--apply", "--fr-dir", str(fr), "--secret-file", str(secret), "--freeradius", str(bin_ / "freeradius"), "--radclient", str(bin_ / "radclient"),
           "--systemctl", str(bin_ / "systemctl"), "--settle", "0"]
    done = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, FAKE_STATE=str(state), FAKE_FR=str(fr)), timeout=60)
    assert done.returncode == 1 and "validation failed" in done.stdout
    assert (fr / "clients.conf").read_text() == CLIENTS and secret.read_text() == OLD + "\n"
    assert (state / "loaded.conf").read_text() == CLIENTS                                         # nothing was reloaded


def test_a_server_that_does_not_take_the_new_secret_gets_the_old_files_back(tmp_path):
    done, fr, state, secret = run(tmp_path, "--apply", env={"FAKE_NO_RELOAD": "1"})
    assert done.returncode == 1 and "not accepted" in done.stdout
    assert (fr / "clients.conf").read_text() == CLIENTS and secret.read_text() == OLD + "\n"


def test_it_refuses_when_the_secret_file_and_clients_conf_disagree(tmp_path):
    fr, state, bin_, secret = world(tmp_path)
    secret.write_text("SomethingElseEntirelyDifferent12345\n")
    done = subprocess.run([PY, str(TOOL), "--apply", "--fr-dir", str(fr), "--secret-file", str(secret), "--freeradius", str(bin_ / "freeradius")], capture_output=True, text=True, timeout=60)
    assert done.returncode == 2 and (fr / "clients.conf").read_text() == CLIENTS


def test_it_works_without_a_secret_file(tmp_path):
    done, fr, state, secret = run(tmp_path, "--apply", secret_file=False)
    assert done.returncode == 0 and not secret.exists() and OLD not in (fr / "clients.conf").read_text()


def test_a_reload_that_does_not_take_is_completed_by_a_restart_only_when_allowed(tmp_path):
    done, fr, state, secret = run(tmp_path, "--apply", "--allow-restart", env={"FAKE_NO_RELOAD": "1"})
    assert done.returncode == 0 and "rotated (restart)" in done.stdout, done.stdout
    assert secret.read_text().strip() in (state / "loaded.conf").read_text() and OLD not in (fr / "clients.conf").read_text()


def test_a_restart_that_still_does_not_take_puts_everything_back_and_restarts_again(tmp_path):
    done, fr, state, secret = run(tmp_path, "--apply", "--allow-restart", env={"FAKE_NO_RELOAD": "2"})
    assert done.returncode == 1 and "restarted again" in done.stdout
    assert (fr / "clients.conf").read_text() == CLIENTS and secret.read_text() == OLD + "\n"
