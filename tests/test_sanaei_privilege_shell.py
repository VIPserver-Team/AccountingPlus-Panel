"""The sudo probe and the sudo wrapper, executed by a REAL shell (Issue 2, local integration).

The other privilege tests parse what a simulated host answers. This one runs the actual shell text AccountingPlus sends (the facts command with its privilege probe, and the `sudo -n --
sh -c '<command>'` wrapper) in a real `/bin/sh`, with a PATH that holds only small stand-ins for `sudo` and `id`, so the `case` patterns, the quoting and the exit codes are exercised for
real: root, working sudo, a password required, not in sudoers, not allowed to execute, no tty, and no sudo at all.

Proven: the probe prints the right `elevation` / `privilege_reason` / `user` in each case and `parse_facts` reads them; a wrapped command produces exactly the output the bare command
produces (quotes, heredocs, command substitution, unicode, newlines, a long script, stdin). Not proven: a real sshd, a real sudoers file, the `ssh` binary, a real Ubuntu `sudo` (its
messages are the documented ones). Those need the disposable servers listed in docs/ras/LIVE-ACCEPTANCE.md."""
import os
import stat
import subprocess

import pytest

from ng.tunnels import privilege, ssh

SUDO = '''#!/bin/sh
case "$SUDO_MODE" in
  password) echo "sudo: a password is required" >&2; exit 1;;
  denied) echo "deploy is not in the sudoers file." >&2; exit 1;;
  notallowed) echo "Sorry, user deploy is not allowed to execute '/bin/sh -c id -u' as root on host." >&2; exit 1;;
  tty) echo "sudo: sorry, you must have a tty to run sudo" >&2; exit 1;;
esac
[ "$1" = -n ] && shift
[ "$1" = -- ] && shift
ELEVATED=1 exec "$@"
'''
ID = '''#!/bin/sh
who="${FAKE_USER:-deploy}"; uid="${FAKE_UID:-1000}"
if [ "$ELEVATED" = 1 ]; then who=root; uid=0; fi
case "$1" in -u) echo "$uid";; -un) echo "$who";; *) echo "uid=$uid($who)";; esac
'''
TOOLS = ("sh", "cat", "tr", "wc", "uname", "head", "sort")


@pytest.fixture
def shims(tmp_path):
    folder = tmp_path / "bin"
    folder.mkdir()
    for name in TOOLS:
        for base in ("/bin", "/usr/bin"):
            if os.path.exists(f"{base}/{name}"):
                os.symlink(f"{base}/{name}", folder / name)
                break
    (folder / "id").write_text(ID)
    (folder / "id").chmod(stat.S_IRWXU)
    return folder


def run(shims, command, *, mode="ok", sudo=True, user="deploy", uid="1000", stdin=None):
    if sudo:
        (shims / "sudo").write_text(SUDO)
        (shims / "sudo").chmod(stat.S_IRWXU)
    elif (shims / "sudo").exists():
        (shims / "sudo").unlink()
    env = {"PATH": str(shims), "SUDO_MODE": mode, "FAKE_USER": user, "FAKE_UID": uid, "LC_ALL": "C.UTF-8"}
    done = subprocess.run(["/bin/sh", "-c", command], env=env, input=stdin, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
    return done.returncode, done.stdout


@pytest.mark.parametrize("kwargs,expected", [
    ({"user": "root", "uid": "0"}, {"elevation": "root", "reason": "", "user": "root"}),
    ({}, {"elevation": "sudo", "reason": "", "user": "deploy"}),
    ({"mode": "password"}, {"elevation": "none", "reason": "sudo_password_required", "user": "deploy"}),
    ({"mode": "denied"}, {"elevation": "none", "reason": "sudo_not_permitted", "user": "deploy"}),
    ({"mode": "notallowed"}, {"elevation": "none", "reason": "sudo_not_permitted", "user": "deploy"}),
    ({"mode": "tty"}, {"elevation": "none", "reason": "sudo_failed", "user": "deploy"}),
    ({"sudo": False}, {"elevation": "none", "reason": "sudo_not_installed", "user": "deploy"}),
])
def test_the_real_probe_reports_root_sudo_and_each_reason_it_cannot_elevate(shims, kwargs, expected):
    status, out = run(shims, ssh.FACTS_COMMAND, **kwargs)
    assert status == 0, out
    facts = ssh.parse_facts(out)
    assert {key: facts[key] for key in expected} == expected, out
    assert facts["root"] is (expected["elevation"] == "root")


COMMANDS = [
    "echo 'a b'; echo \"c  d\"",
    "printf '%s\\n' 'it'\"'\"'s quoted' \"$(echo nested 'q')\"",
    "cat <<'EOF'\nline with 'single' and \"double\" quotes and $NOT_EXPANDED and `backticks`\nEOF",
    "printf 'unicode: %s\\n' 'سلام دنیا ✓'",
    "echo one\necho two\n\necho three",
    "echo done; false || echo recovered; exit 3",
    "echo " + "x" * 20000 + " | wc -c",
    "A=1; B=$((A+41)); echo $B; echo \\\\ back",
]


@pytest.mark.parametrize("command", COMMANDS)
def test_a_wrapped_command_prints_exactly_what_the_bare_command_prints(shims, command):
    assert run(shims, privilege.wrap(command)) == run(shims, command)


def test_stdin_reaches_a_wrapped_command_unchanged(shims):
    payload = "line 1\n'quoted' \"line\" 2\nسلام\n"
    assert run(shims, privilege.wrap("cat | tr a-z A-Z"), stdin=payload) == run(shims, "cat | tr a-z A-Z", stdin=payload)


def test_a_wrapped_command_really_runs_as_root_and_a_refusal_is_classified(shims):
    assert run(shims, privilege.wrap("id -u; id -un")) == (0, "0\nroot\n")
    for mode, code in (("password", "sudo_password_required"), ("denied", "sudo_not_permitted"), ("notallowed", "sudo_not_permitted")):
        status, out = run(shims, privilege.wrap("echo never"), mode=mode)
        assert status == 1 and "never" not in out and privilege.classify(out) == code, (mode, out)
