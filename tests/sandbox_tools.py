"""Stand-in server tools for running the real shell scripts of the setup against a scratch root (`ACCT_ROOT`).

`SandboxHost` is a runner (`run(command, timeout, stdin) -> (status, output)`) that executes the command with `sh -c` on this machine. The scripts keep their
absolute paths behind `$R` (empty on a real server), so a command that would write to `/opt/acctplus-...` writes under the scratch root instead; the tools that
need a root or a kernel (`systemctl`, `ufw`, `iptables`, `ss`, `ip`, `certbot`, `sha256sum`) are small programs here that keep their state in files under that root.
Nothing in this module touches the machine outside the scratch directory.
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

TOOLS = ("systemctl", "ufw", "iptables", "ss", "ip", "certbot", "sha256sum", "flock", "timeout", "curl")


class SandboxHost:
    def __init__(self, root: Path, *, tools=TOOLS, ufw_active=False, iptables_policy=None, route="default via 192.0.2.1 dev eth0", sshd=True):
        self.root = Path(root) / "root"
        self.bin = Path(root) / "bin"
        self.log: list[str] = []
        for sub in ("etc/systemd/system", "opt", "var/lib", "run", "fw", "etc/letsencrypt", "etc/ssh", "usr/local", "home/other"):
            (self.root / sub).mkdir(parents=True, exist_ok=True)
        self.bin.mkdir(parents=True, exist_ok=True)
        python = shlex.quote(sys.executable)
        for name in tools:
            target = self.bin / name
            target.write_text(f"#!/bin/sh\nexec {python} {shlex.quote(str(Path(__file__).resolve()))} {name} \"$@\"\n")
            target.chmod(0o755)
        (self.root / "run" / "route").write_text(route + "\n")
        (self.root / "run" / "ss_listen").write_text(
            ("LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n" if sshd else "") + "")
        (self.root / "run" / "ss_established").write_text("")
        (self.root / "etc/ssh/sshd_config").write_text("Port 22\n")                              # something that is not ours and must stay
        (self.root / "home/other/notes.txt").write_text("not ours\n")
        if "ufw" in tools:
            (self.root / "fw" / "ufw.json").write_text(json.dumps({"active": ufw_active, "rules": [{"line": "22/tcp ALLOW Anywhere", "key": "22/tcp:Anywhere"}]}))
        if "iptables" in tools:
            rules = ["-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT"] if iptables_policy else []
            (self.root / "fw" / "iptables.json").write_text(json.dumps({"policy": iptables_policy or "ACCEPT", "rules": rules}))

    # -- the runner

    def __call__(self, command, timeout=60, stdin=None):
        self.log.append(command.split(";", 1)[0][:60])
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "HOME": str(self.root / "home"), "ACCT_ROOT": str(self.root), "LC_ALL": "C", "PYTHONDONTWRITEBYTECODE": "1"}
        done = subprocess.run(["sh", "-c", command], capture_output=True, text=True, env=env, timeout=timeout, input=stdin or "", check=False)
        return done.returncode, done.stdout + (done.stderr if done.returncode else "")

    # -- helpers for tests

    def path(self, *parts) -> Path:
        return self.root.joinpath(*[p.lstrip("/") for p in parts])

    def write(self, name: str, text: str = "x", mode: int = 0o644) -> Path:
        target = self.path(name)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        target.chmod(mode)
        return target

    def install_sanaei(self, *, marker="ready:3.9.0", domains=(), ports=(20001, 20002), active=True) -> None:
        """What the official installer and this deployment's setup leave: the panel files, the unit, the state marker, certificate lineages."""
        import sqlite3
        self.write("usr/local/x-ui/x-ui", "binary")
        self.write("usr/local/x-ui/bin/xray-linux-amd64", "x" * (1100 * 1024))               # over 1 MB: never put in a backup
        self.write("etc/systemd/system/x-ui.service", "[Service]\n")
        self.write("usr/bin/x-ui", "#!/bin/sh\n# x-ui helper\n")
        self.write("var/lib/acctplus-sanaei/state", marker)
        (self.path("etc/x-ui")).mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(self.path("etc/x-ui/x-ui.db")))
        con.execute("create table inbounds (id integer primary key, port integer, remark text)")
        con.executemany("insert into inbounds (port, remark) values (?, ?)", [(p, f"ap-{p}") for p in ports])
        con.commit()
        con.close()
        if domains:
            self.write("var/lib/acctplus-sanaei/cert-domains", "\n".join(domains) + "\n")
            self.write("etc/letsencrypt/renewal-hooks/deploy/acctplus-xui", "#!/bin/sh\n")
            for d in domains:
                self.write(f"etc/letsencrypt/live/{d}/fullchain.pem", "chain")
                self.write(f"etc/letsencrypt/archive/{d}/privkey1.pem", "key")
                self.write(f"etc/letsencrypt/renewal/{d}.conf", "renew")
        if active:
            self.write("run/x-ui.active", "1")

    def tree(self) -> set[str]:
        return {str(p.relative_to(self.root)) for p in self.root.rglob("*") if p.is_file() and not str(p.relative_to(self.root)).startswith(("run/", "fw/", "home/Library"))}


# =============================================================================== the tools themselves (run as separate programs)


def _root() -> Path:
    return Path(os.environ["ACCT_ROOT"])


def _systemctl(args):
    root = _root()
    words = [a for a in args if not a.startswith("-")]
    if not words:
        return 0
    verb, rest = words[0], words[1:]
    with open(root / "run" / "systemctl.log", "a") as log:
        log.write(" ".join([verb, *rest]) + "\n")
    if verb == "is-active":
        active = (root / "run" / f"{rest[0].removesuffix('.service')}.active").exists()
        print("active" if active else "inactive")
        return 0 if active else 3
    if verb in {"stop", "disable"}:
        (root / "run" / f"{rest[0].removesuffix('.service')}.active").unlink(missing_ok=True)
        if verb == "disable":
            enabled = root / "run" / "enabled"
            if enabled.exists():
                enabled.write_text("".join(l for l in enabled.read_text().splitlines(True) if l.strip() != rest[0]))
    elif verb == "enable":
        with open(root / "run" / "enabled", "a") as handle:
            handle.write(rest[0] + "\n")
    return 0


def _certbot(args):
    root = _root()
    if (root / "run" / "certbot.fail").exists():
        return 1
    if args[:1] == ["delete"] and "--cert-name" in args:
        name = args[args.index("--cert-name") + 1]
        for sub in (f"etc/letsencrypt/live/{name}", f"etc/letsencrypt/archive/{name}"):
            shutil.rmtree(root / sub, ignore_errors=True)
        (root / f"etc/letsencrypt/renewal/{name}.conf").unlink(missing_ok=True)
        return 0
    run = root / "run"
    rc = int((run / "certbot.rc").read_text()) if (run / "certbot.rc").exists() else 0
    say = (run / "certbot.say").read_text() if (run / "certbot.say").exists() else ""
    if (run / "certbot.hang").exists():                                  # a certbot that is stuck talking to the CA, whatever it was asked
        time.sleep(float((run / "certbot.hang").read_text()))
    if args[:1] == ["renew"]:
        # what the real thing does (certbot 2.9, read from a real server's log): a header, then, when stdin is not a terminal and the switch is absent, a random pause
        # (`certbot.delay` seconds here, 0-480 there) before anything else is attempted; a certbot older than the switch rejects it
        print("Saving debug log to /var/log/letsencrypt/letsencrypt.log\n\n- - - -\nProcessing /etc/letsencrypt/renewal/lineage.conf\n- - - -\n", flush=True)
        if "--no-random-sleep-on-renew" in args:
            if (run / "certbot.old").exists():
                print("certbot: error: unrecognized arguments: --no-random-sleep-on-renew", file=sys.stderr)
                return 2
        else:
            delay = float((run / "certbot.delay").read_text()) if (run / "certbot.delay").exists() else 0
            print(f"Non-interactive renewal: random delay of {delay} seconds", flush=True)
            time.sleep(delay)
        if rc:
            print(say or "Failed to renew certificate lineage with error: simulated", flush=True)
        else:
            print("Congratulations, all simulated renewals succeeded", flush=True)
        return rc
    if rc and say:
        print(say, flush=True)
    return rc


def _timeout(args):
    """`timeout SECONDS command...`: 124 when the command is still running at the bound (macOS has no `timeout`)."""
    try:
        return subprocess.run(args[1:], timeout=float(args[0]), check=False).returncode
    except subprocess.TimeoutExpired:
        return 124


def _curl(args):
    """Never the network: answers the staging/production directory check from `run/curl.rc` (default reachable)."""
    path = _root() / "run" / "curl.rc"
    return int(path.read_text()) if path.exists() else 0


def _ss(args):
    root = _root()
    flags = "".join(a for a in args if a.startswith("-"))
    if "state" in args:
        sys.stdout.write((root / "run" / "ss_established").read_text())
    else:
        text = (root / "run" / "ss_listen").read_text()
        for line in text.splitlines():
            parts = line.split()
            print(line if "p" in flags else " ".join(parts[:5]))
    return 0


def _ip(args):
    if args[:3] == ["route", "show", "default"]:
        sys.stdout.write((_root() / "run" / "route").read_text())
    elif args[:3] == ["-o", "link", "show"]:
        links = _root() / "run" / "links"
        sys.stdout.write(links.read_text() if links.exists() else "1: lo: <LOOPBACK>\n")
    return 0


def _sha256sum(args):
    data = Path(args[0]).read_bytes() if args else sys.stdin.buffer.read()
    print(hashlib.sha256(data).hexdigest() + "  " + (args[0] if args else "-"))
    return 0


def _flock(args):
    import fcntl
    fcntl.flock(int(args[0]), fcntl.LOCK_EX)                                         # on the descriptor the shell opened, as flock(1) does
    return 0


def _ufw(args):
    state_file = _root() / "fw" / "ufw.json"
    state = json.loads(state_file.read_text())

    def save():
        state_file.write_text(json.dumps(state))

    def lines():
        return state["rules"]

    if args[:1] == ["status"]:
        if not state["active"]:
            print("Status: inactive")
            return 0
        print("Status: active\n\nTo                         Action      From\n--                         ------      ----")
        for number, rule in enumerate(lines(), 1):
            print((f"[{number:2}] " if args[1:2] == ["numbered"] else "") + rule["line"])
        return 0
    if args[:1] == ["allow"]:
        if (_root() / "run" / "ufw.refuse").exists():
            return 1
        rest = args[1:]
        comment = rest[rest.index("comment") + 1] if "comment" in rest else ""
        source = rest[rest.index("from") + 1] if "from" in rest else "Anywhere"
        if "proto" in rest and rest[rest.index("proto") + 1] == "gre":
            what = "Anywhere/gre"
        elif "port" in rest:
            what = f"{rest[rest.index('port') + 1]}/tcp"
        else:
            what = rest[0]
        key = f"{what}:{source}:{comment}"
        if not any(r["key"] == key for r in lines()):
            lines().append({"key": key, "line": f"{what} ALLOW {source}" + (f" # {comment}" if comment else "")})
            save()
        print("Rule added")
        return 0
    if args[:1] == ["delete"]:
        number = int(args[1])
        sys.stdin.readline()
        if not 1 <= number <= len(lines()):
            return 1
        lines().pop(number - 1)
        save()
        return 0
    return 1


def _iptables(args):
    state_file = _root() / "fw" / "iptables.json"
    state = json.loads(state_file.read_text())
    rules = state["rules"]
    if args[:2] == ["-S", "INPUT"]:
        print(f"-P INPUT {state['policy']}")
        for rule in rules:
            print(rule)
        return 0
    spec = " ".join(args[2:])
    if args[:2] == ["-C", "INPUT"]:
        return 0 if "-A INPUT " + spec in rules else 1
    if args[:2] == ["-I", "INPUT"]:
        position, spec = int(args[2]), " ".join(args[3:])
        rules.insert(position - 1, "-A INPUT " + spec)
    elif args[:2] == ["-D", "INPUT"]:
        if "-A INPUT " + spec not in rules:
            return 1
        rules.remove("-A INPUT " + spec)
    else:
        return 1
    state_file.write_text(json.dumps(state))
    return 0


if __name__ == "__main__":
    tool, rest = sys.argv[1], sys.argv[2:]
    sys.exit({"systemctl": _systemctl, "certbot": _certbot, "ss": _ss, "ip": _ip, "sha256sum": _sha256sum, "flock": _flock, "ufw": _ufw, "iptables": _iptables,
                 "timeout": _timeout, "curl": _curl}[tool](rest) or 0)
