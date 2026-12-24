"""Read the active PPP sessions of configured MikroTik routers, read-only, and tell AccountingPlus which VPN protocol each session uses.

    python -m ng.radius.ppp_collector [--config /var/lib/vpnplus-nextgen/ppp-collector/routers.json] [--dry-run]

It is one pass, started by a systemd timer every few seconds (deploy/ubuntu/ppp-collector). What it can do is deliberately small:

* the ONLY thing it ever sends to a router is the constant ``COMMAND`` below. It is never built from any data, and no shell is involved;
* it logs in with an SSH key, never a password, to a host key pinned in advance (``StrictHostKeyChecking=yes``), as a user the Owner created for it on the router
  with the narrowest policies and restricted to this server's address;
* it sends what it read only to the local AccountingPlus ``/internal/radius/annotate-protocol`` endpoint, which sets the protocol of sessions that already
  exist and changes nothing else (``ng.sessions.annotate``);
* a router that cannot be reached, or whose answer is not understood, leaves its sessions Unknown. It never affects another router, a session's state, billing or
  any authentication. Nothing is inferred from an address, a pool or the authentication method.
"""

import argparse
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from ng.radius.clients import validate_registration_address
from ng.radius.ppp_active import observations, parse_ppp_active

COMMAND = "/ppp active print detail without-paging"          # the only command ever sent to a router
STATE_DIR = Path("/var/lib/vpnplus-nextgen/ppp-collector")
DEFAULT_CONFIG = STATE_DIR / "routers.json"
DEFAULT_URL = "http://127.0.0.1:8080"
DEFAULT_TOKEN_FILE = "/etc/vpnplus-nextgen/radius.token"
MAX_OUTPUT = 1_000_000
MAX_ROUTERS = 16
CHUNK = 500                                                    # the endpoint takes at most 500 sessions per request
_USER = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


class ConfigError(ValueError):
    pass


def load_config(path) -> dict:
    try:
        raw = json.loads(Path(path).read_text())
    except OSError as error:
        raise ConfigError("cannot read %s: %s" % (path, error.strerror or error)) from None
    except ValueError as error:
        raise ConfigError("%s is not valid JSON: %s" % (path, error)) from None
    if not isinstance(raw, dict):
        raise ConfigError("the configuration must be a JSON object")
    url = str(raw.get("url") or DEFAULT_URL)
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname not in {"127.0.0.1", "localhost"}:
        raise ConfigError("url must be http on 127.0.0.1 or localhost: the internal token never leaves this host")
    routers = raw.get("routers", [])
    if not isinstance(routers, list) or len(routers) > MAX_ROUTERS:
        raise ConfigError("routers must be a list of at most %d" % MAX_ROUTERS)
    clean = []
    seen = set()
    for index, item in enumerate(routers):
        if not isinstance(item, dict):
            raise ConfigError("router %d is not an object" % index)
        name = str(item.get("name") or "")
        if not 1 <= len(name) <= 64:
            raise ConfigError("router %d needs a name of 1 to 64 characters" % index)
        try:
            nas_ip = validate_registration_address(item.get("nas_ip"))
            host = validate_registration_address(item.get("host") or item.get("nas_ip"))
        except ValueError:
            raise ConfigError("router %s: nas_ip and host must each be one IPv4 address" % name) from None
        port = item.get("port", 22)
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ConfigError("router %s: port must be 1-65535" % name)
        user = str(item.get("user") or "")
        if not _USER.fullmatch(user):
            raise ConfigError("router %s: user must be 1-32 letters, digits, _ . -" % name)
        for field in ("key", "known_hosts"):
            if not str(item.get(field) or "").startswith("/"):
                raise ConfigError("router %s: %s must be an absolute path" % (name, field))
        if nas_ip in seen:
            raise ConfigError("router %s: nas_ip %s appears twice" % (name, nas_ip))
        seen.add(nas_ip)
        clean.append({"name": name, "nas_ip": nas_ip, "host": host, "port": port, "user": user, "key": str(item["key"]), "known_hosts": str(item["known_hosts"]),
                      "enabled": item.get("enabled", True) is True, "legacy_ssh_rsa": item.get("legacy_ssh_rsa", False) is True})
    return {"url": url, "token_file": str(raw.get("token_file") or DEFAULT_TOKEN_FILE), "routers": clean}


def ssh_argv(router: dict) -> list[str]:
    """The exact command line. Key-only login, a pinned host key, no forwarding, no pseudo-terminal, and the constant read-only command last."""
    options = [
        "BatchMode=yes", "PasswordAuthentication=no", "KbdInteractiveAuthentication=no", "IdentitiesOnly=yes",
        "StrictHostKeyChecking=yes", "UserKnownHostsFile=%s" % router["known_hosts"], "GlobalKnownHostsFile=/dev/null",
        "ConnectTimeout=5", "ServerAliveInterval=5", "ServerAliveCountMax=2", "ClearAllForwardings=yes", "ForwardAgent=no", "ForwardX11=no", "LogLevel=ERROR",
    ]
    if router["legacy_ssh_rsa"]:
        # RouterOS 6 can only offer RSA with SHA-1; OpenSSH 8.8+ refuses that unless asked. Explicit per router, and visible in the configuration.
        options += ["HostKeyAlgorithms=+ssh-rsa", "PubkeyAcceptedAlgorithms=+ssh-rsa"]
    argv = ["ssh", "-F", "/dev/null", "-T", "-i", router["key"], "-p", str(router["port"])]      # -F /dev/null: no user or system ssh_config can change what this does
    for option in options:
        argv += ["-o", option]
    return argv + ["%s@%s" % (router["user"], router["host"]), COMMAND]


def read_router(router: dict, run=None) -> tuple[str | None, str]:
    """(text, "") on success, (None, reason) otherwise. The reason never contains more than a short, plain description."""
    run = run or subprocess.run
    try:
        done = run(ssh_argv(router), capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, "timeout"
    except OSError as error:
        return None, "cannot run ssh: %s" % (error.strerror or error)
    if done.returncode != 0:
        detail = " ".join((done.stderr or "").split())[:160]
        return None, "ssh exit %d%s" % (done.returncode, ": " + detail if detail else "")
    if len(done.stdout) > MAX_OUTPUT:
        return None, "answer too large"
    return done.stdout, ""


def post_annotations(url: str, token: str, nas_ip: str, sessions: list[dict]) -> dict:
    request = urllib.request.Request(
        url.rstrip("/") + "/internal/radius/annotate-protocol", data=json.dumps({"nas_ip": nas_ip, "sessions": sessions}).encode(),
        headers={"Content-Type": "application/json", "X-NG-Radius-Token": token}, method="POST")
    with urllib.request.urlopen(request, timeout=20) as reply:
        return json.loads(reply.read())


def collect_once(config: dict, *, run=None, post=None, token: str = "", dry_run: bool = False) -> list[dict]:
    """One pass over every enabled router. Returns one summary per router; a failure in one never stops another."""
    post = post or post_annotations                       # looked up when called, so a replacement of post_annotations is honoured
    summaries = []
    for router in config["routers"]:
        summary = {"router": router["name"], "nas_ip": router["nas_ip"], "listed": 0, "sent": 0, "annotated": 0, "outcomes": {}, "error": ""}
        summaries.append(summary)
        if not router["enabled"]:
            summary["error"] = "disabled"
            continue
        text, reason = read_router(router, run)
        if text is None:
            summary["error"] = reason
            continue
        records = parse_ppp_active(text)
        sessions = observations(records)
        summary["listed"], summary["sent"] = len(records), len(sessions)
        if dry_run or not sessions:
            continue
        try:
            for start in range(0, len(sessions), CHUNK):
                answer = post(config["url"], token, router["nas_ip"], sessions[start:start + CHUNK])
                if not answer.get("ok"):
                    summary["error"] = "AccountingPlus refused: %s" % answer.get("reason")
                    break
                summary["annotated"] += int(answer.get("annotated", 0))
                for item in answer.get("results", []):
                    summary["outcomes"][item["outcome"]] = summary["outcomes"].get(item["outcome"], 0) + 1
        except (urllib.error.URLError, OSError, ValueError) as error:
            summary["error"] = "could not reach AccountingPlus: %s" % (getattr(error, "reason", None) or error)
    return summaries


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--config", default=str(DEFAULT_CONFIG))
    parser.add_argument("--dry-run", action="store_true", help="read the routers and print what was understood; send nothing to AccountingPlus")
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as error:
        print("ppp-collector: %s" % error, file=sys.stderr)
        return 2
    token = ""
    if not args.dry_run and any(router["enabled"] for router in config["routers"]):
        try:
            token = Path(config["token_file"]).read_text().strip()
        except OSError as error:
            print("ppp-collector: cannot read the internal token file: %s" % (error.strerror or error), file=sys.stderr)
            return 2
    summaries = collect_once(config, token=token, dry_run=args.dry_run)
    failed = False
    for summary in summaries:
        print(json.dumps(summary, sort_keys=True))
        failed = failed or bool(summary["error"] and summary["error"] != "disabled")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
