"""Taking back a server this deployment set up: what to read first, what to keep, and what exactly may be removed.

Everything here is a shell script for the server's own `sh` (`ACCT_ROOT` is empty on a real server and only lets the tests run the very same text against a
scratch directory with stand-in tools). Ownership is positive or nothing happens:

  * Sanaei / 3x-ui is removed only when `/var/lib/acctplus-sanaei/state` says this deployment installed it (`ready:` / `installing:`). A panel without that
    marker is "unowned" and is left alone, with the reason reported.
  * Certificates: only the lineages listed in `/var/lib/acctplus-sanaei/cert-domains` (the ones this deployment issued) are deleted, with certbot's own command.
  * Tunnels are removed by their engines (ownership-checked by tunnel id), not here; this module only *finds* what is left under the project's names
    (`acctplus-*` units, `/opt/acctplus-*` directories, rules with the comment `acctplus:`).
  * Operating-system packages, SSH, the default route, host keys, users and every firewall rule without our comment are never touched.

A backup of what is about to go is read first (files under 1 MB, as a hashed tar.gz), stored encrypted by the caller, and re-verified before anything is removed.
"""
import base64
import hashlib
import io
import tarfile

from ng.tunnels import firewall

STATE = "/var/lib/acctplus-sanaei/state"
OWNED = ("ready:", "installing:")

PY_INVENTORY = r"""
import os, sqlite3, subprocess
R = os.environ.get("ACCT_ROOT", "")
ports, count = [], 0
for path in (R + "/etc/x-ui/x-ui.db", R + "/usr/local/x-ui/db/x-ui.db"):
    if os.path.isfile(path):
        con = sqlite3.connect("file:" + path + "?mode=ro", uri=True)
        try:
            rows = con.execute("select port from inbounds").fetchall()
            count, ports = len(rows), sorted({int(r[0]) for r in rows})
        except sqlite3.Error:
            pass
        finally:
            con.close()
        break
live = "unknown"
try:
    out = subprocess.run(["ss", "-Htn", "state", "established"], capture_output=True, text=True, timeout=10).stdout
    live = 0
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 4 and cols[-2].rsplit(":", 1)[-1].isdigit() and int(cols[-2].rsplit(":", 1)[-1]) in ports \
                and not cols[-1].startswith(("127.", "[::1]")):
            live += 1
except Exception:
    pass
print("xui_inbounds=%d" % count)
print("xui_ports=%s" % ",".join(str(p) for p in ports))
print("live_connections=%s" % live)
"""


def inventory_command() -> str:
    """Read only. key=value lines: what is installed under this deployment's names and what the server does that must stay as it is."""
    return (
        ': inventory; R="${ACCT_ROOT:-}"; S="$R' + STATE + '"; '
        'if [ -f "$S" ]; then echo "sanaei_state=$(cat "$S")"; elif [ -e "$R/usr/local/x-ui/x-ui" ] || [ -e "$R/etc/systemd/system/x-ui.service" ]; then echo sanaei_state=unowned; '
        'else echo sanaei_state=none; fi; '
        'echo "xui_active=$(systemctl is-active x-ui 2>/dev/null | head -1)"; '
        "if command -v python3 >/dev/null 2>&1; then python3 - <<'ACCTPLUS_PY'\n" + PY_INVENTORY + "ACCTPLUS_PY\n"
        'else echo xui_inbounds=unknown; echo xui_ports=; echo live_connections=unknown; fi; '
        'echo "units=$(ls "$R"/etc/systemd/system 2>/dev/null | grep -E "^acctplus-" | tr "\\n" ",")"; '
        'echo "dirs=$(ls -d "$R"/opt/acctplus-* 2>/dev/null | sed "s#^$R##" | tr "\\n" ",")"; '
        'echo "certs=$(cat "$R/var/lib/acctplus-sanaei/cert-domains" 2>/dev/null | tr "\\n" ",")"; '
        'echo "links=$(ip -o link show 2>/dev/null | awk -F": " \'{print $2}\' | sed "s/@.*//" | grep -E "^vpg[0-9a-f]{10}$" | tr "\\n" ",")"; '
        'echo "default_route=$(ip route show default 2>/dev/null | head -1)"; '
        'echo "sshd_listening=$(ss -Hltnp 2>/dev/null | grep -c sshd)"; '
        'echo "listening=$(ss -H -ltn 2>/dev/null | awk \'{print $4}\' | sed "s/.*://" | sort -un | tr "\\n" ",")"; '
        'echo "ufw_untagged=$(ufw status 2>/dev/null | grep -E "ALLOW|DENY|REJECT" | grep -vcF acctplus: )"; '
        + firewall.list_command())


def parse(text: str) -> dict:
    """The inventory as a dict: lists for the comma fields, integers where a count is meant, rule owners for the firewall lines."""
    raw: dict = {}
    rules, units = [], []
    for line in (text or "").splitlines():
        if line.startswith(":") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if key == "fw_rule":
            rules.append(value)
        elif key == "fw_unit":
            units.append(value)
        else:
            raw[key] = value
    listing = lambda name: [item for item in raw.get(name, "").split(",") if item]
    number = lambda name: int(raw[name]) if raw.get(name, "").isdigit() else None
    state = raw.get("sanaei_state", "unknown")
    return {"sanaei_state": state, "sanaei_owned": state.startswith(OWNED), "xui_active": raw.get("xui_active", "") == "active",
            "xui_inbounds": number("xui_inbounds"), "xui_ports": [int(p) for p in listing("xui_ports") if p.isdigit()],
            "live_connections": number("live_connections"), "units": listing("units"), "dirs": listing("dirs"), "certs": listing("certs"), "links": listing("links"),
            "default_route": raw.get("default_route", ""), "sshd_listening": number("sshd_listening") or 0,
            "listening": [int(p) for p in listing("listening") if p.isdigit()], "ufw_untagged": number("ufw_untagged"),
            "firewall_rules": rules, "firewall_units": units}


BACKUP_FILE = "/run/acctplus-backup.tgz"
CHUNK = 120_000                           # raw bytes per read; base64 makes it 160 KB, under the runner's 256 KB cap


def backup_command() -> str:
    """Build (do not send) a hashed tar.gz of the small files under this deployment's names (the panel's database and settings, tunnel configuration and units, the
    certificate lineages it issued) in a root-only file under /run, and print `sha256=`, `bytes=`, `files=`. Binaries over 1 MB (Xray, tunnel programs) are not
    included. The bytes are then read in chunks (`backup_chunk_command`) and the file is removed (`backup_done_command`)."""
    return (
        ': backup; R="${ACCT_ROOT:-}"; cd "${R:-/}" || exit 2; paths=""; '
        'for p in usr/local/x-ui etc/x-ui var/lib/acctplus-sanaei etc/systemd/system/x-ui.service etc/letsencrypt/renewal-hooks/deploy/acctplus-xui '
        'opt/acctplus-* etc/systemd/system/acctplus-*; do [ -e "$p" ] && paths="$paths $p"; done; '
        'for d in $(cat var/lib/acctplus-sanaei/cert-domains 2>/dev/null); do for p in etc/letsencrypt/renewal/$d.conf etc/letsencrypt/archive/$d; do '
        '[ -e "$p" ] && paths="$paths $p"; done; done; '
        '[ -n "$paths" ] || { echo files=0; exit 0; }; umask 077; T="$R' + BACKUP_FILE + '"; rm -f "$T"; '
        'find $paths -type f -size -1024k -print0 | tar --null --no-recursion -czf "$T" -T - 2>/dev/null; '
        'echo "sha256=$(sha256sum "$T" | cut -d" " -f1)"; echo "bytes=$(wc -c < "$T" | tr -d " ")"; echo "files=$(tar -tzf "$T" | wc -l | tr -d " ")"')


def backup_chunk_command(index: int) -> str:
    """Read only: chunk `index` of the backup file as one line of base64 (`chunk=`)."""
    return (f': backup-chunk; R="${{ACCT_ROOT:-}}"; T="$R{BACKUP_FILE}"; '
            f'echo "chunk=$(tail -c +{int(index) * CHUNK + 1} "$T" | head -c {CHUNK} | base64 | tr -d "\\n")"')


def backup_done_command() -> str:
    return ': backup-done; R="${ACCT_ROOT:-}"; rm -f "$R' + BACKUP_FILE + '"; true'


def read_backup(prepared: str, chunks: list[str]) -> dict:
    """Check what the backup commands printed: the chunks must decode to exactly the bytes whose hash the server printed. {ok, reason, data, sha256, files, names}."""
    facts = {}
    for line in (prepared or "").splitlines():
        if "=" in line and not line.startswith(":"):
            key, _, value = line.partition("=")
            facts[key.strip()] = value.strip()
    if facts.get("files") == "0":
        return {"ok": True, "reason": "", "data": b"", "sha256": "", "files": 0, "names": []}
    try:
        data = b"".join(base64.b64decode(text, validate=True) for text in chunks)
    except ValueError:
        return {"ok": False, "reason": "backup_unreadable"}
    if not data or hashlib.sha256(data).hexdigest() != facts.get("sha256", "") or str(len(data)) != facts.get("bytes", ""):
        return {"ok": False, "reason": "backup_hash_mismatch"}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            names = tar.getnames()
    except (tarfile.TarError, OSError):
        return {"ok": False, "reason": "backup_unreadable"}
    return {"ok": True, "reason": "", "data": data, "sha256": facts["sha256"], "files": len(names), "names": names}


def remove_sanaei_command() -> str:
    """Remove the panel this deployment installed, and only when its marker says so. Prints `owned=yes|no`, `cert_left=<domain>` for a lineage certbot could
    not delete, and `removed=yes`. Idempotent: a second run on a clean server refuses (no marker) and changes nothing."""
    return (
        ': remove-sanaei; R="${ACCT_ROOT:-}"; S="$R' + STATE + '"; '
        'case "$(cat "$S" 2>/dev/null)" in ready:*|installing:*) echo owned=yes;; *) echo owned=no; exit 3;; esac; '
        'systemctl stop x-ui >/dev/null 2>&1; systemctl disable x-ui >/dev/null 2>&1; '
        'for d in $(cat "$R/var/lib/acctplus-sanaei/cert-domains" 2>/dev/null); do case "$d" in ""|*/*|.*) continue;; esac; '
        'if command -v certbot >/dev/null 2>&1; then certbot delete --cert-name "$d" --non-interactive >/dev/null 2>&1 || echo "cert_left=$d"; else echo "cert_left=$d"; fi; done; '
        'rm -f "$R/etc/letsencrypt/renewal-hooks/deploy/acctplus-xui"; '
        'for f in "$R/etc/systemd/system/x-ui.service" "$R/usr/lib/systemd/system/x-ui.service" "$R/lib/systemd/system/x-ui.service"; do rm -f "$f"; done; '
        'rm -rf "$R/usr/local/x-ui" "$R/etc/x-ui" "$R/var/log/x-ui"; '
        'if [ -f "$R/usr/bin/x-ui" ] && grep -q x-ui "$R/usr/bin/x-ui" 2>/dev/null; then rm -f "$R/usr/bin/x-ui"; fi; '
        'systemctl daemon-reload >/dev/null 2>&1; systemctl reset-failed x-ui >/dev/null 2>&1; '
        'rm -rf "$R/var/lib/acctplus-sanaei"; echo removed=yes')


def sweep_command() -> str:
    """Remove what earlier tunnels of this deployment left behind and no record names any more (services of removed or failed tunnels, the engines' `.rollback-*` copies
    of units, their folders). Positive ownership only: a unit counts when its name starts with `acctplus-` AND its text points into `/opt/acctplus-` (our own
    namespace); a folder counts when its `owner` file holds the folder's own id. Services are stopped (proxy first) before anything is deleted, so an engine's own
    stop step (a GRE route) runs. Firewall units (`acctplus-fw-*`) are not touched here. Prints `swept=<n>` and one `unproven=<path>` per candidate it will not remove."""
    return (
        ': sweep; R="${ACCT_ROOT:-}"; U="$R/etc/systemd/system"; n=0; list=""; '
        'for f in "$U"/acctplus-*; do [ -f "$f" ] && [ ! -L "$f" ] || continue; b=$(basename "$f"); '
        'case "$b" in acctplus-fw-*) continue;; *.service|*.service.rollback-*) ;; *) continue;; esac; '
        'if grep -q "/opt/acctplus-" "$f" 2>/dev/null; then list="$list $b"; else echo "unproven=$f"; fi; done; '
        'for b in $(for x in $list; do echo "${#x} $x"; done | sort -rn | cut -d" " -f2); do '
        'case "$b" in *.service) systemctl stop "$b" >/dev/null 2>&1; systemctl disable "$b" >/dev/null 2>&1;; esac; done; '
        'for b in $list; do rm -f "$U/$b" && n=$((n+1)); done; '
        'for d in "$R"/opt/acctplus-*/*; do [ -d "$d" ] && [ ! -L "$d" ] || continue; id=$(basename "$d"); '
        'if [ "$(cat "$d/owner" 2>/dev/null)" = "$id" ]; then rm -rf -- "$d" && n=$((n+1)); else echo "unproven=$d"; fi; done; '
        'systemctl daemon-reload >/dev/null 2>&1; systemctl reset-failed >/dev/null 2>&1; echo "swept=$n"')


def tidy_command() -> str:
    """Remove the engines' now-empty parent directories under /opt/acctplus-* (`rmdir`: a directory that still holds anything is left alone)."""
    return ': tidy; R="${ACCT_ROOT:-}"; for d in "$R"/opt/acctplus-*; do [ -d "$d" ] && rmdir "$d" 2>/dev/null; done; true'


def leftovers(before: dict, after: dict) -> list[str]:
    """What proves a server is not clean or not as it was: anything of ours still there, or a change in what must never change."""
    problems = []
    if after["sanaei_state"] not in {"none"}:
        problems.append("sanaei_" + after["sanaei_state"].split(":")[0])
    if after["xui_active"]:
        problems.append("xui_still_running")
    for name, label in (("units", "unit"), ("dirs", "directory"), ("links", "link"), ("firewall_rules", "firewall_rule"), ("firewall_units", "firewall_unit")):
        problems.extend(f"{label}:{item}" for item in after[name])
    if before["default_route"] != after["default_route"]:
        problems.append("default_route_changed")
    if before["sshd_listening"] and not after["sshd_listening"]:
        problems.append("sshd_not_listening")
    return problems
