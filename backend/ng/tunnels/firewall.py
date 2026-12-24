"""The firewall rules this deployment owns on a server, and nothing else.

A tunnel or a Sanaei inbound that the firewall of a server would block is not READY, so the setup adds the *allow* rules it needs and proves they
are in force. The rules are narrow (one source address, one port, one protocol), each carries the comment `acctplus:<owner>`, and that comment is the
only thing ever matched when a rule is shown or removed. Nothing here flushes a table, changes a default policy, rejects or drops anything, edits
a rule that is not ours, or touches the SSH port. A server with no active firewall needs no rule and gets none.

Two firewalls are understood, the two the preflight already reports:
  * ufw, active: `ufw allow ... comment 'acctplus:<owner>'` (ufw keeps its own order and persists its rules itself);
  * iptables with `-P INPUT DROP`: the rule is inserted at position 1 (so it sits before any DROP/REJECT) and a small systemd unit
    `acctplus-fw-<owner>.service` puts the same rule back at boot (the unit also removes it when stopped). The order is read back and checked.

Every command is a plain shell script for the server's own `sh`; `ACCT_ROOT` (empty on a real server) only exists so the scripts can be run against a scratch
directory in tests.
"""
import ipaddress
import re

TAG = "acctplus:"
OWNER = re.compile(r"^[a-z]{1,6}-[0-9a-f]{12}$")
PROTOCOLS = ("tcp", "gre")

# Two scripts may arrive together (tunnels are installed and removed several at a time): they take turns, so rule numbers cannot move under a deletion.
LOCK = 'if command -v flock >/dev/null 2>&1 && [ -d "$R/run" ]; then exec 9>"$R/run/acctplus-fw.lock" && flock 9; fi; '
DETECT = (
    'R="${ACCT_ROOT:-}"; ' + LOCK + 'MODE=none; '
    "if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then MODE=ufw; "
    "elif command -v iptables >/dev/null 2>&1 && iptables -S INPUT 2>/dev/null | head -1 | grep -q '^-P INPUT DROP'; then MODE=iptables; fi; ")


class FirewallRefused(ValueError):
    pass


def owner_id(kind: str, ident: str) -> str:
    """The owner word of a rule: `tun-<12 hex of the tunnel id>`, `srv-<12 hex of the server id>`."""
    text = f"{kind}-{str(ident)[:12].lower()}"
    if not OWNER.match(text):
        raise FirewallRefused("firewall_owner_invalid")
    return text


def rule(owner: str, proto: str, port: int | None = None, source: str | None = None) -> dict:
    """One allow rule. `source` is a single IPv4 address (None = from anywhere, used only for the public ports of a Sanaei inbound)."""
    if not OWNER.match(owner or ""):
        raise FirewallRefused("firewall_owner_invalid")
    if proto not in PROTOCOLS:
        raise FirewallRefused("firewall_protocol_invalid")
    if proto == "tcp" and not (isinstance(port, int) and 1 <= port <= 65535):
        raise FirewallRefused("firewall_port_invalid")
    if proto == "gre" and (port is not None or not source):
        raise FirewallRefused("firewall_gre_needs_a_source")
    if source is not None:
        try:
            if ipaddress.ip_address(source).version != 4:
                raise ValueError
        except ValueError:
            raise FirewallRefused("firewall_source_invalid") from None
    return {"owner": owner, "proto": proto, "port": port, "source": source}


def _iptables_spec(r: dict) -> str:
    parts = []
    if r["source"]:
        parts.append(f"-s {r['source']}")
    parts.append("-p tcp --dport " + str(r["port"]) if r["proto"] == "tcp" else "-p gre")
    parts.append(f"-m comment --comment {TAG}{r['owner']} -j ACCEPT")
    return " ".join(parts)


def _ufw_spec(r: dict) -> str:
    comment = f"comment '{TAG}{r['owner']}'"
    if r["proto"] == "gre":
        return f"proto gre from {r['source']} to any {comment}"
    if r["source"]:
        return f"from {r['source']} to any port {r['port']} proto tcp {comment}"
    return f"{r['port']}/tcp {comment}"


def _ufw_check(r: dict) -> str:
    """Is this very rule in `ufw status`: our comment, the port (or the GRE protocol) and the source address on one line."""
    parts = [f"grep -F '{TAG}{r['owner']}'"]
    parts.append(f"grep -E '(^|[^0-9]){r['port']}/tcp'" if r["proto"] == "tcp" else "grep -iE 'gre|ALLOW'")
    if r["source"]:
        parts.append(f"grep -qF '{r['source']}'")
    else:
        parts.append("grep -q .")
    return "ufw status 2>/dev/null | " + " | ".join(parts)


def _unit(owner: str, rules: list[dict]) -> str:
    start = "".join(f"ExecStart=/bin/sh -c 'iptables -C INPUT {_iptables_spec(r)} 2>/dev/null || iptables -I INPUT 1 {_iptables_spec(r)}'\n" for r in rules)
    stop = "".join(f"ExecStop=-/bin/sh -c 'iptables -D INPUT {_iptables_spec(r)}'\n" for r in rules)
    return (f"[Unit]\nDescription=AccountingPlus firewall allow rules ({owner})\nAfter=network-pre.target netfilter-persistent.service\n"
            f"Wants=network-pre.target\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\n{start}{stop}\n[Install]\nWantedBy=multi-user.target\n")


def ensure_command(rules: list[dict]) -> str:
    """Add the allow rules that are missing, read each one back, and (iptables) check that it sits before every DROP/REJECT. Prints key=value lines:
    mode, applied, verified, order and one `rule=<proto>:<port>:<source>:<ok|missing>` per rule. Contacts nothing but the server's own firewall tools."""
    if not rules:
        raise FirewallRefused("firewall_no_rules")
    owners = sorted({r["owner"] for r in rules})
    body = [": firewall-ensure; " + DETECT, 'echo "mode=$MODE"; ',
            'if [ "$MODE" = none ]; then echo applied=0; echo verified=0; echo order=none; exit 0; fi; n=0; v=0; ']
    for r in rules:
        body.append(f'if [ "$MODE" = ufw ]; then ufw allow {_ufw_spec(r)} >/dev/null 2>&1 && n=$((n+1)); '
                    f'else {{ iptables -C INPUT {_iptables_spec(r)} 2>/dev/null || iptables -I INPUT 1 {_iptables_spec(r)}; }} && n=$((n+1)); fi; ')
    for owner in owners:
        own = [r for r in rules if r["owner"] == owner]
        body.append('if [ "$MODE" = iptables ]; then mkdir -p "$R/etc/systemd/system" && cat > "$R/etc/systemd/system/acctplus-fw-' + owner + '.service" <<\'ACCTPLUS_UNIT\'\n'
                    + _unit(owner, own) + "ACCTPLUS_UNIT\n"
                    'systemctl daemon-reload >/dev/null 2>&1; systemctl enable acctplus-fw-' + owner + '.service >/dev/null 2>&1; fi; ')
    for r in rules:
        label = f"{r['proto']}:{r['port'] or '-'}:{r['source'] or 'any'}"
        body.append(f'ok=0; if [ "$MODE" = ufw ]; then {_ufw_check(r)} && ok=1; else iptables -C INPUT {_iptables_spec(r)} 2>/dev/null && ok=1; fi; '
                    f'if [ "$ok" = 1 ]; then v=$((v+1)); echo "rule={label}:ok"; else echo "rule={label}:missing"; fi; ')
    body.append('order=ufw; if [ "$MODE" = iptables ]; then order=ok; '
                'block=$(iptables -S INPUT | grep -nE -- "-j (DROP|REJECT)" | head -1 | cut -d: -f1); '
                'for t in ' + " ".join(owners) + '; do pos=$(iptables -S INPUT | grep -nF -- "--comment ' + TAG + '$t" | head -1 | cut -d: -f1); '
                '[ -n "$pos" ] || { order=missing; continue; }; [ -z "$block" ] || [ "$pos" -lt "$block" ] || order=after_block; done; fi; ')
    body.append('echo "applied=$n"; echo "verified=$v"; echo "order=$order"; ')
    return "".join(body)


def remove_command(owner: str | None = None) -> str:
    """Remove the rules whose comment is `acctplus:<owner>` (every `acctplus:` rule when no owner is given), and the boot units of those owners.
    A rule without that comment is never matched. Prints `removed=<n>` and `left=<n>` (rules of ours still present)."""
    if owner is not None and not OWNER.match(owner):
        raise FirewallRefused("firewall_owner_invalid")
    needle = TAG + (owner or "")
    unit = f"acctplus-fw-{owner}.service" if owner else "acctplus-fw-*.service"
    return (
        ": firewall-remove; R=\"${ACCT_ROOT:-}\"; " + LOCK +
        "count() { c=0; "
        f"if command -v ufw >/dev/null 2>&1; then c=$((c+$(ufw status 2>/dev/null | grep -cF '{needle}'))); fi; "
        f"if command -v iptables >/dev/null 2>&1; then c=$((c+$(iptables -S INPUT 2>/dev/null | grep -cF -- '--comment {needle}'))); fi; echo $c; }}; "
        "before=$(count); "
        "if command -v ufw >/dev/null 2>&1; then "
        f"for num in $(ufw status numbered 2>/dev/null | grep -F '{needle}' | sed -E 's/^\\[ *([0-9]+)\\].*/\\1/' | sort -rn); do "
        'yes | ufw delete "$num" >/dev/null 2>&1; done; fi; '
        "if command -v iptables >/dev/null 2>&1; then "
        f"iptables -S INPUT 2>/dev/null | grep -F -- '--comment {needle}' | sed 's/^-A /-D /' | while IFS= read -r line; do iptables $line >/dev/null 2>&1; done; fi; "
        f'for u in "$R"/etc/systemd/system/{unit}; do [ -e "$u" ] || continue; name=$(basename "$u"); '
        'systemctl disable "$name" >/dev/null 2>&1; rm -f "$u"; done; systemctl daemon-reload >/dev/null 2>&1; '
        'left=$(count); echo "removed=$((before-left))"; echo "left=$left"')


def list_command() -> str:
    """Read only: one `fw_rule=<tool>:<owner>` line per rule of ours that is present."""
    return (": firewall-list; R=\"${ACCT_ROOT:-}\"; "
            f"if command -v ufw >/dev/null 2>&1; then ufw status 2>/dev/null | grep -o '{TAG}[a-z]*-[0-9a-f]*' | sort -u | sed 's/^/fw_rule=ufw:/'; fi; "
            f"if command -v iptables >/dev/null 2>&1; then iptables -S INPUT 2>/dev/null | grep -o -- '--comment {TAG}[a-z]*-[0-9a-f]*' | sed 's/--comment //' | sort -u | sed 's/^/fw_rule=iptables:/'; fi; "
            'ls "$R"/etc/systemd/system/acctplus-fw-*.service 2>/dev/null | sed "s#.*/##" | sed "s/^/fw_unit=/"; true')


def parse(text: str) -> dict:
    """The key=value lines of `ensure_command` / `remove_command`: counts as integers, `rules` as a list of (label, ok)."""
    out: dict = {"rules": []}
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("rule=") and line.rsplit(":", 1)[-1] in {"ok", "missing"}:
            out["rules"].append((line[5:].rsplit(":", 1)[0], line.rsplit(":", 1)[-1] == "ok"))
        elif "=" in line and not line.startswith(":"):
            key, _, value = line.partition("=")
            out[key.strip()] = int(value) if value.strip().isdigit() else value.strip()
    return out


def judge(result: dict, total: int) -> tuple[bool, str]:
    """(in force, reason). No firewall to open is a success; otherwise every rule must be read back and sit before any DROP/REJECT."""
    mode = result.get("mode", "")
    if mode == "none":
        return True, "no_active_firewall"
    if mode not in {"ufw", "iptables"}:
        return False, "firewall_state_unreadable"
    if result.get("verified") != total or not all(ok for _, ok in result.get("rules", [])):
        return False, "firewall_rule_not_in_force"
    if mode == "iptables" and result.get("order") != "ok":
        return False, "firewall_rule_after_block"
    return True, mode


def tunnel_rules(engine: str, tunnel_id: str, control: int, source_host: str, exit_host: str) -> dict:
    """What a tunnel needs, per side: the foreign exit dials the control port on the Iran source, so the source must accept that one address on that one
    port. GRE is an IP protocol: each side accepts it from the other. Reverse Tunnel uses the source's SSH daemon, which the panel already reaches."""
    owner = owner_id("tun", tunnel_id)
    if engine == "reverse_tunnel":
        return {"source": [], "exit": []}
    if engine == "gre":
        return {"source": [rule(owner, "gre", None, exit_host)], "exit": [rule(owner, "gre", None, source_host)]}
    return {"source": [rule(owner, "tcp", int(control), exit_host)], "exit": []}


def sanaei_rules(server_id: str, ports: list[int]) -> list[dict]:
    """The public ports of a Sanaei server: 80 for the certificate challenge and each inbound port. Never the panel's own management port."""
    owner = owner_id("srv", server_id)
    return [rule(owner, "tcp", int(p)) for p in sorted({int(p) for p in ports})]
