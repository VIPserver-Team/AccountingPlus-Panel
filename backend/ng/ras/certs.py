"""Domain and TLS certificate management for a registered server, over its SSH runner.

Ported from the legacy domain operation (`backend/operations/domain.py`, classic-managed-fix): the same FQDN and DNS rules, certbot
against the Let's Encrypt production directory, a deploy hook for renewals, the certbot timer, and a renewal dry run. One change:
legacy answered the HTTP-01 challenge from its own nginx; a Sanaei server runs no web server, so certbot answers it itself
(`--standalone`, port 80, only while certbot runs). Nothing here ever writes a DNS record: the domain must already point at the
server, and when it does not, the setup stops and says what DNS shows.

Every function takes `run(command, timeout, stdin=None) -> (exit_status, output)`, so a failure can be tested without a server.
"""

import hashlib
import ipaddress
import re
import shlex
import socket
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from ng import progress

LIVE = "/etc/letsencrypt/live"
HOOK = "/etc/letsencrypt/renewal-hooks/deploy/acctplus-xui"
DOMAINS_FILE = "/var/lib/acctplus-sanaei/cert-domains"          # the lineages this deployment manages; the hook acts only on these
ACME_DIRECTORY = "https://acme-v02.api.letsencrypt.org/directory"
ACME_STAGING = "https://acme-staging-v02.api.letsencrypt.org/directory"      # what `certbot renew --dry-run` talks to
DRY_RUN_ATTEMPTS = 3
DRY_RUN_SECONDS = 150                                            # the bounded renewal test, with certbot's own random pause switched off
DRY_RUN_LEGACY_SECONDS = 560                                     # certbot too old for the switch: its pause (up to 8 minutes) must fit inside the bound
NO_JITTER = "--no-random-sleep-on-renew"                         # a non-interactive `certbot renew` otherwise sleeps 0-480 s before it does anything
PROBE_SECONDS = 150
RENEW_WARNING_DAYS = 21                                          # certbot renews at 30; fewer than this left means renewal is not working
EMAIL = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")

HOOK_BODY = f"""#!/bin/sh
# AccountingPlus: restart the panel's Xray only when a certificate this deployment manages was renewed.
for domain in $(cat {DOMAINS_FILE} 2>/dev/null); do
  case "$RENEWED_LINEAGE" in
    */live/"$domain") systemctl try-restart x-ui; exit $? ;;
  esac
done
exit 0
"""


HOOK_SHA = hashlib.sha256(HOOK_BODY.encode()).hexdigest()


class CertRefused(ValueError):
    pass


def fqdn(value: str) -> str:
    value = str(value or "").strip().lower().rstrip(".")
    if len(value) > 253 or "." not in value:
        raise CertRefused("domain_invalid")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in value.split(".")):
        raise CertRefused("domain_invalid")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise CertRefused("domain_is_an_address")


def paths(domain: str) -> tuple[str, str]:
    return f"{LIVE}/{domain}/fullchain.pem", f"{LIVE}/{domain}/privkey.pem"


def dns_check(domain: str, expected: str, resolver=socket.getaddrinfo) -> dict:
    """Read-only. Every address the domain resolves to must be the server's own: one stray AAAA breaks the HTTP-01 challenge."""
    domain = fqdn(domain)
    intended = str(ipaddress.ip_address(expected))
    try:
        resolved = sorted({item[4][0] for item in resolver(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)})
    except OSError:
        return {"ok": False, "reason": "dns_resolution_failed", "addresses": [], "expected": intended}
    if not resolved:
        return {"ok": False, "reason": "dns_resolution_failed", "addresses": [], "expected": intended}
    if not any(ipaddress.ip_address(value).version == 4 for value in resolved):
        return {"ok": False, "reason": "dns_a_record_missing", "addresses": resolved, "expected": intended}
    if set(resolved) != {intended}:
        return {"ok": False, "reason": "dns_points_elsewhere", "addresses": resolved, "expected": intended}
    return {"ok": True, "reason": "ok", "addresses": resolved, "expected": intended}


def _facts(text: str) -> dict:
    facts = {}
    for line in (text or "").splitlines():
        if "=" in line and not line.startswith(":"):
            key, _, value = line.partition("=")
            facts[key.strip()] = value.strip()
    return facts


def preflight_command(domain: str) -> str:
    d = shlex.quote(domain)
    return (
        ": preflight; . /etc/os-release 2>/dev/null; echo \"os=$PRETTY_NAME\"; echo \"uid=$(id -u)\"; "
        "for m in apt-get dnf yum; do command -v $m >/dev/null 2>&1 && { echo \"pkg=$m\"; break; }; done; "
        "if command -v certbot >/dev/null 2>&1; then echo \"certbot=$(certbot --version 2>&1 | awk '{print $NF}')\"; else echo certbot=none; fi; "
        "echo \"timer=$(systemctl is-enabled certbot.timer 2>/dev/null || echo missing)\"; "
        "for p in 80 443; do "
        "who=$(ss -H -ltnp \"sport = :$p\" 2>/dev/null | grep -o 'users:((\"[^\"]*\"' | head -1 | sed 's/users:((\"//;s/\"//'); "
        "if ss -H -ltn \"sport = :$p\" 2>/dev/null | grep -q .; then echo \"port$p=busy:${who:-unknown}\"; else echo \"port$p=free\"; fi; done; "
        f"curl -fsS -m 20 -o /dev/null {ACME_DIRECTORY} >/dev/null 2>&1 && echo acme=yes || echo acme=no; "
        f"[ -f {LIVE}/{d}/fullchain.pem ] && echo cert=present || echo cert=none; "
        "echo \"xui=$(systemctl is-active x-ui 2>/dev/null)\"; echo \"ntp=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)\"")


def preflight(run, domain: str) -> dict:
    """What a certificate needs from the server, and what stands in the way. Reads only."""
    domain = fqdn(domain)
    status, out = run(preflight_command(domain), 60)
    facts = _facts(out)
    if status != 0 or "uid" not in facts:
        return {"ok": False, "blocking": ["server_unreachable"], "warnings": [], "facts": {}}
    blocking, warnings = [], []
    if facts.get("uid") != "0":
        blocking.append("not_root")
    if facts.get("certbot") == "none" and "pkg" not in facts:
        blocking.append("no_package_manager")
    have = facts.get("cert") == "present"
    for port in ("80",):
        state = facts.get("port" + port, "")
        if state.startswith("busy"):
            (warnings if have else blocking).append(f"port_{port}_in_use:{state.partition(':')[2]}")
    if facts.get("acme") != "yes":
        (warnings if have else blocking).append("acme_unreachable")
    if facts.get("ntp") == "no":
        warnings.append("clock_not_synchronized")
    return {"ok": not blocking, "blocking": blocking, "warnings": warnings, "facts": facts}


def status_command(domain: str) -> str:
    d = shlex.quote(domain)
    f = f"{LIVE}/{d}"
    conf = f"/etc/letsencrypt/renewal/{d}.conf"
    return (
        f": cert-status; if [ -f {f}/fullchain.pem ]; then echo present=yes; "
        f"echo \"enddate=$(openssl x509 -in {f}/fullchain.pem -noout -enddate | cut -d= -f2)\"; "
        f"echo \"issuer=$(openssl x509 -in {f}/fullchain.pem -noout -issuer | sed 's/^issuer=//')\"; "
        f"echo \"san=$(openssl x509 -in {f}/fullchain.pem -noout -ext subjectAltName 2>/dev/null | grep -o 'DNS:[^, ]*' | tr '\\n' ' ')\"; "
        f"echo \"verify=$(openssl verify -purpose sslserver -untrusted {f}/chain.pem {f}/cert.pem 2>&1 | tail -1)\"; "
        f"if [ \"$(openssl x509 -in {f}/cert.pem -noout -pubkey | sha256sum)\" = \"$(openssl pkey -in {f}/privkey.pem -pubout | sha256sum)\" ]; "
        "then echo match=yes; else echo match=no; fi; else echo present=no; fi; "
        f"echo \"timer=$(systemctl is-enabled certbot.timer 2>/dev/null || echo missing)\"; "
        f"if [ -x {HOOK} ]; then if [ \"$(sha256sum < {HOOK} | cut -d' ' -f1)\" = \"{HOOK_SHA}\" ]; then echo hook=yes; else echo hook=stale; fi; else echo hook=no; fi; "
        f"if [ -f {conf} ]; then echo renewal_conf=yes; "
        f"for k in authenticator pref_challs server installer; do echo \"rc_$k=$(sed -n \"s/^$k *= *//p\" {conf} | head -1)\"; done; "
        "else echo renewal_conf=no; fi; "
        f"grep -qxF {d} {DOMAINS_FILE} 2>/dev/null && echo managed=yes || echo managed=no")


def conf_problems(facts: dict) -> list[str]:
    """What is wrong with the lineage's saved renewal settings (the ones certbot replays at every renewal). Only what can break a renewal."""
    if facts.get("renewal_conf") != "yes":
        return []
    problems = []
    if "rc_authenticator" in facts and facts["rc_authenticator"] != "standalone":
        problems.append("authenticator")                      # the challenge is answered by certbot itself on port 80: a webroot or web-server plugin has nothing to answer it
    if facts.get("rc_pref_challs", "") not in {"", "http-01,", "http-01"}:
        problems.append("challenge")
    if facts.get("rc_installer", "") not in {"", "None"}:
        problems.append("installer")                          # an installer plugin would try to reload a web server that is not there
    if facts.get("rc_server", "") not in {"", ACME_DIRECTORY}:
        problems.append("server")                             # saved against another CA (staging): a renewal would never produce a trusted certificate
    return problems


def repair_conf_command(domain: str) -> str:
    """Put the three repairable settings back (standalone, HTTP-01, no installer). The file is copied first; nothing else in it is touched."""
    d = shlex.quote(domain)
    conf = f"/etc/letsencrypt/renewal/{d}.conf"
    return (f"set -e; [ -f {conf} ]; cp -p {conf} {conf}.acctplus-bak; "
            f"sed -i -E 's/^authenticator *=.*/authenticator = standalone/; s/^pref_challs *=.*/pref_challs = http-01,/; /^installer *=/d' {conf}; "
            f"grep -q '^authenticator' {conf} || sed -i '/^\\[renewalparams\\]/a authenticator = standalone' {conf}; "
            f"grep -q '^pref_challs' {conf} || sed -i '/^\\[renewalparams\\]/a pref_challs = http-01,' {conf}; echo repaired")


def _expiry(text: str) -> datetime | None:
    try:
        return datetime.strptime(" ".join(text.split()), "%b %d %H:%M:%S %Y GMT").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def status(run, domain: str, now: datetime | None = None) -> dict:
    """The certificate as the server has it: validity, trust chain, key match, days left, and whether renewal is wired. Reads only."""
    domain = fqdn(domain)
    code, out = run(status_command(domain), 60)
    facts = _facts(out)
    if code != 0 or "present" not in facts:
        return {"ok": False, "present": False, "reason": "server_unreachable"}
    renewal = {"timer": facts.get("timer", "missing"), "hook": facts.get("hook") == "yes", "hook_state": facts.get("hook", "no"),
               "configured": facts.get("renewal_conf") == "yes", "managed": facts.get("managed") == "yes", "conf_problems": conf_problems(facts)}
    renewal["scheduled"] = (renewal["timer"] == "enabled" and renewal["hook"] and renewal["configured"] and renewal["managed"]
                            and not renewal["conf_problems"])
    if facts["present"] != "yes":
        return {"ok": False, "present": False, "reason": "certificate_missing", "renewal": renewal}
    not_after = _expiry(facts.get("enddate", ""))
    left = None if not_after is None else (not_after - (now or datetime.now(timezone.utc))).days
    san = [item[4:] for item in facts.get("san", "").split() if item.startswith("DNS:")]
    trusted, matches = facts.get("verify", "").endswith(": OK"), facts.get("match") == "yes"
    covers = domain in san
    reason = ("certificate_unreadable" if not_after is None else "certificate_expired" if left < 0 else
              "certificate_not_trusted" if not trusted else "key_mismatch" if not matches else
              "certificate_domain_mismatch" if not covers else "")
    return {"ok": not reason, "present": True, "reason": reason, "issuer": facts.get("issuer", "")[:200],
            "not_after": not_after.isoformat() if not_after else "", "days_left": left, "san": san, "trusted": trusted,
            "key_matches": matches, "covers_domain": covers, "renewal": renewal}


@dataclass
class CertOutcome:
    ok: bool
    reason: str = ""
    reused: bool = False
    status: dict = field(default_factory=dict)
    log_tail: str = ""
    warning: str = ""                 # the certificate is good, but something worth knowing could not be proven
    renewal_tested: bool | None = None  # True: the renewal test passed; False: it failed; None: it did not run or could not be completed
    repaired: list = field(default_factory=list)   # saved renewal settings that were wrong and were put back


def _install_certbot(run) -> str:
    """'' on success, else a reason. Uses the distribution's own package, not a downloaded script."""
    status, out = run("command -v certbot >/dev/null 2>&1 && echo present", 20)
    if "present" in (out or ""):
        return ""
    for manager, install in (("apt-get", "export DEBIAN_FRONTEND=noninteractive; apt-get install -y -qq certbot || "
                                         "{ apt-get update -qq && apt-get install -y -qq certbot; }"),
                             ("dnf", "dnf install -y certbot"), ("yum", "yum install -y certbot")):
        if run(f"command -v {manager} >/dev/null 2>&1", 10)[0] == 0:
            return "" if run(install, 600)[0] == 0 and run("command -v certbot >/dev/null 2>&1", 10)[0] == 0 else "certbot_install_failed"
    return "no_package_manager"


def _bounded(command: str, seconds: int) -> str:
    """Run `command` for at most `seconds`, keep the tail of what it printed, and still return its exit status (124 when the bound cut it off)."""
    return (f'LOG=$(mktemp); timeout {seconds} {command} >"$LOG" 2>&1; rc=$?; tail -c 800 "$LOG"; rm -f "$LOG"; '
            f'[ "$rc" -eq 124 ] && echo "stopped after {seconds} seconds"; exit $rc')


def _classify(output: str) -> str:
    """What certbot's own words say went wrong: rate_limited | busy | challenge_unreachable | port_80_in_use | dns_not_visible, or '' (not recognised)."""
    text = (output or "").lower()
    if "ratelimited" in text or "too many certificates" in text or "rate limit" in text:
        return "rate_limited"
    if "another instance of certbot is already running" in text:
        return "busy"
    if "timeout during connect" in text or "connection refused" in text or "firewall" in text or "could not connect" in text:
        return "challenge_unreachable"
    if "could not bind" in text or "already in use" in text:
        return "port_80_in_use"
    if "nxdomain" in text or "no valid a records" in text or "dns problem" in text:
        return "dns_not_visible"
    return ""


_ISSUE_CODE = {"rate_limited": "acme_rate_limited", "busy": "certbot_busy", "challenge_unreachable": "acme_challenge_unreachable",
               "port_80_in_use": "port_80_in_use", "dns_not_visible": "dns_not_visible_to_acme"}


def _failure(output: str) -> str:
    return _ISSUE_CODE.get(_classify(output), "acme_challenge_failed")


CONCLUSIVE = {"rate_limited", "port_80_in_use", "challenge_unreachable", "dns_not_visible"}      # asking again would answer the same


@dataclass
class RenewalTest:
    ok: bool
    reason: str = ""
    unproven: bool = False            # Let's Encrypt's test CA could not be reached from the server: the wiring is checked, the test itself could not run
    attempts: int = 0
    tail: str = ""


def renewal_test(run, domain: str, *, sleep=time.sleep) -> RenewalTest:
    """`certbot renew --dry-run` for this lineage, bounded. A non-interactive `certbot renew` first sleeps a random 0-480 seconds (its cron courtesy);
    the pause is switched off here because this is one deliberate test, not a scheduled run. A test that fails for a reason that may pass on
    the next try (the test CA answers unevenly) is repeated; one whose cause is certain (port 80, rate limit, DNS) is reported at once."""
    d = shlex.quote(domain)
    jitter_off = True
    tag, out, attempts = "", "", 0
    while attempts < DRY_RUN_ATTEMPTS:
        attempts += 1
        seconds = DRY_RUN_SECONDS if jitter_off else DRY_RUN_LEGACY_SECONDS
        code, out = run(_bounded(f"certbot renew --cert-name {d} --dry-run" + (f" {NO_JITTER}" if jitter_off else ""), seconds), seconds + 40)
        if code == 0:
            return RenewalTest(True, attempts=attempts)
        if jitter_off and NO_JITTER in (out or "") and "unrecognized arguments" in (out or "").lower():
            jitter_off, attempts = False, attempts - 1                  # an older certbot: run it as it is, with room for its own pause
            continue
        tag = "timeout" if code == 124 else _classify(out)
        if tag in CONCLUSIVE:
            break
        if attempts < DRY_RUN_ATTEMPTS:
            sleep(20)                                                   # the test CA is a separate service and answers unevenly from some networks
    tail = (out or "")[-600:]
    if tag not in CONCLUSIVE and run(f"curl -fsS -m 15 -o /dev/null {ACME_STAGING}", 30)[0] != 0:
        # The test talks to Let's Encrypt's staging CA; a real renewal talks to production, which is reachable. With staging out of reach the
        # certificate and its wiring can still be proven, and the test is reported as not run, never as passed.
        return RenewalTest(True, "renewal_test_unproven_staging_unreachable", unproven=True, attempts=attempts, tail=tail)
    return RenewalTest(False, "renewal_test_" + (tag or "failed"), attempts=attempts, tail=tail)


def challenge_probe(run, domain: str, email: str = "") -> dict:
    """The HTTP-01 challenge against Let's Encrypt's staging CA (`certonly --dry-run`): proves, before anything is issued or spent against the
    production limits, that the name resolves to this server and that the CA can reach port 80 on it. Nothing is issued or kept."""
    d = shlex.quote(domain)
    contact = f"--email {shlex.quote(email)}" if email else "--register-unsafely-without-email"
    code, out = run(_bounded(f"certbot certonly --standalone --preferred-challenges http --non-interactive --agree-tos {contact} --dry-run "
                             f"--keep-until-expiring --cert-name {d} -d {d}", PROBE_SECONDS), PROBE_SECONDS + 40)
    if code == 0:
        return {"ok": True, "reason": "", "skipped": False, "tail": ""}
    tag = "timeout" if code == 124 else _classify(out)
    if tag not in CONCLUSIVE and run(f"curl -fsS -m 15 -o /dev/null {ACME_STAGING}", 30)[0] != 0:
        return {"ok": True, "reason": "challenge_probe_skipped_staging_unreachable", "skipped": True, "tail": (out or "")[-300:]}
    return {"ok": False, "reason": "acme_probe_timeout" if tag == "timeout" else _failure(out), "skipped": False, "tail": (out or "")[-600:]}


def issue(run, domain: str, email: str = "", *, now: datetime | None = None, sleep=time.sleep) -> CertOutcome:
    """Obtain (or keep) a trusted certificate for `domain`, schedule renewal, and prove both. Idempotent: a valid certificate is kept,
    nothing is replaced on failure, and no running service is stopped. A new certificate is requested only after the same challenge has
    passed against the test CA, so a predictable blocker never costs a production request. Renewal counts as working only when its
    saved settings, hook and timer are right and the bounded renewal test has passed."""
    domain = fqdn(domain)
    if email and not EMAIL.match(email):
        raise CertRefused("acme_email_invalid")
    d = shlex.quote(domain)
    progress.note("cert_preflight", detail=f"what {domain} needs from the server")
    check = preflight(run, domain)
    if not check["ok"]:
        return CertOutcome(False, check["blocking"][0])
    have = status(run, domain, now)
    reused = bool(have.get("ok") and have.get("days_left", 0) > RENEW_WARNING_DAYS)
    tail, warning, repaired = "", "", []
    if have.get("present") and "server" in have.get("renewal", {}).get("conf_problems", []):
        return CertOutcome(False, "certificate_lineage_unusable", status=have)       # saved against the test CA: only a new certificate can fix it, and that is not decided here
    if not reused:
        progress.note("cert_install", detail="certbot from the distribution's package")
        reason = _install_certbot(run)
        if reason:
            return CertOutcome(False, reason)
        progress.note("cert_probe", detail="the same challenge against Let's Encrypt's test CA")
        probe = challenge_probe(run, domain, email)
        if not probe["ok"]:
            return CertOutcome(False, probe["reason"], log_tail=probe["tail"])
        warning = probe["reason"] if probe["skipped"] else ""
        progress.note("cert_issue", detail="HTTP-01 challenge on port 80 (Let's Encrypt)")
        contact = f"--email {shlex.quote(email)}" if email else "--register-unsafely-without-email"
        code, out = run(_bounded(f"certbot certonly --standalone --preferred-challenges http --non-interactive --agree-tos {contact} "
                                 f"--keep-until-expiring --cert-name {d} -d {d}", 240), 280)
        tail = (out or "")[-600:]
        if code != 0:
            return CertOutcome(False, _failure(out), log_tail=tail)
    progress.note("cert_renewal", detail="saved settings, deploy hook, certbot timer, renewal test")
    have = status(run, domain, now)
    problems = have.get("renewal", {}).get("conf_problems", [])
    if problems:                                                                       # the settings certbot replays at renewal: put back what is wrong
        if run(repair_conf_command(domain), 30)[0] != 0:
            return CertOutcome(False, "renewal_config_invalid", status=have, log_tail=tail)
        repaired = list(problems)
    if run(f"umask 022; mkdir -p {HOOK.rsplit('/', 1)[0]} {DOMAINS_FILE.rsplit('/', 1)[0]} && cat > {HOOK} && chmod 755 {HOOK} && "
           f"{{ grep -qxF {d} {DOMAINS_FILE} 2>/dev/null || echo {d} >> {DOMAINS_FILE}; }}", 30, stdin=HOOK_BODY)[0] != 0:
        return CertOutcome(False, "renewal_hook_failed", log_tail=tail)
    if run("systemctl enable --now certbot.timer >/dev/null 2>&1; systemctl is-enabled certbot.timer", 30)[1].strip() != "enabled":
        return CertOutcome(False, "renewal_timer_unavailable", log_tail=tail)
    progress.note("cert_verify", detail="trust chain, key match, names, expiry, saved settings")
    final = status(run, domain, now)
    if not final["ok"] or not final["renewal"]["scheduled"]:
        why = final.get("reason") or ("renewal_config_invalid" if final["renewal"]["conf_problems"] else "renewal_not_scheduled")
        return CertOutcome(False, why, status=final, log_tail=tail, repaired=repaired)
    test = renewal_test(run, domain, sleep=sleep)
    if not test.ok:
        return CertOutcome(False, test.reason, status=final, log_tail=test.tail, renewal_tested=False, repaired=repaired)
    return CertOutcome(True, reused=reused, status=final, log_tail="", warning=test.reason or warning, renewal_tested=None if test.unproven else True,
                       repaired=repaired)
