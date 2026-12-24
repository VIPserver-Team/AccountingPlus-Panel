"""A server's domain and certificate, and the TLS inbounds that depend on them, through the API. A fake host plays certbot and openssl,
a fake panel plays 3x-ui; nothing here proves a live server, only the order of the steps, what is refused, and what is kept."""
import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from ng.models import RasEndpoint, ServerDomain
from ng.ras import certs, sanaei
from tests.panel_fakes import FullPanel
from tests.test_sanaei_routes import Setup
from tests.test_tunnels_service import SRC

DOMAIN = "v4b.example.test"


class CertHost:
    """The part of a Linux server a certificate needs: certbot, port 80, a CA that answers, the renewal timer. Others go to the base fake."""

    def __init__(self, base):
        self.base, self.log, self.stdin = base, [], []
        self.port80, self.acme, self.pkg = "free", True, True
        self.certbot, self.timer = False, "disabled"
        self.lineages, self.hook, self.managed = {}, "", set()
        self.issued = 0
        self.refuse = ""
        self.dry_run_ok = True
        self.dry_run_failures = 0                  # the first N test renewals fail, as an unevenly reachable CA does
        self.dry_runs = 0
        self.staging = True
        self.listening = set()
        self.probes = 0                            # `certbot certonly --dry-run`: the same challenge against the test CA, nothing issued
        self.probe_error = ""                      # what the test CA answers to that challenge (a failure certbot would also meet in production)
        self.jitter = 300                          # seconds certbot's non-interactive `renew` sleeps first unless told not to (real: random, 0-480)
        self.hook_text = None                      # None: the hook is what we wrote; a string: someone changed it
        self.conf = {}                             # the lineage's saved renewal settings; empty: what `certonly --standalone` writes
        self.repairs = 0
        self.san = None                            # the names the certificate covers, when not just its own lineage
        self.served = lambda: set()                # ports the panel's inbounds listen on (the world wires this to its panel)
        self.handshake_ok = True                   # what `openssl s_client` answers for a TLS inbound
        self.days = 89

    def __call__(self, command, timeout=60, stdin=None):
        self.log.append(command)
        if stdin is not None:
            self.stdin.append(stdin)
        if command.startswith(": preflight"):
            return 0, "\n".join([
                "os=Ubuntu 24.04", "uid=0", "pkg=apt-get" if self.pkg else "", f"certbot={'2.9.0' if self.certbot else 'none'}",
                f"timer={self.timer}", f"port80={self.port80}", "port443=free", f"acme={'yes' if self.acme else 'no'}",
                f"cert={'present' if any(d in command for d in self.lineages) else 'none'}", "xui=active", "ntp=yes"])
        if command.startswith(": cert-status"):
            lineage = next((d for d in self.lineages if f"/live/{d}/" in command), None)
            content = self.hook if self.hook_text is None else self.hook_text
            hook = "no" if not content else ("yes" if content == certs.HOOK_BODY else "stale")
            conf = {"authenticator": "standalone", "pref_challs": "http-01,", "server": certs.ACME_DIRECTORY, "installer": "", **self.conf}
            tail = [f"timer={self.timer}", f"hook={hook}", f"renewal_conf={'yes' if lineage else 'no'}", f"managed={'yes' if lineage in self.managed else 'no'}"]
            tail += [f"rc_{k}={v}" for k, v in conf.items()] if lineage else []
            if lineage is None:
                return 0, "\n".join(["present=no"] + tail)
            end = (datetime.now(timezone.utc) + timedelta(days=self.days)).strftime("%b %d %H:%M:%S %Y GMT")
            return 0, "\n".join(["present=yes", f"enddate={end}", "issuer=C = US, O = Let's Encrypt, CN = R11", f"san=DNS:{self.san or lineage}",
                                 "verify=/etc/letsencrypt/live/x/cert.pem: OK", "match=yes"] + tail)
        if command.startswith("ss -H -ltnu"):
            return 0, "\n".join(f"0.0.0.0:{port}" for port in sorted(self.listening | self.served()))
        if "openssl s_client" in command:
            return 0, "Verification: OK" if self.handshake_ok else ""
        if command.startswith("command -v certbot"):
            return (0, "present") if self.certbot else (1, "")
        if command.startswith("command -v"):
            return 0, ""
        if "apt-get install" in command:
            self.certbot = True
            return 0, ""
        if "certbot certonly" in command and "--dry-run" in command:
            self.probes += 1
            if self.port80 != "free":
                return 1, "Could not bind TCP port 80 because it is already in use by another process"
            problem = self.probe_error or ("" if "too many certificates" in self.refuse else self.refuse)
            return (1, problem) if problem else (0, "The dry run was successful.")
        if "certbot certonly" in command:
            if self.port80 != "free":
                return 1, "Could not bind TCP port 80 because it is already in use by another process"
            if self.refuse:
                return 1, self.refuse
            name = command.split("--cert-name ")[1].split()[0]
            self.lineages[name] = True
            self.issued += 1
            return 0, "Successfully received certificate."
        if "cat > /etc/letsencrypt/renewal-hooks" in command:
            self.hook, self.hook_text = stdin or "", None
            self.managed.add(command.split("grep -qxF ")[1].split()[0])
            return 0, ""
        if command.startswith("systemctl enable --now certbot.timer"):
            self.timer = "enabled"
            return 0, "enabled"
        if "certbot renew" in command:
            self.dry_runs += 1
            bound = int(re.search(r"timeout (\d+) certbot", command).group(1))
            if "--no-random-sleep-on-renew" not in command and self.jitter >= bound:         # certbot is still in its random pause when the bound cuts it off
                return 124, "Processing /etc/letsencrypt/renewal/x.conf\nstopped after %d seconds" % bound
            return (0 if self.dry_run_ok and self.dry_runs > self.dry_run_failures else 1), "dry run output: connection reset"
        if "sed -i -E" in command and "acctplus-bak" in command:
            self.repairs += 1
            self.conf = {}
            return 0, "repaired"
        if command.startswith("curl") and "acme-staging" in command:
            return (0 if self.staging else 22), ""
        return self.base(command, timeout, stdin)


class Domained(Setup):
    def __init__(self):
        super().__init__()
        self.panel = FullPanel()
        self.app.state.ras.transport_for = lambda endpoint: self.panel
        self.server_id = self.server("iran-1", SRC, "source")
        self.host = CertHost(self.src)
        self.hosts[SRC] = self.host
        with self.app.state.sessions() as db:
            db.get(RasEndpoint, self.endpoint).ssh_server_id = self.server_id            # a panel reached through its own server
            db.commit()
        self.dns = ["203.0.113.10"]
        self.app.state.setup.resolver = lambda *a, **k: [(2, 1, 6, "", (address, 0)) for address in self.dns]
        self.host.served = lambda: {int(row["port"]) for row in self.panel.inbounds}
        self.reachable = True
        self.app.state.setup.connect = self._connect
        self.app.state.jobs.inline = True
        self.app.state.setup.sleep = lambda seconds: None

    def _connect(self, address, timeout=5):
        if not self.reachable:
            raise OSError("unreachable")
        return type("Sock", (), {"close": lambda self: None})()

    def setup_domain(self, domain=DOMAIN, **kw):
        return self.post(f"/api/tunnels/servers/{self.server_id}/domain/setup", {"domain": domain, **kw}).json()

    def domain(self):
        return self.http.get(f"/api/tunnels/servers/{self.server_id}/domain", headers=self.auth).json()

    def inbound(self, protocol="trojan", port=20003, name="trojan", tls=False):
        return self.post(f"/api/ras/endpoint/{self.endpoint}/inbounds", {"protocol": protocol, "port": port, "name": name, "tls": tls})


@pytest.fixture
def d(monkeypatch):
    return Domained()


# ----------------------------------------------------------------------------- DNS and the server's readiness


def test_a_domain_that_resolves_elsewhere_stops_before_the_server_is_touched_and_nothing_is_written_to_dns(d):
    d.dns = ["198.51.100.9"]
    job = d.setup_domain()
    assert job["state"] == "failed" and job["error"] == "dns_points_elsewhere" and job["result"]["ok"] is False
    assert job["result"]["dns"]["addresses"] == ["198.51.100.9"] and d.host.log == []
    assert d.domain()["state"] == "dns_blocked" and d.domain()["last_error"] == "dns_points_elsewhere"
    d.dns = ["203.0.113.10", "2001:db8::1"]                                       # one stray AAAA also breaks the HTTP-01 challenge
    assert d.setup_domain()["result"]["reason"] == "dns_points_elsewhere"
    d.dns = []
    assert d.setup_domain()["result"]["reason"] == "dns_resolution_failed"
    assert d.host.log == []


def test_the_check_reads_dns_and_the_server_and_changes_nothing(d):
    ok = d.post(f"/api/tunnels/servers/{d.server_id}/domain/check", {"domain": DOMAIN}).json()
    assert ok["ready"] is True and ok["dns"]["ok"] is True and ok["writes_done"] is False and ok["certificate"] is None
    d.host.port80 = "busy:nginx"
    busy = d.post(f"/api/tunnels/servers/{d.server_id}/domain/check", {"domain": DOMAIN}).json()
    assert busy["ready"] is False and busy["preflight"]["blocking"] == ["port_80_in_use:nginx"]
    assert not any("certbot " in c or c.startswith("apt-get") for c in d.host.log if "command -v" not in c and not c.startswith(": "))
    bad = d.post(f"/api/tunnels/servers/{d.server_id}/domain/check", {"domain": "203.0.113.10"})
    assert bad.status_code == 400 and bad.json()["detail"] == "domain_is_an_address"


def test_an_address_or_a_malformed_name_is_refused_before_a_job_exists(d):
    for value in ("203.0.113.10", "no-dot", "bad_name.example", "-x.example.com", "a" * 64 + ".example.com"):
        answer = d.post(f"/api/tunnels/servers/{d.server_id}/domain/setup", {"domain": value})
        assert answer.status_code == 400, value
    assert d.http.get("/api/jobs", headers=d.auth).json()["items"] == [] and d.host.log == []


def test_only_the_owner_with_an_approved_server_can_set_a_domain_and_no_global_switch_is_needed(d):
    op = d.login("op", "op-password")
    assert d.post(f"/api/tunnels/servers/{d.server_id}/domain/setup", {"domain": DOMAIN}, op).status_code == 403
    other = d.server("france-1", "root@198.51.100.20", "exit", approve=False)
    assert d.post(f"/api/tunnels/servers/{other}/domain/setup", {"domain": DOMAIN}).json()["detail"] == "write_not_approved"
    d.app.state.tunnels.runner_for = None                                        # the production SSH path: no switch stands in front of it
    started = d.post(f"/api/tunnels/servers/{d.server_id}/domain/setup", {"domain": DOMAIN})
    assert started.status_code == 200 and "detail" not in started.json(), started.text


# ----------------------------------------------------------------------------- certificate, renewal, idempotence


def test_a_certificate_is_issued_renewal_is_wired_and_proven_and_a_second_run_changes_nothing(d):
    job = d.setup_domain(email="owner@example.test")
    assert job["state"] == "succeeded" and job["result"]["ok"] is True, job
    steps = [s["step"] for s in job["steps"]]
    assert steps[:2] == ["dns", "cert_preflight"] and {"cert_issue", "cert_renewal", "cert_verify", "inbounds"} <= set(steps)
    view = d.domain()
    assert view["state"] == "active" and view["domain"] == DOMAIN and view["renewal"] == "scheduled" and view["days_left"] in (88, 89)
    assert view["issuer"].startswith("C = US") and view["panels"] == ["sanaei-lab"] and view["ready"] is True
    assert d.host.issued == 1 and d.host.timer == "enabled"
    certonly = next(c for c in d.host.log if "certbot certonly" in c and "--dry-run" not in c)
    assert "--standalone" in certonly and "--email owner@example.test" in certonly and "--keep-until-expiring" in certonly
    assert "systemctl try-restart x-ui" in d.host.hook and DOMAIN in d.host.managed            # a renewal restarts only the panel's Xray
    assert any("certbot renew" in c and "--dry-run" in c and "--no-random-sleep-on-renew" in c and f"timeout {certs.DRY_RUN_SECONDS} " in c for c in d.host.log)
    assert d.host.probes == 1 and d.host.issued == 1                                          # the challenge passed against the test CA before production was asked
    again = d.setup_domain()
    assert again["state"] == "succeeded" and again["result"]["ok"] is True and again["result"]["reused"] is True
    assert d.host.issued == 1                                                                   # the valid certificate was kept, not replaced


def test_a_challenge_the_internet_cannot_reach_is_named_and_keeps_every_service_as_it_was(d):
    d.host.refuse = "Detail: 203.0.113.10: Fetching http://v4b/.well-known/acme-challenge/x: Timeout during connect (likely firewall problem)"
    job = d.setup_domain()
    assert job["result"]["ok"] is False and job["result"]["reason"] == "acme_challenge_unreachable"
    assert "firewall" in job["result"]["log_tail"] and d.domain()["state"] == "failed"
    assert not any("systemctl stop" in c or "restart" in c for c in d.host.log)                  # nothing running was stopped or restarted
    d.host.refuse = "too many certificates (5) already issued for this exact set of identifiers"
    assert d.setup_domain()["result"]["reason"] == "acme_rate_limited"


def test_a_busy_port_80_or_an_unreachable_ca_blocks_issuance_with_the_precise_reason(d):
    d.host.port80 = "busy:nginx"
    assert d.setup_domain()["result"]["reason"] == "port_80_in_use:nginx" and d.host.issued == 0
    d.host.port80, d.host.acme = "free", False
    assert d.setup_domain()["result"]["reason"] == "acme_unreachable" and d.host.issued == 0
    d.host.acme, d.host.dry_run_ok = True, False
    failed = d.setup_domain()
    assert failed["result"]["reason"] == "renewal_test_failed"                                 # a renewal that fails while the CA answers is a failure
    assert d.domain()["state"] == "failed"
    d.host.staging = False                                                                      # only the staging CA is out of reach from this server
    unproven = d.setup_domain()
    assert unproven["state"] == "succeeded" and unproven["result"]["warning"] == "renewal_test_unproven_staging_unreachable"
    view = d.domain()
    assert view["state"] == "active" and view["renewal"] == "unproven" and view["last_error"] == "renewal_test_unproven_staging_unreachable"


def test_an_unevenly_reachable_test_ca_is_retried_before_the_renewal_is_called_failed(d):
    d.host.dry_run_failures = 2
    job = d.setup_domain()
    assert job["state"] == "succeeded" and job["result"]["warning"] == "" and d.host.dry_runs == 3 and d.domain()["state"] == "active"
    d.host.dry_runs, d.host.dry_run_failures = 0, 3
    failed = d.setup_domain()
    assert failed["result"]["reason"] == "renewal_test_failed" and "connection reset" in failed["result"]["log_tail"] and d.host.dry_runs == 3
    assert d.domain()["state"] == "active"                                                       # a certificate that was fine stays fine; the failed test is noted


def test_a_failed_new_domain_leaves_the_working_one_in_place(d):
    assert d.setup_domain()["result"]["ok"] is True
    d.dns = ["198.51.100.9"]
    other = d.setup_domain("other.example.test")
    assert other["result"]["reason"] == "dns_points_elsewhere"
    view = d.domain()
    assert view["domain"] == DOMAIN and view["state"] == "active" and view["last_error"].startswith("other.example.test")
    assert d.http.get(f"/api/ras/endpoint/{d.endpoint}/inbounds", headers=d.auth).status_code == 200


def test_the_recorded_certificate_is_refreshed_from_the_server_and_expiry_is_flagged(d):
    d.setup_domain()
    d.host.days = 9
    view = d.post(f"/api/tunnels/servers/{d.server_id}/domain/refresh").json()
    assert view["state"] == "expiring" and view["days_left"] in (8, 9)
    d.host.days = 80
    assert d.post(f"/api/tunnels/servers/{d.server_id}/domain/refresh").json()["state"] == "active"
    d.host.timer = "disabled"
    assert d.post(f"/api/tunnels/servers/{d.server_id}/domain/refresh").json()["state"] == "expiring"        # renewal no longer scheduled
    assert d.post(f"/api/tunnels/servers/{d.server_id}/domain/refresh").json()["renewal"] == "failed"


# ----------------------------------------------------------------------------- TLS inbounds


def test_trojan_is_refused_without_a_certificate_and_served_with_one_afterwards(d):
    refused = d.inbound()
    assert refused.status_code == 400 and refused.json()["detail"] == "domain_certificate_required" and d.panel.inbounds == []
    d.setup_domain()
    made = d.inbound()
    assert made.status_code == 200, made.text
    row = json.loads(d.panel.inbounds[0]["streamSettings"])
    cert = row["tlsSettings"]["certificates"][0]
    assert row["security"] == "tls" and row["tlsSettings"]["serverName"] == DOMAIN
    assert cert["certificateFile"] == f"/etc/letsencrypt/live/{DOMAIN}/fullchain.pem" and cert["keyFile"] == f"/etc/letsencrypt/live/{DOMAIN}/privkey.pem"
    listed = d.http.get(f"/api/ras/endpoint/{d.endpoint}/inbounds", headers=d.auth).json()["items"][0]
    assert listed["security"] == "tls" and listed["tls_domain"] == DOMAIN and "SECRET" not in json.dumps(listed)
    plain = d.inbound("vless", 20001, "vless")                                                    # the other protocols stay as they were
    assert plain.status_code == 200 and json.loads(d.panel.inbounds[1]["streamSettings"])["security"] == "none"


def test_a_dedicated_trojan_inbound_cannot_exist_because_it_would_have_no_certificate():
    class Panel(FullPanel):
        pass
    client = sanaei.SanaeiClient(Panel())
    client.login("a", "b")
    with pytest.raises(sanaei.PanelError, match="protocol_requires_tls_inbound"):
        client.provision("acct-1", "trojan", True, 0, "alice")
    with pytest.raises(sanaei.PanelError, match="protocol_requires_tls_inbound"):
        client.add_inbound("trojan", 20003, "trojan")


def test_an_existing_plain_inbound_is_upgraded_in_place_keeping_id_port_and_clients(d):
    d.setup_domain()
    client = sanaei.SanaeiClient(d.panel)
    client.login("a", "b")
    client.add_inbound("trojan", 20003, "plain-trojan", tls={"domain": "x.example.test", "certificate": "/c", "key": "/k"})
    row = d.panel.inbounds[0]
    row["streamSettings"] = json.dumps({"network": "tcp", "security": "none"})                 # as the earlier, TLS-less inbound was
    d.panel.clients["alice"] = {"client": {"email": "alice", "id": "u1", "comment": "AccountingPlus:x"}, "inboundIds": [row["id"]]}
    ident = row["id"]
    done = d.post(f"/api/ras/endpoint/{d.endpoint}/inbounds/{ident}/tls").json()
    assert done == {"id": str(ident), "outcome": "updated", "tls_domain": DOMAIN}
    after = d.panel.inbounds[0]
    assert after["id"] == ident and after["port"] == 20003 and json.loads(after["streamSettings"])["security"] == "tls"
    assert d.panel.clients["alice"]["inboundIds"] == [ident]                                       # the customer's client was not touched
    assert d.post(f"/api/ras/endpoint/{d.endpoint}/inbounds/{ident}/tls").json()["outcome"] == "unchanged"
    audit = [a for a in d.http.get("/api/audit", headers=d.auth).json()["items"] if a["action"] == "ras.inbound.tls"]
    assert len(audit) == 2


def test_an_upgrade_the_panel_does_not_keep_is_put_back_and_reported(d):
    d.setup_domain()
    client = sanaei.SanaeiClient(d.panel)
    client.login("a", "b")
    client.add_inbound("shadowsocks", 20004, "shadowsocks")
    ident = d.panel.inbounds[0]["id"]
    d.panel.ignore_updates = True
    answer = d.post(f"/api/ras/endpoint/{d.endpoint}/inbounds/{ident}/tls")
    assert answer.status_code == 400 and answer.json()["detail"] == "inbound_tls_readback_failed"
    assert [e for e in d.panel.events if e[0] == "inbound_update"] == [("inbound_update", ident)] * 2          # the change, then the restore
    assert json.loads(d.panel.inbounds[0]["streamSettings"])["security"] == "none"
    assert d.post(f"/api/ras/endpoint/{d.endpoint}/inbounds/999/tls").json()["detail"] == "inbound_missing"


def test_changing_the_domain_moves_the_tls_inbounds_and_leaves_the_others_alone(d):
    d.setup_domain()
    d.inbound()
    d.inbound("vless", 20001, "vless")
    d.dns = ["203.0.113.10"]
    moved = d.setup_domain("second.example.test")
    assert moved["result"]["ok"] is True and moved["result"]["inbounds_updated"] == ["ap-trojan"]
    assert d.domain()["domain"] == "second.example.test"
    trojan, vless = d.panel.inbounds
    tls = json.loads(trojan["streamSettings"])["tlsSettings"]
    assert tls["serverName"] == "second.example.test" and tls["certificates"][0]["certificateFile"].startswith("/etc/letsencrypt/live/second.example.test/")
    assert json.loads(vless["streamSettings"])["security"] == "none"
    assert DOMAIN in d.host.lineages and DOMAIN in d.host.managed                                  # the old certificate is kept, not deleted


# ----------------------------------------------------------------------------- the link a client receives


class LocalhostLinks(FullPanel):
    """3x-ui reached over loopback builds its links with the name it was reached by."""

    def __call__(self, method, path, **kw):
        if path.startswith("/panel/api/clients/links/"):
            return 200, {"success": True, "obj": ["trojan://pw@localhost:20003?type=tcp&security=tls&sni=v4b.example.test#ap-trojan"]}, ""
        return super().__call__(method, path, **kw)


def trojan_customer(d):
    d.post(f"/api/ras/endpoint/{d.endpoint}/assignments/{d.assignment}/remove")                 # one client per customer: the dedicated vless one goes first
    d.post(f"/api/resellers/{d.reseller_id}", {"allow_protocols": ["trojan"]})
    assert d.post(f"/api/groups/{d.group_id}", {"protocols": ["vless", "trojan", "ssh"]}).status_code == 200


def test_the_link_names_the_domain_not_loopback_and_a_loopback_link_with_no_public_name_is_refused(d):
    trojan_customer(d)
    d.panel = LocalhostLinks()
    d.setup_domain()
    assert d.inbound().status_code == 200
    ref = str(d.panel.inbounds[0]["id"])
    made = d.post(f"/api/ras/endpoint/{d.endpoint}/assignments", {"customer_id": d.customer["id"], "protocol": "trojan", "inbound_ref": ref})
    assert made.status_code == 200, made.text
    first = d.sync()
    assert first["ok"] is True, first
    link = d.post(f"/api/customers/{d.customer['id']}/services/{made.json()['id']}/subscription").json()["subscription"]
    assert link.startswith("trojan://pw@v4b.example.test:20003?") and "localhost" not in link
    with d.app.state.sessions() as db:                                                           # the domain goes away: the server's own address is used
        db.delete(db.get(ServerDomain, d.server_id))
        db.commit()
    assert d.sync()["ok"] is True
    link = d.post(f"/api/customers/{d.customer['id']}/services/{made.json()['id']}/subscription").json()["subscription"]
    assert link.startswith("trojan://pw@203.0.113.10:20003?")
    with d.app.state.sessions() as db:                                                           # not reached through a server at all
        db.get(RasEndpoint, d.endpoint).ssh_server_id = None
        db.commit()
    bad = d.sync()
    assert bad["ok"] is False and "link_not_public" in json.dumps(bad)
    rows = d.http.get(f"/api/ras/endpoint/{d.endpoint}/assignments", headers=d.auth).json()["items"]
    row = next(r for r in rows if r["protocol"] == "trojan")
    assert row["last_error"] == "link_not_public" and row["subscription_available"] is True            # the earlier, public link is kept


def test_certs_reject_what_is_not_a_public_name_and_the_dns_rule_is_exact():
    assert certs.fqdn("V4B.Example.Test.") == "v4b.example.test"
    for bad in ("localhost", "10.0.0.1", "a..b.com", "a b.com"):
        with pytest.raises(certs.CertRefused):
            certs.fqdn(bad)
    resolve = lambda a: (lambda *x, **k: [(2, 1, 6, "", (v, 0)) for v in a])
    assert certs.dns_check("a.example.test", "203.0.113.10", resolve(["203.0.113.10"]))["ok"] is True
    assert certs.dns_check("a.example.test", "203.0.113.10", resolve(["203.0.113.11"]))["reason"] == "dns_points_elsewhere"
    assert certs.dns_check("a.example.test", "203.0.113.10", resolve(["2001:db8::1"]))["reason"] == "dns_a_record_missing"
