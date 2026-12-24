"""Owner-uploaded OpenVPN profile: one complete .ovpn in, the customer app's authorized endpoints and template out.

Certificates and keys are REAL (generated here with `cryptography`), so the validation under test is the real X.509 / key parsing, not a stub.
"""
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import select

from ng.clientapi import openvpn_profile as ovp
from ng.models import AuditEvent, ClientSettings, OpenVpnProfile
from tests.test_client_api import SERVICES, World, assert_contract

NOW = datetime.now(timezone.utc)
SECRET_MARKER = "do-not-print-me-0xC0FFEE"


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_ca(cn="Test CA", valid=(-30, 3650)):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(_name(cn)).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(NOW + timedelta(days=valid[0]))
            .not_valid_after(NOW + timedelta(days=valid[1]))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True).sign(key, hashes.SHA256()))
    return key, cert


def make_client(ca, cn="client", valid=(-1, 365), key=None):
    ca_key, ca_cert = ca
    key = key or ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(NOW + timedelta(days=valid[0]))
            .not_valid_after(NOW + timedelta(days=valid[1])).sign(ca_key, hashes.SHA256()))
    return key, cert


def pem_cert(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode().strip()


def pem_key(key, password=None):
    algo = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, algo).decode().strip()


CA = make_ca()
CLIENT = make_client(CA)
REMOTES = ["o1.vipserver.net", "O2.vipserver.net", "o1.darkpv.top", "o2.darkpv.top", "o1.vipserver.net"]       # last is a duplicate, second is upper case


def ovpn(remotes=REMOTES, port=2353, proto="tcp", directives=("client", "dev tun", "nobind", "persist-key", "persist-tun", "remote-cert-tls server",
                                                                 "cipher AES-256-CBC", "auth SHA1", "verb 3", "remote-random", "resolv-retry infinite",
                                                                 "auth-user-pass", "redirect-gateway def1", "route 10.1.0.0 255.255.0.0 net_gateway"),
         ca=CA, client=CLIENT, extra=(), blocks=True, newline="\n"):
    lines = list(directives) + [f"proto {proto}"] + [f"remote {host} {port}" for host in remotes] + list(extra)
    if blocks:
        lines += ["<ca>", pem_cert(ca[1]), "</ca>"]
        if client is not None:
            lines += ["<cert>", pem_cert(client[1]), "</cert>", "<key>", pem_key(client[0]), "</key>"]
    return (newline.join(lines) + newline).encode()


def codes(report):
    return [(item["code"], item["detail"]) for item in report["issues"]]


@pytest.fixture()
def world(tmp_path):
    w = World(tmp_path)
    w.customer("alice")
    return w


def put(w, raw, name="ViPServer.ovpn", **extra):
    return w.http.put("/api/client-app/openvpn-profile", headers=w.admin, json={"content": raw.decode(), "filename": name, **extra})


def check(w, raw):
    return w.http.post("/api/client-app/openvpn-profile/validate", headers=w.admin, json={"content": raw.decode(), "filename": "x.ovpn"})


def status(w):
    return w.http.get("/api/client-app/openvpn-profile", headers=w.admin).json()


def delivered(w, tokens=None):
    """What the customer app is actually handed for the OpenVPN service, through the real intent -> profile path."""
    tokens = tokens or w.tokens()
    services = w.services(tokens)
    service = next(item for item in services["services"] if item["protocol"] == "openvpn")
    intent = w.intent(tokens, service["id"], services["revision"])
    assert intent["state"] == "ALLOWED", intent
    response = w.profile(tokens, service["id"], intent["intent_id"], services["revision"])
    assert response.status_code == 200, response.text
    return response.json()


# ----------------------------------------------------------------------------- the upload and what the app receives


def test_a_complete_file_with_many_subdomains_is_validated_stored_and_delivered(world):
    raw = ovpn()
    report = check(world, raw).json()
    assert report["ok"] is True and report["same_as_current"] is False
    hosts = [(r["hostname"], r["port"], r["transport"]) for r in report["remotes"]]
    assert hosts == [("o1.vipserver.net", 2353, "tcp"), ("o2.vipserver.net", 2353, "tcp"), ("o1.darkpv.top", 2353, "tcp"), ("o2.darkpv.top", 2353, "tcp")]
    assert "remote-random" in report["directives"] and "ca" in report["blocks"] and "key" in report["blocks"]
    assert world.http.get("/api/client-app/config", headers=world.admin).json()["services"][3]["endpoints"][0]["hostname"] == "vpn.example.test"   # the check stored nothing

    saved = put(world, raw)
    assert saved.status_code == 200, saved.text
    body = saved.json()
    assert body["managed"] is True and body["revision"] == 1 and body["enabled"] is True and body["unchanged"] is False
    assert [r["hostname"] for r in body["remotes"]] == [h for h, _p, _t in hosts]
    assert body["filename"] == "ViPServer.ovpn" and body["facts"]["ca"][0]["subject"] == "Test CA"
    assert body["facts"]["client_certificate"]["subject"] == "client" and body["service"]["endpoints"][0]["hostname"] == "o1.vipserver.net"

    given = delivered(world)
    profile = given["profile"]
    assert_contract("Profile", given)
    assert [e["hostname"] for e in profile["endpoints"]] == [h for h, _p, _t in hosts]
    assert all(e["port"] == 2353 and e["transport"] == "tcp" and e["enabled"] for e in profile["endpoints"])
    assert [e["priority"] for e in profile["endpoints"]] == [0, 1, 2, 3]
    names = [row[0] for row in profile["template"]["directives"]]
    assert "remote" not in names and ["proto", "tcp"] in profile["template"]["directives"] and ["auth-user-pass"] in profile["template"]["directives"]
    assert ["route", "10.1.0.0", "255.255.0.0", "net_gateway"] in profile["template"]["directives"]
    assert set(profile["template"]["inline"]) == {"ca", "cert", "key"}
    assert profile["template"]["inline"]["ca"] == pem_cert(CA[1]) and profile["template"]["inline"]["key"] == pem_key(CLIENT[0])   # preserved byte for byte
    assert profile["username"] == "alice"


def test_nothing_the_administrator_api_returns_contains_key_material_or_certificate_text(world):
    raw = ovpn()
    key_body = pem_key(CLIENT[0]).splitlines()[1]
    ca_body, cert_body = pem_cert(CA[1]).splitlines()[1], pem_cert(CLIENT[1]).splitlines()[1]
    for response in (check(world, raw), put(world, raw), world.http.get("/api/client-app/openvpn-profile", headers=world.admin),
                     world.http.get("/api/client-app/config", headers=world.admin)):
        assert response.status_code == 200
        assert "PRIVATE KEY" not in response.text
        for material in (key_body, ca_body, cert_body):
            assert material not in response.text
        if "openvpn-profile" in str(response.request.url):
            assert "BEGIN CERTIFICATE" not in response.text                                          # fingerprints and dates are shown, never the certificate text
    with world.app.state.sessions() as db:
        rows = " ".join(f"{r.action} {r.detail}" for r in db.scalars(select(AuditEvent)).all())
        stored = " ".join(f"{r.filename} {r.remotes_json} {r.summary_json}" for r in db.scalars(select(OpenVpnProfile)).all())
    assert "clientapp.openvpn_profile" in rows
    for text in (rows, stored):
        assert "PRIVATE KEY" not in text and key_body not in text and "BEGIN CERTIFICATE" not in text


def test_replacing_the_file_bumps_the_revision_removes_old_remotes_and_forces_a_refresh(world):
    assert put(world, ovpn()).status_code == 200
    tokens = world.tokens()
    old_revision = world.services(tokens)["revision"]
    old_config = world.http.get("/api/client-app/config", headers=world.admin).json()["config_revision"]
    secrets_before = set(world.app.state.directory.secrets.names())
    intent = world.intent(tokens, delivered_service(world, tokens), old_revision)["intent_id"]

    second = ovpn(remotes=["n1.example.test", "n2.example.test"], port=443, proto="udp")
    replaced = put(world, second, name="New.ovpn")
    assert replaced.status_code == 200 and replaced.json()["revision"] == 2 and replaced.json()["filename"] == "New.ovpn"
    assert [r["hostname"] for r in replaced.json()["remotes"]] == ["n1.example.test", "n2.example.test"]
    assert world.http.get("/api/client-app/config", headers=world.admin).json()["config_revision"] == old_config + 1
    assert len(set(world.app.state.directory.secrets.names())) == len(secrets_before)               # the previous profile's secret was deleted, not kept
    assert [h["revision"] for h in status(world)["history"]] == [2, 1]

    stale = world.profile(tokens, delivered_service(world, tokens), intent, old_revision)           # an app holding the old revision must refresh first
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "PROFILE_REFRESH_REQUIRED"
    fresh = world.services(tokens)
    assert fresh["revision"] != old_revision
    endpoints = delivered(world, tokens)["profile"]["endpoints"]
    assert [(e["hostname"], e["port"], e["transport"]) for e in endpoints] == [("n1.example.test", 443, "udp"), ("n2.example.test", 443, "udp")]
    assert not any("vipserver.net" in e["hostname"] or "darkpv.top" in e["hostname"] for e in endpoints)        # the old remotes are gone


def delivered_service(w, tokens):
    return next(item["id"] for item in w.services(tokens)["services"] if item["protocol"] == "openvpn")


def test_the_same_file_again_changes_nothing_and_a_kept_endpoint_keeps_its_identity(world):
    assert put(world, ovpn()).status_code == 200
    first = delivered(world)["profile"]["endpoints"]
    config = world.http.get("/api/client-app/config", headers=world.admin).json()["config_revision"]
    changed = put(world, ovpn(newline="\r\n"))                                                         # different bytes (line endings): a new revision
    assert changed.status_code == 200 and changed.json()["unchanged"] is False and changed.json()["revision"] == 2
    exact = put(world, ovpn(newline="\r\n"))
    assert exact.json()["unchanged"] is True and exact.json()["revision"] == 2                          # byte-identical re-upload: no new revision, no refresh
    assert world.http.get("/api/client-app/config", headers=world.admin).json()["config_revision"] == config + 1
    kept = put(world, ovpn(remotes=REMOTES[:2] + ["x9.example.test"]))
    ids = {e["hostname"]: e["id"] for e in delivered(world)["profile"]["endpoints"]}
    assert ids["o1.vipserver.net"] == first[0]["id"] and ids["o2.vipserver.net"] == first[1]["id"]    # stable per host/port/transport
    assert "o1.darkpv.top" not in ids and kept.status_code == 200


def test_ten_remotes_and_more_than_the_old_limit_of_eight_are_delivered(world):
    hosts = [f"o{i}.vipserver.net" for i in range(1, 6)] + [f"o{i}.darkpv.top" for i in range(1, 6)]
    assert put(world, ovpn(remotes=hosts)).status_code == 200
    assert [e["hostname"] for e in delivered(world)["profile"]["endpoints"]] == hosts
    too_many = check(world, ovpn(remotes=[f"h{i}.example.test" for i in range(ovp.MAX_REMOTES + 1)])).json()
    assert ("openvpn_too_many_remotes", str(ovp.MAX_REMOTES)) in codes(too_many)


def test_per_remote_transport_and_a_default_port_are_honoured(world):
    raw = ovpn(remotes=[], extra=["remote a.example.test 443 udp", "remote b.example.test 8443 tcp-client", "remote c.example.test"], proto="tcp")
    assert put(world, raw).status_code == 200
    got = [(e["hostname"], e["port"], e["transport"]) for e in delivered(world)["profile"]["endpoints"]]
    assert got == [("a.example.test", 443, "udp"), ("b.example.test", 8443, "tcp"), ("c.example.test", 1194, "tcp")]


# ----------------------------------------------------------------------------- refusals: clear errors, nothing stored, nothing silently stripped


def _state(w):
    with w.app.state.sessions() as db:
        cfg = db.get(ClientSettings, "default")
        return (cfg.config_revision, cfg.services_json, cfg.secret_refs_json, db.scalar(select(OpenVpnProfile.id)), set(w.app.state.directory.secrets.names()))


UNSAFE = [
    ("up /bin/sh", "openvpn_directive_not_allowed", "up"),
    ("script-security 2", "openvpn_directive_not_allowed", "script-security"),
    ("plugin /tmp/p.so", "openvpn_directive_not_allowed", "plugin"),
    ("management 127.0.0.1 7505", "openvpn_directive_not_allowed", "management"),
    ("setenv FOO bar", "openvpn_directive_not_allowed", "setenv"),
    ("ca /etc/ca.pem", "openvpn_directive_not_allowed", "ca"),
    ("cert /etc/c.pem", "openvpn_directive_not_allowed", "cert"),
    ("askpass /etc/pw", "openvpn_directive_not_allowed", "askpass"),
    ("tls-verify /bin/true", "openvpn_directive_not_allowed", "tls-verify"),
    ("client-connect /bin/x", "openvpn_directive_not_allowed", "client-connect"),
    ("http-proxy 10.0.0.1 8080", "openvpn_directive_not_allowed", "http-proxy"),
    ("auth-user-pass creds.txt", "openvpn_auth_user_pass_file", "auth-user-pass"),
    ("proto icmp", "openvpn_bad_directive", "proto"),
    ("remote bad_host! 1194", "openvpn_remote_host_invalid", "remote"),
    ("remote ok.example.test 70000", "openvpn_remote_port_invalid", "remote"),
    ("remote ok.example.test notaport", "openvpn_bad_directive", "remote"),
    ("remote 2001:db8::1 1194", "openvpn_remote_host_invalid", "remote"),
    ('verb "3"', "openvpn_unsafe_argument", "verb"),
    ("verb 3\\", "openvpn_unsafe_argument", "verb"),
]


@pytest.mark.parametrize("line,code,detail", UNSAFE)
def test_unsafe_or_unsupported_lines_are_refused_with_the_line_and_directive_and_nothing_is_stored(world, line, code, detail):
    before = _state(world)
    raw = ovpn(extra=[line + f" {SECRET_MARKER}" if code == "openvpn_directive_not_allowed" else line])
    lines = raw.decode().splitlines()
    number = next(i for i, text in enumerate(lines, 1) if text.startswith(line))
    report = check(world, raw).json()
    assert report["ok"] is False
    issue = next(item for item in report["issues"] if item["code"] == code)
    assert issue["detail"] == detail and issue["line"] == number                                      # the line and the directive, so the Owner can fix the file
    refused = put(world, raw)
    assert refused.status_code == 400 and refused.json()["detail"]["code"] == "openvpn_profile_invalid"
    assert any(i["code"] == code for i in refused.json()["detail"]["issues"])
    assert SECRET_MARKER not in refused.text and SECRET_MARKER not in report.__repr__()               # never a value
    assert _state(world) == before


def test_structural_problems_are_all_reported_together(world):
    raw = ovpn(directives=("client", "dev tun")).decode().replace("<ca>", "<ca-not-closed>").encode()
    report = check(world, raw).json()
    assert report["ok"] is False and {c for c, _d in codes(report)} & {"openvpn_unterminated_block", "openvpn_bad_block"}
    plain = check(world, ovpn(directives=("client", "dev tun"), blocks=False)).json()
    assert {"openvpn_profile_without_auth_user_pass", "openvpn_profile_without_ca"} <= {c for c, _d in codes(plain)}
    none = check(world, b"client\ndev tun\nauth-user-pass\n<ca>\n" + pem_cert(CA[1]).encode() + b"\n</ca>\n").json()
    assert ("no_openvpn_endpoint", None) in codes(none)


def test_inline_credentials_unknown_blocks_and_duplicates_are_refused_never_stripped(world):
    base = ovpn().decode()
    for extra, code, detail in (
            ("<auth-user-pass>\nu\np\n</auth-user-pass>", "openvpn_block_not_allowed", "auth-user-pass"),
            ("<connection>\nremote x 1\n</connection>", "openvpn_block_not_allowed", "connection"),
            ("<ca>\n" + pem_cert(CA[1]) + "\n</ca>", "openvpn_duplicate_block", "ca"),
            ("<tls-crypt>\nnot a static key\n</tls-crypt>", "openvpn_static_key_unreadable", "tls-crypt")):
        report = check(world, (base + extra + "\n").encode()).json()
        assert report["ok"] is False and (code, detail) in codes(report), (code, report)
    assert check(world, base.replace("<cert>", "<cert-extra>").encode()).json()["ok"] is False


def without_key(raw):
    text = raw.decode()
    start, end = text.index("<key>"), text.index("</key>") + len("</key>")
    return (text[:start] + text[end:]).encode()


def test_the_real_certificates_are_checked(world):
    other = make_ca("Other CA")
    expired_ca = make_ca("Old CA", valid=(-800, -10))
    expired_client = make_client(CA, valid=(-400, -2))
    mismatched = (ec.generate_private_key(ec.SECP256R1()), CLIENT[1])
    cases = [
        ("openvpn_ca_expired", ovpn(ca=expired_ca, client=make_client(expired_ca, valid=(-700, -20)))),
        ("openvpn_client_certificate_expired", ovpn(client=expired_client)),
        ("openvpn_key_mismatch", ovpn(client=mismatched)),
        ("openvpn_certificate_unreadable", ovpn().replace(b"BEGIN CERTIFICATE-----\n", b"BEGIN CERTIFICATE-----\nAAAA", 1)),
        ("openvpn_key_encrypted", ovpn().replace(pem_key(CLIENT[0]).encode(), pem_key(CLIENT[0], b"secret-pass").encode())),
        ("openvpn_key_unreadable", ovpn().replace(b"BEGIN PRIVATE KEY", b"BEGIN SOMETHING ELSE").replace(b"END PRIVATE KEY", b"END SOMETHING ELSE")),
        ("openvpn_cert_without_key", without_key(ovpn())),
    ]
    for code, raw in cases:
        report = check(world, raw).json()
        assert report["ok"] is False and code in {c for c, _d in codes(report)}, (code, report)
    mixed = check(world, ovpn(client=make_client(other))).json()                                     # a client certificate from another CA is suspicious, not fatal
    assert mixed["ok"] is True and "openvpn_warn_cert_not_from_ca" in {w["code"] for w in mixed["warnings"]}
    soon = check(world, ovpn(client=make_client(CA, valid=(-1, 5)))).json()
    assert soon["ok"] is True and "openvpn_warn_client_expires_soon" in {w["code"] for w in soon["warnings"]}
    partly = check(world, ovpn(ca=CA).replace(pem_cert(CA[1]).encode(), (pem_cert(CA[1]) + "\n" + pem_cert(expired_ca[1])).encode())).json()
    assert partly["ok"] is True and "openvpn_warn_ca_partly_expired" in {w["code"] for w in partly["warnings"]}


def test_a_missing_server_certificate_check_is_reported_not_added_or_hidden(world):
    without = check(world, ovpn(directives=("client", "dev tun", "auth-user-pass"))).json()
    assert without["ok"] is True and "openvpn_warn_no_server_check" in {w["code"] for w in without["warnings"]}
    assert "remote-cert-tls" not in without["directives"]                                               # nothing was injected into the Owner's file
    with_check = check(world, ovpn()).json()
    assert "openvpn_warn_no_server_check" not in {w["code"] for w in with_check["warnings"]}


@pytest.mark.parametrize("raw,code", [
    (b"", "openvpn_profile_empty"), (b"   \n \n", "openvpn_profile_empty"), (b"\xff\xfe\x00bad", "openvpn_profile_not_text"),
    (b"x" * (ovp.MAX_BYTES + 1), "openvpn_profile_too_large"), (b"# c\n" * (ovp.MAX_LINES + 1), "openvpn_profile_too_many_lines"),
], ids=["empty", "blank", "binary", "too-large", "too-many-lines"])
def test_empty_binary_and_oversized_files_are_refused(world, raw, code):
    result = ovp_check(world, raw)
    assert result == code


def ovp_check(w, raw):
    try:
        ovp.parse_profile(raw)
    except ovp.ProfileRejected as exc:
        return exc.issues[0].code
    return None


def test_a_file_with_every_kind_of_problem_reports_a_bounded_list(world):
    raw = ovpn(extra=[f"bogus{i} 1" for i in range(200)])
    report = check(world, raw).json()
    assert report["ok"] is False and len(report["issues"]) == ovp.MAX_ISSUES


# ----------------------------------------------------------------------------- enable / disable, ownership of the service list, access


def test_disabling_removes_openvpn_from_customers_and_enabling_restores_it(world):
    assert put(world, ovpn()).status_code == 200
    tokens = world.tokens()
    revision = world.services(tokens)["revision"]
    off = world.http.put("/api/client-app/openvpn-profile/enabled", headers=world.admin, json={"enabled": False})
    assert off.status_code == 200 and off.json()["enabled"] is False and off.json()["service"]["enabled"] is False
    after = world.services(tokens)
    assert after["revision"] != revision and not any(item["protocol"] == "openvpn" for item in after["services"])
    assert world.intent(tokens, "ovpn-main", after["revision"]).get("state") != "ALLOWED"                # no intent, so no profile, for a service that is off
    on = world.http.put("/api/client-app/openvpn-profile/enabled", headers=world.admin, json={"enabled": True})
    assert on.json()["enabled"] is True and delivered(world, tokens)["profile"]["endpoints"]
    replaced_while_off = world.http.put("/api/client-app/openvpn-profile/enabled", headers=world.admin, json={"enabled": False})
    assert replaced_while_off.status_code == 200
    kept = put(world, ovpn(remotes=["z.example.test"]))
    assert kept.json()["enabled"] is False                                                             # replacing a disabled profile does not publish it
    assert put(world, ovpn(remotes=["z.example.test"]), enabled=True).json()["enabled"] is True


def test_enabling_without_a_profile_is_a_clear_error(world):
    response = world.http.put("/api/client-app/openvpn-profile/enabled", headers=world.admin, json={"enabled": True})
    assert response.status_code == 400 and response.json()["detail"] == "openvpn_profile_missing"


def test_before_any_upload_the_panel_sees_the_existing_service_and_nothing_changes_for_customers(world):
    before = status(world)
    assert before["managed"] is False and before["service"]["endpoints"][0]["hostname"] == "vpn.example.test"
    assert delivered(world)["profile"]["endpoints"][0]["hostname"] == "vpn.example.test"


def test_the_general_config_save_cannot_undo_or_replace_an_uploaded_profile(world):
    assert put(world, ovpn()).status_code == 200
    stale = [*SERVICES]                                                                                  # the Settings page re-sends the list it loaded
    saved = world.configure(services=stale, template=None)
    assert saved.status_code == 200
    openvpn = next(s for s in saved.json()["services"] if s["protocol"] == "openvpn")
    assert openvpn["endpoints"][0]["hostname"] == "o1.vipserver.net"
    refused = world.configure(services=stale, template={"directives": [["client"]], "inline": {"ca": "x"}})
    assert refused.status_code == 400 and refused.json()["detail"] == "openvpn_profile_managed"
    assert delivered(world)["profile"]["template"]["inline"]["ca"] == pem_cert(CA[1])


def test_group_permission_expiry_and_gate_decide_who_gets_it_exactly_as_before(world):
    assert put(world, ovpn()).status_code == 200
    narrow = world.http.post("/api/groups", headers=world.admin, json={
        "reseller_id": world.reseller, "name": "Narrow", "session_cap": 2, "protocols": ["sstp"]}).json()["id"]
    cid = world.customer_row("alice").id
    world.update(cid, group_id=narrow)
    tokens = world.tokens()
    assert not any(item["protocol"] == "openvpn" for item in world.services(tokens)["services"])         # the group does not include OpenVPN
    assert world.intent(tokens, "ovpn-main").get("state") != "ALLOWED"
    world.update(cid, group_id=world.group)
    assert delivered(world, world.tokens())["profile"]["endpoints"]
    world.update(cid, status="disabled")
    tokens = world.tokens()
    services = world.services(tokens)
    assert world.intent(tokens, "ovpn-main", services["revision"])["state"] == "ACCOUNT_DISABLED"       # a disabled account is told so and gets no profile


def test_only_global_administrators_with_the_permission_can_use_the_profile_manager(world):
    world.app.state.directory.create_admin("scoped", "scoped-password", "reseller_admin", world.reseller)
    scoped = {"Authorization": "Bearer " + world.http.post("/api/login", json={"username": "scoped", "password": "scoped-password"}).json()["token"]}
    body = {"content": ovpn().decode(), "filename": "x.ovpn"}
    for headers in (scoped, {}):
        expected = 403 if headers else 401
        assert world.http.get("/api/client-app/openvpn-profile", headers=headers).status_code == expected
        assert world.http.post("/api/client-app/openvpn-profile/validate", headers=headers, json=body).status_code == expected
        assert world.http.put("/api/client-app/openvpn-profile", headers=headers, json=body).status_code == expected
        assert world.http.put("/api/client-app/openvpn-profile/enabled", headers=headers, json={"enabled": False}).status_code == expected
    tokens = world.tokens()                                                                              # a customer token is no administrator
    assert world.http.get("/api/client-app/openvpn-profile", headers=world.auth(tokens)).status_code in (401, 403)
    assert status(world)["managed"] is False


def test_schema_32_is_ddl_only_so_the_deploy_gate_accepts_it(world):
    """The deploy gate's rehearsal refuses a migration that puts rows into a table the old schema did not have: this one creates it empty and touches nothing else."""
    from sqlalchemy import text
    from ng.backup.service import _counts_match
    from ng.backup.snapshot import table_counts
    from ng.migrate import HEAD, migrate
    from ng.models import Base
    engine = world.app.state.engine
    assert put(world, ovpn()).status_code == 200                                                         # a live profile exists: it must survive the round trip below
    with engine.begin() as connection:                                                                   # what a schema-31 production database looks like
        connection.execute(text("DROP TABLE openvpn_profiles"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = 32"))
        connection.execute(text("UPDATE schema_meta SET value = '31' WHERE key = 'schema_version'"))
    with engine.connect() as connection:
        manifest = {table.name: connection.execute(text(f"SELECT count(*) FROM {table.name}")).scalar() for table in Base.metadata.sorted_tables if table.name != "openvpn_profiles"}
    assert migrate(engine) == ["openvpn_profiles"]
    counts = table_counts(engine)
    assert counts["openvpn_profiles"] == 0 and _counts_match(manifest, counts)
    assert counts["client_settings"] == manifest["client_settings"]                                        # the service list, the secrets and the customers are untouched
    assert migrate(engine) == []



def test_a_profile_as_large_as_the_limit_still_fits_the_apps_response_cap(world):
    """The app refuses an API response over 2 MiB (AccountingClient.MAX_BODY). The biggest accepted file must stay under it once delivered as JSON."""
    routes = [f"route 10.{i // 256 % 256}.{i % 256}.0 255.255.255.0 net_gateway" for i in range(11_000)]
    raw = ovpn(extra=routes)
    assert len(raw) < ovp.MAX_BYTES
    assert put(world, raw).status_code == 200
    tokens = world.tokens()
    services = world.services(tokens)
    service = next(item["id"] for item in services["services"] if item["protocol"] == "openvpn")
    intent = world.intent(tokens, service, services["revision"])
    response = world.profile(tokens, service, intent["intent_id"], services["revision"])
    assert response.status_code == 200 and len(response.content) < 2 * 1024 * 1024
    assert sum(1 for row in response.json()["profile"]["template"]["directives"] if row[0] == "route") == 11_001
