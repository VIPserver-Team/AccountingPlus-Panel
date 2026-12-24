"""The app's SSTP and IKEv2 services are lists of SUBDOMAINS: fixed ports, the service's own CA and authentication, the identity a server proves is its own
name. An entry written the old way (one address, port, TLS name) is read as a list of one and delivers exactly what it delivered before."""
import json

import pytest

from ng.clientapi.app_servers import enabled_servers, normalize_item
from tests.test_client_api import PEM, PSK, SERVICES, TEMPLATE, World, assert_contract

LEGACY_SSTP = {"id": "sstp", "protocol": "sstp", "label": "SSTP", "enabled": True, "hostname": "203.0.113.246", "port": 443, "auth": "mschapv2",
               "server_name": "s1.example.test", "ca_certificate": PEM}
LEGACY_IKEV2 = {"id": "ikev2-main", "protocol": "ikev2", "label": "IKEv2", "enabled": True, "hostname": "ikv.example.test", "port": 500, "auth": "eap-mschapv2",
                "remote_id": "ikv.example.test", "ca_certificate": PEM}
OPENVPN = SERVICES[3]
L2TP = SERVICES[1]


def lists(sstp=("s1.example.test",), ikev2=("ikv.example.test",), off=()):
    def entry(base, hosts):
        return {"id": base["id"], "protocol": base["protocol"], "label": base["label"], "enabled": True, "auth": base["auth"], "ca_certificate": PEM,
                "servers": [{"hostname": h, "enabled": h not in off} for h in hosts]}
    return [entry(LEGACY_SSTP, sstp), L2TP, entry(LEGACY_IKEV2, ikev2), OPENVPN]


@pytest.fixture()
def world(tmp_path):
    w = World(tmp_path, services=False)
    assert w.configure(services=[LEGACY_SSTP, L2TP, LEGACY_IKEV2, OPENVPN]).status_code == 200      # production's shape: one address with a TLS name, one subdomain
    w.customer("alice")
    return w


def profile(w, service_id, tokens=None):
    tokens = tokens or w.tokens()
    services = w.services(tokens)
    intent = w.intent(tokens, service_id, services["revision"])
    assert intent["state"] == "ALLOWED", intent
    response = w.profile(tokens, service_id, intent["intent_id"], services["revision"])
    assert response.status_code == 200, response.text
    body = response.json()
    assert_contract("Profile", body)
    return body["profile"]


def config(w):
    return w.http.get("/api/client-app/config", headers=w.admin).json()


def save(w, services):
    return w.configure(services=services, template=None)


def test_an_entry_in_the_old_shape_is_shown_as_a_list_of_one_and_delivers_what_it_always_did(world):
    shown = {s["id"]: s for s in config(world)["services"]}
    assert shown["sstp"]["servers"] == [{"hostname": "203.0.113.246", "enabled": True, "server_name": "s1.example.test"}]      # an address keeps its approved TLS name
    assert shown["ikev2-main"]["servers"] == [{"hostname": "ikv.example.test", "enabled": True}]                                # a subdomain needs no override
    for key in ("hostname", "port", "server_name", "remote_id"):
        assert key not in shown["sstp"] and key not in shown["ikev2-main"]
    sstp, ikev2 = profile(world, "sstp"), profile(world, "ikev2-main")
    assert (sstp["hostname"], sstp["port"], sstp["server_name"], sstp["auth"]) == ("203.0.113.246", 443, "s1.example.test", "mschapv2")
    assert (ikev2["hostname"], ikev2["port"], ikev2["remote_id"], ikev2["auth"]) == ("ikv.example.test", 500, "ikv.example.test", "eap-mschapv2")
    assert sstp["endpoints"] == [{"hostname": "203.0.113.246", "server_name": "s1.example.test"}] and ikev2["endpoints"] == [{"hostname": "ikv.example.test"}]
    assert sstp["ca_certificate"] == PEM and sstp["username"] == "alice"


def test_resaving_the_list_exactly_as_the_panel_reads_it_changes_nothing_for_customers(world):
    tokens = world.tokens()
    before = world.services(tokens)["revision"]
    assert save(world, config(world)["services"]).status_code == 200                  # what the Settings page's gate switch does
    assert [s["servers"] for s in config(world)["services"] if s["protocol"] in ("sstp", "ikev2")] == [
        [{"hostname": "203.0.113.246", "enabled": True, "server_name": "s1.example.test"}], [{"hostname": "ikv.example.test", "enabled": True}]]
    assert profile(world, "sstp", tokens)["server_name"] == "s1.example.test"
    assert world.services(tokens)["revision"] != before                               # (a save always bumps the configuration revision, as before)


def test_subdomains_are_delivered_with_fixed_ports_their_own_identity_and_only_when_enabled(world):
    assert save(world, lists(sstp=("S1.Example.Test", "s2.example.test", "s3.example.test"), ikev2=("ikv.example.test", "ikv2.example.test"), off=("s2.example.test",))).status_code == 200
    stored = {s["id"]: s for s in config(world)["services"]}
    assert [s["hostname"] for s in stored["sstp"]["servers"]] == ["s1.example.test", "s2.example.test", "s3.example.test"]          # lower-cased, order kept, disabled kept
    sstp, ikev2 = profile(world, "sstp"), profile(world, "ikev2-main")
    assert [e["hostname"] for e in sstp["endpoints"]] == ["s1.example.test", "s3.example.test"]                                      # the disabled one is not delivered
    assert all(set(e) == {"hostname"} for e in sstp["endpoints"] + ikev2["endpoints"])                                               # identity = the subdomain itself: nothing to override
    assert (sstp["hostname"], sstp["port"], sstp["server_name"]) == ("s1.example.test", 443, "s1.example.test")
    assert (ikev2["hostname"], ikev2["port"], ikev2["remote_id"]) == ("ikv.example.test", 500, "ikv.example.test")
    assert [e["hostname"] for e in ikev2["endpoints"]] == ["ikv.example.test", "ikv2.example.test"]
    assert sstp["ca_certificate"] == PEM and ikev2["ca_certificate"] == PEM                                                          # the service's approved CA, untouched
    assert profile(world, "ovpn-main")["endpoints"][0]["hostname"] == "vpn.example.test"                                             # OpenVPN is not part of this list


def test_the_first_enabled_server_describes_the_list_for_apps_that_predate_it(world):
    assert save(world, lists(sstp=("s1.example.test", "s2.example.test"), off=("s1.example.test",))).status_code == 200
    sstp = profile(world, "sstp")
    assert (sstp["hostname"], sstp["server_name"]) == ("s2.example.test", "s2.example.test") and [e["hostname"] for e in sstp["endpoints"]] == ["s2.example.test"]


def test_removing_or_turning_off_every_server_withdraws_the_service_from_customers(world):
    tokens = world.tokens()
    assert save(world, lists(sstp=("s1.example.test",), off=("s1.example.test",))).status_code == 200
    assert not any(s["protocol"] == "sstp" for s in world.services(tokens)["services"])
    assert world.intent(tokens, "sstp").get("state") != "ALLOWED"
    assert any(s["protocol"] == "ikev2" for s in world.services(tokens)["services"])                                                 # the other protocol is unaffected
    assert save(world, lists(sstp=())).status_code == 200 and config(world)["services"][0]["servers"] == []
    assert not any(s["protocol"] == "sstp" for s in world.services(tokens)["services"])
    assert save(world, lists(sstp=("s9.example.test",))).status_code == 200
    assert profile(world, "sstp", tokens)["endpoints"] == [{"hostname": "s9.example.test"}]                                         # a new subdomain is eligible at once


def test_a_published_change_reaches_every_customer_through_the_revision(world):
    tokens = world.tokens()
    before = world.services(tokens)["revision"]
    assert save(world, lists(sstp=("s1.example.test", "s2.example.test"))).status_code == 200
    after = world.services(tokens)["revision"]
    assert after != before
    stale = world.profile(tokens, "sstp", world.intent(tokens, "sstp", after)["intent_id"], before)
    assert stale.status_code == 409 and stale.json()["error"]["code"] == "PROFILE_REFRESH_REQUIRED"                                  # an app on the old list must refresh first


@pytest.mark.parametrize("entry", [
    {"servers": [{"hostname": "203.0.113.5"}]},                                    # an address without an approved identity proves nothing
    {"servers": [{"hostname": "bad host!"}]}, {"servers": [{"hostname": ""}]}, {"servers": [{"hostname": None}]}, {"servers": [{"hostname": "-x.example"}]},
    {"servers": [{"hostname": "a.example"}, {"hostname": "A.EXAMPLE"}]},          # the same name twice
    {"servers": [{"hostname": f"h{i}.example"} for i in range(21)]},               # more than 20
    {"servers": "s1.example"}, {"servers": [{"hostname": "s1.example", "server_name": "bad name!"}]},
    {"servers": [{"hostname": "s1.example", "server_name": "x" * 254}]},
    {"servers": [{"hostname": "s1.example"}], "port": 70000}, {"servers": [{"hostname": "s1.example"}], "port": "443"},
    {"servers": [{"hostname": "s1.example"}], "auth": "pap"}, {"servers": [{"hostname": "s1.example"}], "ca_certificate": "not a certificate"},
    {"servers": [{"hostname": "s1.example"}], "ca_certificate": "-----BEGIN PRIVATE KEY-----\nx\n-----END PRIVATE KEY-----"},
])
def test_invalid_lists_are_refused_and_change_nothing(world, entry):
    before = config(world)
    bad = {**lists()[0], **entry}
    response = save(world, [bad, *lists()[1:]])
    assert response.status_code == 400 and response.json()["detail"] == "client_service_invalid"
    assert config(world)["config_revision"] == before["config_revision"]


def test_an_address_with_an_approved_identity_is_accepted_and_a_legacy_port_is_ignored(world):
    entry = {**lists()[0], "servers": [{"hostname": "203.0.113.9", "server_name": "S9.Example.Test"}], "port": 8443}
    assert save(world, [entry, *lists()[1:]]).status_code == 200
    sstp = profile(world, "sstp")
    assert (sstp["hostname"], sstp["port"], sstp["server_name"]) == ("203.0.113.9", 443, "s9.example.test")                          # port fixed, identity kept lower-case
    old = save(world, [{**LEGACY_SSTP, "port": 8443}, L2TP, LEGACY_IKEV2, OPENVPN])                                                   # an old-shape script still works
    assert old.status_code == 200 and profile(world, "sstp")["port"] == 443


def test_an_old_shape_entry_must_still_carry_its_identity(world):
    for broken in ({k: v for k, v in LEGACY_SSTP.items() if k != "server_name"}, {k: v for k, v in LEGACY_IKEV2.items() if k != "remote_id"}):
        assert save(world, [broken, L2TP, OPENVPN]).status_code == 400


def test_other_services_and_secrets_are_untouched_by_a_list_change(world):
    before = config(world)
    assert save(world, lists(sstp=("s1.example.test", "s2.example.test"))).status_code == 200
    after = config(world)
    keep = lambda c, i: next(s for s in c["services"] if s["id"] == i)
    assert keep(after, "l2tp-main") == keep(before, "l2tp-main") and keep(after, "ovpn-main") == keep(before, "ovpn-main")
    assert after["l2tp_psk_set"] and after["openvpn_template_set"] and after["restricted"] == before["restricted"] and after["enabled"] == before["enabled"]
    assert PSK not in json.dumps(after)


def test_normalization_is_pure_and_idempotent():
    once = normalize_item(LEGACY_SSTP)
    assert normalize_item(once) is once and once["servers"] == [{"hostname": "203.0.113.246", "enabled": True, "server_name": "s1.example.test"}]
    assert enabled_servers({**once, "servers": [{"hostname": "a.example", "enabled": False}]}) == []
    assert normalize_item(OPENVPN) is OPENVPN
    listed = normalize_item(L2TP)                                             # L2TP became a list too: its one host, shown as a list of one (hostname and port stay for older apps)
    assert listed["servers"] == [{"hostname": "vpn.example.test", "enabled": True}] and listed["hostname"] == "vpn.example.test" and normalize_item(listed) is listed


def test_each_l2tp_subdomain_has_its_own_ipsec_key_delivered_only_with_its_server(world):
    two = {**L2TP, "servers": [{"hostname": "l1.example.test", "enabled": True}, {"hostname": "l2.example.test", "enabled": True}]}
    two.pop("hostname", None)
    assert save(world, [lists()[0], two, lists()[2], OPENVPN]).status_code == 200
    put = lambda host, psk: world.http.put("/api/client-app/l2tp-psk", headers=world.admin, json={"hostname": host, "psk": psk})
    assert put("l1.example.test", "Secret-One-1").status_code == 200
    assert put("l2.example.test", "Secret-Two-2").status_code == 200
    assert put("l2.example.test", "Secret-Two-Edited").status_code == 200                            # edited: replaces only that subdomain's key
    assert put("nowhere.example.test", "Secret-x1").status_code == 400                               # only a published subdomain
    assert put("l1.example.test", 'bad"key').status_code == 400
    body = config(world)
    assert body["l2tp_psk_hosts"] == ["l1.example.test", "l2.example.test"] and "Secret" not in json.dumps(body)       # the config never carries a key
    got = profile(world, L2TP["id"])
    assert {s["hostname"]: s["psk"] for s in got["servers"]} == {"l1.example.test": "Secret-One-1", "l2.example.test": "Secret-Two-Edited"}
    assert got["psk"] == {s["hostname"]: s["psk"] for s in got["servers"]}[got["hostname"]]          # the old single-server fields name a server and ITS key
    shown = world.http.post("/api/client-app/l2tp-psk/reveal", headers=world.admin, json={"hostname": "l1.example.test"}).json()
    assert shown["psk"] == "Secret-One-1"
    with world.app.state.sessions() as db:
        from ng.models import AuditEvent
        from sqlalchemy import select
        assert "Secret" not in json.dumps([e.detail for e in db.scalars(select(AuditEvent)).all()], default=str)     # never audited


def test_a_customer_without_l2tp_gets_no_key(world):
    put = world.http.put("/api/client-app/l2tp-psk", headers=world.admin, json={"hostname": L2TP["hostname"], "psk": "Secret-Only-1"})
    assert put.status_code == 200
    listing = world.services(world.tokens())
    assert "Secret-Only-1" not in json.dumps(listing)                                               # the listing never carries a key, only the profile of an allowed service
