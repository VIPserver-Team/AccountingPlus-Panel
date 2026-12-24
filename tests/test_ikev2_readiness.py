"""IKEv2 for the designated host: stored only when complete, delivered only when enabled, and shaped exactly as the Android app reads it.

Nothing here talks to a router. The certificate is a synthetic placeholder: the real CA and server identity are the Owner's to supply.
"""
import pytest

from tests.test_client_api import PEM, SERVICES, World, assert_contract

HOST = "ikv.vipserver.net"
IKEV2 = {"id": "ikev2-main", "protocol": "ikev2", "label": "IKEv2", "hostname": HOST, "port": 500,
         "auth": "eap-mschapv2", "remote_id": HOST, "ca_certificate": PEM}
SSTP = SERVICES[0]


def make(tmp_path, services):
    w = World(tmp_path, services=False)
    assert w.configure(services=services).status_code == 200
    w.customer("alice")
    return w


def test_a_disabled_ikev2_service_is_not_listed_and_cannot_be_connected(tmp_path):
    w = make(tmp_path, [SSTP, {**IKEV2, "enabled": False}])
    tokens = w.tokens()
    assert [item["protocol"] for item in w.services(tokens)["services"]] == ["sstp"]         # SSTP keeps working, IKEv2 is simply absent
    refused = w.intent(tokens, "ikev2-main")
    assert refused["state"] != "ALLOWED" and "intent_id" not in refused


def test_the_enabled_service_delivers_exactly_what_the_app_reads(tmp_path):
    w = make(tmp_path, [SSTP, IKEV2])
    tokens = w.tokens()
    listing = w.services(tokens)
    assert {item["protocol"]: item["state"] for item in listing["services"]} == {"sstp": "READY", "ikev2": "READY"}
    intent = w.intent(tokens, "ikev2-main", listing["revision"])
    assert intent["state"] == "ALLOWED"
    response = w.profile(tokens, "ikev2-main", intent["intent_id"], listing["revision"])
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    body = response.json()
    assert_contract("Profile", body)
    profile = body["profile"]
    # the keys Mapper.kt reads for IKEv2: hostname, an integer port, auth, remote_id, ca_certificate, and the customer's own login
    assert (profile["hostname"], profile["port"], profile["auth"], profile["remote_id"], profile["ca_certificate"]) == (
        HOST, 500, "eap-mschapv2", HOST, PEM)
    assert isinstance(profile["port"], int) and profile["username"] == "alice" and profile["password"] == "Pa55-word"


@pytest.mark.parametrize("change", [
    {"remote_id": ""},                                   # the identity the server must prove is required
    {"remote_id": None},
    {"ca_certificate": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"},
    {"port": 0},                                         # the app maps 500 to its default; 0 is not storable
    {"hostname": "ikv vipserver net"},
    {"auth": "pap"},
])
def test_an_incomplete_or_unsafe_ikev2_service_cannot_be_stored(tmp_path, change):
    w = make(tmp_path, [SSTP, IKEV2])
    revision = w.http.get("/api/client-app/config", headers=w.admin).json()["config_revision"]
    attempt = w.configure(services=[SSTP, {**IKEV2, **change}])
    assert attempt.status_code == 400 and attempt.json()["detail"] == "client_service_invalid"
    assert w.http.get("/api/client-app/config", headers=w.admin).json()["config_revision"] == revision     # nothing half-stored


def test_an_ikev2_service_without_its_own_certificate_authority_is_stored_and_the_app_uses_its_built_in_anchors(tmp_path):
    """Owner 2026-12-14: a subdomain is added without a certificate step; a blank CA is delivered as "" and the app trusts its built-in anchors (Mapper.kt / ProfileDelivery)."""
    w = make(tmp_path, [SSTP, IKEV2])
    plain = {k: v for k, v in IKEV2.items() if k != "ca_certificate"}
    assert w.configure(services=[SSTP, plain]).status_code == 200
    stored = next(s for s in w.http.get("/api/client-app/config", headers=w.admin).json()["services"] if s["protocol"] == "ikev2")
    assert "ca_certificate" not in stored
