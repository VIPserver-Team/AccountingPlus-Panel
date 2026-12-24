"""The customer search filters by service: one protocol, or several separated by commas (any of them), the way the six-service screens use it."""
from fastapi.testclient import TestClient

from ng.api.app import create_app

ALL = ["sstp", "l2tp", "openvpn", "ikev2", "wireguard", "vless", "vmess", "trojan", "shadowsocks"]


def world():
    app = create_app("sqlite://", "radius-token")
    http = TestClient(app)
    app.state.directory.create_admin("owner", "owner-password", "owner")
    token = http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
    auth = {"Authorization": "Bearer " + token}
    isp = http.post("/api/resellers", headers=auth, json={"name": "isp", "parent_id": None, "max_session_cap": 5, "max_customers": None, "allowed_protocols": ALL}).json()["id"]
    for name, protocols in (("classic", ["openvpn", "l2tp"]), ("proxy", ["vless"]), ("wg", ["wireguard"])):
        group = http.post("/api/groups", headers=auth, json={"reseller_id": isp, "name": name, "session_cap": 1, "protocols": protocols}).json()["id"]
        made = http.post("/api/customers", headers=auth, json={"reseller_id": isp, "group_id": group, "username": "u-" + name, "password": "pw-" + name})
        assert made.status_code == 200, made.text
    return http, auth


def names(http, auth, protocol):
    rows = http.get("/api/customers", headers=auth, params={"protocol": protocol}).json()["items"]
    return sorted(row["username"] for row in rows)


def test_one_protocol_still_filters_exactly():
    http, auth = world()
    assert names(http, auth, "vless") == ["u-proxy"]


def test_several_protocols_match_any_of_them_so_classic_vpn_is_found_through_any_member():
    http, auth = world()
    assert names(http, auth, "sstp,l2tp,openvpn,ikev2") == ["u-classic"]
    assert names(http, auth, "vless,wireguard") == ["u-proxy", "u-wg"]


def test_a_value_that_is_not_a_protocol_name_matches_nothing():
    http, auth = world()
    assert names(http, auth, "%") == []
    assert names(http, auth, "v_ess") == []
    assert names(http, auth, "vmess") == []
