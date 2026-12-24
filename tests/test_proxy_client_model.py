"""The panel's real client model, as it matters for Multi-Login and shared usage: ONE client per customer (its email) is attached to the VLESS, VMess, Trojan and Shadowsocks inbounds, so the four
protocols share ONE online flag, ONE `lastOnline` and ONE traffic counter. Proxy therefore uses ONE place of the allowance however many protocols or devices go through the client, its traffic is
merged into the shared usage ONCE, and the controller switches the whole client on or off. SIMULATED: a fake panel client answers; nothing here reads a real panel."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from ng.domain import concurrency
from ng.models import ConcurrencyScope, ConcurrencySettings, Customer, Nas, RadiusSession, RasAssignment, RasEndpoint
from ng.timeutil import utcnow
from tests.test_peer_control import Shop

@pytest.fixture(autouse=True)
def _one_type_rule_off(monkeypatch):
    """These tests pin the Multi-Login controller alone; the one-connection-type rule (ng.domain.exclusive, tests/test_lifecycle.py) is switched off here."""
    import ng.domain.exclusive
    monkeypatch.setattr(ng.domain.exclusive, "enabled", lambda db: False)


MB = 1024 ** 2


class FakePanelClient:
    """What the panel says about the one client of a customer; records every write the controller makes."""

    def __init__(self):
        self.state = {"alice": {"enabled": True, "expiry_ms": 0, "limit_bytes": 0, "up": 0, "down": 0, "last_online": None}}
        self.writes = []

    def observe(self, email):
        return dict(self.state[email])

    def ensure_client(self, email, inbound_id, enabled, expiry_ms, limit_bytes, marker):
        self.writes.append((email, bool(enabled)))
        self.state[email].update(enabled=bool(enabled), expiry_ms=expiry_ms)
        return "updated"

    def set_online(self, email, seconds_ago=5):
        self.state[email]["last_online"] = int((utcnow() - timedelta(seconds=seconds_ago)).timestamp() * 1000)


@pytest.fixture()
def world(monkeypatch):
    shop = Shop(cap=2)
    fake = FakePanelClient()
    ras = shop.app.state.ras
    with shop.app.state.sessions() as db:
        db.get(RasEndpoint, "ep").credential_ref = "ref"
        for number, protocol in enumerate(("vless", "vmess", "trojan", "shadowsocks"), start=1):
            db.add(RasAssignment(id=f"c{number}", endpoint_id="ep", customer_id=shop.cid, protocol=protocol, enabled=1, sync_state="ready", provisioning_state="ready",
                                 inbound_ref=str(number), remote_email="alice", online_state="unknown"))
        db.commit()
    monkeypatch.setattr(ras, "_client", lambda endpoint: fake)
    shop.fake = fake
    return shop


def tick(world):
    owner = world.app.state.directory.get_admin_by_username("owner") if hasattr(world.app.state.directory, "get_admin_by_username") else None
    return world.http.post(f"/api/ras/endpoint/ep/tick", headers=world.admin, params={"customer_id": world.cid}).json()


def used_places(world):
    with world.app.state.sessions() as db:
        return concurrency.occupancy(db, world.cid, utcnow(), concurrency.load(db), channel="status")


def usage(world):
    with world.app.state.sessions() as db:
        customer = db.get(Customer, world.cid)
        return int(customer.bytes_in) + int(customer.bytes_out)


def test_four_protocols_of_one_client_are_one_place(world):
    world.policy(peer_control="off")
    world.fake.set_online("alice")
    assert tick(world)["online"] == ["alice"]
    places = used_places(world)
    assert [item.kind for item in places] == ["proxy"] and places[0].protocol == "proxy"          # not four


def test_the_clients_traffic_is_merged_once_not_once_per_protocol(world):
    world.fake.state["alice"].update(up=100 * MB, down=50 * MB)
    out = tick(world)
    assert out["merged_in_bytes"] == 100 * MB and out["merged_out_bytes"] == 50 * MB and usage(world) == 150 * MB     # four assignments, ONE counter: counted once
    assert tick(world)["merged_in_bytes"] == 0 and usage(world) == 150 * MB                                           # the same reading again adds nothing
    world.fake.state["alice"].update(up=130 * MB, down=70 * MB)
    tick(world)
    assert usage(world) == 200 * MB
    world.fake.state["alice"].update(up=10 * MB, down=0)                                                              # the client was reset on the panel
    tick(world)
    assert usage(world) == 210 * MB


def test_the_controller_switches_the_whole_client_off_while_the_allowance_is_full_and_back_on(world):
    world.policy()                                                       # enforce, peer_control on, scoped to the customer
    world.radius("r1"); world.radius("r2")                               # two Classic sessions: 2 of 2
    out = tick(world)
    assert out["ok"] and out["changed"] == [{"client": "proxy", "enabled": False}] and world.fake.writes == [("alice", False)]        # ONE write for the whole client
    assert tick(world)["changed"] == [] and world.fake.writes == [("alice", False)]                                                    # nothing more to do
    world.end("r2")                                                      # a place is free again
    assert tick(world)["changed"] == [{"client": "proxy", "enabled": True}] and world.fake.writes[-1] == ("alice", True)


def test_a_client_that_is_online_stays_on_and_uses_one_place(world):
    world.policy()
    world.radius("r1")                                                   # 1 Classic + the online client = 2 of 2
    world.fake.set_online("alice")
    out = tick(world)
    assert out["changed"] == [] and world.fake.writes == [] and out["online"] == ["alice"]            # a live connection is never switched off to make room


def test_the_shared_quota_switches_the_client_off(world):
    world.policy(peer_control="off")
    with world.app.state.sessions() as db:
        customer = db.get(Customer, world.cid)
        customer.quota_mode, customer.traffic_quota_bytes = "limited", 1024 ** 3                  # a 1 GB quota
        db.commit()
    world.fake.state["alice"].update(up=2 * 1024 ** 3, down=0)           # the client alone used more than the 1 GB quota
    out = tick(world)
    assert out["changed"] == [{"client": "proxy", "enabled": False}]
    assert world.fake.state["alice"]["enabled"] is False


def test_nothing_changes_when_the_policy_is_off(world):
    world.policy(mode="off", peer_control="off")
    world.radius("r1"); world.radius("r2")
    assert tick(world)["changed"] == [] and world.fake.writes == []


def test_the_controller_job_serves_only_the_customers_and_nas_in_scope(world, monkeypatch):
    ops = world.app.state.ops
    with world.app.state.sessions() as db:
        db.add(Nas(id="n", name="lab", radius_source_address="192.0.2.1", management_address="192.0.2.1", secret_ref="fixture"))
        db.commit()
    monkeypatch.setattr(world.fake, "client_record", lambda email: {
        "client": {"comment": "AccountingPlus:" + world.cid}, "inboundIds": [1, 2, 3, 4]}, raising=False)
    scope = {"nas_ids": ["n"], "panel_ids": ["ep"], "customer_ids": [world.cid]}
    configured = world.http.post("/api/ops/jobs/concurrency_control", headers=world.admin, json={"scope": scope, "enabled": True})
    assert configured.status_code == 200
    world.policy(mode="enforce", peer_control="off")
    assert ops.run_job("concurrency_control")["detail"]["detail"] == "selected_peer_control_required"
    world.policy()
    world.radius("r1"); world.radius("r2")
    result = ops.run_job("concurrency_control")
    assert result["status"] == "ok" and result["detail"]["changed"] == 1 and world.fake.writes == [("alice", False)]
    with world.app.state.sessions() as db:
        db.query(ConcurrencyScope).delete()
        db.commit()
    assert ops.run_job("concurrency_control")["detail"]["error"] == "execution_scope_outside_concurrency_selection"
    assert world.fake.writes == [("alice", False)]


def _panel_that_wants_the_envelope():
    """A transport for the newer panel API that binds {client, inboundIds} on update and refuses the bare client with its own message."""
    from ng.ras.sanaei import SanaeiClient
    state = {"client": {"email": "alice", "comment": "AccountingPlus:c1", "enable": True, "expiryTime": 0, "totalGB": 0}, "inboundIds": [1, 2, 3, 4]}
    calls = []

    def transport(method, path, json_body=None, headers=None, **kw):
        calls.append((method, path))
        if path == "/panel/api/inbounds/list":
            return 200, {"success": True, "obj": [{"id": 1, "remark": "ap-vless"}]}, ""
        if path == "/panel/api/clients/get/alice":
            return 200, {"success": True, "obj": {"client": dict(state["client"]), "inboundIds": list(state["inboundIds"])}}, ""
        if path == "/panel/api/clients/update/alice":
            if not (isinstance(json_body, dict) and "client" in json_body):
                return 200, {"success": False, "msg": "client is required"}, ""
            state["client"] = dict(json_body["client"])
            return 200, {"success": True}, ""
        return 404, {}, ""
    client = SanaeiClient(transport)
    client._csrf = "t"
    return client, state, calls


def test_a_panel_that_only_accepts_the_client_envelope_still_switches_the_client_off():
    client, state, calls = _panel_that_wants_the_envelope()
    assert client.ensure_client("alice", 1, False, 0, None, "AccountingPlus:c1") == "updated"
    assert state["client"]["enable"] is False                                               # proven by the read-back inside ensure_client
    assert [path for _m, path in calls].count("/panel/api/clients/update/alice") == 2     # the bare body first, then the envelope


def test_a_refused_update_reports_what_the_panel_said():
    from ng.ras.sanaei import PanelError, SanaeiClient
    state = {"client": {"email": "alice", "comment": "AccountingPlus:c1", "enable": True, "expiryTime": 0}, "inboundIds": [1]}

    def transport(method, path, json_body=None, headers=None, **kw):
        if path == "/panel/api/inbounds/list":
            return 200, {"success": True, "obj": [{"id": 1}]}, ""
        if path == "/panel/api/clients/get/alice":
            return 200, {"success": True, "obj": {"client": dict(state["client"]), "inboundIds": [1]}}, ""
        return 200, {"success": False, "msg": "depleted clients cannot be edited"}, ""
    client = SanaeiClient(transport)
    client._csrf = "t"
    with pytest.raises(PanelError) as caught:
        client.ensure_client("alice", 1, False, 0, None, "AccountingPlus:c1")
    assert str(caught.value) == "panel_rejected" and "depleted clients cannot be edited" in caught.value.message


def _row_shaped_panel(rekey=False):
    """The 3.x panel as it really behaves: GET answers with its database row (numeric id, the uuid under `uuid`, numbers and lists as strings), update binds the xray client model and refuses the row."""
    from ng.ras.sanaei import SanaeiClient
    row = {"id": 43, "uuid": "11111111-2222-3333-4444-555555555555", "email": "alice", "comment": "AccountingPlus:c1", "password": "pw", "auth": "", "subId": "sid", "tgId": "",
           "allowedIPs": "", "reverse": "", "limitIp": "0", "totalGB": 0, "expiryTime": 0, "enable": True}
    state = {"row": row, "updates": []}

    def transport(method, path, json_body=None, headers=None, **kw):
        if path == "/panel/api/inbounds/list":
            return 200, {"success": True, "obj": [{"id": 1}]}, ""
        if path == "/panel/api/clients/get/alice":
            return 200, {"success": True, "obj": {"client": dict(state["row"]), "inboundIds": [1]}}, ""
        if path == "/panel/api/clients/update/alice":
            body = json_body
            if not isinstance(body.get("id"), str):
                return 200, {"success": False, "msg": "json: cannot unmarshal number into Go struct field .id of type string"}, ""
            if not isinstance(body.get("tgId"), int) or not isinstance(body.get("allowedIPs"), list) or not isinstance(body.get("limitIp"), int):
                return 200, {"success": False, "msg": "json: cannot unmarshal string into Go struct field"}, ""
            state["updates"].append(dict(body))
            state["row"].update(enable=body["enable"], expiryTime=body["expiryTime"])
            if rekey:
                state["row"]["uuid"] = "changed"
            return 200, {"success": True}, ""
        return 404, {}, ""
    client = SanaeiClient(transport)
    client._csrf = "t"
    return client, state


def test_the_panels_database_row_is_converted_into_the_update_model_and_the_client_keeps_its_identity():
    client, state = _row_shaped_panel()
    assert client.ensure_client("alice", 1, False, 0, None, "AccountingPlus:c1") == "updated"
    sent = state["updates"][0]
    assert sent["id"] == "11111111-2222-3333-4444-555555555555" and sent["tgId"] == 0 and sent["allowedIPs"] == [] and sent["limitIp"] == 0 and sent["reverse"] is None
    assert sent["comment"] == "AccountingPlus:c1" and sent["password"] == "pw" and sent["subId"] == "sid" and sent["enable"] is False        # nothing was dropped or reset
    assert state["row"]["uuid"] == "11111111-2222-3333-4444-555555555555" and state["row"]["id"] == 43


def test_an_update_that_would_change_the_clients_identity_is_reported_not_accepted_silently():
    from ng.ras.sanaei import PanelError
    client, _state = _row_shaped_panel(rekey=True)
    with pytest.raises(PanelError) as caught:
        client.ensure_client("alice", 1, False, 0, None, "AccountingPlus:c1")
    assert str(caught.value) == "client_identity_changed"


def test_the_shape_report_never_contains_a_secret():
    client, _state = _row_shaped_panel()
    shape = client.client_shape("alice")
    text = str(shape)
    assert shape["found"] and shape["types"]["id"] == "int" and shape["types"]["tgId"] == "str" and shape["values"]["comment"] == "AccountingPlus:c1"
    assert "11111111" not in text and "pw" not in shape["values"].values() and "sid" not in shape["values"].values()


def test_a_panel_that_only_normalises_an_identity_field_has_not_rekeyed_the_client():
    from ng.ras.sanaei import identity_changes
    assert identity_changes({"uuid": "ABCDEF12-0000", "password": None, "comment": "AccountingPlus:c1"}, {"uuid": "abcdef12-0000", "password": "", "comment": "AccountingPlus:c1"}) == []
    assert identity_changes({"uuid": "u1", "password": "pw", "subId": "s1", "comment": "m"}, {"uuid": "u2", "password": "pw", "subId": "s2", "comment": ""}) == ["uuid", "subId", "comment"]


def test_the_identity_error_names_the_fields_that_changed_and_never_a_value():
    from ng.ras.sanaei import PanelError
    client, _state = _row_shaped_panel(rekey=True)
    with pytest.raises(PanelError) as caught:
        client.ensure_client("alice", 1, False, 0, None, "AccountingPlus:c1")
    assert str(caught.value) == "client_identity_changed" and caught.value.message == "fields: uuid" and "11111111" not in caught.value.message and "changed" not in caught.value.message.replace("fields: uuid", "")
