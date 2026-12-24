from concurrent.futures import ThreadPoolExecutor, TimeoutError
from datetime import datetime, timezone
import os
from threading import Event

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from ng.api.app import RADIUS_REST_ACCOUNTING_PATH, create_app
from ng.models import Customer, PacketReceipt, RadiusSession
from ng.radius.bridge import build_accounting_body, build_rest_accounting_body


TOKEN = {"X-NG-Radius-Token": "fixture-radius-token"}
NAS = "203.0.113.10"


def attributes(**values):
    return {name.replace("_", "-"): {"value": [value]} for name, value in values.items()}


def test_rest_mapping_matches_embedded_and_preserves_counter_presence():
    epoch = int(datetime.now(timezone.utc).timestamp()) - 120
    packet = attributes(
        Acct_Status_Type="Interim-Update", User_Name="alice", Acct_Session_Id="session42",
        Tmp_String_6=NAS, Tmp_String_7="0x0123", Tmp_String_8=str(epoch),
        Acct_Input_Octets=1000, Acct_Input_Gigawords=0, Acct_Output_Octets=12,
        Class="0x73657373696f6e3432", NAS_Port_Type="Virtual", Service_Type="Framed-User",
        NAS_Port_Id="port-9", Framed_IP_Address="192.0.2.9", Calling_Station_Id="caller",
        Called_Station_Id="server", Connect_Info="link A",
    )
    packet["Class"]["value"].insert(0, "0x6f6c64")
    packet["Unrelated"] = {"value": [True]}
    env = {name.replace("-", "_").upper(): str(entry["value"][-1])
           for name, entry in packet.items() if name != "Unrelated"}
    env["PACKET_SRC_IP_ADDRESS"] = NAS
    mapped = build_rest_accounting_body(packet)
    assert mapped == build_accounting_body(env, "0x0123", event_epoch=str(epoch))
    assert mapped["class_id"] == "session42"
    assert mapped["input_gigawords_present"] and not mapped["output_gigawords_present"]
    assert mapped["event_timestamp_source"] == "nas"
    assert build_rest_accounting_body(attributes(Acct_Delay_Time=90))["event_timestamp_source"] == "delay"
    assert not build_rest_accounting_body({})["counters_present"]


def test_rest_route_is_opt_in_and_refuses_untrusted_or_invalid_requests(tmp_path):
    disabled = TestClient(create_app("sqlite://", TOKEN["X-NG-Radius-Token"], backup_dir=tmp_path / "disabled"))
    assert disabled.post(RADIUS_REST_ACCOUNTING_PATH, headers=TOKEN, json={}).status_code == 404
    client = TestClient(create_app("sqlite://", TOKEN["X-NG-Radius-Token"],
                                   backup_dir=tmp_path / "enabled", radius_rest_accounting=True))
    assert client.post(RADIUS_REST_ACCOUNTING_PATH, json={}).status_code == 401
    assert client.post(RADIUS_REST_ACCOUNTING_PATH, headers=TOKEN, json={"Class": {"value": []}}).status_code == 422
    invalid_time = attributes(Event_Timestamp="invalid", Tmp_String_8="4294967295")
    assert client.post(RADIUS_REST_ACCOUNTING_PATH, headers=TOKEN, json=invalid_time).status_code == 422
    too_large = {"ignored": "x" * (64 * 1024)}
    assert client.post(RADIUS_REST_ACCOUNTING_PATH, headers=TOKEN, json=too_large).status_code == 413
    unknown_nas = attributes(Acct_Status_Type="Start", NAS_IP_Address=NAS, Acct_Session_Id="unknown")
    assert client.post(RADIUS_REST_ACCOUNTING_PATH, headers=TOKEN, json=unknown_nas).status_code == 409
    legacy = client.post("/internal/radius/accounting", headers=TOKEN, json=build_rest_accounting_body(unknown_nas))
    assert legacy.status_code == 200 and legacy.json()["ok"] is False


def radius_fixture(tmp_path, database_url):
    app = create_app(database_url, TOKEN["X-NG-Radius-Token"], backup_dir=tmp_path / "backups",
                     radius_rest_accounting=True)
    directory = app.state.directory
    owner = directory.create_admin("rest-owner", "fixture-owner-password", "owner")
    reseller = directory.create_reseller(owner, "rest-isp", None, 2, ["sstp"])
    group = directory.create_group(owner, reseller.id, "rest-group", 1, ["sstp"], traffic_quota_bytes=3000)
    customer = directory.create_customer(owner, reseller.id, group.id, "alice", "fixture-alice-password")
    directory.register_nas(owner, "rest-nas", NAS, NAS, "fixture-nas-secret")
    return app, customer.id


def authorize(client, session="session42"):
    return client.post("/internal/radius/authorize", headers=TOKEN, json={
        "username": "alice", "auth_type": "pap", "nas_ip": NAS, "password": "fixture-alice-password",
        "protocol": "sstp", "acct_session_id": session,
    }).json()


def send(client, event, class_id, seconds, sequence, octets=0):
    return client.post(RADIUS_REST_ACCOUNTING_PATH, headers=TOKEN, json=attributes(
        Acct_Status_Type=event, User_Name="alice", Acct_Session_Id="session42", Class=class_id,
        Tmp_String_6=NAS, Tmp_String_7=f"packet-{sequence}", Tmp_String_8=str(seconds),
        Packet_Id=sequence, Acct_Input_Octets=octets,
    ))


def test_rest_lifecycle_replays_and_keeps_quota_and_session_limit(tmp_path):
    app, customer_id = radius_fixture(tmp_path, "sqlite://")
    client = TestClient(app)
    accepted = authorize(client)
    assert accepted["decision"] == "accept"
    class_id = accepted["class"]
    start = int(datetime.now(timezone.utc).timestamp()) - 120
    started = send(client, "Start", class_id, start, 1)
    assert (started.status_code, started.content) == (204, b"")
    assert authorize(client, "different")["decision"] == "reject"
    for seconds, seq, octets in [(40, 2, 2000), (40, 3, 2000), (30, 4, 1500), (60, 5, 3500)]:
        assert send(client, "Interim-Update", class_id, start + seconds, seq, octets).status_code == 204
    assert send(client, "Stop", class_id, start + 75, 6, 3500).status_code == 204
    assert authorize(client, "after-stop")["decision"] == "reject"
    with app.state.sessions() as db:
        customer = db.get(Customer, customer_id)
        session = db.get(RadiusSession, class_id)
        assert customer.bytes_in == session.billed_in == 3500
        assert session.state == "closed"
        assert db.scalar(select(func.count()).select_from(PacketReceipt)) == 5


def test_rest_waits_for_durable_commit_and_retries_after_rollback(tmp_path, monkeypatch):
    url = os.environ.get("NG_DATABASE_URL")
    if not url:
        pytest.skip("NG_DATABASE_URL is not set")
    app, customer_id = radius_fixture(tmp_path, url)
    client = TestClient(app, raise_server_exceptions=False)
    class_id = authorize(client)["class"]
    start = int(datetime.now(timezone.utc).timestamp()) - 120
    assert send(client, "Start", class_id, start, 1).status_code == 204
    enter, release = Event(), Event()
    durable_commit = app.state.engine.dialect.do_commit

    def fail_commit(connection):
        enter.set()
        assert release.wait(10)
        raise RuntimeError("fixture_commit_failure")

    monkeypatch.setattr(app.state.engine.dialect, "do_commit", fail_commit)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(send, client, "Interim-Update", class_id, start + 20, 2, 2000)
        try:
            assert enter.wait(5)
            with pytest.raises(TimeoutError):
                pending.result(timeout=0.1)
            with app.state.sessions() as db:
                assert db.get(Customer, customer_id).bytes_in == 0
        finally:
            release.set()
        assert pending.result(timeout=5).status_code == 500

    monkeypatch.setattr(app.state.engine.dialect, "do_commit", durable_commit)
    with ThreadPoolExecutor(max_workers=2) as pool:
        receipts = [pool.submit(send, client, "Interim-Update", class_id, start + 20, seq, 2000) for seq in (3, 4)]
        assert [response.result(timeout=5).status_code for response in receipts] == [204, 204]
    with app.state.sessions() as db:
        assert db.get(Customer, customer_id).bytes_in == 2000
        assert db.scalar(select(func.count()).select_from(PacketReceipt)) == 2
    assert send(client, "Stop", class_id, start + 40, 5, 2000).status_code == 204
