from ng.radius.bridge import build_accounting_body, build_authorize_body, render_accounting, render_authorize
from ng.radius.freeradius_config import harden_clients


def test_quoted_exec_values_are_unwrapped():
    body = build_authorize_body({
        "USER_NAME": '"ng-pap"', "USER_PASSWORD": '"secret-value"', "NAS_IP_ADDRESS": '"127.0.0.1"',
    })
    assert body["username"] == "ng-pap"
    assert body["password"] == "secret-value"
    assert body["nas_ip"] == "127.0.0.1"


def test_pap_body_uses_the_decrypted_password():
    body = build_authorize_body({
        "USER_NAME": "ng-pap", "USER_PASSWORD": "secret-value", "NAS_IP_ADDRESS": "127.0.0.1",
        "CALLING_STATION_ID": "198.51.100.10",
    }, "abc")
    assert body["auth_type"] == "pap"
    assert body["password"] == "secret-value"
    assert body["nas_ip"] == "127.0.0.1"
    assert body["authenticator_hex"] == "abc"
    assert "mschap" not in body


def test_mschapv2_body_splits_the_response():
    response = bytes([1, 0]) + bytes(range(16)) + bytes(8) + bytes(range(24))
    body = build_authorize_body({
        "USER_NAME": "ng-pap", "NAS_IP_ADDRESS": "127.0.0.1",
        "MS_CHAP_CHALLENGE": "0x" + bytes(range(16)).hex(),
        "MS_CHAP2_RESPONSE": response.hex(),
    })
    assert body["auth_type"] == "mschapv2"
    assert body["password"] is None
    assert body["mschap"]["peer_challenge_hex"] == bytes(range(16)).hex()
    assert body["mschap"]["nt_response_hex"] == bytes(range(24)).hex()


def test_reject_reply_stays_generic():
    code, text = render_authorize(200, {"decision": "reject", "reply": "access_denied", "reason": "bad_password"})
    assert code == 1
    assert text == 'Reply-Message := "access_denied"\n'
    assert "bad_password" not in text


def test_mschap_success_includes_the_ident_octet():
    code, text = render_authorize(200, {"decision": "accept", "class": "sess-1", "mschap2_success": "S=AB"}, 7)
    assert code == 0
    assert "MS-CHAP2-Success := 0x07533d4142" in text


def test_accept_reply_carries_timeouts():
    code, text = render_authorize(200, {
        "decision": "accept", "class": "sess-1", "session_timeout": 60,
        "idle_timeout": None, "interim_seconds": 120,
    })
    assert code == 0
    assert 'Class := "sess-1"' in text
    assert "Session-Timeout := 60" in text
    assert "Idle-Timeout" not in text
    assert "Acct-Interim-Interval := 120" in text


def test_accounting_body_uses_gigawords_and_unix_time():
    body = build_accounting_body({
        "ACCT_STATUS_TYPE": "Interim-Update", "USER_NAME": "ng-pap", "NAS_IP_ADDRESS": "127.0.0.1",
        "ACCT_SESSION_ID": "s1", "EVENT_TIMESTAMP": "1761800000",
        "ACCT_INPUT_OCTETS": "10", "ACCT_INPUT_GIGAWORDS": "2",
        "CALLED_STATION_ID": '"l2tp"', "NAS_PORT_TYPE": "Virtual", "SERVICE_TYPE": "Framed-User",
    })
    assert body["status"] == "Interim-Update"
    assert body["input_gigawords"] == 2
    assert body["counters_present"] is True
    missing = build_accounting_body({
        "ACCT_STATUS_TYPE": "Stop", "USER_NAME": "ng-ikev2", "NAS_IP_ADDRESS": "203.0.113.246",
        "ACCT_SESSION_ID": "s2",
    })
    assert missing["counters_present"] is False
    assert missing["input_octets"] == 0
    assert body["event_timestamp"].startswith("2025-")
    assert body["called_station_id"] == "l2tp"
    assert body["nas_port_type"] == "Virtual"
    assert render_accounting(200, {"ok": True}) == (0, "")
    assert render_accounting(200, {"ok": False})[0] == 1


def test_harden_clients_replaces_stock_secret_and_sets_flags():
    original = "client localhost {\n\tipaddr = 127.0.0.1\n\tsecret = testing123\n}\nclient localhost_ipv6 {\n\tsecret\t\t= testing123\n}\n#\tsecret = testing123\n"
    updated = harden_clients(original, "unit-test-secret-value")
    assert "secret = testing123\n" not in updated.replace("#\tsecret = testing123\n", "")
    assert updated.count("require_message_authenticator = yes") == 2
    assert updated.count("limit_proxy_state = yes") == 2
    assert "unit-test-secret-value" in updated
    assert "#\tsecret = testing123\n" in updated


def test_accounting_date_uses_integer_expansion_instead_of_exec_display():
    body = build_accounting_body({"EVENT_TIMESTAMP": '"Oct 30 2025 08:53:20 +0330"'},
                                 event_epoch="1761800000")
    assert body["event_timestamp"] == "2025-10-30T04:53:20+00:00"
    assert body["event_timestamp_source"] == "nas"


def test_accounting_absence_and_invalid_timestamp_are_distinct():
    import pytest

    assert build_accounting_body({})["event_timestamp_source"] == "receive"
    assert build_accounting_body({"ACCT_DELAY_TIME": "8"})["event_timestamp_source"] == "delay"
    for value in ("0", "4294967296", "4294967295", "localized date"):
        with pytest.raises(ValueError, match="invalid_event_timestamp"):
            build_accounting_body({"EVENT_TIMESTAMP": value})
