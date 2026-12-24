"""The VPN protocol shown in Online Users, on a router whose RADIUS packets name no service (RouterOS 6.49: Called-Station-Id carries the router's own address,
NAS-Port-Type is Virtual or Async, there is no NAS-Port-Id or Connect-Info).

The protocol comes from the router's own `/ppp active` list, matched by NAS identity and Acct-Session-Id, by a METADATA-ONLY annotation that can set one column of a
session that already exists. These tests prove it for L2TP, SSTP and OpenVPN, across disconnect and reconnect, and prove it changes nothing else: not the
session's state, counters or slot, not the customer's usage, not the concurrent-session rule. Anything that does not match exactly stays Unknown."""
import itertools
import sys
from pathlib import Path

import pytest
from sqlalchemy import select

from ng.models import Customer, RadiusSession
from ng.radius.protocol import classify_access_protocol, router_service_name
from ng.sessions.annotate import session_id_candidates
from tests.test_ras_edit_delete import RADIUS, make_nas
from tests.test_service_model_security import World

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ppp_service_collector as collector  # noqa: E402

ROUTER = "192.0.2.10"
PACKET = itertools.count(1)


def ppp_active(*rows):
    """The text a RouterOS 6.49 prints for `/ppp active print detail without-paging`."""
    lines = ["Flags: R - radius "]
    for index, (name, service, session_id, address) in enumerate(rows):
        lines.append(' %d R name="%s" service=%s caller-id="198.51.100.178" address=%s uptime=2m55s encoding="MPPE128 stateless" session-id=%s limit-bytes-in=0 limit-bytes-out=0 '
                     % (index, name, service, address, session_id))
    return "\n".join(lines) + "\n"


def connect(w, sid, *, user="cust-a", password="pw-a", nas=ROUTER, port_type="Virtual", framed="192.168.191.250"):
    """A login and an Accounting-Start exactly as RouterOS 6.49 sends them: no service named anywhere."""
    reply = w.http.post("/internal/radius/authorize", headers=RADIUS, json={
        "username": user, "auth_type": "pap", "nas_ip": nas, "password": password, "acct_session_id": sid, "calling_station_id": "198.51.100.178",
        "authenticator_hex": "au-%s-%d" % (sid, next(PACKET)), "protocol": None}).json()
    if reply["decision"] != "accept":
        return reply, None
    started = w.http.post("/internal/radius/accounting", headers=RADIUS, json={
        "status": "Start", "username": user, "nas_ip": nas, "acct_session_id": sid, "event_timestamp": "2026-11-08T15:44:55+00:00", "class_id": reply["class"],
        "packet_id": next(PACKET), "authenticator_hex": "st-%s-%d" % (sid, next(PACKET)), "framed_ip": framed, "calling_station_id": "198.51.100.178",
        "called_station_id": nas, "nas_port_type": port_type, "service_type": "Framed"})
    assert started.status_code == 200, started.text
    return reply, started


def interim(w, sid, reply, octets_in, octets_out, *, user="cust-a", nas=ROUTER):
    assert w.http.post("/internal/radius/accounting", headers=RADIUS, json={
        "status": "Interim-Update", "username": user, "nas_ip": nas, "acct_session_id": sid, "event_timestamp": "2026-11-08T15:46:00+00:00", "class_id": reply["class"],
        "packet_id": next(PACKET), "authenticator_hex": "in-%s-%d" % (sid, next(PACKET)), "input_octets": octets_in, "output_octets": octets_out,
        "framed_ip": "192.168.191.250", "calling_station_id": "198.51.100.178", "called_station_id": nas, "nas_port_type": "Virtual"}).status_code == 200


def stop(w, sid, reply, *, user="cust-a", nas=ROUTER, octets_in=100, octets_out=900):
    assert w.http.post("/internal/radius/accounting", headers=RADIUS, json={
        "status": "Stop", "username": user, "nas_ip": nas, "acct_session_id": sid, "event_timestamp": "2026-11-08T15:50:00+00:00", "class_id": reply["class"],
        "packet_id": next(PACKET), "authenticator_hex": "sp-%s-%d" % (sid, next(PACKET)), "input_octets": octets_in, "output_octets": octets_out,
        "called_station_id": nas, "nas_port_type": "Virtual"}).status_code == 200


def annotate(w, text, *, nas=ROUTER, token=True):
    sessions = collector.observations(collector.parse_ppp_active(text))
    return w.http.post("/internal/radius/annotate-protocol", headers=RADIUS if token else {}, json={"nas_ip": nas, "sessions": sessions})


def online(w):
    return w.http.get("/api/sessions", params={"open_only": "true"}, headers=w.owner).json()["items"]


def all_sessions(w):
    return w.http.get("/api/sessions", headers=w.owner).json()["items"]


def snapshot(w):
    """Everything about every session and every customer EXCEPT the protocol column."""
    with w.app.state.sessions() as db:
        rows = [{c.name: getattr(row, c.name) for c in RadiusSession.__table__.columns if c.name != "access_protocol"} for row in db.scalars(select(RadiusSession)).all()]
        customers = [(c.username, c.bytes_in, c.bytes_out, c.online_seconds) for c in db.scalars(select(Customer)).all()]
    return sorted(rows, key=lambda r: r["id"]), sorted(customers)


def world():
    w = World()
    make_nas(w)                                                                      # 192.0.2.10
    return w


# ---------------------------------------------------------------------------------------------------- what RouterOS 6.49 does and does not send

def test_the_routeros_packets_alone_name_no_protocol_so_the_session_stays_unknown():
    w = world()
    for sid, port_type in (("817001a7", "Virtual"), ("817001a8", "Async")):
        reply, _ = connect(w, sid, port_type=port_type)
        assert reply["decision"] == "accept"
        assert [s["access_protocol"] for s in online(w)] == [""]                       # the page shows "Unknown"
        stop(w, sid, reply)
    # the classifier, as before: it names a service only when the NAS names it, never from an address, a port type or a service type
    assert classify_access_protocol(called_station_id=ROUTER, nas_port_type="Virtual", service_type="Framed") == ""
    assert classify_access_protocol(called_station_id=ROUTER, nas_port_type="Async", service_type="Framed") == ""
    assert classify_access_protocol(called_station_id="sstp") == "sstp" and classify_access_protocol(called_station_id="l2tp") == "l2tp"


# ---------------------------------------------------------------------------------------------------- L2TP, SSTP, OpenVPN

@pytest.mark.parametrize("router_service,shown", [("l2tp", "l2tp"), ("sstp", "sstp"), ("ovpn", "openvpn")])
def test_each_protocol_is_named_from_the_routers_active_list_and_only_that_column_changes(router_service, shown):
    w = world()
    reply, _ = connect(w, "817001a9")
    interim(w, "817001a9", reply, 2000, 50000)
    before = snapshot(w)
    assert [s["access_protocol"] for s in online(w)] == [""]
    answer = annotate(w, ppp_active(("cust-a", router_service, "0x817001A9", "192.168.191.250")))
    assert answer.status_code == 200 and answer.json()["annotated"] == 1
    assert [r["outcome"] for r in answer.json()["results"]] == ["annotated"]
    assert [s["access_protocol"] for s in online(w)] == [shown]                        # what Online Users reads
    assert snapshot(w) == before                                                       # state, counters, slot, customer usage: untouched
    again = annotate(w, ppp_active(("cust-a", router_service, "0x817001A9", "192.168.191.250")))
    assert [r["outcome"] for r in again.json()["results"]] == ["unchanged"] and again.json()["annotated"] == 0
    stop(w, "817001a9", reply)
    assert [s["access_protocol"] for s in all_sessions(w)] == [shown] and online(w) == []      # the protocol stays on the record; the session leaves Online after the Stop


# ---------------------------------------------------------------------------------------------------- disconnect and reconnect

def test_disconnect_and_reconnect_each_session_is_named_on_its_own_session_id():
    w = world()
    first, _ = connect(w, "817001a9")
    assert annotate(w, ppp_active(("cust-a", "l2tp", "0x817001A9", "192.168.191.250"))).json()["annotated"] == 1
    stop(w, "817001a9", first)
    second, _ = connect(w, "817001aa")                                                 # the same customer reconnects: a NEW Acct-Session-Id
    assert [s["access_protocol"] for s in online(w)] == [""]                           # unknown until the router's list is read: nothing is carried over
    stale = annotate(w, ppp_active(("cust-a", "l2tp", "0x817001A9", "192.168.191.250")))        # the router no longer lists the old id; a late copy of it must not touch the new session
    assert [r["outcome"] for r in stale.json()["results"]] == ["session_closed"]
    assert [s["access_protocol"] for s in online(w)] == [""]
    assert annotate(w, ppp_active(("cust-a", "sstp", "0x817001AA", "192.168.63.243"))).json()["annotated"] == 1       # reconnecting over another protocol
    by_session = {s["acct_session_id"]: s["access_protocol"] for s in all_sessions(w)}
    assert by_session == {"817001a9": "l2tp", "817001aa": "sstp"}
    stop(w, "817001aa", second)
    third, _ = connect(w, "817001ab")
    assert annotate(w, ppp_active(("cust-a", "ovpn", "0x817001AB", "192.168.191.250"))).json()["annotated"] == 1
    assert {s["acct_session_id"]: s["access_protocol"] for s in all_sessions(w)} == {"817001a9": "l2tp", "817001aa": "sstp", "817001ab": "openvpn"}
    stop(w, "817001ab", third)
    assert online(w) == []


def test_the_concurrent_session_rule_is_the_same_before_and_after_a_session_is_named():
    w = world()
    reply, _ = connect(w, "817001a9")                                                  # cust-a's group allows one session at a time
    rejected_before, _ = connect(w, "817001aa")
    assert rejected_before["decision"] == "reject"
    annotate(w, ppp_active(("cust-a", "sstp", "0x817001A9", "192.168.191.250")))
    rejected_after, _ = connect(w, "817001ab")
    assert rejected_after["decision"] == "reject" and rejected_after["reason"] == rejected_before["reason"]
    assert [(s["acct_session_id"], s["holds_slot"]) for s in online(w)] == [("817001a9", True)]
    stop(w, "817001a9", reply)
    accepted, _ = connect(w, "817001ac")
    assert accepted["decision"] == "accept"                                            # the slot came back exactly as it would have without any naming


# ---------------------------------------------------------------------------------------------------- anything that does not match exactly stays Unknown

def test_a_mismatch_of_nas_session_id_username_or_service_names_nothing():
    w = world()
    other = make_nas(w, name="second", radius_source_address="192.0.2.20")
    reply, _ = connect(w, "817001a9")
    before = snapshot(w)
    cases = {
        "wrong username": (ppp_active(("someone-else", "l2tp", "0x817001A9", "192.168.191.250")), ROUTER, "username_mismatch"),
        "unknown session id": (ppp_active(("cust-a", "l2tp", "0x817001FF", "192.168.191.250")), ROUTER, "no_session"),
        "a service that names no protocol": (ppp_active(("cust-a", "async", "0x817001A9", "192.168.191.250")), ROUTER, "unknown_service"),
        "an empty service": (ppp_active(("cust-a", "", "0x817001A9", "192.168.191.250")), ROUTER, None),
        "the other NAS has no such session": (ppp_active(("cust-a", "l2tp", "0x817001A9", "192.168.191.250")), "192.0.2.20", "no_session"),
    }
    for label, (text, nas, expected) in cases.items():
        answer = annotate(w, text, nas=nas)
        assert answer.status_code == 200, label
        results = answer.json()["results"] if expected else []
        assert answer.json().get("annotated", 0) == 0, label
        if expected:
            assert [r["outcome"] for r in results] == [expected], label
        assert [s["access_protocol"] for s in online(w)] == [""], label
    assert annotate(w, ppp_active(("cust-a", "l2tp", "0x817001A9", "192.168.191.250")), nas="198.51.100.99").json() == {"ok": False, "reason": "unknown_nas"}
    assert snapshot(w) == before
    # the same session id on ANOTHER router is another session: it is matched by NAS identity, not by the id alone
    connect(w, "817001a9", nas="192.0.2.20", user="cust-b", password="pw-b")
    assert annotate(w, ppp_active(("cust-b", "ovpn", "0x817001A9", "192.168.191.250")), nas="192.0.2.20").json()["annotated"] == 1
    protocols = {(s["nas_name"], s["username"]): s["access_protocol"] for s in online(w)}
    assert protocols == {("mik-one", "cust-a"): "", ("second", "cust-b"): "openvpn"}


def test_a_protocol_the_packets_already_named_is_never_overwritten():
    w = world()
    reply = w.http.post("/internal/radius/authorize", headers=RADIUS, json={"username": "cust-a", "auth_type": "pap", "nas_ip": ROUTER, "password": "pw-a",
                                                                          "acct_session_id": "817001a9", "authenticator_hex": "au-x", "protocol": None}).json()
    w.http.post("/internal/radius/accounting", headers=RADIUS, json={"status": "Start", "username": "cust-a", "nas_ip": ROUTER, "acct_session_id": "817001a9",
                                                                     "event_timestamp": "2026-11-08T15:44:55+00:00", "class_id": reply["class"], "packet_id": 1,
                                                                     "authenticator_hex": "st-x", "called_station_id": "sstp"})      # a RouterOS 7 style packet names the service
    assert [s["access_protocol"] for s in online(w)] == ["sstp"]
    answer = annotate(w, ppp_active(("cust-a", "l2tp", "0x817001A9", "192.168.191.250")))
    assert [r["outcome"] for r in answer.json()["results"]] == ["conflict"] and answer.json()["annotated"] == 0
    assert [s["access_protocol"] for s in online(w)] == ["sstp"]


def test_naming_can_never_open_close_or_release_a_session():
    w = world()
    reply, _ = connect(w, "817001a9")
    before = snapshot(w)
    # an empty list, a list without this session, and a huge list: none of them can close or create anything (this is not /reconcile)
    for sessions in ([], [{"acct_session_id": "ZZ", "username": "nobody", "service": "l2tp"}], [{"acct_session_id": str(n), "username": "x", "service": "sstp"} for n in range(700)],
                     [{"nonsense": 1}, {}, {"acct_session_id": None, "username": None, "service": None}]):
        assert w.http.post("/internal/radius/annotate-protocol", headers=RADIUS, json={"nas_ip": ROUTER, "sessions": sessions}).status_code == 200
    assert snapshot(w) == before and [s["state"] for s in online(w)] == ["open"] and len(all_sessions(w)) == 1
    assert annotate(w, ppp_active(("cust-a", "l2tp", "0x817001A9", "192.168.191.250")), token=False).status_code == 401      # the same token as every internal endpoint
    assert w.http.post("/internal/radius/annotate-protocol", headers={"X-NG-Radius-Token": "wrong"}, json={"nas_ip": ROUTER, "sessions": []}).status_code == 401


def test_session_id_spellings_and_the_routers_service_words():
    assert session_id_candidates("0x817001A9") == ["0x817001A9", "817001A9", "817001a9"]
    assert session_id_candidates('"0X817001a9"') == ["0X817001a9", "817001a9", "817001A9"]
    assert session_id_candidates("") == [] and session_id_candidates(None) == []
    assert [router_service_name(x) for x in ("l2tp", "SSTP", '"ovpn"', "pptp", "pppoe")] == ["l2tp", "sstp", "openvpn", "pptp", "pppoe"]
    assert [router_service_name(x) for x in ("async", "isdn", "", None, "l2tp-out", "ovpn1", "sstpx")] == [""] * 7        # exact words only: no prefix matching, no guessing


# ---------------------------------------------------------------------------------------------------- the collector's parser and CLI

SAMPLE_V6 = """Flags: R - radius
 0 R name="ramin" service=l2tp caller-id="198.51.100.178" address=192.168.191.250 uptime=2m55s encoding="MPPE128 stateless" session-id=0x817001A9
     limit-bytes-in=0 limit-bytes-out=0
 1 R name="two words" service=sstp caller-id="85.1.2.3" address=192.168.63.243 uptime=1h2m encoding="" session-id=0x817001AA limit-bytes-in=0 limit-bytes-out=0
 2   name="local-user" service=ovpn caller-id="1.2.3.4" address=192.168.9.9 uptime=5s session-id=0x817001AB
 3 R name="no-service" caller-id="1.2.3.4" address=192.168.9.10 session-id=0x817001AC
"""


def test_the_collector_parses_ppp_active_and_sends_only_complete_records():
    records = collector.parse_ppp_active(SAMPLE_V6)
    assert [(r["name"], r.get("service"), r["session-id"], r["flags"]) for r in records] == [
        ("ramin", "l2tp", "0x817001A9", "R"), ("two words", "sstp", "0x817001AA", "R"), ("local-user", "ovpn", "0x817001AB", ""), ("no-service", None, "0x817001AC", "R")]
    sent = collector.observations(records)
    assert [(s["username"], s["service"], s["acct_session_id"]) for s in sent] == [("ramin", "l2tp", "0x817001A9"), ("two words", "sstp", "0x817001AA"), ("local-user", "ovpn", "0x817001AB")]
    assert collector.parse_ppp_active("") == [] and collector.parse_ppp_active("Flags: R - radius \n") == []
    terse = collector.parse_ppp_active(' 0 R name=ramin service=ovpn caller-id=198.51.100.178 address=192.168.191.250 uptime=3m session-id=0x817001AD\n')
    assert (terse[0]["name"], terse[0]["service"]) == ("ramin", "ovpn")


def test_the_collector_is_a_dry_run_unless_told_to_post(tmp_path, monkeypatch, capsys):
    source = tmp_path / "ppp-active.txt"
    source.write_text(SAMPLE_V6)
    calls = []
    monkeypatch.setattr(collector, "post", lambda url, token, nas_ip, sessions: calls.append((url, token, nas_ip, sessions)) or {"ok": True, "annotated": 0, "results": []})
    assert collector.main(["--nas-ip", ROUTER, "--file", str(source)]) == 0
    assert calls == [] and "dry run: nothing was sent" in capsys.readouterr().out
    token = tmp_path / "radius.token"
    token.write_text("secret-token\n")
    assert collector.main(["--nas-ip", ROUTER, "--file", str(source), "--post", "--token-file", str(token), "--url", "http://127.0.0.1:1"]) == 0
    assert len(calls) == 1 and calls[0][1] == "secret-token" and calls[0][2] == ROUTER and len(calls[0][3]) == 3
