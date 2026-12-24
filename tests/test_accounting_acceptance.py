"""Acceptance checks for RADIUS admission and accounting that no single older test covered end to end."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from ng.models import AuditEvent, Customer, Nas, RadiusSession
from tests.test_ibsng_credentials import NOW, account, add_user, pap, world


def usage(http, auth, name):
    return http.get(f"/api/customers?q={name}&match=exact", headers=auth).json()["items"][0]


def counted(http, username, session, class_id, status, packet, when, in_octets, out_octets):
    return http.post("/internal/radius/accounting", headers={"X-NG-Radius-Token": "radius-token"}, json={
        "status": status, "username": username, "nas_ip": "203.0.113.10", "acct_session_id": session,
        "event_timestamp": when.isoformat(), "class_id": class_id, "packet_id": packet,
        "authenticator_hex": f"{status}-{packet}", "input_octets": in_octets, "output_octets": out_octets,
    }).json()


def test_start_interim_stop_keeps_online_users_exact_and_a_reconnect_is_not_called_online():
    http, auth, reseller, group = world(session_cap=1)
    add_user(http, auth, reseller, group, "live", "1234")
    opened = pap(http, "live", "1234", "a1", "a1")
    assert opened["decision"] == "accept"
    assert counted(http, "live", "a1", opened["class"], "Start", 1, NOW, 0, 0)["state"] == "open"
    online = http.get("/api/sessions?open_only=true", headers=auth).json()["items"]
    assert [(item["username"], item["state"]) for item in online] == [("live", "open")]
    assert http.get("/api/overview", headers=auth).json()["online_sessions"] == 1
    assert pap(http, "live", "1234", "a2", "a2")["reason"] == "session_cap"                  # a real second login is refused
    counted(http, "live", "a1", opened["class"], "Interim-Update", 2, NOW + timedelta(seconds=30), 700, 300)
    stopped = counted(http, "live", "a1", opened["class"], "Stop", 3, NOW + timedelta(seconds=60), 1000, 4000)
    assert stopped["state"] == "closed"
    row = usage(http, auth, "live")
    assert (row["bytes_in"], row["bytes_out"]) == (1000, 4000)                                # upload and download stay apart
    assert http.get("/api/sessions?open_only=true", headers=auth).json()["items"] == []
    assert http.get("/api/overview", headers=auth).json()["online_sessions"] == 0
    again = pap(http, "live", "1234", "b1", "b1")
    assert again["decision"] == "accept"                                                      # no false "already online"
    assert counted(http, "live", "b1", again["class"], "Start", 4, NOW + timedelta(minutes=2), 0, 0)["state"] == "open"
    assert counted(http, "live", "b1", again["class"], "Stop", 5, NOW + timedelta(minutes=3), 50, 80)["state"] == "closed"
    assert (usage(http, auth, "live")["bytes_in"], usage(http, auth, "live")["bytes_out"]) == (1050, 4080)


def test_disabled_customers_and_disabled_resellers_are_refused_and_can_come_back():
    http, auth, reseller, group = world(session_cap=2)
    mine = add_user(http, auth, reseller, group, "paused", "1234")
    add_user(http, auth, reseller, group, "tenant", "1234")
    assert pap(http, "paused", "1234", "d0", "d0")["decision"] == "accept"
    http.post("/api/customers/" + mine["id"], headers=auth, json={"status": "disabled"})
    refused = pap(http, "paused", "1234", "d1", "d1")
    assert refused["decision"] == "reject" and refused["reason"] == "disabled"
    http.post("/api/customers/" + mine["id"], headers=auth, json={"status": "active"})
    assert pap(http, "paused", "1234", "d2", "d2")["decision"] == "accept"
    http.post(f"/api/resellers/{reseller['id']}", headers=auth, json={"status": "disabled"})
    assert pap(http, "tenant", "1234", "d3", "d3")["reason"] == "reseller_disabled"
    http.post(f"/api/resellers/{reseller['id']}", headers=auth, json={"status": "active"})
    assert pap(http, "tenant", "1234", "d4", "d4")["decision"] == "accept"


def test_a_group_quota_is_inherited_per_customer_and_a_personal_limit_beats_it():
    http, auth, reseller, group = world(session_cap=1, quota=400)
    add_user(http, auth, reseller, group, "inherits", "1234")
    other = add_user(http, auth, reseller, group, "neighbour", "1234")
    roomy = add_user(http, auth, reseller, group, "roomy", "1234")
    http.post("/api/customers/" + roomy["id"], headers=auth, json={"quota_mode": "limited", "traffic_quota_bytes": 100000})
    assert usage(http, auth, "inherits")["effective_quota_bytes"] == 400
    for name, stop in (("inherits", 400), ("roomy", 400)):
        first = pap(http, name, "1234", name + "1", name + "1")
        assert first["decision"] == "accept"
        counted(http, name, name + "1", first["class"], "Start", 1, NOW, 0, 0)
        counted(http, name, name + "1", first["class"], "Stop", 2, NOW + timedelta(minutes=1), stop, 0)
    assert pap(http, "inherits", "1234", "inherits2", "inherits2")["reason"] == "quota_exhausted"
    assert pap(http, "neighbour", "1234", "neighbour1", "neighbour1")["decision"] == "accept"      # their counter is their own
    assert pap(http, "roomy", "1234", "roomy2", "roomy2")["decision"] == "accept"                    # the override wins
    assert other["id"] != roomy["id"]


def test_a_long_running_session_stays_in_online_users_after_hundreds_of_newer_ones_have_closed():
    http, auth, reseller, group = world(session_cap=1)
    add_user(http, auth, reseller, group, "marathon", "1234")
    opened = pap(http, "marathon", "1234", "long", "long")
    counted(http, "marathon", "long", opened["class"], "Start", 1, NOW, 0, 0)
    with http.app.state.sessions() as db:
        customer = db.scalar(select(Customer).where(Customer.username == "marathon"))
        nas = db.scalar(select(Nas))
        for index in range(250):
            db.add(RadiusSession(
                id=f"old-{index:04d}", customer_id=customer.id, nas_id=nas.id, boot_id=1, acct_session_id=f"c{index}",
                attempt_key=f"k{index}", state="closed", username="marathon", started_at=NOW + timedelta(hours=1, minutes=index),
                stopped_at=NOW + timedelta(hours=2, minutes=index)))
        db.commit()
    online = http.get("/api/sessions?open_only=true", headers=auth).json()["items"]
    assert [item["acct_session_id"] for item in online] == ["long"]
    assert http.get("/api/overview", headers=auth).json()["online_sessions"] == 1
    assert len(http.get("/api/sessions", headers=auth).json()["items"]) == 200                           # history stays capped



def test_a_scoped_admins_audit_history_is_not_pushed_out_by_other_administrators_activity():
    http, auth, reseller, group = world(session_cap=1)
    directory = http.app.state.directory
    scoped = directory.create_admin("scoped", "scoped-password", "reseller_admin", reseller["id"])
    directory.grant_permission(directory.actor(auth["Authorization"].split()[1]), scoped.id, "audit.read")
    token = http.post("/api/login", json={"username": "scoped", "password": "scoped-password"}).json()["token"]
    mine = {"Authorization": "Bearer " + token}
    add_user(http, mine, reseller, group, "scopedcustomer", "1234")
    with http.app.state.sessions() as db:                                        # 210 newer events by someone else
        for index in range(210):
            db.add(AuditEvent(id=f"noise-{index:04d}", actor_id=None, action="noise", target_type="x", target_id=str(index),
                              detail="{}", created_at=datetime.now(timezone.utc) + timedelta(minutes=index + 1)))
        db.commit()
    seen = http.get("/api/audit", headers=mine)
    assert seen.status_code == 200, seen.text
    actions = [item["action"] for item in seen.json()["items"]]
    assert "customer.create" in actions and "noise" not in actions
