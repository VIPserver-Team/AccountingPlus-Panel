"""The native PostgreSQL RADIUS path against the Python reference, packet for packet.

Each test builds the same fixture in two databases, sends the same Access-Requests and Accounting packets to the Python path (the API
routes FreeRADIUS uses today) and to the native functions (as the native FreeRADIUS site calls them), and requires the same answer for
every packet and the same rows afterwards: customers' usage, every session column, quota buckets, receipt fingerprints, RADIUS audit
rows and the NAS epochs. Set NG_DATABASE_URL to a disposable PostgreSQL database whose role may create databases.
"""
import os
import random
from datetime import datetime, timedelta, timezone

import pytest

from native_radius_harness import Pair, authenticator, database_url, drop_databases, epoch, sibling_databases

pytestmark = pytest.mark.skipif(not database_url(), reason="NG_DATABASE_URL is not set")

NAS = "203.0.113.50"
NAS2 = "203.0.113.51"
START = datetime(2026, 12, 7, 23, 50, tzinfo=timezone.utc)      # crosses a day boundary and a week boundary within the tests


@pytest.fixture
def pair(tmp_path, monkeypatch, request):
    tag = request.node.name.replace("test_", "")[:20].lower()
    py_url, nat_url = sibling_databases(database_url(), tag)
    built = Pair(py_url, nat_url, tmp_path, monkeypatch, START)
    _fixture(built)
    yield built
    built.close()
    drop_databases(database_url(), (py_url, nat_url))


def _fixture(p: Pair) -> None:
    p.reseller("r-root", None, max_session_cap=-1)
    p.reseller("r-child", "r-root", max_session_cap=2, max_online_users=3)
    p.reseller("r-off", None, status="disabled")
    p.group("g-plain", "r-root", session_cap=1, session_timeout_seconds=3600, idle_timeout_seconds=600)
    p.group("g-two", "r-child", session_cap=2)
    p.group("g-quota", "r-root", session_cap=1, traffic_quota_bytes=50_000_000)
    p.group("g-daily", "r-root", session_cap=1, daily_bytes=20_000_000, monthly_bytes=60_000_000, daily_seconds=900)
    p.group("g-time", "r-root", session_cap=1, online_time_quota_seconds=600)
    p.group("g-renew", "r-root", session_cap=1, renewal_bytes=30_000_000)
    p.group("g-wg", "r-root", session_cap=1, protocols='["wireguard"]')
    p.group("g-ras", "r-root", session_cap=1, permitted_ras='["nas:n-other"]')
    p.customer("c-plain", "r-root", "g-plain", "plain", "pw-plain")
    p.customer("c-two", "r-child", "g-two", "two", "pw-two")
    p.customer("c-two-b", "r-child", "g-two", "twob", "pw-twob")
    p.customer("c-quota", "r-root", "g-quota", "quota", "pw-quota")
    p.customer("c-daily", "r-root", "g-daily", "daily", "pw-daily")
    p.customer("c-time", "r-root", "g-time", "timed", "pw-timed")
    p.customer("c-renew", "r-root", "g-renew", "renew", "1")
    p.customer("c-off", "r-off", "g-plain", "offisp", "pw-off")
    p.customer("c-disabled", "r-root", "g-plain", "disabled", "pw-dis", status="disabled")
    p.customer("c-expired", "r-root", "g-plain", "expired", "pw-exp", expires_at=START + timedelta(minutes=30))
    p.customer("c-relative", "r-root", "g-plain", "relative", "pw-rel", relative_seconds=1200)
    p.customer("c-monthly", "r-root", "g-plain", "monthly", "pw-mon", monthly_expire_day=8)
    p.customer("c-wg", "r-root", "g-wg", "wgonly", "pw-wg")
    p.customer("c-ras", "r-root", "g-ras", "rasdenied", "pw-ras")
    p.customer("c-override", "r-root", "g-plain", "override", "pw-ovr", service_overrides='{"classic_vpn": "disabled"}')
    p.customer("c-unicode", "r-root", "g-plain", "کاربر", "رمز-۱")
    p.customer("c-cap2", "r-root", "g-plain", "captwo", "pw-cap2", session_cap_override=2)
    p.nas("n-main", NAS)
    p.nas("n-second", NAS2)
    p.nas("n-off", "203.0.113.52", status="disabled")


USERS = ["plain", "two", "twob", "quota", "daily", "timed", "renew", "offisp", "disabled", "expired", "relative", "monthly",
         "wgonly", "rasdenied", "override", "کاربر", "captwo", "ghost"]
PASSWORDS = {"plain": "pw-plain", "two": "pw-two", "twob": "pw-twob", "quota": "pw-quota", "daily": "pw-daily", "timed": "pw-timed",
             "renew": "1", "offisp": "pw-off", "disabled": "pw-dis", "expired": "pw-exp", "relative": "pw-rel", "monthly": "pw-mon",
             "wgonly": "pw-wg", "rasdenied": "pw-ras", "override": "pw-ovr", "کاربر": "رمز-۱", "captwo": "pw-cap2", "ghost": "x"}


def both_auth(p: Pair, req: dict) -> dict:
    req = {**req, "authenticator": req.get("authenticator") or authenticator()}
    py, nat = p.py_auth(req), p.nat_auth(req)
    assert py == nat, (req, py, nat)
    return py


def both_acct(p: Pair, attrs: dict) -> str:
    py, nat = p.py_acct(attrs), p.nat_acct(attrs)
    assert py == nat, (attrs, py, nat)
    return py


def acct(status, user, sid, moment, *, nas=NAS, klass=None, counters=None, giga=True, **extra):
    attrs = {"Acct-Status-Type": status, "User-Name": user, "NAS-IP-Address": nas, "Packet-Src-IP-Address": nas,
             "Acct-Session-Id": sid, "Event-Timestamp": epoch(moment), "Packet-Authentication-Vector": authenticator(),
             "Called-Station-Id": "sstp", "NAS-Port-Type": "Virtual", "Service-Type": "Framed-User"}
    if klass:
        attrs["Class"] = klass.encode()
    if counters is not None:
        total_in, total_out = counters
        attrs["Acct-Input-Octets"] = total_in & 0xFFFFFFFF
        attrs["Acct-Output-Octets"] = total_out & 0xFFFFFFFF
        if giga:
            attrs["Acct-Input-Gigawords"] = total_in >> 32
            attrs["Acct-Output-Gigawords"] = total_out >> 32
    attrs.update(extra)
    return attrs


def test_lifecycle_duplicates_and_counters(pair):
    p = pair
    t = START
    ok = both_auth(p, {"user": "plain", "nas": NAS, "password": "pw-plain", "sid": "81a0001", "calling": "10.0.0.1"})
    assert ok["decision"] == "accept" and ok["session_timeout"] == 3600
    both_auth(p, {"user": "plain", "nas": NAS, "password": "wrong", "sid": "81a0002", "calling": "10.0.0.2"})
    assert both_auth(p, {"user": "plain", "nas": NAS, "password": "pw-plain", "sid": "81a0003", "calling": "10.0.0.3"})["reason"] == "session_cap"
    klass = ok["class"]
    assert both_acct(p, acct("Start", "plain", "81a0001", t, klass=klass, counters=(0, 0))) == "ack"
    start_again = acct("Start", "plain", "81a0001", t, klass=klass, counters=(0, 0))
    assert both_acct(p, start_again) == "ack"                                    # retransmission: another authenticator, same event
    t += timedelta(seconds=20)
    interim = acct("Interim-Update", "plain", "81a0001", t, klass=klass, counters=(5_000_000, 700_000), Framed_IP_Address="10.10.0.5")
    interim["Framed-IP-Address"] = interim.pop("Framed_IP_Address")
    both_acct(p, interim)
    both_acct(p, {**interim, "Packet-Authentication-Vector": authenticator()})   # duplicate interim
    both_acct(p, acct("Interim-Update", "plain", "81a0001", t - timedelta(seconds=10), klass=klass, counters=(4_000_000, 600_000)))  # stale
    t += timedelta(seconds=20)
    both_acct(p, acct("Interim-Update", "plain", "81a0001", t, klass=klass, counters=((1 << 32) + 10, 900_000)))   # gigaword
    t += timedelta(seconds=20)
    both_acct(p, acct("Interim-Update", "plain", "81a0001", t, klass=klass, counters=(1000, 1000)))               # counter reset
    t += timedelta(seconds=20)
    legacy = acct("Interim-Update", "plain", "81a0001", t, klass=klass, counters=((1 << 32) - 1000, 2000), giga=False)
    both_acct(p, legacy)
    t += timedelta(seconds=20)
    both_acct(p, acct("Interim-Update", "plain", "81a0001", t, klass=klass, counters=(5000, 3000), giga=False))   # legacy wrap
    t += timedelta(seconds=20)
    both_acct(p, acct("Interim-Update", "plain", "81a0001", t, klass=klass))                                      # no counters
    t += timedelta(seconds=20)
    both_acct(p, acct("Stop", "plain", "81a0001", t, klass=klass, counters=(9000, 4000), giga=False))
    both_acct(p, acct("Interim-Update", "plain", "81a0001", t + timedelta(seconds=5), klass=klass, counters=(9500, 4000)))  # after Stop
    p.assert_same("lifecycle")


def test_policy_denials_and_unknowns(pair):
    p = pair
    for user in USERS:
        both_auth(p, {"user": user, "nas": NAS, "password": PASSWORDS[user], "sid": f"s-{user}", "calling": "198.51.100.1"})
    both_auth(p, {"user": "plain", "nas": "203.0.113.52", "password": "pw-plain", "sid": "x1", "calling": "c"})      # disabled NAS
    both_auth(p, {"user": "plain", "nas": "203.0.113.99", "password": "pw-plain", "sid": "x2", "calling": "c"})      # unknown NAS
    assert both_acct(p, acct("Start", "plain", "zz", START, nas="203.0.113.99")) == "noack"
    assert both_acct(p, acct("Bogus", "plain", "zz", START)) == "noack"
    assert both_acct(p, acct("Start", "plain", "zz", START + timedelta(hours=1))) == "noack"                      # future timestamp
    p.assert_same("denials")
    # the customer's connection log: a refusal by a disabled or unknown router is the customer's row too, and names the router (BUG-002)
    audit = [row for row in p.snapshot("nat")["audit"] if '"reason": "unknown_nas"' in row[3]]
    assert {(row[2] != "", '"nas": "nas-n-off"' in row[3] or '"nas": "203.0.113.99"' in row[3]) for row in audit} == {(True, True)} and len(audit) == 2


def test_quotas_buckets_expiry_and_disconnect_flags(pair):
    p = pair
    t = START
    live = {}
    for user in ("quota", "daily", "timed", "renew", "expired", "relative", "monthly"):
        reply = both_auth(p, {"user": user, "nas": NAS, "password": PASSWORDS[user], "sid": f"q-{user}", "calling": f"cs-{user}"})
        if reply["decision"] == "accept":
            live[user] = reply["class"]
            both_acct(p, acct("Start", user, f"q-{user}", t, klass=reply["class"], counters=(0, 0)))
    totals = {user: 0 for user in live}
    for step in range(40):
        t += timedelta(seconds=20)
        p.clock.now = t
        for user, klass in live.items():
            totals[user] += 2_500_000
            both_acct(p, acct("Interim-Update", user, f"q-{user}", t, klass=klass, counters=(totals[user], totals[user] // 3)))
    for user, klass in live.items():
        both_acct(p, acct("Stop", user, f"q-{user}", t + timedelta(seconds=1), klass=klass, counters=(totals[user], totals[user] // 3)))
    p.clock.now = t + timedelta(seconds=5)
    for user in live:
        both_auth(p, {"user": user, "nas": NAS, "password": PASSWORDS[user], "sid": f"q2-{user}", "calling": f"cs-{user}"})
    p.assert_same("quotas")


def test_leases_expiry_revival_reboot_and_unassigned(pair):
    p = pair
    t = START
    a = both_auth(p, {"user": "captwo", "nas": NAS, "password": "pw-cap2", "sid": "", "calling": "station-1"})
    b = both_auth(p, {"user": "captwo", "nas": NAS, "password": "pw-cap2", "sid": "", "calling": "station-1"})
    assert a["decision"] == b["decision"] == "accept"
    both_acct(p, acct("Start", "captwo", "late-1", t, counters=(0, 0), **{"Calling-Station-Id": "station-1"}))   # binds an unassigned lease
    lease = both_auth(p, {"user": "plain", "nas": NAS, "password": "pw-plain", "sid": "never-started", "calling": "st-9"})
    p.clock.advance(400)
    t = p.clock.now
    again = both_auth(p, {"user": "plain", "nas": NAS, "password": "pw-plain", "sid": "second", "calling": "st-10"})   # expires the stale lease
    assert again["decision"] == "accept"
    both_acct(p, acct("Start", "plain", "never-started", t, klass=lease["class"], counters=(0, 0)))   # revives it: over cap
    both_acct(p, acct("Start", "plain", "second", t, klass=again["class"], counters=(0, 0)))
    both_acct(p, acct("Start", "ghost", "unknown-user", t, counters=(10, 10)))                         # materialized, no customer
    both_acct(p, acct("Start", "two", "no-auth", t, counters=(10, 10)))                                # materialized for a customer
    both_acct(p, acct("Interim-Update", "twob", "no-auth", t + timedelta(seconds=20), counters=(20, 20)))  # user mismatch
    t += timedelta(seconds=30)
    both_acct(p, {"Acct-Status-Type": "Accounting-On", "NAS-IP-Address": NAS, "Packet-Src-IP-Address": NAS,
                  "Event-Timestamp": epoch(t), "Packet-Authentication-Vector": authenticator()})
    both_acct(p, {"Acct-Status-Type": "Accounting-On", "NAS-IP-Address": NAS, "Packet-Src-IP-Address": NAS,
                  "Event-Timestamp": epoch(t), "Packet-Authentication-Vector": authenticator()})              # its retransmission
    both_acct(p, acct("Interim-Update", "plain", "second", t + timedelta(seconds=10), klass=again["class"], counters=(100, 100)))
    both_auth(p, {"user": "two", "nas": NAS, "password": "pw-two", "sid": "after-boot", "calling": "station-x"})
    both_acct(p, acct("Start", "two", "delay-1", t, counters=(1, 1), **{"Event-Timestamp": None, "Acct-Delay-Time": "7"}))
    both_acct(p, acct("Start", "two", "recv-1", t, counters=(1, 1), **{"Event-Timestamp": None}))
    p.assert_same("leases")


SEEDS = [int(x) for x in os.environ.get("NG_NATIVE_PARITY_SEEDS", "1,2,3,4").split(",")]       # a longer soak: NG_NATIVE_PARITY_SEEDS=10,11,...
STEPS = int(os.environ.get("NG_NATIVE_PARITY_STEPS", "260"))


@pytest.mark.parametrize("seed", SEEDS)
def test_random_walk(pair, seed):
    p = pair
    rng = random.Random(seed)
    live = []                                               # [user, sid, class or None, in, out, last moment]
    sequence = 0
    for step in range(STEPS):
        p.clock.advance(rng.choice([0, 1, 5, 20, 20, 20, 60, 200]))
        t = p.clock.now
        roll = rng.random()
        if roll < 0.18 or not live:
            user = rng.choice(USERS)
            sequence += 1
            sid = f"r{seed}-{sequence}" if rng.random() < 0.85 else ""
            good = rng.random() < 0.9
            reply = both_auth(p, {"user": user, "nas": rng.choice([NAS, NAS, NAS2]), "password": PASSWORDS[user] if good else "nope",
                                  "sid": sid, "calling": rng.choice(["a", "b", "c", ""])})
            if reply["decision"] == "accept":
                live.append([user, sid or f"late-{seed}-{sequence}", reply["class"] if rng.random() < 0.8 else None, 0, 0, t])
            continue
        item = rng.choice(live)
        user, sid, klass, total_in, total_out, last = item
        kind = rng.random()
        if kind < 0.12:
            status = "Start"
        elif kind < 0.82:
            status = "Interim-Update"
        else:
            status = "Stop"
        moment = t
        if rng.random() < 0.05:
            moment = last - timedelta(seconds=rng.choice([1, 30]))          # late / out of order
        if rng.random() < 0.04:
            total_in, total_out = rng.randrange(0, 1000), rng.randrange(0, 1000)   # counter reset
        else:
            total_in += rng.choice([0, 1000, 3_000_000, 250_000_000])
            total_out += rng.choice([0, 500, 1_000_000, 40_000_000])
        counters = None if rng.random() < 0.05 else (total_in, total_out)
        packet = acct(status, user if rng.random() < 0.97 else rng.choice(USERS), sid, moment, klass=klass, counters=counters,
                      giga=rng.random() < 0.85)
        both_acct(p, packet)
        if rng.random() < 0.1:
            both_acct(p, {**packet, "Packet-Authentication-Vector": authenticator()})          # retransmission
        item[3:6] = [total_in, total_out, max(last, moment)]
        if status == "Stop":
            live.remove(item)
        if rng.random() < 0.02:
            both_acct(p, {"Acct-Status-Type": "Accounting-On", "NAS-IP-Address": NAS, "Packet-Src-IP-Address": NAS,
                          "Event-Timestamp": epoch(t), "Packet-Authentication-Vector": authenticator()})
        if rng.random() < 0.02:
            p.sql("UPDATE customers SET status = CASE status WHEN 'active' THEN 'disabled' ELSE 'active' END WHERE username = :u", u=rng.choice(USERS))
        if step % 65 == 64:
            p.assert_same(f"seed {seed} step {step}")
    p.assert_same(f"seed {seed} end")


def test_disconnect_requests_match(pair, monkeypatch):
    """Quota exhaustion and a disabled customer request a Disconnect. Python sends it inside the accounting request; the native path
    queues it and the agent sends it (RadiusPolicy.disconnect_queued). Same NAS answers on both sides, same rows afterwards."""
    import ng.radius.service as service
    from ng.radius.service import RadiusPolicy
    from ng.sessions.sql import SqlStore

    p = pair
    p.secrets._values["nas-secret"] = b"fixture-shared-secret-123"
    p.sql("UPDATE nas SET disconnect_port = 3799, secret_ref = 'nas-secret' WHERE id = 'n-main'")
    answers = []
    counts = {"py": 0, "nat": 0}
    side = ["py"]

    class Reply:
        def __init__(self, code):
            self.code, self.error_cause = code, None if code == 41 else 503

    def fake_exchange(secret, username, acct_session_id, host, port):
        answers.append((side[0], username, acct_session_id, host, port))
        counts[side[0]] += 1
        if counts[side[0]] % 3 == 0:
            raise TimeoutError()
        return Reply(41 if counts[side[0]] % 2 else 42)

    monkeypatch.setattr(service, "exchange_disconnect", fake_exchange)
    agent_policy = RadiusPolicy(SqlStore(p.sessions["nat"]), p.secrets)

    def both(attrs):
        side[0] = "py"
        py = p.py_acct(attrs)
        sent_by_python = len(answers)
        side[0] = "nat"
        nat = p.nat_acct(attrs)
        with p.nat_engine.connect() as connection:
            queued = [row[0] for row in connection.exec_driver_sql("SELECT session_id FROM radius_disconnect_queue").all()]
        for session_id in queued:
            agent_policy.disconnect_queued(session_id)
        assert py == nat, attrs
        return sent_by_python

    t = START
    live = {}
    for user in ("quota", "plain", "daily"):
        reply = both_auth(p, {"user": user, "nas": NAS, "password": PASSWORDS[user], "sid": f"d-{user}", "calling": f"cs-{user}"})
        live[user] = reply["class"]
        both(acct("Start", user, f"d-{user}", t, klass=reply["class"], counters=(0, 0)))
    total = 0
    for step in range(12):
        t += timedelta(seconds=20)
        total += 9_000_000
        if step == 4:
            p.sql("UPDATE customers SET status = 'disabled' WHERE username = 'plain'")
        for user, klass in live.items():
            both(acct("Interim-Update", user, f"d-{user}", t, klass=klass, counters=(total, 1000)))
    assert counts["py"] == counts["nat"] > 0, counts                 # the same Disconnects, each sent once per path
    assert [a[1:] for a in answers if a[0] == "py"] == [a[1:] for a in answers if a[0] == "nat"]
    p.assert_same("disconnect")


def test_packets_older_than_the_sweep_watermark_are_ignored_by_both_paths(pair):
    """Once the receipt sweep has deleted every receipt received before its watermark, an older event cannot be told from a duplicate: both
    paths acknowledge it and change nothing (no receipt, no usage, no NAS epoch). A later event is applied normally."""
    p = pair
    ok = both_auth(p, {"user": "plain", "nas": NAS, "password": "pw-plain", "sid": "old-1", "calling": "c1"})
    both_acct(p, acct("Start", "plain", "old-1", START, klass=ok["class"], counters=(0, 0)))
    p.clock.advance(3600)
    p.sql("INSERT INTO radius_native_settings (key, value) VALUES ('receipts_swept_before', :v)", v=(START + timedelta(minutes=1)).isoformat())
    assert both_acct(p, acct("Interim-Update", "plain", "old-1", START + timedelta(seconds=20), klass=ok["class"], counters=(9_000_000, 9))) == "ack"
    assert both_acct(p, {"Acct-Status-Type": "Accounting-On", "NAS-IP-Address": NAS, "Packet-Src-IP-Address": NAS,
                         "Event-Timestamp": epoch(START + timedelta(seconds=30)), "Packet-Authentication-Vector": authenticator()}) == "ack"
    both_acct(p, acct("Interim-Update", "plain", "old-1", START + timedelta(minutes=2), klass=ok["class"], counters=(5_000, 7)))
    p.assert_same("sweep watermark")
    assert p.snapshot("nat")["nas"][0][1] == 1                         # the old Accounting-On did not move the epoch


def test_one_family_at_a_time_is_decided_by_both_paths_alike(pair):
    """Classic VPN is refused while WireGuard or Proxy is live, whatever the Multi-Login mode and however many connections are allowed; a live Classic session, stale evidence,
    an announced switch by the app and the setting switched off all let it in."""
    from ng.models import ClientIntent, ClientSession, ClientSettings, RasAssignment, WgPeer, WgPlacement
    p = pair
    now = p.clock.now
    login = lambda user, sid: both_auth(p, {"user": user, "nas": NAS, "password": {"two": "pw-two", "captwo": "pw-cap2"}[user], "sid": sid, "calling": sid})
    p.loose(WgPeer(id="wp-x", name="x", group_id="wg", customer_id="c-two", public_key="k-x", private_ref="r", tunnel_address="10.9.0.3/32", enabled=1, marker="m-x"),
            WgPlacement(id="pl-x", peer_id="wp-x", server_id="s", actual_state="present", handshake_seconds=20, observed_at=now - timedelta(seconds=5)),
            RasAssignment(id="as-x", endpoint_id="e1", customer_id="c-cap2", protocol="vless", online_state="online", sync_state="ready", last_readback=now - timedelta(seconds=10)))
    assert login("two", "x1") == {"decision": "reject", "reason": "other_family_active"}                # WireGuard live, two connections allowed, Multi-Login off
    assert login("captwo", "x2") == {"decision": "reject", "reason": "other_family_active"}             # Proxy live
    p.sql("INSERT INTO concurrency_settings (id, mode, scope, exclusive_family) VALUES ('default', 'off', 'all', 0)")
    assert login("two", "x3")["decision"] == "accept"                                                   # switched off by the Owner
    p.sql("UPDATE concurrency_settings SET exclusive_family = 1")
    p.loose(ClientSettings(id="default", services_json='[{"id": "sstp-1", "protocol": "sstp"}]'),
            ClientSession(id="cs-x", customer_id="c-cap2", access_hash="hx", access_until=now + timedelta(hours=1), refresh_until=now + timedelta(days=1),
                          credential_version="v1", platform="android", app_version="2", device_name="d", created_at=now, last_seen_at=now),
            ClientIntent(id="ci-x", session_id="cs-x", service_id="sstp-1", revision="r", expires_at=now + timedelta(minutes=1), used_at=now - timedelta(seconds=10)))
    assert login("captwo", "x4")["decision"] == "accept"                                                # the app announced the switch
    p.clock.advance(200)
    assert login("two", "x5")["decision"] == "accept"                                                   # the handshake is old now
    p.assert_same("one family")


def test_multi_login_is_decided_by_both_paths_alike(pair):
    """The Multi-Login rule (monitor / enforce, scope all / selected) counts RADIUS seats, live WireGuard peers, online panel clients and app
    profiles that have not appeared yet, each once, and both paths reach the same verdicts and write the same audit rows."""
    from ng.models import ClientIntent, ClientSession, RasAssignment, WgPeer, WgPlacement
    p = pair
    now = p.clock.now
    p.loose(WgPeer(id="wp-two", name="two", group_id="wg", customer_id="c-two", public_key="k-two", private_ref="r", tunnel_address="10.9.0.2/32",
                   enabled=1, marker="m-two"),
            WgPlacement(id="pl-two", peer_id="wp-two", server_id="s", actual_state="present", handshake_seconds=20, observed_at=now - timedelta(seconds=5)),
            RasAssignment(id="as-twob", endpoint_id="e1", customer_id="c-cap2", protocol="vless", online_state="online", sync_state="ready",
                          last_readback=now - timedelta(seconds=10)),
            ClientSession(id="cs-twob", customer_id="c-cap2", access_hash="h1", access_until=now + timedelta(hours=1), refresh_until=now + timedelta(days=1),
                          credential_version="v1", platform="android", app_version="2", device_name="d", created_at=now, last_seen_at=now),
            ClientIntent(id="ci-twob-px", session_id="cs-twob", service_id="px-as-twob", revision="r", expires_at=now + timedelta(minutes=1),
                         used_at=now - timedelta(seconds=30)))
    p.sql("INSERT INTO concurrency_settings (id, mode, scope, exclusive_family) VALUES ('default', 'off', 'all', 0)")                  # Multi-Login alone: the one-family rule has its own test
    assert both_auth(p, {"user": "two", "nas": NAS, "password": "pw-two", "sid": "a1", "calling": "s1"})["decision"] == "accept"      # rule off
    p.sql("UPDATE concurrency_settings SET mode = 'monitor'")
    assert both_auth(p, {"user": "two", "nas": NAS, "password": "pw-two", "sid": "a2", "calling": "s2"})["decision"] == "accept"      # 1 seat + 1 peer: would deny
    p.sql("UPDATE concurrency_settings SET mode = 'enforce'")
    assert both_auth(p, {"user": "captwo", "nas": NAS, "password": "pw-cap2", "sid": "b1", "calling": "t1"})["decision"] == "accept"    # panel client = its profile
    refused = both_auth(p, {"user": "captwo", "nas": NAS, "password": "pw-cap2", "sid": "b2", "calling": "t2"})
    assert refused == {"decision": "reject", "reason": "concurrency_limit_reached"}
    p.loose(ClientIntent(id="ci-twob-wg", session_id="cs-twob", service_id="wg-none", revision="r", expires_at=now + timedelta(minutes=1),
                         used_at=now - timedelta(seconds=3)))
    p.sql("UPDATE concurrency_settings SET scope = 'selected'")
    assert both_auth(p, {"user": "captwo", "nas": NAS, "password": "pw-cap2", "sid": "b3", "calling": "t3"})["decision"] == "accept"    # not selected
    p.sql("UPDATE concurrency_settings SET mode = 'monitor'")
    p.sql("INSERT INTO concurrency_scope (customer_id, added_at) VALUES ('c-plain', now())")
    both_auth(p, {"user": "plain", "nas": NAS, "password": "pw-plain", "sid": "c1", "calling": "u1"})
    p.clock.advance(700)                                                                                # past the stale window and the evidence windows
    both_auth(p, {"user": "plain", "nas": NAS, "password": "pw-plain", "sid": "c2", "calling": "u2"})
    p.assert_same("multi-login")
    audit = [row[0] for row in p.snapshot("nat")["audit"]]
    assert audit.count("concurrency.would_deny") == 1 and audit.count("concurrency.denied") == 1
