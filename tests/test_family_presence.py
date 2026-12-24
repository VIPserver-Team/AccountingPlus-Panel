"""WireGuard and Proxy live presence (Owner request 2026-11-30): evidence with its age, per customer, inside the administrator's scope. Online only while recent evidence says connected;
offline only after a recent observation that does not; everything else unknown, with stale and never-observed told apart. Synthetic placements and read-backs only."""
from datetime import timedelta

import pytest
from sqlalchemy import select, update

from ng.models import Customer, RasAssignment, WgPeer, WgPlacement
from ng.timeutil import utcnow
from tests.test_enforcement_preview import Lab


@pytest.fixture()
def lab():
    world = Lab()
    now = utcnow()

    def evidence(db):
        wg = {"peer-fine": (30, now - timedelta(minutes=1)), "peer-expired": (500, now - timedelta(minutes=1)), "peer-over": (None, now - timedelta(minutes=2)),
              "peer-disabled": (10, now - timedelta(hours=1))}
        for name, (handshake, seen) in wg.items():
            peer = db.scalar(select(WgPeer).where(WgPeer.name == name))
            placement = db.scalar(select(WgPlacement).where(WgPlacement.peer_id == peer.id))
            placement.handshake_seconds, placement.observed_at = handshake, seen
        panel = {"px-fine": ("online", now - timedelta(minutes=2)), "px-expired": ("offline", now - timedelta(minutes=3)), "px-over": ("online", now - timedelta(hours=2)),
                 "px-disabled": ("unknown", now - timedelta(minutes=1))}
        for username, (state, seen) in panel.items():
            customer = db.scalar(select(Customer).where(Customer.username == username))
            row = db.scalar(select(RasAssignment).where(RasAssignment.customer_id == customer.id))
            row.online_state, row.last_readback = state, seen
    world.db(evidence)
    return world


def widget(lab, auth=None, **params):
    query = "&".join(f"{k}={v}" for k, v in params.items())
    got = lab.http.get("/api/dashboard/widgets/online" + ("?" + query if query else ""), headers=auth or lab.owner)
    assert got.status_code == 200, got.text
    return got.json()


def test_each_family_counts_online_offline_and_unknown_from_recent_evidence(lab):
    presence = widget(lab)["presence"]
    wg, proxy = presence["wireguard"], presence["proxy"]
    assert (wg["customers"], wg["online"], wg["offline"], wg["unknown"], wg["stale"], wg["never_observed"]) == (4, 1, 2, 1, 1, 0)          # fine online; expired and over seen but not connected; disabled's evidence is an hour old
    assert wg["status"] == "available" and wg["source"] == "wireguard_handshake" and wg["window_seconds"] == 600
    assert (proxy["customers"], proxy["online"], proxy["offline"], proxy["unknown"], proxy["stale"], proxy["never_observed"]) == (4, 1, 1, 2, 1, 1)   # over said online two hours ago: stale; disabled never told
    assert proxy["status"] == "available" and proxy["source"] == "panel_readback"
    assert wg["newest_observation"] and wg["oldest_observation"] <= wg["newest_observation"]


def test_the_totals_the_dashboard_has_always_shown_are_unchanged_and_the_families_are_separate(lab):
    body = widget(lab)
    assert body["total"] == 0 and body["customers"] == 0 and body["session_count"] == 0                      # no RADIUS session in this lab: the Classic count is its own
    assert body["by_family"] == {"classic_vpn": 0, "wireguard": 1, "proxy": 1}
    assert body["family_notes"] == {"wireguard": "observed", "proxy": "observed"}
    assert "separately" in body["note"] and "unavailable" not in body["note"]


def test_asking_for_one_family_answers_from_that_familys_evidence(lab):
    wg = widget(lab, service="wireguard")
    assert wg["status"] == "available" and wg["total"] == 1 and wg["customers"] == 1 and wg["source"] == "wireguard_handshake" and wg["by_family"]["wireguard"] == 1
    proxy = widget(lab, service="proxy")
    assert proxy["status"] == "available" and proxy["total"] == 1 and proxy["source"] == "panel_readback"


def test_a_family_with_no_evidence_says_so_and_never_zero_means_offline(lab):
    lab.db(lambda db: db.execute(update(WgPlacement).values(observed_at=None, handshake_seconds=None)))
    lab.db(lambda db: db.execute(update(RasAssignment).values(last_readback=utcnow() - timedelta(days=2))))
    body = widget(lab)
    wg, proxy = body["presence"]["wireguard"], body["presence"]["proxy"]
    assert wg["status"] == "no_observation" and wg["online"] == 0 and wg["offline"] == 0 and wg["never_observed"] == 4 and wg["newest_observation"] is None
    assert proxy["status"] == "stale" and proxy["offline"] == 0 and proxy["stale"] == 3
    assert body["by_family"]["wireguard"] is None and body["by_family"]["proxy"] is None and body["family_notes"] == {"wireguard": "no_observation", "proxy": "stale_observation"}
    assert widget(lab, service="wireguard")["status"] == "unavailable"


def test_an_isp_administrator_only_counts_its_own_customers(lab):
    other = lab.post("/api/resellers", {"name": "px-other", "parent_id": lab.main, "max_session_cap": 4, "max_customers": None, "allowed_protocols": ["sstp", "vless", "wireguard"]}).json()["id"]
    group = lab.post("/api/groups", {"reseller_id": other, "name": "px-og", "session_cap": 2, "protocols": ["sstp", "vless", "wireguard"]}).json()["id"]
    foreign = lab.post("/api/customers", {"reseller_id": other, "group_id": group, "username": "px-foreign", "password": "pw-f"}).json()["id"]
    import uuid

    def add(db):
        peer = uuid.uuid4().hex
        wgp = db.scalar(select(WgPeer))
        db.add(WgPeer(id=peer, name="peer-foreign", group_id=wgp.group_id, customer_id=foreign, public_key="pkx" * 14, private_ref="r", tunnel_address="10.77.0.99", enabled=1, marker="mk-foreign", created_at=utcnow()))
        db.flush()
        server = db.scalar(select(WgPlacement.server_id))
        db.add(WgPlacement(id=uuid.uuid4().hex, peer_id=peer, server_id=server, actual_state="enabled", handshake_seconds=5, observed_at=utcnow()))
    lab.db(add)
    assert widget(lab)["presence"]["wireguard"]["online"] == 2                                      # the Admin sees both ISPs
    _, mine = lab.admin("px-admin", "reseller_admin", lab.isp, grants=["sessions.read", "customers.read"])
    scoped = widget(lab, mine)["presence"]["wireguard"]
    assert scoped["customers"] == 4 and scoped["online"] == 1                                       # the other ISP's online customer is not counted
    only = widget(lab, reseller_id=other)["presence"]["wireguard"]
    assert only["customers"] == 1 and only["online"] == 1


def test_customer_search_agrees_a_stale_panel_readback_is_not_online(lab):
    found = lab.http.post("/api/customers/advanced/search", headers=lab.owner, json={"conditions": [{"field": "username", "op": "begins", "value": "px-", "value2": None}], "columns": ["username", "online"]}).json()
    online = {row["username"]: row["online"] for row in found["items"]}
    assert online["px-fine"] == "online"                                                            # fresh panel read-back and a fresh handshake
    assert online["px-over"] == "unknown" or online["px-over"] == "offline"                         # the panel said online two hours ago: never "online" now
    assert online["px-over"] != "online"


def test_online_users_lists_exactly_the_wireguard_and_proxy_customers_the_evidence_says_are_connected(lab):
    got = lab.http.get("/api/presence/online", headers=lab.owner)
    assert got.status_code == 200, got.text
    listed = {(row["username"], row["family"]) for row in got.json()["items"]}
    assert ("px-fine", "proxy") in listed and not {name for name, family in listed if family == "proxy"} - {"px-fine"}       # stale, offline and unknown are not listed
    assert [family for _, family in listed].count("wireguard") == 1                                                       # only the fresh handshake


def test_proxy_presence_reads_one_inbound_list_per_panel_and_writes_nothing_remote(lab):
    from ng.models import RasEndpoint
    calls = []

    class Panel:
        def inbounds(self):
            calls.append("list")
            return [{"clientStats": [{"email": "px-over", "enable": True, "lastOnline": int(utcnow().timestamp() * 1000)}]}]

        def __getattr__(self, name):                       # any write would land here and fail the test
            raise AssertionError("panel write: " + name)

    ras = lab.app.state.ras
    ras._client = lambda endpoint: Panel()
    def configure(db):
        for endpoint in db.scalars(select(RasEndpoint).where(RasEndpoint.kind == "sanaei")).all():
            endpoint.credential_ref = endpoint.credential_ref or "synthetic"
    lab.db(configure)
    out = ras.proxy_presence()
    assert out["read"] >= 1 and not out["failed"] and calls
    listed = {(row["username"], row["family"]) for row in lab.http.get("/api/presence/online", headers=lab.owner).json()["items"]}
    assert ("px-over", "proxy") in listed                                                                                  # its fresh lastOnline now counts
