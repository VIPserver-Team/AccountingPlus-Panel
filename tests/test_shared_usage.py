"""One shared usage for a customer: the traffic of a panel client and of a WireGuard peer is merged into the same total Classic VPN already uses, as a DIFFERENCE since the last merged reading;
nothing is counted twice, a reset counter is counted from its new value, history is never added, and exhausting the shared quota switches the panel client off. Simulated: the readings are
what the panel and the router would report; no real counter is read here."""
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from ng.api.app import create_app
from ng.domain import shared_usage
from ng.models import Customer, Group, RasAssignment, RasEndpoint, WgGroup, WgPeer, WgPlacement
from ng.timeutil import utcnow

GB = 1024 ** 3
MB = 1024 ** 2


class Shop:
    def __init__(self):
        self.app = create_app("sqlite://", "radius-token")
        self.http = TestClient(self.app)
        self.app.state.directory.create_admin("owner", "owner-password", "owner")
        token = self.http.post("/api/login", json={"username": "owner", "password": "owner-password"}).json()["token"]
        self.admin = {"Authorization": "Bearer " + token}
        protocols = ["sstp", "l2tp", "openvpn", "ikev2", "wireguard", "vless", "vmess", "trojan", "shadowsocks"]
        isp = self.http.post("/api/resellers", headers=self.admin, json={"name": "isp", "max_session_cap": 12, "allowed_protocols": protocols}).json()["id"]
        group = self.http.post("/api/groups", headers=self.admin, json={"reseller_id": isp, "name": "g", "session_cap": 4, "traffic_quota_bytes": GB, "protocols": protocols}).json()["id"]
        self.http.post("/api/customers", headers=self.admin, json={"reseller_id": isp, "group_id": group, "username": "alice", "password": "alice-secret"})
        with self.app.state.sessions() as db:
            self.cid = db.scalar(select(Customer.id).where(Customer.username == "alice"))
            db.add(WgGroup(id="wgg", name="wg", subnet="10.9.0.0/24", listen_port=51820, public_key="pub", private_ref="ref"))
            db.add(RasEndpoint(id="ep", kind="sanaei", name="panel"))
            db.flush()
            db.add(WgPeer(id="p1", name="p1", group_id="wgg", customer_id=self.cid, public_key="k1", private_ref="r", tunnel_address="10.9.0.2/32", enabled=1, marker="m1"))
            db.flush()
            db.add(WgPlacement(id="pl1", peer_id="p1", server_id="s", actual_state="enabled", rx_bytes=500, tx_bytes=700, counted_rx=500, counted_tx=700))
            db.add(RasAssignment(id="a1", endpoint_id="ep", customer_id=self.cid, protocol="vless", enabled=1, sync_state="ready", provisioning_state="ready", inbound_ref="1",
                                 bytes_in=0, bytes_out=0, counted_in=0, counted_out=0, remote_email="alice"))
            db.commit()

    def usage(self):
        with self.app.state.sessions() as db:
            customer = db.get(Customer, self.cid)
            return int(customer.bytes_in), int(customer.bytes_out)

    def panel(self, up, down):
        with self.app.state.sessions() as db:
            item = db.get(RasAssignment, "a1")
            item.bytes_in, item.bytes_out = up, down
            db.flush()
            return shared_usage.merge_assignment(db, item, up, down), db.commit()

    def router(self, rx, tx):
        with self.app.state.sessions() as db:
            placement = db.get(WgPlacement, "pl1")
            placement.rx_bytes, placement.tx_bytes = rx, tx
            db.flush()
            result = shared_usage.merge_placement(db, placement, self.cid, rx, tx)
            db.commit()
            return result


@pytest.fixture()
def shop():
    return Shop()


def test_the_difference_of_a_cumulative_counter_is_merged_once(shop):
    assert shop.panel(300 * MB, 200 * MB)[0] == (300 * MB, 200 * MB)
    assert shop.usage() == (300 * MB, 200 * MB)
    assert shop.panel(300 * MB, 200 * MB)[0] == (0, 0)                              # the same reading again adds nothing
    assert shop.panel(350 * MB, 260 * MB)[0] == (50 * MB, 60 * MB)                  # only what the client used since
    assert shop.usage() == (350 * MB, 260 * MB)


def test_the_three_families_share_one_total(shop):
    with shop.app.state.sessions() as db:
        customer = db.get(Customer, shop.cid)
        customer.bytes_in, customer.bytes_out = 100 * MB, 100 * MB                    # Classic (RADIUS accounting): 200 MB
        db.commit()
    shop.panel(200 * MB, 100 * MB)                                                    # Proxy: 300 MB
    shop.router(500 + 60 * MB, 700 + 40 * MB)                                         # WireGuard: 100 MB more than the baseline
    used_in, used_out = shop.usage()
    assert used_in + used_out == 600 * MB
    view = shop.http.get("/api/customers", headers=shop.admin, params={"q": "alice", "match": "exact"}).json()["items"][0]
    assert view["bytes_in"] + view["bytes_out"] == 600 * MB and view["effective_quota_bytes"] == GB and view["remaining_bytes"] == GB - 600 * MB       # the remainder reflects all three


def test_a_reset_counter_is_counted_from_its_new_value_and_never_negative(shop):
    shop.panel(400 * MB, 100 * MB)
    assert shop.usage() == (400 * MB, 100 * MB)
    assert shop.panel(30 * MB, 5 * MB)[0] == (30 * MB, 5 * MB)                        # the panel client was reset: the 30 MB it shows now is new traffic
    assert shop.usage() == (430 * MB, 105 * MB)
    assert shop.router(10, 20) == (10, 20)                                         # a router that restarted: 10 B / 20 B are new


def test_history_is_not_added_for_rows_that_existed_before_and_a_new_peer_starts_from_zero(shop):
    assert shop.router(500, 700) == (0, 0) and shop.usage() == (0, 0)                  # the baseline of the existing placement is its counters: nothing is added
    assert shop.router(1500, 700) == (1000, 0)


def test_a_reading_that_another_observation_already_merged_is_not_added_twice(shop, monkeypatch):
    shop.panel(100 * MB, 0)
    with shop.app.state.sessions() as first, shop.app.state.sessions() as second:       # two observations of the same counter at the same moment
        a, b = first.get(RasAssignment, "a1"), second.get(RasAssignment, "a1")
        assert shared_usage.merge_assignment(first, a, 150 * MB, 0) == (50 * MB, 0)
        first.commit()
        assert shared_usage.merge_assignment(second, b, 150 * MB, 0) == (0, 0)          # the baseline moved: this reading is already counted
        second.commit()
    assert shop.usage() == (150 * MB, 0)


def test_the_remaining_allowance_matches_the_example_of_the_directive(shop):
    with shop.app.state.sessions() as db:
        customer = db.get(Customer, shop.cid)
        customer.bytes_in, customer.bytes_out = 100 * MB, 100 * MB                    # Classic 200 MB
        db.commit()
    shop.panel(150 * MB, 150 * MB)                                                    # Proxy 300 MB
    shop.router(500 + 50 * MB, 700 + 50 * MB)                                         # WireGuard 100 MB
    used = sum(shop.usage())
    assert used == 600 * MB and GB - used == 424 * MB                                 # of 1 GB (1024 MB) about 400 MB remain


def test_exhausting_the_shared_quota_switches_the_panel_client_off_and_stops_classic(shop):
    from ng.domain.admission import evaluate_customer
    with shop.app.state.sessions() as db:
        customer = db.get(Customer, shop.cid)
        group = db.get(Group, customer.group_id)
        assert shop.app.state.ras.desired_state(db, customer, group, db.get(RasAssignment, "a1"))[0] is True
    shop.panel(GB, 1)                                                                  # the panel client alone uses the whole quota
    with shop.app.state.sessions() as db:
        customer = db.get(Customer, shop.cid)
        group = db.get(Group, customer.group_id)
        assert evaluate_customer(db, customer, group, utcnow()).deny_reason == "quota_exhausted"        # Classic: refused / disconnected by the same shared total
        assert shop.app.state.ras.desired_state(db, customer, group, db.get(RasAssignment, "a1"))[0] is False   # the panel client is switched off at the next sync


def test_proxy_and_wireguard_share_the_renewal_and_monthly_allowances(shop):
    from ng.domain.admission import evaluate_customer
    from ng.models import QuotaBucket

    with shop.app.state.sessions() as db:
        customer = db.get(Customer, shop.cid)
        group = db.get(Group, customer.group_id)
        group.traffic_quota_bytes = None
        group.renewal_bytes = group.monthly_bytes = 1000
        db.commit()

    assert shop.panel(300, 200)[0] == (300, 200)
    assert shop.router(750, 950) == (250, 250)
    assert shop.router(750, 950) == (0, 0)
    with shop.app.state.sessions() as db:
        customer = db.get(Customer, shop.cid)
        group = db.get(Group, customer.group_id)
        bucket = db.scalar(select(QuotaBucket).where(QuotaBucket.customer_id == customer.id,
                                                    QuotaBucket.period == "monthly"))
        assert customer.renewal_used == bucket.used == 1000
        assert evaluate_customer(db, customer, group, utcnow()).deny_reason == "quota_exhausted"
        customer.quota_mode = "unlimited"
        assert evaluate_customer(db, customer, group, utcnow()).allowed
