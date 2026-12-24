"""Customer (Android) sign-in availability under anonymous and distributed abuse (audit finding AP-SEC-05, v0.1.6).

The rule under test: nothing an anonymous caller can send may use up a limit that a customer needs. Wrong answers are counted per source (address, or address and name); the one
counter that is not per source (wrong answers for one name from any address) refuses only addresses that never signed in as that customer. Disposable in-memory database, in-process client."""
import pytest
from sqlalchemy import func, select

from ng.clientapi import routes, service as client_service
from ng.models import ClientChallenge, ClientLimit
from ng.security.source import client_address, source_key
from test_client_api import World


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setenv("NG_TRUST_PROXY", "1")                      # the proxy passes the caller's address in X-Real-IP
    w = World(tmp_path)
    w.customer("alice", "Pa55-word")
    w.customer("bob", "Pa55-bob")
    return w


class FastHasher:
    """The limiter, not Argon2, is under test: an unknown name costs one dummy verification, and thousands of them would take minutes."""
    def verify(self, *_):
        raise ValueError("no")

    def hash(self, value):
        return "x"


def sign_in(w, name, password, address=None):
    return w.http.post("/api/client/v1/login", json={"username": name, "password": password}, headers={"x-real-ip": address} if address else {})


def test_one_source_cannot_lock_a_named_customer_out(world):
    for i in range(12):
        sign_in(world, "alice", f"wrong-{i}", "198.51.100.1")
    assert sign_in(world, "alice", "Pa55-word", "198.51.100.1").status_code == 429       # the abusive address is refused
    assert sign_in(world, "alice", "Pa55-word", "203.0.113.7").status_code == 200        # the customer is not
    assert sign_in(world, "alice", "Pa55-word").status_code == 200                       # nor when the address is unknown


def test_a_correct_answer_never_uses_a_limit_up(world):
    assert [sign_in(world, "alice", "Pa55-word", "203.0.113.7").status_code for _ in range(40)] == [200] * 40


def test_a_distributed_flood_cannot_lock_a_customer_out_of_an_address_that_signed_in_before(world):
    assert sign_in(world, "alice", "Pa55-word", "203.0.113.7").status_code == 200        # the customer's home address, remembered as a one-way mark
    for i in range(client_service.LOGIN_NAME_FAILS + 20):                                 # strangers: one or two wrong answers each, from many addresses
        wanted = 401 if i < client_service.LOGIN_NAME_FAILS else 429               # past the name's allowance, first-time addresses are refused without being checked
        assert sign_in(world, "alice", f"wrong-{i}", f"198.51.{i // 200}.{i % 200 + 1}").status_code == wanted
    assert sign_in(world, "alice", "Pa55-word", "203.0.113.7").status_code == 200        # known address: not refused
    assert sign_in(world, "alice", "Pa55-word", "192.0.2.77").status_code == 429         # a first-time address waits for the window: guessing from new places is capped as a whole
    assert sign_in(world, "bob", "Pa55-bob", "192.0.2.77").status_code == 200            # another customer is not affected by a flood against alice
    world.clock.advance(seconds=client_service.WINDOW * 2)
    assert sign_in(world, "alice", "Pa55-word", "192.0.2.77").status_code == 200


def test_customers_behind_one_carrier_address_are_not_locked_out_by_a_neighbour_who_guesses(world, monkeypatch):
    monkeypatch.setattr(client_service, "HASHER", FastHasher())
    assert sign_in(world, "alice", "Pa55-word", "100.64.1.1").status_code == 200           # alice signs in through a carrier's shared address
    for i in range(200):                                                                    # a neighbour behind the same address sprays names: no count that it can fill refuses anybody else
        assert sign_in(world, f"nobody{i}", "x", "100.64.1.1").status_code == 401
    assert sign_in(world, "bob", "Pa55-bob", "100.64.1.1").status_code == 200              # a customer who never signed in from this address is not refused either
    assert sign_in(world, "alice", "Pa55-word", "100.64.1.1").status_code == 200
    for i in range(client_service.LOGIN_PAIR_FAILS):                                       # but guessing ONE name from one address is capped
        assert sign_in(world, "bob", f"wrong-{i}", "100.64.1.1").status_code == 401
    assert sign_in(world, "bob", "Pa55-bob", "100.64.1.1").status_code == 429              # only that (address, name) pair waits: the attacker had to share the victim's address AND name it
    assert sign_in(world, "alice", "Pa55-word", "100.64.1.1").status_code == 200           # alice, on the same address, is untouched


def test_the_stored_mark_of_a_known_address_is_not_the_address_and_expires(world):
    from ng.models import AuditEvent, Customer
    sign_in(world, "alice", "Pa55-word", "203.0.113.7")
    with world.app.state.sessions() as db:
        cid = db.scalar(select(Customer.id).where(Customer.username == "alice"))
        details = [row.detail for row in db.scalars(select(AuditEvent).where(AuditEvent.action == "client.login")).all()]
        marks = [row for row in db.scalars(select(ClientLimit)).all() if row.window >= client_service.KNOWN_BASE]
        assert db.get(ClientLimit, client_service.digest("known|" + cid + "|203.0.113.7")) is not None
    assert details and not any("203.0.113.7" in d for d in details) and len(marks) == 1 and "203.0.113.7" not in marks[0].key         # a one-way hash, in no log
    for i in range(client_service.LOGIN_NAME_FAILS):
        sign_in(world, "alice", f"wrong-{i}", f"198.51.{i // 200}.{i % 200 + 1}")
    assert sign_in(world, "alice", "Pa55-word", "203.0.113.7").status_code == 200
    world.clock.advance(days=client_service.KNOWN_SOURCE_DAYS + 2)                       # a month later the mark is gone: this address is a stranger again
    for i in range(client_service.LOGIN_NAME_FAILS):
        sign_in(world, "alice", f"wrong2-{i}", f"198.52.{i // 200}.{i % 200 + 1}")
    assert sign_in(world, "alice", "Pa55-word", "203.0.113.7").status_code == 429


def test_no_flood_of_anonymous_sign_ins_exhausts_a_shared_budget(world, monkeypatch):
    monkeypatch.setattr(client_service, "HASHER", FastHasher())
    for i in range(1500):                                                                 # more than the old global budget of 1,200 per five minutes
        assert sign_in(world, f"nobody{i}", "x", f"198.18.{i // 250}.{i % 250 + 1}").status_code == 401
    assert sign_in(world, "alice", "Pa55-word", "203.0.113.7").status_code == 200
    with world.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(ClientLimit).where(ClientLimit.count > 5)) == 0      # no counter anywhere approached a limit that matters


def test_refresh_keeps_working_while_wrong_tokens_flood_the_endpoint(world):
    tokens = world.tokens("alice", "Pa55-word")
    for i in range(1300):                                                                 # more than the old global budget of 1,200 per five minutes
        r = world.http.post("/api/client/v1/refresh", json={"refresh_token": f"cr_junk{i:06d}"}, headers={"x-real-ip": f"198.19.{i // 250}.{i % 250 + 1}"})
        assert r.status_code == 401
    spam = [world.http.post("/api/client/v1/refresh", json={"refresh_token": f"cr_more{i:06d}"}, headers={"x-real-ip": "198.51.100.200"}).status_code for i in range(70)]
    assert spam[0] == 401 and spam[-1] == 429                                              # one address that keeps sending wrong tokens is limited
    ok = world.http.post("/api/client/v1/refresh", json={"refresh_token": tokens["refresh_token"]}, headers={"x-real-ip": "198.51.100.200"})
    assert ok.status_code == 200                                                           # a token the server issued is never refused because of somebody's wrong tokens


def test_the_retired_device_challenge_stores_nothing_and_has_no_shared_budget(world):
    codes = {world.http.post("/api/client/v1/device/challenge").status_code for _ in range(2600)}      # more than the old global budget of 2,400
    assert codes == {200}
    with world.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(ClientChallenge)) == 0


class Req:
    def __init__(self, peer, **headers):
        self.client = type("C", (), {"host": peer})() if peer is not None else None
        self.headers = {k.replace("_", "-"): v for k, v in headers.items()}


def test_the_caller_address_is_believed_only_from_the_local_proxy(monkeypatch):
    monkeypatch.delenv("NG_TRUST_PROXY", raising=False)
    assert client_address(Req("127.0.0.1", x_real_ip="198.51.100.9")) == "198.51.100.9"
    assert client_address(Req("::1", x_forwarded_for="1.1.1.1, 198.51.100.9")) == "198.51.100.9"          # the entry the proxy added, not the one the caller sent
    assert client_address(Req("127.0.0.1")) == "-"                                                      # a proxy that tells nothing: unknown, never "the proxy"
    assert client_address(Req("127.0.0.1", x_real_ip="not-an-address")) == "-"
    assert client_address(Req("203.0.113.50", x_real_ip="198.51.100.9", x_forwarded_for="198.51.100.9")) == "203.0.113.50"     # a direct caller cannot choose its address
    assert client_address(Req(None, x_real_ip="198.51.100.9")) == "-"
    monkeypatch.setenv("NG_TRUST_PROXY", "1")                                                           # an operator-declared proxy on another host
    assert client_address(Req("10.0.0.5", x_real_ip="198.51.100.9")) == "198.51.100.9"


def test_without_a_known_address_no_per_address_counter_exists(world, monkeypatch):
    monkeypatch.delenv("NG_TRUST_PROXY", raising=False)                                                   # TestClient peer is not the proxy: every caller is unknown
    for i in range(6):
        sign_in(world, "alice", f"wrong-{i}")
    assert sign_in(world, "alice", "Pa55-word").status_code == 200                                         # one unknown source is not one shared per-address bucket


def test_an_ipv6_subscriber_holds_a_whole_64_so_fresh_addresses_do_not_mean_fresh_limits(world):
    assert source_key("2001:db8:1:2:aaaa:bbbb:cccc:dddd") == source_key("2001:db8:1:2::1") == "2001:db8:1:2::/64"
    assert source_key("2001:db8:1:3::1") != source_key("2001:db8:1:2::1") and source_key("198.51.100.9") == "198.51.100.9" and source_key("-") == "-"
    for i in range(client_service.LOGIN_PAIR_FAILS):                                       # five wrong answers, each from a different address of one /64
        assert sign_in(world, "alice", f"wrong-{i}", f"2001:db8:1:2:0:0:0:{i + 1:x}").status_code == 401
    assert sign_in(world, "alice", "Pa55-word", "2001:db8:1:2::ffff").status_code == 429       # the sixth, from yet another address of the same /64, is refused
    assert sign_in(world, "alice", "Pa55-word", "2001:db8:9::1").status_code == 200            # another network is not
    assert client_address(Req("127.0.0.1", x_real_ip="::ffff:198.51.100.9")) == "198.51.100.9"  # an IPv4-mapped address is the IPv4 address
