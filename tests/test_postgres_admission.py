"""Cross-process admission against PostgreSQL.

SQLite tests share one process mutex. This test exercises SELECT ... FOR UPDATE
with separate processes admitting one customer across fifteen NAS identities.
Set NG_DATABASE_URL to a disposable PostgreSQL database before running it.
"""
import os
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from multiprocessing import get_context
from threading import Barrier

import pytest
from sqlalchemy import func, select

from ng.db import create_schema, make_engine, make_sessions
from ng.domain.directory import Directory
from ng.models import AuthReply, ConcurrencyScope, ConcurrencySettings, RadiusSession
from ng.radius.service import AuthRequest, RadiusPolicy
from ng.security.secrets import MemorySecretStore
from ng.sessions.sql import SqlStore

pytestmark = pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")

NAS_COUNT = 15


def _admit(url: str, index: int) -> str:
    engine = make_engine(url)
    policy = RadiusPolicy(SqlStore(make_sessions(engine)), MemorySecretStore())
    result = policy.authorize(AuthRequest(
        username="lock-user", auth_type="pap", nas_ip=f"203.0.113.{50 + index}", password="lock-password",
        acct_session_id=f"p{index}", calling_station_id=f"198.51.100.{index}",
        authenticator_hex=f"lock-{index}", protocol="sstp",
    ))
    engine.dispose()
    return result["decision"]


def test_multiprocess_admission_across_fifteen_nas_keeps_one_seat():
    url = os.environ["NG_DATABASE_URL"]
    engine = make_engine(url)
    create_schema(engine)
    sessions = make_sessions(engine)
    directory = Directory(sessions, MemorySecretStore())
    owner = directory.create_admin("lock-owner", "owner-password", "owner")
    reseller = directory.create_reseller(owner, "lock-root", None, 1, ["sstp"])
    group = directory.create_group(owner, reseller.id, "lock-group", 1, ["sstp"])
    directory.create_customer(owner, reseller.id, group.id, "lock-user", "lock-password")
    for index in range(NAS_COUNT):
        address = f"203.0.113.{50 + index}"
        directory.register_nas(owner, f"lock-nas-{index}", address, address, "nextgen-radius-secret")
    engine.dispose()

    with ProcessPoolExecutor(max_workers=6, mp_context=get_context("spawn")) as pool:
        decisions = list(pool.map(_admit, [url] * NAS_COUNT, range(NAS_COUNT)))
    assert decisions.count("accept") == 1
    assert decisions.count("reject") == NAS_COUNT - 1


def test_identical_auth_retries_share_one_committed_reply():
    engine = make_engine(os.environ["NG_DATABASE_URL"])
    create_schema(engine)
    sessions = make_sessions(engine)
    secrets = MemorySecretStore()
    directory = Directory(sessions, secrets)
    owner = directory.create_admin("retry-owner", "owner-password", "owner")
    reseller = directory.create_reseller(owner, "retry-root", None, 1, ["sstp"])
    group = directory.create_group(owner, reseller.id, "retry-group", 1, ["sstp"])
    customer = directory.create_customer(owner, reseller.id, group.id, "retry-user", "retry-password")
    directory.register_nas(owner, "retry-nas", "203.0.113.68", "203.0.113.68", "nextgen-radius-secret")
    request = AuthRequest(username="retry-user", auth_type="pap", nas_ip="203.0.113.68", password="retry-password",
                          acct_session_id="retry-session", authenticator_hex="retry-auth", protocol="sstp")
    with sessions() as db:
        before = db.scalar(select(func.count()).select_from(AuthReply))
    ready = Barrier(4)

    def admit_retry(_):
        policy = RadiusPolicy(SqlStore(sessions), secrets)
        ready.wait(timeout=10)
        return policy.authorize(request)

    try:
        with ThreadPoolExecutor(max_workers=4) as pool:
            replies = list(pool.map(admit_retry, range(4)))
        assert replies[0]["decision"] == "accept"
        assert replies == [replies[0]] * 4
        with sessions() as db:
            assert db.scalar(select(func.count()).select_from(AuthReply)) == before + 1
            assert db.scalar(select(func.count()).select_from(RadiusSession)
                             .where(RadiusSession.customer_id == customer.id)) == 1
    finally:
        engine.dispose()


def test_a_profile_intent_is_redeemed_once_on_postgresql(tmp_path):
    from test_client_api import World

    world = World(tmp_path, database_url=os.environ["NG_DATABASE_URL"])
    customer_id = world.customer("profile-race")
    first, second = world.tokens("profile-race"), world.tokens("profile-race")
    services = world.services(first)
    service_id, revision = services["services"][0]["id"], services["revision"]
    reservation = world.intent(first, service_id, revision)["intent_id"]
    ready = Barrier(2)

    def profile(_):
        ready.wait(timeout=10)
        return world.profile(first, service_id, reservation, revision)

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(profile, range(2)))
        assert sorted(response.status_code for response in responses) == [200, 409]
        refused = next(response for response in responses if response.status_code == 409)
        assert refused.json()["error"]["code"] == "CONNECT_INTENT_REQUIRED"

        with world.app.state.sessions.begin() as db:
            db.merge(ConcurrencySettings(id="default", mode="enforce", scope="selected"))
            db.add(ConcurrencyScope(customer_id=customer_id))
        decision = world.intent(second, service_id, revision)
        assert decision["state"] == "ONLINE_LIMIT_REACHED"
        assert decision["active"] == decision["maximum"] == 1
    finally:
        world.app.state.engine.dispose()
