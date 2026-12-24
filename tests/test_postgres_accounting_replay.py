"""Accounting retransmission across processes, against PostgreSQL.

The serial SqlStore holds one in-process mutex, so SQLite tests cannot show what two API processes do with the same packet. Here separate
processes send the same Interim/Stop/Accounting-Off event at the same moment, each time with a different RADIUS Identifier and authenticator (a
NAS retransmission after a timeout). Exactly one of them may apply the event: the customer's bytes are counted once, the receipt table holds one
row per event and the NAS epoch moves once. Set NG_DATABASE_URL to a disposable PostgreSQL database.
"""
import os
import uuid
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime, timedelta, timezone
from multiprocessing import get_context

import pytest
from sqlalchemy import func, select

from ng.db import create_schema, make_engine, make_sessions
from ng.domain.directory import Directory
from ng.models import Customer, Nas, PacketReceipt
from ng.radius.service import AuthRequest, RadiusPolicy
from ng.security.secrets import MemorySecretStore
from ng.sessions.sql import SqlStore
from ng.sessions.types import AcctPacket

pytestmark = pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")

NAS = "203.0.113.70"
WHEN = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
WORKERS = 6


def _policy(url):
    engine = make_engine(url)
    return engine, RadiusPolicy(SqlStore(make_sessions(engine)), MemorySecretStore())


def _send(url, kind, user, session_id, class_id, index):
    engine, policy = _policy(url)
    try:
        if kind == "interim":
            packet = AcctPacket("Interim-Update", "", user, session_id, WHEN + timedelta(seconds=30), 1000, 0, 500, 0,
                                authenticator_hex=f"interim-{index}", packet_id=10 + index, class_id=class_id)
        elif kind == "stop":
            packet = AcctPacket("Stop", "", user, session_id, WHEN + timedelta(seconds=60), 1000, 0, 500, 0,
                                authenticator_hex=f"stop-{index}", packet_id=40 + index, class_id=class_id)
        else:
            packet = AcctPacket("Accounting-Off", "", "", "", WHEN + timedelta(seconds=90),
                                authenticator_hex=f"off-{index}", packet_id=70 + index)
        return policy.accounting(packet, NAS)
    finally:
        engine.dispose()


def _burst(url, kind, user, session_id, class_id):
    with ProcessPoolExecutor(max_workers=WORKERS, mp_context=get_context("spawn")) as pool:
        return list(pool.map(_send, [url] * WORKERS, [kind] * WORKERS, [user] * WORKERS, [session_id] * WORKERS,
                             [class_id] * WORKERS, range(WORKERS)))


def test_retransmissions_from_separate_processes_are_applied_once():
    url = os.environ["NG_DATABASE_URL"]
    suffix = uuid.uuid4().hex[:8]
    user, session_id = f"replay-{suffix}", f"replay-s-{suffix}"
    engine = make_engine(url)
    create_schema(engine)
    sessions = make_sessions(engine)
    directory = Directory(sessions, MemorySecretStore())
    owner = directory.create_admin(f"replay-owner-{suffix}", "owner-password", "owner")
    reseller = directory.create_reseller(owner, f"replay-root-{suffix}", None, 2, ["sstp"])
    group = directory.create_group(owner, reseller.id, f"replay-group-{suffix}", 1, ["sstp"])
    directory.create_customer(owner, reseller.id, group.id, user, "replay-password")
    directory.register_nas(owner, f"replay-nas-{suffix}", NAS, NAS, "nextgen-radius-secret")

    admit = RadiusPolicy(SqlStore(sessions), MemorySecretStore())
    accepted = admit.authorize(AuthRequest(
        username=user, auth_type="pap", nas_ip=NAS, password="replay-password", acct_session_id=session_id,
        calling_station_id="198.51.100.9", authenticator_hex=f"auth-{suffix}", protocol="sstp"))
    assert accepted["decision"] == "accept"
    class_id = accepted["class"]
    start = admit.accounting(AcctPacket("Start", "", user, session_id, WHEN, authenticator_hex="start", packet_id=1, class_id=class_id), NAS)
    assert start["state"] == "open"

    interims = _burst(url, "interim", user, session_id, class_id)
    assert all(item["ok"] for item in interims)
    assert sum(1 for item in interims if not item["duplicate"]) == 1
    stops = _burst(url, "stop", user, session_id, class_id)
    assert all(item["ok"] for item in stops)
    assert sum(1 for item in stops if not item["duplicate"]) == 1
    assert {item["state"] for item in stops} == {"closed"}

    with sessions() as db:
        customer = db.scalar(select(Customer).where(Customer.username == user))
        assert (customer.bytes_in, customer.bytes_out) == (1000, 500)
        assert customer.online_seconds == 60
        nas = db.scalar(select(Nas).where(Nas.radius_source_address == NAS))
        # Start, one Interim and one Stop: a retransmission with a new Identifier/authenticator adds no receipt.
        assert db.scalar(select(func.count()).select_from(PacketReceipt).where(PacketReceipt.nas_id == nas.id)) == 3
        boot_before = nas.boot_id

    offs = _burst(url, "off", user, session_id, class_id)
    assert all(item["ok"] for item in offs)
    assert sum(1 for item in offs if not item["duplicate"]) == 1
    with sessions() as db:
        nas = db.scalar(select(Nas).where(Nas.radius_source_address == NAS))
        assert nas.boot_id == boot_before + 1
        assert db.scalar(select(func.count()).select_from(PacketReceipt).where(PacketReceipt.nas_id == nas.id)) == 4
    engine.dispose()
