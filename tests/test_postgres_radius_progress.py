"""Accounting commit stalls must stay confined to the affected session."""
from concurrent.futures import ThreadPoolExecutor, TimeoutError
from dataclasses import replace
from datetime import timedelta
import json
import os
from threading import Event, local

import pytest
from sqlalchemy import select, text

from ng.db import create_schema, make_engine, make_sessions
from ng.domain.directory import Directory
from ng.models import AuditEvent, Customer, RadiusSession
from ng.radius.disconnect_packet import DisconnectReply
from ng.radius.service import AuthRequest, RadiusPolicy
from ng.security.secrets import MemorySecretStore
from ng.sessions.sql import SqlStore
from ng.sessions.types import AcctPacket
from ng.timeutil import utcnow


@pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")
def test_an_accounting_commit_stall_does_not_block_an_unrelated_session(monkeypatch):
    engine = make_engine(os.environ["NG_DATABASE_URL"])
    create_schema(engine)
    sessions = make_sessions(engine)
    secrets = MemorySecretStore()
    directory = Directory(sessions, secrets)
    owner = directory.create_admin("postgres-progress", "fixture-password", "owner")
    isp = directory.create_reseller(owner, "progress-isp", None, 1, ["sstp"])
    group = directory.create_group(owner, isp.id, "progress-group", 1, ["sstp"])
    nas_ip = "203.0.113.72"
    directory.register_nas(owner, "progress-nas", nas_ip, nas_ip, "fixture-nas-secret")
    policy = RadiusPolicy(SqlStore(sessions), secrets)
    now = utcnow()
    classes = {}

    def send(user, index):
        start = index == 1
        return policy.accounting(AcctPacket(
            "Start" if start else "Interim-Update", "", user, f"nas-{user}",
            now + timedelta(seconds=index), 0 if start else 1000, 0, 0, 0,
            authenticator_hex=f"progress-{user}-{index}", packet_id=index, class_id=classes[user],
        ), nas_ip)

    for user in ("slow", "independent"):
        directory.create_customer(owner, isp.id, group.id, user, "fixture-password")
        response = policy.authorize(AuthRequest(user, "pap", nas_ip, "fixture-password",
                                                acct_session_id=f"nas-{user}", protocol="sstp"))
        assert response["decision"] == "accept"
        classes[user] = response["class"]
        assert send(user, 1)["state"] == "open"

    reached_commit, release_commit, same_started = Event(), Event(), Event()
    worker = local()
    do_commit = engine.dialect.do_commit

    def commit(connection):
        if getattr(worker, "pause", False):
            reached_commit.set()
            assert release_commit.wait(10)
        do_commit(connection)

    monkeypatch.setattr(engine.dialect, "do_commit", commit)

    def slow():
        worker.pause = True
        try:
            return send("slow", 2)
        finally:
            worker.pause = False

    def same_packet():
        same_started.set()
        return send("slow", 2)

    with ThreadPoolExecutor(max_workers=3) as pool:
        first = pool.submit(slow)
        try:
            assert reached_commit.wait(5)
            duplicate = pool.submit(same_packet)
            assert same_started.wait(5)
            unrelated = pool.submit(send, "independent", 2)
            result = unrelated.result(timeout=3)
            assert result["ok"] and not result["duplicate"]
            with pytest.raises(TimeoutError):
                duplicate.result(timeout=0.1)
        finally:
            release_commit.set()
        assert first.result()["ok"] and duplicate.result()["duplicate"]

    with sessions() as db:
        assert dict(db.execute(select(Customer.username, Customer.bytes_in)).all()) == {
            "independent": 1000, "slow": 1000,
        }
    engine.dispose()


@pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")
def test_accounting_stop_can_commit_before_the_automatic_disconnect_ack(monkeypatch):
    engine = make_engine(os.environ["NG_DATABASE_URL"])
    try:
        create_schema(engine)
        sessions = make_sessions(engine)
        secrets = MemorySecretStore()
        directory = Directory(sessions, secrets)
        owner = directory.create_admin("postgres-disconnect", "fixture-password", "owner")
        isp = directory.create_reseller(owner, "disconnect-isp", None, 1, ["sstp"])
        group = directory.create_group(owner, isp.id, "disconnect-group", 1, ["sstp"])
        customer = directory.create_customer(owner, isp.id, group.id, "disconnect-user", "fixture-password")
        nas_ip = "203.0.113.73"
        accounting_id = "postgres-disconnect-session"
        directory.register_nas(owner, "disconnect-nas", nas_ip, nas_ip, "fixture-nas-secret", disconnect_port=3799)
        policy = RadiusPolicy(SqlStore(sessions), secrets)
        reply = policy.authorize(AuthRequest(customer.username, "pap", nas_ip, "fixture-password",
                                             acct_session_id=accounting_id, protocol="sstp"))
        start = AcctPacket("Start", "", customer.username, accounting_id, utcnow(),
                           class_id=reply["class"], packet_id=1)
        assert policy.accounting(start, nas_ip)["state"] == "open"
        directory.disable_customer(owner, customer.id)
        interim = replace(start, status="Interim-Update", packet_id=2, input_octets=100,
                          event_at=start.event_at + timedelta(seconds=1))
        stop = replace(start, status="Stop", packet_id=3, input_octets=200,
                       event_at=start.event_at + timedelta(seconds=2))

        with ThreadPoolExecutor(max_workers=1) as pool:
            def nas_exchange(_secret, username, acct_session_id, host, port):
                assert (username, acct_session_id, host, port) == (customer.username, accounting_id, nas_ip, 3799)
                assert pool.submit(policy.accounting, stop, nas_ip).result(timeout=5)["state"] == "closed"
                return DisconnectReply(41)

            monkeypatch.setattr("ng.radius.service.exchange_disconnect", nas_exchange)
            assert policy.accounting(interim, nas_ip)["disconnect_requested"]

        with sessions() as db:
            row = db.get(RadiusSession, reply["class"])
            assert (row.state, row.close_reason, row.disconnect_attempts, row.billed_in) == (
                "closed", "accounting_stop", 1, 200,
            )
            audit = db.scalar(select(AuditEvent.detail).where(
                AuditEvent.action == "radius.disconnect_result", AuditEvent.target_id == customer.id))
            assert json.loads(audit) == {"session": row.id, "result": "ack", "error_cause": None}
    finally:
        engine.dispose()


@pytest.mark.skipif(not os.environ.get("NG_DATABASE_URL"), reason="NG_DATABASE_URL is not set")
def test_checkout_replaces_a_stale_postgres_connection():
    url = os.environ["NG_DATABASE_URL"]
    engine, control = make_engine(url), make_engine(url)
    try:
        assert engine.dialect.name == "postgresql"
        with engine.connect() as conn:
            old_pid = conn.scalar(text("SELECT pg_backend_pid()"))
        with control.connect() as conn:
            assert conn.scalar(text("SELECT pg_backend_pid()")) != old_pid
            assert conn.scalar(text("SELECT pg_terminate_backend(:pid, 5000)"), {"pid": old_pid})
        with engine.connect() as conn:
            assert conn.scalar(text("SELECT pg_backend_pid()")) != old_pid
    finally:
        engine.dispose()
        control.dispose()
