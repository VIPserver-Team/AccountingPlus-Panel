"""The accounting packet is the most frequent request the API serves (one per customer every Interim). These pin the work one packet does, so the savings stay and the behaviour does not move:
the group is read once, the quota buckets in one query, only the newest closed session's alarm is read, and a bucket created inside the transaction is found by the next lookup."""
from datetime import timedelta

import pytest
from sqlalchemy import event, select

from ng.db import create_schema, make_engine, make_sessions
from ng.domain.admission import latest_usage_unverified
from ng.domain.directory import Directory
from ng.domain.quotas import apply_usage, period_exhausted
from ng.models import Customer, Group, QuotaBucket, RadiusSession
from ng.radius.service import RadiusPolicy
from ng.security.secrets import MemorySecretStore
from ng.sessions.sql import SqlStore
from ng.sessions.types import AcctPacket
from ng.timeutil import utcnow

NAS = "203.0.113.61"


class Rig:
    def __init__(self, tmp_path):
        self.engine = make_engine("sqlite:///" + str(tmp_path / "hot.sqlite"))
        create_schema(self.engine)
        self.sessions = make_sessions(self.engine)
        secrets = MemorySecretStore()
        directory = Directory(self.sessions, secrets)
        self.owner = directory.create_admin("hot-owner", "hot-owner-password", "owner")
        self.isp = directory.create_reseller(self.owner, "hot-isp", None, 3, ["sstp"])
        self.plain = directory.create_group(self.owner, self.isp.id, "plain", 2, ["sstp"], traffic_quota_bytes=10**12)
        self.periodic = directory.create_group(self.owner, self.isp.id, "periodic", 2, ["sstp"], traffic_quota_bytes=10**12)
        with self.sessions() as db, db.begin():
            row = db.get(Group, self.periodic.id)
            row.daily_bytes, row.monthly_bytes = 10**9, 10**10
        directory.register_nas(self.owner, "hot-nas", NAS, NAS, "hot-nas-secret")
        self.directory = directory
        self.policy = RadiusPolicy(SqlStore(self.sessions), secrets)
        self.statements: list[str] = []
        self.clock = utcnow()
        self.counters: dict[str, int] = {}

        @event.listens_for(self.engine, "before_cursor_execute")
        def record(conn, cursor, statement, parameters, context, executemany):
            self.statements.append(" ".join(statement.split()))

    def customer(self, name, group):
        self.directory.create_customer(self.owner, self.isp.id, group.id, name, "hot-password-1")
        self.counters[name] = 0
        self.send(name, "Start")

    def send(self, name, status="Interim-Update", grow=1000):
        self.clock += timedelta(seconds=20)
        self.counters[name] += 0 if status == "Start" else grow
        packet = AcctPacket(status, "", name, f"sid-{name}", self.clock, self.counters[name], 0, self.counters[name] * 2, 0,
                            authenticator_hex=f"h-{name}-{self.clock.timestamp()}", packet_id=1)
        self.statements.clear()
        return self.policy.accounting(packet, NAS)

    def count(self, needle):
        return sum(1 for s in self.statements if needle in s)


@pytest.fixture()
def rig(tmp_path):
    return Rig(tmp_path)


def test_an_interim_reads_the_group_once(rig):
    rig.customer("alice", rig.plain)
    assert rig.send("alice")["ok"]
    assert rig.count("FROM groups") == 1, rig.statements          # it used to be read a second time after the engine ran (the identity map holds unmodified objects weakly)


def test_an_interim_reads_the_quota_buckets_in_one_query_and_bills_them(rig):
    rig.customer("bella", rig.periodic)
    for _ in range(3):
        assert rig.send("bella")["ok"]
    assert rig.send("bella", grow=500)["ok"]
    assert rig.count("FROM quota_buckets") == 1, rig.statements   # daily and monthly were read twice each (period check, then usage): four queries
    with rig.sessions() as db:
        used = {(b.period, b.kind): b.used for b in db.scalars(select(QuotaBucket))}
    assert used == {("daily", "traffic"): 1000 * 3 * 3 + 500 * 3, ("monthly", "traffic"): 1000 * 3 * 3 + 500 * 3}      # in + out per Interim: 3000 for each 1000 grown, 1500 for 500
    with rig.sessions() as db:
        assert db.scalar(select(Customer.bytes_in).where(Customer.username == "bella")) == 3500


def test_only_the_newest_closed_sessions_alarm_counts_and_only_that_value_is_read(rig):
    rig.customer("cara", rig.plain)
    other = "dave"
    rig.customer(other, rig.plain)
    with rig.sessions() as db, db.begin():
        customer_id = db.scalar(select(Customer.id).where(Customer.username == "cara"))
        dave_id = db.scalar(select(Customer.id).where(Customer.username == other))
        template = db.scalar(select(RadiusSession).where(RadiusSession.customer_id == customer_id))
        now = utcnow()

        def closed(owner, age_hours, alarm, name):
            db.add(RadiusSession(id=name, nas_id=template.nas_id, customer_id=owner, boot_id=template.boot_id, acct_session_id=name, attempt_key=name, state="closed",
                                 username="x", billed_in=0, billed_out=0, gen_in=0, gen_out=0, counter_generation=1, stopped_at=now - timedelta(hours=age_hours), alarm=alarm,
                                 disconnect_status="none", disconnect_attempts=0, service_class="master"))
        closed(customer_id, 5, "usage_unverified", "old-unverified")
        closed(customer_id, 1, None, "new-clean")
        closed(dave_id, 2, "usage_unverified", "dave-unverified")
    with rig.sessions() as db:
        assert latest_usage_unverified(db, customer_id) is False              # the older unverified one is history: the newest closed session was verified
        assert latest_usage_unverified(db, dave_id) is True                    # another customer's newest closed session is unverified
        assert latest_usage_unverified(db, "nobody") is False
        rig.statements.clear()
        latest_usage_unverified(db, customer_id)
        asked = [s for s in rig.statements if "FROM sessions" in s]
        assert len(asked) == 1 and asked[0].startswith("SELECT sessions.alarm ") and "LIMIT" in asked[0], asked
    with rig.sessions() as db, db.begin():
        closed(customer_id, 0, "usage_unverified", "newest-unverified")
        db.flush()
        assert latest_usage_unverified(db, customer_id) is True


def test_a_bucket_created_in_the_transaction_is_found_by_the_next_lookup_and_not_inserted_twice(rig):
    rig.customer("erin", rig.periodic)
    with rig.sessions() as db, db.begin():
        customer = db.scalar(select(Customer).where(Customer.username == "erin"))
        group = db.get(Group, customer.group_id)
        for row in db.scalars(select(QuotaBucket).where(QuotaBucket.customer_id == customer.id)).all():
            db.delete(row)
    with rig.sessions() as db, db.begin():
        customer = db.scalar(select(Customer).where(Customer.username == "erin"))
        group = db.get(Group, customer.group_id)
        db.info["bucket_cache"] = {"loaded": set(), "rows": {}}
        now = utcnow()
        assert period_exhausted(db, customer, group, now, reset=True) is False      # creates the daily and monthly buckets
        assert apply_usage(db, customer, group, 123, 0, now) is None                # finds the same two objects instead of creating them again
        assert len(db.info["bucket_cache"]["rows"]) == 2
    with rig.sessions() as db:
        assert sorted((b.period, b.used) for b in db.scalars(select(QuotaBucket).where(QuotaBucket.kind == "traffic"))) == [("daily", 123), ("monthly", 123)]


def test_the_bucket_cache_lives_only_as_long_as_the_accounting_transaction(rig):
    with rig.policy.store.atomic():
        db = rig.policy.store._db
        assert "bucket_cache" not in db.info
        with rig.policy._bucket_cache():
            assert db.info["bucket_cache"] == {"loaded": set(), "rows": {}}
        assert "bucket_cache" not in db.info
    rig.customer("fred", rig.periodic)
    assert rig.send("fred")["ok"]
    with rig.sessions() as db:
        assert "bucket_cache" not in db.info                                         # a later transaction never sees an earlier one's buckets
