"""Two copies of one AccountingPlus database: one served by the Python RADIUS path (the API's REST routes, exactly as FreeRADIUS calls
them today), one by the native PostgreSQL functions (called with the arguments the native FreeRADIUS site passes). Both get the same
fixture rows with the same ids, the same clock and the same session ids, so after the same packets every row must be identical.
"""
import itertools
import os
import uuid
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.engine import make_url

from ng.api.app import RADIUS_REST_ACCOUNTING_PATH, create_app
from ng.db import create_schema, make_engine, make_sessions
from ng.models import Customer, Group, Nas, RadiusCredential, Reseller
from ng.security.md4 import md4
from ng.security.passwords import hash_customer_password
from ng.security.secrets import MemorySecretStore

TOKEN = "parity-radius-token"
HEADERS = {"X-NG-Radius-Token": TOKEN}
_HASHES: dict[str, str] = {}


def nt(password: str) -> bytes:
    return md4(password.encode("utf-16-le"))


def sibling_databases(base_url: str, tag: str) -> tuple[str, str]:
    """Create two fresh databases next to the one NG_DATABASE_URL names (the role needs CREATEDB)."""
    url = make_url(base_url)
    admin = make_engine(base_url).execution_options(isolation_level="AUTOCOMMIT")
    names = []
    with admin.connect() as connection:
        for side in ("py", "nat"):
            name = f"{url.database}_{tag}_{side}"[:63]
            connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
            connection.execute(text(f'CREATE DATABASE "{name}"'))
            names.append(url.set(database=name).render_as_string(hide_password=False))
    admin.dispose()
    return names[0], names[1]


def drop_databases(base_url: str, urls) -> None:
    admin = make_engine(base_url).execution_options(isolation_level="AUTOCOMMIT")
    with admin.connect() as connection:
        for item in urls:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{make_url(item).database}" WITH (FORCE)'))
    admin.dispose()


class Clock:
    def __init__(self, start: datetime):
        self.now = start

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


class Pair:
    def __init__(self, py_url: str, nat_url: str, tmp_path, monkeypatch, start: datetime):
        self.clock = Clock(start)
        self.secrets = MemorySecretStore()
        self.app = create_app(py_url, TOKEN, secret_store=self.secrets, backup_dir=tmp_path / "backups", radius_rest_accounting=True)
        self.client = TestClient(self.app)
        self.py_engine = self.app.state.engine
        self.nat_engine = make_engine(nat_url)
        create_schema(self.nat_engine)
        with self.nat_engine.begin() as connection:
            connection.execute(text("CREATE SEQUENCE IF NOT EXISTS ng_test_ids"))
            connection.execute(text("CREATE OR REPLACE FUNCTION ng_radius.new_id() RETURNS text LANGUAGE sql VOLATILE AS "
                                    "$$ SELECT 'sess-' || lpad(nextval('ng_test_ids')::text, 6, '0') $$"))
            connection.execute(text("CREATE OR REPLACE FUNCTION ng_radius.now() RETURNS timestamptz LANGUAGE sql STABLE AS "
                                    "$$ SELECT current_setting('ng.test_now')::timestamptz $$"))
        counter = itertools.count(1)
        import ng.radius.bridge as bridge
        import ng.radius.service as service
        import ng.sessions.engine as engine
        clock = self.clock

        class _Frozen(datetime):
            @classmethod
            def now(cls, tz=None):
                return clock.now.astimezone(tz) if tz else clock.now.replace(tzinfo=None)

        monkeypatch.setattr(engine, "new_id", lambda: f"sess-{next(counter):06d}")
        monkeypatch.setattr(service, "utcnow", lambda: clock.now)
        monkeypatch.setattr(bridge, "datetime", _Frozen)
        self.sessions = {"py": make_sessions(self.py_engine), "nat": make_sessions(self.nat_engine)}

    def close(self):
        self.client.close()
        self.py_engine.dispose()
        self.nat_engine.dispose()

    # ---- fixtures written identically to both databases

    def add(self, *rows) -> None:
        for side, factory in self.sessions.items():
            with factory() as db, db.begin():
                for row in rows:
                    db.merge(_copy(row))

    def reseller(self, ident, parent=None, **values):
        values.setdefault("max_session_cap", -1)
        self.add(Reseller(id=ident, parent_id=parent, name=f"isp-{ident}", status=values.pop("status", "active"),
                          allowed_protocols=values.pop("allowed_protocols", '["sstp", "l2tp", "openvpn", "ikev2"]'), **values))

    def group(self, ident, reseller, **values):
        values.setdefault("session_cap", 1)
        self.add(Group(id=ident, reseller_id=reseller, name=f"group-{ident}",
                       protocols=values.pop("protocols", '["sstp", "l2tp", "openvpn", "ikev2"]'), **values))

    def customer(self, ident, reseller, group, username, password, **values):
        if password not in _HASHES:
            _HASHES[password] = hash_customer_password(password)
        ref = f"nt-{ident}"[:36]
        self.secrets._values[ref] = nt(password)
        self.add(Customer(id=ident, reseller_id=reseller, group_id=group, username=username, password_hash=_HASHES[password],
                          nt_hash_ref=ref, bytes_in=0, bytes_out=0, online_seconds=0, created_at=self.clock.now, **values))
        with self.sessions["nat"]() as db, db.begin():
            db.merge(RadiusCredential(customer_id=ident, nt_hash_ref=ref, nt_hash=nt(password), updated_at=self.clock.now))

    def nas(self, ident, address, **values):
        self.add(Nas(id=ident, name=f"nas-{ident}", radius_source_address=address, management_address=address,
                     secret_ref="none", boot_id=1, accounting_seen_boot=0, **values))

    def loose(self, *rows) -> None:
        """Rows of other subsystems the Multi-Login rule reads (WireGuard placements, panel clients, app sessions), without their parent rows."""
        for factory in self.sessions.values():
            with factory() as db, db.begin():
                db.execute(text("SET LOCAL session_replication_role = replica"))
                for row in rows:
                    db.merge(_copy(row))

    def sql(self, statement: str, **params) -> None:
        """An administrative change applied to both databases (what the panel would do between packets)."""
        for factory in self.sessions.values():
            with factory() as db, db.begin():
                db.execute(text(statement), params)

    # ---- the Python path, through the API routes FreeRADIUS calls today

    def py_auth(self, req: dict) -> dict:
        body = {"username": req["user"], "auth_type": "pap", "nas_ip": req["nas"], "password": req["password"],
                "acct_session_id": req.get("sid", ""), "calling_station_id": req.get("calling", ""),
                "authenticator_hex": req["authenticator"], "protocol": None}
        reply = self.client.post("/internal/radius/authorize", headers=HEADERS, json=body).json()
        if reply.get("decision") == "accept":
            return {"decision": "accept", "class": reply["class"], "session_timeout": reply.get("session_timeout"),
                    "idle_timeout": reply.get("idle_timeout"), "interim": reply.get("interim_seconds"), "reason": None}   # the accept reason is not on the wire
        return {"decision": "reject", "reason": reply.get("reason")}

    def py_acct(self, attrs: dict) -> str:
        body = {}
        for name, value in attrs.items():
            if name in {"Packet-Authentication-Vector", "Packet-Src-IP-Address"} or value is None:
                continue
            if name == "Class":
                value = "0x" + value.hex()
            if name == "Event-Timestamp":
                continue
            body[name] = {"value": [value]}
        body["Tmp-String-6"] = {"value": [attrs.get("Packet-Src-IP-Address", "")]}
        body["Tmp-String-7"] = {"value": [attrs.get("Packet-Authentication-Vector", "")]}
        body["Tmp-String-8"] = {"value": [str(attrs["Event-Timestamp"]) if attrs.get("Event-Timestamp") is not None else ""]}
        try:
            status = self.client.post(RADIUS_REST_ACCOUNTING_PATH, headers=HEADERS, json=body).status_code
        except Exception:                               # noqa: BLE001 - a server error is a refusal (FreeRADIUS sends no ACK)
            return "noack"
        return "ack" if status == 204 else "noack"

    # ---- the native path, called as the FreeRADIUS site calls it

    def _call(self, statement: str, params: dict):
        with self.nat_engine.begin() as connection:
            connection.execute(text("SELECT set_config('ng.test_now', :t, true)"), {"t": self.clock.now.isoformat()})
            return connection.execute(text(statement), params).scalar()

    def nat_auth(self, req: dict) -> dict:
        hexed = {"user": req["user"].encode().hex(), "nas": req["nas"], "src": req["nas"]}
        verdict = self._call("SELECT ng_radius.authorize(:user, :nas, :src, 'pap', NULL)", hexed)
        if verdict.startswith("reject:"):
            return {"decision": "reject", "reason": verdict.split(":", 1)[1]}
        assert verdict.startswith("ok:0x"), verdict
        if bytes.fromhex(verdict[5:]) != nt(req["password"]):
            reason = self._call("SELECT ng_radius.reject(:user, :nas, :src, 'pap', 'bad_credentials')", hexed)
            return {"decision": "reject", "reason": reason.split(":", 1)[1]}
        answer = self._call("SELECT ng_radius.admit(:user, :nas, :src, :sid, :calling, :auth, 'pap', NULL, 'master')",
                            {**hexed, "sid": req.get("sid", "").encode().hex(), "calling": req.get("calling", "").encode().hex(),
                             "auth": req["authenticator"]})
        parts = answer.split("|")
        if parts[0] == "accept":
            return {"decision": "accept", "class": parts[1], "session_timeout": int(parts[2]) if parts[2] else None,
                    "idle_timeout": int(parts[3]) if parts[3] else None, "interim": int(parts[4]), "reason": None}
        return {"decision": "reject", "reason": parts[1]}

    def nat_acct(self, attrs: dict) -> str:
        def hx(name):
            value = attrs.get(name)
            if value is None:
                return ""
            return (value if isinstance(value, bytes) else str(value).encode()).hex()

        def plain(name):
            value = attrs.get(name)
            return "" if value is None else str(value)
        params = {
            "status": plain("Acct-Status-Type"), "nas": plain("NAS-IP-Address"), "src": plain("Packet-Src-IP-Address"),
            "user": hx("User-Name"), "sid": hx("Acct-Session-Id"), "event": plain("Event-Timestamp"), "delay": plain("Acct-Delay-Time"),
            "in_oct": plain("Acct-Input-Octets"), "in_giga": plain("Acct-Input-Gigawords"), "out_oct": plain("Acct-Output-Octets"),
            "out_giga": plain("Acct-Output-Gigawords"), "auth": plain("Packet-Authentication-Vector"), "class": hx("Class"),
            "framed": plain("Framed-IP-Address"), "calling": hx("Calling-Station-Id"), "called": hx("Called-Station-Id"),
            "port_id": hx("NAS-Port-Id"), "connect": hx("Connect-Info"), "port_type": plain("NAS-Port-Type"), "service": plain("Service-Type"),
        }
        try:
            result = self._call(
                "SELECT ng_radius.accounting(:status, :nas, :src, :user, :sid, :event, :delay, :in_oct, :in_giga, :out_oct, :out_giga, "
                ":auth, :class, :framed, :calling, :called, :port_id, :connect, :port_type, :service)", params)
        except Exception:                               # noqa: BLE001 - an error is a refusal: no ACK, nothing committed
            return "noack"
        return "ack" if result.startswith("ok:") else "noack"

    # ---- comparison

    def snapshot(self, side: str) -> dict:
        queries = {
            "customers": "SELECT id, bytes_in, bytes_out, online_seconds, coalesce(renewal_used, 0), first_login_at, status FROM customers ORDER BY id",
            "sessions": "SELECT id, customer_id, nas_id, boot_id, acct_session_id, attempt_key, state, username, billed_in, billed_out, gen_in, gen_out, "
                        "counter_generation, last_event_at, started_at, stopped_at, close_reason, alarm, disconnect_status, disconnect_attempts, "
                        "framed_ip, calling_station_id, access_protocol, service_class, leased_at FROM sessions ORDER BY id",
            "buckets": "SELECT customer_id, period, kind, used, period_start, next_reset_at FROM quota_buckets ORDER BY customer_id, period, kind",
            "receipts": "SELECT fingerprint, nas_id FROM packet_receipts ORDER BY fingerprint",
            "audit": "SELECT action, target_type, coalesce(target_id, ''), detail FROM audit_events "
                     "WHERE action LIKE 'radius.%' OR action LIKE 'quota.%' OR action LIKE 'concurrency.%' ORDER BY action, coalesce(target_id, ''), detail",
            "nas": "SELECT id, boot_id, accounting_seen_boot FROM nas ORDER BY id",
        }
        engine = self.py_engine if side == "py" else self.nat_engine
        with engine.connect() as connection:
            return {name: [tuple(row) for row in connection.execute(text(query)).all()] for name, query in queries.items()}

    def assert_same(self, label: str = "") -> None:
        py, nat = self.snapshot("py"), self.snapshot("nat")
        for name in py:
            if py[name] != nat[name]:
                only_py = [row for row in py[name] if row not in nat[name]]
                only_nat = [row for row in nat[name] if row not in py[name]]
                raise AssertionError(f"{label} {name} differs\n python only: {only_py[:6]}\n native only: {only_nat[:6]}")


def _copy(row):
    """A fresh instance per database (an ORM object belongs to one session)."""
    table = row.__table__
    return type(row)(**{column.key: getattr(row, column.key) for column in table.columns if getattr(row, column.key) is not None})


def authenticator() -> str:
    return "0x" + uuid.uuid4().hex


def epoch(moment: datetime) -> int:
    return int(moment.astimezone(timezone.utc).timestamp())


def database_url():
    return os.environ.get("NG_DATABASE_URL", "")
