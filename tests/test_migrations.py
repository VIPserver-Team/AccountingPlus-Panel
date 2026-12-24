"""Schema version 2 is a label. Column presence is decided by the migration rows."""
import json

import pytest
from sqlalchemy import inspect, text

from ng.db import make_engine
from ng.migrate import HEAD, MigrationError, migrate


def test_fresh_database_records_every_migration_once():
    engine = make_engine("sqlite://")
    first = migrate(engine)
    second = migrate(engine)
    assert first == [
        "baseline", "customer_quota", "customer_archive", "ras_adapter", "ibsng_import",
        "ibsng_identity", "ibsng_hierarchy", "ibsng_charge", "session_protocol",
        "service_assignment", "group_policy", "operations_monitor",
        "telegram_admin_bot", "client_api", "subscription_delivery",
        "client_allowlist", "wallet_ledger", "wireguard_write_approval", "tunnel_egress", "server_management",
        "server_domain_setup", "group_egress", "tunnel_preference", "wireguard_shared_ha", "business_entitlements",
        "group_description", "wireguard_api_transport", "telegram_isp_bots", "telegram_egress", "owner_root", "group_catalog",
        "openvpn_profiles", "nas_management", "session_lease_clock", "wireguard_server_prepare", "tunnel_failover_policy", "panel_route_policy", "tunnel_enabled", "ledger_context", "service_overrides", "dashboard_preferences", "batch_receipts", "telegram_commerce", "customer_links", "portal_servers_guides", "client_devices", "concurrency_policy", "concurrency_peer_control", "shared_usage", "customer_search_bulk", "advanced_unlock", "service_exceptions", "telegram_panel_settings", "telegram_customer_bindings", "telegram_wireguard_only", "panel_api_state", "server_assignments", "scoped_enforcement", "presence_reset", "sanaei_operations", "native_radius", "receipt_retention", "audit_target_index", "customer_wallet", "agency", "agency_phone_orders", "agency_extras", "lifecycle",
    ]
    assert second == []
    names = {column["name"] for column in inspect(engine).get_columns("customers")}
    assert {"quota_mode", "traffic_quota_bytes", "archived_at", "credit_units", "owner_admin_id"} <= names
    sessions = {column["name"] for column in inspect(engine).get_columns("sessions")}
    assert "access_protocol" in sessions and "leased_at" in sessions
    with engine.connect() as connection:
        head = connection.execute(text("SELECT value FROM schema_meta WHERE key = 'schema_version'")).scalar()
    assert head == HEAD


def test_schema_label_2_does_not_skip_missing_columns():
    engine = make_engine("sqlite://")
    migrate(engine)
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE customers DROP COLUMN quota_mode"))
        connection.execute(text("ALTER TABLE customers DROP COLUMN traffic_quota_bytes"))
        connection.execute(text("ALTER TABLE customers DROP COLUMN archived_at"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version IN (2, 3)"))
        connection.execute(text("UPDATE schema_meta SET value = '2' WHERE key = 'schema_version'"))
    migrate(engine)
    names = {column["name"] for column in inspect(engine).get_columns("customers")}
    assert {"quota_mode", "traffic_quota_bytes", "archived_at", "archive_reason"} <= names
    with engine.connect() as connection:
        count = connection.execute(text("SELECT COUNT(*) FROM customers")).scalar()
        head = connection.execute(text("SELECT value FROM schema_meta WHERE key = 'schema_version'")).scalar()
    assert count == 0 and head == HEAD


def test_changed_checksum_stops_without_rebuilding():
    engine = make_engine("sqlite://")
    migrate(engine)
    with engine.begin() as connection:
        connection.execute(text("UPDATE schema_migrations SET checksum = '0' WHERE version = 2"))
        connection.execute(text("INSERT INTO customers (id, reseller_id, group_id, username, status, credit_units, password_hash, nt_hash_ref, bytes_in, bytes_out, online_seconds, created_at) VALUES ('keep', 'r', 'g', 'kept', 'active', 0, 'h', 'n', 0, 0, 0, '2026-01-01')"))
    try:
        migrate(engine)
    except MigrationError as exc:
        assert "checksum_mismatch" in str(exc)
    else:
        raise AssertionError("checksum mismatch was ignored")
    with engine.connect() as connection:
        kept = connection.execute(text("SELECT username FROM customers")).scalar()
    assert kept == "kept"


def test_every_schema_head_can_be_backed_up_and_restored():
    """A new migration must also be listed as a restorable backup version, or backups taken after it are unusable."""
    from ng.backup.archive import COMPATIBLE
    assert HEAD in COMPATIBLE


def test_owner_root_migration_adds_a_zero_default_column_and_changes_no_row():
    """Schema 29 -> 30: every existing ISP stays an ordinary ISP (owner_root 0); nothing else is rewritten."""
    engine = make_engine("sqlite://")
    migrate(engine)
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO resellers (id, name, status, max_session_cap, wallet_units, allowed_protocols, created_at) "
                                "VALUES ('r1', 'kept', 'active', 2, 0, '[]', '2026-01-01 00:00:00')"))
        connection.execute(text("ALTER TABLE resellers DROP COLUMN owner_root"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = 30"))
        connection.execute(text("UPDATE schema_meta SET value = '29' WHERE key = 'schema_version'"))
    assert "owner_root" not in {column["name"] for column in inspect(engine).get_columns("resellers")}
    assert migrate(engine) == ["owner_root"]
    assert "owner_root" in {column["name"] for column in inspect(engine).get_columns("resellers")}
    with engine.connect() as connection:
        row = connection.execute(text("SELECT name, owner_root FROM resellers WHERE id = 'r1'")).one()
        head = connection.execute(text("SELECT value FROM schema_meta WHERE key = 'schema_version'")).scalar()
    assert tuple(row) == ("kept", 0) and head == HEAD
    assert migrate(engine) == []


@pytest.mark.parametrize("automatic", [True, False])
def test_schema_55_retires_telegram_l2tp_and_preserves_wireguard_and_history(automatic):
    from sqlalchemy.orm import sessionmaker

    from ng.models import AuditEvent, TelegramBot, TelegramEgress
    from ng.security.secrets import MemorySecretStore
    from ng.telegram.egress import Egress

    engine = make_engine("sqlite://")
    migrate(engine)
    with engine.begin() as connection:
        connection.execute(text("DELETE FROM schema_migrations WHERE version = 55"))
        connection.execute(text("UPDATE schema_meta SET value = '54' WHERE key = 'schema_version'"))
    secrets = MemorySecretStore()
    references = {method: secrets.put(method.encode()) for method in ("l2tp", "wireguard", "wireguard-selected")}
    sessions = sessionmaker(engine)
    wireguard = {"method": "wireguard", "name": "Kept", "public": {"endpoint_host": "kept.invalid"},
                 "secret_ref": references["wireguard"], "updated_at": "fixture"}
    selected = {"public": wireguard["public"], "catalog_id": "kept", "secret_ref": references["wireguard-selected"]}
    retired = {"method": "l2tp", "name": "Retired", "public": {}, "secret_ref": references["l2tp"]}
    policy = [{"id": method, "enabled": enabled} for method, enabled in (("l2tp", True), ("wireguard", True), ("direct", True))]
    stored = {"l2tp": {"catalog_id": "retired", "secret_ref": references["l2tp"]},
              "wireguard": selected, "catalog": {"kept": wireguard, "retired": retired},
              "connection_mode": {"automatic": automatic, "preferred": "l2tp"}}
    history = {"failures": [{"path": "l2tp", "error": "historical"}],
               "switches": [{"from": "wireguard", "to": "l2tp"}],
               "last_switch": {"from": "wireguard", "to": "l2tp"},
               "last_ok_path": "l2tp", "last_ok_at": "2026-11-24T00:00:00Z"}
    state = {"active": "l2tp", **history, "tests": {"wireguard": {"ok": True}, "l2tp": {"ok": True}}}
    pinned = {"mode": "emergency", "profile_id": "retired", "fail_closed": True}
    fallback = {**pinned, "mode": "traffic_exit", "fail_closed": False}
    kept = {**pinned, "profile_id": "kept"}
    with sessions.begin() as db:
        db.add(TelegramEgress(id="default", policy_json=json.dumps(policy), profiles_json=json.dumps(stored), state_json=json.dumps(state)))
        for ident, profile in (("retired", pinned), ("fallback", fallback), ("kept", kept)):
            db.add(TelegramBot(id=ident, connectivity_json=json.dumps(profile)))
        db.add(AuditEvent(id="fixture", actor_id="owner", action="telegram.egress.l2tp", target_type="telegram_egress",
                          target_id="default", detail="historical"))

    assert migrate(engine) == ["telegram_wireguard_only"]
    assert migrate(engine) == []
    with sessions() as db:
        row = db.get(TelegramEgress, "default")
        assert json.loads(row.policy_json) == policy[1:]
        assert json.loads(row.profiles_json) == {
            "wireguard": selected, "catalog": {"kept": wireguard},
            "connection_mode": {"automatic": automatic, "preferred": None},
        }
        assert json.loads(row.state_json) == {**history, "tests": {"wireguard": {"ok": True}}}
        assert json.loads(db.get(TelegramBot, "retired").connectivity_json) == {**pinned, "profile_id": None}
        assert json.loads(db.get(TelegramBot, "fallback").connectivity_json) == {**fallback, "profile_id": None}
        assert json.loads(db.get(TelegramBot, "kept").connectivity_json) == kept
        assert db.get(AuditEvent, "fixture").detail == "historical"
    assert set(secrets.names()) == set(references.values())

    egress = Egress(sessions, secrets)
    assert egress.enabled_order() == (["wireguard", "direct"] if automatic else [])
    assert egress.bot_paths({**pinned, "profile_id": None}) == []
    assert egress.bot_paths({**fallback, "profile_id": None}) == ([("wireguard", None), ("direct", None)] if automatic else [])
    assert egress.bot_paths(kept) == ([("wireguard", egress.profile_generation(selected))] if automatic else [])


def test_schema_56_adds_the_api_state_column_empty_and_changes_no_panel():
    """Schema 55 -> 56: every existing panel keeps its row and credential reference; api_state is empty (nothing proved) for all of them."""
    engine = make_engine("sqlite://")
    migrate(engine)
    with engine.begin() as connection:
        connection.execute(text("INSERT INTO ras_endpoints (id, kind, name, endpoint, status, credential_ref, last_error, qualification, created_at, origin, route_mode, route_candidates) "
                                "VALUES ('p1', 'shahan', 'kept', 'https://panel.test/', 'unverified', 'ref-1', '', 'unverified', '2026-01-01 00:00:00', 'existing', '', '')"))
        connection.execute(text("ALTER TABLE ras_endpoints DROP COLUMN api_state"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version = 56"))
        connection.execute(text("UPDATE schema_meta SET value = '55' WHERE key = 'schema_version'"))
    assert "api_state" not in {column["name"] for column in inspect(engine).get_columns("ras_endpoints")}
    assert migrate(engine) == ["panel_api_state"]
    with engine.connect() as connection:
        row = connection.execute(text("SELECT name, credential_ref, qualification, api_state FROM ras_endpoints WHERE id = 'p1'")).one()
        head = connection.execute(text("SELECT value FROM schema_meta WHERE key = 'schema_version'")).scalar()
    assert tuple(row) == ("kept", "ref-1", "unverified", "") and head == HEAD
    assert migrate(engine) == []

def test_schema_58_requires_a_scope_without_interrupting_lease_sweep():
    engine = make_engine("sqlite://")
    migrate(engine)
    with engine.begin() as connection:
        connection.execute(text("ALTER TABLE ops_jobs DROP COLUMN scope_json"))
        connection.execute(text("DELETE FROM schema_migrations WHERE version=58"))
        connection.execute(text("UPDATE schema_meta SET value='57' WHERE key='schema_version'"))
        connection.execute(text("""
            INSERT INTO ops_jobs (name, enabled, interval_seconds, last_status, last_detail)
            VALUES ('ras_reconcile', 1, 900, 'ok', ''), ('lease_sweep', 1, 30, 'ok', '')
        """))
    assert migrate(engine) == ["scoped_enforcement"]
    with engine.connect() as connection:
        assert connection.execute(text("SELECT name, enabled, scope_json FROM ops_jobs ORDER BY name")).all() == [
            ("lease_sweep", 1, "{}"), ("ras_reconcile", 0, "{}")]
    assert migrate(engine) == []
