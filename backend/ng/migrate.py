"""Forward-only schema migrations.

`schema_meta.schema_version` is only the head label. A value of ``2`` does not
mean the quota columns exist. Each step checks the live columns and is recorded
with a checksum. Applied SQL is never edited in place: a checksum mismatch
stops startup instead of replaying or rebuilding the database.
"""

import hashlib
from contextlib import contextmanager
from datetime import datetime, timezone

from sqlalchemy import DateTime, bindparam, inspect, text

HEAD = "68"

_QUOTA = "add customers.quota_mode varchar(16) and customers.traffic_quota_bytes bigint when missing"
_ARCHIVE = "add customers.archived_at and customers.archive_reason when missing"
_RAS = "add ras credential columns and ras_assignments when missing"
_IMPORT = "add import_batches, import_links, and import_archive when missing"
_IDENTITY = "add recoverable credentials, creation batches, group attributes, admin ISP ownership, and permission values when missing"
_HIERARCHY = "add admin parent, customer owner, and group owner when missing"
_CHARGE = "add renewal allowance, charge provenance, and original IBSng status when missing"
_PROTOCOL = "add sessions.access_protocol varchar(16) when missing"
_ASSIGNMENT = "add per-backend remote id, provisioning, online, traffic, and readback columns when missing"
_GROUP_POLICY = "add an explicit group quota mode and assignment policy state without rewriting stored groups"
_OPERATIONS = "add ops_jobs, ops_runs, ops_alerts, and ops_locks when missing"
_TELEGRAM = "add the Telegram administration bot tables when missing"
_CLIENT_API = "add client_settings, client_sessions, client_refresh, client_limits, and client_intents when missing"
_DELIVERY = "add client_subscriptions when missing"
_ALLOWLIST = "add client_settings.restricted (default 1) and allowlist_json when missing"
_WALLET = "extend wallet_ledger (kind, reference, memo, idempotency key, actor, customer, counterparty), add resellers.credit_limit money_settings, price_rules, and billing_operations when missing"
_TUNNEL = "create tunnel_servers, tunnels and ras_routes (egress tunnels and per-assignment routes) when missing"
_MANAGE = "add server connection fields, the panel-over-SSH link, endpoint default routes, selected-inbound assignments, remote_settings, remote_jobs and ras_inbound_routes when missing"
_DOMAIN = "create server_domains (public domain and certificate state per server) and server_setups (One-Click Setup profile and last run) when missing"
_EGRESS = "create group_egress (a group's ordered tunnels) and add ras_inbound_routes.candidates and switched_at (the ordered tunnels a managed route follows, and when it last moved) when missing"
_PREFERENCE = "add tunnels.distance and tunnels.ping_check (the order of the tunnels of one server pair, and whether automatic selection may use one) when missing"
_WGWRITE = "add wg_servers.write_approved_at, write_approved_by and write_scope (a router is written only after the Owner approved it) when missing"
_BASELINE = "create missing tables from the current models; never drop or recreate a database"


class MigrationError(RuntimeError):
    pass


class _Step:
    def __init__(self, version: int, name: str, body: str, apply):
        self.version = version
        self.name = name
        self.body = body
        self.apply = apply
        self.checksum = hashlib.sha256(f"{version}:{name}:{body}".encode()).hexdigest()


def _add_column(connection, table: str, name: str, ddl: str) -> None:
    present = {column["name"] for column in inspect(connection).get_columns(table)}
    if name in present:
        return
    connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


def _baseline(connection) -> None:
    from ng.models import Base
    Base.metadata.create_all(bind=connection)


def _quota(connection) -> None:
    if not inspect(connection).has_table("customers"):
        return
    _add_column(connection, "customers", "quota_mode", "VARCHAR(16)")
    _add_column(connection, "customers", "traffic_quota_bytes", "BIGINT")


def _archive(connection) -> None:
    if not inspect(connection).has_table("customers"):
        return
    when = "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "DATETIME"
    _add_column(connection, "customers", "archived_at", when)
    _add_column(connection, "customers", "archive_reason", "VARCHAR(64)")


def _ras(connection) -> None:
    if inspect(connection).has_table("ras_endpoints"):
        _add_column(connection, "ras_endpoints", "credential_ref", "VARCHAR(36)")
        _add_column(connection, "ras_endpoints", "last_error", "VARCHAR(200)")
        _add_column(connection, "ras_endpoints", "qualification", "VARCHAR(32)")
    from ng.models import RasAssignment
    RasAssignment.__table__.create(bind=connection, checkfirst=True)


def _ibsng_import(connection) -> None:
    from ng.models import ImportArchive, ImportBatch, ImportLink
    ImportBatch.__table__.create(bind=connection, checkfirst=True)
    ImportLink.__table__.create(bind=connection, checkfirst=True)
    ImportArchive.__table__.create(bind=connection, checkfirst=True)


def _identity(connection) -> None:
    if inspect(connection).has_table("admins"):
        _add_column(connection, "admins", "home_reseller_id", "VARCHAR(36)")
    if inspect(connection).has_table("admin_grants"):
        _add_column(connection, "admin_grants", "perm_value", "TEXT")
    from ng.models import CreationBatch, CreationMember, CustomerCredential, GroupAttribute
    CustomerCredential.__table__.create(bind=connection, checkfirst=True)
    CreationBatch.__table__.create(bind=connection, checkfirst=True)
    CreationMember.__table__.create(bind=connection, checkfirst=True)
    GroupAttribute.__table__.create(bind=connection, checkfirst=True)


def _charge(connection) -> None:
    if inspect(connection).has_table("groups"):
        _add_column(connection, "groups", "renewal_bytes", "BIGINT")
        _add_column(connection, "groups", "charge_provenance", "TEXT")
    if inspect(connection).has_table("customers"):
        _add_column(connection, "customers", "monthly_override_bytes", "BIGINT")
        _add_column(connection, "customers", "renewal_used", "BIGINT DEFAULT 0")
        _add_column(connection, "customers", "source_status", "VARCHAR(32)")
        _add_column(connection, "customers", "source_locked", "INTEGER")


def _protocol(connection) -> None:
    if not inspect(connection).has_table("sessions"):
        return
    _add_column(connection, "sessions", "access_protocol", "VARCHAR(16)")


def _assignment(connection) -> None:
    if not inspect(connection).has_table("ras_assignments"):
        return
    when = "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "DATETIME"
    _add_column(connection, "ras_assignments", "remote_id", "VARCHAR(128) DEFAULT ''")
    _add_column(connection, "ras_assignments", "provisioning_state", "VARCHAR(32) DEFAULT 'pending'")
    _add_column(connection, "ras_assignments", "online_state", "VARCHAR(16) DEFAULT 'unknown'")
    _add_column(connection, "ras_assignments", "bytes_in", "BIGINT DEFAULT 0")
    _add_column(connection, "ras_assignments", "bytes_out", "BIGINT DEFAULT 0")
    _add_column(connection, "ras_assignments", "last_error", "VARCHAR(200) DEFAULT ''")
    _add_column(connection, "ras_assignments", "sync_revision", "INTEGER DEFAULT 0")
    _add_column(connection, "ras_assignments", "subscription_ref", "VARCHAR(36)")
    _add_column(connection, "ras_assignments", "last_readback", when)


def _group_policy(connection) -> None:
    if inspect(connection).has_table("groups"):
        _add_column(connection, "groups", "quota_mode", "VARCHAR(16)")
    if inspect(connection).has_table("ras_assignments"):
        _add_column(connection, "ras_assignments", "policy_state", "VARCHAR(32) DEFAULT ''")
    if inspect(connection).has_table("wg_peers"):
        _add_column(connection, "wg_peers", "policy_state", "VARCHAR(32) DEFAULT ''")


def _operations(connection) -> None:
    from ng.models import OpsAlert, OpsJob, OpsLock, OpsRun
    for model in (OpsJob, OpsRun, OpsAlert, OpsLock):
        model.__table__.create(bind=connection, checkfirst=True)


def _telegram(connection) -> None:
    from ng.models import (TelegramBinding, TelegramBot, TelegramPairing, TelegramPending, TelegramPref,
                           TelegramSent)
    for model in (TelegramBot, TelegramBinding, TelegramPairing, TelegramPref, TelegramSent, TelegramPending):
        model.__table__.create(bind=connection, checkfirst=True)


def _client_api(connection) -> None:
    from ng.models import ClientIntent, ClientLimit, ClientRefresh, ClientSession, ClientSettings
    for model in (ClientSettings, ClientSession, ClientRefresh, ClientLimit, ClientIntent):
        model.__table__.create(bind=connection, checkfirst=True)


def _delivery(connection) -> None:
    from ng.models import ClientSubscription
    ClientSubscription.__table__.create(bind=connection, checkfirst=True)


def _allowlist(connection) -> None:
    if inspect(connection).has_table("client_settings"):
        _add_column(connection, "client_settings", "restricted", "INTEGER DEFAULT 1")
        _add_column(connection, "client_settings", "allowlist_json", "TEXT DEFAULT '[]'")


def _wallet(connection) -> None:
    from ng.models import MoneySettings
    if inspect(connection).has_table("resellers"):
        _add_column(connection, "resellers", "credit_limit", "BIGINT DEFAULT 0")
    if inspect(connection).has_table("wallet_ledger"):
        for name, ddl in (("kind", "VARCHAR(16) DEFAULT 'adjustment'"), ("reference", "VARCHAR(128) DEFAULT ''"),
                          ("memo", "VARCHAR(500) DEFAULT ''"), ("idempotency_key", "VARCHAR(128)"),
                          ("actor_id", "VARCHAR(36)"), ("actor_name", "VARCHAR(64) DEFAULT ''"),
                          ("customer_id", "VARCHAR(36)"), ("customer_name", "VARCHAR(64) DEFAULT ''"),
                          ("counterparty_id", "VARCHAR(36)"), ("reverses_id", "VARCHAR(36)"),
                          ("currency", "VARCHAR(8) DEFAULT ''")):
            _add_column(connection, "wallet_ledger", name, ddl)
        connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ux_wallet_ledger_idem ON wallet_ledger (reseller_id, idempotency_key)"))
    from ng.models import BillingOperation, PriceRule
    for model in (MoneySettings, PriceRule, BillingOperation):
        model.__table__.create(bind=connection, checkfirst=True)


def _tunnel(connection) -> None:
    from ng.models import RasRoute, Tunnel, TunnelServer
    for model in (TunnelServer, Tunnel, RasRoute):
        model.__table__.create(bind=connection, checkfirst=True)


def _manage(connection) -> None:
    from ng.models import RasInboundRoute, RemoteJob, RemoteSetting
    for column, ddl in (("ssh_port", "INTEGER DEFAULT 22"), ("ssh_user", "VARCHAR(64) DEFAULT 'root'"),
                        ("auth_kind", "VARCHAR(12) DEFAULT 'agent'"), ("credential_ref", "VARCHAR(36)"), ("host_key", "TEXT DEFAULT ''"),
                        ("host_fp", "VARCHAR(100) DEFAULT ''"), ("location", "VARCHAR(64) DEFAULT ''"),
                        ("last_test_at", "TIMESTAMP"), ("last_test_ok", "INTEGER DEFAULT 0"),
                        ("last_test_error", "VARCHAR(200) DEFAULT ''"), ("facts", "TEXT DEFAULT ''")):
        _add_column(connection, "tunnel_servers", column, ddl)
    for column, ddl in (("ssh_server_id", "VARCHAR(32)"), ("origin", "VARCHAR(12) DEFAULT 'existing'"),
                        ("route_mode", "VARCHAR(8) DEFAULT ''"), ("route_tunnel_id", "VARCHAR(32)")):
        _add_column(connection, "ras_endpoints", column, ddl)
    _add_column(connection, "ras_assignments", "inbound_ref", "VARCHAR(32) DEFAULT ''")
    _add_column(connection, "ras_assignments", "traffic_limit_bytes", "BIGINT")
    _add_column(connection, "ras_routes", "inherited", "INTEGER DEFAULT 0")
    for model in (RemoteSetting, RemoteJob, RasInboundRoute):
        model.__table__.create(bind=connection, checkfirst=True)


def _domain(connection) -> None:
    from ng.models import ServerDomain, ServerSetup
    for model in (ServerDomain, ServerSetup):
        model.__table__.create(bind=connection, checkfirst=True)


def _egress(connection) -> None:
    from ng.models import GroupEgress
    GroupEgress.__table__.create(bind=connection, checkfirst=True)
    if inspect(connection).has_table("ras_inbound_routes"):
        _add_column(connection, "ras_inbound_routes", "candidates", "TEXT DEFAULT ''")
        _add_column(connection, "ras_inbound_routes", "switched_at", "TIMESTAMP")


def _preference(connection) -> None:
    if inspect(connection).has_table("tunnels"):
        _add_column(connection, "tunnels", "distance", "INTEGER DEFAULT 100")
        _add_column(connection, "tunnels", "ping_check", "INTEGER DEFAULT 1")


def _wgwrite(connection) -> None:
    if inspect(connection).has_table("wg_servers"):
        _add_column(connection, "wg_servers", "write_approved_at", "TIMESTAMP")
        _add_column(connection, "wg_servers", "write_approved_by", "VARCHAR(64) DEFAULT ''")
        _add_column(connection, "wg_servers", "write_scope", "VARCHAR(200) DEFAULT ''")


def _nas_management(connection) -> None:
    """nas_management: how a classic RAS is managed over the MikroTik API-SSL (port, user, sealed password reference, pinned certificate, the Owner's switches, last
    status). One new, empty table; no existing table or row is touched, nothing is read from or written to any router."""
    from ng.models import NasManagement
    NasManagement.__table__.create(bind=connection, checkfirst=True)


def _hierarchy(connection) -> None:
    if inspect(connection).has_table("admins"):
        _add_column(connection, "admins", "parent_admin_id", "VARCHAR(36)")
    if inspect(connection).has_table("customers"):
        _add_column(connection, "customers", "owner_admin_id", "VARCHAR(36)")
    if inspect(connection).has_table("groups"):
        _add_column(connection, "groups", "owner_admin_id", "VARCHAR(36)")


def _wg_ha(connection):
    from ng.models import WgAllocationGuard
    WgAllocationGuard.__table__.create(bind=connection, checkfirst=True)     # left empty: its one row is made on first use
    _add_column(connection, "wg_servers", "ssh_credential_ref", "VARCHAR(36)")
    for name, ddl in (("endpoint_domain", "VARCHAR(253) NOT NULL DEFAULT ''"),
                      ("dns_json", "TEXT NOT NULL DEFAULT '[]'"),
                      ("allowed_ips_json", "TEXT NOT NULL DEFAULT '[\"0.0.0.0/0\"]'"),
                      ("enabled", "INTEGER NOT NULL DEFAULT 1"),
                      ("address_mode", "VARCHAR(24) NOT NULL DEFAULT 'legacy_subnet'")):
        _add_column(connection, "wg_groups", name, ddl)
    when = "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "DATETIME"
    for name, ddl in (("active", "INTEGER NOT NULL DEFAULT 1"), ("replaces_server_id", "VARCHAR(32)"),
                      ("routes_approved_at", when), ("routes_approved_by", "VARCHAR(64) NOT NULL DEFAULT ''")):
        _add_column(connection, "wg_members", name, ddl)
    # Existing allocations are never deduplicated or renumbered implicitly.
    for columns in ("group_id, tunnel_address", "group_id, customer_id"):
        condition = "WHERE customer_id IS NOT NULL" if "customer_id" in columns else ""
        if connection.execute(text(f"SELECT 1 FROM wg_peers {condition} GROUP BY {columns} HAVING COUNT(*) > 1")).first():
            raise MigrationError("wireguard_duplicate_allocations_need_owner_review")
    connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS wg_peer_address_unique ON wg_peers(group_id, tunnel_address)"))
    connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS wg_customer_group_unique ON wg_peers(group_id, customer_id)"))


def _business(connection):
    import json
    from ng.business.services import describe
    from ng.domain.policy import parse_protocols
    _add_column(connection, "admins", "permissions_mode", "VARCHAR(16)")
    _add_column(connection, "customers", "services", "TEXT")
    _add_column(connection, "customers", "legacy_protocol_ceiling", "TEXT")
    for name, ddl in (("permitted_ras", "TEXT"), ("proxy_endpoint_id", "VARCHAR(36)"),
                      ("wireguard_group_id", "VARCHAR(36)"), ("relative_seconds", "INTEGER")):
        _add_column(connection, "groups", name, ddl)
    # Only legacy partial engine masks need grandfathering. No customer activation,
    # credential changes, peer changes, or financial operations occur here.
    isps = {r[0]: (r[1], parse_protocols(r[2])) for r in connection.execute(
        text("SELECT id, parent_id, allowed_protocols FROM resellers")).all()}
    for group_id, protocols, reseller_id in connection.execute(text("SELECT id, protocols, reseller_id FROM groups")).all():
        mask = parse_protocols(protocols)
        seen = set()
        while reseller_id and reseller_id not in seen:
            seen.add(reseller_id)
            parent, ceiling = isps.get(reseller_id, (None, set()))
            mask &= ceiling
            reseller_id = parent
        protocols = json.dumps(sorted(mask))
        if describe(parse_protocols(protocols))["legacy_partial_services"]:
            connection.execute(text("UPDATE customers SET legacy_protocol_ceiling=:mask "
                                    "WHERE group_id=:id AND legacy_protocol_ceiling IS NULL"),
                               {"mask": json.dumps(sorted(parse_protocols(protocols))), "id": group_id})


def _group_description(connection):
    _add_column(connection, "groups", "description", "VARCHAR(240)")          # a note on a group; nothing else changes


def _owner_root(connection):
    # Marks the one ISP row that stands for the Owner itself (customers that sit directly under the IBSng root). No existing row is touched.
    _add_column(connection, "resellers", "owner_root", "INTEGER NOT NULL DEFAULT 0")


def _group_catalog(connection):
    """A group is defined once; which ISPs may use it is a many-to-many table. DDL only: the tables are created EMPTY (the deploy gate refuses a
    migration that puts rows into a new table). The one-time authorization of every existing assignment is `group_catalog.seed_access_once`, run when the
    application starts. No group, customer or policy row is changed here; folding duplicate ISP-scoped copies is a separate, previewed Owner operation."""
    from ng.models import GroupAccess, GroupMerge
    GroupAccess.__table__.create(bind=connection, checkfirst=True)
    GroupMerge.__table__.create(bind=connection, checkfirst=True)


def _openvpn_profiles(connection):
    """The Owner-uploaded OpenVPN profile history. DDL only: created EMPTY (a new table must have no rows after migration). The live service list, the secret
    store and every customer are untouched; an existing hand-configured OpenVPN service keeps working until the Owner uploads a profile."""
    from ng.models import OpenVpnProfile
    OpenVpnProfile.__table__.create(bind=connection, checkfirst=True)


def _lease_clock(connection):
    """sessions.leased_at: when an Access-Accept created the lease, the clock the lease expiry reads. One additive nullable column and a partial index; no row is
    deleted, closed or backfilled here. A lease that exists at migration time keeps leased_at NULL: its age is unknown, so the automatic expiry never closes it (the
    Owner reviews it and clears it with the diagnostic action), and only leases created from now on carry a clock."""
    if not inspect(connection).has_table("sessions"):
        return
    _add_column(connection, "sessions", "leased_at", "TIMESTAMP WITH TIME ZONE")
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_sessions_unconfirmed_lease ON sessions (leased_at) WHERE state = 'leased'"))


def _wireguard_api_transport(connection):
    _add_column(connection, "wg_servers", "transport", "VARCHAR(8) DEFAULT 'ssh'")     # how the router is managed: ssh (as before) or api


def _wg_server_prepare(connection):
    """wg_servers.prep_json: what AccountingPlus remembers about preparing one router (how it was entered, the Owner's egress choice, the objects it created, the last check).
    One additive column with an empty-object default; no row, secret or router changes, and every existing server keeps working exactly as before."""
    if not inspect(connection).has_table("wg_servers"):
        return
    _add_column(connection, "wg_servers", "prep_json", "TEXT NOT NULL DEFAULT '{}'")


def _tunnel_failover_policy(connection):
    """tunnels: how often the real path is checked, how many failed checks take it out and how many good ones bring it back (like a router's check-gateway ping), and the
    counters of the checks in a row. Additive columns with defaults; no tunnel, route or customer is changed, and every tunnel keeps its Distance and state."""
    if not inspect(connection).has_table("tunnels"):
        return
    when = "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "TIMESTAMP"
    for name, ddl in (("check_interval", "INTEGER NOT NULL DEFAULT 30"), ("fail_threshold", "INTEGER NOT NULL DEFAULT 3"),
                      ("recover_threshold", "INTEGER NOT NULL DEFAULT 10"), ("fail_streak", "INTEGER NOT NULL DEFAULT 0"),
                      ("ok_streak", "INTEGER NOT NULL DEFAULT 0"), ("probed_at", when)):
        _add_column(connection, "tunnels", name, ddl)
    if inspect(connection).has_table("ras_inbound_routes"):
        _add_column(connection, "ras_inbound_routes", "managed_by", "VARCHAR(12) NOT NULL DEFAULT ''")
    if inspect(connection).has_table("ops_jobs"):             # the failover pass runs every 30 s now (it was 120 s); an interval the Owner chose is left alone
        connection.execute(text("UPDATE ops_jobs SET interval_seconds = 30 WHERE name = 'egress_failover' AND interval_seconds = 120"))


def _panel_route_policy(connection):
    """ras_endpoints: the ordered tunnel list the panel's inbounds follow by themselves (route_candidates, empty = none) and when the panel was last proven to
    work (verified_at). Additive columns with defaults; no panel, inbound, route or customer is changed."""
    if not inspect(connection).has_table("ras_endpoints"):
        return
    when = "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "TIMESTAMP"
    _add_column(connection, "ras_endpoints", "route_candidates", "TEXT NOT NULL DEFAULT ''")
    _add_column(connection, "ras_endpoints", "verified_at", when)


def _panel_api_state(connection):
    """ras_endpoints.api_state: the JSON record of what has been proved about an API-token panel (empty for every existing panel). One additive column."""
    if inspect(connection).has_table("ras_endpoints"):
        _add_column(connection, "ras_endpoints", "api_state", "TEXT NOT NULL DEFAULT ''")


def _server_assignments(connection):
    """server_assignments: which ISP a tunnel server or a panel belongs to, for delegated server administration. A new, empty table: no server, panel, tunnel or administrator changes."""
    from ng.models import ServerAssignment
    ServerAssignment.__table__.create(bind=connection, checkfirst=True)


def _tunnel_enabled(connection):
    """tunnels.enabled: the Owner's Enable / Disable (1 = enabled). Additive column defaulting to 1; every tunnel stays enabled, nothing is stopped or changed."""
    if inspect(connection).has_table("tunnels"):
        _add_column(connection, "tunnels", "enabled", "INTEGER NOT NULL DEFAULT 1")


def _ledger_context(connection):
    """wallet_ledger: the group, operation and tariff line a charge used (nullable / empty for every existing row; no balance, row or price changes)."""
    if not inspect(connection).has_table("wallet_ledger"):
        return
    for name, ddl in (("group_id", "VARCHAR(36)"), ("group_name", "VARCHAR(128) NOT NULL DEFAULT ''"), ("operation", "VARCHAR(12) NOT NULL DEFAULT ''"),
                      ("rule_id", "VARCHAR(32)"), ("rule_version", "INTEGER"), ("unit_amount", "BIGINT"), ("quantity", "INTEGER")):
        _add_column(connection, "wallet_ledger", name, ddl)


def _service_overrides(connection):
    """customers.service_overrides (a customer's explicit per-family Enabled / Disabled; empty = follow the group) and customers.service_state (the last failed or pending
    provisioning of a family): two additive nullable columns, NULL for every existing customer, so no customer, group, peer or panel account changes."""
    if inspect(connection).has_table("customers"):
        _add_column(connection, "customers", "service_overrides", "TEXT")
        _add_column(connection, "customers", "service_state", "TEXT")


def _telegram_isps(connection):
    from ng.models import TelegramBot
    when = "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "TIMESTAMP"        # same type the models create on a new database
    for name, ddl in (("public_origin", "VARCHAR(255)"), ("owner_admin_id", "VARCHAR(36) REFERENCES admins(id)"), ("token_digest", "VARCHAR(64)"),
                      ("telegram_bot_id", "VARCHAR(32)"), ("verified_at", when),
                      ("features_json", "TEXT NOT NULL DEFAULT '[]'"), ("generation", "INTEGER NOT NULL DEFAULT 0"),
                      ("lease_owner", "VARCHAR(36)"), ("lease_until", when), ("last_received_at", when), ("last_poll_at", when)):
        _add_column(connection, "telegram_bots", name, ddl)
    _add_column(connection, "telegram_pending", "bot_id", "VARCHAR(32) NOT NULL DEFAULT 'main'")
    _add_column(connection, "telegram_pending", "payload_json", "TEXT")
    for column in ("owner_admin_id", "token_digest", "telegram_bot_id"):
        connection.execute(text(f"CREATE UNIQUE INDEX IF NOT EXISTS ix_tg_{column} ON telegram_bots ({column})"))
    # Existing single bot requires explicit Owner assignment/token re-verification;
    # no legacy binding silently becomes an ISP authorization.
    connection.execute(text("UPDATE telegram_bots SET enabled=0, status='not_verified' WHERE verified_at IS NULL"))
    constraints = inspect(connection).get_unique_constraints("telegram_bindings")
    old = [c for c in constraints if set(c["column_names"]) == {"bot_id", "admin_id"}]
    if old and connection.dialect.name == "postgresql":
        quote = connection.dialect.identifier_preparer.quote
        for constraint in old:
            connection.execute(text("ALTER TABLE telegram_bindings DROP CONSTRAINT " + quote(constraint["name"])))
    elif old and connection.dialect.name == "sqlite":
        # SQLite cannot drop a unique constraint. Preserve every binding in the
        # same transaction while replacing only that uniqueness definition.
        connection.execute(text("CREATE TABLE telegram_bindings_next (id VARCHAR(32) PRIMARY KEY, bot_id VARCHAR(32) "
            "REFERENCES telegram_bots(id), admin_id VARCHAR(36) REFERENCES admins(id), telegram_user_id VARCHAR(32), "
            "chat_id VARCHAR(32), telegram_username VARCHAR(64), bound_at TIMESTAMP, UNIQUE(bot_id,telegram_user_id))"))
        connection.execute(text("INSERT INTO telegram_bindings_next SELECT * FROM telegram_bindings"))
        connection.execute(text("DROP TABLE telegram_bindings"))
        connection.execute(text("ALTER TABLE telegram_bindings_next RENAME TO telegram_bindings"))
        connection.execute(text("CREATE INDEX ix_telegram_bindings_bot_id ON telegram_bindings(bot_id)"))
        connection.execute(text("CREATE INDEX ix_telegram_bindings_admin_id ON telegram_bindings(admin_id)"))


def _telegram_egress(connection):
    from ng.models import TelegramEgress
    TelegramEgress.__table__.create(bind=connection, checkfirst=True)        # empty: the Owner's first save makes the row


def _dashboard(connection):
    from ng.models import DashboardPreference, AdminPresence
    for model in (DashboardPreference, AdminPresence):
        model.__table__.create(bind=connection, checkfirst=True)


def _customer_links(connection):
    """customer_links (empty). The one-time carry-over of access to existing administrators is NOT here (see ng.domain.config_grants): the deploy gate's rehearsal refuses
    rows in a table the old schema had."""
    from ng.models import CustomerLink
    CustomerLink.__table__.create(bind=connection, checkfirst=True)


def _batch_history(connection):
    from ng.models import CreationBatch, CreationOutcome
    CreationBatch.__table__.create(bind=connection, checkfirst=True)
    columns = (("request_key", "VARCHAR(64)"), ("request_fingerprint", "VARCHAR(64)"), ("reseller_id", "VARCHAR(36)"),
        ("actor_name", "VARCHAR(64) NOT NULL DEFAULT ''"), ("reseller_name", "VARCHAR(128) NOT NULL DEFAULT ''"),
        ("group_name", "VARCHAR(128) NOT NULL DEFAULT ''"), ("requested_count", "INTEGER"), ("failed_count", "INTEGER NOT NULL DEFAULT 0"),
        ("status", "VARCHAR(16) NOT NULL DEFAULT 'legacy'"), ("source", "VARCHAR(16) NOT NULL DEFAULT 'legacy'"),
        ("comment", "VARCHAR(500) NOT NULL DEFAULT ''"), ("currency", "VARCHAR(8)"), ("unit_amount", "BIGINT"), ("total_charged", "BIGINT"),
        ("ledger_refs", "TEXT NOT NULL DEFAULT '[]'"), ("last_error", "VARCHAR(64) NOT NULL DEFAULT ''"), ("updated_at", "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "TIMESTAMP"))
    for name, ddl in columns:
        _add_column(connection, "creation_batches", name, ddl)
    connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ux_creation_batches_request_key ON creation_batches(request_key)"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_creation_batches_reseller_id ON creation_batches(reseller_id)"))
    CreationOutcome.__table__.create(bind=connection, checkfirst=True)
    # Only receipts already known to this application are reconstructed; never infer batches for IBSng imports.
    if not inspect(connection).has_table("creation_members") or not inspect(connection).has_table("customers"):
        return
    rows = connection.execute(text("SELECT b.id, b.actor_id, b.group_id, m.customer_id, c.username, c.reseller_id "
        "FROM creation_batches b JOIN creation_members m ON m.batch_id=b.id JOIN customers c ON c.id=m.customer_id "
        "WHERE b.status='legacy'" )).all()
    import uuid
    for batch, admin, group, customer, username, isp in rows:
        connection.execute(text("UPDATE creation_batches SET reseller_id=:isp WHERE id=:id AND reseller_id IS NULL"), {'isp': isp, 'id': batch})
        exists = connection.execute(text("SELECT id FROM creation_outcomes WHERE batch_id=:b AND username=:u"), {'b': batch, 'u': username}).first()
        if not exists:
            connection.execute(text("INSERT INTO creation_outcomes(id,batch_id,customer_id,username,result,reason) VALUES (:i,:b,:c,:u,'created','')"),
                {'i': uuid.uuid4().hex, 'b': batch, 'c': customer, 'u': username})


def _telegram_commerce(connection):
    _add_column(connection, "telegram_bots", "isp_id", "VARCHAR(36)")
    when = "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "TIMESTAMP"
    _add_column(connection, "telegram_bindings", "expires_at", when)
    _add_column(connection, "telegram_bots", "last_success_at", when)
    admin_columns={c['name'] for c in inspect(connection).get_columns('admins')}
    if not {'home_reseller_id','reseller_id','role'} <= admin_columns:
        connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ux_telegram_bots_isp_id ON telegram_bots(isp_id)"))
        return
    rows=connection.execute(text("SELECT b.id, COALESCE(a.home_reseller_id,a.reseller_id) FROM telegram_bots b JOIN admins a ON a.id=b.owner_admin_id WHERE a.role!='owner'" )).all()
    seen=set()
    for ident, isp in rows:
        if isp and isp in seen:
            raise ValueError("telegram_duplicate_isp_requires_owner_reconciliation")
        if isp: seen.add(isp)
    for ident, isp in rows:
        if isp: connection.execute(text("UPDATE telegram_bots SET isp_id=:isp WHERE id=:id AND isp_id IS NULL"),{'isp':isp,'id':ident})
    connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ux_telegram_bots_isp_id ON telegram_bots(isp_id)"))


def _portal_servers_guides(connection):
    """customer_endpoints (the two published L2TP / SSTP addresses a customer was given) and app_guides (the Owner's app and tutorial registry), both created empty. The default guide
    entries are NOT inserted here: they are a one-time, marker-guarded start-up seed (see ng.clientapi.guides), because the deploy gate's rehearsal refuses rows added by a migration."""
    from ng.models import AppGuide, CustomerEndpoint
    for model in (CustomerEndpoint, AppGuide):
        model.__table__.create(bind=connection, checkfirst=True)


def _client_devices(connection):
    """client_devices (the one registered app device per customer; a partial unique index makes the first registration atomic) and client_challenges (single-use sign-in
    nonces), both created empty; client_sessions.device_id (NULL for every existing session, so nobody is signed out) and client_settings.device_policy (`migrate`: an app
    that has not registered a device yet keeps working, the new app registers on its next sign-in or refresh). No customer, password, service, VPN or accounting row changes."""
    from ng.models import ClientChallenge, ClientDevice
    for model in (ClientDevice, ClientChallenge):
        model.__table__.create(bind=connection, checkfirst=True)
    connection.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS ux_client_devices_active ON client_devices(customer_id) WHERE status = 'active'"))
    present = inspect(connection)
    if present.has_table("client_sessions"):
        _add_column(connection, "client_sessions", "device_id", "VARCHAR(32)")
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_client_sessions_device_id ON client_sessions(device_id)"))
    if present.has_table("client_settings"):
        _add_column(connection, "client_settings", "device_policy", "VARCHAR(12) NOT NULL DEFAULT 'migrate'")


def _shared_usage(connection):
    """The panel's and the router's cumulative counters start being merged into the customer's shared usage. Every existing row is marked as already counted, so NO history is added:
    only traffic from now on counts, and no customer is suddenly over a quota because of what a panel or router showed before this release."""
    tables = set(inspect(connection).get_table_names())
    if "ras_assignments" in tables:
        _add_column(connection, "ras_assignments", "counted_in", "BIGINT NOT NULL DEFAULT 0")
        _add_column(connection, "ras_assignments", "counted_out", "BIGINT NOT NULL DEFAULT 0")
        connection.execute(text("UPDATE ras_assignments SET counted_in = bytes_in, counted_out = bytes_out"))
    if "wg_placements" in tables:
        _add_column(connection, "wg_placements", "counted_rx", "BIGINT NOT NULL DEFAULT 0")
        _add_column(connection, "wg_placements", "counted_tx", "BIGINT NOT NULL DEFAULT 0")
        connection.execute(text("UPDATE wg_placements SET counted_rx = rx_bytes, counted_tx = tx_bytes"))


def _peer_control(connection):
    _add_column(connection, "concurrency_settings", "peer_control", "VARCHAR(8) NOT NULL DEFAULT 'off'")


def _concurrency(connection):
    """concurrency_settings (one policy row, created lazily with mode `off`) and concurrency_scope (the customers the policy applies to while its scope is `selected`), both created empty.
    The single-active-connection policy is OFF until the Owner turns it on: no customer, password, service, session, VPN limit, RADIUS, WireGuard or panel row changes."""
    from ng.models import ConcurrencyScope, ConcurrencySettings
    for model in (ConcurrencySettings, ConcurrencyScope):
        model.__table__.create(bind=connection, checkfirst=True)


def _customer_search(connection):
    """customer_search_prefs (an administrator's Advanced Search columns), customer_selections (a stored selection of customers), customer_bulk_jobs / customer_bulk_items (one audited bulk
    action and its per-customer results) and client_testers (the customer accounts the Owner authorized to open the app's hidden Advanced Profiles), all created empty. No existing table, row,
    customer, service, key, password, router or RADIUS object changes."""
    from ng.models import ClientTester, CustomerBulkItem, CustomerBulkJob, CustomerSearchPref, CustomerSelection
    for model in (CustomerSearchPref, CustomerSelection, CustomerBulkJob, CustomerBulkItem, ClientTester):
        model.__table__.create(bind=connection, checkfirst=True)


def _advanced_unlock(connection):
    """client_advanced_unlock (the Owner-set shared unlock password of the app's hidden Advanced Profiles, stored only as a salted hash) and customer_configs (VPN configurations an administrator attached to an
    existing customer, text sealed in the secret store), both created empty: until the Owner sets the password nothing can be unlocked. No existing table, row, customer, service, key, password, router
    or RADIUS object changes."""
    from ng.models import ClientAdvancedUnlock, CustomerConfig
    for model in (ClientAdvancedUnlock, CustomerConfig):
        model.__table__.create(bind=connection, checkfirst=True)


def _service_exceptions(connection):
    """customers.service_exceptions (an Owner/GOD-authorized, audited exception that lets ONE customer use a service family its ISP chain does not offer; empty = none): one additive nullable
    column, NULL for every existing customer, so no customer, ISP, group, peer, panel account, quota, password or wallet row changes."""
    if inspect(connection).has_table("customers"):
        _add_column(connection, "customers", "service_exceptions", "TEXT")



def _telegram_panel_settings(connection):
    from ng.models import TelegramPref, TelegramRemoteCommand, TelegramSettings, TelegramWebhookUpdate
    for model in (TelegramPref, TelegramRemoteCommand, TelegramSettings, TelegramWebhookUpdate):
        model.__table__.create(bind=connection, checkfirst=True)
    _add_column(connection, "telegram_bots", "connectivity_json", "TEXT NOT NULL DEFAULT '{}'")
    _add_column(connection, "telegram_bots", "webhook_path_digest", "VARCHAR(64)")
    _add_column(connection, "telegram_bots", "webhook_origin", "VARCHAR(255)")
    _add_column(connection, "telegram_prefs", "threshold", "INTEGER")


def _telegram_customer_bindings(connection):
    from ng.models import TelegramCustomerBinding
    TelegramCustomerBinding.__table__.create(bind=connection, checkfirst=True)
    if connection.dialect.name == "postgresql":
        connection.execute(text("ALTER TABLE telegram_prefs ALTER COLUMN kind TYPE VARCHAR(64)"))


def _retire_telegram_emergency_transport(connection):
    from ng.telegram.retirement import migrate_egress
    migrate_egress(connection)


def _scoped_enforcement(connection) -> None:
    inspector = inspect(connection)
    if inspector.has_table("ops_jobs"):
        _add_column(connection, "ops_jobs", "scope_json", "TEXT NOT NULL DEFAULT '{}'")
        connection.execute(text("""
            UPDATE ops_jobs SET enabled = 0 WHERE scope_json = '{}' AND name IN
            ('wireguard_observe', 'wireguard_reconcile', 'ras_reconcile', 'ras_drift', 'concurrency_control')
        """))
    if inspector.has_table("wg_peers"):
        _add_column(connection, "wg_peers", "scoped_router_id", "VARCHAR(32)")


def _presence_reset(connection):
    inspector = inspect(connection)
    timestamp = "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "DATETIME"
    for table in ("wg_placements", "ras_assignments"):
        if inspector.has_table(table):
            _add_column(connection, table, "presence_reset_at", timestamp)


def _sanaei_operations(connection) -> None:
    """Schema 60: what the Owner authorised on one server (capabilities), and the durable records of Sanaei backups and of bulk jobs (delete, migrate, restore)."""
    inspector = inspect(connection)
    if inspector.has_table("tunnel_servers"):
        _add_column(connection, "tunnel_servers", "capabilities", "TEXT NOT NULL DEFAULT ''")
    from ng.models import SanaeiBackup, SanaeiJob, SanaeiJobItem
    for model in (SanaeiBackup, SanaeiJob, SanaeiJobItem):
        model.__table__.create(bind=connection, checkfirst=True)


def _native_radius(connection) -> None:
    """Schema 61: the tables the native RADIUS path reads and writes besides the existing ones (credentials, disconnect queue, router evidence,
    settings) and an index for the newest closed session of a customer. The functions themselves are installed by ng.radius.native.install."""
    from ng.models import RadiusCredential, RadiusDisconnectQueue, RadiusNativeSetting, RadiusRouterEvidence
    for model in (RadiusCredential, RadiusDisconnectQueue, RadiusRouterEvidence, RadiusNativeSetting):
        model.__table__.create(bind=connection, checkfirst=True)
    if connection.dialect.name == "postgresql":
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_sessions_customer_closed ON sessions (customer_id, stopped_at DESC) WHERE state = 'closed'"))


def _receipt_retention(connection) -> None:
    """Schema 62: an index on packet_receipts.received_at so the retention sweep deletes the oldest receipts in small batches, and a
    tighter autovacuum on that table so the freed space is reused instead of growing. No row changes."""
    from ng.models import PacketReceipt
    if not inspect(connection).has_table("packet_receipts"):
        return
    for index in PacketReceipt.__table__.indexes:
        if index.name == "ix_packet_receipts_received_at":
            index.create(bind=connection, checkfirst=True)
    if connection.dialect.name == "postgresql":
        connection.execute(text("ALTER TABLE packet_receipts SET (autovacuum_vacuum_scale_factor = 0.02, autovacuum_analyze_scale_factor = 0.02)"))


def _audit_target_index(connection) -> None:
    """Schema 63: an index on audit_events (target_id, created_at) for a customer's connection attempts and administrator history. No row changes."""
    from ng.models import AuditEvent
    if not inspect(connection).has_table("audit_events"):
        return
    for index in AuditEvent.__table__.indexes:
        index.create(bind=connection, checkfirst=True)



def _customer_wallet(connection) -> None:
    """Schema 64: customer_wallet_ledger and customer_topups (new, empty). No existing row changes."""
    from ng.models import CustomerTopup, CustomerWalletEntry
    for table in (CustomerWalletEntry.__table__, CustomerTopup.__table__):
        table.create(bind=connection, checkfirst=True)


def _agency(connection) -> None:
    """Schema 65: agency wallet, account quota, prices and the Telegram phone identity (new, empty). No existing row changes."""
    from ng.models import AgencyAccount, AgencyIdentity, AgencyPrice, AgencyQuota, AgencyQuotaEntry, AgencyWalletEntry
    for table in (AgencyAccount, AgencyWalletEntry, AgencyQuota, AgencyQuotaEntry, AgencyPrice, AgencyIdentity):
        table.__table__.create(bind=connection, checkfirst=True)



def _agency_phone_orders(connection) -> None:
    """Schema 66: encrypted phone (phone_ref, phone_digest), phone-change requests and shop orders. A number stored in the clear by schema 65 keeps its row (no row is
    deleted); the service encrypts it and blanks the plain column the first time it touches the table."""
    from ng.models import AgencyPhoneChange, ShopOrder
    _add_column(connection, "agency_identities", "phone_ref", "VARCHAR(36)")
    _add_column(connection, "agency_identities", "phone_digest", "VARCHAR(64)")
    if connection.dialect.name == "postgresql":
        connection.execute(text("ALTER TABLE agency_identities ALTER COLUMN phone DROP NOT NULL"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_agency_identities_phone_digest ON agency_identities (phone_digest)"))      # re-registration through the central bot; nothing else depends on a row
    for table in (AgencyPhoneChange.__table__, ShopOrder.__table__):
        table.create(bind=connection, checkfirst=True)



def _agency_extras(connection) -> None:
    """Schema 67: discount codes, support tickets, agent payment receipts, one-time bot setup links (new, empty) and two discount columns on shop_orders."""
    from ng.models import AgencyPayment, BotSetupLink, DiscountCode, SupportMessage, SupportTicket
    for model in (DiscountCode, SupportTicket, SupportMessage, AgencyPayment, BotSetupLink):
        model.__table__.create(bind=connection, checkfirst=True)
    _add_column(connection, "shop_orders", "discount_id", "VARCHAR(32)")
    _add_column(connection, "shop_orders", "discount_amount", "BIGINT NOT NULL DEFAULT 0")



def _lifecycle(connection) -> None:
    """Schema 68: presence_events and lifecycle_state (new, empty); concurrency_settings.exclusive_family (one connection type at a time, on)."""
    from ng.models import LifecycleState, PresenceEvent
    for model in (PresenceEvent, LifecycleState):
        model.__table__.create(bind=connection, checkfirst=True)
    _add_column(connection, "concurrency_settings", "exclusive_family", "INTEGER NOT NULL DEFAULT 1")
    _add_column(connection, "support_messages", "delivered_at", "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "TIMESTAMP")


MIGRATIONS = (
    _Step(1, "baseline", _BASELINE, _baseline),
    _Step(2, "customer_quota", _QUOTA, _quota),
    _Step(3, "customer_archive", _ARCHIVE, _archive),
    _Step(4, "ras_adapter", _RAS, _ras),
    _Step(5, "ibsng_import", _IMPORT, _ibsng_import),
    _Step(6, "ibsng_identity", _IDENTITY, _identity),
    _Step(7, "ibsng_hierarchy", _HIERARCHY, _hierarchy),
    _Step(8, "ibsng_charge", _CHARGE, _charge),
    _Step(9, "session_protocol", _PROTOCOL, _protocol),
    _Step(10, "service_assignment", _ASSIGNMENT, _assignment),
    _Step(11, "group_policy", _GROUP_POLICY, _group_policy),
    _Step(12, "operations_monitor", _OPERATIONS, _operations),
    _Step(13, "telegram_admin_bot", _TELEGRAM, _telegram),
    _Step(14, "client_api", _CLIENT_API, _client_api),
    _Step(15, "subscription_delivery", _DELIVERY, _delivery),
    _Step(16, "client_allowlist", _ALLOWLIST, _allowlist),
    _Step(17, "wallet_ledger", _WALLET, _wallet),
    _Step(18, "wireguard_write_approval", _WGWRITE, _wgwrite),
    _Step(19, "tunnel_egress", _TUNNEL, _tunnel),
    _Step(20, "server_management", _MANAGE, _manage),
    _Step(21, "server_domain_setup", _DOMAIN, _domain),
    _Step(22, "group_egress", _EGRESS, _egress),
    _Step(23, "tunnel_preference", _PREFERENCE, _preference),
    _Step(24, "wireguard_shared_ha", "wireguard group endpoints, explicit host routes, membership cutover, guarded allocation and SSH credential references", _wg_ha),
    _Step(25, "business_entitlements", "three family customer narrowing; preserve partial legacy masks; additive group backend restrictions and validity default", _business),
    _Step(26, "group_description", "an optional note on each group", _group_description),
    _Step(27, "wireguard_api_transport", "how a WireGuard router is managed (ssh, or the RouterOS API over TLS); existing routers stay ssh", _wireguard_api_transport),
    _Step(28, "telegram_isp_bots", "extend existing Telegram registry with ISP admin ownership, unique secret digests and verified bot identities, operation ceilings, rotation generations, polling leases, bot-scoped confirmations; permit multiple operators per existing admin", _telegram_isps),
    _Step(29, "telegram_egress", "how the Telegram bots reach api.telegram.org: an ordered policy over direct, WireGuard and L2TP/IPsec (sealed credential references, observed state)", _telegram_egress),
    _Step(30, "owner_root", "resellers.owner_root marks the Owner's own customer-holding ISP row (the IBSng root mapped to the Owner); every existing row stays 0", _owner_root),
    _Step(31, "group_catalog", "group_access (which ISPs may use a group) and group_merges (the audit of folded copies), created empty; no customer or group row changes", _group_catalog),
    _Step(32, "openvpn_profiles", "openvpn_profiles (the history of Owner-uploaded OpenVPN profiles: metadata only), created empty; the service list, secrets and customers are untouched", _openvpn_profiles),
    _Step(33, "nas_management", "nas_management (how a classic RAS is managed over the MikroTik API-SSL: port, user, sealed password reference, pinned certificate, the Owner's switches, last status), created empty; no existing table, row or secret changes", _nas_management),
    _Step(34, "session_lease_clock", "sessions.leased_at (when an Access-Accept created the lease) and a partial index on unconfirmed leases; one additive nullable column left NULL for every existing row (age unknown, so no existing lease is ever expired automatically), no row is closed or deleted", _lease_clock),
    _Step(35, "wireguard_server_prepare", "wg_servers.prep_json (how a WireGuard router was entered, the Owner's remembered egress choice, the objects AccountingPlus created on it, the last check): one additive column defaulting to an empty object; no row, secret or router changes", _wg_server_prepare),
    _Step(36, "tunnel_failover_policy", "tunnels.check_interval, fail_threshold, recover_threshold and the check streaks (Distance + Check Ping failover with hysteresis): additive columns with defaults; no tunnel, route or customer changes", _tunnel_failover_policy),
    _Step(37, "panel_route_policy", "ras_endpoints.route_candidates (the ordered tunnel list a Sanaei panel's inbounds follow by themselves) and verified_at (when the panel was last proven): additive columns with defaults; no panel, inbound, route or customer changes", _panel_route_policy),
    _Step(38, "tunnel_enabled", "tunnels.enabled (the Owner's Enable / Disable of a tunnel without removing or stopping it): one additive column defaulting to 1; every tunnel stays enabled, no service, route or customer changes", _tunnel_enabled),
    _Step(39, "ledger_context", "wallet_ledger.group_id, group_name, operation, rule_id, rule_version, unit_amount and quantity (the group and tariff a charge used, frozen on the row): additive columns, empty for every existing row; no balance, ledger row or price changes", _ledger_context),
    _Step(40, "service_overrides", "customers.service_overrides (a customer's explicit Enabled / Disabled per service family, empty = follow the group) and customers.service_state (the last failed or pending provisioning): two additive nullable columns, NULL for every existing customer; no customer, group, peer, panel account or wallet changes", _service_overrides),
    _Step(41, "dashboard_preferences", "per-administrator per-ISP optional dashboard layout and authenticated-token activity; empty additive tables, no account or financial changes", _dashboard),
    _Step(42, "batch_receipts", "extend existing creation batches with scoped request and charge snapshots and durable per-username outcomes; only reconstruct known local memberships, never import batches", _batch_history),
    _Step(43, "telegram_commerce", "freeze one ISP ownership per existing bot, reject ambiguous legacy duplicates without deletion; optional binding expiration, no tokens or balances changed", _telegram_commerce),
    _Step(44, "customer_links", "customer_links (a customer's personal configuration link: random token hashed for lookup and sealed in the secret store, optional expiry, password-display flag and access code), created empty; no existing table, row, customer, service, key or password changes", _customer_links),
    _Step(45, "portal_servers_guides", "customer_endpoints (the two published L2TP / SSTP addresses each customer was given, display only) and app_guides (the Owner's customer application and tutorial registry), both created empty; no existing table, row, customer, service, key, password, router or RADIUS object changes", _portal_servers_guides),
    _Step(46, "client_devices", "client_devices (the one registered Android app device per customer, public key only) and client_challenges (single-use sign-in nonces), both created empty; client_sessions.device_id (NULL for every existing session) and client_settings.device_policy ('migrate'): two additive columns; no customer, password, service, VPN-session limit, RADIUS, WireGuard or panel row changes", _client_devices),
    _Step(47, "concurrency_policy", "concurrency_settings (the single-active-VPN-connection policy: mode off / monitor / enforce, scope selected / all, the evidence windows) and concurrency_scope (the customers it applies to while scoped), both created empty; the policy is OFF until the Owner turns it on; no customer, password, service, session, VPN limit, RADIUS, WireGuard or panel row changes", _concurrency),
    _Step(48, "concurrency_peer_control", "concurrency_settings.peer_control ('off' for the existing row and every new one): one additive column; with it OFF nothing about WireGuard peers or panel clients changes; no customer, password, service, session, VPN limit, RADIUS, WireGuard or panel row changes", _peer_control),
    _Step(49, "shared_usage", "four additive counter columns (ras_assignments.counted_in / counted_out, wg_placements.counted_rx / counted_tx), set to the counters every existing row already shows, so no history is added to any customer's usage; from now on the traffic of a panel client or a WireGuard peer is merged into the customer's shared usage as a difference; no customer, password, service, session, VPN limit, RADIUS, WireGuard or panel row changes", _shared_usage),
    _Step(50, "customer_search_bulk", "customer_search_prefs (an administrator's Advanced Search columns), customer_selections (a stored selection of customers), customer_bulk_jobs and customer_bulk_items (one audited bulk action and its per-customer results) and client_testers (customer accounts the Owner authorized to open the app's hidden Advanced Profiles), all created empty; no existing table, row, customer, service, key, password, router or RADIUS object changes", _customer_search),
    _Step(51, "advanced_unlock", "client_advanced_unlock (the Owner-set shared unlock password of the app's hidden Advanced Profiles, stored only as a salted hash) and customer_configs (VPN configurations an administrator attached to an existing customer, text sealed in the secret store), both created empty; no existing table, row, customer, service, key, password, router or RADIUS object changes", _advanced_unlock),
    _Step(52, "service_exceptions", "customers.service_exceptions (an Owner/GOD-authorized, audited exception that lets one customer use a service family its ISP chain does not offer; empty = none): one additive nullable column, NULL for every existing customer; no customer, ISP, group, peer, panel account, quota, password, session, router or RADIUS object changes", _service_exceptions),
    _Step(53, "telegram_panel_settings", "add bot connectivity and webhook settings, notification thresholds and Telegram panel settings", _telegram_panel_settings),
    _Step(54, "telegram_customer_bindings", "add scoped one-time customer Telegram pairing and private-chat bindings; widen per-bot notification preference keys", _telegram_customer_bindings),
    _Step(55, "telegram_wireguard_only", "remove retired Telegram VPN policy entries and profiles and clear their bot pins, retaining historical logs and sealed files", _retire_telegram_emergency_transport),
    _Step(56, "panel_api_state", "ras_endpoints.api_state (what has been proved about a Shahan panel registered with an API token: authentication, customer read, the disposable-user write test): one additive column defaulting to empty; no panel, credential, assignment or customer changes", _panel_api_state),
    _Step(57, "server_assignments", "server_assignments (which ISP a tunnel server or a panel belongs to, for delegated server administration, B31): a new empty table; no server, panel, tunnel, administrator or permission changes", _server_assignments),
    _Step(58, "scoped_enforcement", "add ops_jobs scope and wg_peers scoped router when present, disable unscoped enforcement schedules", _scoped_enforcement),
    _Step(59, "presence_reset", "nullable last revocation observations for WireGuard placements and panel assignments", _presence_reset),
    _Step(60, "sanaei_operations", "per-server capabilities, Sanaei backups and bulk job records", _sanaei_operations),
    _Step(61, "native_radius", "radius_credentials, radius_disconnect_queue, radius_router_evidence and radius_native_settings (new, empty) and a partial index on closed sessions; no existing row changes", _native_radius),
    _Step(62, "receipt_retention", "an index on packet_receipts.received_at and per-table autovacuum settings for the receipt retention sweep; no row changes", _receipt_retention),
    _Step(63, "audit_target_index", "an index on audit_events (target_id, created_at) for the customer connection log; no row changes", _audit_target_index),
    _Step(64, "customer_wallet", "create customer_wallet_ledger and customer_topups (new, empty) for the reseller bot shop; no existing row changes", _customer_wallet),
    _Step(65, "agency", "agency_accounts, agency_wallet_ledger, agency_quota, agency_quota_ledger, agency_prices and agency_identities (new, empty); no existing row changes", _agency),
    _Step(66, "agency_phone_orders", "agency_identities gets phone_ref and phone_digest (the number is kept encrypted); agency_phone_changes and shop_orders (new, empty)", _agency_phone_orders),
    _Step(67, "agency_extras", "discount_codes, support_tickets, support_messages, agency_payments, bot_setup_links (new, empty); shop_orders gets discount_id and discount_amount", _agency_extras),
    _Step(68, "lifecycle", "presence_events and lifecycle_state (new, empty); concurrency_settings gets exclusive_family (default 1); support_messages gets delivered_at; no existing row changes", _lifecycle),
)


@contextmanager
def schema_write(engine):
    """Serialize PostgreSQL schema bookkeeping across processes."""
    with engine.begin() as connection:
        if connection.dialect.name == "postgresql":
            connection.execute(text("SELECT pg_advisory_xact_lock(1670405744, 1)"))
        yield connection


def _ensure_table(engine) -> None:
    ddl = """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name VARCHAR(64) NOT NULL,
            checksum CHAR(64) NOT NULL,
            applied_at VARCHAR(40) NOT NULL
        )
    """
    with schema_write(engine) as connection:
        connection.execute(text(ddl))


def _applied(engine) -> dict[int, str]:
    with engine.connect() as connection:
        rows = connection.execute(text("SELECT version, checksum FROM schema_migrations")).all()
    return {int(version): checksum for version, checksum in rows}


def _set_head(engine) -> None:
    with schema_write(engine) as connection:
        if not inspect(connection).has_table("schema_meta"):
            return
        found = connection.execute(text("SELECT value FROM schema_meta WHERE key = 'schema_version'")).first()
        if found is None:
            connection.execute(
                text("INSERT INTO schema_meta (key, value) VALUES ('schema_version', :value)"),
                {"value": HEAD},
            )
        else:
            connection.execute(
                text("UPDATE schema_meta SET value = :value WHERE key = 'schema_version'"),
                {"value": HEAD},
            )


def migrate(engine) -> list[str]:
    """Apply pending steps. Returns the names that ran. Never drops data."""
    _ensure_table(engine)
    applied = _applied(engine)
    ran: list[str] = []
    for step in MIGRATIONS:
        recorded = applied.get(step.version)
        if recorded is not None:
            if recorded != step.checksum:
                raise MigrationError(f"checksum_mismatch:{step.name}")
            continue
        with schema_write(engine) as connection:
            if connection.dialect.name == "postgresql":
                # Another starter can have committed this step since the initial snapshot.
                current = connection.execute(
                    text("SELECT checksum FROM schema_migrations WHERE version = :version"),
                    {"version": step.version},
                ).scalar_one_or_none()
                if current is not None:
                    if current != step.checksum:
                        raise MigrationError(f"checksum_mismatch:{step.name}")
                    continue
            step.apply(connection)
            connection.execute(
                text(
                    "INSERT INTO schema_migrations (version, name, checksum, applied_at) "
                    "VALUES (:version, :name, :checksum, :applied_at)"
                ),
                {
                    "version": step.version,
                    "name": step.name,
                    "checksum": step.checksum,
                    "applied_at": datetime.now(timezone.utc).isoformat(),
                },
            )
        ran.append(step.name)
    _set_head(engine)
    if engine.dialect.name == "postgresql":
        from ng.radius import native
        with schema_write(engine) as connection:
            if native.install(connection):
                ran.append("native_radius_functions")
    return ran


def migration_status(engine) -> list[dict]:
    _ensure_table(engine)
    applied = _applied(engine)
    rows = []
    for step in MIGRATIONS:
        rows.append({
            "version": step.version,
            "name": step.name,
            "checksum": step.checksum,
            "applied": applied.get(step.version) == step.checksum,
        })
    return rows
