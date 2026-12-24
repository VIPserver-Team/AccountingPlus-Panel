from datetime import datetime

from sqlalchemy import BigInteger, DateTime, ForeignKey, Index, Integer, LargeBinary, String, Text, UniqueConstraint, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from ng.timeutil import utcnow


class Base(DeclarativeBase):
    pass


class Reseller(Base):
    __tablename__ = "resellers"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("resellers.id"))
    name: Mapped[str] = mapped_column(String(128), unique=True)
    status: Mapped[str] = mapped_column(String(16), default="active")
    max_customers: Mapped[int | None] = mapped_column(Integer)
    max_session_cap: Mapped[int] = mapped_column(Integer, default=1)
    max_online_users: Mapped[int | None] = mapped_column(Integer)
    wallet_units: Mapped[int] = mapped_column(BigInteger, default=0)
    credit_limit: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")      # debt the wallet may run into; 0 = none
    owner_root: Mapped[int] = mapped_column(Integer, default=0, server_default="0")          # 1 = the Owner's own customer-holding row (IBSng root mapped to the Owner)
    allowed_protocols: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Group(Base):
    __tablename__ = "groups"
    __table_args__ = (UniqueConstraint("reseller_id", "name"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    reseller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), index=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str | None] = mapped_column(String(240))
    session_cap: Mapped[int] = mapped_column(Integer, default=1)
    traffic_quota_bytes: Mapped[int | None] = mapped_column(BigInteger)
    online_time_quota_seconds: Mapped[int | None] = mapped_column(BigInteger)
    idle_timeout_seconds: Mapped[int | None] = mapped_column(Integer)
    session_timeout_seconds: Mapped[int | None] = mapped_column(Integer)
    subservice_cap: Mapped[int | None] = mapped_column(Integer)
    daily_bytes: Mapped[int | None] = mapped_column(BigInteger)
    weekly_bytes: Mapped[int | None] = mapped_column(BigInteger)
    monthly_bytes: Mapped[int | None] = mapped_column(BigInteger)
    daily_seconds: Mapped[int | None] = mapped_column(BigInteger)
    weekly_seconds: Mapped[int | None] = mapped_column(BigInteger)
    monthly_seconds: Mapped[int | None] = mapped_column(BigInteger)
    renewal_bytes: Mapped[int | None] = mapped_column(BigInteger)
    charge_provenance: Mapped[str | None] = mapped_column(Text)
    permitted_ras: Mapped[str | None] = mapped_column(Text)
    proxy_endpoint_id: Mapped[str | None] = mapped_column(String(36))
    wireguard_group_id: Mapped[str | None] = mapped_column(String(36))
    relative_seconds: Mapped[int | None] = mapped_column(Integer)
    protocols: Mapped[str] = mapped_column(Text, default="[]")
    quota_mode: Mapped[str | None] = mapped_column(String(16))
    owner_admin_id: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class GroupAccess(Base):
    """Which ISPs may put customers in a group. ONE group definition (`groups`), MANY ISPs: this table is the only place that says who may use it.
    Customer ownership is separate (`customers.reseller_id`); revoking a row never moves, disables or deletes a customer."""
    __tablename__ = "group_access"
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id"), primary_key=True)
    reseller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), primary_key=True, index=True)
    origin: Mapped[str] = mapped_column(String(16), default="owner")       # owner | home | migration | import
    granted_by: Mapped[str | None] = mapped_column(String(36))
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class GroupMerge(Base):
    """One row per ISP-scoped group copy that was folded into its canonical group: the old id, what it was, and where its customers went."""
    __tablename__ = "group_merges"
    old_group_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    canonical_group_id: Mapped[str] = mapped_column(String(36), index=True)
    old_reseller_id: Mapped[str | None] = mapped_column(String(36))
    old_name: Mapped[str] = mapped_column(String(128))
    source_key: Mapped[str | None] = mapped_column(String(128))
    fingerprint: Mapped[str] = mapped_column(String(64))
    customers_moved: Mapped[int] = mapped_column(Integer, default=0)
    merged_by: Mapped[str | None] = mapped_column(String(36))
    merged_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Customer(Base):
    __tablename__ = "customers"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    reseller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), index=True)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id"), index=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    status: Mapped[str] = mapped_column(String(16), default="active")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    relative_seconds: Mapped[int | None] = mapped_column(Integer)
    services: Mapped[str | None] = mapped_column(Text)
    legacy_protocol_ceiling: Mapped[str | None] = mapped_column(Text)
    service_overrides: Mapped[str | None] = mapped_column(Text)        # {family: "enabled" | "disabled"}; a family not listed follows the group
    service_state: Mapped[str | None] = mapped_column(Text)            # {family: {state, code, at}}: the last provisioning outcome that was NOT a success
    service_exceptions: Mapped[str | None] = mapped_column(Text)       # {family: {by, by_name, at, note}}: an Owner/GOD-authorized, audited, ONE-customer exception to the ISP's service ceiling
    first_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    session_cap_override: Mapped[int | None] = mapped_column(Integer)
    credit_units: Mapped[int] = mapped_column(BigInteger, default=0)
    quota_mode: Mapped[str | None] = mapped_column(String(16))
    traffic_quota_bytes: Mapped[int | None] = mapped_column(BigInteger)
    monthly_override_bytes: Mapped[int | None] = mapped_column(BigInteger)
    renewal_used: Mapped[int | None] = mapped_column(BigInteger, default=0)
    source_status: Mapped[str | None] = mapped_column(String(32))
    source_locked: Mapped[int | None] = mapped_column(Integer)
    renew_seconds: Mapped[int | None] = mapped_column(Integer)
    renewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    monthly_expire_day: Mapped[int | None] = mapped_column(Integer)
    temp_extend_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    password_hash: Mapped[str] = mapped_column(Text)
    nt_hash_ref: Mapped[str] = mapped_column(String(36))
    bytes_in: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_out: Mapped[int] = mapped_column(BigInteger, default=0)
    online_seconds: Mapped[int] = mapped_column(BigInteger, default=0)
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    archive_reason: Mapped[str | None] = mapped_column(String(64))
    owner_admin_id: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Admin(Base):
    __tablename__ = "admins"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(Text)
    role: Mapped[str] = mapped_column(String(32))
    permissions_mode: Mapped[str | None] = mapped_column(String(16))
    reseller_id: Mapped[str | None] = mapped_column(ForeignKey("resellers.id"))
    home_reseller_id: Mapped[str | None] = mapped_column(String(36))
    parent_admin_id: Mapped[str | None] = mapped_column(String(36))
    status: Mapped[str] = mapped_column(String(16), default="active")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AdminGrant(Base):
    __tablename__ = "admin_grants"
    __table_args__ = (UniqueConstraint("admin_id", "permission"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    admin_id: Mapped[str] = mapped_column(ForeignKey("admins.id"), index=True)
    permission: Mapped[str] = mapped_column(String(64))
    perm_value: Mapped[str] = mapped_column(Text, default="")


class AdminToken(Base):
    __tablename__ = "admin_tokens"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    admin_id: Mapped[str] = mapped_column(ForeignKey("admins.id"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class RasEndpoint(Base):
    """Sanaei and Shahan inventory. Classic RADIUS and WireGuard stay in their own tables."""

    __tablename__ = "ras_endpoints"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(128), unique=True)
    endpoint: Mapped[str] = mapped_column(String(255), default="")
    status: Mapped[str] = mapped_column(String(32), default="not_configured")
    credential_ref: Mapped[str | None] = mapped_column(String(36))
    last_error: Mapped[str] = mapped_column(String(200), default="")
    qualification: Mapped[str] = mapped_column(String(32), default="unverified")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # A panel with no TLS is reached through a registered server over SSH (its loopback address), never over the open Internet.
    ssh_server_id: Mapped[str | None] = mapped_column(String(32))
    origin: Mapped[str] = mapped_column(String(12), default="existing", server_default="existing")    # existing | installed
    route_mode: Mapped[str] = mapped_column(String(8), default="", server_default="")                 # default route of dedicated inbounds
    route_tunnel_id: Mapped[str | None] = mapped_column(String(32))
    # The ordered tunnel list (JSON, lowest Distance first) the panel's inbounds follow by themselves; "" = no group policy (an Owner's single choice, or none).
    route_candidates: Mapped[str] = mapped_column(Text, default="", server_default="")
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))           # when the panel and its inbounds were last proven to work
    # A Shahan panel registered with an API token: what has been PROVED about it, as JSON (auth / read / write, each with its time and result; empty = nothing). Reset when the token changes.
    api_state: Mapped[str] = mapped_column(Text, default="", server_default="")


class RasAssignment(Base):
    """Desired customer placement. Synchronization must not delete the customer."""

    __tablename__ = "ras_assignments"
    __table_args__ = (UniqueConstraint("endpoint_id", "customer_id", "protocol"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    endpoint_id: Mapped[str] = mapped_column(ForeignKey("ras_endpoints.id"), index=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"), index=True)
    protocol: Mapped[str] = mapped_column(String(32))
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    sync_state: Mapped[str] = mapped_column(String(32), default="pending_authorization")
    remote_email: Mapped[str] = mapped_column(String(128), default="")
    remote_id: Mapped[str] = mapped_column(String(128), default="")
    provisioning_state: Mapped[str] = mapped_column(String(32), default="pending")
    online_state: Mapped[str] = mapped_column(String(16), default="unknown")
    bytes_in: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes_out: Mapped[int] = mapped_column(BigInteger, default=0)
    last_error: Mapped[str] = mapped_column(String(200), default="")
    sync_revision: Mapped[int] = mapped_column(Integer, default=0)
    subscription_ref: Mapped[str | None] = mapped_column(String(36))
    policy_state: Mapped[str] = mapped_column(String(32), default="")
    last_readback: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    presence_reset_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    inbound_ref: Mapped[str] = mapped_column(String(32), default="", server_default="")            # a chosen shared inbound; empty = a dedicated one
    traffic_limit_bytes: Mapped[int | None] = mapped_column(BigInteger)                          # set by the Owner on the assignment; the panel enforces it
    # Shared usage (schema 49): the panel's cumulative counters (`bytes_in` / `bytes_out`) already merged into the customer's shared usage. A later reading adds only the difference.
    counted_in: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    counted_out: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")


class Nas(Base):
    __tablename__ = "nas"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    status: Mapped[str] = mapped_column(String(16), default="active")
    radius_source_address: Mapped[str] = mapped_column(String(64), unique=True)
    management_address: Mapped[str] = mapped_column(String(64))
    secret_ref: Mapped[str] = mapped_column(String(36))
    routeros_major: Mapped[int | None] = mapped_column(Integer)
    disconnect_port: Mapped[int | None] = mapped_column(Integer)
    boot_id: Mapped[int] = mapped_column(Integer, default=1)
    accounting_seen_boot: Mapped[int] = mapped_column(Integer, default=0)
    version_observed: Mapped[str | None] = mapped_column(String(64))
    identity_observed: Mapped[str | None] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class NasManagement(Base):
    """How AccountingPlus manages one classic RAS over the MikroTik API-SSL: where, as whom, which certificate, and what the Owner switched on.

    Kept apart from `nas` so the RADIUS path never reads it. The password is sealed in the secret store (`secret_ref`) and is never returned. The host is the NAS's
    management address. Status columns are written only when something changes, never to record that nothing did."""

    __tablename__ = "nas_management"
    nas_id: Mapped[str] = mapped_column(ForeignKey("nas.id"), primary_key=True)
    enabled: Mapped[int] = mapped_column(Integer, default=0)                     # credentials are stored
    api_port: Mapped[int] = mapped_column(Integer, default=8729)
    username: Mapped[str] = mapped_column(String(64), default="")
    secret_ref: Mapped[str | None] = mapped_column(String(36))
    tls_mode: Mapped[str] = mapped_column(String(8), default="pin")              # pin | verify
    tls_fingerprint: Mapped[str] = mapped_column(String(64), default="")        # SHA-256 of the certificate the Owner pinned, lowercase hex
    monitor_enabled: Mapped[int] = mapped_column(Integer, default=0)             # read /ppp active on a schedule (Owner switch)
    kick_enabled: Mapped[int] = mapped_column(Integer, default=0)                # may remove one PPP session through the API (Owner switch)
    disconnect_method: Mapped[str] = mapped_column(String(8), default="auto")    # auto | api | radius
    status: Mapped[str] = mapped_column(String(24), default="not_configured")
    status_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    routeros_version: Mapped[str] = mapped_column(String(48), default="")
    identity: Mapped[str] = mapped_column(String(64), default="")
    monitor_state: Mapped[str] = mapped_column(String(16), default="")           # available | unavailable | ""
    kick_state: Mapped[str] = mapped_column(String(16), default="")              # unavailable | not_verified | verified | ""
    kick_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str] = mapped_column(String(64), default="")


class RadiusSession(Base):
    __tablename__ = "sessions"
    __table_args__ = (
        UniqueConstraint("nas_id", "boot_id", "acct_session_id"),
        # the sweeper looks only at leases nobody has confirmed, oldest first
        Index("ix_sessions_unconfirmed_lease", "leased_at", postgresql_where=text("state = 'leased'"), sqlite_where=text("state = 'leased'")),
    )
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    customer_id: Mapped[str | None] = mapped_column(ForeignKey("customers.id"), index=True)
    nas_id: Mapped[str] = mapped_column(ForeignKey("nas.id"), index=True)
    boot_id: Mapped[int] = mapped_column(Integer)
    acct_session_id: Mapped[str | None] = mapped_column(String(128))
    attempt_key: Mapped[str] = mapped_column(String(256), index=True)
    state: Mapped[str] = mapped_column(String(16), index=True)
    username: Mapped[str] = mapped_column(String(64), default="")
    billed_in: Mapped[int] = mapped_column(BigInteger, default=0)
    billed_out: Mapped[int] = mapped_column(BigInteger, default=0)
    gen_in: Mapped[int] = mapped_column(BigInteger, default=0)
    gen_out: Mapped[int] = mapped_column(BigInteger, default=0)
    counter_generation: Mapped[int] = mapped_column(Integer, default=1)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    close_reason: Mapped[str | None] = mapped_column(String(64))
    alarm: Mapped[str | None] = mapped_column(String(64))
    disconnect_status: Mapped[str] = mapped_column(String(16), default="none")
    disconnect_attempts: Mapped[int] = mapped_column(Integer, default=0)
    framed_ip: Mapped[str | None] = mapped_column(String(64))
    calling_station_id: Mapped[str] = mapped_column(String(128), default="")
    access_protocol: Mapped[str] = mapped_column(String(16), default="")
    service_class: Mapped[str] = mapped_column(String(32), default="master")
    leased_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PacketReceipt(Base):
    __tablename__ = "packet_receipts"
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    nas_id: Mapped[str] = mapped_column(String(36), index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)      # the retention sweep walks it oldest first


class ChargeRule(Base):
    __tablename__ = "charge_rules"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id"), index=True)
    priority: Mapped[int] = mapped_column(Integer, default=0)
    bytes_per_unit: Mapped[int] = mapped_column(BigInteger)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class QuotaBucket(Base):
    __tablename__ = "quota_buckets"
    __table_args__ = (UniqueConstraint("customer_id", "period", "kind"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"), index=True)
    period: Mapped[str] = mapped_column(String(16))
    kind: Mapped[str] = mapped_column(String(16))
    used: Mapped[int] = mapped_column(BigInteger, default=0)
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    next_reset_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CreditLedger(Base):
    __tablename__ = "credit_ledger"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"), index=True)
    delta: Mapped[int] = mapped_column(BigInteger)
    balance_after: Mapped[int] = mapped_column(BigInteger)
    reason: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WalletLedger(Base):
    """Append-only. A mistake is corrected by a new reversing row, never by changing or deleting one."""

    __tablename__ = "wallet_ledger"
    __table_args__ = (Index("ux_wallet_ledger_idem", "reseller_id", "idempotency_key", unique=True),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    reseller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), index=True)
    delta: Mapped[int] = mapped_column(BigInteger)
    balance_after: Mapped[int] = mapped_column(BigInteger)
    reason: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    kind: Mapped[str] = mapped_column(String(16), default="adjustment")
    reference: Mapped[str] = mapped_column(String(128), default="")
    memo: Mapped[str] = mapped_column(String(500), default="")
    idempotency_key: Mapped[str | None] = mapped_column(String(128))
    actor_id: Mapped[str | None] = mapped_column(String(36))
    actor_name: Mapped[str] = mapped_column(String(64), default="")
    customer_id: Mapped[str | None] = mapped_column(String(36))        # no foreign key: the ledger outlives a purged customer
    customer_name: Mapped[str] = mapped_column(String(64), default="")
    counterparty_id: Mapped[str | None] = mapped_column(String(36))
    reverses_id: Mapped[str | None] = mapped_column(String(36))
    currency: Mapped[str] = mapped_column(String(8), default="")
    # What a charge was for, frozen when it was made: the group, the operation and the tariff line used (a later price change never rewrites a row).
    group_id: Mapped[str | None] = mapped_column(String(36))
    group_name: Mapped[str] = mapped_column(String(128), default="", server_default="")
    operation: Mapped[str] = mapped_column(String(12), default="", server_default="")
    rule_id: Mapped[str | None] = mapped_column(String(32))
    rule_version: Mapped[int | None] = mapped_column(Integer)
    unit_amount: Mapped[int | None] = mapped_column(BigInteger)
    quantity: Mapped[int | None] = mapped_column(Integer)


class MoneySettings(Base):
    """Owner-controlled. Financial writes and automatic charging are both off until the Owner turns them on."""

    __tablename__ = "money_settings"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    currency: Mapped[str] = mapped_column(String(8), default="")      # "" = not chosen; IRR = rial, IRT = toman
    writes_enabled: Mapped[int] = mapped_column(Integer, default=0)
    charging_enabled: Mapped[int] = mapped_column(Integer, default=0)
    block_unpriced: Mapped[int] = mapped_column(Integer, default=1)
    updated_by: Mapped[str | None] = mapped_column(String(36))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuthReply(Base):
    __tablename__ = "auth_replies"
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SchemaMeta(Base):
    __tablename__ = "schema_meta"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(64))


class BackupRecord(Base):
    __tablename__ = "backup_records"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16), default="complete")
    filename: Mapped[str] = mapped_column(String(64))
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(BigInteger)
    schema_version: Mapped[str] = mapped_column(String(16))
    dump_format: Mapped[str] = mapped_column(String(16))
    customer_count: Mapped[int] = mapped_column(Integer, default=0)
    session_count: Mapped[int] = mapped_column(Integer, default=0)
    secret_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class BackupSchedule(Base):
    __tablename__ = "backup_schedule"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    enabled: Mapped[int] = mapped_column(Integer, default=0)
    interval_hours: Mapped[int] = mapped_column(Integer, default=24)
    retention: Mapped[int] = mapped_column(Integer, default=14)
    last_completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str] = mapped_column(String(200), default="")


class WgServer(Base):
    __tablename__ = "wg_servers"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    ssh_target: Mapped[str] = mapped_column(String(128))
    endpoint: Mapped[str] = mapped_column(String(128))
    identity: Mapped[str] = mapped_column(String(128), default="")
    routeros_version: Mapped[str] = mapped_column(String(32), default="")
    status: Mapped[str] = mapped_column(String(16), default="unknown")
    interface_name: Mapped[str] = mapped_column(String(32))
    listen_port: Mapped[int] = mapped_column(Integer)
    marker: Mapped[str] = mapped_column(String(64))
    last_error: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ssh_credential_ref: Mapped[str | None] = mapped_column(String(36))
    # A router is written only after the Owner approved this exact router and scope; empty means read-only.
    write_approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    write_approved_by: Mapped[str] = mapped_column(String(64), default="", server_default="")
    write_scope: Mapped[str] = mapped_column(String(200), default="", server_default="")
    transport: Mapped[str] = mapped_column(String(8), default="ssh", server_default="ssh")     # ssh | api (RouterOS API-SSL, no SSH)
    # What AccountingPlus remembers about preparing this router: how it was entered (host, port the Owner typed), the remembered egress choice,
    # the objects it created, the last check. Never a secret: the credential lives in the secret store behind ssh_credential_ref.
    prep_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")


class WgAllocationGuard(Base):
    """One database lock serializes group pool and customer address reservations."""
    __tablename__ = "wg_allocation_guard"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, default=0)


class WgGroup(Base):
    __tablename__ = "wg_groups"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    subnet: Mapped[str] = mapped_column(String(64))
    listen_port: Mapped[int] = mapped_column(Integer)
    public_key: Mapped[str] = mapped_column(String(64))
    private_ref: Mapped[str] = mapped_column(String(36))
    endpoint_domain: Mapped[str] = mapped_column(String(253), default="", server_default="")
    dns_json: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")
    allowed_ips_json: Mapped[str] = mapped_column(Text, default='["0.0.0.0/0"]', server_default='["0.0.0.0/0"]')
    enabled: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    address_mode: Mapped[str] = mapped_column(String(24), default="legacy_subnet", server_default="legacy_subnet")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WgMember(Base):
    __tablename__ = "wg_members"
    __table_args__ = (UniqueConstraint("group_id", "server_id"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    group_id: Mapped[str] = mapped_column(ForeignKey("wg_groups.id"), index=True)
    server_id: Mapped[str] = mapped_column(ForeignKey("wg_servers.id"), index=True)
    active: Mapped[int] = mapped_column(Integer, default=1, server_default="1")
    replaces_server_id: Mapped[str | None] = mapped_column(String(32))
    routes_approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    routes_approved_by: Mapped[str] = mapped_column(String(64), default="", server_default="")


class WgPeer(Base):
    __tablename__ = "wg_peers"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(64))
    group_id: Mapped[str] = mapped_column(ForeignKey("wg_groups.id"), index=True)
    customer_id: Mapped[str | None] = mapped_column(ForeignKey("customers.id"))
    public_key: Mapped[str] = mapped_column(String(64))
    private_ref: Mapped[str] = mapped_column(String(36))
    tunnel_address: Mapped[str] = mapped_column(String(64))
    scoped_router_id: Mapped[str | None] = mapped_column(String(32))
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    policy_state: Mapped[str] = mapped_column(String(32), default="")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    marker: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WgPlacement(Base):
    __tablename__ = "wg_placements"
    __table_args__ = (UniqueConstraint("peer_id", "server_id"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    peer_id: Mapped[str] = mapped_column(ForeignKey("wg_peers.id"), index=True)
    server_id: Mapped[str] = mapped_column(ForeignKey("wg_servers.id"), index=True)
    actual_state: Mapped[str] = mapped_column(String(16), default="unknown")
    drift: Mapped[str] = mapped_column(String(32), default="")
    handshake_seconds: Mapped[int | None] = mapped_column(Integer)
    rx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    tx_bytes: Mapped[int] = mapped_column(BigInteger, default=0)
    last_error: Mapped[str] = mapped_column(String(200), default="")
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    presence_reset_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Shared usage (schema 49): the router's cumulative rx / tx already merged into the customer's shared usage. A later reading adds only the difference.
    counted_rx: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    counted_tx: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")


class ImportBatch(Base):
    """One uploaded IBSng source. Applying it never writes back to IBSng."""

    __tablename__ = "import_batches"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True)
    source_format: Mapped[str] = mapped_column(String(32))
    source_revision: Mapped[str] = mapped_column(String(16), default="")
    status: Mapped[str] = mapped_column(String(16), default="previewed")
    secret_ref: Mapped[str | None] = mapped_column(String(36))
    report: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ImportLink(Base):
    """Source identity already imported. A second apply cannot create another customer."""

    __tablename__ = "import_links"
    __table_args__ = (UniqueConstraint("source_table", "source_id"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    batch_id: Mapped[str] = mapped_column(ForeignKey("import_batches.id"), index=True)
    source_table: Mapped[str] = mapped_column(String(64))
    source_id: Mapped[str] = mapped_column(String(64))
    local_table: Mapped[str] = mapped_column(String(64))
    local_id: Mapped[str] = mapped_column(String(36))


class CustomerCredential(Base):
    """Recoverable password for authorized display. Ordinary customer reads do not join this table."""

    __tablename__ = "customer_credentials"
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"), primary_key=True)
    secret_ref: Mapped[str | None] = mapped_column(String(36))
    availability: Mapped[str] = mapped_column(String(16), default="unavailable")


class CreationBatch(Base):
    __tablename__ = "creation_batches"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    actor_id: Mapped[str | None] = mapped_column(String(36))
    expression: Mapped[str] = mapped_column(String(128))
    group_id: Mapped[str] = mapped_column(String(36))
    created_count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    request_key: Mapped[str | None] = mapped_column(String(64), unique=True)
    request_fingerprint: Mapped[str | None] = mapped_column(String(64))
    reseller_id: Mapped[str | None] = mapped_column(String(36), index=True)
    actor_name: Mapped[str] = mapped_column(String(64), default="", server_default="")
    reseller_name: Mapped[str] = mapped_column(String(128), default="", server_default="")
    group_name: Mapped[str] = mapped_column(String(128), default="", server_default="")
    requested_count: Mapped[int | None] = mapped_column(Integer)
    failed_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    status: Mapped[str] = mapped_column(String(16), default="legacy", server_default="legacy")
    source: Mapped[str] = mapped_column(String(16), default="legacy", server_default="legacy")
    comment: Mapped[str] = mapped_column(String(500), default="", server_default="")
    currency: Mapped[str | None] = mapped_column(String(8))
    unit_amount: Mapped[int | None] = mapped_column(BigInteger)
    total_charged: Mapped[int | None] = mapped_column(BigInteger)
    ledger_refs: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")
    last_error: Mapped[str] = mapped_column(String(64), default="", server_default="")
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CreationMember(Base):
    __tablename__ = "creation_members"
    __table_args__ = (UniqueConstraint("batch_id", "customer_id"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    batch_id: Mapped[str] = mapped_column(ForeignKey("creation_batches.id"), index=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"), index=True)


class GroupAttribute(Base):
    """Original IBSng group attribute. Editing a customer does not write this row."""

    __tablename__ = "group_attributes"
    __table_args__ = (UniqueConstraint("group_id", "name"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    value: Mapped[str] = mapped_column(Text, default="")


class ImportArchive(Base):
    """Historical values that must not enter active credit, secrets, or policy."""

    __tablename__ = "import_archive"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    batch_id: Mapped[str] = mapped_column(ForeignKey("import_batches.id"), index=True)
    category: Mapped[str] = mapped_column(String(32))
    source_table: Mapped[str] = mapped_column(String(64))
    source_id: Mapped[str] = mapped_column(String(64))
    payload: Mapped[str] = mapped_column(Text, default="{}")


class AuditEvent(Base):
    __tablename__ = "audit_events"
    # a customer's page reads its newest rows (administrator history, connection attempts): without it every page view scans the whole table
    __table_args__ = (Index("ix_audit_events_target", "target_id", "created_at"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    actor_id: Mapped[str | None] = mapped_column(String(36))
    action: Mapped[str] = mapped_column(String(64))
    target_type: Mapped[str] = mapped_column(String(32))
    target_id: Mapped[str | None] = mapped_column(String(36))
    detail: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class OpsJob(Base):
    """Schedule and last result of one monitoring or reconciliation job."""

    __tablename__ = "ops_jobs"
    name: Mapped[str] = mapped_column(String(32), primary_key=True)
    enabled: Mapped[int] = mapped_column(Integer, default=0)
    interval_seconds: Mapped[int] = mapped_column(Integer, default=60)
    scope_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    last_started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_status: Mapped[str] = mapped_column(String(16), default="")
    last_detail: Mapped[str] = mapped_column(Text, default="")


class OpsRun(Base):
    __tablename__ = "ops_runs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    job: Mapped[str] = mapped_column(String(32), index=True)
    trigger: Mapped[str] = mapped_column(String(16), default="schedule")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(16), default="running")
    detail: Mapped[str] = mapped_column(Text, default="")


class OpsAlert(Base):
    """One row per condition. A condition that clears is resolved, and a return reopens the same row."""

    __tablename__ = "ops_alerts"
    __table_args__ = (UniqueConstraint("kind", "subject_type", "subject_id"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    kind: Mapped[str] = mapped_column(String(48), index=True)
    subject_type: Mapped[str] = mapped_column(String(32))
    subject_id: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(12), default="warning")
    state: Mapped[str] = mapped_column(String(12), default="open", index=True)
    message: Mapped[str] = mapped_column(String(240), default="")
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    acknowledged_by: Mapped[str | None] = mapped_column(String(36))
    notified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class OpsLock(Base):
    """Lets the API thread and a separate runner share jobs without running one twice."""

    __tablename__ = "ops_locks"
    name: Mapped[str] = mapped_column(String(48), primary_key=True)
    holder: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class TelegramBot(Base):
    """One registered bot per existing ISP/admin identity; tokens stay in the secret store."""

    __tablename__ = "telegram_bots"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    public_origin: Mapped[str | None] = mapped_column(String(255))
    isp_id: Mapped[str | None] = mapped_column(String(36), unique=True)
    owner_admin_id: Mapped[str | None] = mapped_column(ForeignKey("admins.id"), unique=True)
    token_digest: Mapped[str | None] = mapped_column(String(64), unique=True)
    telegram_bot_id: Mapped[str | None] = mapped_column(String(32), unique=True)
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    features_json: Mapped[str] = mapped_column(Text, default="[]", server_default="[]")
    generation: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    lease_owner: Mapped[str | None] = mapped_column(String(36))
    lease_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_received_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    connectivity_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    webhook_path_digest: Mapped[str | None] = mapped_column(String(64))
    webhook_origin: Mapped[str | None] = mapped_column(String(255))
    last_poll_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    name: Mapped[str] = mapped_column(String(64), default="")
    token_ref: Mapped[str | None] = mapped_column(String(36))
    enabled: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String(24), default="not_configured")
    last_error: Mapped[str] = mapped_column(String(200), default="")
    last_update_id: Mapped[int] = mapped_column(BigInteger, default=0)
    username: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TelegramWebhookUpdate(Base):
    __tablename__ = "telegram_webhook_updates"
    bot_id: Mapped[str] = mapped_column(ForeignKey("telegram_bots.id", ondelete="CASCADE"), primary_key=True)
    update_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    generation: Mapped[int] = mapped_column(Integer)
    sealed_payload: Mapped[str] = mapped_column(Text)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class TelegramRemoteCommand(Base):
    __tablename__ = "telegram_remote_commands"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    bot_id: Mapped[str] = mapped_column(ForeignKey("telegram_bots.id", ondelete="CASCADE"), index=True)
    actor_id: Mapped[str] = mapped_column(String(36))
    generation: Mapped[int] = mapped_column(Integer)
    action: Mapped[str] = mapped_column(String(24))
    payload_json: Mapped[str] = mapped_column(Text)
    state: Mapped[str] = mapped_column(String(12), index=True)
    result_blob: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class TelegramEgress(Base):
    """How the Telegram bots reach api.telegram.org: an ordered policy over Direct / WireGuard. A single row, made when the
    Owner first saves. `profiles_json` holds the public settings and the reference to each sealed credential (never a secret);
    `state_json` is the observed state the worker and the panel share."""

    __tablename__ = "telegram_egress"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)                 # "default"
    policy_json: Mapped[str] = mapped_column(Text, default="[]")                  # [{"id": "direct", "enabled": true}, ...] highest priority first
    profiles_json: Mapped[str] = mapped_column(Text, default="{}")                # {"wireguard": {"public": {...}, "secret_ref": "...", "updated_at": ...}}
    state_json: Mapped[str] = mapped_column(Text, default="{}")
    updated_by: Mapped[str] = mapped_column(String(64), default="")
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class TelegramBinding(Base):
    __tablename__ = "telegram_bindings"
    __table_args__ = (UniqueConstraint("bot_id", "telegram_user_id"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    bot_id: Mapped[str] = mapped_column(ForeignKey("telegram_bots.id"), index=True)
    admin_id: Mapped[str] = mapped_column(ForeignKey("admins.id"), index=True)
    telegram_user_id: Mapped[str] = mapped_column(String(32))
    chat_id: Mapped[str] = mapped_column(String(32))
    telegram_username: Mapped[str] = mapped_column(String(64), default="")
    bound_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CustomerWalletEntry(Base):
    """A customer's own wallet with their reseller, in toman. Append-only like wallet_ledger: a mistake is reversed by a new row, never edited."""

    __tablename__ = "customer_wallet_ledger"
    __table_args__ = (Index("ux_customer_wallet_idem", "customer_id", "idempotency_key", unique=True),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"), index=True)
    delta: Mapped[int] = mapped_column(BigInteger)
    balance_after: Mapped[int] = mapped_column(BigInteger)
    kind: Mapped[str] = mapped_column(String(16))                       # topup | purchase | refund | adjust
    memo: Mapped[str] = mapped_column(String(200), default="")
    idempotency_key: Mapped[str | None] = mapped_column(String(128))
    actor_id: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CustomerTopup(Base):
    """A card-to-card receipt a customer sent to their reseller's bot, until the reseller approves (the wallet is credited) or rejects it."""

    __tablename__ = "customer_topups"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    bot_id: Mapped[str] = mapped_column(ForeignKey("telegram_bots.id", ondelete="CASCADE"), index=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"), index=True)
    amount: Mapped[int] = mapped_column(BigInteger)
    file_id: Mapped[str] = mapped_column(String(256))
    status: Mapped[str] = mapped_column(String(16), default="pending")   # pending | approved | rejected
    decided_by: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class TelegramCustomerBinding(Base):
    __tablename__ = "telegram_customer_bindings"
    __table_args__ = (UniqueConstraint("bot_id", "telegram_user_id"),)

    bot_id: Mapped[str] = mapped_column(ForeignKey("telegram_bots.id", ondelete="CASCADE"), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), primary_key=True)
    code_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    code_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    telegram_user_id: Mapped[str | None] = mapped_column(String(32))
    bound_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    credential_version: Mapped[str] = mapped_column(String(64))


class TelegramPairing(Base):
    """One-time pairing code, stored as a hash. A code works once and expires."""

    __tablename__ = "telegram_pairings"
    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    bot_id: Mapped[str] = mapped_column(String(32))
    admin_id: Mapped[str] = mapped_column(ForeignKey("admins.id"), index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class TelegramPref(Base):
    __tablename__ = "telegram_prefs"
    admin_id: Mapped[str] = mapped_column(ForeignKey("admins.id"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(64), primary_key=True)
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    threshold: Mapped[int | None] = mapped_column(Integer)


class TelegramSettings(Base):
    __tablename__ = "telegram_settings"
    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value_json: Mapped[str] = mapped_column(Text)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class TelegramSent(Base):
    """Cooldown ledger so one condition does not message the same administrator over and over."""

    __tablename__ = "telegram_sent"
    admin_id: Mapped[str] = mapped_column(ForeignKey("admins.id"), primary_key=True)
    kind: Mapped[str] = mapped_column(String(32), primary_key=True)
    subject_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    sent_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TelegramPending(Base):
    """A write the administrator must confirm with a button. The button carries only this id."""

    __tablename__ = "telegram_pending"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    bot_id: Mapped[str] = mapped_column(String(32), default="main", server_default="main")
    payload_json: Mapped[str | None] = mapped_column(Text)
    admin_id: Mapped[str] = mapped_column(ForeignKey("admins.id"), index=True)
    chat_id: Mapped[str] = mapped_column(String(32))
    action: Mapped[str] = mapped_column(String(24))
    target_id: Mapped[str] = mapped_column(String(36))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ClientSettings(Base):
    """Customer app switch and the non-secret service list. The PSK and OpenVPN template are in the secret store."""

    __tablename__ = "client_settings"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    enabled: Mapped[int] = mapped_column(Integer, default=0)
    config_revision: Mapped[int] = mapped_column(Integer, default=1)
    services_json: Mapped[str] = mapped_column(Text, default="[]")
    secret_refs_json: Mapped[str] = mapped_column(Text, default="{}")
    # Fail closed: while `restricted` is 1 only the customer ids in `allowlist_json` can sign in.
    restricted: Mapped[int] = mapped_column(Integer, default=1)
    allowlist_json: Mapped[str] = mapped_column(Text, default="[]")
    # One Android device per customer: `migrate` (the rollout default) lets an app that has not registered a device yet sign in as before, and binds the
    # customer the moment the new app registers one; `enforce` refuses every sign-in and session that is not bound to the customer's registered device.
    device_policy: Mapped[str] = mapped_column(String(12), default="migrate", server_default="migrate")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class OpenVpnProfile(Base):
    """One uploaded OpenVPN profile (a complete .ovpn the Owner supplied): metadata only, nothing secret. The profile itself, including any inline
    private key, is in the secret store under client_settings.secret_refs_json["openvpn_template"]; a replaced version keeps only this record.
    The highest `revision` is the live one."""

    __tablename__ = "openvpn_profiles"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, unique=True)
    filename: Mapped[str] = mapped_column(String(255), default="")
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    remotes_json: Mapped[str] = mapped_column(Text, default="[]")
    summary_json: Mapped[str] = mapped_column(Text, default="{}")
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    uploaded_by: Mapped[str | None] = mapped_column(String(36))
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ClientSession(Base):
    """A signed-in app. Tokens are stored only as hashes, apart from the administrator tokens."""

    __tablename__ = "client_sessions"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"), index=True)
    access_hash: Mapped[str] = mapped_column(String(64), index=True)
    access_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    refresh_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    credential_version: Mapped[str] = mapped_column(String(64))
    platform: Mapped[str | None] = mapped_column(String(32))
    app_version: Mapped[str | None] = mapped_column(String(32))
    device_name: Mapped[str | None] = mapped_column(String(64))
    device_id: Mapped[str | None] = mapped_column(String(32), index=True)          # the registered app device this session is bound to (NULL: a session from before the one-device policy)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ClientRefresh(Base):
    __tablename__ = "client_refresh"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("client_sessions.id"), index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ClientLimit(Base):
    __tablename__ = "client_limits"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    window: Mapped[int] = mapped_column(Integer)
    count: Mapped[int] = mapped_column(Integer, default=0)


class ClientIntent(Base):
    """A short-lived permission to fetch one service profile for one revision."""

    __tablename__ = "client_intents"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    session_id: Mapped[str] = mapped_column(ForeignKey("client_sessions.id"), index=True)
    service_id: Mapped[str] = mapped_column(String(64))
    revision: Mapped[str] = mapped_column(String(64))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ClientSubscription(Base):
    """A customer's revocable subscription link. Lookup uses the hash; the token is kept in the secret store."""

    __tablename__ = "client_subscriptions"
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), index=True)
    secret_ref: Mapped[str] = mapped_column(String(36))
    generation: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PriceRule(Base):
    """One tariff line. Rules are never edited: a change is a new version, and the older one is retired with an end time."""

    __tablename__ = "price_rules"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    reseller_id: Mapped[str | None] = mapped_column(ForeignKey("resellers.id"), index=True)   # null = every reseller
    group_id: Mapped[str | None] = mapped_column(ForeignKey("groups.id"))
    protocol: Mapped[str | None] = mapped_column(String(16))
    operation: Mapped[str] = mapped_column(String(12))                                       # create | renew
    duration_days: Mapped[int | None] = mapped_column(Integer)
    quota_bytes: Mapped[int | None] = mapped_column(BigInteger)                              # -1 = unlimited, null = any
    amount: Mapped[int] = mapped_column(BigInteger)
    currency: Mapped[str] = mapped_column(String(8))
    status: Mapped[str] = mapped_column(String(12), default="draft", index=True)             # draft | active | retired
    effective_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    effective_to: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    note: Mapped[str] = mapped_column(String(240), default="")
    supersedes_id: Mapped[str | None] = mapped_column(String(32))
    created_by: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    activated_by: Mapped[str | None] = mapped_column(String(36))
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    retired_by: Mapped[str | None] = mapped_column(String(36))
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class BillingOperation(Base):
    """Remembers a charged customer operation by its key, so a retry returns the first result and charges nothing."""

    __tablename__ = "billing_operations"
    __table_args__ = (Index("ux_billing_operation_key", "reseller_id", "idempotency_key", unique=True),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    reseller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128))
    kind: Mapped[str] = mapped_column(String(12))
    fingerprint: Mapped[str] = mapped_column(String(64))
    customer_id: Mapped[str | None] = mapped_column(String(36))
    ledger_id: Mapped[str | None] = mapped_column(String(36))
    amount: Mapped[int] = mapped_column(BigInteger, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ServerAssignment(Base):
    """Which ISP an administrator-operable server belongs to (B31). `kind` is "server" (a tunnel server) or "panel" (a Sanaei / Shahan panel). An ISP-scoped administrator with a `servers.*`
    permission may use a server only while it is assigned to an ISP in their scope; the Owner sets and changes assignments. A server with no assignment is the Owner's alone."""

    __tablename__ = "server_assignments"
    __table_args__ = (UniqueConstraint("kind", "target_id", "reseller_id"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    kind: Mapped[str] = mapped_column(String(8))
    target_id: Mapped[str] = mapped_column(String(32), index=True)
    reseller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), index=True)
    created_by: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TunnelServer(Base):
    """A server the Owner registered as a tunnel end (Iran side or foreign). Nothing is written to it until the Owner approves it."""

    __tablename__ = "tunnel_servers"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    role: Mapped[str] = mapped_column(String(8), default="any")                               # source (Iran) | exit (foreign) | any
    ssh_target: Mapped[str] = mapped_column(String(128))
    host: Mapped[str] = mapped_column(String(253))
    note: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    write_approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    write_approved_by: Mapped[str] = mapped_column(String(64), default="", server_default="")
    write_scope: Mapped[str] = mapped_column(String(200), default="", server_default="")
    # What the Owner authorised on THIS server (JSON {"granted": [capability, ...], "at": iso, "by": name}); "" = only what write_approved_at implies. See ng.ras.capabilities.
    capabilities: Mapped[str] = mapped_column(Text, default="", server_default="")
    # How to reach it. The credential (password or private key) lives only in the secret store; the host key is pinned.
    ssh_port: Mapped[int] = mapped_column(Integer, default=22, server_default="22")
    ssh_user: Mapped[str] = mapped_column(String(64), default="root", server_default="root")
    auth_kind: Mapped[str] = mapped_column(String(12), default="agent", server_default="agent")      # password | key | agent
    credential_ref: Mapped[str | None] = mapped_column(String(36))
    host_key: Mapped[str] = mapped_column(Text, default="", server_default="")
    host_fp: Mapped[str] = mapped_column(String(100), default="", server_default="")
    location: Mapped[str] = mapped_column(String(64), default="", server_default="")
    last_test_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_test_ok: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_test_error: Mapped[str] = mapped_column(String(200), default="", server_default="")
    facts: Mapped[str] = mapped_column(Text, default="", server_default="")


class Tunnel(Base):
    """One egress tunnel: an FRP server on the Iran-side source and a client on the foreign exit. Ports and token are fixed at creation."""

    __tablename__ = "tunnels"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    engine: Mapped[str] = mapped_column(String(24), default="frp_egress")
    source_id: Mapped[str] = mapped_column(ForeignKey("tunnel_servers.id"), index=True)
    exit_id: Mapped[str] = mapped_column(ForeignKey("tunnel_servers.id"), index=True)
    control_port: Mapped[int] = mapped_column(Integer)
    proxy_port: Mapped[int] = mapped_column(Integer)
    token_ref: Mapped[str | None] = mapped_column(String(36))
    state: Mapped[str] = mapped_column(String(16), default="planned")        # planned | applying | ready | degraded | stopped | failed | removed
    last_error: Mapped[str] = mapped_column(String(200), default="")
    health_ok: Mapped[int] = mapped_column(Integer, default=0)
    health_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    health_checks: Mapped[str] = mapped_column(Text, default="")
    observed_ip: Mapped[str] = mapped_column(String(64), default="")
    revision: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    distance: Mapped[int] = mapped_column(Integer, default=100, server_default="100")             # 1 = preferred; orders tunnels of one server pair
    ping_check: Mapped[int] = mapped_column(Integer, default=1, server_default="1")               # 0 keeps the tunnel out of automatic selection
    enabled: Mapped[int] = mapped_column(Integer, default=1, server_default="1")                  # 0 = disabled by the Owner: installed and kept, but never selected and never carries (fails closed)
    check_interval: Mapped[int] = mapped_column(Integer, default=30, server_default="30")         # seconds between real-path checks of this tunnel
    fail_threshold: Mapped[int] = mapped_column(Integer, default=3, server_default="3")           # checks failed in a row that take the path out of service
    recover_threshold: Mapped[int] = mapped_column(Integer, default=10, server_default="10")      # checks passed in a row that bring it back (failback)
    fail_streak: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    ok_streak: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    probed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RasRoute(Base):
    """Where one Sanaei assignment's traffic leaves: directly, or through a ready tunnel. A tunnel that is not ready fails closed."""

    __tablename__ = "ras_routes"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    assignment_id: Mapped[str] = mapped_column(ForeignKey("ras_assignments.id"), unique=True)
    mode: Mapped[str] = mapped_column(String(8), default="DIRECT")
    tunnel_id: Mapped[str | None] = mapped_column(ForeignKey("tunnels.id"), index=True)
    state: Mapped[str] = mapped_column(String(24), default="pending")                          # pending | applied | blocked | failed | removing
    last_error: Mapped[str] = mapped_column(String(200), default="")
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    inherited: Mapped[int] = mapped_column(Integer, default=0, server_default="0")               # 1 = follows the endpoint's default route


class RemoteSetting(Base):
    """Small named switches of the Owner (`sanaei_live`: bulk changes to real panels; the auto tunnel group). The former global remote-operations row
    (`remote`) is gone: contacting servers needs no switch, only the permission checks of each operation."""

    __tablename__ = "remote_settings"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    enabled: Mapped[int] = mapped_column(Integer, default=0)
    changed_by: Mapped[str] = mapped_column(String(64), default="")
    changed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    note: Mapped[str] = mapped_column(String(200), default="")


class RemoteJob(Base):
    """A long remote operation run in the background, with the steps it reached. Never holds a secret."""

    __tablename__ = "remote_jobs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    kind: Mapped[str] = mapped_column(String(32))
    target_type: Mapped[str] = mapped_column(String(16), index=True)
    target_id: Mapped[str] = mapped_column(String(32), index=True)
    state: Mapped[str] = mapped_column(String(12), default="queued", index=True)           # queued | running | succeeded | failed | interrupted
    steps: Mapped[str] = mapped_column(Text, default="[]")
    result: Mapped[str] = mapped_column(Text, default="")
    error: Mapped[str] = mapped_column(String(200), default="")
    actor_name: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RasInboundRoute(Base):
    """Where the traffic of one Sanaei inbound that AccountingPlus owns (remark ap-*) leaves: direct or through a ready tunnel."""

    __tablename__ = "ras_inbound_routes"
    __table_args__ = (UniqueConstraint("endpoint_id", "inbound_ref"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    endpoint_id: Mapped[str] = mapped_column(ForeignKey("ras_endpoints.id"), index=True)
    inbound_ref: Mapped[str] = mapped_column(String(32))
    mode: Mapped[str] = mapped_column(String(8), default="DIRECT")
    tunnel_id: Mapped[str | None] = mapped_column(ForeignKey("tunnels.id"), index=True)
    state: Mapped[str] = mapped_column(String(24), default="pending")
    last_error: Mapped[str] = mapped_column(String(200), default="")
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    # A route that follows a group's ordered tunnel list: the tunnel above is the first of these that is ready (never direct).
    candidates: Mapped[str] = mapped_column(Text, default="", server_default="")
    switched_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))        # when a managed route last moved to another tunnel
    managed_by: Mapped[str] = mapped_column(String(12), default="", server_default="")   # "" = a group's own inbound; "oneclick" = a shared Sanaei inbound following One-Click's tunnel group


class ServerDomain(Base):
    """The public domain of a registered server and the state of its TLS certificate. DNS is only ever read, never written."""

    __tablename__ = "server_domains"
    server_id: Mapped[str] = mapped_column(ForeignKey("tunnel_servers.id"), primary_key=True)
    domain: Mapped[str] = mapped_column(String(253))
    state: Mapped[str] = mapped_column(String(16), default="pending")             # pending | dns_blocked | active | expiring | failed
    dns_addresses: Mapped[str] = mapped_column(Text, default="[]")
    issuer: Mapped[str] = mapped_column(String(200), default="")
    not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    renewal: Mapped[str] = mapped_column(String(16), default="")                  # "" | scheduled | failed
    renewal_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str] = mapped_column(String(200), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ServerSetup(Base):
    """What One-Click Setup keeps true on a registered server: its protocols and default tunnel, and how the last run ended."""

    __tablename__ = "server_setups"
    server_id: Mapped[str] = mapped_column(ForeignKey("tunnel_servers.id"), primary_key=True)
    protocols: Mapped[str] = mapped_column(Text, default="[]")
    tunnel_id: Mapped[str | None] = mapped_column(ForeignKey("tunnels.id"))
    state: Mapped[str] = mapped_column(String(12), default="new")                  # new | running | ready | partial | failed
    steps: Mapped[str] = mapped_column(Text, default="[]")
    last_error: Mapped[str] = mapped_column(String(200), default="")
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_ok_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class GroupEgress(Base):
    """The tunnels a group's customers leave through, in order of preference: the first is the primary, the rest are backups."""

    __tablename__ = "group_egress"
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id"), primary_key=True)
    position: Mapped[int] = mapped_column(Integer, primary_key=True)
    tunnel_id: Mapped[str] = mapped_column(ForeignKey("tunnels.id"))


class DashboardPreference(Base):
    __tablename__ = "dashboard_preferences"
    admin_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scope_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    layout_json: Mapped[str] = mapped_column(Text, default="{}")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AdminPresence(Base):
    """Activity of existing authenticated tokens; expired/revoked tokens never count as online."""
    __tablename__ = "admin_presence"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    admin_id: Mapped[str] = mapped_column(String(36), index=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CreationOutcome(Base):
    """Immutable identity snapshot. customer_id is intentionally not an FK: deleting a customer must retain its receipt."""
    __tablename__ = "creation_outcomes"
    __table_args__ = (UniqueConstraint("batch_id", "username"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    batch_id: Mapped[str] = mapped_column(ForeignKey("creation_batches.id"), index=True)
    customer_id: Mapped[str | None] = mapped_column(String(36))
    username: Mapped[str] = mapped_column(String(64))
    result: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(64), default="")


class CustomerLink(Base):
    """A customer's ONE personal configuration link. The link holds nothing but a random token: the page it opens is built from the live service engines on every
    request (there is no stored copy of any configuration, password or key). The token is looked up by its SHA-256 and kept sealed in the secret store so an authorized
    administrator can copy it again; a revoked or deleted link answers exactly like one that never existed."""
    __tablename__ = "customer_links"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    secret_ref: Mapped[str] = mapped_column(String(36))
    created_by: Mapped[str] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(36))
    show_password: Mapped[int] = mapped_column(Integer, default=0)          # the page may print the customer's password (only when the issuing administrator may reveal passwords)
    code_hash: Mapped[str | None] = mapped_column(String(255))              # optional extra check: a code the customer must type first (shown once to the administrator)
    code_failures: Mapped[int] = mapped_column(Integer, default=0)
    last_access_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    access_count: Mapped[int] = mapped_column(Integer, default=0)


class CustomerEndpoint(Base):
    """The published L2TP / SSTP server addresses ONE customer was given (two per protocol), kept so the personal page, the exports and the admin popups all show the same two
    and a refresh never changes them. Display data only: nothing here configures a router, creates a RADIUS user or changes routing. A row is replaced only when its host
    left the Owner's published list (removed, disabled)."""
    __tablename__ = "customer_endpoints"
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), primary_key=True)
    protocol: Mapped[str] = mapped_column(String(16), primary_key=True)
    slot: Mapped[int] = mapped_column(Integer, primary_key=True)             # 1 or 2
    hostname: Mapped[str] = mapped_column(String(253))
    assigned_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AppGuide(Base):
    """One entry of the Owner's customer application and installation guide registry: which app to install for a protocol on Android or iOS, where to get it, and the Owner's own
    VIPServer tutorial (and optional video). The personal customer page reads this table live, so an edit shows on every existing link."""
    __tablename__ = "app_guides"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    protocol: Mapped[str] = mapped_column(String(16), index=True)
    platform: Mapped[str] = mapped_column(String(8))                         # android | ios
    app_name: Mapped[str] = mapped_column(String(64))
    app_url: Mapped[str] = mapped_column(String(500), default="")
    guide_url: Mapped[str] = mapped_column(String(500), default="")
    video_url: Mapped[str] = mapped_column(String(500), default="")
    note: Mapped[str] = mapped_column(String(240), default="")
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    position: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ClientDevice(Base):
    """RETIRED 2026-11-18 (the Owner cancelled the one-phone login rule; nothing writes or reads this table any more, production never held a row). Kept, not dropped.
    The ONE Android phone a customer's app login was bound to. The app generates an EC P-256 key pair in the Android Keystore; the server keeps only its PUBLIC key and
    a fingerprint. A sign-in or a token refresh must be signed by that key (`ng.clientapi.devices`). `status` is `active` (at most one per customer: a partial unique
    index makes the first registration atomic) or `revoked` (reset by an administrator: that key can never register again for this customer)."""
    __tablename__ = "client_devices"
    __table_args__ = (UniqueConstraint("customer_id", "key_fp"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), index=True)
    key_fp: Mapped[str] = mapped_column(String(64))
    public_key: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(10), default="active")
    platform: Mapped[str | None] = mapped_column(String(32))
    device_name: Mapped[str | None] = mapped_column(String(100))
    app_version: Mapped[str | None] = mapped_column(String(64))
    registered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_by: Mapped[str | None] = mapped_column(String(36))
    revoked_reason: Mapped[str | None] = mapped_column(String(120))


class ClientChallenge(Base):
    """A single-use random value the app must sign to prove it holds its device key (login or refresh). Stored only as a hash, valid for two minutes."""
    __tablename__ = "client_challenges"
    nonce_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ConcurrencySettings(Base):
    """The global Multi-Login policy (`ng.domain.concurrency`), one row `default`. `mode`: `off` (nothing is evaluated), `monitor` (every decision is made and written to the
    audit as `concurrency.would_deny`, nobody is refused) or `enforce` (the second connection is refused). `scope`: `selected` (only the customers listed in `concurrency_scope`: the Owner's
    test customers) or `all` (every customer: needs the Owner's explicit approval and is set only with a confirmation). The windows are how long evidence counts as evidence."""
    __tablename__ = "concurrency_settings"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    mode: Mapped[str] = mapped_column(String(8), default="off", server_default="off")
    scope: Mapped[str] = mapped_column(String(8), default="selected", server_default="selected")
    stale_seconds: Mapped[int] = mapped_column(Integer, default=600, server_default="600")           # a RADIUS session silent this long stops counting (it still holds its own RADIUS seat)
    evidence_seconds: Mapped[int] = mapped_column(Integer, default=180, server_default="180")        # WireGuard / panel presence older than this is not evidence
    hold_seconds: Mapped[int] = mapped_column(Integer, default=120, server_default="120")            # a profile just handed to the app counts as an admission this long
    peer_control: Mapped[str] = mapped_column(String(8), default="off", server_default="off")
    exclusive_family: Mapped[int] = mapped_column(Integer, default=1, server_default="1")       # 1: one connection type at a time (Owner 2026-12-18), see ng.domain.exclusive        # `on`: while a customer's allowance is full, the normal sync switches that customer's IDLE WireGuard peers and panel clients off (never a live one)
    updated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_by: Mapped[str | None] = mapped_column(String(36))


class ConcurrencyScope(Base):
    """A customer the single-connection policy applies to while `concurrency_settings.scope` is `selected` (the Owner's test customers)."""
    __tablename__ = "concurrency_scope"
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), primary_key=True)
    added_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    added_by: Mapped[str | None] = mapped_column(String(36))


class CustomerSearchPref(Base):
    """An administrator's Advanced Search result columns and page size (their own preference; nothing about a customer)."""
    __tablename__ = "customer_search_prefs"
    admin_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    columns_json: Mapped[str] = mapped_column(Text, default="[]")
    page_size: Mapped[int] = mapped_column(Integer, default=50)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CustomerSelection(Base):
    """A stored selection of customers (Advanced Search): exactly these ids, resolved once on the server inside the administrator's scope. A bulk action refers to it by id, so a customer who
    matches the filter LATER is never touched, and nothing outside the scope the administrator had when it was made can be."""
    __tablename__ = "customer_selections"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    admin_id: Mapped[str] = mapped_column(String(36), index=True)
    kind: Mapped[str] = mapped_column(String(16), default="filter")          # filter | ids
    filter_json: Mapped[str] = mapped_column(Text, default="{}")
    ids_json: Mapped[str] = mapped_column(Text, default="[]")
    total: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class CustomerBulkJob(Base):
    """One audited bulk action over a stored selection: previewed, confirmed, processed in bounded chunks, resumable, with one result row per customer."""
    __tablename__ = "customer_bulk_jobs"
    __table_args__ = (UniqueConstraint("admin_id", "idempotency_key"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    admin_id: Mapped[str] = mapped_column(String(36), index=True)
    admin_name: Mapped[str] = mapped_column(String(64), default="")
    action: Mapped[str] = mapped_column(String(24))
    params_json: Mapped[str] = mapped_column(Text, default="{}")
    selection_id: Mapped[str | None] = mapped_column(String(36))
    idempotency_key: Mapped[str | None] = mapped_column(String(80))
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)   # queued | running | completed | partial | failed | cancelled
    total: Mapped[int] = mapped_column(Integer, default=0)
    done: Mapped[int] = mapped_column(Integer, default=0)
    succeeded: Mapped[int] = mapped_column(Integer, default=0)
    failed: Mapped[int] = mapped_column(Integer, default=0)
    skipped: Mapped[int] = mapped_column(Integer, default=0)
    checkpoint_json: Mapped[str] = mapped_column(Text, default="{}")               # the verified backup taken before a destructive action
    error: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CustomerBulkItem(Base):
    __tablename__ = "customer_bulk_items"
    job_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    customer_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    position: Mapped[int] = mapped_column(Integer, default=0)
    username: Mapped[str] = mapped_column(String(64), default="")
    state: Mapped[str] = mapped_column(String(12), default="pending", index=True)  # pending | ok | failed | skipped
    reason: Mapped[str] = mapped_column(String(64), default="")
    detail_json: Mapped[str] = mapped_column(Text, default="{}")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ClientTester(Base):
    """A customer account the Owner has authorized to open the app's hidden Advanced Profiles section. The seven taps only discover the entry; THIS row is the authorization, checked by the
    server every time the section is opened. It grants nothing on the backend: the profiles that section manages live only on the phone."""
    __tablename__ = "client_testers"
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id"), primary_key=True)
    granted_by: Mapped[str | None] = mapped_column(String(36))
    granted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ClientAdvancedUnlock(Base):
    """The shared unlock password of the Android app's hidden Advanced Profiles section: ONE row, only a salted hash, rotated by the Owner (`version` counts the rotations). It opens local tools on the phone and
    nothing else: no administrator, customer or infrastructure right hangs on it."""
    __tablename__ = "client_advanced_unlock"
    id: Mapped[str] = mapped_column(String(16), primary_key=True)
    password_hash: Mapped[str] = mapped_column(Text)
    version: Mapped[int] = mapped_column(Integer, default=1)
    set_by: Mapped[str | None] = mapped_column(String(36))
    set_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CustomerConfig(Base):
    """A VPN configuration an administrator attached to ONE existing customer. The text (a proxy link, a WireGuard configuration or an OpenVPN client profile) is sealed in the secret store; `summary_json`
    holds non-secret facts. `source` is always `external`: the server it names is not necessarily AccountingPlus's, so AccountingPlus claims neither its traffic counters nor its expiry."""
    __tablename__ = "customer_configs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), index=True)
    protocol: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(60))
    secret_ref: Mapped[str] = mapped_column(String(36))
    summary_json: Mapped[str] = mapped_column(Text, default="{}")
    source: Mapped[str] = mapped_column(String(12), default="external")
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    created_by: Mapped[str] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SanaeiBackup(Base):
    """One versioned backup of ONE Sanaei panel: what is needed to rebuild its managed user inventory without contacting the panel again. The body (inbounds with their clients'
    identities, the AccountingPlus placements, the server record without its credential) is encrypted in the secret store (`secret_ref`); this row is its index. Never a public URL."""

    __tablename__ = "sanaei_backups"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    endpoint_id: Mapped[str] = mapped_column(String(32), index=True)                 # not a foreign key: a backup outlives the panel it was taken from
    endpoint_name: Mapped[str] = mapped_column(String(128), default="")
    kind: Mapped[str] = mapped_column(String(12), default="daily")                   # daily | manual | detach
    version: Mapped[int] = mapped_column(Integer, default=1)                         # the format of the body
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    status: Mapped[str] = mapped_column(String(12), default="complete")              # complete | partial | failed
    secret_ref: Mapped[str | None] = mapped_column(String(36))
    sha256: Mapped[str] = mapped_column(String(64), default="")
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    parent_id: Mapped[str | None] = mapped_column(String(32))                        # the full backup an incremental one builds on
    clients: Mapped[int] = mapped_column(Integer, default=0)
    inbounds: Mapped[int] = mapped_column(Integer, default=0)
    changed: Mapped[int] = mapped_column(Integer, default=0)                         # clients added or changed since the parent (all, for a full backup)
    completeness: Mapped[str] = mapped_column(Text, default="")                      # JSON: what the backup holds and what it could not capture
    error: Mapped[str] = mapped_column(String(200), default="")


class SanaeiJob(Base):
    """A bulk operation on Sanaei placements that outlives the request: delete, migrate to another panel, restore from a backup. Items carry the per-user results."""

    __tablename__ = "sanaei_jobs"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))                                    # delete | migrate | restore
    state: Mapped[str] = mapped_column(String(12), default="preview", index=True)    # preview | queued | running | done | partial | cancelled
    source_id: Mapped[str | None] = mapped_column(String(32))                        # the panel the users are on (None for a restore from a backup)
    target_id: Mapped[str | None] = mapped_column(String(32))
    backup_id: Mapped[str | None] = mapped_column(String(32))
    options: Mapped[str] = mapped_column(Text, default="{}")
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SanaeiJobItem(Base):
    __tablename__ = "sanaei_job_items"
    __table_args__ = (UniqueConstraint("job_id", "assignment_id"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    job_id: Mapped[str] = mapped_column(ForeignKey("sanaei_jobs.id"), index=True)
    assignment_id: Mapped[str] = mapped_column(String(32), index=True)               # the placement on the source (for a restore: the backup's own id of it)
    customer_id: Mapped[str | None] = mapped_column(String(36))
    username: Mapped[str] = mapped_column(String(128), default="")
    protocol: Mapped[str] = mapped_column(String(32), default="")
    state: Mapped[str] = mapped_column(String(12), default="pending", index=True)    # pending | ok | failed | skipped | conflict
    code: Mapped[str] = mapped_column(String(64), default="")
    detail: Mapped[str] = mapped_column(String(300), default="")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    target_assignment_id: Mapped[str | None] = mapped_column(String(32))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RadiusCredential(Base):
    """The NT hash FreeRADIUS verifies PAP and MS-CHAPv2 against on the native path (ng.radius.native). One row per customer, written in the same
    transaction as the customer's `nt_hash_ref` (the secret file stays the source); a row naming another reference than the customer's is never used."""
    __tablename__ = "radius_credentials"
    customer_id: Mapped[str] = mapped_column(ForeignKey("customers.id", ondelete="CASCADE"), primary_key=True)
    nt_hash_ref: Mapped[str] = mapped_column(String(36))
    nt_hash: Mapped[bytes] = mapped_column(LargeBinary)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RadiusDisconnectQueue(Base):
    """Sessions the native accounting path wants disconnected; the RADIUS agent sends the Disconnect-Request outside the packet's transaction."""
    __tablename__ = "radius_disconnect_queue"
    session_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class RadiusRouterEvidence(Base):
    """The router monitor's last good read of one router's active list (JSON ids {acct_session_id: name} and names), for the native lease veto."""
    __tablename__ = "radius_router_evidence"
    nas_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ids: Mapped[str] = mapped_column(Text, default="{}")
    names: Mapped[str] = mapped_column(Text, default="[]")


class RadiusNativeSetting(Base):
    """Values the native RADIUS functions read (interim, lease TTL, installed SQL digest, agent heartbeat)."""
    __tablename__ = "radius_native_settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")


# ---- Agency (multi-level resellers): schema 65. Independent of the generic Wallet/Auto-Charge (`resellers.wallet_units`, `wallet_ledger`). ----

class AgencyAccount(Base):
    """One agent's rial (toman) wallet. The balance can never go below zero (guarded UPDATE); the history is `agency_wallet_ledger`."""
    __tablename__ = "agency_accounts"
    reseller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), primary_key=True)
    wallet: Mapped[int] = mapped_column(BigInteger, default=0)


class AgencyWalletEntry(Base):
    """Append-only. A mistake is corrected by a reversing row, never by editing or deleting one."""
    __tablename__ = "agency_wallet_ledger"
    __table_args__ = (Index("ux_agency_wallet_idem", "reseller_id", "idempotency_key", unique=True),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    reseller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), index=True)
    delta: Mapped[int] = mapped_column(BigInteger)
    balance_after: Mapped[int] = mapped_column(BigInteger)
    kind: Mapped[str] = mapped_column(String(16))           # god_credit | transfer_in | transfer_out | quota_buy | quota_sale | adjust | reversal
    reason: Mapped[str] = mapped_column(String(200), default="")
    counterparty_id: Mapped[str | None] = mapped_column(String(36))
    group_id: Mapped[str | None] = mapped_column(String(36))
    quantity: Mapped[int | None] = mapped_column(Integer)
    unit_price: Mapped[int | None] = mapped_column(BigInteger)
    reverses_id: Mapped[str | None] = mapped_column(String(36))
    idempotency_key: Mapped[str] = mapped_column(String(128))
    actor_id: Mapped[str | None] = mapped_column(String(36))
    actor_name: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AgencyQuota(Base):
    """How many accounts of a group an agent may still create or resell. A right, not a pre-made VPN user."""
    __tablename__ = "agency_quota"
    reseller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), primary_key=True)
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id"), primary_key=True)
    quantity: Mapped[int] = mapped_column(Integer, default=0)


class AgencyQuotaEntry(Base):
    __tablename__ = "agency_quota_ledger"
    __table_args__ = (Index("ux_agency_quota_idem", "reseller_id", "idempotency_key", unique=True),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    reseller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), index=True)
    group_id: Mapped[str] = mapped_column(String(36))
    delta: Mapped[int] = mapped_column(Integer)
    balance_after: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(16))           # god_supply | buy | sell | customer | refund | adjust
    counterparty_id: Mapped[str | None] = mapped_column(String(36))
    customer_id: Mapped[str | None] = mapped_column(String(36))
    unit_price: Mapped[int | None] = mapped_column(BigInteger)
    idempotency_key: Mapped[str] = mapped_column(String(128))
    actor_id: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AgencyPrice(Base):
    """What `seller_id` charges for ONE account of a group. `buyer_key` = a direct sub-agent's reseller id, "*" (every sub-agent without an own row) or "customers" (end customers).
    No row = the group is not offered to that buyer. A change is an UPDATE of the current price only; sales freeze their own unit price in the ledgers."""
    __tablename__ = "agency_prices"
    __table_args__ = (UniqueConstraint("seller_id", "buyer_key", "group_id"),)
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    seller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), index=True)
    buyer_key: Mapped[str] = mapped_column(String(36))
    group_id: Mapped[str] = mapped_column(ForeignKey("groups.id"))
    price: Mapped[int] = mapped_column(BigInteger)
    updated_by: Mapped[str | None] = mapped_column(String(36))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AgencyIdentity(Base):
    """The phone a Telegram user shared through request_contact with the CENTRAL bot (contact.user_id == sender). One row per Telegram user; shared only with GOD."""
    __tablename__ = "agency_identities"
    telegram_user_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    phone: Mapped[str | None] = mapped_column(String(20))              # RETIRED (schema 66): new rows keep the number only encrypted (`phone_ref`) and searchable by `phone_digest`
    phone_ref: Mapped[str | None] = mapped_column(String(36))          # secret-store reference of the E.164 number
    phone_digest: Mapped[str | None] = mapped_column(String(64), index=True)   # HMAC-SHA256(key in the secret store, E.164): exact search without the number
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    via_bot_id: Mapped[str | None] = mapped_column(String(32))


class AgencyPhoneChange(Base):
    """A registered person asked to change the number: nothing changes until GOD approves."""
    __tablename__ = "agency_phone_changes"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    telegram_user_id: Mapped[str] = mapped_column(String(32), index=True)
    new_ref: Mapped[str] = mapped_column(String(36))
    new_digest: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(12), default="pending")       # pending | approved | rejected
    decided_by: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class ShopOrder(Base):
    """A customer's purchase in an agent's bot that is paid by a card-to-card receipt: new account, renewal, extra traffic or extra time.
    The agent's quota, the account and the delivery happen only when the order is approved, once (the id is the idempotency key)."""
    __tablename__ = "shop_orders"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    bot_id: Mapped[str] = mapped_column(ForeignKey("telegram_bots.id", ondelete="CASCADE"), index=True)
    telegram_user_id: Mapped[str] = mapped_column(String(32), index=True)
    customer_id: Mapped[str | None] = mapped_column(String(36))
    seller_id: Mapped[str] = mapped_column(String(36), index=True)         # the agent (ISP row) that sells
    kind: Mapped[str] = mapped_column(String(12), default="new")           # new | renew | traffic | time
    product_id: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(64), default="")
    group_id: Mapped[str] = mapped_column(String(36))
    days: Mapped[int] = mapped_column(Integer, default=0)
    traffic_gb: Mapped[int] = mapped_column(Integer, default=0)
    price: Mapped[int] = mapped_column(BigInteger)                         # frozen at order time
    file_id: Mapped[str | None] = mapped_column(String(256))
    status: Mapped[str] = mapped_column(String(16), default="awaiting_receipt", index=True)   # awaiting_receipt | pending | approved | rejected | failed
    discount_id: Mapped[str | None] = mapped_column(String(32))
    discount_amount: Mapped[int] = mapped_column(BigInteger, default=0, server_default="0")
    error: Mapped[str] = mapped_column(String(80), default="")
    decided_by: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


# ---- schema 67: discounts, support tickets, agent payment receipts, one-time bot setup links ----

class DiscountCode(Base):
    """An agent's own code for his own shop. It changes what HIS customer pays; wholesale price, quota and agent wallets are untouched."""
    __tablename__ = "discount_codes"
    __table_args__ = (UniqueConstraint("reseller_id", "code"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    reseller_id: Mapped[str] = mapped_column(ForeignKey("resellers.id"), index=True)
    code: Mapped[str] = mapped_column(String(24))
    kind: Mapped[str] = mapped_column(String(8))                    # percent | amount
    value: Mapped[int] = mapped_column(BigInteger)
    starts_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    ends_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    max_uses: Mapped[int] = mapped_column(Integer, default=0)       # 0 = no limit
    per_customer: Mapped[int] = mapped_column(Integer, default=1)
    product_ids: Mapped[str] = mapped_column(Text, default="[]")    # [] = every product
    enabled: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SupportTicket(Base):
    __tablename__ = "support_tickets"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    bot_id: Mapped[str] = mapped_column(ForeignKey("telegram_bots.id", ondelete="CASCADE"), index=True)
    reseller_id: Mapped[str] = mapped_column(String(36), index=True)         # the responsible agent
    customer_id: Mapped[str | None] = mapped_column(String(36))
    telegram_user_id: Mapped[str] = mapped_column(String(32), index=True)
    subject: Mapped[str] = mapped_column(String(80), default="")
    status: Mapped[str] = mapped_column(String(16), default="open", index=True)     # open | answered | need_info | closed
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SupportMessage(Base):
    __tablename__ = "support_messages"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    ticket_id: Mapped[str] = mapped_column(ForeignKey("support_tickets.id", ondelete="CASCADE"), index=True)
    from_customer: Mapped[int] = mapped_column(Integer, default=1)
    text: Mapped[str] = mapped_column(Text, default="")
    file_id: Mapped[str | None] = mapped_column(String(256))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))       # a staff reply written in the panel is sent by the bot worker, once


class AgencyPayment(Base):
    """An agent's card-to-card receipt to his upstream; approving it moves wallet money (once: the id is the idempotency key)."""
    __tablename__ = "agency_payments"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    bot_id: Mapped[str] = mapped_column(String(32))
    payer_id: Mapped[str] = mapped_column(String(36), index=True)
    payee_id: Mapped[str] = mapped_column(String(36), index=True)
    chat_id: Mapped[str] = mapped_column(String(32))
    amount: Mapped[int] = mapped_column(BigInteger)
    file_id: Mapped[str] = mapped_column(String(256), default="")
    status: Mapped[str] = mapped_column(String(12), default="pending")        # pending | approved | rejected
    reason: Mapped[str] = mapped_column(String(200), default="")
    decided_by: Mapped[str | None] = mapped_column(String(36))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class BotSetupLink(Base):
    """One-time link to hand a BotFather token to the server without it ever being a chat message."""
    __tablename__ = "bot_setup_links"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    admin_id: Mapped[str] = mapped_column(ForeignKey("admins.id"), index=True)
    bot_id: Mapped[str] = mapped_column(String(32))                           # the bot the request came from
    chat_id: Mapped[str] = mapped_column(String(32))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PresenceEvent(Base):
    """A WireGuard or Proxy connection as the presence observations saw it: opened when a customer first shows online, closed when he no longer does (schema 68).
    The Classic VPN log stays the RADIUS sessions table."""
    __tablename__ = "presence_events"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    customer_id: Mapped[str] = mapped_column(String(36), index=True)
    family: Mapped[str] = mapped_column(String(12))
    where: Mapped[str] = mapped_column(String(200), default="")
    detail: Mapped[str] = mapped_column(String(200), default="")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)


class LifecycleState(Base):
    """What the lifecycle job last applied to a customer's WireGuard / Proxy backends, so it acts only on a change; `cleaned_at` once the expired customer's peers and panel clients were removed."""
    __tablename__ = "lifecycle_state"
    customer_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    state: Mapped[str] = mapped_column(String(80), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    cleaned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
