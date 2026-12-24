import asyncio
import hmac
import os
import shutil
import tempfile
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.routing import APIRoute
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field, StrictInt
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, OperationalError

from ng.radius import native as native_radius
from ng.backup.service import BackupService
from ng.billing.accounting import AccountingService
from ng.billing.pricing import Billing, PricingService
from ng.billing.wallet import WalletService
from ng.clientapi import routes as client_routes
from ng.clientapi.delivery import SubscriptionDelivery
from ng.clientapi.service import ClientApi
from ng.imports.activation import PilotActivation
from ng.imports.service import ImportService
from ng.imports.uploads import UploadJobs
from ng.db import create_schema, is_contention, make_engine, make_sessions
from ng.ops.service import OpsService
from ng.ras.detach import ServerDetachService
from ng.ras.sanaei_ops import SanaeiOps
from ng.ras.server_decommission import ServerDecommissionService
from ng.ras.server_setup import ServerSetupService
from ng.ras.service import RasService
from ng.ras.radius_control import RadiusControl
from ng.ras.radius_sync import RadiusSync
from ng.ras.api_setup import ApiSetup
from ng.ras.management import ManagementService
from ng.ras.sanaei import PanelError
from ng.sessions.leases import LeaseAdmin
from ng.radius.bridge import build_rest_accounting_body
from ng.radius.clients import secret_warnings
from ng.remote import JobService
from ng.tunnels.service import TunnelService
from ng.telegram.service import TelegramService
from ng.wireguard.service import WireGuardService
from ng.domain import group_catalog
from ng.domain.customer_removal import CustomerRemoval
from ng.domain.customer_services import CustomerServices
from ng.domain.directory import Directory, _UNSET
from ng.domain.rbac import Conflict, Denied, owner_like, true_owner
from ng.domain.service_details import ServiceDetails
from ng.models import Customer, Group, Nas, RadiusSession
from ng.radius.disconnect_packet import send_disconnect
from ng.radius.service import AuthRequest, RadiusPolicy
from ng.security.secrets import MemorySecretStore
from ng.sessions.sql import SqlStore
from ng.security.source import client_address
from ng.sessions.types import AcctPacket, ObservedSession


IMPORT_DISK_CHECK_BYTES = 64 * 1024 * 1024        # free disk space is re-checked after every this many streamed bytes
IMPORT_MAX_BYTES = 64 * 1024 ** 3        # absolute sanity cap for an IBSng archive; the practical limits are free disk space and one archive at a time

ANONYMOUS_PATHS = ("/api/login", "/api/portal/", "/api/client/v1/login", "/api/client/v1/refresh", "/api/client/v1/device/challenge")
UPLOAD_PATHS = ("/api/restore/upload", "/api/imports/")
ANONYMOUS_BODY_LIMIT = 64 * 1024
RADIUS_REST_ACCOUNTING_PATH = "/internal/radius/accounting/rest"
RADIUS_REST_BODY_LIMIT = 64 * 1024
API_BODY_LIMIT = 16 * 1024 * 1024


def body_limit_for(path: str) -> int | None:
    if path == RADIUS_REST_ACCOUNTING_PATH:
        return RADIUS_REST_BODY_LIMIT
    return ANONYMOUS_BODY_LIMIT if path.startswith(ANONYMOUS_PATHS) else None if path.startswith(UPLOAD_PATHS) else API_BODY_LIMIT


class RadiusRestartBody(BaseModel):
    confirm: bool = False


class LeaseClearBody(BaseModel):
    confirm: bool = False
    acct_session_id: str | None = None       # the lease the Owner reviewed: its Acct-Session-Id and lease time are checked again at the moment of closing
    leased_at: str | None = None


class MoneySettingsBody(BaseModel):
    currency: str | None = None
    writes_enabled: bool | None = None
    charging_enabled: bool | None = None
    block_unpriced: bool | None = None


class PriceRuleBody(BaseModel):
    service_family: str | None = None
    operation: str
    amount: StrictInt
    reseller_id: str | None = None
    group_id: str | None = None
    protocol: str | None = None
    duration_days: StrictInt | None = None
    quota_bytes: StrictInt | None = None
    note: str = ""
    supersedes_id: str | None = None


class GroupPriceBody(BaseModel):
    group_id: str
    amount: StrictInt
    reseller_id: str | None = None
    note: str = ""


class GroupPriceResetBody(BaseModel):
    group_id: str
    reseller_id: str


class WalletCreditBody(BaseModel):
    reseller_id: str
    amount: StrictInt
    reason: str
    key: str
    reference: str = ""
    memo: str = ""


class GodBody(BaseModel):
    enabled: bool


class WalletAdjustBody(BaseModel):
    reseller_id: str
    amount: StrictInt    # signed: positive credits the wallet, negative debits it; a JSON true or 1.5 is refused
    reason: str
    key: str
    reference: str = ""
    memo: str = ""


class WalletTransferBody(BaseModel):
    from_id: str
    to_id: str
    amount: StrictInt
    key: str
    reference: str = ""
    memo: str = ""


class WalletReverseBody(BaseModel):
    ledger_id: str
    key: str
    memo: str = ""


class WalletLimitBody(BaseModel):
    reseller_id: str
    credit_limit: StrictInt


class TelegramBotBody(BaseModel):
    token: str
    name: str = ""


class TelegramEnableBody(BaseModel):
    enabled: bool


class TelegramPrefBody(BaseModel):
    kind: str
    enabled: bool


class OpsJobBody(BaseModel):
    scope: dict[str, list[str]] | None = None
    enabled: bool | None = None
    interval_seconds: int | None = None


class LoginBody(BaseModel):
    username: str = Field(max_length=256)
    password: str = Field(max_length=4096)


class ResellerBody(BaseModel):
    services: list[str] | None = None
    name: str
    parent_id: str | None = None
    max_session_cap: int = 1
    allowed_protocols: list[str] | None = None
    max_customers: int | None = None


class ResellerUpdate(BaseModel):
    services: list[str] | None = None
    name: str | None = None
    parent_id: str | None = None
    max_session_cap: int | None = None
    max_customers: int | None = None
    status: str | None = None
    allow_protocols: list[str] | None = None        # adds to the ceiling, Owner only; never removes


class GroupBody(BaseModel):
    description: str | None = None
    permitted_ras: list[str] | None = None
    proxy_endpoint_id: str | None = None
    wireguard_group_id: str | None = None
    relative_seconds: int | None = None
    services: list[str] | None = None
    reseller_id: str | None = None          # the ISP that owns an ISP-private group; omitted for a catalog group (Owner only)
    catalog: bool = False
    name: str
    session_cap: int = 1
    protocols: list[str] | None = None
    traffic_quota_bytes: int | None = None
    online_time_quota_seconds: int | None = None
    idle_timeout_seconds: int | None = None
    session_timeout_seconds: int | None = None


class GroupAccessBody(BaseModel):
    reseller_ids: list[str] = []


class ResellerGroupsBody(BaseModel):
    group_ids: list[str] = []


class CustomerBody(BaseModel):
    status: str = "active"
    services: list[str] | None = None
    reseller_id: str
    group_id: str
    username: str
    password: str
    relative_seconds: int | None = None
    session_cap_override: int | None = None
    expires_at: datetime | None = None
    quota_mode: str | None = None
    traffic_quota_bytes: int | None = None


# Every subscription policy of a NEW customer comes from the selected group (Owner, 2026-11-18): validity, traffic, Multi-Login and services. Per-customer values are set AFTER creation, on the
# customer. These fields are therefore refused at creation (not merely hidden in the panel); `null`, an empty value and `quota_mode: "inherit"` say "from the group" and are accepted.
CREATE_POLICY_FIELDS = ("relative_seconds", "session_cap_override", "expires_at", "quota_mode", "traffic_quota_bytes", "services")


def _group_policy_only(body) -> None:
    for name in CREATE_POLICY_FIELDS:
        value = getattr(body, name, None)
        if name in body.model_fields_set and value not in (None, "", "inherit"):
            raise ValueError("creation_policy_from_group")



class PasswordBody(BaseModel):
    password: str


class SearchQuery(BaseModel):
    pass


class PortalLinkBody(BaseModel):
    expires_days: int | None = None
    show_password: bool = False
    require_code: bool = False
    regenerate: bool = False


class PortalOpenBody(BaseModel):
    token: str = ""
    code: str | None = None


class BatchPreviewBody(BaseModel):
    password_policy: dict | None = None
    mode: str = "atomic"
    relative_seconds: int | None = None
    quota_mode: str | None = None
    traffic_quota_bytes: int | None = None
    expression: str
    reseller_id: str
    group_id: str


class BatchCreateBody(BaseModel):
    password_policy: dict | None = None
    deliver_credentials: bool = False
    comment: str = ""
    session_cap_override: int | None = None
    status: str = "active"
    services: list[str] | None = None
    expression: str
    reseller_id: str
    group_id: str
    password: str | None = None
    password_length: int | None = None
    mode: str = "atomic"
    quota_mode: str | None = None
    traffic_quota_bytes: int | None = None
    relative_seconds: int | None = None


class RevealBody(BaseModel):
    ids: list[str] = []
    batch_id: str | None = None
    format: str = "json"
    visible_only: bool = False


class CustomerRenameBody(BaseModel):
    username: str


class GrantBody(BaseModel):
    name: str
    value: str = ""


class AdminBody(BaseModel):
    username: str
    password: str
    role: str
    reseller_id: str | None = None
    status: str = "active"
    grants: list[GrantBody] = []
    parent_admin_id: str | None = None


class OwnerCredentialsBody(BaseModel):
    """My Account: the Owner's current password and the new login name and/or password. Any new password with at least one character is accepted."""
    current_password: str = Field(min_length=1, max_length=1024)
    new_username: str | None = Field(default=None, max_length=256)
    new_password: str | None = Field(default=None, min_length=1, max_length=1024)


class AdminUpdate(BaseModel):
    status: str | None = None
    password: str | None = None
    role: str | None = None
    home_reseller_id: str | None = None
    parent_admin_id: str | None = None


class GrantList(BaseModel):
    grants: list[GrantBody]


class BulkBody(BaseModel):
    ids: list[str]
    action: str
    renew_seconds: int | None = None
    confirm: bool = False


class BulkEditBody(BaseModel):
    ids: list[str]
    preview: bool = False
    confirm: bool = False
    group_id: str | None = None
    expires_at: datetime | None = None
    clear_expiry: bool = False
    relative_seconds: int | None = None
    clear_relative: bool = False
    quota_mode: str | None = None
    traffic_quota_bytes: int | None = None
    services: list[str] | None = None
    session_cap_override: int | None = None
    accept_family_defaults: bool = False
    status: str | None = None


class ConfigAddBody(BaseModel):
    text: str
    name: str | None = None


class ConfigUpdateBody(BaseModel):
    text: str | None = None
    name: str | None = None
    enabled: bool | None = None


class AdvancedSearchBody(BaseModel):
    conditions: list[dict] = []
    sort: str = "username"
    page: int = 1
    page_size: int = 50
    columns: list[str] | None = None


class PatternBody(BaseModel):
    expression: str = ""


class ServerIspsBody(BaseModel):
    reseller_ids: list[str]
    confirm: bool = False                       # apply even when a dependent server, panel or tunnel would lose its ISP (the answer first lists them)


class ColumnsBody(BaseModel):
    columns: list[str]
    page_size: int | None = None


class SelectionBody(BaseModel):
    conditions: list[dict] | None = None
    ids: list[str] | None = None


class SelectionExportBody(BaseModel):
    columns: list[str] | None = None
    labels: dict[str, str] | None = None


class BulkPreviewBody(BaseModel):
    selection_id: str
    action: str
    params: dict = {}


class BulkJobBody(BaseModel):
    selection_id: str
    action: str
    params: dict = {}
    confirm: bool = False
    phrase: str | None = None


class ReassignBody(BaseModel):
    ids: list[str]
    reseller_id: str
    group_id: str
    preview: bool = False
    confirm: bool = False


class ArchiveBody(BaseModel):
    reason: str = "operator"
    confirm: bool = False


class PurgeBody(BaseModel):
    confirm: bool = False


class TunnelEnabledBody(BaseModel):
    enabled: bool
    force: bool = False


class TunnelMoveBody(BaseModel):
    direction: str


class CustomerDeleteBody(BaseModel):
    ids: list[str]
    confirm: bool = False


class CustomerUpdate(BaseModel):
    accept_family_defaults: bool = False
    session_cap_override: int | None = None
    services: list[str] | None = None
    status: str | None = None
    group_id: str | None = None
    expires_at: datetime | None = None
    clear_expiry: bool = False
    renew_seconds: int | None = None
    relative_seconds: int | None = None
    clear_relative: bool = False
    temp_extend_until: datetime | None = None
    clear_temp: bool = False
    quota_mode: str | None = None
    traffic_quota_bytes: int | None = None


class GroupUpdate(BaseModel):
    description: str | None = None
    permitted_ras: list[str] | None = None
    proxy_endpoint_id: str | None = None
    wireguard_group_id: str | None = None
    relative_seconds: int | None = None
    services: list[str] | None = None
    session_cap: int | None = None
    traffic_quota_bytes: int | None = None
    clear_traffic_quota: bool = False
    renewal_bytes: int | None = None
    clear_renewal: bool = False
    online_time_quota_seconds: int | None = None
    clear_time_quota: bool = False
    idle_timeout_seconds: int | None = None
    clear_idle_timeout: bool = False
    session_timeout_seconds: int | None = None
    clear_session_timeout: bool = False
    protocols: list[str] | None = None
    rel_exp_date: str | None = None
    abs_exp_date: str | None = None
    quota_mode: str | None = None


class CreditBody(BaseModel):
    delta: int
    reason: str


class NasBody(BaseModel):
    name: str
    radius_source_address: str
    management_address: str
    shared_secret: str
    status: str = "active"
    disconnect_port: int | None = None    # the router's /radius incoming port (3799 on the Owner's routers); blank keeps the Disconnect button on 3799 without saving one
    prepare_radius: bool = False          # also choose this record for FreeRADIUS activation (nothing is activated until the Owner applies it)


class ManagementBody(BaseModel):
    api_port: int | None = None
    username: str | None = None
    password: str | None = None
    tls_mode: str | None = None
    tls_fingerprint: str | None = None
    monitor_enabled: bool | None = None
    kick_enabled: bool | None = None
    disconnect_method: str | None = None
    disconnect_port: int | None = None


class ManagementTestBody(BaseModel):
    nas_id: str | None = None
    host: str | None = None
    api_port: int | None = None
    username: str | None = None
    password: str | None = None
    tls_mode: str | None = None
    tls_fingerprint: str | None = None


class ApiSetupBody(BaseModel):
    """The one-time secure API-SSL setup (plan, apply, rollback). The password is only used to log in; a blank one with a RAS id uses the stored one."""
    nas_id: str | None = None
    host: str | None = None
    api_port: int | None = None
    ssh_port: int | None = None
    username: str | None = None
    password: str | None = None
    ssh_fingerprint: str | None = None       # the router's SSH identity the Owner confirmed
    plan_hash: str | None = None             # the plan the Owner confirmed
    confirm: bool = False


class ManagementCertificateBody(BaseModel):
    host: str
    api_port: int = 8729


class RadiusSelectBody(BaseModel):
    include: list[str] = []
    exclude: list[str] = []
    all_eligible: bool = False        # choose every router that can be managed (valid address and secret; a fixed entry only when it can be taken over)


class RadiusApplyBody(BaseModel):
    bundle_id: str
    sha256: str
    confirm: bool = False


class MschapBody(BaseModel):
    auth_challenge_hex: str = Field(default="", pattern=r"^(?:[a-fA-F0-9]{32})?$")
    peer_challenge_hex: str = Field(default="", pattern=r"^(?:[a-fA-F0-9]{32})?$")
    nt_response_hex: str = Field(default="", pattern=r"^(?:[a-fA-F0-9]{48})?$")
    derived_challenge_hex: str = Field(default="", pattern=r"^(?:[a-fA-F0-9]{16})?$")


class AuthorizeBody(BaseModel):
    username: str
    auth_type: str
    nas_ip: str
    password: str | None = None
    acct_session_id: str = ""
    calling_station_id: str = ""
    authenticator_hex: str = ""
    protocol: str | None = None
    service_class: str = "master"
    include_nt_key: bool = False
    mschap: MschapBody | None = None


class AccountingBody(BaseModel):
    status: str
    username: str
    nas_ip: str
    acct_session_id: str = ""
    event_timestamp: datetime
    event_timestamp_source: Literal["nas", "delay", "receive"] = "nas"
    input_gigawords_present: bool = True
    output_gigawords_present: bool = True
    input_octets: int = 0
    input_gigawords: int = 0
    output_octets: int = 0
    output_gigawords: int = 0
    authenticator_hex: str = ""
    packet_id: int = 0
    class_id: str = ""
    framed_ip: str | None = None
    calling_station_id: str = ""
    counters_present: bool = True
    called_station_id: str = ""
    nas_port_id: str = ""
    connect_info: str = ""
    nas_port_type: str = ""
    service_type: str = ""


class SessionClassBody(BaseModel):
    username: str
    nas_ip: str


class ObserveBody(BaseModel):
    nas_ip: str
    inventory_ok: bool
    sessions: list[dict]


class AnnotateBody(BaseModel):
    nas_ip: str
    sessions: list[dict]


class DisconnectResultBody(BaseModel):
    session_id: str
    result: str


class ScheduleBody(BaseModel):
    enabled: bool
    interval_hours: int = 24
    retention: int = 14


class RasBody(BaseModel):
    kind: str
    name: str
    endpoint: str = ""
    username: str = ""
    password: str = ""
    ssh_server_id: str | None = None              # a panel without TLS, reached through this registered server
    panel_port: int | None = None
    web_base_path: str = ""
    auth: str = "admin_password"                  # Shahan only: "api_token" registers the panel with `token` (and optionally `api_url`) instead of a login
    token: str = ""
    api_url: str = ""


class RasProbeBody(BaseModel):
    kind: str = "sanaei"
    endpoint: str = ""
    username: str = ""
    password: str = ""
    ssh_server_id: str | None = None
    panel_port: int | None = None
    web_base_path: str = ""
    auth: str = "admin_password"
    token: str = ""
    api_url: str = ""


class RasUpdate(BaseModel):
    name: str | None = None
    endpoint: str | None = None
    status: str | None = None
    radius_source_address: str | None = None
    shared_secret: str | None = None          # blank or omitted keeps the stored secret
    username: str | None = None
    password: str | None = None               # blank or omitted keeps the stored password
    disconnect_port: int | None = None        # classic RAS only: 1-65535 saves the RADIUS Disconnect port, 0 clears it; omitted keeps it
    auth: str | None = None                   # Shahan only: "api_token" switches the panel to a token; omitted keeps the stored method
    token: str | None = None                  # blank or omitted keeps the stored token
    api_url: str | None = None                # "" = detect it automatically; omitted keeps the stored address


class ApiCanaryBody(BaseModel):
    confirm: str = ""                             # the panel's name, typed by the Owner to start the disposable-user test


class AssignmentBody(BaseModel):
    customer_id: str
    protocol: str
    inbound_ref: str | None = None                # a chosen shared inbound; empty = a dedicated inbound
    traffic_limit_bytes: int | None = None        # 0 = unlimited; set by the Owner, enforced by the panel


class LimitBody(BaseModel):
    traffic_limit_bytes: int


class ProbeBody(BaseModel):
    host: str
    ssh_port: int = 22
    ssh_user: str = "root"
    auth_kind: str = "password"
    secret: str = ""
    host_fp: str = ""


class InboundBody(BaseModel):
    protocol: str
    port: int
    name: str
    network: str = "tcp"
    tls: bool = False


class DomainBody(BaseModel):
    domain: str
    email: str = ""


class PoolRef(BaseModel):
    source_id: str
    exit_id: str


class EgressBody(BaseModel):
    tunnel_ids: list[str] = []
    pool: PoolRef | None = None


class PoolEngine(BaseModel):
    engine: str
    distance: int = 100
    ping_check: bool = True


class PoolBody(BaseModel):
    source_id: str
    exit_id: str
    engines: list[PoolEngine]


class PreferenceBody(BaseModel):
    distance: int | None = None
    ping_check: bool | None = None
    check_interval: int | None = None
    fail_threshold: int | None = None
    recover_threshold: int | None = None


class OneClickTunnel(BaseModel):
    exit_id: str
    engine: str
    distance: int | None = None


class OneClickBody(BaseModel):
    tunnels: list[OneClickTunnel] = []
    domain: str | None = None
    email: str | None = None
    protocols: list[str] | None = None
    confirm_servers: list[str] = []
    install_source: str | None = None


class SetupBody(BaseModel):
    protocols: list[str] | None = None
    domain: str | None = None
    email: str | None = None
    tunnel_id: str | None = None          # omitted keeps the server's tunnel; "" means no tunnel
    tunnel_ids: list[str] | None = None   # the group Sanaei follows, in any order (Distance decides the order); [] means no tunnel; omitted keeps the server's group
    management_port: int | None = None
    web_base_path: str | None = None
    install_source: str | None = None


class InboundEnableBody(BaseModel):
    enabled: bool


class InboundDeleteBody(BaseModel):
    confirm_remark: str


class TunnelRename(BaseModel):
    name: str


class TunnelJobBody(BaseModel):
    confirm_name: str | None = None
    new_exit_id: str | None = None


class RestoreApplyBody(BaseModel):
    confirm: str
    token: str
    acknowledge_missing_secrets: bool = False


class RestoreRollbackBody(BaseModel):
    retained: str
    confirm: str


class PriceCopyBody(BaseModel):
    source_reseller_id: str | None = None          # null = the Owner's base list
    target_reseller_id: str


class WgServerBody(BaseModel):
    name: str
    ssh_target: str
    endpoint: str
    interface_name: str = "acctplus-wg"
    listen_port: int = 51820


class WgGroupBody(BaseModel):
    name: str
    subnet: str | None = None
    listen_port: int = 51820
    server_ids: list[str] = []
    endpoint_domain: str = ""
    dns: list[str] = []
    allowed_ips: list[str] = ["0.0.0.0/0"]


class SanaeiInstallBody(BaseModel):
    ssh_target: str
    install_source: str | None = None          # local (this server's verified copy, sent over SSH) | github (official installer)
    reinstall: bool = False
    protocols: list[str] | None = None
    management_port: int | None = None
    web_base_path: str | None = None
    provider_version: str | None = None
    adopt_existing: bool = False
    confirm_host: str = ""
    scope: str = ""


class WgServerUpdate(BaseModel):
    name: str | None = None
    ssh_target: str | None = None
    endpoint: str | None = None
    interface_name: str | None = None
    listen_port: int | None = None


class SanaeiServerInstallBody(BaseModel):
    install_source: str | None = None          # local (this server's verified copy, sent over SSH) | github (official installer)
    reinstall: bool = False
    protocols: list[str] | None = None
    management_port: int | None = None
    web_base_path: str | None = None
    provider_version: str | None = None
    adopt_existing: bool = False
    confirm_host: str = ""
    scope: str = ""


class SanaeiRecoverBody(BaseModel):
    ssh_target: str
    confirm_host: str
    scope: str


class SanaeiPortBody(BaseModel):
    ssh_target: str
    old_port: int
    new_port: int
    web_base_path: str
    admin_username: str
    admin_password: str
    confirm_host: str | None = None
    scope: str | None = None


class TunnelServerBody(BaseModel):
    name: str
    ssh_target: str | None = None                 # the older form user@host[:port], using this host's own SSH setup
    host: str | None = None
    ssh_port: int = 22
    ssh_user: str = "root"
    auth_kind: str | None = None                  # password | key (stored in the secret store, never returned)
    secret: str = ""
    host_fp: str = ""                             # the fingerprint the Owner confirmed after Test Connection
    role: str = "any"
    note: str = ""
    location: str = ""
    authorize_routine: bool = False               # the Owner's consent, given with the form that proved the connection: routine Sanaei management of THIS server (see ng.ras.capabilities)


class LiveOperationsBody(BaseModel):
    enabled: bool
    note: str = Field(default="", max_length=200)


class SanaeiBulkBody(BaseModel):
    action: str                                   # delete | migrate | restore
    selection: dict = {}                          # {"ids": [...]} or {"filter": {q, protocol, state}, "expected_count": n, "exclude_ids": [...]}
    target_id: str | None = None
    backup_id: str | None = None
    remove_source: bool = True
    local_only: bool = False


class BackupRestoreBody(BaseModel):
    target_id: str
    selection: dict = {}


class BackupDeleteBody(BaseModel):
    ids: list[str] | None = None            # these records, or...
    cls: str = ""                           # ...every record of a class: failed | empty
    endpoint_id: str = ""
    expected: int = 0                       # how many the preview said: a changed selection is refused
    confirm: str = ""                       # `DELETE <count>` when a valid backup is among them


class CapabilitiesBody(BaseModel):
    granted: list[str] = []


class TunnelServerUpdate(BaseModel):
    name: str | None = None
    ssh_target: str | None = None
    host: str | None = None
    ssh_port: int | None = None
    ssh_user: str | None = None
    auth_kind: str | None = None
    secret: str | None = None
    host_fp: str | None = None
    role: str | None = None
    note: str | None = None
    location: str | None = None


class TunnelCreate(BaseModel):
    name: str
    source_id: str
    exit_id: str


class TunnelConfirm(BaseModel):
    confirm_name: str


class TunnelReplace(BaseModel):
    new_exit_id: str
    confirm_name: str


class RouteBody(BaseModel):
    mode: str
    tunnel_id: str | None = None


class WgApproval(BaseModel):
    scope: str
    confirm_name: str


class WgOneClick(BaseModel):
    group_name: str | None = None
    base: str = "10.200.0.0/16"


class WgRollback(BaseModel):
    server_id: str
    dry_run: bool = True                  # the default only shows what would be taken back
    remove_interface: bool = True


class WgReplace(BaseModel):
    old_server_id: str
    new_server_id: str


class WgPeerBody(BaseModel):
    group_id: str
    name: str
    customer_id: str | None = None
    expires_at: datetime | None = None
    scoped_router_id: str | None = None


class WgPeerUpdate(BaseModel):
    enabled: bool | None = None
    expires_at: datetime | None = None
    clear_expiry: bool = False


class ImportBody(BaseModel):
    source: str


class ImportDatabaseBody(BaseModel):
    name: str


class ImportApplyBody(BaseModel):
    confirm: bool = False
    approval: str = ""
    accept_skips: bool = False


class DecommissionBody(BaseModel):
    confirm_name: str = ""


class DetachBody(BaseModel):
    confirm_name: str = ""
    destroy_remote: bool = False         # only what the preview listed under `remote`, and only with this flag; the default never contacts the server


class TunnelCleanupBody(BaseModel):
    tunnel_ids: list[str] = []
    server_ids: list[str] = []
    everything: bool = False
    remote: bool = True          # take the tunnels off their servers (their own files only); false = records only
    force: bool = True           # remove the record even where the servers cannot be reached or are not approved
    confirm: bool = False


class ImportOptionsBody(BaseModel):
    source_timezone: str | None = None
    keep_isps: list[str] | None = None


class PilotBody(BaseModel):
    customer_ids: list[str]
    confirm: bool = False


class WgReadback(BaseModel):
    peers: list[dict] = []
    interfaces: list[dict] = []
    identity: str = ""
    routeros_version: str = ""


def _forget_remote_switch(sessions) -> None:
    """The global remote-operations switch was removed (2026-12-11): authorization is the role and permission checks of each operation. Its stored
    row and the refusals it left on panels go, once, on an upgraded installation (the table keeps its other switches: sanaei_live, the auto tunnel group)."""
    from sqlalchemy import delete, update
    from ng.models import RasEndpoint, RemoteSetting
    with sessions() as db:
        db.execute(delete(RemoteSetting).where(RemoteSetting.id == "remote"))
        db.execute(update(RasEndpoint).where(RasEndpoint.last_error == "remote_not_authorized").values(last_error=""))
        db.commit()


def create_app(database_url: str, radius_token: str, secret_store=None,
               backup_dir: Path | None = None, backup_key_path: Path | None = None,
               config_dir: Path | None = None, ops_background: bool = False, *,
               radius_rest_accounting: bool = False) -> FastAPI:
    engine = make_engine(database_url)
    create_schema(engine)
    sessions = make_sessions(engine)
    secrets = secret_store or MemorySecretStore()
    @asynccontextmanager
    async def _lifespan(the_app):
        yield
        leadership = getattr(the_app.state, "leadership", None)       # a graceful stop hands the leader lock over at once, not when the connection times out
        if leadership is not None:
            await asyncio.to_thread(leadership.stop)

    app = FastAPI(title="VPN-Plus NextGen", version="0.1.0", lifespan=_lifespan)
    app.state.engine = engine
    app.state.directory = Directory(sessions, secrets)
    # Acct-Interim-Interval sent to every NAS. 60 s: quota overshoot bounded by one minute of traffic at ~83 packets/s per 5,000 sessions; 300 s for
    # large lightly-limited fleets; 20 s only for stress tests (RFC 2869 asks for at least 60; RouterOS honours less). docs/radius/INTERIM-AND-RETENTION.md
    interim = int(os.environ.get("NG_INTERIM_SECONDS", "60"))
    if not 20 <= interim <= 3600:
        raise ValueError("NG_INTERIM_SECONDS must be between 20 and 3600")
    # Seconds an Access-Accept may wait for its Accounting-Start before the seat is taken back (0 = never). Normal: the Start follows within seconds;
    # 180 s covers a router retrying accounting through an outage of the server. Below 30 s is refused: too close to a slow tunnel setup.
    lease_ttl = int(os.environ.get("NG_LEASE_TTL_SECONDS", "180"))
    if lease_ttl and not 30 <= lease_ttl <= 86400:
        raise ValueError("NG_LEASE_TTL_SECONDS must be 0 or between 30 and 86400")
    # Hours the RADIUS agent keeps a packet receipt (duplicate detection). 24 h is the floor: the RADIUS dashboard counts the last 24 hours of receipts.
    retention = int(os.environ.get("NG_RECEIPT_RETENTION_HOURS", "48"))
    if not 24 <= retention <= 2160:
        raise ValueError("NG_RECEIPT_RETENTION_HOURS must be between 24 and 2160")
    app.state.policy = RadiusPolicy(SqlStore(sessions), secrets, interim_seconds=interim, lease_ttl_seconds=lease_ttl)
    native_radius.attach_credential_sync(sessions, secrets)        # a password change reaches the native RADIUS path in the same transaction
    native_radius.publish_settings(engine, interim_seconds=interim, lease_ttl_seconds=lease_ttl, receipt_retention_hours=retention)
    app.state.sessions = sessions
    app.state.radius_token = radius_token
    backup_dir_given = backup_dir is not None
    if backup_dir is None:
        backup_dir = Path(tempfile.mkdtemp(prefix="ng-backup-"))
    import threading
    from ng.coordination import Leadership, SharedMaintenance
    from ng.shared_state import SharedState
    # Several API workers (NG_API_WORKERS > 1, or NG_SHARED_STATE=1 for separate processes on one host) must agree on what one process used to keep in memory: the restore flag always
    # (a flock, so a restore in one worker stops the others and every worker drops its pooled connections after the database swap), the sign-in / portal / "type your password
    # again" counters and the router evidence through one small SQLite file. One worker keeps them in memory, exactly as before.
    multi = int(os.environ.get("NG_API_WORKERS", "1")) > 1 or os.environ.get("NG_SHARED_STATE") == "1"
    shared = SharedState((backup_dir.parent if backup_dir_given else backup_dir) / "shared-state.sqlite") if multi else None
    app.state.shared = shared
    app.state.directory.shared = shared
    app.state.maintenance = SharedMaintenance(backup_dir / ".maintenance", on_change=engine.dispose)
    app.state.backups = BackupService(
        engine, sessions, secrets, backup_dir,
        backup_key_path or (backup_dir / "backup.key"), database_url, config_dir, app.state.directory,
        maintenance=app.state.maintenance,
    )

    # Plain ASGI middleware (ng/api/asgi.py), not @app.middleware("http"): the same two checks without BaseHTTPMiddleware's per-request task and streams.
    # The anonymous endpoints take a few hundred bytes, every other JSON route a few megabytes at most; only the two upload families stream (to disk) and may be larger.
    # Added in this order the gate runs first (the last one added is the outermost), as before.
    from ng.api.asgi import BodyLimit, MaintenanceGate
    app.add_middleware(BodyLimit, limit_for=body_limit_for)
    app.add_middleware(MaintenanceGate, is_set=app.state.maintenance.is_set)
    from ng.backup.archive import ensure_key
    from ng.security.vault import derive_key
    app.state.wireguard = WireGuardService(sessions, secrets, app.state.directory,
                                           credential_key=derive_key(ensure_key(backup_key_path or (backup_dir / "backup.key"))))
    app.state.ras = RasService(sessions, app.state.wireguard, secrets, app.state.directory)
    sync_dir = os.environ.get("NG_RADIUS_SYNC_DIR")
    if sync_dir:
        sync_path = Path(sync_dir)
    elif backup_dir_given:
        sync_path = backup_dir.parent / "radius-sync"          # production: /var/lib/vpnplus-nextgen/radius-sync, next to the backups and the secret store
    else:
        sync_path = Path(tempfile.mkdtemp(prefix="ng-radius-sync-"))
    app.state.radius_sync = RadiusSync(sessions, app.state.directory, sync_path)
    app.state.radius_control = RadiusControl(sessions, app.state.directory, sync_path)      # the Owner's manual FreeRADIUS restart (through the root agent)
    app.state.ras.radius_sync = app.state.radius_sync
    app.state.management = ManagementService(sessions, app.state.directory, app.state.policy)
    # Unconfirmed leases: told apart from established sessions, never closed while the router still lists them, cleared one at a time only by the Owner.
    app.state.leases = LeaseAdmin(app.state.policy, sessions, app.state.directory, app.state.management)
    app.state.policy.lease_veto = app.state.leases.veto
    app.state.directory.pending_status = app.state.leases.row_status
    app.state.api_setup = ApiSetup(app.state.management)
    app.state.ras.management = app.state.management
    app.state.removal = CustomerRemoval(sessions, app.state.directory, app.state.wireguard, app.state.ras, app.state.management)
    _forget_remote_switch(sessions)
    app.state.jobs = JobService(sessions)
    app.state.jobs.interrupt_stale()
    app.state.tunnels = TunnelService(sessions, secrets, app.state.directory, protected=app.state.ras._protected_host)
    app.state.ras.tunnels = app.state.tunnels
    from ng.domain.server_access import ServerAccess
    app.state.server_access = ServerAccess(sessions, app.state.directory)                  # delegated administration of servers and panels (B31)
    app.state.ras.server_access = app.state.server_access
    app.state.tunnels.server_access = app.state.server_access
    app.state.setup = ServerSetupService(app.state.ras)
    app.state.customer_services = CustomerServices(sessions, app.state.directory, app.state.wireguard, app.state.setup, app.state.ras)
    from ng.domain.provisioning import Provisioning
    app.state.provisioning = Provisioning(sessions, app.state.customer_services)
    app.state.customer_services.queue = app.state.provisioning
    app.state.ras.setup = app.state.setup
    app.state.decommission = ServerDecommissionService(app.state.ras)
    app.state.detach = ServerDetachService(app.state.ras, app.state.decommission, credential_key=app.state.wireguard.credential_key)
    app.state.sanaei_ops = SanaeiOps(app.state.ras, credential_key=app.state.wireguard.credential_key)
    from ng.ras.gateway import PanelGateway
    app.state.gateway = PanelGateway(app.state.ras, public_base=os.environ.get("NG_GATEWAY_BASE_URL", ""), store=shared)        # Open Panel: off until the dedicated gateway host is configured
    app.state.ops = OpsService(sessions, app.state.directory, app.state.ras, app.state.wireguard,
                               interim_seconds=interim, setup=app.state.setup, radius=app.state.policy)
    app.state.ops.management = app.state.management
    app.state.ops.provisioning = app.state.provisioning
    app.state.ops.sanaei = app.state.sanaei_ops
    app.state.management.shared = shared
    app.state.wallet = WalletService(sessions, app.state.directory)
    app.state.pricing = PricingService(sessions, app.state.directory, app.state.wallet)
    app.state.accounting = AccountingService(sessions, app.state.directory, app.state.wallet)
    from ng.agency.service import AgencyService
    app.state.agency = AgencyService(sessions, app.state.directory)
    app.state.directory.billing = Billing(sessions, app.state.wallet, app.state.pricing)
    app.state.client = ClientApi(sessions, secrets, app.state.directory, interim_seconds=interim,
                                 wireguard=app.state.wireguard)
    app.state.subscriptions = SubscriptionDelivery(sessions, secrets, app.state.directory, app.state.client._limited,
                                                   wireguard=app.state.wireguard)
    app.state.service_details = ServiceDetails(sessions, app.state.directory, app.state.wireguard, app.state.subscriptions, secrets)
    from ng.portal.service import CustomerPortal
    app.state.portal = CustomerPortal(sessions, app.state.directory, app.state.service_details, secrets)
    from ng.batches.credential_exports import CredentialExports, FreshAuthorization
    app.state.fresh = FreshAuthorization(app.state.directory, sessions, shared=shared)
    app.state.portal.limiter.shared = shared
    app.state.credential_exports = CredentialExports(sessions, app.state.directory, secrets, app.state.portal, app.state.fresh)
    from ng.domain.customer_configs import CustomerConfigs
    app.state.customer_configs = CustomerConfigs(sessions, app.state.directory, secrets)
    from ng.domain.bulk_jobs import BulkJobs
    app.state.bulk = BulkJobs(sessions, app.state.directory, removal=app.state.removal, backups=app.state.backups, provisioning=app.state.provisioning, fresh=app.state.fresh,
                              after_edit=lambda ids: [(app.state.setup.provision_later(i), app.state.wireguard.converge_customer_later(i)) for i in ids])
    app.state.telegram = TelegramService(sessions, app.state.directory, secrets, config_dir=config_dir, credential_key=app.state.wireguard.credential_key)
    app.state.telegram.management = app.state.management
    app.state.telegram.provision_later = lambda customer_id: app.state.provisioning.request_new([customer_id])
    from ng.telegram.egress import Egress
    spool_root = backup_dir.parent if backup_dir else (config_dir or Path(tempfile.gettempdir()))
    app.state.telegram.egress = Egress(sessions, secrets, credential_key=app.state.wireguard.credential_key,
                                       kill_switch=lambda: (app.state.telegram.config_dir / "telegram.disabled").exists(),
                                       run_dir=os.environ.get("NG_TGVPN_RUN", "/run/vpnplus-nextgen-tgvpn"),
                                       spool=os.environ.get("NG_TGVPN_SPOOL") or (spool_root / "tgvpn"))
    def _lead() -> None:
        """This worker became the leader: the singleton background work (scheduler lanes, provisioning drain, bulk resume) runs here and nowhere else."""
        app.state.ops_stop, app.state.ops_thread = app.state.ops.start_background()
        app.state.provisioning_stop, app.state.provisioning_thread = app.state.provisioning.start()
        app.state.bulk.resume()                  # a bulk job that was running when the process stopped goes on from its next customer

    def _follow() -> None:
        for name in ("ops_stop", "provisioning_stop"):
            event = getattr(app.state, name, None)
            if event is not None:
                event.set()

    app.state.leadership = Leadership(engine, on_elected=_lead, on_lost=_follow, on_tick=lambda: (app.state.jobs.interrupt_stale(), app.state.bulk.resume()), eligible=ops_background)   # also: whatever a dead worker left running
    app.state.leadership.start()
    app.state.imports = ImportService(sessions, secrets, engine, database_url)
    app.state.import_jobs = UploadJobs(app.state.backups._restore_dir() / "ibsng-jobs", app.state.imports)
    app.state.pilot = PilotActivation(sessions, secrets)

    def _provisioned(row):
        """A customer was created or changed: make the panels match its group, off the request. Never fails the save."""
        app.state.setup.provision_later(row.id)
        app.state.wireguard.converge_customer_later(row.id)
        return row

    def _group_changed(group_id, protocols_changed, result):
        """The group's services or backends changed. This changes what its customers are ENTITLED to (read on every login and by every engine) and nothing else: no panel account or WireGuard
        peer is created, moved or removed by a group edit. Provisioning thousands of real customers is a separate decision, previewed first (`/api/business/groups/{id}/services/preview`,
        then `/api/business/provisioning/repair` with a scope and a confirmation)."""
        return result

    def _provisioned_many(result, key):
        """A bulk create: every new customer is queued for the server-side follow-up (WireGuard peer + panel account), durably; the worker does it in small chunks."""
        ids = [item["id"] for item in ((result.get(key) or []) if isinstance(result, dict) else []) if isinstance(item, dict) and item.get("id")]
        app.state.provisioning.request_new(ids)
        return result

    def _created(row):
        """One customer was created (not merely changed): the same durable follow-up as a batch."""
        app.state.provisioning.request_new([row.id])
        return row

    def _provisioned_ids(result, ids):
        for ident in ids or []:
            app.state.setup.provision_later(ident)
            app.state.wireguard.converge_customer_later(ident)
        return result

    def actor(request: Request, authorization: str | None = Header(default=None)):
        if hasattr(request.state, "write_actor"):
            return request.state.write_actor
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="unauthenticated")
        try:
            return app.state.directory.actor(authorization.removeprefix("Bearer ").strip())
        except Denied as exc:
            raise HTTPException(status_code=401, detail=exc.reason) from exc

    def write_access(*permissions: str, owner=None):
        """Declare the access required regardless of a write's payload."""
        def mark(endpoint):
            endpoint.write_access = (permissions, owner)
            return endpoint
        return mark

    class AdminRoute(APIRoute):
        def get_route_handler(self):
            handle = super().get_route_handler()
            access = getattr(self.endpoint, "write_access", None)
            if access is None:
                return handle

            permissions, owner = access

            def check(request):
                current = actor(request, request.headers.get("authorization"))
                directory = app.state.directory
                if owner is not None:
                    allowed = owner(current)
                else:
                    with directory._session() as db:
                        allowed = directory._allows_any(db, current, permissions)
                if not allowed:
                    raise HTTPException(status_code=403, detail="permission")
                return current

            async def authorize(request: Request):
                request.state.write_actor = await run_in_threadpool(check, request)
                return await handle(request)

            return authorize

    app.router.route_class = AdminRoute

    def radius(x_ng_radius_token: str | None = Header(default=None)):
        if not x_ng_radius_token or not hmac.compare_digest(x_ng_radius_token, app.state.radius_token):
            raise HTTPException(status_code=401, detail="unauthenticated")

    from ng.api.domain_panel import register as register_domains
    register_domains(app, actor, _guard)
    from ng.business.routes import register as register_business
    register_business(app, actor, _guard, write_access)
    from ng.agency.routes import register as register_agency
    register_agency(app, actor, _guard)
    from ng.clientapi.endpoint_assignment import PublishedServers
    from ng.clientapi.guides import Guides
    app.state.published_servers = PublishedServers(sessions, app.state.directory, app.state.client._gate)
    app.state.guides = Guides(sessions, app.state.directory, app.state.client._gate)
    client_routes.register(app, app.state.client, actor, app.state.subscriptions)

    @app.get("/healthz")
    def healthz():
        with app.state.sessions() as db:
            nas_count = len(db.scalars(select(RadiusSession.nas_id).distinct()).all())
        return {"status": "ok", "service": "vpnplus-nextgen", "routers_with_sessions": nas_count}

    @app.post("/api/login")
    def login(body: LoginBody, request: Request):
        remote = client_address(request)
        try:
            token = app.state.directory.login(body.username, body.password, remote)
        except Denied as exc:
            if exc.reason == "rate_limited":
                raise HTTPException(status_code=429, detail=exc.reason, headers={"Retry-After": "60"}) from exc
            raise HTTPException(status_code=401, detail=exc.reason) from exc
        return {"token": token}

    @app.post("/api/logout")
    def logout(request: Request, current=Depends(actor)):
        app.state.directory.logout(request.headers.get("authorization", "").removeprefix("Bearer ").strip())
        return {"ok": True}

    @app.post("/api/resellers")
    @write_access("resellers.create")
    def create_reseller(body: ResellerBody, current=Depends(actor)):
        return _guard(lambda: _id(app.state.directory.create_reseller(
            current, body.name, body.parent_id, body.max_session_cap, body.allowed_protocols, body.max_customers, services=body.services)))

    @app.post("/api/groups")
    @write_access("groups.create")
    def create_group(body: GroupBody, current=Depends(actor)):
        def run():
            if not body.catalog and not body.reseller_id:
                raise ValueError("reseller_required")
            return _id(app.state.directory.create_group(
                current, body.reseller_id or "", body.name, body.session_cap, body.protocols,
                body.traffic_quota_bytes, body.online_time_quota_seconds,
                body.idle_timeout_seconds, body.session_timeout_seconds, services=body.services,
                relative_seconds=body.relative_seconds, permitted_ras=body.permitted_ras,
                proxy_endpoint_id=body.proxy_endpoint_id, wireguard_group_id=body.wireguard_group_id,
                description=body.description, catalog=body.catalog))
        return _guard(run)

    # Group access: ONE group definition, MANY ISPs. The same mapping is edited from the group (these) and from the ISP (below); Owner only.
    # Registered before the `/api/groups/{group_id}` routes so that a fixed word is never taken for a group id.
    @app.get("/api/groups/consolidation")
    def group_consolidation(current=Depends(actor)):
        return _guard(lambda: app.state.directory.group_consolidation_preview(current))

    @app.post("/api/groups/consolidate")
    def group_consolidate(current=Depends(actor)):
        return _guard(lambda: app.state.directory.consolidate_groups(current))

    @app.get("/api/groups/{group_id}/access")
    def group_access(group_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.directory.group_access(current, group_id))

    @app.put("/api/groups/{group_id}/access")
    def set_group_access(group_id: str, body: GroupAccessBody, current=Depends(actor)):
        return _guard(lambda: app.state.directory.set_group_access(current, group_id, body.reseller_ids))

    @app.get("/api/resellers/{reseller_id}/groups")
    def reseller_groups(reseller_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.directory.reseller_groups(current, reseller_id))

    @app.put("/api/resellers/{reseller_id}/groups")
    def set_reseller_groups(reseller_id: str, body: ResellerGroupsBody, current=Depends(actor)):
        return _guard(lambda: app.state.directory.set_reseller_groups(current, reseller_id, body.group_ids))

    @app.post("/api/customers")
    def create_customer(body: CustomerBody, current=Depends(actor), idempotency_key: str | None = Header(default=None)):
        def run():
            _group_policy_only(body)
            try:
                return _id(_created(app.state.directory.create_customer(
                    current, body.reseller_id, body.group_id, body.username, body.password,
                    expires_at=body.expires_at, relative_seconds=body.relative_seconds,
                    session_cap_override=body.session_cap_override, quota_mode=body.quota_mode,
                    traffic_quota_bytes=body.traffic_quota_bytes, idempotency_key=idempotency_key,
                    services=body.services, status=body.status)))
            except ValueError as exc:
                if str(exc) in app.state.directory.BILLING_REFUSALS:
                    app.state.directory.record_refusal(current, "create", body.reseller_id, body.group_id, body.username, str(exc))
                raise
        return _guard(run)

    from ng.dashboard.service import DashboardService
    app.state.dashboard = DashboardService(sessions, app.state.directory)

    @app.get("/api/dashboard/preferences")
    def dashboard_preferences(current=Depends(actor)):
        return _guard(lambda: app.state.dashboard.layout(current))

    @app.put("/api/dashboard/preferences")
    def dashboard_save(body: dict, current=Depends(actor)):
        return _guard(lambda: app.state.dashboard.layout(current, body))

    @app.get("/api/me/appearance")
    def appearance_get(current=Depends(actor)):
        return _guard(lambda: app.state.dashboard.appearance(current))

    @app.put("/api/me/appearance")
    def appearance_save(body: dict, current=Depends(actor)):
        return _guard(lambda: app.state.dashboard.appearance(current, body))

    @app.get("/api/dashboard/widgets/{name}")
    def dashboard_widget(name: str, reseller_id: str | None = None, nas_id: str | None = None,
                         service: str | None = None, fresh: bool = False, current=Depends(actor)):
        return _guard(lambda: app.state.dashboard.widget(current, name, reseller_id, nas_id, service, fresh=fresh))

    from ng.batches.routes import register as register_batch_history
    register_batch_history(app, actor, _guard)

    @app.post("/api/customers/batch/preview")
    def preview_batch(body: BatchPreviewBody, current=Depends(actor)):
        _guard(lambda: _group_policy_only(body))
        return _guard(lambda: app.state.directory.preview_batch(
            current, body.expression, body.reseller_id, body.group_id, body.mode, body.password_policy, relative_seconds=body.relative_seconds,
            quota_mode=body.quota_mode, traffic_quota_bytes=body.traffic_quota_bytes))

    @app.get("/api/customers/create/preview")
    def preview_create(reseller_id: str, group_id: str, current=Depends(actor)):
        """One new customer: the group's own policy, the services this ISP may give in it and the price: the same resolver the batch preview uses."""
        return _guard(lambda: app.state.directory.creation_preview(current, reseller_id, group_id))

    @app.post("/api/customers/batch/describe")
    def describe_batch(body: dict, current=Depends(actor)):
        """The count and the two ends of a username pattern (or why it is unusable): the same function the batch itself expands with. Touches nothing."""
        from ng.domain.batch import describe_expression
        return _guard(lambda: (app.state.directory._require(current, "customers.create"), describe_expression(str(body.get("expression", ""))))[1])

    @app.post("/api/customers/batch")
    def create_batch(body: BatchCreateBody, response: Response, current=Depends(actor), idempotency_key: str | None = Header(default=None)):
        response.headers["Cache-Control"] = "no-store"
        def run():
            _group_policy_only(body)
            if body.deliver_credentials:
                app.state.directory._require(current, "customers.password.reveal")
            result = app.state.directory.create_batch(
                current, body.expression, body.reseller_id, body.group_id, body.password,
                body.password_length, body.mode, body.quota_mode, body.traffic_quota_bytes,
                body.relative_seconds, idempotency_key=idempotency_key, services=body.services, status=body.status,
                session_cap_override=body.session_cap_override, comment=body.comment, password_policy=body.password_policy)
            if not body.deliver_credentials:
                for item in result["items"]: item.pop("password", None)
            elif result["written"]:
                with app.state.sessions() as db:
                    app.state.directory._audit(db, current.id, "customer.batch_credentials_once", "creation_batch", result["batch_id"], {"count": result["written"]})
                    db.commit()
            return _provisioned_many(result, "items")
        return _guard(run)

    @app.post("/api/customers/credentials")
    def reveal_credentials(body: RevealBody, response: Response, current=Depends(actor)):
        response.headers["Cache-Control"] = "no-store"                 # a revealed password is shown once, for this request only: never cached by the browser or a proxy
        response.headers["Pragma"] = "no-cache"
        def reveal():
            if body.visible_only and (body.batch_id or body.format != "json"):
                raise ValueError("reveal_bounds")
            report = app.state.directory.reveal_passwords(current, body.ids, body.batch_id, visible_only=body.visible_only)
            if body.format == "csv":
                import csv
                import io
                buffer = io.StringIO()
                writer = csv.writer(buffer)
                writer.writerow(["username", "password", "isp", "group", "created_at", "available"])
                for item in report["items"]:
                    writer.writerow([
                        item["username"], item["password"] or "", item.get("isp_name", ""), item["group_name"],
                        item["created_at"] or "", "yes" if item["available"] else "no",
                    ])
                return buffer.getvalue()
            return report
        body_value = _guard(reveal)
        if isinstance(body_value, str):
            return Response(body_value, media_type="text/csv", headers={"Cache-Control": "no-store", "Pragma": "no-cache"})
        return body_value

    @app.get("/api/customers/{customer_id}/config-file")
    def customer_config_file(customer_id: str, kind: str, ref: str = "", index: int = 0, current=Depends(actor)):
        """One existing configuration file (a WireGuard .conf, the Owner's OpenVPN profile) as a download: customers.config.view AND customers.config.download."""
        name, text = _guard(lambda: app.state.service_details.download(current, customer_id, kind, ref, index))
        return Response(text, media_type="application/octet-stream", headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})

    @app.get("/api/customers/{customer_id}/portal-link")
    def portal_link_status(customer_id: str, response: Response, current=Depends(actor)):
        response.headers["Cache-Control"] = "no-store"
        return _guard(lambda: app.state.portal.status(current, customer_id))

    @app.post("/api/customers/{customer_id}/portal-link")
    def portal_link_issue(customer_id: str, body: PortalLinkBody, response: Response, current=Depends(actor)):
        response.headers["Cache-Control"] = "no-store"
        return _guard(lambda: app.state.portal.issue(current, customer_id, body.expires_days, body.show_password, body.require_code, body.regenerate))

    @app.post("/api/customers/{customer_id}/portal-link/revoke")
    def portal_link_revoke(customer_id: str, response: Response, current=Depends(actor)):
        response.headers["Cache-Control"] = "no-store"
        return _guard(lambda: app.state.portal.revoke(current, customer_id))

    # The customer's own page: no administrator login. The token travels in the request BODY (the link keeps it in the URL fragment), never in a URL that a log or a Referer could keep.
    PORTAL_HEADERS = {"Cache-Control": "no-store, private", "Pragma": "no-cache", "X-Robots-Tag": "noindex, nofollow, noarchive", "Referrer-Policy": "no-referrer",
                      "X-Content-Type-Options": "nosniff"}

    def portal_call(request: Request, run):
        from ng.portal.service import NotFound, RateLimited
        ip = client_address(request)
        try:
            return run(ip)
        except NotFound:
            raise HTTPException(status_code=404, detail="not_found", headers=PORTAL_HEADERS) from None
        except RateLimited:
            raise HTTPException(status_code=429, detail="rate_limited", headers={**PORTAL_HEADERS, "Retry-After": "60"}) from None
        except Denied as exc:
            raise HTTPException(status_code=403, detail=exc.reason, headers=PORTAL_HEADERS) from None

    @app.post("/api/portal/open")
    def portal_open(body: PortalOpenBody, request: Request):
        data = portal_call(request, lambda ip: app.state.portal.public(body.token, ip, body.code))
        return JSONResponse(data, headers=PORTAL_HEADERS)

    @app.post("/api/portal/openvpn")
    def portal_openvpn(body: PortalOpenBody, request: Request):
        name, text = portal_call(request, lambda ip: app.state.portal.public_file(body.token, ip, body.code))
        return Response(text, media_type="application/octet-stream", headers={**PORTAL_HEADERS, "Content-Disposition": f'attachment; filename="{name}"'})

    @app.get("/api/customers/{customer_id}/service-details/{service}")
    def customer_service_details(customer_id: str, service: str, response: Response, current=Depends(actor)):
        """Read-only: what this customer already has for Classic VPN, WireGuard or Sanaei / Proxy (account, configuration, links, QR). Needs the password-view permission
        and the customer in the caller's scope; audited; never cached; nothing is created or rotated by looking."""
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return _guard(lambda: app.state.service_details.view(current, customer_id, service))

    @app.post("/api/customers/{customer_id}/password")
    def set_password(customer_id: str, body: PasswordBody, current=Depends(actor)):
        return _guard(lambda: app.state.directory.set_password(current, customer_id, body.password) or {"ok": True})

    @app.post("/api/customers/{customer_id}/username")
    def rename_customer(customer_id: str, body: CustomerRenameBody, current=Depends(actor)):
        return _guard(lambda: app.state.directory.rename_customer(current, customer_id, body.username))

    @app.post("/api/customers/{customer_id}/disable")
    def disable(customer_id: str, current=Depends(actor)):
        return _guard(lambda: _id(_provisioned(app.state.directory.disable_customer(current, customer_id))))

    @app.get("/api/customers/export")
    def export_customers(current=Depends(actor)):
        body = _guard(lambda: app.state.directory.export_customers(current))
        return Response(body, media_type="text/csv")

    @app.get("/api/customers/{customer_id}")
    def get_customer(customer_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.directory.customer_record(current, customer_id))

    @app.post("/api/nas")
    def register_nas(body: NasBody, current=Depends(actor)):
        def run():
            if body.prepare_radius and getattr(current, "role", "") != "owner":
                raise Denied("owner_only")                                       # activating a RADIUS client is an Owner decision
            row = app.state.directory.register_nas(
                current, body.name, body.radius_source_address, body.management_address, body.shared_secret, body.status, body.disconnect_port)
            result = _public_nas(row)
            result["warnings"] = secret_warnings(body.shared_secret)           # advice about a short secret; the value itself was kept exactly
            if body.prepare_radius:
                # an active router is registered in FreeRADIUS by the save itself (Owner only): its requests are not ignored while nobody remembers a second step
                result["radius_activation"] = app.state.radius_sync.auto_activate(current, include=[row.id] if row.status == "active" else [])
                if row.status != "active":
                    app.state.radius_sync.select(current, include=[row.id])
            result["radius"] = app.state.radius_sync.row_state(row, app.state.radius_sync.context())
            return result
        return _guard(run)

    @app.get("/api/me")
    def me(current=Depends(actor)):
        return app.state.directory.profile(current)

    @app.post("/api/me/credentials")
    def change_own_credentials(body: OwnerCredentialsBody, response: Response, current=Depends(actor)):
        """The primary Owner changes its own login name and/or password (current password required). Ends the Owner's sessions; nobody else is touched."""
        response.headers.update({"Cache-Control": "no-store, private", "Pragma": "no-cache"})
        result = _guard(lambda: app.state.directory.change_own_credentials(current, body.current_password, body.new_username, body.new_password))
        app.state.fresh.forget(current.id)
        return result

    @app.get("/api/overview")
    def overview(current=Depends(actor)):
        return _guard(lambda: app.state.directory.overview(current))

    @app.post("/api/resellers/{reseller_id}")
    @write_access("resellers.edit")
    def update_reseller(reseller_id: str, body: ResellerUpdate, current=Depends(actor)):
        fields = body.model_fields_set
        def run():
            # Granting an ISP a service (or moving/enabling it) changes what its customers MAY use; it provisions nothing. The old "bring the groups along" backfill ran
            # `provision_group` for every group in the ISP's subtree, up to 500 active members each, on one Save. Existing customers are provisioned only by the Owner's
            # previewed, confirmed action (Groups: Provision existing members, or the ISP-scope job); customers created afterwards are queued automatically.
            row = app.state.directory.update_reseller(
                current, reseller_id, name=body.name,
                parent_id=body.parent_id if "parent_id" in fields else _UNSET,
                max_session_cap=body.max_session_cap,
                max_customers=body.max_customers if "max_customers" in fields else _UNSET,
                status=body.status, allow_protocols=body.allow_protocols, services=body.services)
            return _id(row)
        return _guard(run)

    @app.get("/api/resellers")
    def list_resellers(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.directory.list_resellers(current)})

    @app.get("/api/groups")
    def list_groups(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.directory.list_groups(current)})

    @app.get("/api/reports/usage")
    def usage_report(limit: int = 20, current=Depends(actor)):
        return _guard(lambda: {"items": app.state.directory.usage_report(current, limit)})

    @app.get("/api/admins")
    def list_admins(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.directory.list_admins(current)})

    @app.get("/api/admins/{admin_id}")
    def admin_detail(admin_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.directory.admin_detail(current, admin_id))

    @app.post("/api/admins")
    @write_access("admins.create")
    def save_admin(body: AdminBody, current=Depends(actor)):
        grants = [(item.name, item.value) for item in body.grants] if "grants" in body.model_fields_set else None
        return _guard(lambda: _id(app.state.directory.save_admin(
            current, body.username, body.password, body.role, body.reseller_id, body.status, grants,
            parent_admin_id=body.parent_admin_id)))

    @app.post("/api/admins/{admin_id}")
    @write_access("admins.edit", "admins.password.change")
    def update_admin(admin_id: str, body: AdminUpdate, current=Depends(actor)):
        def run():
            kwargs = {"status": body.status, "password": body.password, "role": body.role}
            if "home_reseller_id" in body.model_fields_set:
                kwargs["home_reseller_id"] = body.home_reseller_id
            if "parent_admin_id" in body.model_fields_set:
                kwargs["parent_admin_id"] = body.parent_admin_id
            return app.state.directory.update_admin(current, admin_id, **kwargs)
        return _guard(run)

    @app.post("/api/admins/{admin_id}/grants")
    @write_access("admins.permissions")
    def replace_grants(admin_id: str, body: GrantList, current=Depends(actor)):
        return _guard(lambda: app.state.directory.replace_grants(
            current, admin_id, [(item.name, item.value) for item in body.grants]))

    @app.post("/api/admins/{admin_id}/delete")
    def delete_admin(admin_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.directory.delete_admin(current, admin_id))

    @app.get("/api/customers")
    def list_customers(q: str | None = None, match: str = "partial", source_id: str | None = None,
                       status: str | None = None, group_id: str | None = None, reseller_id: str | None = None,
                       presence: str | None = None, created_from: datetime | None = None,
                       created_to: datetime | None = None, expires_from: datetime | None = None,
                       expires_to: datetime | None = None, usage_min: int | None = None,
                       remaining_max: int | None = None, protocol: str | None = None,
                       quota_mode: str | None = None, order: str = "username", include_children: bool = False,
                       expiry: str | None = None, page: int = 1, page_size: int = 50, groups: str | None = None, isps: str | None = None,
                       created_month: str | None = None, expires_month: str | None = None, service_mode: str = "any", multi_service: bool = False,
                       current=Depends(actor)):
        """Customer search. `groups` / `isps` are comma-separated ids (several of each, always inside the caller's own scope); `created_month` / `expires_month` are
        YYYY-MM (or YYYY) in Asia/Tehran; `protocol` lists service families, `service_mode` says whether a customer needs any of them or all of them."""
        def run():
            lower, upper = _month_range(created_month)
            e_lower, e_upper = _month_range(expires_month)
            return app.state.directory.search_customers(
                current, username=q, match=match, source_id=source_id, status=status, group_id=group_id, expiry=expiry,
                reseller_id=reseller_id, include_children=include_children, presence=presence,
                created_from=lower or created_from, created_to=upper or created_to,
                expires_from=e_lower or expires_from, expires_to=e_upper or expires_to, usage_min=usage_min,
                remaining_max=remaining_max, protocol=protocol, quota_mode=quota_mode, order=order,
                page=page, page_size=page_size, isp_ids=[x for x in (isps or "").split(",") if x] or None,
                group_ids_in=[x for x in (groups or "").split(",") if x] or None,
                service_mode="all" if service_mode == "all" else "any", multi_service=bool(multi_service))
        return _guard(run)

    @app.post("/api/customers/delete")
    def delete_customers_for_good(body: CustomerDeleteBody, current=Depends(actor)):
        """Owner only. One call does the whole deletion of exactly these customers: peers and panel accounts are removed first, the record last.
        A customer whose cleanup could not finish stays as `deleting` and is named with its failed targets; the same call again resumes it."""
        return _guard(lambda: app.state.removal.delete(current, body.ids, body.confirm))

    @app.post("/api/customers/bulk")
    def bulk_customers(body: BulkBody, current=Depends(actor), idempotency_key: str | None = Header(default=None)):
        return _guard(lambda: _provisioned_ids(app.state.directory.bulk_customers(
            current, body.ids, body.action, body.renew_seconds, body.confirm, idempotency_key=idempotency_key), body.ids))

    @app.post("/api/customers/bulk/edit")
    def bulk_edit_customers(body: BulkEditBody, current=Depends(actor)):
        sent = body.model_fields_set
        change = {key: getattr(body, key) for key in (
            "group_id", "expires_at", "clear_expiry", "relative_seconds", "clear_relative", "quota_mode", "traffic_quota_bytes",
            "accept_family_defaults", "status") if key in sent and getattr(body, key) not in (None, False)}
        if "services" in sent:
            change["services"] = body.services
        if "session_cap_override" in sent:
            change["session_cap_override"] = body.session_cap_override
        result = _guard(lambda: app.state.directory.bulk_edit_customers(current, body.ids, change, body.confirm, body.preview))
        _provisioned_ids(None, result.pop("changed_ids"))
        return result

    @app.post("/api/customers/bulk/reassign")
    def reassign_customers(body: ReassignBody, current=Depends(actor)):
        result = _guard(lambda: app.state.directory.reassign_customers(current, body.ids, body.reseller_id, body.group_id, body.confirm, body.preview))
        if not body.preview:
            _provisioned_ids(None, [row["id"] for row in result["results"] if row["ok"]])
        return result

    # ---- Advanced Search, selections and bulk jobs (Customers -> Advanced Search) ------------------------------------------------------------

    # ---- VPN configurations an administrator attaches to ONE existing customer (Customers -> Manage VPN configurations) ------------------------------------------

    @app.get("/api/customers/{customer_id}/configs")
    def customer_configs(customer_id: str, response: Response, current=Depends(actor)):
        response.headers["Cache-Control"] = "no-store"
        return _guard(lambda: app.state.customer_configs.list(current, customer_id))

    @app.post("/api/customers/{customer_id}/configs")
    def customer_config_add(customer_id: str, body: ConfigAddBody, response: Response, current=Depends(actor)):
        response.headers["Cache-Control"] = "no-store"
        return _guard(lambda: app.state.customer_configs.add(current, customer_id, body.text, body.name))

    @app.post("/api/customers/{customer_id}/configs/{config_id}")
    def customer_config_update(customer_id: str, config_id: str, body: ConfigUpdateBody, response: Response, current=Depends(actor)):
        response.headers["Cache-Control"] = "no-store"
        return _guard(lambda: app.state.customer_configs.update(current, customer_id, config_id, body.name, body.text, body.enabled))

    @app.delete("/api/customers/{customer_id}/configs/{config_id}")
    def customer_config_remove(customer_id: str, config_id: str, response: Response, current=Depends(actor)):
        response.headers["Cache-Control"] = "no-store"
        return _guard(lambda: app.state.customer_configs.remove(current, customer_id, config_id))

    @app.get("/api/customers/{customer_id}/configs/{config_id}/text")
    def customer_config_text(customer_id: str, config_id: str, response: Response, current=Depends(actor)):
        response.headers["Cache-Control"] = "no-store"
        return _guard(lambda: app.state.customer_configs.reveal(current, customer_id, config_id))

    @app.get("/api/customers/advanced/meta")
    def advanced_meta(current=Depends(actor)):
        return _guard(lambda: app.state.bulk.meta(current))            # the columns THIS administrator may use (the password column needs customers.password.reveal)

    @app.post("/api/customers/advanced/search")
    def advanced_search_customers(body: AdvancedSearchBody, response: Response, current=Depends(actor)):
        result = _guard(lambda: app.state.bulk.search(current, {"conditions": body.conditions, "sort": body.sort, "page": body.page, "page_size": body.page_size}, body.columns))
        if "password_ttl_seconds" in result:
            response.headers["Cache-Control"] = "no-store"             # a page that carries passwords is never cached
        return result

    @app.post("/api/customers/advanced/pattern")
    def advanced_pattern(body: PatternBody, current=Depends(actor)):
        from ng.domain import advanced_search
        return _guard(lambda: advanced_search.describe_pattern(body.expression))

    @app.get("/api/customers/advanced/columns")
    def advanced_columns(current=Depends(actor)):
        return _guard(lambda: app.state.bulk.get_columns(current))

    @app.put("/api/customers/advanced/columns")
    def advanced_save_columns(body: ColumnsBody, current=Depends(actor)):
        return _guard(lambda: app.state.bulk.save_columns(current, body.columns, body.page_size))

    @app.post("/api/customers/advanced/selection")
    def advanced_selection(body: SelectionBody, current=Depends(actor)):
        return _guard(lambda: app.state.bulk.make_selection(current, conditions=body.conditions, ids=body.ids))

    @app.post("/api/customers/advanced/selection/{selection_id}/export")
    def advanced_selection_export(selection_id: str, body: SelectionExportBody, current=Depends(actor)):
        text = _guard(lambda: app.state.bulk.export_csv(current, selection_id, body.columns, body.labels))
        return Response(text, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="customers.csv"', "Cache-Control": "no-store"})

    @app.post("/api/customers/advanced/bulk/preview")
    def advanced_bulk_preview(body: BulkPreviewBody, current=Depends(actor)):
        return _guard(lambda: app.state.bulk.preview(current, body.selection_id, body.action, body.params))

    @app.post("/api/customers/advanced/bulk/jobs")
    def advanced_bulk_create(body: BulkJobBody, current=Depends(actor), idempotency_key: str | None = Header(default=None)):
        return _guard(lambda: app.state.bulk.create_job(current, body.selection_id, body.action, body.params, confirm=body.confirm, phrase=body.phrase, idempotency_key=idempotency_key))

    @app.get("/api/customers/advanced/bulk/jobs")
    def advanced_bulk_list(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.bulk.list_jobs(current)})

    @app.get("/api/customers/advanced/bulk/jobs/{job_id}")
    def advanced_bulk_job(job_id: str, state: str | None = None, page: int = 1, current=Depends(actor)):
        return _guard(lambda: app.state.bulk.job(current, job_id, state=state, page=page))

    @app.get("/api/customers/advanced/bulk/jobs/{job_id}/results.csv")
    def advanced_bulk_results(job_id: str, current=Depends(actor)):
        text = _guard(lambda: app.state.bulk.results_csv(current, job_id))
        return Response(text, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="bulk-results.csv"', "Cache-Control": "no-store"})

    @app.post("/api/customers/advanced/bulk/jobs/{job_id}/retry")
    def advanced_bulk_retry(job_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.bulk.retry_failed(current, job_id))

    @app.post("/api/customers/{customer_id}")
    def update_customer(customer_id: str, body: CustomerUpdate, current=Depends(actor),
                        idempotency_key: str | None = Header(default=None)):
        return _guard(lambda: _customer_public(_provisioned(app.state.directory.update_customer(
            current, customer_id, status=body.status, group_id=body.group_id,
            expires_at=body.expires_at, clear_expiry=body.clear_expiry,
            renew_seconds=body.renew_seconds, relative_seconds=body.relative_seconds,
            clear_relative=body.clear_relative, temp_extend_until=body.temp_extend_until,
            clear_temp=body.clear_temp, quota_mode=body.quota_mode,
            traffic_quota_bytes=body.traffic_quota_bytes, idempotency_key=idempotency_key,
            services=body.services if "services" in body.model_fields_set else _UNSET,
            accept_family_defaults=body.accept_family_defaults,
            session_cap_override=body.session_cap_override if "session_cap_override" in body.model_fields_set else _UNSET))))

    @app.post("/api/groups/{group_id}")
    @write_access("groups.edit", "groups.policy")
    def update_group(group_id: str, body: GroupUpdate, current=Depends(actor)):
        return _guard(lambda: _group_changed(group_id, bool(body.model_fields_set & {"protocols", "services", "permitted_ras", "proxy_endpoint_id", "wireguard_group_id"}), _id(app.state.directory.update_group(
            current, group_id, session_cap=body.session_cap,
            traffic_quota_bytes=body.traffic_quota_bytes, clear_traffic_quota=body.clear_traffic_quota,
            renewal_bytes=body.renewal_bytes, clear_renewal=body.clear_renewal,
            online_time_quota_seconds=body.online_time_quota_seconds, clear_time_quota=body.clear_time_quota,
            idle_timeout_seconds=body.idle_timeout_seconds, clear_idle_timeout=body.clear_idle_timeout,
            session_timeout_seconds=body.session_timeout_seconds, clear_session_timeout=body.clear_session_timeout,
            protocols=body.protocols, rel_exp_date=body.rel_exp_date, abs_exp_date=body.abs_exp_date,
            quota_mode=body.quota_mode, services=body.services,
            relative_seconds=body.relative_seconds if "relative_seconds" in body.model_fields_set else _UNSET,
            permitted_ras=body.permitted_ras if "permitted_ras" in body.model_fields_set else _UNSET,
            proxy_endpoint_id=body.proxy_endpoint_id if "proxy_endpoint_id" in body.model_fields_set else _UNSET,
            wireguard_group_id=body.wireguard_group_id if "wireguard_group_id" in body.model_fields_set else _UNSET,
            description=body.description if "description" in body.model_fields_set else _UNSET))))

    @app.get("/api/groups/{group_id}/members")
    def group_members(group_id: str, page: int = 1, page_size: int = 12, current=Depends(actor)):
        return _guard(lambda: app.state.directory.group_members(current, group_id, page, page_size))

    @app.post("/api/groups/{group_id}/delete")
    def delete_group(group_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.directory.delete_group(current, group_id))

    @app.get("/api/customers/{customer_id}/services")
    def customer_services(customer_id: str, current=Depends(actor)):
        return _guard(lambda: {"items": app.state.ras.for_customer(current, customer_id)})

    @app.get("/api/customers/{customer_id}/dependencies")
    def customer_dependencies(customer_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.directory.customer_dependencies(current, customer_id))

    @app.post("/api/customers/{customer_id}/archive")
    def archive_customer(customer_id: str, body: ArchiveBody, current=Depends(actor)):
        return _guard(lambda: _customer_public(app.state.directory.archive_customer(
            current, customer_id, body.reason, body.confirm)))

    @app.post("/api/customers/{customer_id}/purge")
    def purge_customer(customer_id: str, body: PurgeBody, current=Depends(actor)):
        def purge():
            done = app.state.removal.delete(current, [customer_id], body.confirm)
            one = done["results"][0]
            return {"id": customer_id, "purged": one["state"] == "deleted", "state": one["state"], "failed": one["failed"]}
        return _guard(purge)

    @app.post("/api/customers/{customer_id}/credit")
    def credit(customer_id: str, body: CreditBody, current=Depends(actor)):
        raise HTTPException(status_code=410, detail="credit_retired")

    @app.get("/api/nas")
    def list_nas(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.directory.list_nas(current)})

    @app.get("/api/audit")
    def list_audit(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.directory.list_audit(current)})

    @app.get("/api/money/settings")
    def money_settings(current=Depends(actor)):
        return _guard(lambda: app.state.wallet.settings(current))

    @app.post("/api/money/settings")
    @write_access(owner=owner_like)
    def money_configure(body: MoneySettingsBody, current=Depends(actor)):
        return _guard(lambda: app.state.wallet.configure(
            current, body.currency, body.writes_enabled, body.charging_enabled, body.block_unpriced))

    @app.get("/api/wallet/accounts")
    def wallet_accounts(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.wallet.accounts(current)})

    @app.get("/api/wallet/ledger")
    def wallet_ledger(reseller_id: str | None = None, include_children: bool = False, kind: str | None = None,
                      q: str | None = None, customer_id: str | None = None, date_from: datetime | None = None,
                      date_to: datetime | None = None, page: int = 1, page_size: int = 50, current=Depends(actor)):
        return _guard(lambda: app.state.wallet.ledger(
            current, reseller_id, include_children, kind, q, customer_id, date_from, date_to, page, page_size))

    @app.get("/api/wallet/ledger.csv")
    def wallet_ledger_csv(reseller_id: str | None = None, include_children: bool = False, kind: str | None = None,
                          q: str | None = None, customer_id: str | None = None, date_from: datetime | None = None,
                          date_to: datetime | None = None, current=Depends(actor)):
        body = _guard(lambda: app.state.wallet.export_csv(
            current, reseller_id=reseller_id, include_children=include_children, kind=kind, q=q,
            customer_id=customer_id, date_from=date_from, date_to=date_to))
        return Response(body, media_type="text/csv", headers={"Content-Disposition": "attachment; filename=wallet-ledger.csv"})

    @app.get("/api/wallet/summary")
    def wallet_summary(reseller_id: str | None = None, include_children: bool = True, date_from: datetime | None = None,
                       date_to: datetime | None = None, current=Depends(actor)):
        return _guard(lambda: app.state.wallet.summary(current, reseller_id, include_children, date_from, date_to))

    @app.get("/api/wallet/verify")
    def wallet_verify(current=Depends(actor)):
        return _guard(lambda: app.state.wallet.verify(current))

    @app.post("/api/wallet/adjust")
    @write_access("wallet.adjust")
    def wallet_adjust(body: WalletAdjustBody, current=Depends(actor)):
        return _guard(lambda: app.state.wallet.adjust(
            current, body.reseller_id, body.amount, body.reason, body.key, body.reference, body.memo))

    @app.post("/api/wallet/transfer")
    @write_access("wallet.transfer")
    def wallet_transfer(body: WalletTransferBody, current=Depends(actor)):
        return _guard(lambda: app.state.wallet.transfer(
            current, body.from_id, body.to_id, body.amount, body.key, body.reference, body.memo))

    @app.post("/api/wallet/reverse")
    @write_access("wallet.adjust")
    def wallet_reverse(body: WalletReverseBody, current=Depends(actor)):
        return _guard(lambda: app.state.wallet.reverse(current, body.ledger_id, body.key, body.memo))

    @app.post("/api/wallet/credit-limit")
    @write_access("wallet.adjust")
    def wallet_credit_limit(body: WalletLimitBody, current=Depends(actor)):
        return _guard(lambda: app.state.wallet.set_credit_limit(current, body.reseller_id, body.credit_limit))

    @app.get("/api/pricing/rules")
    def pricing_rules(status: str | None = None, reseller_id: str | None = None, current=Depends(actor)):
        return _guard(lambda: {"items": app.state.pricing.rules(current, status, reseller_id)})

    @app.post("/api/pricing/rules")
    def pricing_create(body: PriceRuleBody, current=Depends(actor)):
        return _guard(lambda: app.state.pricing.create_rule(
            current, operation=body.operation, amount=body.amount, reseller_id=body.reseller_id, group_id=body.group_id,
            protocol=body.protocol, service_family=body.service_family, duration_days=body.duration_days, quota_bytes=body.quota_bytes, note=body.note,
            supersedes_id=body.supersedes_id))

    @app.get("/api/pricing/effective")
    def pricing_effective(operation: str = "create", current=Depends(actor)):
        return _guard(lambda: app.state.pricing.effective_prices(current, operation))

    @app.post("/api/pricing/copy")
    def pricing_copy(body: PriceCopyBody, current=Depends(actor)):
        return _guard(lambda: app.state.pricing.copy_rules(current, body.source_reseller_id, body.target_reseller_id))

    @app.post("/api/pricing/rules/{rule_id}/activate")
    def pricing_activate(rule_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.pricing.activate(current, rule_id))

    @app.post("/api/pricing/rules/{rule_id}/retire")
    def pricing_retire(rule_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.pricing.retire(current, rule_id))

    @app.get("/api/pricing/rules/{rule_id}/history")
    def pricing_history(rule_id: str, current=Depends(actor)):
        return _guard(lambda: {"items": app.state.pricing.history(current, rule_id)})

    @app.get("/api/accounting/isps")
    def accounting_isps(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.accounting.isps(current)})

    @app.get("/api/accounting/report")
    def accounting_report(period: str = "this_month", date_from: str | None = None, date_to: str | None = None, reseller_id: str | None = None,
                          scope: str = "isp", group_id: str | None = None, operation: str | None = None, current=Depends(actor)):
        """ISP financial report over a period (Asia/Tehran): opening and closing wallet, funding, transfers, sales, renewals, corrections, customers."""
        return _guard(lambda: app.state.accounting.report(current, period=period, date_from=date_from, date_to=date_to, reseller_id=reseller_id,
                                                          scope=scope, group_id=group_id, operation=operation))

    @app.get("/api/accounting/activity")
    def accounting_activity(period: str = "this_month", date_from: str | None = None, date_to: str | None = None, reseller_id: str | None = None,
                            scope: str = "isp", group_id: str | None = None, operation: str | None = None, kind: str | None = None,
                            q: str | None = None, page: int = 1, page_size: int = 50, current=Depends(actor)):
        return _guard(lambda: app.state.accounting.activity(current, period=period, date_from=date_from, date_to=date_to, reseller_id=reseller_id, scope=scope,
                                                            group_id=group_id, operation=operation, kind=kind, q=q, page=page, page_size=page_size))

    @app.get("/api/accounting/activity.csv")
    def accounting_activity_csv(period: str = "this_month", date_from: str | None = None, date_to: str | None = None, reseller_id: str | None = None,
                                scope: str = "isp", group_id: str | None = None, operation: str | None = None, kind: str | None = None,
                                q: str | None = None, current=Depends(actor)):
        body = _guard(lambda: app.state.accounting.activity_csv(current, period=period, date_from=date_from, date_to=date_to, reseller_id=reseller_id, scope=scope,
                                                                group_id=group_id, operation=operation, kind=kind, q=q))
        return Response(body, media_type="text/csv", headers={"Content-Disposition": "attachment; filename=accounting-activity.csv"})

    @app.get("/api/pricing/groups")
    def pricing_groups(current=Depends(actor)):
        return _guard(lambda: app.state.pricing.group_prices(current))

    @app.get("/api/pricing/overview")
    def pricing_overview(current=Depends(actor)):
        return _guard(lambda: app.state.pricing.overview(current))

    @app.get("/api/pricing/isp/{reseller_id}")
    def pricing_isp(reseller_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.pricing.isp_prices(current, reseller_id))

    @app.post("/api/pricing/group-price")
    def pricing_group_price(body: GroupPriceBody, current=Depends(actor)):
        return _guard(lambda: app.state.pricing.set_group_price(current, body.group_id, body.amount, body.reseller_id, body.note))

    @app.post("/api/pricing/group-price/reset")
    def pricing_group_price_reset(body: GroupPriceResetBody, current=Depends(actor)):
        return _guard(lambda: app.state.pricing.reset_isp_price(current, body.group_id, body.reseller_id))

    @app.post("/api/wallet/admin-credit")
    @write_access(owner=owner_like)
    def wallet_admin_credit(body: WalletCreditBody, current=Depends(actor)):
        """Owner or GOD: credit any ISP without debiting anyone (its own ledger kind, audited with the acting administrator and the reason)."""
        return _guard(lambda: app.state.wallet.admin_credit(current, body.reseller_id, body.amount, body.reason, body.key, body.reference, body.memo))

    @app.post("/api/admins/{admin_id}/god")
    @write_access(owner=owner_like)
    def admin_god(admin_id: str, body: GodBody, current=Depends(actor)):
        """Only the Owner grants or revokes GOD."""
        return _guard(lambda: app.state.directory.set_god(current, admin_id, body.enabled))

    @app.get("/api/pricing/quote")
    def pricing_quote(reseller_id: str, operation: str, group_id: str | None = None, duration_days: int | None = None,
                      quota_bytes: int | None = None, protocol: str | None = None, quantity: int = 1,
                      service_family: str | None = None, current=Depends(actor)):
        return _guard(lambda: app.state.pricing.quote(
            current, reseller_id, operation, group_id, duration_days, quota_bytes, protocol, quantity, service_family=service_family))

    from ng.telegram.routes import register as register_telegram
    register_telegram(app, actor, _guard)

    @app.get("/api/telegram/status")
    def telegram_status(current=Depends(actor)):
        return _guard(lambda: app.state.telegram.status(current))

    @app.post("/api/telegram/bot")
    def telegram_configure(body: TelegramBotBody, current=Depends(actor)):
        return _guard(lambda: app.state.telegram.configure(current, body.token, body.name))

    @app.post("/api/telegram/enable")
    def telegram_enable(body: TelegramEnableBody, current=Depends(actor)):
        return _guard(lambda: app.state.telegram.set_enabled(current, body.enabled))

    @app.post("/api/telegram/token/remove")
    def telegram_remove_token(current=Depends(actor)):
        return _guard(lambda: app.state.telegram.remove_token(current))

    @app.post("/api/telegram/pairing")
    def telegram_pairing(current=Depends(actor)):
        return _guard(lambda: app.state.telegram.new_pairing(current))

    @app.get("/api/telegram/bindings")
    def telegram_bindings(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.telegram.bindings(current)})

    @app.post("/api/telegram/bindings/{admin_id}/remove")
    def telegram_unbind(admin_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.telegram.unbind(current, admin_id))

    @app.post("/api/telegram/prefs")
    def telegram_prefs(body: TelegramPrefBody, current=Depends(actor)):
        return _guard(lambda: app.state.telegram.set_pref(current, body.kind, body.enabled))

    @app.get("/api/ops/status")
    def ops_status(current=Depends(actor)):
        return _guard(lambda: app.state.ops.status(current))

    @app.get("/api/ops/alerts")
    def ops_alerts(state: str = "open", current=Depends(actor)):
        return _guard(lambda: {"items": app.state.ops.alerts(current, state)})

    @app.post("/api/ops/alerts/{alert_id}/ack")
    def ops_ack(alert_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.ops.acknowledge(current, alert_id))

    @app.post("/api/ops/jobs/{job}")
    def ops_configure(job: str, body: OpsJobBody, current=Depends(actor)):
        return _guard(lambda: app.state.ops.configure(current, job, body.enabled, body.interval_seconds, body.scope))

    @app.post("/api/ops/jobs/{job}/preview")
    def ops_scope_preview(job: str, body: OpsJobBody, current=Depends(actor)):
        return _guard(lambda: app.state.ops.scope_preview(current, job, body.scope or {}))

    @app.post("/api/ops/jobs/{job}/run")
    def ops_run(job: str, current=Depends(actor)):
        return _guard(lambda: app.state.ops.run_now(current, job))

    from ng.backup.restore import APP_ROOT
    from ng.system_update import UpdateStore, installed_release
    from ng.models import SchemaMeta

    updates = UpdateStore(backup_dir.parent / "system-update")

    def update_status(current):
        if not owner_like(current):
            raise Denied("owner_only")
        installed = installed_release(APP_ROOT)
        with app.state.sessions() as db:
            schema = db.get(SchemaMeta, "schema_version")
        return {"installed": {**installed, "schema": schema.value if schema else None},
                **updates.status(installed["revision"])}

    @app.get("/api/system-update")
    def system_update_status(current=Depends(actor)):
        return _guard(lambda: update_status(current))

    @app.post("/api/system-update/{action}")
    @write_access(owner=owner_like)
    def system_update_action(action: str, current=Depends(actor)):
        def run():
            if not owner_like(current):
                raise Denied("owner_only")
            installed = installed_release(APP_ROOT)
            return updates.enqueue(action, installed["revision"], current.id)
        return _guard(run)

    @app.get("/api/backups")
    def list_backups(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.backups.list_records(current)})

    @app.post("/api/backups")
    def create_backup(current=Depends(actor)):
        return _guard(lambda: app.state.backups.create(current))

    @app.get("/api/backups/schedule")
    def get_schedule(current=Depends(actor)):
        return _guard(lambda: app.state.backups.schedule(current))

    @app.post("/api/backups/schedule")
    def set_schedule(body: ScheduleBody, current=Depends(actor)):
        return _guard(lambda: app.state.backups.update_schedule(
            current, body.enabled, body.interval_hours, body.retention))

    @app.post("/api/backups/dump")
    def create_dump(current=Depends(actor)):
        return _guard(lambda: app.state.backups.create_dump(current))

    @app.get("/api/backups/{backup_id}/metadata")
    def dump_metadata(backup_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.backups.dump_metadata(current, backup_id))

    @app.post("/api/restore/upload")
    async def restore_upload(request: Request, filename: str = "backup.dump", current=Depends(actor)):
        # The file is streamed to disk, never held in memory, and inspected before anything else happens to it.
        _guard(lambda: app.state.backups._owner(current))
        target = app.state.backups._restore_dir() / ("upload-" + __import__("uuid").uuid4().hex)
        size = 0
        with open(target, "wb") as handle:
            async for chunk in request.stream():
                size += len(chunk)
                if size > 2 * 1024 ** 3:
                    handle.close()
                    target.unlink(missing_ok=True)
                    raise HTTPException(status_code=413, detail="dump_size_invalid")
                handle.write(chunk)
        os.chmod(target, 0o600)
        return _guard(lambda: app.state.backups.restore_stage(current, str(target), filename))

    @app.post("/api/restore/from-backup/{backup_id}")
    def restore_from_backup(backup_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.backups.restore_stage_from_backup(current, backup_id))

    @app.get("/api/restore/retained")
    def restore_retained(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.backups.restore_retained(current)})

    @app.post("/api/restore/rollback")
    def restore_rollback(body: RestoreRollbackBody, current=Depends(actor)):
        return _guard(lambda: app.state.backups.restore_rollback(current, body.retained, body.confirm))

    @app.post("/api/restore/discard")
    def restore_discard(body: RestoreRollbackBody, current=Depends(actor)):
        return _guard(lambda: app.state.backups.restore_discard(current, body.retained, body.confirm))

    @app.get("/api/restore/{stage_id}")
    def restore_status(stage_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.backups.restore_status(current, stage_id))

    @app.post("/api/restore/{stage_id}/preview")
    def restore_preview(stage_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.backups.restore_preview(current, stage_id))

    @app.post("/api/restore/{stage_id}/apply")
    def restore_apply(stage_id: str, body: RestoreApplyBody, current=Depends(actor)):
        return _guard(lambda: app.state.backups.restore_apply(current, stage_id, body.confirm, body.token, body.acknowledge_missing_secrets))

    @app.get("/api/backups/{backup_id}/download")
    def download_backup(backup_id: str, current=Depends(actor)):
        path = _guard(lambda: app.state.backups.download(current, backup_id))
        if path.suffix == ".dump":
            return FileResponse(path, filename=path.name, media_type="application/octet-stream",
                                headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
        return FileResponse(path, filename="accountingplus-" + backup_id + ".ngbak",
                            media_type="application/octet-stream")

    @app.post("/api/backups/{backup_id}/verify")
    def verify_backup(backup_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.backups.verify(current, backup_id))

    @app.post("/api/backups/{backup_id}/preview")
    def preview_backup(backup_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.backups.preview(current, backup_id))

    @app.get("/api/imports/ibsng-export")
    def ibsng_export(first_user_id: int = 1_000_000, first_isp_id: int = 900_000, first_group_id: int = 900_000, root_isp_id: int = 0, current=Depends(actor)):
        """Item 3: the Classic VPN customers as an IBSng revision 150 data file (the Administrator or a GOD). Reads only."""
        def run():
            if not owner_like(current):
                raise Denied("permission")
            if not all(1 <= v <= 2_000_000_000 for v in (first_user_id, first_isp_id, first_group_id)) or not 0 <= root_isp_id <= 2_000_000_000:
                raise ValueError("ibsng_export_ids")
            from ng.imports import ibsng_export
            with app.state.sessions() as db:
                text, report = ibsng_export.build(db, app.state.directory.secrets, first_user_id, first_isp_id, first_group_id, root_isp_id)
                app.state.directory._audit(db, current.id, "import.ibsng_export", "import", "ibsng", {"customers": report["customers"], "skipped": len(report["skipped"])})
                db.commit()
            return text, report
        text, report = _guard(run)
        return Response(text, media_type="application/sql", headers={"Content-Disposition": 'attachment; filename="accountingplus-ibsng-export.sql"', "Cache-Control": "no-store",
                                                                   "X-Export-Customers": str(report["customers"]), "X-Export-Skipped": str(len(report["skipped"]))})

    @app.get("/api/imports")
    def list_imports(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.imports.list_batches(current)})

    @app.post("/api/imports")
    def upload_import(body: ImportBody, current=Depends(actor)):
        return _guard(lambda: app.state.imports.receive(current, body.source))

    @app.post("/api/imports/upload-dump", status_code=202)
    async def import_upload_dump(request: Request, filename: str = "ibsng.dump", current=Depends(actor)):
        """Streams the archive to disk (never into memory) and starts a background job; the page follows it with GET /api/imports/uploads/{id}.
        There is no small fixed size limit: the real limits are free disk space (checked before and while writing), an absolute sanity cap,
        and one archive at a time."""
        import_service, jobs = app.state.imports, app.state.import_jobs
        _guard(lambda: import_service._owner(current))
        if jobs.busy():
            raise HTTPException(status_code=409, detail="import_busy")
        declared = int(request.headers.get("content-length") or 0)
        _guard(lambda: jobs.room_for(declared))
        target = app.state.backups._restore_dir() / ("import-" + __import__("uuid").uuid4().hex)
        size, since_check = 0, 0
        try:
            with open(target, "wb") as handle:
                async for chunk in request.stream():
                    size += len(chunk)
                    since_check += len(chunk)
                    if size > IMPORT_MAX_BYTES:
                        raise HTTPException(status_code=413, detail="dump_size_invalid")
                    if since_check >= IMPORT_DISK_CHECK_BYTES:
                        since_check = 0
                        if shutil.disk_usage(target.parent).free < 512 * 1024 * 1024:
                            raise HTTPException(status_code=507, detail="disk_space_insufficient")
                    handle.write(chunk)
            os.chmod(target, 0o600)
            if size == 0:
                raise HTTPException(status_code=400, detail="dump_empty")
            try:
                from ng.backup import dumpfile as _dumpfile
                _dumpfile.read_header(target)          # a file that is plainly not a custom archive is refused now, not after a job
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc), headers={"X-Creation-Batch-ID": exc.batch_id} if getattr(exc, "batch_id", None) else None) from exc
            _guard(lambda: jobs.room_for(size))
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        return {"job": _guard(lambda: jobs.start(current, target, filename, size))}

    @app.get("/api/imports/uploads")
    def import_uploads(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.import_jobs.recent(current)})

    @app.get("/api/imports/uploads/{job_id}")
    def import_upload_status(job_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.import_jobs.get(current, job_id))

    @app.post("/api/imports/database")
    def import_database(body: ImportDatabaseBody, current=Depends(actor)):
        return _guard(lambda: app.state.imports.receive_database(current, body.name))

    @app.post("/api/imports/pilot/preview")
    def preview_pilot(body: PilotBody, current=Depends(actor)):
        return _guard(lambda: app.state.pilot.preview(current, body.customer_ids))

    @app.post("/api/imports/pilot/activate")
    def activate_pilot(body: PilotBody, current=Depends(actor)):
        return _guard(lambda: app.state.pilot.activate(current, body.customer_ids, body.confirm))

    @app.post("/api/imports/pilot/rollback")
    def rollback_pilot(body: PilotBody, current=Depends(actor)):
        return _guard(lambda: app.state.pilot.rollback(current, body.customer_ids, body.confirm))

    @app.get("/api/imports/{batch_id}")
    def get_import(batch_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.imports.get(current, batch_id))

    @app.get("/api/imports/{batch_id}/plan")
    def import_plan(batch_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.imports.plan(current, batch_id))

    @app.get("/api/imports/{batch_id}/reconcile")
    def import_reconcile(batch_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.imports.reconcile(current, batch_id))

    @app.post("/api/imports/{batch_id}/dry-run")
    def dry_run_import(batch_id: str, background: bool = False, current=Depends(actor)):
        if not background:
            return _guard(lambda: app.state.imports.dry_run(current, batch_id))
        job = _guard(lambda: app.state.import_jobs.start_task(
            current, "dry_run", "rehearsal", lambda progress: app.state.imports.dry_run(current, batch_id, progress=progress), batch_id=batch_id))
        return JSONResponse(status_code=202, content={"job": job})

    @app.post("/api/imports/{batch_id}/discard")
    def discard_import(batch_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.imports.discard(current, batch_id))

    @app.get("/api/imports/{batch_id}/reconciliation")
    def import_reconciliation(batch_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.imports.plan(current, batch_id)["reconciliation"])

    @app.post("/api/imports/{batch_id}/options")
    def import_options(batch_id: str, body: ImportOptionsBody, current=Depends(actor)):
        return _guard(lambda: app.state.imports.set_options(current, batch_id, body.source_timezone, body.keep_isps))

    @app.post("/api/imports/{batch_id}/apply")
    def apply_import(batch_id: str, body: ImportApplyBody, background: bool = False, current=Depends(actor)):
        if not background:
            return _guard(lambda: app.state.imports.apply(current, batch_id, body.confirm, body.approval, body.accept_skips))
        _guard(lambda: app.state.imports.preflight_apply(current, batch_id, body.confirm, body.approval, body.accept_skips))      # refused at once, not after a job
        job = _guard(lambda: app.state.import_jobs.start_task(
            current, "apply", "import", lambda progress: app.state.imports.apply(current, batch_id, body.confirm, body.approval, body.accept_skips, progress=progress),
            batch_id=batch_id))
        return JSONResponse(status_code=202, content={"job": job})

    @app.get("/api/ras")
    def list_ras(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.ras.list_devices(current)})

    @app.post("/api/ras")
    def add_ras(body: RasBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.add_endpoint(
            current, body.kind, body.name, body.endpoint, body.username, body.password,
            ssh_server_id=body.ssh_server_id, panel_port=body.panel_port, web_base_path=body.web_base_path,
            auth=body.auth, token=body.token, api_url=body.api_url))

    @app.post("/api/ras/probe")
    def probe_ras(body: RasProbeBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.probe_panel(
            current, body.kind, body.endpoint, body.username, body.password,
            ssh_server_id=body.ssh_server_id, panel_port=body.panel_port, web_base_path=body.web_base_path,
            auth=body.auth, token=body.token, api_url=body.api_url))

    @app.get("/api/ras/{source}/{ident}")
    def ras_detail(source: str, ident: str, current=Depends(actor)):
        return _guard(lambda: app.state.ras.detail(current, source, ident))

    @app.post("/api/ras/endpoint/{ident}/assignments")
    def assign_ras(ident: str, body: AssignmentBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.assign(current, ident, body.customer_id, body.protocol,
                                                   inbound_ref=body.inbound_ref, traffic_limit_bytes=body.traffic_limit_bytes))

    @app.post("/api/ras/endpoint/{ident}/api-canary")
    def ras_api_canary(ident: str, body: ApiCanaryBody, current=Depends(actor)):
        """Owner only. Makes ONE disposable user on the panel, runs it through create / duplicate / edit / password / suspend / unsuspend / delete, always removes it. A full pass enables customer writing for that token."""
        return _guard(lambda: app.state.ras.api_canary(current, ident, body.confirm))

    @app.get("/api/ras/endpoint/{ident}/panel-users")
    def ras_panel_users(ident: str, q: str = "", current=Depends(actor)):
        """Owner only, read-only: the users on an API-token panel, marked managed or not (never changed unless managed). No password is read into the answer."""
        return _guard(lambda: app.state.ras.panel_users(current, ident, q))

    @app.get("/api/ras/endpoint/{ident}/drift")
    def ras_drift(ident: str, current=Depends(actor)):
        return _guard(lambda: app.state.ras.drift(current, ident))

    @app.post("/api/ras/endpoint/{ident}/sync")
    def sync_ras(ident: str, customer_id: str | None = None, current=Depends(actor)):
        """With `customer_id` only that customer's accounts are touched (routes are left as they are)."""
        return _guard(lambda: app.state.ras.sync_endpoint(current, ident, customer_id))

    @app.post("/api/ras/endpoint/{ident}/tick")
    def tick_ras(ident: str, customer_id: str, current=Depends(actor)):
        """Read ONE customer's panel clients (online state, traffic), merge the traffic into the shared usage and apply the desired on/off state: nothing else is touched."""
        return _guard(lambda: app.state.ras.tick_customer(current, ident, customer_id))

    @app.get("/api/ras/endpoint/{ident}/client-shape")
    def client_shape_ras(ident: str, customer_id: str, current=Depends(actor)):
        """Diagnostics, read-only: field names and value types of the panel's record of ONE customer's client (no secrets)."""
        return _guard(lambda: app.state.ras.client_shape(current, ident, customer_id))

    @app.post("/api/ras/endpoint/{ident}/assignments/{assignment_id}/remove")
    def remove_assignment(ident: str, assignment_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.ras.remove_assignment(current, ident, assignment_id))

    @app.post("/api/ras/endpoint/{ident}/assignments/{assignment_id}/abandon")
    def abandon_assignment(ident: str, assignment_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.ras.abandon_assignment(current, ident, assignment_id))

    @app.post("/api/customers/{customer_id}/services/{assignment_id}/subscription")
    def reveal_subscription(customer_id: str, assignment_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.ras.reveal_subscription(current, assignment_id, customer_id))

    @app.post("/api/ras/{source}/{ident}/test")
    def test_ras(source: str, ident: str, current=Depends(actor)):
        return _guard(lambda: app.state.ras.test(current, source, ident))

    @app.post("/api/ras/{source}/{ident}")
    def update_ras(source: str, ident: str, body: RasUpdate, current=Depends(actor)):
        return _guard(lambda: app.state.ras.update(
            current, source, ident, name=body.name, endpoint=body.endpoint, status=body.status,
            radius_source_address=body.radius_source_address, shared_secret=body.shared_secret, username=body.username, password=body.password,
            disconnect_port=body.disconnect_port, auth=body.auth, token=body.token, api_url=body.api_url))

    @app.get("/api/ras/{source}/{ident}/delete-plan")
    def ras_delete_plan(source: str, ident: str, current=Depends(actor)):
        return _guard(lambda: app.state.ras.delete_plan(current, source, ident))

    @app.delete("/api/ras/{source}/{ident}")
    def remove_ras(source: str, ident: str, current=Depends(actor)):
        return _guard(lambda: app.state.ras.remove(current, source, ident))

    @app.get("/api/ras/nas/{nas_id}/management")
    def management_get(nas_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.management.get(current, nas_id))

    @app.post("/api/ras/nas/{nas_id}/management")
    def management_configure(nas_id: str, body: ManagementBody, current=Depends(actor)):
        return _guard(lambda: app.state.management.configure(current, nas_id, body.model_dump(exclude_unset=True)))

    @app.delete("/api/ras/nas/{nas_id}/management")
    def management_remove(nas_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.management.remove_credentials(current, nas_id))

    @app.post("/api/management/ras/test")
    def management_test(body: ManagementTestBody, current=Depends(actor)):
        return _guard(lambda: app.state.management.test(current, body.model_dump(exclude_unset=True)))

    def _setup_params(body: ApiSetupBody) -> dict:
        return {k: v for k, v in body.model_dump().items() if v is not None}

    @app.post("/api/management/ras/setup/plan")
    def management_setup_plan(body: ApiSetupBody, current=Depends(actor)):
        return _guard(lambda: app.state.api_setup.plan(current, _setup_params(body)))

    @app.post("/api/management/ras/setup/apply")
    def management_setup_apply(body: ApiSetupBody, current=Depends(actor)):
        return _guard(lambda: app.state.api_setup.apply(current, _setup_params(body)))

    @app.post("/api/management/ras/setup/rollback")
    def management_setup_rollback(body: ApiSetupBody, current=Depends(actor)):
        return _guard(lambda: app.state.api_setup.rollback(current, _setup_params(body)))

    @app.post("/api/management/ras/certificate")
    def management_certificate(body: ManagementCertificateBody, current=Depends(actor)):
        return _guard(lambda: app.state.management.certificate(current, body.host, body.api_port))

    @app.get("/api/radius-service")
    def radius_service_status(current=Depends(actor)):
        return _guard(lambda: app.state.radius_control.status(current))

    @app.post("/api/radius-service/restart")
    def radius_service_restart(body: RadiusRestartBody, current=Depends(actor)):
        return _guard(lambda: app.state.radius_control.restart(current, body.model_dump()))

    @app.get("/api/radius-sync")
    def radius_sync_status(current=Depends(actor)):
        return _guard(lambda: app.state.radius_sync.status(current))

    @app.post("/api/radius-sync/select")
    def radius_sync_select(body: RadiusSelectBody, current=Depends(actor)):
        return _guard(lambda: app.state.radius_sync.select(current, include=body.include, exclude=body.exclude, all_eligible=body.all_eligible))

    @app.post("/api/radius-sync/prepare")
    def radius_sync_prepare(current=Depends(actor)):
        return _guard(lambda: app.state.radius_sync.plan(current, stage=True))

    @app.post("/api/radius-sync/apply")
    def radius_sync_apply(body: RadiusApplyBody, current=Depends(actor)):
        if not body.confirm:
            raise HTTPException(status_code=400, detail="confirmation_required")
        return _guard(lambda: app.state.radius_sync.apply(current, body.bundle_id, body.sha256))

    @app.post("/api/radius-sync/cancel")
    def radius_sync_cancel(current=Depends(actor)):
        return _guard(lambda: app.state.radius_sync.cancel(current))

    @app.post("/api/radius-sync/refresh")
    def radius_sync_refresh(current=Depends(actor)):
        return _guard(lambda: app.state.radius_sync.refresh(current))

    def _job_visible(current, job) -> bool:
        return app.state.server_access.sees_target(current, job.get("target_type", ""), job.get("target_id", ""))

    @app.get("/api/jobs/{job_id}")
    def job_state(job_id: str, current=Depends(actor)):
        def read():
            job = app.state.jobs.get(job_id)
            if not _job_visible(current, job):
                raise Denied("server_not_assigned" if app.state.server_access.limited(current) else "permission")
            return job
        return _guard(read)

    @app.get("/api/jobs")
    def job_list(target_id: str | None = None, current=Depends(actor)):
        def read():
            return {"items": [job for job in app.state.jobs.list(target_id) if _job_visible(current, job)]}
        return _guard(read)

    @app.post("/api/tunnels/cleanup/preview")
    def tunnel_cleanup_preview(body: TunnelCleanupBody, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.cleanup_plan(current, body.tunnel_ids, body.server_ids, body.everything))

    @app.post("/api/tunnels/cleanup")
    def tunnel_cleanup(body: TunnelCleanupBody, current=Depends(actor)):
        """Remove the chosen tunnels (and servers) in one background job. Needs `confirm`; refuses at once what a route or a panel still uses."""
        def start():
            service = app.state.tunnels
            service._owner(current)
            if not body.confirm:
                raise ValueError("confirmation_required")
            plan = service.cleanup_plan(current, body.tunnel_ids, body.server_ids, body.everything)
            if not plan["tunnels"] and not plan["servers"]:
                raise ValueError("nothing_to_remove")
            return app.state.jobs.start(current, "tunnel_cleanup", "tunnel", "cleanup", lambda: service.cleanup(
                current, body.tunnel_ids, body.server_ids, body.everything, body.remote, body.force))
        return _guard(start)

    @app.get("/api/ops/enforcement-preview")
    def enforcement_preview(limit: int = 200, current=Depends(actor)):
        """Owner / GOD only, read only: what a quota / expiry / status enforcement run of the Sanaei, Shahan and WireGuard services would switch off or on now, and why. Changes nothing."""
        from ng.ops.enforcement import EnforcementPreview
        preview = EnforcementPreview(app.state.sessions, app.state.ras, app.state.wireguard)
        return _guard(lambda: preview.preview(current, limit))

    @app.get("/api/servers/access")
    def servers_access(current=Depends(actor)):
        """What this administrator may do with servers and panels (permissions and scope), so the panel shows only the pages that work."""
        return _guard(lambda: app.state.server_access.mine(current))

    @app.get("/api/servers/assignments")
    def servers_assignments(current=Depends(actor)):
        """Owner only: every server and panel with the ISPs it belongs to."""
        return _guard(lambda: app.state.server_access.assignments(current))

    @app.put("/api/servers/{kind}/{target_id}/isps")
    def servers_set_isps(kind: str, target_id: str, body: ServerIspsBody, current=Depends(actor)):
        """Owner only: replace the ISPs a server (`server`) or a panel (`panel`) belongs to. An empty list takes it back to the Owner alone."""
        return _guard(lambda: app.state.server_access.set_isps(current, kind, target_id, body.reseller_ids, confirm=body.confirm))

    @app.post("/api/tunnels/servers/{server_id}/decommission/preview")
    def server_decommission_preview(server_id: str, current=Depends(actor)):
        """What deleting this server would remove and keep, read from the server itself (nothing is written)."""
        return _guard(lambda: app.state.decommission.preview(current, server_id))

    @app.post("/api/tunnels/servers/{server_id}/decommission")
    def server_decommission(server_id: str, body: DecommissionBody, current=Depends(actor)):
        """Back up, remove what this deployment installed, prove the server clean, then delete its record. One background job; needs the server's name typed back."""
        def start():
            service = app.state.decommission
            plan = service.preview(current, server_id)
            if body.confirm_name != plan["server"]["name"]:
                raise ValueError("confirmation_mismatch")
            if plan["blockers"]:
                raise ValueError(plan["blockers"][0]["code"])
            return app.state.jobs.start(current, "server_decommission", "server", server_id, lambda: service.run(current, server_id, body.confirm_name))
        return _guard(start)

    @app.post("/api/tunnels/servers/{server_id}/detach/preview")
    def server_detach_preview(server_id: str, current=Depends(actor)):
        """What removing this server from AccountingPlus does (local records only), what the optional remote removal adds, and what always stays. Nothing is contacted or written."""
        return _guard(lambda: app.state.detach.preview(current, server_id))

    @app.post("/api/tunnels/servers/{server_id}/detach")
    def server_detach(server_id: str, body: DetachBody, current=Depends(actor)):
        """Owner only. Archive, then remove the server and everything of AccountingPlus that points at it, whether or not it is reachable. One typed confirmation (the exact name)
        covers exactly the scope the preview showed; `destroy_remote` is the only way the server itself is touched."""
        def start():
            service = app.state.detach
            plan = service.preview(current, server_id)
            if not plan.get("already_removed") and body.confirm_name != plan["server"]["name"]:
                raise ValueError("confirmation_mismatch")
            return app.state.jobs.start(current, "server_detach", "server", server_id, lambda: service.run(current, server_id, body.confirm_name, body.destroy_remote))
        return _guard(start)

    # ---- Sanaei: paged list, bulk actions, migration, backups, recovery (Owner only; ng/ras/sanaei_ops.py)
    @app.get("/api/ras/endpoint/{ident}/placements")
    def sanaei_placements(ident: str, q: str = "", protocol: str = "", state: str = "", page: int = 1, page_size: int = 50, current=Depends(actor)):
        return _guard(lambda: app.state.sanaei_ops.page(current, ident, {"q": q, "protocol": protocol, "state": state}, page, page_size))

    @app.post("/api/ras/endpoint/{ident}/bulk/preview")
    def sanaei_bulk_preview(ident: str, body: SanaeiBulkBody, current=Depends(actor)):
        return _guard(lambda: app.state.sanaei_ops.preview(current, body.action, body.selection, source_id=ident, target_id=body.target_id, remove_source=body.remove_source,
                                                           local_only=body.local_only))

    @app.get("/api/sanaei/jobs/{job_id}")
    def sanaei_job(job_id: str, page: int = 1, page_size: int = 100, state: str = "", current=Depends(actor)):
        return _guard(lambda: app.state.sanaei_ops.view(current, job_id, page, page_size, state))

    @app.post("/api/sanaei/jobs/{job_id}/run")
    def sanaei_job_run(job_id: str, current=Depends(actor)):
        def start():
            app.state.sanaei_ops.view(current, job_id, page_size=1)
            app.state.sanaei_ops.require_live(current, job_id)
            return app.state.jobs.start(current, "sanaei_bulk", "sanaei_job", job_id, lambda: app.state.sanaei_ops.execute(current, job_id))
        return _guard(start)

    @app.post("/api/sanaei/jobs/{job_id}/retry")
    def sanaei_job_retry(job_id: str, current=Depends(actor)):
        def start():
            app.state.sanaei_ops.view(current, job_id, page_size=1)
            app.state.sanaei_ops.require_live(current, job_id)
            return app.state.jobs.start(current, "sanaei_bulk", "sanaei_job", job_id, lambda: app.state.sanaei_ops.execute(current, job_id, retry=True))
        return _guard(start)

    @app.get("/api/sanaei/live-operations")
    def sanaei_live_operations(current=Depends(actor)):
        return _guard(lambda: (app.state.ras._owner(current), app.state.sanaei_ops.live_view())[1])

    @app.put("/api/sanaei/live-operations")
    def sanaei_live_operations_set(body: LiveOperationsBody, current=Depends(actor)):
        return _guard(lambda: app.state.sanaei_ops.set_live(current, body.enabled, body.note))

    @app.post("/api/sanaei/jobs/{job_id}/cancel")
    def sanaei_job_cancel(job_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.sanaei_ops.cancel(current, job_id))

    @app.get("/api/sanaei/backups")
    def sanaei_backups(endpoint_id: str = "", cls: str = "", limit: int = 500, current=Depends(actor)):
        return {"items": _guard(lambda: app.state.sanaei_ops.list_backups(current, endpoint_id or None, cls, limit)), "summary": _guard(lambda: app.state.sanaei_ops.backup_summary(current))}

    @app.post("/api/sanaei/backups/delete/preview")
    def sanaei_backups_delete_preview(body: BackupDeleteBody, current=Depends(actor)):
        return _guard(lambda: app.state.sanaei_ops.delete_preview(current, _backup_selector(body)))

    @app.post("/api/sanaei/backups/delete")
    def sanaei_backups_delete(body: BackupDeleteBody, current=Depends(actor)):
        def go():
            plan = app.state.sanaei_ops.delete_preview(current, _backup_selector(body))
            if plan["valid"]:
                app.state.fresh.require(current)                      # deleting a recovery backup is behind "type your password again"
            return app.state.sanaei_ops.delete_backups(current, _backup_selector(body), body.expected, body.confirm)
        return _guard(go)

    @app.post("/api/ras/endpoint/{ident}/backups")
    def sanaei_backup_now(ident: str, current=Depends(actor)):
        return _guard(lambda: app.state.sanaei_ops.snapshot(current, ident, "manual"))

    @app.post("/api/sanaei/backups/{backup_id}/verify")
    def sanaei_backup_verify(backup_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.sanaei_ops.verify(current, backup_id))

    @app.post("/api/sanaei/backups/{backup_id}/restore/preview")
    def sanaei_backup_restore_preview(backup_id: str, body: BackupRestoreBody, current=Depends(actor)):
        """Disaster recovery: place the users a backup holds on another registered panel. The panel the backup came from is never contacted."""
        return _guard(lambda: app.state.sanaei_ops.preview(current, "restore", body.selection, target_id=body.target_id, backup_id=backup_id, remove_source=False))

    @app.post("/api/ras/endpoint/{ident}/detach/preview")
    def panel_detach_preview(ident: str, current=Depends(actor)):
        """What removing ONE panel record from AccountingPlus does (its server record stays; the panel is never contacted)."""
        return _guard(lambda: app.state.detach.preview_panel(current, ident))

    @app.post("/api/ras/endpoint/{ident}/detach")
    def panel_detach(ident: str, body: DetachBody, current=Depends(actor)):
        def start():
            plan = app.state.detach.preview_panel(current, ident)
            if not plan.get("already_removed") and body.confirm_name != plan["panel"]["name"]:
                raise ValueError("confirmation_mismatch")
            return app.state.jobs.start(current, "panel_detach", "panel", ident, lambda: app.state.detach.run_panel(current, ident, body.confirm_name))
        return _guard(start)

    @app.get("/api/tunnels/server-archives/{ref}")
    def server_archive_download(ref: str, current=Depends(actor)):
        """The encrypted-at-rest archive a detach took (only a reference that a detach audit event names), as JSON. Owner only; never a public URL."""
        data = _guard(lambda: app.state.detach.archive_file(current, ref))
        return Response(content=data, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="server-archive-{ref[:12]}.json"', "Cache-Control": "no-store"})

    @app.get("/api/tunnels/server-backups/{ref}")
    def server_backup_download(ref: str, current=Depends(actor)):
        """The encrypted-at-rest backup a decommission took (only a reference that a backup audit event names), as the tar.gz it holds."""
        data = _guard(lambda: app.state.decommission.backup_file(current, ref))
        return Response(content=data, media_type="application/gzip", headers={"Content-Disposition": f'attachment; filename="server-backup-{ref[:12]}.tar.gz"'})

    @app.get("/api/tunnels/engines")
    def tunnel_engines(current=Depends(actor)):
        _guard(lambda: app.state.server_access.authorize(current, "servers.read", [], legacy_read=True))
        return {"items": app.state.tunnels.engines()}

    @app.get("/api/tunnels/pool")
    def tunnel_pool(source_id: str, exit_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.setup.pool_view(current, source_id, exit_id))

    @app.post("/api/tunnels/pool/preflight")
    def tunnel_pool_preflight(body: PoolBody, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.pool_preflight(current, body.source_id, body.exit_id, [item.model_dump() for item in body.engines]))

    @app.post("/api/tunnels/pool")
    def tunnel_pool_install(body: PoolBody, current=Depends(actor)):
        engines = [item.model_dump() for item in body.engines]

        def start():
            app.state.tunnels.pool_plan(current, body.source_id, body.exit_id, engines)            # every refusal is immediate, not a failed job
            return app.state.jobs.start(current, "tunnel_pool", "server", body.source_id,
                                        lambda: app.state.tunnels.pool_install(current, body.source_id, body.exit_id, engines))
        return _guard(start)

    @app.post("/api/tunnels/{tunnel_id}/enabled")
    def tunnel_enabled(tunnel_id: str, body: TunnelEnabledBody, current=Depends(actor)):
        """Owner only: disable (traffic moves to the next enabled tunnel first; refused with a warning when none can take over, unless forced) or enable (checked, then back in the Distance order)."""
        return _guard(lambda: app.state.setup.set_tunnel_enabled(current, tunnel_id, body.enabled, body.force))

    @app.post("/api/tunnels/{tunnel_id}/move")
    def tunnel_move(tunnel_id: str, body: TunnelMoveBody, current=Depends(actor)):
        """Owner only: one step up or down in the Distance order of the tunnel's server pair (the pair is renumbered 1..n)."""
        return _guard(lambda: app.state.setup.move_tunnel(current, tunnel_id, body.direction))

    @app.post("/api/tunnels/{tunnel_id}/preference")
    def tunnel_preference(tunnel_id: str, body: PreferenceBody, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.set_preference(current, tunnel_id, body.distance, body.ping_check, body.check_interval, body.fail_threshold, body.recover_threshold))

    @app.post("/api/tunnels/servers/probe")
    def probe_tunnel_server(body: ProbeBody, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.probe(current, **body.model_dump()))

    @app.post("/api/tunnels/servers/{server_id}/test")
    def test_tunnel_server(server_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.test_server(current, server_id))

    @app.post("/api/tunnels/servers/{server_id}/sanaei/preview")
    def sanaei_server_preview(server_id: str, body: SanaeiServerInstallBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.install_preview_for_server(current, server_id, body.model_dump(exclude_none=True)))

    @app.post("/api/tunnels/servers/{server_id}/sanaei/install")
    def sanaei_server_install(server_id: str, body: SanaeiServerInstallBody, current=Depends(actor)):
        params = body.model_dump(exclude_none=True)

        def start():
            app.state.ras.install_gate(current, server_id, params)
            return app.state.jobs.start(current, "sanaei_install", "server", server_id,
                                        lambda: app.state.ras.install_on_server(current, server_id, params))
        return _guard(start)

    @app.get("/api/tunnels/servers/{server_id}/domain")
    def server_domain(server_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.setup.domain_view(current, server_id))

    @app.post("/api/tunnels/servers/{server_id}/domain/check")
    def server_domain_check(server_id: str, body: DomainBody, current=Depends(actor)):
        return _guard(lambda: app.state.setup.domain_check(current, server_id, body.domain))

    @app.post("/api/tunnels/servers/{server_id}/domain/setup")
    def server_domain_setup(server_id: str, body: DomainBody, current=Depends(actor)):
        def start():
            app.state.setup._gate(current, server_id, write=True)
            app.state.setup.certs_fqdn(body.domain)
            return app.state.jobs.start(current, "server_domain", "server", server_id,
                                        lambda: app.state.setup.domain_setup(current, server_id, body.domain, body.email))
        return _guard(start)

    @app.post("/api/tunnels/servers/{server_id}/domain/refresh")
    def server_domain_refresh(server_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.setup.domain_refresh(current, server_id))

    @app.get("/api/tunnels/servers/{server_id}/setup")
    def server_setup_view(server_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.setup.setup_view(current, server_id))

    @app.post("/api/tunnels/servers/{server_id}/setup/preview")
    def server_setup_preview(server_id: str, body: SetupBody, current=Depends(actor)):
        return _guard(lambda: app.state.setup.setup_plan(current, server_id, body.model_dump(exclude_none=True)))

    @app.post("/api/tunnels/servers/{server_id}/setup")
    def server_setup_run(server_id: str, body: SetupBody, current=Depends(actor)):
        params = body.model_dump(exclude_none=True)

        def start():
            app.state.setup._gate(current, server_id, write=True)
            app.state.setup.ensure_runnable(server_id, params)                 # a refusal is immediate, with the first thing in the way, not a failed job
            return app.state.jobs.start(current, "server_setup", "server", server_id, lambda: app.state.setup.setup(current, server_id, params))
        return _guard(start)

    @app.post("/api/tunnels/servers/{server_id}/one-click/preview")
    def server_one_click_preview(server_id: str, body: OneClickBody, current=Depends(actor)):
        return _guard(lambda: app.state.setup.one_click_plan(current, server_id, body.model_dump(exclude_none=True)))

    @app.post("/api/tunnels/servers/{server_id}/one-click")
    def server_one_click_run(server_id: str, body: OneClickBody, current=Depends(actor)):
        params = body.model_dump(exclude_none=True)

        def start():
            app.state.setup.ensure_one_click(current, server_id, params)       # a refusal is immediate, with the first thing in the way
            return app.state.jobs.start(current, "one_click", "server", server_id, lambda: app.state.setup.one_click(current, server_id, params))
        return _guard(start)

    @app.get("/api/groups/{group_id}/egress")
    def group_egress(group_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.setup.egress_view(current, group_id))

    @app.post("/api/groups/{group_id}/egress")
    def group_egress_set(group_id: str, body: EgressBody, current=Depends(actor)):
        return _guard(lambda: app.state.setup.set_group_egress(current, group_id, body.tunnel_ids, body.pool.model_dump() if body.pool else None))

    @app.post("/api/customers/{customer_id}/provision")
    def provision_customer(customer_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.setup.provision_customer(current, customer_id))

    @app.post("/api/groups/{group_id}/provision")
    def provision_group(group_id: str, current=Depends(actor)):
        def start():
            app.state.ras._owner(current)
            return app.state.jobs.start(current, "group_provision", "group", group_id, lambda: app.state.setup.provision_group(current, group_id))
        return _guard(start)

    @app.post("/api/tunnels/{tunnel_id}/jobs/{action}")
    def tunnel_job(tunnel_id: str, action: str, body: TunnelJobBody, current=Depends(actor)):
        service = app.state.tunnels
        confirm, new_exit = body.confirm_name or "", body.new_exit_id or ""
        work = {
            "apply": lambda: service.apply(current, tunnel_id, confirm), "health": lambda: service.health(current, tunnel_id),
            "start": lambda: service.start(current, tunnel_id), "stop": lambda: service.stop(current, tunnel_id),
            "restart": lambda: service.restart(current, tunnel_id), "diagnose": lambda: service.diagnose(current, tunnel_id), "remove": lambda: service.remove(current, tunnel_id, confirm),
            "replace-exit": lambda: service.replace_exit(current, tunnel_id, new_exit, confirm),
        }.get(action)
        if work is None:
            raise HTTPException(status_code=404, detail="action_unknown")

        def start():
            service.preflight(current, tunnel_id, action, confirm, new_exit)
            return app.state.jobs.start(current, "tunnel_" + action.replace("-", "_"), "tunnel", tunnel_id, work)
        return _guard(start)

    @app.post("/api/tunnels/{tunnel_id}/rename")
    def rename_tunnel(tunnel_id: str, body: TunnelRename, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.update_tunnel(current, tunnel_id, name=body.name))

    @app.post("/api/ras/endpoint/{ident}/reveal-credentials")
    def reveal_panel_credentials(ident: str, current=Depends(actor)):
        def reveal():
            if current is not None and owner_like(current):
                app.state.fresh.require(current)                      # the panel's own password is shown only right after "type your password again"
            return app.state.ras.reveal_credentials(current, ident)
        return _guard(reveal)

    @app.get("/api/ras/endpoint/{ident}/gateway")
    def panel_gateway_status(ident: str, current=Depends(actor)):
        return _guard(lambda: app.state.gateway.status(current, ident))

    @app.get("/api/sanaei/auto-group")
    def sanaei_auto_group(current=Depends(actor)):
        return _guard(lambda: app.state.setup.auto_group_view())

    @app.put("/api/sanaei/auto-group")
    def sanaei_auto_group_set(body: LiveOperationsBody, current=Depends(actor)):
        return _guard(lambda: app.state.setup.set_auto_group(current, body.enabled))

    @app.post("/api/ras/endpoint/{ident}/follow-tunnels")
    def sanaei_follow_tunnels(ident: str, current=Depends(actor)):
        return _guard(lambda: app.state.setup.follow_server_tunnels(current, ident))

    @app.post("/api/ras/endpoint/{ident}/gateway")
    def panel_gateway_open(ident: str, current=Depends(actor)):
        def go():
            if current is not None and owner_like(current):
                app.state.fresh.require(current)
            return app.state.gateway.open(current, ident)
        return _guard(go)

    @app.post("/api/ras/endpoint/{ident}/gateway/close")
    def panel_gateway_close(ident: str, current=Depends(actor)):
        return _guard(lambda: app.state.gateway.close(current, ident))

    @app.api_route("/gw/{token}/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"], include_in_schema=False)
    async def panel_gateway(token: str, path: str, request: Request):
        """The browser's side of Open Panel. Authenticated by the session token in the path (see ng.ras.gateway); the host that serves it is a dedicated one, never the AccountingPlus address."""
        body = await request.body()
        try:
            status, headers, data = await run_in_threadpool(app.state.gateway.handle, token, request.method, path, request.url.query,
                                                            {k.lower(): v for k, v in request.headers.items()}, body)
        except ValueError as exc:
            word = str(exc)
            code = 404 if word in {"session_invalid", "session_expired", "panel_missing", "path_outside_panel"} else 413 if word == "request_too_large" else 405 if word == "method_forbidden" else 415 if word == "body_type_unsupported" else 503
            return JSONResponse(content={"detail": word}, status_code=code, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})
        response = Response(content=data, status_code=status)
        for key, value in headers:
            response.headers.append(key, value)
        return response

    @app.post("/api/ras/endpoint/{ident}/default-route")
    def set_default_route(ident: str, body: RouteBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.set_default_route(current, ident, body.mode, body.tunnel_id))

    @app.get("/api/ras/endpoint/{ident}/assignments")
    def list_assignments(ident: str, current=Depends(actor)):
        return {"items": _guard(lambda: app.state.ras.assignments(current, ident))}

    @app.get("/api/ras/endpoint/{ident}/inbounds")
    def list_inbounds(ident: str, current=Depends(actor)):
        return {"items": _guard(lambda: app.state.ras.inbounds(current, ident))}

    @app.post("/api/ras/endpoint/{ident}/inbounds")
    def add_inbound(ident: str, body: InboundBody, current=Depends(actor)):
        def add():
            made = app.state.ras.add_inbound(current, ident, body.protocol, body.port, body.name, body.network, body.tls)
            try:
                app.state.ras.inherit_routes(current, ident)         # a new inbound follows the panel's tunnel group from the start (never direct); the failover pass retries a failure
            except (ValueError, PanelError):
                pass
            return made
        return _guard(add)

    @app.post("/api/ras/endpoint/{ident}/inbounds/{inbound_ref}/tls")
    def tls_inbound(ident: str, inbound_ref: str, current=Depends(actor)):
        return _guard(lambda: app.state.ras.set_inbound_tls(current, ident, inbound_ref))

    @app.post("/api/ras/endpoint/{ident}/inbounds/{inbound_ref}/enable")
    def enable_inbound(ident: str, inbound_ref: str, body: InboundEnableBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.set_inbound_enabled(current, ident, inbound_ref, body.enabled))

    @app.post("/api/ras/endpoint/{ident}/inbounds/{inbound_ref}/delete")
    def delete_inbound(ident: str, inbound_ref: str, body: InboundDeleteBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.delete_inbound(current, ident, inbound_ref, body.confirm_remark))

    @app.post("/api/ras/endpoint/{ident}/inbounds/{inbound_ref}/route")
    def set_inbound_route(ident: str, inbound_ref: str, body: RouteBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.set_inbound_route(current, ident, inbound_ref, body.mode, body.tunnel_id))

    @app.post("/api/ras/endpoint/{ident}/inbounds/{inbound_ref}/route/clear")
    def clear_inbound_route(ident: str, inbound_ref: str, current=Depends(actor)):
        return _guard(lambda: app.state.ras.clear_inbound_route(current, ident, inbound_ref))

    @app.post("/api/ras/endpoint/{ident}/assignments/{assignment_id}/limit")
    def set_assignment_limit(ident: str, assignment_id: str, body: LimitBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.set_assignment_limit(current, ident, assignment_id, body.traffic_limit_bytes))

    @app.get("/api/tunnels/servers")
    def tunnel_servers(current=Depends(actor)):
        return {"items": _guard(lambda: app.state.tunnels.list_servers(current))}

    @app.post("/api/tunnels/servers")
    def register_tunnel_server(body: TunnelServerBody, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.register_server(
            current, body.name, body.ssh_target, body.role, body.note, host=body.host, ssh_port=body.ssh_port, ssh_user=body.ssh_user,
            auth_kind=body.auth_kind, secret=body.secret, host_fp=body.host_fp, location=body.location, authorize_routine=body.authorize_routine))

    @app.post("/api/tunnels/servers/{server_id}")
    def update_tunnel_server(server_id: str, body: TunnelServerUpdate, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.update_server(current, server_id, **body.model_dump(exclude_none=True)))

    @app.post("/api/tunnels/servers/{server_id}/remove")
    def remove_tunnel_server(server_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.remove_server(current, server_id))

    @app.get("/api/tunnels/servers/{server_id}/capabilities")
    def tunnel_server_capabilities(server_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.get_capabilities(current, server_id))

    @app.put("/api/tunnels/servers/{server_id}/capabilities")
    def tunnel_server_set_capabilities(server_id: str, body: CapabilitiesBody, current=Depends(actor)):
        """Owner only: the routine capabilities in force on ONE server (never more than the routine set, never root)."""
        return _guard(lambda: app.state.tunnels.set_capabilities(current, server_id, body.granted))

    @app.post("/api/tunnels/servers/{server_id}/approve-writes")
    def approve_tunnel_writes(server_id: str, body: WgApproval, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.approve_writes(current, server_id, body.scope, body.confirm_name))

    @app.post("/api/tunnels/servers/{server_id}/revoke-writes")
    def revoke_tunnel_writes(server_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.revoke_writes(current, server_id))

    @app.get("/api/tunnels")
    def tunnels(current=Depends(actor)):
        return {"items": _guard(lambda: app.state.tunnels.list_tunnels(current))}

    @app.post("/api/tunnels")
    def create_tunnel(body: TunnelCreate, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.create_tunnel(current, body.name, body.source_id, body.exit_id))

    @app.get("/api/tunnels/{tunnel_id}")
    def tunnel(tunnel_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.get_tunnel(current, tunnel_id))

    @app.get("/api/tunnels/{tunnel_id}/preview")
    def preview_tunnel(tunnel_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.preview(current, tunnel_id))

    @app.post("/api/tunnels/{tunnel_id}/apply")
    def apply_tunnel(tunnel_id: str, body: TunnelConfirm, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.apply(current, tunnel_id, body.confirm_name))

    @app.post("/api/tunnels/{tunnel_id}/health")
    def tunnel_health(tunnel_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.health(current, tunnel_id))

    @app.post("/api/tunnels/{tunnel_id}/status")
    def tunnel_status(tunnel_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.status(current, tunnel_id))

    @app.post("/api/tunnels/{tunnel_id}/stop")
    def stop_tunnel(tunnel_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.stop(current, tunnel_id))

    @app.post("/api/tunnels/{tunnel_id}/start")
    def start_tunnel(tunnel_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.start(current, tunnel_id))

    @app.post("/api/tunnels/{tunnel_id}/restart")
    def restart_tunnel(tunnel_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.restart(current, tunnel_id))

    @app.post("/api/tunnels/{tunnel_id}/remove")
    def remove_tunnel(tunnel_id: str, body: TunnelConfirm, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.remove(current, tunnel_id, body.confirm_name))

    @app.post("/api/tunnels/{tunnel_id}/replace-exit")
    def replace_tunnel_exit(tunnel_id: str, body: TunnelReplace, current=Depends(actor)):
        return _guard(lambda: app.state.tunnels.replace_exit(current, tunnel_id, body.new_exit_id, body.confirm_name))

    @app.get("/api/ras/endpoint/{ident}/routes")
    def ras_routes(ident: str, current=Depends(actor)):
        return {"items": _guard(lambda: app.state.ras.routes(current, ident))}

    @app.post("/api/ras/endpoint/{ident}/assignments/{assignment_id}/route")
    def set_ras_route(ident: str, assignment_id: str, body: RouteBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.set_route(current, ident, assignment_id, body.mode, body.tunnel_id))

    @app.post("/api/ras/endpoint/{ident}/assignments/{assignment_id}/route/preview")
    def preview_ras_route(ident: str, assignment_id: str, body: RouteBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.route_preview(current, ident, assignment_id, body.mode, body.tunnel_id))

    @app.post("/api/ras/endpoint/{ident}/assignments/{assignment_id}/route/clear")
    def clear_ras_route(ident: str, assignment_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.ras.clear_route(current, ident, assignment_id))

    @app.post("/api/sanaei/install/preview")
    def sanaei_install_preview(body: SanaeiInstallBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.install_preview(current, body.model_dump(exclude_none=True)))

    @app.post("/api/sanaei/recover")
    def sanaei_recover(body: SanaeiRecoverBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.sanaei_recover(current, body.model_dump()))

    @app.post("/api/sanaei/port/preview")
    def sanaei_port_preview(body: SanaeiPortBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.sanaei_port_preview(current, body.model_dump()))

    @app.post("/api/sanaei/port")
    def sanaei_port(body: SanaeiPortBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.sanaei_change_port(current, body.model_dump()))

    @app.post("/api/sanaei/install")
    def sanaei_install_run(body: SanaeiInstallBody, current=Depends(actor)):
        return _guard(lambda: app.state.ras.install_sanaei(current, body.model_dump(exclude_none=True)))

    @app.get("/api/sanaei/local-copy")
    def sanaei_local_copy(current=Depends(actor)):
        return _guard(lambda: app.state.ras.local_copy_status(current))

    @app.post("/api/sanaei/local-copy/fetch")
    def sanaei_local_copy_fetch(current=Depends(actor)):
        def start():
            app.state.ras.local_copy_gate(current)
            return app.state.jobs.start(current, "sanaei_local_copy", "system", "sanaei", lambda: app.state.ras.local_copy_fetch(current))
        return _guard(start)

    @app.get("/api/migrations")
    def list_migrations(current=Depends(actor)):
        if current.role != "owner":
            raise HTTPException(status_code=403, detail="permission")
        from ng.migrate import migration_status
        return {"items": migration_status(app.state.engine)}

    from ng.wireguard.routes import register as register_wireguard
    register_wireguard(app, actor, _guard)

    @app.get("/api/wireguard/servers")
    def list_wg_servers(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.wireguard.list_servers(current)})

    @app.post("/api/wireguard/servers")
    def add_wg_server(body: WgServerBody, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.add_server(
            current, body.name, body.ssh_target, body.endpoint, body.interface_name, body.listen_port))

    @app.get("/api/wireguard/groups")
    def list_wg_groups(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.wireguard.list_groups(current)})

    @app.post("/api/wireguard/groups")
    def add_wg_group(body: WgGroupBody, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.add_group(
            current, body.name, body.subnet, body.listen_port, body.server_ids, body.endpoint_domain, body.dns, body.allowed_ips))

    @app.get("/api/wireguard/peers")
    def list_wg_peers(current=Depends(actor)):
        return _guard(lambda: {"items": app.state.wireguard.list_peers(current)})

    @app.post("/api/wireguard/peers")
    def add_wg_peer(body: WgPeerBody, current=Depends(actor)):
        def add():
            if body.scoped_router_id is not None and not owner_like(current):
                raise Denied("owner_only")
            return app.state.wireguard.add_peer(
                current, body.group_id, body.name, body.customer_id, body.expires_at, scoped_router_id=body.scoped_router_id)
        return _guard(add)

    @app.post("/api/wireguard/peers/{peer_id}")
    def update_wg_peer(peer_id: str, body: WgPeerUpdate, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.set_peer(
            current, peer_id, body.enabled, body.expires_at, body.clear_expiry))

    @app.post("/api/wireguard/peers/{peer_id}/remove")
    def remove_wg_peer(peer_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.remove_peer(current, peer_id))

    @app.post("/api/wireguard/servers/{server_id}/observe")
    def wg_observe(server_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.observe(current, server_id))

    @app.post("/api/wireguard/groups/{group_id}/sync")
    def sync_wg_group(group_id: str, dry_run: bool = False, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.sync_group(current, group_id, dry_run))

    @app.post("/api/wireguard/groups/{group_id}/preview")
    def preview_wg_group(group_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.preview_group(current, group_id))

    @app.post("/api/wireguard/groups/{group_id}/rollback")
    def rollback_wg_server(group_id: str, body: WgRollback, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.rollback_server(
            current, group_id, body.server_id, dry_run=body.dry_run, remove_interface=body.remove_interface))

    @app.post("/api/wireguard/groups/{group_id}/replace-server")
    def replace_wg_server(group_id: str, body: WgReplace, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.replace_server(current, group_id, body.old_server_id, body.new_server_id))

    @app.post("/api/wireguard/servers/{server_id}")
    def update_wg_server(server_id: str, body: WgServerUpdate, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.update_server(current, server_id, **body.model_dump(exclude_none=True)))

    @app.post("/api/wireguard/servers/{server_id}/approve-writes")
    def approve_wg_writes(server_id: str, body: WgApproval, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.approve_writes(current, server_id, body.scope, body.confirm_name))

    @app.post("/api/wireguard/servers/{server_id}/revoke-writes")
    def revoke_wg_writes(server_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.revoke_writes(current, server_id))

    @app.post("/api/wireguard/servers/{server_id}/one-click")
    def wg_one_click(server_id: str, body: WgOneClick, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.one_click_prepare(current, server_id, body.group_name, body.base))

    @app.get("/api/wireguard/suggest-subnet")
    def wg_suggest_subnet(base: str = "10.200.0.0/16", prefix: int = 18, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.suggest_subnet(current, base, prefix))

    @app.post("/api/wireguard/servers/{server_id}/readback")
    def wg_readback(server_id: str, body: WgReadback, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.readback(current, server_id, body.model_dump()))

    @app.post("/api/wireguard/servers/{server_id}/commands")
    def wg_commands(server_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.wireguard.commands(current, server_id))

    @app.get("/api/wireguard/peers/{peer_id}/config")
    def wg_config(peer_id: str, response: Response, current=Depends(actor)):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return _guard(lambda: app.state.wireguard.config(current, peer_id))

    @app.get("/api/presence/online")
    def presence_online(customer_id: str = "", current=Depends(actor)):
        """WireGuard and proxy customers the latest read-only observation says are connected (Online Users lists them beside the RADIUS sessions)."""
        from ng.domain.presence import online_list
        def load():
            app.state.directory._require(current, "sessions.read")
            with app.state.sessions() as db:
                items = online_list(db, app.state.directory._access(db, current), current.id)
                return {"items": [row for row in items if row["customer_id"] == customer_id] if customer_id else items}
        return _guard(load)

    @app.get("/api/presence/history")
    def presence_history(customer_id: str = "", limit: int = Query(default=100, ge=1, le=500), current=Depends(actor)):
        """WireGuard and Proxy connections (the Classic VPN log is /api/sessions), inside the administrator's scope."""
        from ng.ops.lifecycle import history
        def load():
            app.state.directory._require(current, "sessions.read")
            with app.state.sessions() as db:
                return {"items": history(db, app.state.directory._access(db, current), current.id, customer_id or None, limit)}
        return _guard(load)

    @app.get("/api/sessions")
    def sessions(customer_id: str | None = None, open_only: bool = False, include_pending: bool = False,
                 page: int | None = Query(default=None, ge=1, le=1_000_000),
                 page_size: int = Query(default=50, ge=1, le=200),
                 phase: Literal["all", "established", "pending"] = "all",
                 isp: str = "", ras: str = "", protocol: str = "",
                 q: str = Query(default="", max_length=64), current=Depends(actor)):
        if customer_id is None:
            result = _guard(lambda: app.state.directory.list_sessions(
                current, open_only, include_pending, page=page, page_size=page_size,
                phase=phase, isp=isp, ras=ras, protocol=protocol, query=q))
            return {"items": result} if page is None else result
        def load():
            customer = app.state.directory.visible_customer(current, customer_id)
            with app.state.sessions() as db:
                rows = db.scalars(select(RadiusSession).where(RadiusSession.customer_id == customer.id)).all()
                return {"items": [_session_view(row) for row in rows]}
        return _guard(load)

    @app.get("/api/sessions/{session_id}/lease")
    def lease_diagnostic(session_id: str, current=Depends(actor)):
        return _guard(lambda: app.state.leases.diagnose(current, session_id))

    @app.post("/api/sessions/{session_id}/lease/clear")
    def lease_clear(session_id: str, body: LeaseClearBody, current=Depends(actor)):
        return _guard(lambda: app.state.leases.clear(current, session_id, body.model_dump()))

    @app.post("/api/sessions/{session_id}/disconnect")
    def disconnect_session(session_id: str, current=Depends(actor)):
        # One method per attempt, chosen from what is configured (API Kick, or RADIUS Disconnect); see ManagementService.disconnect
        return _guard(lambda: app.state.management.disconnect(current, session_id))

    @app.post("/internal/radius/authorize", dependencies=[Depends(radius)])
    def authorize(body: AuthorizeBody):
        # The group's RAS gate answers BEFORE AAA: a denied RAS never enters the policy (tests/test_business_management.py pins this).
        from ng.business.services import backend_allowed
        with app.state.sessions() as db:
            customer = db.scalar(select(Customer).where(Customer.username == body.username))
            nas = db.scalar(select(Nas).where(Nas.radius_source_address == body.nas_ip))
            if customer is not None and nas is not None:
                group = db.get(Group, customer.group_id)
                if not backend_allowed(group, "nas", nas.id):
                    app.state.directory._audit(db, None, "radius.reject", "customer", customer.id,
                                               {"reason": "ras_denied", "username": body.username, "auth_type": body.auth_type, "session": None, "nas": nas.name})
                    db.commit()
                    return {"decision": "reject", "reply": "access_denied", "reason": "ras_denied"}
        mschap = body.mschap
        decision = app.state.policy.authorize(AuthRequest(
            username=body.username, auth_type=body.auth_type, nas_ip=body.nas_ip, password=body.password,
            acct_session_id=body.acct_session_id, calling_station_id=body.calling_station_id,
            authenticator_hex=body.authenticator_hex, protocol=body.protocol,
            service_class=body.service_class,
            mschap_auth_challenge=bytes.fromhex(mschap.auth_challenge_hex) if mschap and mschap.auth_challenge_hex else None,
            mschap_peer_challenge=bytes.fromhex(mschap.peer_challenge_hex) if mschap and mschap.peer_challenge_hex else None,
            mschap_nt_response=bytes.fromhex(mschap.nt_response_hex) if mschap and mschap.nt_response_hex else None,
            mschap_derived_challenge=bytes.fromhex(mschap.derived_challenge_hex) if mschap and mschap.derived_challenge_hex else None,
            include_nt_key=body.include_nt_key,
        ))
        return decision

    @app.post("/internal/radius/accounting", dependencies=[Depends(radius)])
    def accounting(body: AccountingBody):
        packet = AcctPacket(
            status=body.status, nas_id="", username=body.username, acct_session_id=body.acct_session_id,
            event_at=body.event_timestamp, event_timestamp_source=body.event_timestamp_source,
            input_gigawords_present=body.input_gigawords_present, output_gigawords_present=body.output_gigawords_present,
            input_octets=body.input_octets, input_gigawords=body.input_gigawords,
            output_octets=body.output_octets, output_gigawords=body.output_gigawords,
            authenticator_hex=body.authenticator_hex, packet_id=body.packet_id, class_id=body.class_id,
            framed_ip=body.framed_ip, calling_station_id=body.calling_station_id,
            counters_present=body.counters_present, called_station_id=body.called_station_id,
            nas_port_id=body.nas_port_id, connect_info=body.connect_info,
            nas_port_type=body.nas_port_type, service_type=body.service_type,
        )
        return app.state.policy.accounting(packet, body.nas_ip)

    if radius_rest_accounting:
        @app.post(RADIUS_REST_ACCOUNTING_PATH, dependencies=[Depends(radius)], status_code=204, include_in_schema=False)
        def rest_accounting(attributes: dict):
            try:
                body = AccountingBody.model_validate(build_rest_accounting_body(attributes))
            except ValueError:
                raise HTTPException(status_code=422, detail="invalid_radius_accounting") from None
            result = accounting(body)
            if result.get("ok") is not True:
                raise HTTPException(status_code=409, detail="radius_accounting_rejected")
            return Response(status_code=204)

    @app.post("/internal/radius/session-class", dependencies=[Depends(radius)])
    def session_class(body: SessionClassBody):
        return app.state.policy.current_class(body.username, body.nas_ip)

    @app.post("/internal/radius/reconcile", dependencies=[Depends(radius)])
    def observe(body: ObserveBody):
        observed = [ObservedSession(item.get("acct_session_id", ""), item.get("username", "")) for item in body.sessions]
        return app.state.policy.observe(body.nas_ip, observed, body.inventory_ok)

    @app.post("/internal/radius/annotate-protocol", dependencies=[Depends(radius)])
    def annotate_protocol_route(body: AnnotateBody):
        # metadata only: names the protocol of sessions that already exist; it never opens, closes, bills or releases one (unlike /reconcile)
        return app.state.policy.annotate_protocol(body.nas_ip, body.sessions[:500])

    @app.post("/internal/radius/disconnect-result", dependencies=[Depends(radius)])
    def disconnect_result(body: DisconnectResultBody):
        return app.state.policy.disconnect_result(body.session_id, body.result)

    from ng.ras.sanaei_api import register as register_sanaei
    register_sanaei(app, actor, _guard)
    return app


def _month_range(text: str | None):
    """YYYY-MM or YYYY as [start, end) in Asia/Tehran, as UTC datetimes; (None, None) for nothing. A bad value is a clear error, never a silent no-filter."""
    if not text:
        return None, None
    from zoneinfo import ZoneInfo
    tz = ZoneInfo("Asia/Tehran")
    try:
        parts = [int(p) for p in text.split("-")]
        if len(parts) == 1:
            start, end = datetime(parts[0], 1, 1, tzinfo=tz), datetime(parts[0] + 1, 1, 1, tzinfo=tz)
        elif len(parts) == 2 and 1 <= parts[1] <= 12:
            nxt = (parts[0] + (parts[1] == 12), parts[1] % 12 + 1)
            start, end = datetime(parts[0], parts[1], 1, tzinfo=tz), datetime(nxt[0], nxt[1], 1, tzinfo=tz)
        else:
            raise ValueError
    except (ValueError, OverflowError):
        raise ValueError("month_invalid") from None
    utc = timezone.utc
    return start.astimezone(utc), end.astimezone(utc) - timedelta(microseconds=1)


def _backup_selector(body) -> dict:
    return {"ids": body.ids} if body.ids is not None else {"cls": body.cls, "endpoint_id": body.endpoint_id}


def _guard(call):
    try:
        return call()
    except Denied as exc:
        raise HTTPException(status_code=403, detail=exc.reason) from exc
    except Conflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc), headers={"X-Creation-Batch-ID": exc.batch_id} if getattr(exc, "batch_id", None) else None) from exc
    except IntegrityError as exc:
        raise HTTPException(status_code=409, detail="conflict_retry") from exc     # a racing duplicate: retry returns the first result
    except OperationalError as exc:
        if not is_contention(exc):
            raise
        raise HTTPException(status_code=409, detail="conflict_retry") from exc     # a deadlock victim rolled back whole: retry


def _id(row) -> dict:
    return {"id": row.id}


def _public_nas(row) -> dict:
    return {"id": row.id, "name": row.name, "disconnect_port": row.disconnect_port,
            "routeros_major": row.routeros_major}


def _customer_public(row) -> dict:
    return {"id": row.id, "username": row.username, "status": row.status,
            "group_id": row.group_id, "renew_seconds": row.renew_seconds}


def _session_view(row) -> dict:
    return {"id": row.id, "state": row.state, "billed_in": row.billed_in, "billed_out": row.billed_out,
            "alarm": row.alarm, "close_reason": row.close_reason, "disconnect_status": row.disconnect_status,
            "holds_slot": row.state in {"reserved", "leased", "open", "uncertain", "closing"} and row.customer_id is not None}
