"""Advanced customer search (Owner directive 2026-11-19): combinable filters, a username range such as `ram{001-100}`, selectable columns, a stable server-side selection.

Everything here is answered by the database, never by filtering the page the browser already holds. A filter is `{"field", "op", "value", "value2"?, "descendants"?}`; the conditions
of one search are ANDed, and a list value (`in`) is the one explicit OR: any of the listed values. Every field, operator and column is looked up in a FIXED table below, so nothing
from a request ever becomes SQL text, and an unknown name is refused by name instead of being ignored (a silently dropped filter would select too many customers).

Scope is not a filter. The caller passes what the administrator may see (`Scope`), and it is ANDed in front of everything: an ISP, a group or an administrator id outside it simply
matches nothing, so no customer or name outside the hierarchy can be found, counted or hinted at.

Honest data only: a column or filter exists only where AccountingPlus really stores the value (or can derive it from stored rows in one query). Dates are Asia/Tehran calendar days, both ends
of a range inclusive. Upload and download follow the shared-usage convention: `in` is what the customer uploaded, `out` what was sent to the customer.
"""

import json
import re
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import and_, case, exists, false, func, null, or_, select, true

from ng.business.services import FAMILIES, effective_protocols
from ng.domain.batch import DIGITS, RANGE, expand_usernames
from ng.domain.user_search import live_sources, service_predicates
from ng.models import (
    Admin, Customer, CustomerSearchPref, Group, ImportLink, RadiusSession, RasAssignment, Reseller, WgPeer, WgPlacement,
)
from ng.sessions.types import ESTABLISHED_STATES
from ng.domain.admission import hierarchy_session_ceiling, reseller_chain
from ng.domain.policy import expiry_fields
from ng.timeutil import aware, utcnow

TEHRAN = ZoneInfo("Asia/Tehran")
MAX_CONDITIONS = 40
MAX_LIST = 500                  # values in one `in` list (ids, usernames)
MAX_PATTERN_NAMES = 10_000      # names one range expression list may expand to
IN_CHUNK = 400                  # names per IN (...) so no database variable limit is ever near
PAGE_MAX = 200
SELECTION_MAX = 10_000          # customers one stored selection may hold; more than this is refused with the count, never cut silently
MISSING_SAMPLE = 30

ENGINES = ("sstp", "l2tp", "openvpn", "ikev2", "wireguard", "vless", "vmess", "trojan", "shadowsocks")
SERVICE_TOKENS = tuple(dict.fromkeys((*FAMILIES, *ENGINES)))
STATUSES = ("active", "disabled", "archived", "deleting", "expired")
ONLINE_STATES = ("online", "offline", "unknown")
PROVISIONING = ("ok", "pending", "failed")
POLICY_SOURCES = ("inherited", "custom_multi_login", "custom_quota", "custom_services")
QUOTA_TYPES = ("unlimited", "fixed")
PERIODS = ("today", "yesterday", "tomorrow", "last_7d", "last_30d", "next_7d", "next_30d", "this_month", "last_month", "next_month", "expired", "upcoming")

TEXT_OPS = ("eq", "ne", "contains", "begins", "ends", "in", "not_in", "pattern")
NUMBER_OPS = ("eq", "ne", "gt", "gte", "lt", "lte", "between", "empty", "not_empty")
DATE_OPS = ("eq", "before", "after", "between", "empty", "not_empty", "period")
ENUM_OPS = ("in", "not_in")
IDS_OPS = ("in", "not_in", "empty", "not_empty")

# name -> (kind, operators, enum values). `descendants` is accepted by the ISP fields only.
FIELDS = {
    "username": ("text", TEXT_OPS, None),
    "customer_id": ("ids", ("in", "not_in"), None),
    "source_id": ("ids", ("in", "not_in"), None),                    # the original IBSng user id of an imported customer
    "status": ("enum", ENUM_OPS, STATUSES),
    "locked": ("bool", ("is",), None),
    "isp": ("ids", ("in", "not_in"), None),
    "parent_isp": ("ids", ("in", "not_in"), None),
    "creator": ("ids", IDS_OPS, None),                                # the administrator who created the customer (recorded for administrators who see only their own)
    "group": ("ids", ("in", "not_in"), None),
    "service": ("enum", ("in", "all", "not_in"), SERVICE_TOKENS),
    "multi_service": ("bool", ("is",), None),
    "provisioning": ("enum", ENUM_OPS, PROVISIONING),
    "multi_login": ("number", NUMBER_OPS, None),
    "policy_source": ("enum", ENUM_OPS, POLICY_SOURCES),
    "quota_type": ("enum", ENUM_OPS, QUOTA_TYPES),
    "quota_exhausted": ("bool", ("is",), None),
    "traffic_allowance": ("number", NUMBER_OPS, None),
    "remaining_bytes": ("number", NUMBER_OPS, None),
    "used_bytes": ("number", NUMBER_OPS, None),
    "uploaded_bytes": ("number", NUMBER_OPS, None),
    "downloaded_bytes": ("number", NUMBER_OPS, None),
    "created_at": ("date", DATE_OPS, None),
    "expires_at": ("date", DATE_OPS, None),
    "relative_expiry": ("bool", ("is",), None),                       # the end is "N seconds after the first login", so there is no stored date yet
    "first_login": ("date", DATE_OPS, None),
    "last_login": ("date", DATE_OPS, None),
    "last_activity": ("date", DATE_OPS, None),
    "last_renewal": ("date", DATE_OPS, None),
    "online": ("enum", ENUM_OPS, ONLINE_STATES),
    "online_protocol": ("enum", ("in",), SERVICE_TOKENS),
    "nas": ("ids", ("in", "not_in"), None),                           # a RAS the customer has an established session on right now
    "panel": ("ids", ("in", "not_in"), None),                         # a proxy panel the customer has an account on
    "active_sessions": ("number", NUMBER_OPS, None),
    "never_connected": ("bool", ("is",), None),
}

# every column a result table may show, in the order the picker lists them. `default` columns are what a new administrator sees.
COLUMNS = ("row", "username", "customer_id", "source_id", "isp", "group", "status", "created_at", "expires_at", "first_login", "last_login", "last_activity", "last_renewal",
           "multi_login", "policy_source", "active_sessions", "online", "quota_type", "traffic_allowance", "used_bytes", "remaining_bytes", "uploaded_bytes", "downloaded_bytes",
           "classic", "wireguard", "proxy", "protocols", "provisioning", "creator", "locked", "password")
# A column only an administrator holding this permission may choose or receive (B34/B36). `password` is not a field of the customer table: the bulk service fills it per row from the stored
# credential (see BulkJobs.search), only where the administrator may see it, so this module never touches a secret. It cannot be filtered, sorted or exported (see FIELDS, SORTS, EXPORT_EXCLUDED).
COLUMN_PERMISSION = {"password": "customers.password.reveal"}
EXPORT_EXCLUDED = frozenset(COLUMN_PERMISSION)                                  # never in a CSV: an export has no password column, by construction
DEFAULT_COLUMNS = ("row", "username", "isp", "group", "status", "expires_at", "used_bytes", "online")         # compact on purpose: everything else is one click away in "Choose columns"
ALWAYS_KEYS = frozenset({"id", "row", "username", "status", "stored_status", "isp_id", "group_id", "relative_seconds", "isp_max_session_cap", "effective_expires_at", "expiry_source"})        # a row always names its customer, its real status and its owner ISP / group
SORTS = {"username", "created_at", "expires_at", "first_login", "last_login", "last_activity", "isp", "group", "status", "multi_login", "used_bytes", "remaining_bytes",
         "uploaded_bytes", "downloaded_bytes", "traffic_allowance", "active_sessions"}


class FilterError(ValueError):
    """A refused filter: `code` is the stable error code, `field` names the filter that caused it."""

    def __init__(self, code: str, field: str = ""):
        super().__init__(code)
        self.code, self.field = code, field


@dataclass
class Scope:
    """What the administrator may see. `reseller_ids` / `group_ids` None = everything; an empty set = nothing."""
    reseller_ids: set[str] | None = None
    group_ids: set[str] | None = None
    owner_admin_id: str | None = None             # an administrator restricted to the customers they created
    admin_ids: set[str] | None = None             # administrators this one may name in the `creator` filter (None = all)

    @property
    def empty(self) -> bool:
        return (self.reseller_ids is not None and not self.reseller_ids) or (self.group_ids is not None and not self.group_ids)


def permitted_columns(allows=None) -> list[str]:
    """The columns one administrator may choose or receive. `allows(permission)` answers for that administrator; without it only the columns that need no permission are returned (fail closed)."""
    return [c for c in COLUMNS if c not in COLUMN_PERMISSION or (allows is not None and allows(COLUMN_PERMISSION[c]))]


def meta(allows=None) -> dict:
    """The fixed vocabulary, for the form: fields with kind, operators and enum values, the columns THIS administrator may use, the defaults, the sorts and the limits."""
    return {
        "fields": {name: {"kind": kind, "ops": list(ops), **({"values": list(values)} if values else {})} for name, (kind, ops, values) in FIELDS.items()},
        "columns": permitted_columns(allows), "default_columns": list(DEFAULT_COLUMNS), "sorts": sorted(SORTS), "periods": list(PERIODS),
        "limits": {"conditions": MAX_CONDITIONS, "list": MAX_LIST, "pattern_names": MAX_PATTERN_NAMES, "page": PAGE_MAX, "selection": SELECTION_MAX},
    }


# ---------------------------------------------------------------------------------------------------------------- username ranges

_SPLIT = re.compile(r"[\s,;]+")


def pattern_names(text: str, limit: int = MAX_PATTERN_NAMES) -> list[str]:
    """Several expressions (separated by spaces, commas, semicolons or lines) expanded into usernames, in order, without duplicates. `ram{001-100}` is ram001 .. ram100: the width of
    the start token is kept. The SAME expansion rule as Bulk Create. Too long a list or a bad expression is refused with its error code."""
    names: list[str] = []
    seen: set[str] = set()
    for part in [p for p in _SPLIT.split(text or "") if p]:
        for name in expand_usernames(part, limit=limit):
            if name not in seen:
                seen.add(name)
                names.append(name)
        if len(names) > limit:
            raise ValueError("batch_too_large")
    return names


def describe_pattern(text: str) -> dict:
    """The count and both ends of the expansion, or the exact reason it cannot be used. Never raises: the form shows it while the administrator types."""
    expressions = []
    total = 0
    parts = [p for p in _SPLIT.split(text or "") if p]
    if not parts:
        return {"ok": False, "error": "range_invalid", "count": 0, "expressions": []}
    try:
        names = pattern_names(text)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "count": 0, "expressions": []}
    for part in parts:
        try:
            part_names = expand_usernames(part, limit=MAX_PATTERN_NAMES)
            expressions.append({"expression": part, "count": len(part_names), "first": part_names[0], "last": part_names[-1], "range": RANGE.fullmatch(part) is not None})
            total += len(part_names)
        except ValueError as exc:
            return {"ok": False, "error": str(exc), "count": 0, "expressions": expressions}
    return {"ok": True, "error": None, "count": len(names), "expressions": expressions}


# ---------------------------------------------------------------------------------------------------------------- dates (Asia/Tehran days)

def _day(value, field: str) -> date:
    try:
        if isinstance(value, datetime):
            return value.astimezone(TEHRAN).date() if value.tzinfo else value.date()
        if isinstance(value, date):
            return value
        return date.fromisoformat(str(value)[:10])
    except (TypeError, ValueError):
        raise FilterError("filter_bad_date", field) from None


def _start(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=TEHRAN).astimezone(timezone.utc)


def _instant_or_day(value, field: str, end: bool) -> datetime:
    """A calendar day (YYYY-MM-DD) is the whole Tehran day: its start, or, for the upper end of a range, the start of the next day (so the last day is included). A full
    timestamp is exactly that instant."""
    text = str(value)
    if len(text) > 10:
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            raise FilterError("filter_bad_date", field) from None
        return aware(parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc))
    day = _day(value, field)
    return _start(day + timedelta(days=1)) if end else _start(day)


def _period(name: str, now: datetime) -> tuple[datetime | None, datetime | None]:
    today = now.astimezone(TEHRAN).date()
    first_of_month = today.replace(day=1)
    next_month = (first_of_month + timedelta(days=32)).replace(day=1)
    table = {
        "today": (_start(today), _start(today + timedelta(days=1))),
        "yesterday": (_start(today - timedelta(days=1)), _start(today)),
        "tomorrow": (_start(today + timedelta(days=1)), _start(today + timedelta(days=2))),
        "last_7d": (_start(today - timedelta(days=6)), _start(today + timedelta(days=1))),
        "last_30d": (_start(today - timedelta(days=29)), _start(today + timedelta(days=1))),
        "next_7d": (_start(today), _start(today + timedelta(days=8))),
        "next_30d": (_start(today), _start(today + timedelta(days=31))),
        "this_month": (_start(first_of_month), _start(next_month)),
        "last_month": (_start((first_of_month - timedelta(days=1)).replace(day=1)), _start(first_of_month)),
        "next_month": (_start(next_month), _start((next_month + timedelta(days=32)).replace(day=1))),
        "expired": (None, now),
        "upcoming": (now, None),
    }
    if name not in table:
        raise FilterError("filter_bad_value", "period")
    return table[name]


def _date_clause(column, op, value, value2, field, now):
    if op == "empty":
        return column.is_(None)
    if op == "not_empty":
        return column.is_not(None)
    if op == "period":
        low, high = _period(str(value), now)
        parts = [column.is_not(None)]
        if low is not None:
            parts.append(column >= low)
        if high is not None:
            parts.append(column < high)
        return and_(*parts)
    if op == "eq":
        day = _day(value, field)
        return and_(column >= _start(day), column < _start(day + timedelta(days=1)))
    if op == "before":
        return column < _instant_or_day(value, field, False)
    if op == "after":
        return column >= _instant_or_day(value, field, True)
    if op == "between":
        if value in (None, "") and value2 in (None, ""):
            raise FilterError("filter_bad_value", field)
        parts = [column.is_not(None)]
        if value not in (None, ""):
            parts.append(column >= _instant_or_day(value, field, False))
        if value2 not in (None, ""):
            parts.append(column < _instant_or_day(value2, field, True))
        return and_(*parts)
    raise FilterError("filter_bad_operator", field)


def _number_clause(expr, op, value, value2, field):
    if op == "empty":
        return expr.is_(None)
    if op == "not_empty":
        return expr.is_not(None)

    def num(raw):
        try:
            if isinstance(raw, bool) or raw in (None, ""):
                raise ValueError
            return int(raw)
        except (TypeError, ValueError):
            raise FilterError("filter_bad_value", field) from None

    if op == "between":
        if value in (None, "") and value2 in (None, ""):
            raise FilterError("filter_bad_value", field)
        parts = [expr.is_not(None)]
        if value not in (None, ""):
            parts.append(expr >= num(value))
        if value2 not in (None, ""):
            parts.append(expr <= num(value2))
        return and_(*parts)
    table = {"eq": lambda: expr == num(value), "ne": lambda: or_(expr.is_(None), expr != num(value)), "gt": lambda: expr > num(value), "gte": lambda: expr >= num(value),
             "lt": lambda: expr < num(value), "lte": lambda: expr <= num(value)}
    if op not in table:
        raise FilterError("filter_bad_operator", field)
    return table[op]()


def _list(value, field, allowed=None) -> list[str]:
    if isinstance(value, str):
        value = [part for part in _SPLIT.split(value) if part]
    if not isinstance(value, (list, tuple)) or not value:
        raise FilterError("filter_bad_value", field)
    values = list(dict.fromkeys(str(v).strip() for v in value if str(v).strip()))
    if not values or len(values) > MAX_LIST:
        raise FilterError("filter_too_many_values" if values else "filter_bad_value", field)
    if allowed is not None and any(v not in allowed for v in values):
        raise FilterError("filter_bad_value", field)
    return values


def _in_names(column, names: list[str]):
    chunks = [names[i:i + IN_CHUNK] for i in range(0, len(names), IN_CHUNK)]
    return or_(*(column.in_(chunk) for chunk in chunks)) if chunks else false()


# ---------------------------------------------------------------------------------------------------------------- the query

def _allowance(customer=Customer, group=Group):
    """The one traffic allowance that admits a customer and the bytes counted against it, written in SQL exactly as `domain.policy.binding_quota` decides it in Python
    (the same precedence): a customer override, then the group (unlimited, renewal allowance, lifetime), then a monthly / weekly / daily package, else unlimited."""
    total = customer.bytes_in + customer.bytes_out
    limited = case((or_(customer.traffic_quota_bytes.is_(None), customer.traffic_quota_bytes < 1), 0), else_=customer.traffic_quota_bytes)
    group_unlimited = and_(group.quota_mode == "unlimited", group.renewal_bytes.is_(None), group.traffic_quota_bytes.is_(None))
    renewal = and_(group.renewal_bytes.is_not(None), group.traffic_quota_bytes.is_(None))
    periodic = func.coalesce(customer.monthly_override_bytes, func.nullif(group.monthly_bytes, 0), func.nullif(group.weekly_bytes, 0), func.nullif(group.daily_bytes, 0))
    allowance = case((customer.quota_mode == "unlimited", null()), (customer.quota_mode == "limited", limited), (group_unlimited, null()),
                     (renewal, group.renewal_bytes), (group.traffic_quota_bytes.is_not(None), group.traffic_quota_bytes), else_=periodic)
    counted = case((and_(or_(customer.quota_mode.is_(None), customer.quota_mode == "inherit"), renewal), func.coalesce(customer.renewal_used, 0)), else_=total)
    return allowance, counted


def _sessions_aggregate():
    return (select(RadiusSession.customer_id.label("cid"),
                   func.sum(case((RadiusSession.state.in_(tuple(ESTABLISHED_STATES)), 1), else_=0)).label("open_count"),
                   func.count().label("any_count"),
                   func.max(RadiusSession.started_at).label("last_login"),
                   func.max(func.coalesce(RadiusSession.last_event_at, RadiusSession.started_at)).label("last_activity"))
            .where(RadiusSession.customer_id.is_not(None)).group_by(RadiusSession.customer_id).subquery())


class _Query:
    """Builds the WHERE clause (and the joins it needs) for one search, once."""

    def __init__(self, db, scope: Scope, conditions, now=None):
        self.db, self.scope, self.now = db, scope, now or utcnow()
        self.allowance, self.counted = _allowance()
        self.used = Customer.bytes_in + Customer.bytes_out
        self.sess = None
        self.parents: dict | None = None
        self._token = None
        self.pattern: dict | None = None
        self.clauses = []
        if not isinstance(conditions, (list, tuple)):
            raise FilterError("filter_invalid")
        if len(conditions) > MAX_CONDITIONS:
            raise FilterError("filter_too_many")
        for item in conditions:
            self.clauses.append(self._condition(item))

    # -- joins

    def need_sessions(self):
        if self.sess is None:
            self.sess = _sessions_aggregate()
        return self.sess

    def base(self, columns=None):
        stmt = select(*(columns or (Customer.id,))).select_from(Customer).join(Group, Group.id == Customer.group_id).join(Reseller, Reseller.id == Customer.reseller_id)
        if self.sess is not None:
            stmt = stmt.outerjoin(self.sess, self.sess.c.cid == Customer.id)
        return stmt

    def where(self):
        parts = []
        scope = self.scope
        if scope.reseller_ids is not None:
            parts.append(Customer.reseller_id.in_(scope.reseller_ids) if scope.reseller_ids else false())
        if scope.group_ids is not None:
            parts.append(Customer.group_id.in_(scope.group_ids) if scope.group_ids else false())
        if scope.owner_admin_id:
            parts.append(Customer.owner_admin_id == scope.owner_admin_id)
        return and_(*parts, *self.clauses) if (parts or self.clauses) else true()

    def scope_where(self):
        parts = []
        if self.scope.reseller_ids is not None:
            parts.append(Customer.reseller_id.in_(self.scope.reseller_ids) if self.scope.reseller_ids else false())
        if self.scope.group_ids is not None:
            parts.append(Customer.group_id.in_(self.scope.group_ids) if self.scope.group_ids else false())
        if self.scope.owner_admin_id:
            parts.append(Customer.owner_admin_id == self.scope.owner_admin_id)
        return and_(*parts) if parts else true()

    # -- helpers

    def tree(self):
        if self.parents is None:
            self.parents = {}
            for ident, parent in self.db.execute(select(Reseller.id, Reseller.parent_id)).all():
                self.parents.setdefault(parent, []).append(ident)
        return self.parents

    def below(self, roots, include_roots: bool) -> set[str]:
        tree = self.tree()
        found, frontier = set(roots) if include_roots else set(), list(roots)
        seen = set(roots)
        while frontier:
            frontier = [child for ident in frontier for child in tree.get(ident, []) if child not in seen]
            seen.update(frontier)
            found.update(frontier)
        return found

    def token(self, name: str):
        if self._token is None:
            self._token = service_predicates(self.db)
        return self._token(name)

    # -- one condition

    def _condition(self, item):
        if not isinstance(item, dict):
            raise FilterError("filter_invalid")
        field, op = item.get("field"), item.get("op")
        if field not in FIELDS:
            raise FilterError("filter_unknown_field", str(field)[:40])
        kind, ops, values = FIELDS[field]
        if op not in ops:
            raise FilterError("filter_bad_operator", field)
        value, value2 = item.get("value"), item.get("value2")
        method = getattr(self, "f_" + field, None)
        if method is not None:
            return method(op, value, value2, bool(item.get("descendants")))
        raise FilterError("filter_unknown_field", field)         # a field in the table without a builder is a programming error, never a silent no-op

    # identity ------------------------------------------------------------------------------------------------------------------

    def f_username(self, op, value, value2, descendants):
        col = Customer.username
        if op in ("contains", "begins", "ends", "eq", "ne"):
            text = str(value or "").strip()
            if not text:
                raise FilterError("filter_bad_value", "username")
            return {"contains": lambda: col.icontains(text, autoescape=True), "begins": lambda: col.istartswith(text, autoescape=True),
                    "ends": lambda: col.iendswith(text, autoescape=True), "eq": lambda: col == text, "ne": lambda: col != text}[op]()
        if op in ("in", "not_in"):
            names = _list(value, "username")
            clause = _in_names(col, names)
            return clause if op == "in" else ~clause
        if op == "pattern":
            try:
                names = pattern_names(str(value or ""))
            except ValueError as exc:
                raise FilterError(str(exc), "username") from None
            if not names:
                raise FilterError("filter_bad_value", "username")
            self.pattern = {"names": names, "text": str(value)}
            return _in_names(col, names)
        raise FilterError("filter_bad_operator", "username")

    def _ids(self, column, op, value, field):
        ids = _list(value, field)
        clause = column.in_(ids)
        return clause if op == "in" else ~clause

    def f_customer_id(self, op, value, value2, descendants):
        return self._ids(Customer.id, op, value, "customer_id")

    def f_source_id(self, op, value, value2, descendants):
        ids = _list(value, "source_id")
        linked = select(ImportLink.local_id).where(ImportLink.local_table == "customers", ImportLink.source_table == "users", ImportLink.source_id.in_(ids))
        return Customer.id.in_(linked) if op == "in" else Customer.id.not_in(linked)

    def f_status(self, op, value, value2, descendants):
        values = _list(value, "status", STATUSES)
        expired = and_(Customer.expires_at.is_not(None), Customer.expires_at < self.now)
        real = [v for v in values if v != "expired"]
        parts = []
        if real:
            parts.append(Customer.status.in_(real))
        if "expired" in values:
            parts.append(and_(expired, Customer.status.not_in(("archived", "deleting"))))
        clause = or_(*parts)
        return clause if op == "in" else ~clause

    def f_locked(self, op, value, value2, descendants):
        locked = func.coalesce(Customer.source_locked, 0) != 0
        return locked if _flag(value) else ~locked

    # ISP / reseller ----------------------------------------------------------------------------------------------------------------

    def f_isp(self, op, value, value2, descendants):
        roots = _list(value, "isp")
        wanted = self.below(roots, True) if descendants else set(roots)
        clause = Customer.reseller_id.in_(wanted)
        return clause if op == "in" else ~clause

    def f_parent_isp(self, op, value, value2, descendants):
        roots = _list(value, "parent_isp")
        wanted = self.below(roots, False) if descendants else {child for root in roots for child in self.tree().get(root, [])}
        clause = Customer.reseller_id.in_(wanted) if wanted else false()
        return clause if op == "in" else ~clause

    def f_creator(self, op, value, value2, descendants):
        if op in ("empty", "not_empty"):
            return Customer.owner_admin_id.is_(None) if op == "empty" else Customer.owner_admin_id.is_not(None)
        ids = _list(value, "creator")
        if self.scope.admin_ids is not None:                        # only administrators this one may see; others match nothing
            ids = [i for i in ids if i in self.scope.admin_ids]
        clause = Customer.owner_admin_id.in_(ids) if ids else false()
        return clause if op == "in" else or_(Customer.owner_admin_id.is_(None), ~clause)

    # group and service -------------------------------------------------------------------------------------------------------------

    def f_group(self, op, value, value2, descendants):
        ids = _list(value, "group")
        clause = Customer.group_id.in_(ids)
        return clause if op == "in" else ~clause

    def f_service(self, op, value, value2, descendants):
        tokens = _list(value, "service", SERVICE_TOKENS)
        predicates = [self.token(t) for t in tokens]
        if op == "all":
            return and_(*predicates)
        clause = or_(*predicates)
        return clause if op == "in" else ~clause

    def f_multi_service(self, op, value, value2, descendants):
        count = sum((case((self.token(f), 1), else_=0) for f in FAMILIES), start=0)
        return count >= 2 if _flag(value) else count < 2

    def f_provisioning(self, op, value, value2, descendants):
        values = _list(value, "provisioning", PROVISIONING)
        text = func.coalesce(Customer.service_state, "")
        marked_failed = or_(text.like('%"state": "failed"%'), text.like('%"state":"failed"%'), text.like('%"state": "backend_unavailable"%'))
        marked_pending = or_(*(text.like(f'%"state": "{s}"%') for s in ("waiting", "running", "provisioning", "not_started")))
        assignment_failed = exists().where(RasAssignment.customer_id == Customer.id, RasAssignment.provisioning_state == "error")
        assignment_pending = exists().where(RasAssignment.customer_id == Customer.id, RasAssignment.provisioning_state == "pending")
        failed = or_(marked_failed, assignment_failed)
        pending = and_(or_(marked_pending, assignment_pending), ~failed)
        ok = and_(~failed, ~pending)
        table = {"failed": failed, "pending": pending, "ok": ok}
        clause = or_(*(table[v] for v in values))
        return clause if op == "in" else ~clause

    def f_multi_login(self, op, value, value2, descendants):
        return _number_clause(func.coalesce(Customer.session_cap_override, Group.session_cap), op, value, value2, "multi_login")

    def f_policy_source(self, op, value, value2, descendants):
        values = _list(value, "policy_source", POLICY_SOURCES)
        custom_cap = Customer.session_cap_override.is_not(None)
        custom_quota = func.coalesce(Customer.quota_mode, "").in_(("limited", "unlimited"))
        custom_services = or_(Customer.services.is_not(None), func.coalesce(Customer.service_overrides, "").not_in(("", "{}", "null")))
        table = {"custom_multi_login": custom_cap, "custom_quota": custom_quota, "custom_services": custom_services,
                 "inherited": and_(~custom_cap, ~custom_quota, ~custom_services)}
        clause = or_(*(table[v] for v in values))
        return clause if op == "in" else ~clause

    # quota and usage ----------------------------------------------------------------------------------------------------------------

    def f_quota_type(self, op, value, value2, descendants):
        values = _list(value, "quota_type", QUOTA_TYPES)
        table = {"unlimited": self.allowance.is_(None), "fixed": self.allowance.is_not(None)}
        clause = or_(*(table[v] for v in values))
        return clause if op == "in" else ~clause

    def f_quota_exhausted(self, op, value, value2, descendants):
        exhausted = and_(self.allowance.is_not(None), self.counted >= self.allowance)
        return exhausted if _flag(value) else ~exhausted

    def f_traffic_allowance(self, op, value, value2, descendants):
        return _number_clause(self.allowance, op, value, value2, "traffic_allowance")

    def f_remaining_bytes(self, op, value, value2, descendants):
        remaining = case((self.allowance.is_(None), null()), (self.allowance - self.counted < 0, 0), else_=self.allowance - self.counted)
        return _number_clause(remaining, op, value, value2, "remaining_bytes")

    def f_used_bytes(self, op, value, value2, descendants):
        return _number_clause(self.used, op, value, value2, "used_bytes")

    def f_uploaded_bytes(self, op, value, value2, descendants):
        return _number_clause(Customer.bytes_in, op, value, value2, "uploaded_bytes")

    def f_downloaded_bytes(self, op, value, value2, descendants):
        return _number_clause(Customer.bytes_out, op, value, value2, "downloaded_bytes")

    # dates --------------------------------------------------------------------------------------------------------------------------

    def f_created_at(self, op, value, value2, descendants):
        return _date_clause(Customer.created_at, op, value, value2, "created_at", self.now)

    def f_expires_at(self, op, value, value2, descendants):
        return _date_clause(Customer.expires_at, op, value, value2, "expires_at", self.now)

    def f_relative_expiry(self, op, value, value2, descendants):
        relative = and_(Customer.relative_seconds.is_not(None), Customer.expires_at.is_(None))
        return relative if _flag(value) else ~relative

    def f_first_login(self, op, value, value2, descendants):
        return _date_clause(Customer.first_login_at, op, value, value2, "first_login", self.now)

    def f_last_login(self, op, value, value2, descendants):
        return _date_clause(self.need_sessions().c.last_login, op, value, value2, "last_login", self.now)

    def f_last_activity(self, op, value, value2, descendants):
        return _date_clause(self.need_sessions().c.last_activity, op, value, value2, "last_activity", self.now)

    def f_last_renewal(self, op, value, value2, descendants):
        return _date_clause(Customer.renewed_at, op, value, value2, "last_renewal", self.now)

    # presence -----------------------------------------------------------------------------------------------------------------------

    def f_online(self, op, value, value2, descendants):
        values = _list(value, "online", ONLINE_STATES)
        online, seen = live_sources()
        table = {"online": Customer.id.in_(online), "offline": and_(Customer.id.not_in(online), Customer.id.in_(seen)),
                 "unknown": and_(Customer.id.not_in(online), Customer.id.not_in(seen))}
        clause = or_(*(table[v] for v in values))
        return clause if op == "in" else ~clause

    def f_online_protocol(self, op, value, value2, descendants):
        tokens = _list(value, "online_protocol", SERVICE_TOKENS)
        parts = []
        for token in tokens:
            engines = FAMILIES.get(token, {token})
            if engines & FAMILIES["wireguard"]:
                fresh = self.now - timedelta(minutes=10)
                parts.append(Customer.id.in_(select(WgPeer.customer_id).join(WgPlacement, WgPlacement.peer_id == WgPeer.id).where(
                    WgPeer.customer_id.is_not(None), WgPlacement.handshake_seconds.is_not(None), WgPlacement.handshake_seconds <= 180, WgPlacement.observed_at >= fresh)))
            if engines & FAMILIES["proxy"]:
                parts.append(Customer.id.in_(select(RasAssignment.customer_id).where(RasAssignment.online_state == "online", RasAssignment.sync_state != "removed",
                                                                                       RasAssignment.protocol.in_(tuple(engines)) if token not in FAMILIES else true())))
            if engines & FAMILIES["classic_vpn"]:
                parts.append(Customer.id.in_(select(RadiusSession.customer_id).where(
                    RadiusSession.state.in_(tuple(ESTABLISHED_STATES)), RadiusSession.customer_id.is_not(None), RadiusSession.access_protocol.in_(tuple(engines)))))
        return or_(*parts) if parts else false()

    def f_nas(self, op, value, value2, descendants):
        ids = _list(value, "nas")
        clause = Customer.id.in_(select(RadiusSession.customer_id).where(RadiusSession.nas_id.in_(ids), RadiusSession.state.in_(tuple(ESTABLISHED_STATES)),
                                                                          RadiusSession.customer_id.is_not(None)))
        return clause if op == "in" else ~clause

    def f_panel(self, op, value, value2, descendants):
        ids = _list(value, "panel")
        clause = Customer.id.in_(select(RasAssignment.customer_id).where(RasAssignment.endpoint_id.in_(ids), RasAssignment.sync_state != "removed"))
        return clause if op == "in" else ~clause

    def f_active_sessions(self, op, value, value2, descendants):
        return _number_clause(func.coalesce(self.need_sessions().c.open_count, 0), op, value, value2, "active_sessions")

    def f_never_connected(self, op, value, value2, descendants):
        never = and_(Customer.first_login_at.is_(None), self.used == 0, func.coalesce(self.need_sessions().c.any_count, 0) == 0)
        return never if _flag(value) else ~never


def _flag(value) -> bool:
    if isinstance(value, bool):
        return value
    if str(value).lower() in ("true", "1", "yes"):
        return True
    if str(value).lower() in ("false", "0", "no"):
        return False
    raise FilterError("filter_bad_value", "flag")


# ---------------------------------------------------------------------------------------------------------------- ordering

def _order(query: _Query, sort: str):
    desc = sort.startswith("-")
    key = sort.lstrip("-") or "username"
    if key not in SORTS:
        raise FilterError("filter_bad_sort", key)
    remaining = case((query.allowance.is_(None), null()), (query.allowance - query.counted < 0, 0), else_=query.allowance - query.counted)
    columns = {
        "username": Customer.username, "created_at": Customer.created_at, "expires_at": Customer.expires_at, "first_login": Customer.first_login_at,
        "isp": Reseller.name, "group": Group.name, "status": Customer.status, "multi_login": func.coalesce(Customer.session_cap_override, Group.session_cap),
        "used_bytes": query.used, "uploaded_bytes": Customer.bytes_in, "downloaded_bytes": Customer.bytes_out, "traffic_allowance": query.allowance, "remaining_bytes": remaining,
    }
    if key in ("last_login", "last_activity", "active_sessions"):
        sess = query.need_sessions()
        columns["last_login"], columns["last_activity"], columns["active_sessions"] = sess.c.last_login, sess.c.last_activity, func.coalesce(sess.c.open_count, 0)
    column = columns[key]
    primary = column.desc().nulls_last() if desc else column.asc().nulls_last()
    return (primary,) if key == "username" else (primary, Customer.username.asc())


# ---------------------------------------------------------------------------------------------------------------- search

def search(db, scope: Scope, spec: dict, *, columns=None) -> dict:
    """One page of the matching customers plus the total, the applied filters and, for a username range, how many of the expanded names exist."""
    spec = spec or {}
    page = max(1, int(spec.get("page") or 1))
    page_size = min(PAGE_MAX, max(1, int(spec.get("page_size") or 50)))
    sort = str(spec.get("sort") or "username")
    db.info["reseller_protocols_cache"] = {}                        # one read-only page: each ISP's ceiling is worked out once
    db.info["reseller_chain_cache"] = {}
    try:
        query = _Query(db, scope, spec.get("conditions") or [])
        ordering = _order(query, sort)
        if scope.empty:
            return {"items": [], "total": 0, "page": page, "page_size": page_size, "sort": sort, "pattern": _pattern_report(query, db, 0)}
        total = int(db.scalar(select(func.count()).select_from(query.base().where(query.where()).subquery())) or 0)
        ids = db.scalars(query.base().where(query.where()).order_by(*ordering).offset((page - 1) * page_size).limit(page_size)).all()
        items = _rows(db, ids, columns, (page - 1) * page_size, query.now)
        return {"items": items, "total": total, "page": page, "page_size": page_size, "sort": sort, "pattern": _pattern_report(query, db, total)}
    finally:
        db.info.pop("reseller_protocols_cache", None)
        db.info.pop("reseller_chain_cache", None)


def resolve_ids(db, scope: Scope, spec: dict, limit: int | None = None) -> dict:
    """Every matching customer id, in username order, for a stored selection. More than `limit` is refused with the real count: a selection is never cut short silently."""
    spec = spec or {}
    limit = limit or SELECTION_MAX
    query = _Query(db, scope, spec.get("conditions") or [])
    if scope.empty:
        return {"ids": [], "total": 0, "pattern": _pattern_report(query, db, 0)}
    total = int(db.scalar(select(func.count()).select_from(query.base().where(query.where()).subquery())) or 0)
    if total > limit:
        raise SelectionTooLarge(total, limit)
    ids = list(db.scalars(query.base().where(query.where()).order_by(Customer.username.asc())).all())
    return {"ids": ids, "total": total, "pattern": _pattern_report(query, db, total)}


class SelectionTooLarge(ValueError):
    def __init__(self, total: int, limit: int):
        super().__init__("selection_too_large")
        self.total, self.limit = total, limit


def _pattern_report(query: _Query, db, matched: int) -> dict | None:
    """For a username range: how many names it expanded to, how many exist inside the administrator's scope, and some of the ones that do not."""
    if query.pattern is None:
        return None
    names = query.pattern["names"]
    existing: set[str] = set()
    for start in range(0, len(names), IN_CHUNK):
        chunk = names[start:start + IN_CHUNK]
        existing.update(db.scalars(select(Customer.username).where(Customer.username.in_(chunk), query.scope_where())).all())
    missing = [n for n in names if n not in existing]
    return {"expanded": len(names), "first": names[0], "last": names[-1], "existing": len(existing), "missing": len(missing), "missing_sample": missing[:MISSING_SAMPLE], "matched": matched}


# ---------------------------------------------------------------------------------------------------------------- rows

def _iso(value):
    value = aware(value)
    return value.isoformat() if value else None


def _rows(db, ids, columns, offset, now) -> list[dict]:
    if not ids:
        return []
    wanted = set(columns or DEFAULT_COLUMNS) | {"username", "status"}
    customers = {c.id: c for c in db.scalars(select(Customer).where(Customer.id.in_(ids))).all()}
    groups = {g.id: g for g in db.scalars(select(Group).where(Group.id.in_({c.group_id for c in customers.values()}))).all()}
    isps = {r.id: r.name for r in db.scalars(select(Reseller).where(Reseller.id.in_({c.reseller_id for c in customers.values()}))).all()}
    ceilings = {isp_id: hierarchy_session_ceiling(reseller_chain(db, isp_id)[0]) for isp_id in isps}
    allowance, counted = _allowance()
    quotas = {row[0]: row[1:] for row in db.execute(select(Customer.id, allowance, counted).select_from(Customer).join(Group, Group.id == Customer.group_id)
                                                   .where(Customer.id.in_(ids))).all()}
    sessions = {}
    if wanted & {"last_login", "last_activity", "active_sessions"}:
        agg = _sessions_aggregate()
        sessions = {row.cid: row for row in db.execute(select(agg).where(agg.c.cid.in_(ids))).all()}
    online_state = {}
    if "online" in wanted:
        online_all, seen_all = live_sources()
        online = set(db.scalars(select(Customer.id).where(Customer.id.in_(ids), Customer.id.in_(online_all))).all())
        seen = set(db.scalars(select(Customer.id).where(Customer.id.in_(ids), Customer.id.in_(seen_all))).all())
        online_state = {i: "online" if i in online else ("offline" if i in seen else "unknown") for i in ids}
    creators = {}
    if "creator" in wanted:
        owner_ids = {c.owner_admin_id for c in customers.values() if c.owner_admin_id}
        creators = {a.id: a.username for a in db.scalars(select(Admin).where(Admin.id.in_(owner_ids))).all()} if owner_ids else {}
    sources = {}
    if "source_id" in wanted:
        sources = {row.local_id: row.source_id for row in db.scalars(select(ImportLink).where(
            ImportLink.local_table == "customers", ImportLink.source_table == "users", ImportLink.local_id.in_(ids))).all()}
    services = _services(db, customers, groups, ids) if wanted & {"classic", "wireguard", "proxy", "protocols", "provisioning"} else {}
    rows = []
    for index, ident in enumerate(ids):
        c = customers.get(ident)
        if c is None:
            continue
        g = groups.get(c.group_id)
        allow, used_for_quota = quotas.get(ident, (None, 0))
        remaining = None if allow is None else max(0, int(allow) - int(used_for_quota or 0))
        agg = sessions.get(ident)
        expired = c.expires_at is not None and aware(c.expires_at) < now and c.status not in ("archived", "deleting")
        cap = c.session_cap_override if c.session_cap_override is not None else (g.session_cap if g else None)
        custom = []
        if c.session_cap_override is not None:
            custom.append("custom_multi_login")
        if c.quota_mode in ("limited", "unlimited"):
            custom.append("custom_quota")
        if c.services is not None or (c.service_overrides and c.service_overrides not in ("{}", "null")):
            custom.append("custom_services")
        row = {"id": c.id, "row": offset + index + 1, "username": c.username, "customer_id": c.id, "source_id": sources.get(c.id, ""),
               "isp": isps.get(c.reseller_id, ""), "isp_id": c.reseller_id, "group": g.name if g else "", "group_id": c.group_id,
               "status": "expired" if expired and c.status == "active" else c.status, "stored_status": c.status,
               "created_at": _iso(c.created_at), "expires_at": _iso(c.expires_at), "relative_seconds": c.relative_seconds, "first_login": _iso(c.first_login_at),
               "last_login": _iso(agg.last_login) if agg else None, "last_activity": _iso(agg.last_activity) if agg else None, "last_renewal": _iso(c.renewed_at),
               "multi_login": cap, "isp_max_session_cap": ceilings.get(c.reseller_id, 0), "policy_source": custom or ["inherited"], "active_sessions": int(agg.open_count or 0) if agg else 0,
               "online": online_state.get(c.id), "quota_type": "unlimited" if allow is None else "fixed", "traffic_allowance": None if allow is None else int(allow),
               "used_bytes": int(c.bytes_in or 0) + int(c.bytes_out or 0), "remaining_bytes": remaining, "uploaded_bytes": int(c.bytes_in or 0), "downloaded_bytes": int(c.bytes_out or 0),
               "creator": creators.get(c.owner_admin_id, ""), "locked": bool(c.source_locked)}
        row.update(expiry_fields(c, now))
        row.update(services.get(c.id, {}))
        rows.append({k: v for k, v in row.items() if k in wanted or k in ALWAYS_KEYS})
    return rows


def _services(db, customers, groups, ids) -> dict:
    """Per customer: the state of each service family and the overall provisioning, from what is stored (the entitlement, the peer, the panel account and the last outcome)."""
    peers = set(db.scalars(select(WgPeer.customer_id).where(WgPeer.customer_id.in_(ids))).all())
    assignments: dict[str, list] = {}
    for row in db.scalars(select(RasAssignment).where(RasAssignment.customer_id.in_(ids), RasAssignment.sync_state != "removed")).all():
        assignments.setdefault(row.customer_id, []).append(row)
    out = {}
    for ident, customer in customers.items():
        group = groups.get(customer.group_id)
        allowed = effective_protocols(db, customer, group)
        try:
            memory = json.loads(customer.service_state or "{}")
            memory = memory if isinstance(memory, dict) else {}
        except (TypeError, ValueError):
            memory = {}
        result, worst = {}, "ok"
        for family, column in (("classic_vpn", "classic"), ("wireguard", "wireguard"), ("proxy", "proxy")):
            if not (FAMILIES[family] & allowed):
                result[column] = "off"
                continue
            if family == "classic_vpn":
                result[column] = "on"
                continue
            mark = (memory.get(family) or {}).get("state") if isinstance(memory.get(family), dict) else None
            if family == "wireguard":
                present = ident in peers
                state = "ready" if present else "pending"
            else:
                rows = assignments.get(ident, [])
                present = any(r.provisioning_state == "ready" for r in rows)
                state = "ready" if present else ("failed" if any(r.provisioning_state == "error" for r in rows) else "pending")
            if mark in ("failed", "backend_unavailable"):
                state = "failed"
            elif mark in ("waiting", "running", "provisioning", "not_started") and state != "ready":
                state = "pending"
            result[column] = state
            if state == "failed":
                worst = "failed"
            elif state == "pending" and worst != "failed":
                worst = "pending"
        result["provisioning"] = worst
        result["protocols"] = sorted(allowed)
        out[ident] = result
    return out


# ---------------------------------------------------------------------------------------------------------------- column preference

def get_columns(db, admin_id: str, allows=None) -> dict:
    """The saved choice. A column the administrator may no longer use (a withdrawn permission) is dropped here, so it is never rendered or requested again."""
    row = db.get(CustomerSearchPref, admin_id)
    if row is None:
        return {"columns": list(DEFAULT_COLUMNS), "page_size": 50, "default": True}
    allowed = set(permitted_columns(allows))
    try:
        columns = [c for c in json.loads(row.columns_json) if c in allowed]
    except (TypeError, ValueError):
        columns = []
    return {"columns": columns or list(DEFAULT_COLUMNS), "page_size": row.page_size or 50, "default": False}


def save_columns(db, admin_id: str, columns, page_size=None, allows=None) -> dict:
    if not isinstance(columns, (list, tuple)) or not columns or len(columns) > len(COLUMNS):
        raise ValueError("columns_invalid")
    chosen = list(dict.fromkeys(columns))
    if any(c not in COLUMNS for c in chosen):
        raise ValueError("columns_invalid")
    allowed = set(permitted_columns(allows))
    if any(c not in allowed for c in chosen):
        raise ValueError("column_not_permitted")                      # a column that needs a permission the administrator does not hold is refused, never saved
    if "username" not in chosen:
        chosen.insert(0, "username")                                  # a row without its username is useless to select from
    size = min(PAGE_MAX, max(10, int(page_size))) if page_size else 50
    row = db.get(CustomerSearchPref, admin_id)
    if row is None:
        row = CustomerSearchPref(admin_id=admin_id, columns_json="[]", page_size=size, updated_at=utcnow())
        db.add(row)
    row.columns_json, row.page_size, row.updated_at = json.dumps(chosen), size, utcnow()
    db.commit()
    return {"columns": chosen, "page_size": size, "default": False}
