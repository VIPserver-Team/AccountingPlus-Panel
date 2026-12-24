"""Shahan panel client: the legacy VPN-Plus "native" contract, ported (`backend/shahan/native.py` at 1c5b12f).

Two ways in. (1) The administrator's own username and password: a form login to `login.php` (cookie session, CSRF token
read from the page); everything after that uses the installed panel's forms (`api_index.php`, `newuser.php`, `user_actions.php`),
not guessed API verbs. (2) An API token (`ShahanApiClient`, below): the panel's documented `apiV1/api.php`. The token is proved by a read-only
`serverinfo`; customers are then managed through the API's own methods (userinfo, adduser, edituser, changepassword, suspenduser, unsuspenduser,
deleteuser; `changepassword` crashes in the installed panel's own PHP, so a password change goes through `edituser`), but only after a disposable-user test has passed on that panel (`canary`), and only users AccountingPlus created (ownership is the
panel's numeric id kept in AccountingPlus, never a takeover of an existing user). A user is only ever changed or deleted when its `info` field carries this
deployment's ownership marker (`AccountingPlus:<customer id>`), so a panel user somebody else made is never touched.

Nothing here has run against a real panel yet, so
`live_qualified` stays false: the operations come from the legacy implementation, not from a live test of this port.
Quota in bytes, online status and SSH-TLS are not part of the native form contract and stay unavailable.
"""

import base64
import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from html.parser import HTMLParser
from urllib.parse import urlsplit

CAPABILITIES = {
    "protocols": ["ssh"],
    "operations": [
        "register", "test", "health", "read", "provision_create", "edit", "suspend", "unsuspend", "delete",
        "converge", "subscription",
    ],
    "unavailable": ["online_status", "traffic_quota", "ssh_tls", "shared_quota"],
    "auth": ["admin_password"],
    "live_qualified": False,
}
# What a panel registered with an API token offers. These are the operations the client implements; which of them has been PROVED on a given panel is a separate
# state (`ras_endpoints.api_state`): serverinfo and a read-only userinfo at every test, everything that writes only by the disposable-user test.
API_CAPABILITIES = {
    "protocols": ["ssh"],
    "operations": ["register", "test", "health", "read", "list_users", "provision_create", "edit", "suspend", "unsuspend", "delete", "converge", "subscription", "online_status", "traffic_quota"],
    "unavailable": ["traffic_usage", "ssh_tls", "shared_quota"],
    "auth": ["api_token"],
    "live_qualified": False,
}
TOKEN = re.compile(r"[\x21-\x7e]{1,512}")            # a token is pasted, never composed: printable ASCII, no spaces
API_FILE = "apiV1/api.php"
# Both seen on the installed panel: HTTP 200 and response_code 200 do NOT mean the token was accepted. (The panel reads the token from the QUERY only: a token in the
# form or JSON body, which its documentation page also promises, answers "Token is empty" on the installed version.)
NOT_ACCEPTED = {(200, "Token is not valid"), (200, "Token is empty")}
API_USERNAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")      # the panel makes a system (Linux) account: a conservative name, 32 characters at most
UNLIMITED_DATE = "2100-01-01"                                         # the panel's own marker "waiting for the first connection" (NOT "no expiry"): it only means something together with `days`
# Proved live on the installed panel (2026-11-29, one disposable account): `adduser finishdate=2100-01-01 days=3` leaves `startdate` empty; the first time the panel sees the account ONLINE
# (a session that stays up for a few seconds: authentication alone, a one-second session and a tiny forward were not noticed) it sets `startdate` to that day and `finishdate` to that day + `days`.
# An account sent with the marker and NO `days` is stamped with a start date but keeps 2100-01-01, and the panel's list shows it as "not started" (this is what `ramin` is).
FAR_FUTURE_DATE = "2090-01-01"                                        # an account that has started and ends after this day is "unlimited" as far as the sync is concerned (see `reconcile`)
UNLIMITED_DAYS = 36500                                                # "no expiry" for a NEW account = the marker + 100 years of `days`: it starts at the first connection and then really ends in 100 years
MARKER_DOMAIN = "accountingplus.invalid"                              # RFC 2606: can never be a real mailbox
ACKS = {                                                              # the exact success text of each method, as recorded on the installed panel
    "adduser": "User Created Success", "edituser": "User Edited Success", "deleteuser": "User deleted Success",
    "suspenduser": "User Suspend Success", "unsuspenduser": "User unsuspend Success", "changepassword": "password changed",
}

OWNER = re.compile(r"AccountingPlus:[a-f0-9-]{36}")
USERNAME = re.compile(r"[A-Za-z0-9]{1,64}")
PATHS = {"login.php", "index.php", "api_index.php", "user_actions.php", "newuser.php"}
FIELDS = ("username", "password", "mobile", "email", "traffic", "multiuser", "finishdate", "referral", "telegramid", "info")
ACTIVE, INACTIVE = "فعال", "غیرفعال"       # the panel's own status labels (Persian UI)
LINK_PREFIXES = ("vless://", "vmess://", "ss://")


class PanelError(ValueError):
    message = ""                       # a short, sanitised remark of the panel (never a credential), shown beside the code when there is one


class _Fields(HTMLParser):
    """Collect values only from named controls and text, never execute vendor HTML."""

    def __init__(self, markup):
        super().__init__(convert_charrefs=True)
        self.values, self.current, self.text = {}, None, []
        self.feed(markup)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("name"):
            self.values[attrs["name"]] = attrs.get("value") or ""
        if tag in ("p", "textarea") and attrs.get("name"):
            self.current = (tag, attrs["name"])
            self.values[attrs["name"]] = ""

    def handle_data(self, value):
        self.text.append(value)
        if self.current:
            self.values[self.current[1]] += value

    def handle_endtag(self, tag):
        if self.current and self.current[0] == tag:
            self.current = None


def _plain(value) -> str:
    return "".join(_Fields(str(value)).text).strip()


@dataclass
class User:
    name: str
    ident: str
    fields: dict = field(repr=False)
    outputs: dict = field(repr=False)
    status_text: str = field(repr=False)

    @property
    def owner(self) -> str:
        return self.fields.get("info", "")

    @property
    def enabled(self) -> bool:
        return self.status_text == ACTIVE


class ShahanClient:
    def __init__(self, transport):
        self.transport = transport
        self._token = ""

    # -- session

    def login(self, username: str, password: str) -> None:
        if not (isinstance(username, str) and isinstance(password, str) and 0 < len(username) <= 1024 and 0 < len(password) <= 1024):
            raise PanelError("native_admin_auth_failed")
        status, _data, _raw = self.transport("GET", "login.php")
        if status != 200:
            raise PanelError("provider_unreachable")
        status, _data, posted = self.transport(
            "POST", "login.php", form={"username": username, "password": password, "loginsubmit": "1"})
        match = re.search(r"""(?:var|let|const)\s+ajax_token\s*=\s*(['"])(.*?)\1""", posted if status == 200 else "")
        if status == 302:
            # A successful admin login is a 302 away from login.php. The dashboard is not fetched: large PHP pages can
            # stall forever on multiplexed public HTTPS.
            if "login.php" in posted:
                raise PanelError("native_admin_auth_failed")
            self._token = "session"
        elif status == 200:
            if "loginsubmit" in posted and "ajax_token" not in posted:
                raise PanelError("native_admin_auth_failed")
            if not match or "user_actions.php" not in posted or "newuser.php" not in posted:
                raise PanelError("native_contract_unsupported")
            self._token = match.group(2)
        else:
            raise PanelError("native_request_failed")

    def health(self) -> dict:
        if not self._token:
            raise PanelError("native_admin_auth_failed")
        return {"authenticated": True, "live_qualified": False}

    def _call(self, method: str, path: str, form=None, query=None):
        if method not in {"GET", "POST"} or path not in PATHS:
            raise PanelError("native_path_forbidden")
        status, data, raw = self.transport(method, path, form=form, query=query)
        if status == 302 and "login.php" in raw:
            raise PanelError("native_admin_auth_failed")
        if status not in {200, 302}:
            raise PanelError("native_request_failed")
        return data, raw

    # -- users

    def read(self, username: str) -> User | None:
        if not USERNAME.fullmatch(username or ""):
            raise PanelError("native_username_invalid")
        data, _raw = self._call("GET", "api_index.php", query={"token": self._token, "search[value]": username})
        try:
            rows = [row for row in data["data"] if _plain(row.get("username", "")) == username]
            if not rows:
                return None
            if len(rows) != 1:
                raise ValueError()
            row = rows[0]
            view = _Fields("".join(str(value) for value in row.values()))
            suffixes = [key.removeprefix("edituserusername") for key, value in view.values.items()
                        if key.startswith("edituserusername") and value == username]
            if len(suffixes) != 1 or not suffixes[0].isdigit():
                raise ValueError()
            ident = suffixes[0]
            fields = {key: view.values.get("edituser" + key + ident, "") for key in FIELDS}
            if fields["username"] != username:
                raise ValueError()
            outputs = {key: view.values.get(prefix + ident, "") for key, prefix in (
                ("netmod", "sshqr"), ("napsternetv", "napsternetqr"), ("rockettunnel", "rockettunnelqr"),
                ("subscription", "signboxqr"))}
            return User(username, ident, fields, outputs, _plain(row.get("status", "")))
        except PanelError:
            raise
        except Exception:
            raise PanelError("native_user_schema_incompatible") from None

    def save(self, username: str, password: str, owner: str, days: int | None, devices: int = 1, *, adopt: bool = False) -> User:
        if not OWNER.fullmatch(owner or ""):
            raise PanelError("invalid_ownership_marker")
        if days is not None and (type(days) is not int or not 1 <= days <= 36500):
            raise PanelError("invalid_days")
        if type(devices) is not int or not 1 <= devices <= 100:
            raise PanelError("invalid_devices")
        row = self.read(username)
        if row and row.owner != owner and not adopt:
            raise PanelError("remote_username_unowned")
        fields = dict(row.fields) if row else dict.fromkeys(FIELDS, "")
        fields.update(username=username, password=password, info=owner, multiuser=str(devices),
                      finishdate=str(days) if days is not None else "")
        prefix = "edituser" if row else "newuser"
        self._call("POST", "newuser.php", form={prefix + key: value for key, value in fields.items()} | {prefix + "submit": "1"})
        after = self.read(username)
        if not after or after.owner != owner or after.fields.get("password") != password:
            raise PanelError("native_save_unverified")
        return after

    def action(self, username: str, action: str, owner: str) -> None:
        if action not in {"activate", "deactivate", "delete"}:
            raise PanelError("native_action_forbidden")
        row = self.read(username)
        if row is None:
            if action == "delete":
                return
            raise PanelError("native_user_missing")
        if row.owner != owner:
            raise PanelError("remote_ownership_mismatch")
        data, _raw = self._call("POST", "user_actions.php", form={"action": action, "users[]": [username], "token": self._token})
        if data.get("ok") is not True:
            raise PanelError("native_action_unverified")
        if action == "delete" and self.read(username) is not None:
            raise PanelError("native_delete_unverified")

    def delete(self, username: str, owner: str) -> None:
        self.action(username, "delete", owner)

    def converge(self, username: str, password: str, owner: str, days: int | None, devices: int, enabled: bool,
                 remote_id: str | None = None) -> User:
        """Create or update the owned panel user and set it on or off, then prove it by reading it back."""
        if type(enabled) is not bool:
            raise PanelError("native_state_invalid")
        row = self.read(username)
        if row and (row.owner != owner or (remote_id and row.ident != remote_id)):
            raise PanelError("remote_ownership_mismatch")
        changed = (row is None or row.fields.get("password") != password or row.fields.get("multiuser") != str(devices)
                   or row.fields.get("finishdate", "") != str(days or ""))
        if changed:
            row = self.save(username, password, owner, days, devices)
        expected = ACTIVE if enabled else INACTIVE
        if row.status_text != expected:
            self.action(username, "activate" if enabled else "deactivate", owner)
            row = self.read(username)
        if not row or row.owner != owner or row.status_text != expected or (remote_id and row.ident != remote_id):
            raise PanelError("native_readback_pending")
        return row

    def subscription_links(self, row: User) -> list[str]:
        """The panel's own subscription (vless/vmess/ss links): fetched from this panel only, nothing invented."""
        try:
            parsed = urlsplit(row.outputs.get("subscription", ""))
            if parsed.scheme != "https" or parsed.path != "/sub.php" or parsed.fragment or parsed.username or parsed.password:
                raise ValueError()
            status, _data, body = self.transport("GET", "/sub.php?" + parsed.query, root=True)
            if status != 200:
                raise ValueError()
            if not any(prefix in body for prefix in LINK_PREFIXES):
                body = base64.b64decode(body.strip(), validate=True).decode()
            return [line.strip() for line in body.splitlines() if line.strip().startswith(LINK_PREFIXES)]
        except Exception:
            raise PanelError("native_subscription_unavailable") from None




# ---------------------------------------------------------------------------------------------------------------- API token (apiV1)


def api_urls(panel_url: str, api_url: str = "") -> list[str]:
    """The API addresses to try, in order. One given address is the only candidate; otherwise `<origin>/apiV1/api.php`, then the same under the panel's own
    folders (a panel installed in a sub-folder). Always HTTPS and always the panel's own host and port: the token is never sent anywhere else."""
    panel = urlsplit((panel_url or "").strip())
    if (panel.scheme != "https" or not panel.hostname or panel.username or panel.password or panel.query or panel.fragment
            or not re.fullmatch(r"/[A-Za-z0-9_./-]*", panel.path or "/") or ".." in (panel.path or "")):
        raise PanelError("endpoint_invalid")
    origin = "https://" + panel.netloc.lower()
    if (api_url or "").strip():
        given = urlsplit(api_url.strip())
        if (given.scheme != "https" or given.netloc.lower() != panel.netloc.lower() or given.username or given.query or given.fragment
                or ".." in given.path or not re.fullmatch(r"(/[A-Za-z0-9_.-]+)*/" + re.escape(API_FILE), given.path)):
            raise PanelError("api_url_invalid")
        return [origin + given.path]
    folders = [part for part in (panel.path or "").split("/") if part][:3]
    return [origin + "".join("/" + part for part in folders[:depth]) + "/" + API_FILE for depth in range(len(folders) + 1)]


def _envelope(raw) -> dict | None:
    """The FIRST JSON document of an API reply. The installed panel pads the body with blank lines and, after some successful methods, appends a second,
    unrelated document (`{"response_code":300,"response_desc":"Unknown method"}`): that tail is not the answer and is ignored."""
    if not isinstance(raw, str):
        return None
    try:
        value, _end = json.JSONDecoder().raw_decode(raw, len(raw) - len(raw.lstrip()))
    except ValueError:
        return None
    if (isinstance(value, dict) and type(value.get("response_code")) is int and "data" in value
            and not set(value) - {"response_code", "response_desc", "data"}):
        return value
    return None


def _metrics(data) -> dict | None:
    """`serverinfo` data: one row (or a one-row list) with typed cpu, memory and disk percentages. Anything less is not a serverinfo answer."""
    if isinstance(data, list) and len(data) == 1:
        data = data[0]
    if not isinstance(data, dict):
        return None
    found = {}
    for key in ("cpu", "memory", "disk"):
        value = data.get(key)
        if type(value) not in (int, float) or not 0 <= value <= 100:
            return None
        found[key] = value
    return found


def first_connection_terms(expiry_ms: int, relative_seconds: int | None) -> tuple[str, int | None]:
    """(finishdate, days) to send for a customer. A real deadline is a plain date and no `days`. No deadline is the panel's first-connection mode (the marker date + `days`): a customer whose plan
    is a duration from the first use (a relative expiry that has not started) gets exactly that many days (rounded up, at least 1), counted by the panel from the first connection; every other
    deadline-free customer is "unlimited" = the marker + `UNLIMITED_DAYS`."""
    if expiry_ms:
        return datetime.fromtimestamp(expiry_ms / 1000, timezone.utc).date().isoformat(), None
    seconds = int(relative_seconds or 0)
    return UNLIMITED_DATE, (min(UNLIMITED_DAYS, max(1, -(-seconds // 86400))) if seconds > 0 else UNLIMITED_DAYS)


def marker_email(marker: str) -> str:
    """The recovery marker AccountingPlus writes into a user it creates (the `email` field, which `adduser` accepts). It proves, after a lost answer, that an
    account is the one just created: it is random per attempt, kept only in AccountingPlus, and never a basis to adopt an account that was already there."""
    return f"ap-{marker}@{MARKER_DOMAIN}"


@dataclass
class ApiUser:
    """One panel user as `userinfo` / `alluser` describe it. The password the panel returns is kept only to compare, never shown, stored or logged."""
    name: str
    ident: str
    enabled: bool
    finishdate: str
    multiuser: str
    traffic: str
    fields: dict = field(repr=False)
    links: dict = field(repr=False)
    days: str = ""
    startdate: str = ""


_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_LINKS = ("sshnetmod", "sshnapsternetv", "shahanak")           # the SSH-family delivery links of `userinfo`; no other protocol's link is read or kept


def _parse_user(data, expect: str | None = None) -> ApiUser:
    if not isinstance(data, dict):
        raise PanelError("api_user_schema_incompatible")
    name, ident, enable = data.get("username"), data.get("id"), data.get("enable")
    if not isinstance(name, str) or (expect is not None and name != expect):
        raise PanelError("api_username_mismatch")                   # a different spelling (even by case) is a different account
    ident = str(ident) if type(ident) in (int, str) else ""
    enabled = {"true": True, "false": False}.get(enable) if isinstance(enable, str) else enable if isinstance(enable, bool) else None
    finish = data.get("finishdate") or ""
    if not ident.isdigit() or enabled is None or not isinstance(finish, str) or (finish and not _DATE.fullmatch(finish)):
        raise PanelError("api_user_schema_incompatible")
    text = lambda key: str(data.get(key) if data.get(key) is not None else "")
    links = {key: data[key] for key in _LINKS if isinstance(data.get(key), str) and 0 < len(data[key]) <= 4096 and all(32 <= ord(c) < 127 for c in data[key])}
    start = text("startdate")
    return ApiUser(name, ident, enabled, finish, text("multiuser"), text("traffic"),
                   {key: text(key) for key in ("password", "email", "mobile", "referral", "telegramid")}, links,
                   days=text("days") if text("days").isdigit() else "", startdate=start if _DATE.fullmatch(start) else "")


class ShahanApiClient:
    """Shahan's token API (`POST apiV1/api.php?token=...`, form field `method`), as recorded on the installed panel.

    The reply is judged by its body, never by the HTTP status or by `response_code` alone: a wrong or missing token also answers HTTP 200 / response_code 200.
    Reads need the exact shapes; every write needs its exact success text. Unknown replies fail closed. The token travels in the query string (the only place
    the installed panel reads it), and is never put in an error, a log or a result.

    Ownership: AccountingPlus manages only a user it created. The proof is the panel's numeric user id, kept by AccountingPlus (`remote_id`); an existing user is
    never adopted. Writes stay refused (`api_write_unverified`) until the disposable-user test has passed on that panel (`writes_enabled`)."""

    def __init__(self, transport, panel_url: str, api_url: str = ""):
        self.transport, self.urls, self.api_url, self._health = transport, api_urls(panel_url, api_url), "", None
        self._token, self._path = "", ""
        self.writes_enabled, self.quota_ok, self._forced, self._online, self._seen = False, False, False, None, None

    # -- token

    def login_token(self, token: str) -> None:
        if not (isinstance(token, str) and TOKEN.fullmatch(token)):
            raise PanelError("api_token_format")
        for url in self.urls:
            metrics = self._serverinfo(url, token)
            if metrics is not None:
                self.api_url, self._token, self._path = url, token, urlsplit(url).path
                self._health = {"authenticated": True, "live_qualified": False, "apiUrl": url, **metrics}
                return
        raise PanelError("api_endpoint_not_found")

    def _post(self, path: str, token: str, method: str, fields: dict | None = None) -> dict | None:
        try:
            status, _data, raw = self.transport("POST", path, form={"method": method, **(fields or {})}, query={"token": token}, root=True)
        except ValueError as exc:                           # a transport error carries a fixed code, never the address
            raise PanelError(str(exc)) from None
        reply = _envelope(raw) if not 300 <= status < 400 else None
        self._seen = None if reply is not None else (status, raw if isinstance(raw, str) else "", [token, *[str(v) for v in (fields or {}).values()]])
        return reply

    def _unrecognised(self, write: bool) -> PanelError:
        """What a reply that is not an envelope was, in words and without any secret: a fault in the panel's own PHP (seen on `changepassword` of the installed panel: an
        ArgumentCountError printed as HTML with HTTP 200), a web page, or nothing."""
        status, raw, hidden = self._seen or (0, "", [])
        text = raw
        for secret in hidden:
            if secret:
                text = text.replace(secret, "")
        plain = re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", text)).strip()
        if re.search(r"Fatal error|Uncaught|Parse error|Warning:|Notice:|Stack trace", plain):
            error = PanelError("api_panel_fault")
            error.message = re.sub(r"[^A-Za-z0-9 .,:_/()'-]", "", plain)[:160]
        else:
            error = PanelError("api_write_unacknowledged" if write else "api_response_unrecognized")
            kind = "empty" if not plain else "a web page" if re.search(r"<(html|body|!doctype)", text, re.I) else "text that is not JSON"
            error.message = f"HTTP {status}, {kind}, {len(raw)} bytes"
        return error

    def _serverinfo(self, url: str, token: str) -> dict | None:
        reply = self._post(urlsplit(url).path, token, "serverinfo")
        if reply is None:
            return None                                     # not the API (404, a web page, a redirect): try the next address
        code, description = reply["response_code"], reply.get("response_desc")
        if (code, description) in NOT_ACCEPTED and isinstance(reply["data"], str):
            raise PanelError("api_token_invalid")
        if code == 300 and description == "Unknown method" and reply["data"] is False:
            raise PanelError("api_method_unsupported")
        metrics = _metrics(reply["data"]) if code == 200 else None
        if metrics is None:
            raise PanelError("api_response_unrecognized")
        return metrics

    def health(self) -> dict:
        if self._health is None:
            raise PanelError("api_token_invalid")
        return dict(self._health)

    def _call(self, method: str, fields: dict | None = None, *, write: bool = False) -> dict:
        if not self._token:
            raise PanelError("api_token_invalid")
        if write and not (self.writes_enabled or self._forced):
            raise PanelError("api_write_unverified")      # nothing is written to a panel until its disposable-user test has passed
        reply = self._post(self._path, self._token, method, fields)
        if reply is None:
            raise self._unrecognised(write)
        code, description = reply["response_code"], reply.get("response_desc")
        if (code, description) in NOT_ACCEPTED and isinstance(reply["data"], str):
            raise PanelError("api_token_invalid")
        if code == 300 and description == "Unknown method" and reply["data"] is False:
            raise PanelError("api_method_unsupported")
        if code != 200:
            error = PanelError("api_write_rejected" if write else "api_response_unrecognized")
            error.message = re.sub(r"[^A-Za-z0-9 .,:_-]", "", str(description or ""))[:60]
            raise error
        if write and (description != ACKS[method] or reply["data"] not in (True, "true", None)):
            error = PanelError("api_write_unacknowledged")
            error.message = re.sub(r"[^A-Za-z0-9 .,:_-]", "", str(description or ""))[:60]
            raise error
        return reply

    # -- reads

    def read(self, username: str) -> ApiUser | None:
        if not API_USERNAME.fullmatch(username or ""):
            raise PanelError("api_username_invalid")
        data = self._call("userinfo", {"username": username})["data"]
        if data in (None, "", [], {}, False):               # a missing user answers "user info retuned" with data null on the installed panel (an older one: an empty list)
            return None
        if isinstance(data, list):
            if len(data) != 1:
                raise PanelError("api_user_schema_incompatible")
            data = data[0]
        return _parse_user(data, username)

    def probe_read(self) -> bool:
        """The read-only customer check run at every test: userinfo of a random name that cannot exist must come back as "no such user"."""
        import secrets
        return self.read("apnx" + secrets.token_hex(8)) is None

    def list_users(self) -> list[dict]:
        """Every user of the panel for the Owner's read-only list. `alluser` also returns each user's plaintext password: it is dropped here and never leaves this function."""
        data = self._call("alluser")["data"]
        if not isinstance(data, list):
            raise PanelError("api_user_schema_incompatible")
        users = []
        for row in data[:5000]:
            if isinstance(row, dict) and isinstance(row.get("username"), str) and str(row.get("id", "")).isdigit():
                users.append({"username": row["username"], "id": str(row["id"]), "enabled": row.get("enable") in (True, "true"),
                              "finishdate": str(row.get("finishdate") or ""), "multiuser": str(row.get("multiuser") or "")})
        return users

    def renamed(self, ident: str) -> bool:
        """Is the user with this id still on the panel under another name? (Run only when the expected name is gone.)"""
        return any(user["id"] == ident for user in self.list_users())

    def online_names(self) -> set | None:
        """Usernames online now (one call per client). None when the panel's answer is not the documented list."""
        if self._online is None:
            data = self._call("online")["data"]
            data = [] if data in (None, "") else data
            self._online = {row["username"] for row in data if isinstance(row, dict) and isinstance(row.get("username"), str)} if isinstance(data, list) else False
        return None if self._online is False else self._online

    # -- writes

    def _write(self, method: str, fields: dict) -> None:
        self._call(method, fields, write=True)

    def _fields_for(self, username, password, email, devices, finishdate, traffic, extra=None) -> dict:
        fields = {"username": username, "password": password, "email": email, "multiuser": str(devices), "finishdate": finishdate}
        if traffic:
            fields["traffic"] = str(traffic)
        fields.update(extra or {})
        return fields

    def reconcile(self, username: str, password: str, *, remote_id: str, marker: str | None, finishdate: str, devices: int, enabled: bool, traffic_mb: int | None = None,
                  days: int | None = None):
        """Create or bring up to date ONE user, and prove it by reading it back. Returns (ApiUser, outcome) with outcome created | recovered | updated | unchanged.

        remote_id: "" (never created), "pending:<marker>" (a create was attempted) or the panel's numeric id (created and recorded). `marker` is the random
        value of the create attempt, saved by AccountingPlus BEFORE adduser is sent.

        `days` (new accounts only) is the panel's first-connection mode: it is sent WITH the marker date (`finishdate` must be `UNLIMITED_DATE`) and the panel then starts the account at the
        first connection and ends it `days` later. From then on the panel owns `finishdate`: it is never compared or rewritten (only `days` is kept in step). An account that has no `days`
        (made before this mode, or with a real date) keeps the old behaviour exactly: it is never given `days` here."""
        if not API_USERNAME.fullmatch(username or ""):
            raise PanelError("api_username_invalid")
        if not isinstance(password, str) or not 1 <= len(password) <= 128 or any(ord(c) < 32 for c in password):
            raise PanelError("api_password_invalid")
        if not _DATE.fullmatch(finishdate or "") or type(devices) is not int or not 1 <= devices <= 100 or type(enabled) is not bool:
            raise PanelError("api_request_invalid")
        if days is not None and (type(days) is not int or not 1 <= days <= UNLIMITED_DAYS or finishdate != UNLIMITED_DATE):
            raise PanelError("api_request_invalid")                # `days` belongs only with the first-connection marker, never with a real date
        known = remote_id if remote_id and remote_id.isdigit() else None
        row, outcome = self.read(username), "unchanged"
        if known:
            if row is None:                                    # deleted (or renamed) on the panel: never re-created silently
                raise PanelError("remote_user_renamed" if self.renamed(known) else "remote_user_missing")
            if row.ident != known:                             # the name now belongs to a different account
                raise PanelError("remote_ownership_mismatch")
        elif row is None:
            if not marker:
                raise PanelError("api_marker_required")
            self._write("adduser", self._fields_for(username, password, marker_email(marker), devices, finishdate, traffic_mb, {"days": str(days)} if days is not None else None))
            row, outcome = self.read(username), "created"
            if row is None:
                raise PanelError("api_create_unverified")
            if days is not None and row.days != str(days):
                raise PanelError("api_readback_mismatch")           # a panel that drops `days` would leave an account that never starts and never ends: not accepted
        elif marker and row.fields.get("email") == marker_email(marker):
            outcome = "recovered"                              # our create whose answer was lost: the random marker is in the account
        else:
            raise PanelError("remote_username_unowned")       # an account that was already there is never taken over
        edits = {}
        owned = days is not None and bool(row.days)                  # a first-connection account (the panel moves its `finishdate` itself at the first connection)
        want_finish = finishdate
        if owned:
            # waiting: the marker date. Started: the day it started + `days` (what the panel itself computed, so no write when it is already so; one that was given a real date meanwhile goes back).
            want_finish = (date.fromisoformat(row.startdate) + timedelta(days=days)).isoformat() if row.startdate else UNLIMITED_DATE
            # `days` itself is fixed when the account is created: the installed panel's `edituser` ignores it (proved live: the new finishdate was applied, days stayed). After the start a
            # different duration is therefore applied through `finishdate`; before the start it cannot be changed through the API and the account keeps the days it was created with.
        elif finishdate == UNLIMITED_DATE and row.startdate and row.finishdate >= FAR_FUTURE_DATE:
            # An account made before the first-connection mode (no `days`) that already started and was given a far date (the Owner's fix for `ramin`, whose UI said "not started" while its
            # finishdate was the marker): that IS unlimited, and the sync must not put the marker back.
            want_finish = row.finishdate
        if row.multiuser != str(devices):
            edits["multiuser"] = str(devices)
        if row.finishdate != want_finish:
            edits["finishdate"] = want_finish
        if traffic_mb and row.traffic != str(traffic_mb):
            edits["traffic"] = str(traffic_mb)
        if row.fields["password"] and row.fields["password"] != password:
            edits["password"] = True                         # a password change goes through edituser: the panel's own `changepassword` crashes (a PHP fault, the password stays unchanged)
        if edits:
            # the whole record goes back (what the panel holds, with the changes), so nothing the panel keeps is blanked by an edit
            keep = {key: row.fields[key] for key in ("email", "mobile", "referral", "telegramid") if row.fields[key]}
            if row.days:
                keep["days"] = row.days                              # the record goes back whole (the panel ignores `days` in an edit, but nothing is blanked)
            record = self._fields_for(username, password, keep.pop("email", ""), edits.get("multiuser", row.multiuser), edits.get("finishdate", row.finishdate),
                                      edits.get("traffic", row.traffic), keep)         # `edits` only decides THAT an edit is sent; the record is always the whole, desired one
            if not record["email"]:
                del record["email"]
            self._write("edituser", record)
            outcome = outcome if outcome != "unchanged" else "updated"
        if row.enabled != enabled:
            self._write("unsuspenduser" if enabled else "suspenduser", {"username": username})
            outcome = outcome if outcome != "unchanged" else "updated"
        if outcome == "unchanged":
            return row, outcome
        after = self.read(username)
        if (after is None or after.ident != row.ident or after.enabled != enabled or after.multiuser != str(devices) or after.finishdate != want_finish
                or (traffic_mb and after.traffic != str(traffic_mb)) or (after.fields["password"] and after.fields["password"] != password)):
            raise PanelError("api_readback_mismatch")
        return after, outcome

    def remove(self, username: str, remote_id: str) -> bool:
        """Delete ONE user AccountingPlus created, by the id it recorded (or, for an unconfirmed create, its marker). A user that is not there is already done."""
        row = self.read(username)
        if row is None:
            return False
        marker = remote_id[len("pending:"):] if (remote_id or "").startswith("pending:") else None
        if not ((remote_id and remote_id.isdigit() and row.ident == remote_id) or (marker and row.fields.get("email") == marker_email(marker))):
            raise PanelError("remote_ownership_mismatch")
        self._write("deleteuser", {"username": username})
        if self.read(username) is not None:
            raise PanelError("api_delete_unverified")
        return True

    def subscription_links(self, row: ApiUser) -> list[str]:
        """The panel's own SSH delivery links for this user (from userinfo): nothing is invented."""
        return [row.links[key] for key in _LINKS if key in row.links]

    # -- the disposable-user test

    def canary(self, name: str, marker: str, today, password: str, login_check=None) -> dict:
        """One disposable user, through the whole life cycle, always removed again. Proves what no read-only call can: that this panel really creates, edits,
        changes a password for, suspends and deletes a user, stores the ownership marker, honours the traffic unit (MB), and does not change an account when the
        same name is created again. It STOPS AT THE FIRST FAILED STEP (the rest are "skipped") and goes straight to the removal.

        `login_check(name, password)` is optional and supplied by the caller: True (that password logs in), False (it does not) or None (cannot tell). With it the
        password change is proved where it matters, not only in what the panel reports. Returns {"ok", "steps", "details", "marker", "quota", "username", "cleaned"}."""
        from datetime import timedelta
        steps, details, notes = {}, {}, {"marker": False, "quota": False}
        self._forced = True
        new_password = password + "A1"
        end1, end2 = (today + timedelta(days=2)).isoformat(), (today + timedelta(days=3)).isoformat()
        state = {}

        def expect(condition, code):
            if not condition:
                raise PanelError(code)

        def check(candidate, wanted, code):
            if login_check is not None:
                answer = login_check(name, candidate)
                expect(answer is None or answer is wanted, code)

        def preflight():
            expect(self.read(name) is None, "remote_username_unowned")

        def create():
            self._write("adduser", self._fields_for(name, password, marker_email(marker), 1, end1, 1024))
            state["created"] = True
            row = self.read(name)
            expect(row is not None, "api_create_unverified")
            state["row"] = row
            expect(row.enabled and row.multiuser == "1" and row.finishdate == end1 and row.fields["password"] in ("", password), "api_readback_mismatch")
            notes["marker"] = row.fields.get("email") == marker_email(marker)
            notes["quota"] = row.traffic == "1024"
            expect(notes["marker"], "marker_not_stored")
            check(password, True, "login_not_effective")

        def duplicate():
            # a second create of an existing name must never change that account (a refusal is the good answer; an ignored request is acceptable)
            before = self.read(name)
            try:
                self._write("adduser", self._fields_for(name, password + "x", marker_email(marker), 1, end1, 1024))
            except PanelError:
                pass
            after = self.read(name)
            same = (before is not None and after is not None and before.ident == after.ident and before.enabled == after.enabled and before.multiuser == after.multiuser
                    and before.finishdate == after.finishdate and before.traffic == after.traffic and before.fields["email"] == after.fields["email"]
                    and before.fields["password"] == after.fields["password"])
            expect(same, "duplicate_create_overwrote")

        def edit():
            row = state["row"]
            keep = {key: row.fields[key] for key in ("mobile", "referral", "telegramid") if row.fields[key]}
            self._write("edituser", self._fields_for(name, password, row.fields["email"], 2, end2, 1024, keep))
            after = self.read(name)
            expect(after is not None and after.ident == row.ident and after.multiuser == "2" and after.finishdate == end2 and after.fields["email"] == row.fields["email"],
                   "api_readback_mismatch")

        def password_change():
            row = state["row"]
            keep = {key: row.fields[key] for key in ("mobile", "referral", "telegramid") if row.fields[key]}
            self._write("edituser", self._fields_for(name, new_password, row.fields["email"], 2, end2, 1024, keep))      # edituser: the panel's changepassword crashes
            after = self.read(name)
            expect(after is not None and after.ident == row.ident and after.fields["password"] == new_password, "password_not_changed")     # read back, strictly
            check(new_password, True, "login_not_effective")
            check(password, False, "old_password_still_works")

        def suspend():
            self._write("suspenduser", {"username": name})
            after = self.read(name)
            expect(after is not None and not after.enabled, "api_readback_mismatch")

        def unsuspend():
            self._write("unsuspenduser", {"username": name})
            after = self.read(name)
            expect(after is not None and after.enabled, "api_readback_mismatch")

        def reads():
            self.list_users()
            self.online_names()

        order = (("preflight", preflight), ("create", create), ("duplicate_refused", duplicate), ("edit", edit), ("password_change", password_change),
                 ("suspend", suspend), ("unsuspend", unsuspend), ("list_online", reads))
        failed = False
        try:
            for label, work in order:
                if failed:
                    steps[label] = "skipped"
                    continue
                try:
                    work()
                    steps[label] = "ok"
                except ValueError as exc:                            # PanelError is a ValueError
                    failed, steps[label] = True, "failed:" + str(exc)
                    if getattr(exc, "message", ""):
                        details[label] = exc.message
        finally:
            left, removed = False, False
            try:
                row = self.read(name)
                if row is not None and (row.fields.get("email") == marker_email(marker) or (state.get("row") is not None and row.ident == state["row"].ident)):
                    self._write("deleteuser", {"username": name})          # only the account this test made (its marker or its id)
                    left = self.read(name) is not None
                    removed = not left
            except ValueError:
                left = True
            steps["delete"] = "failed:canary_cleanup_failed" if left else ("ok" if removed else "skipped")
            cleaned = not left
            self._forced = False
        ok = all(value == "ok" for value in steps.values())
        return {"ok": ok, "steps": steps, "details": details, "marker": notes["marker"], "quota": notes["quota"], "username": name, "cleaned": cleaned}
