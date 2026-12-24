"""3x-ui / Sanaei panel contract, adapted from the qualified classic adapter.

The HTTP paths match the live-confirmed classic client: CSRF login, server
status, inbound list, client read, traffic read, and inbound create/update.
Traffic-quota enforcement on the panel was observed as fields only, so it is
not offered. Nothing here is live-qualified for AccountingPlus: a fake
transport can exercise the contract.
"""

from contextlib import contextmanager
import json
import re
import uuid
from urllib.parse import quote

LINK_SCHEMES = {"vless": "vless://", "vmess": "vmess://", "trojan": "trojan://", "shadowsocks": "ss://"}

CAPABILITIES = {
    "protocols": ["vless", "vmess", "trojan", "shadowsocks"],
    "operations": [
        "register", "test", "health", "inbounds", "manual_inbound", "selected_inbound", "provision", "edit",
        "suspend", "reactivate", "subscription", "usage", "readback", "traffic_limit", "egress_route",
    ],
    "unavailable": ["traffic_quota_enforcement", "shared_quota"],
    "live_qualified": False,
}


class PanelError(ValueError):
    """`str(error)` is the stable code. `message` is what the panel itself said (its `msg`, shortened; never a request body or a credential), so a rejection can be diagnosed on the real panel."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(code)
        self.message = str(message or "")[:160]


def _said(data) -> str:
    return str((data or {}).get("msg") or "") if isinstance(data, dict) else ""


INT_FIELDS = ("limitIp", "totalGB", "expiryTime", "reset", "tgId")
IDENTITY_FIELDS = ("uuid", "password", "auth", "subId", "comment")          # what makes it THIS client for its devices and for us: an update must never change them


def _same_identity(key: str, before, after) -> bool:
    """One identity field before and after an update. A panel that returns "" for a field it did not have, or a differently cased UUID, has not re-keyed anybody."""
    left, right = ("" if before is None else before), ("" if after is None else after)
    if key == "uuid" and isinstance(left, str) and isinstance(right, str):
        return left.strip().lower() == right.strip().lower()
    return left == right


def identity_changes(before: dict, after: dict) -> list[str]:
    """The identity fields (names only) whose value differs between two reads of the same client. Empty: the identity is intact."""
    return [key for key in IDENTITY_FIELDS if key in before and not _same_identity(key, before.get(key), after.get(key))]


def update_model(record_client: dict) -> dict:
    """What `POST /panel/api/clients/update/{email}` binds, built from what `GET /panel/api/clients/get/{email}` returned.

    The panel's GET answers with its database row; its update binds the xray client model. Same data, different types (3x-ui 3.x, the reason for "cannot unmarshal number into Go struct field .id of
    type string" on the real panel): the row's numeric `id` is NOT the client id, which is the row's `uuid` and is called `id` in the model; numbers may arrive as strings; `allowedIPs` is a
    list in the model and a string in the row; an empty `reverse` is nothing. Fields are carried over, never dropped, because a partial body can reset the ones it omits (the ownership
    comment, the uuid, limits). The caller proves afterwards that the identity fields did not change."""
    body = dict(record_client)
    uuid_value = body.get("uuid")
    if isinstance(uuid_value, str) and uuid_value:
        body["id"] = uuid_value
    elif not isinstance(body.get("id"), str):
        body.pop("id", None)                                    # a numeric row id is not a client id: sending it as one would rename the client
    for key in INT_FIELDS:
        value = body.get(key)
        if isinstance(value, str):
            text = value.strip()
            body[key] = int(text) if text.lstrip("-").isdigit() else 0
        elif isinstance(value, float):
            body[key] = int(value)
    ips = body.get("allowedIPs")
    if isinstance(ips, str):
        body["allowedIPs"] = [part.strip() for part in ips.split(",") if part.strip()]
    elif ips is None and "allowedIPs" in body:
        body["allowedIPs"] = []
    reverse = body.get("reverse")
    if isinstance(reverse, str):
        text = reverse.strip()
        try:
            body["reverse"] = json.loads(text) if text else None
        except ValueError:
            body["reverse"] = None
    return body


TLS_REQUIRED = frozenset({"trojan"})        # Xray's client core refuses a Trojan outbound without TLS, so such an inbound would never connect
OWNED = ("ap-", "acct-")             # inbounds AccountingPlus made; anything else on the panel is read-only to us
MANUAL = "ap-"
NETWORKS = ("tcp", "ws")


def _object(value) -> dict:
    if isinstance(value, dict):
        return value
    try:
        loaded = json.loads(value) if value else {}
    except (TypeError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def tls_stream(network: str, domain: str, certificate: str, key: str, name: str = "") -> dict:
    """streamSettings for an inbound served with a certificate on this server (files read by Xray; nothing secret passes through the panel)."""
    stream = {"network": network, "security": "tls", "tlsSettings": {
        "serverName": domain, "minVersion": "1.2", "maxVersion": "1.3", "cipherSuites": "", "rejectUnknownSni": False,
        "disableSystemRoot": False, "enableSessionResumption": False, "alpn": ["h2", "http/1.1"],
        "certificates": [{"certificateFile": certificate, "keyFile": key, "oneTimeLoading": False, "usage": "encipherment",
                          "buildChain": False}],
        "settings": {"allowInsecure": False, "fingerprint": "chrome"}}}
    if network == "ws":
        stream["wsSettings"] = {"path": "/" + name, "headers": {}}
    return stream


def _json_text(value) -> str:
    """The panel stores settings, stream settings and sniffing as JSON text; 3.9 lists them as objects."""
    return value if isinstance(value, str) else json.dumps(value if value is not None else {})


def summarize(row: dict) -> dict:
    """What the Owner may see of an inbound: never its settings or stream settings (they carry client ids and keys)."""
    stream, settings = _object(row.get("streamSettings")), _object(row.get("settings"))
    remark = str(row.get("remark") or "")
    return {"id": str(row.get("id")), "remark": remark, "protocol": row.get("protocol"), "port": row.get("port"),
            "enable": bool(row.get("enable")), "tag": row.get("tag") or "", "listen": row.get("listen") or "",
            "network": stream.get("network", ""), "security": stream.get("security", ""),
            "clients": len(settings.get("clients") or []), "up": int(row.get("up") or 0), "down": int(row.get("down") or 0),
            "owned": remark.startswith(OWNED), "manual": remark.startswith(MANUAL),
            "tls_domain": (stream.get("tlsSettings") or {}).get("serverName", "") if stream.get("security") == "tls" else "",
            "tls_certificate": ((stream.get("tlsSettings") or {}).get("certificates") or [{}])[0].get("certificateFile", "")
            if stream.get("security") == "tls" else ""}


def online_state(last_online_ms, now_ms: int) -> str:
    """Panel lastOnline is presence evidence. Absence is unknown, not offline."""
    if not isinstance(last_online_ms, int) or last_online_ms <= 0:
        return "unknown"
    if last_online_ms > now_ms + 5000:
        return "unknown"
    if now_ms - last_online_ms <= 90_000:
        return "online"
    return "idle_unproven"


class SanaeiClient:
    def __init__(self, transport):
        self.transport = transport
        self._csrf = ""
        self._batch = False
        self._listed = None
        self._observations = {}
        self._readbacks = {}

    @contextmanager
    def batch(self):
        """One coherent operation: reuse inventory/traffic, but never skip write readback."""
        self._batch = True
        try:
            yield self
        finally:
            self._batch = False
            self._listed = None
            self._observations.clear()
            self._readbacks.clear()

    def login(self, username: str, password: str) -> None:
        status, _data, raw = self.transport("GET", "/")
        if status != 200:
            raise PanelError("provider_unreachable")
        marker = 'csrf-token" content="'
        start = raw.find(marker)
        if start < 0:
            raise PanelError("csrf_token_not_found")
        start += len(marker)
        self._csrf = raw[start:raw.find('"', start)]
        status, data, _raw = self.transport(
            "POST", "/login", form={"username": username, "password": password},
            headers={"X-CSRF-Token": self._csrf},
        )
        if status != 200 or not data.get("success"):
            raise PanelError("authentication_failed")

    def health(self) -> dict:
        data = self._ok("GET", "/panel/api/server/status")
        return data.get("obj") or {}

    def inbounds(self) -> list:
        if self._batch and self._listed is not None:
            return self._listed
        data = self._ok("GET", "/panel/api/inbounds/list")
        rows = data.get("obj") or []
        if self._batch:
            self._listed = rows
        return rows

    def observe(self, email: str, *, require_traffic=False) -> dict:
        client = self._readbacks.get(email) if self._batch else None
        if client is None:
            client = self._ok("GET", "/panel/api/clients/get/" + quote(email, safe="")).get("obj", {}).get("client") or {}
        traffic = self._observations.get(email) if self._batch else None
        if traffic is None:
            traffic = self.transport("GET", "/panel/api/clients/traffic/" + quote(email, safe=""))[1]
            if self._batch:
                self._observations[email] = traffic
        usage = traffic.get("obj") if traffic.get("success") else None
        if require_traffic and (not traffic.get("success") or (usage is not None and not isinstance(usage, dict))):
            raise PanelError("panel_presence_unavailable")
        usage = usage or {}
        return {
            "email": email,
            "enabled": bool(client.get("enable")),
            "expiry_ms": client.get("expiryTime"),
            "limit_bytes": client.get("totalGB"),
            "up": usage.get("up"),
            "down": usage.get("down"),
            "last_online": usage.get("lastOnline"),
            "live_qualified": False,
        }

    def provision(self, account_id: str, protocol: str, enabled: bool, expiry_ms: int, username: str, limit_bytes: int | None = None) -> str:
        if protocol not in CAPABILITIES["protocols"]:
            raise PanelError("unsupported_protocol")
        if protocol in TLS_REQUIRED:
            raise PanelError("protocol_requires_tls_inbound")           # a dedicated inbound has no certificate; use a shared TLS inbound
        remark = "acct-" + account_id
        listed = self.inbounds()
        current = next((row for row in listed if row.get("remark") == remark), None)
        if current is None:
            used = {row.get("port") for row in listed}
            port = next(candidate for candidate in range(20000, 20100) if candidate not in used)
            settings = self._settings(protocol, enabled, expiry_ms, username, limit_bytes)
            body = {
                "enable": enabled, "remark": remark, "listen": "", "port": port, "protocol": protocol,
                "expiryTime": expiry_ms, "total": 0, "settings": json.dumps(settings),
                "streamSettings": json.dumps({"network": "tcp", "security": "none"}),
                "sniffing": json.dumps({"enabled": True, "destOverride": ["http", "tls"]}),
            }
            self._ok("POST", "/panel/api/inbounds/add", json_body=body)
            return "created"
        client = _object(current.get("settings"))["clients"][0]        # 3x-ui 3.9 lists settings as an object, older panels as a string
        changes = {"enable": enabled, "expiryTime": expiry_ms}
        if limit_bytes is not None:
            changes["totalGB"] = int(limit_bytes)
        self._ok("POST", "/panel/api/clients/update/" + client["email"], json_body=dict(client, **changes))
        return "updated"

    def _settings(self, protocol: str, enabled: bool, expiry_ms: int, username: str, limit_bytes: int | None = None) -> dict:
        client = {"email": username, "enable": enabled, "expiryTime": expiry_ms}
        if limit_bytes is not None:
            client["totalGB"] = int(limit_bytes)
        if protocol in {"vless", "vmess"}:
            client["id"] = str(uuid.uuid4())
        if protocol == "vmess":
            client["alterId"] = 0
        if protocol == "trojan":
            client["password"] = str(uuid.uuid4())
        if protocol == "shadowsocks":
            return {"clients": [client], "method": "aes-256-gcm", "network": "tcp,udp"}
        settings = {"clients": [client]}
        if protocol == "vless":
            settings.update(self._vless_encryption())
            settings.pop("fallbacks", None)
        return settings

    def _vless_encryption(self) -> dict:
        data = self._ok("GET", "/panel/api/server/getNewVlessEnc")
        auths = (data.get("obj") or {}).get("auths") or []
        for auth in auths:
            if not isinstance(auth, dict) or auth.get("id") != "x25519":
                continue
            pair = {key: auth.get(key) for key in ("decryption", "encryption")}
            if all(isinstance(value, str) and value.startswith("mlkem768x25519plus.") for value in pair.values()):
                return pair
        raise PanelError("vless_encryption_unavailable")

    def remove_remote(self, email: str, remark: str) -> str:
        listed = self.inbounds()
        owned = next((row for row in listed if row.get("remark") == remark), None)
        status, data, _raw = self.transport(
            "POST", "/panel/api/clients/del/" + quote(email, safe=""),
            headers={"X-CSRF-Token": self._csrf},
        )
        message = str((data or {}).get("msg") or "").lower()
        if status != 200 or not (data or {}).get("success"):
            if "not found" not in message:
                raise PanelError("panel_rejected")
        if owned and owned.get("id") is not None:
            self._ok("POST", "/panel/api/inbounds/del/" + str(owned["id"]))
        return "removed"

    def inbound_summaries(self) -> list[dict]:
        return [summarize(row) for row in self.inbounds()]

    def add_inbound(self, protocol: str, port: int, name: str, network: str = "tcp", tls: dict | None = None) -> dict:
        """A manual inbound (remark ap-<name>), no clients yet; customers are added to it by assignment. `tls` is
        {"domain", "certificate", "key"} (files on the panel's server); a protocol that needs TLS is refused without it."""
        if protocol not in CAPABILITIES["protocols"]:
            raise PanelError("unsupported_protocol")
        if network not in NETWORKS:
            raise PanelError("unsupported_network")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", name or "") or not isinstance(port, int) or not 1 <= port <= 65535:
            raise PanelError("inbound_invalid")
        if protocol in TLS_REQUIRED and not tls:
            raise PanelError("protocol_requires_tls_inbound")
        remark = MANUAL + name
        listed = self.inbounds()
        if any(row.get("port") == port for row in listed):
            raise PanelError("port_in_use")
        if any(row.get("remark") == remark for row in listed):
            raise PanelError("name_in_use")
        settings = {"clients": []}
        if protocol == "vless":
            settings.update(self._vless_encryption())
            settings.pop("fallbacks", None)
        if protocol == "shadowsocks":
            settings.update(method="aes-256-gcm", network="tcp,udp")
        stream = {"network": network, "security": "none"}
        if network == "ws":
            stream["wsSettings"] = {"path": "/" + name, "headers": {}}
        if tls:
            stream = tls_stream(network, tls["domain"], tls["certificate"], tls["key"], name)
        self._ok("POST", "/panel/api/inbounds/add", json_body={
            "enable": True, "remark": remark, "listen": "", "port": port, "protocol": protocol, "expiryTime": 0, "total": 0,
            "settings": json.dumps(settings), "streamSettings": json.dumps(stream),
            "sniffing": json.dumps({"enabled": True, "destOverride": ["http", "tls"]})})
        made = next((row for row in self.inbounds() if row.get("remark") == remark), None)
        if made is None:
            raise PanelError("inbound_readback_failed")
        return summarize(made)

    def set_inbound_tls(self, inbound_id, tls: dict) -> str:
        """Serve an existing inbound of ours with a certificate, keeping its id, port, clients and routing tag. Reads the inbound back and
        puts the old stream settings back if the panel did not keep the new ones or lost a client. Returns 'updated' or 'unchanged'."""
        row = next((r for r in self.inbounds() if str(r.get("id")) == str(inbound_id)), None)
        if row is None:
            raise PanelError("inbound_missing")
        old_stream = _object(row.get("streamSettings"))
        new_stream = tls_stream(old_stream.get("network") or "tcp", tls["domain"], tls["certificate"], tls["key"],
                                str(row.get("remark") or "")[len(MANUAL):])
        if old_stream == new_stream:
            return "unchanged"
        clients_before = len(_object(row.get("settings")).get("clients") or [])
        self._update_inbound(row, new_stream)
        after = next((r for r in self.inbounds() if str(r.get("id")) == str(inbound_id)), None)
        kept = after is not None and _object(after.get("streamSettings")) == new_stream \
            and len(_object(after.get("settings")).get("clients") or []) == clients_before
        if not kept:
            self._update_inbound(row, old_stream)                      # put back what was there; the failure is reported either way
            raise PanelError("inbound_tls_readback_failed")
        return "updated"

    def _update_inbound(self, row: dict, stream: dict) -> None:
        body = {key: row[key] for key in ("enable", "remark", "listen", "port", "protocol", "expiryTime", "total") if key in row}
        body.update(up=row.get("up", 0), down=row.get("down", 0), settings=_json_text(row.get("settings")),
                    streamSettings=json.dumps(stream), sniffing=_json_text(row.get("sniffing")))
        self._ok("POST", "/panel/api/inbounds/update/" + str(row["id"]), json_body=body)

    def delete_inbound(self, inbound_id) -> None:
        self._ok("POST", "/panel/api/inbounds/del/" + str(inbound_id))

    def client_record(self, email: str) -> dict | None:
        """The panel's record for one client email ({client, inboundIds}), or None when there is none."""
        status, data, _raw = self.transport("GET", "/panel/api/clients/get/" + quote(email, safe=""), headers={"X-CSRF-Token": self._csrf})
        if status == 200 and data.get("success") and isinstance(data.get("obj"), dict):
            return data["obj"]
        message = str(data.get("msg") or "").lower()
        if status == 404 or (status == 200 and not data.get("success") and ("not found" in message or not data.get("obj"))):
            return None
        raise PanelError("panel_rejected", f"get http {status}: {_said(data)}")

    def ensure_client(self, email: str, inbound_id, enabled: bool, expiry_ms: int, limit_bytes: int | None, marker: str, *, owned_inbounds=None) -> str:
        """Put one customer's client into a chosen inbound, and prove it. A client that is not ours is never taken over."""
        if not any(str(row.get("id")) == str(inbound_id) for row in self.inbounds()):
            raise PanelError("inbound_missing")
        quoted = quote(email, safe="")
        record = self.client_record(email)
        if owned_inbounds is not None and (not record or {str(value) for value in record.get("inboundIds", [])} != owned_inbounds):
            raise PanelError("remote_ownership_mismatch")
        if record is None:
            client = {"email": email, "comment": marker, "enable": enabled, "expiryTime": expiry_ms,
                      "totalGB": int(limit_bytes or 0), "subId": uuid.uuid4().hex[:16]}
            self._ok("POST", "/panel/api/clients/add", json_body={"client": client, "inboundIds": [int(inbound_id)]})
            outcome = "created"
        else:
            client = record.get("client") or {}
            if client.get("comment") != marker:
                raise PanelError("remote_ownership_mismatch")
            changes = {"enable": enabled, "expiryTime": expiry_ms}
            if limit_bytes is not None:
                changes["totalGB"] = int(limit_bytes)
            wanted = dict(client, **changes)
            outcome = "unchanged"
            if wanted != client:
                body = update_model(wanted)
                try:
                    self._ok("POST", "/panel/api/clients/update/" + quoted, json_body=body)
                except PanelError as first:
                    if str(first) != "panel_rejected":
                        raise
                    # A newer panel may bind the same envelope as `add` ({client, inboundIds}) instead of the bare client: try it once before giving up, and report what the panel said to both.
                    try:
                        self._ok("POST", "/panel/api/clients/update/" + quoted, json_body={"client": body, "inboundIds": [int(i) for i in record.get("inboundIds", [])]})
                    except PanelError as second:
                        raise PanelError("panel_rejected", f"update bare: {first.message} || update envelope: {second.message}") from second
                outcome = "updated"
            if int(inbound_id) not in {int(i) for i in record.get("inboundIds", [])}:
                self._ok("POST", "/panel/api/clients/" + quoted + "/attach", json_body={"inboundIds": [int(inbound_id)]})
                outcome = "updated"
        after = self.client_record(email)
        got = (after or {}).get("client") or {}
        if record is not None:
            changed = identity_changes(record.get("client") or {}, got)
            if changed:
                # An update must never re-key a customer's devices or drop our ownership marker. This is application-side: it compares the client the panel returned just before our
                # update with the one it returns just after. Only the NAMES of the fields travel in the message (never a value), so the Owner can see what the panel rewrote.
                raise PanelError("client_identity_changed", "fields: " + ", ".join(changed))
        if (after is None or bool(got.get("enable")) != enabled or got.get("expiryTime", 0) != expiry_ms
                or int(inbound_id) not in {int(i) for i in after.get("inboundIds", [])}
                or (limit_bytes is not None and int(got.get("totalGB") or 0) != int(limit_bytes))):
            raise PanelError("client_readback_failed")
        if self._batch:
            self._readbacks[email] = got
        return outcome

    def adopt_client(self, email: str, inbound_id, client: dict, marker: str) -> str:
        """Create a client with a GIVEN identity (a migration or a restore): the uuid / password / auth / subscription id of `client` are kept, never regenerated, so the customer's
        devices keep working. `client` is the xray client model as it sits in an inbound's settings (`id` is the uuid). A client of that email that is already on the panel is only
        accepted when it carries our marker and the same identity ("present": a retry after an interruption); a foreign one is never taken over. The result is read back and the identity
        proven equal; if the panel changed it, what was created here is removed again and the item fails. Returns "created" or "present"."""
        if not any(str(row.get("id")) == str(inbound_id) for row in self.inbounds()):
            raise PanelError("inbound_missing")
        wanted = {"uuid": client.get("id") or client.get("uuid"), "password": client.get("password"), "auth": client.get("auth"), "subId": client.get("subId"), "comment": marker}
        record = self.client_record(email)
        if record is not None:
            got = record.get("client") or {}
            if got.get("comment") != marker:
                raise PanelError("remote_ownership_mismatch")
            if identity_changes({k: v for k, v in wanted.items() if v is not None}, got):
                raise PanelError("duplicate_client_different_identity")
            if int(inbound_id) not in {int(i) for i in record.get("inboundIds", [])}:
                self._ok("POST", "/panel/api/clients/" + quote(email, safe="") + "/attach", json_body={"inboundIds": [int(inbound_id)]})
            return "present"
        body = {k: v for k, v in client.items() if k != "uuid"}
        body["comment"] = marker
        body["email"] = email
        self._ok("POST", "/panel/api/clients/add", json_body={"client": body, "inboundIds": [int(inbound_id)]})
        after = self.client_record(email)
        got = (after or {}).get("client") or {}
        if after is None or identity_changes({k: v for k, v in wanted.items() if v is not None}, got):
            if after is not None:
                try:
                    self._ok("POST", "/panel/api/clients/del/" + quote(email, safe=""))          # only what this call just created
                except PanelError:
                    pass
            raise PanelError("client_identity_changed", "fields: " + ", ".join(identity_changes({k: v for k, v in wanted.items() if v is not None}, got) or ["missing"]))
        return "created"

    def adopt_dedicated(self, remark: str, definition: dict, client: dict, marker: str) -> str:
        """Re-create an account's own inbound (`acct-<id>`, one client) from its saved definition with the saved client identity. Returns the new inbound id. The port is the saved one when
        free, else the next free one in the range this deployment uses; the stream settings, sniffing and the client's identity are kept."""
        listed = self.inbounds()
        current = next((row for row in listed if row.get("remark") == remark), None)
        if current is not None:
            return str(current["id"])
        used = {row.get("port") for row in listed}
        port = definition.get("port") if definition.get("port") not in used else next(c for c in range(20000, 20100) if c not in used)
        settings = dict(_object(definition.get("settings")))
        settings["clients"] = [dict(client, comment=marker)]
        body = {"enable": bool(definition.get("enable", True)), "remark": remark, "listen": definition.get("listen", ""), "port": port, "protocol": definition["protocol"],
                "expiryTime": definition.get("expiryTime", 0), "total": definition.get("total", 0), "settings": json.dumps(settings),
                "streamSettings": _json_text(definition.get("streamSettings")) or json.dumps({"network": "tcp", "security": "none"}),
                "sniffing": _json_text(definition.get("sniffing")) or json.dumps({"enabled": True, "destOverride": ["http", "tls"]})}
        self._ok("POST", "/panel/api/inbounds/add", json_body=body)
        made = next((row for row in self.inbounds() if row.get("remark") == remark), None)
        if made is None:
            raise PanelError("inbound_readback_failed")
        return str(made["id"])

    def client_shape(self, email: str) -> dict:
        """Diagnostics only: the SHAPE of the panel's record of one client (field names and value types, plus the few values that are not secrets). Never the uuid, password, auth or subId."""
        record = self.client_record(email)
        if record is None:
            return {"found": False}
        client = record.get("client") or {}
        plain = ("enable", "expiryTime", "totalGB", "limitIp", "reset", "flow", "comment")
        return {"found": True, "inboundIds": [int(i) for i in record.get("inboundIds", [])],
                "types": {key: type(value).__name__ for key, value in sorted(client.items())},
                "values": {key: client.get(key) for key in plain if key in client},
                "record_keys": sorted(key for key in record if key != "client")}

    def delete_client(self, email: str, marker: str) -> str:
        record = self.client_record(email)
        if record is None:
            return "absent"
        if (record.get("client") or {}).get("comment") != marker:
            raise PanelError("remote_ownership_mismatch")
        self._ok("POST", "/panel/api/clients/del/" + quote(email, safe=""))
        return "removed"

    def inbound_of(self, account_id: str) -> dict | None:
        """The account's own inbound (identified by its remark), or None."""
        return next((row for row in self.inbounds() if row.get("remark") == "acct-" + account_id), None)

    def set_inbound_enabled(self, inbound_id, enabled: bool) -> None:
        self._ok("POST", "/panel/api/inbounds/setEnable/" + str(inbound_id), json_body={"enable": bool(enabled)})

    def xray_template(self) -> dict:
        """The panel's Xray settings: {"xraySetting": {...}, "outboundTestUrl": str}. Mounted under /panel/api on 3.8+."""
        body = self._ok("POST", "/panel/api/xray/").get("obj")
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except ValueError:
                raise PanelError("egress_template_incompatible") from None
        if not isinstance(body, dict) or not isinstance(body.get("xraySetting"), dict):
            raise PanelError("egress_template_incompatible")
        return body

    def update_xray(self, transform) -> bool:
        """Read the template, apply `transform`, write it back only when it changed, then prove the write by reading it again.

        `transform` must be idempotent (applying it to its own result changes nothing); that is the read-back check.
        Returns whether the panel was written. A ValueError from `transform` (an ownership conflict) is not swallowed.
        """
        before = self.xray_template()
        desired = transform(before["xraySetting"])
        if desired == before["xraySetting"]:
            return False
        status, data, _raw = self.transport(
            "POST", "/panel/api/xray/update",
            form={"xraySetting": json.dumps(desired), "outboundTestUrl": before.get("outboundTestUrl", "")},
            headers={"X-CSRF-Token": self._csrf})
        if status != 200 or not data.get("success"):
            raise PanelError("egress_template_rejected")
        after = self.xray_template()["xraySetting"]
        if transform(after) != after:
            raise PanelError("egress_readback_mismatch")
        return True

    def subscription(self, email: str, protocol: str = "") -> str:
        """The client's link. 3x-ui 3.9 answers with a list, one link per inbound the client is on; the one wanted is the link
        of `protocol` (never another protocol's link), or the first when no protocol is asked for."""
        _status, data, _raw = self.transport("GET", "/panel/api/clients/links/" + quote(email, safe=""))
        if not data.get("success"):
            raise PanelError("subscription_unavailable")
        obj = data.get("obj")
        if isinstance(obj, list):
            links = [item.strip() for item in obj if isinstance(item, str) and item.strip()]
            scheme = LINK_SCHEMES.get(protocol, "")
            obj = next((link for link in links if link.startswith(scheme)), "") if scheme else (links[0] if links else "")
        return str(obj or "").strip()

    def _ok(self, method: str, path: str, json_body=None) -> dict:
        if method != "GET" and "/inbounds/" in path:
            self._listed = None
        status, data, _raw = self.transport("GET" if method == "GET" else "POST", path, json_body=json_body,
                                            headers={"X-CSRF-Token": self._csrf})
        if status != 200 or not data.get("success"):
            raise PanelError("panel_rejected", f"{method} {path.rsplit('/', 2)[-2] if path.count('/') > 3 else path} http {status}: {_said(data)}")
        return data
