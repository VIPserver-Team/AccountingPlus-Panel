"""The one door AccountingPlus uses to talk to a MikroTik's management API (RouterOS API-SSL, RouterOS 6.43+ and 7).

The router account the Owner enters may be allowed far more than this code does (RouterOS ``write`` can change a router's configuration). So the limit is enforced
HERE, whatever the account may do:

* ``Router`` has named methods and no method that accepts a command. Every sentence goes through ``check_words`` before it is sent, and only these can pass:
  ``/system/resource/print``, ``/system/identity/print``, ``/user/print`` and ``/user/group/print`` (each only with a ``?name=`` query, so never a listing of all
  users or groups), ``/ppp/active/print``, ``/ip/ipsec/active-peers/print`` (read only: it is how an IKEv2 session is told from a PPP one, since IKEv2 is not in
  ``/ppp active``), and ``/ppp/active/remove`` with exactly one ``=.id=`` that looks like a router item id. No other command, attribute, query operator or tag
  can be built.
* The certificate is accepted (the Owner's pinned SHA-256, or a CA chain) before the password is sent: that is ``ng.wireguard.routeros_api``.
* Failures leave this module as stable codes. Router replies and passwords are never put into an exception or a result.
"""

import re

from ng.wireguard import routeros_api as api
from ng.wireguard.routeros_api import ApiError

ALLOWED_COMMANDS = frozenset({
    "/system/resource/print", "/system/identity/print", "/user/print", "/user/group/print", "/ppp/active/print", "/ppp/active/remove", "/ip/ipsec/active-peers/print",
})
NAME_QUERY_ONLY = frozenset({"/user/print", "/user/group/print"})
PPP_FIELDS = ".id,name,service,caller-id,address,uptime,session-id,encoding,radius"
IPSEC_FIELDS = "id,dynamic-address,remote-address,state"

_ITEM_ID = re.compile(r"^\*[0-9A-Fa-f]{1,16}$")
_PROPLIST = re.compile(r"^[a-z.][a-z0-9.,-]{0,200}$")
_QUERY = re.compile(r"^\?(name|\.id|session-id)=([A-Za-z0-9_.*:@+-]{1,128})$")


def check_words(words: list[str]) -> None:
    """Refuse everything except the exact sentences this module builds. Raises ApiError("command_not_allowed")."""
    if not words or words[0] not in ALLOWED_COMMANDS:
        raise ApiError("command_not_allowed")
    command, rest = words[0], words[1:]
    if command == "/ppp/active/remove":
        if len(rest) != 1 or not rest[0].startswith("=.id=") or not _ITEM_ID.match(rest[0][5:]):
            raise ApiError("command_not_allowed")
        return
    queries = 0
    for word in rest:
        if word.startswith("=.proplist="):
            if not _PROPLIST.match(word[len("=.proplist="):]):
                raise ApiError("command_not_allowed")
        elif _QUERY.match(word):
            if word.startswith("?.id=") and not _ITEM_ID.match(word[5:]):
                raise ApiError("command_not_allowed")                      # an item query names one router item id, never a word like "all"
            queries += 1
        else:
            raise ApiError("command_not_allowed")
    if queries > 1 or (command in NAME_QUERY_ONLY and not any(w.startswith("?name=") for w in rest)):
        raise ApiError("command_not_allowed")


def normalize_session(raw: dict) -> dict:
    return {"id": raw.get(".id", ""), "name": raw.get("name", ""), "service": (raw.get("service", "") or "").lower(), "caller_id": raw.get("caller-id", ""),
            "address": raw.get("address", ""), "uptime": raw.get("uptime", ""), "session_id": raw.get("session-id", ""), "radius": raw.get("radius", "")}


def normalize_peer(raw: dict) -> dict:
    """An IPsec peer the router lists as established: the address mode-config gave it and the address it connects from. Both are what RADIUS accounting carries too
    (Framed-IP-Address, Calling-Station-Id), which is how the peer is matched to its session."""
    return {"address": raw.get("dynamic-address", ""), "caller_id": raw.get("remote-address", ""), "name": raw.get("id", ""), "state": raw.get("state", "")}


def session_id_keys(raw) -> set[str]:
    """RouterOS writes a session id as 0x817001A9 in its own lists and sends it as 817001a9 in RADIUS; a decimal spelling may also appear. Returns the canonical hex
    forms it could mean (lower case, no 0x, no leading zeros). Two ids are the same only if these sets meet, and callers still require the username to agree."""
    text = str(raw or "").strip().strip('"')
    if not text:
        return set()
    keys = set()
    if text.lower().startswith("0x"):
        digits = text[2:]
        if digits and all(c in "0123456789abcdefABCDEF" for c in digits):
            keys.add(digits.lower().lstrip("0") or "0")
        return keys
    if all(c in "0123456789abcdefABCDEF" for c in text):
        keys.add(text.lower().lstrip("0") or "0")
    if text.isdigit():
        keys.add(format(int(text), "x"))
    return keys


def same_session_id(first, second) -> bool:
    return bool(session_id_keys(first) & session_id_keys(second))


class Router:
    """An authenticated management session limited to the allowlist. Close it when done."""

    def __init__(self, session):
        self._session = session

    @classmethod
    def open(cls, host: str, port: int, user: str, password: str, mode: str = "pin", fingerprint: str = "", timeout: float = 6.0, retries: int = 0, opener=None):
        return cls((opener or api.open_session)(host, port, user, password, mode=mode, fingerprint=fingerprint, timeout=timeout, retries=retries))

    def close(self) -> None:
        self._session.close()

    def _run(self, words: list[str]) -> list[dict]:
        check_words(words)
        return self._session.talk(words)

    # ---- reads
    def version(self) -> str:
        rows = self._run(["/system/resource/print", "=.proplist=version"])
        return (rows[0].get("version", "") if rows else "")[:48]

    def identity(self) -> str:
        rows = self._run(["/system/identity/print", "=.proplist=name"])
        return (rows[0].get("name", "") if rows else "")[:64]

    def active_sessions(self) -> list[dict]:
        return [normalize_session(row) for row in self._run(["/ppp/active/print", "=.proplist=" + PPP_FIELDS])]

    def ipsec_peers(self) -> list[dict]:
        """Established IPsec peers that were given an address (IKEv2 with mode-config). A router without IPsec, or an account that may not read it, simply lists none:
        naming PPP sessions never depends on this."""
        try:
            rows = self._run(["/ip/ipsec/active-peers/print", "=.proplist=" + IPSEC_FIELDS])
        except ApiError:
            return []
        return [peer for peer in map(normalize_peer, rows) if peer["address"] and peer["caller_id"] and peer["state"] in ("", "established")]

    def session_by_id(self, item_id: str) -> list[dict]:
        return [normalize_session(row) for row in self._run(["/ppp/active/print", "?.id=" + item_id, "=.proplist=" + PPP_FIELDS])]

    def own_policies(self, username: str) -> set[str] | None:
        """The policies of the account this session logged in as, or None when the account may not read them (that is not an error)."""
        try:
            users = self._run(["/user/print", "?name=" + username, "=.proplist=name,group"])
            group = users[0].get("group", "") if users else ""
            if not group:
                return None
            groups = self._run(["/user/group/print", "?name=" + group, "=.proplist=name,policy"])
        except ApiError as error:
            if getattr(error, "permission", False) or str(error) == "command_not_allowed":
                return None
            raise
        policy = groups[0].get("policy", "") if groups else ""
        return {item.strip() for item in policy.split(",") if item.strip()} or None

    # ---- the one write
    def remove_session(self, item_id: str) -> None:
        """Remove one PPP active entry. The caller has already matched it to exactly the intended session."""
        self._run(["/ppp/active/remove", "=.id=" + item_id])

    def probe_remove_permission(self) -> str:
        """Whether the router would accept the remove command from this account, WITHOUT touching any session: it asks to remove an item id that is not in the
        list the router has just given. "refused" (not enough permissions), "accepted" (the router got as far as looking the item up and found none)."""
        present = {row["id"] for row in self.active_sessions()}
        candidate = next(("*FFFFFF%02X" % n for n in range(0xFF, 0, -1) if ("*FFFFFF%02X" % n) not in present and ("*FFFFFF%02x" % n) not in present), None)
        if candidate is None:
            return "unknown"
        try:
            self._run(["/ppp/active/remove", "=.id=" + candidate])
        except ApiError as error:
            if getattr(error, "permission", False):
                return "refused"
            if getattr(error, "missing", False) or str(error) == "router_command_failed":
                return "accepted"
            raise
        return "accepted"


# ---- Test Connection -----------------------------------------------------------------------------------------------------

STATUS_OF_CODE = {
    "api_port_closed": "port_unreachable", "router_unreachable": "router_offline", "tls_pin_mismatch": "certificate_failed", "tls_certificate_untrusted": "certificate_failed",
    "tls_handshake_failed": "tls_unavailable", "tls_fingerprint_required": "certificate_unpinned", "api_login_failed": "auth_failed", "api_login_unsupported": "login_unsupported",
    "tls_fingerprint_invalid": "certificate_failed", "api_protocol_error": "router_offline",
}


def run_test(host: str, port: int, user: str, password: str, mode: str, fingerprint: str, timeout: float = 8.0, opener=None, fetch=None) -> dict:
    """The non-destructive check behind the Test API Connection button: TCP, TLS certificate, login, version, read of PPP active, and whether the router would
    accept the remove command (asked about an item that does not exist). Nothing is changed on the router and no session is touched."""
    result = {"status": "unknown", "steps": {}, "version": "", "identity": "", "monitoring": "unavailable", "kick": "unavailable", "kick_detail": "", "sessions_seen": 0,
              "policies": None, "certificate": None}
    try:
        if mode == "pin" and not (fingerprint or "").strip():
            raise ApiError("tls_fingerprint_required")                     # nothing is sent: the certificate is read for the Owner to review
        router = Router.open(host, port, user, password, mode, fingerprint, timeout=timeout, retries=0, opener=opener)
    except ApiError as error:
        code = str(error)
        result["status"] = STATUS_OF_CODE.get(code, "router_offline")
        result["steps"] = {"tcp": "failed" if code in {"api_port_closed", "router_unreachable"} else "ok",
                           "tls": "failed" if code.startswith("tls_") else ("ok" if code in {"api_login_failed", "api_login_unsupported"} else "not_reached"),
                           "login": "failed" if code in {"api_login_failed", "api_login_unsupported"} else "not_reached"}
        if code == "tls_fingerprint_required":
            try:
                result["certificate"] = (fetch or api.fetch_certificate)(host, port, timeout)       # reads the certificate for the Owner to review; sends no credential
                result["steps"]["tls"] = "ok"
            except ApiError as fetch_error:
                # nothing to review: say what is really wrong (no certificate at all, a closed port, an offline router) instead of "not pinned"
                code = str(fetch_error)
                result["status"] = STATUS_OF_CODE.get(code, "router_offline")
                result["steps"] = {"tcp": "failed" if code in {"api_port_closed", "router_unreachable"} else "ok", "tls": "failed" if code.startswith("tls_") else "not_reached",
                                   "login": "not_reached"}
        return result
    result["steps"] = {"tcp": "ok", "tls": "ok", "login": "ok"}
    try:
        try:
            result["version"], result["identity"] = router.version(), router.identity()
            result["steps"]["version"] = "ok"
        except ApiError as error:
            result["steps"]["version"] = "refused" if getattr(error, "permission", False) else "failed"
        try:
            active = router.active_sessions()
            result["steps"]["ppp_active"] = "ok"
            result["sessions_seen"] = len(active)
            result["monitoring"] = "available"
        except ApiError as error:
            result["steps"]["ppp_active"] = "refused" if getattr(error, "permission", False) else "failed"
            result["status"] = "insufficient_permissions" if getattr(error, "permission", False) else "router_offline"
            return result
        policies = router.own_policies(user)
        result["policies"] = sorted(policies) if policies else None
        probe = router.probe_remove_permission()
        result["steps"]["kick_permission"] = probe
        if probe == "refused":
            result["kick"], result["kick_detail"] = "unavailable", "the router refused the remove command for this account (it needs the write policy)"
        elif probe == "accepted":
            result["kick"], result["kick_detail"] = "not_verified", "the router accepted the remove command from this account; no session has been removed yet to prove it"
        else:
            result["kick"], result["kick_detail"] = "not_verified", "the kick permission could not be checked"
        result["status"] = "connected"
    except ApiError as error:
        result["status"] = STATUS_OF_CODE.get(str(error), "router_offline")
    finally:
        router.close()
    return result
