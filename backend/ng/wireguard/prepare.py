"""The simple MikroTik workflow of the WireGuard manager: Add (address, port, user, password) -> Test -> Prepare -> Ready.

It sits ABOVE the existing group/peer engine (``WireGuardService``) and changes none of its rules: customers stay canonical, a peer is unique per customer and group, keys and
addresses are reused, every router write needs the Owner's approval, and only objects carrying our comment are ever touched. What it adds:

* one connection per router: the secure RouterOS API (api-ssl, normally 8729). No SSH, ever. WinBox 8291 is refused by number (it is not the RouterOS API and no verified WinBox
  implementation exists here), as are SSH 22, the plaintext API and web ports;
* the router's certificate is shown once for a one-click decision; a router whose api-ssl has NO certificate offers only an anonymous channel: nothing is sent over it unless the Owner
  explicitly authorizes a one-time certificate bootstrap for that router (``ng.wireguard.api_bootstrap``), after being told its identity is not verified during that step;
* Prepare: a read-only inspection, a short list of exactly what would change, ONE confirmation, a stored targeted snapshot, the tagged changes (``provision.py``), a read-back, and
  READY only after every applicable check passes; a failure removes only what that attempt created.
"""
import ipaddress
import json
import re
import socket
import threading
import uuid

from sqlalchemy import select

from ng.domain.rbac import Denied
from ng.models import Admin, WgGroup, WgMember, WgPeer, WgPlacement, WgServer
from ng.security import vault
from ng.timeutil import utcnow
from ng.wireguard import api_bootstrap, egress, provision, routeros_api
from ng.wireguard.api_router import ApiRouter
from ng.wireguard.legacy.resources import allocate_resources
from ng.wireguard.router import NAME

HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
USER = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}$")
DEFAULT_INTERFACE = "acctplus-wg"
DEFAULT_PORT = 51820
REFUSED_PORTS = {8291: "port_winbox", 22: "port_ssh", 8728: "port_plain_api", 80: "port_web", 443: "port_web", 8080: "port_web", 23: "port_telnet", 21: "port_ftp", 51820: "port_wireguard"}


def _snapshot_view(plan: dict) -> dict:
    """The plan as the Owner sees it: no hashes of internals, no router ids."""
    actions = []
    for a in plan["actions"]:
        item = {k: a[k] for k in ("kind", "role", "name", "action", "address", "pattern", "port", "before", "covered_by") if k in a}
        if a["kind"] in ("filter", "nat", "egress") and a.get("fields"):
            item["fields"] = {k: v for k, v in a["fields"].items() if k != "place-before"}
        actions.append(item)
    return {"interface": plan["interface"], "port": plan["port"], "pool": plan["pool"], "gateway": plan["gateway"], "egress": plan["egress"], "actions": actions,
            "blockers": plan["blockers"], "choice_needed": plan["choice_needed"], "writes": plan["writes"], "hash": plan["hash"],
            **({"routing_facts": plan["routing_facts"]} if "routing_facts" in plan else {})}


class WireGuardPrepare:
    allow_loopback = False                   # tests only: a lab router on 127.0.0.1

    # ------------------------------------------------------------------------------------------------------------------ helpers
    def _host(self, value) -> str:
        text = str(value or "").strip()
        if not HOST.fullmatch(text):
            raise ValueError("management_host_invalid")
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            return text.lower()
        if ip.version != 4 or ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved or (ip.is_loopback and not self.allow_loopback):
            raise ValueError("management_host_invalid")
        return str(ip)

    port_probe = None                        # tests may replace the banner probe; production reads the port's own first bytes
    anon_probe = None                        # tests may replace the credential-free check for an anonymous-TLS api-ssl

    def _view(self, server_id) -> dict:
        with self.sessions() as db:
            return self.server_view(db, db.get(WgServer, server_id))

    @staticmethod
    def refuse_port(port) -> None:
        """Ports that can never carry the management connection are refused by number, with the reason (WinBox 8291 is not the RouterOS API)."""
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("port_invalid")
        if port in REFUSED_PORTS:
            raise ValueError(REFUSED_PORTS[port])

    def classify_port(self, host, port) -> str:
        """The typed port must be the secure RouterOS API (api-ssl). WinBox (8291), SSH (22), the plain API and web/other management ports are refused BY NUMBER, before any
        connection. Any other port is accepted only if a TLS service answers there (a TLS service waits for the client hello); something that greets with an SSH banner is refused."""
        self.refuse_port(port)
        if port == routeros_api.DEFAULT_PORT:
            return "api"                                      # the standard secure API port: if nothing listens, the connection step says so
        found = (self.port_probe or _banner)(host, port)
        if found == "ssh":
            raise ValueError("port_ssh")
        if found != "api":
            raise ValueError("port_unknown")
        return found

    def _prep(self, row) -> dict:
        try:
            value = json.loads(row.prep_json or "{}")
        except (TypeError, ValueError):
            value = {}
        return value if isinstance(value, dict) else {}

    def _save_prep(self, db, row, **changes) -> dict:
        value = self._prep(row)
        for key, item in changes.items():
            if item is None:
                value.pop(key, None)
            else:
                value[key] = item
        row.prep_json = json.dumps(value, sort_keys=True)
        return value

    def _config(self, row) -> dict:
        if (row.transport or "ssh") != "api" or not row.ssh_credential_ref:
            raise ValueError("management_not_configured")
        return self._api_config(row.ssh_credential_ref)

    def _group_of(self, db, server_id):
        member = db.scalar(select(WgMember).where(WgMember.server_id == server_id, WgMember.active == 1))
        return (db.get(WgGroup, member.group_id), member) if member else (None, None)

    # ------------------------------------------------------------------------------------------------------------------ the server list, in plain words
    def server_view(self, db, row) -> dict:
        from ng.wireguard.service import _capability, _server
        base = _server(row)
        prep = self._prep(row)
        group, member = self._group_of(db, row.id)
        placements = db.scalars(select(WgPlacement).where(WgPlacement.server_id == row.id)).all() if group else []
        cap = _capability(row.routeros_version)
        configured = base["credential_set"] and base["transport"] == "api"
        pinned = False
        if configured:
            try:
                pinned = bool(self._config(row).get("cert_fp"))
            except ValueError:
                configured = False
        if not configured:
            connection = "not_configured"
        elif not pinned:
            connection = "needs_setup"
        elif row.status == "unreachable":
            connection = "unreachable"
        elif row.status == "unknown":
            connection = "not_tested"
        else:
            connection = "connected"
        if cap["wireguard"] is False:
            readiness = "unsupported"
        elif row.status == "disabled":
            readiness = "disabled"
        elif row.status == "ready":
            readiness = "ready"
        elif row.status == "needs_sync" and prep.get("prepared_at"):
            readiness = "needs_sync"
        elif prep.get("blocked"):
            readiness = "blocked"
        else:
            readiness = "not_prepared"
        entered = prep.get("entered") or {}
        explain = row.last_error or prep.get("blocked", {}).get("code", "")
        if connection == "not_configured":
            explain = "management_missing"
        elif connection == "needs_setup":
            explain = "needs_bootstrap"
        return {**base, "host": entered.get("host", ""), "port": entered.get("port"), "user": entered.get("user", ""),
                "group_id": group.id if group else None, "group_name": group.name if group else None, "member": bool(member),
                "connection": connection, "readiness": readiness, "explain": explain,
                "peers": len(placements), "peers_synced": sum(1 for p in placements if p.actual_state in ("enabled", "disabled") and not p.drift),
                "egress": prep.get("egress"), "egress_summary": prep.get("egress_summary"), "prepared_at": prep.get("prepared_at"),
                "blocked": prep.get("blocked"), "last_check": prep.get("last_check"),
                "created": prep.get("created") or [], "snapshot_saved": bool(prep.get("snapshot_ref"))}

    def list_mikrotiks(self, actor) -> list[dict]:
        self._permit(actor, "wireguard.read")
        with self.sessions() as db:
            return [self.server_view(db, row) for row in db.scalars(select(WgServer).order_by(WgServer.name)).all()]

    # ------------------------------------------------------------------------------------------------------------------ 1. Add / Edit / Test with typed values
    def mikrotik_connect(self, actor, *, host, port, user, password="", name=None, group_id=None, server_id=None, trust="", save=True, method="api") -> dict:
        """Add (or Edit) a MikroTik from four values and a management method. Owner only. Nothing on the router is changed. The password is write-only and never returned.

        ``method`` is ``api`` (the RouterOS API over TLS). ``winbox`` is answered with ``winbox_not_supported`` and nothing is contacted: there is no verified WinBox implementation
        here and API messages are never sent to a WinBox port. No SSH, ever.

        Returns ``status``: ``CONNECTED`` (saved), ``TRUST_ROUTER`` (the certificate waits for the Owner's one decision), ``NEEDS_BOOTSTRAP`` (saved; api-ssl has NO certificate and
        offers only an anonymous channel: the Owner's explicit, separate authorization is needed before anything is sent over it), ``UNSUPPORTED`` (RouterOS 6) or ``ERROR``."""
        self._owner(actor)
        if method == "winbox":
            return {"status": "ERROR", "error": "winbox_not_supported", "writes_done": False}
        if method != "api":
            return {"status": "ERROR", "error": "method_invalid", "writes_done": False}
        host = self._host(host)
        if not USER.fullmatch(user or ""):
            raise ValueError("management_user_invalid")
        try:
            kind = self.classify_port(host, port)
        except ValueError as exc:
            return {"status": "ERROR", "error": str(exc), "writes_done": False}
        stored = None
        if server_id:
            with self.sessions() as db:
                row = db.get(WgServer, server_id)
                if row is None:
                    raise ValueError("server_missing")
                if not password and row.ssh_credential_ref and (row.transport or "ssh") == "api":
                    stored = self._api_config(row.ssh_credential_ref)
                    password = stored["password"]
                    if (stored["host"], stored["user"]) != (host, user):
                        password = ""                                                  # a different target never inherits the old password
                prior_pin = (stored or {}).get("cert_fp", "") if stored and (stored["host"], stored["port"]) == (host, stored.get("port")) else ""
        if not password:
            return {"status": "ERROR", "error": "password_required", "writes_done": False}
        if not isinstance(password, str) or len(password) > 256:
            raise ValueError("management_password_invalid")
        api_port = port
        timeout = 10
        pin = ""
        try:
            certificate = (self.cert_fetcher or routeros_api.fetch_certificate)(host, api_port, timeout)
        except ValueError as exc:
            code = str(exc)
            if code == "tls_handshake_failed" and (self.anon_probe or routeros_api.anonymous_tls_offered)(host, api_port, timeout):
                # a credential-free check showed that api-ssl completes only an anonymous handshake: it has no certificate. Save the connection, send NOTHING over that channel.
                return self._save_unverified(actor, host=host, user=user, password=password, port=port, name=name, group_id=group_id, server_id=server_id, save=save)
            return {"status": "ERROR", "error": code, "writes_done": False}
        pin = routeros_api.normalize_fingerprint(trust) if trust else (prior_pin if server_id else "")
        if not pin or pin != certificate["fingerprint"]:
            return {"status": "TRUST_ROUTER", "certificate": certificate, "changed": bool(pin), "writes_done": False}
        config = {"transport": "api", "host": host, "port": api_port, "user": user, "password": password, "tls_mode": "pin", "cert_fp": pin, "timeout": timeout, "retries": 2}
        try:
            found = ApiRouter(config, opener=self.api_opener).probe()
        except ValueError as exc:
            return {"status": "ERROR", "error": str(exc), "writes_done": False}
        from ng.wireguard.service import _capability
        cap = _capability(found["routeros_version"])
        result = {"status": "CONNECTED", "identity": found["identity"], "routeros_version": found["routeros_version"], "board": found["board"], "capability": cap,
                  "wireguard_available": found["wireguard_available"], "writes_done": False, "credential_saved": False}
        if cap["wireguard"] is False or not found["wireguard_available"]:
            result["status"] = "UNSUPPORTED"
        if not save or (result["status"] == "UNSUPPORTED" and not server_id):
            return result                                                    # a RouterOS 6 router is reported, not registered: there is nothing to prepare on it
        saved = self._store(actor, config=config, entered_port=port, name=name or found["identity"] or host, group_id=group_id, server_id=server_id,
                            identity=found["identity"], version=found["routeros_version"], status="online" if result["status"] == "CONNECTED" else "unknown")
        return {**result, "credential_saved": True, **saved}

    def _save_unverified(self, actor, *, host, user, password, port, name, group_id, server_id, save) -> dict:
        """The router's api-ssl has no certificate (it offers only an anonymous channel). The connection is saved WITHOUT a pin and nothing is sent to the router."""
        result = {"status": "NEEDS_BOOTSTRAP", "writes_done": False, "anonymous_tls": True, "api_port": port}
        if not save:
            return result
        config = {"transport": "api", "host": host, "port": port, "user": user, "password": password, "tls_mode": "pin", "cert_fp": "", "timeout": 10, "retries": 2}
        saved = self._store(actor, config=config, entered_port=port, name=name or host, group_id=group_id, server_id=server_id, identity="", version="", status="unknown")
        return {**result, "credential_saved": True, **saved}

    def _store(self, actor, *, config, entered_port, name, group_id, server_id, identity, version, status) -> dict:
        """Seal the connection and create or update the router's record. A different management target ends the router's write approval (as everywhere else); a router that
        already belongs to a group keeps its target (changing it is the replacement workflow)."""
        if self.credential_key is None:
            raise ValueError("credential_vault_unavailable")
        sealed = vault.seal_json(self.credential_key, config)
        label = f'{config["user"]}@{config["host"]}:{config["port"]}'
        entered = {"host": config["host"], "port": entered_port, "user": config["user"], "api_port": config["port"]}
        old = None
        if server_id:
            with self.sessions() as db:
                row = db.get(WgServer, server_id)
                if row is None:
                    raise ValueError("server_missing")
                previous = self._prep(row).get("entered") or {}
                same = (previous.get("host"), previous.get("user"), previous.get("api_port")) == (config["host"], config["user"], config["port"])
                member = db.scalar(select(WgMember.id).where(WgMember.server_id == server_id))
                in_use = bool(self._prep(row).get("prepared_at") or self._prep(row).get("created")
                              or db.scalar(select(WgPlacement.id).where(WgPlacement.server_id == server_id).limit(1)))
                if member and previous.get("host") and not same and in_use:
                    raise ValueError("management_target_change_requires_replacement")      # only a router that already carries our objects or customers needs the replacement workflow
                old = row.ssh_credential_ref
                row.ssh_credential_ref = self.secrets.put(sealed)
                row.transport, row.ssh_target = "api", label
                if name and name != row.name and not db.scalar(select(WgServer.id).where(WgServer.name == name, WgServer.id != row.id)):
                    row.name = name
                if identity:
                    row.identity, row.routeros_version = identity, version
                row.status, row.last_error = status, ""
                if not same:
                    row.write_approved_at, row.write_approved_by, row.write_scope = None, "", ""
                    for m in db.scalars(select(WgMember).where(WgMember.server_id == server_id)).all():
                        m.routes_approved_at, m.routes_approved_by = None, ""
                if not row.endpoint or row.endpoint.isdigit():          # an entry saved by the old form kept a port number where the address belongs
                    row.endpoint = config["host"] if re.fullmatch(r"[A-Za-z0-9.-]{1,128}", config["host"]) else "unknown"
                self._save_prep(db, row, entered=entered, blocked=None, last_check=None)
                self._audit(db, actor.id, "wireguard.server.mikrotik_connection", server_id, {"host": config["host"], "port": entered_port, "user": config["user"], "same_target": same})
                db.commit()
            if old:
                self.secrets.delete(old)
            ident = server_id
        else:
            self._permit(actor, "wireguard.create")
            ident = uuid.uuid4().hex
            with self.sessions() as db:
                label_name = self._free_name(db, name)
                group = db.get(WgGroup, group_id) if group_id else None
                port = group.listen_port if group else DEFAULT_PORT
                endpoint = config["host"] if re.fullmatch(r"[A-Za-z0-9.-]{1,128}", config["host"]) else "unknown"
                row = WgServer(id=ident, name=label_name, ssh_target=label, endpoint=endpoint, interface_name=DEFAULT_INTERFACE, listen_port=port,
                               marker="acctplus-wg-if:" + ident, status=status, created_at=utcnow(), transport="api", identity=identity, routeros_version=version,
                               ssh_credential_ref=self.secrets.put(sealed), prep_json=json.dumps({"entered": entered}))
                db.add(row)
                self._audit(db, actor.id, "wireguard.server.add", ident, {"name": label_name, "endpoint": endpoint, "transport": "api"})
                db.commit()
        group_info = self._assign_group(actor, ident, group_id)
        with self.sessions() as db:
            return {"server_id": ident, "server": self.server_view(db, db.get(WgServer, ident)), **group_info}

    @staticmethod
    def _free_name(db, name) -> str:
        base = re.sub(r"[^A-Za-z0-9 ._-]", "", name or "MikroTik")[:56] or "MikroTik"
        taken = set(db.scalars(select(WgServer.name)).all())
        if base not in taken:
            return base
        return next(f"{base}-{n}" for n in range(2, 1000) if f"{base}-{n}" not in taken)

    def _assign_group(self, actor, server_id, group_id) -> dict:
        """A router needs a group (its shared key, pool and port). One group exists: use it. None exists: make the first one from the approved /18 pool. Several: the Owner picks."""
        with self.sessions() as db:
            if db.scalar(select(WgMember.id).where(WgMember.server_id == server_id, WgMember.active == 1)):
                return {"group_assigned": "kept"}
            groups = db.scalars(select(WgGroup).order_by(WgGroup.created_at)).all()
        if group_id:
            target = group_id
        elif len(groups) == 1:
            target = groups[0].id
        elif not groups:
            self._permit(actor, "wireguard.create")
            name = "Main"
            with self.sessions() as db:
                port = db.get(WgServer, server_id).listen_port
            made = self.add_group(actor, name, None, port, [server_id])
            return {"group_assigned": "created", "group_id": made["id"], "group_name": made["name"]}
        else:
            return {"group_assigned": "choose"}
        self.attach_server(actor, target, server_id)
        with self.sessions() as db:
            server, group = db.get(WgServer, server_id), db.get(WgGroup, target)
            if server.listen_port != group.listen_port:
                server.listen_port = group.listen_port
                db.commit()
        return {"group_assigned": "attached", "group_id": target}

    def assign_group(self, actor, server_id, group_id) -> dict:
        self._owner(actor)
        info = self._assign_group(actor, server_id, group_id)
        with self.sessions() as db:
            return {**info, "server": self.server_view(db, db.get(WgServer, server_id))}

    # ------------------------------------------------------------------------------------------------------------------ 2. Test a saved router
    def test_server(self, actor, server_id) -> dict:
        """Read-only: reach the router with its saved connection, learn its identity and RouterOS version, and say whether WireGuard can be prepared on it."""
        self._permit(actor, "wireguard.read")
        with self.sessions() as db:
            row = db.get(WgServer, server_id)
            if row is None:
                raise ValueError("server_missing")
            transport = row.transport or "ssh"
            db.expunge(row)
        if transport != "api" or not row.ssh_credential_ref:
            self._server_error(server_id, "management_missing")
            return {"status": "ERROR", "error": "management_missing", "writes_done": False}
        config = self._config(row)
        if not config.get("cert_fp"):
            return {"status": "NEEDS_BOOTSTRAP", "reason": "no_certificate", "writes_done": False}
        try:
            found = ApiRouter(config, opener=self.api_opener).probe()
        except ValueError as exc:
            self._server_error(server_id, str(exc))
            return {"status": "ERROR", "error": str(exc), "writes_done": False}
        from ng.wireguard.service import _capability
        cap = _capability(found["routeros_version"])
        with self.sessions() as db:
            current = db.get(WgServer, server_id)
            current.identity, current.routeros_version, current.last_error = found["identity"], found["routeros_version"], ""
            if current.status not in ("ready", "needs_sync", "disabled"):
                current.status = "online"
            self._save_prep(db, current, last_check={"at": utcnow().isoformat(), "ok": True, "version": found["routeros_version"], "wireguard": cap["wireguard"]})
            db.commit()
        status = "CONNECTED" if cap["wireguard"] is True and found["wireguard_available"] else "UNSUPPORTED"
        return {"status": status, "identity": found["identity"], "routeros_version": found["routeros_version"], "board": found["board"], "capability": cap,
                "wireguard_available": found["wireguard_available"], "writes_done": False}

    # ------------------------------------------------------------------------------------------------------------------ 2b. the Owner-authorized one-time bootstrap
    def bootstrap(self, actor, server_id, extra: dict) -> dict:
        """Create a certificate for api-ssl over the router's anonymous channel, ONCE, for this router only, and pin it. Owner only, and only with ``acknowledge: true``: the
        panel shows, before the button works, that the router's identity is not verified during this step. Never started by a retry, a fallback or a timer. See
        ``ng.wireguard.api_bootstrap``. Returns BOOTSTRAPPED (with the pinned fingerprint and the connection test) or BLOCKED / ROLLED_BACK with a stable code."""
        self._owner(actor)
        if extra.get("acknowledge") is not True:
            raise ValueError("bootstrap_not_acknowledged")
        with self.sessions() as db:
            row = db.get(WgServer, server_id)
            if row is None:
                raise ValueError("server_missing")
            db.expunge(row)
        config = self._config(row)
        if config.get("cert_fp"):
            return {"status": "BLOCKED", "error": "bootstrap_not_needed", "writes_done": False}      # a certificate is already pinned: the normal verified connection is used
        host, port = config["host"], config["port"]
        if not (self.anon_probe or routeros_api.anonymous_tls_offered)(host, port, 10):
            return {"status": "BLOCKED", "error": "bootstrap_not_anonymous", "writes_done": False}   # nothing anonymous to bootstrap over: no credential is sent anywhere
        with self.sessions() as db:
            self._audit(db, actor.id, "wireguard.server.bootstrap.begin", server_id, {"host": host, "port": port, "user": config["user"], "channel": "anonymous_tls",
                                                                                      "acknowledged": True})
            db.commit()
        try:
            done = api_bootstrap.run(host, port, config["user"], config["password"], timeout=config.get("timeout", 10), **(getattr(self, "bootstrap_hooks", None) or {}))
        except api_bootstrap.BootstrapFailed as failure:
            with self.sessions() as db:
                self._audit(db, actor.id, "wireguard.server.bootstrap.failed", server_id, {"host": host, "code": failure.code, "detail": failure.detail, "routeros_version": failure.version,
                                                                                           "created": failure.created, "restored": failure.restored})
                db.commit()
            return {"status": "ROLLED_BACK" if failure.restored and not failure.created else "FAILED", "error": failure.code, "detail": failure.detail,
                    "routeros_version": failure.version, "left_on_router": failure.created, "writes_done": bool(failure.created) or not failure.restored}
        sealed = vault.seal_json(self.credential_key, {**config, "cert_fp": done["fingerprint"]})
        with self.sessions() as db:
            current = db.get(WgServer, server_id)
            old = current.ssh_credential_ref
            current.ssh_credential_ref = self.secrets.put(sealed)
            current.identity, current.routeros_version, current.status, current.last_error = done["identity"], done["routeros_version"], "online", ""
            self._save_prep(db, current, last_check=None)
            self._audit(db, actor.id, "wireguard.server.bootstrap.done", server_id, {"host": host, "fingerprint": done["fingerprint"], "certificate": done["certificate"]})
            db.commit()
        if old:
            self.secrets.delete(old)
        return {"status": "BOOTSTRAPPED", "fingerprint": done["fingerprint"], "fingerprint_display": done["fingerprint_display"], "certificate": done["certificate"],
                "writes_done": True, "tested": self.test_server(actor, server_id)}

    # ------------------------------------------------------------------------------------------------------------------ 3. Prepare WireGuard (plan, then one confirmation)
    def _prepare_context(self, server_id):
        with self.sessions() as db:
            row = db.get(WgServer, server_id)
            if row is None:
                raise ValueError("server_missing")
            group, member = self._group_of(db, server_id)
            if group is None:
                raise ValueError("group_required")
            if not group.enabled:
                raise ValueError("group_disabled")
            if (row.transport or "ssh") != "api":
                raise ValueError("management_not_configured")
            prep = self._prep(row)
            peers = db.scalars(select(WgPeer).where(WgPeer.group_id == group.id, WgPeer.scoped_router_id.is_(None))).all()
            wanted = {p.marker: {"public_key": p.public_key, "address": p.tunnel_address + "/32", "enabled": self._want_enabled(db, p)} for p in peers}
            spec = {"marker": row.marker, "interface": row.interface_name, "port": group.listen_port, "pool": group.subnet, "gateway": self._gateway(group),
                    "public_key": group.public_key}
            target = {"id": row.id, "name": row.name, "ssh_target": row.ssh_target, "interface_name": row.interface_name, "marker": row.marker, "status": row.status,
                      "approved": row.write_approved_at is not None, "routes_approved": member.routes_approved_at is not None}
            view = {"subnet": group.subnet, "listen_port": group.listen_port, "public_key": group.public_key, "gateway": spec["gateway"], "address_mode": group.address_mode,
                    "id": group.id}
            db.expunge(row)
            return row, group.id, group.private_ref, spec, target, view, wanted, prep

    def prepare_plan(self, actor, server_id, choice=None) -> dict:
        """Everything short of a write: inspect the router, decide what to create and reuse, list the blockers and the one choice (if any) the Owner must make."""
        self._owner(actor)
        row, group_id, _ref, spec, target, view, wanted, prep = self._prepare_context(server_id)
        choice = choice or prep.get("egress") or None
        config = self._config(row)
        if not config.get("cert_fp"):
            return {"status": "NEEDS_BOOTSTRAP", "writes_done": False}
        router = self.router_for(type("Target", (), target)())
        try:
            identity, version = router.identity()
            cap = _capability_of(version)
            if cap["wireguard"] is not True:
                return {"status": "UNSUPPORTED", "identity": identity, "routeros_version": version, "capability": cap, "writes_done": False}
            data = router.snapshot()
        except ValueError as exc:
            self._server_error(server_id, str(exc))
            return {"status": "ERROR", "error": str(exc), "writes_done": False}
        plan = provision.build_plan(spec, data, choice)
        # the WireGuard specifics the group engine already knows (foreign peers on the pool, marker clashes), merged so there is ONE list of blockers
        extra = self._plan_server(view, wanted, {**target, "approved": True, "routes_approved": True})
        for code in extra.get("blockers", []):
            if code not in {"interface_name_taken", "listen_port_conflict", "address_conflict", "write_not_approved", "routing_not_approved"} and not any(b["code"] == code for b in plan["blockers"]):
                plan["blockers"].append({"code": code, "detail": {}})
        peers = extra.get("peers", {})
        plan["peers"] = {"add": len(peers.get("add", [])), "update": len(peers.get("update", [])), "unchanged": peers.get("unchanged", 0)}
        plan["hash"] = provision.fingerprint(plan)
        with self.sessions() as db:
            current = db.get(WgServer, server_id)
            current.identity, current.routeros_version, current.last_error = identity, version, ""
            if plan["blockers"]:
                self._save_prep(db, current, blocked={"code": plan["blockers"][0]["code"], "at": utcnow().isoformat()})
            else:
                self._save_prep(db, current, blocked=None)
            db.commit()
        return {"status": "BLOCKED" if plan["blockers"] else "PLAN", "identity": identity, "routeros_version": version, "plan": _snapshot_view(plan) | {"peers": plan["peers"]},
                "writes_done": False}

    def prepare_apply(self, actor, server_id, *, plan_hash, confirm, choice=None) -> dict:
        """Carry out the plan the Owner confirmed, if the router still matches it. All-or-nothing for this attempt's own objects."""
        self._owner(actor)
        if confirm is not True or not plan_hash:
            raise ValueError("prepare_not_confirmed")
        row, group_id, private_ref, spec, target, view, wanted, prep = self._prepare_context(server_id)
        choice = choice or prep.get("egress") or None
        router = self.router_for(type("Target", (), target)())
        try:
            identity, version = router.identity()
            if _capability_of(version)["wireguard"] is not True:
                return {"status": "UNSUPPORTED", "routeros_version": version, "writes_done": False}
            data = router.snapshot()
        except ValueError as exc:
            self._server_error(server_id, str(exc))
            return {"status": "ERROR", "error": str(exc), "writes_done": False}
        plan = provision.build_plan(spec, data, choice)
        extra = self._plan_server(view, wanted, {**target, "approved": True, "routes_approved": True})
        for code in extra.get("blockers", []):
            if code not in {"interface_name_taken", "listen_port_conflict", "address_conflict", "write_not_approved", "routing_not_approved"} and not any(b["code"] == code for b in plan["blockers"]):
                plan["blockers"].append({"code": code, "detail": {}})
        plan["hash"] = provision.fingerprint(plan)
        if plan["blockers"]:
            return {"status": "BLOCKED", "plan": _snapshot_view(plan), "writes_done": False}
        if plan["hash"] != plan_hash:
            return {"status": "PLAN_CHANGED", "plan": _snapshot_view(plan), "writes_done": False}
        private = self.secrets.get(private_ref).decode()
        # The targeted snapshot (the router's own design around what we touch; no secret in it) is kept BEFORE the first write, and the begin is on the audit trail.
        snapshot_ref = self.secrets.put(vault.seal_json(self.credential_key, {"taken_at": utcnow().isoformat(), "server": server_id, "plan": plan["hash"],
                                                                               "rows": {k: v for k, v in data.items()}}))
        scope = "Prepare WireGuard: " + ", ".join(sorted({a["kind"] for a in plan["actions"] if a["action"] in ("create", "update", "add")}) or ["verify only"])
        with self.sessions() as db:
            current = db.get(WgServer, server_id)
            was = (current.write_approved_at, current.write_approved_by, current.write_scope)
            current.write_approved_at, current.write_approved_by, current.write_scope = utcnow(), actor.username[:64], scope[:200]
            member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == server_id))
            routes_was = (member.routes_approved_at, member.routes_approved_by)
            member.routes_approved_at, member.routes_approved_by = utcnow(), actor.username
            self._audit(db, actor.id, "wireguard.prepare.begin", server_id, {"plan": plan["hash"], "writes": plan["writes"], "egress": (plan["egress"] or {}).get("pattern"),
                                                                              "tables": (plan["egress"] or {}).get("tables"), "snapshot": bool(snapshot_ref)})
            db.commit()
        try:
            done = provision.apply(router, spec, plan, private)
        except provision.PrepareFailed as failure:
            with self.sessions() as db:
                current = db.get(WgServer, server_id)
                current.write_approved_at, current.write_approved_by, current.write_scope = was
                member = db.scalar(select(WgMember).where(WgMember.group_id == group_id, WgMember.server_id == server_id))
                member.routes_approved_at, member.routes_approved_by = routes_was
                current.status = "needs_sync" if current.status == "ready" else current.status
                self._save_prep(db, current, blocked={"code": failure.code, "at": utcnow().isoformat()})
                self._audit(db, actor.id, "wireguard.prepare.rolled_back", server_id, {"plan": plan["hash"], "reason": failure.code, "restored": getattr(failure, "restored", {}),
                                                                                         "created": len(failure.created)})
                db.commit()
            self.secrets.delete(snapshot_ref)
            return {"status": "ROLLED_BACK", "error": failure.code, "detail": failure.detail, "restored": getattr(failure, "restored", {}), "writes_done": bool(failure.created)}
        old_snapshot = prep.get("snapshot_ref")
        pe = plan["egress"] or {}
        with self.sessions() as db:
            current = db.get(WgServer, server_id)
            changes = dict(prepared_at=utcnow().isoformat(), blocked=None, snapshot_ref=snapshot_ref, created=done["created"],
                           egress_summary={"pattern": pe.get("pattern"), "tables": pe.get("tables"), "interfaces": pe.get("interfaces"), "tunnel": pe.get("tunnel"),
                                           "traffic_verified": False})
            if pe.get("pattern") in ("selected_table",):
                changes["egress"] = {"kind": "table", "table": pe["tables"][0]}
            elif pe.get("confirmed_uplink"):
                changes["egress"] = {"kind": "main"}
            self._save_prep(db, current, **changes)
            current.status = "online"
            self._audit(db, actor.id, "wireguard.prepare.done", server_id, {"plan": plan["hash"], "created": len(done["created"]), "egress": pe.get("pattern")})
            db.commit()
        if old_snapshot and old_snapshot != snapshot_ref:
            self.secrets.delete(old_snapshot)
        # the group's peers go onto this router now (customers that already exist are placed; the router is READY only when they read back correctly)
        try:
            sync = self.configure_node(actor, group_id, server_id)
        except ValueError as exc:                               # the router IS prepared; only the customers' placement could not be confirmed
            sync = {"ok": False, "error": str(exc)}
        with self.sessions() as db:
            return {"status": "READY" if sync.get("ok") else "NEEDS_SYNC", "created": len(done["created"]), "sync": {k: sync.get(k) for k in ("ok", "drift", "error", "owned_peers")},
                    "server": self.server_view(db, db.get(WgServer, server_id)), "writes_done": True}

    # ------------------------------------------------------------------------------------------------------------------ 3b. a customer's account changed: the group's routers follow
    inline = False                                              # tests run the convergence in the caller's thread

    def converge_customer_later(self, customer_id) -> None:
        """After a customer is disabled, enabled, renewed or moved: bring that customer's WireGuard peers on every group router in line, off the request. Best effort and never
        raises (the save already succeeded); a customer without a WireGuard peer costs one indexed query and nothing else. The scheduled reconcile remains the safety net."""
        try:
            with self.sessions() as db:
                if db.scalar(select(WgPeer.id).where(WgPeer.customer_id == customer_id, WgPeer.scoped_router_id.is_(None)).limit(1)) is None:
                    return                                       # the common case: no WireGuard identity, nothing to do, no thread
        except Exception:                                        # noqa: BLE001
            return
        if self.inline:
            self._converge_quietly(customer_id)
        else:
            threading.Thread(target=self._converge_quietly, args=(customer_id,), name="wg-converge", daemon=True).start()

    def _converge_quietly(self, customer_id) -> None:
        try:
            with self.sessions() as db:
                groups = sorted(set(db.scalars(select(WgPeer.group_id).where(WgPeer.customer_id == customer_id, WgPeer.scoped_router_id.is_(None))).all()))
                if not groups:
                    return
                owner = db.scalar(select(Admin).where(Admin.role == "owner", Admin.status == "active").order_by(Admin.created_at))
                if owner is None:
                    return
                db.expunge(owner)
            for group_id in groups:
                self.sync_group(owner, group_id)
        except Exception:                                       # noqa: BLE001 - the customer change already succeeded
            pass

    # ------------------------------------------------------------------------------------------------------------------ 4. Remove what Prepare created
    def prepare_undo(self, actor, server_id, *, confirm) -> dict:
        """Take back the tagged objects Prepare made on this router (and this group's peers and interface, when nothing foreign is left). Nothing without our comment is touched."""
        self._owner(actor)
        if confirm is not True:
            raise ValueError("prepare_not_confirmed")
        row, group_id, _ref, spec, target, view, wanted, prep = self._prepare_context(server_id)
        router = self.router_for(type("Target", (), target)())
        try:
            data = router.snapshot()
            objects = provision.owned_objects(data, spec["marker"])
            for path, comment in objects:
                router.remove_owned(path, comment)
            after = router.snapshot()
        except ValueError as exc:
            return {"status": "ERROR", "error": str(exc), "writes_done": False}
        left = provision.owned_objects(after, spec["marker"])
        peers = None
        if not left:
            peers = self.rollback_server(actor, group_id, server_id, dry_run=False, remove_interface=True) if target["approved"] else None
        with self.sessions() as db:
            current = db.get(WgServer, server_id)
            if not left:
                current.status = "online"
                current.write_approved_at, current.write_approved_by, current.write_scope = None, "", ""
                self._save_prep(db, current, prepared_at=None, created=None, egress_summary=None, blocked=None)
            self._audit(db, actor.id, "wireguard.prepare.undone", server_id, {"removed": len(objects), "left": len(left)})
            db.commit()
        return {"status": "UNDONE" if not left else "PARTIAL", "removed": [c for _, c in objects], "left": [c for _, c in left], "peers": peers, "writes_done": bool(objects)}

    def delete_mikrotik(self, actor, server_id, *, confirm) -> dict:
        """Remove a router's ENTRY from AccountingPlus (its saved connection and notes). The router itself is never contacted. Refused while the router still holds customers'
        peers or objects AccountingPlus created: undo the preparation first."""
        self._owner(actor)
        if confirm is not True:
            raise ValueError("prepare_not_confirmed")
        with self.sessions() as db:
            row = db.get(WgServer, server_id)
            if row is None:
                raise ValueError("server_missing")
            prep = self._prep(row)
            placements = db.scalars(select(WgPlacement).where(WgPlacement.server_id == server_id)).all()
            if prep.get("prepared_at") or prep.get("created") or any(p.actual_state not in ("pending", "missing") for p in placements):
                raise ValueError("server_in_use")
            refs = [r for r in (row.ssh_credential_ref, prep.get("snapshot_ref")) if r]
            for member in db.scalars(select(WgMember).where(WgMember.server_id == server_id)).all():
                db.delete(member)
            for placement in placements:
                db.delete(placement)
            self._audit(db, actor.id, "wireguard.server.delete", server_id, {"name": row.name})
            db.delete(row)
            db.commit()
        for ref in refs:
            self.secrets.delete(ref)
        return {"ok": True, "router_contacted": False}

    def set_egress_choice(self, actor, server_id, choice: dict) -> dict:
        """Remember the Owner's one routing decision for this router (a table that really carries a tunnel, or the plain uplink) so Prepare reuses it."""
        self._owner(actor)
        if choice.get("kind") not in {"table", "main"} or (choice["kind"] == "table" and not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", str(choice.get("table", "")))):
            raise ValueError("egress_choice_invalid")
        with self.sessions() as db:
            row = db.get(WgServer, server_id)
            if row is None:
                raise ValueError("server_missing")
            self._save_prep(db, row, egress=({"kind": "main"} if choice["kind"] == "main" else {"kind": "table", "table": choice["table"]}))
            self._audit(db, actor.id, "wireguard.prepare.egress_choice", server_id, {"choice": choice["kind"], "table": choice.get("table", "")})
            db.commit()
        return self.prepare_plan(actor, server_id)


def _banner(host: str, port: int, timeout: float = 3.0) -> str:
    """What is listening on a TCP port: ``ssh`` if it greets with an SSH banner (such a port is refused), ``api`` if it stays silent (a TLS service waits for the client hello), else ``other``."""
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except ConnectionRefusedError:
        raise ValueError("port_closed") from None
    except OSError:
        raise ValueError("router_unreachable") from None
    try:
        sock.settimeout(1.5)
        try:
            data = sock.recv(16)
        except socket.timeout:
            data = b""
        except OSError:
            data = b"?"
    finally:
        sock.close()
    if data.startswith(b"SSH-"):
        return "ssh"
    return "api" if data == b"" else "other"


def _capability_of(version: str) -> dict:
    from ng.wireguard.service import _capability
    return _capability(version)
