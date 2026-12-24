"""Bulk management, server-to-server migration, daily backups and disaster recovery for Sanaei panels. Owner only; every operation leaves durable, per-user results.

* SELECTION. A list is paged and filtered on the server. A bulk action takes either explicit ids or a filter plus the count the Owner saw ("every user matching this filter, across the
  pages"); if the matching set has changed since, the action is refused with `selection_changed` instead of acting on a different set.
* MIGRATION / RESTORE. One engine moves users to another panel from a SOURCE that is either the live source panel or a backup, so a panel that is gone is no obstacle. Per user: check
  (preview), create the client on the target with the SAME identity (uuid, password, auth, subscription id) in a compatible inbound, read it back and prove the identity, record the
  placement on the target, and only then, and only when asked, remove the client from the source. Nothing on the source is touched before the target is verified. A failure leaves the
  source as it was and (if this call had created the target client) removes what it created. A retry resumes: a target client that is already there with the same identity counts as done.
  Usage is not double counted: the customer's usage is kept centrally; the target placement starts its panel counters at 0 and its per-client limit is what was left.
* BACKUPS. A versioned snapshot, sealed (AES-GCM, key derived from the platform backup key) before it is stored, of ONE panel (its inbound definitions, the managed clients' identities, the AccountingPlus placements, the server and domain records without
  any credential). Daily, full once a week and incremental in between, scheduled by the ops job `sanaei_backup` (safe against duplicate runs). Retention: see RETENTION below.
"""
import hashlib
import json
import uuid
from datetime import datetime, timedelta

from sqlalchemy import func, or_, select

from ng.domain.rbac import Denied, owner_like
from ng.models import AuditEvent, Customer, RasAssignment, RasEndpoint, RasRoute, RemoteSetting, SanaeiBackup, SanaeiJob, SanaeiJobItem, ServerDomain, TunnelServer
from ng.ras import capabilities
from ng.ras.sanaei import CAPABILITIES, PanelError, _object, identity_changes
from ng.security import vault
from ng.timeutil import aware, utcnow

FORMAT = 1
FULL_EVERY = timedelta(days=7)
MAX_SELECTION = 20000
CHUNK = 25
# Retention: the ONLY automatic deletion is a failed or an empty backup record older than 3 days. A successful (complete or partial) backup is never deleted by AccountingPlus; the Owner deletes those by hand.
LIVE_KEY = "sanaei_live"                         # remote_settings row: the Owner's switch for bulk changes that write to real panels (default off)
RETENTION = {"failed_days": 3}
NOT_RECOVERABLE = ("panel_admin_login", "ssh_credential_of_the_server", "subscription_links_until_the_next_sync", "panel_traffic_counters_of_the_old_clients",
                   "xray_template_and_routing_rules_of_the_old_panel", "per_customer_routes")
MARKER = "AccountingPlus:"


def _digest(value) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


class SanaeiOps:
    def __init__(self, ras, credential_key: bytes | None = None):
        self.ras = ras
        # A backup holds every managed client's uuid / password / subscription id: it is sealed (AES-GCM) under a key derived from the platform's own backup key before it reaches the
        # secret store, whose files are only protected by their mode. Without that key no backup is written (never a plaintext one).
        self._key = vault.derive_key(credential_key, b"sanaei-backups") if credential_key else None

    def _seal(self, body: dict) -> bytes:
        if self._key is None:
            raise ValueError("backup_key_unavailable")
        return vault.seal_json(self._key, json.loads(json.dumps(body, default=str)))

    def _open(self, data: bytes) -> dict:
        if not vault.is_sealed(data):                                            # a body written before sealing existed: still readable, reported as not encrypted
            return json.loads(data)
        if self._key is None:
            raise ValueError("backup_key_unavailable")
        try:
            return vault.open_json(self._key, data)
        except ValueError:
            raise ValueError("backup_integrity_failed") from None

    # ------------------------------------------------------------------------------------------------------------------ the live switch
    def live_view(self) -> dict:
        with self.ras.sessions() as db:
            row = db.get(RemoteSetting, LIVE_KEY)
        return {"enabled": bool(row and row.enabled), "changed_by": row.changed_by if row else "", "changed_at": row.changed_at.isoformat() if row and row.changed_at else None,
                "note": row.note if row else ""}

    def set_live(self, actor, enabled: bool, note: str = "") -> dict:
        """The Owner's switch for bulk changes that WRITE to real panels (delete, migration, restore). Off until the Owner has the live acceptance results: previews, backups and
        local-only forgetting work without it."""
        if actor is None or getattr(actor, "role", "") != "owner":
            raise Denied("owner_only")
        with self.ras.sessions() as db:
            row = db.get(RemoteSetting, LIVE_KEY) or RemoteSetting(id=LIVE_KEY)
            db.add(row)
            row.enabled, row.changed_by, row.changed_at, row.note = int(bool(enabled)), actor.username[:64], utcnow(), (note or "")[:200]
            self.ras.directory._audit(db, actor.id, "sanaei.live.switch", "sanaei", LIVE_KEY, {"enabled": bool(enabled), "note": row.note})
            db.commit()
        return self.live_view()

    @staticmethod
    def writes_to_panels(kind: str, options: dict) -> bool:
        return kind in ("migrate", "restore") or (kind == "delete" and not options.get("local_only"))

    def require_live(self, actor, job_id: str) -> None:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        with self.ras.sessions() as db:
            job = db.get(SanaeiJob, job_id)
            if job is None:
                raise ValueError("job_missing")
            needs = self.writes_to_panels(job.kind, json.loads(job.options or "{}"))
        if needs and not self.live_view()["enabled"]:
            raise ValueError("live_operations_not_enabled")

    # ------------------------------------------------------------------------------------------------------------------ access
    def _gate(self, actor, endpoint_id: str, capability: str | None = None) -> RasEndpoint:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        with self.ras.sessions() as db:
            endpoint = db.get(RasEndpoint, endpoint_id)
            if endpoint is None or endpoint.kind != "sanaei":
                raise ValueError("ras_missing")
            if capability and endpoint.ssh_server_id:
                server = db.get(TunnelServer, endpoint.ssh_server_id)
                if server is not None and not capabilities.allows(server, capability):
                    raise ValueError(capabilities.missing(server, capability))
            db.expunge(endpoint)
            return endpoint

    def _panel(self, endpoint):
        """The panel client of one endpoint (a login happens on first use) or (None, reason) when it cannot be reached."""
        try:
            client = self.ras._client(endpoint)
            client.inbounds()
            return client, ""
        except (PanelError, ValueError, OSError) as exc:
            return None, (str(exc) or type(exc).__name__)[:80]

    # ------------------------------------------------------------------------------------------------------------------ the paged, filtered list
    def _filtered(self, endpoint_id: str, f: dict):
        query = select(RasAssignment, Customer.username).join(Customer, Customer.id == RasAssignment.customer_id).where(RasAssignment.endpoint_id == endpoint_id)
        state = (f or {}).get("state") or ""
        query = query.where(RasAssignment.sync_state == "removed") if state == "removed" else query.where(RasAssignment.sync_state != "removed")
        if (f or {}).get("q"):
            query = query.where(func.lower(Customer.username).like("%" + str(f["q"]).lower().replace("%", "").replace("_", r"\_") + "%", escape="\\"))
        if (f or {}).get("protocol"):
            query = query.where(RasAssignment.protocol == f["protocol"])
        if state == "error":
            query = query.where(RasAssignment.last_error != "")
        elif state == "ready":
            query = query.where(RasAssignment.provisioning_state == "ready", RasAssignment.last_error == "")
        elif state == "pending":
            query = query.where(RasAssignment.provisioning_state != "ready")
        elif state == "disabled":
            query = query.where(RasAssignment.enabled == 0)
        return query.order_by(Customer.username, RasAssignment.protocol)

    def page(self, actor, endpoint_id: str, f: dict, page: int = 1, page_size: int = 50) -> dict:
        self._gate(actor, endpoint_id)
        page, page_size = max(1, int(page)), max(1, min(int(page_size), 500))
        with self.ras.sessions() as db:
            total = db.scalar(select(func.count()).select_from(self._filtered(endpoint_id, f).subquery())) or 0
            rows = db.execute(self._filtered(endpoint_id, f).limit(page_size).offset((page - 1) * page_size)).all()
            return {"total": int(total), "page": page, "page_size": page_size,
                    "items": [{"id": a.id, "customer_id": a.customer_id, "username": name, "protocol": a.protocol, "enabled": bool(a.enabled), "state": a.provisioning_state,
                               "last_error": a.last_error or "", "inbound_ref": a.inbound_ref or "", "traffic_limit_bytes": a.traffic_limit_bytes,
                               "bytes_in": int(a.bytes_in or 0), "bytes_out": int(a.bytes_out or 0), "online_state": a.online_state} for a, name in rows]}

    def _select(self, db, endpoint_id: str, selection: dict) -> list[tuple]:
        """The (assignment, username) rows a selection names: explicit ids, or every row matching a filter (checked against the count the Owner saw), minus exclusions."""
        selection = selection or {}
        if selection.get("ids"):
            rows = db.execute(self._filtered(endpoint_id, {}).where(RasAssignment.id.in_(list(selection["ids"])[:MAX_SELECTION]))).all()
        elif selection.get("filter") is not None:
            rows = db.execute(self._filtered(endpoint_id, selection["filter"]).limit(MAX_SELECTION + 1)).all()
            if selection.get("expected_count") is not None and int(selection["expected_count"]) != len(rows):
                raise ValueError("selection_changed")
        else:
            raise ValueError("selection_empty")
        skip = set(selection.get("exclude_ids") or [])
        rows = [(a, n) for a, n in rows if a.id not in skip]
        if not rows:
            raise ValueError("selection_empty")
        if len(rows) > MAX_SELECTION:
            raise ValueError("selection_too_large")
        return rows

    # ------------------------------------------------------------------------------------------------------------------ sources: the live panel or a backup
    @staticmethod
    def _bundles(inbound_rows: list) -> dict:
        """email -> {client, inbound (definition without clients), dedicated} from a panel's inbound list."""
        out = {}
        for row in inbound_rows:
            settings = _object(row.get("settings"))
            definition = {k: row.get(k) for k in ("id", "remark", "enable", "listen", "port", "protocol", "expiryTime", "total")}
            definition.update(settings=json.dumps({k: v for k, v in settings.items() if k != "clients"}), streamSettings=row.get("streamSettings"), sniffing=row.get("sniffing"))
            for client in settings.get("clients") or []:
                if client.get("email"):
                    out[client["email"]] = {"client": client, "inbound": definition, "dedicated": str(row.get("remark") or "").startswith("acct-")}
        return out

    def _backup_bundles(self, resolved: dict) -> dict:
        by_remark = {i["remark"]: i for i in resolved["inbounds"]}
        out = {}
        for email, entry in resolved["clients"].items():
            definition = by_remark.get(entry["inbound_remark"])
            if definition is not None:
                out[email] = {"client": entry["client"], "inbound": definition, "dedicated": entry["inbound_remark"].startswith("acct-")}
        return out

    # ------------------------------------------------------------------------------------------------------------------ backups
    def snapshot(self, actor, endpoint_id: str, kind: str = "manual") -> dict:
        """Take one backup of one panel now (the daily job calls this with actor None through `daily`). Reads the panel; writes only the encrypted body and its index row."""
        endpoint = self._gate(actor, endpoint_id, "backup_restore") if actor is not None else None
        if endpoint is None:
            with self.ras.sessions() as db:
                endpoint = db.get(RasEndpoint, endpoint_id)
                if endpoint is None or endpoint.kind != "sanaei":
                    raise ValueError("ras_missing")
                db.expunge(endpoint)
        client, reason = self._panel(endpoint)
        row_id = uuid.uuid4().hex
        if client is None:
            with self.ras.sessions() as db:
                last = db.scalar(select(SanaeiBackup).where(SanaeiBackup.endpoint_id == endpoint.id).order_by(SanaeiBackup.taken_at.desc()).limit(1))
                if last is not None and last.status == "failed" and last.error == reason and last.kind == kind:       # the same failure again: one record that says when it last happened, not one per attempt
                    last.taken_at = utcnow()
                    db.commit()
                    return {"ok": False, "id": last.id, "error": reason}
            self._index(SanaeiBackup(id=row_id, endpoint_id=endpoint.id, endpoint_name=endpoint.name, kind=kind, status="failed", error=reason, taken_at=utcnow()))
            return {"ok": False, "id": row_id, "error": reason}
        inbound_rows = client.inbounds()
        with self.ras.sessions() as db:
            assignments = db.execute(select(RasAssignment, Customer.username).join(Customer, Customer.id == RasAssignment.customer_id).where(
                RasAssignment.endpoint_id == endpoint.id, RasAssignment.sync_state != "removed")).all()
            routes = {r.assignment_id: r for r in db.scalars(select(RasRoute).join(RasAssignment, RasAssignment.id == RasRoute.assignment_id).where(RasAssignment.endpoint_id == endpoint.id)).all()}
            server = db.get(TunnelServer, endpoint.ssh_server_id) if endpoint.ssh_server_id else None
            domain = db.get(ServerDomain, endpoint.ssh_server_id) if endpoint.ssh_server_id else None
            parent = db.scalar(select(SanaeiBackup).where(SanaeiBackup.endpoint_id == endpoint.id, SanaeiBackup.kind.in_(("daily", "manual")), SanaeiBackup.status != "failed")
                               .order_by(SanaeiBackup.taken_at.desc()).limit(1))
            full_parent = parent
            while full_parent is not None and full_parent.parent_id:
                full_parent = db.get(SanaeiBackup, full_parent.parent_id)
            use_parent = parent if (parent is not None and full_parent is not None and utcnow() - aware(full_parent.taken_at) < FULL_EVERY) else None
            emails = {(a.remote_email or name): (a, name) for a, name in assignments}
            bundles = self._bundles(inbound_rows)
            managed = {e: b for e, b in bundles.items() if e in emails or b["dedicated"] or str(b["client"].get("comment") or "").startswith(MARKER)}
            clients = {e: {"inbound_remark": b["inbound"]["remark"], "inbound_id": b["inbound"]["id"], "protocol": b["inbound"]["protocol"], "client": b["client"]} for e, b in managed.items()}
            digests = {e: _digest(c["client"]) for e, c in clients.items()}          # compared against the parent's clients, not stored
            body = {"format": FORMAT, "taken_at": utcnow().isoformat(), "kind": kind, "incremental": False, "parent": None,
                    "endpoint": {k: getattr(endpoint, k) for k in ("name", "endpoint", "kind", "origin", "route_mode", "route_tunnel_id", "route_candidates")},
                    "server": {k: getattr(server, k) for k in ("name", "host", "ssh_port", "ssh_user", "auth_kind", "host_fp", "role")} if server else None,
                    "domain": {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in vars(domain).items() if not k.startswith("_")} if domain else None,
                    "inbounds": [{**d, "foreign_clients": 0} for d in {b["inbound"]["remark"]: b["inbound"] for b in bundles.values()}.values()],
                    "assignments": [{"id": a.id, "customer_id": a.customer_id, "username": name, "protocol": a.protocol, "remote_email": a.remote_email or name,
                                     "inbound_ref": a.inbound_ref or "", "traffic_limit_bytes": a.traffic_limit_bytes, "enabled": int(a.enabled or 0),
                                     "route": {"mode": routes[a.id].mode, "tunnel_id": routes[a.id].tunnel_id} if a.id in routes else None} for a, name in assignments],
                    "usage": {a.id: [int(a.bytes_in or 0), int(a.bytes_out or 0)] for a, name in assignments}, "assignments_removed": [],
                    "clients": clients, "removed": []}
            changed = len(clients)
            if use_parent is not None:
                before = self._resolve(use_parent.id)
                if before is not None:
                    prior = {e: _digest(c["client"]) for e, c in before["clients"].items()}
                    before_a = {a["id"]: _digest({k: v for k, v in a.items() if k not in ("bytes_in", "bytes_out")}) for a in before["assignments"]}
                    now_a = {a["id"]: _digest(a) for a in body["assignments"]}
                    body.update(incremental=True, parent=use_parent.id, clients={e: c for e, c in clients.items() if prior.get(e) != digests[e]},
                                removed=sorted(set(prior) - set(clients)), assignments=[a for a in body["assignments"] if before_a.get(a["id"]) != now_a[a["id"]]],
                                assignments_removed=sorted(set(before_a) - set(now_a)))
                    changed = len(body["clients"]) + len(body["removed"])
            data = self._seal(body)
            ref = self.ras.directory.secrets.put(data)
            completeness = self._completeness(body, clients, assignments)
            backup = SanaeiBackup(id=row_id, endpoint_id=endpoint.id, endpoint_name=endpoint.name, kind=kind, version=FORMAT, taken_at=utcnow(),
                                  status="complete" if not completeness["unrecoverable"] else "partial", secret_ref=ref, sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data),
                                  parent_id=body["parent"], clients=len(clients), inbounds=len(body["inbounds"]), changed=changed, completeness=json.dumps(completeness))
            db.add(backup)
            self.ras.directory._audit(db, actor.id if actor is not None else None, "sanaei.backup", "ras_endpoint", endpoint.id,
                                      {"backup": row_id, "kind": kind, "clients": len(clients), "changed": changed, "incremental": body["incremental"], "sha256": backup.sha256[:16]})
            db.commit()
            return {"ok": True, "id": row_id, "kind": kind, "clients": len(clients), "changed": changed, "incremental": body["incremental"], "status": backup.status, "size_bytes": len(data)}

    def _index(self, row: SanaeiBackup) -> None:
        with self.ras.sessions() as db:
            db.add(row)
            db.commit()

    @staticmethod
    def _completeness(body: dict, clients: dict, assignments) -> dict:
        have = set(clients)
        gone = [{"username": name, "protocol": a.protocol, "reason": "client_not_on_the_panel"} for a, name in assignments if (a.remote_email or name) not in have]
        return {"format": FORMAT, "recoverable": len(assignments) - len(gone), "unrecoverable": gone, "not_recoverable": list(NOT_RECOVERABLE),
                "has_identities": all("id" in c["client"] or "password" in c["client"] or "auth" in c["client"] for c in clients.values())}

    def _load(self, backup_id: str) -> tuple[SanaeiBackup, dict] | None:
        with self.ras.sessions() as db:
            row = db.get(SanaeiBackup, backup_id)
            if row is None or not row.secret_ref:
                return None
            db.expunge(row)
        data = self.ras.directory.secrets.get(row.secret_ref)
        if hashlib.sha256(data).hexdigest() != row.sha256:
            raise ValueError("backup_integrity_failed")
        return row, self._open(data)

    def _resolve(self, backup_id: str) -> dict | None:
        """The full picture a backup stands for: an incremental is laid over its parent chain. None when a link of the chain is gone or damaged."""
        chain, seen = [], set()
        current = backup_id
        while current:
            if current in seen:
                return None
            seen.add(current)
            loaded = self._load(current)
            if loaded is None:
                return None
            chain.append(loaded[1])
            current = loaded[1].get("parent")
        full = chain[-1]
        clients = dict(full["clients"])
        for later in reversed(chain[:-1]):
            clients.update(later["clients"])
            for email in later.get("removed", []):
                clients.pop(email, None)
        assignments = {a["id"]: a for a in full["assignments"]}
        for later in reversed(chain[:-1]):
            assignments.update({a["id"]: a for a in later["assignments"]})
            for ident in later.get("assignments_removed", []):
                assignments.pop(ident, None)
        newest = chain[0]
        usage = newest.get("usage", {})
        merged = [{**a, "bytes_in": usage.get(a["id"], [0, 0])[0], "bytes_out": usage.get(a["id"], [0, 0])[1]} for a in assignments.values() if a["id"] in usage]
        return {**newest, "clients": clients, "assignments": merged, "incremental": False, "chain": len(chain)}

    # ---- records: classes, what the daily job may delete, and the Owner's manual deletion
    def _files(self):
        """The references of the files that exist in the secret store, or None when the store cannot list them (then nothing is ever called "missing")."""
        try:
            return set(self.ras.directory.secrets.names())
        except Exception:                                                              # noqa: BLE001
            return None

    @staticmethod
    def _class_of(row, files) -> str:
        """failed: no file by construction. empty: nothing to recover (no clients and no inbounds, or the file is definitely gone). valid: everything else; a damaged file is found when it is verified."""
        if row.status == "failed":
            return "failed"
        if not row.secret_ref or (files is not None and row.secret_ref not in files) or (row.clients == 0 and row.inbounds == 0):
            return "empty"
        return "valid"

    def _describe(self, db, rows) -> list[dict]:
        files = self._files()
        kids: dict = {}
        for r in db.scalars(select(SanaeiBackup)).all():
            if r.parent_id:
                kids[r.parent_id] = kids.get(r.parent_id, 0) + 1
        newest: dict = {}
        for r in sorted(db.scalars(select(SanaeiBackup)).all(), key=lambda x: aware(x.taken_at), reverse=True):
            if self._class_of(r, files) == "valid" and r.endpoint_id not in newest:
                newest[r.endpoint_id] = r.id
        known = {e.id for e in db.scalars(select(RasEndpoint)).all()}
        out = []
        for b in rows:
            cls = self._class_of(b, files)
            out.append({"id": b.id, "endpoint_id": b.endpoint_id, "endpoint_name": b.endpoint_name, "panel_exists": b.endpoint_id in known, "kind": b.kind, "status": b.status,
                        "class": cls, "file": "none" if not b.secret_ref else "unknown" if files is None else "present" if b.secret_ref in files else "missing",
                        "taken_at": aware(b.taken_at).isoformat(), "clients": b.clients, "inbounds": b.inbounds, "changed": b.changed, "incremental": bool(b.parent_id),
                        "size_bytes": b.size_bytes, "error": b.error, "dependents": kids.get(b.id, 0), "newest_valid": newest.get(b.endpoint_id) == b.id,
                        "auto_delete_at": (aware(b.taken_at) + timedelta(days=RETENTION["failed_days"])).isoformat() if cls in ("failed", "empty") and b.kind != "detach" else ""})
        return out

    def list_backups(self, actor, endpoint_id: str | None = None, cls: str = "", limit: int = 500) -> list[dict]:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        with self.ras.sessions() as db:
            query = select(SanaeiBackup).order_by(SanaeiBackup.taken_at.desc())
            if endpoint_id:
                query = query.where(SanaeiBackup.endpoint_id == endpoint_id)
            items = self._describe(db, db.scalars(query).all())
        if cls:
            items = [i for i in items if i["class"] == cls]
        return items[:max(1, min(int(limit), 2000))]

    def backup_summary(self, actor) -> dict:
        items = self.list_backups(actor, limit=2000)
        by = {}
        for i in items:
            row = by.setdefault(i["class"], {"count": 0, "bytes": 0})
            row["count"] += 1
            row["bytes"] += int(i["size_bytes"] or 0)
        return {"classes": by, "total": len(items), "bytes": sum(r["bytes"] for r in by.values()), "failed_days": RETENTION["failed_days"]}

    def _plan_delete(self, selector: dict) -> dict:
        """What a deletion would remove and what it would keep, for a list of ids or a whole class. Reads only."""
        with self.ras.sessions() as db:
            everything = db.scalars(select(SanaeiBackup)).all()
            described = {d["id"]: d for d in self._describe(db, everything)}
            running = {j.backup_id for j in db.scalars(select(SanaeiJob).where(SanaeiJob.state == "running")).all() if j.backup_id}
            parents = {r.id: r.parent_id for r in everything}
        ids = selector.get("ids")
        if ids is not None:
            wanted = [str(i) for i in ids]
            if len(wanted) > MAX_SELECTION or len(set(wanted)) != len(wanted):
                raise ValueError("selection_invalid")
            missing = [i for i in wanted if i not in described]
            if missing:
                raise ValueError("backup_missing")
            picked = [described[i] for i in wanted]
        else:
            cls = selector.get("cls")
            if cls not in ("failed", "empty"):
                raise ValueError("selection_invalid")
            picked = [d for d in described.values() if d["class"] == cls and (not selector.get("endpoint_id") or d["endpoint_id"] == selector["endpoint_id"])]
        chosen = {d["id"] for d in picked}
        keep, protected = [], []
        for d in picked:
            children = [i for i, parent in parents.items() if parent == d["id"]]
            if d["id"] in running:
                protected.append({"id": d["id"], "why": "in_use_by_a_restore"})
            elif any(c not in chosen for c in children):
                protected.append({"id": d["id"], "why": "has_dependents"})                  # later incremental backups need this one: select them too, or keep it
            elif selector.get("cls") and d["kind"] == "detach":
                protected.append({"id": d["id"], "why": "removal_backup"})
            else:
                keep.append(d)
        valid = [d for d in keep if d["class"] == "valid"]
        names = sorted({d["endpoint_name"] for d in valid if d["newest_valid"]})
        left = {d["endpoint_id"] for d in valid if d["newest_valid"]}
        all_valid = {}
        for d in described.values():
            if d["class"] == "valid":
                all_valid.setdefault(d["endpoint_id"], set()).add(d["id"])
        last_recovery = sorted({d["endpoint_name"] for d in valid if all_valid.get(d["endpoint_id"], set()) <= {v["id"] for v in valid}})
        return {"items": keep, "count": len(keep), "protected": protected, "valid": len(valid), "bytes": sum(int(d["size_bytes"] or 0) for d in keep),
                "files": sum(1 for d in keep if d["file"] in ("present", "unknown")), "newest_valid_of": names, "no_recovery_left_for": last_recovery,
                "classes": {c: sum(1 for d in keep if d["class"] == c) for c in ("failed", "empty", "valid")}}

    def delete_preview(self, actor, selector: dict) -> dict:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        return {**self._plan_delete(selector), "writes_done": False}

    def delete_backups(self, actor, selector: dict, expected: int, confirm: str = "") -> dict:
        """Delete backup RECORDS and their stored FILES together (never one without the other, and never anything on a panel or in the customer records). The file goes first and is
        confirmed gone; only then the record. Valid backups need the typed phrase `DELETE <count>`; the route has already asked for the Owner's password."""
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        plan = self._plan_delete(selector)
        if plan["count"] != int(expected):
            raise ValueError("selection_changed")
        if plan["valid"] and confirm != f"DELETE {plan['count']}":
            raise ValueError("confirmation_required")
        result = self._remove(plan["items"])
        with self.ras.sessions() as db:
            self.ras.directory._audit(db, actor.id, "sanaei.backup.delete", "sanaei_backup", "bulk" if len(plan["items"]) > 1 else (plan["items"][0]["id"] if plan["items"] else "none"),
                                      {"selector": "ids" if selector.get("ids") is not None else selector.get("cls"), "classes": plan["classes"], "records_removed": result["records"],
                                       "files_removed": result["files"], "bytes_freed": result["bytes"], "refused": result["refused"][:20], "ids": [d["id"] for d in plan["items"]][:50],
                                       "protected": len(plan["protected"])})
            db.commit()
        return {"ok": not result["refused"], "records_removed": result["records"], "files_removed": result["files"], "bytes_freed": result["bytes"], "refused": result["refused"],
                "protected": plan["protected"]}

    def _remove(self, items) -> dict:
        store, done = self.ras.directory.secrets, {"records": 0, "files": 0, "bytes": 0, "refused": []}
        for item in items:
            with self.ras.sessions() as db:
                row = db.get(SanaeiBackup, item["id"])
                if row is None:
                    continue
                if row.secret_ref:
                    try:
                        existed = row.secret_ref in set(store.names())
                    except Exception:                                                  # noqa: BLE001
                        existed = True
                    try:
                        store.delete(row.secret_ref)
                        still = row.secret_ref in set(store.names())
                    except Exception:                                                  # noqa: BLE001
                        still = True
                    if still:
                        done["refused"].append({"id": row.id, "why": "file_not_removed"})      # the record stays: it must never claim a file that is not there, nor hide one that is
                        continue
                    if existed:                                                        # a file that was already gone is not counted as removed
                        done["files"] += 1
                        done["bytes"] += int(row.size_bytes or 0)
                db.delete(row)
                db.commit()
                done["records"] += 1
        return done

    def prune(self) -> int:
        """The only automatic deletion: failed and empty records older than 3 days (never a removal backup, never one a later backup builds on, never one a restore is using)."""
        cutoff = utcnow() - timedelta(days=RETENTION["failed_days"])
        with self.ras.sessions() as db:
            old = [b.id for b in db.scalars(select(SanaeiBackup)).all() if aware(b.taken_at) < cutoff]
        if not old:
            return 0
        plan, victims = self._plan_delete({"ids": old}), []
        for item in plan["items"]:
            if item["class"] in ("failed", "empty") and item["kind"] != "detach":
                victims.append(item)
        result = self._remove(victims)
        if result["records"]:
            with self.ras.sessions() as db:
                self.ras.directory._audit(db, None, "sanaei.backup.retention", "sanaei_backup", "daily", {"records_removed": result["records"], "files_removed": result["files"], "bytes_freed": result["bytes"]})
                db.commit()
        return result["records"]

    def verify(self, actor, backup_id: str) -> dict:
        """Check a backup before it is trusted: the stored body matches its hash, the chain to its full backup is intact, and every placement has the identity it needs. Reads only
        AccountingPlus' own store: the panel it came from is not contacted."""
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        checks, report = [], {"id": backup_id}
        try:
            loaded = self._load(backup_id)
        except ValueError as exc:
            return {"ok": False, "checks": [{"check": "hash", "ok": False, "detail": str(exc)}], "recoverable": 0, "unrecoverable": [], "not_recoverable": list(NOT_RECOVERABLE)}
        if loaded is None:
            return {"ok": False, "checks": [{"check": "stored", "ok": False, "detail": "backup_missing"}], "recoverable": 0, "unrecoverable": [], "not_recoverable": list(NOT_RECOVERABLE)}
        row, body = loaded
        checks.append({"check": "hash", "ok": True, "detail": row.sha256[:12]})
        checks.append({"check": "encrypted", "ok": vault.is_sealed(self.ras.directory.secrets.get(row.secret_ref)), "detail": "AES-GCM" if self._key else "no_key"})  # noqa: E501
        checks.append({"check": "format", "ok": body.get("format") == FORMAT, "detail": str(body.get("format"))})
        try:
            resolved, why = self._resolve(backup_id), "parent_missing_or_damaged"
        except ValueError as exc:                                                    # a link of the chain no longer matches its hash
            resolved, why = None, str(exc)
        checks.append({"check": "chain", "ok": resolved is not None, "detail": str(resolved["chain"]) if resolved else why})
        if resolved is None:
            return {"ok": False, "checks": checks, "recoverable": 0, "unrecoverable": [], "not_recoverable": list(NOT_RECOVERABLE)}
        have = set(resolved["clients"])
        gone = [{"username": a["username"], "protocol": a["protocol"], "reason": "client_not_in_backup"} for a in resolved["assignments"] if a["remote_email"] not in have]
        identities = all(("id" in c["client"] or "password" in c["client"] or "auth" in c["client"]) for c in resolved["clients"].values())
        checks.append({"check": "identities", "ok": identities, "detail": f"{len(have)} client(s)"})
        checks.append({"check": "inbounds", "ok": bool(resolved["inbounds"]) or not resolved["clients"], "detail": str(len(resolved["inbounds"]))})
        ok = all(c["ok"] for c in checks if c["check"] != "encrypted")           # a body written before sealing is still recoverable; the check shows it as plaintext
        return {"ok": ok, "complete": ok and not gone, "checks": checks, "recoverable": len(resolved["assignments"]) - len(gone), "unrecoverable": gone,
                "not_recoverable": list(NOT_RECOVERABLE), "taken_at": body.get("taken_at"), "endpoint": body["endpoint"]["name"], "incremental": row.parent_id is not None, **report}

    def daily(self, now=None) -> dict:
        """The scheduled job: one backup per reachable Sanaei panel that has none from the last 20 hours (so a second, duplicate run does nothing), then retention."""
        now = now or utcnow()
        done, skipped, failed = [], 0, []
        with self.ras.sessions() as db:
            panels = [(p.id, p.name) for p in db.scalars(select(RasEndpoint).where(RasEndpoint.kind == "sanaei")).all()]
            recent = {b.endpoint_id for b in db.scalars(select(SanaeiBackup).where(SanaeiBackup.taken_at > now - timedelta(hours=20), SanaeiBackup.status != "failed")).all()}
        for ident, name in panels:
            if ident in recent:
                skipped += 1
                continue
            try:
                result = self.snapshot(None, ident, "daily")
            except (ValueError, PanelError, OSError) as exc:
                result = {"ok": False, "error": str(exc)[:80]}
            (done if result.get("ok") else failed).append({"panel": name, **{k: v for k, v in result.items() if k in ("clients", "changed", "error")}})
        return {"taken": len(done), "skipped": skipped, "failed": failed, "pruned": self.prune()}

    # ------------------------------------------------------------------------------------------------------------------ jobs: preview, run, retry
    def preview(self, actor, action: str, selection: dict, *, source_id: str | None = None, target_id: str | None = None, backup_id: str | None = None,
                remove_source: bool = True, local_only: bool = False) -> dict:
        if action not in ("delete", "migrate", "restore"):
            raise ValueError("bulk_action_unknown")
        if action == "restore":
            if actor is None or not owner_like(actor):
                raise Denied("owner_only")
            resolved = self._resolve(backup_id) if backup_id else None
            if resolved is None:
                raise ValueError("backup_unusable")
            source_label = resolved["endpoint"]["name"]
            rows = self._restore_rows(resolved, selection)
        else:
            self._gate(actor, source_id, "move_clients" if action == "migrate" else "manage_clients")
            with self.ras.sessions() as db:
                rows = [(a.id, a.customer_id, name, a.protocol) for a, name in self._select(db, source_id, selection)]
            source_label = source_id
        job = SanaeiJob(id=uuid.uuid4().hex, kind=action, state="preview", source_id=source_id, target_id=target_id, backup_id=backup_id, created_by=actor.username[:64],
                        options=json.dumps({"remove_source": bool(remove_source), "local_only": bool(local_only)}))
        plans = self._plan(actor, job, rows) if action != "delete" else {}
        with self.ras.sessions() as db:
            db.add(job)
            for ident, customer_id, name, protocol in rows:
                verdict = plans.get(ident, ("pending", "", ""))
                db.add(SanaeiJobItem(id=uuid.uuid4().hex, job_id=job.id, assignment_id=ident, customer_id=customer_id, username=name, protocol=protocol,
                                     state=verdict[0], code=verdict[1], detail=verdict[2][:300]))
            self.ras.directory._audit(db, actor.id, "sanaei.bulk.preview", "ras_endpoint", source_id or "backup", {"job": job.id, "action": action, "count": len(rows), "target": target_id,
                                                                                                                 "backup": backup_id})
            db.commit()
        out = self.view(actor, job.id, page_size=20)
        out["source_label"] = source_label
        return out

    def _restore_rows(self, resolved: dict, selection: dict) -> list[tuple]:
        wanted = resolved["assignments"]
        if (selection or {}).get("ids"):
            ids = set(selection["ids"])
            wanted = [a for a in wanted if a["id"] in ids]
        elif (selection or {}).get("filter") is not None:
            f = selection["filter"]
            wanted = [a for a in wanted if (not f.get("q") or str(f["q"]).lower() in a["username"].lower()) and (not f.get("protocol") or f["protocol"] == a["protocol"])]
            if selection.get("expected_count") is not None and int(selection["expected_count"]) != len(wanted):
                raise ValueError("selection_changed")
        skip = set((selection or {}).get("exclude_ids") or [])
        wanted = [a for a in wanted if a["id"] not in skip]
        if not wanted:
            raise ValueError("selection_empty")
        return [(a["id"], a["customer_id"], a["username"], a["protocol"]) for a in wanted]

    def _context(self, actor, job):
        """What a run needs: the target panel client and its inbounds, and the source (live bundles or a backup's)."""
        options = json.loads(job.options or "{}")
        ctx = {"remove_source": bool(options.get("remove_source")), "source": None, "source_client": None, "snapshots": {}, "mode": "live"}
        target = self._gate(actor, job.target_id, "move_clients")
        tc, reason = self._panel(target)
        if tc is None:
            raise ValueError("target_unreachable")
        ctx.update(target=target, tc=tc, target_inbounds=tc.inbounds())
        if job.kind == "restore":
            resolved = self._resolve(job.backup_id)
            if resolved is None:
                raise ValueError("backup_unusable")
            ctx.update(mode="backup", source=self._backup_bundles(resolved), snapshots={a["id"]: a for a in resolved["assignments"]}, remove_source=False)
            return ctx
        source = self._gate(actor, job.source_id, "move_clients")
        sc, reason = self._panel(source)
        with self.ras.sessions() as db:
            for a in db.scalars(select(RasAssignment).where(RasAssignment.endpoint_id == job.source_id)).all():
                name = db.get(Customer, a.customer_id).username
                ctx["snapshots"][a.id] = {"id": a.id, "customer_id": a.customer_id, "username": name, "protocol": a.protocol, "remote_email": a.remote_email or name,
                                          "inbound_ref": a.inbound_ref or "", "traffic_limit_bytes": a.traffic_limit_bytes, "enabled": int(a.enabled or 0),
                                          "bytes_in": int(a.bytes_in or 0), "bytes_out": int(a.bytes_out or 0)}
        if sc is not None:
            ctx.update(source=self._bundles(sc.inbounds()), source_client=sc)
        else:                                                                       # the source panel does not answer: the latest complete backup stands in for it
            with self.ras.sessions() as db:
                last = db.scalar(select(SanaeiBackup).where(SanaeiBackup.endpoint_id == job.source_id, SanaeiBackup.status != "failed").order_by(SanaeiBackup.taken_at.desc()).limit(1))
            resolved = self._resolve(last.id) if last is not None else None
            if resolved is None:
                raise ValueError("source_unreachable_no_backup")
            ctx.update(source=self._backup_bundles(resolved), mode="backup:" + last.id, remove_source=False)
        return ctx

    def _plan(self, actor, job, rows) -> dict:
        """Read-only verdict per user: what would happen, or why not. {assignment_id: (state, code, detail)}."""
        ctx = self._context(actor, job)
        tc = ctx["tc"]
        owner_of = {}
        for row in ctx["target_inbounds"]:
            for c in _object(row.get("settings")).get("clients") or []:
                owner_of[str(c.get("id") or c.get("password") or c.get("auth") or "")] = c.get("email")
        verdicts = {}
        for ident, customer_id, name, protocol in rows:
            snap = ctx["snapshots"].get(ident)
            if snap is None:
                verdicts[ident] = ("conflict", "placement_unknown", "")
                continue
            bundle = ctx["source"].get(snap["remote_email"])
            if bundle is None:
                verdicts[ident] = ("conflict", "client_not_in_source", ctx["mode"])
                continue
            if protocol not in CAPABILITIES["protocols"]:
                verdicts[ident] = ("conflict", "unsupported_protocol", protocol)
                continue
            limit, used = snap["traffic_limit_bytes"], snap["bytes_in"] + snap["bytes_out"]
            if limit and used >= limit:
                verdicts[ident] = ("conflict", "quota_exhausted", "")
                continue
            identity = str(bundle["client"].get("id") or bundle["client"].get("password") or bundle["client"].get("auth") or "")
            if identity and owner_of.get(identity) not in (None, snap["remote_email"]):
                verdicts[ident] = ("conflict", "uuid_conflict", "")
                continue
            if not bundle["dedicated"] and self._target_inbound(ctx["target_inbounds"], bundle["inbound"]) is None:
                verdicts[ident] = ("conflict", "no_compatible_inbound", protocol)
                continue
            record = tc.client_record(snap["remote_email"])
            if record is not None:
                got = record.get("client") or {}
                if got.get("comment") != MARKER + customer_id:
                    verdicts[ident] = ("conflict", "duplicate_client_on_target", "")
                    continue
                expected = {"uuid": bundle["client"].get("id"), "password": bundle["client"].get("password"), "auth": bundle["client"].get("auth"), "subId": bundle["client"].get("subId")}
                if identity_changes({k: v for k, v in expected.items() if v is not None}, got):
                    verdicts[ident] = ("conflict", "duplicate_client_different_identity", "")
                    continue
                verdicts[ident] = ("pending", "already_on_target", "")
                continue
            verdicts[ident] = ("pending", "", "")
        return verdicts

    @staticmethod
    def _target_inbound(inbounds: list, definition: dict):
        """A shared inbound of the target that can carry the client: same protocol and network, preferring the same remark, never a foreign inbound of another kind."""
        want_network = (_object(definition.get("streamSettings")).get("network") or "tcp")
        fits = [r for r in inbounds if r.get("protocol") == definition.get("protocol") and (_object(r.get("streamSettings")).get("network") or "tcp") == want_network]
        same = [r for r in fits if r.get("remark") == definition.get("remark")]
        pick = (same or fits or [None])[0]
        return None if pick is None else str(pick["id"])

    def view(self, actor, job_id: str, page: int = 1, page_size: int = 100, state: str = "") -> dict:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        with self.ras.sessions() as db:
            job = db.get(SanaeiJob, job_id)
            if job is None:
                raise ValueError("job_missing")
            counts = dict(db.execute(select(SanaeiJobItem.state, func.count()).where(SanaeiJobItem.job_id == job_id).group_by(SanaeiJobItem.state)).all())
            query = select(SanaeiJobItem).where(SanaeiJobItem.job_id == job_id).order_by(SanaeiJobItem.username, SanaeiJobItem.protocol)
            if state:
                query = query.where(SanaeiJobItem.state == state)
            items = db.scalars(query.limit(min(int(page_size), 500)).offset((max(1, int(page)) - 1) * min(int(page_size), 500))).all()
            return {"id": job.id, "kind": job.kind, "state": job.state, "source_id": job.source_id, "target_id": job.target_id, "backup_id": job.backup_id,
                    "options": json.loads(job.options or "{}"), "counts": {k: int(v) for k, v in counts.items()}, "total": int(sum(counts.values())),
                    "items": [{"id": i.id, "assignment_id": i.assignment_id, "username": i.username, "protocol": i.protocol, "state": i.state, "code": i.code, "detail": i.detail,
                               "attempts": i.attempts} for i in items]}

    # ------------------------------------------------------------------------------------------------------------------ execution
    def execute(self, actor, job_id: str, retry: bool = False) -> dict:
        """Run (or resume) a previewed job. Safe to call again after an interruption: finished users are not done twice."""
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        with self.ras.sessions() as db:
            job = db.get(SanaeiJob, job_id)
            if job is None:
                raise ValueError("job_missing")
            if job.state == "running" and utcnow() - aware(job.updated_at) < timedelta(minutes=2):
                raise ValueError("job_busy")
            if self.writes_to_panels(job.kind, json.loads(job.options or "{}")) and not self.live_view()["enabled"]:
                raise ValueError("live_operations_not_enabled")
            if retry:
                for item in db.scalars(select(SanaeiJobItem).where(SanaeiJobItem.job_id == job_id, SanaeiJobItem.state.in_(("failed", "conflict")))).all():
                    item.state, item.code, item.detail = "pending", "", ""
            job.state, job.started_at, job.updated_at = "running", job.started_at or utcnow(), utcnow()
            db.commit()
            db.expunge(job)
        ctx = self._context(actor, job) if job.kind != "delete" else {}
        while True:
            with self.ras.sessions() as db:
                current = db.get(SanaeiJob, job_id)
                if current.state == "cancelled":
                    break
                batch = db.scalars(select(SanaeiJobItem).where(SanaeiJobItem.job_id == job_id, SanaeiJobItem.state == "pending").order_by(SanaeiJobItem.username).limit(CHUNK)).all()
                ids = [i.id for i in batch]
            if not ids:
                break
            for item_id in ids:
                self._one(actor, job, item_id, ctx)
            with self.ras.sessions() as db:
                db.get(SanaeiJob, job_id).updated_at = utcnow()
                db.commit()
        with self.ras.sessions() as db:
            job = db.get(SanaeiJob, job_id)
            counts = dict(db.execute(select(SanaeiJobItem.state, func.count()).where(SanaeiJobItem.job_id == job_id).group_by(SanaeiJobItem.state)).all())
            if job.state != "cancelled":
                job.state = "done" if not (counts.get("failed") or counts.get("conflict")) else "partial"
            job.finished_at, job.updated_at = utcnow(), utcnow()
            self.ras.directory._audit(db, actor.id, "sanaei.bulk.run", "ras_endpoint", job.source_id or "backup", {"job": job.id, "kind": job.kind, "counts": {k: int(v) for k, v in counts.items()}})
            db.commit()
        return self.view(actor, job_id, page_size=20)

    def cancel(self, actor, job_id: str) -> dict:
        if actor is None or not owner_like(actor):
            raise Denied("owner_only")
        with self.ras.sessions() as db:
            job = db.get(SanaeiJob, job_id)
            if job is None:
                raise ValueError("job_missing")
            job.state = "cancelled"
            db.commit()
        return self.view(actor, job_id, page_size=20)

    def _set(self, item_id: str, state: str, code: str = "", detail: str = "", target_assignment: str | None = None) -> None:
        with self.ras.sessions() as db:
            item = db.get(SanaeiJobItem, item_id)
            item.state, item.code, item.detail, item.attempts, item.updated_at = state, code[:64], detail[:300], int(item.attempts or 0) + 1, utcnow()
            if target_assignment:
                item.target_assignment_id = target_assignment
            db.commit()

    def _one(self, actor, job, item_id: str, ctx: dict) -> None:
        with self.ras.sessions() as db:
            item = db.get(SanaeiJobItem, item_id)
            ident, customer_id, name, protocol = item.assignment_id, item.customer_id, item.username, item.protocol
        try:
            if job.kind == "delete":
                self._delete_one(actor, job, ident, item_id)
            else:
                self._move_one(actor, job, item_id, ident, customer_id, name, protocol, ctx)
        except (PanelError, ValueError, OSError) as exc:
            self._set(item_id, "failed", str(exc) or type(exc).__name__, getattr(exc, "message", "") or "")

    def _delete_one(self, actor, job, assignment_id: str, item_id: str) -> None:
        options = json.loads(job.options or "{}")
        if options.get("local_only"):
            out = self.ras.abandon_assignment(actor, job.source_id, assignment_id)
        else:
            out = self.ras.remove_assignment(actor, job.source_id, assignment_id)
        if out.get("ok") is False:
            self._set(item_id, "failed", str(out.get("detail") or "remove_failed"))
        else:
            self._set(item_id, "ok", "removed" if not options.get("local_only") else "forgotten_locally")

    def _move_one(self, actor, job, item_id, ident, customer_id, name, protocol, ctx) -> None:
        snap = ctx["snapshots"].get(ident)
        if snap is None:
            return self._set(item_id, "conflict", "placement_unknown")
        bundle = ctx["source"].get(snap["remote_email"])
        if bundle is None:
            return self._set(item_id, "conflict", "client_not_in_source", ctx["mode"])
        with self.ras.sessions() as db:
            if db.get(Customer, customer_id) is None:
                return self._set(item_id, "conflict", "customer_missing")
        email, marker, tc = snap["remote_email"], MARKER + customer_id, ctx["tc"]
        client = dict(bundle["client"])
        limit, used = snap["traffic_limit_bytes"], snap["bytes_in"] + snap["bytes_out"]
        new_limit = None
        if limit:
            new_limit = int(limit) - int(used)
            if new_limit <= 0:
                return self._set(item_id, "conflict", "quota_exhausted")
            client["totalGB"] = new_limit                                           # what was left: the per-client limit never grants the customer more than they had
        created = []
        try:
            if bundle["dedicated"]:
                inbound_id = tc.adopt_dedicated("acct-" + customer_id, bundle["inbound"], client, marker)
            else:
                inbound_id = self._target_inbound(tc.inbounds(), bundle["inbound"])
                if inbound_id is None:
                    return self._set(item_id, "conflict", "no_compatible_inbound", protocol)
            outcome = tc.adopt_client(email, inbound_id, client, marker)
            if outcome == "created":
                created.append(email)
        except PanelError as exc:
            self._set(item_id, "conflict" if str(exc) in ("remote_ownership_mismatch", "duplicate_client_different_identity") else "failed", str(exc), getattr(exc, "message", ""))
            return
        # the target client exists with the right identity: record the placement, then (only then) deal with the source
        with self.ras.sessions() as db:
            row = db.scalar(select(RasAssignment).where(RasAssignment.endpoint_id == job.target_id, RasAssignment.customer_id == customer_id, RasAssignment.protocol == protocol))
            if row is None:
                row = RasAssignment(id=uuid.uuid4().hex, endpoint_id=job.target_id, customer_id=customer_id, protocol=protocol)
                db.add(row)
            row.enabled, row.sync_state, row.provisioning_state, row.online_state = snap["enabled"], "ready", "ready", "unknown"
            row.remote_email = row.remote_id = email
            row.inbound_ref = None if bundle["dedicated"] else str(inbound_id)
            row.traffic_limit_bytes = new_limit if limit else snap["traffic_limit_bytes"]
            row.bytes_in = row.bytes_out = 0
            row.last_error, row.policy_state, row.last_readback = "", "", utcnow()
            row.sync_revision = int(row.sync_revision or 0) + 1
            target_id = row.id
            db.commit()
        detail = "target_verified"
        if ctx["remove_source"] and ctx["source_client"] is not None and job.kind == "migrate":
            try:
                if bundle["dedicated"]:
                    ctx["source_client"].remove_remote(email, "acct-" + customer_id)
                else:
                    ctx["source_client"].delete_client(email, marker)
                with self.ras.sessions() as db:
                    old = db.get(RasAssignment, ident)
                    old.enabled, old.sync_state, old.provisioning_state, old.last_error = 0, "removed", "removed", ""
                    old.subscription_ref, secret = None, old.subscription_ref
                    db.commit()
                if secret:
                    self.ras._forget_secret(secret)
                detail = "moved_source_removed"
            except (PanelError, ValueError, OSError) as exc:
                with self.ras.sessions() as db:                                       # copied, not moved: switched off here so it is not used (or counted) twice
                    old = db.get(RasAssignment, ident)
                    old.enabled, old.policy_state, old.last_error = 0, "moved", "moved_source_pending_removal"
                    db.commit()
                detail = "copied_source_not_removed:" + (str(exc) or "error")[:40]
        elif job.kind == "migrate":
            detail = "copied_source_kept"
        self._set(item_id, "ok", "", detail, target_id)
