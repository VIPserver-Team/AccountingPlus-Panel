"""Plan and apply an IBSng import. The active database changes only after Owner approval.

Credit, deposits, and RADIUS secrets are archived or discarded. They are not
written into AccountingPlus credit or NAS authentication. A dry-run uses a
disposable database and leaves the active customers unchanged.

Owner policy for this import: every imported customer is created ENABLED (the source state is kept as metadata), but enabled is not
renewed: the expiry, the used traffic and every group restriction are the file's own values, and a customer without a usable
credential still cannot authenticate.
"""

import hashlib
import os
import json
import uuid
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from sqlalchemy import delete, func, select, text, update

from ng.db import make_engine, make_sessions
from ng.domain.credentials import remember_password
from ng.domain.quotas import seed_periodic_usage
from ng.domain import group_catalog
from ng.business.services import FAMILIES, compile_services
from ng.domain.policy import effective_expiry
from ng.imports import hierarchy
from ng.imports import reconcile as reconciliation
from ng.imports.charges import source_status_name, traffic_used
from ng.domain.directory import USERNAME
from ng.domain.rbac import Denied
from ng.imports.parse import SourceError, parse_source
from ng.imports.pg_source import SOURCE_NAME, read_database
from ng.migrate import migrate
from ng.models import (
    Admin, AuditEvent, Customer, Group, ImportArchive, ImportBatch, ImportLink, Nas, RadiusSession, Reseller,
)
from ng.security.passwords import hash_password, nt_password_hash
from ng.security.secrets import MemorySecretStore
from ng.timeutil import aware, utcnow

APPROVAL = "import-customers"
LOCK_OFF = {"0", "f", "false", "no", "none", "off"}          # IBSng stores the lock REASON: the attribute being there (even empty) means locked
PROTOCOLS = ["sstp", "l2tp", "openvpn", "ikev2"]
TRAFFIC_LIMITS = (
    "traffic_periodic_accounting_monthly_limit",
    "traffic_periodic_accounting_weekly_limit",
    "traffic_periodic_accounting_daily_limit",
)
TIME_LIMITS = (
    "time_periodic_accounting_monthly_limit",
    "time_periodic_accounting_weekly_limit",
    "time_periodic_accounting_daily_limit",
)
SENSITIVE_AUDIT = ("password", "secret", "credit", "deposit")


class ImportService:
    def __init__(self, sessions, secrets, engine, database_url: str, pg=None):
        self.sessions = sessions
        self.secrets = secrets
        self.engine = engine
        self.database_url = database_url
        from ng.backup import postgres as pgmod
        self.pg = pg or pgmod

    def receive_dump(self, actor, path: str, filename: str, progress=None) -> dict:
        """An IBSng PostgreSQL custom archive (`.dump`). Its table of contents is read first; only the tables the importer selects from are
        restored, into a new isolated database that is dropped again. IBSng itself is never contacted and nothing is written to it.
        `progress(stage, **extra)` reports inspecting, restoring and reading to whoever is showing a status."""
        import shutil
        from pathlib import Path
        from ng.backup import dumpfile
        from ng.backup.restore import file_sha256 as sha256_file
        self._owner(actor)
        report = progress or (lambda stage, **extra: None)
        source = Path(path)
        try:
            report("inspecting")
            info = dumpfile.inspect(source, self.pg.list_archive)
            if info["origin"] == "accountingplus":
                raise ValueError("dump_is_accountingplus_use_restore")
            missing = dumpfile.ibsng_missing(info)
            if info["origin"] != "ibsng" or missing:
                raise ValueError("import_source_incomplete" if info["origin"] == "ibsng" else "dump_not_ibsng")
            if shutil.disk_usage(source.parent).free < info["size_bytes"] * 4 + 1024 ** 3:
                raise ValueError("disk_space_insufficient")        # the restored tables need room too; nothing has been created yet
            name = "vpnplus_ibsng_src_" + uuid.uuid4().hex[:8]
            report("restoring", staging=name)
            self.pg.restore_path(self.database_url, str(source), name, list_text=dumpfile.ibsng_list_text(info), pattern=self.pg.IBSNG_SOURCE)
            try:
                report("reading")
                batch = self.receive_database(actor, name, source_info={
                    "filename": os.path.basename(filename or "")[:120], "size_bytes": info.get("size_bytes"), "sha256": sha256_file(source),
                    "format": info.get("format"), "archive_version": info.get("archive_version"), "database": info.get("database"),
                    "server_version": info.get("server_version"), "pg_dump_version": info.get("pg_dump_version"), "archive_created": info.get("archive_created"),
                    "tables_restored": sorted(dumpfile.IBSNG_NEEDED & set(info["tables"]))})
            finally:
                self.pg.drop_disposable(self.database_url, name, self.pg.IBSNG_SOURCE)
            with self.sessions() as db:
                self._audit(db, actor.id, "import.dump", batch["id"], {
                    "file": os.path.basename(filename or "")[:120], "origin": "ibsng", "pg_dump": info["pg_dump_version"], "tables_restored": sorted(dumpfile.IBSNG_NEEDED & set(info["tables"]))})
                db.commit()
            return {**batch, "inspection": {k: v for k, v in info.items() if not k.startswith("_") and k != "tables"},
                    "tables_found": sorted(dumpfile.IBSNG_NEEDED & set(info["tables"])), "tables_restored_only": True, "ibsng_contacted": False}
        finally:
            source.unlink(missing_ok=True)

    def _retire_empty_batch(self, db, existing):
        """A batch whose ISPs and customers have all been deleted is replaced when the same file comes again: returns it (to be re-pointed and
        removed once the new batch exists), or None when it still stands and must be returned as it is."""
        customer_side = db.scalar(select(func.count()).select_from(ImportLink).where(
            ImportLink.batch_id == existing.id, ImportLink.source_table.in_(("isp", "users")), ImportLink.local_table != "owner")) or 0
        if existing.status != "applied" or customer_side:
            return None
        existing.fingerprint = "replaced:" + existing.id
        db.flush()
        return existing

    def _adopt_leftovers(self, db, replaced, batch) -> None:
        db.flush()
        for model in (ImportLink, ImportArchive):                      # what is left of the old batch (groups, RAS copies) now belongs to the new one
            db.execute(update(model).where(model.batch_id == replaced.id).values(batch_id=batch.id))
        db.delete(replaced)

    def receive(self, actor, raw: str) -> dict:
        self._owner(actor)
        try:
            public, secrets, source_format, revision = parse_source(raw)
        except SourceError as exc:
            raise ValueError(str(exc)) from exc
        fingerprint = hashlib.sha256(raw.encode()).hexdigest()
        report = self._report(public, {})
        with self.sessions() as db:
            existing = db.scalar(select(ImportBatch).where(ImportBatch.fingerprint == fingerprint))
            replaced = None
            if existing is not None:
                replaced = self._retire_empty_batch(db, existing)
                if replaced is None:
                    return self._view(existing)
            batch = ImportBatch(
                id=uuid.uuid4().hex, fingerprint=fingerprint, source_format=source_format,
                source_revision=revision, status="previewed",
                secret_ref=self.secrets.put(json.dumps(secrets).encode()),
                report=json.dumps(report), created_at=utcnow(),
            )
            db.add(batch)
            if replaced is not None:
                self._adopt_leftovers(db, replaced, batch)
            self._audit(db, actor.id, "import.preview", batch.id, {"format": source_format, "customers": report["counts"]["customers"]})
            db.commit()
            db.refresh(batch)
            return self._view(batch)

    def receive_database(self, actor, database_name: str, source_info: dict | None = None) -> dict:
        """Read an isolated restored IBSng database. The name cannot be the live database."""
        self._owner(actor)
        if not SOURCE_NAME.match(database_name or "") or database_name in self.database_url.rsplit("/", 1)[-1]:
            raise ValueError("import_source")
        engine = make_engine(self.database_url.rsplit("/", 1)[0] + "/" + database_name)
        try:
            public, secrets, policy = read_database(engine)
        finally:
            engine.dispose()
        # The fingerprint covers what the file holds (every public table; passwords only as their class), not just the ids: a corrected backup of the
        # same IBSng is a new file, the same backup uploaded twice is the same batch.
        fingerprint = hashlib.sha256(json.dumps(public, sort_keys=True, default=str).encode()).hexdigest()
        report = self._report(public, {})
        report["policy"] = policy
        report["source"] = {**(source_info or {}), "history_rows": policy.get("history_rows"), "timestamp_columns": policy.get("timestamp_columns")}
        report["options"] = {"source_timezone": _suggest_zone(policy.get("zone_evidence")) or "UTC", "keep_isps": []}    # what the file itself shows
        with self.sessions() as db:
            existing = db.scalar(select(ImportBatch).where(ImportBatch.fingerprint == fingerprint))
            replaced = None
            if existing is not None:
                replaced = self._retire_empty_batch(db, existing)
                if replaced is None:
                    return self._view(existing)
            batch = ImportBatch(
                id=uuid.uuid4().hex, fingerprint=fingerprint, source_format="ibsng-postgres",
                source_revision="150", status="previewed",
                secret_ref=self.secrets.put(json.dumps(secrets).encode()),
                report=json.dumps(report), created_at=utcnow(),
            )
            db.add(batch)
            if replaced is not None:
                self._adopt_leftovers(db, replaced, batch)
            self._audit(db, actor.id, "import.preview", batch.id, {
                "format": "ibsng-postgres", "customers": report["counts"]["customers"],
            })
            db.commit()
            db.refresh(batch)
            return self._view(batch)

    def get(self, actor, batch_id: str) -> dict:
        self._owner(actor)
        with self.sessions() as db:
            batch = db.get(ImportBatch, batch_id)
            if batch is None:
                raise ValueError("import_missing")
            return self._view(batch)

    def list_batches(self, actor) -> list[dict]:
        self._owner(actor)
        with self.sessions() as db:
            rows = db.scalars(select(ImportBatch).order_by(ImportBatch.created_at.desc())).all()
            return [self._view(row) for row in rows]

    # ---- options (what the preview showed is what is applied) ------------------------------------------------------------------

    def discard(self, actor, batch_id: str) -> dict:
        """Throw away a preview that was never applied (its stored copy of the file's public tables and its sealed passwords). Nothing it would
        have created exists, so nothing else changes."""
        self._owner(actor)
        with self.sessions() as db:
            row = db.get(ImportBatch, batch_id)
            if row is None:
                raise ValueError("import_missing")
            if row.status == "applied" or db.scalar(select(func.count()).select_from(ImportLink).where(ImportLink.batch_id == batch_id)):
                raise ValueError("import_applied_cannot_discard")
            ref = row.secret_ref
            db.execute(delete(ImportArchive).where(ImportArchive.batch_id == batch_id))
            self._audit(db, actor.id, "import.discard", batch_id, {"format": row.source_format, "status": row.status})
            db.delete(row)
            db.commit()
        if ref:
            self.secrets.delete(ref)
        return {"id": batch_id, "discarded": True}

    def set_options(self, actor, batch_id: str, source_timezone: str | None = None, keep_isps: list | None = None) -> dict:
        """The two choices the Owner may make before approving: the zone in which naive source timestamps are read, and technical (empty) ISPs
        to show anyway. Changing either clears an earlier rehearsal, so apply always follows a rehearsal of exactly these options."""
        self._owner(actor)
        with self.sessions() as db:
            row = db.get(ImportBatch, batch_id)
            if row is None:
                raise ValueError("import_missing")
            if row.status == "applied":
                raise ValueError("import_duplicate")
            report = json.loads(row.report or "{}")
            options = _options(report)
            if source_timezone is not None:
                try:
                    ZoneInfo(source_timezone)
                except Exception as exc:
                    raise ValueError("timezone_invalid") from exc
                options["source_timezone"] = source_timezone
            if keep_isps is not None:
                known = {str(item.get("isp_id")) for item in (report.get("tables") or {}).get("isp") or []}
                options["keep_isps"] = sorted({str(item) for item in keep_isps} & known)
            report["options"] = options
            report.pop("dry_run", None)
            if row.status == "dry_run":
                row.status = "previewed"
            row.report = json.dumps(report)
            self._audit(db, actor.id, "import.options", row.id, {"source_timezone": options["source_timezone"], "keep_isps": len(options["keep_isps"])})
            db.commit()
            return options

    def dry_run(self, actor, batch_id: str, progress=None) -> dict:
        self._owner(actor)
        before = self._customer_count()
        public, secrets, batch = self._load(batch_id)
        options = _options(json.loads(batch.report or "{}"))
        engine, cleanup = self._disposable()
        try:
            migrate(engine)
            # a rehearsal never persists anything, so it does not spend the cost of hashing every password
            report = self._apply(make_sessions(engine), public, secrets, batch.id, MemorySecretStore(), False, options, progress=progress, fast_hash=True)
        finally:
            engine.dispose()
            cleanup()
        report["active_customers_unchanged"] = self._customer_count() == before
        report["disposable"] = True
        report["options"] = options
        self._save(actor, batch, "dry_run", report, "import.dry_run", options=options)
        return report

    def preflight_apply(self, actor, batch_id: str, confirm: bool, approval: str, accept_skips: bool = False) -> dict:
        """Every condition for a real apply, checked before anything starts. Raises the reason; returns the preview it checked against."""
        self._owner(actor)
        if not confirm or approval != APPROVAL:
            raise ValueError("import_approval")
        with self.sessions() as db:
            current = db.get(ImportBatch, batch_id)
            if current is None:
                raise ValueError("import_missing")
            if current.status == "applied":
                raise ValueError("import_duplicate")
            stored = json.loads(current.report or "{}")
            fingerprint = current.fingerprint
            if db.scalar(select(ImportBatch).where(ImportBatch.fingerprint == fingerprint, ImportBatch.status == "applied")):
                raise ValueError("import_duplicate")
        options = _options(stored)
        rehearsal = stored.get("dry_run") or {}
        if not rehearsal.get("ok") or rehearsal.get("options_digest") != _digest(options):
            raise ValueError("import_dry_run_required")            # the exact options being applied were rehearsed on a disposable database
        preview = self.plan(actor, batch_id)
        if preview["blockers"]:
            raise ValueError("import_blocked")
        if preview["skips"]["count"] and not accept_skips:
            raise ValueError("import_skips_unacknowledged")
        return preview

    def apply(self, actor, batch_id: str, confirm: bool, approval: str, accept_skips: bool = False, progress=None) -> dict:
        self.preflight_apply(actor, batch_id, confirm, approval, accept_skips)
        public, secrets, batch = self._load(batch_id)
        if batch.status == "applied":
            raise ValueError("import_duplicate")
        options = _options(json.loads(batch.report or "{}"))
        report = self._apply(self.sessions, public, secrets, batch.id, self.secrets, True, options, progress=progress)
        report["active_database"] = True
        report["options"] = options
        self._save(actor, batch, "applied", report, "import.apply", options=options)
        if batch.secret_ref:
            self.secrets.delete(batch.secret_ref)
        from ng.portal.links import backfill
        report["personal_links"] = backfill(self.sessions, self.secrets, actor.id)      # every imported customer has their personal link at once (BUG-019)
        return report

    def plan(self, actor, batch_id: str) -> dict:
        """What applying this file would do to the ACTIVE database, read only. Nothing is written.

        Beside the per-ISP and per-customer states it reports the tree as it will be built (the IBSng root `Main` is the Owner, technical empty ISPs
        are not shown), what the Owner policy does to each customer (enabled, but never renewed), the credentials, and anything that blocks or needs
        the Owner's attention."""
        self._owner(actor)
        public, batch = self._load_public(batch_id)
        stored = json.loads(batch.report or "{}")
        options = _options(stored)
        zone = _zone(options)
        analysis = hierarchy.analyze(public, options["keep_isps"])
        nodes = analysis["nodes"]
        reconciled = reconciliation.build(public, analysis)
        by_isp = {row["source_isp_id"]: row for row in reconciled["per_isp"]}
        normal = {str(row.get("user_id")): row for row in public.get("normal_users") or []}
        groups = {str(row.get("group_id")): row for row in public.get("groups") or []}
        isp_rows = {str(row.get("isp_id")): row for row in public.get("isp") or []}
        attrs = _index(public.get("user_attrs") or [], "user_id")
        group_attrs = _index(public.get("group_attrs") or [], "group_id")
        now = utcnow()
        with self.sessions() as db:
            links = {(row.source_table, row.source_id) for row in db.scalars(select(ImportLink)).all()}
            isp_names = set(db.scalars(select(Reseller.name)).all())
            usernames = set(db.scalars(select(Customer.username)).all())
            admin_names = set(db.scalars(select(Admin.username)).all())
            addresses = set(db.scalars(select(Nas.radius_source_address)).all())
            owner_row = db.scalar(select(Reseller).where(Reseller.owner_root == 1))
            owner_names_taken = {name for name in ("Administrator", "Administrator (IBSng root)") if db.scalar(select(Reseller).where(Reseller.name == name)) is not None}
        per_isp = {key: {"groups": 0, "customers": 0, "logins": []} for key in isp_rows}
        for key, row in groups.items():
            if str(row.get("isp_id")) in per_isp:
                per_isp[str(row.get("isp_id"))]["groups"] += 1
        customers = {"total": 0, "new": 0, "already_imported": 0, "username_exists": 0, "duplicate_in_file": 0, "invalid_username": 0,
                     "unresolved_owner": 0, "unresolved_group": 0}
        samples = {"username_exists": [], "unresolved_owner": [], "unresolved_group": [], "invalid_username": [], "duplicate_in_file": [], "excluded_no_username": []}
        new_names, lowered = set(), {}
        facts = {"enabled_by_import": 0, "source_locked_overridden": 0, "source_status": {}, "expired": 0, "exhausted": 0, "unlimited_traffic": 0,
                 "no_expiry": 0, "with_first_login": 0, "creation_date_missing": 0, "relative_expiry": 0, "usage_nonzero": 0}
        credentials = {"migrated": 0, "migrated_mschap_only": 0, "requiring_reset": 0, "unavailable_or_incompatible": 0}
        by_class = {}
        per_node_new = {}
        for user in public.get("users") or []:
            source = str(user.get("user_id"))
            account = normal.get(source)
            if account is None or not str(account.get("normal_username") or ""):
                continue                                            # no username: listed as an exclusion in the reconciliation, never a customer
            customers["total"] += 1
            name = str(account.get("normal_username") or "")
            group = groups.get(str(user.get("group_id") or ""))
            isp_key = str(user.get("isp_id")) if user.get("isp_id") not in (None, "") else ""
            if ("users", source) in links:
                state = "already_imported"
            elif isp_key not in isp_rows:
                state = "unresolved_owner"                          # no fallback owner is ever assigned: this blocks the import
            elif group is None:
                state = "unresolved_group"
            elif not USERNAME.fullmatch(name):
                state = "invalid_username"
            elif name in new_names:
                state = "duplicate_in_file"
            elif name in usernames:
                state = "username_exists"
            else:
                state = "new"
                new_names.add(name)
                lowered.setdefault(name.lower(), []).append(name)
            customers[state] += 1
            if state in samples and len(samples[state]) < 25:
                samples[state].append(name)
            if isp_key in per_isp and state in {"new", "already_imported"}:
                per_isp[isp_key]["customers"] += 1
            if state != "new":
                continue
            per_node_new[isp_key] = per_node_new.get(isp_key, 0) + 1
            fact = _facts(attrs.get(source, []), zone, user)
            kind = account.get("password_class") or "missing"
            by_class[kind] = by_class.get(kind, 0) + 1
            if kind in {"plaintext", "too_short"}:
                credentials["migrated"] += 1
            elif kind == "ntlm":
                credentials["migrated_mschap_only"] += 1
            elif kind in {"md5crypt", "sha512", "bcrypt"}:
                credentials["requiring_reset"] += 1
            else:
                credentials["unavailable_or_incompatible"] += 1
            facts["enabled_by_import"] += 1
            if fact["locked"]:
                facts["source_locked_overridden"] += 1
            label = source_status_name(user.get("status")) or "unknown"
            facts["source_status"][label] = facts["source_status"].get(label, 0) + 1
            if not user.get("creation_date"):
                facts["creation_date_missing"] += 1
            if fact["first_login_at"]:
                facts["with_first_login"] += 1
            if fact["relative_seconds"]:
                facts["relative_expiry"] += 1
            if fact["usage_in"] or fact["usage_out"]:
                facts["usage_nonzero"] += 1
            expiry = effective_expiry(fact["expires_at"], fact["relative_seconds"], fact["first_login_at"], now=now, renew_seconds=fact["renew_seconds"],
                                      monthly_expire_day=fact["monthly_expire_day"], temp_extend_until=fact["temp_extend_until"])
            if expiry is None:
                facts["no_expiry"] += 1
            elif now >= expiry:
                facts["expired"] += 1
            allowance = _allowance_state(group_attrs.get(str(user.get("group_id")), []), (public.get("charge_plans") or {}).get(str(user.get("group_id") or "")) or {},
                                         fact, user)
            if allowance["unlimited"]:
                facts["unlimited_traffic"] += 1
            elif allowance["exhausted"]:
                facts["exhausted"] += 1
        case_collisions = [names for names in lowered.values() if len(set(names)) > 1]
        admins = {"total": 0, "new": 0, "already_imported": 0, "name_exists": 0, "not_imported_owner_root": 0, "not_imported_hidden_isp": 0, "not_imported_no_isp": 0}
        for admin in public.get("admin") or public.get("admins") or []:
            admins["total"] += 1
            name = str(admin.get("admin_username") or admin.get("username") or "")
            isp_key = str(admin.get("admin_isp_id") or "")
            node = nodes.get(isp_key)
            if node is None:
                admins["not_imported_no_isp"] += 1
                continue
            if node["owner_root"]:
                admins["not_imported_owner_root"] += 1
                continue
            if not node["visible"]:
                admins["not_imported_hidden_isp"] += 1
                continue
            state = "already_imported" if ("admin", str(admin.get("admin_id"))) in links else (
                "name_exists" if (not name or name == "owner" or name in admin_names) else "new")
            admins[state] += 1
            if state == "new":
                per_isp[isp_key]["logins"].append(name)
        isps = []
        for key in analysis["order"]:
            node, row = nodes[key], isp_rows[key]
            name = node["name"]
            if node["owner_root"]:
                state = "owner"
            elif not node["visible"]:
                state = "hidden"
            else:
                state = "already_imported" if ("isp", key) in links else ("name_exists" if name in isp_names or not name else "new")
            isps.append({"source_id": key, "name": name, "parent_source_id": node["parent_source_id"], "source_parent_id": node["source_parent_id"],
                         "parent_name": str(isp_rows[node["parent_source_id"]].get("isp_name")) if node["parent_source_id"] in isp_rows else ("Administrator" if node["visible"] else None),
                         "state": state, "visible": node["visible"], "owner_root": node["owner_root"], "hidden_reason": node["hidden_reason"],
                         "groups": per_isp[key]["groups"], "customers": per_isp[key]["customers"], "direct_customers": node["direct_customers"],
                         "subtree_customers": node["subtree_customers"], "logins": per_isp[key]["logins"], "source_logins": node["logins"],
                         "locked": node["locked"], "source_direct": by_isp[key]["source_direct"], "source_subtree": by_isp[key]["source_subtree"]})
        nas = {"total": 0, "new": 0, "already_imported": 0, "address_exists": 0}
        for row in public.get("ras") or []:
            nas["total"] += 1
            source, address = str(row.get("ras_id")), str(row.get("ras_ip") or "")
            nas["already_imported" if ("ras", source) in links else "address_exists" if (not address or address in addresses) else "new"] += 1
        copies = analysis["group_copies"]            # one entry per (source group, ISP that needs it): the ISP ACCESS to assign, not a group to create
        used_groups = sorted({c["group_id"] for c in copies})
        imported = sum(1 for g in used_groups if ("groups", g) in links or any(("groups", f"{g}@{c['home']}") in links for c in copies if c["group_id"] == g))
        group_state = {"source_groups": len(groups), "total": len(used_groups), "access_assignments": len(copies), "already_imported": imported}
        group_state["new"] = group_state["total"] - group_state["already_imported"]
        group_map = [{"group_id": c["group_id"], "group_name": str(groups[c["group_id"]].get("group_name")), "isp_source_id": None if c["home"] == hierarchy.OWNER else c["home"],
                      "isp_name": "Administrator" if c["home"] == hierarchy.OWNER else nodes[c["home"]]["name"], "customers": c["customers"], "source_owner": c["source_owner"]}
                     for c in copies]
        unmapped = [str(row.get("group_name")) for row in groups.values() if str(row.get("isp_id")) not in isp_rows]

        problems = analysis["problems"]
        blockers, warnings = [], []
        if problems["cycles"]:
            blockers.append("isp_cycle")
        if problems["missing_parent"]:
            blockers.append("isp_parent_missing")
        if problems["several_roots"]:
            blockers.append("several_owner_roots")
        if problems["duplicate_names"]:
            blockers.append("isp_duplicate_names")
        if analysis["needs_owner_row"] and owner_row is None and len(owner_names_taken) == 2:
            blockers.append("owner_row_name_taken")
        if not isps:
            blockers.append("empty_file")
        elif customers["total"] == 0:
            blockers.append("no_customers")
        if customers["unresolved_owner"]:
            blockers.append("unresolved_owner")                  # a customer whose ISP is missing or unknown: critical, never acknowledged away
        if customers["unresolved_group"]:
            blockers.append("unresolved_group")
        if not reconciled["ok"]:
            blockers.append("reconciliation_failed")
        if problems["no_owner_root"]:
            warnings.append("no_root_named_main")
        if any(item["state"] == "hidden" and item["source_logins"] for item in isps):
            warnings.append("hidden_isp_has_login")
        if any(item["locked"] and item["visible"] and item["subtree_customers"] for item in isps):
            warnings.append("locked_isp_has_customers")
        if case_collisions:
            warnings.append("username_case_collisions")
        if facts["creation_date_missing"]:
            warnings.append("creation_date_missing")
        excluded_ids = analysis["excluded_no_username"]
        reasons = ("username_exists", "invalid_username", "duplicate_in_file")
        skip_total = sum(customers[k] for k in reasons) + len(excluded_ids)
        skips = {"count": skip_total, "customers": skip_total,
                 "by_reason": {**{k: customers[k] for k in reasons if customers[k]}, **({"excluded_no_username": len(excluded_ids)} if excluded_ids else {})},
                 "isps_name_taken": sum(1 for item in isps if item["state"] == "name_exists"), "groups_without_isp": len(unmapped)}
        intervention = []
        for reason in reasons:
            if customers[reason]:
                intervention.append({"kind": reason, "count": customers[reason], "sample": samples[reason][:10]})
        if excluded_ids:
            intervention.append({"kind": "excluded_no_username", "count": len(excluded_ids), "sample": excluded_ids[:10]})
        if skips["isps_name_taken"]:
            intervention.append({"kind": "isp_name_exists", "count": skips["isps_name_taken"], "sample": [item["name"] for item in isps if item["state"] == "name_exists"][:10]})
        if unmapped:
            intervention.append({"kind": "group_without_isp", "count": len(unmapped), "sample": unmapped[:10]})
        source_meta = stored.get("source") or {}
        columns = (stored.get("policy") or {}).get("timestamp_columns") or {}
        rehearsal = stored.get("dry_run") or {}
        return {"batch": batch_id, "format": batch.source_format, "status": batch.status,
                "source": source_meta, "options": options,
                "isps": isps, "groups": group_state, "group_map": group_map, "reconciliation": reconciled,
                "customers": customers, "samples": samples, "logins": admins, "ras": nas,
                "passwords": {"classes": stored.get("password_classes", {})},
                "credentials": {**credentials, "by_class": by_class},
                "policy": {"enable_imported_customers": True, "enabled_by_import": facts["enabled_by_import"],
                           "source_disabled_overridden": facts["source_locked_overridden"], "source_status": facts["source_status"],
                           "enabled_means": "not renewed: expiry, used traffic and group limits are the source values"},
                "accounts": {"to_create": customers["new"], "enabled": facts["enabled_by_import"], "expired": facts["expired"], "exhausted": facts["exhausted"],
                             "unlimited_traffic": facts["unlimited_traffic"], "no_expiry": facts["no_expiry"], "with_first_login": facts["with_first_login"],
                             "relative_expiry": facts["relative_expiry"], "with_usage": facts["usage_nonzero"], "creation_date_missing": facts["creation_date_missing"]},
                "hierarchy": {"owner_root": nodes[analysis["owner_root"]]["name"] if analysis["owner_root"] else None,
                              "owner_row_needed": analysis["needs_owner_row"], "owner_row_exists": owner_row is not None,
                              "visible": sum(1 for item in isps if item["visible"]), "hidden": [item for item in isps if item["state"] == "hidden"],
                              "problems": problems, "unresolved_customers": analysis["unresolved_users"]},
                "time": {"zone": options["source_timezone"], "columns": columns,
                         "evidence": (stored.get("policy") or {}).get("zone_evidence"), "suggested": _suggest_zone((stored.get("policy") or {}).get("zone_evidence")),
                         "note": "a column with its own time zone is exact; one without is read in the zone above"},
                "history": {"closed_sessions_in_file": (stored.get("policy") or {}).get("history_rows"), "loaded": (stored.get("policy") or {}).get("history_loaded"),
                            "limit": (stored.get("policy") or {}).get("history_limit")},
                "skips": skips, "updates": {"count": 0, "note": "an import never changes an existing record; a record already imported is left as it is"},
                "owner_intervention": intervention, "blockers": blockers, "warnings": warnings,
                "rehearsal": {"ok": bool(rehearsal.get("ok")), "current": rehearsal.get("options_digest") == _digest(options), "at": rehearsal.get("at")},
                "will_activate": facts["enabled_by_import"],
                "note": "every imported customer is created ENABLED; expiry, used traffic and group limits stay as in the file; nothing is provisioned on a router, WireGuard or Sanaei"}

    def reconcile(self, actor, batch_id: str) -> dict:
        """After an apply: the file's counts against what this batch linked in the active database, and how many customers each ISP holds."""
        self._owner(actor)
        public, batch = self._load_public(batch_id)
        with self.sessions() as db:
            linked = {table: int(db.scalar(select(func.count()).select_from(ImportLink).where(
                ImportLink.batch_id == batch_id, ImportLink.source_table == table)) or 0) for table in ("isp", "groups", "users", "ras")}
            overall = {table: int(db.scalar(select(func.count()).select_from(ImportLink).where(ImportLink.source_table == table)) or 0)
                       for table in ("isp", "groups", "users", "ras")}
            held = {name: int(count) for name, count in db.execute(
                select(Reseller.name, func.count(Customer.id)).join(Customer, Customer.reseller_id == Reseller.id, isouter=True)
                .group_by(Reseller.name)).all()}
            state = {name: int(count) for name, count in db.execute(
                select(Customer.status, func.count(Customer.id)).join(ImportLink, (ImportLink.local_id == Customer.id) & (ImportLink.source_table == "users"))
                .where(ImportLink.batch_id == batch_id).group_by(Customer.status)).all()}
        copies = len({c["group_id"] for c in hierarchy.analyze(public, _options(json.loads(batch.report or "{}"))["keep_isps"])["group_copies"]})
        source = {"isp": len(public.get("isp") or []), "groups": copies,
                  "users": len(public.get("normal_users") or []), "ras": len(public.get("ras") or [])}
        return {"batch": batch_id, "status": batch.status, "in_file": source, "linked_by_this_batch": linked, "linked_overall": overall,
                "not_linked_by_this_batch": {k: source[k] - linked[k] for k in source}, "customers_per_isp": held,
                "customers_by_status": state, "customers_all_disabled": bool(state) and set(state) == {"disabled"}}

    def _apply(self, sessions, public, secrets, batch_id: str, secret_store, record_links: bool, options: dict | None = None,
               progress=None, fast_hash: bool = False) -> dict:
        options = options or {"source_timezone": "UTC", "keep_isps": []}
        report_progress = progress or (lambda stage, **extra: None)
        zone = _zone(options)
        analysis = hierarchy.analyze(public, options.get("keep_isps") or [])
        nodes = analysis["nodes"]
        attrs = _index(public.get("user_attrs") or [], "user_id")
        group_attrs = _index(public.get("group_attrs") or [], "group_id")
        details = _index(public.get("connection_log_details") or [], "connection_log_id")
        normal = {str(row.get("user_id")): row for row in public.get("normal_users") or []}
        isp_source = {str(row.get("isp_id")): row for row in public.get("isp") or []}
        conflicts = []
        unsupported = []
        passwords = []
        created = {"isps": 0, "groups": 0, "customers": 0, "sessions": 0, "admins": 0, "nas": 0, "audit": 0, "owner_row": 0, "technical_isps_not_shown": 0}
        enabled = {"customers": 0, "source_locked_overridden": 0}
        isp_ids = {}
        group_ids = {}
        user_ids = {}
        nas_ids = {}
        with sessions() as db:
            link_ids = {row.source_table + ":" + row.source_id: row.local_id for row in db.scalars(select(ImportLink)).all()} if record_links else {}
            linked = set(link_ids)
            existing_names = set(db.scalars(select(Customer.username)).all())
            existing_groups = {(row[0], row[1]) for row in db.execute(select(Group.reseller_id, Group.name)).all()}
            digests = {} if fast_hash else _hash_passwords(secrets, linked, report_progress)       # Argon2 is slow by design: done once, in parallel, before the loop
            holder = {"id": None, "tried": False}

            def owner_id():
                """The one row that holds what sits directly under the IBSng root. Made only when something needs it."""
                if not holder["tried"]:
                    holder["tried"] = True
                    row = db.scalar(select(Reseller).where(Reseller.owner_root == 1))
                    if row is None:
                        name = next((item for item in ("Administrator", "Administrator (IBSng root)") if db.scalar(select(Reseller).where(Reseller.name == item)) is None), None)
                        if name is not None:
                            row = Reseller(id=str(uuid.uuid4()), parent_id=None, name=name, status="active", owner_root=1, max_session_cap=-1,
                                           wallet_units=0, allowed_protocols=json.dumps(sorted(compile_services(list(FAMILIES)))),        # the Owner row offers every family, SSH included
                                           created_at=utcnow())
                            db.add(row)
                            db.flush()
                            created["owner_row"] += 1
                    holder["id"] = row.id if row is not None else None
                return holder["id"]

            for key in analysis["order"]:
                node, isp = nodes[key], isp_source[key]
                if not node["visible"]:
                    if not node["owner_root"]:
                        created["technical_isps_not_shown"] += 1
                    if not _seen(linked, "isp", key):
                        # not an ISP row: the link records where this node's records live, so a later file maps through it
                        target = isp_ids.get(node["home"]) if node["home"] != hierarchy.OWNER else None
                        self._link(db, batch_id, "isp", key, "owner" if target is None else "resellers", "owner" if target is None else target, record_links)
                    continue
                if _seen(linked, "isp", key):
                    conflicts.append({"kind": "duplicate_source", "table": "isp", "id": key})
                    isp_ids[key] = link_ids[f"isp:{key}"]           # an ISP imported before still parents what comes with this file
                    continue
                name = node["name"]
                if not name or db.scalar(select(Reseller).where(Reseller.name == name)):
                    conflicts.append({"kind": "isp_name", "id": key, "name": name})
                    continue
                parent_key = node["parent_source_id"]
                if parent_key and parent_key not in isp_ids:
                    conflicts.append({"kind": "isp_parent", "id": key})
                    continue
                parent = isp_ids.get(parent_key) if parent_key else None
                limit = _int(isp.get("isp_max_online_users_limit"))
                row = Reseller(
                    id=str(uuid.uuid4()), parent_id=parent, name=name,
                    status="disabled" if str(isp.get("isp_locked")).lower() in {"t", "true", "1"} else "active",
                    max_customers=_positive(isp.get("isp_max_registered_users_limit")),
                    max_session_cap=limit if limit is not None else -1,
                    max_online_users=_positive(isp.get("isp_max_online_users_limit")),
                    wallet_units=0, allowed_protocols=json.dumps(PROTOCOLS), created_at=utcnow(),
                )
                db.add(row)
                isp_ids[key] = row.id
                created["isps"] += 1
                self._link(db, batch_id, "isp", key, "resellers", row.id, record_links)
                if isp.get("isp_deposit") not in {None, "", "0", "0.00"}:
                    self._archive(db, batch_id, "financial", "isp", key, {"deposit": str(isp.get("isp_deposit"))}, record_links)
            db.flush()
            groups_by_id = {str(row.get("group_id")): row for row in public.get("groups") or []}
            homes_of: dict[str, list] = {}
            for copy in analysis["group_copies"]:
                homes_of.setdefault(copy["group_id"], []).append(copy["home"])
            # ONE group per source group, homed at the Owner's own row; the ISPs that have customers in it (and the one that owned it in the source)
            # are given access to it. An older import made one copy per ISP (`gid@home`) and a fold keeps one group for all those keys: whatever exists is reused.
            for gid, homes in homes_of.items():
                group = groups_by_id[gid]
                for home in homes:
                    if _seen(linked, "groups", f"{gid}@{home}"):
                        conflicts.append({"kind": "duplicate_source", "table": "groups", "id": f"{gid}@{home}"})
                        group_ids[(gid, home)] = link_ids[f"groups:{gid}@{home}"]
                if _seen(linked, "groups", gid):
                    conflicts.append({"kind": "duplicate_source", "table": "groups", "id": gid})
                    for home in homes:
                        group_ids.setdefault((gid, home), link_ids[f"groups:{gid}"])
                existing = {group_ids[(gid, home)] for home in homes if (gid, home) in group_ids}
                if len(existing) == 1:                      # an ISP new to this file uses the one group an earlier import (or a fold) already made
                    for home in homes:
                        group_ids.setdefault((gid, home), next(iter(existing)))
                if any((gid, home) not in group_ids for home in homes):
                    reseller_id = owner_id()
                    if reseller_id is None:
                        conflicts.append({"kind": "group_isp", "id": gid})
                        continue
                    label = str(group.get("group_name") or gid)
                    if (reseller_id, label) in existing_groups:
                        conflicts.append({"kind": "group_name", "id": gid, "name": label})
                        continue
                    values = {row.get("attr_name"): row.get("attr_value") for row in group_attrs.get(gid, [])}
                    plan = (public.get("charge_plans") or {}).get(gid) or {}
                    basis = plan.get("basis")
                    renewal_bytes = plan.get("bytes") if basis == "renewal" and not plan.get("ambiguous") else None
                    lifetime_bytes = plan.get("bytes") if basis == "lifetime" and not plan.get("ambiguous") else None
                    ambiguous_bytes = plan.get("bytes") if plan.get("ambiguous") else None
                    monthly_attr = _positive(values.get("traffic_periodic_accounting_monthly_limit"))
                    row = Group(
                        id=str(uuid.uuid4()), reseller_id=reseller_id, name=label,
                        session_cap=_int(values.get("multi_login")) or 1,
                        traffic_quota_bytes=lifetime_bytes if lifetime_bytes is not None else ambiguous_bytes,
                        renewal_bytes=renewal_bytes,
                        charge_provenance=json.dumps({
                            "basis": basis, "bytes": plan.get("bytes"), "rule_id": plan.get("rule_id"),
                            "description": plan.get("description"), "ambiguous": bool(plan.get("ambiguous")),
                            "reason": plan.get("reason"), "source_group": gid,
                        }) if basis else None,
                        online_time_quota_seconds=_limit(values, TIME_LIMITS),
                        idle_timeout_seconds=_positive(values.get("idle_timeout")),
                        daily_bytes=_positive(values.get("traffic_periodic_accounting_daily_limit")),
                        weekly_bytes=_positive(values.get("traffic_periodic_accounting_weekly_limit")),
                        monthly_bytes=monthly_attr if monthly_attr is not None else ambiguous_bytes,
                        protocols=json.dumps(PROTOCOLS), created_at=utcnow(),
                    )
                    db.add(row)
                    existing_groups.add((reseller_id, label))
                    for home in homes:
                        group_ids.setdefault((gid, home), row.id)
                    created["groups"] += 1
                    self._link(db, batch_id, "groups", gid, "groups", row.id, record_links)
                    db.flush()
                for home in homes:
                    target = owner_id() if home == hierarchy.OWNER else isp_ids.get(home)
                    if target is not None and (gid, home) in group_ids:
                        group_catalog.grant(db, group_ids[(gid, home)], target, None, "import")
            db.flush()
            for ras in public.get("ras") or []:
                source = str(ras.get("ras_id"))
                if _seen(linked, "ras", source):
                    conflicts.append({"kind": "duplicate_source", "table": "ras", "id": source})
                    nas_ids[source] = link_ids[f"ras:{source}"]
                    continue
                address = str(ras.get("ras_ip") or "")
                if not address or db.scalar(select(Nas).where(Nas.radius_source_address == address)):
                    conflicts.append({"kind": "nas_address", "id": source})
                    continue
                if ras.get("secret_present"):
                    unsupported.append({"table": "ras", "id": source, "reason": "radius_secret_not_imported"})
                row = Nas(
                    id=str(uuid.uuid4()), name=(str(ras.get("ras_description") or "ras-" + source))[:128],
                    status="disabled", radius_source_address=address, management_address=address,
                    secret_ref=secret_store.put(os.urandom(16)), boot_id=1, created_at=utcnow(),
                )
                db.add(row)
                nas_ids[source] = row.id
                created["nas"] += 1
                self._link(db, batch_id, "ras", source, "nas", row.id, record_links)
            db.flush()
            total_users = len(public.get("users") or [])
            for position, user in enumerate(public.get("users") or []):
                if position % 250 == 0:
                    report_progress("customers", done=position, total=total_users)
                source = str(user.get("user_id"))
                account = normal.get(source)
                if account is None:
                    unsupported.append({"table": "users", "id": source, "reason": "no_normal_username"})
                    continue
                username = str(account.get("normal_username") or "")
                kind = account.get("password_class") or "missing"
                if not USERNAME.fullmatch(username):
                    conflicts.append({"kind": "username_invalid", "id": source, "username": username})
                    passwords.append({"username": username, "class": kind, "action": "unsupported"})
                    continue
                if _seen(linked, "users", source):
                    conflicts.append({"kind": "duplicate_source", "table": "users", "id": source})
                    passwords.append({"username": username, "class": kind, "action": "already_imported"})
                    continue
                if username in existing_names:
                    # includes an existing AccountingPlus account (for example a test account) that happens to share the name: never merged
                    conflicts.append({"kind": "username_exists", "id": source, "username": username})
                    passwords.append({"username": username, "class": kind, "action": "conflict"})
                    continue
                owner_key = str(user.get("isp_id")) if user.get("isp_id") not in (None, "") else ""
                home = analysis["home"].get(owner_key)
                if home is None:
                    conflicts.append({"kind": "user_owner", "id": source, "username": username})           # never defaulted: the preview blocks this
                    continue
                group_id = group_ids.get((str(user.get("group_id") or ""), home))
                if group_id is None:
                    conflicts.append({"kind": "user_group", "id": source, "username": username})
                    continue
                owner_reseller = owner_id() if home == hierarchy.OWNER else isp_ids.get(home)
                if owner_reseller is None:
                    conflicts.append({"kind": "user_owner", "id": source, "username": username})
                    continue
                group = db.get(Group, group_id)
                fact = _facts(attrs.get(source, []), zone, user)
                password_hash, nt_ref, action, recoverable = self._password(
                    kind, secrets.get("users", {}).get(source), secret_store, digests.get(source) or ("dry-run-not-hashed" if fast_hash else None))
                plan = (public.get("charge_plans") or {}).get(str(user.get("group_id") or "")) or {}
                used = traffic_used(user.get("charge_rule_usages"), str(plan.get("rule_id"))) if plan.get("basis") == "renewal" else 0
                row = Customer(
                    id=str(uuid.uuid4()), reseller_id=owner_reseller, group_id=group.id, username=username,
                    status="active",                                   # Owner policy for this import; the source state is kept below
                    expires_at=fact["expires_at"], relative_seconds=fact["relative_seconds"], first_login_at=fact["first_login_at"],
                    session_cap_override=fact["session_cap_override"],
                    credit_units=0, quota_mode=None, traffic_quota_bytes=None,
                    monthly_override_bytes=fact["monthly_override"],
                    renewal_used=0 if used is None else used,
                    source_status=source_status_name(user.get("status")), source_locked=1 if fact["locked"] else 0,
                    renew_seconds=fact["renew_seconds"], monthly_expire_day=fact["monthly_expire_day"], temp_extend_until=fact["temp_extend_until"],
                    password_hash=password_hash, nt_hash_ref=nt_ref,
                    bytes_in=fact["usage_in"], bytes_out=fact["usage_out"], online_seconds=fact["online_seconds"],
                    created_at=_stamp(user.get("creation_date"), zone),
                )
                db.add(row)
                if (fact["usage_in"] or fact["usage_out"]) and (fact["monthly_override"] or group.monthly_bytes):
                    seed_periodic_usage(db, row, fact["usage_in"] + fact["usage_out"], utcnow())
                remember_password(db, secret_store, row.id, recoverable)
                user_ids[source] = row
                existing_names.add(username)
                created["customers"] += 1
                enabled["customers"] += 1
                if fact["locked"]:
                    enabled["source_locked_overridden"] += 1
                passwords.append({"username": username, "class": kind, "action": action})
                self._link(db, batch_id, "users", source, "customers", row.id, record_links)
                if user.get("credit") not in {None, "", "0", "0.00"}:
                    self._archive(db, batch_id, "financial", "users", source, {"credit": str(user.get("credit"))}, record_links)
            db.flush()
            for log in public.get("connection_log") or []:
                source = str(log.get("connection_log_id"))
                customer = user_ids.get(str(log.get("user_id")))
                nas_id = nas_ids.get(str(log.get("ras_id")))
                if customer is None or nas_id is None or not log.get("logout_time"):
                    unsupported.append({"table": "connection_log", "id": source, "reason": "not_closed_or_unmapped"})
                    continue
                fields = {row.get("name"): row.get("value") for row in details.get(source, [])}
                session = RadiusSession(
                    id=str(uuid.uuid4()), customer_id=customer.id, nas_id=nas_id, boot_id=0,
                    acct_session_id="ibsng-" + source, attempt_key="ibsng-" + source, state="closed",
                    username=customer.username, billed_in=_int(fields.get("bytes_in")) or 0,
                    billed_out=_int(fields.get("bytes_out")) or 0, started_at=_stamp(log.get("login_time"), zone),
                    stopped_at=_stamp(log.get("logout_time"), zone), close_reason="imported",
                    calling_station_id=str(fields.get("caller_id") or "")[:128],
                )
                db.add(session)
                created["sessions"] += 1
                self._link(db, batch_id, "connection_log", source, "sessions", session.id, record_links)
            for entry in public.get("user_audit_log") or []:
                name = str(entry.get("attr_name") or "")
                if any(word in name.lower() for word in SENSITIVE_AUDIT):
                    unsupported.append({"table": "user_audit_log", "id": str(entry.get("user_audit_log")), "reason": "sensitive_not_copied"})
                    continue
                db.add(AuditEvent(
                    id=str(uuid.uuid4()), actor_id=None, action="import.audit", target_type="customer",
                    target_id=None, detail=json.dumps({"attr": name, "source": str(entry.get("object_id"))}),
                    created_at=_stamp(entry.get("change_time"), zone),
                ))
                created["audit"] += 1
            for admin in public.get("admin") or public.get("admins") or []:
                username = str(admin.get("admin_username") or admin.get("username") or "")
                isp_key = str(admin.get("admin_isp_id") or "")
                node = nodes.get(isp_key)
                if node is None or not node["visible"]:
                    # the IBSng root's administrator is the Owner (never a second one); an administrator of a technical ISP or of no ISP has nothing to run
                    reason = "owner_root_login_not_imported" if node is not None and node["owner_root"] else (
                        "hidden_isp_login_not_imported" if node is not None else "login_without_isp_not_imported")
                    unsupported.append({"table": "admin", "id": str(admin.get("admin_id")), "username": username, "reason": reason})
                    continue
                if not username or username == "owner" or db.scalar(select(Admin).where(Admin.username == username)):
                    conflicts.append({"kind": "admin_name", "username": username})
                    continue
                if _seen(linked, "admin", str(admin.get("admin_id"))):
                    continue
                isp_local = isp_ids.get(isp_key)
                if isp_local is None:
                    conflicts.append({"kind": "admin_isp", "username": username})
                    continue
                # An ISP's login is that ISP's own account: scoped to it (never global), no permission until the Owner assigns them, disabled, and
                # a password that cannot be matched. It gains access only when the Owner sets a password and a policy in ISP Management.
                db.add(Admin(
                    id=str(uuid.uuid4()), username=username, password_hash="ibsng-reset-required",
                    role="reseller_admin", reseller_id=isp_local, home_reseller_id=isp_local, permissions_mode="explicit",
                    status="disabled", created_at=utcnow(),
                ))
                created["admins"] += 1
                passwords.append({"username": username, "class": admin.get("password_class") or "missing", "action": "admin_reset_required"})
            for row in public.get("voip_users") or []:
                unsupported.append({"table": "voip_users", "id": str(row.get("user_id")), "reason": "voip_not_imported"})
            if record_links and enabled["customers"]:
                db.add(AuditEvent(id=str(uuid.uuid4()), actor_id=None, action="import.enable_override", target_type="import", target_id=batch_id,
                                  detail=json.dumps({"customers_enabled": enabled["customers"], "source_locked_overridden": enabled["source_locked_overridden"],
                                                     "policy": "Owner-authorized: imported customers enabled; expiry, traffic and limits unchanged"}),
                                  created_at=utcnow()))
            db.commit()
        return _compact({
            "created": created, "enabled": enabled, "conflicts": conflicts, "unsupported": unsupported, "passwords": passwords,
            "credit_imported": False, "secrets_imported": False, "integrity": "committed",
            "customers_disabled": False, "customers_enabled": enabled["customers"] == created["customers"],
        })

    def _password(self, kind: str, secret: dict | None, secret_store, digest: str | None = None) -> tuple[str, str, str, str | None]:
        """Password hash, NT-hash reference, action, recoverable text. Never a value the caller could guess: where no credential can be carried
        over, the hash is a marker no password verifies against and the NT hash is random, so an enabled account still cannot authenticate."""
        value = (secret or {}).get("value") or ""
        if kind in {"plaintext", "too_short"} and secret and 1 <= len(value) <= 128 and not any(character.isspace() for character in value):
            return digest or hash_password(value), secret_store.put(nt_password_hash(value)), "rehashed", value
        if kind == "ntlm" and secret and len(value) == 32:
            return "ibsng-reset-required", secret_store.put(bytes.fromhex(value)), "mschap_only", None
        return "ibsng-reset-required", secret_store.put(os.urandom(16)), "reset_required", None

    def _load_public(self, batch_id: str):
        """The file's own tables and the batch, without its secrets (those are deleted once a batch is applied)."""
        with self.sessions() as db:
            batch = db.get(ImportBatch, batch_id)
            if batch is None:
                raise ValueError("import_missing")
            public = (json.loads(batch.report).get("tables")) or {}
            db.expunge(batch)
            return public, batch

    def _load(self, batch_id: str):
        with self.sessions() as db:
            batch = db.get(ImportBatch, batch_id)
            if batch is None:
                raise ValueError("import_missing")
            stored = json.loads(batch.report)
            public = stored.get("tables") or {}
            secrets = json.loads(self.secrets.get(batch.secret_ref).decode()) if batch.secret_ref else {"users": {}}
            db.expunge(batch)
            return public, secrets, batch

    def _report(self, public, extra) -> dict:
        classes = {}
        people = []
        for row in public.get("normal_users") or []:
            kind = row.get("password_class") or "missing"
            classes[kind] = classes.get(kind, 0) + 1
            people.append({"username": row.get("normal_username"), "class": kind})
        password_total = len(people)
        people = people[:20]
        preview = {
            "customers": [row.get("normal_username") for row in (public.get("normal_users") or [])[:20]],
            "groups": [row.get("group_name") for row in (public.get("groups") or [])[:20]],
            "isps": [row.get("isp_name") for row in (public.get("isp") or [])[:20]],
        }
        counts = {
            "customers": len(public.get("normal_users") or []),
            "groups": len(public.get("groups") or []),
            "isps": len(public.get("isp") or []),
            "nas": len(public.get("ras") or []),
            "sessions": len(public.get("connection_log") or []),
            "admins": len(public.get("admin") or public.get("admins") or []),
            "audit": len(public.get("user_audit_log") or []),
            "voip": len(public.get("voip_users") or []),
        }
        report = {
            "counts": counts, "preview": preview, "password_classes": classes,
            "password_users": people, "password_users_total": password_total,
            "mapping": MAPPING, "tables": public, "credit_imported": False, "secrets_imported": False,
        }
        report.update(extra)
        return report

    def _save(self, actor, batch, status: str, report: dict, action: str, options: dict | None = None) -> None:
        visible = {key: value for key, value in report.items() if key != "tables"}
        with self.sessions() as db:
            row = db.get(ImportBatch, batch.id)
            stored = json.loads(row.report)
            stored_tables = stored.get("tables")
            visible["tables"] = stored_tables
            for key in ("source", "policy", "counts", "preview", "password_classes", "password_users", "password_users_total", "mapping"):
                if key in stored and key not in visible:
                    visible[key] = stored[key]                  # the preview facts stay with the batch; a rehearsal or an apply only adds to them
            if status == "dry_run":
                digest = _digest(options or {})
                visible["dry_run"] = {"ok": report.get("integrity") == "committed" and report.get("active_customers_unchanged") is True,
                                      "at": utcnow().isoformat(), "options_digest": digest, "created": report.get("created"),
                                      "conflicts_total": report.get("conflicts_total", len(report.get("conflicts") or []))}
            elif "dry_run" in stored:
                visible["dry_run"] = stored["dry_run"]
            row.status = status
            row.report = json.dumps(visible)
            self._audit(db, actor.id, action, row.id, {"status": status, "created": report.get("created")})
            db.commit()

    def _view(self, batch: ImportBatch) -> dict:
        report = json.loads(batch.report or "{}")
        report.pop("tables", None)
        return {"id": batch.id, "format": batch.source_format, "revision": batch.source_revision,
                "status": batch.status, "report": report}

    def _disposable(self):
        if self.engine.dialect.name == "postgresql":
            name = "vpnplus_import_" + uuid.uuid4().hex[:12]
            with self.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
                connection.execute(text("CREATE DATABASE " + name))
            engine = make_engine(self.database_url.rsplit("/", 1)[0] + "/" + name)

            def cleanup():
                # never let a failed drop hide the error that came first; a database that stays is found and dropped by purge_stale()
                try:
                    self.pg.drop_disposable(self.database_url, name, self.pg.IMPORT_REHEARSAL)
                except Exception:
                    pass
            return engine, cleanup
        engine = make_engine("sqlite://")
        return engine, engine.dispose

    def purge_stale(self, staging_names=()) -> list[str]:
        """Drop disposable databases left by a crashed import, and only databases this importer made: the rehearsal databases (`vpnplus_import_*`, which
        nothing else creates) and the staging names its own job records say it created. A database someone restored by hand under the same
        `vpnplus_ibsng_src_` shape is never touched. Called only when no import job is running."""
        if self.engine.dialect.name != "postgresql":
            return []
        dropped = []
        try:
            present = set(self.pg.stale_import_databases(self.database_url))
            wanted = {name for name in present if self.pg.IMPORT_REHEARSAL.fullmatch(name)} | (present & {str(name) for name in staging_names})
            for name in sorted(wanted):
                pattern = self.pg.IBSNG_SOURCE if name.startswith("vpnplus_ibsng_src_") else self.pg.IMPORT_REHEARSAL
                self.pg.drop_disposable(self.database_url, name, pattern)
                dropped.append(name)
        except Exception:
            pass
        return dropped

    def _customer_count(self) -> int:
        with self.sessions() as db:
            return int(db.scalar(select(func.count()).select_from(Customer)) or 0)

    def _link(self, db, batch_id, table, source, local_table, local_id, record: bool) -> None:
        if record:
            db.add(ImportLink(id=uuid.uuid4().hex, batch_id=batch_id, source_table=table, source_id=source,
                              local_table=local_table, local_id=local_id))

    def _archive(self, db, batch_id, category, table, source, payload, record: bool) -> None:
        if record:
            db.add(ImportArchive(id=uuid.uuid4().hex, batch_id=batch_id, category=category, source_table=table,
                                 source_id=source, payload=json.dumps(payload)))

    def _audit(self, db, actor_id, action, target, detail) -> None:
        db.add(AuditEvent(id=str(uuid.uuid4()), actor_id=actor_id, action=action, target_type="import",
                          target_id=target, detail=json.dumps(detail), created_at=utcnow()))

    def _owner(self, actor) -> None:
        if actor is None or actor.role != "owner":
            raise Denied("permission")


MAPPING = {
    "isp": "resellers, deposit archived, wallet left at zero",
    "groups": "groups, traffic and time limits, multi_login",
    "users": "customers, credit archived and credit_units left at zero",
    "normal_users": "username and password class",
    "ras": "disabled NAS metadata, shared secret discarded",
    "connection_log": "closed sessions only",
    "user_audit_log": "non-sensitive attribute names",
    "admin": "disabled admin metadata, password reset required",
    "voip_users": "unsupported",
}


def _compact(report: dict) -> dict:
    for key in ("passwords", "conflicts", "unsupported"):
        rows = report.get(key) or []
        report[key + "_total"] = len(rows)
        if len(rows) > 50:
            report[key] = rows[:20]
    return report


def _seen(linked, table, source) -> bool:
    return table + ":" + source in linked


def _index(rows, key):
    grouped = {}
    for row in rows:
        grouped.setdefault(str(row.get(key)), []).append(row)
    return grouped


def _parents_first(rows):
    pending = list(rows)
    ordered = []
    seen = {""}
    while pending:
        ready = [row for row in pending if str(row.get("isp_parent_id") or "") in seen]
        if not ready:
            return ordered + pending
        ordered.extend(ready)
        seen.update(str(row.get("isp_id")) for row in ready)
        pending = [row for row in pending if row not in ready]
    return ordered


def _int(value):
    try:
        return int(str(value).split(",")[0])
    except (TypeError, ValueError):
        return None


def _positive(value):
    number = _int(value)
    return number if number and number > 0 else None


def _limit(values, names):
    for name in names:
        number = _int(values.get(name))
        if number and number > 0:
            return number
    return None


def _usage(values):
    for name in ("traffic_periodic_accounting_monthly_usage", "traffic_periodic_accounting_daily_usage"):
        raw = values.get(name)
        if raw is None:
            continue
        parts = str(raw).split(",")
        return _int(parts[0]) or 0, _int(parts[1]) if len(parts) > 1 else 0
    return 0, 0


def _unix(value):
    number = _int(value)
    if not number or number < 0:
        return None
    return datetime.fromtimestamp(number, timezone.utc)


def _day(value):
    number = _int(value)
    return number if number and 1 <= number <= 28 else None


def _hash_passwords(secrets, linked, report=None) -> dict:
    """Argon2id digests for every usable plaintext password not yet imported, computed in parallel (the library releases the GIL).
    This is by far the slowest part of an apply (about 0.1 s per password: 12 minutes for 6,700 customers), so it reports its own stage,
    `hashing`, with a done/total counter; the page shows it instead of an unmoving customer count."""
    from concurrent.futures import ThreadPoolExecutor
    todo = {}
    for source, secret in (secrets.get("users") or {}).items():
        value = (secret or {}).get("value") or ""
        if (secret or {}).get("kind") in {"plaintext", "too_short"} and 1 <= len(value) <= 128 and not any(c.isspace() for c in value) and ("users:" + source) not in linked:
            todo[source] = value
    if not todo:
        return {}
    total = len(todo)
    if report:
        report("hashing", done=0, total=total)
    def low_priority():
        try:
            import threading
            os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 10)       # a long hashing run must not starve RADIUS or the panel
        except (AttributeError, OSError):
            pass
    digests = {}
    with ThreadPoolExecutor(max_workers=max(1, min(3, os.cpu_count() or 2)), initializer=low_priority) as pool:
        for done, (source, digest) in enumerate(zip(todo, pool.map(hash_password, todo.values())), 1):
            digests[source] = digest
            if report and (done % 25 == 0 or done == total):          # about every 3 s at the real rate
                report("hashing", done=done, total=total)
    return digests


def _stamp(value, zone=None):
    """A source timestamp as an instant. A value that carries its own offset is exact; a naive one is read in the zone the Owner confirmed."""
    moment = _aware(value, zone)
    return moment if moment is not None else utcnow()


def _aware(value, zone=None):
    if value is None or str(value).strip() == "":
        return None
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace(" ", "T"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=zone or timezone.utc)
    return parsed.astimezone(timezone.utc)


def _zone(options):
    try:
        return ZoneInfo((options or {}).get("source_timezone") or "UTC")
    except Exception:
        return timezone.utc


def _options(report) -> dict:
    raw = (report or {}).get("options") or {}
    zone = raw.get("source_timezone") or "UTC"
    try:
        ZoneInfo(zone)
    except Exception:
        zone = "UTC"
    return {"source_timezone": zone, "keep_isps": sorted({str(item) for item in raw.get("keep_isps") or []})}


def _digest(options: dict) -> str:
    return hashlib.sha256(json.dumps(options, sort_keys=True).encode()).hexdigest()[:16]


def _charge_bytes(raw) -> int:
    """Bytes recorded in IBSng's per-rule counters (`users.charge_rule_usages` = {rule_id: [credit, seconds, bytes]}), all rules together. It is one
    combined counter (IBSng keeps no in/out split) and counts since the last renewal."""
    if raw in (None, ""):
        return 0
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return 0
    total = 0
    if isinstance(data, dict):
        for triple in data.values():
            if isinstance(triple, (list, tuple)) and len(triple) >= 3:
                try:
                    total += max(0, int(triple[2]))
                except (TypeError, ValueError):
                    continue
    return total


def _suggest_zone(evidence):
    """The zone whose UTC offset matches what the file itself shows (IBSng's naive timestamps against its epoch ones), or None."""
    if not evidence or evidence.get("samples", 0) < 20 or evidence.get("share", 0) < 0.9:
        return None
    probe = datetime(2026, 1, 1)
    for name in ("UTC", "Asia/Tehran", "Asia/Dubai", "Asia/Baghdad", "Europe/Istanbul", "Asia/Kabul", "Asia/Kolkata", "Europe/Moscow", "Europe/London", "Europe/Berlin"):
        try:
            if int(ZoneInfo(name).utcoffset(probe).total_seconds()) == int(evidence.get("offset_seconds", 0)):
                return name
        except Exception:
            continue
    return None


def _facts(rows, zone, user=None) -> dict:
    """What one source customer's attributes say, in AccountingPlus terms. Used by the preview and by the import, so they cannot disagree."""
    values = {row.get("attr_name"): row.get("attr_value") for row in rows}
    stamps = {row.get("attr_name"): row.get("source_ts") for row in rows if row.get("source_ts")}

    def moment(name):
        if stamps.get(name):
            exact = _aware(stamps[name], zone)
            if exact is not None:
                return exact
        return _unix(values.get(name))

    usage_in, usage_out = _usage(values)
    if not (usage_in or usage_out):
        usage_in, usage_out = 0, _charge_bytes((user or {}).get("charge_rule_usages"))        # the combined counter, stored as one direction
    return {
        "expires_at": moment("abs_exp_date"), "first_login_at": moment("first_login"), "temp_extend_until": _unix(values.get("exp_date_temp_extend")),
        "relative_seconds": _positive(values.get("rel_exp_date")), "renew_seconds": _positive(values.get("exp_from_renew")),
        "monthly_expire_day": _day(values.get("exp_monthly")), "session_cap_override": _positive(values.get("multi_login")),
        "monthly_override": _positive(values.get("traffic_periodic_accounting_monthly_limit")),
        "usage_in": usage_in, "usage_out": usage_out, "online_seconds": _int(values.get("time_periodic_accounting_monthly_usage")) or 0,
        "locked": "lock" in values and str(values.get("lock")).strip().lower() not in LOCK_OFF,
    }


def _allowance_state(group_rows, plan, fact, user) -> dict:
    """Estimated at preview time (admission decides at connection time): is there any traffic cap, and is it already used up."""
    values = {row.get("attr_name"): row.get("attr_value") for row in group_rows}
    used = fact["usage_in"] + fact["usage_out"]
    caps = []
    capped = None if plan.get("ambiguous") else plan.get("bytes")
    if plan.get("basis") == "renewal" and capped:
        caps.append((traffic_used(user.get("charge_rule_usages"), str(plan.get("rule_id"))) or 0, capped))
    elif plan.get("basis") == "lifetime" and capped:
        caps.append((used, capped))
    if plan.get("ambiguous") and plan.get("bytes"):
        caps.append((used, plan["bytes"]))
    monthly = fact["monthly_override"] or _positive(values.get("traffic_periodic_accounting_monthly_limit"))
    if monthly:
        caps.append((used, monthly))
    periodic = any(_positive(values.get(name)) for name in ("traffic_periodic_accounting_daily_limit", "traffic_periodic_accounting_weekly_limit"))
    return {"unlimited": not caps and not periodic, "exhausted": any(spent >= cap for spent, cap in caps)}


def _admin_operator(admin, perms) -> bool:
    admin_id = str(admin.get("admin_id"))
    names = {row.get("perm_name") for row in perms if str(row.get("admin_id")) == admin_id}
    return bool(names & {"GOD", "CHANGE USER ATTRIBUTES", "ADD NEW USER"})
