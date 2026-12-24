"""Keeps FreeRADIUS and the firewall in step with the RAS records the Owner chooses to activate, without the panel ever holding root.

The panel decides what it WANTS (the selection, from the RAS records and their stored secrets); a root-owned agent on the server (deploy/ubuntu/radius-sync)
decides what it WILL DO, re-validating everything, and reports what it holds (``active.json``). Four states follow from comparing the two:

* ``saved``    the record exists in AccountingPlus and has not been chosen for activation;
* ``pending``  chosen (or already active) and the server does not yet hold exactly this: add, update or remove is waiting for the Owner's Activate;
* ``active``   the server reports a FreeRADIUS client for this record with the same address and secret (a keyed digest, never the secret);
* ``error``    the record cannot be activated as it stands (invalid address or secret, or an address a static client already serves).

Fixed entries: an address that clients.conf already serves (the dedicated MikroTik) is ``static``. The agent reports, for each, a keyed digest of "this address uses this secret"
(never the secret), so the panel can say whether the server's fixed client and the record agree (``static``) or not (``static_mismatch``: the router cannot authenticate). The Owner can
take such an entry over (``adopt``, reviewed and confirmed like any other change): the agent comments the fixed block out, after a backup, and serves the address from the managed file.

Nothing here writes to a router or to FreeRADIUS. The only things written are files in the shared sync directory: the selection, one staged bundle
(which holds secrets, mode 0600, removed when consumed, cancelled or older than an hour) and one request that names the bundle's digest.
Nothing is activated without an explicit Owner request, and an activation request can only name the bundle that was reviewed.
"""

import ipaddress
import json
import os
import secrets as pysecrets
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select

from ng.domain.rbac import Denied, owner_like
from ng.models import Nas, RadiusSession
from ng.radius import clients as rc

STAGE_MAX_AGE = 55 * 60
REQUEST_STALE_AFTER = 180
AUTO_WAIT_SECONDS = 20.0           # how long an Owner's save waits for the agent to finish an earlier request before leaving its change pending


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _covered(address: str, static: list[str]) -> str | None:
    try:
        ip = ipaddress.IPv4Address(address)
    except ValueError:
        return None
    for entry in static:
        try:
            if ip in ipaddress.IPv4Network(entry, strict=False):
                return entry
        except ValueError:
            continue
    return None


class RadiusSync:
    def __init__(self, sessions, directory, sync_dir):
        self.sessions = sessions
        self.directory = directory
        self.dir = Path(sync_dir)

    # ------------------------------------------------------------------ files
    def _ensure(self) -> None:
        try:
            (self.dir / "staged").mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError:
            raise ValueError("sync_dir_unavailable") from None

    def _read(self, *parts):
        try:
            return json.loads(self.dir.joinpath(*parts).read_text())
        except (OSError, ValueError):
            return None

    @staticmethod
    def _public_result(result):
        """The agent's result as the browser may see it: scalars and short id/address lists only, so an agent fault can never hand out a config file or a secret."""
        if not isinstance(result, dict):
            return result
        clean = {k: v for k, v in result.items() if k != "changed" and (v is None or isinstance(v, (str, int, float, bool)))}
        changed = result.get("changed")
        if isinstance(changed, dict):
            clean["changed"] = {k: ([i for i in v if isinstance(i, str) and len(i) <= 64] if isinstance(v, list) else []) for k, v in changed.items()}
        return clean

    def _write(self, parts, data, mode=0o600) -> None:
        self._ensure()
        path = self.dir.joinpath(*parts)
        handle, temp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
        try:
            with os.fdopen(handle, "w") as out:
                out.write(data if isinstance(data, str) else json.dumps(data, indent=1, sort_keys=True))
            os.chmod(temp, mode)
            os.replace(temp, path)
        except Exception:
            try:
                os.unlink(temp)
            except OSError:
                pass
            raise

    def _unlink(self, *parts) -> None:
        try:
            self.dir.joinpath(*parts).unlink()
        except OSError:
            pass

    def _salt(self, create: bool) -> bytes | None:
        path = self.dir / "digest.salt"
        try:
            data = path.read_bytes()
            if len(data) >= 16:
                return data
        except OSError:
            pass
        if not create:
            return None
        self._ensure()
        data = pysecrets.token_bytes(32)
        handle, temp = tempfile.mkstemp(dir=self.dir, prefix=".tmp-")
        with os.fdopen(handle, "wb") as out:
            out.write(data)
        os.chmod(temp, 0o644)                       # the agent reads it as root; it only keys digests, it is no credential
        os.replace(temp, path)
        return data

    def _selection(self) -> set[str]:
        data = self._read("selection.json") or {}
        return {str(item) for item in data.get("ids", []) if isinstance(item, str)}

    def _owner(self, actor) -> None:
        if not owner_like(actor):
            raise Denied("owner_only")

    # ------------------------------------------------------------------ what the server holds
    def context(self) -> dict:
        active = self._read("active.json") or {}
        return {
            "installed": bool(active.get("helper_version")),
            "active": {c["id"]: c for c in active.get("clients", []) if isinstance(c, dict) and "id" in c},
            "static": [str(item) for item in active.get("static_addresses", [])],
            "static_clients": [c for c in active.get("static_clients", []) if isinstance(c, dict)],
            "duplicates": [str(a) for a in active.get("duplicates", [])],
            "reload": active.get("reload") or {},
            "capabilities": list(active.get("capabilities") or []),
            "drift": list(active.get("drift") or []),
            "counters": (active.get("firewall") or {}).get("counters", {}),
            "include_present": active.get("include_present", True),
            "freeradius_active": active.get("freeradius_active"),
            "updated_at": active.get("updated_at"),
            "selected": self._selection(),
            "salt": self._salt(create=False),
        }

    @staticmethod
    def _static_entry(address: str, ctx: dict):
        """The fixed client that serves exactly this address, and whether it can be taken over: it is the only static entry that covers the address and it is not a network."""
        try:
            ip = ipaddress.IPv4Address(address)
        except ValueError:
            return None, False
        covering = []
        for entry in ctx["static"]:
            try:
                if ip in ipaddress.IPv4Network(entry, strict=False):
                    covering.append(entry)
            except ValueError:
                continue
        exact = [c for c in ctx["static_clients"] if c.get("address") == address and not c.get("network")]
        adoptable = covering == [address] and len(exact) == 1 and "adopt" in ctx["capabilities"]
        return (exact[0] if exact else None), adoptable

    def _static_view(self, row, ctx: dict, entry) -> dict:
        info = {"name": (entry or {}).get("name"), "match": None, "adoptable": False}
        found, adoptable = self._static_entry(row.radius_source_address, ctx)
        info["name"], info["adoptable"] = (found or {}).get("name"), adoptable
        if found and found.get("digest") and ctx["salt"]:
            try:
                spec = self._spec(row)
                info["match"] = found["digest"] == rc.static_digest(ctx["salt"], spec["address"], spec["secret"])
            except ValueError:
                info["match"] = None
        return info

    def _spec(self, row) -> dict:
        """What would be written for this record, or the reason it cannot be."""
        address = rc.validate_client_address(row.radius_source_address)
        try:
            secret = self.directory.secrets.get(row.secret_ref).decode()
        except (KeyError, OSError, UnicodeError):
            raise ValueError("secret_unreadable") from None
        rc.validate_shared_secret(secret)
        return {"id": row.id, "name": row.name, "address": address, "secret": secret}

    def row_state(self, row, ctx: dict, detail: bool = False) -> dict:
        """``detail`` (the Owner's /api/radius-sync only) adds what the fixed FreeRADIUS client is called and whether its secret matches; the record lists shown to other administrators say "static" and nothing more."""
        selected = row.id in ctx["selected"]
        entry = ctx["active"].get(row.id)
        state = {"state": "saved", "selected": selected, "change": None, "errors": [], "drift": False, "packets": None, "agent_installed": ctx["installed"]}
        if entry:
            seen = ctx["counters"].get(entry.get("address"), {})
            state["packets"] = {port: int((seen.get(port) or {}).get("packets", 0)) for port in ("1812", "1813")}
        covered = _covered(row.radius_source_address, ctx["static"])
        if covered and not entry:
            view = self._static_view(row, ctx, None)
            if detail:
                state["static"] = view
            state["state"] = "static_mismatch" if detail and view["match"] is False else "static"
            if selected:
                if view["adoptable"]:
                    state.update(state="pending", change="adopt")
                else:
                    state.update(state="error", errors=["static_client_exists"])
            return state
        if not selected and not entry:
            return state
        if not selected:
            state.update(state="pending", change="remove")
            return state
        try:
            spec = self._spec(row)
        except ValueError as error:
            state.update(state="error", errors=[str(error)])
            return state
        digest = rc.client_digest(ctx["salt"], spec) if ctx["salt"] else None
        if entry and digest and digest == entry.get("digest"):
            state.update(state="active", drift=bool(ctx["drift"]))
        else:
            state.update(state="pending", change="update" if entry else "add")
        return state

    # ------------------------------------------------------------------ status, selection
    def status(self, actor) -> dict:
        self._owner(actor)
        ctx = self.context()
        result = self._public_result(self._read("result.json"))
        request = self.dir / "request.json"
        pending = request.exists()
        stale = False
        if pending:
            try:
                stale = (datetime.now(timezone.utc).timestamp() - request.stat().st_mtime) > REQUEST_STALE_AFTER
            except OSError:
                pass
        with self.sessions() as db:
            rows = {row.id: row for row in db.scalars(select(Nas)).all()}
            items = {ident: self.row_state(row, ctx, detail=True) for ident, row in rows.items()}
            orphans = [{"id": ident, "name": entry.get("name"), "address": entry.get("address"), "change": "remove"}
                       for ident, entry in ctx["active"].items() if ident not in rows]
        status = {
            "agent": {"installed": ctx["installed"], "include_present": ctx["include_present"], "freeradius_active": ctx["freeradius_active"],
                      "updated_at": ctx["updated_at"], "drift": ctx["drift"], "request_pending": pending, "request_stale": stale, "last_result": result,
                      "capabilities": ctx["capabilities"], "duplicates": ctx["duplicates"], "reload": ctx["reload"]},
            "items": items, "orphans": orphans, "static_addresses": ctx["static"],
        }
        status["summary"] = self._summary(status, rows)
        return status

    @staticmethod
    def _summary(status: dict, rows: dict) -> dict:
        """One honest answer to "does FreeRADIUS hold what AccountingPlus says?": ``in_sync``, ``pending`` (a reviewed change is waiting for Activate) or ``attention`` (something is
        wrong and nothing will fix itself). A router is never counted as fine when the server disagrees, is broken, or cannot be checked."""
        agent, items, attention, pending = status["agent"], status["items"], [], 0
        if not agent["installed"]:
            return {"state": "unavailable", "attention": ["agent_not_installed"], "pending": 0, "counts": {}}
        if agent["freeradius_active"] is False or "freeradius_not_running" in agent["drift"]:
            attention.append("freeradius_not_running")
        for code in agent["drift"]:
            if code not in attention and code != "freeradius_not_running":
                attention.append(code)
        if agent["duplicates"]:
            attention.append("duplicate_clients")
        if agent["request_stale"]:
            attention.append("request_stale")
        last = agent.get("last_result") or {}
        if last.get("action") == "apply" and last.get("status") in {"failed", "rolled_back", "critical"}:
            attention.append("last_apply_" + str(last["status"]))
        if status["orphans"]:
            attention.append("stale_clients")
        counts = {}
        for ident, row in items.items():
            counts[row["state"]] = counts.get(row["state"], 0) + 1
            if row["state"] == "saved" and getattr(rows.get(ident), "status", None) == "active":
                attention.append("active_not_registered")              # FreeRADIUS ignores this router's requests: nobody can log in through it
            if row["state"] == "error":
                attention.append("record_error")
            elif row["state"] == "static_mismatch":
                attention.append("secret_mismatch")
            elif row["state"] == "pending":
                pending += 1
        attention = sorted(set(attention))
        state = "attention" if attention else "pending" if pending else "in_sync"
        return {"state": state, "attention": attention, "pending": pending, "counts": counts}

    def select(self, actor, include=(), exclude=(), all_eligible=False) -> dict:
        self._owner(actor)
        ctx = self.context()
        with self.sessions() as db:
            rows = {row.id: row for row in db.scalars(select(Nas)).all()}
            current = {ident for ident in ctx["selected"] if ident in rows or ident in ctx["active"]}
            if all_eligible:                                                    # every router that CAN be managed; the ones that cannot are simply not chosen (their state says why)
                include = list(include)
                for ident, row in rows.items():
                    if row.status != "active" or ident in include:
                        continue
                    try:
                        self._spec(row)
                    except ValueError:
                        continue
                    if _covered(row.radius_source_address, ctx["static"]) and ident not in ctx["active"] and not self._static_entry(row.radius_source_address, ctx)[1]:
                        continue
                    include.append(ident)
            for ident in include:
                row = rows.get(ident)
                if row is None:
                    raise ValueError("not_found")
                if _covered(row.radius_source_address, ctx["static"]) and ident not in ctx["active"] and not self._static_entry(row.radius_source_address, ctx)[1]:
                    raise ValueError("static_client_exists")
                self._spec(row)                                                  # refuses an address or secret that could never be activated
                current.add(ident)
            for ident in exclude:
                if ident not in rows and ident not in ctx["active"]:
                    raise ValueError("not_found")
                current.discard(ident)
            names = {ident: (rows[ident].name if ident in rows else (ctx["active"].get(ident) or {}).get("name")) for ident in set(include) | set(exclude)}
            self._write(("selection.json",), {"ids": sorted(current)})
            self.directory._audit(db, actor.id, "radius_sync.select", "nas", None,
                                  {"include": sorted(n or "" for i, n in names.items() if i in include), "exclude": sorted(n or "" for i, n in names.items() if i in exclude)})
            db.commit()
        return self.status(actor)

    def auto_activate(self, actor, include=(), exclude=(), wait: float = AUTO_WAIT_SECONDS) -> dict | None:
        """An Owner's saved change to a classic router reaches FreeRADIUS without a second step: the same selection, plan, staged bundle and root agent as the
        review dialog, requested at once. Only the Owner activates RADIUS clients, so another administrator's change returns None and waits for the Owner (the
        RAS page says so). A failure here never undoes the save: the record stays pending and the answer says why."""
        if not owner_like(actor):
            return None
        ctx = self.context()
        if not ctx["installed"]:
            return {"requested": False, "reason": "agent_not_installed"}
        include = [ident for ident in include if ident not in ctx["selected"]]
        exclude = [ident for ident in exclude if ident in ctx["selected"]]
        try:
            if include or exclude:
                self.select(actor, include=include, exclude=exclude)
            deadline = time.monotonic() + wait
            while (self.dir / "request.json").exists():                  # the agent is applying an earlier request: ours must be planned after it
                if time.monotonic() >= deadline:
                    return {"requested": False, "reason": "request_pending"}
                time.sleep(0.25)
            plan = self.plan(actor)
            if plan["errors"]:
                return {"requested": False, "reason": "record_error", "errors": sorted({str(item["code"]) for item in plan["errors"]})}
            if not plan.get("bundle_id"):
                return {"requested": False, "reason": "in_sync"}
            self.apply(actor, plan["bundle_id"], plan["sha256"])
        except ValueError as error:
            return {"requested": False, "reason": str(error)}
        return {"requested": True, "changes": [{"name": c["name"], "action": c["action"]} for c in plan["changes"] if c["action"] != "keep"]}

    def forget_deleted(self, ident: str) -> None:
        """A deleted record stays in the selection harmlessly; this just keeps the file tidy."""
        selected = self._selection()
        if ident in selected:
            selected.discard(ident)
            self._write(("selection.json",), {"ids": sorted(selected)})

    # ------------------------------------------------------------------ the plan
    def _plan(self, db, ctx: dict) -> tuple[dict, list[dict]]:
        rows = {row.id: row for row in db.scalars(select(Nas)).all()}
        selected = sorted((ident for ident in ctx["selected"] if ident in rows), key=lambda ident: rows[ident].name)
        specs, errors, warnings, changes, adopt = [], [], [], [], []
        for ident in selected:
            row = rows[ident]
            takeover = None
            if _covered(row.radius_source_address, ctx["static"]) and ident not in ctx["active"]:
                found, adoptable = self._static_entry(row.radius_source_address, ctx)
                if not adoptable:
                    errors.append({"id": ident, "name": row.name, "code": "static_client_exists"})
                    continue
                takeover = self._static_view(row, ctx, found)
            try:
                spec = self._spec(row)
            except ValueError as error:
                errors.append({"id": ident, "name": row.name, "code": str(error)})
                continue
            specs.append(spec)
            if takeover is not None:
                adopt.append(spec["address"])
                changes.append({"id": ident, "name": row.name, "address": spec["address"], "action": "adopt", "static_name": takeover["name"], "secret_matches": takeover["match"]})
            for code in rc.secret_warnings(spec["secret"]):
                warnings.append({"id": ident, "name": row.name, "code": code})
            if row.status == "disabled":
                warnings.append({"id": ident, "name": row.name, "code": "record_disabled"})
        for ident, entry in sorted(ctx["active"].items(), key=lambda item: item[1].get("name", "")):
            if ident in selected:
                continue
            row = rows.get(ident)
            if row is not None:
                open_count = int(db.scalar(select(func.count()).select_from(RadiusSession).where(RadiusSession.nas_id == ident, RadiusSession.state != "closed")) or 0)
                if open_count:
                    # taking the client out now would drop the Interim and Stop packets of customers who are connected through it
                    try:
                        specs.append(self._spec(row))
                    except ValueError as error:
                        errors.append({"id": ident, "name": row.name, "code": str(error)})
                    changes.append({"id": ident, "name": entry.get("name"), "address": entry.get("address"), "action": "keep",
                                    "blocked": {"kind": "open_sessions", "count": open_count}})
                    continue
            changes.append({"id": ident, "name": entry.get("name"), "address": entry.get("address"), "action": "remove"})
        salt = ctx["salt"]
        for spec in specs:
            entry = ctx["active"].get(spec["id"])
            if entry is None:
                if spec["address"] not in adopt:
                    changes.append({"id": spec["id"], "name": spec["name"], "address": spec["address"], "action": "add"})
                continue
            if salt and rc.client_digest(salt, spec) == entry.get("digest"):
                continue
            if any(c["id"] == spec["id"] and c["action"] == "keep" for c in changes):
                continue
            fields = []
            if spec["address"] != entry.get("address"):
                fields.append("address")
            if spec["name"] != entry.get("name"):
                fields.append("name")
            if salt and rc.client_digest(salt, dict(spec, name=entry.get("name"), address=entry.get("address"))) != entry.get("digest"):
                fields.append("secret")
            changes.append({"id": spec["id"], "name": spec["name"], "address": spec["address"], "action": "update", "fields": fields,
                            "previous_address": entry.get("address")})
        changes.sort(key=lambda item: (item["action"], item.get("name") or ""))
        firewall = []
        for item in changes:
            if item["action"] in {"add", "adopt"}:
                firewall.append({"address": item["address"], "ports": list(rc.RADIUS_PORTS), "action": "allow"})
            elif item["action"] == "remove":
                firewall.append({"address": item["address"], "ports": list(rc.RADIUS_PORTS), "action": "revoke"})
            elif item["action"] == "update" and "address" in item["fields"]:
                firewall.append({"address": item["previous_address"], "ports": list(rc.RADIUS_PORTS), "action": "revoke"})
                firewall.append({"address": item["address"], "ports": list(rc.RADIUS_PORTS), "action": "allow"})
        plan = {
            "agent_installed": ctx["installed"], "changes": changes, "firewall": firewall, "errors": errors, "warnings": warnings,
            "config_preview": rc.render_file(specs, mask=True),
            "preserved": {"static_addresses": ctx["static"]},
            "router_must_match": [item["name"] for item in changes if item["action"] == "update" and ({"secret", "address"} & set(item["fields"]))]
                                  + [item["name"] for item in changes if item["action"] == "adopt" and item.get("secret_matches") is False],
            "adopt": sorted(adopt),
        }
        return plan, sorted(specs, key=lambda spec: spec["id"])

    def plan(self, actor, stage: bool = True) -> dict:
        self._owner(actor)
        self._ensure()
        self._salt(create=True)
        ctx = self.context()
        with self.sessions() as db:
            plan, specs = self._plan(db, ctx)
            actionable = [c for c in plan["changes"] if c["action"] != "keep"]
            plan["can_apply"] = bool(ctx["installed"] and not plan["errors"] and actionable)
            plan["bundle_id"] = plan["sha256"] = None
            if stage and not plan["errors"] and actionable and ctx["installed"]:
                body = {"version": rc.BUNDLE_VERSION, "bundle_id": uuid.uuid4().hex, "created_at": _now(), "requested_by": str(getattr(actor, "username", ""))[:64],
                        "clients": specs}
                if plan["adopt"]:
                    body["adopt"] = plan["adopt"]
                self._write(("staged", "bundle.json"), body)
                plan["bundle_id"], plan["sha256"] = body["bundle_id"], rc.bundle_digest(body)
                self.directory._audit(db, actor.id, "radius_sync.prepare", "nas", None, {
                    "bundle_id": body["bundle_id"], "sha256": plan["sha256"],
                    "changes": [{"name": c["name"], "address": c["address"], "action": c["action"]} for c in actionable]})
                db.commit()
            elif stage and not actionable:
                self._unlink("staged", "bundle.json")                               # nothing to apply: no secrets are left lying around
            return plan

    def cancel(self, actor) -> dict:
        self._owner(actor)
        self._unlink("staged", "bundle.json")
        with self.sessions() as db:
            self.directory._audit(db, actor.id, "radius_sync.cancel", "nas", None, {})
            db.commit()
        return {"ok": True}

    def apply(self, actor, bundle_id: str, sha256: str) -> dict:
        self._owner(actor)
        ctx = self.context()
        if not ctx["installed"]:
            raise ValueError("agent_not_installed")
        if (self.dir / "request.json").exists():
            raise ValueError("request_pending")
        bundle = self._read("staged", "bundle.json")
        if not isinstance(bundle, dict):
            raise ValueError("bundle_missing")
        if bundle.get("bundle_id") != bundle_id or rc.bundle_digest(bundle) != sha256:
            raise ValueError("bundle_mismatch")
        try:
            created = datetime.strptime(bundle["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except (KeyError, ValueError):
            raise ValueError("bundle_mismatch") from None
        if (datetime.now(timezone.utc) - created).total_seconds() > STAGE_MAX_AGE:
            raise ValueError("bundle_expired")
        with self.sessions() as db:
            fresh, specs = self._plan(db, ctx)
            if fresh["errors"] or specs != sorted(bundle.get("clients", []), key=lambda spec: spec["id"]) or fresh["adopt"] != sorted(bundle.get("adopt", [])):
                raise ValueError("bundle_stale")                                 # a record changed after the review: review again
            self._write(("request.json",), {"version": 1, "action": "apply", "bundle_id": bundle_id, "bundle_sha256": sha256, "requested_at": _now(),
                                            "requested_by": str(getattr(actor, "username", ""))[:64]}, mode=0o644)
            self.directory._audit(db, actor.id, "radius_sync.apply", "nas", None, {"bundle_id": bundle_id, "sha256": sha256})
            db.commit()
        return {"requested": True, "bundle_id": bundle_id}

    def refresh(self, actor) -> dict:
        self._owner(actor)
        if not self.context()["installed"]:
            raise ValueError("agent_not_installed")
        if (self.dir / "request.json").exists():
            raise ValueError("request_pending")
        self._write(("request.json",), {"version": 1, "action": "inspect", "requested_at": _now()}, mode=0o644)
        return {"requested": True}
