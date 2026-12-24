"""OpenVPN Profile Manager: the Owner uploads one complete `.ovpn`; the customer app receives it through the authenticated client API it already uses.

Nothing about delivery changes for the app. An upload (1) is validated exactly the way the app reads a profile, (2) is stored in the secret store as the
`openvpn_template` the profile endpoint already serves (directives plus inline certificates/keys, which are never returned by any administrator response
and never logged), (3) rewrites the `openvpn` service's endpoint list from the file's `remote` lines, and (4) bumps the client configuration revision, which
changes every customer's service revision so the app fetches the new profile the next time it opens or connects. Who may receive it is untouched: group
permissions, ISP ceilings, the customer's own service list, expiry and quota decide that, as before.
"""

import json
import re
import uuid

from sqlalchemy import select

from ng.clientapi.openvpn_profile import ProfileRejected, endpoints_of, parse_profile
from ng.models import Admin, ClientSettings, OpenVpnProfile
from ng.timeutil import aware

SERVICE_ID = "openvpn"
HISTORY = 10


class OpenVpnManager:
    def __init__(self, api):
        self.api = api

    # -- reads

    def status(self, actor) -> dict:
        self.api._gate(actor, "clientapp.read")
        with self.api.sessions() as db:
            return self._status(db)

    def validate(self, actor, raw: bytes, filename: str | None = None) -> dict:
        """Dry run: the same checks as an upload, nothing stored. Never raises for a bad profile; the answer carries every issue."""
        self.api._gate(actor, "clientapp.write")
        try:
            parsed = parse_profile(raw, self.api.clock())
        except ProfileRejected as exc:
            return {"ok": False, "issues": [issue.as_dict() for issue in exc.issues]}
        with self.api.sessions() as db:
            current = self._latest(db)
        report = parsed.report()
        report["same_as_current"] = bool(current and current.sha256 == parsed.sha256)
        return report

    # -- writes

    def upload(self, actor, raw: bytes, filename: str | None = None, enabled: bool | None = None) -> dict:
        self.api._gate(actor, "clientapp.write")
        parsed = parse_profile(raw, self.api.clock())                       # raises ProfileRejected with every issue
        drop = None
        with self.api.sessions() as db:
            cfg = db.get(ClientSettings, "default")
            current = self._latest(db)
            live = bool(current.enabled) if enabled is None and current else (True if enabled is None else bool(enabled))
            if current and current.sha256 == parsed.sha256 and bool(current.enabled) == live:
                return {**self._status(db), "unchanged": True}              # the same file again: no new revision, no refresh for anyone
            refs = json.loads(cfg.secret_refs_json or "{}")
            drop = refs.get("openvpn_template")
            refs["openvpn_template"] = self.api.secrets.put(json.dumps(parsed.template()).encode())
            revision = (current.revision + 1) if current else 1
            row = OpenVpnProfile(id=str(uuid.uuid4()), revision=revision, filename=_name(filename), sha256=parsed.sha256,
                                 size_bytes=parsed.size_bytes, remotes_json=json.dumps(parsed.remotes),
                                 summary_json=json.dumps({"facts": parsed.facts, "warnings": [w.as_dict() for w in parsed.warnings]}),
                                 enabled=1 if live else 0, uploaded_by=actor.id, uploaded_at=self.api.clock())
            db.add(row)
            cfg.secret_refs_json = json.dumps(refs)
            cfg.services_json = json.dumps(apply_to_services(json.loads(cfg.services_json), parsed.remotes, live))
            self._bump(cfg)
            self.api.directory._audit(db, actor.id, "clientapp.openvpn_profile", "client_app", "default", {
                "revision": revision, "sha256": parsed.sha256[:16], "remotes": len(parsed.remotes), "enabled": live,
                "replaced": bool(current), "warnings": [w.code for w in parsed.warnings]})
            db.commit()
            result = {**self._status(db), "unchanged": False}
        if drop:
            self.api.secrets.delete(drop)                                   # the previous profile's key material is gone, not kept as a copy
        return result

    def set_enabled(self, actor, enabled: bool) -> dict:
        self.api._gate(actor, "clientapp.write")
        with self.api.sessions() as db:
            cfg = db.get(ClientSettings, "default")
            current = self._latest(db)
            if current is None:
                raise ValueError("openvpn_profile_missing")
            if bool(current.enabled) != bool(enabled):
                current.enabled = 1 if enabled else 0
                cfg.services_json = json.dumps(apply_to_services(json.loads(cfg.services_json), json.loads(current.remotes_json), bool(enabled)))
                self._bump(cfg)
                self.api.directory._audit(db, actor.id, "clientapp.openvpn_profile_enabled", "client_app", "default",
                                          {"revision": current.revision, "enabled": bool(enabled)})
                db.commit()
            return self._status(db)

    # -- used by the generic configuration save, so the two ways of editing the service list can never disagree

    def enforce(self, db, services: list[dict]) -> list[dict]:
        current = self._latest(db)
        if current is None:
            return services
        return apply_to_services(services, json.loads(current.remotes_json), bool(current.enabled))

    def managed(self, db) -> bool:
        return self._latest(db) is not None

    # -- internals

    def _latest(self, db):
        return db.scalars(select(OpenVpnProfile).order_by(OpenVpnProfile.revision.desc()).limit(1)).first()

    def _bump(self, cfg) -> None:
        cfg.config_revision += 1
        cfg.updated_at = self.api.clock()

    def _status(self, db) -> dict:
        cfg = db.get(ClientSettings, "default")
        services = json.loads(cfg.services_json or "[]")
        service = next((item for item in services if item.get("protocol") == "openvpn"), None)
        rows = db.scalars(select(OpenVpnProfile).order_by(OpenVpnProfile.revision.desc()).limit(HISTORY)).all()
        names = {a.id: a.username for a in db.scalars(select(Admin).where(Admin.id.in_([r.uploaded_by for r in rows if r.uploaded_by]))).all()} if rows else {}
        live = {"service_id": service["id"], "enabled": bool(service.get("enabled", True)), "endpoints": service.get("endpoints", [])} if service else None
        out = {"managed": bool(rows), "service": live, "config_revision": cfg.config_revision}
        if rows:
            head = rows[0]
            summary = json.loads(head.summary_json or "{}")
            out.update({"revision": head.revision, "enabled": bool(head.enabled), "filename": head.filename, "sha256": head.sha256,
                        "size_bytes": head.size_bytes, "remotes": json.loads(head.remotes_json),
                        "facts": summary.get("facts", {}), "warnings": summary.get("warnings", []),
                        "uploaded_at": aware(head.uploaded_at).isoformat(), "uploaded_by": names.get(head.uploaded_by),
                        "history": [{"revision": r.revision, "filename": r.filename, "sha256": r.sha256[:16], "enabled": bool(r.enabled),
                                     "remotes": len(json.loads(r.remotes_json)), "uploaded_at": aware(r.uploaded_at).isoformat(),
                                     "uploaded_by": names.get(r.uploaded_by)} for r in rows]})
        return out


def apply_to_services(services: list[dict], remotes: list[dict], enabled: bool) -> list[dict]:
    """The `openvpn` service takes its endpoints and its on/off state from the uploaded profile; every other service is left exactly as it is."""
    endpoints = endpoints_of(remotes)
    out, done = [], False
    for item in services:
        if item.get("protocol") == "openvpn" and not done:
            item = {**item, "endpoints": endpoints, "enabled": bool(enabled)}
            done = True
        out.append(item)
    if not done:
        out.append({"id": SERVICE_ID, "protocol": "openvpn", "label": "OpenVPN", "enabled": bool(enabled), "endpoints": endpoints})
    return out


def _name(value: str | None) -> str:
    """The uploaded file's name for the Owner's reference only: a base name, printable, clipped."""
    base = re.split(r"[\\/]", value or "")[-1]
    return re.sub(r"[^\w .()\[\]+-]", "_", base)[:255] or "profile.ovpn"
