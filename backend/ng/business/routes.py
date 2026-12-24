"""Additive backend contracts for the management UI; no infrastructure operations."""
import json

from fastapi import Depends, Response
from pydantic import BaseModel

from ng.business.services import FAMILIES, capability_catalog, describe, effective_protocols, overrides_of
from ng.domain.rbac import Denied, owner_like
from ng.models import Customer, Group


class EntitlementBody(BaseModel):
    changes: dict[str, str] = {}
    wireguard_group_id: str | None = None
    exceptions: list[str] = []            # families whose ISP restriction the Owner / a GOD lifts for THIS customer only (same save as the Enabled)
    revoke_exceptions: list[str] = []
    note: str = ""


class IspGrantBody(BaseModel):
    family: str
    confirm: bool = False


class GroupServicesPreviewBody(BaseModel):
    services: list[str] = []


class EntitlementRetryBody(BaseModel):
    family: str | None = None
    wireguard_group_id: str | None = None


class RepairBody(BaseModel):
    group_id: str | None = None
    reseller_id: str | None = None
    batch_id: str | None = None
    customer_ids: list[str] | None = None
    families: list[str] | None = None
    states: list[str] | None = None
    limit: int | None = None                        # optional: a deliberate smaller run; never required, never a manual batch size
    confirm: bool = False
    confirm_count: int | None = None                # the number the person saw in the preview; the job is refused if it changed


class IspGrant(BaseModel):
    name: str
    value: str = ""


class IspLogin(BaseModel):
    username: str
    password: str
    status: str = "active"
    grants: list[IspGrant] | None = None


class IspBody(BaseModel):
    name: str
    parent_id: str | None = None
    max_session_cap: int = 1
    max_customers: int | None = None
    services: list[str] | None = None
    login: IspLogin | None = None


class IspDeleteBody(BaseModel):
    cascade: bool = False          # also remove the sub-ISPs, customers, groups and logins below it
    confirm: bool = False


class IspLoginBody(BaseModel):
    username: str | None = None
    password: str | None = None
    status: str | None = None
    grants: list[IspGrant] | None = None


def _logins_of(isp: dict, admins: list[dict]) -> list[dict]:
    """The logins that belong to one ISP, the one it signs in with first. An ISP has ONE login; extra rows only exist from older imports."""
    mine = [a for a in admins if not a.get("owner") and isp["id"] in (a.get("home_reseller_id"), a.get("reseller_id"))]
    mine.sort(key=lambda a: (a.get("home_reseller_id") != isp["id"], a.get("role") != "reseller_admin", a["username"].lower()))
    return mine


def _login_view(row: dict) -> dict:
    return {"id": row["id"], "username": row["username"], "status": row["status"], "role": row["role"],
            "permissions_mode": row.get("permissions_mode") or "legacy", "parent_username": row.get("parent_username") or "",
            "operations": row.get("operations") or [], "restricted_users": bool(row.get("restricted_users"))}


def register(app, actor, guard, write_access):
    def isp_rows(current, only: str | None = None):
        d = app.state.directory
        rows = d.list_resellers(current)
        try:
            admins, seen = d.list_admins(current), True
        except Denied:
            admins, seen = [], False
        out = []
        for row in rows:
            if only and row["id"] != only:
                continue
            logins = _logins_of(row, admins)
            out.append({**row, "login": _login_view(logins[0]) if logins else None,
                        "extra_logins": [a["username"] for a in logins[1:]], "logins_visible": seen})
        return out

    @app.get("/api/isps")
    def isps(current=Depends(actor)):
        return guard(lambda: {"items": isp_rows(current)})

    @app.post("/api/isps")
    @write_access("resellers.create")
    def create_isp(body: IspBody, current=Depends(actor)):
        """One call makes the ISP and its single login. If the login cannot be made the new, empty ISP is taken back."""
        def run():
            d = app.state.directory
            login = body.login
            if login is not None:
                if not login.username.strip() or not login.password:
                    raise ValueError("login_required")
                if d.admin_username_taken(current, login.username.strip()):
                    raise ValueError("admin_exists")
            made = d.create_reseller(current, body.name.strip(), body.parent_id, body.max_session_cap, None, body.max_customers, body.services)
            if login is not None:
                parent_login = None
                if body.parent_id:
                    parents = _logins_of({"id": body.parent_id}, d.list_admins(current)) if owner_like(current) else []
                    parent_login = parents[0]["id"] if parents else None
                try:
                    d.save_admin(current, login.username.strip(), login.password, "reseller_admin", made.id, login.status,
                                 [(g.name, g.value) for g in login.grants] if login.grants is not None else None, parent_admin_id=parent_login)
                except Exception:
                    d.discard_new_reseller(current, made.id)
                    raise
            return isp_rows(current, made.id)[0]
        return guard(run)

    @app.post("/api/isps/{reseller_id}/delete-preview")
    def delete_isp_preview(reseller_id: str, current=Depends(actor)):
        """Owner only: what removing this ISP and everything below it would take, and what stops it."""
        return guard(lambda: app.state.directory.isp_delete_plan(current, reseller_id))

    @app.post("/api/isps/{reseller_id}/delete")
    @write_access(owner=owner_like)
    def delete_isp(reseller_id: str, body: IspDeleteBody | None = None, current=Depends(actor)):
        """Owner only. Without `cascade`: only an ISP with nothing in it (as before). With `cascade` and `confirm`: the ISP, its whole branch,
        their customers, groups and logins; refused, with the reasons, when something has a live service, financial history or a Telegram bot."""
        if body is not None and body.cascade:
            return guard(lambda: app.state.directory.delete_isp_branch(current, reseller_id, body.confirm))
        return guard(lambda: app.state.directory.delete_isp(current, reseller_id))

    @app.post("/api/isps/{reseller_id}/login")
    @write_access("admins.create", "admins.edit", "admins.password.change", "admins.permissions")
    def isp_login(reseller_id: str, body: IspLoginBody, current=Depends(actor)):
        """Create the ISP's login, set or reset its password, enable or disable it, and (Owner) replace its permissions."""
        def run():
            d = app.state.directory
            row = (isp_rows(current, reseller_id) or [None])[0]
            if row is None:
                raise Denied("out_of_scope")
            login = row["login"]
            if login is None:
                if not body.username or not body.password:
                    raise ValueError("login_required")
                if d.admin_username_taken(current, body.username.strip()):
                    raise ValueError("admin_exists")
                parent = (isp_rows(current, row["parent_id"]) or [None])[0] if row.get("parent_id") else None
                d.save_admin(current, body.username.strip(), body.password, "reseller_admin", reseller_id, body.status or "active",
                             [(g.name, g.value) for g in body.grants] if body.grants is not None else None,
                             parent_admin_id=(parent["login"]["id"] if parent and parent["login"] else None))
            else:
                if body.password is not None or body.status is not None:
                    d.update_admin(current, login["id"], status=body.status, password=body.password)
                if body.grants is not None:
                    d.replace_grants(current, login["id"], [(g.name, g.value) for g in body.grants])
            return isp_rows(current, reseller_id)[0]
        return guard(run)

    @app.get("/api/business/services")
    def service_catalog(current=Depends(actor)):
        def load():
            app.state.directory._require(current, "groups.read")
            return capability_catalog()                      # implemented families only (id, engines, label, backend) and the planned ones by name: the editors render from this
        return guard(load)

    @app.get("/api/business/tree")
    def tree(q: str = "", current=Depends(actor)):
        """The ISP tree this administrator may see, with direct and branch customer counts. The Owner (and any global administrator) also gets the
        root: "Administrator", whose children are the top-level ISPs and whose own customers sit in the one `owner_root` row. An ISP administrator
        gets no root: the top of the tree is their own ISP, and nothing above or beside it is returned. `q` also looks up customers by username
        (only inside what the caller may see) so the page can open the ISP that holds a match."""
        def load():
            d = app.state.directory
            nodes = d.list_resellers(current)
            visible = {n["id"] for n in nodes}
            holder = next((n for n in nodes if n.get("owner_root")), None)
            nodes = [n for n in nodes if not n.get("owner_root")]
            children = {}
            for n in nodes:
                parent = n["parent_id"] if n["parent_id"] in visible and not (holder and n["parent_id"] == holder["id"]) else None
                children.setdefault(parent, []).append(n["id"])
            direct = {n["id"]: n["customers"] for n in nodes}
            totals = {}

            def count(ident, trail=()):
                if ident in totals:
                    return totals[ident]
                if ident in trail:
                    return 0
                totals[ident] = direct.get(ident, 0) + sum(count(c, trail + (ident,)) for c in children.get(ident, []))
                return totals[ident]

            for n in nodes:
                count(n["id"])
            tops = children.get(None, [])
            with app.state.sessions() as db:
                access = d._access(db, current)
                global_view = access.reseller_ids is None
            items = []
            for n in nodes:
                parent = n["parent_id"] if n["parent_id"] in visible and not (holder and n["parent_id"] == holder["id"]) else None
                items.append({**n, "subtree_customers": totals.get(n["id"], 0), "parent_id": parent,
                              "child_ids": children.get(n["id"], [])})
            body = {"items": items, "root": None, "matches": {"customers": [], "truncated": False}}
            if global_view:
                own = holder["customers"] if holder else 0
                body["root"] = {"name": "Administrator", "holder_id": holder["id"] if holder else None, "customers": own,
                                "subtree_customers": own + sum(totals.get(t, 0) for t in tops), "child_ids": tops}
            needle = (q or "").strip()
            if needle:
                try:
                    found = d.search_customers(current, username=needle, match="partial", page=1, page_size=25)
                except Denied:
                    found = {"items": [], "total": 0}              # no right to list customers: the ISP tree still loads, without customer matches
                body["matches"] = {"customers": [{"id": c["id"], "username": c["username"], "reseller_id": c["reseller_id"],
                                                  "reseller_name": c["reseller_name"], "status": c["status"]} for c in found["items"]],
                                   "total": found["total"], "truncated": found["total"] > len(found["items"])}
            return body
        return guard(load)

    @app.get("/api/business/nodes/{reseller_id}")
    def node(reseller_id: str, current=Depends(actor)):
        def load():
            from ng.domain.rbac import Denied
            nodes = app.state.directory.list_resellers(current)
            found = next((n for n in nodes if n["id"] == reseller_id), None)
            if found is None:
                raise Denied("out_of_scope")
            return found
        return guard(load)

    @app.get("/api/business/entitlements/preview")
    def entitlement_preview(reseller_id: str, group_id: str, current=Depends(actor)):
        """What a new customer of this ISP in this group would get: the one answer the create form, RADIUS and the engines share."""
        return guard(lambda: app.state.customer_services.preview(current, reseller_id, group_id))

    @app.get("/api/business/customers/{customer_id}/entitlements")
    def customer_entitlements(customer_id: str, current=Depends(actor)):
        return guard(lambda: app.state.customer_services.view(current, customer_id))

    @app.post("/api/business/customers/{customer_id}/entitlements")
    def set_customer_entitlements(customer_id: str, body: EntitlementBody, current=Depends(actor)):
        """Inherit / Enabled / Disabled per family, then each backend is brought in line (one result per service)."""
        return guard(lambda: app.state.customer_services.apply(current, customer_id, body.changes, body.wireguard_group_id, body.exceptions, body.revoke_exceptions, body.note))

    @app.get("/api/business/isps/{reseller_id}/services/preview")
    def isp_service_preview(reseller_id: str, family: str, current=Depends(actor)):
        """Owner/GOD, read-only: who would become entitled if this ISP (and the ISPs below it) were allowed the family. Nothing is provisioned."""
        return guard(lambda: app.state.customer_services.isp_grant_preview(current, reseller_id, family))

    @app.post("/api/business/isps/{reseller_id}/services/grant")
    def isp_service_grant(reseller_id: str, body: IspGrantBody, current=Depends(actor)):
        """Owner/GOD, after the preview and a separate confirmation: allow the family for the whole ISP. Entitlement only; provisioning is a separate, previewed step."""
        return guard(lambda: app.state.customer_services.isp_grant(current, reseller_id, body.family, body.confirm))

    @app.post("/api/business/groups/{group_id}/services/preview")
    def group_services_preview(group_id: str, body: GroupServicesPreviewBody, current=Depends(actor)):
        """What a change of a group's default services would do to its members (gain, lose, kept by their own state, blocked by the ISP, needing provisioning). Reads only."""
        return guard(lambda: app.state.customer_services.group_services_preview(current, group_id, body.services))

    @app.post("/api/business/customers/{customer_id}/entitlements/retry")
    def retry_customer_entitlements(customer_id: str, body: EntitlementRetryBody, current=Depends(actor)):
        """Finish what is missing for the entitlement the customer already has; nothing is created twice and nothing is charged."""
        return guard(lambda: app.state.customer_services.retry(current, customer_id, body.family, body.wireguard_group_id))

    @app.get("/api/business/provisioning/report")
    def provisioning_report(response: Response, current=Depends(actor)):
        """Owner/GOD, read-only: which active customers are entitled to WireGuard / Proxy without a verified backend object, grouped by cause. Queues nothing."""
        response.headers["Cache-Control"] = "no-store"
        return guard(lambda: app.state.provisioning.report(current))

    @app.post("/api/business/provisioning/repair")
    def provisioning_repair(body: RepairBody, response: Response, current=Depends(actor)):
        """Owner/GOD. A scope is required; without `confirm` it only lists what would be queued. With `confirm` and the previewed `confirm_count`, EVERY matching customer is queued at
        once (no per-call cap): the durable worker processes them in small internal chunks. Queues the same follow-up a person's Retry does."""
        response.headers["Cache-Control"] = "no-store"
        return guard(lambda: app.state.provisioning.repair(
            current, group_id=body.group_id, reseller_id=body.reseller_id, batch_id=body.batch_id, customer_ids=body.customer_ids, families=body.families,
            states=body.states, limit=body.limit, confirm=body.confirm, confirm_count=body.confirm_count))

    @app.get("/api/business/provisioning/progress")
    def provisioning_progress(response: Response, group_id: str | None = None, reseller_id: str | None = None, batch_id: str | None = None, current=Depends(actor)):
        """Measured progress of ONE scope (a creation batch, a group or an ISP): per backend family and per Proxy engine how many customers are verified, waiting, provisioning,
        partly provisioned, failed or waiting for an unavailable backend. A batch: whoever can see it; a group or an ISP: Owner/GOD. Reads only."""
        response.headers["Cache-Control"] = "no-store"
        return guard(lambda: app.state.provisioning.progress(current, group_id=group_id, reseller_id=reseller_id, batch_id=batch_id))

    @app.get("/api/business/provisioning/progress/customers")
    def provisioning_progress_customers(response: Response, group_id: str | None = None, reseller_id: str | None = None, batch_id: str | None = None, family: str | None = None,
                                        state: str | None = None, page: int = 1, page_size: int = 50, current=Depends(actor)):
        """The customers behind the progress numbers, with each service's and each Proxy engine's own state and reason. No secret is returned."""
        response.headers["Cache-Control"] = "no-store"
        return guard(lambda: app.state.provisioning.progress_customers(current, group_id=group_id, reseller_id=reseller_id, batch_id=batch_id, family=family, state=state, page=page, page_size=page_size))

    @app.get("/api/business/provisioning/progress/export")
    def provisioning_progress_export(group_id: str | None = None, reseller_id: str | None = None, batch_id: str | None = None, family: str | None = None, state: str | None = None,
                                     current=Depends(actor)):
        """A CSV summary of the same rows (username, service, state, reason, engines), authorized like the listing and free of any password, key or link."""
        text = guard(lambda: app.state.provisioning.progress_export(current, group_id=group_id, reseller_id=reseller_id, batch_id=batch_id, family=family, state=state))
        return Response(content="\ufeff" + text, media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="provisioning-summary.csv"', "Cache-Control": "no-store"})

    @app.post("/api/customers/batches/{batch_id}/retry-provisioning")
    def batch_retry_provisioning(batch_id: str, response: Response, current=Depends(actor)):
        """Retry Failed Provisioning for one creation batch: only customers inside the caller's own scope, only the families that are missing or failed, never a charge,
        never a new password or key (a verified service is left alone)."""
        response.headers["Cache-Control"] = "no-store"
        return guard(lambda: app.state.customer_services.retry_batch(current, batch_id))

    @app.get("/api/business/customers/{customer_id}/policy")
    def customer_policy(customer_id: str, current=Depends(actor)):
        def load():
            app.state.directory.visible_customer(current, customer_id)
            with app.state.sessions() as db:
                customer = db.get(Customer, customer_id)
                group = db.get(Group, customer.group_id)
                return {"customer_id": customer.id, "group_id": customer.group_id,
                        **describe(effective_protocols(db, customer, group)),
                        "service_override": json.loads(customer.services) if customer.services is not None else None,
                        "service_overrides": overrides_of(customer),
                        "legacy_service_exception": customer.legacy_protocol_ceiling is not None}
        return guard(load)
