"""Additional WireGuard management routes, kept separate from other backend managers."""
from fastapi import Depends, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, ConfigDict


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class GroupUpdate(Strict):
    name: str | None = Field(default=None, min_length=1, max_length=64)
    endpoint_domain: str | None = None
    dns: list[str] | None = None
    allowed_ips: list[str] | None = None
    enabled: bool | None = None
    listen_port: int | None = None


class GroupDelete(Strict):
    confirm: bool


class Member(Strict):
    server_id: str


class Connection(Strict):
    host: str
    port: int = 22
    user: str = "admin"
    auth_kind: str = "password"
    secret: str = Field(default="", max_length=16384)
    host_fp: str = ""


class ApiConnection(Strict):
    """A MikroTik managed through the RouterOS API over TLS. The password is write-only: it is never returned or logged."""
    host: str
    port: int = 8729
    user: str
    password: str = Field(max_length=256, repr=False)
    tls_mode: str = "pin"
    cert_fp: str = ""
    timeout: float = 10
    save: bool = False
    name: str | None = Field(default=None, min_length=1, max_length=64)
    endpoint: str | None = None
    interface_name: str = "acctplus-wg"
    listen_port: int = 51820


class MikroTik(Strict):
    """The four values the Owner types (plus an optional display name). Everything else is detected, generated or reused."""
    host: str
    port: int
    user: str
    password: str = Field(default="", max_length=256, repr=False)
    name: str | None = Field(default=None, max_length=64)
    group_id: str | None = None
    trust: str = ""
    method: str = "api"                       # "api" (the RouterOS API over TLS). "winbox" is answered with winbox_not_supported; there is no other method, no SSH.


class GroupChoice(Strict):
    group_id: str


class Bootstrap(Strict):
    acknowledge: bool = False                 # the Owner's explicit acceptance that the router's identity is not verified during the one-time bootstrap


class Choice(Strict):
    kind: str
    table: str | None = None


class PlanRequest(Strict):
    choice: Choice | None = None


class PrepareApply(Strict):
    plan_hash: str
    confirm: bool = False
    choice: Choice | None = None


class Confirm(Strict):
    confirm: bool = False


class RoutingApproval(Strict):
    approve_owned_host_routes: bool = False


def register(app, actor, guard):
    service = app.state.wireguard

    # ---- the simple workflow: Add & Configure (method, address, port, user, password) -> Review -> Confirm -> Ready
    @app.get("/api/wireguard/mikrotiks")
    def mikrotiks(current=Depends(actor)):
        return guard(lambda: {"items": service.list_mikrotiks(current)})

    @app.post("/api/wireguard/mikrotiks")
    def mikrotik_add(body: MikroTik, current=Depends(actor)):
        return guard(lambda: service.mikrotik_connect(current, **body.model_dump()))

    @app.post("/api/wireguard/mikrotiks/{sid}")
    def mikrotik_edit(sid: str, body: MikroTik, current=Depends(actor)):
        return guard(lambda: service.mikrotik_connect(current, server_id=sid, **body.model_dump()))

    @app.post("/api/wireguard/mikrotiks/{sid}/test")
    def mikrotik_test(sid: str, current=Depends(actor)):
        return guard(lambda: service.test_server(current, sid))

    @app.post("/api/wireguard/mikrotiks/{sid}/group")
    def mikrotik_group(sid: str, body: GroupChoice, current=Depends(actor)):
        return guard(lambda: service.assign_group(current, sid, body.group_id))

    @app.post("/api/wireguard/mikrotiks/{sid}/bootstrap")
    def mikrotik_bootstrap(sid: str, body: Bootstrap, current=Depends(actor)):
        return guard(lambda: service.bootstrap(current, sid, body.model_dump()))

    @app.post("/api/wireguard/mikrotiks/{sid}/prepare/plan")
    def prepare_plan(sid: str, body: PlanRequest, current=Depends(actor)):
        return guard(lambda: service.prepare_plan(current, sid, body.choice.model_dump(exclude_none=True) if body.choice else None))

    @app.post("/api/wireguard/mikrotiks/{sid}/prepare/apply")
    def prepare_apply(sid: str, body: PrepareApply, current=Depends(actor)):
        return guard(lambda: service.prepare_apply(current, sid, plan_hash=body.plan_hash, confirm=body.confirm,
                                                   choice=body.choice.model_dump(exclude_none=True) if body.choice else None))

    @app.post("/api/wireguard/mikrotiks/{sid}/prepare/undo")
    def prepare_undo(sid: str, body: Confirm, current=Depends(actor)):
        return guard(lambda: service.prepare_undo(current, sid, confirm=body.confirm))

    @app.post("/api/wireguard/mikrotiks/{sid}/delete")
    def mikrotik_delete(sid: str, body: Confirm, current=Depends(actor)):
        return guard(lambda: service.delete_mikrotik(current, sid, confirm=body.confirm))

    @app.post("/api/wireguard/mikrotiks/{sid}/egress")
    def egress_choice(sid: str, body: Choice, current=Depends(actor)):
        return guard(lambda: service.set_egress_choice(current, sid, body.model_dump(exclude_none=True)))

    @app.post("/api/wireguard/connection/probe")
    def probe(body: Connection, current=Depends(actor)):
        return guard(lambda: service.connection(current, **body.model_dump()))

    @app.post("/api/wireguard/servers/{sid}/connection")
    def connection(sid: str, body: Connection, current=Depends(actor)):
        return guard(lambda: service.connection(current, server_id=sid, **body.model_dump()))

    @app.post("/api/wireguard/api-connection")
    def api_connection(body: ApiConnection, current=Depends(actor)):
        return guard(lambda: service.api_connection(current, **body.model_dump()))

    @app.post("/api/wireguard/servers/{sid}/api-connection")
    def api_connection_for(sid: str, body: ApiConnection, current=Depends(actor)):
        data = body.model_dump()
        for key in ("name", "endpoint", "interface_name", "listen_port"):
            data.pop(key)
        return guard(lambda: service.api_connection(current, server_id=sid, **data))

    @app.get("/api/wireguard/api-prerequisites")
    def api_prerequisites(source: str = "", current=Depends(actor)):
        return guard(lambda: service.api_prerequisites(current, source))

    @app.post("/api/wireguard/servers/{sid}/test")
    def test(sid: str, current=Depends(actor)):
        return guard(lambda: service.check(current, sid))

    @app.post("/api/wireguard/groups/{gid}")
    def update(gid: str, body: GroupUpdate, current=Depends(actor)):
        return guard(lambda: service.update_group(current, gid, **body.model_dump(exclude_none=True)))

    @app.get("/api/wireguard/groups/{gid}/delete-plan")
    def group_delete_plan(gid: str, current=Depends(actor)):
        return guard(lambda: service.group_delete_plan(current, gid))

    @app.post("/api/wireguard/groups/{gid}/delete")
    def delete_group(gid: str, body: GroupDelete, current=Depends(actor)):
        return guard(lambda: service.delete_group(current, gid, confirm=body.confirm))

    @app.post("/api/wireguard/groups/{gid}/members")
    def attach(gid: str, body: Member, current=Depends(actor)):
        return guard(lambda: service.attach_server(current, gid, body.server_id))

    @app.post("/api/wireguard/groups/{gid}/members/{sid}/detach")
    def detach(gid: str, sid: str, current=Depends(actor)):
        return guard(lambda: service.detach_server(current, gid, sid))

    @app.post("/api/wireguard/groups/{gid}/members/{sid}/approve-routing")
    def routing(gid: str, sid: str, body: RoutingApproval, current=Depends(actor)):
        if not body.approve_owned_host_routes:
            raise HTTPException(400, "explicit_routing_scope_required")
        return guard(lambda: service.approve_routes(current, gid, sid))

    @app.post("/api/wireguard/groups/{gid}/members/{sid}/configure")
    def configure(gid: str, sid: str, current=Depends(actor)):
        return guard(lambda: service.configure_node(current, gid, sid))

    @app.post("/api/wireguard/groups/{gid}/members/{sid}/cutover")
    def cutover(gid: str, sid: str, current=Depends(actor)):
        return guard(lambda: service.cutover(current, gid, sid))

    @app.post("/api/wireguard/groups/{gid}/dns-check")
    def dns_check(gid: str, current=Depends(actor)):
        return guard(lambda: service.check_dns(current, gid))

    @app.get("/api/sub/{token}/wireguard/{peer_id}.conf")
    def subscription(token: str, peer_id: str):
        # The existing subscription service handles token revocation, lifecycle and permissions.
        try:
            manifest = app.state.subscriptions.manifest(token)
        except ValueError:
            raise HTTPException(404, "not_found") from None
        profiles = [p for p in manifest["wireguard"] if p.get("service_id") == "wg-" + peer_id]
        if len(profiles) != 1:
            raise HTTPException(404, "not_found")
        return PlainTextResponse(profiles[0]["config"], headers={"Cache-Control": "no-store", "Pragma": "no-cache"})
