"""Backend contract for Telegram Bots / ربات‌های تلگرام; frontend owned separately."""
import json

from fastapi import Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from starlette.concurrency import run_in_threadpool

from ng.telegram import connectivity, panel, remote_commands, webhook
from ng.telegram.service import PREF_UNSET
from ng.telegram.menu_registry import catalog
from ng.telegram.vpn_profiles import import_wireguard
from ng.telegram.scope import BotDirectory, FEATURES
from ng.domain.rbac import Denied
from ng.models import Admin


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Registration(Strict):
    owner_admin_id: str
    name: str = ""
    features: list[str] | None = None


class Settings(Strict):
    name: str | None = None
    features: list[str] | None = None
    enabled: bool | None = None
    public_origin: str | None = None


class ShopProduct(Strict):
    id: str = ""
    title: str
    group_id: str
    days: int
    price: int
    kind: str = "service"          # service | traffic | time | trial
    traffic_gb: int = 0


class Shop(Strict):
    welcome: str = ""
    card_number: str = ""
    card_holder: str = ""
    products: list[ShopProduct] = []


class Token(Strict):
    token: SecretStr


class Verification(Strict):
    expected_username: str | None = None


class Preference(Strict):
    admin_id: str | None = None
    kind: str
    enabled: bool
    threshold: int | None = Field(default=None, strict=True)


class BotConnectivity(Strict):
    mode: str
    profile_id: str | None = None
    fail_closed: bool = False


class MenuButton(Strict):
    action_id: str
    label: str
    emoji: str = Field(default="", max_length=16)
    visible: bool = True
    submenu_id: str | None = Field(default=None, max_length=24)


class MenuPage(Strict):
    title: str = Field(min_length=1, max_length=64)
    rows: list[list[MenuButton]]


class MenuLayout(Strict):
    rows: list[list[MenuButton]]
    submenus: dict[str, MenuPage] | None = None
    expected_revision: int | None = Field(default=None, ge=0)


class MessageTemplate(Strict):
    body: str = Field(max_length=panel.TEMPLATE_LIMIT)


class TemplatePreview(MessageTemplate):
    values: dict[str, str | int]


class WebhookSettings(Strict):
    base_url: str = Field(max_length=255)
    confirmed: bool = False


class PolicyItem(Strict):
    id: str
    enabled: bool


class PolicyBody(Strict):
    items: list[PolicyItem]


class WireGuardBody(Strict):
    endpoint_host: str
    endpoint_port: int
    private_key: str | None = None                  # blank on an update keeps the stored key
    server_public_key: str
    preshared_key: str | None = None
    clear_preshared_key: bool = False
    tunnel_address: str
    allowed_ips: str
    dns: str | None = None
    mtu: int | None = None
    persistent_keepalive: int | None = None


class EgressTest(Strict):
    method: str | None = None


class NamedWireGuard(WireGuardBody):
    name: str
    id: str | None = None


class WireGuardImport(Strict):
    name: str
    id: str | None = None
    configuration: SecretStr = Field(max_length=8192)


class WireGuardManaged(Strict):
    name: str
    id: str | None = None
    peer_id: str
    target_id: str | None = None


class EgressRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def handle(request: Request):
            try:
                return await handler(request)
            except RequestValidationError as exc:
                return JSONResponse(
                    status_code=422, content={"detail": [
                        {"loc": error["loc"], "type": error["type"], "msg": "Invalid request field"}
                        for error in exc.errors()
                    ]})

        return handle


class SelectProfile(Strict):
    enabled: bool = False


class ConnectionMode(Strict):
    automatic: bool
    preferred: str | None = None


class Enrollment(Strict):
    admin_id: str | None = None


def register(app, actor, guard):
    def egress_route(method: str, path: str):
        def register_route(handler):
            app.router.add_api_route(path, handler, methods=[method], route_class_override=EgressRoute)
            return handler
        return register_route
    def owner(current):
        if current is None or current.role != "owner":
            raise Denied("owner_only")

    @app.get("/api/status/modules")
    def module_status(current=Depends(actor)):
        return guard(lambda: panel.module_evidence(current))

    @app.get("/api/telegram/service")
    def service_health(current=Depends(actor)):
        return guard(lambda: panel.heartbeat(app.state.telegram, current))

    def presentation(current, bot_id):
        owner(current)
        if bot_id is not None and app.state.telegram.for_bot(bot_id).bot() is None:
            raise ValueError("telegram_bot_missing")

    def present(role, bot_id, current):
        presentation(current, bot_id)
        if role not in panel.ROLES:
            raise ValueError("telegram_menu_role")

    @app.get("/api/telegram/menus/{role}")
    def menu(role: str, bot_id: str | None = None, current=Depends(actor)):
        def load():
            present(role, bot_id, current)
            return {**panel.menu(app.state.telegram, role, bot_id=bot_id), "catalog": catalog(role)}
        return guard(load)

    @app.put("/api/telegram/menus/{role}")
    def set_menu(role: str, body: MenuLayout, bot_id: str | None = None, current=Depends(actor)):
        def save():
            present(role, bot_id, current)
            layout = body.model_dump(exclude_none=True)
            return panel.save_menu(app.state.telegram, current, role, layout["rows"], bot_id=bot_id,
                                   submenus=layout.get("submenus"), expected_revision=body.expected_revision)
        return guard(save)

    @app.delete("/api/telegram/menus/{role}")
    @app.post("/api/telegram/menus/{role}/restore-default")
    def reset_menu(role: str, bot_id: str | None = None, expected_revision: int | None = None, current=Depends(actor)):
        def reset():
            present(role, bot_id, current)
            return panel.save_menu(app.state.telegram, current, role, [], bot_id=bot_id,
                                   restore="default", expected_revision=expected_revision)
        return guard(reset)

    @app.post("/api/telegram/menus/{role}/restore-previous")
    def previous_menu(role: str, bot_id: str | None = None, expected_revision: int | None = None, current=Depends(actor)):
        def restore():
            present(role, bot_id, current)
            return panel.save_menu(app.state.telegram, current, role, [], bot_id=bot_id,
                                   restore="previous", expected_revision=expected_revision)
        return guard(restore)

    @app.get("/api/telegram/templates")
    def templates(bot_id: str | None = None, current=Depends(actor)):
        def load():
            presentation(current, bot_id)
            return panel.templates(app.state.telegram, current, bot_id)
        return guard(load)

    @app.put("/api/telegram/templates/{key}")
    def set_template(key: str, body: MessageTemplate, bot_id: str | None = None, current=Depends(actor)):
        def save():
            presentation(current, bot_id)
            return panel.save_template(app.state.telegram, current, key, body.body, bot_id)
        return guard(save)

    @app.post("/api/telegram/templates/{key}/preview")
    def preview_template(key: str, body: TemplatePreview, bot_id: str | None = None, current=Depends(actor)):
        def preview():
            presentation(current, bot_id)
            panel.validate_template(key, body.body)
            if set(body.values) != panel.placeholders(body.body):
                raise ValueError("telegram_template_preview_values")
            rendered = body.body.format_map(body.values)
            if len(rendered) > 4096:
                raise ValueError("telegram_template_preview_length")
            return {"key": key, "text": rendered}
        return guard(preview)

    @app.delete("/api/telegram/templates/{key}")
    def reset_template(key: str, bot_id: str | None = None, current=Depends(actor)):
        def reset():
            presentation(current, bot_id)
            return panel.save_template(app.state.telegram, current, key, panel.TEMPLATES.get(key, ""), bot_id)
        return guard(reset)

    @app.get("/api/telegram/bots/{bot_id}/connectivity")
    def bot_connectivity(bot_id: str, current=Depends(actor)):
        return guard(lambda: connectivity.manage(app.state.telegram.for_bot(bot_id), current))

    @app.post("/api/telegram/bots/{bot_id}/connectivity")
    def set_bot_connectivity(bot_id: str, body: BotConnectivity, current=Depends(actor)):
        return guard(lambda: connectivity.manage(app.state.telegram.for_bot(bot_id), current, body.model_dump()))

    @app.post("/api/telegram/bots/{bot_id}/connectivity/test")
    def test_bot_connectivity(bot_id: str, current=Depends(actor)):
        return guard(lambda: remote_commands.call(app.state.telegram.for_bot(bot_id), current, "connectivity_test"))

    @egress_route("POST", "/api/telegram/bots/{bot_id}/webhook")
    def configure_webhook(bot_id: str, body: WebhookSettings, current=Depends(actor)):
        return guard(lambda: remote_commands.call(app.state.telegram.for_bot(bot_id), current, "webhook_set",
                                                  base_url=body.base_url, confirmed=body.confirmed))

    @app.delete("/api/telegram/bots/{bot_id}/webhook")
    def remove_webhook(bot_id: str, confirmed: bool = False, current=Depends(actor)):
        return guard(lambda: remote_commands.call(app.state.telegram.for_bot(bot_id), current, "webhook_delete", confirmed=confirmed))

    @app.post("/api/telegram/bots/{bot_id}/webhook/test")
    def test_webhook(bot_id: str, current=Depends(actor)):
        return guard(lambda: remote_commands.call(app.state.telegram.for_bot(bot_id), current, "webhook_test"))

    @app.post(webhook.PREFIX + "/{bot_id}/{path}", include_in_schema=False)
    async def webhook_update(bot_id: str, path: str, request: Request):
        header = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
        if not webhook.PATH_KEY.fullmatch(path) or len(header) != 64:
            raise HTTPException(404, "not_found")
        payload = bytearray()
        async for chunk in request.stream():
            if len(payload) + len(chunk) > webhook.MAX_BODY:
                raise HTTPException(413, "telegram_webhook_body_size")
            payload.extend(chunk)
        try:
            update = json.loads(payload)
        except (ValueError, RecursionError):
            raise HTTPException(400, "telegram_webhook_invalid_update") from None
        result = await run_in_threadpool(webhook.enqueue, app.state.telegram.for_bot(bot_id), path, header, update)
        if result == "denied":
            raise HTTPException(404, "not_found")
        if result == "busy":
            raise HTTPException(503, "telegram_webhook_busy")
        if result == "invalid":
            raise HTTPException(400, "telegram_webhook_invalid_update")
        return {"ok": True}

    @app.post("/api/telegram/bots/{bot_id}/retry")
    def retry_worker(bot_id: str, current=Depends(actor)):
        return guard(lambda: app.state.telegram.for_bot(bot_id).retry_worker(current))

    @egress_route("GET", "/api/telegram/egress")
    def egress_view(current=Depends(actor)):
        def load():
            owner(current)
            return app.state.telegram.egress.view()
        return guard(load)

    @egress_route("POST", "/api/telegram/egress/policy")
    def egress_policy(body: PolicyBody, current=Depends(actor)):
        return guard(lambda: app.state.telegram.egress.configure_policy(current, [item.model_dump() for item in body.items]))

    @egress_route("POST", "/api/telegram/egress/mode")
    def egress_mode(body: ConnectionMode, current=Depends(actor)):
        return guard(lambda: app.state.telegram.egress.configure_mode(current, body.automatic, body.preferred))

    @egress_route("GET", "/api/telegram/egress/profiles")
    def egress_profiles(current=Depends(actor)):
        return guard(lambda: app.state.telegram.egress.list_named_profiles(current))

    @egress_route("POST", "/api/telegram/egress/profiles/wireguard")
    def egress_named_wireguard(body: NamedWireGuard, current=Depends(actor)):
        return guard(lambda: app.state.telegram.egress.save_named_profile(
            current, "wireguard", body.name, body.model_dump(exclude={"name", "id"}), body.id))

    @egress_route("POST", "/api/telegram/egress/profiles/wireguard/import")
    def egress_import_wireguard(body: WireGuardImport, current=Depends(actor)):
        def save():
            owner(current)
            fields = import_wireguard(body.configuration.get_secret_value())
            return app.state.telegram.egress.save_named_profile(current, "wireguard", body.name, fields, body.id)
        return guard(save)

    @egress_route("GET", "/api/telegram/egress/profiles/wireguard/managed-candidates")
    def managed_candidates(current=Depends(actor)):
        return guard(lambda: {"items": app.state.wireguard.telegram_managed_candidates(current)})

    @egress_route("POST", "/api/telegram/egress/profiles/wireguard/managed")
    def egress_managed_wireguard(body: WireGuardManaged, current=Depends(actor)):
        def save():
            owner(current)
            bundle = app.state.wireguard.config(current, body.peer_id)
            configuration = bundle["config"] if body.target_id is None else next(
                (item["config"] for item in bundle["profiles"]
                 if item["server_id"] == body.target_id and item["state"] == "enabled"), "")
            if not configuration:
                raise ValueError("config_not_ready")
            fields = import_wireguard(configuration)
            return app.state.telegram.egress.save_named_profile(current, "wireguard", body.name, fields, body.id)
        return guard(save)

    @egress_route("POST", "/api/telegram/egress/profiles/{profile_id}/select")
    def egress_select_profile(profile_id: str, body: SelectProfile, current=Depends(actor)):
        return guard(lambda: app.state.telegram.egress.select_named_profile(current, profile_id, body.enabled))

    @egress_route("POST", "/api/telegram/egress/profiles/{profile_id}/test")
    def test_profile(profile_id: str, current=Depends(actor)):
        return guard(lambda: app.state.telegram.egress.test_named_profile(current, profile_id))

    @egress_route("DELETE", "/api/telegram/egress/profiles/{profile_id}")
    def egress_remove_profile(profile_id: str, current=Depends(actor)):
        return guard(lambda: app.state.telegram.egress.delete_named_profile(current, profile_id))

    @egress_route("POST", "/api/telegram/egress/test")
    def egress_test(body: EgressTest | None = None, current=Depends(actor)):
        def run():
            owner(current)
            results = app.state.telegram.egress.test(body.method if body else None)
            return {"results": results, "status": app.state.telegram.egress.view()}
        return guard(run)

    @egress_route("POST", "/api/telegram/egress/wireguard")
    def egress_wireguard(body: WireGuardBody, current=Depends(actor)):
        return guard(lambda: app.state.telegram.egress.save_profile(current, "wireguard", body.model_dump()))

    @egress_route("DELETE", "/api/telegram/egress/{method}")
    def egress_delete(method: str, current=Depends(actor)):
        return guard(lambda: app.state.telegram.egress.delete_profile(current, method))

    @app.get("/api/telegram/bots")
    def bots(current=Depends(actor)):
        return guard(lambda: {"items": app.state.telegram.list_bots(current)})

    @app.get("/api/telegram/features")
    def features(current=Depends(actor)):
        def load():
            app.state.directory._require(current, "telegram.read")
            return {"items": sorted(FEATURES), "service_families": ["classic_vpn", "proxy", "wireguard"]}
        return guard(load)

    @app.post("/api/telegram/bots")
    def create(body: Registration, current=Depends(actor)):
        return guard(lambda: app.state.telegram.register_bot(current, body.owner_admin_id, body.name, body.features))

    @app.get("/api/telegram/bots/{bot_id}")
    def detail(bot_id: str, current=Depends(actor)):
        return guard(lambda: app.state.telegram.for_bot(bot_id).bot_detail(current))

    @app.post("/api/telegram/bots/{bot_id}")
    def settings(bot_id: str, body: Settings, current=Depends(actor)):
        return guard(lambda: app.state.telegram.for_bot(bot_id).edit_bot(current, **body.model_dump(exclude_unset=True)))

    @app.get("/api/telegram/bots/{bot_id}/shop")
    def telegram_shop(bot_id: str, current=Depends(actor)):
        return guard(lambda: app.state.telegram.for_bot(bot_id).shop_view(current))

    @app.post("/api/telegram/bots/{bot_id}/shop")
    def telegram_shop_save(bot_id: str, body: Shop, current=Depends(actor)):
        return guard(lambda: app.state.telegram.for_bot(bot_id).shop_save(current, body.model_dump()))

    @app.post("/api/telegram/bots/{bot_id}/token")
    def token(bot_id: str, body: Token, current=Depends(actor)):
        return guard(lambda: app.state.telegram.for_bot(bot_id).rotate_token(current, body.token.get_secret_value()))

    @app.post("/api/telegram/bots/{bot_id}/verify")
    def verify(bot_id: str, body: Verification, current=Depends(actor)):
        return guard(lambda: remote_commands.call(app.state.telegram.for_bot(bot_id), current, "verify", expected_username=body.expected_username))

    @app.post("/api/telegram/bots/{bot_id}/pairing")
    def pairing(bot_id: str, body: Enrollment, current=Depends(actor)):
        return guard(lambda: app.state.telegram.for_bot(bot_id).new_pairing(current, body.admin_id))

    @app.post("/api/telegram/bots/{bot_id}/operators/{binding_id}/revoke")
    def unbind(bot_id: str, binding_id: str, current=Depends(actor)):
        return guard(lambda: app.state.telegram.for_bot(bot_id).remove_operator(current, binding_id))

    @app.get("/api/telegram/bots/{bot_id}/events")
    def events(bot_id: str, current=Depends(actor)):
        return guard(lambda: {"items": app.state.telegram.for_bot(bot_id).events(current)})

    def preference_target(current, bot_id, admin_id, write=False):
        service = app.state.telegram.for_bot(bot_id)
        with service.sessions() as db:
            bot = service._managed(db, current, permission="telegram.write" if write else "telegram.read")
            target = db.get(Admin, admin_id or bot.owner_admin_id)
            access = BotDirectory(service.root_directory, bot_id)._access(db, target) if target else None
            if access is None or not access.allows("telegram.use") or access.reseller_ids == set():
                raise Denied("out_of_scope")
            db.expunge(target)
        return service, target

    @app.get("/api/telegram/bots/{bot_id}/preferences")
    def prefs(bot_id: str, admin_id: str | None = None, details: bool = False, current=Depends(actor)):
        def load():
            service, target = preference_target(current, bot_id, admin_id)
            return service.prefs_for(target.id, details)
        return guard(load)

    @app.post("/api/telegram/bots/{bot_id}/preferences")
    def preference(bot_id: str, body: Preference, current=Depends(actor)):
        def save():
            service, target = preference_target(current, bot_id, body.admin_id, write=True)
            threshold = body.threshold if "threshold" in body.model_fields_set else PREF_UNSET
            return service.set_pref(target, body.kind, body.enabled, threshold)
        return guard(save)

    @app.post("/api/telegram/bots/{bot_id}/revoke")
    def revoke(bot_id: str, current=Depends(actor)):
        return guard(lambda: app.state.telegram.for_bot(bot_id).revoke_bot(current))

    @app.delete("/api/telegram/bots/{bot_id}")
    def remove(bot_id: str, current=Depends(actor)):
        return guard(lambda: app.state.telegram.for_bot(bot_id).revoke_bot(current, remove=True))
