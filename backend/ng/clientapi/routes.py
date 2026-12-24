"""HTTP routes for the customer API. Client bearer tokens never reach the administrator API, and the reverse."""

import json
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from pydantic import BaseModel, Field

from ng.clientapi import android_release
from ng.clientapi.delivery import SubscriptionDelivery
from ng.clientapi.openvpn_profile import ProfileRejected
from ng.clientapi.service import ClientApi, ClientError
from ng.domain.rbac import Denied
from ng.security.source import client_address

HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}
SPEC = Path(__file__).with_name("openapi.json")


class Login(BaseModel):
    # The limits are the contract's (client-api-v1.openapi.json): the app truncates to exactly these and must never be refused for them.
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)
    platform: str | None = Field(default=None, max_length=32)
    app_version: str | None = Field(default=None, max_length=64)
    device_name: str | None = Field(default=None, max_length=100)
    # RETIRED: the one-phone-per-customer proof an Android 2.0 build sent. Accepted and ignored, so a client that still sends it keeps working; nothing is bound to it.
    device: dict | None = None


class UnlockBody(BaseModel):
    password: str = Field(min_length=1, max_length=256)


class ServersCheckBody(BaseModel):
    protocols: list[str] | None = None


class ServerReleaseBody(BaseModel):
    protocol: str
    hostname: str = Field(min_length=1, max_length=253)


class GuidesBody(BaseModel):
    items: list[dict] = Field(default_factory=list, max_length=200)


class LinkLogin(BaseModel):
    # Item 17: the personal link's token (from the page's "Add to app" button), never a username or password
    link_token: str = Field(min_length=20, max_length=80)
    code: str | None = Field(default=None, max_length=32)
    platform: str | None = Field(default=None, max_length=32)
    app_version: str | None = Field(default=None, max_length=64)
    device_name: str | None = Field(default=None, max_length=100)


class AppBuilderBody(BaseModel):
    app_name: str | None = Field(default=None, max_length=30)
    package: str | None = Field(default=None, max_length=128)
    version_name: str | None = Field(default=None, max_length=24)
    version_code: int | None = None
    primary: str | None = Field(default=None, max_length=253)
    reserved: str | None = Field(default=None, max_length=253)


class Refresh(BaseModel):
    refresh_token: str = Field(min_length=1, max_length=200)
    device: dict | None = None             # RETIRED, accepted and ignored (see Login.device)


class ConcurrencyBody(BaseModel):
    mode: str
    scope: str
    stale_seconds: int | None = None
    evidence_seconds: int | None = None
    hold_seconds: int | None = None
    peer_control: str | None = None
    exclusive_family: bool | None = None
    confirm: str | None = None


class ConcurrencyScopeBody(BaseModel):
    add: list[str] = Field(default_factory=list, max_length=200)
    remove: list[str] = Field(default_factory=list, max_length=200)


class Intent(BaseModel):
    service_id: str = Field(min_length=1, max_length=64)
    revision: str = Field(min_length=1, max_length=64)


class SubscriptionBody(BaseModel):
    rotate: bool = False


class ProfileBody(BaseModel):
    content: str = Field(max_length=700_000)            # the complete .ovpn text (512 KB limit is enforced on its UTF-8 size)
    filename: str | None = Field(default=None, max_length=255)
    enabled: bool | None = None


class EnabledBody(BaseModel):
    enabled: bool


class L2tpPskBody(BaseModel):
    hostname: str = Field(max_length=253)
    psk: str = Field(default="", max_length=128)


class ConfigBody(BaseModel):
    enabled: bool
    services: list[dict] = []
    l2tp_psk: str | None = Field(default=None, max_length=256)
    openvpn_template: dict | None = None
    restricted: bool | None = None
    allowlist: list[str] | None = None


def register(app: FastAPI, api: ClientApi, actor, subscriptions: SubscriptionDelivery | None = None) -> None:
    def ok(body, status=200):
        return JSONResponse(body, status_code=status, headers=HEADERS)

    client_ip = client_address       # "-" when no trustworthy address exists: per-address limits then do not apply (see ng.security.source)

    @app.exception_handler(ClientError)
    async def client_error(request, exc):
        error = {"code": exc.code, **({"reason": exc.reason} if exc.reason else {})}
        return JSONResponse({"error": error}, status_code=exc.status, headers=HEADERS)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request, exc):
        if request.url.path.startswith("/api/client/v1/"):
            return JSONResponse({"error": {"code": "INVALID_REQUEST"}}, status_code=422, headers=HEADERS)
        # The default 422 body echoes the submitted value (`input`), which for a login or a router credential is a password.
        # Only where the problem is and what it is leave the server.
        errors = [{"type": e.get("type"), "loc": list(e.get("loc", ())), "msg": e.get("msg")} for e in exc.errors()]
        return JSONResponse({"detail": errors}, status_code=422)

    def customer(authorization: str | None = Header(default=None)):
        api.require_enabled()      # the app probes with no token: a disabled API must say so rather than answer INVALID_TOKEN
        if not authorization or not authorization.startswith("Bearer "):
            raise ClientError("INVALID_TOKEN", 401)
        return api.authenticate(authorization[7:].strip())

    @app.get("/api/client/v1/openapi.json")
    def spec():
        return ok(json.loads(SPEC.read_text()))

    @app.post("/api/client/v1/login")
    def login(body: Login, request: Request):
        return ok(api.login(body.username, body.password, body.platform, body.app_version, body.device_name,
                            client_ip(request), body.device))

    @app.post("/api/client/v1/link-login")
    def link_login(body: LinkLogin, request: Request):
        from ng.portal.service import NotFound, RateLimited
        api._require_enabled()
        try:
            customer_id, with_password = app.state.portal.app_customer(body.link_token, client_ip(request), body.code)
        except RateLimited:
            raise ClientError("RATE_LIMITED", 429) from None
        except (NotFound, Denied):
            raise ClientError("INVALID_CREDENTIALS", 401) from None
        return ok(api.link_login(customer_id, body.platform, body.app_version, body.device_name, client_ip(request), with_password))

    @app.post("/api/client/v1/device/challenge")
    def device_challenge(request: Request):
        return ok(api.challenge(client_ip(request)))

    @app.post("/api/client/v1/refresh")
    def refresh(body: Refresh, request: Request):
        return ok(api.rotate(body.refresh_token, client_ip(request), body.device))

    @app.post("/api/client/v1/logout")
    def logout(session=Depends(customer)):
        api.revoke(session["id"])
        return ok({"ok": True})

    @app.get("/api/client/v1/sync")
    def sync(revision: str | None = None, session=Depends(customer)):
        return ok(api.sync(session, revision))

    @app.post("/api/client/v1/advanced-unlock")
    def advanced_unlock(body: UnlockBody, session=Depends(customer)):
        return ok(api.advanced_unlock(session, body.password))

    @app.get("/api/client/v1/services")
    def services(session=Depends(customer)):
        return ok(api.services(session))

    @app.get("/api/client/v1/sessions")
    def sessions(session=Depends(customer)):
        return ok(api.sessions_view(session))

    @app.post("/api/client/v1/telegram/{bot_id}/pairing")
    def pair_telegram(bot_id: str, session=Depends(customer)):
        from ng.domain.rbac import Denied
        from ng.telegram import customer as customer_chat
        try:
            return ok(customer_chat.issue(app.state.telegram.for_bot(bot_id), session["customer_id"]))
        except Denied:
            raise ClientError("TELEGRAM_BOT_UNAVAILABLE", 403) from None
        except ValueError:
            raise ClientError("TELEGRAM_PAIRING_RETRY", 409) from None

    @app.delete("/api/client/v1/telegram/{bot_id}/pairing")
    def unpair_telegram(bot_id: str, session=Depends(customer)):
        from ng.telegram import customer as customer_chat
        customer_chat.revoke(app.state.telegram.for_bot(bot_id), session["customer_id"])
        return ok({"ok": True})

    @app.delete("/api/client/v1/sessions/{ident}")
    def revoke(ident: str, session=Depends(customer)):
        api.revoke(ident, session["customer_id"])
        return ok({"ok": True})

    @app.post("/api/client/v1/connect-intent")
    def intent(body: Intent, session=Depends(customer)):
        return ok(api.intent(session, body.service_id, body.revision))

    @app.get("/api/client/v1/services/{ident}/profile")
    def profile(ident: str, revision: str, x_connect_intent: str | None = Header(default=None),
                session=Depends(customer)):
        return ok(api.profile(session, ident, revision, x_connect_intent))

    if subscriptions is not None:
        @app.get("/api/sub/{token}")
        def subscription(token: str):
            try:
                body, extra = subscriptions.fetch(token[:64])
            except ValueError:
                raise HTTPException(status_code=404, detail="not_found") from None
            return PlainTextResponse(body, headers={**HEADERS, **extra})

        @app.get("/api/sub/{token}/manifest")
        def subscription_manifest(token: str):
            try:
                body = subscriptions.manifest(token[:64])
            except ValueError:
                raise HTTPException(status_code=404, detail="not_found") from None
            return JSONResponse(body, headers=HEADERS)

        @app.post("/api/customers/{customer_id}/delivery/subscription")
        def issue_subscription(customer_id: str, body: SubscriptionBody, request: Request, current=Depends(actor)):
            result = _guard(lambda: subscriptions.issue(current, customer_id, body.rotate))
            result["url"] = f"https://{request.headers.get('host', '')}{result['path']}"
            return result

        @app.post("/api/customers/{customer_id}/delivery/subscription/revoke")
        def revoke_subscription(customer_id: str, current=Depends(actor)):
            return _guard(lambda: subscriptions.revoke(current, customer_id))

    # -- Owner configuration (administrator API)

    @app.get("/api/client-app/config")
    def read_config(current=Depends(actor)):
        return _guard(lambda: api.public_config(current))

    @app.put("/api/client-app/l2tp-psk")
    def set_l2tp_psk(body: L2tpPskBody, current=Depends(actor)):
        return _guard(lambda: api.set_l2tp_psk(current, body.hostname, body.psk))

    @app.post("/api/client-app/l2tp-psk/reveal")
    def reveal_l2tp_psk(body: L2tpPskBody, current=Depends(actor)):
        return _guard(lambda: api.reveal_l2tp_psk(current, body.hostname))

    @app.put("/api/client-app/config")
    def save_config(body: ConfigBody, current=Depends(actor)):
        return _guard(lambda: api.save_config(current, body.enabled, body.services, body.l2tp_psk,
                                              body.openvpn_template, body.restricted, body.allowlist))

    # -- The Android application by direct download: the administrator sees the release facts; anyone with the link downloads the APK.

    @app.get("/api/client-app/android")
    def android_release_info(current=Depends(actor)):
        def view():
            api._gate(current, "clientapp.read")
            release = android_release.load()
            if release is None:
                return {"available": False}
            for item in release["files"]:
                item["url"] = "/api/download/android/" + item["name"]
            return {**release, "available": any(item["available"] for item in release["files"]), "latest_url": "/api/download/android/latest"}
        return _guard(view)

    @app.get("/api/download/android/latest")
    def android_latest():
        name = android_release.primary()
        if name is None:
            raise HTTPException(status_code=404, detail="not_found")
        return RedirectResponse("/api/download/android/" + name, status_code=302)

    @app.get("/api/download/android/{name}")
    def android_download(name: str):
        path = android_release.path_of(name)
        if path is None:
            raise HTTPException(status_code=404, detail="not_found")
        return FileResponse(path, media_type="application/vnd.android.package-archive", filename=name,
                            headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "public, max-age=300"})

    # -- Owner-uploaded OpenVPN profile (administrator API). The profile content is never returned: only its remotes, fingerprints and dates.

    @app.get("/api/client-app/openvpn-profile")
    def openvpn_profile(current=Depends(actor)):
        return _guard(lambda: api.openvpn.status(current))

    @app.post("/api/client-app/openvpn-profile/validate")
    def openvpn_validate(body: ProfileBody, current=Depends(actor)):
        return _guard(lambda: api.openvpn.validate(current, body.content.encode(), body.filename))

    @app.put("/api/client-app/openvpn-profile")
    def openvpn_upload(body: ProfileBody, current=Depends(actor)):
        return _guard(lambda: api.openvpn.upload(current, body.content.encode(), body.filename, body.enabled))

    @app.put("/api/client-app/openvpn-profile/enabled")
    def openvpn_enabled(body: EnabledBody, current=Depends(actor)):
        return _guard(lambda: api.openvpn.set_enabled(current, body.enabled))

    # -- the shared unlock password of the app's hidden Advanced Profiles (administrator API; the password itself is never returned)

    # -- the addresses the app uses (no sign-in: the app reads them over its current TLS-validated address) and the Android App Builder
    from ng.clientapi.app_builder import AppBuilder
    builder = getattr(app.state, "app_builder", None) or AppBuilder()
    app.state.app_builder = builder

    @app.get("/api/client/v1/endpoints")
    def endpoints():
        return ok(builder.endpoints())

    @app.get("/api/app-builder")
    def app_builder_view(current=Depends(actor)):
        return _guard(lambda: builder.view(current))

    @app.put("/api/app-builder")
    def app_builder_save(body: AppBuilderBody, current=Depends(actor)):
        return _guard(lambda: builder.save(current, body.model_dump(exclude_none=True)))

    @app.put("/api/app-builder/logo")
    async def app_builder_logo(request: Request, current=Depends(actor)):
        data = await request.body()
        return _guard(lambda: builder.set_logo(current, data))

    @app.post("/api/app-builder/builds")
    def app_builder_build(current=Depends(actor)):
        return _guard(lambda: builder.request_build(current))

    @app.get("/api/app-builder/builds/{ident}/{kind}")
    def app_builder_artifact(ident: str, kind: str, current=Depends(actor)):
        path = _guard(lambda: builder.artifact(current, ident, kind))
        if kind == "apk":
            return FileResponse(path, filename=f"app-{ident}.apk", media_type="application/vnd.android.package-archive", headers=HEADERS)
        return PlainTextResponse(path.read_text(errors="replace")[-200_000:], headers=HEADERS)

    @app.get("/api/client-app/advanced-password")
    def advanced_password_status(current=Depends(actor)):
        return _guard(lambda: api.advanced_status(current))

    @app.put("/api/client-app/advanced-password")
    def advanced_password_set(body: UnlockBody, current=Depends(actor)):
        return _guard(lambda: api.set_advanced_password(current, body.password))

    # -- the single-active-VPN-connection policy (administrator API)

    @app.get("/api/concurrency")
    def concurrency_get(current=Depends(actor)):
        return _guard(lambda: api.concurrency_view(current))

    @app.put("/api/concurrency")
    def concurrency_put(body: ConcurrencyBody, current=Depends(actor)):
        return _guard(lambda: api.concurrency_save(current, body.model_dump()))

    @app.put("/api/concurrency/scope")
    def concurrency_scope(body: ConcurrencyScopeBody, current=Depends(actor)):
        return _guard(lambda: api.concurrency_scope(current, body.add, body.remove))

    @app.get("/api/customers/{customer_id}/concurrency")
    def customer_concurrency(customer_id: str, response: Response, current=Depends(actor)):
        response.headers["Cache-Control"] = "no-store"
        return _guard(lambda: api.concurrency_of(current, customer_id))

    # -- Published server addresses (health, move customers off a dead one) and the customer application / tutorial registry (administrator API)

    @app.post("/api/client-app/servers/check")
    def servers_check(body: ServersCheckBody, current=Depends(actor)):
        return _guard(lambda: app.state.published_servers.check(current, body.protocols))

    @app.post("/api/client-app/servers/release")
    def servers_release(body: ServerReleaseBody, current=Depends(actor)):
        return _guard(lambda: app.state.published_servers.release(current, body.protocol, body.hostname))

    @app.get("/api/client-app/guides")
    def guides_list(current=Depends(actor)):
        return _guard(lambda: app.state.guides.list(current))

    @app.put("/api/client-app/guides")
    def guides_save(body: GuidesBody, current=Depends(actor)):
        return _guard(lambda: app.state.guides.save(current, body.items))


def _guard(call):
    try:
        return call()
    except ProfileRejected as exc:
        raise HTTPException(status_code=400, detail={"code": "openvpn_profile_invalid", "issues": [issue.as_dict() for issue in exc.issues]}) from exc
    except Denied as exc:
        raise HTTPException(status_code=403, detail=exc.reason) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
