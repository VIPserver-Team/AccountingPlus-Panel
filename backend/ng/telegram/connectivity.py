"""Per-bot overrides of the shared Telegram egress policy."""
import json
from functools import partial
from time import monotonic

from ng.domain.rbac import Denied
from ng.models import TelegramBot
from ng.telegram.panel import require_owner
from ng.telegram.transport import TelegramApiError, Transport

DEFAULT = {"mode": "shared", "profile_id": None, "fail_closed": False}


def view(row):
    return {**DEFAULT, **json.loads(row.connectivity_json or "{}")}


def manage(service, actor, config=None):
    require_owner(actor)
    if config is not None:
        mode, profile = config["mode"], config["profile_id"]
        if mode not in {"shared", "direct", "emergency", "custom_vpn", "traffic_exit"}:
            raise ValueError("telegram_connectivity_mode")
        if mode in {"emergency", "custom_vpn", "traffic_exit"}:
            if service.egress is None or not any(item["id"] == profile
                    for item in service.egress.list_named_profiles(actor)["items"]):
                raise ValueError("profile_missing")
        elif profile or (mode == "direct" and config["fail_closed"]):
            raise ValueError("telegram_connectivity_profile")
    with service.sessions() as db:
        row = service._managed(db, actor, permission="telegram.read" if config is None else "telegram.write")
        if config is not None:
            row = db.get(TelegramBot, row.id, with_for_update=True)
            row.connectivity_json = json.dumps(config)
            service.root_directory._audit(db, actor.id, "telegram.connectivity", "telegram_bot", row.id, config)
            db.commit()
        return view(row)


def transport_for(service, row, token, observed=None):
    if service.transport_for is not None:
        return service.transport_for(row)
    egress, config = service.egress, view(row)
    if egress is None:
        if config != DEFAULT:
            raise TelegramApiError("telegram_egress_unavailable")
        return Transport(token)
    if config == DEFAULT:
        return Transport(token, opener=partial(egress.opener, observed=observed))
    return Transport(token, opener=partial(egress.opener, routes=egress.bot_paths(config), observed=observed))


def test(service, actor):
    require_owner(actor)
    with service.sessions() as db:
        row = service._managed(db, actor, permission="telegram.read")
        gates = service.gates(row)
        if not gates["switch"] or gates["kill_switch"]:
            raise Denied("telegram_not_authorized")
        if not row.token_ref:
            raise ValueError("telegram_not_configured")
        token = service._open_token(row.token_ref)
        observed = []
        client = transport_for(service, row, token, observed)
    started = monotonic()
    try:
        me = client.get_me()
        valid = isinstance(me, dict) and me.get("is_bot") is True and str(me.get("id")) == token.split(":", 1)[0]
        connected = True
    except TelegramApiError as exc:
        connected = exc.reason.startswith("http_") or bool(observed)
        valid = False if exc.reason in {"http_401", "http_404"} else None
    return {"network_status": "reachable" if connected else "unreachable",
            "latency_ms": round((monotonic() - started) * 1000), "egress_ip": None,
            "bot_token_valid": valid, "effective_path": observed[-1] if observed else None,
            "tested_at": service.clock().isoformat()}
