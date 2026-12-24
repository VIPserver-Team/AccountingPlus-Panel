"""Owner-managed presentation and worker heartbeat."""
import json
import re
from string import Formatter

from sqlalchemy import func, select

from ng.domain.rbac import Conflict, Denied
from ng.telegram.legacy import button_text
from ng.telegram.menu_registry import DEFAULTS, USERS, action_for, label_rows
from ng.models import Admin, TelegramBot, TelegramSettings
from ng.timeutil import aware

TEMPLATES = {
    "menu": "مدیریت AccountingPlus",
    "help": "از منو برای انتخاب عملیات استفاده کنید. برای شروع دوباره ‎/menu‎ و برای لغو ‎/cancel‎ را بفرستید.",
    "support": "برای راهنمای اتصال یا پرسش دربارهٔ حساب، با نمایندهٔ خود در تماس باشید.",
    "error": "عملیات انجام نشد. {reason}",
    "customer_welcome": "حساب من",
    "paired": "گفتگو به حساب {username} متصل شد. گزینه‌ای را از منو انتخاب کنید.",
    "expiring": "{count} حساب تا {days} روز دیگر منقضی می‌شود: {names}{more}",
    "expired": "❌ منقضی: {names}",
    "alert": "{severity}: {message}",
    "recovered": "رفع شد: {message}",
    "created": "{username} — حساب ساخته شد.",
    "renewed": "{username} — حساب تمدید شد.",
    "disabled": "{username} — حساب غیرفعال شد.",
    "low_quota": "{username} — حجم باقی‌مانده: {remaining_mb} مگابایت.",
    "low_wallet": "{name}: {balance} تومان (آستانهٔ {threshold} تومان)",
}
TEMPLATE_LIMIT = 2000
ROLES = {"owner", "isp", "customer"}


def require_owner(actor):
    if getattr(actor, "role", None) != "owner":
        raise Denied("owner_only")


def read(service, key, default):
    with service.sessions() as db:
        row = db.get(TelegramSettings, key)
        return json.loads(row.value_json) if row else default


def write(service, key, value, actor=None):
    with service.sessions() as db:
        row = db.get(TelegramSettings, key, with_for_update=True)
        if row is None:
            row = TelegramSettings(key=key)
            db.add(row)
        row.value_json = json.dumps(value, ensure_ascii=False)
        row.updated_at = service.clock()
        if actor is not None:
            _audit_presentation(service, db, actor, key)
        db.commit()


def _audit_presentation(service, db, actor, key, **detail):
    # Audit target IDs fit the bot ID or the global setting key. The complete
    # scoped setting key belongs in the unrestricted metadata column.
    target_id = key.split(":", 2)[1] if key.startswith("bot:") else key
    service.root_directory._audit(db, actor.id, "telegram.panel_settings", "telegram_settings", target_id,
                                  {"key": key, **detail})


def setting_key(key, bot_id):
    return f"bot:{bot_id}:{key}" if bot_id else key


PAGE_ID = re.compile(r"[a-z][a-z0-9_-]{0,23}\Z")


def defaults(role):
    pages = {} if role == "customer" else {"users": {"title": "👤 کاربران", "rows": label_rows(role, USERS)}}
    return {"rows": label_rows(role, DEFAULTS[role]), "submenus": pages, "history": [], "revision": 0}


def normalize(role, document):
    value = {**defaults(role), **document}
    pages = dict(value["submenus"])
    # Schema 54 layouts saved before the editor supported submenus inherit the
    # approved Users submenu if they still show the original button.
    if "submenus" not in document and role != "customer":
        pages = defaults(role)["submenus"].copy()
        if not any(item["action_id"] == "users" for row in value["rows"] for item in row):
            pages.clear()
    return {**value, "submenus": pages}


def menu(service, role, *, bot_id=None):
    key = "menu:" + role
    scoped = read(service, setting_key(key, bot_id), None) if bot_id else None
    return normalize(role, scoped if scoped is not None else read(service, key, {}))


def target(item):
    return item.get("submenu_id") if item["action_id"] == "submenu" else "users" if item["action_id"] == "users" else None


def validate_menu(role, rows, pages):
    if len(pages) > 16:
        raise ValueError("telegram_menu_size")
    for ident, page in pages.items():
        if not PAGE_ID.fullmatch(ident) or not page["title"].strip():
            raise ValueError("telegram_menu_submenu")
    parents = {}

    def check_rows(group, parent):
        seen, visible = set(), set()
        if len(group) > 24:
            raise ValueError("telegram_menu_size")
        for row in group:
            if not 1 <= len(row) <= 6:
                raise ValueError("telegram_menu_size")
            for item in row:
                key = item["action_id"]
                child = target(item)
                action = action_for(role, key)
                identity = (action, child)
                if action is None or identity in seen or (item.get("submenu_id") and key != "submenu"):
                    raise ValueError("telegram_menu_action")
                label = button_text(item)
                if not item["label"].strip() or len(label) > 64 or label.startswith("/") or (item["visible"] and label in visible):
                    raise ValueError("telegram_menu_label")
                if key in {"submenu", "users"}:
                    if child not in pages or child in parents:
                        raise ValueError("telegram_menu_submenu")
                    parents[child] = parent
                seen.add(identity)
                if item["visible"]:
                    visible.add(label)

    check_rows(rows, None)
    for ident, page in pages.items():
        check_rows(page["rows"], ident)
    for ident in pages:
        steps = set()
        while ident is not None:
            if ident not in parents or ident in steps or len(steps) == 4:
                raise ValueError("telegram_menu_submenu")
            steps.add(ident)
            ident = parents[ident]


def save_menu(service, actor, role, rows, *, bot_id=None, submenus=None, expected_revision=None, restore=None):
    require_owner(actor)
    if role not in ROLES:
        raise ValueError("telegram_menu_role")
    key = "menu:" + role
    with service.sessions() as db:
        # Serialize both first-save and updates. Lock the authenticated Owner
        # before reading the presentation snapshot so concurrent edits retain history.
        db.get(Admin, actor.id, with_for_update=True)
        shared = db.get(TelegramSettings, key)
        row_key = setting_key(key, bot_id)
        row = db.get(TelegramSettings, row_key, with_for_update=True)
        prior = normalize(role, json.loads((row or shared).value_json) if row or shared else {})
        if expected_revision is not None and expected_revision != prior["revision"]:
            raise Conflict("telegram_menu_revision_conflict")
        if restore == "previous":
            if not prior["history"]:
                raise ValueError("telegram_menu_no_previous")
            old = normalize(role, prior["history"][0])
            rows, submenus = old["rows"], old["submenus"]
            if "submenus" not in prior["history"][0]:
                # Old flat layouts may contain retired legacy actions.
                rows = [[item for item in line if action_for(role, item["action_id"])] for line in rows]
                rows = [line for line in rows if line]
        elif restore == "default":
            value = defaults(role)
            rows, submenus = value["rows"], value["submenus"]
        elif submenus is None:
            submenus = prior["submenus"]
            if set(submenus) <= {"users"}:
                uses_users = any(item["action_id"] == "users" for line in rows for item in line)
                submenus = (submenus or defaults(role)["submenus"]) if uses_users else {}
        validate_menu(role, rows, submenus)
        history = [{key: prior[key] for key in ("rows", "submenus", "revision")}
                   | {"replaced_at": service.clock().isoformat()}, *prior["history"][:9]]
        value = {"rows": rows, "submenus": submenus, "revision": prior["revision"] + 1, "history": history}
        if row is None:
            row = TelegramSettings(key=row_key)
            db.add(row)
        row.value_json = json.dumps(value, ensure_ascii=False)
        row.updated_at = service.clock()
        _audit_presentation(service, db, actor, row_key, revision=value["revision"])
        db.commit()
    return value


def accessible_pages(layout, available):
    """Only pages reachable via visible, authorized buttons can be opened."""
    roots = {None: (None, layout["rows"])}
    pending = [None]
    while pending:
        parent = pending.pop()
        for row in roots[parent][1]:
            for item in row:
                child = target(item)
                if (child and child not in roots and child in layout["submenus"]
                        and item["visible"] and available(item["action_id"])):
                    roots[child] = (parent, layout["submenus"][child]["rows"])
                    pending.append(child)
    return roots


def button_callback(item):
    child = target(item)
    return "nav:" + child if child else "menu:" + item["action_id"]


def callback_visible(pages, key):
    return any(item["visible"] and not target(item) and item["action_id"] == key
               for _, rows in pages.values() for row in rows for item in row)


def placeholders(body):
    return {field for _, field, _, _ in Formatter().parse(body) if field is not None}


def templates(service, actor, bot_id=None):
    require_owner(actor)
    return {"items": [{"key": key, "body": template_body(service, key, bot_id), "default_body": default,
                       "placeholders": sorted(placeholders(default))}
                      for key, default in TEMPLATES.items()],
            "placeholders": sorted(set().union(*(placeholders(body) for body in TEMPLATES.values()))),
            "max_length": TEMPLATE_LIMIT}


def validate_template(key, body):
    if key not in TEMPLATES:
        raise ValueError("telegram_template_key")
    allowed = placeholders(TEMPLATES[key])
    try:
        if not body.strip() or len(body) > TEMPLATE_LIMIT or any(
            field is not None and (field not in allowed or spec or conversion)
            for _, field, spec, conversion in Formatter().parse(body)
        ):
            raise ValueError
    except ValueError:
        raise ValueError("telegram_template_invalid") from None


def save_template(service, actor, key, body, bot_id=None):
    require_owner(actor)
    validate_template(key, body)
    write(service, setting_key("template:" + key, bot_id), body, actor)
    return {"key": key, "body": body}


def template_body(service, key, bot_id=None):
    key_name = "template:" + key
    default = read(service, key_name, TEMPLATES[key])
    return read(service, setting_key(key_name, bot_id), default) if bot_id else default


def render(service, key, **values):
    return template_body(service, key, service.bot_id).format_map(values)


def heartbeat(service, actor):
    require_owner(actor)
    with service.sessions() as db:
        row = db.get(TelegramSettings, "worker")
        total = db.scalar(select(func.count()).select_from(TelegramBot))
        enabled = db.scalar(select(func.count()).select_from(TelegramBot).where(TelegramBot.enabled == 1))
        return {"worker_heartbeat_at": aware(row.updated_at).isoformat() if row else None,
                "bots_total": total, "bots_enabled": enabled}


def module_evidence(actor):
    require_owner(actor)
    checkpoint = "docs/evidence/BACKEND-V2-RELEASE-CHECKPOINT.md"
    entries = (
        ("radius", "partially_verified", ("47 isolated UDP assertions",), ("5,000 sessions",)),
        ("capacity", "partially_verified", ("250 sessions across 15 NAS identities",), ("500-session latency gate",)),
        ("telegram", "lab_verified", ("32-bot worker and tenant tests",), ("Live polling and webhook with a real bot token",)),
        ("telegram_egress", "partially_verified", ("WG2 Telegram HTTPS",), ("Release acceptance after retirement",)),
        ("shahan", "lab_verified", ("Native adapter fixture tests",), ("Live disposable panel",)),
        ("sanaei", "partially_verified", ("3.9 management readback",), ("Data plane on the configured endpoint",)),
    )
    return [{"id": name, "level": level, "proven_by": [checkpoint, *proven],
             "not_proven": list(open_items), "as_of": "2026-11-24"}
            for name, level, proven, open_items in entries]
