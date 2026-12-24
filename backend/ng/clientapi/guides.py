"""The Owner's customer application and installation guide registry.

One row = one app a customer can install for one protocol on Android or iOS: its name, the official download link, the Owner's own VIPServer tutorial page and an optional video.
The personal customer page reads this table on every request and lists, under each protocol the customer actually has, only the ENABLED rows in `position` order, so an edit
here shows on every existing personal link without a new link or a deploy.

Every link is a plain `https://` URL (no credentials in it, no script scheme, no whitespace). Nothing is fetched by the server: a link is a link.

The first-start defaults are exactly what was verified on https://help.vipserver.net (the page's own app, profile, video and tutorial links, each answering HTTP 200 with the right
content type) plus the official store listings of the well-known apps for the protocols the help page does not cover. Seeded ONCE (marker in `schema_meta`), never again: an Owner
who deletes or edits a row is never re-seeded by a restart. It is not part of the migration because the deploy gate's rehearsal refuses rows added by a migration.
"""
import uuid
from urllib.parse import urlsplit

from sqlalchemy import inspect, select, text

from ng.domain.rbac import Denied
from ng.models import AppGuide
from ng.timeutil import utcnow

PROTOCOLS = ("l2tp", "sstp", "openvpn", "ikev2", "wireguard", "vless", "vmess", "trojan", "shadowsocks")
PLATFORMS = ("android", "ios")
MAX_ROWS = 200
SEEDED = "app_guides_seeded"
HELP = "https://help.vipserver.net/"


def _url(value, field: str) -> str:
    if value in (None, ""):
        return ""
    if not isinstance(value, str) or len(value) > 500 or any(c.isspace() or ord(c) < 32 for c in value):
        raise ValueError("guide_url_invalid")
    parts = urlsplit(value)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise ValueError("guide_url_invalid")
    return value


def clean(rows) -> list[dict]:
    """The validated registry: every row has a protocol, a platform, an app name and at least one link; order is the list order."""
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ValueError("guides_invalid")
    out = []
    for index, raw in enumerate(rows):
        if not isinstance(raw, dict):
            raise ValueError("guides_invalid")
        protocol, platform = raw.get("protocol"), raw.get("platform")
        name = raw.get("app_name")
        if protocol not in PROTOCOLS or platform not in PLATFORMS:
            raise ValueError("guides_invalid")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 64 or any(ord(c) < 32 for c in name):
            raise ValueError("guide_name_invalid")
        note = raw.get("note") or ""
        if not isinstance(note, str) or len(note) > 240 or any(ord(c) < 32 for c in note):
            raise ValueError("guide_note_invalid")
        row = {"id": str(raw.get("id") or "")[:32] or uuid.uuid4().hex, "protocol": protocol, "platform": platform, "app_name": name.strip(),
               "app_url": _url(raw.get("app_url"), "app_url"), "guide_url": _url(raw.get("guide_url"), "guide_url"), "video_url": _url(raw.get("video_url"), "video_url"),
               "note": note.strip(), "enabled": bool(raw.get("enabled", True)), "position": index}
        if not (row["app_url"] or row["guide_url"] or row["video_url"]):
            raise ValueError("guide_link_required")
        out.append(row)
    if len({row["id"] for row in out}) != len(out):
        raise ValueError("guides_invalid")
    return out


def as_dict(row: AppGuide) -> dict:
    return {"id": row.id, "protocol": row.protocol, "platform": row.platform, "app_name": row.app_name, "app_url": row.app_url, "guide_url": row.guide_url,
            "video_url": row.video_url, "note": row.note, "enabled": bool(row.enabled), "position": row.position}


def public_for(db, protocols) -> dict:
    """What the customer's page lists: {protocol: {"android": [...], "ios": [...]}} for the given protocols only, enabled rows, in the Owner's order."""
    wanted = set(protocols)
    out: dict = {}
    for row in db.scalars(select(AppGuide).where(AppGuide.enabled == 1).order_by(AppGuide.position, AppGuide.app_name)).all():
        if row.protocol in wanted:
            out.setdefault(row.protocol, {"android": [], "ios": []})[row.platform].append(
                {k: v for k, v in as_dict(row).items() if k in ("app_name", "app_url", "guide_url", "video_url", "note")})
    return out


class Guides:
    def __init__(self, sessions, directory, gate):
        self.sessions, self.directory, self.gate = sessions, directory, gate

    def list(self, actor) -> dict:
        self.gate(actor, "clientapp.read")
        with self.sessions() as db:
            return {"items": [as_dict(r) for r in db.scalars(select(AppGuide).order_by(AppGuide.position, AppGuide.app_name)).all()],
                    "protocols": list(PROTOCOLS), "platforms": list(PLATFORMS)}

    def save(self, actor, rows) -> dict:
        """Replace the whole registry with the submitted list (an editor works on a copy and publishes it). Needs `clientapp.guides`."""
        self.gate(actor, "clientapp.guides")
        cleaned = clean(rows)
        now = utcnow()
        with self.sessions() as db:
            before = {r.id: r for r in db.scalars(select(AppGuide)).all()}
            keep = {row["id"] for row in cleaned}
            for ident, row in before.items():
                if ident not in keep:
                    db.delete(row)
            for row in cleaned:
                found = before.get(row["id"])
                if found is None:
                    db.add(AppGuide(**{**row, "enabled": 1 if row["enabled"] else 0}, updated_at=now))
                else:
                    for key, value in row.items():
                        setattr(found, key, (1 if value else 0) if key == "enabled" else value)
                    found.updated_at = now
            self.directory._audit(db, actor.id, "clientapp.guides", "client_app", "guides", {"rows": len(cleaned), "enabled": sum(1 for r in cleaned if r["enabled"])})
            db.commit()
        return self.list(actor)


# ---- the first-start defaults: verified against https://help.vipserver.net and the official stores (see the module docstring)

def _row(protocol, platform, app_name, app_url="", guide_url="", video_url="", note=""):
    return {"protocol": protocol, "platform": platform, "app_name": app_name, "app_url": app_url, "guide_url": guide_url, "video_url": video_url, "note": note}


OPEN_PLAY = "https://play.google.com/store/apps/details?id=net.openvpn.openvpn&pli=1"
OPEN_APK = "https://help.vipserver.net/wp-content/uploads/2025/07/Open-Android.apk"
OPEN_VIDEO = "https://help.vipserver.net/wp-content/uploads/2025/07/android-open.mp4"
OPEN_IOS = "https://apps.apple.com/app/id590379981"
OPEN_PROFILE = "https://help.vipserver.net/wp-content/uploads/2025/07/ViPServer.ovpn"        # byte-identical to the profile AccountingPlus serves (same SHA-256), public, no password in it
WG_PLAY = "https://play.google.com/store/apps/details?id=com.wireguard.android"
WG_IOS = "https://apps.apple.com/app/wireguard/id1441195209"
V2RAYNG = "https://github.com/2dust/v2rayNG/releases"
STREISAND = "https://apps.apple.com/app/streisand/id6450534064"
STRONGSWAN = "https://play.google.com/store/apps/details?id=org.strongswan.android"
STORE_NOTE = "Official store listing (the VIPServer help site does not cover this protocol yet)."
DEFAULTS = [
    _row("openvpn", "android", "OpenVPN Connect", OPEN_PLAY, HELP + "#tab_open", OPEN_VIDEO, "VIPServer guide: Android, OPEN tab (video)."),
    _row("openvpn", "android", "OPEN (VIPServer app, direct APK)", OPEN_APK, HELP + "#tab_open", OPEN_VIDEO, "Direct download from help.vipserver.net."),
    _row("openvpn", "ios", "OpenVPN Connect", OPEN_IOS, HELP, "", "VIPServer guide: iPhone section, OPEN tab."),
    _row("openvpn", "android", "ViPServer.ovpn (shared profile)", OPEN_PROFILE, HELP + "#tab_open", OPEN_VIDEO, "Import it, then sign in with your own username and password."),
    _row("openvpn", "ios", "ViPServer.ovpn (shared profile)", OPEN_PROFILE, HELP, "", "Import it, then sign in with your own username and password."),
    _row("l2tp", "ios", "iPhone built-in VPN (Settings)", "", HELP + "#tab_اتصال-از-طریق-تنظیمات", "", "No app needed: Settings, VPN & Device Management. VIPServer guide."),
    _row("wireguard", "android", "WireGuard", WG_PLAY, "", "", "The official WireGuard app."),
    _row("wireguard", "ios", "WireGuard", WG_IOS, "", "", "The official WireGuard app."),
    _row("ikev2", "android", "strongSwan VPN Client", STRONGSWAN, "", "", "The official strongSwan app."),
] + [_row(p, "android", "v2rayNG", V2RAYNG, "", "", STORE_NOTE.replace("Official store listing", "The app's official release page")) for p in ("vless", "vmess", "trojan", "shadowsocks")] \
  + [_row(p, "ios", "Streisand", STREISAND, "", "", STORE_NOTE) for p in ("vless", "vmess", "trojan", "shadowsocks")]


def seed_guides_once(engine) -> int:
    from ng.migrate import schema_write

    with schema_write(engine) as connection:
        present = inspect(connection)
        if not all(present.has_table(name) for name in ("schema_meta", "app_guides")):
            return 0
        if connection.execute(text("SELECT 1 FROM schema_meta WHERE key = :key"), {"key": SEEDED}).first():
            return 0
        rows = [{"id": uuid.uuid4().hex, **row, "enabled": 1, "position": index, "updated_at": utcnow()} for index, row in enumerate(DEFAULTS)]
        connection.execute(AppGuide.__table__.insert(), rows)
        connection.execute(text("INSERT INTO schema_meta (key, value) VALUES (:key, '1')"), {"key": SEEDED})
        return len(rows)
