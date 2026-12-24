"""The customer's ONE personal configuration link, and the public page it opens.

The link is only a random token. Nothing about the customer is stored with it: the page is built, on every request, from the live service engines through
`ServiceDetails.snapshot` (the same builder an administrator's popup uses), so a service added later appears by itself, a removed or disabled one stops being offered, and a
password, endpoint or key that legitimately changed is shown as it is now. No second copy of any configuration exists.

* The token is 256 random bits, looked up by its SHA-256 and sealed in the secret store (so an authorized administrator can copy the link again). It never appears in an audit
  row, a log line or an error; no password, key or customer id is ever inside the URL. The link is `/c#<token>`: the token sits in the URL FRAGMENT, which a browser never sends
  to a server, so it is in no nginx access log, no Referer header and no link-preview fetch (a chat app that unfurls the link sees only `/c`); the page posts it in a request body.
* Issuing needs `customers.config.share`; taking a link back (revoke, or regenerate) needs `customers.config.revoke`; printing the password on the page needs the issuing
  administrator to hold `customers.password.reveal`. All inside the administrator's own customers.
* An unknown, revoked, expired or deleted link answers the same way (404): nobody learns which. Deleting a customer deletes its link (also by the foreign key).
* An optional access code (six digits, shown once to the administrator, kept only as a hash) must be typed before anything is shown.
* Calls are rate limited per address and per link; every creation, access (at most one a minute per link) and revocation is audited without the token.
"""

import hashlib
import json
import secrets as randomness
import threading
import time
from collections import defaultdict, deque
from datetime import timedelta

from sqlalchemy import select

from ng.business.services import FAMILIES, effective_protocols
from ng.clientapi import guides as guide_registry
from ng.domain.admission import evaluate_customer, policy_fields
from ng.domain.rbac import Denied
from ng.domain.service_details import can_reveal
from ng.models import Customer, CustomerLink, Group, Reseller
from ng.security.passwords import HashBusy, hash_password, hashing_slot, verify_password
from ng.timeutil import aware, utcnow

DEFAULT_DAYS = None
BLOCKED_SERVICES = {"disabled": "disabled", "reseller_disabled": "disabled", "expired": "expired", "quota_exhausted": "quota_exhausted"}
MAX_DAYS = 3650
CODE_ATTEMPTS = 5                      # wrong codes per link per window
CODE_WINDOW = 900


class NotFound(Exception):
    """Every reason a link does not open looks the same."""


class RateLimited(Exception):
    pass


class Limiter:
    """Sliding windows. With a ``shared`` store (several API workers on one host: ng.shared_state) the windows are common to every worker, so the limits mean what they say;
    without one they live in this process, where a restart forgets them, which only ever makes the limit more generous for a moment."""

    def __init__(self, clock=time.monotonic, shared=None):
        self.clock, self.lock, self.hits, self.shared = clock, threading.Lock(), defaultdict(deque), shared

    def hit(self, key: str, limit: int, window: int) -> bool:
        if self.shared is not None:
            return self.shared.hit("portal:" + key, limit, window)
        now = self.clock()
        with self.lock:
            q = self.hits[key]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if len(self.hits) > 5000:
                for k in [k for k, v in self.hits.items() if not v or now - v[-1] > window][:1000]:
                    self.hits.pop(k, None)
            return True

    def count(self, key: str, window: int) -> int:
        if self.shared is not None:
            return self.shared.count("portal:" + key, window)
        now = self.clock()
        with self.lock:
            return sum(1 for t in self.hits.get(key, ()) if now - t <= window)


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class CustomerPortal:
    def __init__(self, sessions, directory, details, secrets, clock=utcnow, limiter=None):
        self.sessions, self.directory, self.details, self.secrets, self.clock = sessions, directory, details, secrets, clock
        self.limiter = limiter or Limiter()

    # ------------------------------------------------------------------------------------------------ administrators

    def _customer(self, db, actor, customer_id, *permissions):
        customer = db.get(Customer, customer_id, with_for_update=True)
        for permission in permissions:
            self.directory._demand_customer(db, actor, customer, permission)
        return customer

    def _active(self, db, customer_id):
        now = self.clock()
        rows = db.scalars(select(CustomerLink).where(CustomerLink.customer_id == customer_id, CustomerLink.revoked_at.is_(None))
                          .order_by(CustomerLink.created_at.desc())).all()
        return next((r for r in rows if r.expires_at is None or aware(r.expires_at) > now), None)

    def _view(self, row, access, actor, customer):
        return {"exists": row is not None, "expires_at": aware(row.expires_at).isoformat() if row is not None and row.expires_at else None,
                "created_at": aware(row.created_at).isoformat() if row is not None else None, "show_password": bool(row.show_password) if row is not None else False,
                "code_required": bool(row is not None and row.code_hash), "access_count": int(row.access_count) if row is not None else 0,
                "last_access_at": aware(row.last_access_at).isoformat() if row is not None and row.last_access_at else None,
                "customer": {"username": customer.username, "status": customer.status},
                "can": {"share": access.allows("customers.config.share"), "revoke": access.allows("customers.config.revoke"),
                        "password": can_reveal(access, actor, customer)}}

    def status(self, actor, customer_id: str) -> dict:
        """What the link dialog shows. Anyone who may share or take back a link sees its state; the link itself comes only with `share`."""
        with self.sessions() as db:
            customer = db.get(Customer, customer_id)
            access = self.directory._access(db, actor)
            if customer is None or not self.directory._customer_visible(db, actor, customer) or (access.restricted_users and customer.owner_admin_id != actor.id):
                raise Denied("out_of_scope")
            if not (access.allows("customers.config.share") or access.allows("customers.config.revoke")):
                raise Denied("permission")
            row = self._active(db, customer_id)
            out = self._view(row, access, actor, customer)
            if row is not None and access.allows("customers.config.share"):
                out["path"] = self._path(row)
            return out

    def _path(self, row) -> str | None:
        try:
            return "/c#" + self.secrets.get(row.secret_ref).decode()
        except KeyError:
            return None

    def issue(self, actor, customer_id: str, expires_days: int | None = DEFAULT_DAYS, show_password: bool = False, require_code: bool = False,
              regenerate: bool = False) -> dict:
        """Create the customer's link, or return the existing one (copying it again). `regenerate` takes the old one back first (it needs the revoke permission too)."""
        if expires_days is not None and (isinstance(expires_days, bool) or not isinstance(expires_days, int) or not 1 <= expires_days <= MAX_DAYS):
            raise ValueError("link_expiry")
        with self.sessions() as db:
            customer = self._customer(db, actor, customer_id, "customers.config.share", *(["customers.config.revoke"] if regenerate else []))
            access = self.directory._access(db, actor)
            if customer.status in ("archived", "deleting"):
                raise ValueError("customer_not_available")
            existing = self._active(db, customer_id)
            if existing is not None and not regenerate:
                path = self._path(existing)
                if path is None:
                    raise ValueError("link_token_unavailable")
                return {**self._view(existing, access, actor, customer), "path": path, "created": False, "code": None}
            if show_password and not can_reveal(access, actor, customer):
                raise Denied("permission")                                           # a password can be printed on the page only by someone who may reveal it
            now = self.clock()
            old_refs = []
            for row in db.scalars(select(CustomerLink).where(CustomerLink.customer_id == customer_id, CustomerLink.revoked_at.is_(None))).all():
                row.revoked_at, row.revoked_by = now, actor.id
                old_refs.append(row.secret_ref)
            token = randomness.token_urlsafe(32)
            code = "".join(randomness.choice("0123456789") for _ in range(6)) if require_code else None
            ref = self.secrets.put(token.encode())
            row = CustomerLink(id=randomness.token_hex(16), customer_id=customer_id, token_hash=digest(token), secret_ref=ref, created_by=actor.id, created_at=now,
                               expires_at=now + timedelta(days=expires_days) if expires_days else None, show_password=1 if show_password else 0,
                               code_hash=hash_password(code) if code else None, code_failures=0, access_count=0)
            db.add(row)
            self.directory._audit(db, actor.id, "customer.link.create", "customer", customer_id, {
                "username": customer.username, "expires_days": expires_days, "show_password": bool(show_password), "code": bool(code), "regenerated": bool(old_refs)})
            db.commit()
            for old in old_refs:
                try:
                    self.secrets.delete(old)
                except KeyError:
                    pass
            return {**self._view(row, access, actor, customer), "path": "/c#" + token, "created": True, "code": code}

    def revoke(self, actor, customer_id: str) -> dict:
        with self.sessions() as db:
            customer = self._customer(db, actor, customer_id, "customers.config.revoke")
            now, refs = self.clock(), []
            for row in db.scalars(select(CustomerLink).where(CustomerLink.customer_id == customer_id, CustomerLink.revoked_at.is_(None))).all():
                row.revoked_at, row.revoked_by = now, actor.id
                refs.append(row.secret_ref)
            self.directory._audit(db, actor.id, "customer.link.revoke", "customer", customer_id, {"username": customer.username, "links": len(refs)})
            db.commit()
            for ref in refs:
                try:
                    self.secrets.delete(ref)
                except KeyError:
                    pass
            access = self.directory._access(db, actor)
            return self._view(None, access, actor, customer)

    # ------------------------------------------------------------------------------------------------ the customer (no administrator login)

    def _guard(self, ip: str, token: str) -> None:
        if not self.limiter.hit("any:" + (ip or "?"), 120, 60):
            raise RateLimited()

    def _find(self, db, token: str, ip: str):
        """The link row and its customer, or NotFound (and a strike against the address: ten wrong tokens in ten minutes lock that address out for a while)."""
        if self.limiter.count("bad:" + (ip or "?"), 600) >= 10:
            raise RateLimited()
        token = (token or "")[:80]
        row = db.scalar(select(CustomerLink).where(CustomerLink.token_hash == digest(token))) if len(token) >= 20 else None
        customer = db.get(Customer, row.customer_id) if row is not None else None
        if row is None or customer is None or row.revoked_at is not None or (row.expires_at is not None and aware(row.expires_at) <= self.clock()) \
                or customer.status in ("archived", "deleting"):
            self.limiter.hit("bad:" + (ip or "?"), 10_000, 600)
            raise NotFound()
        return row, customer

    def _check_code(self, db, row, code):
        if not row.code_hash:
            return
        if self.limiter.count("code:" + row.id, CODE_WINDOW) >= CODE_ATTEMPTS:
            raise RateLimited()
        try:
            with hashing_slot():
                right = bool(code) and verify_password(row.code_hash, str(code)[:32])
        except HashBusy:
            raise RateLimited() from None
        if not right:
            self.limiter.hit("code:" + row.id, 10_000, CODE_WINDOW)
            row.code_failures = int(row.code_failures or 0) + 1
            self.directory._audit(db, None, "customer.link.code_failed", "customer", row.customer_id, {"failures": row.code_failures})
            db.commit()
            raise Denied("code_invalid" if code else "code_required")

    def app_customer(self, token: str, ip: str = "", code: str | None = None) -> str:
        """Item 17: the customer a personal link signs the app in as. The same checks as opening the page (rate limits, active link, its code); a disabled account is refused."""
        self._guard(ip, token)
        with self.sessions() as db:
            row, customer = self._find(db, token, ip)
            self._check_code(db, row, code)
            if customer.status != "active":
                raise NotFound()
            self.directory._audit(db, None, "customer.link.app", "customer", customer.id, {"username": customer.username})
            db.commit()
            return customer.id, bool(row.show_password)

    def public(self, token: str, ip: str = "", code: str | None = None) -> dict:
        self._guard(ip, token)
        with self.sessions() as db:
            row, customer = self._find(db, token, ip)
            self._check_code(db, row, code)
            now = self.clock()
            body = self._page(db, row, customer, now)
            if row.last_access_at is None or (now - aware(row.last_access_at)).total_seconds() > 60:
                self.directory._audit(db, None, "customer.link.access", "customer", customer.id, {"username": customer.username})
            row.last_access_at, row.access_count = now, int(row.access_count or 0) + 1
            db.commit()
            return body

    def public_file(self, token: str, ip: str = "", code: str | None = None) -> tuple[str, str]:
        """The Owner's OpenVPN profile for a link holder (a WireGuard file is made by the page from the configuration it already holds)."""
        self._guard(ip, token)
        with self.sessions() as db:
            row, customer = self._find(db, token, ip)
            self._check_code(db, row, code)
            group = db.get(Group, customer.group_id)
            if customer.status != "active" or evaluate_customer(db, customer, group, self.clock()).deny_reason in BLOCKED_SERVICES:
                raise NotFound()
            allowed = effective_protocols(db, customer, group)
            try:
                return self.details.file_of(db, customer, allowed, "openvpn")
            except ValueError:
                raise NotFound() from None

    @staticmethod
    def _classic_item(item: dict, customer) -> dict:
        """What the customer's page needs of one Classic VPN protocol, and no more: never the full server inventory (two assigned L2TP / SSTP servers; OpenVPN is one downloadable file)."""
        protocol = item["protocol"]
        base = "".join(c if c.isalnum() or c in "._-" else "_" for c in customer.username) or "customer"
        out = {"id": item["id"], "label": item["label"], "protocol": protocol, "auth": item["auth"], "steps": item["steps"], "profile": item["profile"], "psk": item["psk"], "port": item.get("port")}
        if protocol in ("l2tp", "sstp"):
            out["servers"], out["shortage"] = item.get("assigned", []), item.get("shortage", 0)
            given = {s["host"] for s in out["servers"]}
            out["more"] = [{"host": a["host"]} for a in item.get("addresses", []) if a["host"] and a["host"] not in given]      # item 18: every other published subdomain, after the customer's own two
        elif protocol == "ikev2":
            out["servers"] = [{"host": a["host"], "remote_id": (item.get("identities") or {}).get(a["host"], a["host"])} for a in item["addresses"]]
        else:
            out["filename"] = base + ".ovpn"
        if item.get("ca_pem"):
            out["ca_pem"] = item["ca_pem"]                                             # a certificate authority's PUBLIC certificate, so a device can trust the server
        return out

    @staticmethod
    def _preparing(customer, allowed, out) -> list[dict]:
        """A service the customer is entitled to but cannot use yet, said in the customer's words: `preparing` (queued or being set up) or `unavailable` (ask support). No code is shown."""
        try:
            memory = json.loads(customer.service_state or "{}")
        except (TypeError, ValueError):
            memory = {}
        rows = []
        for family, key in (("wireguard", "wireguard"), ("proxy", "proxy")):
            if not (allowed & FAMILIES[family]) or out.get(key):
                continue
            state = (memory.get(family) or {}).get("state") if isinstance(memory, dict) else None
            rows.append({"family": family, "state": "preparing" if state in ("waiting", "running") else "unavailable"})      # only a queued or running service is "being prepared"; anything else needs a person
        return rows

    def _attached(self, db, customer) -> list[dict]:
        from ng.models import CustomerConfig
        found = []
        for row in db.scalars(select(CustomerConfig).where(CustomerConfig.customer_id == customer.id, CustomerConfig.enabled == 1).order_by(CustomerConfig.created_at)).all():
            try:
                from ng.domain.customer_configs import QR_CAPABLE, readable
                text = self.secrets.get(row.secret_ref).decode()
                found.append({"id": row.id, "protocol": row.protocol, "name": row.name, "text": readable(row.protocol, text), "qr": row.protocol in QR_CAPABLE})          # SSTP / IKEv2 as labelled lines
            except Exception:
                continue
        return found

    def _page(self, db, row, customer, now) -> dict:
        group, isp = db.get(Group, customer.group_id), db.get(Reseller, customer.reseller_id)
        decision = evaluate_customer(db, customer, group, now)
        fields = policy_fields(decision, customer, group, db)
        expires = aware(decision.expires_at) if decision.expires_at else None
        # The account's own state. A RADIUS admission can also be refused for reasons that are not about the account (a protocol the group lacks, an ISP online cap, usage that cannot
        # be verified): those do not make the account look broken here. A disabled account (its own, or its ISP's) is offered nothing.
        status = customer.status if customer.status != "active" else BLOCKED_SERVICES.get(decision.deny_reason, "active")
        usable = status == "active"
        allowed = effective_protocols(db, customer, group)
        reveal = bool(row.show_password) and usable
        out = {"account": {
                   "username": customer.username, "status": status, "group": group.name if group else "", "isp": isp.name if isp else "",
                   "expires_at": expires.isoformat() if expires else None, "remaining_seconds": max(0, int((expires - now).total_seconds())) if expires else None,
                   "allowance_bytes": fields.get("allowance_bytes"), "used_bytes": fields.get("used_bytes"), "quota_basis": fields.get("quota_basis"),
                   "services": [f for f in ("classic_vpn", "wireguard", "proxy") if allowed & FAMILIES[f]] if usable else [],
                   "password": None, "password_shown": False},
               "usable": usable, "classic": None, "wireguard": None, "proxy": None, "ssh": [], "preparing": [], "guides": {}, "generated_at": now.isoformat(),
               "link": {"expires_at": aware(row.expires_at).isoformat() if row.expires_at else None, "code_required": bool(row.code_hash)}}
        if not usable:
            return out                                                                 # a disabled account is told so; nothing it could connect with is offered
        classic = self.details.snapshot(db, customer, group, allowed, "classic_vpn", include_secret=reveal, include_psk=reveal, for_customer=True)
        shown = []                                                                     # the protocols the customer really has, for the guide list
        ready_classic = [item for item in classic["items"]
                         if (item.get("assigned") if item["protocol"] in ("l2tp", "sstp") else item["addresses"])
                         and (item["protocol"] != "openvpn" or item["profile"])]
        classic_items = []
        for item in classic["items"]:
            if item in ready_classic:
                classic_items.append(self._classic_item(item, customer))
            elif item["protocol"] in ("l2tp", "sstp") and item.get("shortage"):
                # Retain the existing shortage notice without delivery material.
                classic_items.append({"id": item["id"], "label": item["label"], "protocol": item["protocol"],
                                      "servers": [], "shortage": item["shortage"], "ready": False})
        if classic_items:
            out["classic"] = {"items": classic_items, "password_hidden": bool(classic["password_available"]) and not reveal}
        shown += [i["protocol"] for i in ready_classic]
        if ready_classic and reveal and classic["password_available"]:
            out["account"]["password"], out["account"]["password_shown"] = classic["password"], True
        wg = self.details.snapshot(db, customer, group, allowed, "wireguard")
        servers = []
        for peer in wg["items"]:
            if peer["status"] != "ok" or not peer["enabled"] or "wireguard" not in allowed:
                continue
            for i, p in enumerate(peer["profiles"]):
                if p["state"] != "enabled":
                    continue                                                           # the peer exists but this router has not confirmed it: a config for it would not connect yet
                servers.append({"index": len(servers), "name": p["name"], "endpoint": p["endpoint"], "address": peer["address"], "state": p["state"],
                                "config": p["config"], "qr_png_base64": p["qr_png_base64"]})
        if servers:
            out["wireguard"] = {"servers": servers}
            shown.append("wireguard")
        proxy = self.details.snapshot(db, customer, group, allowed, "proxy")
        links = [{"protocol": i["protocol"], "server": i["panel"], "link": i["link"], "qr_png_base64": i["qr_png_base64"]} for i in proxy["items"] if i["link"] and i["ready"]]
        if links:
            out["proxy"] = {"items": links, "subscription_path": proxy["subscription_path"]}
            shown += sorted({i["protocol"] for i in links})
        if status == "active":                                                          # attached by an administrator: offered only while the subscription allows managed services
            out["attached"] = [{"id": c["id"], "protocol": c["protocol"], "name": c["name"], "text": c["text"], "qr": c["qr"]} for c in self._attached(db, customer)]
        from ng.clientapi.delivery import ssh_items
        out["ssh"] = [{"label": item["label"], "host": item["host"], "port": item["port"], "username": item["username"]}
                      for item in ssh_items(db, self.secrets, customer, allowed) if item["state"] == "READY"]
        if out["ssh"] and reveal and classic["password_available"]:
            out["account"]["password"], out["account"]["password_shown"] = classic["password"], True
        out["preparing"] = self._preparing(customer, allowed, out)
        from ng.clientapi import android_release
        out["app"] = {"android": "/api/download/android/latest" if android_release.primary() else None}      # item 18: the app download; "Add to app" uses the page's own link (item 17)
        out["guides"] = guide_registry.public_for(db, shown)                           # the Owner's apps and tutorials, only for protocols the customer actually has
        return out
