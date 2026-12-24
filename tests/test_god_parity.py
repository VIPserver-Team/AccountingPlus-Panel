"""GOD administrators are Owner-equivalent for customer, ISP/reseller and VPN-configuration management (Owner directive 2026-11-20).

Every operation below is run twice, each time on its own fresh objects: once by the Owner and once by a GOD administrator (an ordinary `reseller_admin` row that holds the GOD grant and a single
read grant of its own), on customers/ISPs/administrators that belong to a SUBORDINATE ISP whose administrator holds none of the permissions involved. The two answers must match.
The only differences allowed are the narrow identity invariants (the Owner's own login, granting GOD): those are asserted separately, as refusals for the GOD."""
import base64

import pytest

from test_advanced_search import GB, Shop

VLESS = "vless://11111111-2222-3333-4444-555555555555@parity.invalid:443?security=tls&type=ws&host=parity.invalid&path=%2F&sni=parity.invalid#parity"
KEY = base64.b64encode(b"k" * 32).decode()
WG = f"[Interface]\nPrivateKey = {KEY}\nAddress = 10.66.0.9/32\n\n[Peer]\nPublicKey = {base64.b64encode(b'p' * 32).decode()}\nAllowedIPs = 0.0.0.0/0\nEndpoint = parity.invalid:51820\n"
SUBSCRIPTION = "https://sub.parity.invalid/api/v1/s/token123"
SSTP = '{"kind": "sstp", "server": "sstp.parity.invalid", "port": 443, "username": "u", "password": "p"}'
IKEV2 = '{"kind": "ikev2", "server": "ike.parity.invalid", "username": "u", "password": "p"}'
OVPN = "client\ndev tun\nproto udp\nremote parity.invalid 1194\nnobind\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n"


@pytest.fixture()
def shop(tmp_path):
    return Shop(tmp_path)


class Cast:
    """The Owner, a GOD, a subordinate ISP administrator with read grants only, and an administrator of an unrelated branch."""

    def __init__(self, shop, under_owner=False):
        self.shop = shop
        self.owner = shop.owner
        # the GOD lives in its own ISP (like RaminTorkaman) and has one read grant of its own: GOD must not depend on anything it was given besides the grant.
        # `under_owner` gives it the Owner's login as its parent administrator, exactly as RaminTorkaman is recorded on production.
        parent = shop.db(lambda db: db.scalar(__import__("sqlalchemy").select(__import__("ng.models", fromlist=["Admin"]).Admin.id).where(__import__("ng.models", fromlist=["Admin"]).Admin.username == "owner"))) if under_owner else None
        self.god_id = shop.http.post("/api/admins", headers=shop.owner, json={"username": "godly", "password": "password", "role": "reseller_admin", "reseller_id": shop.sina,
                                                                              "parent_admin_id": parent, "grants": [{"name": "customers.read"}]}).json()["id"]
        assert shop.http.post(f"/api/admins/{self.god_id}/god", headers=shop.owner, json={"enabled": True}).json()["god"] is True
        self.god = shop.login("godly")
        # the subordinate: administers Hossein's ISP, may read and nothing else
        self.sub = shop.admin("subordinate", shop.hossein, ["customers.read", "groups.read", "resellers.read"])
        self.sub_id = shop.db(lambda db: db.scalar(__import__("sqlalchemy").select(__import__("ng.models", fromlist=["Admin"]).Admin.id).where(__import__("ng.models", fromlist=["Admin"]).Admin.username == "subordinate")))
        self.limited = shop.admin("limited", shop.alien, ["customers.read"])
        self._n = 0

    def n(self):
        self._n += 1
        return self._n

    def customer(self, isp=None, group=None):
        return self.shop.customer(f"par{self.n():03d}", isp=isp or self.shop.hossein, group=group)

    def admin_row(self, isp=None):
        made = self.shop.http.post("/api/admins", headers=self.owner, json={"username": f"under{self.n():03d}", "password": "password", "role": "reseller_admin",
                                                                            "reseller_id": isp or self.shop.hossein, "grants": [{"name": "customers.read"}]})
        assert made.status_code == 200, made.text
        return made.json()["id"]

    def isp(self, parent=None):
        made = self.shop.http.post("/api/resellers", headers=self.owner, json={"name": f"Branch{self.n():03d}", "parent_id": parent or self.shop.hossein, "max_session_cap": 4,
                                                                               "allowed_protocols": ["sstp"]})
        assert made.status_code == 200, made.text
        return made.json()["id"]


def call(shop, headers, method, path, **kw):
    r = getattr(shop.http, method)(path, headers=headers, **kw)
    try:
        body = r.json()
    except Exception:
        body = None
    detail = body.get("detail") if isinstance(body, dict) else None
    return r.status_code, (detail if isinstance(detail, str) else None), body


def confirm_password(shop, headers, password):
    assert shop.http.post("/api/me/confirm-password", headers=headers, json={"password": password}).status_code == 200


# ---- each operation: fn(shop, cast, headers, password) -> (status, detail) ----------------------------------------------------------------------------------------------

def simple(method, path, body=None, make="customer"):
    def fn(shop, cast, headers, password):
        ident = getattr(cast, make)() if make else None
        kw = {} if body is None else {"json": body(cast, ident) if callable(body) else body}
        status, detail, _ = call(shop, headers, method, path.format(id=ident, **{}), **kw)
        return status, detail
    return fn


def advanced_preview(action, **params):
    def fn(shop, cast, headers, password):
        ident = cast.customer()
        made = call(shop, headers, "post", "/api/customers/advanced/selection", json={"ids": [ident]})
        if made[0] != 200:
            return made[0], made[1]                                                  # the selection itself is refused: an object the administrator cannot see is never selectable
        sel = made[2].get("id")
        status, detail, _ = call(shop, headers, "post", "/api/customers/advanced/bulk/preview", json={"selection_id": sel, "action": action,
                                                                                                    "params": params(cast) if callable(params) else params})
        return status, detail
    return fn


def advanced_job(action, **params):
    def fn(shop, cast, headers, password):
        ident = cast.customer()
        made = call(shop, headers, "post", "/api/customers/advanced/selection", json={"ids": [ident]})
        if made[0] != 200:
            return made[0], made[1]
        sel = made[2].get("id")
        confirm_password(shop, headers, password)
        plan = call(shop, headers, "post", "/api/customers/advanced/bulk/preview", json={"selection_id": sel, "action": action, "params": params})
        if plan[0] != 200:
            return plan[0], plan[1]
        status, detail, body = call(shop, headers, "post", "/api/customers/advanced/bulk/jobs", json={"selection_id": sel, "action": action, "params": params, "confirm": True,
                                                                                                    "phrase": plan[2].get("phrase")})
        return status, detail or (body or {}).get("status")
    return fn


def configs(fn_text):
    def fn(shop, cast, headers, password):
        ident = cast.customer()
        status, detail, body = call(shop, headers, "post", f"/api/customers/{ident}/configs", json={"text": fn_text, "name": "parity"})
        if status != 200:
            return status, detail
        cid = body["id"]
        reveal = call(shop, headers, "get", f"/api/customers/{ident}/configs/{cid}/text")
        edited = call(shop, headers, "post", f"/api/customers/{ident}/configs/{cid}", json={"name": "renamed"})
        removed = call(shop, headers, "delete", f"/api/customers/{ident}/configs/{cid}")
        return (status, reveal[0], edited[0], removed[0]), None
    return fn


def admin_op(method, path, body):
    def fn(shop, cast, headers, password):
        target = cast.admin_row()
        status, detail, _ = call(shop, headers, method, path.format(id=target), json=body(cast, target) if callable(body) else body)
        return status, detail
    return fn


def isp_op(method, path, body, parent=True):
    def fn(shop, cast, headers, password):
        branch = cast.isp()
        status, detail, _ = call(shop, headers, method, path.format(id=branch), json=body(cast, branch) if callable(body) else body)
        return status, detail
    return fn


OPERATIONS = {
    # customers: reading and editing
    "view_customer": simple("get", "/api/customers/{id}"),
    "edit_group": simple("post", "/api/customers/{id}", lambda cast, i: {"group_id": cast.shop.basic}),
    "edit_quota": simple("post", "/api/customers/{id}", {"traffic_quota_bytes": 5 * GB}),
    "disable_customer": simple("post", "/api/customers/{id}/disable"),
    "change_password": simple("post", "/api/customers/{id}/password", {"password": "a-new-password-1"}),
    "reveal_credentials": simple("post", "/api/customers/credentials", lambda cast, i: {"ids": [i]}),
    "portal_link": simple("post", "/api/customers/{id}/portal-link", {}),
    "dependencies": simple("get", "/api/customers/{id}/dependencies"),
    "provision": simple("post", "/api/customers/{id}/provision"),
    # customers: removal and transfer
    "archive_customer": simple("post", "/api/customers/{id}/archive", {"reason": "parity", "confirm": True}),
    "purge_customer": simple("post", "/api/customers/{id}/purge", {"confirm": True}),
    "bulk_delete_confirmed": simple("post", "/api/customers/delete", lambda cast, i: {"ids": [i], "confirm": True}),
    "bulk_reassign_preview": simple("post", "/api/customers/bulk/reassign", lambda cast, i: {"ids": [i], "reseller_id": cast.shop.sina, "group_id": cast.shop.vip, "preview": True}),
    "bulk_reassign_confirmed": simple("post", "/api/customers/bulk/reassign", lambda cast, i: {"ids": [i], "reseller_id": cast.shop.sina, "group_id": cast.shop.vip, "confirm": True}),
    # Customer Search bulk jobs
    "adv_preview_change_group": advanced_preview("change_group", group_id=None),
    "adv_preview_transfer_isp": advanced_preview("transfer_isp", reseller_id=None),
    "adv_preview_disable": advanced_preview("disable"),
    "adv_preview_archive": advanced_preview("archive"),
    "adv_preview_delete": advanced_preview("delete"),
    "adv_preview_retry_provisioning": advanced_preview("retry_provisioning"),
    "adv_job_disable": advanced_job("disable"),
    "adv_job_delete": advanced_job("delete"),
    # VPN configuration attachments
    "configs_vless": configs(VLESS),
    "configs_wireguard": configs(WG),
    "configs_openvpn": configs(OVPN),
    "configs_subscription": configs(SUBSCRIPTION),
    "configs_sstp": configs(SSTP),
    "configs_ikev2": configs(IKEV2),
    "config_list": simple("get", "/api/customers/{id}/configs"),
    # administrators of a subordinate ISP
    "create_subordinate_admin": lambda shop, cast, headers, password: call(shop, headers, "post", "/api/admins", json={"username": f"made{cast.n():03d}", "password": "password", "role": "reseller_admin",
                                                                                                                       "reseller_id": shop.hossein, "grants": [{"name": "customers.read"}]})[:2],
    "disable_subordinate_admin": admin_op("post", "/api/admins/{id}", {"status": "disabled"}),
    "reparent_subordinate_admin": admin_op("post", "/api/admins/{id}", lambda cast, target: {"parent_admin_id": cast.sub_id}),
    "replace_subordinate_grants": admin_op("post", "/api/admins/{id}/grants", {"grants": [{"name": "customers.read"}, {"name": "customers.config.manage"}]}),
    "delete_subordinate_admin": admin_op("post", "/api/admins/{id}/delete", {}),
    # ISPs
    "create_isp": lambda shop, cast, headers, password: call(shop, headers, "post", "/api/resellers", json={"name": f"New{cast.n():03d}", "parent_id": shop.hossein, "max_session_cap": 4,
                                                                                                           "allowed_protocols": ["sstp"]})[:2],
    "rename_isp": isp_op("post", "/api/resellers/{id}", lambda cast, branch: {"name": f"Renamed{cast.n():03d}"}),
    "move_isp": isp_op("post", "/api/resellers/{id}", lambda cast, branch: {"parent_id": cast.shop.sina}),
    "isp_delete_preview": isp_op("post", "/api/isps/{id}/delete-preview", {}),
    "isp_delete": isp_op("post", "/api/isps/{id}/delete", {"confirm": True}),
    # groups
    "edit_group_definition": lambda shop, cast, headers, password: call(shop, headers, "post", f"/api/groups/{shop.private}", json={"description": f"edited {cast.n()}"})[:2],
}


def outcomes(shop, cast):
    table = {}
    for name, fn in OPERATIONS.items():
        table[name] = {"owner": fn(shop, cast, cast.owner, "owner-password"), "god": fn(shop, cast, cast.god, "password")}
    return table


def test_a_god_administrator_gets_the_same_answers_as_the_owner_on_a_subordinates_objects(shop):
    cast = Cast(shop)
    table = outcomes(shop, cast)
    differing = {name: pair for name, pair in table.items() if pair["owner"] != pair["god"]}
    for name, pair in sorted(table.items()):
        print(f"{'DIFF' if name in differing else 'same'} {name:34} owner={pair['owner']} god={pair['god']}")
    assert not differing, differing


def test_a_god_hands_on_god_like_the_administrator_but_the_main_account_and_itself_stay_protected(shop):
    """BUG-012 (Owner, 2026-12-13): GOD equals the Administrator, granting GOD included. A GOD never changes its own GOD, never touches the main Administrator,
    and an ordinary administrator, even one allowed to edit permissions, never grants GOD."""
    cast = Cast(shop)
    other = cast.admin_row(isp=shop.sina)
    owner_id = shop.db(lambda db: db.scalar(__import__("sqlalchemy").select(__import__("ng.models", fromlist=["Admin"]).Admin.id).where(__import__("ng.models", fromlist=["Admin"]).Admin.username == "owner")))
    assert call(shop, cast.god, "post", f"/api/admins/{other}/god", json={"enabled": True})[0] == 200                    # a GOD hands on GOD
    assert call(shop, cast.god, "post", f"/api/admins/{other}/god", json={"enabled": False})[0] == 200
    assert call(shop, cast.god, "post", f"/api/admins/{cast.god_id}/god", json={"enabled": False})[0] == 403             # never its own
    assert call(shop, cast.god, "post", f"/api/admins/{owner_id}/god", json={"enabled": False})[0] in (400, 403)         # never the main Administrator
    grantor = shop.admin("grantor", shop.hossein, ["admins.read", "admins.permissions", "customers.read"])
    under = cast.admin_row(isp=shop.hossein)
    assert call(shop, grantor, "post", f"/api/admins/{under}/god", json={"enabled": True})[0] == 403                   # an ordinary administrator never grants GOD
    assert call(shop, grantor, "post", f"/api/admins/{under}/grants", json={"grants": [{"name": "GOD", "value": ""}]})[0] == 403
    assert call(shop, cast.god, "post", f"/api/admins/{owner_id}", json={"status": "disabled"})[0] in (400, 403)          # the Owner's login is protected
    assert call(shop, cast.god, "post", f"/api/admins/{owner_id}", json={"parent_admin_id": other})[0] in (400, 403)
    assert call(shop, cast.god, "post", f"/api/admins/{owner_id}/delete", json={})[0] in (400, 403)


def test_an_administrator_cycle_is_refused_even_for_a_god(shop):
    cast = Cast(shop)
    parent, child = cast.admin_row(), cast.admin_row()
    assert call(shop, cast.god, "post", f"/api/admins/{child}", json={"parent_admin_id": parent})[0] == 200
    refused = call(shop, cast.god, "post", f"/api/admins/{parent}", json={"parent_admin_id": child})
    assert refused[0] in (400, 403), refused
    assert call(shop, cast.god, "post", f"/api/admins/{parent}", json={"parent_admin_id": parent})[0] in (400, 403)


def test_ordinary_administrators_gain_nothing_from_a_gods_existence(shop):
    cast = Cast(shop)
    # even an administrator holding every customer permission by name is not a GOD: deletion, ISP moves and configuration management stay refused where they were
    rich = shop.admin("rich", shop.hossein, ["customers.read", "customers.write", "customers.archive", "customers.transfer", "customers.config.manage", "groups.read", "resellers.read"])
    for name in ("purge_customer", "bulk_delete_confirmed", "bulk_reassign_confirmed", "adv_preview_delete"):
        status, detail = OPERATIONS[name](shop, cast, rich, "password")
        assert status == 403 and detail in ("owner_only", "permission", "out_of_scope"), (name, status, detail)
    for name in ("configs_vless", "create_isp", "isp_delete", "move_isp", "delete_subordinate_admin"):
        status, detail = OPERATIONS[name](shop, cast, cast.sub, "password")                  # the subordinate with read grants only
        assert (status[0] if isinstance(status, tuple) else status) in (400, 403), (name, status, detail)
    # an administrator of an unrelated branch cannot reach another branch's customers at all
    for name in ("view_customer", "edit_group", "config_list", "configs_vless", "purge_customer", "adv_preview_disable"):
        status, detail = OPERATIONS[name](shop, cast, cast.limited, "password")
        assert (status[0] if isinstance(status, tuple) else status) in (403, 404), (name, status, detail)


def test_a_god_deletes_and_transfers_what_a_subordinate_may_not_and_the_ledger_is_untouched(shop):
    from sqlalchemy import func, select
    from ng.models import AuditEvent, Customer, WalletLedger
    cast = Cast(shop)
    ledger = lambda: shop.db(lambda db: db.scalar(select(func.count()).select_from(WalletLedger)))
    before = ledger()
    doomed, moved = cast.customer(), cast.customer()
    assert call(shop, cast.sub, "post", "/api/customers/delete", json={"ids": [doomed], "confirm": True})[0] == 403               # the subordinate cannot
    assert call(shop, cast.god, "post", "/api/customers/delete", json={"ids": [doomed], "confirm": True})[0] == 200               # the GOD can
    assert shop.db(lambda db: db.get(Customer, doomed)) is None
    assert call(shop, cast.sub, "post", "/api/customers/bulk/reassign", json={"ids": [moved], "reseller_id": shop.sina, "group_id": shop.vip, "confirm": True})[0] == 403
    done = call(shop, cast.god, "post", "/api/customers/bulk/reassign", json={"ids": [moved], "reseller_id": shop.sina, "group_id": shop.vip, "confirm": True})
    assert done[0] == 200 and shop.db(lambda db: db.get(Customer, moved).reseller_id) == shop.sina
    assert ledger() == before                                                                                                   # nothing financial was rewritten
    actions = {row for row in shop.db(lambda db: list(db.scalars(select(AuditEvent.action).where(AuditEvent.actor_id == cast.god_id))))}
    assert "customer.delete_done" in actions                                                                                    # attributed to the acting GOD, not to the subordinate


def test_a_god_recorded_like_ramintorkaman_with_the_owner_as_parent_gets_the_same_answers(shop):
    cast = Cast(shop, under_owner=True)
    assert call(shop, cast.god, "get", "/api/me")[2]["god"] is True
    table = outcomes(shop, cast)
    differing = {name: pair for name, pair in table.items() if pair["owner"] != pair["god"]}
    assert not differing, differing


def test_a_god_manages_the_money_switches_like_the_administrator(shop):
    """Item 10 (Owner, 2026-12-14): the currency, Wallet and Auto-Charge switches belong to the Administrator and to a GOD; an ordinary administrator stays refused."""
    cast = Cast(shop)
    status, _detail, body = call(shop, cast.god, "post", "/api/money/settings", json={"currency": "IRT", "writes_enabled": True, "charging_enabled": True})
    assert status == 200 and body["writes_enabled"] is True and body["charging_enabled"] is True
    status, _detail, body = call(shop, cast.god, "post", "/api/money/settings", json={"writes_enabled": False})
    assert status == 200 and body["writes_enabled"] is False and body["charging_enabled"] is False
    plain = shop.admin("plainmoney", shop.hossein, ["wallet.read", "wallet.adjust"])
    assert call(shop, plain, "post", "/api/money/settings", json={"writes_enabled": True})[0] == 403
