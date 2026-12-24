"""The configuration permissions and the customer's ONE personal link: what an administrator may see, download, share and revoke, and what the customer's own page shows (live, never a
stored copy), refuses and logs. Synthetic customers, fake routers and a fake panel only; nothing here talks to a real router, panel or Telegram."""
import json
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from ng.migrate import migrate
from ng.models import Admin, AdminGrant, AuditEvent, Customer, CustomerLink, RasAssignment, WalletLedger, WgPeer
from ng.timeutil import utcnow
from test_client_api import SERVICES, TEMPLATE, World as AppWorld
from test_customer_one_click_delete import World as ServiceWorld
from test_customer_service_details import counts

FRAGMENT = "/c#"



@pytest.fixture(autouse=True)
def _issued_by_hand(monkeypatch):
    """These tests cover the link an administrator issues, copies, regenerates or protects with a code (still the flow for any customer whose link was taken back).
    Automatic links (BUG-019) are switched off here and covered by tests/test_personal_link_auto.py."""
    monkeypatch.setattr("ng.portal.links.auto_link", lambda *args, **kwargs: False)

@pytest.fixture()
def svc(monkeypatch):
    return ServiceWorld()


@pytest.fixture()
def classic(tmp_path):
    world = AppWorld(tmp_path)
    assert world.configure(enabled=True).status_code == 200
    return world


def admin(world, name, grants=(), isp=None):
    """A restricted administrator of an ISP holding exactly `grants` (plus the read right every customer view needs)."""
    directory = world.app.state.directory
    directory.create_admin(name, name + "-pw", "reseller_admin", isp or getattr(world, "isp", None) or world.reseller)
    with world.app.state.sessions() as db:
        ident = db.scalar(select(Admin.id).where(Admin.username == name))
    token = owner_headers(world)["Authorization"].split()[1]
    owner = directory.actor(token)
    for grant in ("customers.read", *grants):
        directory.grant_permission(owner, ident, grant)
    login = world.http.post("/api/login", json={"username": name, "password": name + "-pw"}).json()["token"]
    return {"Authorization": "Bearer " + login}


def owner_headers(world):
    return getattr(world, "admin", None) or world.auth


def issue(world, customer, headers=None, **body):
    return world.http.post(f"/api/customers/{customer['id'] if isinstance(customer, dict) else customer}/portal-link", headers=headers or owner_headers(world), json=body)


def token_of(made):
    assert made.status_code == 200, made.text
    path = made.json()["path"]
    assert path.startswith(FRAGMENT)
    return path[len(FRAGMENT):]


def open_page(world, token, code=None, ip="198.51.100.10"):
    return world.http.post("/api/portal/open", json={"token": token, "code": code}, headers={"x-forwarded-for": ip})


def audit(world):
    return world.http.get("/api/audit", headers=owner_headers(world), params={"limit": 200}).json()["items"]


# ------------------------------------------------------------------------------------------------------------------ the page: one link, every provisioned service


def test_one_personal_page_shows_the_account_and_every_provisioned_service_live(svc):
    alice = svc.customer("alice", wireguard=True, panels=(0, 1), protocols=("vless", "vmess", "trojan", "shadowsocks"))
    before = counts(svc)
    token = token_of(issue(svc, alice))
    page = open_page(svc, token)
    assert page.status_code == 200
    for header, value in (("cache-control", "no-store, private"), ("x-robots-tag", "noindex, nofollow, noarchive"), ("referrer-policy", "no-referrer")):
        assert page.headers[header] == value
    body = page.json()
    assert (body["account"]["username"], body["account"]["status"], body["usable"]) == ("alice", "active", True)
    assert body["account"]["group"] == "Lab" and body["account"]["isp"] == "Lab" and set(body["account"]["services"]) == {"wireguard", "proxy"}
    servers = body["wireguard"]["servers"]
    assert {s["name"] for s in servers} == {"r1", "r2"} and all("[Interface]" in s["config"] and s["qr_png_base64"] for s in servers)           # two servers, a QR each
    got = {(i["server"], i["protocol"]) for i in body["proxy"]["items"]}
    assert got == {(p, proto) for p in ("p1", "p2") for proto in ("vless", "vmess", "trojan", "shadowsocks")}                                  # every protocol that exists, nothing else
    assert all(i["link"] and i["qr_png_base64"] for i in body["proxy"]["items"])
    text = page.text
    for hidden in ("peer_id", "assignment_id", "customer_id", "balance", "wallet", "secret_ref", "token_hash"):
        assert hidden not in text                                                                                                              # no internal id, no money, no secret reference
    assert counts(svc) == before                                                                                                               # looking changed nothing: no key, peer, subscription or account


def test_a_service_added_or_removed_later_shows_on_the_same_link_and_nothing_is_stored(svc):
    alice = svc.customer("alice", wireguard=True, panels=(0,), protocols=("vless", "vmess"))
    token = token_of(issue(svc, alice))
    first = open_page(svc, token).json()
    assert len(first["proxy"]["items"]) == 2 and first["wireguard"]
    with svc.app.state.sessions() as db:                                                         # the Owner takes one protocol off the panel and disables the WireGuard peer
        db.scalar(select(RasAssignment).where(RasAssignment.customer_id == alice["id"], RasAssignment.protocol == "vmess")).sync_state = "removed"
        db.scalar(select(WgPeer).where(WgPeer.customer_id == alice["id"])).enabled = 0
        db.commit()
    later = open_page(svc, token).json()
    assert [i["protocol"] for i in later["proxy"]["items"]] == ["vless"] and later["wireguard"] is None                       # the same link shows what exists NOW
    with svc.app.state.sessions() as db:
        db.scalar(select(RasAssignment).where(RasAssignment.customer_id == alice["id"], RasAssignment.protocol == "vmess")).sync_state = "synced"
        db.scalar(select(WgPeer).where(WgPeer.customer_id == alice["id"])).enabled = 1
        db.commit()
    assert len(open_page(svc, token).json()["proxy"]["items"]) == 2 and open_page(svc, token).json()["wireguard"]
    with svc.app.state.sessions() as db:                                                         # the link row holds a token and options only: no copy of any configuration
        columns = {c.name for c in CustomerLink.__table__.columns}
    assert columns == {"id", "customer_id", "token_hash", "secret_ref", "created_by", "created_at", "expires_at", "revoked_at", "revoked_by", "show_password", "code_hash",
                       "code_failures", "last_access_at", "access_count"}


def test_a_customer_without_any_configuration_gets_an_honest_page(svc):
    bob = svc.customer("bob")
    body = open_page(svc, token_of(issue(svc, bob))).json()
    assert body["account"]["username"] == "bob" and body["usable"] is True
    assert body["classic"] is None and body["wireguard"] is None and body["proxy"] is None                      # nothing is invented as usable


def test_a_disabled_customer_is_told_so_and_is_offered_nothing(svc):
    alice = svc.customer("alice", wireguard=True, panels=(0,), protocols=("vless",))
    token = token_of(issue(svc, alice))
    with svc.app.state.sessions() as db:
        db.get(Customer, alice["id"]).status = "disabled"
        db.commit()
    body = open_page(svc, token).json()
    assert body["usable"] is False and body["account"]["status"] != "active" and body["account"]["services"] == []
    assert body["wireguard"] is None and body["proxy"] is None and body["classic"] is None
    assert open_page(svc, token).status_code == 200                                                              # the page still explains; it just offers nothing


# ------------------------------------------------------------------------------------------------------------------ Classic VPN, passwords, the shared key


def test_the_classic_section_shows_servers_instructions_and_a_password_only_when_the_owner_allowed_it(classic):
    world = classic
    alice = world.customer("alice", password="Pa55-word")
    ident = alice if isinstance(alice, str) else alice["id"] if isinstance(alice, dict) else alice.id
    hidden = open_page(world, token_of(issue(world, ident))).json()
    assert hidden["classic"] and {i["protocol"] for i in hidden["classic"]["items"]} == {"sstp", "l2tp", "ikev2", "openvpn"}
    assert hidden["account"]["password"] is None and hidden["account"]["password_shown"] is False and hidden["classic"]["password_hidden"] is True
    assert all(i["psk"] is None for i in hidden["classic"]["items"]) and "Pa55-word" not in json.dumps(hidden)
    shown = open_page(world, token_of(issue(world, ident, show_password=True, regenerate=True))).json()
    assert shown["account"]["password"] == "Pa55-word" and shown["account"]["password_shown"] is True
    assert next(i for i in shown["classic"]["items"] if i["protocol"] == "l2tp")["psk"]                          # the shared key too, with the same explicit permission
    assert all(i["steps"] for i in shown["classic"]["items"])
    # the administrator's popup never carries the shared key
    popup = world.http.get(f"/api/customers/{ident}/service-details/classic_vpn", headers=world.admin)
    assert "synthetic-psk-value" not in popup.text and popup.json()["password"] == "Pa55-word"


def test_a_changed_password_shows_as_it_is_now(classic):
    world = classic
    alice = world.customer("alice", password="Old-pass1")
    ident = alice if isinstance(alice, str) else alice["id"] if isinstance(alice, dict) else alice.id
    token = token_of(issue(world, ident, show_password=True))
    assert open_page(world, token).json()["account"]["password"] == "Old-pass1"
    assert world.http.post(f"/api/customers/{ident}/password", headers=world.admin, json={"password": "New-pass2"}).status_code == 200
    assert open_page(world, token).json()["account"]["password"] == "New-pass2"                                  # never a stale copy


def test_the_openvpn_profile_is_the_owners_file_without_the_customers_password(classic):
    world = classic
    alice = world.customer("alice", password="Pa55-word")
    ident = alice if isinstance(alice, str) else alice["id"] if isinstance(alice, dict) else alice.id
    token = token_of(issue(world, ident, show_password=True))
    got = world.http.post("/api/portal/openvpn", json={"token": token, "code": None})
    assert got.status_code == 200 and "attachment" in got.headers["content-disposition"] and got.headers["cache-control"].startswith("no-store")
    assert "remote vpn.example.test 1194" in got.text and "Pa55-word" not in got.text and "<ca>" in got.text
    admin_file = world.http.get(f"/api/customers/{ident}/config-file", headers=world.admin, params={"kind": "openvpn"})
    assert admin_file.status_code == 200 and admin_file.text == got.text


# ------------------------------------------------------------------------------------------------------------------ link lifecycle and refusal


def test_copy_regenerate_revoke_expire_and_unknown_links_all_behave_and_look_alike(svc):
    alice = svc.customer("alice", wireguard=True)
    first = issue(svc, alice)
    token = token_of(first)
    assert first.json()["created"] is True and first.json()["code"] is None
    again = issue(svc, alice)
    assert token_of(again) == token and again.json()["created"] is False                                        # "copy": the same link, no new one
    status = svc.http.get(f"/api/customers/{alice['id']}/portal-link", headers=svc.auth).json()
    assert status["exists"] and status["path"] == FRAGMENT + token
    fresh = token_of(issue(svc, alice, regenerate=True))
    assert fresh != token and open_page(svc, token).status_code == 404 and open_page(svc, fresh).status_code == 200      # the old one stops at once
    revoked = svc.http.post(f"/api/customers/{alice['id']}/portal-link/revoke", headers=svc.auth)
    assert revoked.status_code == 200 and revoked.json()["exists"] is False
    gone, unknown, never = open_page(svc, fresh), open_page(svc, "x" * 43), open_page(svc, "")
    assert gone.status_code == unknown.status_code == never.status_code == 404
    assert gone.json() == unknown.json() == never.json() == {"detail": "not_found"}                              # nobody learns which
    short = token_of(issue(svc, alice, expires_days=1))
    with svc.app.state.sessions() as db:
        db.scalar(select(CustomerLink).where(CustomerLink.revoked_at.is_(None))).expires_at = utcnow() - timedelta(minutes=1)
        db.commit()
    assert open_page(svc, short).status_code == 404 and svc.http.get(f"/api/customers/{alice['id']}/portal-link", headers=svc.auth).json()["exists"] is False
    for bad in (0, -1, 4000, "x"):
        assert issue(svc, alice, expires_days=bad).status_code in {400, 422}, bad
    assert issue(svc, alice, expires_days=None).json()["expires_at"] is None                                   # an explicit "no expiry"


def test_deleting_the_customer_deletes_its_link_at_once(svc):
    alice = svc.customer("alice", wireguard=True)
    token = token_of(issue(svc, alice))
    assert open_page(svc, token).status_code == 200
    assert svc.delete(alice).status_code == 200
    assert svc.gone(alice) and open_page(svc, token).status_code == 404
    with svc.app.state.sessions() as db:
        assert db.scalar(select(func.count()).select_from(CustomerLink)) == 0


def test_the_token_is_random_hashed_sealed_and_in_no_audit_row_or_url(svc):
    alice = svc.customer("alice")
    first, second = token_of(issue(svc, alice)), token_of(issue(svc, svc.customer("bob")))
    assert first != second and len(first) >= 40 and first.isascii() and not first.startswith("alice")
    open_page(svc, first)
    with svc.app.state.sessions() as db:
        row = db.scalar(select(CustomerLink).where(CustomerLink.customer_id == alice["id"]))
        assert row.token_hash != first and len(row.token_hash) == 64 and row.secret_ref and first not in (row.secret_ref + row.token_hash)
        trail = json.dumps([[e.action, e.detail] for e in db.scalars(select(AuditEvent)).all()])
    assert first not in trail and "customer.link.create" in trail and "customer.link.access" in trail
    assert "alice" not in first and "pw-alice" not in first                                                      # nothing about the customer is inside the link


def test_access_codes_are_hashed_shown_once_checked_and_limited(svc):
    alice = svc.customer("alice", wireguard=True)
    made = issue(svc, alice, require_code=True)
    token, code = token_of(made), made.json()["code"]
    assert code and len(code) == 6 and code.isdigit()
    assert issue(svc, alice).json()["code"] is None                                                              # shown once, never repeated
    with svc.app.state.sessions() as db:
        assert db.scalar(select(CustomerLink).where(CustomerLink.customer_id == alice["id"])).code_hash.startswith("$argon2")
    assert open_page(svc, token).status_code == 403 and open_page(svc, token).json()["detail"] == "code_required"
    wrong = "000000" if code != "000000" else "111111"
    assert open_page(svc, token, wrong).json()["detail"] == "code_invalid"
    assert open_page(svc, token, code).status_code == 200
    for _ in range(6):
        open_page(svc, token, wrong, ip="203.0.113.9")
    assert open_page(svc, token, code, ip="203.0.113.9").status_code == 429                                      # too many wrong codes: wait, even with the right one


def test_calls_are_rate_limited_per_address_and_wrong_tokens_lock_the_address(svc):
    alice = svc.customer("alice")
    token = token_of(issue(svc, alice))
    for i in range(10):
        assert open_page(svc, f"wrong-token-{i:02d}-" + "z" * 24, ip="192.0.2.50").status_code == 404
    assert open_page(svc, token, ip="192.0.2.50").status_code == 429                                              # ten wrong tokens: that address waits
    assert open_page(svc, token, ip="192.0.2.51").status_code == 200                                              # another address is unaffected
    flood = [open_page(svc, token, ip="192.0.2.60").status_code for _ in range(130)]
    assert flood[:120] == [200] * 120 and 429 in flood[120:]


# ------------------------------------------------------------------------------------------------------------------ who may do what (enforced on the server)


def test_without_config_view_nothing_about_a_configuration_is_returned(svc):
    alice = svc.customer("alice", wireguard=True, panels=(0,), protocols=("vless",))
    nobody = admin(svc, "nobody")
    for service in ("wireguard", "proxy", "classic_vpn"):
        assert svc.http.get(f"/api/customers/{alice['id']}/service-details/{service}", headers=nobody).status_code == 403
    assert svc.http.get(f"/api/customers/{alice['id']}/config-file", headers=nobody, params={"kind": "wireguard"}).status_code == 403
    assert svc.http.get(f"/api/customers/{alice['id']}/portal-link", headers=nobody).status_code == 403
    assert issue(svc, alice, headers=nobody).status_code == 403


def test_view_download_share_revoke_and_password_are_five_separate_decisions(svc):
    alice = svc.customer("alice", wireguard=True, panels=(0,), protocols=("vless",))
    get = lambda who, path, **q: svc.http.get(f"/api/customers/{alice['id']}/{path}", headers=who, params=q)
    viewer = admin(svc, "viewer", ["customers.config.view"])
    popup = get(viewer, "service-details/wireguard")
    assert popup.status_code == 200 and popup.json()["can"] == {"download": False, "password": False}
    assert get(viewer, "service-details/classic_vpn").json()["password"] is None                                    # metadata yes, the password no
    assert get(viewer, "config-file", kind="wireguard").status_code == 403                                          # viewing is not being given the file
    downloader = admin(svc, "downloader", ["customers.config.view", "customers.config.download"])
    got = get(downloader, "config-file", kind="wireguard", index=1)
    assert got.status_code == 200 and "[Interface]" in got.text and "attachment" in got.headers["content-disposition"] and "alice-r2.conf" in got.headers["content-disposition"]
    assert get(downloader, "config-file", kind="wireguard", index=9).status_code == 400
    assert get(downloader, "config-file", kind="openvpn").status_code == 400                                        # this customer has no such profile
    assert get(viewer, "portal-link").status_code == 403 and issue(svc, alice, headers=viewer).status_code == 403
    sharer = admin(svc, "sharer", ["customers.config.share"])
    made = issue(svc, alice, headers=sharer)
    assert made.status_code == 200 and made.json()["can"] == {"share": True, "revoke": False, "password": False}
    assert issue(svc, alice, headers=sharer, regenerate=True).status_code == 403                                    # replacing a link needs the revoke permission too
    assert svc.http.post(f"/api/customers/{alice['id']}/portal-link/revoke", headers=sharer).status_code == 403
    assert issue(svc, alice, headers=sharer, show_password=True, regenerate=False).json()["created"] is False        # copying an existing link needs only share
    revoker = admin(svc, "revoker", ["customers.config.revoke"])
    assert get(revoker, "portal-link").json()["exists"] is True and "path" not in get(revoker, "portal-link").json()   # may see the state, not the link itself
    assert svc.http.post(f"/api/customers/{alice['id']}/portal-link/revoke", headers=revoker).status_code == 200
    full = admin(svc, "full", ["customers.config.share", "customers.config.revoke"])
    assert issue(svc, alice, headers=full).status_code == 200 and issue(svc, alice, headers=full, regenerate=True).json()["created"] is True
    assert issue(svc, alice, headers=full, show_password=True, regenerate=True).status_code == 403                  # printing the password needs the password permission
    revealer = admin(svc, "revealer", ["customers.config.share", "customers.config.revoke", "customers.password.reveal"])
    assert issue(svc, alice, headers=revealer, show_password=True, regenerate=True).json()["show_password"] is True


def test_an_administrator_of_another_isp_gets_nothing_and_the_owner_and_god_get_everything(svc):
    alice = svc.customer("alice", wireguard=True, panels=(0,), protocols=("vless",))
    other = svc.post("/api/resellers", {"name": "Other", "max_session_cap": 4, "allowed_protocols": ["wireguard", "vless"]}).json()["id"]
    outsider = admin(svc, "outsider", ["customers.config.view", "customers.config.download", "customers.config.share", "customers.config.revoke", "customers.password.reveal"], isp=other)
    for path, method in ((f"service-details/wireguard", "get"), ("config-file?kind=wireguard", "get"), ("portal-link", "get"), ("portal-link", "post"), ("portal-link/revoke", "post")):
        got = getattr(svc.http, method)(f"/api/customers/{alice['id']}/{path}", headers=outsider, **({"json": {}} if method == "post" else {}))
        assert got.status_code == 403, path
    assert svc.http.get(f"/api/customers/{alice['id']}/service-details/wireguard", headers=svc.auth).status_code == 200
    token = token_of(issue(svc, alice, show_password=True))
    assert open_page(svc, token).status_code == 200
    # the Owner-granted GOD policy reaches the whole hierarchy
    god = admin(svc, "god", [], isp=other)
    with svc.app.state.sessions() as db:
        god_id = db.scalar(select(Admin.id).where(Admin.username == "god"))
    svc.app.state.directory.set_god(svc.app.state.directory.actor(svc.auth["Authorization"].split()[1]), god_id, True)
    assert svc.http.get(f"/api/customers/{alice['id']}/service-details/wireguard", headers=god).status_code == 200
    assert issue(svc, alice, headers=god).status_code == 200


def test_reading_and_sharing_never_rotate_a_key_charge_anyone_or_change_a_password(svc):
    alice = svc.customer("alice", wireguard=True, panels=(0,), protocols=("vless",))
    with svc.app.state.sessions() as db:
        snapshot = (counts(svc), db.scalar(select(func.count()).select_from(WalletLedger)), db.get(Customer, alice["id"]).password_hash,
                    db.get(Customer, alice["id"]).nt_hash_ref, db.get(Customer, alice["id"]).status)
    token = token_of(issue(svc, alice))
    for _ in range(3):
        open_page(svc, token)
        svc.http.get(f"/api/customers/{alice['id']}/service-details/wireguard", headers=svc.auth)
        svc.http.get(f"/api/customers/{alice['id']}/service-details/proxy", headers=svc.auth)
        svc.http.get(f"/api/customers/{alice['id']}/config-file", headers=svc.auth, params={"kind": "wireguard"})
    issue(svc, alice, regenerate=True)
    with svc.app.state.sessions() as db:
        after = (counts(svc), db.scalar(select(func.count()).select_from(WalletLedger)), db.get(Customer, alice["id"]).password_hash,
                 db.get(Customer, alice["id"]).nt_hash_ref, db.get(Customer, alice["id"]).status)
    assert after == snapshot


# ------------------------------------------------------------------------------------------------------------------ the migration keeps every existing administrator's access


def test_the_carry_over_grants_view_and_download_to_exactly_the_administrators_who_could_already_reveal_passwords_and_only_once(svc):
    """Done at startup, once, behind a marker (not in the migration: the deploy gate's rehearsal refuses new rows in a table the old schema had)."""
    from ng.domain.config_grants import SEEDED, seed_config_grants_once
    revealer = admin(svc, "revealer", ["customers.password.reveal"])
    plain = admin(svc, "plain", ["groups.read"])
    engine = svc.app.state.sessions.kw["bind"]
    with svc.app.state.sessions() as db:
        ids = {n: db.scalar(select(Admin.id).where(Admin.username == n)) for n in ("revealer", "plain")}
        db.query(AdminGrant).filter(AdminGrant.permission.like("customers.config.%")).delete(synchronize_session=False)
        db.execute(__import__("sqlalchemy").text("DELETE FROM schema_meta WHERE key = :k"), {"k": SEEDED})
        db.commit()
    assert seed_config_grants_once(engine) == 2
    held = lambda name: {g.permission for g in svc.app.state.sessions().__enter__().scalars(select(AdminGrant).where(AdminGrant.admin_id == ids[name])).all()}
    assert {"customers.config.view", "customers.config.download"} <= held("revealer") and not {"customers.config.share", "customers.config.revoke"} & held("revealer")
    assert not any(p.startswith("customers.config.") for p in held("plain"))
    with svc.app.state.sessions() as db:                                                              # the Owner later takes one away: a restart does not put it back
        db.query(AdminGrant).filter(AdminGrant.admin_id == ids["revealer"], AdminGrant.permission == "customers.config.download").delete()
        db.commit()
    assert seed_config_grants_once(engine) == 0 and "customers.config.download" not in held("revealer")
    from ng.migrate import MIGRATIONS
    assert next(s for s in MIGRATIONS if s.version == 44).name == "customer_links"                      # the migration itself adds no row anywhere


# ------------------------------------------------------------------------------------------------------------------ the permissions are in the editor the Owner uses


def test_the_four_permissions_are_named_listed_and_labelled():
    from pathlib import Path
    from ng.domain.rbac import NAMED_PERMISSIONS
    names = {"customers.config.view", "customers.config.download", "customers.config.share", "customers.config.revoke"}
    assert names <= NAMED_PERMISSIONS and "customers.password.reveal" in NAMED_PERMISSIONS
    js = (Path(__file__).parent.parent / "frontend/src/permissions.js").read_text()
    assert all(f'"{n}"' in js for n in names)
    assert '"customers.config.share", "customers.config.revoke", "customers.password.reveal"' not in js or "SENSITIVE" in js
    sensitive = js[js.index("const SENSITIVE"):].split("\n", 1)[0]
    assert "customers.config.share" in sensitive and "customers.config.revoke" in sensitive           # the "Everything" template never hands out link sharing


def test_the_migration_to_schema_44_adds_no_row_to_any_existing_table(svc):
    """The deploy gate's rehearsal compares every table's row count before and after the staged migrations and refuses a difference (it refused an earlier draft that granted
    access inside the migration). Re-running the step on a database that already has grants must leave every existing table exactly as it was."""
    from sqlalchemy import text
    admin(svc, "revealer", ["customers.password.reveal"])
    engine = svc.app.state.sessions.kw["bind"]
    tables = ["admins", "admin_grants", "customers", "groups", "resellers", "audit_events", "wg_peers", "ras_assignments"]
    with engine.begin() as c:
        c.execute(text("DROP TABLE customer_links"))
        c.execute(text("DELETE FROM schema_migrations WHERE version = 44"))
        before = {name: c.execute(text(f"SELECT count(*) FROM {name}")).scalar() for name in tables}
    assert migrate(engine) == ["customer_links"]
    with engine.begin() as c:
        assert {name: c.execute(text(f"SELECT count(*) FROM {name}")).scalar() for name in tables} == before
        assert c.execute(text("SELECT count(*) FROM customer_links")).scalar() == 0


def test_permanent_personal_link_preserves_token_and_hides_unready_or_expired_delivery(svc):
    alice = svc.customer("portal-ready", wireguard=True, panels=(0,))
    issued = issue(svc, alice)
    assert issued.json()["expires_at"] is None
    token = token_of(issued)
    assert token_of(issue(svc, alice, expires_days=5)) == token
    initial = open_page(svc, token).json()
    assert initial["wireguard"] and initial["proxy"]
    with svc.app.state.sessions() as db:
        assignment = db.scalar(select(RasAssignment).where(RasAssignment.customer_id == alice["id"]))
        assert assignment.subscription_ref
        assignment.enabled = 0
        db.commit()
    assert open_page(svc, token).json()["proxy"] is None
    with svc.app.state.sessions() as db:
        db.get(Customer, alice["id"]).expires_at = utcnow() - timedelta(days=1)
        db.commit()
    expired = open_page(svc, token).json()
    assert expired["account"]["status"] == "expired" and not expired["usable"]
    assert expired["wireguard"] is None and expired["proxy"] is None and not expired["ssh"]


def test_personal_link_lists_only_the_customers_read_back_ssh_login(tmp_path):
    from test_client_api_ssh import PASSWORD, SshWorld

    w = SshWorld(tmp_path)
    alice, bob = w.ssh_customer("alice"), w.ssh_customer("bob")
    w.place(alice)
    w.place(bob)
    token = token_of(issue(w, alice))
    assert open_page(w, token).json()["ssh"] == []
    assert w.sync()["ok"] is True
    page = open_page(w, token).json()
    assert page["ssh"] == [{"label": "SSH shahan-api", "host": "panel.test", "port": 22, "username": "alice"}]
    assert PASSWORD not in str(page)
    token = token_of(issue(w, alice, regenerate=True, show_password=True))
    assert open_page(w, token).json()["account"]["password"] == PASSWORD


def test_missing_reveal_secret_does_not_let_a_share_only_admin_revoke(svc):
    alice = svc.customer("missing-reveal-secret")
    token = token_of(issue(svc, alice))
    with svc.app.state.sessions() as db:
        link = db.scalar(select(CustomerLink).where(CustomerLink.customer_id == alice["id"]))
        svc.app.state.portal.secrets.delete(link.secret_ref)
    sharer = admin(svc, "missing-secret-sharer", ["customers.config.share"])
    assert issue(svc, alice, headers=sharer).json()["detail"] == "link_token_unavailable"
    assert issue(svc, alice, headers=sharer, regenerate=True).status_code == 403
    assert open_page(svc, token).status_code == 200
    new_token = token_of(issue(svc, alice, regenerate=True))
    assert new_token != token and open_page(svc, token).status_code == 404
