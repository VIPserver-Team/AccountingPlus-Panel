"""Online Users: the paged listing keeps every administrator's scope, the GOD rule, and the original envelope for a client that does not page.

Codex's serial patch moved the visibility filters of GET /api/sessions from Python (per row, after fetching) into SQL (so a page and its count
use one scope). These tests pin that the answers did not change: an ISP administrator sees its own ISP branch and nothing else, however the
listing is paged, filtered or searched; an administrator without sessions.read sees nothing; a GOD sees what the Owner sees; and a client that
sends no `page` still receives exactly {"items": [...]}.
"""
import pytest

from test_advanced_search import Shop


@pytest.fixture()
def shop(tmp_path):
    shop = Shop(tmp_path)
    for i in range(3):
        shop.customer(f"hos{i}", isp=shop.hossein)
        shop.session(f"hos{i}")
    shop.customer("deep0", isp=shop.deep)                  # a branch below Hossein
    shop.session("deep0")
    for i in range(2):
        shop.customer(f"ali{i}", isp=shop.alien)
        shop.session(f"ali{i}")
    shop.customer("sin0", isp=shop.sina)
    shop.session("sin0", state="leased")                   # an admission nobody confirmed yet: pending, not online
    return shop


def names(response):
    assert response.status_code == 200, response.text
    return sorted(item["username"] for item in response.json()["items"])


def listing(shop, headers, **query):
    return shop.http.get("/api/sessions", headers=headers, params={"open_only": "true", **query})


def test_a_client_that_does_not_page_still_gets_the_original_envelope(shop):
    plain = listing(shop, shop.owner)
    assert list(plain.json()) == ["items"]
    assert names(plain) == ["ali0", "ali1", "deep0", "hos0", "hos1", "hos2"]            # the pending lease is not online
    with_pending = listing(shop, shop.owner, include_pending=True)
    assert list(with_pending.json()) == ["items"] and "sin0" in names(with_pending)
    history = shop.http.get("/api/sessions", headers=shop.owner)
    assert list(history.json()) == ["items"] and len(history.json()["items"]) == 7


def test_a_paged_request_returns_the_page_envelope_and_a_true_total(shop):
    first = listing(shop, shop.owner, page=1, page_size=4, phase="established").json()
    assert list(first) == ["items", "total", "page", "page_size"] and first["total"] == 6 and len(first["items"]) == 4
    second = listing(shop, shop.owner, page=2, page_size=4, phase="established").json()
    assert second["total"] == 6 and len(second["items"]) == 2
    assert {i["username"] for i in first["items"]} | {i["username"] for i in second["items"]} == {"ali0", "ali1", "deep0", "hos0", "hos1", "hos2"}
    assert listing(shop, shop.owner, page=3, page_size=4, phase="established").json()["items"] == []
    pending = listing(shop, shop.owner, page=1, page_size=4, phase="pending", include_pending="true").json()
    assert pending["total"] == 1 and pending["items"][0]["username"] == "sin0" and pending["items"][0]["phase"] == "pending"
    assert listing(shop, shop.owner, page=1, page_size=201).status_code == 422
    assert listing(shop, shop.owner, page=0).status_code == 422
    assert listing(shop, shop.owner, page=1, phase="everything").status_code == 422


def test_an_isp_administrator_sees_only_its_own_branch_however_it_pages_or_filters(shop):
    admin = shop.admin("hos-desk", shop.hossein, ["sessions.read", "customers.read"])
    assert names(listing(shop, admin)) == ["deep0", "hos0", "hos1", "hos2"]            # its ISP and the branch below it
    page = listing(shop, admin, page=1, page_size=2, phase="established").json()
    assert page["total"] == 4 and len(page["items"]) == 2
    assert listing(shop, admin, page=1, page_size=50, isp=shop.alien).json() == {"items": [], "total": 0, "page": 1, "page_size": 50}
    assert listing(shop, admin, page=1, page_size=50, q="ali").json()["total"] == 0
    assert listing(shop, admin, page=1, page_size=50, q="hos").json()["total"] == 3
    other = shop.admin("alien-desk", shop.alien, ["sessions.read"])
    assert names(listing(shop, other)) == ["ali0", "ali1"]
    assert listing(shop, other, page=1, page_size=50, phase="pending", include_pending="true").json()["total"] == 0


def test_an_administrator_without_sessions_read_gets_nothing_in_either_form(shop):
    blind = shop.admin("blind", shop.hossein, ["customers.read"])
    assert listing(shop, blind).status_code == 403
    assert listing(shop, blind, page=1, page_size=10).status_code == 403


def test_a_god_administrator_sees_what_the_owner_sees(shop):
    god_id = shop.http.post("/api/admins", headers=shop.owner, json={"username": "godly", "password": "password", "role": "reseller_admin", "reseller_id": shop.sina,
                                                                       "grants": [{"name": "customers.read"}]}).json()["id"]
    assert shop.http.post(f"/api/admins/{god_id}/god", headers=shop.owner, json={"enabled": True}).json()["god"] is True
    god = shop.login("godly")
    assert names(listing(shop, god)) == names(listing(shop, shop.owner))
    page = listing(shop, god, page=1, page_size=3, phase="established").json()
    assert page["total"] == 6 and len(page["items"]) == 3
    ordinary = shop.admin("sina-desk", shop.sina, ["customers.read", "sessions.read"])    # an ordinary administrator of the same ISP gains nothing from the GOD's existence
    assert names(listing(shop, ordinary)) == []
