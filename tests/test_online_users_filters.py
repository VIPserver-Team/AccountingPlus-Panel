"""Online Users: the ISP, RAS and protocol filters (Owner, 2026-11-21: "build the ISP and RAS filters").

The server already narrowed `GET /api/sessions` by `isp`, `ras` and `protocol` for the dashboard's links; the page now offers the same three as drop-downs (IBSng's ISP Filter, Ras Filter and protocol
tabs). These tests pin the server answer (exact ISP, the router, the protocol with `unknown`, combinations, a true page total, the administrator's own scope) and the page source."""
import re
from pathlib import Path

import pytest

from ng.models import Nas, RadiusSession
from ng.timeutil import utcnow
from test_advanced_search import Shop

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "frontend/src"


@pytest.fixture()
def shop(tmp_path):
    shop = Shop(tmp_path)
    def build(db):
        a = Nas(id="nas-a", name="RAS-A", radius_source_address="10.0.0.1", management_address="10.0.0.2", secret_ref="x", disconnect_port=3799, routeros_major=7)
        b = Nas(id="nas-b", name="RAS-B", radius_source_address="10.0.1.1", management_address="10.0.1.2", secret_ref="x", disconnect_port=3799, routeros_major=7)
        db.add_all([a, b])
    shop.db(build)
    plan = (("hos0", shop.hossein, "nas-a", "sstp"), ("hos1", shop.hossein, "nas-b", "l2tp"), ("deep0", shop.deep, "nas-a", "openvpn"),
            ("ali0", shop.alien, "nas-b", "sstp"), ("ali1", shop.alien, "nas-b", None))
    for name, isp, nas, protocol in plan:
        shop.customer(name, isp=isp)
        def make(db, name=name, nas=nas, protocol=protocol):
            from sqlalchemy import select
            from ng.models import Customer
            customer = db.scalar(select(Customer).where(Customer.username == name))
            n = db.query(RadiusSession).count() + 1
            db.add(RadiusSession(id=f"f{n}-{name}", customer_id=customer.id, nas_id=nas, boot_id=1, acct_session_id=f"fa{n}", attempt_key=f"fk{n}-{name}", state="open", username=name,
                                 access_protocol=protocol, started_at=utcnow(), last_event_at=utcnow()))
        shop.db(make)
    return shop


def page(shop, headers=None, **query):
    r = shop.http.get("/api/sessions", headers=headers or shop.owner, params={"open_only": "true", "page": 1, "page_size": 50, "phase": "established", **query})
    assert r.status_code == 200, r.text
    body = r.json()
    return sorted(i["username"] for i in body["items"]), body["total"]


def test_each_filter_narrows_the_list_and_the_count_agrees(shop):
    assert page(shop) == (["ali0", "ali1", "deep0", "hos0", "hos1"], 5)
    assert page(shop, isp=shop.hossein) == (["hos0", "hos1"], 2)                       # the ISP itself: a customer of the ISP below (deep0) is that ISP's, not Hossein's
    assert page(shop, isp=shop.deep) == (["deep0"], 1)
    assert page(shop, ras="nas-a") == (["deep0", "hos0"], 2)
    assert page(shop, ras="nas-b") == (["ali0", "ali1", "hos1"], 3)
    assert page(shop, protocol="sstp") == (["ali0", "hos0"], 2)
    assert page(shop, protocol="unknown") == (["ali1"], 1)                              # a session whose protocol was never classified is "unknown", never hidden
    assert page(shop, isp="no-such-isp") == ([], 0) and page(shop, ras="no-such-ras") == ([], 0)


def test_filters_combine_with_each_other_and_with_the_name_search(shop):
    assert page(shop, isp=shop.hossein, ras="nas-b") == (["hos1"], 1)
    assert page(shop, isp=shop.alien, ras="nas-b", protocol="sstp") == (["ali0"], 1)
    assert page(shop, isp=shop.alien, protocol="openvpn") == ([], 0)
    assert page(shop, ras="nas-b", q="ali") == (["ali0", "ali1"], 2)
    small = shop.http.get("/api/sessions", headers=shop.owner, params={"open_only": "true", "page": 1, "page_size": 1, "phase": "established", "ras": "nas-b"}).json()
    assert small["total"] == 3 and len(small["items"]) == 1                              # the total is the filtered count, not the page


def test_an_isp_administrator_can_not_widen_its_view_with_a_filter(shop):
    admin = shop.admin("hos-desk", shop.hossein, ["sessions.read", "customers.read"])
    assert page(shop, admin) == (["deep0", "hos0", "hos1"], 3)                          # its branch
    assert page(shop, admin, isp=shop.alien) == ([], 0)                                 # another ISP's id shows nothing
    assert page(shop, admin, ras="nas-b") == (["hos1"], 1) and page(shop, admin, protocol="unknown") == ([], 0)


# ---------------------------------------------------------------------------------------------------------------------------- the page

def test_the_page_offers_the_three_filters_as_drop_downs_that_live_in_the_address():
    page_src = (SRC / "views/Sessions.vue").read_text(encoding="utf-8")
    for kind in ("isp", "ras", "protocol"):
        assert f'data-filter="{kind}"' in page_src and f"setFilter('{kind}'" in page_src, kind
    assert "router.replace({ path: route.path, query: next })" in page_src                # shareable; the dashboard's links fill the same three
    assert 'api("/api/resellers")' in page_src and 'api("/api/nas")' in page_src and "Promise.allSettled" in page_src          # a missing permission falls back to what the list shows
    assert 'const PROTOCOLS = ["sstp", "l2tp", "openvpn", "ikev2", "unknown"]' in page_src
    assert "watch([query, filters]" in page_src                                         # a change reloads from the server
    assert re.search(r'on_filters: \["Filters", "فیلترها"\]', (SRC / "i18nAdvanced.js").read_text(encoding="utf-8"))          # both languages


def test_the_built_bundle_ships_the_filters():
    index = (ROOT / "frontend/dist/index.html").read_text()
    bundle = (ROOT / "frontend/dist" / re.search(r'src="/(assets/index-[^"]+\.js)"', index).group(1)).read_text()
    assert "data-filter" in bundle and "on_filters" in bundle
