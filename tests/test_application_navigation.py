"""The sidebar shows ONE Application entry (English "Application", Persian "اپلیکیشن") in place of "OpenVPN profile" and "Customer app servers"; the two old addresses still work as
redirects into its tabs; the customer-app APIs they used are untouched; every string the page uses exists in both languages. The panel's files are read as text (there is no
browser in the test run); the page itself was checked in a real browser."""
import re
from pathlib import Path

from fastapi.testclient import TestClient

from ng.api.app import create_app

SRC = Path(__file__).resolve().parents[1] / "frontend/src"
APP, MAIN, I18N = (SRC / "App.vue").read_text(encoding="utf-8"), (SRC / "main.js").read_text(encoding="utf-8"), (SRC / "i18nProduct.js").read_text(encoding="utf-8") + "\n" + (SRC / "i18nDelivery.js").read_text(encoding="utf-8")
PAGE_FILES = [SRC / "views/Application.vue", SRC / "components/AppServersTab.vue", SRC / "components/AppOpenVpnTab.vue", SRC / "components/AppPublishTab.vue"]


def pair(key):
    found = re.search(r'(?:^|[\s,])%s: \[("(?:[^"\\]|\\.)*"),\s*("(?:[^"\\]|\\.)*")\]' % re.escape(key), I18N, re.M)
    assert found, f"{key} is missing from the product strings"
    import json
    return json.loads(found.group(1)), json.loads(found.group(2))


def test_the_sidebar_has_one_application_entry_and_neither_old_entry():
    items = re.findall(r'\{ to: "([^"]+)", key: "([^"]+)"[^}]*\}', APP)
    targets = [to for to, _ in items]
    assert targets.count("/application") == 1
    assert "/openvpn-profile" not in targets and "/app-servers" not in targets
    entry = next(line for line in APP.splitlines() if '"/application"' in line)
    assert 'key: "app_nav"' in entry and 'perm: "clientapp.read"' in entry               # the permission that guarded both old pages
    assert pair("app_nav") == ("Application", "اپلیکیشن")


def test_the_old_addresses_redirect_into_the_matching_tab_and_the_old_pages_are_gone():
    assert re.search(r'path: "/openvpn-profile", redirect: \{ path: "/application", query: \{ tab: "openvpn" \} \}', MAIN)
    assert re.search(r'path: "/app-servers", redirect: \{ path: "/application", query: \{ tab: "servers" \} \}', MAIN)
    assert re.search(r'path: "/application", component: Application\b', MAIN)
    assert "OpenVpnProfile" not in MAIN and "AppServers" not in MAIN
    assert not (SRC / "views/OpenVpnProfile.vue").exists() and not (SRC / "views/AppServers.vue").exists()      # no second copy of the configuration screens


def test_the_page_has_the_areas_and_one_publish_control_for_the_service_list():
    page = (SRC / "views/Application.vue").read_text(encoding="utf-8")
    assert 'const TABS = ["servers", "openvpn", "guides", "unlock", "publish"]' in page            # the guide registry and the unlock password have their own controls: neither is published to the app
    publish = (SRC / "components/AppPublishTab.vue").read_text(encoding="utf-8")
    assert publish.count('data-action="app-publish"') == 1                                  # the only button that writes the service list or the profile
    for other in ("AppServersTab.vue", "AppOpenVpnTab.vue"):
        assert 'method: "PUT"' not in (SRC / "components" / other).read_text(encoding="utf-8")
    assert (SRC / "components/AppGuidesTab.vue").read_text(encoding="utf-8").count('method: "PUT"') == 1                # the registry: one explicit save, never the service list
    composable = (SRC / "useApplication.js").read_text(encoding="utf-8")
    for endpoint in ("/api/client-app/config", "/api/client-app/openvpn-profile", "/api/client-app/openvpn-profile/validate", "/api/client-app/openvpn-profile/enabled"):
        assert endpoint in composable                                                     # the existing endpoints, nothing new
    assert "/api/client-app/" in composable and "/api/application" not in composable


def test_every_string_the_page_uses_exists_in_both_languages():
    keys = set()
    for path in PAGE_FILES:
        keys |= set(re.findall(r"""\bt\(\s*['"]((?:app|as|ov)_[A-Za-z0-9_]+)['"]\s*\)""", path.read_text(encoding="utf-8")))
        keys |= set(re.findall(r"""['"](app_[A-Za-z0-9_]+)['"]""", path.read_text(encoding="utf-8")))
    keys |= {"app_ch_" + kind for kind in ("added", "removed", "enabled", "disabled", "changed")}              # built as a prefix plus the kind of change
    keys -= {key for key in keys if key.endswith("_")}
    assert len(keys) > 40
    for key in sorted(keys):
        en, fa = pair(key)
        assert en.strip() and fa.strip(), key


def test_the_customer_app_apis_the_old_pages_used_are_still_served():
    app = create_app("sqlite://", "radius-token")
    paths = {(method, route.path) for route in app.routes for method in getattr(route, "methods", set())}
    for method, path in [("GET", "/api/client-app/config"), ("PUT", "/api/client-app/config"), ("GET", "/api/client-app/openvpn-profile"),
                         ("POST", "/api/client-app/openvpn-profile/validate"), ("PUT", "/api/client-app/openvpn-profile"), ("PUT", "/api/client-app/openvpn-profile/enabled")]:
        assert (method, path) in paths
    # and they keep their access checks: no token, no answer
    client = TestClient(app)
    assert client.get("/api/client-app/config").status_code in (401, 403)
    assert client.put("/api/client-app/config", json={"enabled": True, "services": []}).status_code in (401, 403)
