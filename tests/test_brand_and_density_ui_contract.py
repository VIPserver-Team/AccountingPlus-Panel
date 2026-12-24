"""Brand identity and the refined density layer (Owner design directive 2026-11-21): the exact words, where they appear, the assets that must exist, and the compact tokens.
Static checks of the sources and the built bundle; the pages are looked at in a browser separately."""
import re
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FRONT = ROOT / "frontend"
SRC = FRONT / "src"


def text(path):
    return (SRC / path).read_text(encoding="utf-8")


def png_size(path):
    data = path.read_bytes()
    assert data[:8] == b"\x89PNG\r\n\x1a\n", path
    return struct.unpack(">II", data[16:24])


def test_the_brand_assets_exist_at_the_right_sizes():
    pub = FRONT / "public"
    assert png_size(pub / "favicon-32.png") == (32, 32) and png_size(pub / "favicon-48.png") == (48, 48)
    assert png_size(pub / "apple-touch-icon.png") == (180, 180) and png_size(pub / "icon-192.png") == (192, 192) and png_size(pub / "icon-512.png") == (512, 512)
    assert png_size(pub / "brand/emblem-280.png") == (280, 280)
    for svg in ("favicon.svg", "brand/ap-mark.svg"):
        body = (pub / svg).read_text()
        assert "<svg" in body and 'aria-label="AccountingPlus"' in body and "linearGradient" in body, svg
    html = (FRONT / "index.html").read_text()
    for marker in ('rel="icon" href="/favicon.svg"', 'rel="apple-touch-icon" href="/apple-touch-icon.png"', 'name="theme-color" content="#070c1c"'):
        assert marker in html, marker
    dist = FRONT / "dist"
    for name in ("favicon.svg", "favicon-32.png", "apple-touch-icon.png", "brand/emblem-280.png", "brand/ap-mark.svg"):
        assert (dist / name).exists(), f"the build must carry {name}"


def test_the_name_the_subtitle_and_the_credit_are_the_exact_words():
    logo = text("components/BrandLogo.vue")
    assert "Accounting<i>Plus</i>" in logo and "ISP Accounting" in logo and 'dir="ltr"' in logo
    assert "uppercase" not in logo                                                                       # "ISP Accounting" keeps its capitalization
    credit = text("components/CreatorCredit.vue")
    assert "Created by <b>VIPServerTeam</b>" in credit and 'dir="ltr"' in credit and "unicode-bidi: isolate" in credit
    assert "t(" not in credit                                                                            # never translated


def test_the_credit_and_the_logo_sit_where_the_owner_asked():
    assert "<CreatorCredit />" in text("App.vue") and 'class="foot"><CreatorCredit />' in text("App.vue")      # the footer of every administrator page
    assert '<BrandLogo size="sm" />' in text("App.vue")                                                       # the sidebar brand
    login = text("views/Login.vue")
    assert '<BrandLogo size="lg"' in login and "<CreatorCredit" in login
    portal = text("views/Portal.vue")
    assert '<BrandLogo size="md" />' in portal and 'class="portal-credit"><CreatorCredit />' in portal
    assert "Icon name=\"shield\"" not in text("App.vue").split("<aside")[1].split("</aside>")[0]            # the old placeholder shield is gone from the sidebar


def test_the_comfortable_density_layer_and_the_galaxy_layer_load_in_order_and_set_readable_tokens():
    main = text("main.js")
    assert main.index('import "./style.css"') < main.index('import "./refine.css"') < main.index('import "./galaxy.css"')          # the signature layer is last and no layer overrides it
    css = text("refine.css")
    for token in ("--nav-w: 256px", "--row-h: 40px", "--control-h: 38px", "--gap: 14px", "--radius: 10px"):            # Owner 2026-11-29: text and controls that can be read, still one line per record
        assert token in css, token
    assert "font-size: 14px" in css and 'html[lang="fa"] body { font-size: 14.5px' in css
    assert ".crumb-page { font-size: 20px" in text("galaxy.css")
    assert ".ce {" in css and ".ce-grid" in css


def test_customer_edit_is_one_compact_panel_with_account_services_and_renewal():
    panel_source = text("components/CustomerEditPanel.vue")                                              # shared by the customer page and the search quick-edit (2026-11-26)
    panel = panel_source[panel_source.index('data-view="customer-edit"'):panel_source.rindex("</template>")]
    for marker in ('class="cep-form"', 'class="cep-grid"', 'data-section="password"', 'data-section="renew"', "<CustomerServices", "cep-save"):
        assert marker in panel, marker
    assert panel.index("cep-form") < panel.index('data-section="password"') < panel.index('data-section="renew"') < panel.index("<CustomerServices")
    assert "<table class=\"view\">" not in panel                                                          # no stacked label/value tables for editing
    user = text("views/User.vue")
    assert "<CustomerEditPanel" in user and "<CustomerEditPanel" in text("components/AdvancedSearch.vue")   # one panel, two places
    services = text("components/CustomerServices.vue")
    assert "<details" not in services and 'data-details="' in services and "svc-toggle" in services       # one slim row per service; the detail opens on request


def test_the_sidebar_brand_block_and_the_dark_theme_use_the_brand_palette():
    themes = text("themes.css")
    midnight = themes[themes.index('[data-theme-preview="midnight"]'):themes.index('[data-theme-preview="graphite"]')]
    for hexcode in ("#060818", "#6ea0ff"):                                            # Midnight Galaxy: the deep-space canvas and the electric-blue accent
        assert hexcode in midnight, hexcode
    doc = (ROOT / "docs/brand/README.md").read_text()
    assert "Created by VIPServerTeam" in doc and "ISP Accounting" in doc
