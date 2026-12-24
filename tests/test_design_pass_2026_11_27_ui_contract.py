"""The 2026-11-27 design pass, as source-level contracts (the browser scenario U14 checks what a person sees): one title per page, the sign-in reveal button in both languages,
the Customer Search pickers reaching into the child component, from-to pairs that stay on one line, Settings migrations that fold but open the moment one is not applied."""
import re
from pathlib import Path

SRC = Path(__file__).parent.parent / 'frontend' / 'src'
read = lambda name: (SRC / name).read_text()


def test_the_header_carries_the_one_visible_page_title_and_the_section():
    app = read('App.vue')
    assert '<span v-if="sectionTitle" class="crumb-sec">{{ sectionTitle }}</span><h1 class="crumb-page">{{ pageTitle }}</h1>' in app    # Section / Page title: the page's only visible h1
    assert 'class="page-head"' in app and 'v-if="action" class="page-head"' in app                                               # the old title row only exists for a page action
    assert '<h2 class="sr-only">{{ t(\'db_title\') }}</h2>' in read('views/Home.vue')                                         # the second "Operations" heading is for screen readers only
    assert '<b class="sr-only">' in read('views/Sessions.vue')                                                              # the panel title repeated the page title


def test_sign_in_has_a_password_reveal_button_in_both_languages():
    login = read('views/Login.vue')
    assert ":type=\"reveal ? 'text' : 'password'\"" in login and ':aria-pressed="reveal"' in login and 'pw-toggle' in login
    i18n = read('i18n.js')
    assert 'showPassword: "Show password", hidePassword: "Hide password"' in i18n
    assert re.search(r'showPassword: "[^"]*[؀-ۿ][^"]*", hidePassword: "[^"]*[؀-ۿ]', i18n)       # a real Persian pair, not a copy


def test_customer_search_pickers_and_ranges_are_laid_out_by_rules_that_reach_them():
    css = read('components/AdvancedSearch.vue')
    assert '.qs-f :deep(.multipick > button) { width: 100%; }' in css                                              # a scoped rule cannot reach the child's button without :deep
    assert '.qs-pair > .multipick { flex: 1 1 100%; }' in css
    assert re.search(r'\.qs-f\[data-condition="expires_at"\] \.qs-pair, \.qs-f\[data-condition="used_bytes"\] \.qs-pair \{ flex-wrap: nowrap; \}', css)


def test_settings_migrations_fold_unless_one_is_missing():
    settings = read('views/Settings.vue')
    assert 'data-section="migrations" :open="migrations.some((item) => !item.applied)"' in settings
    assert '.mig td:first-child' in read('refine.css')
