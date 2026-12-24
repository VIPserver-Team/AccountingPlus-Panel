"""The dashboard and bulk-create pages speak both languages and lay out for both directions. Source-level contracts (the real-browser checks at 375/390/768/1280/1600 px,
Persian RTL and English LTR, were run separately): every string the pages ask for exists in English AND Persian, every backend widget/shortcut has a label, and the new CSS
uses logical properties so a right-to-left page mirrors itself."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from ng.dashboard.service import SHORTCUTS, WIDGETS

ROOT = Path(__file__).parent.parent / 'frontend' / 'src'


def messages():
    if shutil.which('node') is None:
        pytest.skip('node is not installed')
    script = f"import {{ product }} from {json.dumps((ROOT / 'i18nProduct.js').as_uri())}; console.log(JSON.stringify(product));"
    done = subprocess.run(['node', '--input-type=module', '-e', script], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def used_keys(path, prefixes):
    source = (ROOT / path).read_text()
    return {key for key in re.findall(r"""t\(\s*['"]([A-Za-z0-9_]+)['"]""", source) if key.startswith(prefixes) and not key.endswith('_')}            # 'db_w_' + id is a prefix, checked per id below


def test_every_dashboard_string_exists_in_english_and_persian():
    table = messages()
    needed = used_keys('views/Home.vue', ('db_', 'st_'))
    needed |= {'db_w_' + name for name in WIDGETS} | {'db_s_' + name for name in SHORTCUTS}              # cards and shortcuts are named by their backend ids
    needed |= {'db_ev_login', 'db_ev_login_failed', 'db_ev_login_denied'} | {'db_kind_' + k for k in ('linux', 'sanaei', 'tunnel', 'wireguard', 'ras')}
    needed |= {'db_w_service_down', 'db_w_auth_not_listening', 'db_w_accounting_not_listening', 'db_w_statistics_unavailable'}                      # the server's warning codes
    needed |= {'db_u_s', 'db_u_m', 'db_u_h', 'db_u_d'}
    for language in ('en', 'fa'):
        missing = sorted(key for key in needed if not table[language].get(key))
        assert not missing, (language, missing)
    assert table['fa']['db_title'] != table['en']['db_title']                                              # a real translation, not a copy


def test_every_bulk_create_string_and_error_code_exists_in_both_languages():
    table = messages()
    needed = used_keys('views/Customers.vue', ('bk_',)) | {'e_range_invalid', 'e_batch_too_large', 'e_username_invalid'}
    for language in ('en', 'fa'):
        missing = sorted(key for key in needed if not table[language].get(key))
        assert not missing, (language, missing)


def test_the_new_styles_use_logical_properties_so_rtl_mirrors_itself():
    css = (ROOT / 'style.css').read_text()
    block = css[css.index('/* ---------- operations dashboard'):]
    for physical in ('margin-left', 'margin-right', 'padding-left', 'padding-right', 'border-left', 'border-right', 'text-align: left', 'text-align: right', 'float:', ' left:', ' right:'):
        assert physical not in block, physical


def test_the_dashboard_has_no_fixed_width_that_can_push_a_phone_sideways():
    css = (ROOT / 'style.css').read_text()
    block = css[css.index('/* ---------- operations dashboard'):]
    assert 'min-width: 3' not in block and 'min-width: 4' not in block                                     # no 300px+ minimum outside a min(100%, …) guard
    for grid in re.findall(r'minmax\(([^)]*)\)', block):
        assert grid.startswith('min(100%') or grid.startswith('0') or grid.startswith('1'), grid


def test_code_samples_inside_persian_sentences_are_isolated_so_they_cannot_be_reordered():
    """Found on production: in a right-to-left sentence `ram{001-100}` rendered as `{100-001}ram`. Code samples are wrapped in left-to-right isolates."""
    table = messages()
    for key in ('bk_patternHint', 'e_range_invalid'):
        assert '⁦ram{001-100}⁩' in table['fa'][key], key
    assert table['fa']['bk_patternHint'].count('⁦') == table['fa']['bk_patternHint'].count('⁩') >= 3


def test_a_negative_amount_is_red_text_and_never_an_alert_box_inside_a_table_cell():
    source = (ROOT / 'views' / 'Customers.vue').read_text()
    assert "? 'error' : ''" not in source
    assert '.neg {' in (ROOT / 'style.css').read_text()


def test_a_select_in_the_bulk_form_cannot_be_wider_than_its_column():
    """Found on production at 768 px: the longest option of the password select (340 px) pushed the page 75 px sideways. Labels are short and the control is capped."""
    table = messages()
    for language in ('en', 'fa'):
        assert len(table[language]['bk_pwRandom']) <= 30 and len(table[language]['bk_pwSame']) <= 30
    css = (ROOT / 'style.css').read_text()
    assert '.bk .field select' in css and 'max-width: 100%' in css


def test_dashboard_tables_outrank_the_older_global_table_rule_and_use_plain_case_headings():
    """Found on production (English, 1280 px): `.page table:not(.view):not(.plain) th` (14 px padding, nowrap, upper case) is more specific than `.dash-card table.list th`,
    so three dashboard tables scrolled sideways inside their cards. The dashboard rules name the tables by `.dense` and `.page` to win it."""
    css = (ROOT / 'style.css').read_text()
    block = css[css.index('/* ---------- operations dashboard'):]
    assert '.page .dash-card table.list.dense th' in block
    assert 'text-transform: none' in block and 'padding-inline: 6px' in block
    home = (ROOT / 'views' / 'Home.vue').read_text()
    assert home.count('<table class="list dense">') == home.count('<table')                       # every dashboard table carries the class the rules are keyed on


def test_the_popup_the_link_dialog_and_the_customer_page_speak_both_languages():
    table = messages()
    needed = used_keys('views/Portal.vue', ('pt_', 'svcd_')) | used_keys('components/PersonalLinkDialog.vue', ('pl_',)) | used_keys('components/ServiceDialog.vue', ('svcd_',))
    needed |= {'svcd_steps_' + p for p in ('l2tp', 'sstp', 'openvpn', 'ikev2')} | {'pt_st_active', 'pt_st_disabled', 'pt_st_expired', 'pt_st_quota', 'pm_cfgView', 'pm_cfgDownload',
                                                                                    'pm_cfgShare', 'pm_cfgRevoke', 'tg_f_customers_config_share', 'pl_action'}
    needed |= {'e_link_expiry', 'e_customer_not_available', 'e_config_not_available', 'e_code_invalid', 'e_code_required', 'e_rate_limited'}
    for language in ('en', 'fa'):
        missing = sorted(key for key in needed if not table[language].get(key))
        assert not missing, (language, missing)


def test_the_customer_page_keeps_the_token_out_of_every_url_and_every_store():
    """The link is `/c#<token>`: a fragment is never sent to a server, so no access log, Referer or link preview sees it. The page posts it in a body and keeps it in memory only."""
    page = (ROOT / 'views' / 'Portal.vue').read_text()
    assert 'location.hash' in page and 'localStorage' not in page and 'sessionStorage' not in page and 'document.cookie' not in page
    assert "fetch(path" in page and 'body: JSON.stringify({ token: token.value' in page and "credentials: \"omit\"" in page
    assert "?token=" not in page and "&token=" not in page and 'referrerPolicy: "no-referrer"' in page
    index = (ROOT.parent / 'index.html').read_text()
    assert 'name="robots" content="noindex, nofollow, noarchive"' in index and 'name="referrer" content="no-referrer"' in index
    link = (ROOT / 'components' / 'PersonalLinkDialog.vue').read_text()
    assert 'rel="noopener noreferrer"' in link and "localStorage" not in link
