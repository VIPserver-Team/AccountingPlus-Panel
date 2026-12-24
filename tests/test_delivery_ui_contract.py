"""Source-level contracts for the delivery work's pages (a real browser pass measured the same things at 320-414 px in Persian and English; WebKit itself is not available here):
the customer's page offers OpenVPN as a download and never lists the server inventory, every value a customer must type has its own Copy button, the guide and credential
screens use the shared building blocks, and every string they use exists in both languages."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SRC = Path(__file__).parent.parent / 'frontend' / 'src'
PAGES = ['views/Portal.vue', 'components/PortalGuides.vue', 'components/CopyRow.vue', 'components/AppGuidesTab.vue', 'components/ProvisioningCheck.vue',
         'components/FreshPasswordDialog.vue', 'components/BatchHistory.vue', 'components/AppServersTab.vue', 'components/AppPublishTab.vue', 'components/ConcurrencyPanel.vue', 'views/User.vue']


def delivery_messages():
    if shutil.which('node') is None:
        pytest.skip('node is not installed')
    script = (f"import {{ delivery }} from {json.dumps((SRC / 'i18nDelivery.js').as_uri())}; import {{ product }} from {json.dumps((SRC / 'i18nProduct.js').as_uri())};"
              f"import {{ policy }} from {json.dumps((SRC / 'i18nPolicy.js').as_uri())};"
              "console.log(JSON.stringify({ fa: { ...product.fa, ...delivery.fa, ...policy.fa }, en: { ...product.en, ...delivery.en, ...policy.en } }));")
    done = subprocess.run(['node', '--input-type=module', '-e', script], capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def used(path):
    source = (SRC / path).read_text()
    return {k for k in re.findall(r"""\bt\(\s*['"]([A-Za-z0-9_]+)['"]""", source)}


def test_every_string_the_delivery_pages_use_exists_in_english_and_persian():
    table = delivery_messages()
    mine = ('dx_', 'p2_', 'pv_', 'ag_', 'as_', 'bh_', 'pm_', 'st_', 'pt_', 'app_', 'cu_', 'e_', 'cn_')                   # the keys of the product / delivery tables (the page's older strings live in the core table)
    wanted = {k for k in set().union(*(used(p) for p in PAGES)) if k.startswith(mine)}
    dynamic = {k for k in wanted if k.endswith('_')} | {'p2_server'}
    assert all(any(name.startswith(prefix) for name in table['en']) and any(name.startswith(prefix) for name in table['fa']) for prefix in dynamic if prefix != 'p2_server')                                       # 'p2_server' + 1 / 2 is built in the page: both are checked below
    missing = sorted(k for k in wanted - dynamic if k not in table['en'] or k not in table['fa'])
    # strings the pages build from a prefix (state names, `as_h_<code>`, `as_err_<code>`, `p2_s_<protocol>_<platform>`, `st_<state>`) are checked by their full names
    for protocol in ('l2tp', 'sstp', 'openvpn', 'ikev2', 'wireguard', 'proxy'):
        for platform in ('android', 'ios'):
            if f'p2_s_{protocol}_{platform}' not in table['en'] or f'p2_s_{protocol}_{platform}' not in table['fa']:
                missing.append(f'p2_s_{protocol}_{platform}')
    for state in ('waiting', 'provisioning', 'backend_unavailable', 'not_started', 'failed', 'verified'):
        if f'st_{state}' not in table['en'] or f'st_{state}' not in table['fa']:
            missing.append(f'st_{state}')
    for code in ('private', 'private_address', 'label', 'weight', 'ip', 'invalid', 'duplicate', 'empty', 'too_many'):
        if f'as_err_{code}' not in table['en'] or f'as_err_{code}' not in table['fa']:
            missing.append(f'as_err_{code}')
    for code in ('up', 'down', 'unknown', 'tcp_443_open', 'tcp_443_unreachable', 'dns_failed', 'resolves_to_private_address', 'dns_ok_udp_not_verifiable'):
        if f'as_h_{code}' not in table['en'] or f'as_h_{code}' not in table['fa']:
            missing.append(f'as_h_{code}')
    for code in ('not_queued', 'queued', 'no_panel_ready', 'provider_unreachable', 'router_unreachable', 'fresh_authorization_required', 'guide_url_invalid', 'repair_scope_required'):
        if f'e_{code}' not in table['en'] or f'e_{code}' not in table['fa']:
            missing.append(f'e_{code}')
    missing += [k for k in ('p2_server1', 'p2_server2') if k not in table['en'] or k not in table['fa']]
    assert not missing, missing
    assert all(table['fa'][k] != table['en'][k] for k in ('dx_confirmTitle', 'p2_ovpn', 'st_waiting', 'ag_title'))      # the Persian text is a translation, not a copy


def test_the_customer_page_offers_openvpn_as_a_file_and_never_prints_a_server_inventory():
    source = (SRC / 'views/Portal.vue').read_text()
    assert "data-action=\"download-ovpn\"" in source and "p2_ovpn" in source and "/api/portal/openvpn" in source
    assert 'item.addresses' not in source and '.addresses' not in source                                  # the page never reads an address list: only the customer's own two servers
    ovpn_block = source[source.index("item.protocol === 'openvpn'"):source.index("<template v-else>", source.index("item.protocol === 'openvpn'"))]
    assert 'servers' not in ovpn_block and 'remote' not in ovpn_block.lower()
    assert 'referrerPolicy: "no-referrer"' in source and 'credentials: "omit"' in source and 'localStorage' not in source          # the token never leaves memory / the request body


def test_every_value_a_customer_types_has_a_copy_button_and_the_apps_come_from_the_registry():
    source = (SRC / 'views/Portal.vue').read_text()
    for field in ('username', 'password', 'port', 'psk', 'remote-id', 'endpoint', 'wg-address', 'ovpn-username', 'ovpn-password'):
        assert f'field="{field}"' in source or f":field=\"item.protocol + '-{field}'\"" in source or field in ('psk',) and 'field="psk"' in source, field
    assert re.search(r':field="[^"]*server-', source) and 'CopyRow' in source
    assert 'PortalGuides' in source and source.count('<PortalGuides') >= 3                                  # classic, WireGuard and proxy cards each list their apps
    guides = (SRC / 'components/PortalGuides.vue').read_text()
    assert 'rel="noopener noreferrer"' in guides and 'target="_blank"' in guides and ':href="app.app_url"' in guides and ':href="app.guide_url"' in guides            # links come from the server-validated, https-only registry
    assert 'navigator.clipboard' in (SRC / 'components/CopyRow.vue').read_text() and 'execCommand("copy")' in (SRC / 'components/CopyRow.vue').read_text()      # also works where the clipboard API is refused


def test_the_credential_screens_ask_for_a_fresh_password_and_show_the_warning():
    helper = (SRC / 'credentialExport.js').read_text()
    assert '/api/me/confirm-password' in helper and 'fresh_authorization_required' in helper and 'Authorization' not in helper.replace('authorization', '')
    for path in ('components/BatchHistory.vue', 'views/User.vue', 'views/Customers.vue'):
        source = (SRC / path).read_text()
        assert 'FreshPasswordDialog' in source and 'useFreshDownload' in source and 'customers.export.credentials_' in source, path
    batch = (SRC / 'components/BatchHistory.vue').read_text()
    assert "dx_pdfBatch" in batch and "dx_xlsxBatch" in batch and "dx_warn" in batch and 'ProvisioningProgress' in batch and 'retry-provisioning' in (SRC / 'components/ProvisioningProgress.vue').read_text()
    user = (SRC / 'views/User.vue').read_text()
    assert 'dx_pdfOne' in user and 'dx_xlsxOne' in user


def test_the_new_permissions_are_listed_in_the_permission_editor_and_the_sensitive_ones_are_not_in_everything():
    source = (SRC / 'permissions.js').read_text()
    for name in ('customers.export.credentials_pdf', 'customers.export.credentials_xlsx', 'clientapp.servers', 'clientapp.guides'):
        assert source.count(f'"{name}"') >= 2, name
    sensitive = re.search(r'const SENSITIVE = \[([^\]]+)\]', source).group(1)
    assert 'customers.export.credentials_pdf' in sensitive and 'customers.export.credentials_xlsx' in sensitive


def test_the_servers_tab_edits_l2tp_labels_weights_and_health_and_the_application_page_has_a_guides_tab():
    tab = (SRC / 'components/AppServersTab.vue').read_text()
    assert 'key: "l2tp"' in tab and 'app-edit-label' in tab and 'app-edit-weight' in tab and 'app-check-servers' in tab and 'data-health' in tab and 'app-release' in tab
    page = (SRC / 'views/Application.vue').read_text()
    assert '"guides"' in page and 'AppGuidesTab' in page
    guides = (SRC / 'components/AppGuidesTab.vue').read_text()
    assert '/api/client-app/guides' in guides and 'guides-save' in guides
    check = (SRC / 'components/ProvisioningCheck.vue').read_text()
    assert '/api/business/provisioning/report' in check and '/api/business/provisioning/repair' in check and 'confirm' in check
    customers = (SRC / 'views/Customers.vue').read_text()
    assert 'ProvisioningCheck' in customers and "isOwner()" in customers
    assert '/entitlements/retry' not in customers                                                           # the browser no longer carries the follow-up: the server's queue does


def test_the_single_connection_policy_screens_have_both_languages_and_guard_enforcing_everyone():
    """The Owner's side of the global Multi-Login policy: every string exists in English and Persian, enforcing for every customer asks for the typed confirmation phrase before the
    request is made, the old device-binding screens are gone, and the frontend no longer knows the retired permission."""
    table = delivery_messages()
    panel = (SRC / 'components/ConcurrencyPanel.vue').read_text()
    wanted = {k for k in used('components/ConcurrencyPanel.vue') | used('views/User.vue') | used('components/AppPublishTab.vue') if k.startswith('cn_')}
    assert {'cn_title', 'cn_lead', 'cn_off', 'cn_monitor', 'cn_enforce', 'cn_scopeSelected', 'cn_scopeAll', 'cn_save', 'cn_report', 'cn_confirmAll'} <= wanted, wanted
    prefixes = {k for k in wanted if k.endswith('_')}                                                        # built in the page (`cn_fam_<family>`, `cn_method_<method>`, `cn_detect_<source>`)
    assert all(any(name.startswith(prefix) for name in table['en']) and any(name.startswith(prefix) for name in table['fa']) for prefix in prefixes)
    for name in ('classic', 'wireguard', 'proxy'):
        assert f'cn_fam_{name}' in table['en'] and f'cn_fam_{name}' in table['fa']
    for name in ('radius_reject', 'peer_control', 'none'):
        assert f'cn_method_{name}' in table['en'] and f'cn_method_{name}' in table['fa']
    for name in ('radius_accounting', 'router_handshake', 'panel_online'):
        assert f'cn_detect_{name}' in table['en'] and f'cn_detect_{name}' in table['fa']
    for name in ('lab_real_tunnels_same_family_only', 'simulated_only'):
        assert f'cn_verified_{name}' in table['en'] and f'cn_verified_{name}' in table['fa']
    missing = sorted(k for k in wanted - prefixes | {'e_concurrency_confirmation_required', 'e_concurrency_policy_invalid', 'e_concurrency_window_invalid'}
                     if k not in table['en'] or k not in table['fa'])
    assert not missing, missing
    assert all(table['fa'][k] != table['en'][k] for k in ('cn_title', 'cn_lead', 'cn_enforce'))
    assert "needsPhrase()" in panel and "delete body.confirm" in panel and 'state.confirm_phrase' in panel, 'enforcing for every customer must show and send the confirmation phrase'
    assert 'NEVER' not in panel and '/api/concurrency' in panel
    assert not any(k.startswith('dv_') for k in table['en']), 'the one-device strings are retired'
    assert 'app-device' not in (SRC / 'views/User.vue').read_text() and 'device-policy' not in (SRC / 'components/AppPublishTab.vue').read_text()
    assert 'customers.device.reset' not in (SRC / 'permissions.js').read_text()
