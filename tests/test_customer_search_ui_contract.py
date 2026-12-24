"""Customers -> Customer Search is its OWN sidebar page (Owner, 2026-11-19): not a tab of the customer list, not the service readiness check."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "frontend"


def read(path):
    return (ROOT / path).read_text()


def test_the_sidebar_has_customer_search_first_under_customers_and_no_second_customer_list():
    nav = read("src/App.vue")
    customers = nav[nav.index('label: "nav_customers"'):nav.index('label: "nav_groups"')]
    assert '{ to: "/customer-search", key: "customerSearch", icon: "search", perm: "customers.read" }' in customers
    assert customers.index('"/customer-search"') < customers.index('focus: "create"') < customers.index('focus: "bulk"') < customers.index('tab: "history"')
    assert '"/import"' not in customers and nav.index('to: "/backups"') < nav.index('to: "/import"')         # IBSng import lives under System -> Backup and restore (BUG-004)
    assert '{ to: "/users", key: "users"' not in nav                                          # one place to find customers: the old list is Customer Search (the router sends its links there)


def test_the_route_and_page_exist_and_the_old_tab_is_gone_from_the_customer_list():
    assert '{ path: "/customer-search", component: CustomerSearch }' in read("src/main.js")
    page = read("src/views/CustomerSearch.vue")
    assert "<AdvancedSearch" in page and "<h1" not in page                                  # the shell already shows the one page title
    customers = read("src/views/Customers.vue")
    assert "AdvancedSearch" not in customers and "data-tab=\"advanced\"" not in customers
    assert 'router.replace({ path: "/customer-search" })' in customers                  # an old ?tab=advanced link still arrives at the right page
    assert "provisioning" in customers                                                   # the service readiness tab is untouched: it is a different feature


def test_the_name_exists_in_both_languages_and_the_search_has_the_requested_controls():
    text = read("src/i18nAdvanced.js")
    assert re.search(r'customerSearch: \["Customer Search", "جست‌وجوی کاربران"\]', text)
    search = read("src/components/AdvancedSearch.vue")
    for marker in ('data-action="adv-search"', 'data-action="adv-columns"', 'data-action="select-page"', 'data-action="select-all-matching"', 'data-action="bulk-menu"', 'data-action="adv-show-passwords"', 'data-row-menu='):
        assert marker in search, marker
    assert "customers.password.reveal" in search                                                      # passwords stay behind their permission


def test_the_built_bundle_ships_the_page():
    index = (ROOT / "dist/index.html").read_text()
    bundle = (ROOT / "dist" / re.search(r'src="/(assets/index-[^"]+\.js)"', index).group(1)).read_text()
    assert "/customer-search" in bundle and "جست‌وجوی کاربران" in bundle and "customer-search" in bundle


# ---------------------------------------------------------------------------------------------------------------- the IBSng-style redesign (Owner directive 2026-11-20)

def test_the_page_loads_a_form_only_and_never_searches_by_itself():
    search = read("src/components/AdvancedSearch.vue")
    mounted = search[search.index("onMounted(async () => {"):search.index("</script>")]
    assert "run(" not in mounted and "submit(" not in mounted and "again(" not in mounted, "opening the page must not fetch customers"
    assert "restoreUrl()" in mounted and "fills the form" in search                          # a shared link fills the FORM; Search is still pressed by a person
    assert 'data-field="adv-prompt"' in search and 'data-field="adv-show-all"' in search and "adv_showAllAsk" in search       # empty result area + an explicit yes for "no criteria"
    assert "if (!filters.length) { askAll.value = true; return }" in search


def test_the_form_has_ibsng_ordered_tabs_and_every_server_field_sits_in_exactly_one_of_them():
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
    from ng.domain import advanced_search
    js = read("src/advancedSearch.js")
    block = js[js.index("export const CATEGORIES"):js.index("export const ALL_FIELDS")]
    tabs = re.findall(r'id: "(\w+)", label: "(\w+)", fields: \[([^\]]*)\]', block)
    assert [t[0] for t in tabs] == ["main", "group", "isp", "dates", "online", "usage", "service"]          # IBSng's order; "Attributes" (the result columns) is its own last tab
    fields = [f for _, _, body in tabs for f in re.findall(r'"(\w+)"', body)]
    assert sorted(fields) == sorted(advanced_search.FIELDS), "every searchable field belongs to exactly one tab"
    text = read("src/i18nAdvanced.js")
    for fa in ("اصلی", "گروه", "نماینده", "تاریخ‌ها", "آنلاین", "حجم و سهمیه", "سرویس‌ها", "ستون‌ها"):
        assert f'"{fa}"]' in text, fa
    assert "برای نمایش کاربران، جست‌وجو کنید." in text


def test_god_sees_the_same_bulk_actions_as_the_owner_and_the_search_form_has_a_clear_button_at_the_bottom():
    search = read("src/components/AdvancedSearch.vue")
    assert '["delete", isOwner()]' in search and "isRealOwner" not in search                # Owner or GOD, never the literal Owner role
    assert search.index('data-action="adv-search"') < search.index('data-action="adv-clear"') < search.index("data-field=\"adv-prompt\"")
    assert "profile.value.god" in read("src/App.vue")                                            # the sidebar treats a GOD like the Owner


def test_the_sidebar_is_collapsible_groups_and_keeps_every_page_url():
    nav = read("src/App.vue")
    groups = re.findall(r'\{ label: "(nav_\w+)"', nav)
    assert groups == ["nav_home", "nav_customers", "nav_groups", "nav_reports", "nav_admin", "nav_infra", "nav_system"]          # IBSng's own grouping: Home, User, Group, Report, Admin, Setting
    for path in ("/", "/users", "/customer-search", "/groups", "/online", "/connections", "/resellers", "/wallet", "/pricing", "/accounting", "/reports", "/ras", "/nas", "/servers", "/sanaei", "/tunnels",
                 "/wireguard", "/application", "/telegram", "/audit", "/backups", "/import", "/settings"):
        assert f'to: "{path}"' in nav, path                                                   # no page lost its link, no URL changed
    assert 'aria-expanded="isOpen(section)"' in nav and "localStorage" in nav and "toggleGroup" in nav
    infra = nav[nav.index('label: "nav_infra"'):nav.index('label: "nav_system"')]
    assert "/application" not in infra and "/ras" in infra and "/wireguard" in infra


# ---------------------------------------------------------------------------------------------------------------- service management lives in Customer Edit and Group Edit (Owner directive 2026-11-21)

def test_the_manual_configuration_dialog_is_gone_from_search_the_customer_list_and_the_customer_page():
    assert not (ROOT / "src/components/CustomerConfigsDialog.vue").exists()
    for path in ("src/components/AdvancedSearch.vue", "src/views/User.vue", "src/views/Customers.vue", "src/App.vue", "src/main.js"):
        text = read(path)
        assert "CustomerConfigsDialog" not in text and 'data-action="vpn-configs"' not in text and "data-configs=" not in text, path


def test_the_search_row_menu_offers_open_edit_change_group_and_change_isp_and_nothing_to_paste():
    search = read("src/components/AdvancedSearch.vue")
    for action in ("open", "edit", "change_group", "transfer_isp"):
        assert f'data-row-action="{action}"' in search, action
    assert "tab: 'edit'" in search and "function rowAction" in search and "rowAction(row, 'change_group')" in search          # the same bulk dialog and preview, for one customer
    assert "String(route.query.tab" in read("src/views/User.vue")                                        # ?tab=edit opens Customer Edit


def test_customer_edit_is_one_compact_service_table_with_three_separate_answers_and_a_scoped_exception():
    edit = read("src/components/CustomerServices.vue")
    assert 'data-table="vpn-services"' in edit
    for column in ("sv_th_service", "sv_th_group", "sv_th_override", "sv_th_effective", "sv_th_prov", "sv_th_avail"):
        assert column in edit, column
    assert "<textarea" not in edit and 'type="file"' not in edit                                         # nothing to paste, nothing to upload
    assert "exceptions: excepted" in edit and 'data-exception-check' in edit and "data-isp-confirm" in edit and "/services/preview" in edit and "/services/grant" in edit
    assert "row.can_grant_exception" in edit and "row.can_grant_isp" in edit                             # offered only where the server says the administrator may
    assert "can_enable" in edit and "dirty" in edit and "needsException" in edit                         # a blocked service cannot be saved without the explicit, ticked exception


def test_group_edit_has_the_same_service_table_with_an_impact_preview_and_a_confirmed_provisioning_step():
    groups = read("src/views/Groups.vue")
    assert 'data-table="group-services"' in groups and "/api/business/services" in groups and "svcRows" in groups                           # rows from the server's service registry
    assert "/api/business/groups/${editing.value.id}/services/preview" in groups and "data-action=\"group-impact\"" in groups
    assert "provisioning/repair" in groups and "confirm: true" in groups and "group-prov-confirm" in groups
    assert groups.index("scanProvision") < groups.index("queueProvision")                                  # looked at first, queued only on its own confirmation
    assert 'class="services"' not in groups                                                                 # the old checkbox cards are gone


def test_the_built_bundle_has_the_new_service_tables_and_not_the_old_dialog():
    index = (ROOT / "dist/index.html").read_text()
    bundle = (ROOT / "dist" / re.search(r'src="/(assets/index-[^"]+\.js)"', index).group(1)).read_text()
    assert "vpn-services" in bundle and "group-services" in bundle and "sv_th_prov" in bundle and "customer-configs" not in bundle
