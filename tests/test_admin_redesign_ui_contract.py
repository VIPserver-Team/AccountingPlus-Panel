"""Administration panel redesign (Owner directive 2026-11-22): Groups, ISPs, Online Users and the shared design system.

Frontend only: no backend route, schema or business rule changed. These tests pin (1) the shared building blocks, (2) that the three pages kept every control and marker the earlier contracts rely on, (3) the
multi-router Online Users filter, including a behaviour test of its merge (run in Node when it is installed), and (4) that every new word exists in both languages."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "frontend/src"
DIST = ROOT / "frontend/dist"


def text(path):
    return (SRC / path).read_text(encoding="utf-8")


def pairs(path):
    return {key: (en, fa) for key, en, fa in re.findall(r'(\w+): \["((?:[^"\\]|\\.)*)",\s*"((?:[^"\\]|\\.)*)"\]', text(path))}


# ---------------------------------------------------------------------------------------------------------------------------- the design system

def test_the_shared_building_blocks_exist_once_in_the_design_layer():
    css = text("refine.css")
    for selector in (".pbar", ".seg", ".pn", ".pn-head", ".pn-tabs", ".pn-foot", ".fs", ".fs-title", ".fg", ".kv", ".ib", ".tag", ".notes", ".pn-split"):
        assert re.search(re.escape(selector) + r"[\s,{.:]", css), selector
    assert "--radius-lg: 14px" in css and "--radius: 10px" in css and "--radius-sm: 8px" in css                 # three corner radii, from tokens, shared by forms, tables, panels and dialogs
    # logical properties only in the new block (Persian RTL and English LTR share the rules)
    block = css[css.index("AccountingPlus design system"):]
    for physical in ("margin-left", "margin-right", "padding-left", "padding-right", "text-align: left", "text-align: right", "border-left", "border-right"):
        assert physical not in block, physical


def test_no_page_carries_an_inline_colour_or_its_own_card_style():
    for page in ("views/Groups.vue", "views/Resellers.vue", "views/Sessions.vue"):
        source = text(page)
        assert not re.search(r"style=\"[^\"]*(color|background)\s*:", source), page


# ---------------------------------------------------------------------------------------------------------------------------- Groups

def test_group_editor_is_one_tabbed_panel_and_the_list_is_a_filterable_table():
    groups = text("views/Groups.vue")
    for tab in ("main", "services", "access", "pricing", "tunnels"):
        assert f'data-tab-button="{tab}"' in groups, tab
    assert 'data-panel="group-editor"' in groups and "const formTab" in groups and 'novalidate @submit.prevent="submitForm"' in groups      # a required field on another tab opens its tab first
    assert "v-if=\"view === 'list' && !editing\"" in groups                                                               # the list is not stacked under the editor any more
    assert 'data-table="group-list"' in groups and 'data-field="group-filter"' in groups and "const rowsShown" in groups
    assert "<details" not in groups                                                                                       # the limits are visible, not hidden
    # every control the earlier contracts and tests rely on is still there
    for marker in ('data-table="group-services"', 'data-group-service', 'data-group-pick', 'data-action="group-impact"', 'data-action="group-provision-open"', 'data-panel="group-provision"',
                   'data-form="group-access"', 'data-form="egress"', 'data-action="save-egress"', 'data-form="group-fold"', 'data-field="group-traffic-amount"', 'data-field="group-traffic-unit"',
                   'data-field="group-multilogin"', "data-action=\"group-prov-confirm\"", "ServiceDetails", "ProvisioningProgress", "ConfirmDialog"):
        assert marker in groups, marker
    # the service permission, quota and session-limit logic is untouched
    for logic in ("saveGroup", "previewImpact", "queueProvision", "saveAccess", "saveEgress", "runFold", "confirm_count", "sessionMax", "ceilingOf"):
        assert logic in groups, logic
    assert "provisioning/repair" in groups and "confirm: true" in groups and "unsavedLeave" in groups


def test_a_new_catalog_group_opens_on_isp_access_and_saving_never_provisions_by_itself():
    groups = text("views/Groups.vue")
    assert 'edit(fresh, "access")' in groups and "watch(tab" in groups
    save = groups[groups.index("async function saveGroup"):groups.index("// ---- create a group ----")]
    assert "scanProvision()" in save and "queueProvision" not in save                                                      # looked at, never queued by saving
    assert 'api("/api/groups/" + editing.value.id' in save


# ---------------------------------------------------------------------------------------------------------------------------- ISPs

def test_isp_page_is_a_table_by_default_with_a_docked_panel_and_keeps_every_tab_and_rule():
    isp = text("views/Resellers.vue")
    assert 'localStorage.getItem("ng-isp-view") === "tree" ? "tree" : "list"' in isp                                       # the table scales to many ISPs; the chart is one click away
    assert 'data-table="isp-list"' in isp and 'data-field="isp-filter"' in isp and 'data-field="isp-view"' in isp and 'class="pn-split"' in isp
    for tab in ("overview", "edit", "login", "permissions", "groups"):
        assert f"tab = '{tab}'" in isp, tab
    for rule in ("capField", "capValue", "capTouched", "finiteCap", "is_savedServices", "deletable", "delete-preview", "startingGrants", "PermissionEditor", "isOwner()", "can('admins.create')",
                 "can('resellers.edit') || can('resellers.services')", "saveGroupAccess", "saveLogin", "UNLIMITED"):
        assert rule in isp, rule
    assert "if (cap !== Number(row.max_session_cap)) body.max_session_cap = cap" in isp                                     # only what changed is sent
    tree = text("components/IspTree.vue")
    assert '<slot name="lead" />' in tree and "is_searchBoth" in tree                                                      # the chart keeps its customer-name lookup


# ---------------------------------------------------------------------------------------------------------------------------- Online Users

def test_online_users_ras_filter_is_a_checkbox_grid_that_keeps_isp_and_protocol_and_the_one_router_link():
    page = text("views/Sessions.vue")
    assert "<CheckGrid" in page and 'data-filter="ras"' in page and "setFilter('ras', picked.join(','))" in page
    for kind in ("isp", "protocol"):
        assert f'data-filter="{kind}"' in page and f"setFilter('{kind}'" in page, kind
    assert "const rasIds = computed" in page and "rasIds.value.includes(item.nas_id)" in page                              # the connection history is filtered the same way
    # the server is only ever asked about ONE router: a comma list never reaches the API
    assert "read(rasIds.value[0] || \"\", at, pageSize)" in page and "mergedPage(" in page
    assert "...filters.value" not in page
    # counts, status and the authorized actions are still there
    for marker in ('data-field="online-count"', 'data-state="open"', 'data-action="disconnect"', 'data-block="pending-leases"', 'data-action="review-lease"', 'data-action="clear-filter"', "ConfirmDialog"):
        assert marker in page, marker
    assert "disconnect_status" in page and "/api/sessions/${item.id}/disconnect" in page


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is not installed")
def test_the_multi_router_merge_returns_exactly_what_one_combined_server_query_would():
    script = r"""
    import { mergedPage } from %s
    let seed = 7; const rand = () => (seed = (seed * 1103515245 + 12345) %% 2147483648) / 2147483648
    const routers = { a: [], b: [], c: [] }
    const sizes = { a: 450, b: 37, c: 120 }                       // a has more than two 200-row pages
    let n = 0
    for (const [name, count] of Object.entries(sizes)) for (let i = 0; i < count; i++) {
      const minute = Math.floor(rand() * 90)                      // many equal stamps: the tie-break must hold
      routers[name].push({ id: "s" + String(n++).padStart(5, "0"), nas_id: name, started_at: new Date(Date.UTC(2026, 10, 21, 12, 0, 0) - minute * 60000).toISOString().replace(".000Z", "") })
    }
    const order = (a, b) => (a.started_at < b.started_at ? 1 : a.started_at > b.started_at ? -1 : a.id < b.id ? -1 : 1)
    const server = (rows) => async (at, size) => { const sorted = [...rows].sort(order); return { items: sorted.slice((at - 1) * size, at * size), total: sorted.length } }
    const picks = [["a", "b"], ["b", "c"], ["a", "b", "c"]]
    let checked = 0
    for (const pick of picks) {
      const all = pick.flatMap((name) => routers[name]).sort(order)
      for (const size of [20, 50]) for (const at of [1, 2, 3, Math.ceil(all.length / size), Math.ceil(all.length / size) + 1]) {
        const got = await mergedPage(pick.map((name) => server(routers[name])), at, size)
        const want = all.slice((at - 1) * size, at * size)
        if (got.total !== all.length) throw new Error("total " + pick + " " + got.total + " != " + all.length)
        if (JSON.stringify(got.items.map((x) => x.id)) !== JSON.stringify(want.map((x) => x.id))) throw new Error("page " + pick + " size " + size + " at " + at)
        checked++
      }
    }
    console.log(JSON.stringify({ checked }))
    """ % json.dumps((SRC / "sessionMerge.js").as_uri())
    done = subprocess.run(["node", "--input-type=module", "-e", script], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout.strip().splitlines()[-1])["checked"] == 30


# ---------------------------------------------------------------------------------------------------------------------------- words and bundle

def test_every_new_word_exists_in_both_languages_with_the_same_slots():
    table = pairs("i18nAdvanced.js")
    keys = [key for key in table if key.startswith(("grp_", "isp_", "on_"))]
    assert len(keys) >= 18
    for key in keys:
        en, fa = table[key]
        assert en.strip() and re.search(r"[؀-ۿ]", fa), key
        assert sorted(re.findall(r"\{\w+\}", en)) == sorted(re.findall(r"\{\w+\}", fa)), key
    used = set()
    for page in ("views/Groups.vue", "views/Resellers.vue", "views/Sessions.vue"):
        used |= set(re.findall(r"t\('((?:grp|isp|on)_\w+)'\)", text(page)))
    assert sorted(key for key in used if key not in table) == []


def test_the_built_bundle_ships_the_redesign():
    index = (DIST / "index.html").read_text()
    bundle = (DIST / re.search(r'src="/(assets/index-[^"]+\.js)"', index).group(1)).read_text()
    css = "".join(path.read_text() for path in (DIST / "assets").glob("index-*.css"))
    for marker in ("group-editor", "group-list", "isp-list", "online-sessions", "data-filter", "grp_tab_access"):
        assert marker in bundle, marker
    for selector in (".pn-head", ".kv", ".pbar", ".seg"):
        assert selector in css, selector
