"""The panel side of delegated server administration (B31/B32, 2026-11-30): the permission rows, the Admin's assignment editor, the pages that show only what the backend will allow, the texts in both
languages. Static checks of the sources; the behaviour in the browser is scenario U20 (frontend/e2e/scenarios-v10.mjs). The backend enforces every rule; none of this is the security."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "frontend" / "src"
read = lambda path: (ROOT / path).read_text()
SERVERS = ["servers.read", "servers.create", "servers.edit", "servers.operate", "servers.delete"]


def test_the_permission_editor_lists_the_five_server_permissions_and_everything_leaves_them_out():
    source = read("permissions.js")
    assert 'id: "servers"' in source and all(f'"{name}"' in source.split('id: "servers"')[1].split("}")[0] for name in SERVERS)
    sensitive = re.search(r"const SENSITIVE = \[(.*?)\]", source, re.S).group(1)
    assert all(f'"{name}"' in sensitive for name in SERVERS)                 # the "Everything" template never hands them out
    assert '"servers.operate": "pm_serverOperate"' in source


def test_the_menu_offers_the_server_pages_for_servers_read_or_an_unlimited_ras_read_only():
    app = read("App.vue")
    for page in ("/servers", "/sanaei", "/shahan", "/tunnels"):
        assert re.search(r'\{ to: "%s", [^}]*perm: "servers\.read", servers: true' % page, app), page
    assert 'if (item.servers) return' in app and "serverAccess.value?.read_all" in app
    assert 'perm: "ras.read" },\n    { to: "/nas"' in app or '{ to: "/ras", key: "ras", icon: "router", perm: "ras.read" }' in app          # the NAS list keeps the older permission


def test_the_access_helpers_mirror_the_backend_rule_and_fall_back_to_the_admin_alone():
    manage = read("manage.js")
    assert "export async function loadServerAccess" in manage and "/api/servers/access" in manage and "older_backend: true" in manage
    assert "export function mayServer" in manage and "access.scope === \"all\"" in manage
    assert 'target.kind === "tunnel") return servers.has(target.source_id) && servers.has(target.exit_id)' in manage          # a tunnel needs both ends
    assert "ssh_server_id" in manage and "/api/servers/assignments" in manage


def test_the_admins_editor_is_one_component_that_asks_before_breaking_a_dependency():
    editor = read("components/ServerIsps.vue")
    assert "/api/servers/" in editor and "confirm" in editor and "isps-save" in editor and "isps-apply" in editor and "isp-conflicts" in editor
    assert "done.applied" in editor and "conflicts.value = done.conflicts" in editor
    for page in ("views/Servers.vue", "views/Sanaei.vue", "views/Shahan.vue"):
        source = read(page)
        assert "ServerIsps" in source and "loadAssignments" in source or "loadIspAssignments" in source, page
        assert re.search(r"isOwner\(\)[^\n]*ServerIsps|v-if=\"owner\"[^\n]*ServerIsps|v-if=\"isOwner\(\)\"[^\n]*ServerIsps", source), page          # the editor is the Admin's alone


def test_each_page_shows_a_control_only_with_the_matching_permission_and_keeps_the_admins_own_controls():
    servers, sanaei, shahan, tunnels = (read(f"views/{name}.vue") for name in ("Servers", "Sanaei", "Shahan", "Tunnels"))
    assert "mayServer('servers.create')" in servers
    # since 87d3bbf the per-row checks are named helpers the row and its More menu call (mayTest / mayEdit / mayDelete)
    assert 'mayTest = (server) => mayServer("servers.operate", asServer(server))' in servers and 'mayDelete = (server) => mayServer("servers.delete", asServer(server))' in servers
    assert 'v-else-if="mayTest(server)"' in servers and 'v-else-if="mayDelete(server)"' in servers
    assert "data-action=\"install-sanaei\"" in servers and servers.index('data-action="install-sanaei"') > servers.index('<template v-if="owner">')          # installing stays inside the Admin's block
    sanaei += read("components/SanaeiAdvanced.vue")  # Detailed controls are lazy-loaded inside the compact page.
    assert "mayPanel('servers.edit', panel)" in sanaei and "mayPanel('servers.operate', selected)" in sanaei and "mayPanel('servers.delete', selected)" in sanaei
    assert 'v-if="isOwner()" class="quiet" type="button" :disabled="busy" @click="reveal"' in sanaei and 'data-form="inbound"' in sanaei and 'v-if="isOwner()" class="row" data-form="inbound"' in sanaei
    assert "mayPanel('servers.operate')" in shahan and "mayPanel('servers.delete')" in shahan and "mayAdd" in shahan and "tokenPanel && mayWrite" in shahan          # the canary stays the Admin's
    assert "mayEdit(x)" in tunnels and tunnels.count("<template v-if=\"owner\">") >= 2          # ordering, enabling, testing and deleting stay the Admin's
    form = read("components/TunnelFormModal.vue") + read("components/ServerFormModal.vue")
    assert 'v-if="isOwner()" class="quiet" type="button" :disabled="busy || !' in form and 'editing && isOwner()' in form          # no diagnose, no write approval for an ISP administrator


def test_every_new_text_exists_in_english_and_persian_and_the_denials_are_sentences():
    servers = read("i18nServers.js")
    keys = ["pm_servers", "pm_serversNote", "pm_serverOperate", "si_label", "si_none", "si_edit", "si_title", "si_hint", "si_kind_server", "si_kind_panel", "si_save", "si_change", "si_apply", "si_conflictTitle",
            "si_c_panel_uses_server", "si_c_tunnel_uses_server", "si_c_panel_needs_server", "v_delegatedNote", "v_removeRecord", "v_removeRecordTitle", "v_removeRecordBody",
            "e_server_not_assigned", "e_column_not_permitted", "e_isp_missing", "e_assignment_invalid"]
    for key in keys:
        match = re.search(r"\b%s: \[(\"[^\"\n]+\"), (\"[^\"\n]+\")\]" % key, servers)
        assert match, key
        assert re.search(r"[؀-ۿ]", match.group(2)) and not re.search(r"[؀-ۿ]", match.group(1)), key          # an English text and a Persian one
    assert "si_conflictTitle" in read("components/ServerIsps.vue") and "si_c_" in read("components/ServerIsps.vue")
    assert "private or internal address" in read("i18nManage.js")                          # target_protected now also covers the public-hosts-only rule
