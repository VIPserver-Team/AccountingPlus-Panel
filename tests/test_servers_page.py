"""The compact Servers page, its dialogs and the Tunnel Manager list: the panel files are read as text (the pages themselves were checked in a browser, desktop and phone, English
LTR and Persian RTL). Every sentence a component shows has English AND Persian, every code the removal can stop with has words, and the two normal actions are the ones on the page."""
import re
from pathlib import Path

from ng.ras import server_decommission  # noqa: F401  (the codes below are the ones it raises)

SRC = Path(__file__).resolve().parents[1] / "frontend/src"
PAGES = [SRC / "views/Servers.vue", SRC / "views/Tunnels.vue"] + [SRC / "components" / name for name in (
    "Modal.vue", "ServerFormModal.vue", "ServerDeleteModal.vue", "ServerDomainModal.vue", "TunnelFormModal.vue", "OneClickSetup.vue")]
WORDS = "".join((SRC / name).read_text(encoding="utf-8") for name in ("i18n.js", "i18nManage.js", "i18nSetup.js", "i18nServers.js", "i18nProduct.js", "i18nSanaeiOps.js"))


def has_both_languages(key: str) -> bool:
    pair = re.search(r"\b" + re.escape(key) + r": \[\s*(\"(?:[^\"\\]|\\.)*\"),\s*(\"(?:[^\"\\]|\\.)*\")\s*\]", WORDS)
    if pair:
        return bool(pair.group(1).strip('"').strip()) and bool(pair.group(2).strip('"').strip())
    fa = re.search(r"\b" + re.escape(key) + r": \"[^\"]+\"", WORDS)                  # i18n.js keeps one table per language
    return bool(fa) and WORDS.count(key + ":") >= 2


def test_every_label_the_new_pages_use_has_both_languages():
    used = set()
    for path in PAGES:
        text = path.read_text(encoding="utf-8")
        used |= set(re.findall(r"\bt\(\s*'([A-Za-z0-9_]+)'\s*\)", text))
        used |= set(re.findall(r"\bt\(\s*\"([A-Za-z0-9_]+)\"\s*\)", text))
    assert len(used) > 80
    missing = sorted(key for key in used if not has_both_languages(key))
    assert not missing, f"labels without text in both languages: {missing}"


def test_dynamic_labels_are_complete_too():
    for prefix, names in (("v_keep_", server_decommission.KEEPS), ("v_st_", ("check", "backup", "sanaei", "panel_records", "tunnels", "orphans", "firewall", "verify", "record"))):
        for name in names:
            assert has_both_languages(prefix + name), prefix + name
    for key in ("v_role" + word for word in ("Active", "Standby", "Failed", "Off", "New")):
        assert has_both_languages(key), key
    for key in ("v_warn_live_connections", "v_warn_live_connections_unknown", "s_st_firewall", "s_st_firewall_certificate", "s_st_firewall_inbounds", "v_fwNone", "v_fwUnchecked", "v_fwOpened"):
        assert has_both_languages(key), key


def test_every_reason_a_removal_or_a_firewall_step_can_give_has_a_sentence_in_both_languages():
    codes = ["panel_has_customers", "tunnel_in_use", "sanaei_not_ours", "sanaei_state_unknown", "server_unreachable", "inventory_unreadable", "write_not_approved",
             "backup_failed", "backup_hash_mismatch", "backup_unreadable", "sanaei_removal_failed", "tunnel_removal_failed", "firewall_rules_remain", "server_not_clean", "server_kept",
             "orphan_sweep_failed", "firewall_rule_not_in_force", "firewall_rule_after_block", "firewall_rule_remains", "firewall_state_unreadable", "confirmation_mismatch"]
    backend = (SRC.parents[1] / "backend/ng/ras/server_decommission.py").read_text(encoding="utf-8")
    for code in codes:
        assert has_both_languages("e_" + code), code
    raised_all = set(re.findall(r'stop\("([a-z_]+)"', backend) + re.findall(r'"code": "([a-z_]+)"', backend) + re.findall(r'reason="([a-z_]+)"', backend)
                     + re.findall(r'raise ValueError\("([a-z_]+)"', backend))
    assert {"panel_has_customers", "sanaei_not_ours", "sanaei_removal_failed", "tunnel_removal_failed", "firewall_rules_remain", "server_not_clean", "backup_failed"} <= raised_all
    for raised in raised_all - {"live_connections", "live_connections_unknown"}:                       # (warnings: v_warn_*, checked above)
        assert raised in codes or has_both_languages("e_" + raised), raised


def test_the_servers_page_is_a_list_with_one_primary_action_and_everything_else_in_a_portal_more_menu():
    page = (SRC / "views/Servers.vue").read_text(encoding="utf-8")
    for needle in ('data-action="add-server"', 'data-action="install-sanaei"', 'data-action="test"', 'data-action="edit"', 'data-action="delete"', 'data-action="domain-ssl"', 'data-action="remove-record"',
                   "ServerFormModal", "ServerDeleteModal", "OneClickSetup", "v_colName", "v_colIp", "v_colLoc", "v_colSsh", "v_colSanaei", 'data-col="connection"', 'data-col="sanaei"', 'data-role=', "<ActionMenu"):
        assert needle in page, needle
    assert "<form" not in page and "<input" not in page                                                      # nothing inline: every form is a dialog
    assert len(re.findall(r"<th[ >]", page)) == 6                                                            # name, address, location / role, SSH status, Sanaei status, actions
    assert "<details" not in page and "sv-menu" not in page and "sv-more" not in page                        # the old in-table menu (trapped by the table's scroll area) is gone
    assert page.index('data-action="install-sanaei"') < page.index("<ActionMenu") < page.index('data-action="delete"')   # the primary step first; Delete only inside More, never beside it
    assert page.count('role="menuitem"') >= 7 and 'role="separator"' in page                                 # every action in the menu is a real menu item
    assert "/api/tunnels/servers/" in page and "decommission" not in page                                    # the delete flow lives in its own dialog
    assert "approve-writes" not in page and "adopt" not in page.lower()                                      # permissions are the Edit dialog's, one confirmation does the rest
    for permission in ("servers.operate", "servers.edit", "servers.delete", "servers.create"):                 # every action keeps its permission check
        assert permission in page, permission


def test_the_more_menu_is_rendered_outside_every_scrolling_container_and_is_a_real_menu():
    menu = (SRC / "components/ActionMenu.vue").read_text(encoding="utf-8")
    assert '<Teleport to="body">' in menu and "position: fixed" in menu                                       # a portal: no .table-wrap can clip it or make it scroll
    for needle in ('role="menu"', 'aria-haspopup="menu"', "aria-expanded", '"Escape"', '"ArrowDown"', '"ArrowUp"', '"Home"', '"End"', '"Tab"', "pointerdown", "placeMenu", "scroll", "resize"):
        assert needle in menu, needle
    placement = (SRC / "menuPlacement.js").read_text(encoding="utf-8")
    assert '"below"' in placement and '"above"' in placement and '"beside"' in placement and "maxHeight" in placement   # opens below, flips above, falls back beside, and caps what cannot fit
    scenario = (SRC.parent / "e2e/scenarios-servers-menu.mjs").read_text(encoding="utf-8")
    for needle in ("elementFromPoint", "clippers", "wrapScrolls", "portal", "bottom-edge", "[390, 844]", "[1440, 900]", '"fa"'):              # the browser regression test fails when anything is clipped
        assert needle in scenario, needle


def test_the_placement_rules_pass_their_unit_checks():
    import shutil
    import subprocess

    node = shutil.which("node")
    if not node:
        import pytest

        pytest.skip("Node is not installed here; the browser suite runs the same checks")
    done = subprocess.run([node, str(SRC.parent / "e2e/unit.mjs")], capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_add_server_dialog_has_only_the_normal_fields_and_pins_the_host_identity_before_saving():
    form = (SRC / "components/ServerFormModal.vue").read_text(encoding="utf-8")
    for needle in ('data-field="server-name"', 'data-field="server-ip"', 'data-field="server-port"', 'data-field="server-user"', 'data-field="server-secret"', 'data-field="server-where"',
                   'data-action="test-connection"', 'data-action="save-server"', "/api/tunnels/servers/probe", 'data-action="trust-key"', "host_fp"):
        assert needle in form, needle
    assert re.search(r':disabled="!canSave"', form) and "connected.value" in form                         # Save only after a connection that pinned the key
    assert 'value="source"' in form and 'value="exit"' in form                                              # Iran or Foreign


def test_removing_a_server_is_one_screen_with_the_scope_first_and_one_typed_name_and_the_remote_part_is_opt_in():
    modal = (SRC / "components/ServerDeleteModal.vue").read_text(encoding="utf-8")
    assert "/detach/preview" in modal and '/detach"' in modal and 'data-field="confirm-name"' in modal and "typed.value === props.server.name" in modal
    assert 'data-block="removes"' in modal and 'data-block="keeps"' in modal and 'data-block="remote-scope"' in modal
    assert "destroyRemote = ref(false)" in modal                                                           # the remote removal is off unless the Owner ticks it, and its scope is shown before
    assert "blockers" not in modal and "record-only" not in modal and "FreshPassword" not in modal and "ConfirmDialog" not in modal   # no blocker list, no second dialog, no extra password


def test_the_tunnel_manager_lists_what_the_owner_asked_for_and_does_not_repeat_the_installation():
    page = (SRC / "views/Tunnels.vue").read_text(encoding="utf-8")
    for needle in ("v_colTunnel", "v_colSource", "v_colDest", "v_colEngine", "v_colDistance", "v_colHealth", "v_colStatus", "v_roleActive", "v_roleStandby", "v_roleFailed",
                   'data-action="edit"', 'data-action="test"', 'data-action="delete"', 'data-action="add-tunnel"'):
        assert needle in page, needle
    assert "/api/tunnels/pool" not in page and "oneclick" not in page.lower() and "setup/preview" not in page      # installing Sanaei is not here
    assert "<form" not in page and "<input" not in page and "details" not in page.split("<template>", 1)[1]    # a list and dialogs; diagnostics are folded inside the edit dialog
    modal = (SRC / "components/TunnelFormModal.vue").read_text(encoding="utf-8")
    assert "<details" in modal and "diagnose" in modal and "check_interval" in modal                         # advanced stays collapsed
