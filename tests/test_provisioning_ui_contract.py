"""Source contract for automatic provisioning in the UI (Owner directive 2026-11-21): no screen asks the administrator to provision customers in small batches; creation and
group-wide changes show measured progress; every state has words in both languages. Static checks of the Vue sources and the built bundle (a browser check is done separately)."""
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "frontend/src"
DIST = Path(__file__).resolve().parents[1] / "frontend/dist"


def text(path):
    return (SRC / path).read_text(encoding="utf-8")


def i18n_pairs(path):
    return {key: (en, fa) for key, en, fa in re.findall(r'(\w+): \["((?:[^"\\]|\\.)*)",\s*"((?:[^"\\]|\\.)*)"\]', text(path))}


def test_no_screen_asks_for_a_per_run_limit_or_manual_batches():
    for path in ("components/ProvisioningCheck.vue", "views/Groups.vue", "components/ProvisioningProgress.vue"):
        source = text(path)
        assert "limit: 500" not in source and "limit: 200" not in source and "max=\"500\"" not in source, path          # no hidden cap, no "500 per run" field
        assert "repair-limit" not in source and "scope.limit" not in source, path
    assert "confirm_count" in text("components/ProvisioningCheck.vue") and "confirm_count" in text("views/Groups.vue") and "confirm_count" in text("components/ProvisioningProgress.vue")


def test_creation_and_group_changes_show_measured_progress_without_selecting_customers():
    customers = text("views/Customers.vue")
    assert "ProvisioningProgress" in customers and ":batch-id=\"lastBatchId\"" in customers and "created.batch_id" in customers       # a bulk create shows its own batch's progress
    assert "ProvisioningProgress" in text("components/BatchHistory.vue")                                                    # and so does every saved batch
    groups = text("views/Groups.vue")
    assert ":group-id=\"provisionFor.id\"" in groups and "scanProvision()" in groups                                        # saving a group scans at once; one confirmation; progress follows
    assert "gr_prov_confirm" in groups and "provConfirmReady" in groups                                                     # large jobs ask for the number to be typed
    panel = text("components/ProvisioningProgress.vue")
    for endpoint in ("/api/business/provisioning/progress", "/progress/customers", "/progress/export", "/retry-provisioning", "/api/business/provisioning/repair"):
        assert endpoint in panel, endpoint
    assert "setTimeout(load" in panel and "settled" in panel                                                                 # it refreshes by itself until the queue is empty
    for state in ("verified", "waiting", "provisioning", "partial", "failed", "backend_unavailable", "not_started"):
        assert state in panel and "pp_" in panel, state


def test_every_progress_word_exists_in_both_languages_with_the_same_placeholders():
    pairs = i18n_pairs("i18nProvisioning.js")
    panel = text("components/ProvisioningProgress.vue") + text("views/Groups.vue") + text("components/CustomerServices.vue")
    used = set(re.findall(r"t\('((?:pp|gr_prov|gr_impact|sv_last)_\w+)'", panel)) | set(re.findall(r't\("((?:pp|gr_prov|gr_impact|sv_last)_\w+)"', panel))
    used |= {f"pp_{s}" for s in ("verified", "waiting", "provisioning", "partial", "failed", "backend_unavailable", "not_started")}
    missing = sorted(key for key in used if key not in pairs and key not in i18n_pairs("i18nAdvanced.js"))
    assert missing == []
    for key, (en, fa) in pairs.items():
        assert en.strip() and fa.strip() and re.search(r"[؀-ۿ]", fa) or fa == en, key
        assert sorted(re.findall(r"\{\w+\}", en)) == sorted(re.findall(r"\{\w+\}", fa)), key
    assert "i18nProvisioning" in text("i18n.js") and pairs["e_repair_count_changed"] and "500" not in pairs["e_repair_limit"][0]


def test_the_partial_state_and_last_sync_are_shown_in_customer_edit_and_the_bundle_carries_them():
    assert 'partial: ["warn", "alert"]' in text("components/StatusPill.vue")
    edit = text("components/CustomerServices.vue")
    assert '"partial"' in edit and "last_sync" in edit and "sv_last_sync" in edit
    bundle = "".join(path.read_text(encoding="utf-8") for path in (DIST / "assets").glob("index-*.js"))
    assert "pp_partial" in bundle and "data-module" in bundle and "confirm_count" in bundle
