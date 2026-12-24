"""Source-level contracts for the Telegram Menu Builder (Telegram -> Bot menu, Owner only). The behaviour itself is proven by `node frontend/e2e/unit.mjs` (the editing model) and the
browser scenarios U11-menu-builder, U11-menu-editing and U11-menu-conflicts-roles (the real menu API in the lab); these tests pin what a source review must always find: the legacy words,
the documented routes and limits of the schema-54 API (docs/ui/CODEX-HANDOFF-2026-11-24-TELEGRAM-MENU-RESTORATION.md), the permissions and the safety rules."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "frontend/src"


def text(path):
    return (SRC / path).read_text(encoding="utf-8")


def pairs(path):
    body = text(path)
    return {key: (en, fa) for key, en, fa in re.findall(r'(\w+): \["((?:[^"\\]|\\.)*)",\s*"((?:[^"\\]|\\.)*)"\]', body)}


WORDS = pairs("i18nMenu.js")


def test_the_legacy_persian_wording_is_kept_where_the_control_is_the_same():
    legacy = {"mb_title": "منوی ربات تلگرام", "mb_role_owner": "مدیریت مرکزی", "mb_role_isp": "نماینده", "mb_role_customer": "مشتری", "mb_structure": "ساختار منو",
              "mb_pool": "دکمه‌های آماده برای افزودن", "mb_props": "ویژگی دکمه", "mb_label": "نام دکمه", "mb_emoji": "ایموجی", "mb_visible": "نمایش در منو", "mb_remove": "برداشتن از منو",
              "mb_preview": "پیش‌نمایش", "mb_save": "ذخیره منو", "mb_revert": "بازگشت به آخرین ذخیره", "mb_restorePrev": "بازگشت به نسخهٔ قبلی", "mb_restoreDefault": "بازگردانی پیش‌فرض"}
    for key, fa in legacy.items():
        assert WORDS[key][1] == fa, key
    assert WORDS["mb_history"][1].startswith("تاریخچهٔ نسخه‌ها")
    for key, (en, fa) in WORDS.items():
        assert en.strip() and re.search(r"[؀-ۿ]", fa), key


def test_every_word_the_builder_and_its_model_use_exists_in_both_languages():
    component, model = text("components/TelegramMenuBuilder.vue"), text("telegramMenu.js")
    used = set(re.findall(r"\b[tf]\('((?:mb)_[A-Za-z]+)'", component))
    assert used, "the component uses its words through t() and f()"
    assert not sorted(k for k in used if k not in WORDS), sorted(k for k in used if k not in WORDS)
    # the words chosen from a code: one per problem the model can report, per change it can list, per role, per backend error
    for code in set(re.findall(r'code: "([A-Za-z]+)"', model)):
        assert "mb_p_" + code in WORDS, code
    for kind in ("added", "removed", "renamed", "moved", "hidden", "shown", "pageAdded", "pageRemoved", "pageRenamed"):
        assert f'"{kind}"' in model, kind
        assert "mb_c_" + kind in WORDS, kind
    for role in ("owner", "isp", "customer"):
        assert "mb_role_" + role in WORDS
    for code in ("action", "label", "size", "submenu", "no_previous", "revision_conflict", "role"):
        assert "e_telegram_menu_" + code in WORDS, code
    assert 'import { menuWords } from "./i18nMenu"' in text("i18n.js") and "menuWords.fa" in text("i18n.js") and "menuWords.en" in text("i18n.js")


def test_the_builder_uses_the_schema_54_layout_api_and_nothing_else():
    component = text("components/TelegramMenuBuilder.vue")
    assert "/api/telegram/menus/${role.value}" in component and "restore-${kind}" in component and "expected_revision" in component
    assert "draftBody(draft.value, doc.value.revision)" in component, "a save always names the revision it was made from"
    assert "/sales/telegram" not in component, "the legacy backend's routes are not used"
    assert "doc.value?.catalog" in component and "catalog.value" in component, "the actions come from the server's catalog, not a static list"
    assert "window.confirm" not in component and "window.prompt" not in component, "questions are asked in the page"
    assert "bot_id" in component and 'query.set("bot_id", botId.value)' in component, "an exact bot is selected with ?bot_id="
    assert "status === 409" in component and "telegram_menu_revision_conflict" in component


def test_the_limits_are_the_servers_and_the_preview_follows_the_handoff():
    model = text("telegramMenu.js")
    for line in ("MAX_PER_ROW = 6", "MAX_ROWS = 24", "MAX_PAGES = 16", "MAX_DEPTH = 4", "MAX_TEXT = 64"):
        assert line in model, line
    assert 'PAGE_ID = /^[a-z][a-z0-9_-]{0,23}$/' in model
    assert 'BACK = "⬅️ بازگشت"' in model and 'MAIN = "🏠 منوی اصلی"' in model
    assert "((item.emoji || \"\") + \" \" + (item.label || \"\")).trim()" in model, "the text is the trimmed emoji, one space, label"
    assert 'kind: inline ? "inline" : "reply"' in model, "the root is a reply keyboard, a submenu an inline keyboard"
    assert "nav: inline ?" in model, "Back and Main Menu are appended to submenus only"
    body = text("components/TelegramMenuBuilder.vue")
    assert 'dir="ltr"' in body and "data-testid=\"menu-preview\"" in body, "array order is kept left to right, as Telegram shows it"


def test_a_save_sends_only_what_the_api_accepts():
    model = text("telegramMenu.js")
    assert "out.submenu_id = item.submenu_id" in model and 'item.action_id === "submenu"' in model, "only the submenu action carries submenu_id"
    assert "export const draftBody = (draft, revision) => ({ ...cloneDraft(draft), expected_revision: revision })" in model
    assert "action_id: item.action_id, label: item.label ?? \"\", emoji: item.emoji ?? \"\", visible: item.visible !== false" in model, "no unknown key is ever sent (the API is strict)"


def test_the_menu_tab_is_for_the_owner_and_keeps_an_unsaved_draft():
    page = text("views/Telegram.vue")
    assert 'v-if="isOwner()" type="button" role="tab" data-tab="menus"' in page
    assert '<TelegramMenuBuilder v-if="menusSeen && isOwner()" v-show="tab === \'menus\'"' in page, "created on first use, then kept, so a draft survives a trip to another tab"
    assert 'onBeforeRouteLeave(() => (menuDirty.value ? window.confirm(t("unsavedLeave")) : true))' in page
    assert '(tab.value === "egress" || tab.value === "menus") && !isOwner()' in page, "a non-Owner is never left on the menu tab"
    component = text("components/TelegramMenuBuilder.vue")
    assert "beforeunload" in component and "emit(\"dirty\"" in component


def test_nothing_in_the_builder_edits_state_before_save_or_a_confirmed_restore():
    component = text("components/TelegramMenuBuilder.vue")
    writes = re.findall(r'method: "(?:PUT|POST|DELETE)"|post\(', component)
    assert len(writes) == 2, "exactly two writes: the PUT of Save and the restore POST"
    restore = component[component.index("async function restore(kind)"):component.index("function revert()")]
    assert "confirming.value = null" in restore
    assert "confirming = 'previous'" in component and "confirming = 'default'" in component, "both restores are asked first"
    assert "expected_revision: doc.value.revision" in restore, "a restore also names the revision it was made against"


def test_the_builder_says_which_menu_a_bots_chats_really_get_and_only_reads_to_do_so():
    """The 2026-11-25 live failure: the Owner edited the Owner menu of a bot whose only chat belongs to an ISP administrator, so the chat kept the ISP menu."""
    component = text("components/TelegramMenuBuilder.vue")
    model = text("telegramMenu.js")
    assert 'api("/api/telegram/bots/" + botId.value)' in component and 'api("/api/admins")' in component, "the bot's operators and the administrators' roles are READ"
    assert "M.effectiveMenus(detail, admins.value)" in component and "export function effectiveMenus" in model
    # the dispatcher's own rule (backend workflows._menu_role): an owner administrator on an owner-owned bot, otherwise the ISP menu
    assert 'adminRole === "owner" && botOwnerRole === "owner" ? "owner" : "isp"' in model
    for testid in ("menu-effective", "menu-role-mismatch"):
        assert f'data-testid="{testid}"' in component
    assert 'data-action="menu-go-effective"' in component
    assert 'role.value !== "customer"' in component, "customers' chats are not paired administrators: no warning there"
    assert "effective.value?.known" in component, "nothing is claimed when a role could not be read"
    words = ("mb_eff_line", "mb_eff_none", "mb_eff_why", "mb_mm_title", "mb_mm_body", "mb_mm_go")
    for key in words:
        assert key in WORDS and WORDS[key][0] and WORDS[key][1], key
    assert "{effective}" in WORDS["mb_mm_body"][1] and "{current}" in WORDS["mb_mm_body"][1]
    writes = re.findall(r'method: "(?:PUT|POST|DELETE)"|post\(', component)
    assert len(writes) == 2, "the notice adds no write"
