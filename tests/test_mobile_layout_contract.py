"""Phones. The page must be usable in a mobile browser in Persian (right to left) and English: the menu opens in BOTH directions, nothing is taller than the visible screen,
a focused field does not make iOS zoom the page, popovers stay on screen, and every new password string exists in both languages. Source-level contracts for what a real
browser measured (the drawer rectangles at 320-414 px in fa and en, dialogs, the keyboard-shortened viewport); WebKit itself is not available here, which the release report states."""
import re
from pathlib import Path

from tests.test_dashboard_ui_contract import messages

SRC = Path(__file__).parent.parent / 'frontend' / 'src'
CSS = (SRC / 'style.css').read_text()
HTML = (SRC.parent / 'index.html').read_text()


def phone_block():
    start = CSS.index('@media (max-width: 860px)') if '@media (max-width: 860px)' in CSS else CSS.index('.rail.open')
    return CSS[start:start + 4000]


def specificity(selector):
    """(ids, classes+attributes+pseudo-classes, elements) of one simple selector chain: enough to compare the drawer rules."""
    ids = len(re.findall(r'#[\w-]+', selector))
    classes = len(re.findall(r'\.[\w-]+|\[[^\]]+\]|:(?!:)[\w-]+', selector))
    stripped = re.sub(r'#[\w-]+|\.[\w-]+|\[[^\]]+\]|:+[\w-]+', ' ', selector)
    return ids, classes, len(re.findall(r'\b[a-zA-Z][\w-]*', stripped))


def test_the_viewport_lets_the_keyboard_shrink_the_layout_and_keeps_zoom_allowed():
    meta = re.search(r'<meta name="viewport" content="([^"]+)"', HTML).group(1)
    assert 'width=device-width' in meta and 'initial-scale=1' in meta and 'interactive-widget=resizes-content' in meta
    assert 'maximum-scale' not in meta and 'user-scalable' not in meta                                    # pinch zoom stays available (accessibility)


def test_the_open_menu_outranks_the_right_to_left_closed_rule_so_it_opens_in_persian():
    """Root cause of the Persian phone menu: `html[dir="rtl"] .rail` (0,2,1) kept `transform: translateX(102%)` while `.rail.open` (0,2,0) lost, so the open drawer never entered the screen."""
    assert 'html[dir="rtl"] .rail' in CSS and 'translateX(102%)' in CSS                                    # the closed state in RTL slides out to the right
    rtl_closed = specificity('html[dir="rtl"] .rail')
    opened = [s.strip() for s in re.search(r'(\.rail\.open[^{]*)\{\s*transform:\s*none', CSS).group(1).split(',')]
    assert 'html[dir="rtl"] .rail.open' in opened
    assert specificity('html[dir="rtl"] .rail.open') > rtl_closed                                          # strictly more specific
    # and it is written after the closed rules, so source order cannot undo it either
    assert CSS.index('html[dir="rtl"] .rail.open') > CSS.index('html[dir="rtl"] .rail {') if 'html[dir="rtl"] .rail {' in CSS else True


def test_nothing_layout_critical_is_sized_by_the_tall_100vh_alone():
    """`100vh` is the height with the browser's address bar hidden: taller than what a phone shows. Every use is followed by its dynamic-viewport twin in the same rule."""
    for rule in re.findall(r'[^{}]*\{[^{}]*\}', re.sub(r'/\*.*?\*/', '', CSS, flags=re.S)):
        if re.search(r'(?<!calc\()(?<![\w-])100vh', rule) or 'vh)' in rule:
            assert '100dvh' in rule or '88dvh' in rule, rule.strip()[:160]
    for path in list((SRC / 'views').glob('*.vue')) + list((SRC / 'components').glob('*.vue')):
        text = path.read_text()
        style = text[text.find('<style'):] if '<style' in text else ''
        for rule in re.findall(r'[^{}]*\{[^{}]*\}', style):
            if '100vh' in rule:
                assert '100dvh' in rule, (path.name, rule.strip()[:120])


def test_the_drawer_fills_the_visible_height_and_keeps_its_last_link_above_the_home_indicator():
    drawer = re.search(r'\.rail \{ position: fixed;[^}]*\}', CSS).group(0)
    assert 'inset-block: 0' in drawer and 'height: auto' in drawer and 'safe-area-inset-bottom' in drawer
    assert 'height: 100vh' not in drawer


def test_a_dialog_taller_than_the_screen_scrolls_and_never_loses_its_top_or_bottom():
    backdrop = re.search(r'\.dialog-backdrop \{[^}]*\}', CSS).group(0)
    dialog = re.search(r'\n\.dialog \{[^}]*\}', CSS).group(0)
    assert 'display: flex' in backdrop and 'overflow-y: auto' in backdrop and 'place-items' not in backdrop       # a grid-centred box clips its top when it is taller than the screen
    assert 'margin: auto' in dialog and 'dvh' in dialog and 'overflow: auto' in dialog
    assert re.search(r'@media \(max-width: 640px\) \{[^@]*\.dialog \{ max-height: calc\(100vh - 16px\); max-height: calc\(100dvh - 16px\)', CSS)
    assert 'safe-area-inset-bottom' in CSS[CSS.index('@media (max-width: 640px) {\n  .dialog-backdrop'):]


def test_a_touch_screen_never_focuses_a_field_smaller_than_16px_so_ios_does_not_zoom():
    blocks = re.findall(r'@media \(pointer: coarse\) \{(.*?)\n\}', CSS, re.S)
    block = next(b for b in blocks if 'font-size: 16px' in b)                                              # (an older coarse-pointer block sets tap heights)
    assert all(kind in block for kind in ('select', 'textarea', 'input'))


def test_popovers_open_in_the_flow_on_a_phone_in_both_directions():
    assert re.search(r'@media \(max-width: 640px\) \{.*\.menu \{ position: static', (SRC / 'components' / 'MultiPick.vue').read_text())
    servers = (SRC / 'views' / 'Servers.vue').read_text()
    placement = (SRC / 'menuPlacement.js').read_text()
    # the Servers More menu is a portal (ActionMenu) placed inside the viewport and capped to it, mirrored for RTL (menuPlacement.js)
    assert '<ActionMenu' in servers and 'placeMenu' in (SRC / 'components' / 'ActionMenu.vue').read_text()
    assert 'maxWidth' in placement and 'rtl' in placement
    assert '.menu { max-width: calc(100vw - 24px)' in CSS                                                  # the account menu is capped to the screen
    assert 'left:' not in re.search(r'@media \(max-width: 640px\) \{.*?\n\}', CSS[CSS.index('phones and touch screens'):], re.S).group(0)    # logical insets only: it mirrors in RTL


def test_phone_text_is_not_inflated_when_the_device_turns():
    assert re.search(r'html \{[^}]*-webkit-text-size-adjust: 100%', CSS)


def test_every_password_string_exists_in_both_languages_including_those_built_at_run_time():
    table = messages()
    needed = {'bk_fmt_' + mode for mode in ('numeric', 'letters', 'alnum', 'mixed', 'mixedSym', 'same')} | {'bk_case_' + c for c in ('both', 'upper', 'lower')}
    needed |= {'bk_pwMode' + m for m in ('Numeric', 'Letters', 'Alnum', 'Mixed', 'Same')} | {'e_password_length', 'e_password_policy', 'e_password_space_too_small'}
    needed |= {'bk_pwSettings', 'bk_pwLength', 'bk_pwImpossible', 'bk_pwAllowRepeats', 'bk_pwSameWarn', 'bk_resTitle', 'bk_resNote', 'bk_resCopy', 'bk_resCsv', 'bk_resClose', 'bk_resCopied'}
    for language in ('en', 'fa'):
        missing = sorted(key for key in needed if not table[language].get(key))
        assert not missing, (language, missing)
    for key in needed:
        assert table['fa'][key] != table['en'][key], key                                                   # translated, not copied


def test_a_grid_field_and_a_fieldset_can_shrink_to_a_phone_so_no_form_pushes_the_page_sideways():
    """Measured at 320 px in English: `.field` (grid, one `auto` track) grew to its widest child's minimum and a nowrap row of an input and two icon buttons pushed the create form
    17 px past the screen. `minmax(0, 1fr)` lets the track shrink; a fieldset has a min-content minimum by default, so it is released too."""
    assert re.search(r'\.field \{[^}]*grid-template-columns: minmax\(0, 1fr\)', CSS)
    assert re.search(r'\nfieldset \{ min-width: 0; \}', CSS)
    assert re.search(r'input\[type="file"\] \{ max-width: 100%; min-width: 0; \}', CSS)


def test_a_label_and_value_table_is_exactly_as_wide_as_its_container_on_a_phone():
    phone = CSS[CSS.index('phones and touch screens'):]
    block = re.search(r'@media \(max-width: 640px\) \{.*?\n\}', phone, re.S).group(0)
    assert 'table.view { table-layout: fixed; width: 100%; }' in block and 'table.view th { width: 34%; min-width: 0;' in block
    assert re.search(r'table\.view td input[^{]*\{ max-width: 100%; min-width: 0', block)


def test_every_data_table_scrolls_inside_its_own_container_instead_of_widening_the_page():
    """A `<table>` with several columns and no scrolling parent is as wide as its cells need: on a 320 px screen Accounting's by-group table, the usage report, the NAS list, the backup
    list and the settings tables pushed the whole page sideways. Each is inside `.table-wrap`; the exceptions below scroll or fit by their own rule (label/value tables use the fixed layout
    above, a dialog scrolls itself, the RAS list and the app tabs have their own wrapper rules)."""
    allowed_classes = ('view', 'wrap-table', 'ras-table')
    allowed_files = {'ServiceDialog.vue'}                                                                  # inside a dialog, which scrolls
    problems = []
    for path in sorted(list((SRC / 'views').glob('*.vue')) + list((SRC / 'components').glob('*.vue'))):
        if path.name in allowed_files:
            continue
        lines = path.read_text().split('\n')
        for number, line in enumerate(lines, 1):
            if '<table' not in line:
                continue
            tag = re.search(r'<table([^>]*)>', line)
            classes = re.search(r'class="([^"]*)"', tag.group(1)).group(1).split() if tag and 'class="' in tag.group(1) else []
            if any(name in classes for name in allowed_classes):
                continue
            around = ' '.join(lines[max(0, number - 4):number])
            if 'table-wrap' not in around and 'overflow-x' not in around:
                problems.append(f'{path.name}:{number}')
    assert not problems, problems


def test_a_long_button_label_in_the_ras_header_wraps_instead_of_widening_a_320px_page():
    """Found on production data (Persian label, 297 px in a 296 px header): buttons are nowrap by default."""
    source = (SRC / 'views' / 'Ras.vue').read_text()
    assert re.search(r'\.ras-head :deep\(button\) \{ white-space: normal; max-width: 100%;', source)             # :deep: the restart button belongs to a child component, which a plain scoped selector never reaches


def test_a_long_radius_status_pill_wraps_inside_its_cell_on_a_320px_phone():
    """Found on production data: the static FreeRADIUS entry's pill was 313 px in a 270 px cell, 18 px of sideways scroll on the RAS page at 320 px."""
    source = (SRC / 'views' / 'Ras.vue').read_text()
    assert re.search(r'\.ras-radius \.pill \{[^}]*white-space: normal;[^}]*max-width: 100%|\.ras-radius \.pill \{[^}]*max-width: 100%;[^}]*white-space: normal', source)
