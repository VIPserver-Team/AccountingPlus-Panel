"""The theme system: one token vocabulary, five presets, readable text in every one. This is about the design tokens (frontend/src/themes.css), not about a page: a
theme that forgets a token or lets a text pair fall below WCAG AA would make some component unreadable only in that theme."""
import re
from pathlib import Path

import pytest

CSS = Path(__file__).resolve().parents[1] / "frontend" / "src" / "themes.css"
THEMES = ("midnight", "graphite", "ocean", "pearl", "sand")
DARK = {"midnight", "graphite", "ocean"}


def parse() -> dict[str, dict[str, str]]:
    text = re.sub(r"/\*.*?\*/", "", CSS.read_text(), flags=re.S)
    out = {}
    for selector, body in re.findall(r"([^{}]+)\{([^{}]*)\}", text):
        names = [s.strip() for s in selector.split(",")]
        theme = next((m.group(1) for n in names if (m := re.fullmatch(r':root\[data-theme="([\w-]+)"\]', n))), None)
        if theme is None:
            continue
        out[theme] = dict(re.findall(r"(--[\w-]+|color-scheme)\s*:\s*([^;]+);", body))
    return out


def rgb(value: str) -> tuple[float, float, float]:
    assert re.fullmatch(r"#[0-9a-fA-F]{6}", value), value
    return tuple(int(value[i:i + 2], 16) / 255 for i in (1, 3, 5))


def luminance(value: str) -> float:
    def lin(c):
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
    r, g, b = (lin(c) for c in rgb(value))
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a: str, b: str) -> float:
    hi, lo = sorted((luminance(a), luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


TOKENS = parse()


def test_the_five_presets_exist_and_share_one_vocabulary():
    assert set(TOKENS) == set(THEMES)
    reference = set(TOKENS["midnight"])
    for name in THEMES:
        assert set(TOKENS[name]) == reference, (name, sorted(reference ^ set(TOKENS[name])))
    for needed in ("--bg", "--surface", "--ink", "--accent", "--nav-bg", "--good-bg", "--bad-bg", "--warn-bg", "--info-bg", "--off-bg", "--sync-bg", "--scrim", "--org-node", "--chart-1"):
        assert needed in reference


def test_light_and_dark_presets_declare_the_matching_color_scheme_and_really_are_light_or_dark():
    for name in THEMES:
        assert TOKENS[name]["color-scheme"] == ("dark" if name in DARK else "light")
        assert (luminance(TOKENS[name]["--bg"]) < 0.08) == (name in DARK), name
        assert (luminance(TOKENS[name]["--surface"]) < 0.08) == (name in DARK), name


@pytest.mark.parametrize("name", THEMES)
def test_text_pairs_meet_wcag_aa_in_every_theme(name):
    t = TOKENS[name]
    pairs = [("--ink", s, 7.0) for s in ("--bg", "--surface", "--surface-2", "--surface-3")]
    pairs += [("--ink-2", s, 4.5) for s in ("--bg", "--surface", "--surface-2", "--surface-3")]
    pairs += [("--ink-3", s, 4.5) for s in ("--bg", "--surface", "--surface-2", "--surface-3")]
    pairs += [("--accent", s, 4.5) for s in ("--bg", "--surface", "--surface-2", "--accent-soft")]
    pairs += [("--accent-ink", "--accent", 4.5), ("--accent-ink", "--accent-hover", 4.5)]
    pairs += [("--nav-ink", "--nav-bg", 4.5), ("--nav-ink", "--nav-hover", 4.5), ("--nav-ink-strong", "--nav-active", 4.5), ("--nav-label", "--nav-bg", 4.5)]
    if (luminance(t["--nav-bg"]) < 0.08) == (name in DARK):
        pairs += [("--ink-3", "--nav-bg", 3.0)]                              # a rail of the page's own polarity can carry the page's muted ink (Starlight has a dark rail on a light page, with its own nav inks)
    for tone in ("good", "warn", "bad", "info", "off", "sync"):
        pairs += [(f"--{tone}", f"--{tone}-bg", 4.5), (f"--{tone}", "--surface", 4.5)]
        pairs += [(f"--{tone}-dot", "--surface", 3.0)]                      # the icon beside the word: a non-text contrast of 3:1
    failed = [(a, b, round(contrast(t[a], t[b]), 2), need) for a, b, need in pairs if contrast(t[a], t[b]) < need]
    assert not failed, failed


def test_the_status_colours_stay_distinguishable_without_colour_alone_being_the_signal():
    for name in THEMES:
        t = TOKENS[name]
        tones = {tone: t[f"--{tone}-bg"] for tone in ("good", "warn", "bad", "info")}
        assert len(set(tones.values())) == 4                                # four different backgrounds; the pill also always carries an icon and a word
