"""Backend error codes are words in the panel, never a bare snake_case code (found 2026-11-25: 279 of 539 backend codes had no translation)."""
import pathlib
import re

SRC = pathlib.Path(__file__).resolve().parents[1] / "frontend" / "src"


def text(name):
    return (SRC / name).read_text(encoding="utf-8")


def pairs(name):
    return {key: (en, fa) for key, en, fa in re.findall(r'^\s*([A-Za-z0-9_]+): \["((?:[^"\\]|\\.)*)", "((?:[^"\\]|\\.)*)"\]', text(name), re.M)}


def test_an_untranslated_code_is_framed_in_a_sentence_never_shown_bare():
    i18n = text("i18n.js")
    assert 'table.err_generic.replace("{code}"' in i18n and "/^[a-z][a-z0-9_]*$/" in i18n
    words = pairs("i18nErrors.js")
    en, fa = words["err_generic"]
    assert "{code}" in en and "{code}" in fa
    assert re.search("[؀-ۿ]", fa), "the frame has a Persian text"


def test_the_added_texts_exist_in_both_languages_and_are_merged():
    words = pairs("i18nErrors.js")
    assert len(words) > 200
    for key, (en, fa) in words.items():
        assert en.strip() and fa.strip(), key
        assert not re.fullmatch(r"[a-z0-9_]+", en), f"{key}: English text is a bare code"
        assert re.search("[؀-ۿ]", fa), f"{key}: the Persian text has no Persian letters"
    i18n = text("i18n.js")
    assert 'import { errorWords } from "./i18nErrors"' in i18n
    assert "Object.assign(messages.fa, errorWords.fa)" in i18n and "Object.assign(messages.en, errorWords.en)" in i18n


def test_the_added_texts_do_not_replace_an_earlier_translation():
    added = {key for key in pairs("i18nErrors.js") if key.startswith("e_")}
    earlier = set()
    for path in SRC.glob("i18n*.js"):
        if path.name != "i18nErrors.js":
            earlier |= set(re.findall(r"^\s*(e_[a-z0-9_]+):", path.read_text(encoding="utf-8"), re.M))
    assert not added & earlier, sorted(added & earlier)
