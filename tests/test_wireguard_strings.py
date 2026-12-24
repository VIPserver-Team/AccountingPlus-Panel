"""The WireGuard page never shows a raw key or a bare error code: every label the components use and every stable code the backend can answer with has a sentence in English AND
Persian (frontend/src/wgSimple.js), and nothing in the page text mentions SSH as something the Owner must do. The panel files are read as text; the page itself was checked in a browser."""
import json
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "frontend/src"
BACKEND = Path(__file__).resolve().parents[1] / "backend/ng/wireguard"
SIMPLE = (SRC / "wgSimple.js").read_text(encoding="utf-8")
COMPONENTS = [SRC / "views/WireGuard.vue"] + sorted((SRC / "components").glob("Wg*.vue"))


def table(name):
    start = SIMPLE.index(f"const {name} = {{")
    end = SIMPLE.index("\n}\n", start)
    body = SIMPLE[start:end]
    found = {}
    for m in re.finditer(r'\b([A-Za-z_][A-Za-z0-9_]*): \[\s*("(?:[^"\\]|\\.)*"),\s*("(?:[^"\\]|\\.)*")\s*\]', body):
        found[m.group(1)] = (json.loads(m.group(2)), json.loads(m.group(3)))
    return found


WORDS, PROBLEMS = table("words"), table("problems")


def test_every_label_a_component_uses_has_both_languages():
    used = set()
    for path in COMPONENTS:
        text = path.read_text(encoding="utf-8")
        used |= set(re.findall(r"""\bws\(\s*['"]([A-Za-z0-9_]+)['"]""", text))
    assert len(used) > 60
    used = {k for k in used if not k.endswith("_")}                                        # (a prefix: the rest is built from a state)
    missing = sorted(k for k in used if k not in WORDS)
    assert not missing, f"labels without text: {missing}"
    for key in used:
        en, fa = WORDS[key]
        assert en.strip() and fa.strip(), key


def codes_in_backend():
    found = set()
    for name in ("prepare.py", "api_bootstrap.py", "provision.py", "egress.py", "routeros_api.py"):
        text = (BACKEND / name).read_text(encoding="utf-8")
        found |= set(re.findall(r'(?:ValueError|ApiError|BootstrapFailed|PrepareFailed)\(\s*"([a-z][a-z0-9_]+)"', text))
        found |= set(re.findall(r'"error": "([a-z][a-z0-9_]+)"', text))
        refused = re.search(r"REFUSED_PORTS = \{([^}]*)\}", text)
        if refused:
            found |= set(re.findall(r'"([a-z_]+)"', refused.group(1)))
    return found


# codes that are internal (never shown) or answered by another layer
INTERNAL = {"tls_mode_invalid", "tls_fingerprint_invalid", "tls_fingerprint_required", "api_protocol_error", "api_login_unsupported", "api_ssl_certificate_present",
            "management_missing", "management_not_configured", "management_password_invalid", "tls_pin_mismatch", "router_command_failed", "tls_certificate_untrusted"}


def test_every_code_the_connection_and_bootstrap_can_answer_with_has_a_sentence_in_both_languages():
    codes = {c for c in codes_in_backend() if c.startswith(("bootstrap_", "port_", "winbox_", "method_", "tls_handshake", "api_port", "api_login", "routeros_", "insufficient_", "router_unreachable",
                                                          "api_ssl_", "password_", "management_", "server_"))}
    assert {"winbox_not_supported", "port_ssh", "port_winbox", "bootstrap_sign_failed", "bootstrap_identity_mismatch", "bootstrap_not_acknowledged"} <= codes
    missing = sorted(c for c in codes - INTERNAL if c not in PROBLEMS)
    assert not missing, f"codes without a sentence: {missing}"
    for code in codes - INTERNAL:
        en, fa = PROBLEMS[code]
        assert en.strip() and fa.strip(), code


def test_the_page_text_never_tells_the_owner_to_use_ssh():
    for key, (en, fa) in {**WORDS, **PROBLEMS}.items():
        for text in (en, fa):
            for sentence in re.split(r"(?<=[.!?])\s+", text):
                if re.search(r"\bSSH\b", sentence) and not re.search(r"(not used|never|is not|not use|استفاده نمی)", sentence):
                    raise AssertionError(f"{key} mentions SSH as something to use: {sentence}")
    for path in COMPONENTS:
        code = re.sub(r"^\s*//.*$", "", path.read_text(encoding="utf-8"), flags=re.M)          # comments may explain that SSH is not used
        assert not re.search(r"\bssh", code, re.I), f"{path.name} refers to SSH"
