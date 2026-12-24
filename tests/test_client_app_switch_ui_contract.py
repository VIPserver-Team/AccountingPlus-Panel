"""BUG-005: a fresh install (or a clean-start reset) used to start with the customer app switched OFF, and no panel control could switch it on, so every app
sign-in answered 503 CLIENT_API_DISABLED (new installs now start on and open). Settings -> System now has the switch next to the sign-in gate. The panel file is read as text; the API side is
test_client_api.py::test_a_new_install_starts_on_and_open_and_the_owners_off_switch_and_gate_survive_a_restart."""
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "frontend/src"
SETTINGS = (SRC / "views/Settings.vue").read_text()
TEXTS = (SRC / "i18nProduct.js").read_text()


def test_an_app_that_is_off_shows_a_switch_that_turns_it_on_and_keeps_services_and_gate():
    section = SETTINGS[SETTINGS.index('data-form="client-gate"'):]
    section = section[:section.index("</section>")]
    assert re.search(r'<button v-if="!app.enabled"[^>]*data-action="app-on"[^>]*@click="setOn\(true\)"', section)
    assert 'data-action="app-off"' in section and 'data-action="open-gate"' in section
    assert 'v-if="app.enabled && can' not in section                                # the switches are no longer hidden while the app is off
    save = SETTINGS[SETTINGS.index("async function saveApp"):SETTINGS.index("const setGate")]
    assert "enabled: app.value.enabled, services: app.value.services, restricted: app.value.restricted, ...change" in save
    assert "window.confirm" in save


def test_the_switch_texts_exist_in_both_languages():
    for key in ("ca_onButton", "ca_offButton", "ca_confirmOn", "ca_confirmOff", "ca_switchedOn", "ca_switchedOff"):
        match = re.search(key + r': \[\s*"([^"]+)",\s*"([^"]+)"\]', TEXTS)
        assert match and match.group(1).strip() and match.group(2).strip() and match.group(1) != match.group(2), key
