"""My account (the Owner changes its own username and password), as source-level contracts; the browser scenario U17 checks what a person sees and what the server then holds:
the page is routed and reachable from three places, only the real Owner is offered it, the form asks for the current password and sends only what changed, the sign-in explains the
result without ever prefilling a password, and every text exists in both languages."""
import re
from pathlib import Path

SRC = Path(__file__).parent.parent / 'frontend' / 'src'
read = lambda name: (SRC / name).read_text()
PERSIAN = re.compile(r'[؀-ۿ]')


def test_the_page_is_routed_and_reachable_from_the_menu_the_sidebar_and_settings():
    assert '{ path: "/account", component: Account }' in read('main.js') and 'import Account from "./views/Account.vue"' in read('main.js')
    app = read('App.vue')
    assert '{ to: "/account", key: "acct_nav", icon: "user", owner: true }' in app                                  # the System group, Owner only (the shell hides `owner` items from everyone else)
    assert "v-if=\"profile?.role === 'owner'\"" in app and 'data-action="my-account"' in app                           # the account menu of the header
    settings = read('views/Settings.vue')
    assert 'v-if="isRealOwner()" class="panel stack" data-section="my-account-link"' in settings                       # Settings points the Owner there ...
    assert 'v-else-if="can(\'admins.password.change\')" class="panel stack" data-form="admin-password"' in settings  # ... instead of the old form that asked for no current password


def test_the_form_asks_for_the_current_password_and_sends_only_what_changed():
    page = read('views/Account.vue')
    assert 'name="current-password"' in page and 'autocomplete="current-password" required' in page
    assert 'name="repeat-password"' in page and 'again.value !== password.value' in page                               # a typo in a new password is caught before anything is sent
    assert 'if (wantsName.value) body.new_username = username.value.trim()' in page and 'if (wantsPassword.value) body.new_password = password.value' in page
    assert '"/api/me/credentials"' in page and 'password.value.trim' not in page and 'password.value =' not in page      # a password is never trimmed or rewritten
    assert 'localStorage.removeItem("ng-token")' in page and 'router.push("/login")' in page                          # the server ended every session of this account: sign in again
    assert 'current.value = ""' in page                                                                              # a failed attempt clears the typed password
    assert 'v-if="loaded && !isRealOwner()"' in page and 'acct_ownerOnly' in page                                      # anyone else is told it is the Admin's own page


def test_the_sign_in_says_what_changed_and_never_prefills_a_password():
    login = read('views/Login.vue')
    assert 'sessionStorage.getItem("ng-credentials-changed")' in login and 'sessionStorage.removeItem("ng-credentials-changed")' in login
    assert 'username.value = done.username' in login and 'password.value =' not in login.replace('password.value = ""', '')
    assert 'acct_doneBoth' in login and 'acct_doneUser' in login and 'acct_donePass' in login
    assert 'role="status"' in login and 'getElementById("login-pass")' in login


def test_every_account_text_exists_in_both_languages_and_is_really_translated():
    source = read('i18nAccount.js')
    pairs = re.findall(r'\b((?:acct|e)_[A-Za-z_]+): \["((?:[^"\\]|\\.)*)", "((?:[^"\\]|\\.)*)"\]', source)
    names = {name for name, _en, _fa in pairs}
    for name in ("acct_nav", "acct_title", "acct_lead", "acct_signin", "acct_username", "acct_newPassword", "acct_repeat", "acct_current", "acct_save", "acct_after", "acct_mismatch",
                 "acct_nothing", "acct_ownerOnly", "acct_doneUser", "acct_donePass", "acct_doneBoth", "acct_open", "acct_settingsLead",
                 "e_current_password_wrong", "e_credential_form_locked", "e_nothing_to_change", "e_login_name_invalid", "e_new_password_invalid", "e_owner_password_via_account",
                 "e_credential_self_check_failed"):
        assert name in names, name
    for name, english, persian in pairs:
        assert english and PERSIAN.search(persian) and not PERSIAN.search(english), name
    assert 'Object.assign(messages.fa, account.fa)' in read('i18n.js') and 'Object.assign(messages.en, account.en)' in read('i18n.js')
    used = set(re.findall(r"t\('(acct_[A-Za-z]+)'\)", read('views/Account.vue') + read('views/Settings.vue') + read('App.vue'))) | set(re.findall(r'"(acct_[A-Za-z]+)"', read('views/Login.vue')))
    assert used and used <= names, used - names


def test_every_refusal_the_backend_can_give_has_a_sentence():
    directory = (Path(__file__).parent.parent / 'backend' / 'ng' / 'domain' / 'directory.py').read_text()
    start = directory.index('def change_own_credentials')
    body = directory[start:directory.index('def update_admin', start)]
    codes = set(re.findall(r'(?:Denied|ValueError|RuntimeError)\("([a-z_]+)"\)', body))
    sentences = read('i18nAccount.js') + read('i18nErrors.js') + read('i18nProduct.js') + read('i18nDelivery.js')
    missing = sorted(code for code in codes if f'e_{code}:' not in sentences)
    assert not missing, missing
