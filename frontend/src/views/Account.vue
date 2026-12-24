<script setup>
// My account: the primary Admin (Owner) changes the username and/or password it signs in with. The server asks for the current password every time, ends this
// account's sessions on success and leaves every other administrator alone; the page then sends the person to the sign-in with a plain note.
import { computed, onMounted, ref } from "vue"
import { useRouter } from "vue-router"
import { api } from "../api"
import Icon from "../components/Icon.vue"
import { errorText, t } from "../i18n"
import { isRealOwner, loadMe, me } from "../manage"

const router = useRouter()
const username = ref("")
const password = ref("")
const again = ref("")
const current = ref("")
const reveal = ref(false)
const busy = ref(false)
const error = ref("")
const loaded = ref(false)

const wantsName = computed(() => !!me.value && username.value.trim() !== me.value.username)
const wantsPassword = computed(() => password.value !== "")
const mismatch = computed(() => wantsPassword.value && again.value !== "" && again.value !== password.value)
const ready = computed(() => (wantsName.value || wantsPassword.value) && !!current.value && !!username.value.trim() && (!wantsPassword.value || again.value === password.value) && !busy.value)

async function submit() {
  error.value = ""
  if (!wantsName.value && !wantsPassword.value) { error.value = t("acct_nothing"); return }
  if (wantsPassword.value && again.value !== password.value) { error.value = t("acct_mismatch"); return }
  busy.value = true
  try {
    const body = { current_password: current.value }
    if (wantsName.value) body.new_username = username.value.trim()
    if (wantsPassword.value) body.new_password = password.value
    const done = await api("/api/me/credentials", { method: "POST", body: JSON.stringify(body) })
    localStorage.removeItem("ng-token")                    // the server ended every session of this account: the next page is the sign-in
    try { sessionStorage.setItem("ng-credentials-changed", JSON.stringify({ username: done.username, renamed: done.username_changed, rekeyed: done.password_changed })) } catch { /* the note is a convenience */ }
    router.push("/login")
  } catch (exc) {
    error.value = errorText(exc.message)
    current.value = ""
  } finally { busy.value = false }
}

onMounted(async () => {
  await loadMe()
  username.value = me.value?.username || ""
  loaded.value = true
})
</script>

<template>
  <section v-if="loaded && !isRealOwner()" class="panel stack" data-section="account-denied">
    <p class="notice" role="note">{{ t('acct_ownerOnly') }}</p>
  </section>
  <form v-else-if="loaded" class="panel stack acct" data-form="my-account" autocomplete="off" @submit.prevent="submit">
    <h2>{{ t('acct_signin') }}</h2>
    <p class="muted">{{ t('acct_lead') }}</p>
    <label class="field"><span>{{ t('acct_username') }}</span>
      <input v-model="username" name="username" class="tech" dir="ltr" maxlength="64" required autocomplete="username" autocapitalize="none" spellcheck="false" :disabled="busy" />
      <small class="hint">{{ t('acct_usernameHint') }}</small></label>
    <label class="field"><span>{{ t('acct_newPassword') }}</span>
      <input v-model="password" name="new-password" class="tech" dir="ltr" :type="reveal ? 'text' : 'password'" autocomplete="new-password" :disabled="busy" />
      <small class="hint">{{ t('acct_newPasswordHint') }}</small></label>
    <label v-if="wantsPassword" class="field"><span>{{ t('acct_repeat') }}</span>
      <input v-model="again" name="repeat-password" class="tech" dir="ltr" :type="reveal ? 'text' : 'password'" autocomplete="new-password" required :disabled="busy" :aria-invalid="mismatch" />
      <small v-if="mismatch" class="hint bad" role="alert">{{ t('acct_mismatch') }}</small></label>
    <label class="check"><input v-model="reveal" type="checkbox" />{{ t('acct_show') }}</label>
    <label class="field"><span>{{ t('acct_current') }}</span>
      <input v-model="current" name="current-password" class="tech" dir="ltr" :type="reveal ? 'text' : 'password'" autocomplete="current-password" required :disabled="busy" />
      <small class="hint">{{ t('acct_currentHint') }}</small></label>
    <p class="notice" role="note"><Icon name="alert" :size="15" />{{ t('acct_after') }}</p>
    <p v-if="error" class="error" role="alert"><Icon name="alert" :size="15" />{{ error }}</p>
    <div class="row"><button class="primary" type="submit" :disabled="!ready">{{ busy ? t('acct_saving') : t('acct_save') }}</button></div>
  </form>
</template>

<style scoped>
.page form.acct { max-inline-size: 36rem; }          /* beats refine.css `.page .panel { max-inline-size: 100% }` by specificity */
.hint.bad { color: var(--bad); }
</style>
