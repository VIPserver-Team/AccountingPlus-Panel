<script setup>
// The shared unlock password of the Android app's hidden Advanced Profiles. Seven taps on the version only reveal a prompt for it; the server checks it (stored only as a salted hash, rate limited).
// It opens local profile tools on the phone and grants no administrator, customer or infrastructure right. Setting it again rotates it at once.
import { onMounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { can } from "../manage"
import { formatStamp } from "../format"

const status = ref({ configured: false, version: 0, set_at: null })
const password = ref("")
const again = ref("")
const error = ref("")
const saved = ref("")
const busy = ref(false)
const writable = can("clientapp.write")

async function load() {
  try { status.value = await api("/api/client-app/advanced-password") } catch (exc) { error.value = errorText(exc.message) }
}
async function save() {
  error.value = ""; saved.value = ""
  if (password.value.length < 8 || password.value.length > 128) { error.value = errorText("advanced_password_length"); return }
  if (password.value !== again.value) { error.value = t("un_mismatch"); return }
  busy.value = true
  try {
    status.value = await api("/api/client-app/advanced-password", { method: "PUT", body: JSON.stringify({ password: password.value }) })
    password.value = ""; again.value = ""; saved.value = t("un_saved")
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = false }
}
onMounted(load)
</script>

<template>
  <section class="stack" data-view="app-unlock">
    <p class="hint">{{ t('un_intro') }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="saved" class="ok" role="status">{{ saved }}</p>
    <p data-field="unlock-status" :class="status.configured ? 'hint' : 'notice'">
      {{ status.configured ? t('un_configured').replace('{v}', status.version).replace('{at}', formatStamp(status.set_at)) : t('un_notConfigured') }}
    </p>
    <form v-if="writable" class="stack" data-form="unlock-password" autocomplete="off" @submit.prevent="save">
      <label class="field"><span>{{ t('un_new') }}</span><input v-model="password" type="password" autocomplete="new-password" dir="ltr" data-field="unlock-new" /></label>
      <label class="field"><span>{{ t('un_again') }}</span><input v-model="again" type="password" autocomplete="new-password" dir="ltr" data-field="unlock-again" /></label>
      <div class="row"><button type="submit" class="primary" :disabled="busy || !password" data-action="unlock-save">{{ status.configured ? t('un_rotate') : t('un_set') }}</button></div>
    </form>
  </section>
</template>
