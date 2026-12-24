<script setup>
// Settings: five tabs instead of one long page. Modules (default) = the honest status of every module; System = update, customer-app gate, migrations;
// Account = sign-in and appearance; Enforcement = the Administrator's policy tools. Every control here calls a real API.
import { computed, onMounted, ref } from "vue"
import { useRoute, useRouter } from "vue-router"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { can, isOwner, isRealOwner, loadMe, me } from "../manage"
import { notify } from "../notify"
import ModuleStatus from "../components/ModuleStatus.vue"
import EnforcementJobs from "../components/EnforcementJobs.vue"
import EnforcementPreview from "../components/EnforcementPreview.vue"
import SystemUpdate from "../components/SystemUpdate.vue"
import ThemePicker from "../components/ThemePicker.vue"

const route = useRoute()
const router = useRouter()
const tabs = computed(() => ["modules", "system", "account", ...(isOwner() ? ["enforcement"] : [])])
const tab = computed(() => (tabs.value.includes(route.query.tab) ? route.query.tab : "modules"))
const go = (name) => router.replace({ query: { tab: name } })

const migrations = ref([])
// The customer app's switch and sign-in gate. A new installation starts ON and OPEN to every eligible customer; the Owner may switch it off or restrict
// it to an allowlist (then a customer with the right password is turned away exactly like one with a wrong password). This card shows and changes both.
const app = ref(null)
const busy = ref(false)
const newPassword = ref("")
const savingPassword = ref(false)
const passwordResult = ref("")
const passwordError = ref("")

async function savePassword() {
  if (!me.value || !newPassword.value || savingPassword.value) return
  passwordResult.value = ""
  passwordError.value = ""
  savingPassword.value = true
  try {
    await api("/api/admins/" + me.value.id, { method: "POST", body: JSON.stringify({ password: newPassword.value }) })
    newPassword.value = ""
    passwordResult.value = t("ce2_passwordSet")
  } catch (exc) {
    passwordError.value = errorText(exc.message)
  } finally {
    savingPassword.value = false
  }
}
async function loadApp() {
  try { app.value = can("clientapp.read") ? await api("/api/client-app/config") : null } catch { app.value = null }
}
// One save for the two switches: the app itself (on/off) and its sign-in gate. The service list is sent back unchanged.
async function saveApp(change, confirmKey, doneKey) {
  if (!window.confirm(t(confirmKey))) return
  busy.value = true
  try {
    app.value = await api("/api/client-app/config", { method: "PUT", body: JSON.stringify({ enabled: app.value.enabled, services: app.value.services, restricted: app.value.restricted, ...change }) })
    notify(t(doneKey))
  } catch (exc) { notify(errorText(exc.message), "error") } finally { busy.value = false }
}
const setGate = (restricted) => saveApp({ restricted }, restricted ? "ca_confirmClose" : "ca_confirmOpen", restricted ? "ca_closed" : "ca_opened")
// A fresh install (or a clean-start reset) begins with the app switched OFF: without this switch no panel control could ever turn it on (BUG-005).
const setOn = (enabled) => saveApp({ enabled }, enabled ? "ca_confirmOn" : "ca_confirmOff", enabled ? "ca_switchedOn" : "ca_switchedOff")
onMounted(async () => {
  await loadMe()
  await loadApp()
  try { migrations.value = (await api("/api/migrations")).items } catch { migrations.value = [] }
})
</script>
<template>
  <div class="settings-page" data-page="settings">
    <h1>{{ t('settings') }}</h1>
    <div class="tabs" role="tablist" :aria-label="t('settings')">
      <button v-for="name in tabs" :key="name" type="button" role="tab" :class="{ on: tab === name }" :aria-selected="tab === name" :data-tab="name" @click="go(name)">{{ t('set_tab_' + name) }}</button>
    </div>

    <ModuleStatus v-if="tab === 'modules'" />

    <template v-else-if="tab === 'system'">
      <SystemUpdate v-if="isOwner()" />
      <section v-if="app" class="panel stack" data-form="client-gate">
        <h2>{{ t('ca_title') }}</h2>
        <p v-if="!app.enabled" class="muted">{{ t('ca_off') }}</p>
        <p v-else-if="app.restricted" class="notice" role="note">{{ t('ca_restricted').replace('{n}', String(app.allowlist.length)) }}</p>
        <p v-else class="ok" role="status">{{ t('ca_open') }}</p>
        <div v-if="can('clientapp.write')" class="row">
          <button v-if="!app.enabled" class="primary" type="button" :disabled="busy" data-action="app-on" @click="setOn(true)">{{ t('ca_onButton') }}</button>
          <template v-else>
            <button v-if="app.restricted" class="primary" type="button" :disabled="busy" data-action="open-gate" @click="setGate(false)">{{ t('ca_openButton') }}</button>
            <button v-else type="button" :disabled="busy" data-action="close-gate" @click="setGate(true)">{{ t('ca_closeButton') }}</button>
            <button type="button" class="danger" :disabled="busy" data-action="app-off" @click="setOn(false)">{{ t('ca_offButton') }}</button>
          </template>
        </div>
      </section>
      <!-- 60 rows of "applied" are noise: folded while all is well, open the moment one is not -->
      <details v-if="migrations.length" class="panel stack" data-section="migrations" :open="migrations.some((item) => !item.applied)">
        <summary>{{ t('migrations') }} <span class="muted">({{ migrations.filter((item) => item.applied).length }}/{{ migrations.length }})</span></summary>
        <div class="table-wrap">
          <table class="dense mig">
            <tbody>
              <tr v-for="item in migrations" :key="item.version">
                <td>{{ item.version }} {{ item.name }}</td>
                <td><span class="badge" :class="item.applied ? 'ok' : 'bad'">{{ item.applied ? t('built') : t('absent') }}</span></td>
              </tr>
            </tbody>
          </table>
        </div>
      </details>
      <p v-if="!isRealOwner() && !app && !migrations.length" class="muted">{{ t('set_nothingHere') }}</p>
    </template>

    <template v-else-if="tab === 'account'">
      <section v-if="isRealOwner()" class="panel stack" data-section="my-account-link">
        <h2>{{ t('acct_signin') }}</h2>
        <p class="muted">{{ t('acct_settingsLead') }}</p>
        <div class="row"><RouterLink class="btn" to="/account" data-action="open-my-account">{{ t('acct_open') }}</RouterLink></div>
      </section>
      <form v-else-if="can('admins.password.change')" class="panel stack" data-form="admin-password" @submit.prevent="savePassword">
        <h2>{{ t('ce3_adminPassword') }}</h2>
        <div class="row">
          <label class="field grow"><span>{{ t('newPassword') }}</span><input v-model="newPassword" name="new-password" required type="password" autocomplete="new-password" :disabled="savingPassword" /></label>
          <button class="primary" type="submit" :disabled="savingPassword || !newPassword">{{ t('save') }}</button>
        </div>
        <p v-if="passwordError" class="error" role="alert">{{ passwordError }}</p>
        <p v-else-if="passwordResult" class="ok" role="status">{{ passwordResult }}</p>
      </form>
      <section id="appearance" class="panel stack" data-form="appearance">
        <h2>{{ t('ap_title') }}</h2>
        <p class="muted">{{ t('ap_lead') }}</p>
        <ThemePicker />
      </section>
    </template>

    <template v-else-if="tab === 'enforcement'">
      <EnforcementPreview />
      <EnforcementJobs />
    </template>

  </div>
</template>
