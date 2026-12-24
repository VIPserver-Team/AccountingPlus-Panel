<script setup>
// Domain & SSL: what the server's root agent reports, and the fixed requests it accepts (the API itself never touches nginx or certbot).
import { onMounted, onUnmounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"

const state = ref(null)
const error = ref("")
const reserved = ref("")
const backup = ref("")
const keepOld = ref(true)
let timer = null

async function load() {
  try { state.value = await api("/api/system/domains"); error.value = "" } catch (e) { error.value = errorText(e.message) }
}
async function send(action, value = "") {
  if (["promote_reserved", "set_backup"].includes(action) && !confirm(t("ds_confirm"))) return
  try { await api("/api/system/domains/" + action, { method: "POST", body: JSON.stringify({ value, keep_old: keepOld.value }) }); await load() }
  catch (e) { error.value = errorText(e.message) }
}
const day = (v) => (v ? v.slice(0, 10) : "—")
onMounted(() => { load(); timer = setInterval(() => { if (state.value?.pending) load() }, 5000) })
onUnmounted(() => clearInterval(timer))
</script>

<template>
  <section class="page">
    <h1>{{ t("ds_title") }}</h1>
    <p class="lead">{{ t("ds_lead") }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <template v-if="state">
      <p v-if="!state.installed" class="notice warn">{{ t("ds_notInstalled") }}</p>
      <div v-if="state.status" class="card">
        <p>{{ t("ds_primary") }}: <b dir="ltr">{{ state.status.primary }}</b></p>
        <p>{{ t("ds_backup") }}: <b dir="ltr">{{ state.status.backup || "—" }}</b></p>
        <p>{{ t("ds_reserved") }}: <b dir="ltr">{{ state.status.reserved || "—" }}</b> <small>{{ t("ds_reservedNote") }}</small></p>
        <p>SSL: {{ state.status.ssl ? t("ds_active") : t("ds_off") }} · {{ t("ds_issued") }} <span dir="ltr">{{ day(state.status.issued) }}</span> ·
          {{ t("ds_expires") }} <span dir="ltr">{{ day(state.status.expires) }}</span>
          <b v-if="state.status.days_left !== null" :class="state.status.days_left > 14 ? 'ok' : 'error'"> ({{ state.status.days_left }} {{ t("ds_days") }})</b></p>
        <p>{{ t("ds_autoRenew") }}: {{ state.status.auto_renewal ? t("ds_on") : t("ds_off") }}</p>
        <p v-if="state.status.last_renewal_log" class="muted" dir="ltr"><small>{{ state.status.last_renewal_log }}</small></p>
      </div>
      <p v-if="state.pending" class="notice">{{ t("ds_pending") }}</p>
      <p v-else-if="state.last" :class="state.last.ok ? 'notice ok' : 'error'">{{ t("ds_last") }} {{ state.last.action }}: {{ state.last.ok ? t("ds_done") : state.last.error }}</p>
      <div v-if="state.installed" class="card">
        <label>{{ t("ds_reserved") }}<input v-model="reserved" dir="ltr" placeholder="spare.example.com"></label>
        <div class="actions">
          <button type="button" :disabled="state.pending" @click="send('set_reserved', reserved)">{{ t("ds_setReserved") }}</button>
          <button type="button" :disabled="state.pending" @click="send('activate_reserved')">{{ t("ds_activate") }}</button>
          <button type="button" :disabled="state.pending" @click="send('promote_reserved')">{{ t("ds_promote") }}</button>
          <label class="inline"><input v-model="keepOld" type="checkbox"> {{ t("ds_keepOld") }}</label>
        </div>
        <label>{{ t("ds_backup") }}<input v-model="backup" dir="ltr" placeholder="backup.example.com"></label>
        <div class="actions">
          <button type="button" :disabled="state.pending" @click="send('set_backup', backup)">{{ t("ds_setBackup") }}</button>
          <button type="button" :disabled="state.pending" @click="send('renew')">{{ t("ds_renew") }}</button>
          <button type="button" :disabled="state.pending" @click="send(state.status?.auto_renewal ? 'autorenew_off' : 'autorenew_on')">{{ state.status?.auto_renewal ? t("ds_autoOff") : t("ds_autoOn") }}</button>
          <button type="button" class="quiet" :disabled="state.pending" @click="send('status')">{{ t("ds_refresh") }}</button>
        </div>
      </div>
    </template>
  </section>
</template>
