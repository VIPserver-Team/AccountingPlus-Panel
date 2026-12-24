<script setup>
// The Owner's global Multi-Login policy (one shared allowance of simultaneous VPN connections per customer): mode (off / monitor / enforce), who it applies to (the selected test customers, or everyone after the Owner's approval), the evidence
// windows, and what the policy has recorded. Enforcing for every customer needs the confirmation phrase typed here: it is never a side effect of another setting.
import { onMounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { formatStamp } from "../format"
import { notify } from "../notify"

const props = defineProps({ writable: { type: Boolean, default: false } })
const state = ref(null)
const form = ref({ mode: "off", scope: "selected", stale_seconds: 600, evidence_seconds: 180, hold_seconds: 120, peer_control: "off", exclusive_family: true, confirm: "" })
const addName = ref("")
const missing = ref([])
const busy = ref(false)

function adopt(body) {
  state.value = body
  form.value = { mode: body.mode, scope: body.scope, stale_seconds: body.stale_seconds, evidence_seconds: body.evidence_seconds, hold_seconds: body.hold_seconds, peer_control: body.peer_control || "off", exclusive_family: body.exclusive_family !== false, confirm: "" }
}
async function load() {
  try { adopt(await api("/api/concurrency")) } catch (exc) { notify(errorText(exc.message), "error") }
}
async function save() {
  busy.value = true
  try {
    const body = { ...form.value }
    if (!(body.mode === "enforce" && body.scope === "all")) delete body.confirm
    adopt(await api("/api/concurrency", { method: "PUT", body: JSON.stringify(body) }))
    notify(t("cn_saved"))
  } catch (exc) { notify(errorText(exc.message), "error") } finally { busy.value = false }
}
async function change(add, remove) {
  busy.value = true
  try {
    const got = await api("/api/concurrency/scope", { method: "PUT", body: JSON.stringify({ add, remove }) })
    missing.value = got.unknown || []
    adopt(got)
    addName.value = ""
  } catch (exc) { notify(errorText(exc.message), "error") } finally { busy.value = false }
}
const needsPhrase = () => form.value.mode === "enforce" && form.value.scope === "all"
const counts = () => t("cn_counts").replace("{a}", state.value?.report.counts["concurrency.would_deny"] ?? 0).replace("{b}", state.value?.report.counts["concurrency.denied"] ?? 0)
const famName = (id) => t("cn_fam_" + id)
const famState = (row) => (row.excluded ? t("cn_state_excluded") : row.enforced ? t("cn_state_enforced") : state.value && state.value.mode === "enforce" ? t("cn_state_observed") : t("cn_state_notEnforced"))
const famVerified = (row) => t("cn_verified_" + row.verified)
const numbers = (event) => (event.active != null && event.maximum != null ? event.active + " / " + (event.maximum < 0 ? "∞" : event.maximum) : "")
const found = (event) => (event.blockers || []).map((item) => item.kind + (item.protocol ? " " + item.protocol : "") + (item.age_seconds != null ? " " + item.age_seconds + "s" : "")).join(", ")
onMounted(load)
</script>

<template>
  <section v-if="state" class="panel stack cn-panel" data-form="concurrency-policy">
    <h2>{{ t('cn_title') }}</h2>
    <p class="hint">{{ t('cn_lead') }}</p>
    <fieldset class="stack">
      <legend>{{ t('cn_mode') }}</legend>
      <label class="check"><input v-model="form.mode" type="radio" value="off" :disabled="!writable" data-field="mode-off" /> {{ t('cn_off') }}</label>
      <label class="check"><input v-model="form.mode" type="radio" value="monitor" :disabled="!writable" data-field="mode-monitor" /> {{ t('cn_monitor') }}</label>
      <label class="check"><input v-model="form.mode" type="radio" value="enforce" :disabled="!writable" data-field="mode-enforce" /> {{ t('cn_enforce') }}</label>
    </fieldset>
    <fieldset class="stack">
      <legend>{{ t('cn_scope') }}</legend>
      <label class="check"><input v-model="form.scope" type="radio" value="selected" :disabled="!writable" data-field="scope-selected" /> {{ t('cn_scopeSelected') }}</label>
      <label class="check"><input v-model="form.scope" type="radio" value="all" :disabled="!writable" data-field="scope-all" /> {{ t('cn_scopeAll') }}</label>
    </fieldset>
    <fieldset class="stack">
      <legend>{{ t('cn_windows') }}</legend>
      <label class="field"><span>{{ t('cn_stale') }}</span><input v-model.number="form.stale_seconds" type="number" min="120" max="86400" :disabled="!writable" data-field="stale" /></label>
      <label class="field"><span>{{ t('cn_evidence') }}</span><input v-model.number="form.evidence_seconds" type="number" min="60" max="3600" :disabled="!writable" data-field="evidence" /></label>
      <label class="field"><span>{{ t('cn_hold') }}</span><input v-model.number="form.hold_seconds" type="number" min="30" max="600" :disabled="!writable" data-field="hold" /></label>
    </fieldset>
    <fieldset class="stack" data-block="peer-control">
      <legend>{{ t('cn_peer') }}</legend>
      <label class="check"><input v-model="form.peer_control" type="checkbox" true-value="on" false-value="off" :disabled="!writable || form.mode !== 'enforce'" data-field="peer-control" /> {{ t('cn_peerOn') }}</label>
      <p class="hint">{{ t('cn_peerNote') }}</p>
    </fieldset>
    <fieldset class="stack" data-block="exclusive-family">
      <legend>{{ t('cn_exclusive') }}</legend>
      <label class="check"><input v-model="form.exclusive_family" type="checkbox" :disabled="!writable" data-field="exclusive-family" /> {{ t('cn_exclusiveOn') }}</label>
      <p class="hint">{{ t('cn_exclusiveNote') }}</p>
    </fieldset>
    <h3>{{ t('cn_families') }}</h3>
    <div class="table-wrap">
      <table class="list" data-block="concurrency-families">
        <thead><tr><th>{{ t('cn_family') }}</th><th>{{ t('cn_how') }}</th><th>{{ t('cn_status') }}</th></tr></thead>
        <tbody>
          <tr v-for="row in state.families" :key="row.id" :data-family="row.id">
            <td><b>{{ famName(row.id) }}</b></td>
            <td>{{ t('cn_method_' + row.method) }}<span class="cell-sub">{{ t('cn_detect_' + row.detection) }}</span></td>
            <td><span :class="['badge', row.enforced ? 'ok' : '']" data-field="family-status">{{ famState(row) }}</span><span class="cell-sub">{{ famVerified(row) }}</span></td>
          </tr>
        </tbody>
      </table>
    </div>
    <label v-if="needsPhrase()" class="field" data-block="confirm-all">
      <span>{{ t('cn_confirmAll') }} <bdi><code>{{ state.confirm_phrase }}</code></bdi></span>
      <input v-model="form.confirm" autocomplete="off" data-field="confirm" />
    </label>
    <div v-if="writable" class="row"><button type="button" class="primary" :disabled="busy" data-action="save-concurrency" @click="save">{{ t('cn_save') }}</button></div>

    <h3>{{ t('cn_selected') }}</h3>
    <p v-if="!state.selected.length" class="muted" data-block="concurrency-none">{{ t('cn_none') }}</p>
    <ul v-else class="plain" data-block="concurrency-selected">
      <li v-for="name in state.selected" :key="name"><bdi>{{ name }}</bdi> <button v-if="writable" type="button" class="quiet" :disabled="busy" @click="change([], [name])">{{ t('cn_remove') }}</button></li>
    </ul>
    <form v-if="writable" class="row" @submit.prevent="addName && change([addName], [])">
      <input v-model="addName" :placeholder="t('cn_userPlaceholder')" autocomplete="off" data-field="add-user" />
      <button type="submit" class="quiet" :disabled="busy || !addName" data-action="add-user">{{ t('cn_add') }}</button>
    </form>
    <p v-if="missing.length" class="error" role="alert">{{ t('cn_unknown') }} <bdi>{{ missing.join(', ') }}</bdi></p>

    <h3>{{ t('cn_report') }}</h3>
    <p class="hint" data-block="concurrency-counts">{{ counts() }}</p>
    <p v-if="!state.report.events.length" class="muted">{{ t('cn_noEvents') }}</p>
    <div v-else class="table-wrap">
      <table class="list" data-block="concurrency-events">
        <thead><tr><th>{{ t('cn_when') }}</th><th>{{ t('cn_channel') }}</th><th>{{ t('cn_found') }}</th></tr></thead>
        <tbody>
          <tr v-for="(event, index) in state.report.events" :key="index">
            <td><bdi>{{ formatStamp(event.at) }}</bdi></td>
            <td><bdi>{{ event.channel }}</bdi> <span class="hint"><bdi>{{ event.action === 'concurrency.denied' ? 'enforce' : 'monitor' }}</bdi></span></td>
            <td><bdi>{{ numbers(event) }}</bdi> <bdi>{{ found(event) }}</bdi></td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>

<style scoped>
/* A grid item defaults to its content's minimum width, so the events table would widen the whole card past a phone screen: let every child shrink and the table scroll inside its own wrapper. */
.cn-panel > * { min-width: 0; }
</style>
