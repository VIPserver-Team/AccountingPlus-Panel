<script setup>
// Measured provisioning progress for ONE scope (a creation batch, a group or an ISP): per backend family how many customers are verified, waiting, being provisioned, partly provisioned,
// failed or waiting for an unavailable backend, and per Proxy engine. It refreshes by itself until the queue is empty. Failures stay listed with their exact reason; one button retries
// all of them (only the missing or failed services: verified ones, passwords and keys are never touched). Nothing here asks the administrator to pick customers in small batches.
import { computed, onBeforeUnmount, onMounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { notify } from "../notify"
import ConfirmDialog from "./ConfirmDialog.vue"
import StatusPill from "./StatusPill.vue"

const props = defineProps({ batchId: { type: String, default: "" }, groupId: { type: String, default: "" }, resellerId: { type: String, default: "" }, title: { type: String, default: "" }, quiet: { type: Boolean, default: false } })
const data = ref(null)
const error = ref("")
const busy = ref(false)
const showList = ref(false)
const list = ref(null)
const page = ref(1)
const filter = ref({ family: "", state: "" })
const confirming = ref(null)            // { matched, typed }
const BIG = 50                           // from this many customers on the confirmation asks for the number to be typed
let timer = 0
let alive = true

const FAMILIES = ["proxy", "wireguard"]
const STATES = ["verified", "waiting", "provisioning", "partial", "failed", "backend_unavailable", "not_started"]
const familyName = (f) => t({ wireguard: "pt_wireguard", proxy: "pt_proxy" }[f])
const word = (state) => t("pp_" + state)
const scope = () => {
  const p = new URLSearchParams()
  if (props.batchId) p.set("batch_id", props.batchId)
  else if (props.groupId) p.set("group_id", props.groupId)
  else if (props.resellerId) p.set("reseller_id", props.resellerId)
  return p
}
const scopeBody = () => (props.batchId ? { batch_id: props.batchId } : props.groupId ? { group_id: props.groupId } : { reseller_id: props.resellerId })

async function load() {
  try {
    data.value = await api("/api/business/provisioning/progress?" + scope())
    error.value = ""
  } catch (exc) { error.value = errorText(exc.message) }
  clearTimeout(timer)
  if (alive && (!data.value || !data.value.settled)) timer = setTimeout(load, 4000)
  if (showList.value) await loadList(page.value)
}
async function loadList(target = 1) {
  const p = scope()
  p.set("page", String(target)); p.set("page_size", "25")
  if (filter.value.family) p.set("family", filter.value.family)
  if (filter.value.state) p.set("state", filter.value.state)
  try { list.value = await api("/api/business/provisioning/progress/customers?" + p); page.value = target } catch (exc) { error.value = errorText(exc.message) }
}
async function toggleList() { showList.value = !showList.value; if (showList.value) await loadList(1) }

const attention = computed(() => (data.value ? data.value.retryable : 0))
const count = (family, state) => (data.value ? data.value.families[family][state] : 0)
const busyFamilies = computed(() => FAMILIES.filter((f) => data.value && data.value.families[f].entitled > 0))
// each Proxy engine on its own: how many customers have it verified and how many do not
const engineRows = computed(() => Object.entries((data.value && data.value.engines) || {}).sort().map(([name, states]) => ({ name, ok: states.verified || 0, bad: Object.entries(states).filter(([k]) => k !== "verified").reduce((n, [, v]) => n + v, 0) })))

async function askRetry() {
  busy.value = true; error.value = ""
  try {
    if (props.batchId) confirming.value = { matched: attention.value, typed: "" }
    else {
      const found = await api("/api/business/provisioning/repair", { method: "POST", body: JSON.stringify({ ...scopeBody() }) })
      confirming.value = { matched: found.matched, typed: "" }
    }
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = false }
}
const confirmReady = computed(() => !!confirming.value && (confirming.value.matched < BIG || String(confirming.value.typed).trim() === String(confirming.value.matched)))
async function retry() {
  const asked = confirming.value
  confirming.value = null
  if (!asked || !asked.matched) return
  busy.value = true; error.value = ""
  try {
    const done = props.batchId
      ? await api("/api/customers/batches/" + props.batchId + "/retry-provisioning", { method: "POST", body: "{}" })
      : await api("/api/business/provisioning/repair", { method: "POST", body: JSON.stringify({ ...scopeBody(), confirm: true, confirm_count: asked.matched }) })
    notify(t("pp_retried").replace("{n}", String(done.queued)))
    await load()
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = false }
}
async function download() {
  busy.value = true; error.value = ""
  try {
    const p = scope()
    if (filter.value.family) p.set("family", filter.value.family)
    if (filter.value.state) p.set("state", filter.value.state)
    const response = await fetch("/api/business/provisioning/progress/export?" + p, { headers: { authorization: "Bearer " + localStorage.getItem("ng-token") } })
    if (!response.ok) { const body = await response.json().catch(() => ({})); throw new Error(body.detail || "request_failed") }
    const blob = await response.blob(), link = document.createElement("a")
    link.href = URL.createObjectURL(blob); link.download = "provisioning-summary.csv"; link.click(); URL.revokeObjectURL(link.href)
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = false }
}
const why = (code) => (code ? errorText(code) : "")
onMounted(load)
onBeforeUnmount(() => { alive = false; clearTimeout(timer) })
</script>

<template>
  <section v-if="!(quiet && data && !busyFamilies.length)" class="card" data-module="provisioning-progress">
    <div class="card-head"><b>{{ title || t('pp_title') }}</b><span class="spacer" />
      <button class="quiet" type="button" :disabled="busy" data-action="progress-refresh" @click="load">{{ t('pp_refresh') }}</button></div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <template v-if="data">
      <p class="hint" data-field="pp-customers">{{ t('pp_customers').replace('{n}', String(data.customers)) }}<template v-if="data.inactive"> · {{ t('pp_inactive').replace('{n}', String(data.inactive)) }}</template></p>
      <p v-if="!busyFamilies.length" class="notice" role="status">{{ t('pp_nothing') }}</p>
      <div v-for="family in busyFamilies" :key="family" class="pp-family" :data-family="family">
        <span class="pp-name">{{ familyName(family) }} <small class="muted">({{ data.families[family].entitled }})</small></span>
        <span class="pp-pills">
          <template v-for="state in STATES" :key="state">
            <StatusPill v-if="count(family, state)" :state="state" :label="count(family, state) + ' ' + word(state)" :data-count="state" />
          </template>
        </span>
      </div>
      <p v-if="engineRows.length" class="hint" data-field="pp-engines">{{ t('pp_engines') }}:
        <span v-for="e in engineRows" :key="e.name" class="pp-eng" :data-engine="e.name">{{ e.name }} <b>{{ e.ok }}</b><template v-if="e.bad"> / <b class="pp-bad">{{ e.bad }} ✗</b></template></span></p>
      <p v-if="busyFamilies.length" :class="data.settled ? (attention ? 'notice' : 'ok') : 'hint'" role="status" data-field="pp-status">
        <template v-if="!data.settled">{{ t('pp_running') }}</template>
        <template v-else-if="attention">{{ t('pp_attention').replace('{n}', String(attention)) }}</template>
        <template v-else>{{ t('pp_allDone') }}</template>
      </p>
      <ul v-if="data.causes.length" class="pp-causes" data-field="pp-causes">
        <li v-for="(cause, i) in data.causes" :key="i"><StatusPill :state="cause.state" :label="word(cause.state)" /> {{ familyName(cause.family) }} · <b>{{ cause.count }}</b><template v-if="cause.code"> · {{ why(cause.code) }}</template></li>
      </ul>
      <div class="row wrap-btns">
        <button type="button" class="primary" :disabled="busy || !attention" data-action="progress-retry" @click="askRetry">{{ t('pp_retry').replace('{n}', String(attention)) }}</button>
        <button type="button" :disabled="busy" data-action="progress-list" @click="toggleList">{{ t('pp_details') }}</button>
        <button type="button" :disabled="busy" data-action="progress-download" @click="download">{{ t('pp_download') }}</button>
      </div>
      <div v-if="showList" class="stack" data-section="progress-list">
        <div class="row">
          <label class="field"><span>{{ t('services') }}</span><select v-model="filter.family" data-field="filter-family" @change="loadList(1)"><option value="">{{ t('all') }}</option><option v-for="f in FAMILIES" :key="f" :value="f">{{ familyName(f) }}</option></select></label>
          <label class="field"><span>{{ t('status') }}</span><select v-model="filter.state" data-field="filter-state" @change="loadList(1)"><option value="">{{ t('pp_needsAttention') }}</option><option v-for="s in STATES" :key="s" :value="s">{{ word(s) }}</option></select></label>
        </div>
        <p v-if="list && !list.items.length" class="hint">{{ t('pp_none') }}</p>
        <div v-else-if="list" class="table-wrap">
          <table class="list dense" data-table="progress-customers">
            <thead><tr><th>{{ t('username') }}</th><th>{{ t('services') }}</th><th>{{ t('status') }}</th><th>{{ t('pp_reason') }}</th></tr></thead>
            <tbody>
              <template v-for="row in list.items" :key="row.id">
                <tr v-for="(svc, family) in row.services" :key="row.id + family" :data-row="row.username" :data-family="family">
                  <td class="tech"><bdi>{{ row.username }}</bdi></td>
                  <td>{{ familyName(family) }}</td>
                  <td><StatusPill :state="svc.state" :label="word(svc.state)" /></td>
                  <td>
                    <span v-if="svc.code">{{ why(svc.code) }}</span>
                    <span v-for="(engine, name) in svc.engines" :key="name" class="pp-engine" :data-engine="name" :data-engine-state="engine.state">
                      {{ name }} {{ engine.state === 'verified' ? '✓' : '✗' }}<template v-if="engine.code"> {{ why(engine.code) }}</template>
                    </span>
                  </td>
                </tr>
              </template>
            </tbody>
          </table>
        </div>
        <div v-if="list && list.total > list.page_size" class="pager"><button :disabled="page <= 1" @click="loadList(page - 1)">{{ t('previous') }}</button><span>{{ page }} / {{ Math.ceil(list.total / list.page_size) }} · {{ list.total }}</span><button :disabled="page * list.page_size >= list.total" @click="loadList(page + 1)">{{ t('next') }}</button></div>
      </div>
    </template>
    <ConfirmDialog v-if="confirming" :title="t('pp_retryTitle')" :confirm-label="t('pp_retryGo')" :danger="false" :confirm-disabled="!confirmReady" @cancel="confirming = null" @confirm="retry">
      <p>{{ t('pp_retryAsk').replace('{n}', String(confirming.matched)) }}</p>
      <label v-if="confirming.matched >= BIG" class="field"><span>{{ t('pp_typeCount').replace('{n}', String(confirming.matched)) }}</span><input v-model="confirming.typed" inputmode="numeric" data-field="confirm-count" /></label>
    </ConfirmDialog>
  </section>
</template>

<style scoped>
.pp-family { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 12px; padding-block: 5px }
.pp-name { min-width: 7rem; font-weight: 650 }
.pp-pills { display: flex; flex-wrap: wrap; gap: 6px }
.pp-causes { margin: 8px 0; padding-inline-start: 1.1rem; display: grid; gap: 4px }
.pp-engine, .pp-eng { display: inline-block; margin-inline-end: 8px; font-size: 13px }
.pp-engine[data-engine-state="verified"] { color: var(--good) }
.pp-engine:not([data-engine-state="verified"]) { color: var(--bad) }
.pp-bad { color: var(--bad) }
</style>
