<script setup>
// One bulk action over a stored selection: selection -> preview -> confirm -> job with progress -> results. Nothing here decides what is allowed: the server previews every customer,
// refuses what is not permitted, asks for the typed phrase / fresh password where it must, and records every result.
import { computed, onBeforeUnmount, onMounted, ref } from "vue"
import { api, keyFor, forgetKey } from "../api"
import { errorText, t } from "../i18n"
import { downloadCsv } from "../advancedSearch"
import FreshPasswordDialog from "./FreshPasswordDialog.vue"
import Modal from "./Modal.vue"

const props = defineProps({
  action: { type: String, required: true },
  selection: { type: Object, required: true },          // { mode: "ids", ids: [...] } | { mode: "all", conditions: [...], total }
  groups: { type: Array, default: () => [] },
  isps: { type: Array, default: () => [] },
  columns: { type: Array, default: () => [] },
})
const emit = defineEmits(["close", "done"])

const step = ref("loading")                  // loading | form | previewing | preview | running | done | export
const problem = ref("")
const selected = ref(null)                   // the server's stored selection { id, total }
const plan = ref(null)
const job = ref(null)
const groupId = ref("")
const ispId = ref("")
const defaultGroup = ref("")
const groupMap = ref({})
const confirmed = ref(false)
const phrase = ref("")
const freshAsk = ref(false)
let timer = null
let stopped = false

const hasParams = computed(() => ["change_group", "transfer_isp"].includes(props.action))
const params = computed(() => props.action === "change_group" ? { group_id: groupId.value }
  : props.action === "transfer_isp" ? { reseller_id: ispId.value, group_map: groupMap.value, default_group_id: defaultGroup.value || null } : {})
const ready = computed(() => props.action === "change_group" ? !!groupId.value : props.action === "transfer_isp" ? !!ispId.value : true)
const typedOk = computed(() => !plan.value?.phrase || phrase.value.trim() === plan.value.phrase)
const canRun = computed(() => plan.value?.confirmable && confirmed.value && typedOk.value && step.value === "preview")
const total = computed(() => selected.value?.total || 0)
const title = computed(() => t("adv_a_" + props.action))
const working = computed(() => !["done", "export"].includes(step.value) && !["completed", "partial", "failed"].includes(job.value?.status))

function say(exc) { problem.value = errorText(exc?.message || String(exc)) }
const reasonText = (code) => { const key = "adv_r_" + String(code).replace(":", "_"); const text = t(key); return text === key ? code : text }
const preservedText = (key) => t("adv_preserved_" + key)
const groupName = (id) => props.groups.find((g) => g.id === id)?.name || id
const pairs = (counts) => Object.entries(counts || {})

async function open() {
  try {
    const body = props.selection.mode === "all" ? { conditions: props.selection.conditions } : { ids: props.selection.ids }
    selected.value = await api("/api/customers/advanced/selection", { method: "POST", body: JSON.stringify(body) })
    if (props.action === "export") { step.value = "export"; await exportCsv(); return }
    step.value = hasParams.value ? "form" : "previewing"
    if (!hasParams.value) await preview()
  } catch (exc) { say(exc); step.value = "form" }
}

async function preview() {
  problem.value = ""
  confirmed.value = false
  phrase.value = ""
  step.value = "previewing"
  try {
    plan.value = await api("/api/customers/advanced/bulk/preview", { method: "POST", body: JSON.stringify({ selection_id: selected.value.id, action: props.action, params: params.value }) })
    step.value = "preview"
  } catch (exc) { say(exc); step.value = hasParams.value ? "form" : "preview" }
}

async function run() {
  if (!canRun.value) return
  problem.value = ""
  const body = { selection_id: selected.value.id, action: props.action, params: params.value, confirm: true, phrase: plan.value.phrase ? phrase.value.trim() : null }
  const key = keyFor("bulk-job", body)
  step.value = "running"
  try {
    job.value = await api("/api/customers/advanced/bulk/jobs", { method: "POST", headers: { "Idempotency-Key": key }, body: JSON.stringify(body) })
    forgetKey("bulk-job", body)
    poll()
  } catch (exc) {
    step.value = "preview"
    if (exc.message === "fresh_authorization_required") freshAsk.value = true
    else { say(exc); forgetKey("bulk-job", body) }
  }
}

async function poll() {
  if (stopped) return
  try {
    job.value = await api(`/api/customers/advanced/bulk/jobs/${job.value.id}?state=failed`)
  } catch (exc) { say(exc) }
  if (["completed", "partial", "failed", "cancelled"].includes(job.value?.status)) { step.value = "done"; emit("done"); return }
  timer = setTimeout(poll, 1000)
}

async function retry() {
  problem.value = ""
  try {
    job.value = await api(`/api/customers/advanced/bulk/jobs/${job.value.id}/retry`, { method: "POST", body: "{}" })
    step.value = "running"
    poll()
  } catch (exc) {
    if (exc.message === "fresh_authorization_required") freshAsk.value = true
    else say(exc)
  }
}

async function exportCsv() {
  try {
    const labels = Object.fromEntries(props.columns.map((c) => [c, t("adv_c_" + c)]))
    await downloadCsv(`/api/customers/advanced/selection/${selected.value.id}/export`, { columns: props.columns, labels }, "customers.csv")
    emit("close")
  } catch (exc) { say(exc) }
}

async function resultsCsv() {
  try { await downloadCsv(`/api/customers/advanced/bulk/jobs/${job.value.id}/results.csv`, null, "bulk-results.csv", "GET") } catch (exc) { say(exc) }
}

onMounted(open)
onBeforeUnmount(() => { stopped = true; clearTimeout(timer) })
</script>

<template>
  <Modal :title="title" wide :dismissible="!working" @close="emit('close')">
    <div class="stack bulk" :data-step="step" data-dialog="bulk">
      <p class="hint" data-field="bulk-count">{{ t('adv_selectedN').replace('{n}', total || (selection.mode === 'ids' ? selection.ids.length : selection.total)) }}</p>
      <p v-if="selected" class="hint">{{ t('adv_selectionSnapshot') }}</p>
      <p v-if="problem" class="error" role="alert" data-field="bulk-error">{{ problem }}</p>
      <p v-if="step === 'loading' || step === 'export'" class="hint">{{ t('loading') }}</p>

      <!-- parameters -->
      <template v-if="hasParams && ['form', 'previewing', 'preview'].includes(step)">
        <label v-if="action === 'change_group'" class="field"><span>{{ t('adv_destGroup') }}</span>
          <select v-model="groupId" data-field="bulk-group" @change="plan = null; step = 'form'"><option value="">{{ t('adv_pickGroup') }}</option><option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option></select></label>
        <label v-if="action === 'transfer_isp'" class="field"><span>{{ t('adv_destIsp') }}</span>
          <select v-model="ispId" data-field="bulk-isp" @change="plan = null; step = 'form'"><option value="">{{ t('adv_pickIsp') }}</option><option v-for="i in isps" :key="i.id" :value="i.id">{{ i.name }}</option></select></label>
        <div v-if="action === 'transfer_isp' && plan?.needs_decision?.length" class="notice stack" data-field="bulk-decision">
          <span>{{ t('adv_needsDecision') }}</span>
          <label v-for="d in plan.needs_decision" :key="d.group_id" class="row">
            <strong>{{ d.name }} ({{ d.count }})</strong> {{ t('adv_mapTo') }}
            <select v-model="groupMap[d.group_id]" @change="preview"><option value="">{{ t('adv_keepStay') }}</option><option v-for="g in plan.destination.usable_groups" :key="g.id" :value="g.id">{{ g.name }}</option></select>
          </label>
        </div>
        <div class="row"><button type="button" class="primary" :disabled="!ready || step === 'previewing'" data-action="bulk-preview" @click="preview">{{ plan ? t('adv_preview') + ' ↻' : t('adv_preview') }}</button></div>
      </template>
      <p v-if="step === 'previewing'" class="hint">{{ t('adv_previewing') }}</p>

      <!-- preview -->
      <template v-if="plan && ['preview', 'running', 'done'].includes(step)">
        <dl class="bulk-facts" data-field="bulk-plan">
          <dt>{{ t('adv_pv_selected') }}</dt><dd>{{ plan.selected }}</dd>
          <dt>{{ t('adv_pv_willChange') }}</dt><dd data-field="bulk-will-change"><strong>{{ plan.will_change }}</strong></dd>
          <template v-if="plan.already"><dt>{{ t('adv_pv_already') }}</dt><dd>{{ plan.already }}</dd></template>
          <template v-if="pairs(plan.blocked).length"><dt>{{ t('adv_pv_blocked') }}</dt><dd>{{ pairs(plan.blocked).reduce((n, [, c]) => n + c, 0) }}</dd></template>
          <dt>{{ t('adv_pv_online') }}</dt><dd>{{ plan.online }}</dd>
          <template v-if="plan.wireguard_peers || plan.panel_accounts"><dt>{{ t('adv_pv_peers') }} / {{ t('adv_pv_panels') }}</dt><dd>{{ plan.wireguard_peers }} / {{ plan.panel_accounts }}</dd></template>
        </dl>
        <div class="bulk-cols">
          <div><strong>{{ t('adv_pv_distribution') }}</strong>
            <ul><li v-for="[name, count] in pairs(plan.distribution.isp)" :key="'i' + name">{{ t('adv_c_isp') }}: {{ name }} — {{ count }}</li>
              <li v-for="[name, count] in pairs(plan.distribution.group)" :key="'g' + name">{{ t('adv_c_group') }}: {{ name }} — {{ count }}</li></ul></div>
          <div v-if="plan.destination"><strong>{{ t('adv_pv_dest') }}</strong>
            <ul><li>{{ plan.destination.name }}</li>
              <li v-if="plan.destination.multi_login != null">{{ t('adv_c_multi_login') }}: {{ plan.destination.multi_login }}</li>
              <li v-if="plan.destination.room != null">{{ t('adv_pv_room').replace('{n}', plan.destination.room) }}</li></ul></div>
        </div>
        <div v-if="plan.overrides && (plan.overrides.multi_login || plan.overrides.quota || plan.overrides.services) && action === 'change_group'" class="hint">
          <strong>{{ t('adv_pv_overrides') }}:</strong> {{ t('adv_c_multi_login') }} {{ plan.overrides.multi_login }}, {{ t('adv_c_traffic_allowance') }} {{ plan.overrides.quota }}, {{ t('services') }} {{ plan.overrides.services }}
        </div>
        <p v-if="plan.preserved" class="hint"><strong>{{ t('adv_pv_preserved') }}:</strong> {{ plan.preserved.map(preservedText).join('، ') }}</p>
        <p v-if="plan.notice" class="notice" data-field="bulk-notice">{{ t('adv_noticeSessions') }}</p>
        <p v-if="plan.reversible === true" class="hint">{{ t('adv_reversible') }}</p>
        <p v-if="plan.reversible === false" class="notice" data-field="bulk-irreversible">{{ t('adv_irreversible') }}<br />{{ t('adv_deleteEffects').replace('{s}', plan.effects.sessions_disconnected).replace('{w}', plan.effects.wireguard_peers_removed).replace('{p}', plan.effects.panel_accounts_removed) }}</p>
        <div v-if="plan.problems?.length" data-field="bulk-problems">
          <strong>{{ t('adv_pv_problems') }}</strong>
          <ul><li v-for="[reason, count] in pairs(plan.blocked)" :key="reason">{{ reasonText(reason) }}: {{ count }}</li></ul>
          <details><summary>{{ t('adv_firstFailures') }}</summary><ul><li v-for="p in plan.problems.slice(0, 40)" :key="p.customer_id"><span class="tech">{{ p.username }}</span> — {{ reasonText(p.reason) }}</li></ul></details>
        </div>
      </template>

      <!-- confirmation -->
      <template v-if="step === 'preview' && plan">
        <template v-if="plan.confirmable">
          <label class="check"><input v-model="confirmed" type="checkbox" data-field="bulk-confirm" />{{ t('adv_confirmCheck').replace('{n}', plan.will_change) }}</label>
          <label v-if="plan.phrase" class="field"><span>{{ t('adv_typePhrase') }}: <code class="tech" dir="ltr">{{ plan.phrase }}</code></span>
            <input v-model="phrase" dir="ltr" autocomplete="off" data-field="bulk-phrase" /></label>
        </template>
        <div class="row"><button type="button" class="primary" :disabled="!canRun" data-action="bulk-run" @click="run">{{ t('adv_run') }}</button><button type="button" @click="emit('close')">{{ t('adv_cancel') }}</button></div>
      </template>

      <!-- progress and results -->
      <template v-if="job && ['running', 'done'].includes(step)">
        <div class="bulk-progress" data-field="bulk-job">
          <progress :max="job.total || 1" :value="job.done" />
          <p>{{ t('adv_progress').replace('{done}', job.done).replace('{total}', job.total) }} — {{ t('adv_ok') }}: <strong data-field="bulk-ok">{{ job.succeeded }}</strong>, {{ t('adv_skipped') }}: {{ job.skipped }}, {{ t('adv_failed') }}: <strong data-field="bulk-failed">{{ job.failed }}</strong></p>
          <p v-if="step === 'running'" class="hint">{{ t('adv_running') }}</p>
          <p v-if="job.checkpoint?.verified" class="ok" data-field="bulk-checkpoint">{{ t('adv_checkpoint') }}: <code class="tech">{{ String(job.checkpoint.backup_id).slice(0, 8) }}</code></p>
          <p v-if="job.error" class="error">{{ errorText(job.error) }}</p>
        </div>
        <div v-if="step === 'done'" class="stack" data-field="bulk-result">
          <p :class="job.status === 'completed' ? 'ok' : 'notice'" role="status">{{ job.status === 'completed' ? t('adv_jobDone') : job.status === 'partial' ? t('adv_jobPartial') : t('adv_jobFailed') }}</p>
          <div v-if="pairs(job.by_reason).length"><strong>{{ t('adv_failureReasons') }}</strong>
            <ul><li v-for="[reason, count] in pairs(job.by_reason)" :key="reason">{{ reasonText(reason) }}: {{ count }}</li></ul>
            <details><summary>{{ t('adv_firstFailures') }}</summary><ul><li v-for="i in (job.items || []).slice(0, 40)" :key="i.customer_id"><span class="tech">{{ i.username }}</span> — {{ reasonText(i.reason) }}</li></ul></details></div>
          <div class="row">
            <button type="button" data-action="bulk-results" @click="resultsCsv">{{ t('adv_downloadResults') }}</button>
            <button v-if="job.failed" type="button" class="outline" data-action="bulk-retry" @click="retry">{{ t('adv_retryFailed') }}</button>
            <button type="button" class="primary" data-action="bulk-close" @click="emit('close')">{{ t('adv_close') }}</button>
          </div>
        </div>
      </template>
    </div>
    <FreshPasswordDialog v-if="freshAsk" body="adv_freshBody" @done="freshAsk = false; job ? retry() : run()" @cancel="freshAsk = false" />
  </Modal>
</template>

<style scoped>
.bulk-facts { display: grid; grid-template-columns: max-content 1fr; gap: 3px 14px; margin: 0; padding: 8px 10px; background: var(--surface-2); border: 1px solid var(--line); border-radius: var(--radius-sm); }
.bulk-facts dt { color: var(--ink-3); }
.bulk-facts dd { margin: 0; }
.bulk-cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 12px; }
.bulk ul { margin: 4px 0; padding-inline-start: 20px; }
.bulk-progress progress { width: 100%; height: 10px; }
</style>
