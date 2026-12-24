<script setup>
// Backups of the Sanaei panels, managed in ONE place (Backups page). A backup is a stored, sealed FILE plus a RECORD that indexes it: deleting removes both together and never touches a
// panel, a customer or the database backups. Failed and empty records go by themselves after 3 days; a successful backup is only ever deleted here, by hand, behind the Owner's password.
import { computed, onMounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { post, say } from "../manage"
import { formatStamp } from "../format"
import StatusPill from "./StatusPill.vue"
import { fill } from "../sanaeiSetup"
import FreshPasswordDialog from "./FreshPasswordDialog.vue"
import Modal from "./Modal.vue"
import SanaeiJobDialog from "./SanaeiJobDialog.vue"
import SanaeiLiveSwitch from "./SanaeiLiveSwitch.vue"

const props = defineProps({ panels: { type: Array, default: () => [] }, panelId: { type: String, default: "" } })
const items = ref([])
const summary = ref(null)
const filter = ref("")
const error = ref("")
const busy = ref(false)
const report = ref(null)
const choosing = ref(null)
const target = ref("")
const job = ref(null)
const picked = ref([])
const deleting = ref(null)                       // { selector, plan, typed, result }
const askFresh = ref(null)

const targets = computed(() => props.panels.filter((p) => p.kind === "sanaei" && p.status !== "disabled" && (!choosing.value || p.id !== choosing.value.endpoint_id)))
const shown = computed(() => items.value.filter((i) => !filter.value || i.class === filter.value))
const counts = computed(() => (summary.value && summary.value.classes) || {})
const megabytes = (n) => (Number(n || 0) < 1024 * 1024 ? (Number(n || 0) / 1024).toFixed(1) + " KB" : (Number(n || 0) / 1048576).toFixed(1) + " MB")
const phrase = computed(() => (deleting.value ? "DELETE " + deleting.value.plan.count : ""))

async function load() {
  try {
    const query = new URLSearchParams()
    if (props.panelId) query.set("endpoint_id", props.panelId)
    query.set("limit", "2000")
    const out = await api("/api/sanaei/backups?" + query.toString())
    items.value = out.items
    summary.value = out.summary
    picked.value = picked.value.filter((id) => items.value.some((i) => i.id === id))
  } catch (exc) { error.value = say(exc) }
}
onMounted(load)
const guarded = async (work) => { error.value = ""; busy.value = true; try { await work() } catch (exc) { error.value = say(exc) } finally { busy.value = false } }
const withFresh = (work) => guarded(async () => {
  try { await work() } catch (exc) {
    if (String(exc && exc.message).includes("fresh_authorization_required")) { askFresh.value = work; return }
    throw exc
  }
})
const freshDone = () => { const work = askFresh.value; askFresh.value = null; if (work) withFresh(work) }
const now = () => guarded(async () => { const out = await post("/api/ras/endpoint/" + props.panelId + "/backups"); if (out.ok === false) error.value = errorText(out.error || "backup_failed"); await load() })
const verify = (b) => guarded(async () => { report.value = { id: b.id, ...(await post("/api/sanaei/backups/" + b.id + "/verify")) } })
const askRestore = (b) => { choosing.value = b; target.value = ""; report.value = null }
const restore = () => guarded(async () => {
  const b = choosing.value
  const total = (await post("/api/sanaei/backups/" + b.id + "/verify")).recoverable
  job.value = await post("/api/sanaei/backups/" + b.id + "/restore/preview", { target_id: target.value, selection: { filter: {}, expected_count: total } })
})

// ---- deletion: preview what goes and what stays, then confirm (a valid backup also needs the password again and a typed phrase)
const askDelete = (selector) => guarded(async () => { deleting.value = { selector, plan: await post("/api/sanaei/backups/delete/preview", selector), typed: "", result: null } })
const toggle = (id) => { picked.value = picked.value.includes(id) ? picked.value.filter((x) => x !== id) : [...picked.value, id] }
const toggleAll = (on) => { picked.value = on ? shown.value.map((i) => i.id) : [] }
const confirmDelete = () => withFresh(async () => {
  const d = deleting.value
  d.result = await post("/api/sanaei/backups/delete", { ...d.selector, expected: d.plan.count, confirm: d.typed })
  picked.value = []
  await load()
})
const canConfirm = computed(() => deleting.value && !deleting.value.result && deleting.value.plan.count > 0 && (!deleting.value.plan.valid || deleting.value.typed === phrase.value))
const fileWord = (b) => (b.file === "none" ? t("sbk_fileNone") : b.file === "missing" ? t("sbk_fileMissing") : "")
defineExpose({ load })
</script>

<template>
  <section class="panel stack" data-section="backups">
    <h2>{{ panelId ? t('sbk_heading') : t('sbk_pageTitle') }}</h2>
    <p class="muted">{{ t('sbk_lead') }}</p>
    <p class="muted" data-block="policy">{{ t('sbk_policy') }}</p>
    <SanaeiLiveSwitch v-if="!panelId" />
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="summary" class="muted" data-block="summary">{{ fill(t('sbk_summary'), { total: summary.total, size: megabytes(summary.bytes) }) }}</p>
    <div class="row">
      <button v-if="panelId" class="quiet" type="button" :disabled="busy" data-action="backup-now" @click="now">{{ t('sbk_now') }}</button>
      <label class="field inline"><span>{{ t('sbk_filter') }}</span>
        <select v-model="filter" data-field="backup-filter"><option value="">{{ t('sbk_all') }}</option><option value="failed">{{ t('sbk_c_failed') }} ({{ (counts.failed || {}).count || 0 }})</option><option value="empty">{{ t('sbk_c_empty') }} ({{ (counts.empty || {}).count || 0 }})</option><option value="valid">{{ t('sbk_c_valid') }} ({{ (counts.valid || {}).count || 0 }})</option></select></label>
      <button class="quiet" type="button" :disabled="busy || !(counts.failed || {}).count" data-action="clear-failed" @click="askDelete({ cls: 'failed', endpoint_id: panelId })">{{ fill(t('sbk_clearFailed'), { n: (counts.failed || {}).count || 0 }) }}</button>
      <button class="quiet" type="button" :disabled="busy || !(counts.empty || {}).count" data-action="clear-empty" @click="askDelete({ cls: 'empty', endpoint_id: panelId })">{{ fill(t('sbk_clearEmpty'), { n: (counts.empty || {}).count || 0 }) }}</button>
      <button class="danger" type="button" :disabled="busy || !picked.length" data-action="delete-selected" @click="askDelete({ ids: picked })">{{ fill(t('sbk_deleteSelected'), { n: picked.length }) }}</button>
    </div>
    <div class="table-wrap sx-cq">
      <table class="list sx-wide sx-cards">
        <thead><tr><th><input type="checkbox" :aria-label="t('sbk_selectAll')" :checked="shown.length > 0 && picked.length === shown.length" data-action="select-all-backups" @change="toggleAll($event.target.checked)" /></th><th>{{ t('sbk_panel') }}</th><th>{{ t('sbk_when') }}</th><th>{{ t('sbk_kind') }}</th><th>{{ t('sbk_clients') }}</th><th>{{ t('sbk_state') }}</th><th></th></tr></thead>
        <tbody>
          <tr v-for="b in shown" :key="b.id" :data-backup="b.id" :data-class="b.class">
            <td class="sx-pick"><input type="checkbox" :checked="picked.includes(b.id)" :aria-label="b.endpoint_name" data-action="pick-backup" @change="toggle(b.id)" /></td>
            <td class="sx-name"><bdi>{{ b.endpoint_name }}</bdi><span v-if="!b.panel_exists" class="badge"> {{ t('sbk_gone') }}</span><span v-if="b.newest_valid" class="badge"> {{ t('sbk_newestValid') }}</span></td>
            <td :data-label="t('sbk_when')"><bdi>{{ formatStamp(b.taken_at) }}</bdi></td>
            <td :data-label="t('sbk_kind')">{{ t('sbk_k_' + b.kind) }}<span v-if="b.incremental" class="muted"> · {{ t('sbk_incremental') }}</span></td>
            <td :data-label="t('sbk_clients')">{{ b.clients }}<span class="muted"> (+{{ b.changed }})</span></td>
            <td class="sx-wrap" :data-label="t('sbk_state')"><StatusPill :state="b.class === 'valid' ? (b.status === 'complete' ? 'ok' : b.status) : b.class === 'empty' ? 'unverified' : 'failed'" :label="b.class === 'valid' ? t('sbk_s_' + b.status) : t('sbk_c_' + b.class)" />
              <small v-if="b.error" class="muted"> · <bdi>{{ errorText(b.error) }}</bdi></small>
              <small v-if="fileWord(b)" class="muted"> · {{ fileWord(b) }}</small>
              <small v-if="b.auto_delete_at" class="muted"> · {{ fill(t('sbk_autoAt'), { when: formatStamp(b.auto_delete_at) }) }}</small>
              <small v-if="b.dependents" class="muted"> · {{ fill(t('sbk_dependents'), { n: b.dependents }) }}</small></td>
            <td class="actions">
              <button v-if="b.class === 'valid'" class="quiet" type="button" :disabled="busy" data-action="verify-backup" @click="verify(b)">{{ t('sbk_verify') }}</button>
              <button v-if="b.class === 'valid'" class="quiet" type="button" :disabled="busy" data-action="restore-backup" @click="askRestore(b)">{{ t('sbk_restore') }}</button>
              <button class="quiet" type="button" :disabled="busy" data-action="delete-backup" @click="askDelete({ ids: [b.id] })">{{ t('sbk_delete') }}</button>
            </td>
          </tr>
          <tr v-if="!shown.length"><td colspan="7" class="muted">{{ t('empty') }}</td></tr>
        </tbody>
      </table>
    </div>
    <div v-if="report" class="notice stack" data-block="report" role="status">
      <b>{{ report.complete ? t('sbk_reportOk') : t('sbk_reportPartial') }}</b>
      <ul><li v-for="c in report.checks" :key="c.check" :class="c.ok ? '' : 'error'">{{ t('sbk_c_' + c.check) }}: {{ c.ok ? '✓' : '✗' }} <small class="muted"><bdi>{{ c.detail }}</bdi></small></li></ul>
      <p>{{ fill(t('sbk_recoverable'), { n: report.recoverable }) }}</p>
      <ul v-if="report.unrecoverable && report.unrecoverable.length" class="error"><li v-for="u in report.unrecoverable.slice(0, 20)" :key="u.username + u.protocol"><bdi>{{ u.username }}</bdi> · {{ errorText(u.reason) }}</li></ul>
      <details><summary>{{ t('sbk_notInside') }}</summary><ul><li v-for="n in report.not_recoverable" :key="n">{{ t('sbk_n_' + n) }}</li></ul></details>
    </div>
    <div v-if="choosing" class="notice stack" data-block="restore">
      <b>{{ fill(t('sbk_restoreTitle'), { name: choosing.endpoint_name }) }}</b>
      <p class="muted">{{ t('sbk_restoreNote') }}</p>
      <label>{{ t('b_pickTarget') }}<select v-model="target" data-field="restore-target"><option value="">—</option><option v-for="p in targets" :key="p.id" :value="p.id">{{ p.name }}</option></select></label>
      <div class="row"><button class="primary" type="button" :disabled="!target || busy" data-action="restore-preview" @click="restore">{{ t('sbk_preview') }}</button><button class="quiet" type="button" @click="choosing = null">{{ t('m_close') }}</button></div>
    </div>
    <SanaeiJobDialog v-if="job" :job="job" title-key="b_titleRestore" :target-name="(targets.find((p) => p.id === target) || {}).name || ''" @close="job = null; choosing = null; load()" />

    <Modal v-if="deleting" :title="fill(t('sbk_deleteTitle'), { n: deleting.plan.count })" @close="deleting = null">
      <div class="stack" data-form="backup-delete">
        <p v-if="deleting.result" class="ok" role="status" data-field="delete-result">{{ fill(t('sbk_deleted'), { records: deleting.result.records_removed, files: deleting.result.files_removed, size: megabytes(deleting.result.bytes_freed) }) }}</p>
        <p v-if="deleting.result && deleting.result.refused.length" class="error" role="alert">{{ fill(t('sbk_refused'), { n: deleting.result.refused.length }) }}</p>
        <template v-if="!deleting.result">
          <p class="notice" role="note">{{ t('sbk_deleteWhat') }}</p>
          <p data-field="delete-counts">{{ fill(t('sbk_deleteCounts'), { failed: deleting.plan.classes.failed, empty: deleting.plan.classes.empty, valid: deleting.plan.classes.valid, files: deleting.plan.files, size: megabytes(deleting.plan.bytes) }) }}</p>
          <div v-if="deleting.plan.valid" class="error stack" data-block="valid-warning" role="alert">
            <b>{{ t('sbk_warnValid') }}</b>
            <span v-if="deleting.plan.newest_valid_of.length">{{ fill(t('sbk_warnNewest'), { names: deleting.plan.newest_valid_of.join(', ') }) }}</span>
            <span v-if="deleting.plan.no_recovery_left_for.length">{{ fill(t('sbk_warnLast'), { names: deleting.plan.no_recovery_left_for.join(', ') }) }}</span>
            <label class="field"><span>{{ fill(t('sbk_typePhrase'), { phrase }) }}</span><input v-model="deleting.typed" dir="ltr" autocomplete="off" data-field="delete-phrase" /></label>
          </div>
          <div v-if="deleting.plan.protected.length" data-block="protected"><b>{{ t('sbk_kept') }}</b>
            <ul><li v-for="p in deleting.plan.protected" :key="p.id"><bdi>{{ (items.find((i) => i.id === p.id) || {}).endpoint_name }}</bdi> · {{ t('sbk_why_' + p.why) }}</li></ul></div>
        </template>
        <div class="row">
          <button v-if="!deleting.result" class="danger" type="button" :disabled="busy || !canConfirm" data-action="confirm-delete-backups" @click="confirmDelete">{{ t('sbk_delete') }}</button>
          <button class="quiet" type="button" data-action="close-delete" @click="deleting = null">{{ t('m_close') }}</button>
        </div>
      </div>
    </Modal>
    <FreshPasswordDialog v-if="askFresh" @done="freshDone" @cancel="askFresh = null" />
  </section>
</template>
