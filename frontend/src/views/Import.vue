<script setup>
// Import from IBSng (Owner only). The file is only read. Nothing is written until the preview has been reviewed, rehearsed on a throw-away
// database and approved. Every imported customer is created ENABLED (the Owner's policy for this import) but never renewed: the expiry, the
// used traffic and the group limits are the file's own. A second apply of the same data creates nothing twice.
import { computed, onBeforeUnmount, onMounted, ref } from "vue"
import { api } from "../api"
import Icon from "../components/Icon.vue"
import IspTree from "../components/IspTree.vue"
import StatusPill from "../components/StatusPill.vue"
import { bytes as formatBytes } from "../format"
import { errorText, t } from "../i18n"
import { isOwner, loadMe } from "../manage"
import { notify } from "../notify"

const exportFirstId = ref(1000000)
const exporting = ref(false)
async function ibsngExport() {
  exporting.value = true
  try {
    const response = await fetch("/api/imports/ibsng-export?first_user_id=" + encodeURIComponent(String(exportFirstId.value || 1000000)), { headers: { authorization: "Bearer " + localStorage.getItem("ng-token") } })
    if (!response.ok) { notify(errorText((await response.json().catch(() => ({}))).detail || "request_failed"), "error"); return }
    const link = document.createElement("a")
    link.href = URL.createObjectURL(await response.blob())
    link.download = "accountingplus-ibsng-export.sql"
    link.click()
    URL.revokeObjectURL(link.href)
    notify(t("ix_done").replace("{n}", response.headers.get("x-export-customers") || "0").replace("{s}", response.headers.get("x-export-skipped") || "0"))
  } finally { exporting.value = false }
}

const APPROVAL = "import-customers"
const MAX_BYTES = 8 * 1024 * 1024
const ZONES = ["UTC", "Asia/Tehran", "Asia/Dubai", "Asia/Baghdad", "Europe/Istanbul", "Europe/London", "Europe/Berlin", "America/New_York"]
const batches = ref([])
const batch = ref(null)              // the chosen batch: id, format, revision, status, report
const plan = ref(null)               // the preview against the ACTIVE database
const dry = ref(null)
const applied = ref(null)
const recon = ref(null)
const busy = ref("")
const error = ref("")
const loaded = ref(false)
const source = ref("dump")
const dbName = ref("")
const phrase = ref("")
const reviewed = ref(false)
const acceptSkips = ref(false)
const zone = ref("UTC")
const job = ref(null)                // the background job of an uploaded .dump: stage, error, batch_id
const sent = ref(0)                  // percent of the upload that has reached the server
const jobs = ref([])
let poll = null

const counts = computed(() => batch.value?.report?.counts || {})
const src = computed(() => plan.value?.source || batch.value?.report?.source || {})
const stateOf = (state) => ({ new: "pending", already_imported: "ok", name_exists: "warning", owner: "active", hidden: "unknown" })[state] || "unknown"
const stateText = (state) => t("im_state_" + state)
const visibleIsps = computed(() => (plan.value?.isps || []).filter((row) => row.visible))
const hiddenIsps = computed(() => (plan.value?.isps || []).filter((row) => row.state === "hidden"))
const ownerRow = computed(() => (plan.value?.isps || []).find((row) => row.owner_root))
// the same org chart as ISP Management, fed from the preview (read only)
const treeItems = computed(() => visibleIsps.value.map((row) => ({ id: row.source_id, parent_id: row.parent_source_id, name: row.name, status: row.locked ? "disabled" : "active", customers: row.direct_customers, subtree_customers: row.subtree_customers })))
const treeRoot = computed(() => ({ name: t("ad_owner"), holder_id: null, customers: ownerRow.value?.direct_customers || 0, subtree_customers: treeItems.value.filter((row) => !row.parent_id).reduce((n, row) => n + row.subtree_customers, ownerRow.value?.direct_customers || 0), child_ids: [] }))
const rehearsed = computed(() => !!plan.value?.rehearsal?.ok && !!plan.value?.rehearsal?.current)
const blocked = computed(() => (plan.value?.blockers || []).length > 0)
const skipCount = computed(() => plan.value?.skips?.count || 0)
const canApply = computed(() => !!batch.value && batch.value.status !== "applied" && !!plan.value && reviewed.value && phrase.value.trim() === APPROVAL && rehearsed.value && !blocked.value && (!skipCount.value || acceptSkips.value) && !busy.value)
const stages = ["received", "inspecting", "restoring", "reading", "done"]
const working = computed(() => !!job.value && !["done", "failed"].includes(job.value.stage))
const num = (value) => (value === null || value === undefined ? "—" : Number(value).toLocaleString())

async function loadList() {
  try { batches.value = (await api("/api/imports")).items } catch (exc) { error.value = errorText(exc.message) } finally { loaded.value = true }
}
async function loadPlan() {
  plan.value = await api(`/api/imports/${batch.value.id}/plan`)
  zone.value = plan.value.options?.source_timezone || "UTC"
}
async function choose(view) {
  batch.value = view
  plan.value = dry.value = applied.value = recon.value = null
  phrase.value = ""
  reviewed.value = false
  acceptSkips.value = false
  error.value = ""
  try {
    await loadPlan()
    if (view.status === "applied") recon.value = await api(`/api/imports/${view.id}/reconcile`)
  } catch (exc) { error.value = errorText(exc.message) }
}
async function pick(event) {
  const file = event.target.files?.[0]
  event.target.value = ""
  if (!file) return
  if (file.size > MAX_BYTES) { error.value = t("im_tooBig"); return }
  busy.value = "read"
  error.value = ""
  try {
    const text = await file.text()
    await choose(await api("/api/imports", { method: "POST", body: JSON.stringify({ source: text }) }))
    await loadList()
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = "" }
}

// ---- an IBSng .dump: streamed to the server, then read by a background job whose stage is shown here ----
function upload(file) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest()
    request.open("POST", "/api/imports/upload-dump?filename=" + encodeURIComponent(file.name))
    request.setRequestHeader("authorization", "Bearer " + localStorage.getItem("ng-token"))
    request.setRequestHeader("content-type", "application/octet-stream")
    request.upload.onprogress = (event) => { if (event.lengthComputable) sent.value = Math.round((event.loaded / event.total) * 100) }
    request.onload = () => {
      let body = {}
      try { body = JSON.parse(request.responseText) } catch { /* not JSON: a proxy error page */ }
      if (request.status === 202) resolve(body.job)
      else reject(new Error(body.detail || (request.status === 413 ? "dump_size_invalid" : "request_failed")))
    }
    request.onerror = () => reject(new Error("request_failed"))
    request.send(file)
  })
}
async function pickDump(event) {
  const file = event.target.files?.[0]
  event.target.value = ""
  if (!file) return
  busy.value = "upload"
  error.value = ""
  sent.value = 0
  job.value = null
  try {
    job.value = await upload(file)
    follow()
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = "" }
}
function follow() {
  clearInterval(poll)
  poll = setInterval(async () => {
    try {
      job.value = await api("/api/imports/uploads/" + job.value.id)
      if (job.value.stage === "done") {
        clearInterval(poll)
        await choose(await api("/api/imports/" + job.value.batch_id))
        await loadList()
      } else if (job.value.stage === "failed") {
        clearInterval(poll)
        error.value = errorText(job.value.error || "import_failed")
      }
    } catch (exc) { clearInterval(poll); error.value = errorText(exc.message) }
  }, 2000)
}
async function resume() {
  try {
    jobs.value = (await api("/api/imports/uploads")).items
    const live = jobs.value.find((item) => !["done", "failed"].includes(item.stage))
    if (live) { job.value = live; follow() }
  } catch { /* not important: the page works without it */ }
}
async function useDatabase() {
  busy.value = "read"
  error.value = ""
  try {
    await choose(await api("/api/imports/database", { method: "POST", body: JSON.stringify({ name: dbName.value.trim() }) }))
    await loadList()
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = "" }
}

// ---- the two choices before approval, the rehearsal, the approval ----
async function setOptions(body) {
  busy.value = "options"
  error.value = ""
  try {
    await api(`/api/imports/${batch.value.id}/options`, { method: "POST", body: JSON.stringify(body) })
    dry.value = null
    reviewed.value = false
    await loadPlan()
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = "" }
}
const kept = computed(() => new Set(plan.value?.options?.keep_isps || []))
function toggleKeep(id) {
  const next = new Set(kept.value)
  next.has(id) ? next.delete(id) : next.add(id)
  setOptions({ keep_isps: [...next] })
}
// a rehearsal and an apply run as background jobs (they can take minutes): the page follows the job and shows how far it is
const task = ref(null)
// An apply hashes every password first (minutes for thousands of customers) and reports that as its own stage, then creates the customers.
// The label names the stage, so a long first step never looks like a stuck "0 of N customers".
const taskText = computed(() => {
  const job = task.value
  if (!job) return ""
  const done = num(job.done || 0)
  if (job.progress_stage === "hashing") return t("im_hashing").replace("{done}", done).replace("{total}", num(job.total || 0))
  if (job.progress_stage === "customers") return t(job.kind === "apply" ? "im_creating" : "im_working").replace("{done}", done).replace("{total}", num(job.total || counts.value.customers || 0))
  return t("im_preparing")
})
const taskPercent = computed(() => (task.value && task.value.total ? Math.round((task.value.done / task.value.total) * 100) : 5))
function watchTask(started) {
  task.value = started
  return new Promise((resolve, reject) => {
    const timer = setInterval(async () => {
      try {
        task.value = await api("/api/imports/uploads/" + started.id)
        if (task.value.stage === "done") { clearInterval(timer); resolve(task.value.result) }
        else if (task.value.stage === "failed") { clearInterval(timer); reject(new Error(task.value.error || "import_failed")) }
      } catch (exc) { clearInterval(timer); reject(exc) }
    }, 1500)
  })
}
async function discard(id = batch.value?.id) {
  if (!id || !window.confirm(t("im_confirmDiscard"))) return
  error.value = ""
  try {
    await api(`/api/imports/${id}/discard`, { method: "POST", body: "{}" })
    if (batch.value && batch.value.id === id) { batch.value = null; plan.value = null }
    notify(t("im_discarded"))
    await loadList()
  } catch (exc) { error.value = errorText(exc.message) }
}
async function runDry() {
  busy.value = "dry"
  error.value = ""
  try {
    const started = await api(`/api/imports/${batch.value.id}/dry-run?background=true`, { method: "POST", body: "{}" })
    dry.value = await watchTask(started.job)
    await loadPlan()
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = ""; task.value = null }
}
async function runApply() {
  if (!canApply.value) return
  if (!window.confirm(t("im_confirmApply").replace("{n}", String(plan.value?.customers?.new ?? 0)))) return
  busy.value = "apply"
  error.value = ""
  try {
    const started = await api(`/api/imports/${batch.value.id}/apply?background=true`, { method: "POST", body: JSON.stringify({ confirm: true, approval: phrase.value.trim(), accept_skips: acceptSkips.value }) })
    applied.value = await watchTask(started.job)
    notify(t("im_applied"))
    batch.value = { ...batch.value, status: "applied" }
    recon.value = await api(`/api/imports/${batch.value.id}/reconcile`)
    await loadPlan()
    await loadList()
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = ""; task.value = null }
}
onMounted(async () => { await loadMe(); await loadList(); await resume() })
onBeforeUnmount(() => clearInterval(poll))
</script>

<template>
  <h1>{{ t('im_title') }}</h1>
  <p v-if="!isOwner()" class="error" role="alert"><Icon name="lock" :size="16" />{{ t('im_ownerOnly') }}</p>
  <template v-else>
    <p class="muted">{{ t('im_lead') }}</p>
    <p v-if="error" class="error" role="alert"><Icon name="alert" :size="16" />{{ error }}</p>

    <!-- 1. the source -->
    <section class="card">
      <div class="card-head">{{ t('im_step1') }}</div>
      <div class="tabs" role="tablist">
        <button type="button" role="tab" :class="{ on: source === 'dump' }" @click="source = 'dump'">{{ t('im_srcDump') }}</button>
        <button type="button" role="tab" :class="{ on: source === 'file' }" @click="source = 'file'">{{ t('im_srcFile') }}</button>
        <button type="button" role="tab" :class="{ on: source === 'db' }" @click="source = 'db'">{{ t('im_srcDb') }}</button>
      </div>
      <div v-if="source === 'dump'">
        <p class="hint">{{ t('im_dumpHint') }}</p>
        <label class="btn"><Icon name="download" :size="15" />{{ t('im_chooseDump') }}<input type="file" accept=".dump,.backup,application/octet-stream" style="display: none" :disabled="busy === 'upload' || working" @change="pickDump" /></label>
        <div v-if="busy === 'upload'" class="job" role="status">
          <span class="meter"><i :style="{ width: sent + '%' }" /></span> <span class="hint">{{ t('im_uploading').replace('{pct}', String(sent)) }}</span>
        </div>
        <ol v-if="job" class="job-steps" aria-live="polite">
          <li v-for="stage in stages" :key="stage" :class="{ done: stages.indexOf(stage) < stages.indexOf(job.stage === 'failed' ? 'received' : job.stage) || job.stage === 'done', now: stage === job.stage }">
            <Icon :name="job.stage === 'failed' && stage === job.stage ? 'alert' : (stages.indexOf(stage) < stages.indexOf(job.stage) || job.stage === 'done') ? 'check' : 'dot'" :size="13" />{{ t('im_up_' + stage) }}
          </li>
          <li v-if="job.stage === 'failed'" class="failed"><Icon name="alert" :size="13" />{{ t('im_up_failed') }}: {{ errorText(job.error || 'import_failed') }}</li>
          <li class="muted"><bdi class="tech">{{ job.filename }}</bdi> · {{ formatBytes(job.size_bytes) }}</li>
        </ol>
      </div>
      <div v-else-if="source === 'file'">
        <p class="hint">{{ t('im_formats') }}</p>
        <label class="btn"><Icon name="download" :size="15" />{{ t('im_choose') }}<input type="file" accept=".json,.sql,.txt,application/json,text/plain" style="display: none" :disabled="!!busy" @change="pick" /></label>
        <span v-if="busy === 'read'" class="hint"> {{ t('loading') }}</span>
      </div>
      <form v-else-if="source === 'db'" class="row" @submit.prevent="useDatabase">
        <input v-model="dbName" class="tech grow" required pattern="vpnplus_ibsng_src_[0-9a-f]{8}" placeholder="vpnplus_ibsng_src_xxxxxxxx" autocomplete="off" />
        <button class="primary" type="submit" :disabled="!!busy">{{ t('im_read') }}</button>
      </form>
      <p v-if="source === 'db'" class="hint">{{ t('im_dbHint') }}</p>
    </section>

    <!-- 2. the preview -->
    <section v-if="batch" class="card">
      <div class="card-head"><b>{{ t('im_step2') }}</b><span class="chip">{{ batch.format }}</span><span class="chip">rev {{ batch.revision }}</span><StatusPill :state="batch.status === 'applied' ? 'ok' : 'pending'" :label="t('im_status_' + batch.status)" /><span class="spacer" />
        <button v-if="batch.status !== 'applied'" class="quiet" type="button" data-action="discard-preview" @click="discard()">{{ t('im_discard') }}</button></div>

      <template v-if="plan">
        <div class="notice" role="note"><Icon name="info" :size="15" />{{ t('im_enablePolicy') }}</div>

        <div v-if="plan.blockers.some((c) => ['unresolved_owner', 'unresolved_group', 'reconciliation_failed'].includes(c))" class="error" role="alert" data-error="integrity"><Icon name="alert" :size="16" /><b>{{ t('im_integrityError') }}</b>
          {{ t('im_integrityDetail').replace('{o}', String(plan.reconciliation.unresolved_owner_count)).replace('{g}', String(plan.reconciliation.unresolved_group_count)).replace('{u}', String(plan.reconciliation.unexplained)) }}</div>
        <div v-if="plan.blockers.length" class="error" role="alert"><Icon name="alert" :size="16" /><b>{{ t('im_blockers') }}</b>
          <ul><li v-for="code in plan.blockers" :key="code">{{ t('im_blk_' + code) }}</li></ul></div>
        <div v-if="plan.warnings.length" class="notice"><Icon name="alert" :size="15" />
          <ul><li v-for="code in plan.warnings" :key="code">{{ t('im_warn_' + code) }}</li></ul></div>

        <!-- source -->
        <div v-if="src.sha256 || src.filename" class="section-title">{{ t('im_pv_source') }}</div>
        <table v-if="src.sha256 || src.filename" class="view plain" style="box-shadow: none; border: 0"><tbody>
          <tr v-if="src.filename"><th>{{ t('im_pv_file') }}</th><td><bdi class="tech">{{ src.filename }}</bdi> · {{ formatBytes(src.size_bytes) }}</td></tr>
          <tr v-if="src.sha256"><th>SHA-256</th><td><bdi class="tech">{{ src.sha256 }}</bdi></td></tr>
          <tr v-if="src.format"><th>{{ t('im_format') }}</th><td><bdi>{{ src.format }} {{ src.archive_version }} · pg_dump {{ src.pg_dump_version }} · PostgreSQL {{ src.server_version }}</bdi></td></tr>
          <tr v-if="src.database"><th>{{ t('im_pv_db') }}</th><td><bdi class="tech">{{ src.database }}</bdi><span v-if="src.archive_created" class="muted"> · {{ src.archive_created }}</span></td></tr>
          <tr v-if="src.tables_restored"><th>{{ t('im_pv_tables') }}</th><td class="tech">{{ src.tables_restored.join(', ') }}</td></tr>
        </tbody></table>

        <div class="stats" style="margin-top: 10px">
          <span class="stat"><b class="num">{{ num(counts.isps) }}</b><small>{{ t('im_c_isps') }}</small></span>
          <span class="stat"><b class="num">{{ num(counts.groups) }}</b><small>{{ t('im_c_groups') }}</small></span>
          <span class="stat"><b class="num">{{ num(counts.customers) }}</b><small>{{ t('im_c_customers') }}</small></span>
          <span class="stat"><b class="num">{{ num(counts.admins) }}</b><small>{{ t('im_c_admins') }}</small></span>
          <span class="stat"><b class="num">{{ num(counts.nas) }}</b><small>{{ t('im_c_nas') }}</small></span>
          <span class="stat"><b class="num">{{ num(counts.sessions) }}</b><small>{{ t('im_c_sessions') }}</small></span>
        </div>
        <p v-if="plan.history && plan.history.closed_sessions_in_file > plan.history.limit" class="hint"><Icon name="info" :size="12" /> {{ t('im_historyTooBig').replace('{n}', num(plan.history.closed_sessions_in_file)) }}</p>

        <!-- tree -->
        <div class="section-title">{{ t('im_pv_tree') }}</div>
        <p v-if="plan.hierarchy.owner_root" class="hint"><Icon name="tree" :size="12" /> {{ t('im_pv_ownerRoot').replace('{name}', plan.hierarchy.owner_root) }}</p>
        <IspTree :items="treeItems" :root="treeRoot" :lookup="false" />
        <div class="table-wrap"><table class="list dense">
          <thead><tr><th>{{ t('resellers') }}</th><th>{{ t('parent') }}</th><th>{{ t('status') }}</th><th class="num">{{ t('groups') }}</th><th class="num">{{ t('is_direct') }}</th><th class="num">{{ t('is_total') }}</th><th>{{ t('im_logins') }}</th></tr></thead>
          <tbody>
            <tr v-for="row in plan.isps" :key="row.source_id" :class="{ muted: !row.visible && !row.owner_root }">
              <td><b>{{ row.name }}</b> <span class="cell-sub tech">#{{ row.source_id }}</span></td>
              <td>{{ row.owner_root ? '—' : (row.visible ? row.parent_name : '') }}</td>
              <td><StatusPill :state="stateOf(row.state)" :label="stateText(row.state)" /></td>
              <td class="num">{{ row.groups }}</td><td class="num">{{ row.direct_customers }}</td><td class="num">{{ row.subtree_customers }}</td>
              <td><span class="tech">{{ (row.visible ? row.logins : row.source_logins).join(', ') || '—' }}</span></td>
            </tr>
            <tr v-if="!plan.isps.length"><td colspan="7" class="muted" style="text-align: center">{{ t('cu_none') }}</td></tr>
          </tbody>
        </table></div>
        <template v-if="hiddenIsps.length">
          <p class="hint"><Icon name="info" :size="12" /> {{ t('im_pv_hidden') }}</p>
          <div class="chips"><label v-for="row in hiddenIsps" :key="row.source_id" class="check chip off"><input type="checkbox" :checked="kept.has(row.source_id)" :disabled="!!busy" @change="toggleKeep(row.source_id)" />{{ row.name }} · {{ t('im_pv_keep') }}</label></div>
        </template>

        <!-- reconciliation: every source user id is either a projected customer or excluded with a reason; every ISP's count is checked against the source -->
        <div class="section-title">{{ t('im_rec_title') }}</div>
        <p :class="plan.reconciliation.ok ? 'ok' : 'error'" role="status" data-step="reconciliation"><Icon :name="plan.reconciliation.ok ? 'check' : 'alert'" :size="15" />{{ plan.reconciliation.ok ? t('im_rec_ok') : t('im_rec_bad') }}
          <span v-if="!plan.reconciliation.independent_source_counts" class="muted"> · {{ t('im_rec_notIndependent') }}</span></p>
        <table class="view plain" style="box-shadow: none; border: 0"><tbody>
          <tr><th>{{ t('im_rec_ui') }}</th><td class="num">{{ num(plan.reconciliation.ui_total) }}</td></tr>
          <tr><th>{{ t('im_rec_distinct') }}</th><td class="num">{{ num(plan.reconciliation.distinct_user_ids) }}</td></tr>
          <tr><th>{{ t('im_rec_eligible') }}</th><td class="num">{{ num(plan.reconciliation.eligible) }}</td></tr>
          <tr><th>{{ t('im_rec_projected') }}</th><td class="num"><b>{{ num(plan.reconciliation.projected_customers) }}</b></td></tr>
          <tr><th>{{ t('im_rec_excluded') }}</th><td class="num">{{ num(plan.reconciliation.excluded) }}</td></tr>
          <tr><th>{{ t('im_rec_unresolved') }}</th><td class="num">{{ plan.reconciliation.unresolved_owner_count }} / {{ plan.reconciliation.unresolved_group_count }}</td></tr>
          <tr><th>{{ t('im_rec_unexplained') }}</th><td class="num"><b>{{ plan.reconciliation.unexplained }}</b></td></tr>
          <tr><th>{{ t('im_rec_fallback') }}</th><td class="num">{{ plan.reconciliation.fallback_owner_assignments }}</td></tr>
        </tbody></table>
        <div v-for="item in plan.reconciliation.excluded_reasons" :key="item.reason" class="notice"><Icon name="info" :size="15" />
          <span><b>{{ item.count }}</b> · <bdi class="tech">{{ item.reason }}</bdi> — {{ t('im_rec_ex_' + item.reason) }}
            <bdi class="tech muted"> #{{ item.user_ids.slice(0, 4).join(', #') }}<template v-if="item.count > 4"> … #{{ item.user_ids[item.user_ids.length - 1] }}</template></bdi></span></div>
        <div class="table-wrap"><table class="list dense" data-step="rec-per-isp">
          <thead><tr><th>{{ t('im_rec_id') }}</th><th>{{ t('resellers') }}</th><th class="num">{{ t('im_rec_srcDirect') }}</th><th class="num">{{ t('im_rec_preview') }}</th><th class="num">Δ</th>
            <th class="num">{{ t('im_rec_srcTree') }}</th><th class="num">{{ t('im_rec_preview') }}</th><th class="num">Δ</th><th>{{ t('status') }}</th></tr></thead>
          <tbody><tr v-for="row in plan.reconciliation.per_isp" :key="row.source_isp_id" :class="{ muted: row.state === 'hidden' }">
            <td class="tech">#{{ row.source_isp_id }}</td><td><b>{{ row.name }}</b></td>
            <td class="num">{{ num(row.source_direct) }}</td><td class="num">{{ num(row.preview_direct) }}</td><td class="num" :class="{ error: row.direct_difference }">{{ row.direct_difference ?? '—' }}</td>
            <td class="num">{{ num(row.source_subtree) }}</td><td class="num">{{ num(row.preview_subtree) }}</td><td class="num" :class="{ error: row.subtree_difference }">{{ row.subtree_difference ?? '—' }}</td>
            <td>{{ t('im_rec_state_' + row.state) }}</td></tr></tbody>
        </table></div>
        <p class="hint">{{ t('im_rec_groups').replace('{s}', String(plan.groups.source_groups)).replace('{n}', String(plan.groups.total)) }}</p>

        <!-- customers -->
        <div class="section-title">{{ t('im_customers') }}</div>
        <table class="view plain" style="box-shadow: none; border: 0"><tbody>
          <tr><th>{{ t('im_willCreate') }}</th><td><b class="num">{{ plan.customers.new }}</b> <StatusPill state="ok" :label="t('st_enabled')" /></td></tr>
          <tr><th>{{ t('im_state_already_imported') }}</th><td class="num">{{ plan.customers.already_imported }}</td></tr>
          <tr><th>{{ t('im_pv_locked') }}</th><td class="num">{{ plan.policy.source_disabled_overridden }}</td></tr>
          <tr><th>{{ t('im_pv_expired') }}</th><td class="num">{{ plan.accounts.expired }}</td></tr>
          <tr><th>{{ t('im_pv_exhausted') }}</th><td class="num">{{ plan.accounts.exhausted }}</td></tr>
          <tr><th>{{ t('im_pv_unlimited') }}</th><td class="num">{{ plan.accounts.unlimited_traffic }}</td></tr>
          <tr><th>{{ t('im_pv_noExpiry') }}</th><td class="num">{{ plan.accounts.no_expiry }}</td></tr>
          <tr><th>{{ t('im_pv_firstLogin') }}</th><td class="num">{{ plan.accounts.with_first_login }}</td></tr>
          <tr><th>{{ t('im_pv_usage') }}</th><td class="num">{{ plan.accounts.with_usage }}</td></tr>
          <tr><th>{{ t('im_groupsNew') }}</th><td class="num">{{ plan.groups.new }} / {{ plan.groups.total }} <span class="muted">({{ plan.groups.source_groups }})</span></td></tr>
          <tr><th>{{ t('im_logins') }}</th><td class="num">{{ plan.logins.new }} {{ t('im_new') }} · {{ plan.logins.name_exists }} {{ t('im_exist') }} · {{ plan.logins.not_imported_owner_root + plan.logins.not_imported_hidden_isp + plan.logins.not_imported_no_isp }} {{ t('im_notImported') }}</td></tr>
          <tr><th>{{ t('im_c_nas') }}</th><td class="num">{{ plan.ras.new }} {{ t('im_new') }} · {{ plan.ras.address_exists }} {{ t('im_exist') }}</td></tr>
          <tr><th>{{ t('im_pv_updates') }}</th><td class="num">{{ plan.updates.count }} <span class="muted">· {{ t('im_pv_updatesNote') }}</span></td></tr>
        </tbody></table>

        <!-- credentials -->
        <div class="section-title">{{ t('im_pv_cred') }}</div>
        <table class="view plain" style="box-shadow: none; border: 0"><tbody>
          <tr><th>{{ t('im_pv_credOk') }}</th><td class="num">{{ plan.credentials.migrated }}</td></tr>
          <tr><th>{{ t('im_pv_credMs') }}</th><td class="num">{{ plan.credentials.migrated_mschap_only }}</td></tr>
          <tr><th>{{ t('im_pv_credReset') }}</th><td class="num">{{ plan.credentials.requiring_reset }}</td></tr>
          <tr><th>{{ t('im_pv_credNone') }}</th><td class="num">{{ plan.credentials.unavailable_or_incompatible }}</td></tr>
        </tbody></table>
        <p class="hint"><Icon name="shield" :size="12" /> {{ t('im_pv_credNote') }}</p>

        <!-- time -->
        <div class="section-title">{{ t('im_pv_time') }}</div>
        <form class="row" @submit.prevent="setOptions({ source_timezone: zone.trim() })">
          <input v-model="zone" class="tech" list="ng-zones" style="max-width: 240px" :disabled="batch.status === 'applied'" autocomplete="off" />
          <datalist id="ng-zones"><option v-for="name in ZONES" :key="name" :value="name" /></datalist>
          <button type="submit" :disabled="!!busy || batch.status === 'applied' || zone.trim() === plan.options.source_timezone">{{ t('save') }}</button>
          <span class="hint">{{ t('im_pv_timeHint') }} <bdi v-if="Object.keys(plan.time.columns || {}).length" class="tech">{{ Object.entries(plan.time.columns).map(([k, v]) => k + ': ' + v).join(' · ') }}</bdi></span>
        </form>

        <!-- what needs the Owner -->
        <template v-if="plan.owner_intervention.length">
          <div class="section-title">{{ t('im_pv_intervene') }}</div>
          <table class="view plain" style="box-shadow: none; border: 0"><tbody>
            <tr v-for="item in plan.owner_intervention" :key="item.kind"><th>{{ t('im_int_' + item.kind) }}</th><td class="num">{{ item.count }}<span v-if="item.sample.length" class="muted tech"> · {{ item.sample.slice(0, 8).join(', ') }}</span></td></tr>
          </tbody></table>
        </template>
        <p class="hint"><Icon name="shield" :size="12" /> {{ t('im_safety') }}</p>
      </template>

      <!-- 3. a rehearsal on a throw-away database -->
      <div class="row" style="margin-top: 12px">
        <button type="button" :disabled="!!busy || batch.status === 'applied' || !plan" @click="runDry">{{ busy === 'dry' ? t('loading') : t('im_dry') }}</button>
        <StatusPill v-if="plan" :state="rehearsed ? 'ok' : 'pending'" :label="rehearsed ? t('im_pv_rehearsed') : t('im_pv_needRehearsal')" />
        <span class="hint">{{ t('im_dryHint') }}</span>
      </div>
      <div v-if="task && busy === 'dry'" class="job" role="status"><span class="meter"><i :style="{ width: taskPercent + '%' }" /></span>
        <span class="hint">{{ taskText }}</span></div>
      <p v-if="dry" class="ok" role="status"><Icon name="info" :size="15" />{{ t('im_dryDone').replace('{c}', String(dry.created?.customers ?? 0)).replace('{i}', String(dry.created?.isps ?? 0)).replace('{k}', String((dry.conflicts_total ?? (dry.conflicts || []).length))) }}</p>

      <!-- 4. approval -->
      <div v-if="batch.status !== 'applied'" class="card" style="background: var(--surface-2); margin-top: 12px">
        <div class="card-head">{{ t('im_step3') }}</div>
        <p class="hint"><Icon name="archive" :size="12" /> {{ t('im_backupFirst') }} <RouterLink to="/backups">{{ t('im_backupLink') }}</RouterLink></p>
        <label v-if="skipCount" class="check"><input v-model="acceptSkips" type="checkbox" />{{ t('im_acceptSkips').replace('{n}', String(skipCount)) }}</label>
        <label class="check"><input v-model="reviewed" type="checkbox" />{{ t('im_reviewed') }}</label>
        <label class="field" style="max-width: 360px; margin-top: 8px"><span>{{ t('im_typePhrase').replace('{phrase}', APPROVAL) }}</span><input v-model="phrase" class="tech" autocomplete="off" /></label>
        <div v-if="task && busy === 'apply'" class="job" role="status"><span class="meter"><i :style="{ width: taskPercent + '%' }" /></span>
          <span class="hint">{{ taskText }} {{ t('im_leaveOpen') }}</span></div>
        <div class="row" style="margin-top: 10px"><button class="primary" type="button" :disabled="!canApply" @click="runApply">{{ busy === 'apply' ? t('loading') : t('im_apply') }}</button>
          <span v-if="plan && !rehearsed" class="hint">{{ t('im_pv_needRehearsal') }}</span><span v-else-if="blocked" class="hint">{{ t('im_blockers') }}</span></div>
      </div>

      <!-- 5. what happened -->
      <template v-if="applied || recon">
        <div class="section-title">{{ t('im_result') }}</div>
        <p v-if="applied" class="ok" role="status"><Icon name="check" :size="15" />{{ t('im_created').replace('{c}', String(applied.created?.customers ?? 0)).replace('{i}', String(applied.created?.isps ?? 0)).replace('{g}', String(applied.created?.groups ?? 0)).replace('{a}', String(applied.created?.admins ?? 0)) }}</p>
        <table v-if="recon" class="view plain" style="box-shadow: none; border: 0">
          <thead><tr><th></th><th class="num">{{ t('im_inFile') }}</th><th class="num">{{ t('im_linked') }}</th><th class="num">{{ t('im_notLinked') }}</th></tr></thead>
          <tbody><tr v-for="key in ['isp', 'groups', 'users', 'ras']" :key="key"><th>{{ t('im_t_' + key) }}</th><td class="num">{{ recon.in_file[key] }}</td><td class="num">{{ recon.linked_by_this_batch[key] }}</td><td class="num">{{ recon.not_linked_by_this_batch[key] }}</td></tr></tbody>
        </table>
        <p v-if="applied && applied.conflicts && applied.conflicts.length" class="notice"><Icon name="alert" :size="15" />{{ t('im_conflicts').replace('{n}', String(applied.conflicts_total || applied.conflicts.length)) }}</p>
        <p class="hint">{{ t('im_after') }}</p>
        <RouterLink class="btn" to="/resellers"><Icon name="tree" :size="15" />{{ t('im_openIsps') }}</RouterLink>
        <RouterLink class="btn" to="/users"><Icon name="users" :size="15" />{{ t('im_openCustomers') }}</RouterLink>
      </template>
    </section>

    <!-- earlier files -->
    <section v-if="loaded && batches.length" class="card">
      <div class="card-head">{{ t('im_history') }}</div>
      <div class="table-wrap"><table class="list dense">
        <thead><tr><th>{{ t('im_format') }}</th><th>{{ t('status') }}</th><th class="num">{{ t('im_c_customers') }}</th><th class="num">{{ t('im_c_isps') }}</th><th /></tr></thead>
        <tbody><tr v-for="row in batches" :key="row.id">
          <td class="tech">{{ row.format }} · rev {{ row.revision }}<span v-if="row.report?.source?.filename" class="muted"> · {{ row.report.source.filename }}</span></td><td><StatusPill :state="row.status === 'applied' ? 'ok' : 'pending'" :label="t('im_status_' + row.status)" /></td>
          <td class="num">{{ row.report?.counts?.customers ?? '—' }}</td><td class="num">{{ row.report?.counts?.isps ?? '—' }}</td>
          <td><button class="quiet" type="button" @click="choose(row)">{{ t('im_open') }}</button></td></tr></tbody>
      </table></div>
    </section>
    <!-- item 3: the Classic VPN customers back as an IBSng revision 150 data file -->
    <section class="card stack" data-section="ibsng-export">
      <div class="card-head">{{ t('ix_title') }}</div>
      <p class="hint">{{ t('ix_lead') }}</p>
      <div class="row">
        <label class="field"><span>{{ t('ix_firstId') }}</span><input v-model.number="exportFirstId" type="number" min="1" dir="ltr" data-field="ibsng-first-id" /></label>
        <button class="primary" type="button" :disabled="exporting" data-action="ibsng-export" @click="ibsngExport"><Icon name="download" :size="14" /> {{ t('ix_go') }}</button>
      </div>
      <p class="notice">{{ t('ix_untested') }}</p>
    </section>
  </template>
</template>
