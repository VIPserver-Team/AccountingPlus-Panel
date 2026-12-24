<script setup>
import { onMounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { isOwner, loadMe } from "../manage"
import SanaeiBackups from "../components/SanaeiBackups.vue"

const items = ref([])
const schedule = ref(null)
const preview = ref(null)
const imported = ref(null)
const approval = ref("")
const error = ref("")
const importError = ref("")
const loaded = ref(false)
const panels = ref([])                   // the Sanaei panels: a restore picks one of them
const busy = ref(false)

function when(value) {
  return value ? value.replace("T", " ").slice(0, 19) : "—"
}
function size(value) {
  const n = Number(value || 0)
  if (n < 1024) return `${n} B`
  return `${(n / 1024).toFixed(1)} KB`
}
async function load() {
  error.value = ""
  try {
    items.value = (await api("/api/backups")).items
    schedule.value = await api("/api/backups/schedule")
    if (isOwner()) panels.value = (await api("/api/ras")).items.filter((item) => item.kind === "sanaei")
  } catch (exc) { error.value = exc.message } finally { loaded.value = true }
}
async function create() {
  busy.value = true
  error.value = ""
  try { await api("/api/backups", { method: "POST", body: "{}" }); preview.value = null; await load() }
  catch (exc) { error.value = exc.message } finally { busy.value = false }
}
async function saveSchedule() {
  error.value = ""
  try { schedule.value = await api("/api/backups/schedule", { method: "POST", body: JSON.stringify(schedule.value) }) }
  catch (exc) { error.value = exc.message }
}
async function verify(item) {
  error.value = ""
  try { preview.value = await api(`/api/backups/${item.id}/verify`, { method: "POST", body: "{}" }) }
  catch (exc) { error.value = exc.message }
}
async function restorePreview(item) {
  busy.value = true
  error.value = ""
  try { preview.value = await api(`/api/backups/${item.id}/preview`, { method: "POST", body: "{}" }) }
  catch (exc) { error.value = exc.message } finally { busy.value = false }
}
async function download(item) {
  const response = await fetch("/api/backups/" + item.id + "/download", {
    headers: { authorization: "Bearer " + localStorage.getItem("ng-token") },
  })
  if (!response.ok) { error.value = "download_failed"; return }
  const blob = await response.blob()
  const url = URL.createObjectURL(blob)
  const link = document.createElement("a")
  link.href = url
  link.download = item.filename || "accountingplus-" + item.id + ".ngbak"
  link.click()
  URL.revokeObjectURL(url)
}
async function uploadImport(event) {
  const file = event.target.files && event.target.files[0]
  if (!file) return
  busy.value = true
  importError.value = ""
  try {
    const source = await file.text()
    imported.value = await api("/api/imports", { method: "POST", body: JSON.stringify({ source }) })
  } catch (exc) { importError.value = exc.message } finally { busy.value = false }
}
async function dryRunImport() {
  if (!imported.value) return
  busy.value = true
  importError.value = ""
  try { imported.value = { ...imported.value, dryRun: await api(`/api/imports/${imported.value.id}/dry-run`, { method: "POST", body: "{}" }) } }
  catch (exc) { importError.value = exc.message } finally { busy.value = false }
}
async function applyImport() {
  if (!imported.value) return
  busy.value = true
  importError.value = ""
  try {
    imported.value = { ...imported.value, dryRun: await api(`/api/imports/${imported.value.id}/apply`, {
      method: "POST", body: JSON.stringify({ confirm: true, approval: approval.value }),
    }) }
  } catch (exc) { importError.value = exc.message } finally { busy.value = false }
}
// ---- native .dump backup and restore (Owner)
const restore = ref(null)          // the staged file: inspection, preview, confirmation data
const restoreBusy = ref("")
const restoreError = ref("")
const applied = ref(null)
const retained = ref([])
const typed = ref({ phrase: "", token: "", acknowledge: false })
const rollbackPhrase = ref("")
const say = (exc) => errorText(exc?.message || String(exc))
async function createDump() {
  busy.value = true
  error.value = ""
  try { await api("/api/backups/dump", { method: "POST", body: "{}" }); await load() }
  catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
async function loadRetained() {
  try { retained.value = isOwner() ? (await api("/api/restore/retained")).items : [] } catch { retained.value = [] }
}
async function stageUpload(event) {
  const file = event.target.files && event.target.files[0]
  event.target.value = ""
  if (!file) return
  restoreBusy.value = "upload"
  restoreError.value = ""
  applied.value = null
  try {
    const response = await fetch("/api/restore/upload?filename=" + encodeURIComponent(file.name), {
      method: "POST", body: file, headers: { authorization: "Bearer " + localStorage.getItem("ng-token"), "content-type": "application/octet-stream" },
    })
    const body = await response.json().catch(() => ({}))
    if (!response.ok) throw new Error(body.detail || "request_failed")
    restore.value = body
    typed.value = { phrase: "", token: "", acknowledge: false }
  } catch (exc) { restoreError.value = say(exc) } finally { restoreBusy.value = "" }
}
async function stageFrom(item) {
  restoreBusy.value = "upload"
  restoreError.value = ""
  applied.value = null
  try { restore.value = await api(`/api/restore/from-backup/${item.id}`, { method: "POST", body: "{}" }); typed.value = { phrase: "", token: "", acknowledge: false } }
  catch (exc) { restoreError.value = say(exc) } finally { restoreBusy.value = "" }
}
async function rehearse() {
  restoreBusy.value = "preview"
  restoreError.value = ""
  try { restore.value = await api(`/api/restore/${restore.value.id}/preview`, { method: "POST", body: "{}" }) }
  catch (exc) { restoreError.value = say(exc) } finally { restoreBusy.value = "" }
}
async function applyRestore() {
  restoreBusy.value = "apply"
  restoreError.value = ""
  try {
    applied.value = await api(`/api/restore/${restore.value.id}/apply`, { method: "POST", body: JSON.stringify({
      confirm: typed.value.phrase, token: typed.value.token, acknowledge_missing_secrets: typed.value.acknowledge }) })
    restore.value = null
    await load()
    await loadRetained()
  } catch (exc) { restoreError.value = say(exc) } finally { restoreBusy.value = "" }
}
async function rollback(name) {
  restoreBusy.value = "rollback"
  restoreError.value = ""
  try { await api("/api/restore/rollback", { method: "POST", body: JSON.stringify({ retained: name, confirm: rollbackPhrase.value }) }); rollbackPhrase.value = ""; await loadRetained(); await load() }
  catch (exc) { restoreError.value = say(exc) } finally { restoreBusy.value = "" }
}
async function discard(name) {
  restoreBusy.value = "rollback"
  restoreError.value = ""
  try { await api("/api/restore/discard", { method: "POST", body: JSON.stringify({ retained: name, confirm: rollbackPhrase.value }) }); rollbackPhrase.value = ""; await loadRetained() }
  catch (exc) { restoreError.value = say(exc) } finally { restoreBusy.value = "" }
}
const isDump = (item) => item.kind === "dump" || item.kind === "pre_restore"
const mb = (n) => (Number(n || 0) / 1048576).toFixed(1) + " MB"
const KEY = ["customers", "resellers", "groups", "admins"]
onMounted(async () => { await loadMe(); await load(); await loadRetained() })
</script>

<template>
  <h1>{{ t('backups') }}</h1>
  <div class="pbar">
    <button class="primary" type="button" :disabled="busy" @click="create">{{ t('bk_fullNow') }}</button>
    <button v-if="isOwner()" class="primary" type="button" :disabled="busy" @click="createDump">{{ t('bk_dumpNow') }}</button>
  </div>
  <p v-if="isOwner()" class="muted">{{ t('bk_dumpNote') }}</p>
  <p class="muted">{{ t('backupLead') }}</p>
  <p v-if="error" class="error">{{ error }}</p>
  <p v-else-if="!loaded">{{ t('loading') }}</p>
  <p v-else-if="!items.length" class="muted">{{ t('empty') }}</p>
  <div v-else class="panel">
    <div class="table-wrap">
      <table>
        <thead><tr><th>{{ t('when') }}</th><th>{{ t('kind') }}</th><th>{{ t('customers') }}</th><th>{{ t('size') }}</th><th>{{ t('integrity') }}</th><th></th></tr></thead>
        <tbody>
          <tr v-for="item in items" :key="item.id">
            <td>{{ when(item.created_at) }}</td>
            <td><span class="badge info">{{ item.kind }}</span><div v-if="item.filename" class="muted"><bdi>{{ item.filename }}</bdi></div></td>
            <td>{{ item.customer_count }}</td>
            <td>{{ mb(item.size_bytes) }}</td>
            <td><span class="badge" :class="item.encrypted ? 'ok' : 'warn'">{{ item.encrypted ? t('encrypted') : t('bk_notEncrypted') }}</span></td>
            <td class="row">
              <button class="quiet" type="button" @click="verify(item)">{{ t('verify') }}</button>
              <button v-if="!isDump(item)" class="quiet" type="button" :disabled="busy" @click="restorePreview(item)">{{ t('restorePreview') }}</button>
              <button v-else-if="isOwner()" class="quiet" type="button" :disabled="!!restoreBusy" @click="stageFrom(item)">{{ t('bk_useDump') }}</button>
              <button class="quiet" type="button" @click="download(item)">{{ t('download') }}</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
  <section v-if="preview" class="panel stack">
    <h2>{{ t('restorePreview') }}</h2>
    <p><span class="badge" :class="preview.ok === false ? 'bad' : 'ok'">{{ preview.ok === false ? t('failed') : t('verified') }}</span></p>
    <p class="muted">{{ t('stagingOnly') }}</p>
    <p v-if="preview.staging_counts">{{ t('customers') }}: {{ preview.staging_counts.customers }}</p>
    <p v-if="preview.excluded" class="muted">{{ preview.excluded.join(', ') }}</p>
  </section>
  <section v-if="isOwner()" class="panel stack">
    <h2>{{ t('bk_restoreTitle') }}</h2>
    <p class="muted">{{ t('bk_restoreLead') }}</p>
    <p v-if="restoreError" class="error" role="alert">{{ restoreError }}</p>
    <p v-if="applied" class="notice" role="status">{{ t('bk_applied') }} · {{ t('bk_prev') }} <bdi>{{ applied.previous_database }}</bdi> · {{ t('bk_safety') }}: <bdi>{{ applied.safety_dump }}</bdi></p>
    <label class="btn">{{ restoreBusy === 'upload' ? t('bk_uploading') : t('bk_choose') }}
      <input type="file" accept=".dump" style="display: none" :disabled="!!restoreBusy" @change="stageUpload" /></label>
    <template v-if="restore">
      <h3>{{ t('bk_inspected') }}</h3>
      <table class="view"><tbody>
        <tr><th>{{ t('bk_origin') }}</th><td>{{ restore.inspection.origin }}</td></tr>
        <tr><th>{{ t('bk_format') }}</th><td><bdi>{{ restore.inspection.format }} · {{ restore.inspection.archive_version }}</bdi></td></tr>
        <tr><th>{{ t('bk_pgVersion') }}</th><td><bdi>{{ restore.inspection.server_version }} / pg_dump {{ restore.inspection.pg_dump_version }}</bdi></td></tr>
        <tr><th>{{ t('bk_tables') }}</th><td>{{ restore.inspection.tables.length }} · {{ mb(restore.size_bytes) }} · <bdi>{{ restore.filename }}</bdi></td></tr>
        <tr><th>{{ t('bk_checksum') }}</th><td><bdi style="word-break: break-all">{{ restore.sha256 }}</bdi></td></tr>
      </tbody></table>
      <button class="quiet" type="button" :disabled="!!restoreBusy" @click="rehearse">{{ restoreBusy === 'preview' ? t('loading') : t('bk_preview') }}</button>
      <template v-if="restore.preview">
        <p><span class="badge" :class="restore.preview.ok ? 'ok' : 'bad'">{{ restore.preview.ok ? t('bk_previewOk') : t('bk_previewBad') }}</span></p>
        <p v-for="problem in restore.preview.problems" :key="problem" class="error">{{ errorText(problem) }}</p>
        <table v-if="restore.preview.diff && Object.keys(restore.preview.diff).length" class="view"><tbody>
          <tr><th>{{ t('bk_schema') }}</th><td>{{ restore.preview.schema.in_file }} → {{ restore.preview.schema.now }}</td></tr>
          <tr v-for="key in KEY" :key="key"><th>{{ key }}</th><td class="num">{{ restore.preview.diff[key].now }} → {{ restore.preview.diff[key].after }}</td></tr>
          <tr><th>{{ t('bk_integrity') }}</th><td>{{ restore.preview.integrity_problems.length ? restore.preview.integrity_problems.join(', ') : '✓' }}</td></tr>
          <tr v-if="restore.preview.secret_refs_missing"><th>{{ t('bk_secretsMissing') }}</th><td class="error">{{ restore.preview.secret_refs_missing }} / {{ restore.preview.secret_refs }}</td></tr>
        </tbody></table>
        <form v-if="restore.preview.ok" class="stack" @submit.prevent="applyRestore">
          <h3>{{ t('bk_applyTitle') }}</h3>
          <p class="muted">{{ t('bk_endsSessions') }}</p>
          <label>{{ t('bk_typePhrase') }}: <bdi><b>{{ restore.confirm.phrase }}</b></bdi><input v-model="typed.phrase" type="text" autocomplete="off" /></label>
          <label>{{ t('bk_typeToken') }}: <bdi><b>{{ restore.confirm.token }}</b></bdi><input v-model="typed.token" type="text" autocomplete="off" /></label>
          <label v-if="restore.preview.secret_refs_missing"><input v-model="typed.acknowledge" type="checkbox" /> {{ t('bk_ackSecrets') }}</label>
          <button class="danger" type="submit" :disabled="!!restoreBusy || typed.phrase !== restore.confirm.phrase || typed.token !== restore.confirm.token">{{ restoreBusy === 'apply' ? t('loading') : t('bk_apply') }}</button>
        </form>
      </template>
    </template>
    <template v-if="retained.length">
      <h3>{{ t('bk_retained') }}</h3>
      <label>{{ t('bk_typePhrase') }}: <bdi><b>restore-production</b></bdi><input v-model="rollbackPhrase" type="text" autocomplete="off" /></label>
      <div v-for="name in retained" :key="name" class="row"><bdi>{{ name }}</bdi>
        <button class="quiet" type="button" :disabled="!!restoreBusy || rollbackPhrase !== 'restore-production'" @click="rollback(name)">{{ t('bk_rollback') }}</button>
        <button class="danger" type="button" :disabled="!!restoreBusy || rollbackPhrase !== 'restore-production'" @click="discard(name)">{{ t('bk_discard') }}</button></div>
    </template>
  </section>
  <SanaeiBackups v-if="loaded && isOwner()" :panels="panels" />

  <section v-if="schedule" class="panel stack">
    <h2>{{ t('schedule') }}</h2>
    <form class="row" @submit.prevent="saveSchedule">
      <label><input v-model="schedule.enabled" type="checkbox" /> {{ t('enabled') }}</label>
      <label>{{ t('intervalHours') }}<input v-model.number="schedule.interval_hours" type="number" min="1" max="168" /></label>
      <label>{{ t('retention') }}<input v-model.number="schedule.retention" type="number" min="1" max="90" /></label>
      <button class="primary" type="submit">{{ t('save') }}</button>
    </form>
    <p class="muted">{{ t('lastBackup') }}: {{ when(schedule.last_completed_at) }}</p>
  </section>
  <section class="panel stack">
    <h2>{{ t('importUpload') }}</h2>
    <p v-if="importError" class="error">{{ importError }}</p>
    <p class="muted">{{ t('importLead') }}</p>
    <input type="file" accept=".json,.sql,.txt,text/plain,application/json" :disabled="busy" @change="uploadImport" />
    <template v-if="imported">
      <p><span class="badge info">{{ imported.format }}</span> <span class="badge">{{ imported.status }}</span></p>
      <h3>{{ t('importCounts') }}</h3>
      <p v-if="imported.report && imported.report.counts">
        {{ t('customers') }}: {{ imported.report.counts.customers }} · {{ t('groups') }}: {{ imported.report.counts.groups }} · {{ t('isps') }}: {{ imported.report.counts.isps }}
      </p>
      <h3>{{ t('importPreview') }}</h3>
      <p v-if="imported.report && imported.report.preview" class="muted">{{ (imported.report.preview.customers || []).join(', ') }}</p>
      <h3>{{ t('importPasswords') }}</h3>
      <div v-if="imported.dryRun && imported.dryRun.passwords" class="table-wrap">
        <table>
          <tbody>
            <tr v-for="row in imported.dryRun.passwords" :key="row.username + row.action">
              <td>{{ row.username }}</td><td>{{ row.class }}</td><td>{{ row.action }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-else-if="imported.report && imported.report.password_users" class="table-wrap">
        <table>
          <tbody>
            <tr v-for="row in imported.report.password_users" :key="row.username">
              <td>{{ row.username }}</td><td>{{ row.class }}</td><td></td>
            </tr>
          </tbody>
        </table>
      </div>
      <h3>{{ t('importConflicts') }}</h3>
      <p class="muted">{{ imported.dryRun && imported.dryRun.conflicts ? imported.dryRun.conflicts.length : 0 }}</p>
      <h3>{{ t('importUnsupported') }}</h3>
      <p class="muted">{{ imported.dryRun && imported.dryRun.unsupported ? imported.dryRun.unsupported.length : 0 }}</p>
      <div class="row">
        <button class="quiet" type="button" :disabled="busy" @click="dryRunImport">{{ t('importDryRun') }}</button>
      </div>
      <form class="row" @submit.prevent="applyImport">
        <label>{{ t('importApproval') }}<input v-model="approval" type="text" autocomplete="off" /></label>
        <button class="primary" type="submit" :disabled="busy || approval !== 'import-customers'">{{ t('importApply') }}</button>
      </form>
    </template>
  </section>
</template>
