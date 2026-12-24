<script setup>
// Shahan panels: add, edit, enable/disable, test, sync, delete, and the customers placed on a panel. Every control calls the real /api/ras endpoints; the result shown is what the
// backend answered. A panel is reached with an API token (the documented apiV1) or with the administrator's own username and password. For a token panel the page shows SEPARATE
// states, each true only for what a real answer proved: authentication and read-only health (serverinfo), customer read, customer write (the disposable-user test, started by the Owner),
// synchronization and provisioning readiness. Nothing here claims a panel works before the backend says so.
import { computed, onMounted, reactive, ref } from "vue"
import { api } from "../api"
import ConfirmDialog from "../components/ConfirmDialog.vue"
import Modal from "../components/Modal.vue"
import PanelMove from "../components/PanelMove.vue"
import ServerIsps from "../components/ServerIsps.vue"
import ShahanAuth from "../components/ShahanAuth.vue"
import StatusPill from "../components/StatusPill.vue"
import { errorText, t } from "../i18n"
import { can, isOwner, loadAssignments, loadMe, loadServerAccess, mayServer, post, say, stamp } from "../manage"
import { notify } from "../notify"
import { movable, sshOffered } from "../panelOps"

const panels = ref([])
const loaded = ref(false)
const error = ref("")
const busy = ref("")
const selectedId = ref("")
const detail = ref(null)
const assignments = ref([])
const subs = reactive({})
const result = ref(null)                   // what the last Test / Sync answered: { action, ok, detail, status }
const dialog = ref(null)                   // null | "add" | "edit"
const form = reactive({ name: "", endpoint: "", auth: "api_token", api_url: "", token: "", username: "", password: "", status: "active" })
const was = reactive({ name: "", endpoint: "", auth: "api_token", api_url: "", username: "", status: "active" })
const formError = ref("")
const probed = ref(null)                   // the answer of Test connection in the add dialog
const plan = ref(null)                     // the delete plan being confirmed
const provision = reactive({ username: "" })
const services = ref(null)                 // GET /api/business/services: which service families exist (SSH, Shahan's protocol, is "planned" until the backend implements it)
const moving = ref(false)                  // the "move customers to another panel" dialog
const removing = ref(null)                 // the assignment whose removal awaits an answer

const canary = reactive({ open: false, typed: "", running: false, result: null, error: "" })      // the disposable-user test dialog
const users = reactive({ q: "", rows: null, error: "" })                                         // the read-only list of the panel's users

const selected = computed(() => panels.value.find((row) => row.id === selectedId.value) || null)
const sshBlocked = computed(() => sshOffered(services.value) === false)          // proven by the backend's own catalog, not assumed
const placed = computed(() => movable(assignments.value))
const mayWrite = computed(() => isOwner())          // placing customers, the disposable-user canary and moving customers stay the Admin's (the backend enforces the same)
// delegated administration (B31): what this administrator may do with ONE panel. The backend decides; this only shows the controls that will work.
const ispAssignments = ref({})                      // the Admin's view: "panel:<id>" -> the ISPs the panel is assigned to
const mayPanel = (permission) => !!selected.value && mayServer(permission, { kind: "panel", id: selected.value.id, ssh_server_id: selected.value.ssh_server_id })
const mayAdd = computed(() => mayServer("servers.create"))
const maySyncOne = computed(() => isOwner() || (!!selected.value && mayServer("servers.read", { kind: "panel", id: selected.value.id, ssh_server_id: selected.value.ssh_server_id }) && can("customers.edit")))
const mayManage = computed(() => mayPanel("servers.operate") || mayPanel("servers.edit") || mayPanel("servers.delete"))
const base = computed(() => "/api/ras/endpoint/" + selectedId.value)
const capText = (id) => { const text = t("sh_cap_" + id); return text.startsWith("sh_cap_") ? id : text }
const word = (value) => { const text = t("sh_v_" + value); return text.startsWith("sh_v_") ? value : text }
const verified = (row) => !!row.live_qualified
const apiProven = (row) => row.auth === "api_token" && !!row.api_verified           // a real serverinfo with the token has passed: the API answered, nothing more is claimed
const tokenPanel = computed(() => selected.value?.auth === "api_token")
const ready = computed(() => selected.value?.api?.ready || {})
const apiLabel = (row) => (row.api?.ready?.provisioning ? t("sh_sum_ready") : row.api?.ready?.customer_read ? t("sh_sum_read") : t("sh_apiVerified"))
const stateWord = (ok, bad, need) => (ok ? t("sh_stv_ok") : bad ? t("sh_stv_failed") : need ? t(need) : t("sh_stv_no"))
// the six states of a token panel, from what the backend recorded
const stateRows = computed(() => {
  const a = selected.value?.api
  if (!a) return []
  const r = a.ready, auth = a.auth || {}, read = a.read || {}, write = a.write || {}
  const m = a.metrics || {}
  const failedSteps = Object.entries(write.steps || {}).filter(([, v]) => v !== "ok" && v !== "skipped").map(([k, v]) => `${stepName(k)}: ${errorText(String(v).replace(/^failed:/, ""))}${(write.details || {})[k] ? " (" + write.details[k] + ")" : ""}`)
  return [
    { id: "auth", ok: r.api, bad: auth.ok === false, word: stateWord(r.api, auth.ok === false, "sh_stv_needsTest"), note: auth.error ? errorText(auth.error) : "", mock: !!auth.mock },
    { id: "health", ok: r.health, word: stateWord(r.health, false, "sh_stv_needsTest"), note: m.cpu != null ? serverLoad(m) : "", mock: !!auth.mock },
    { id: "read", ok: r.customer_read, bad: read.ok === false, word: stateWord(r.customer_read, read.ok === false, "sh_stv_needsTest"), note: read.error ? errorText(read.error) : "", mock: !!read.mock },
    { id: "write", ok: r.customer_write, bad: write.ok === false && !!write.at, word: stateWord(r.customer_write, write.ok === false && !!write.at, "sh_stv_needsCanary"), note: failedSteps.join(" · "), mock: !!write.mock },
    { id: "sync", ok: r.sync, word: stateWord(r.sync, false, "sh_stv_needsBoth"), note: "" },
    { id: "prov", ok: r.provisioning, word: stateWord(r.provisioning, false, write.ok && !write.marker ? "sh_stv_needsMarker" : "sh_stv_needsBoth"), note: "" },
  ]
})
const stepName = (id) => { const text = t("sh_step_" + id); return text.startsWith("sh_step_") ? id : text }
const mayPlace = computed(() => !sshBlocked.value && (!tokenPanel.value || !!ready.value.provisioning))
const pillOf = (row) => (row.status === "disabled" ? "disabled" : verified(row) || apiProven(row) ? "online" : row.last_error ? "error" : "unverified")
function serverLoad(r) { return r && r.cpu != null ? `CPU ${r.cpu}% · ${t('sh_memory')} ${r.memory}% · ${t('sh_disk')} ${r.disk}%` : "" }
const gb = (bytes) => (bytes ? (bytes / 1024 ** 3).toFixed(2) : "0")

async function load() {
  services.value = await api("/api/business/services").catch(() => null)
  try { panels.value = (await api("/api/ras")).items.filter((row) => row.kind === "shahan"); error.value = ""; loadAssignments().then((map) => { ispAssignments.value = map }) }          // the Admin's ISP lines load beside the list: they never delay it
  catch (exc) { error.value = say(exc) } finally { loaded.value = true }
  if (selectedId.value && !panels.value.some((row) => row.id === selectedId.value)) { selectedId.value = ""; detail.value = null; assignments.value = [] }
}
async function guarded(kind, work) {
  if (busy.value) return
  busy.value = kind
  error.value = ""
  try { return await work() } catch (exc) { error.value = say(exc) } finally { busy.value = "" }
}
async function choose(row) {
  selectedId.value = row.id
  result.value = null
  await guarded("detail", async () => {
    detail.value = await api(base.value)
    assignments.value = (await api(base.value + "/assignments")).items
  })
}
const reselect = async () => { await load(); if (selected.value) { detail.value = await api(base.value).catch(() => detail.value); assignments.value = (await api(base.value + "/assignments").catch(() => ({ items: assignments.value }))).items } }

// ---- add / edit
function openAdd() { Object.assign(form, { name: "", endpoint: "", auth: "api_token", api_url: "", token: "", username: "", password: "", status: "active" }); formError.value = ""; probed.value = null; dialog.value = "add" }
function openEdit() {
  const row = selected.value
  const fields = (detail.value && detail.value.fields) || {}
  Object.assign(was, { name: row.name, endpoint: row.endpoint || "", auth: row.auth || "admin_password", api_url: fields.api_url || "", username: "", status: row.status === "disabled" ? "disabled" : "active" })
  Object.assign(form, { name: row.name, endpoint: row.endpoint || "", auth: was.auth, api_url: was.api_url, token: "", username: "", password: "", status: was.status })
  probed.value = null
  formError.value = ""
  dialog.value = "edit"
}
function checkForm(forSave) {
  const name = form.name.trim()
  if (forSave && !(name.length >= 2 && name.length <= 128)) return t("sh_errName")
  let url = null
  try { url = new URL(form.endpoint.trim()) } catch { return form.endpoint.trim() || dialog.value === "add" ? errorText("endpoint_invalid") : "" }
  if (url.protocol !== "https:" && url.protocol !== "http:") return errorText("endpoint_invalid")
  if (dialog.value === "add" && form.auth === "api_token" && !form.token.trim()) return t("sh_errToken")
  if (dialog.value === "add" && form.auth !== "api_token" && (!form.username.trim() || !form.password)) return t("sh_errCredentials")
  return ""
}
// what the panel is reached with, as the API takes it: only the fields of the chosen method
const credentialBody = () => (form.auth === "api_token"
  ? { auth: "api_token", token: form.token.trim(), api_url: form.api_url.trim() }
  : { username: form.username, password: form.password })
const probe = () => guarded("probe", async () => {
  formError.value = checkForm(false)
  if (formError.value) return
  probed.value = null
  try {
    probed.value = { ok: true, ...(await post("/api/ras/probe", { kind: "shahan", endpoint: form.endpoint.trim(), ...credentialBody() })) }
    if (form.auth === "api_token" && probed.value.resources?.apiUrl && !form.api_url.trim()) form.api_url = probed.value.resources.apiUrl         // the address that answered is kept
  } catch (exc) { probed.value = { ok: false, detail: exc.message } }
})
const saveNew = async () => {
  const made = await guarded("save", async () => {
    formError.value = checkForm(true)
    if (formError.value) return null
    const out = await post("/api/ras", { kind: "shahan", name: form.name.trim(), endpoint: form.endpoint.trim(), ...credentialBody() })
    form.password = ""
    form.token = ""
    dialog.value = null
    notify(t("sh_added").replace("{name}", form.name.trim()), "ok")
    await load()
    return out
  })
  const row = made && panels.value.find((item) => item.id === made.id)
  if (row) await choose(row)                        // after the save has finished: choose() takes the same busy lock
}
const saveEdit = () => guarded("save", async () => {
  formError.value = checkForm(true)
  if (formError.value) return
  const body = {}
  if (form.name.trim() !== was.name) body.name = form.name.trim()
  if (form.endpoint.trim() !== was.endpoint) body.endpoint = form.endpoint.trim()
  if (form.status !== was.status) body.status = form.status
  if (form.auth !== was.auth) body.auth = form.auth
  if (form.auth === "api_token") {
    if (form.token.trim()) body.token = form.token.trim()
    if (form.api_url.trim() !== was.api_url) body.api_url = form.api_url.trim()
  } else {
    if (form.username.trim()) body.username = form.username.trim()
    if (form.password) body.password = form.password
  }
  if (!Object.keys(body).length) { dialog.value = null; return }
  await post("/api/ras/endpoint/" + selectedId.value, body)
  form.password = ""
  form.token = ""
  dialog.value = null
  notify(t("sh_saved"), "ok")
  await reselect()
})
const setStatus = (status) => guarded("status", async () => {
  await post("/api/ras/endpoint/" + selectedId.value, { status })
  notify(t(status === "disabled" ? "sh_disabled" : "sh_enabled"), "ok")
  await reselect()
})

// ---- test, sync
const testPanel = () => guarded("test", async () => {
  result.value = { action: "test", ...(await post(base.value + "/test")) }
  await reselect()
})
const syncPanel = () => guarded("sync", async () => {
  result.value = { action: "sync", ...(await post(base.value + "/sync")) }
  await reselect()
})

// ---- the disposable-user test and the read-only user list (token panels)
function openCanary() { Object.assign(canary, { open: true, typed: "", running: false, result: null, error: "" }) }
async function runCanary() {
  if (canary.running) return
  canary.running = true
  canary.error = ""
  try {
    canary.result = await post(base.value + "/api-canary", { confirm: canary.typed.trim() })
    await reselect()
  } catch (exc) { canary.error = say(exc) } finally { canary.running = false }
}
const loadUsers = () => guarded("users", async () => {
  users.error = ""
  users.rows = await api(base.value + "/panel-users?q=" + encodeURIComponent(users.q.trim()))
})

// ---- delete
const askDelete = () => guarded("plan", async () => { plan.value = await api("/api/ras/endpoint/" + selectedId.value + "/delete-plan") })
const confirmDelete = () => guarded("delete", async () => {
  await api("/api/ras/endpoint/" + selectedId.value, { method: "DELETE" })
  plan.value = null
  selectedId.value = ""
  detail.value = null
  assignments.value = []
  notify(t("sh_removed"), "ok")
  await load()
})

// ---- customers on the panel
const addAssignment = () => guarded("assign", async () => {
  const username = provision.username.trim()
  const found = (await api("/api/customers?q=" + encodeURIComponent(username) + "&match=exact&page_size=2")).items
  if (!found.length) throw new Error("customer_missing")
  await post(base.value + "/assignments", { customer_id: found[0].id, protocol: "ssh" })
  provision.username = ""
  notify(t("sh_assigned").replace("{user}", username), "ok")
  await reselect()
})
const showSubscription = (row) => guarded("sub:" + row.id, async () => { subs[row.id] = (await post("/api/customers/" + row.customer_id + "/services/" + row.id + "/subscription")).subscription })
const removeAssignment = (row) => guarded("rm:" + row.id, async () => {
  removing.value = null
  const out = await post(base.value + "/assignments/" + row.id + "/remove")
  if (out.ok === false) throw new Error(out.detail || "panel_remove_failed")
  notify(t("sh_assignmentRemoved"), "ok")
  await reselect()
})
// per customer: read what the panel holds now (online state and traffic where the panel offers them), or synchronise just this customer
// There is no per-customer read-back for Shahan: the backend's `/tick` reads a customer's clients on a Sanaei panel only (ras.tick_customer answers ras_missing for any other kind), so no button is offered for it;
// Synchronise converges the placement and the page's "last read" column shows what the backend recorded.
const syncOne = (row) => guarded("sync1:" + row.id, async () => {
  const out = await post(base.value + "/sync?customer_id=" + encodeURIComponent(row.customer_id))
  const bad = (out.results || []).find((item) => item.ok === false)
  if (out.ok === false) throw new Error(bad?.detail || out.detail || "sync_failed")
  notify(t("pn_syncOneDone").replace("{user}", row.username), "ok")
  await reselect()
})
const blockerText = (b) => (b.kind === "assignments" ? t("pn_blocker_assignments").replace("{n}", b.count) : errorText(b.code || b.kind || "ras_in_use"))
const assignState = (row) => (row.removed ? "removed" : row.sync_state || "unverified")

onMounted(async () => { await loadMe(); await loadServerAccess(); await load() })
</script>

<template>
  <h1>{{ t('sh_title') }}</h1>
  <p class="hint">{{ t('sh_lead') }}</p>
  <p v-if="error" class="error" role="alert" data-testid="shahan-error">{{ error }}</p>
  <p v-if="!loaded">{{ t('loading') }}</p>
  <template v-else>
    <section class="card" data-testid="shahan-panels">
      <div class="card-head">{{ t('sh_panels') }}<span class="spacer" />
        <button v-if="mayAdd" class="primary" type="button" data-action="shahan-add" @click="openAdd">{{ t('sh_add') }}</button></div>
      <p class="notice" data-testid="shahan-unverified">{{ t('sh_unverifiedNote') }}</p>
      <p v-if="!panels.length" class="hint" data-testid="shahan-empty">{{ t('sh_empty') }}</p>
      <div v-else class="table-wrap"><table class="list">
        <thead><tr><th>{{ t('sh_colName') }}</th><th>{{ t('sh_colAddress') }}</th><th>{{ t('sh_colState') }}</th><th>{{ t('sh_colVerified') }}</th><th>{{ t('sh_colSync') }}</th><th>{{ t('sh_colCustomers') }}</th><th /></tr></thead>
        <tbody><tr v-for="row in panels" :key="row.id" :class="{ on: row.id === selectedId }" :data-panel="row.name">
          <td><b>{{ row.name }}</b></td>
          <td dir="ltr"><bdi>{{ row.endpoint || '—' }}</bdi></td>
          <td><StatusPill :state="pillOf(row)" :label="row.status === 'disabled' ? t('sh_v_disabled') : word(row.status)" /></td>
          <td><span :class="verified(row) || apiProven(row) ? '' : 'muted'" data-col="verified">{{ verified(row) ? t('sh_liveVerified') : apiProven(row) ? apiLabel(row) : t('sh_notLive') }}</span></td>
          <td>{{ word(row.sync_state || 'unverified') }}</td>
          <td>{{ row.customers ?? 0 }}</td>
          <td class="actions"><button class="quiet" type="button" data-action="shahan-open" @click="row.id === selectedId ? (selectedId = '', detail = null) : choose(row)">{{ row.id === selectedId ? t('tg_close') : t('tg_manage') }}</button></td>
        </tr></tbody>
      </table></div>
    </section>

    <section v-if="selected && detail" class="card" data-testid="shahan-detail">
      <div class="card-head">{{ selected.name }}<span class="spacer" /><StatusPill :state="pillOf(selected)" :label="selected.status === 'disabled' ? t('sh_v_disabled') : word(selected.status)" /></div>
      <table class="view"><tbody>
        <tr><th>{{ t('sh_colAddress') }}</th><td dir="ltr"><bdi>{{ selected.endpoint || '—' }}</bdi></td></tr>
        <tr><th>{{ t('sh_auth') }}</th><td data-field="auth-value">{{ tokenPanel ? t('sh_authToken') : t('sh_authValue') }}<span class="muted"> · {{ selected.has_credential ? (tokenPanel ? t('sh_tokenStored') : t('sh_credStored')) : t('sh_credMissing') }}</span></td></tr>
        <tr v-if="tokenPanel"><th>{{ t('sh_apiUrl') }}</th><td dir="ltr" data-field="api-url-value"><bdi>{{ (detail.fields && detail.fields.api_url) || t('sh_apiUrlAuto') }}</bdi></td></tr>
        <tr><th>{{ t('sh_colVerified') }}</th><td data-field="live">{{ verified(selected) ? t('sh_liveVerified') : apiProven(selected) ? apiLabel(selected) : t('sh_notLive') }}</td></tr>
        <tr><th>{{ t('sh_health') }}</th><td>{{ word(selected.health || 'unknown') }}</td></tr>
        <tr><th>{{ t('sh_provisioning') }}</th><td>{{ word(selected.provisioning || 'unverified') }}</td></tr>
        <tr><th>{{ t('sh_colSync') }}</th><td>{{ word(selected.sync_state || 'unverified') }}</td></tr>
        <tr v-if="selected.last_error"><th>{{ t('tg_lastError') }}</th><td class="error" data-field="panel-error">{{ errorText(selected.last_error) }}</td></tr>
        <tr><th>{{ t('sh_supported') }}</th><td>{{ (selected.capabilities || []).map(capText).join(' · ') || '—' }}</td></tr>
        <tr><th>{{ t('sh_unavailable') }}</th><td class="muted">{{ (selected.unavailable || []).map(capText).join(' · ') || '—' }}</td></tr>
      </tbody></table>

      <template v-if="tokenPanel">
        <h3>{{ t('sh_stateTitle') }}</h3>
        <table class="view" data-testid="shahan-states"><tbody>
          <tr v-for="row in stateRows" :key="row.id" :data-state="row.id" :data-ok="row.ok ? 'yes' : 'no'">
            <th>{{ t('sh_st_' + row.id) }}</th>
            <td><StatusPill :state="row.ok ? 'online' : row.bad ? 'error' : 'unverified'" :label="row.word" />
              <span v-if="row.ok && row.mock" class="muted"> · {{ t('sh_stv_mock') }}</span>
              <span v-if="row.note" class="muted"> · <bdi>{{ row.note }}</bdi></span></td>
          </tr>
        </tbody></table>
      </template>
      <div v-if="isOwner()" class="row" data-field="panel-isps"><ServerIsps kind="panel" :target-id="selected.id" :name="selected.name" :isps="ispAssignments['panel:' + selected.id] || []" @changed="load" /></div>
      <div v-if="mayManage" class="row">
        <button v-if="mayPanel('servers.operate')" class="primary" type="button" :disabled="!!busy" data-action="shahan-test" @click="testPanel">{{ busy === 'test' ? t('tgx_testing') : t('sh_test') }}</button>
        <button v-if="mayPanel('servers.operate')" class="quiet" type="button" :disabled="!!busy" data-action="shahan-sync" @click="syncPanel">{{ busy === 'sync' ? t('tgx_testing') : t('sh_sync') }}</button>
        <button v-if="mayPanel('servers.edit')" class="quiet" type="button" :disabled="!!busy" data-action="shahan-edit" @click="openEdit">{{ t('em_act_edit') }}</button>
        <button v-if="tokenPanel && mayWrite" class="quiet" type="button" :disabled="!!busy || !ready.customer_read" data-action="shahan-canary" @click="openCanary">{{ t('sh_canary') }}</button>
        <button v-if="mayPanel('servers.edit') && selected.status !== 'disabled'" class="quiet" type="button" :disabled="!!busy" data-action="shahan-disable" @click="setStatus('disabled')">{{ t('sh_disable') }}</button>
        <button v-else-if="mayPanel('servers.edit')" class="quiet" type="button" :disabled="!!busy" data-action="shahan-enable" @click="setStatus('active')">{{ t('sh_enable') }}</button>
        <button v-if="mayPanel('servers.delete')" class="danger" type="button" :disabled="!!busy" data-action="shahan-delete" @click="askDelete">{{ t('em_act_delete') }}</button>
      </div>
      <div v-if="result" class="notice" role="status" data-testid="shahan-result" :data-ok="result.ok ? 'yes' : 'no'">
        <b>{{ result.action === 'sync' ? t('sh_sync') : t('sh_test') }}:</b> {{ result.ok ? t('sh_resultOk') : t('sh_resultBad') }}
        <template v-if="result.detail && !result.ok"> — {{ errorText(result.detail) }}</template>
        <template v-if="result.ok && serverLoad(result.resources)"><br /><bdi data-field="serverinfo">{{ serverLoad(result.resources) }}</bdi></template>
        <template v-if="result.live_qualified === false"><br /><span class="muted">{{ tokenPanel && result.ok ? t('sh_apiScope') : t('sh_stillUnverified') }}</span></template>
      </div>

      <template v-if="tokenPanel && ready.customer_read && mayPanel('servers.operate')">
        <h3>{{ t('sh_users') }}</h3>
        <form class="row" @submit.prevent="loadUsers">
          <input v-model.trim="users.q" :placeholder="t('sh_usersSearch')" :aria-label="t('sh_usersSearch')" dir="ltr" data-field="users-search" />
          <button class="quiet" type="submit" :disabled="!!busy" data-action="shahan-users">{{ t('sh_usersLoad') }}</button>
        </form>
        <p class="hint">{{ t('sh_usersNote') }}</p>
        <div v-if="users.rows" data-testid="shahan-users">
          <p class="hint">{{ t('sh_usersCount').replace('{shown}', users.rows.shown).replace('{total}', users.rows.total).replace('{managed}', users.rows.managed) }}</p>
          <div class="table-wrap"><table class="list dense">
            <thead><tr><th>{{ t('m_username') }}</th><th>{{ t('sh_colState') }}</th><th>{{ t('sh_colExpiry') }}</th><th /></tr></thead>
            <tbody><tr v-for="row in users.rows.items" :key="row.id" :data-user="row.username" :data-managed="row.managed ? 'yes' : 'no'">
              <td><b>{{ row.username }}</b></td><td>{{ row.enabled ? t('sh_v_active') : t('sh_v_disabled') }}</td><td><bdi>{{ row.finishdate || '—' }}</bdi></td>
              <td>{{ row.managed ? t('sh_usersManaged') : t('sh_usersForeign') }}</td></tr></tbody>
          </table></div>
        </div>
      </template>

      <h3>{{ t('sh_customers') }}</h3>
      <div v-if="tokenPanel && !ready.provisioning" class="notice" role="note" data-testid="shahan-token-needs"><div><b>{{ t('sh_apiNeedsTitle') }}</b><br />{{ t('sh_apiNeeds') }}</div></div>
      <div v-else-if="sshBlocked" class="notice" role="note" data-testid="shahan-ssh-blocked"><div><b>{{ t('pn_sshBlockedTitle') }}</b><br />{{ t('pn_sshBlockedBody') }}</div></div>
      <form v-if="mayWrite" class="row" @submit.prevent="addAssignment">
        <input v-model.trim="provision.username" required :disabled="!mayPlace" :placeholder="t('m_username')" :aria-label="t('m_username')" data-field="assign-username" />
        <button class="primary" type="submit" :disabled="!!busy || !mayPlace" data-action="shahan-assign">{{ t('sh_provision') }}</button>
        <button v-if="panels.length > 1" class="quiet" type="button" :disabled="!!busy || !placed.length" data-action="shahan-move" @click="moving = true">{{ t('pn_move') }}</button>
      </form>
      <p class="hint">{{ t('sh_provisionNote') }}</p>
      <p v-if="!assignments.length" class="hint" data-testid="shahan-no-customers">{{ t('sh_noCustomers') }}</p>
      <div v-else class="table-wrap"><table class="list dense" data-testid="shahan-assignments">
        <thead><tr><th>{{ t('m_username') }}</th><th>{{ t('sh_colState') }}</th><th>{{ t('sh_colSync') }}</th><th>{{ t('sh_lastRead') }}</th><th>{{ t('tg_lastError') }}</th><th /></tr></thead>
        <tbody>
          <template v-for="row in assignments" :key="row.id">
            <tr :data-assignment="row.username">
              <td><b>{{ row.username }}</b></td>
              <td>{{ word(row.provisioning_state || 'unverified') }}</td>
              <td>{{ word(assignState(row)) }}</td>
              <td><bdi>{{ row.last_readback ? stamp(row.last_readback) : '—' }}</bdi></td>
              <td><span v-if="row.last_error" class="error">{{ errorText(row.last_error) }}</span><span v-else class="muted">—</span></td>
              <td class="actions nowrap">
                <button v-if="row.subscription_available && !row.removed" class="quiet" type="button" :disabled="!!busy" data-action="shahan-subscription" @click="showSubscription(row)">{{ t('m_showSub') }}</button>
                <button v-if="maySyncOne && !row.removed" class="quiet" type="button" :disabled="!!busy" data-action="shahan-sync-one" @click="syncOne(row)">{{ t('pn_syncOne') }}</button>
                <button v-if="mayWrite && !row.removed" class="danger" type="button" :disabled="!!busy" data-action="shahan-remove-assignment" @click="removing = row">{{ t('sh_removeAssignment') }}</button>
              </td>
            </tr>
            <tr v-if="subs[row.id]"><td colspan="6" class="notice"><bdi dir="ltr"><code>{{ subs[row.id] }}</code></bdi></td></tr>
          </template>
        </tbody>
      </table></div>
    </section>

    <Modal v-if="canary.open && selected" :title="t('sh_canaryTitle').replace('{name}', selected.name)" @close="canary.open = false">
      <div class="stack" data-testid="shahan-canary">
        <p>{{ t('sh_canaryBody') }}</p>
        <p v-if="canary.error" class="error" role="alert" data-testid="shahan-canary-error">{{ canary.error }}</p>
        <template v-if="!canary.result">
          <label>{{ t('sh_canaryType') }}<input v-model="canary.typed" dir="ltr" autocomplete="off" :disabled="canary.running" data-field="canary-confirm" /></label>
          <div class="dialog-actions">
            <button class="primary" type="button" :disabled="canary.running || canary.typed.trim() !== selected.name" data-action="shahan-canary-run" @click="runCanary">{{ canary.running ? t('sh_canaryRunning') : t('sh_canaryRun') }}</button>
            <button class="quiet" type="button" :disabled="canary.running" @click="canary.open = false">{{ t('em_cancel') }}</button>
          </div>
        </template>
        <template v-else>
          <div class="notice" role="status" data-testid="shahan-canary-result" :data-ok="canary.result.ok ? 'yes' : 'no'">
            <b>{{ canary.result.ok ? t('sh_canaryPassed') : t('sh_canaryFailed') }}</b>
            <ul><li v-for="(value, step) in canary.result.steps" :key="step" :data-step="step"><b>{{ stepName(step) }}</b>: {{ value === 'ok' ? t('sh_stv_ok') : value === 'skipped' ? t('sh_stv_skipped') : errorText(String(value).replace(/^failed:/, '')) }}<span v-if="(canary.result.details || {})[step]" class="muted" dir="ltr"> · <bdi>{{ canary.result.details[step] }}</bdi></span></li></ul>
            <p v-if="!canary.result.cleaned" class="error">{{ t('sh_canaryLeft').replace('{name}', canary.result.test_username) }}</p>
          </div>
          <div class="dialog-actions"><button class="primary" type="button" @click="canary.open = false">{{ t('tg_close') }}</button></div>
        </template>
      </div>
    </Modal>

    <Modal v-if="dialog" :title="dialog === 'add' ? t('sh_addTitle') : t('sh_editTitle')" @close="dialog = null">
      <form class="stack" data-testid="shahan-form" @submit.prevent="dialog === 'add' ? saveNew() : saveEdit()">
        <p v-if="formError" class="error" role="alert" data-testid="shahan-form-error">{{ formError }}</p>
        <label>{{ t('sh_colName') }}<input v-model="form.name" required maxlength="128" autocomplete="off" data-field="name" /></label>
        <label>{{ t('sh_colAddress') }}<input v-model="form.endpoint" required dir="ltr" autocomplete="off" placeholder="https://panel.example.com" data-field="endpoint" /></label>
        <ShahanAuth :form="form" :editing="dialog === 'edit'" :has-credential="!!(selected && selected.has_credential)" :detected="(probed && probed.resources && probed.resources.apiUrl) || ''" />
        <label v-if="dialog === 'edit'">{{ t('sh_colState') }}<select v-model="form.status" data-field="status"><option value="active">{{ t('sh_enable') }}</option><option value="disabled">{{ t('sh_disable') }}</option></select></label>
        <div v-if="probed" class="notice" role="status" data-testid="shahan-probe" :data-ok="probed.ok ? 'yes' : 'no'">
          <b>{{ probed.ok ? (form.auth === 'api_token' ? t('sh_probeApiOk') : t('sh_probeOk')) : t('sh_probeBad') }}</b><template v-if="probed.detail && !probed.ok"> — {{ errorText(probed.detail) }}</template>
          <template v-if="probed.ok && serverLoad(probed.resources)"><br /><bdi data-field="serverinfo">{{ serverLoad(probed.resources) }}</bdi></template>
        </div>
        <div class="dialog-actions">
          <button class="primary" type="submit" :disabled="!!busy" data-action="shahan-save">{{ t(dialog === 'add' ? 'sh_savePanel' : 'sh_saveChanges') }}</button>
          <button v-if="dialog === 'add'" class="quiet" type="button" :disabled="!!busy" data-action="shahan-probe" @click="probe">{{ busy === 'probe' ? t('tgx_testing') : t('sh_probe') }}</button>
          <button class="quiet" type="button" :disabled="!!busy" @click="dialog = null">{{ t('em_cancel') }}</button>
        </div>
      </form>
    </Modal>

    <ConfirmDialog v-if="removing" :title="t('pn_removeAssignmentTitle').replace('{user}', removing.username)" :confirm-label="t('sh_removeAssignment')" :busy="!!busy" @cancel="removing = null" @confirm="removeAssignment(removing)">
      <p>{{ t('pn_removeAssignmentBody') }}</p>
    </ConfirmDialog>
    <PanelMove v-if="moving && selected" :source="selected" :panels="panels" :assignments="assignments" @close="moving = false" @done="reselect" />
    <ConfirmDialog v-if="plan" :title="t('sh_deleteTitle').replace('{name}', plan.name)" :confirm-label="t('em_act_delete')" :confirm-disabled="(plan.blockers || []).length > 0" :busy="busy === 'delete'" @cancel="plan = null" @confirm="confirmDelete">
      <p v-if="(plan.blockers || []).length" class="error" data-testid="shahan-delete-blocked">{{ t('sh_deleteBlocked') }}: {{ plan.blockers.map(blockerText).join(' ') }}</p>
      <p v-else>{{ t('sh_deleteBody') }}</p>
      <p v-if="(plan.affected || []).length" class="hint">{{ t('sh_deleteAffected').replace('{n}', plan.affected.length) }}</p>
    </ConfirmDialog>
  </template>
</template>
