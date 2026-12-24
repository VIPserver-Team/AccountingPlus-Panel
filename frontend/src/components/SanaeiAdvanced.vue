<script setup>
import { computed, onMounted, reactive, ref, watch } from "vue"
import { RouterLink, useRoute } from "vue-router"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { formatStamp } from "../format"
import { can, gigabytes, isOwner, loadAssignments as loadIspAssignments, loadMe, loadServerAccess, mayServer, me, post, say, stamp, toBytes, watchJob } from "../manage"
import ConfirmDialog from "../components/ConfirmDialog.vue"
import FreshPasswordDialog from "../components/FreshPasswordDialog.vue"
import PanelMove from "../components/PanelMove.vue"
import SanaeiBulk from "../components/SanaeiBulk.vue"
import ServerIsps from "../components/ServerIsps.vue"
import StatusPill from "../components/StatusPill.vue"
import { movable } from "../panelOps"
import { notify } from "../notify"
import { fill } from "../sanaeiSetup"

const props = defineProps({ panelId: { type: String, required: true } })
const route = useRoute()
const panels = ref([])
const servers = ref([])
const tunnels = ref([])
const selectedId = ref("")
const error = ref("")
const notice = ref("")
const loaded = ref(false)
const busy = ref(false)
const inbounds = ref(null)
const assignments = ref([])
// one row per CUSTOMER (BUG-024): its protocols as badges, one state, summed usage (each protocol is its own panel client with its own counters, so the sum
// counts nothing twice). The per-protocol rows, with every action they had, open under it.
const openCustomer = ref({})
const byCustomer = computed(() => {
  const groups = new Map()
  for (const row of assignments.value) {
    const key = row.customer_id || row.username
    if (!groups.has(key)) groups.set(key, { key, username: row.username, rows: [] })
    groups.get(key).rows.push(row)
  }
  return [...groups.values()].map((g) => ({ ...g, usage: g.rows.reduce((n, r) => n + (r.bytes_in || 0) + (r.bytes_out || 0), 0),
    online: g.rows.some((r) => r.online_state === "online"), failed: g.rows.some((r) => r.last_error), states: [...new Set(g.rows.map((r) => (r.removed ? t("m_remove") : r.provisioning_state)))].join(" / ") }))
})
const login = ref(null)
const lastSync = ref(null)
const subs = reactive({})
const limits = reactive({})
const rowRoute = reactive({})
const inboundRoute = reactive({})
const conn = reactive({ mode: "url", name: "", server_id: "", port: 2053, base: "", url: "", username: "", password: "" })
const showConnect = ref(false)
const formError = ref("")
const probed = ref(null)
const defRoute = reactive({ mode: "", tunnel_id: "" })
const manual = reactive({ protocol: "vless", port: "", name: "", network: "tcp" })
const assign = reactive({ username: "", protocol: "vless", inbound_ref: "", limit_gb: 0 })

const advancedOpen = ref(false)
const plan = ref(null)                          // the delete plan of the panel being removed
const removing = ref(null)                      // the assignment whose removal awaits an answer
const dropping = ref(null)                      // the inbound whose deletion awaits the typed name
const typedName = ref("")
const moving = ref(false)                       // the move-customers dialog
const proof = ref(null)                         // what the last Test proved (or the first thing it could not)
const selected = computed(() => panels.value.find((item) => item.id === selectedId.value) || null)
const serverName = (panel) => servers.value.find((item) => item.id === panel.ssh_server_id)?.name || (panel.ssh_server_id ? "SSH" : "HTTPS")
const base = computed(() => "/api/ras/endpoint/" + selectedId.value)
const placed = computed(() => movable(assignments.value))
const ispAssignments = ref({})                   // the Admin's view: "panel:<id>" -> the ISPs the panel is assigned to
// delegated administration (B31): what this administrator may do with ONE panel. The backend decides; this only shows the controls that will work.
const asPanel = (panel) => ({ kind: "panel", id: panel.id, ssh_server_id: panel.ssh_server_id })
const mayPanel = (permission, panel) => !!panel && mayServer(permission, asPanel(panel))
const mayAssignment = computed(() => isOwner() || (!!selected.value && mayServer("servers.read", asPanel(selected.value)) && can("customers.edit")))          // sync or read back one customer: customers.edit on an assigned panel
const usableTunnels = computed(() => tunnels.value.filter((item) => item.state !== "removed"))

async function load() {
  try {
    panels.value = (await api("/api/ras")).items.filter((item) => item.kind === "sanaei")
    tunnels.value = (await api("/api/tunnels")).items
    if (mayServer("servers.read")) servers.value = (await api("/api/tunnels/servers")).items
    loadIspAssignments().then((map) => { ispAssignments.value = map })          // beside the list: never in its way
  } catch (exc) { error.value = say(exc) } finally { loaded.value = true }
}
async function choose(panel) {
  selectedId.value = panel.id
  loadLastBackup(panel)
  gateway.value = null
  gwLink.value = null
  loadGateway(panel)
  inbounds.value = null
  login.value = null
  lastSync.value = null
  proof.value = null
  notice.value = ""
  Object.assign(defRoute, { mode: panel.default_route?.mode || "", tunnel_id: panel.default_route?.tunnel_id || "" })
  await loadAssignments()
}
async function loadAssignments() {
  try {
    assignments.value = (await api(base.value + "/assignments")).items
    for (const id of Object.keys(subs)) {
      if (!assignments.value.some((row) => row.id === id && !row.removed && row.subscription_available)) delete subs[id]
    }
    for (const row of assignments.value) {
      limits[row.id] = row.traffic_limit_bytes ? gigabytes(row.traffic_limit_bytes) : 0
      rowRoute[row.id] = rowRoute[row.id] || { mode: row.route?.mode || "DIRECT", tunnel_id: row.route?.tunnel_id || "" }
    }
  } catch (exc) { error.value = say(exc) }
}
async function guarded(work) {
  error.value = ""
  busy.value = true
  try { await work() } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}

// the panel form: what the Owner typed, as the request body (the address is checked again by the server)
function connectBody() {
  const body = { kind: "sanaei", name: conn.name.trim(), username: conn.username, password: conn.password }
  if (conn.mode === "server") Object.assign(body, { ssh_server_id: conn.server_id, panel_port: Number(conn.port), web_base_path: conn.base.trim() })
  else body.endpoint = conn.url.trim()
  return body
}
// the first thing wrong with the form, as a sentence; "" when it can be sent
function checkForm(forSave) {
  if (forSave && !(conn.name.trim().length >= 2 && conn.name.trim().length <= 128)) return t("m_errName")
  if (conn.mode === "server") {
    if (!conn.server_id) return servers.value.length ? t("m_errServer") : t("m_noServers")
    const port = Number(conn.port)
    const path = conn.base.trim().replace(/^\/+|\/+$/g, "")
    if (!Number.isInteger(port) || port < 1 || port > 65535 || (path && !/^[A-Za-z0-9_-]{1,64}$/.test(path))) return errorText("panel_address_invalid")
  } else {
    if (!conn.url.trim()) return t("m_errUrl")
    let parsed = null
    try { parsed = new URL(conn.url.trim()) } catch { return errorText("endpoint_invalid") }
    if (parsed.protocol !== "https:") return errorText("endpoint_must_be_https")
    if (parsed.username || parsed.password || parsed.search || parsed.hash) return errorText("endpoint_invalid")
  }
  if (!conn.username || !conn.password) return errorText("ras_credential")
  return ""
}
const invalidate = () => { probed.value = null; formError.value = "" }
async function formGuard(forSave, work) {
  probed.value = null
  formError.value = checkForm(forSave)
  if (formError.value) return
  busy.value = true
  try { await work() } catch (exc) { formError.value = say(exc) } finally { busy.value = false }
}
const openConnect = () => { invalidate(); showConnect.value = true }
const closeConnect = () => { conn.password = ""; invalidate(); showConnect.value = false }
const probe = () => formGuard(false, async () => { probed.value = await post("/api/ras/probe", connectBody()) })
const connect = () => formGuard(true, async () => {
  const made = await post("/api/ras", connectBody())
  closeConnect()
  await load()
  await choose(panels.value.find((item) => item.id === made.id))
  await testPanel()
})
const testPanel = () => guarded(async () => {
  const result = await post(base.value + "/test")
  proof.value = result.verification || null
  if (!result.ok) notice.value = errorText(result.detail || result.error || result.status)
  else if (result.verification) notice.value = result.verification.ok ? t("sp_verifiedNow") : t("sp_notVerified") + ": " + (result.verification.reasons || []).map(reasonText).join("; ")
  else notice.value = t("m_connected") + (result.resources?.panelVersion ? " · " + result.resources.panelVersion : "")
  await load()
})
const view = async (panel) => { advancedOpen.value = false; await choose(panel) }
const edit = async (panel) => { await choose(panel); advancedOpen.value = true }
const test = async (panel) => { await choose(panel); await testPanel() }
const tunnelLabel = (tn) => tn.distance + " " + tn.engine
const carryingLabel = (panel) => { const tn = (panel.tunnel_group || []).find((item) => item.id === panel.carrying_id); return tn ? tunnelLabel(tn) : panel.carrying_name }
const reasonText = (code) => String(code).split(": ").map((part) => errorText(part)).join(": ")
const healthLabel = (panel) => (panel.health_state === "ok" ? t("sp_healthy") : panel.health_state === "degraded" ? t("sp_degraded") : t("sp_unverified"))
const syncPanel = () => guarded(async () => {
  lastSync.value = await post(base.value + "/sync")
  await load()
  await loadAssignments()
  if (inbounds.value) await loadInbounds()
})
// the panel's login and an access link are behind "type your password again": the first refusal opens the dialog and the same action runs once it is confirmed
const askFresh = ref(null)
const withFresh = (work) => guarded(async () => {
  try { await work() } catch (exc) {
    if (String(exc && exc.message).includes("fresh_authorization_required")) { askFresh.value = work; return }
    throw exc
  }
})
const freshDone = () => { const work = askFresh.value; askFresh.value = null; if (work) withFresh(work) }
const reveal = () => withFresh(async () => { login.value = await post(base.value + "/reveal-credentials") })
// "a panel follows its server's tunnels": the Owner's switch (off until approved) and the per-panel adoption
const auto = ref({ enabled: false })
const askFollow = ref(null)
const askAuto = ref(false)
async function loadAuto() { if (isOwner()) { try { auto.value = await api("/api/sanaei/auto-group") } catch { /* the switch then reads off */ } } }
const setAuto = (on) => guarded(async () => { auto.value = await api("/api/sanaei/auto-group", { method: "PUT", body: JSON.stringify({ enabled: on }) }); askAuto.value = false })
const follow = () => guarded(async () => { const out = await post(base.value + "/follow-tunnels"); notice.value = t("ag_followed").replace("{n}", out.tunnels.length); askFollow.value = null; await load() })
const lastBackup = ref(null)                    // the newest successful backup of this panel (the whole list lives on the Backups page)
async function loadLastBackup(panel) {
  lastBackup.value = null
  if (!isOwner() || !panel) return
  try { lastBackup.value = (await api("/api/sanaei/backups?endpoint_id=" + panel.id + "&cls=valid&limit=1")).items[0] || null } catch { /* the line then says none */ }
}
const backupNow = () => guarded(async () => { const out = await post(base.value + "/backups"); if (out.ok === false) error.value = errorText(out.error || "backup_failed"); await loadLastBackup(selected.value) })
const gateway = ref(null)                       // what Open Panel can do for this panel and what it still needs (Owner only)
const gwLink = ref(null)                        // the access link just created
async function loadGateway(panel) {
  if (!isOwner() || !panel || !panel.ssh_server_id) return
  try { gateway.value = await api("/api/ras/endpoint/" + panel.id + "/gateway") } catch { gateway.value = null }
}
const openAccess = () => withFresh(async () => { gwLink.value = await post(base.value + "/gateway"); await loadGateway(selected.value) })
const closeAccess = () => guarded(async () => { await post(base.value + "/gateway/close"); gwLink.value = null; await loadGateway(selected.value) })
const copyLink = async () => { try { await navigator.clipboard.writeText(gwLink.value.url); notice.value = t("cc_copied") } catch { /* the link is shown in full: select it by hand */ } }
const untilText = (seconds) => formatStamp(new Date(seconds * 1000).toISOString())
const saveDefault = () => guarded(async () => {
  await post(base.value + "/default-route", { mode: defRoute.mode, tunnel_id: defRoute.mode === "TUNNEL" ? defRoute.tunnel_id : null })
  notice.value = t("m_saved")
  await load()
})
const askRemovePanel = () => guarded(async () => { typedName.value = ""; plan.value = await post(base.value + "/detach/preview") })
const removePanel = () => guarded(async () => {
  const name = typedName.value
  plan.value = null
  const started = await post(base.value + "/detach", { confirm_name: name })
  await watchJob(started.id, () => {}, () => false)
  selectedId.value = ""
  await load()
})
const blockerText = (b) => (b.kind === "assignments" ? t("pn_blocker_assignments").replace("{n}", b.count) : errorText(b.code || b.kind || "ras_in_use"))

const loadInbounds = () => guarded(async () => {
  inbounds.value = (await api(base.value + "/inbounds")).items
  for (const row of inbounds.value) inboundRoute[row.id] = { mode: row.route?.mode || "DIRECT", tunnel_id: row.route?.tunnel_id || "" }
})
const addInbound = () => guarded(async () => {
  await post(base.value + "/inbounds", { protocol: manual.protocol, port: Number(manual.port), name: manual.name.trim(), network: manual.network })
  Object.assign(manual, { port: "", name: "" })
  await loadInbounds()
})
const toggleInbound = (row) => guarded(async () => { await post(base.value + "/inbounds/" + row.id + "/enable", { enabled: !row.enable }); await loadInbounds() })
const askDeleteInbound = (row) => { typedName.value = ""; dropping.value = row }
const deleteInbound = () => guarded(async () => {
  const row = dropping.value
  dropping.value = null
  await post(base.value + "/inbounds/" + row.id + "/delete", { confirm_remark: typedName.value })
  await loadInbounds()
})
const saveInboundRoute = (row) => guarded(async () => {
  const chosen = inboundRoute[row.id]
  await post(base.value + "/inbounds/" + row.id + "/route", { mode: chosen.mode, tunnel_id: chosen.mode === "TUNNEL" ? chosen.tunnel_id : null })
  notice.value = t("m_saved")
  await loadInbounds()
})
const clearInboundRoute = (row) => guarded(async () => { await post(base.value + "/inbounds/" + row.id + "/route/clear"); await loadInbounds() })

const addAssignment = () => guarded(async () => {
  const found = (await api("/api/customers?q=" + encodeURIComponent(assign.username.trim()) + "&match=exact&page_size=2")).items
  if (!found.length) throw new Error("customer_missing")
  const body = { customer_id: found[0].id, protocol: assign.protocol }
  if (assign.inbound_ref) body.inbound_ref = assign.inbound_ref
  if (Number(assign.limit_gb) > 0) body.traffic_limit_bytes = toBytes(assign.limit_gb)
  await post(base.value + "/assignments", body)
  assign.username = ""
  await loadAssignments()
})
const saveLimit = (row) => guarded(async () => { await post(base.value + "/assignments/" + row.id + "/limit", { traffic_limit_bytes: toBytes(limits[row.id]) }); notice.value = t("m_saved"); await loadAssignments() })
const removeAssignment = (row) => guarded(async () => {
  removing.value = null
  const out = await post(base.value + "/assignments/" + row.id + "/remove")
  if (out.ok === false) throw new Error(out.detail || "panel_remove_failed")
  await loadAssignments()
})
// per customer: read what the panel holds now (online state, traffic), or synchronise just this customer
const readBack = (row) => guarded(async () => {
  await post(base.value + "/tick?customer_id=" + encodeURIComponent(row.customer_id))
  notify(t("pn_readBackDone").replace("{user}", row.username), "ok")
  await loadAssignments()
})
const syncOne = (row) => guarded(async () => {
  const out = await post(base.value + "/sync?customer_id=" + encodeURIComponent(row.customer_id))
  const bad = (out.results || []).find((item) => item.ok === false)
  if (out.ok === false) throw new Error(bad?.detail || out.detail || "sync_failed")
  notify(t("pn_syncOneDone").replace("{user}", row.username), "ok")
  await loadAssignments()
})
const showSubscription = (row) => guarded(async () => { subs[row.id] = (await post("/api/customers/" + row.customer_id + "/services/" + row.id + "/subscription")).subscription })
const saveRowRoute = (row) => guarded(async () => {
  const chosen = rowRoute[row.id] || { mode: "DIRECT", tunnel_id: "" }
  await post(base.value + "/assignments/" + row.id + "/route", { mode: chosen.mode, tunnel_id: chosen.mode === "TUNNEL" ? chosen.tunnel_id : null })
  await loadAssignments()
})
const clearRowRoute = (row) => guarded(async () => { await post(base.value + "/assignments/" + row.id + "/route/clear"); await loadAssignments() })

const routeText = (r) => (r ? r.mode + (r.inherited ? " · " + t("m_inherited") : " · " + t("m_explicit")) + " · " + r.state + (r.last_error ? " (" + r.last_error + ")" : "") : "—")
const ownedInbounds = computed(() => (inbounds.value || []))

onMounted(async () => {
  await loadMe()
  loadAuto()
  await loadServerAccess()
  await load()
  const panel = panels.value.find(item => item.id === props.panelId)
  if (panel) await choose(panel)
  if (route.query.connect) {
    Object.assign(conn, { mode: "server", server_id: String(route.query.connect) })
    showConnect.value = true
  }
})
watch(() => route.query.connect, (value) => { if (value) { conn.server_id = String(value); conn.mode = "server"; showConnect.value = true } })
watch(() => conn.mode, invalidate)
</script>

<template>
  <p v-if="error" class="error" role="alert">{{ error }}</p>
  <p v-else-if="notice" class="muted">{{ notice }}</p>
  <section v-if="isOwner() && loaded" class="panel stack" data-section="auto-group">
    <div class="row"><b>{{ t('ag_switch') }}</b><span :class="auto.enabled ? 'ok' : 'muted'" data-field="auto-group-state">{{ auto.enabled ? t('sx_live_on') : t('sx_live_off') }}</span>
      <button class="quiet" type="button" :disabled="busy" data-action="auto-group-toggle" @click="auto.enabled ? setAuto(false) : (askAuto = true)">{{ auto.enabled ? t('sx_live_disable') : t('sx_live_enable') }}</button></div>
    <p class="muted">فهرست تونل‌های این سرور، به ترتیب Distance؛ تغییر این گزینه فقط با تأیید شما انجام می‌شود.</p>
  </section>
  <ConfirmDialog v-if="askAuto" :title="t('ag_confirmTitle')" :confirm-label="t('sx_live_confirm')" @confirm="setAuto(true)" @cancel="askAuto = false"><p>{{ t('ag_confirmBody') }}</p></ConfirmDialog>
  <ConfirmDialog v-if="askFollow" :title="t('ag_followTitle').replace('{name}', askFollow.name)" :confirm-label="t('ag_followConfirm')" @confirm="follow" @cancel="askFollow = null">
    <p>{{ t('ag_followBody') }}</p>
    <ul><li v-for="tn in askFollow.server_tunnels" :key="tn.id"><bdi>{{ tn.distance }} · {{ tn.name }} · {{ tn.engine }}</bdi></li></ul>
  </ConfirmDialog>
  <FreshPasswordDialog v-if="askFresh" @done="freshDone" @cancel="askFresh = null" />
  <template v-if="selected">
    <section class="panel stack" data-section="overview">
      <h2>{{ selected.name }}</h2>
      <dl class="facts">
        <dt>{{ t('sp_source') }}</dt><dd>{{ serverName(selected) }}</dd>
        <dt v-if="isOwner()">{{ t('si_label') }}</dt><dd v-if="isOwner()"><ServerIsps kind="panel" :target-id="selected.id" :name="selected.name" :isps="ispAssignments['panel:' + selected.id] || []" @changed="load" /></dd>
        <dt>{{ t('endpoint') }}</dt><dd><bdi>{{ selected.endpoint }}</bdi></dd>
        <dt>{{ t('sp_connection') }}</dt><dd><StatusPill :state="selected.provisioning" /><span v-if="selected.verified_at" class="muted"> · {{ t('sp_verifiedAt') }} <bdi>{{ formatStamp(selected.verified_at) }}</bdi></span></dd>
        <dt>{{ t('sp_protocols') }}</dt><dd><span v-for="(item, index) in selected.protocols_installed || []" :key="item.protocol" :class="{ error: item.state !== 'verified' }">{{ index ? ' · ' : '' }}{{ item.protocol }}</span><span v-if="!(selected.protocols_installed || []).length" class="muted">—</span></dd>
        <dt>{{ t('sp_group') }}</dt><dd><template v-if="(selected.tunnel_group || []).length"><span v-for="tn in selected.tunnel_group" :key="tn.id" class="badge">{{ tunnelLabel(tn) }} · {{ tn.name }} · {{ tn.ready ? t('sp_inService') : t('sp_outOfService') }}</span></template><span v-else class="muted">{{ t('sp_noGroup') }}</span></dd>
        <dt v-if="isOwner()">{{ t('ag_title') }}</dt><dd v-if="isOwner()" data-field="auto-group">
          <span v-if="selected.follows_server_tunnels" class="ok">{{ t('ag_following') }}</span>
          <span v-else-if="selected.manual_route" class="muted">{{ t('ag_manual') }}</span>
          <template v-else-if="(selected.server_tunnels || []).length">
            <span class="muted">{{ t('ag_notFollowing') }}</span>
            <button v-if="auto.enabled" class="quiet" type="button" :disabled="busy" data-action="follow-tunnels" @click="askFollow = selected">{{ t('ag_follow').replace('{n}', selected.server_tunnels.length) }}</button>
          </template>
          <span v-else class="muted">{{ t('ag_noTunnels') }}</span>
        </dd>
        <dt>{{ t('sp_carrying') }}</dt><dd>{{ selected.carrying_name ? carryingLabel(selected) + " · " + selected.carrying_name : "—" }}<span v-if="selected.on_backup" class="badge"> {{ t('sp_backup') }}</span></dd>
        <dt>{{ t('sp_health') }}</dt><dd>{{ healthLabel(selected) }}<span v-if="selected.health_reason" class="error"> · <bdi>{{ reasonText(selected.health_reason) }}</bdi></span></dd>
      </dl>
      <div v-if="proof && !proof.ok" class="notice" data-step="proof"><b>{{ t('sp_notVerified') }}</b><ul><li v-for="reason in proof.reasons" :key="reason"><bdi>{{ reasonText(reason) }}</bdi></li></ul></div>
      <div class="row">
        <button v-if="mayPanel('servers.operate', selected)" class="quiet" type="button" :disabled="busy" data-action="test-selected" @click="testPanel">{{ t('m_testPanel') }}</button>
        <RouterLink v-if="isOwner() && selected.origin === 'installed' && (selected.provisioning !== 'verified' || selected.setup_state !== 'ready')" class="primary" to="/servers" data-action="resume-setup">{{ t('sp_resume') }}</RouterLink>
        <button v-if="isOwner()" class="quiet" type="button" @click="advancedOpen = !advancedOpen">{{ advancedOpen ? t('sp_hideAdvanced') : t('sp_advanced') }}</button>
      </div>
    </section>

    <SanaeiBulk v-if="isOwner() && selected" :key="'bulk-' + selected.id" :panel="selected" :panels="panels" @changed="loadAssignments(); load()" />
    <section v-if="isOwner() && selected" class="panel stack" data-section="backup-line">
      <h2>{{ t('sbk_heading') }}</h2>
      <p>{{ t('sbk_lastLine') }}: <bdi v-if="lastBackup" data-field="last-backup">{{ formatStamp(lastBackup.taken_at) }}</bdi><span v-else class="muted" data-field="last-backup">{{ t('sbk_none') }}</span></p>
      <div class="row">
        <button class="quiet" type="button" :disabled="busy" data-action="backup-now" @click="backupNow">{{ t('sbk_now') }}</button>
        <RouterLink class="quiet" to="/backups" data-action="all-backups">{{ t('sbk_allBackups') }}</RouterLink>
      </div>
    </section>

    <details class="panel stack" data-section="advanced" :open="advancedOpen" @toggle="advancedOpen = $event.target.open">
    <summary>{{ t('sp_advanced') }}</summary>
    <p class="muted">{{ t('sp_advancedNote') }}</p>
    <section class="panel stack" data-section="panel">
      <div class="row">
        <button v-if="mayPanel('servers.operate', selected)" class="quiet" type="button" :disabled="busy" data-action="sync-panel" @click="syncPanel">{{ t('m_sync') }}</button>
        <button v-if="isOwner()" class="quiet" type="button" :disabled="busy" @click="reveal">{{ t('m_reveal') }}</button>
        <button v-if="mayPanel('servers.delete', selected)" class="danger" type="button" :disabled="busy" data-action="remove-panel" @click="askRemovePanel">{{ t('m_removePanel') }}</button>
      </div>
      <table v-if="login" class="view"><caption>{{ t('m_panelLogin') }}</caption>
        <tbody><tr><th>{{ t('username') }}</th><td><bdi>{{ login.username }}</bdi></td></tr><tr><th>{{ t('password') }}</th><td><bdi>{{ login.password }}</bdi></td></tr></tbody>
        <tfoot><tr><td colspan="2"><button class="quiet" type="button" @click="login = null">{{ t('m_close') }}</button></td></tr></tfoot></table>
      <div v-if="lastSync" class="notice" data-step="sync">
        <b>{{ t('m_syncResult') }}: {{ lastSync.detail }}</b>
        <ul><li v-for="item in lastSync.results || []" :key="item.id"><bdi>{{ item.detail }}</bdi> <span v-if="item.ok === false" class="error">✗</span></li></ul>
      </div>
    </section>

    <section class="panel stack" data-section="route">
      <h2>{{ t('m_defaultRoute') }}</h2>
      <p v-if="(selected.default_route?.candidates || []).length" class="notice" data-step="managed-default">{{ t('sp_managedDefault') }}</p>
      <form class="row" @submit.prevent="saveDefault">
        <select v-model="defRoute.mode" :disabled="!isOwner()">
          <option value="">{{ t('m_routeNone') }}</option><option value="DIRECT">{{ t('m_routeDirect') }}</option><option value="TUNNEL">{{ t('m_routeTunnel') }}</option>
        </select>
        <select v-if="defRoute.mode === 'TUNNEL'" v-model="defRoute.tunnel_id" required>
          <option value="" disabled>{{ t('m_chooseTunnel') }}</option><option v-for="item in usableTunnels" :key="item.id" :value="item.id">{{ item.name }} ({{ item.state }})</option>
        </select>
        <button v-if="isOwner()" class="primary" type="submit" :disabled="busy">{{ t('m_saveRoute') }}</button>
      </form>
      <p class="muted">{{ t('m_failClosed') }}</p>
    </section>

    <section class="panel stack" data-section="inbounds">
      <h2>{{ t('m_inbounds') }}</h2>
      <div class="row"><button class="quiet" type="button" :disabled="busy" data-action="load-inbounds" @click="loadInbounds">{{ t('m_loadInbounds') }}</button></div>
      <p class="muted">{{ t('m_ownedNote') }}</p>
      <div v-if="inbounds" class="table-wrap">
        <table class="list sx-wide-xl">
          <thead><tr><th>#</th><th>{{ t('m_name') }}</th><th>{{ t('m_protocol') }}</th><th>{{ t('m_port') }}</th><th>{{ t('m_network') }}</th><th>{{ t('m_clients') }}</th><th>{{ t('m_assigned') }}</th><th>{{ t('status') }}</th><th>{{ t('m_route') }}</th><th></th></tr></thead>
          <tbody>
            <tr v-for="row in inbounds" :key="row.id">
              <td>{{ row.id }}</td><td><bdi>{{ row.remark }}</bdi></td><td>{{ row.protocol }}</td><td>{{ row.port }}</td>
              <td>{{ row.network }}<span v-if="row.security && row.security !== 'none'"> / {{ row.security }}</span></td>
              <td>{{ row.clients }}</td><td>{{ row.assigned }}</td><td>{{ row.enable ? t('active') : t('disabled') }}</td>
              <td>
                <template v-if="row.owned && isOwner()">
                  <select v-model="inboundRoute[row.id].mode"><option value="DIRECT">{{ t('m_routeDirect') }}</option><option value="TUNNEL">{{ t('m_routeTunnel') }}</option></select>
                  <select v-if="inboundRoute[row.id].mode === 'TUNNEL'" v-model="inboundRoute[row.id].tunnel_id"><option value="" disabled>{{ t('m_chooseTunnel') }}</option><option v-for="item in usableTunnels" :key="item.id" :value="item.id">{{ item.name }}</option></select>
                  <button class="quiet" type="button" @click="saveInboundRoute(row)">{{ t('m_saveRoute') }}</button>
                  <button v-if="row.route" class="quiet" type="button" @click="clearInboundRoute(row)">✕</button>
                  <span v-if="row.route" class="muted">{{ row.route.state }}<span v-if="row.route.last_error"> · {{ row.route.last_error }}</span></span>
                </template>
                <span v-else class="muted">—</span>
              </td>
              <td class="actions">
                <template v-if="row.owned && isOwner()">
                  <button class="quiet" type="button" data-action="toggle-inbound" @click="toggleInbound(row)">{{ t('m_enableDisable') }}</button>
                  <button v-if="!row.remark.startsWith('acct-')" class="danger" type="button" data-action="delete-inbound" @click="askDeleteInbound(row)">{{ t('m_delete') }}</button>
                </template>
              </td>
            </tr>
            <tr v-if="!inbounds.length"><td colspan="10" class="muted">{{ t('empty') }}</td></tr>
          </tbody>
        </table>
      </div>
      <form v-if="isOwner()" class="row" data-form="inbound" @submit.prevent="addInbound">
        <b>{{ t('m_addInbound') }}</b>
        <select v-model="manual.protocol" data-field="inbound-protocol"><option>vless</option><option>vmess</option><option>trojan</option><option>shadowsocks</option></select>
        <input v-model="manual.port" type="number" min="1" max="65535" required :placeholder="t('m_port')" data-field="inbound-port" />
        <input v-model.trim="manual.name" required maxlength="40" :placeholder="t('m_name')" data-field="inbound-name" />
        <select v-model="manual.network"><option value="tcp">tcp</option><option value="ws">ws</option></select>
        <button class="primary" type="submit" :disabled="busy">{{ t('create') }}</button>
      </form>
    </section>

    <section class="panel stack" data-section="customers">
      <h2>{{ t('m_assignments') }}</h2>
      <form v-if="isOwner()" class="row" data-form="assign" @submit.prevent="addAssignment">
        <b>{{ t('m_addCustomer') }}</b>
        <input v-model.trim="assign.username" required :placeholder="t('m_username')" data-field="assign-username" />
        <select v-model="assign.protocol" data-field="assign-protocol"><option>vless</option><option>vmess</option><option>trojan</option><option>shadowsocks</option></select>
        <select v-model="assign.inbound_ref">
          <option value="">{{ t('m_ownInbound') }}</option>
          <option v-for="row in ownedInbounds" :key="row.id" :value="row.id">{{ row.remark }} ({{ row.protocol }}:{{ row.port }})</option>
        </select>
        <input v-model="assign.limit_gb" type="number" min="0" step="0.1" :title="t('m_limitGb')" :placeholder="t('m_limitGb')" data-field="assign-limit" />
        <button class="primary" type="submit" :disabled="busy" data-action="assign">{{ t('m_assign') }}</button>
        <button v-if="panels.length > 1" class="quiet" type="button" :disabled="busy || !placed.length" data-action="move-customers" @click="moving = true">{{ t('pn_move') }}</button>
      </form>
      <div class="table-wrap">
        <table class="list sx-wide-xl">
          <thead><tr><th>{{ t('m_username') }}</th><th>{{ t('m_protocol') }}</th><th>{{ t('m_inbounds') }}</th><th>{{ t('m_provisioning') }}</th><th>{{ t('m_online') }}</th><th>{{ t('m_usage') }}</th><th>{{ t('m_limit') }}</th><th>{{ t('m_route') }}</th><th></th></tr></thead>
          <tbody>
            <template v-for="g in byCustomer" :key="g.key">
              <tr class="sx-customer" data-row="proxy-customer">
                <td><button type="button" class="quiet sx-open" :aria-expanded="!!openCustomer[g.key]" data-action="open-customer-protocols" @click="openCustomer[g.key] = !openCustomer[g.key]">{{ openCustomer[g.key] ? "▾" : "▸" }} <bdi>{{ g.username }}</bdi></button></td>
                <td colspan="2"><span v-for="r in g.rows" :key="r.id" class="sx-badge" :class="{ error: r.last_error, muted: r.removed }" :title="r.provisioning_state">{{ r.protocol.toUpperCase() }}</span></td>
                <td :class="{ error: g.failed }">{{ g.states }}</td>
                <td>{{ g.online ? t('online') : '—' }}</td>
                <td><bdi>{{ gigabytes(g.usage) }} GB</bdi></td>
                <td colspan="3" class="muted">{{ openCustomer[g.key] ? '' : t('m_protocol') + ': ' + g.rows.length }}</td>
              </tr>
            <template v-for="row in (openCustomer[g.key] ? g.rows : [])" :key="row.id">
              <tr :class="{ muted: row.removed }">
                <td>{{ row.username }}</td><td>{{ row.protocol }}</td>
                <td>{{ row.inbound_ref ? "#" + row.inbound_ref : t('m_ownInbound').slice(0, 14) }}</td>
                <td>{{ row.removed ? t('m_remove') : row.provisioning_state }}<details v-if="row.last_error" class="sx-why" role="alert"><summary>{{ t('sx_why') }}</summary><p class="error"><bdi>{{ errorText(row.last_error) }}</bdi></p></details></td>
                <td>{{ row.online_state }}</td>
                <td><bdi>{{ gigabytes(row.bytes_in + row.bytes_out) }} GB</bdi></td>
                <td>
                  <template v-if="isOwner() && !row.removed"><input v-model="limits[row.id]" type="number" min="0" step="0.1" class="narrow" /> <button class="quiet" type="button" @click="saveLimit(row)">{{ t('save') }}</button></template>
                  <template v-else>{{ row.traffic_limit_bytes ? gigabytes(row.traffic_limit_bytes) + " GB" : "—" }}</template>
                </td>
                <td>
                  <span>{{ row.inbound_ref ? "—" : routeText(row.route) }}</span>
                  <template v-if="isOwner() && !row.removed && !row.inbound_ref">
                    <select v-model="rowRoute[row.id].mode"><option value="DIRECT">{{ t('m_routeDirect') }}</option><option value="TUNNEL">{{ t('m_routeTunnel') }}</option></select>
                    <select v-if="rowRoute[row.id].mode === 'TUNNEL'" v-model="rowRoute[row.id].tunnel_id"><option value="" disabled>{{ t('m_chooseTunnel') }}</option><option v-for="item in usableTunnels" :key="item.id" :value="item.id">{{ item.name }}</option></select>
                    <button class="quiet" type="button" @click="saveRowRoute(row)">{{ t('m_saveRoute') }}</button>
                    <button v-if="row.route" class="quiet" type="button" @click="clearRowRoute(row)">✕</button>
                  </template>
                </td>
                <td class="actions">
                  <button v-if="row.subscription_available && !row.removed" class="quiet" type="button" data-action="subscription" @click="showSubscription(row)">{{ t('m_showSub') }}</button>
                  <button v-if="mayAssignment && !row.removed" class="quiet" type="button" :disabled="busy" data-action="sync-one" @click="syncOne(row)">{{ t('pn_syncOne') }}</button>
                  <button v-if="mayAssignment && !row.removed" class="quiet" type="button" :disabled="busy" data-action="read-back" @click="readBack(row)">{{ t('pn_readBack') }}</button>
                  <button v-if="isOwner() && !row.removed" class="danger" type="button" data-action="remove-assignment" @click="removing = row">{{ t('m_remove') }}</button>
                </td>
              </tr>
              <tr v-if="subs[row.id]"><td colspan="9" class="notice" data-step="subscription"><bdi dir="ltr"><code>{{ subs[row.id] }}</code></bdi><br /><span class="muted">{{ t('m_androidHint') }}</span></td></tr>
            </template>
            </template>
            <tr v-if="!assignments.length"><td colspan="9" class="muted">{{ t('empty') }}</td></tr>
          </tbody>
        </table>
      </div>
    </section>
    </details>
  </template>

  <ConfirmDialog v-if="plan" :title="fill(t('d_title'), { name: plan.panel ? plan.panel.name : '' })" :confirm-label="t('d_go')" :confirm-disabled="!plan.panel || typedName !== plan.panel.name" :busy="busy" @cancel="plan = null" @confirm="removePanel">
    <p>{{ t('dpl_lead') }}</p>
    <ul v-if="plan.local" class="dl-list" data-testid="panel-detach-scope">
      <li v-if="plan.local.customer_placements">{{ fill(t('dpl_rPlacements'), { n: plan.local.customer_placements, c: plan.local.customers_affected }) }}</li>
      <li v-if="plan.local.pinned_groups">{{ fill(t('d_rGroups'), { n: plan.local.pinned_groups }) }}</li>
      <li class="muted">{{ t('d_rArchive') }}</li>
    </ul>
    <label>{{ t('dpl_type') }}<input v-model="typedName" dir="auto" autocomplete="off" data-field="confirm-panel-name" /></label>
  </ConfirmDialog>
  <ConfirmDialog v-if="removing" :title="t('pn_removeAssignmentTitle').replace('{user}', removing.username)" :confirm-label="t('m_remove')" :busy="busy" @cancel="removing = null" @confirm="removeAssignment(removing)">
    <p>{{ t('pn_removeAssignmentBody') }}</p>
  </ConfirmDialog>
  <ConfirmDialog v-if="dropping" :title="t('pn_deleteInboundTitle').replace('{name}', dropping.remark)" :confirm-label="t('m_delete')" :confirm-disabled="typedName !== dropping.remark" :busy="busy" @cancel="dropping = null" @confirm="deleteInbound">
    <p>{{ t('pn_deleteInboundBody') }}</p>
    <label>{{ t('pn_typedName') }}<input v-model="typedName" dir="ltr" autocomplete="off" data-field="confirm-remark" /></label>
  </ConfirmDialog>
  <PanelMove v-if="moving && selected" :source="selected" :panels="panels" :assignments="assignments" @close="moving = false" @done="loadAssignments" />
</template>

<style scoped>
.sx-badge { display: inline-block; margin: 1px 3px; padding: 0 7px; border-radius: 999px; font-size: 11px; background: var(--accent-soft); border: 1px solid var(--accent-line); }
.sx-badge.error { border-color: var(--bad, #d33); }
.sx-open { font-weight: 600; }
</style>
