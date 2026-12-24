<script setup>
// One compact form for a RAS: Add, Edit and View are the same fields, so everything that can be entered when adding can be changed later.
// Basic information comes first; a Classic VPN then has ONE group, Management and Kick, whose fields depend on the chosen method: RADIUS Disconnect (a port; the default, needs
// no router login) or the MikroTik API (management IP, port, account). Certificates never appear here beyond the one guided trust step inside RouterAccess.
// Saved secrets and passwords are never shown; a blank one keeps the stored value.
import { computed, onMounted, ref } from "vue"
import { RouterLink } from "vue-router"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { can, isOwner } from "../manage"
import { RAS_FAMILIES, RAS_FAMILY_LABEL, rasFamily } from "../services"
import Icon from "./Icon.vue"
import RouterAccess from "./RouterAccess.vue"
import ShahanAuth from "./ShahanAuth.vue"

const props = defineProps({
  mode: { type: String, required: true },            // add | view | edit
  row: { type: Object, default: null },              // the list row (view, edit)
  families: { type: Array, default: () => [] },      // the families the signed-in administrator may add
})
const emit = defineEmits(["close", "saved", "delete", "edit", "notice"])

const adding = computed(() => props.mode === "add")
const owner = isOwner()
const family = ref(adding.value ? (props.families.includes("classic") ? "classic" : props.families[0] || "classic") : rasFamily(props.row.kind))
const backend = ref(props.row && props.row.kind === "shahan" ? "shahan" : "sanaei")
const blankShahan = () => ({ auth: "api_token", api_url: "", token: "", username: "", password: "" })       // how a Shahan panel is reached: an API token or the administrator's login
const sh = ref(blankShahan())
const shWas = ref(blankShahan())
const blankFields = () => ({ name: "", address: "", mgmt_ip: "", status: "active", secret: "", kick_port: 3799, panel_user: "", panel_password: "", prepare: owner })
const blankApi = () => ({ api_port: 8729, username: "", password: "", tls_mode: "pin", tls_fingerprint: "", monitor_enabled: false })
const f = ref(blankFields())
const was = ref(blankFields())                       // what the form opened with: only what differs is sent
const apiForm = ref(blankApi())
const apiWas = ref(blankApi())
const method = ref("radius")                         // radius | api: how Disconnect reaches the router
const methodWas = ref("radius")
const mgmtView = ref(null)                           // what the server holds for the router account (Owner only; never a password)
const detail = ref(null)
const loading = ref(!adding.value)
const saving = ref(false)
const error = ref("")

const isClassic = computed(() => family.value === "classic")
const isProxy = computed(() => family.value === "proxy")
const isWireguard = computed(() => family.value === "wireguard")
const isShahan = computed(() => isProxy.value && (adding.value ? backend.value === "shahan" : props.row.kind === "shahan"))
const shahanBody = () => (sh.value.auth === "api_token"
  ? { auth: "api_token", token: sh.value.token.trim(), api_url: sh.value.api_url.trim() }
  : { username: (sh.value.username || "").trim(), password: sh.value.password })
const familyName = (id) => t(RAS_FAMILY_LABEL[id])
// what the signed-in administrator may do with this record; the backend enforces the same rules
const rowRight = (kind) => {
  const r = props.row
  if (!r) return false
  const table = { edit: { nas: "nas.edit", wireguard: "wireguard.edit" }, status: { nas: "nas.status", wireguard: "wireguard.edit" }, delete: { nas: "nas.delete", wireguard: "wireguard.delete" } }[kind]
  return table[r.source] ? can(table[r.source]) : owner
}
const mayEditRow = computed(() => rowRight("edit"))
const mayStatusRow = computed(() => rowRight("status"))
const mayDeleteRow = computed(() => rowRight("delete"))
const mayChangeRow = computed(() => mayEditRow.value || mayStatusRow.value)
const lockFields = computed(() => !adding.value && (props.mode === "view" || !mayEditRow.value))
const lockStatus = computed(() => !adding.value && (props.mode === "view" || !mayStatusRow.value))
const title = computed(() => (adding.value ? t("rf_add") : props.row.name))
const managed = computed(() => owner && isClassic.value)
const hostForTest = computed(() => (f.value.mgmt_ip || "").trim() || (f.value.address || "").trim())
const portOrNull = (value) => (String(value ?? "").trim() === "" ? null : Number(value))
const valuesOfApi = (view) => ({ api_port: view.api_port || 8729, username: view.username || "", password: "", tls_mode: view.tls_mode || "pin", tls_fingerprint: view.tls_fingerprint || "", monitor_enabled: !!view.monitor_enabled })
const randomSecret = () => { const bytes = new Uint8Array(24); crypto.getRandomValues(bytes); return Array.from(bytes, (b) => "abcdefghjkmnpqrstuvwxyz23456789"[b % 31]).join("") }
const edgeSpace = (value) => !!value && value !== value.trim()
const familyNote = computed(() => (isClassic.value ? "svc_classic_note" : isProxy.value ? "rf_proxyNote" : "rf_wgShort"))

async function load() {
  loading.value = true
  const row = props.row
  try {
    detail.value = await api("/api/ras/" + row.source + "/" + row.id)
    const d = detail.value.fields || {}
    const status = (d.status || row.status) === "disabled" ? "disabled" : "active"
    if (row.source === "nas") f.value = { ...blankFields(), name: d.name ?? row.name, address: d.radius_source_address ?? "", mgmt_ip: d.management_address ?? (row.endpoint || ""), status, kick_port: d.disconnect_port ?? "", prepare: false }
    else if (row.source === "endpoint") {
      f.value = { ...blankFields(), name: d.name ?? row.name, address: d.endpoint ?? (row.endpoint || ""), panel_user: d.username ?? "", status, prepare: false }
      if (row.kind === "shahan") { sh.value = { auth: d.auth || "admin_password", api_url: d.api_url || "", token: "", username: d.username || "", password: "" }; shWas.value = { ...sh.value } }
    }
    else f.value = { ...blankFields(), name: d.name ?? row.name, address: row.endpoint || "", status, prepare: false }
    was.value = { ...f.value }
    if (owner && row.source === "nas") {
      mgmtView.value = await api("/api/ras/nas/" + row.id + "/management")
      apiForm.value = valuesOfApi(mgmtView.value)
      apiWas.value = valuesOfApi(mgmtView.value)
      method.value = methodWas.value = mgmtView.value.disconnect_method === "api" && mgmtView.value.kick_enabled ? "api" : "radius"
    }
  } catch (exc) { error.value = errorText(exc.message) } finally { loading.value = false }
}
onMounted(() => { if (!adding.value) load() })

// only what differs from what the server holds is sent; a blank secret or password is never sent
function changes() {
  const body = {}
  const row = props.row, e = f.value, w = was.value
  if (!row) return body
  if (e.name !== w.name) body.name = e.name.trim()
  if (e.status !== w.status) body.status = e.status
  if (row.source === "nas") {
    const source = (e.address || "").trim()
    if (source !== w.address) body.radius_source_address = source
    const follows = w.mgmt_ip === w.address && e.mgmt_ip === w.mgmt_ip              // the management IP was "same as the RAS IP" and still is: it follows an address change
    const management = follows ? source : (e.mgmt_ip || "").trim() || source
    if (management !== w.mgmt_ip) body.endpoint = management
    if (e.secret) body.shared_secret = e.secret
    const port = String(e.kick_port ?? "").trim()
    if (port !== String(w.kick_port ?? "")) body.disconnect_port = port === "" ? 0 : Number(port)       // 0 clears the saved port
  } else if (row.source === "endpoint") {
    if (e.address !== w.address) body.endpoint = e.address
    if (isShahan.value) {
      const a = sh.value, b = shWas.value
      if (a.auth !== b.auth) body.auth = a.auth
      if (a.auth === "api_token") {
        if (a.token.trim()) body.token = a.token.trim()
        if (a.api_url.trim() !== b.api_url) body.api_url = a.api_url.trim()
      } else {
        if ((a.username || "").trim() && a.username.trim() !== b.username) body.username = a.username.trim()
        if (a.password) body.password = a.password
      }
    } else {
      if ((e.panel_user || "").trim() && e.panel_user.trim() !== w.panel_user) body.username = e.panel_user.trim()
      if (e.panel_password) body.password = e.panel_password
    }
  }
  return body
}
function apiChanges() {
  const body = {}
  if (!mgmtView.value) return body
  const e = apiForm.value, w = apiWas.value
  if (Number(e.api_port) !== Number(w.api_port)) body.api_port = Number(e.api_port)
  if ((e.username || "").trim() !== w.username) body.username = (e.username || "").trim()
  if (e.password) body.password = e.password
  if (e.tls_mode !== w.tls_mode) body.tls_mode = e.tls_mode
  if ((e.tls_fingerprint || "") !== w.tls_fingerprint) body.tls_fingerprint = e.tls_fingerprint || ""
  if (!!e.monitor_enabled !== !!w.monitor_enabled) body.monitor_enabled = !!e.monitor_enabled
  if (method.value !== methodWas.value) { body.disconnect_method = method.value === "api" ? "api" : "radius"; body.kick_enabled = method.value === "api" }
  return body
}
const dirty = computed(() => adding.value || Object.keys(changes()).length > 0 || Object.keys(apiChanges()).length > 0)
const shortSecret = computed(() => isClassic.value && !!f.value.secret && f.value.secret.length < 16)
const warnings = computed(() => {
  const out = []
  if (shortSecret.value) out.push(t("ras_secretShort").replace("{n}", String(f.value.secret.length)))
  if (edgeSpace(f.value.secret)) out.push(t("ras_secretEdgeSpace"))
  if (!adding.value && isClassic.value && f.value.secret) out.push(t("ras_secretWarn"))
  if (!adding.value && isClassic.value && was.value.status === "active" && (f.value.address || "").trim() !== was.value.address) out.push(t("ras_addressWarn"))
  if (!adding.value && isProxy.value && !isShahan.value && (f.value.panel_password || (f.value.panel_user || "").trim() !== was.value.panel_user)) out.push(t("ras_credsWarn"))
  if (!adding.value && isShahan.value && (sh.value.token || sh.value.password || sh.value.auth !== shWas.value.auth || (sh.value.auth === "admin_password" && (sh.value.username || "").trim() !== shWas.value.username))) out.push(t("ras_credsWarn"))
  return out
})

async function create() {
  const d = f.value, a = apiForm.value
  if (isClassic.value) {
    if (owner && method.value === "api" && (!(a.username || "").trim() || !a.password)) { error.value = errorText("management_credentials_required"); return }
    const made = await api("/api/nas", { method: "POST", body: JSON.stringify({ name: d.name.trim(), radius_source_address: d.address.trim(), management_address: (d.mgmt_ip || "").trim() || d.address.trim(),
      shared_secret: d.secret, status: d.status, disconnect_port: portOrNull(d.kick_port), prepare_radius: !!d.prepare && owner }) })
    let partial = ""
    if (owner && ((a.username || "").trim() || a.password)) {
      // the RAS exists now; its router account is saved second so a refusal here never loses the RAS
      const payload = { api_port: Number(a.api_port) || 8729, username: (a.username || "").trim(), password: a.password, tls_mode: a.tls_mode, tls_fingerprint: a.tls_fingerprint || "", monitor_enabled: !!a.monitor_enabled }
      if (method.value === "api") { payload.disconnect_method = "api"; payload.kick_enabled = true }
      try { await api("/api/ras/nas/" + made.id + "/management", { method: "POST", body: JSON.stringify(payload) }) }
      catch (exc) { partial = t("mg_savedPartial").replace("{why}", errorText(exc.message)) }
    }
    const activating = !!(made.radius_activation && made.radius_activation.requested)
    emit("saved", { message: t("ras_registered"), activating, review: !activating && !!d.prepare && owner && !!made.radius && made.radius.state === "pending", partial })
  } else {
    const credentials = isShahan.value ? shahanBody() : { username: (d.panel_user || "").trim(), password: d.panel_password }
    await api("/api/ras", { method: "POST", body: JSON.stringify({ kind: backend.value, name: d.name.trim(), endpoint: d.address.trim(), ...credentials }) })
    emit("saved", { message: t("ras_registered") })
  }
}
async function update() {
  const row = props.row
  const body = changes()
  const account = managed.value ? apiChanges() : {}
  if (!Object.keys(body).length && !Object.keys(account).length) { emit("notice", t("ras_noChange")); return }
  let result = {}
  if (Object.keys(body).length) result = await api("/api/ras/" + row.source + "/" + row.id, { method: "POST", body: JSON.stringify(body) })
  if (Object.keys(account).length) {
    // saved after the RAS itself: turning on API Kick or protocol detection is checked against the router at its saved address
    try { await api("/api/ras/nas/" + row.id + "/management", { method: "POST", body: JSON.stringify(account) }) }
    catch (exc) {
      if (Object.keys(body).length) { was.value = { ...f.value, secret: "" }; f.value.secret = "" }      // the RAS part is saved; only the router account is left to fix
      error.value = errorText(exc.message)
      return
    }
  }
  const message = result.secret_changed ? t("ras_secretChanged") : result.credentials_changed ? t("ras_credsWarn") : Object.keys(account).length && !Object.keys(body).length ? t("mg_saved") : t("ras_saved")
  const activating = !!(result.radius_activation && result.radius_activation.requested)       // the save itself asked the server agent to update FreeRADIUS
  emit("saved", { message, activating, radiusPending: !activating && !!(result.radius && result.radius.state === "pending" && owner) })
}
async function submit() {
  error.value = ""
  saving.value = true
  try { await (adding.value ? create() : update()) }
  catch (exc) { error.value = errorText(exc.message) } finally { saving.value = false }
}

// the actions of the records that have them (a classic RAS has nothing to test without sending a Disconnect, so it shows none)
async function test() {
  error.value = ""
  try {
    const result = await api("/api/ras/" + props.row.source + "/" + props.row.id + "/test", { method: "POST", body: "{}" })
    emit("notice", props.row.name + ": " + (result.ok ? (result.identity || result.status || t("synced")) : (result.error || result.detail || result.status)))
  } catch (exc) { error.value = errorText(exc.message) }
}
async function readback() {
  error.value = ""
  try {
    const result = await api("/api/wireguard/servers/" + props.row.id + "/observe", { method: "POST", body: "{}" })
    emit("notice", t("readback") + ": " + (result.drift ?? result.ok ?? ""))
  } catch (exc) { error.value = errorText(exc.message) }
}
async function sync() {
  error.value = ""
  const row = props.row
  try {
    if (row.source === "endpoint") {
      const result = await api("/api/ras/endpoint/" + row.id + "/sync", { method: "POST", body: "{}" })
      emit("notice", (result.detail || result.status) + (result.failed ? " (" + result.failed + ")" : ""))
      return
    }
    const results = []
    for (const groupId of row.group_ids || []) results.push(await api("/api/wireguard/groups/" + groupId + "/sync", { method: "POST", body: "{}" }))
    const failed = results.flatMap((item) => item.servers || []).filter((item) => !item.ok)
    emit("notice", failed.length ? failed.map((item) => item.error).join(", ") : t("synced"))
  } catch (exc) { error.value = errorText(exc.message) }
}
const maySync = computed(() => !!props.row && (props.row.source === "wireguard" ? can("wireguard.sync") : props.row.source === "endpoint" && owner))
function accountRemoved(fresh) {
  mgmtView.value = fresh
  apiForm.value = valuesOfApi(fresh)
  apiWas.value = valuesOfApi(fresh)
  method.value = methodWas.value = "radius"
  emit("notice", t("mg_removed"))
}
</script>

<template>
  <section class="rf" :data-mode="mode" :data-family="family" data-block="ras-form">
    <header class="rf-head">
      <h2>{{ title }}</h2>
      <span v-if="!adding" class="chip">{{ familyName(family) }}</span>
      <span v-if="!adding" class="chip">{{ mode === 'view' ? t('act_view') : t('edit') }}</span>
      <span class="spacer" />
      <button class="quiet icon" type="button" :aria-label="t('close')" data-action="close" @click="emit('close')"><Icon name="x" /></button>
    </header>

    <div v-if="adding" class="rf-family" role="radiogroup" :aria-label="t('rf_family')" data-block="family">
      <button v-for="id in RAS_FAMILIES" :key="id" type="button" role="radio" :aria-checked="family === id" :class="{ on: family === id }" :data-family-option="id"
        :disabled="id !== 'wireguard' && !families.includes(id)" @click="family = id">{{ familyName(id) }}</button>
    </div>
    <p v-if="adding" class="hint rf-note-line">{{ t(familyNote) }}</p>

    <p v-if="error" class="error" role="alert" data-block="form-error"><Icon name="alert" :size="16" />{{ error }}</p>
    <div v-if="loading" class="skeleton" style="margin: 8px 0" />

    <div v-else-if="adding && isWireguard" class="rf-wg" data-block="wireguard-note">
      <p>{{ t('rf_wgNote') }}</p>
      <RouterLink class="primary rf-link" to="/wireguard">{{ t('rf_openWg') }}</RouterLink>
    </div>

    <form v-else class="rf-body" @submit.prevent="submit">
      <div class="rf-grid" data-block="basic">
        <label class="field"><span>{{ t('ras_name') }}</span><input v-model="f.name" required minlength="2" maxlength="128" :disabled="lockFields" data-field="name" /></label>
        <label v-if="isClassic" class="field"><span>{{ t('rf_addressClassic') }}</span>
          <input v-model="f.address" class="tech" dir="ltr" required autocomplete="off" :disabled="lockFields" data-field="address" /></label>
        <label v-else-if="isProxy" class="field"><span>{{ t('rf_addressProxy') }}</span>
          <input v-model="f.address" class="tech" dir="ltr" autocomplete="off" placeholder="https://" :disabled="lockFields" data-field="address" /></label>
        <label v-else class="field"><span>{{ t('rf_address') }}</span><input :value="f.address" class="tech" dir="ltr" disabled data-field="address" /></label>
        <label v-if="isProxy && adding" class="field"><span>{{ t('rf_backend') }}</span>
          <select v-model="backend" data-field="backend"><option value="sanaei">Sanaei / 3x-ui</option><option value="shahan">Shahan</option></select></label>
        <label v-else-if="isProxy" class="field"><span>{{ t('rf_backend') }}</span><input :value="row.kind === 'shahan' ? 'Shahan' : 'Sanaei / 3x-ui'" disabled /></label>
        <label class="field"><span>{{ t('status') }}</span>
          <select v-model="f.status" :disabled="lockStatus" data-field="status"><option value="active">{{ t('active') }}</option><option value="disabled">{{ t('disabled') }}</option></select></label>
        <label v-if="isClassic" class="field rf-secret"><span>{{ t('ras_secret') }}</span>
          <span class="row">
            <input v-model="f.secret" class="tech grow" dir="ltr" maxlength="128" autocomplete="off" :required="adding" :disabled="lockFields" data-field="secret"
              :placeholder="!adding && detail && detail.fields && detail.fields.secret_set ? '••••••••••••••••' : ''" />
            <button v-if="!lockFields" type="button" class="quiet" :title="t('cu_generate')" @click="f.secret = randomSecret()"><Icon name="refresh" :size="14" />{{ t('cu_generate') }}</button>
          </span>
          <span v-if="!adding" class="hint">{{ t('ras_secretKeep') }}</span></label>
      </div>

      <fieldset v-if="isProxy" class="rf-group" data-block="panel-login">
        <legend>{{ t('rf_panelLogin') }}</legend>
        <ShahanAuth v-if="isShahan" :form="sh" :editing="!adding" :has-credential="!!(row && row.has_credential)" :locked="lockFields" />
        <template v-else>
          <div class="rf-grid two">
            <label class="field"><span>{{ t('panelUser') }}</span><input v-model="f.panel_user" autocomplete="off" :disabled="lockFields" data-field="panel-user" /></label>
            <label class="field"><span>{{ t('password') }}</span>
              <input v-model="f.panel_password" type="password" dir="ltr" autocomplete="new-password" :placeholder="!adding && row.has_credential ? '••••••••' : ''" :disabled="lockFields" data-field="panel-password" /></label>
          </div>
          <p v-if="!adding" class="hint">{{ t('ras_passwordKeep') }}</p>
        </template>
      </fieldset>

      <fieldset v-if="isClassic" class="rf-group" data-block="management">
        <legend>{{ t('rf_mgmt') }}</legend>
        <div v-if="owner" class="rf-method" role="radiogroup" :aria-label="t('rf_method')" data-block="method">
          <button type="button" role="radio" :aria-checked="method === 'radius'" :class="{ on: method === 'radius' }" :disabled="lockFields" data-method="radius" @click="method = 'radius'">{{ t('rf_method_radius') }}</button>
          <button type="button" role="radio" :aria-checked="method === 'api'" :class="{ on: method === 'api' }" :disabled="lockFields" data-method="api" @click="method = 'api'">{{ t('rf_method_api') }}</button>
        </div>
        <template v-if="method === 'radius'">
          <div class="rf-grid two">
            <label class="field rf-port"><span>{{ t('rf_kickPort') }}</span>
              <input v-model="f.kick_port" type="number" min="1" max="65535" class="tech" dir="ltr" placeholder="3799" :disabled="lockFields" data-field="kick-port" /></label>
            <label v-if="!owner" class="field"><span>{{ t('av_ip') }}</span>
              <input v-model="f.mgmt_ip" class="tech" dir="ltr" autocomplete="off" :placeholder="f.address" :disabled="lockFields" data-field="mgmt-ip" /></label>
          </div>
          <p class="hint">{{ t('rf_kickPortHint') }}</p>
          <RouterAccess v-if="owner" :form="apiForm" v-model:address="f.mgmt_ip" :view="mgmtView" :host="hostForTest" :nas-id="adding ? '' : row.id" :readonly="lockFields" :collapsible="true" @removed="accountRemoved" />
        </template>
        <template v-else>
          <p class="hint">{{ t('rf_methodApiHint') }}</p>
          <RouterAccess :form="apiForm" v-model:address="f.mgmt_ip" :view="mgmtView" :host="hostForTest" :nas-id="adding ? '' : row.id" :readonly="lockFields" :collapsible="false" @removed="accountRemoved" />
        </template>
      </fieldset>

      <label v-if="adding && isClassic && owner" class="check rf-prepare"><input v-model="f.prepare" type="checkbox" data-field="prepare-radius" /> {{ t('rs_prepare_after_save') }}</label>

      <ul v-if="warnings.length" class="rf-warn" data-block="warnings"><li v-for="(line, index) in warnings" :key="index" class="notice" role="status"><Icon name="alert" :size="16" />{{ line }}</li></ul>

      <div v-if="mode === 'view' && detail" class="rf-details hint" data-block="details">
        <span v-if="detail.assignments && detail.assignments.length">{{ t('assignments') }}: {{ detail.assignments.slice(0, 8).map((item) => item.username + ' (' + item.state + ')').join(', ') }}<span v-if="detail.assignments.length > 8"> …</span></span>
        <span v-else>{{ t('assignments') }}: —</span>
        <span v-if="!isClassic && detail.live_qualified === false"><Icon name="info" :size="12" /> {{ t('notLiveQualified') }}</span>
        <span v-if="detail.unavailable && detail.unavailable.length">{{ t('unavailable') }}: {{ detail.unavailable.join(', ') }}</span>
      </div>
      <p v-if="detail && detail.last_error" class="error"><Icon name="alert" :size="16" />{{ detail.last_error }}</p>
      <p v-if="!adding && !mayChangeRow && !mayDeleteRow" class="hint"><Icon name="lock" :size="12" /> {{ t('ras_viewOnly') }}</p>

      <footer class="rf-foot">
        <button v-if="mode !== 'view'" class="primary" type="submit" :disabled="saving || (!adding && !dirty)" data-action="save">{{ adding ? t('create') : t('save') }}</button>
        <button v-else-if="mayChangeRow" type="button" data-action="to-edit" @click="emit('edit', row)"><Icon name="edit" :size="14" />{{ t('edit') }}</button>
        <button type="button" class="quiet" data-action="cancel" @click="emit('close')">{{ mode === 'view' ? t('close') : t('cancel') }}</button>
        <template v-if="!adding && !isClassic">
          <button type="button" class="quiet" data-action="test" @click="test"><Icon name="refresh" :size="14" />{{ t('connectionTest') }}</button>
          <button v-if="row.kind === 'wireguard' && maySync" type="button" class="quiet" @click="readback">{{ t('readback') }}</button>
          <button v-if="(row.kind === 'wireguard' || row.source === 'endpoint') && maySync" type="button" class="quiet" @click="sync">{{ t('sync') }}</button>
        </template>
        <span class="spacer" />
        <button v-if="!adding && mayDeleteRow" class="danger" type="button" data-action="delete" @click="emit('delete', row)"><Icon name="trash" :size="14" />{{ t('act_delete') }}</button>
      </footer>
    </form>
  </section>
</template>

<style scoped>
.rf { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); box-shadow: var(--shadow); padding: 12px 14px; margin-block-end: 12px; display: grid; gap: 10px; min-width: 0; }
.rf-head { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.rf-head h2 { font-size: 14px; margin: 0; font-weight: 600; }
.rf-body { display: grid; gap: 10px; min-width: 0; }
.rf-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 8px 12px; align-items: start; min-width: 0; }
.rf-grid.two { grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); }
.rf-port { max-width: 280px; }
.rf-grid .field, .rf .field { min-width: 0; }
.rf input:not([type="checkbox"]), .rf select { width: 100%; max-width: 100%; min-width: 0; box-sizing: border-box; }
.rf-secret .row { display: flex; gap: 6px; align-items: center; min-width: 0; }
.rf-secret .row .grow { flex: 1; min-width: 0; }
.rf-family, .rf-method { display: inline-flex; justify-self: start; width: fit-content; max-width: 100%; border: 1px solid var(--line); border-radius: var(--radius); overflow: hidden; background: var(--surface-2); }
.rf-family button, .rf-method button { border: 0; border-radius: 0; background: transparent; padding: 6px 14px; font-weight: 600; font-size: 13.5px; white-space: nowrap; }
.rf-family button + button, .rf-method button + button { border-inline-start: 1px solid var(--line); }
.rf-family button.on, .rf-method button.on { background: var(--accent); color: var(--accent-ink); }
.rf-family button:disabled { opacity: 0.45; cursor: not-allowed; }
.rf-note-line { margin: -4px 0 0; }
.rf-group { border: 1px solid var(--line); border-radius: var(--radius); padding: 8px 12px 10px; margin: 0; display: grid; gap: 8px; min-width: 0; }
.rf-group > legend { padding: 0 6px; font-size: 13.5px; font-weight: 600; color: var(--ink-2); }
.rf-group .hint { margin: 0; }
.rf-prepare { align-self: start; }
.rf-warn { list-style: none; margin: 0; padding: 0; display: grid; gap: 6px; }
.rf-warn .notice { margin: 0; padding: 6px 10px; font-size: 13.5px; }
.rf-details { display: grid; gap: 2px; overflow-wrap: anywhere; }
.rf-foot { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; padding-block-start: 4px; }
.rf-wg { display: grid; gap: 8px; justify-items: start; }
.rf-wg p { margin: 0; }
.rf-link { display: inline-flex; align-items: center; padding: 6px 14px; border-radius: var(--radius); text-decoration: none; font-weight: 600; }
@media (max-width: 520px) {
  .rf { padding: 10px 12px; }
  .rf-family, .rf-method { display: grid; grid-auto-flow: column; grid-auto-columns: 1fr; width: 100%; }
  .rf-family button, .rf-method button { padding: 8px 6px; white-space: normal; }
}
</style>
