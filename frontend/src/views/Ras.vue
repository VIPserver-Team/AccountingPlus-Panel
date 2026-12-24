<script setup>
import { formatStamp } from "../format"
import { computed, onBeforeUnmount, onMounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { can, isOwner, loadMe } from "../manage"
import { notify } from "../notify"
import { hostOf, rasFamily, RAS_FAMILY_LABEL } from "../services"
import ConfirmDialog from "../components/ConfirmDialog.vue"
import Icon from "../components/Icon.vue"
import RasForm from "../components/RasForm.vue"
import RestartFreeRadius from "../components/RestartFreeRadius.vue"
import StatusPill from "../components/StatusPill.vue"

const items = ref([])
const error = ref("")
const notice = ref("")
const loaded = ref(false)
const panel = ref(null)                  // { mode: "add" | "view" | "edit", row, key }: the one form, above the list
let panelKey = 0
const delDialog = ref(null)              // { row, plan, busy }
const radiusSync = ref(null)             // GET /api/radius-sync (Owner only): the activation agent, each record's state, records still in FreeRADIUS after a deletion
const review = ref(null)                 // { plan, busy }: the change set the Owner is looking at; nothing in it has been applied
const confirmed = ref(false)
const waiting = ref(false)
const pendingPrompt = ref(false)         // an edit left this record pending activation
let pollTimer = null
const TONE = { saved: "not_configured", pending: "pending", active: "active", error: "error", static: "ready", static_mismatch: "warning" }
// a fixed entry whose secret the agent could not compare is not shown as fine
const unchecked = (r) => r.state === "static" && r.static && r.static.match === null
const unregistered = (r, row) => r.state === "saved" && row && row.source === "nas" && row.status === "active"
const stateKey = (r, row) => (unregistered(r, row) ? "rs_state_unregistered" : r.state === "pending" ? "rs_state_pending_" + (r.change || "add") : unchecked(r) ? "rs_state_static_unchecked" : "rs_state_" + r.state)
const toneOf = (r, row) => (unregistered(r, row) ? "warning" : unchecked(r) ? "unknown" : TONE[r.state])
// the Owner's FreeRADIUS view of a record (it knows the fixed entry's name and whether its secret matches); the list rows alone say less
const radiusOf = (row) => (isOwner() && radiusSync.value && radiusSync.value.items && radiusSync.value.items[row.id]) || row.radius
const staticTitle = (r) => (r.static ? t(r.state === "static_mismatch" ? "rs_static_mismatch_long" : "rs_static_ok_hint").replace("{name}", r.static.name) : "")
const canAdopt = (r) => ["static", "static_mismatch"].includes(r.state) && !!(r.static && r.static.adoptable)
const summary = computed(() => (radiusSync.value && radiusSync.value.summary && agent.value && agent.value.installed ? radiusSync.value.summary : null))
const summaryTitle = computed(() => (summary.value ? t("rs_sum_title_" + summary.value.state).replace("{n}", String(summary.value.pending)) : ""))
const preservedStatic = computed(() => (review.value ? review.value.plan.preserved.static_addresses.filter((ip) => !(review.value.plan.adopt || []).includes(ip)) : []))
const packetsText = (r) => (r && r.packets ? t("rs_packets").replace("{a}", String(r.packets["1812"])).replace("{b}", String(r.packets["1813"])) : "")
const errorLine = (code) => { const word = t("e_" + code); return word !== "e_" + code ? word : code }
const agent = computed(() => (radiusSync.value ? radiusSync.value.agent : null))
const agentWhen = computed(() => (agent.value && agent.value.updated_at ? formatStamp(agent.value.updated_at) : "—"))
const warnText = (w) => t("rs_warn_" + w.code).replace("{name}", w.name)
// the families an administrator may add (WireGuard servers are registered on their own page, so it is always a link); the backend enforces the same rules
const families = computed(() => [...(can("nas.create") ? ["classic"] : []), "wireguard", ...(isOwner() ? ["proxy"] : [])])
const mayAdd = computed(() => can("nas.create") || isOwner())
const mayEdit = (row) => (row.source === "nas" ? can("nas.edit") : row.source === "wireguard" ? can("wireguard.edit") : isOwner())
const mayStatus = (row) => (row.source === "nas" ? can("nas.status") : row.source === "wireguard" ? can("wireguard.edit") : isOwner())
const mayDelete = (row) => (row.source === "nas" ? can("nas.delete") : row.source === "wireguard" ? can("wireguard.delete") : isOwner())
const familyName = (row) => t(RAS_FAMILY_LABEL[rasFamily(row.kind)])
const kindLabel = (kind) => t(RAS_FAMILY_LABEL[rasFamily(kind)])           // the delete dialog names the family
const addressOf = (row) => (row.source === "nas" ? row.radius_source_address || hostOf(row.endpoint) : hostOf(row.endpoint)) || "—"
// what the Management / Kick column says: how Disconnect reaches the router, and whether the router account works; never a credential
function kickOf(row) {
  if (row.source === "nas") {
    const m = row.management
    if (m && m.disconnect_method === "api" && m.kick_enabled) return { kind: "api", state: m.status === "connected" ? "connected" : ["unknown", "not_configured"].includes(m.status) ? m.status : "failed", label: t("mg_s_" + m.status), detect: !!m.monitor_enabled }
    return { kind: "radius", port: row.disconnect_port || 3799, saved: !!row.disconnect_port, detect: !!(m && m.monitor_enabled) }
  }
  if (row.source === "endpoint") return { kind: "login", saved: !!row.has_credential }
  return { kind: "wireguard" }
}

async function load() {
  error.value = ""
  try { items.value = (await api("/api/ras")).items }
  catch (exc) { error.value = exc.message } finally { loaded.value = true }
  await loadSync()
}
async function loadSync() {
  if (!isOwner()) { radiusSync.value = null; return }
  try { radiusSync.value = await api("/api/radius-sync") } catch { radiusSync.value = null }
}
// Choosing a record for activation, and reviewing the change set. Reviewing stages it; only the confirmed Activate asks the server agent to apply it.
async function openReview(include = [], exclude = [], everyEligible = false) {
  error.value = ""
  notice.value = ""
  try {
    if (include.length || exclude.length || everyEligible) await api("/api/radius-sync/select", { method: "POST", body: JSON.stringify({ include, exclude, all_eligible: everyEligible }) })
    confirmed.value = false
    review.value = { plan: await api("/api/radius-sync/prepare", { method: "POST", body: "{}" }), busy: false }
    await load()
  } catch (exc) { error.value = errorText(exc.message) }
}
async function withdraw(row) {
  error.value = ""
  try { await api("/api/radius-sync/select", { method: "POST", body: JSON.stringify({ exclude: [row.id] }) }); await load() }
  catch (exc) { error.value = errorText(exc.message) }
}
async function closeReview() {
  review.value = null
  try { await api("/api/radius-sync/cancel", { method: "POST", body: "{}" }) } catch { /* the staged copy expires by itself */ }
}
async function activate() {
  const r = review.value
  r.busy = true
  try {
    await api("/api/radius-sync/apply", { method: "POST", body: JSON.stringify({ bundle_id: r.plan.bundle_id, sha256: r.plan.sha256, confirm: true }) })
    review.value = null
    notice.value = t("rs_agent_waiting")
    waiting.value = true
    poll(0)
  } catch (exc) { review.value = null; error.value = errorText(exc.message) }
}
function poll(tries) {
  clearTimeout(pollTimer)
  pollTimer = setTimeout(async () => {
    await loadSync()
    if (agent.value && agent.value.request_pending && tries < 60) return poll(tries + 1)
    waiting.value = false
    notice.value = ""
    await load()
    const result = agent.value && agent.value.last_result
    if (!result || result.action !== "apply") return
    if (result.status === "ok" || result.status === "noop") notice.value = t(result.status === "ok" ? "rs_result_ok" : "rs_result_noop")
    else error.value = t("rs_result_" + result.status).replace("{step}", result.step || "").replace("{code}", result.code || "")
  }, 2000)
}
async function refreshAgent() {
  try { await api("/api/radius-sync/refresh", { method: "POST", body: "{}" }); waiting.value = true; poll(0) }
  catch (exc) { error.value = errorText(exc.message) }
}
onBeforeUnmount(() => clearTimeout(pollTimer))

function openAdd() { notice.value = ""; error.value = ""; panel.value = { mode: "add", row: null, key: ++panelKey } }
function choose(row, mode) { notice.value = ""; error.value = ""; panel.value = { mode, row, key: ++panelKey } }
// the form saved: close it, reload, and carry on into the activation review when the Owner asked for it
async function onSaved(info) {
  panel.value = null
  notice.value = info.message || ""
  error.value = ""
  await load()
  if (info.review) await openReview()
  if (info.partial) error.value = info.partial
  if (info.radiusPending) pendingPrompt.value = true
  if (info.message) notify(info.message)
  if (info.activating) { notice.value = t("rs_agent_waiting"); waiting.value = true; poll(0) }
}

// Delete starts with a look at what depends on the record (changes nothing); the dialog says what the deletion would do before anything is done
async function askDelete(row) {
  error.value = ""
  notice.value = ""
  try { delDialog.value = { row, plan: await api("/api/ras/" + row.source + "/" + row.id + "/delete-plan"), busy: false } }
  catch (exc) { error.value = errorText(exc.message) + " " + t("ras_delPlanFailed") }
}
async function confirmDelete() {
  const { row } = delDialog.value
  delDialog.value.busy = true
  try {
    const result = await api("/api/ras/" + row.source + "/" + row.id, { method: "DELETE" })
    notice.value = row.name + ": " + (result.removed ? t("ras_removed") : result.kept ? t("ras_keptDisabled") : (result.status || t("remove")))
    if (panel.value && panel.value.row && panel.value.row.id === row.id) panel.value = null
    delDialog.value = null
    await load()
    if (result.radius_activation && result.radius_activation.requested) { waiting.value = true; poll(0) }
  } catch (exc) { delDialog.value = null; error.value = errorText(exc.message) }
}
async function disableInstead() {
  const { row } = delDialog.value
  delDialog.value.busy = true
  try {
    await api("/api/ras/" + row.source + "/" + row.id, { method: "POST", body: JSON.stringify({ status: "disabled" }) })
    notice.value = row.name + ": " + t("ras_disabledDone")
    delDialog.value = null
    await load()
  } catch (exc) { delDialog.value = null; error.value = errorText(exc.message) }
}
const planLines = computed(() => {
  if (!delDialog.value) return []
  const plan = delDialog.value.plan
  const lines = []
  for (const blocker of plan.blockers) {
    const names = blocker.kind === "open_sessions" && plan.affected.length ? " (" + plan.affected.join(", ") + (blocker.count > plan.affected.length ? ", …" : "") + ")" : ""
    const key = blocker.kind === "open_sessions" ? "ras_delBlockedSessions" : blocker.kind === "wireguard_peers" ? "ras_delBlockedPeers" : "ras_delBlockedAssignments"
    lines.push({ tone: "error", text: t(key).replace("{n}", String(blocker.count)).replace("{names}", names) })
  }
  if (plan.kept.length && !plan.blockers.length) {                  // while it is blocked the only advice is to wait or switch it off
    const what = plan.kept.map((item) => t("ras_keep_" + item.kind).replace("{n}", String(item.count))).join(", ")
    lines.push({ tone: "notice", text: t("ras_delKept").replace("{what}", what) })
  }
  if (!plan.blockers.length && !plan.kept.length) lines.push({ tone: "plain", text: t("ras_delRemove") })
  if (plan.radius && ["active", "pending", "error"].includes(plan.radius.state)) lines.push({ tone: "notice", text: t("rs_delRadius").replace("{state}", t(stateKey(plan.radius))) })
  return lines
})
onMounted(async () => { await loadMe(); await load() })
</script>

<template>
  <header class="ras-head">
    <span class="spacer" />
    <RestartFreeRadius v-if="isOwner()" />
    <button v-if="mayAdd" class="primary" type="button" data-action="add" @click="openAdd"><Icon name="plus" :size="14" />{{ t('rf_add') }}</button>
  </header>
  <p v-if="error" class="error" role="alert"><Icon name="alert" :size="16" />{{ error }}</p>
  <p v-else-if="notice" class="alert" role="status"><Icon name="info" :size="16" />{{ notice }}</p>
  <p v-if="isOwner() && agent && !agent.installed" class="notice" data-agent="missing"><Icon name="alert" :size="16" />{{ t('rs_agent_missing') }}</p>
  <p v-else-if="isOwner() && agent" class="hint ras-agent" data-agent="ready"><Icon name="info" :size="12" /> {{ t('rs_agent_ready').replace('{fr}', agent.freeradius_active ? 'active' : 'inactive').replace('{when}', agentWhen) }}
    <button class="quiet" type="button" data-action="radius-refresh" :disabled="waiting" @click="refreshAgent">{{ t('rs_refresh') }}</button></p>
  <div v-if="isOwner() && summary" class="ras-summary" :class="summary.state" role="status" :data-summary="summary.state">
    <Icon :name="summary.state === 'in_sync' ? 'check' : 'alert'" :size="16" />
    <div class="ras-summary-body">
      <b>{{ summaryTitle }}</b>
      <ul v-if="summary.attention.length" class="plain-list" data-summary="reasons"><li v-for="code in summary.attention" :key="code">{{ t('rs_sum_' + code) }}</li></ul>
    </div>
    <span class="ras-summary-actions">
      <button v-if="summary.pending || summary.attention.length" class="quiet" type="button" data-action="radius-review" @click="openReview()">{{ t('rs_act_review') }}</button>
      <button class="quiet" type="button" data-action="radius-all" :disabled="waiting" @click="openReview([], [], true)">{{ t('rs_sync_all') }}</button>
    </span>
  </div>
  <p v-if="isOwner() && agent && agent.request_stale" class="notice"><Icon name="alert" :size="16" />{{ t('rs_agent_stale') }}</p>
  <p v-if="pendingPrompt" class="notice" data-prompt="pending"><Icon name="alert" :size="16" />{{ t('rs_pending_after_edit') }}
    <button type="button" class="quiet" data-action="radius-review" @click="pendingPrompt = false; openReview()">{{ t('rs_act_review') }}</button></p>

  <RasForm v-if="panel" :key="panel.key" :mode="panel.mode" :row="panel.row" :families="families" @close="panel = null" @saved="onSaved" @delete="askDelete" @edit="(row) => choose(row, 'edit')" @notice="(text) => { notice = text }" />

  <div v-if="!loaded" class="card"><div class="skeleton" style="width: 40%; margin-bottom: 10px" /><div class="skeleton" /></div>
  <div v-else-if="!items.length" class="empty"><b>{{ t('empty') }}</b></div>
  <div v-else class="ras-list table-wrap" data-block="ras-list" tabindex="0" :aria-label="t('ras')">
    <table class="ras-table">
      <caption class="sr-only">{{ t('ras') }}</caption>
      <thead>
        <tr>
          <th>{{ t('rf_colName') }}</th><th>{{ t('rf_colAddress') }}</th><th>{{ t('rf_colFamily') }}</th><th>{{ t('rf_colStatus') }}</th><th>{{ t('rf_colKick') }}</th><th>{{ t('rs_col') }}</th><th class="act"></th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="row in items" :key="row.source + row.id" :class="{ selected: panel && panel.row && panel.row.id === row.id }" :data-ras="row.name">
          <td data-col="name" :data-label="t('rf_colName')"><b>{{ row.name }}</b></td>
          <td data-col="address" :data-label="t('rf_colAddress')"><bdi class="tech">{{ addressOf(row) }}</bdi></td>
          <td data-col="family" :data-label="t('rf_colFamily')"><span class="chip" :title="row.kind">{{ familyName(row) }}</span></td>
          <td data-col="status" :data-label="t('rf_colStatus')"><StatusPill :state="row.status" /></td>
          <td data-col="kick" :data-label="t('rf_colKick')">
            <template v-if="kickOf(row).kind === 'radius'"><span class="chip">{{ t('rf_kickRadius').replace('{port}', String(kickOf(row).port)) }}</span><span v-if="!kickOf(row).saved" class="hint"> {{ t('rf_default') }}</span><span v-if="kickOf(row).detect" class="chip"> {{ t('rf_detect') }}</span></template>
            <template v-else-if="kickOf(row).kind === 'api'"><span class="chip">{{ t('rf_kickApi') }}</span> <StatusPill :state="kickOf(row).state" :label="kickOf(row).label" /><span v-if="kickOf(row).detect" class="chip"> {{ t('rf_detect') }}</span></template>
            <template v-else-if="kickOf(row).kind === 'login'"><StatusPill :state="kickOf(row).saved ? 'ok' : 'not_configured'" :label="kickOf(row).saved ? t('rf_loginSaved') : t('rf_noLogin')" /></template>
            <span v-else class="muted">{{ t('rf_inWg') }}</span>
          </td>
          <td data-col="radius" :data-label="t('rs_col')">
            <div v-if="radiusOf(row)" class="ras-radius">
              <StatusPill :state="toneOf(radiusOf(row), row)" :label="t(stateKey(radiusOf(row), row))" :title="staticTitle(radiusOf(row)) || packetsText(radiusOf(row))" />
              <span v-if="radiusOf(row).state === 'static_mismatch'" class="hint" style="display: block" data-hint="static-mismatch">{{ t('rs_static_mismatch_hint').replace('{name}', radiusOf(row).static.name) }}</span>
              <span v-for="code in radiusOf(row).errors" :key="code" class="hint" style="display: block">{{ errorLine(code) }}</span>
              <span v-if="isOwner() && agent" class="ras-radius-actions">
                <button v-if="radiusOf(row).state === 'saved'" class="quiet" type="button" data-action="radius-prepare" @click="openReview([row.id])">{{ t('rs_act_prepare') }}</button>
                <button v-if="canAdopt(radiusOf(row))" class="quiet" type="button" data-action="radius-adopt" @click="openReview([row.id])">{{ t('rs_act_adopt') }}</button>
                <button v-if="radiusOf(row).state === 'pending'" class="quiet" type="button" data-action="radius-review" @click="openReview()">{{ t('rs_act_review') }}</button>
                <button v-if="radiusOf(row).state === 'pending' && ['add', 'adopt'].includes(radiusOf(row).change)" class="quiet" type="button" data-action="radius-withdraw" @click="withdraw(row)">{{ t('rs_act_withdraw') }}</button>
                <button v-if="radiusOf(row).state === 'active'" class="quiet danger-text" type="button" data-action="radius-remove" @click="openReview([], [row.id])">{{ t('rs_act_remove') }}</button>
              </span>
            </div>
            <span v-else class="muted">—</span>
          </td>
          <td data-col="actions" class="act">
            <span class="ras-actions">
              <button class="quiet" type="button" data-action="view" @click="choose(row, 'view')"><Icon name="eye" :size="14" />{{ t('act_view') }}</button>
              <button v-if="mayEdit(row) || mayStatus(row)" class="quiet" type="button" data-action="edit" @click="choose(row, 'edit')"><Icon name="edit" :size="14" />{{ t('edit') }}</button>
              <button v-if="mayDelete(row)" class="quiet danger-text" type="button" data-action="delete" @click="askDelete(row)"><Icon name="trash" :size="14" />{{ t('act_delete') }}</button>
            </span>
          </td>
        </tr>
      </tbody>
    </table>
  </div>

  <section v-if="isOwner() && radiusSync && radiusSync.orphans.length" class="card" data-card="orphans">
    <div class="card-head">{{ t('rs_orphans') }}</div>
    <p v-for="orphan in radiusSync.orphans" :key="orphan.id"><b>{{ orphan.name }}</b> <bdi class="tech">{{ orphan.address }}</bdi></p>
    <button type="button" class="primary" data-action="radius-review" @click="openReview()">{{ t('rs_act_review') }}</button>
  </section>

  <ConfirmDialog v-if="review" :title="t('rs_review_title')" :confirm-label="t('rs_activate')" :danger="false" :busy="review.busy"
    :confirm-disabled="!review.plan.can_apply || !confirmed" @cancel="closeReview" @confirm="activate">
    <p data-review="lead">{{ t('rs_review_lead') }}</p>
    <p v-if="!review.plan.agent_installed" class="notice" data-review="no-agent"><Icon name="alert" :size="16" />{{ t('rs_no_agent') }}</p>
    <p v-for="problem in review.plan.errors" :key="problem.id + problem.code" class="error" data-review="error"><Icon name="alert" :size="16" /><span><b>{{ t('rs_err').replace('{name}', problem.name) }}</b> — {{ errorLine(problem.code) }}</span></p>
    <p v-if="!review.plan.changes.length && !review.plan.errors.length" data-review="nothing">{{ t('rs_nothing') }}</p>
    <template v-if="review.plan.changes.length">
      <h3>{{ t('rs_changes') }}</h3>
      <ul class="plain-list" data-review="changes">
        <li v-for="change in review.plan.changes" :key="change.id + change.action">
          <b>{{ change.name }}</b> <bdi class="tech">{{ change.address }}</bdi> — {{ t('rs_action_' + change.action) }}<span v-if="change.fields && change.fields.length"> ({{ change.fields.map((field) => t('rs_field_' + field)).join(', ') }})</span>
          <span v-if="change.action === 'adopt'" class="hint" style="display: block" data-review="adopt">{{ t('rs_adopt_note').replace('{name}', change.name).replace('{static}', change.static_name || '').replace('{ip}', change.address) }} {{ change.secret_matches ? t('rs_adopt_secret_same') : '' }}</span>
          <span v-if="change.blocked" class="hint" style="display: block">{{ t('rs_blocked_open').replace('{n}', String(change.blocked.count)) }}</span>
        </li>
      </ul>
    </template>
    <template v-if="review.plan.firewall.length">
      <h3>{{ t('rs_firewall') }}</h3>
      <ul class="plain-list" data-review="firewall"><li v-for="rule in review.plan.firewall" :key="rule.action + rule.address">{{ t(rule.action === 'allow' ? 'rs_fw_allow' : 'rs_fw_revoke').replace('{ip}', rule.address) }}</li></ul>
    </template>
    <p v-if="preservedStatic.length" class="hint" data-review="preserved">{{ t('rs_preserved').replace('{ips}', preservedStatic.join(', ')) }}</p>
    <p v-for="warning in review.plan.warnings" :key="warning.id + warning.code" class="notice" data-review="warning"><Icon name="alert" :size="16" />{{ warnText(warning) }}</p>
    <p v-if="review.plan.router_must_match.length" class="notice" data-review="router"><Icon name="alert" :size="16" />{{ t('rs_router_must').replace('{names}', review.plan.router_must_match.join(', ')) }}</p>
    <details><summary>{{ t('rs_preview') }}</summary><pre class="tech" dir="ltr" data-review="preview">{{ review.plan.config_preview }}</pre></details>
    <label v-if="review.plan.can_apply" class="check"><input v-model="confirmed" type="checkbox" data-field="confirm-radius" /> {{ t('rs_confirm_check') }}</label>
  </ConfirmDialog>

  <ConfirmDialog v-if="delDialog" :title="t('ras_delTitle')" :confirm-label="delDialog.plan.outcome === 'disable' ? t('ras_delKeepOff') : t('ras_delConfirm')"
    :extra-label="delDialog.plan.outcome === 'blocked' && delDialog.plan.can_disable && mayStatus(delDialog.row) ? t('ras_delDisable') : ''"
    :confirm-disabled="delDialog.plan.outcome === 'blocked'" :busy="delDialog.busy" @cancel="delDialog = null" @confirm="confirmDelete" @extra="disableInstead">
    <dl>
      <dt>{{ t('ras_name') }}</dt><dd><b>{{ delDialog.plan.name }}</b></dd>
      <dt>{{ t('kind') }}</dt><dd>{{ kindLabel(delDialog.plan.kind) }}</dd>
      <template v-if="delDialog.plan.identity.radius_source_address"><dt>{{ t('ras_radiusSource') }}</dt><dd><bdi class="tech">{{ delDialog.plan.identity.radius_source_address }}</bdi></dd></template>
      <template v-if="delDialog.plan.identity.management_address"><dt>{{ t('ras_managementAddress') }}</dt><dd><bdi class="tech">{{ delDialog.plan.identity.management_address }}</bdi></dd></template>
      <template v-if="delDialog.plan.identity.endpoint"><dt>{{ t('endpoint') }}</dt><dd><bdi class="tech">{{ delDialog.plan.identity.endpoint }}</bdi></dd></template>
      <dt>{{ t('status') }}</dt><dd>{{ delDialog.plan.status }}</dd>
    </dl>
    <p v-for="(line, index) in planLines" :key="index" :class="line.tone === 'plain' ? '' : line.tone"><Icon v-if="line.tone !== 'plain'" name="alert" :size="16" />{{ line.text }}</p>
  </ConfirmDialog>
</template>

<style scoped>
.ras-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; margin-block-end: 8px; }
/* a button is one line by default; the restart label ("Restart FreeRADIUS - all RAS") is longer than a 320px screen's header, so it wraps instead of pushing the page 18px sideways */
.ras-head :deep(button) { white-space: normal; max-width: 100%; text-align: center; }          /* :deep, because the restart button is rendered by a child component */
.ras-agent { margin: 0 0 8px; }
.ras-summary { display: flex; flex-wrap: wrap; align-items: flex-start; gap: 6px 10px; padding: 8px 12px; margin-block-end: 10px; border: 1px solid var(--line); border-radius: 8px; background: var(--surface-2); }
.ras-summary.attention { border-color: var(--bad, #b3261e); }
.ras-summary.pending { border-color: var(--accent, #3b6ea8); }
.ras-summary-body { flex: 1 1 220px; min-width: 0; }
.ras-summary-body ul { margin: 4px 0 0; padding-inline-start: 18px; }
.ras-summary-actions { display: inline-flex; flex-wrap: wrap; gap: 2px; }
.ras-list { margin-block-end: 12px; }
.ras-table { width: 100%; border-collapse: collapse; font-size: 14px; }
.ras-table th { text-align: start; font-size: 12.5px; font-weight: 600; color: var(--ink-3); padding: 7px 10px; border-bottom: 1px solid var(--line); white-space: nowrap; background: var(--surface-2); }
.ras-table td { padding: 6px 10px; border-bottom: 1px solid var(--line); vertical-align: middle; }
.ras-table td[data-col="name"], .ras-table td[data-col="address"] { white-space: nowrap; }
.ras-table tbody tr:last-child td { border-bottom: 0; }
.ras-table tr.selected { background: var(--accent-soft); }
.ras-table .act { text-align: end; white-space: nowrap; }
.ras-actions { display: inline-flex; gap: 2px; flex-wrap: nowrap; }
.ras-radius { display: flex; flex-wrap: wrap; align-items: center; gap: 2px 8px; }
.ras-radius-actions { display: inline-flex; flex-wrap: wrap; gap: 2px; }
/* a status pill is one line by default; "Active - static FreeRADIUS entry (not managed here)" is 313px in a 270px cell on a 320px phone, so it wraps inside the cell (tried live on the production data: page overflow 18px -> 0) */
.ras-radius .pill { max-width: 100%; white-space: normal; height: auto; min-height: 23px; line-height: 1.4; padding-block: 2px; }
@media (max-width: 900px) {
  .ras-table th, .ras-table td { padding: 4px 7px; }
  .ras-radius { min-width: 130px; }
}
</style>
