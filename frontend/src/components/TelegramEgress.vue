<script setup>
// Telegram -> Emergency VPN (Owner only). Every control calls the real /api/telegram/egress endpoints and shows what the backend answered; nothing is simulated.
// Two backends exist in the field: one with the named-profile catalog (GET /api/telegram/egress/profiles) and an older one with a single WireGuard
// profile. With the older one this component shows an honest "staged" notice and the previous single-profile screen, so nothing breaks while the backend catches up.
import { computed, onBeforeUnmount, onMounted, ref } from "vue"
import { api } from "../api"
import { formatStamp } from "../format"
import { errorText, t } from "../i18n"
import { post } from "../manage"
import { notify } from "../notify"
import { catalogMissing, connectWaitMs, eligiblePeers, isRetired, joinRetired, latestResult, methodState, moved, policyBody, summary, testBodies, testRecovering, waitForTunnel, waitForTunnelGone, withEnabled, withoutRetired } from "../telegramEgress"
import ConfirmDialog from "./ConfirmDialog.vue"
import Modal from "./Modal.vue"
import EgressProfileForm from "./EgressProfileForm.vue"
import StatusPill from "./StatusPill.vue"
import TelegramEgressLegacy from "./TelegramEgressLegacy.vue"

const view = ref(null)               // GET /api/telegram/egress
const catalog = ref(undefined)       // undefined: loading; null: the backend has no catalog (staged); array: the profiles
const loadError = ref("")
const error = ref("")
const busy = ref("")
const order = ref([])
const probes = ref({})
const dialog = ref(null)             // { kind, item } while the profile dialog is open
const wgPeers = ref([])
const wgGroups = ref([])
const wgServers = ref([])
const modeAutomatic = ref(true)
const modePreferred = ref("")
const confirming = ref(null)         // the catalog item whose deletion awaits an answer
const chooser = ref(false)           // the "what do you want to add" dialog
const choose = async (kind) => { chooser.value = false; await openDialog(kind) }

const pathText = (id) => t("tgv_p_" + id)
const codeText = (code) => { const text = t("tgv_e_" + code); return text.startsWith("tgv_e_") ? code : text }
const stateText = (state) => { const text = t("tgv_t_" + state); return text.startsWith("tgv_t_") ? state : text }
const detailOf = (check) => [check.http_status ? "HTTP " + check.http_status : "", check.tls || "", check.connect_ms != null ? check.connect_ms + " ms" : "", check.addresses?.length ? check.addresses.join(", ") : ""].filter(Boolean).join(" · ")
const shown = (id) => probes.value[id] || view.value?.methods?.[id]?.test || view.value?.methods?.[id]?.check
const items = computed(() => (catalog.value || []).filter((item) => !isRetired(item.method)))          // L2TP profiles the backend may still hold are not shown or offered
const retiredProfiles = computed(() => (catalog.value || []).filter((item) => isRetired(item.method)).length)
const shownOrder = computed(() => withoutRetired(order.value))
const policyDirty = computed(() => view.value && JSON.stringify(order.value.map((i) => ({ id: i.id, enabled: !!i.enabled }))) !== JSON.stringify(view.value.policy))
// a backend may report a formerly manual policy as { automatic: false, preferred: null } (schema 55 clears retired pins): the mode then needs a new selection, and the screen says so
const currentMode = computed(() => view.value?.connection_mode || { automatic: true, preferred: null })
const modeLabel = computed(() => {
  const { automatic, preferred } = currentMode.value
  if (automatic) return t("em_modeIsAuto")
  if (!preferred || isRetired(preferred)) return t("em_modeNeedsSelection")
  return t("em_modeIsManual").replace("{method}", pathText(preferred))
})
const modeDirty = computed(() => view.value && (modeAutomatic.value !== currentMode.value.automatic || (modePreferred.value || null) !== (currentMode.value.preferred || null)))
const manualWithoutMethod = computed(() => !modeAutomatic.value && !modePreferred.value)
const lastFailure = computed(() => (view.value?.failures || [])[0] || null)
const configured = (id) => id === "direct" || !!view.value?.methods?.[id]?.profile
const tunnelOf = (method) => view.value?.methods?.[method]?.tunnel?.state || "disabled"

function fill(next) {
  view.value = next
  order.value = next.policy.map((item) => ({ ...item }))
  const mode = next.connection_mode || { automatic: true, preferred: null }          // an older backend has no connection_mode at all
  modeAutomatic.value = !!mode.automatic
  modePreferred.value = isRetired(mode.preferred) ? "" : mode.preferred || ""
}

async function loadCatalog() {
  try { catalog.value = (await api("/api/telegram/egress/profiles")).items }
  catch (exc) { if (catalogMissing(exc)) catalog.value = null; else { catalog.value = catalog.value ?? []; error.value = errorText(exc.message) } }
}
async function load() {
  loadError.value = ""
  try { fill(await api("/api/telegram/egress")) } catch (exc) { loadError.value = exc.message; view.value = null; return }
  await loadCatalog()
}

async function act(kind, work, done) {
  if (busy.value) return
  busy.value = kind
  error.value = ""
  try {
    const out = await work()
    if (done) notify(typeof done === "function" ? done(out) : done, "ok")
    return out
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = "" }
}

// ---- priority, switches and mode
const move = (index, step) => { order.value = joinRetired(moved(shownOrder.value, index, step), order.value) }
const savePolicy = () => act("policy", async () => { fill(await post("/api/telegram/egress/policy", policyBody(order.value))) }, t("em_policySaved"))
const saveMode = () => act("mode", async () => {
  if (manualWithoutMethod.value) throw new Error("invalid_preferred_method")
  fill(await post("/api/telegram/egress/mode", { automatic: modeAutomatic.value, preferred: modePreferred.value || null }))
}, t("em_modeSaved"))

// ---- what Connect, Disconnect and Test actually did
// The backend answers Connect at once with the tunnel still "disabled"; the helper reports "up" or "error" a few seconds later. This panel waits for that report, then checks Telegram
// THROUGH the tunnel, and says what it found. It never calls a profile "connected" because a request was accepted.
const result = ref(null)             // { name, method, action, phase: enable|tunnel|probe|off|working|done, outcome?, code?, detail?, state?, recovered? }
let runId = 0                        // a newer Connect/Disconnect/Test ends the waiting of an older one
const reading = () => api("/api/telegram/egress")
const track = (next) => { view.value = next }       // a poll refreshes the status only; unsaved edits in the priority table stay as they are
const fmt = (key, vars = {}) => Object.entries(vars).reduce((text, [name, value]) => text.replaceAll("{" + name + "}", value), t(key))
const whyText = (code) => { const known = t("tgv_e_" + code); return known.startsWith("tgv_e_") ? errorText(code) : known }
const finish = (extra) => { result.value = { ...result.value, phase: "done", ...extra }; notify(resultText(result.value), GOOD.includes(extra.outcome) ? "ok" : "error") }
const GOOD = ["connected", "disconnected", "test_ok"]
function resultText(r) {
  const base = { name: r.name, method: pathText(r.method), why: r.code ? whyText(r.code) : "", detail: r.detail || "", state: r.state ? stateText(r.state) : "", wait: connectWaitMs(r.method) / 1000 }
  if (r.phase !== "done") return fmt({ enable: "em_res_enable", tunnel: "em_res_tunnel", probe: "em_res_probe", off: "em_res_off", working: "em_res_test_working" }[r.phase], base)
  return fmt("em_res_" + r.outcome, base) + (r.recovered ? " " + t("em_res_recovered") : "")
}

async function connect(item) {
  if (busy.value) return
  const method = item.method
  const before = view.value?.methods?.[method]?.tunnel || null
  const mine = ++runId
  const stale = () => mine !== runId
  error.value = ""
  result.value = { name: item.name, method, action: "connect", phase: "enable" }
  busy.value = "connect:" + item.id
  try {
    fill(await post(`/api/telegram/egress/profiles/${item.id}/select`, { enabled: true }))
    await loadCatalog()
  } catch (exc) { error.value = errorText(exc.message); result.value = null; return } finally { busy.value = "" }
  result.value = { ...result.value, phase: "tunnel" }
  const waited = await waitForTunnel({ read: reading, method, before, timeoutMs: connectWaitMs(method), isCancelled: stale, onTick: track })
  if (stale()) return
  if (waited.state === "up") {
    result.value = { ...result.value, phase: "probe" }
    try {
      const out = await post("/api/telegram/egress/test", { method })
      probes.value = { ...probes.value, ...out.results }
      fill(out.status)
      const probe = out.results[method]
      finish(probe?.ok ? { outcome: "connected", detail: detailOf(probe) } : { outcome: "unreachable", code: probe?.error || "failed" })
    } catch (exc) { finish({ outcome: "unreachable", code: exc.message }) }
  } else if (waited.state === "error") finish({ outcome: "failed", code: waited.error || "setup_failed" })
  else if (waited.state === "timeout") finish({ outcome: "timeout", state: tunnelOf(method) })
  else finish({ outcome: "off_early" })
}

async function disconnect(item) {
  if (busy.value) return
  const method = item.method
  const mine = ++runId
  error.value = ""
  result.value = { name: item.name, method, action: "disconnect", phase: "off" }
  busy.value = "disconnect:" + item.id
  try { fill(await post("/api/telegram/egress/policy", policyBody(withEnabled(order.value, method, false)))) }
  catch (exc) { error.value = errorText(exc.message); result.value = null; return } finally { busy.value = "" }
  const gone = await waitForTunnelGone({ read: reading, method, onTick: track })
  if (mine !== runId) return
  finish(gone.gone ? { outcome: "disconnected" } : { outcome: "still_up", state: gone.state })
}

function showTest(out, name, method) {
  probes.value = { ...probes.value, ...out.results }
  fill(out.status)
  const probe = out.results[method]
  const recovered = !!out.recovered
  if (probe?.ok) finish({ outcome: "test_ok", detail: detailOf(probe), recovered })
  else finish({ outcome: "test_bad", code: probe?.error || "failed", recovered })
}
const testPrevious = (method) => view.value?.methods?.[method]?.test?.at || ""
async function testProfile(item) {
  if (busy.value) return
  const method = item.method
  const mine = ++runId
  error.value = ""
  busy.value = "test:" + item.id
  result.value = { name: item.name, method, action: "test", phase: "working" }
  try {
    if (!item.selected) { fill(await post(`/api/telegram/egress/profiles/${item.id}/select`, { enabled: false })); await loadCatalog() }
    const out = await testRecovering({ run: () => post("/api/telegram/egress/test", { method }), read: reading, method, previousAt: testPrevious(method) })
    if (mine !== runId) return
    if (!out) finish({ outcome: "no_result" }); else showTest(out, item.name, method)
  } catch (exc) { error.value = errorText(exc.message); result.value = null } finally { busy.value = "" }
}

// the priority table's own Test buttons
const testResultText = (method, result) => result.ok ? t("em_testOk").replace("{method}", pathText(method)) : t("em_testBad").replace("{method}", pathText(method)).replace("{why}", codeText(result.error || "failed"))
const runTest = (method) => act("test:" + (method || "all"), async () => {
  if (!method) {
    probes.value = {}
    for (const body of testBodies(order.value, configured)) {
      const out = await post("/api/telegram/egress/test", body)
      probes.value = { ...probes.value, ...out.results }
      fill(out.status)
    }
    notify(t("em_testAllDone"), "ok")
    return
  }
  const out = await testRecovering({ run: () => post("/api/telegram/egress/test", { method }), read: reading, method, previousAt: testPrevious(method) })
  if (!out) { error.value = t("em_res_no_result"); return }
  probes.value = { ...probes.value, ...out.results }
  fill(out.status)
  if (out.results[method]) notify(testResultText(method, out.results[method]), out.results[method].ok ? "ok" : "error")
})

// ---- profiles
async function openDialog(kind, item = null) {
  error.value = ""
  if (kind === "managed") {
    try {
      const [peers, groups, servers] = await Promise.all([api("/api/wireguard/peers"), api("/api/wireguard/groups").catch(() => ({ items: [] })), api("/api/wireguard/servers").catch(() => ({ items: [] }))])
      wgPeers.value = eligiblePeers(peers.items)
      wgGroups.value = groups.items || []
      wgServers.value = servers.items || []
    } catch (exc) { error.value = errorText(exc.message); return }
  }
  dialog.value = { kind, item }
}
async function saved(out) {
  const name = out?.name || ""
  dialog.value = null
  await loadCatalog()
  try { fill(await api("/api/telegram/egress")) } catch { /* the list below still shows what was saved */ }
  notify(t("em_savedMsg").replace("{name}", name), "ok")
}
const remove = (item) => act("delete:" + item.id, async () => {
  confirming.value = null
  const out = await api(`/api/telegram/egress/profiles/${item.id}`, { method: "DELETE" })
  catalog.value = out.items
  fill(await api("/api/telegram/egress"))
}, t("em_removedMsg"))
const stateOf = (item) => (item.selected ? methodState(item.method, view.value) : "none")
// The newest thing the panel knows about a profile's method, in one line under its state.
const lastLine = (item) => {
  if (!item.selected) return ""
  const last = latestResult(view.value, probes.value, item.method)
  if (!last) return ""
  return last.ok ? t("em_last_ok").replace("{detail}", detailOf(last.detail)) : t("em_last_bad").replace("{why}", codeText(last.error))
}
// Failures the saved profile did not cause (the server's helper stands in the way): explained once, with who has to act.
const HOST_NOTICES = ["helper_permission"]
const hostNotices = computed(() => {
  const codes = []
  for (const item of items.value) {
    const last = item.selected ? latestResult(view.value, probes.value, item.method) : null
    if (last && !last.ok && HOST_NOTICES.includes(last.error) && !codes.includes(last.error)) codes.push(last.error)
  }
  return codes
})

onMounted(load)
onBeforeUnmount(() => { runId += 1 })          // leaving the page ends any waiting for a tunnel
</script>

<template>
  <section class="card" data-testid="telegram-egress">
    <p v-if="loadError" class="error" role="alert">{{ loadError === 'permission' ? t('tg_forbidden') : errorText(loadError) }}</p>
    <p v-else-if="!view || catalog === undefined" class="hint">{{ t('loading') }}</p>

    <!-- an older backend: say so, and keep the previous single-profile screen working -->
    <template v-else-if="catalog === null">
      <div class="card-head">{{ t('em_title') }}</div>
      <div class="notice" role="status" data-testid="egress-staged"><b>{{ t('em_stagedTitle') }}</b><br />{{ t('em_staged') }}</div>
      <TelegramEgressLegacy />
    </template>

    <template v-else>
      <div class="card-head">{{ t('em_title') }}<span class="spacer" />
        <StatusPill :state="view.active_path === 'none' ? 'error' : view.active_path === shownOrder.find((p) => p.enabled)?.id ? 'ok' : 'warning'" :label="t('em_activePath') + ': ' + pathText(view.active_path)" /></div>
      <p class="hint">{{ t('em_lead') }}</p>
      <p v-if="error" class="error" role="alert" data-testid="egress-error">{{ error }}</p>
      <p v-if="!view.helper.running" class="notice" data-testid="egress-helper-down">{{ t('tgv_helperDown') }}</p>
      <p v-if="view.kill_switch" class="error">{{ t('tgv_killOn') }}</p>

      <!-- what is happening now -->
      <table class="view" data-testid="egress-status"><tbody>
        <tr><th>{{ t('em_activePath') }}</th><td data-field="active-path">{{ pathText(view.active_path) }}</td></tr>
        <tr><th>{{ t('em_connMode') }}</th><td data-field="mode-text">{{ modeLabel }}</td></tr>
        <tr><th>{{ t('tg_state') }}</th><td>{{ t('tgv_s_' + view.situation) }}</td></tr>
        <tr><th>{{ t('tgx_lastOk') }}</th><td><bdi>{{ view.last_ok_at ? formatStamp(view.last_ok_at) + ' · ' + pathText(view.last_ok_path) : t('tg_never') }}</bdi></td></tr>
        <tr><th>{{ t('em_lastFail') }}</th><td data-field="last-failure"><template v-if="lastFailure"><bdi>{{ formatStamp(lastFailure.at) }}</bdi> · {{ pathText(lastFailure.path) }} · {{ codeText(lastFailure.error) }}</template><span v-else class="muted">{{ t('em_noFailure') }}</span></td></tr>
        <tr v-if="view.last_switch"><th>{{ t('tgx_lastSwitch') }}</th><td><bdi>{{ formatStamp(view.last_switch.at) }}</bdi> · {{ pathText(view.last_switch.from) }} → {{ pathText(view.last_switch.to) }}</td></tr>
        <tr><th>{{ t('em_outboundIp') }}</th><td class="muted" data-field="outbound-ip">{{ t('em_outboundIpNone') }}</td></tr>
      </tbody></table>

      <!-- the named profiles -->
      <h3>{{ t('em_profiles') }}</h3>
      <p class="hint">{{ t('em_profilesLead') }}</p>
      <div class="row" data-testid="egress-add">
        <button class="primary" type="button" :disabled="!!busy" data-action="add-profile" @click="chooser = true">{{ t('em_add') }}</button>
      </div>
      <!-- what the last Connect / Disconnect / Test really did, in the helper's and Telegram's own words -->
      <div v-if="result" class="eg-result" :class="result.phase !== 'done' || GOOD.includes(result.outcome) ? 'notice' : 'error'" role="status" aria-live="polite" data-testid="egress-result" :data-action="result.action" :data-phase="result.phase" :data-outcome="result.outcome || ''">
        <span>{{ resultText(result) }}</span>
        <button v-if="result.phase === 'done'" class="quiet" type="button" data-action="result-dismiss" @click="result = null">{{ t('em_res_dismiss') }}</button>
      </div>
      <div v-for="code in hostNotices" :key="code" class="notice" role="note" :data-testid="'egress-host-' + code" data-kind="server-action">
        <div><b>{{ t('em_host_title') }}</b><br />{{ t('em_host_' + code) }}</div>
      </div>
      <p v-if="retiredProfiles" class="hint" data-testid="egress-retired">{{ t('em_retiredNote').replace('{n}', String(retiredProfiles)) }}</p>
      <p v-if="!items.length" class="hint" data-testid="egress-empty">{{ t('em_noProfiles') }}</p>
      <div v-else class="table-wrap"><table class="list" data-testid="egress-profiles">
        <thead><tr><th>{{ t('em_colName') }}</th><th>{{ t('em_colType') }}</th><th>{{ t('em_colDetails') }}</th><th>{{ t('em_colState') }}</th><th>{{ t('em_colUpdated') }}</th><th /></tr></thead>
        <tbody>
          <tr v-for="item in items" :key="item.id" :data-profile="item.name" :class="{ on: item.selected }">
            <td><b>{{ item.name }}</b><span v-if="item.selected" class="chip" data-field="in-use">{{ t('em_inUse') }}</span></td>
            <td>{{ pathText(item.method) }}</td>
            <td dir="ltr"><bdi>{{ summary(item) }}</bdi></td>
            <td><StatusPill v-if="item.selected" :state="{ up: 'ok', waiting: 'pending', problem: 'error', off: 'disabled' }[stateOf(item)]" :label="t('em_st_' + stateOf(item))" /><span v-else class="muted">—</span>
              <small v-if="lastLine(item)" class="muted eg-last" data-field="last-result">{{ lastLine(item) }}</small></td>
            <td><bdi>{{ formatStamp(item.updated_at) }}</bdi></td>
            <td class="actions nowrap">
              <button v-if="item.selected && view.methods[item.method].enabled" class="quiet" type="button" :disabled="!!busy" data-action="disconnect" @click="disconnect(item)">{{ t('em_act_disconnect') }}</button>
              <button v-else class="primary" type="button" :disabled="!!busy" data-action="connect" @click="connect(item)">{{ t('em_act_connect') }}</button>
              <button class="quiet" type="button" :disabled="!!busy" data-action="test" @click="testProfile(item)">{{ busy === 'test:' + item.id ? t('tgx_testing') : item.selected ? t('em_act_test') : t('em_act_selectTest') }}</button>
              <button class="quiet" type="button" :disabled="!!busy" data-action="edit" @click="openDialog(item.method, item)">{{ t('em_act_edit') }}</button>
              <button v-if="item.method === 'wireguard'" class="quiet" type="button" :disabled="!!busy" data-action="replace" @click="openDialog('import', item)">{{ t('em_act_replace') }}</button>
              <button class="danger" type="button" :disabled="!!busy" data-action="delete" @click="confirming = item">{{ t('em_act_delete') }}</button>
            </td>
          </tr>
        </tbody>
      </table></div>
      <p class="hint">{{ t('em_stateNote') }}</p>

      <details class="card inner" open data-testid="egress-settings">
        <summary>{{ t('em_settingsTitle') }}</summary>
      <!-- Direct / WireGuard, automatic or manual -->
      <h3>{{ t('em_mode') }}</h3>
      <p class="hint">{{ t('em_modeLead') }}</p>
      <div class="row" data-testid="egress-mode">
        <label class="check"><input v-model="modeAutomatic" type="radio" :value="true" name="egress-mode" data-field="mode-auto" />{{ t('em_modeAuto') }}</label>
        <label class="check"><input v-model="modeAutomatic" type="radio" :value="false" name="egress-mode" data-field="mode-manual" />{{ t('em_modeManual') }}</label>
        <label>{{ t('em_preferred') }}
          <select v-model="modePreferred" data-field="preferred">
            <option v-if="modeAutomatic" value="">{{ t('em_preferredNone') }}</option>
            <option v-else value="" disabled>{{ t('em_preferred') }}…</option>
            <option v-for="item in shownOrder" :key="item.id" :value="item.id" :disabled="!item.enabled">{{ pathText(item.id) }}{{ item.enabled ? '' : ' (' + t('em_st_off') + ')' }}</option>
          </select>
        </label>
        <button class="primary" type="button" :disabled="!!busy || !modeDirty || manualWithoutMethod" data-action="egress-mode-save" @click="saveMode">{{ t('em_modeApply') }}</button>
      </div>
      <p v-if="manualWithoutMethod" class="hint">{{ t('em_manualNeedsMethod') }}</p>

      <!-- priority and switches -->
      <h3>{{ t('em_policyTitle') }}</h3>
      <p class="hint">{{ t('tgv_policyLead') }}</p>
      <div class="table-wrap"><table class="list dense" data-testid="egress-policy">
        <thead><tr><th>#</th><th>{{ t('tgx_colPath') }}</th><th>{{ t('tgv_use') }}</th><th>{{ t('tgv_tunnel') }}</th><th>{{ t('tgx_colResult') }}</th><th>{{ t('tgx_colDetail') }}</th><th /></tr></thead>
        <tbody>
          <tr v-for="(item, index) in shownOrder" :key="item.id" :data-method="item.id">
            <td class="nowrap"><button class="quiet" type="button" :aria-label="t('tgv_up')" :disabled="index === 0" @click="move(index, -1)">↑</button>
              <button class="quiet" type="button" :aria-label="t('tgv_down')" :disabled="index === shownOrder.length - 1" @click="move(index, 1)">↓</button> {{ index + 1 }}</td>
            <td>{{ pathText(item.id) }}<span v-if="view.active_path === item.id"> ●</span></td>
            <td><label class="check"><input v-model="item.enabled" type="checkbox" :disabled="!configured(item.id)" :aria-label="t('tgv_use') + ' ' + pathText(item.id)" /><span v-if="!configured(item.id)" class="muted">{{ t('em_methodNeedsProfile') }}</span></label></td>
            <td>{{ item.id === 'direct' ? '—' : stateText(tunnelOf(item.id)) + (view.methods[item.id].tunnel?.error ? ' · ' + codeText(view.methods[item.id].tunnel.error) : '') }}</td>
            <template v-if="shown(item.id)">
              <td><StatusPill :state="shown(item.id).ok ? 'ok' : 'failed'" :label="shown(item.id).ok ? t('tgx_ok') : t('tgx_bad')" /></td>
              <td>{{ shown(item.id).ok ? detailOf(shown(item.id)) : codeText(shown(item.id).error) }} <bdi class="muted">{{ formatStamp(shown(item.id).at) }}</bdi></td>
            </template>
            <template v-else><td colspan="2" class="muted">{{ t('tgx_unchecked') }}</td></template>
            <td><button class="quiet" type="button" :disabled="!!busy || !configured(item.id)" @click="runTest(item.id)">{{ busy === 'test:' + item.id ? t('tgx_testing') : t('tgv_test') }}</button></td>
          </tr>
        </tbody>
      </table></div>
      <div class="row">
        <button class="primary" type="button" :disabled="!!busy || !policyDirty" data-action="egress-policy-save" @click="savePolicy">{{ t('tgv_savePolicy') }}</button>
        <button class="quiet" type="button" :disabled="!!busy" @click="runTest('')">{{ busy === 'test:all' ? t('tgx_testing') : t('tgv_testAll') }}</button>
      </div>
      <p v-if="!shownOrder.some((i) => i.enabled && i.id === 'direct') && shownOrder.some((i) => i.enabled)" class="hint">{{ t('tgv_emergencyOnly') }}</p>
      <p class="hint">{{ t('tgv_rules') }}</p>

      </details>

      <h3>{{ t('tgx_failures') }}</h3>
      <div v-if="view.failures.length" class="table-wrap"><table class="list dense"><tbody>
        <tr v-for="(row, index) in view.failures" :key="index"><td><bdi>{{ formatStamp(row.at) }}</bdi></td><td>{{ pathText(row.path) }}</td><td>{{ codeText(row.error) }}</td></tr>
      </tbody></table></div>
      <p v-else class="hint">{{ t('tgx_noFailures') }}</p>

      <Modal v-if="chooser" :title="t('em_addTitle')" @close="chooser = false">
        <div class="eg-tiles" data-testid="egress-chooser">
          <button type="button" class="eg-tile" data-action="add-managed" @click="choose('managed')"><b>{{ t('em_addManaged') }}</b><span>{{ t('em_tileManaged') }}</span></button>
          <button type="button" class="eg-tile" data-action="add-import" @click="choose('import')"><b>{{ t('em_addImport') }}</b><span>{{ t('em_tileImport') }}</span></button>
        </div>
        <p class="hint"><button type="button" class="linklike" data-action="add-wireguard" @click="choose('wireguard')">{{ t('em_addWg') }}</button> · {{ t('em_tileWgManual') }}</p>
      </Modal>
      <EgressProfileForm v-if="dialog" :kind="dialog.kind" :item="dialog.item" :peers="wgPeers" :groups="wgGroups" :servers="wgServers" @close="dialog = null" @saved="saved" />
      <ConfirmDialog v-if="confirming" :title="t('em_deleteConfirm').replace('{name}', confirming.name)" :confirm-label="t('em_act_delete')" @cancel="confirming = null" @confirm="remove(confirming)" />
    </template>
  </section>
</template>

<style>
.eg-tiles { display: grid; gap: 10px; }
.eg-result { display: flex; flex-wrap: wrap; gap: 8px 14px; align-items: center; justify-content: space-between; }
.eg-last { display: block; margin-top: 4px; min-width: 15em; max-width: 28em; white-space: normal; }
.eg-tile { display: grid; gap: 4px; text-align: start; padding: 12px 14px; border: 1px solid var(--line, #3a4a66); border-radius: var(--radius-sm, 8px); background: transparent; color: inherit; cursor: pointer; }
.eg-tile:hover, .eg-tile:focus-visible { border-color: var(--accent, #38bdf8); }
.eg-tile span { font-size: 13.5px; color: var(--ink-3, #8a9ab8); }
.linklike { background: none; border: 0; padding: 0; color: var(--accent, #38bdf8); cursor: pointer; text-decoration: underline; font: inherit; }
details.advanced { border: 1px dashed var(--line, #3a4a66); border-radius: var(--radius-sm, 8px); padding: 8px 12px; }
details.advanced > summary { cursor: pointer; font-weight: 600; }
</style>
