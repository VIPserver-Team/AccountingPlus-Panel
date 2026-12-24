<script setup>
// Install Sanaei (One-Click) in one compact dialog: the Iran server, its tunnels (each a destination, a type and a Distance), the Sanaei subdomain and protocols. One preview, one approval, and
// AccountingPlus then installs, configures and verifies everything by itself (backend: POST /api/tunnels/servers/{id}/one-click). Traffic uses the lowest Distance whose real path
// passes its checks and moves to the next by itself; the status table shows what each tunnel is doing. Nothing here is a new engine: the Tunnel Manager's own records and engines do
// the work. The per-tunnel actions (test, disable, edit, remove) stay available, folded away.
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { isOwner, post, say, watchJob } from "../manage"
import JobPanel from "./JobPanel.vue"
import Modal from "./Modal.vue"
import ServerQuickAdd from "./ServerQuickAdd.vue"
import { PROTOCOLS, TLS_PROTOCOLS, domainProblem, fill, localProblems, oneClickBody, oneClickKey, protocolState, rowComplete, rowProblem } from "../sanaeiSetup"

const props = defineProps({ server: { type: Object, required: true }, servers: { type: Array, required: true } })
const emit = defineEmits(["close", "changed"])

const ADD = "__add__"
const sourceId = props.server.id                       // the Iran server this dialog was opened for; it never changes
const info = ref(null)
const domainInfo = ref(null)             // the recorded domain, certificate and renewal state (GET .../domain)
const tunnels = ref([])                  // this source's tunnels (not removed), with their live state
const engines = ref([])                  // supported tunnel types (state "available")
const rows = ref([])                     // the group: { key, exit_id, engine, distance }
const form = reactive({ domain: "", email: "", protocols: [...PROTOCOLS], install_source: "" })
// Where Sanaei comes from: the verified copy kept on this AccountingPlus server (sent over SSH; the server never reaches GitHub) or the official GitHub installer.
const localCopy = ref(null)
const fetching = ref("")
async function loadLocalCopy() {
  try { localCopy.value = await api("/api/sanaei/local-copy") } catch { localCopy.value = null }
  if (!form.install_source) form.install_source = localCopy.value && localCopy.value.arches.length ? "local" : "github"
}
async function fetchLocalCopy() {
  fetching.value = "running"
  try {
    const started = await post("/api/sanaei/local-copy/fetch")
    const job = await watchJob(started.id, () => {}, () => gone)
    fetching.value = job.state === "succeeded" && job.result && job.result.ok ? "" : (job.result && job.result.reason) || job.error || "failed"
  } catch (exc) { fetching.value = exc.message || "failed" }
  await loadLocalCopy()
  if (localCopy.value && localCopy.value.arches.length) form.install_source = "local"
}
const plan = ref(null)
const planned = ref("")                  // the exact request the preview was made for
const allowed = ref(false)               // the one permission for every server that still needs it
const job = ref(null)
const adding = ref("")                   // "source" or a row key while a server is being added here
const error = ref("")
const notice = ref("")
const busy = ref(false)
let gone = false
let seq = 0
let timer = null

const owner = computed(() => isOwner())
const serverOf = (id) => props.servers.find((item) => item.id === id)
const src = computed(() => serverOf(sourceId) || props.server)
const exitChoices = computed(() => props.servers.filter((item) => item.id !== sourceId && item.role !== "source"))
const newRow = (distance) => ({ key: ++seq, exit_id: "", engine: "", distance })
const nextDistance = () => rows.value.reduce((high, r) => Math.max(high, Number(r.distance) || 0), 0) + 1
const existingFor = (r) => tunnels.value.find((x) => x.exit.id === r.exit_id && x.engine === r.engine)
const problemOf = (r, index) => rowProblem(r, index, rows.value)
const typeName = (id) => (engines.value.find((e) => e.id === id) || {}).name || id

// ---- loading and live status
async function load() {
  error.value = ""
  try {
    const [setup, domain, all, kinds] = await Promise.all([api("/api/tunnels/servers/" + sourceId + "/setup"), api("/api/tunnels/servers/" + sourceId + "/domain"),
                                                            api("/api/tunnels"), api("/api/tunnels/engines"), loadLocalCopy()])
    info.value = setup
    domainInfo.value = domain
    tunnels.value = all.items.filter((x) => x.source.id === sourceId && x.state !== "removed")
    engines.value = kinds.items.filter((x) => x.state === "available")
    form.domain = (setup.requested && setup.requested.domain) || domain.domain || ""      // what the Owner asked for last time, else the certificate's domain
    form.protocols = setup.protocols.length ? [...setup.protocols] : [...PROTOCOLS]
    const current = [...tunnels.value].sort((a, b) => a.distance - b.distance || a.name.localeCompare(b.name))
    rows.value = current.length ? current.map((x) => ({ key: ++seq, exit_id: x.exit.id, engine: x.engine, distance: x.distance })) : [newRow(1)]
    plan.value = null
  } catch (exc) { error.value = say(exc) }
}
async function refreshStatus() {
  if (busy.value || gone) return
  try {
    const [setup, all, domain] = await Promise.all([api("/api/tunnels/servers/" + sourceId + "/setup"), api("/api/tunnels"), api("/api/tunnels/servers/" + sourceId + "/domain")])
    info.value = setup
    domainInfo.value = domain
    tunnels.value = all.items.filter((x) => x.source.id === sourceId && x.state !== "removed")
  } catch { /* the next tick tries again */ }
}
onMounted(() => { load(); timer = setInterval(refreshStatus, 15000) })
onBeforeUnmount(() => { gone = true; clearInterval(timer) })

// ---- the rows
const addRow = () => { rows.value.push(newRow(nextDistance())) }
function dropRow(index) { rows.value.splice(index, 1); if (!rows.value.length) rows.value = [newRow(1)] }
function pickExit(row, value) { if (value === ADD) { adding.value = row.key; row.exit_id = "" } else row.exit_id = value }
async function added(server) {
  const where = adding.value
  adding.value = ""
  emit("changed")                                                              // the page's server list reloads; the new server is then in both selects
  await nextTick()
  const row = rows.value.find((r) => r.key === where)
  if (row) row.exit_id = server.id
}

// ---- preview and the one approval
const problems = computed(() => localProblems(form))
const domainBad = computed(() => domainProblem(form.domain))
const rowBad = computed(() => rows.value.some((r, i) => (r.exit_id || r.engine) && problemOf(r, i)))     // an empty row is ignored; a started one must be complete and valid
const currentKey = computed(() => sourceId + oneClickKey(form, rows.value))
const previewCurrent = computed(() => !!plan.value && planned.value === currentKey.value)
const needsAllow = computed(() => (plan.value ? plan.value.needs_approval : []))
const canRun = computed(() => previewCurrent.value && !plan.value.blockers.length && !problems.value.length && !rowBad.value && (!needsAllow.value.length || allowed.value) && !busy.value && owner.value)
watch(currentKey, () => { allowed.value = false })
async function preview() {
  error.value = ""
  notice.value = ""
  const key = currentKey.value
  try {
    plan.value = await post("/api/tunnels/servers/" + sourceId + "/one-click/preview", oneClickBody(form, rows.value))
    planned.value = key
    allowed.value = false
  } catch (exc) { error.value = say(exc) }
}
async function run() {
  if (!canRun.value) return
  error.value = ""
  notice.value = ""
  busy.value = true
  try {
    const started = await post("/api/tunnels/servers/" + sourceId + "/one-click", oneClickBody(form, rows.value, needsAllow.value))
    job.value = started
    const final = await watchJob(started.id, (update) => { job.value = update }, () => gone)
    emit("changed")
    await load()
    if (final.state === "succeeded") notice.value = t("m_done")
  } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}

// ---- words
const setupWord = { ready: "s_stateReady", partial: "s_statePartial", failed: "s_stateFailed", interrupted: "s_stateInterrupted", running: "s_stateRunning", new: "m_setupNew" }
const DETAILS = { not_needed: "s_notNeeded", "no tunnel": "s_d_noTunnel", "no inbound": "s_d_noInbound", "installed and registered": "s_d_installed", "no active firewall": "v_fwNone", firewall_unchecked: "v_fwUnchecked" }
function explain(code) {
  const text = String(code || "")
  if (!text) return ""
  if (text.startsWith("unexpected_")) return t("e_unexpected_error")
  const known = errorText(text)
  if (known !== text) return known
  if (text.startsWith("xray_")) return t("e_xray_error")
  return text
}
function detailText(item) {
  const text = String(item.detail || "")
  if (item.status === "failed" || item.status === "blocked") {
    if (item.step === "verify") return text.split("; ").map((part) => { const [name, code] = part.split(": "); return code ? name + ": " + explain(code) : explain(part) }).join(" · ")
    return explain(text)
  }
  if (DETAILS[text]) return t(DETAILS[text])
  let m
  if ((m = text.match(/^(?:ufw|iptables): tcp (.+) allowed$/))) return fill(t("v_fwOpened"), { ports: m[1] })
  if ((m = text.match(/^adopted (.+)$/))) return fill(t("s_d_adopted"), { name: m[1] })
  if ((m = text.match(/^port (\d+) present$/))) return fill(t("s_d_present"), { port: m[1] })
  if ((m = text.match(/^port (\d+) created$/))) return fill(t("s_d_created"), { port: m[1] })
  if ((m = text.match(/^port (\d+) moved to TLS$/))) return fill(t("s_d_moved"), { port: m[1] })
  if ((m = text.match(/^(\S+) · (\d+) days(?: · renewal (tested|unproven))?/))) return fill(t("s_d_domain"), { domain: m[1], days: m[2] }) + (m[3] ? " · " + t(m[3] === "tested" ? "s_d_renewalTested" : "s_d_renewalUnproven") : "")
  if ((m = text.match(/^xray (\S+) · (\d+) inbound\(s\) verified$/))) return fill(t("s_d_verified"), { state: m[1], n: m[2] })
  if ((m = text.match(/^(\d+) inbound\(s\) leave through the tunnel · exit (.*)$/))) return fill(t("s_d_routed"), { n: m[1], ip: m[2] })
  return text
}
const unfinished = computed(() => !busy.value && !!info.value && ["partial", "failed", "interrupted"].includes(info.value.state))
const certRenewal = computed(() => {
  const r = domainInfo.value && domainInfo.value.renewal
  return r === "scheduled" ? t("m_renewScheduled") : r === "unproven" ? t("m_renewUnproven") : r === "failed" ? t("m_renewFailed") : "—"
})
const certError = computed(() => (domainInfo.value && domainInfo.value.last_error ? explain(domainInfo.value.last_error) : ""))
const certStage = computed(() => {                                              // the failed stage of the last run that concerns the certificate, as its Owner-facing label
  const steps = (info.value && info.value.steps) || []
  const bad = steps.find((x) => ["domain", "certificate", "firewall:certificate"].includes(x.step) && (x.status === "blocked" || x.status === "failed"))
  return bad ? stageLabel(bad.step) : ""
})
const verifiedNow = computed(() => ((info.value && info.value.protocol_states) || []).filter((x) => x.state === "verified").map((x) => x.protocol))
const lastErrorText = computed(() => {
  const [step, ...rest] = String((info.value && info.value.last_error) || "").split(": ")
  return rest.length ? detailText({ step, status: "failed", detail: rest.join(": ") }) : step
})
const stageLabel = (step) => {
  const whole = t("s_st_" + String(step).replace(":", "_"))                       // "firewall:certificate" has its own words; "inbound:vless" is the stage and the protocol
  if (!whole.startsWith("s_st_")) return whole
  const [base, rest] = String(step).split(":")
  return t("s_st_" + base) + (rest ? " · " + rest : "")
}
const result = computed(() => (job.value && job.value.result && job.value.result.setup ? job.value.result : null))
const stages = computed(() => (result.value && result.value.setup.steps ? result.value.setup.steps.filter((x) => x.step !== "request" && !x.step.startsWith("protocol:")) : []))
const blockerText = (b) => explain(b.code)
const planAction = (row) => fill(t("s_act_" + row.action), { port: row.port === null || row.port === undefined ? (row.action === "create" ? "" : "?") : (row.action === "create" ? fill(t("s_portAt"), { port: row.port }) : row.port) })
const protocolRows = computed(() => {
  const known = (result.value ? result.value.setup.protocol_states : info.value && info.value.protocol_states) || []
  return form.protocols.map((name) => {
    const entry = known.find((x) => x.protocol === name)
    return { name, state: protocolState(entry, busy.value), reason: busy.value ? "" : (entry && entry.state !== "verified" ? entry.reason : "") }
  })
})
// the live picture of each tunnel: role (from the traffic view), ping health (the counters of its real-path checks) and whether Sanaei traffic is on it
const statusRows = computed(() => {
  const traffic = (info.value && info.value.traffic) || { tunnels: [], active_id: null }
  const byId = Object.fromEntries(traffic.tunnels.map((x) => [x.id, x]))
  return [...tunnels.value].sort((a, b) => a.distance - b.distance || a.name.localeCompare(b.name)).map((x) => {
    const view = byId[x.id]
    const role = view ? view.role : (x.state === "stopped" ? "idle" : x.path === "up" ? "standby" : "down")
    return { tunnel: x, role: x.state === "stopped" ? "idle" : role, carried: !!view && view.role === "active" }
  })
})
const pingText = (x) => (x.path === "up" ? t("s_pathUp") + (x.fail_streak ? " · " + fill(t("s_streakFail"), { n: x.fail_streak, max: x.fail_threshold }) : "")
                                         : t("s_pathDown") + (x.ok_streak ? " · " + fill(t("s_streakOk"), { n: x.ok_streak, max: x.recover_threshold }) : ""))
const resultWord = { ready: "s_runReady", partial: "s_runPartial", failed: "s_runFailed" }
</script>

<template>
  <Modal :title="fill(t('v_installTitle'), { name: src.name })" wide @close="emit('close')">
  <div class="stack oc" data-form="oneclick">
    <p class="muted oc-hint">{{ t('v_installLead') }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-else-if="notice" class="muted" role="status">{{ notice }}</p>

    <form class="stack" @submit.prevent="run">
      <!-- 1. the Iran server: the one this dialog was opened for -->
      <p class="oc-source" data-block="source" data-field="source"><b>{{ t('v_iranServer') }}</b> · {{ src.name }} <bdi class="muted">{{ src.host }}</bdi></p>

      <!-- 2. the tunnels -->
      <fieldset class="oc-card" data-block="tunnels">
        <legend>{{ t('s_tunnelsTitle') }}</legend>
        <ul class="oc-list" data-list="rows">
          <li v-for="(r, index) in rows" :key="r.key" class="oc-row oc-entry" :data-entry="index">
            <select :value="r.exit_id" data-field="tunnel-exit" @change="pickExit(r, $event.target.value)">
              <option value="">{{ t('s_pickDestination') }}</option>
              <option v-for="s in exitChoices" :key="s.id" :value="s.id">{{ s.name }} ({{ s.host }})</option>
              <option v-if="owner" :value="ADD">{{ t('s_addServerOpt') }}</option>
            </select>
            <select v-model="r.engine" data-field="tunnel-engine">
              <option value="">{{ t('s_pickType') }}</option>
              <option v-for="e in engines" :key="e.id" :value="e.id">{{ e.name }}</option>
            </select>
            <label class="oc-distance">{{ t('s_colDistance') }}<input v-model.number="r.distance" type="number" min="1" max="1000" data-field="tunnel-distance" /></label>
            <button class="quiet" type="button" :title="t('m_remove')" data-action="entry-remove" @click="dropRow(index)">×</button>
            <small v-if="problemOf(r, index) && (r.exit_id || r.engine) && problemOf(r, index) !== 'm_entryIncomplete'" class="error oc-hint-row">{{ problemOf(r, index) === 'entry_duplicate' ? t('m_entryDuplicate') : explain(problemOf(r, index)) }}</small>
            <small v-else-if="rowComplete(r) && existingFor(r)" class="muted oc-hint-row">{{ t('s_act_' + (existingFor(r).state === 'ready' ? 'reuse' : 'repair') + '_tunnel') }}</small>
            <ServerQuickAdd v-if="adding === r.key" role="exit" class="oc-hint-row" @added="added" @cancel="adding = ''" />
          </li>
        </ul>
        <div class="row">
          <button class="quiet" type="button" data-action="add-tunnel" @click="addRow">{{ t('s_addTunnel') }}</button>
        </div>
        <p class="muted oc-hint">{{ rows.some(rowComplete) ? t('s_distanceHint') : t('v_leaveEmpty') }}</p>
      </fieldset>

      <!-- 3. Sanaei: the subdomain; the protocols are on by default and only change under Advanced -->
      <fieldset class="oc-card" data-block="sanaei">
        <legend>Sanaei</legend>
        <label>{{ t('s_subdomain') }}<input v-model.trim="form.domain" dir="ltr" maxlength="253" :placeholder="t('s_domainExample')" :aria-invalid="!!domainBad" data-field="domain" /></label>
        <p class="muted oc-hint">{{ t('s_domainHint') }}</p>
        <div class="oc-source" role="radiogroup" :aria-label="t('sx_source')" data-block="install-source">
          <span class="oc-source-title">{{ t('sx_source') }}</span>
          <label class="inline"><input v-model="form.install_source" type="radio" value="local" data-source="local" :disabled="!localCopy || !localCopy.arches.length" />
            {{ t('sx_local') }} <small v-if="localCopy" class="muted" dir="ltr">v{{ localCopy.version }} · {{ localCopy.arches.join(', ') || '—' }}</small></label>
          <label class="inline"><input v-model="form.install_source" type="radio" value="github" data-source="github" /> {{ t('sx_github') }}</label>
          <p v-if="localCopy && !localCopy.arches.length" class="muted oc-hint" data-block="no-local-copy">{{ t('sx_noLocal') }}
            <button v-if="isOwner()" type="button" class="quiet" data-action="fetch-local-copy" :disabled="fetching === 'running'" @click="fetchLocalCopy">{{ fetching === 'running' ? t('sx_fetching') : t('sx_fetch') }}</button></p>
          <p v-if="fetching && fetching !== 'running'" class="error oc-hint" role="alert">{{ errorText(fetching) }}</p>
          <p class="muted oc-hint">{{ form.install_source === 'local' ? t('sx_localHint') : t('sx_githubHint') }}</p>
        </div>
        <details class="oc-more"><summary>{{ t('v_advanced') }}</summary>
          <div class="row">
            <label v-for="name in PROTOCOLS" :key="name" class="inline"><input v-model="form.protocols" type="checkbox" :value="name" :data-protocol="name" /> {{ name }}<small v-if="TLS_PROTOCOLS.includes(name)" class="muted"> · {{ t('s_requiresDomain') }}</small></label>
          </div>
          <label>{{ t('m_acmeEmail') }}<input v-model.trim="form.email" dir="ltr" type="email" maxlength="128" /></label>
        </details>
        <ul v-if="problems.length" class="oc-problems" data-block="local-problems">
          <li v-for="b in problems" :key="b.code" class="oc-need" :data-code="b.code">{{ blockerText(b) }}</li>
        </ul>
      </fieldset>

      <p v-if="!previewCurrent && !problems.length" class="muted oc-hint" data-block="preview-first">{{ plan ? t('s_previewStale') : t('s_previewFirst') }}</p>
    </form>

    <!-- the one preview -->
    <div v-if="plan" class="stack oc-plan" data-step="setup-plan" :data-current="previewCurrent">
      <h3>{{ t('s_previewTitle') }}</h3>
      <table class="view"><tbody>
        <tr data-row="servers"><th>{{ t('s_serversTitle') }}</th><td><ul class="oc-plain">
          <li v-for="s in plan.servers" :key="s.id" :data-server="s.name"><b>{{ s.name }}</b> <bdi class="muted">{{ s.host }}</bdi> <small :class="s.approved ? 'muted' : 'oc-warn'">{{ s.approved ? t('s_allowedAlready') : t('s_needsAllow') }}</small></li></ul></td></tr>
        <tr data-row="tunnels"><th>{{ t('s_tunnelsTitle') }}</th><td>
          <ul v-if="plan.tunnels.length" class="oc-plain">
            <li v-for="x in plan.tunnels" :key="x.exit.id + x.engine" :data-plan-tunnel="x.exit.name + '/' + x.engine"><b>{{ x.exit.name }}</b> · {{ typeName(x.engine) }} · {{ t('s_colDistance') }} {{ x.distance }}
              <small class="muted"> — {{ t('s_act_' + x.action + '_tunnel') }}</small></li></ul>
          <template v-else>{{ t('s_noTunnelsDirect') }}</template></td></tr>
        <tr data-row="domain"><th>{{ t('s_domainRow') }}</th><td><bdi data-field="plan-domain">{{ plan.sanaei.domain || t('s_domainNone') }}</bdi>
          <span v-if="plan.sanaei.domain" class="muted"> ({{ t(plan.sanaei.domain_source === 'entered' ? 's_domainEntered' : 's_domainRemembered') }})</span></td></tr>
        <tr v-if="plan.sanaei.dns" data-row="dns"><th>{{ t('s_dnsRow') }}</th><td>
          <template v-if="plan.sanaei.dns.ok">{{ fill(t('s_dnsOk'), { domain: plan.sanaei.domain, found: plan.sanaei.dns.addresses.join(', '), server: plan.source.name }) }}</template>
          <template v-else>{{ fill(t('s_dnsFound'), { found: plan.sanaei.dns.addresses.join(', ') || '—', server: plan.source.name, expected: plan.sanaei.dns.expected }) }}</template></td></tr>
        <tr data-row="certificate"><th>{{ t('s_certRow') }}</th><td>
          <template v-if="plan.sanaei.certificate.action === 'none'">{{ t('s_certNone') }}</template>
          <template v-else-if="plan.sanaei.certificate.action === 'reuse'">{{ fill(t('s_certReuse'), { domain: plan.sanaei.certificate.domain, days: plan.sanaei.certificate.days_left }) }}</template>
          <template v-else>{{ fill(t('s_certIssue'), { domain: plan.sanaei.certificate.domain }) }}</template></td></tr>
        <tr data-row="panel"><th>{{ t('s_panelRow') }}</th><td>{{ plan.sanaei.panel.action === 'adopt' ? fill(t('s_panelAdopt'), { name: plan.sanaei.panel.name }) : t('s_panelInstall') }}</td></tr>
        <tr data-row="protocols"><th>{{ t('s_protocolsRow') }}</th><td><ul class="oc-plain">
          <li v-for="row in plan.sanaei.protocol_plan" :key="row.protocol" :data-protocol-plan="row.protocol"><b>{{ row.protocol }}</b>: {{ planAction(row) }}</li></ul></td></tr>
      </tbody></table>
      <template v-if="plan.blockers.length">
        <b>{{ t('s_blockersTitle') }}</b>
        <ul class="oc-plain" data-block="plan-blockers"><li v-for="b in plan.blockers" :key="b.code + JSON.stringify(b.detail)" class="error" :data-code="b.code">{{ blockerText(b) }}<bdi v-if="b.detail && b.detail.process" class="muted"> · {{ b.detail.process }}</bdi>
          <small v-if="b.detail && b.detail.found" class="muted"> {{ fill(t('s_dnsFound'), { found: b.detail.found, server: b.detail.server, expected: b.detail.expected }) }}</small></li></ul>
      </template>
      <p v-else class="ok" data-block="plan-clear">{{ t('s_noBlockers') }}</p>
      <template v-if="plan.warnings.length">
        <b>{{ t('s_warningsTitle') }}</b>
        <ul class="oc-plain" data-block="plan-warnings"><li v-for="b in plan.warnings" :key="b.code" class="muted" :data-code="b.code">{{ blockerText(b) }}<bdi v-if="b.detail && b.detail.process" class="muted"> · {{ b.detail.process }}</bdi></li></ul>
      </template>
      <label v-if="plan.needs_approval.length && !plan.blockers.length" class="inline oc-allow" data-block="allow">
        <input v-model="allowed" type="checkbox" data-field="allow-servers" /> {{ fill(t('s_allowServers'), { servers: plan.needs_approval.join(', ') }) }}</label>
    </div>

    <!-- what is happening, live -->
    <div v-if="statusRows.length" class="stack" data-step="tunnel-status">
      <b>{{ t('s_statusTitle') }}</b>
      <table class="view oc-status" data-list="status">
        <thead><tr><th>{{ t('s_colDestination') }}</th><th>{{ t('s_colType') }}</th><th>{{ t('s_colDistance') }}</th><th>{{ t('s_colPing') }}</th><th>{{ t('s_colRole') }}</th></tr></thead>
        <tbody>
          <tr v-for="row in statusRows" :key="row.tunnel.id" :data-tunnel-status="row.tunnel.name" :data-role="row.role">
            <td><b>{{ row.tunnel.exit.name }}</b><br /><small class="muted">{{ row.tunnel.name }}</small></td>
            <td>{{ typeName(row.tunnel.engine) }}</td>
            <td>{{ row.tunnel.distance }}</td>
            <td><span :data-path="row.tunnel.path">{{ pingText(row.tunnel) }}</span><bdi v-if="row.tunnel.observed_exit_ip" class="muted"> {{ row.tunnel.observed_exit_ip }}</bdi></td>
            <td><b :data-role-badge="row.role">{{ t('s_role_' + row.role) }}</b><small class="muted oc-sub">{{ t('s_forwarding') }}: {{ row.carried ? t('s_forwardingYes') : t('s_forwardingNo') }}</small></td>
          </tr>
        </tbody>
      </table>
    </div>

    <div v-if="domainInfo && domainInfo.configured" class="stack" data-step="certificate-state">
      <b>{{ t('s_certBlockTitle') }}</b>
      <table class="view"><tbody>
        <tr><th>{{ t('s_certDomain') }}</th><td><bdi data-field="cert-domain">{{ domainInfo.domain }}</bdi></td></tr>
        <tr><th>{{ t('s_certDns') }}</th><td><bdi>{{ (domainInfo.dns_addresses || []).join(", ") || "—" }}</bdi></td></tr>
        <tr><th>{{ t('s_certCert') }}</th><td data-field="cert-state">{{ domainInfo.not_after ? fill(t('s_certValid'), { days: domainInfo.days_left }) : t('s_certNotYet') }}<small v-if="domainInfo.issuer" class="muted"> · {{ fill(t('s_certIssuer'), { issuer: domainInfo.issuer.replace(/^.*CN\s*=\s*/, '') }) }}</small></td></tr>
        <tr><th>{{ t('s_certRenewal') }}</th><td data-field="cert-renewal" :data-renewal="domainInfo.renewal">{{ certRenewal }}</td></tr>
        <tr v-if="certStage && certError"><th>{{ t('s_certStage') }}</th><td>{{ certStage }}</td></tr>
        <tr v-if="certError"><th>{{ t('s_certNext') }}</th><td class="error" data-field="cert-error">{{ certError }}</td></tr>
      </tbody></table>
    </div>

    <div v-if="unfinished" class="stack oc-resume" data-step="resume">
      <p class="oc-hint">{{ t('s_resumeLead') }}</p>
      <div class="row"><button class="primary" type="button" :disabled="problems.length > 0 || rowBad || !owner" data-action="resume-setup" @click="preview">{{ t('s_resumeGo') }}</button></div>
    </div>

    <div v-if="(info && info.configured) || result || busy" class="stack" data-step="protocol-states">
      <b>{{ t('s_sanaeiReadiness') }}</b>
      <p v-if="info && info.configured" data-step="setup-state">
        <b :data-state="info.state">{{ t(setupWord[info.state] || 'm_setupNew') }}</b>
        · {{ t('s_ps_verified') }}: <bdi>{{ verifiedNow.join(", ") || "—" }}</bdi>
        <span v-if="info.last_error" class="error"> · {{ lastErrorText }}</span>
      </p>
      <ul class="oc-plain"><li v-for="row in protocolRows" :key="row.name" :data-protocol-state="row.name">
        <b>{{ row.name }}</b> <span class="oc-state-badge" :data-state="row.state">{{ t('s_ps_' + row.state) }}</span>
        <small v-if="row.reason" class="muted"> {{ explain(row.reason) }}</small></li></ul>
    </div>

    <JobPanel :job="job" />
    <p v-if="job && job.state === 'failed' && !result" class="error" role="alert" data-block="setup-refused">{{ explain(job.error) }}</p>
    <div v-if="result" class="stack" data-step="setup-result">
      <b data-block="result-state" :data-state="result.state">{{ t(resultWord[result.state] || 's_runFailed') }}</b>
      <table class="view" data-step="tunnel-results"><tbody>
        <tr v-for="x in result.tunnels" :key="x.destination + x.engine" :data-result-tunnel="x.destination + '/' + x.engine">
          <th>{{ x.destination }} · {{ typeName(x.engine) }} · {{ x.distance }}</th>
          <td><b :data-status="x.ok ? 'ok' : 'failed'">{{ x.ok ? t('s_ok') : t('s_failed') }}</b> <bdi class="muted">{{ x.ok ? x.observed_exit_ip : explain(x.reason) }}</bdi></td></tr>
      </tbody></table>
      <p v-if="result.setup.state === 'skipped'" class="error" data-block="setup-skipped">{{ t('s_skipped_setup') }}</p>
      <table v-if="stages.length" class="view" data-step="setup-stages"><tbody>
        <tr v-for="item in stages" :key="item.step"><th>{{ stageLabel(item.step) }}</th>
          <td><b :data-status="item.status">{{ t('s_' + item.status) }}</b> <bdi class="muted">{{ detailText(item) }}</bdi></td></tr>
      </tbody></table>
    </div>

  </div>
  <template #footer>
    <button class="quiet" type="button" @click="emit('close')">{{ t('m_close') }}</button>
    <span class="spacer" />
    <button class="quiet" type="button" :disabled="busy || problems.length > 0 || rowBad || !owner" data-action="preview-setup" @click="preview">{{ t('m_preview') }}</button>
    <button class="primary" type="button" :disabled="!canRun" data-action="run-setup" @click="run">{{ t('s_confirmInstall') }}</button>
  </template>
  </Modal>
</template>

<style scoped>
.oc-source { margin: 0; }
.oc-card { border: 1px solid var(--line); border-radius: var(--radius-sm); padding: 10px 12px; display: grid; gap: 10px; min-width: 0; }
.oc-card > legend { font-weight: 600; padding-inline: 6px; }
.oc-list { list-style: none; margin: 0; padding: 0; display: grid; border: 1px solid var(--line); border-radius: var(--radius-sm); }
.oc-row { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 10px; padding: 8px 12px; border-block-end: 1px solid var(--line); min-width: 0; }
.oc-row:last-child { border-block-end: 0; }
.oc-name { display: grid; gap: 2px; overflow-wrap: anywhere; }
.oc-name small { display: block; }
.oc-state { white-space: nowrap; }
.oc-actions { display: inline-flex; flex-wrap: wrap; gap: 6px; margin-inline-start: auto; }
.oc-edit { flex-basis: 100%; display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: end; }
.oc-err { flex-basis: 100%; margin: 0; }
.oc-entry select { flex: 1 1 180px; min-width: 0; }
.oc-distance { display: flex; flex-direction: column; gap: 2px; width: 90px; font-size: 0.85em; }
.oc-distance input { width: 100%; }
.oc-hint-row { flex-basis: 100%; }
.oc-more { padding-block: 2px; }
.oc-hint { margin: 0; font-size: 0.9em; }
.oc-plain { list-style: none; margin: 0; padding: 0; display: grid; gap: 4px; }
.oc-plain small { display: block; }
.oc-problems { list-style: none; margin: 0; padding: 0; display: grid; gap: 4px; }
.oc-warn, .oc-need { color: var(--warn, #d8a94a); }
.oc-resume { padding: 8px 10px; border: 1px solid var(--line); border-radius: var(--radius-sm); }
.oc-allow { padding: 8px 10px; border: 1px solid var(--line); border-radius: var(--radius-sm); }
.oc-status { width: 100%; }
.oc-status bdi { margin-inline-start: 6px; }
.oc-sub { display: block; }
.oc-status th, .oc-status td { text-align: start; vertical-align: top; }
.oc-state-badge { font-weight: 600; }
.oc-state-badge[data-state=verified], [data-role-badge=active] { color: var(--ok, #3fb68b); }
.oc-state-badge[data-state=failed], [data-role-badge=down] { color: var(--danger, #e5736d); }
.oc-state-badge[data-state=pending], .oc-state-badge[data-state=configured], [data-role-badge=standby] { color: var(--warn, #d8a94a); }
@media (max-width: 640px) { .oc-actions { margin-inline-start: 0; width: 100%; } .oc-state { white-space: normal; } .oc-status { display: block; overflow-x: auto; } }
</style>
