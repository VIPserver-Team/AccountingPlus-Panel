<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from "vue"
import { useRoute, useRouter } from "vue-router"
import { api } from "../api"
import { bytes, duration, formatStamp, timeZone } from "../format"
import { errorText, t } from "../i18n"
import { can, isOwner, loadMe, post } from "../manage"
import { engineLabel } from "../services"
import { mergedPage } from "../sessionMerge"
import CheckGrid from "../components/CheckGrid.vue"
import ConfirmDialog from "../components/ConfirmDialog.vue"
import Icon from "../components/Icon.vue"
import StatusPill from "../components/StatusPill.vue"

const props = defineProps({ mode: { type: String, default: "online" } })
const route = useRoute()
const router = useRouter()
// the dashboard's numbers link here with ?isp=…&ras=…&protocol=… : the list is narrowed to exactly what that number counted. `ras` may name several routers (a comma list, IBSng's Ras Filter grid).
const filters = computed(() => ({ isp: String(route.query.isp || ""), ras: String(route.query.ras || ""), protocol: String(route.query.protocol || "") }))
const rasIds = computed(() => filters.value.ras.split(",").map((id) => id.trim()).filter(Boolean))
const filtered = computed(() => !!(filters.value.isp || rasIds.value.length || filters.value.protocol))
const matches = (item) => (!filters.value.isp || item.reseller_id === filters.value.isp) && (!rasIds.value.length || rasIds.value.includes(item.nas_id))
  && (!filters.value.protocol || (item.access_protocol || "unknown") === filters.value.protocol)
const filterWords = computed(() => {
  const first = (test) => items.value.find(test) || leases.value.find(test)
  const words = []
  if (filters.value.isp) words.push(t("db_filterIsp") + ": " + (first((i) => i.reseller_id === filters.value.isp)?.reseller_name || filters.value.isp))
  if (rasIds.value.length) words.push(t("db_filterRas") + ": " + rasIds.value.map((id) => rasChoices.value.find((row) => row.id === id)?.name || first((i) => i.nas_id === id)?.nas_name || id).join(", "))
  if (filters.value.protocol) words.push(t("db_filterProtocol") + ": " + filters.value.protocol)
  return words
})
const clearFilters = () => router.replace({ path: route.path })
// The same three filters as drop-downs (IBSng's ISP Filter, Ras Filter and protocol tabs). They live in the address, so a filtered list can be shared, the dashboard's links fill them, and the
// server (never the browser) narrows the list within what the administrator may see. Choices: the administrator's own ISPs and routers when the lists may be read, else what the list shows.
const ispList = ref([])
const nasList = ref([])
async function loadChoices() {
  const [isps, nases] = await Promise.allSettled([api("/api/resellers"), api("/api/nas")])
  ispList.value = isps.status === "fulfilled" ? (isps.value.items || []).map((row) => ({ id: row.id, name: row.name })) : []
  nasList.value = nases.status === "fulfilled" ? (nases.value.items || []).map((row) => ({ id: row.id, name: row.name })) : []
}
function choices(listed, idKey, nameKey, current) {
  const byId = new Map(listed.map((row) => [row.id, row.name]))
  for (const row of [...items.value, ...leases.value]) if (row[idKey] && !byId.has(row[idKey])) byId.set(row[idKey], row[nameKey] || row[idKey])
  for (const id of [].concat(current || [])) if (id && !byId.has(id)) byId.set(id, id)
  return [...byId].map(([id, name]) => ({ id, name })).sort((a, b) => String(a.name).localeCompare(String(b.name)))
}
const ispChoices = computed(() => choices(ispList.value, "reseller_id", "reseller_name", filters.value.isp))
const rasChoices = computed(() => choices(nasList.value, "nas_id", "nas_name", rasIds.value))
const rasOptions = computed(() => rasChoices.value.map((row) => ({ value: row.id, label: row.name })))
const PROTOCOLS = ["sstp", "l2tp", "openvpn", "ikev2", "unknown"]
function setFilter(key, value) {
  const next = { ...route.query }
  if (value) next[key] = value
  else delete next[key]
  router.replace({ path: route.path, query: next })
}
const items = ref([])
const families = ref([])                                   // WireGuard and proxy customers the latest read-only observation says are connected
const query = ref("")
const error = ref("")
const notice = ref("")
const loaded = ref(false)
const page = ref(1)
const pendingPage = ref(1)
const onlineTotal = ref(0)
const pendingTotal = ref(0)
const leases = ref([])
const pageSize = 20
let loadVersion = 0
let filterTimer = 0
const refreshSeconds = ref(15)       // Online Users follows the router by itself: an IKEv2 session first shows with no address and no counters (RouterOS sends them 20 s later) and is named by the monitor after that; a page that only loaded once kept showing that first view
let timer = 0

// Online Users lists only sessions the router really built. A lease (an Access-Accept no Accounting-Start has confirmed yet) is a reservation, not a connected
// customer: it is listed separately, below, with an honest status.
const isPending = (item) => props.mode === "online" && item.phase === "pending"
const named = (item) => item.username.toLowerCase().includes(query.value.trim().toLowerCase()) && matches(item)
const matched = computed(() => items.value.filter((item) => !isPending(item) && named(item)))
const pendingRows = computed(() => leases.value)
const count = computed(() => props.mode === "online" ? onlineTotal.value : matched.value.length)
const pages = computed(() => Math.max(1, Math.ceil(count.value / pageSize)))
const pendingPages = computed(() => Math.max(1, Math.ceil(pendingTotal.value / pageSize)))
const visible = computed(() => props.mode === "online" ? items.value
  : matched.value.slice((page.value - 1) * pageSize, page.value * pageSize))
const zone = computed(() => timeZone())

function total(item) {
  return Number(item.billed_in || 0) + Number(item.billed_out || 0)
}
// ONE router (or none) is the server's own filter, exactly as before. SEVERAL routers are read one by one and merged by sessionMerge.js (the API itself is unchanged).
async function phasePage(phase, at) {
  const base = { open_only: "true", include_pending: "true", isp: filters.value.isp, protocol: filters.value.protocol, q: query.value.trim(), phase }
  const read = (ras, number, size) => api(`/api/sessions?${new URLSearchParams({ ...base, ras, page_size: String(size), page: String(number) })}`)
  if (rasIds.value.length < 2) return read(rasIds.value[0] || "", at, pageSize)
  return mergedPage(rasIds.value.map((id) => (number, size) => read(id, number, size)), at, pageSize)
}
async function load() {
  error.value = ""
  const version = ++loadVersion
  try {
    if (props.mode === "online") {
      const [established, pending] = await Promise.all([phasePage("established", page.value), phasePage("pending", pendingPage.value)])
      if (version !== loadVersion) return
      items.value = established.items
      leases.value = pending.items
      onlineTotal.value = established.total
      pendingTotal.value = pending.total
      try { const found = await api("/api/presence/online"); if (version === loadVersion) families.value = found.items } catch { families.value = [] }
      if (page.value > pages.value) page.value = pages.value
      if (pendingPage.value > pendingPages.value) pendingPage.value = pendingPages.value
    } else {
      const history = await api("/api/sessions?open_only=false")
      if (version === loadVersion) items.value = history.items
      try { const found = await api("/api/presence/history?limit=200"); if (version === loadVersion) families.value = found.items } catch { families.value = [] }
    }
  } catch (exc) {
    if (version === loadVersion) error.value = exc.message
  } finally {
    if (version === loadVersion) loaded.value = true
  }
}
function schedule() {
  window.clearInterval(timer)
  timer = 0
  if (props.mode === "online" && Number(refreshSeconds.value) > 0) timer = window.setInterval(load, Number(refreshSeconds.value) * 1000)
}
// Disconnect asks first, names the one session, and then reports what really happened: the router removed it, it is waiting for the router's accounting stop,
// it had already ended, or the exact reason nothing was disconnected. One request per click; the server never tries a second method.
const asking = ref(null)                 // { item, busy }
const failure = ref("")
let settle = 0
function ask(item) {
  notice.value = ""
  failure.value = ""
  asking.value = { item, busy: false }
}
function outcomeText(body) {
  if (body.method === "radius") {
    if (!body.ok) return body.error_cause === 503 ? t("dc_nak_no_session") : t("dc_radius_nak")
    return body.closed ? t("dc_done_closed") : t("dc_radius_ack")
  }
  if (body.result === "already_closed") return t("dc_done_already")
  return body.closed ? t("dc_done_closed") : t("dc_done_pending")
}
async function disconnect() {
  const { item } = asking.value
  asking.value.busy = true
  try {
    const body = await api(`/api/sessions/${item.id}/disconnect`, { method: "POST", body: "{}" })
    notice.value = item.username + " — " + outcomeText(body)
    if (body.ok === false) { failure.value = notice.value; notice.value = "" }
    else if (body.pending_stop) { window.clearTimeout(settle); settle = window.setTimeout(load, 5000) }      // the router's stop usually arrives within seconds
  } catch (exc) { failure.value = item.username + " — " + errorText(exc.message) }
  asking.value = null
  await load()
}
// The Owner reviews one pending lease and may clear it. The server checks everything again at the moment of clearing (the lease, its state, the router's own list).
const reviewing = ref(null)              // { item, report, busy, failed }
const pendingNotice = ref("")
async function review(item) {
  pendingNotice.value = ""
  reviewing.value = { item, report: null, busy: true, failed: "" }
  try { reviewing.value.report = await api(`/api/sessions/${item.id}/lease`) }
  catch (exc) { reviewing.value.failed = errorText(exc.message) }
  reviewing.value.busy = false
}
async function clearLease() {
  const { item, report } = reviewing.value
  reviewing.value.busy = true
  try {
    const answer = await post(`/api/sessions/${item.id}/lease/clear`, { confirm: true, acct_session_id: item.acct_session_id || "", leased_at: item.leased_at || null })
    if (answer.ok) pendingNotice.value = item.username + " — " + t("pl_cleared")
    else reviewing.value.failed = t("pl_refused_" + answer.reason) !== "pl_refused_" + answer.reason ? t("pl_refused_" + answer.reason) : answer.reason
  } catch (exc) { reviewing.value.failed = errorText(exc.message) }
  if (!reviewing.value.failed) reviewing.value = null
  else reviewing.value.busy = false
  await load()
}
const waited = (item) => (item.pending && item.pending.age_seconds != null ? duration(item.leased_at, null) : t("pl_age_unknown"))
// An abandoned lease with a known age is released by the automatic expiry; one of unknown age (from before lease tracking) is never released automatically: the router's
// own list shows it is not there, and only the Owner's review clears it.
const pendingStatus = (item) => {
  const p = item.pending
  if (!p) return t("pl_status_waiting")
  return t(p.verdict === "abandoned" && p.basis === "router_read" ? "pl_status_abandoned_router" : "pl_status_" + p.verdict)
}
onMounted(() => { loadMe(); loadChoices(); load(); schedule() })
onUnmounted(() => { loadVersion++; window.clearInterval(timer); window.clearTimeout(settle); window.clearTimeout(filterTimer) })
watch(() => props.mode, () => { page.value = 1; pendingPage.value = 1; query.value = ""; notice.value = ""; load(); schedule() })
watch(refreshSeconds, schedule)
watch([query, filters], () => {
  loadVersion++
  page.value = 1
  pendingPage.value = 1
  window.clearTimeout(filterTimer)
  if (props.mode === "online") filterTimer = window.setTimeout(load, 200)
})
watch([page, pendingPage], () => {
  if (props.mode === "online") {
    window.clearTimeout(filterTimer)
    load()
  }
})
</script>

<template>
  <section>
    <div class="pn" data-panel="online-filters">
      <div class="pn-head">
        <b class="sr-only">{{ mode === 'online' ? t('onlineUsers') : t('connectionLogs') }}</b>
        <span v-if="loaded && !error && mode === 'online'" class="sub" data-field="online-count">{{ t('on_count').replace('{n}', String(onlineTotal)) }}<template v-if="pendingTotal"> · {{ t('on_pendingCount').replace('{n}', String(pendingTotal)) }}</template></span>
        <span class="spacer" />
        <label v-if="mode === 'online'" class="inline sub">{{ t('on_refresh') }}
          <select v-model="refreshSeconds">
            <option :value="0">{{ t('manual') }}</option>
            <option :value="15">15s</option>
            <option :value="30">30s</option>
            <option :value="60">60s</option>
          </select>
        </label>
        <button class="sm" type="button" data-action="refresh" @click="load"><Icon name="refresh" :size="13" />{{ t('refresh') }}</button>
      </div>
      <div class="fs" data-step="filters">
        <div class="fg">
          <label class="field"><span>{{ t('username') }}</span><input v-model="query" maxlength="64" data-field="username" /></label>
          <label class="field"><span>{{ t('db_filterIsp') }}</span>
            <select data-filter="isp" :value="filters.isp" @change="setFilter('isp', $event.target.value)"><option value="">{{ t('all') }}</option><option v-for="row in ispChoices" :key="row.id" :value="row.id">{{ row.name }}</option></select></label>
          <label class="field"><span>{{ t('db_filterProtocol') }}</span>
            <select data-filter="protocol" :value="filters.protocol" @change="setFilter('protocol', $event.target.value)"><option value="">{{ t('all') }}</option><option v-for="name in PROTOCOLS" :key="name" :value="name">{{ name === 'unknown' ? t('unknown') : engineLabel(name) }}</option></select></label>
        </div>
        <!-- IBSng's Ras Filter: the routers as a grid of checkboxes; none ticked is every router -->
        <div v-if="rasOptions.length" class="ras-filter" data-filter="ras">
          <span class="lbl">{{ t('db_filterRas') }}<span class="hint">{{ rasIds.length ? t('on_rasPicked').replace('{n}', String(rasIds.length)).replace('{total}', String(rasOptions.length)) : t('on_rasAll') }}</span></span>
          <CheckGrid :model-value="rasIds" :options="rasOptions" :label="t('db_filterRas')" :compact="rasOptions.length <= 12" @update:model-value="(picked) => setFilter('ras', picked.join(','))" />
        </div>
        <div v-if="filtered" class="kicker" data-step="filtered" style="margin-top: 8px"><span class="hint">{{ t('db_filtered') }}</span><span v-for="word in filterWords" :key="word" class="badge">{{ word }}</span><button class="quiet sm" type="button" data-action="clear-filter" @click="clearFilters">{{ t('db_clearFilter') }}</button></div>
      </div>
    </div>
    <p v-if="notice" class="alert" role="status" data-block="disconnect-notice"><Icon name="info" :size="16" />{{ notice }}</p>
    <p v-if="failure" class="error" role="alert" data-block="disconnect-error"><Icon name="alert" :size="16" />{{ failure }}</p>
    <p v-if="error" class="error">{{ error }}</p>
    <p v-else-if="!loaded" class="muted">{{ t('loading') }}</p>
    <p v-else-if="!visible.length" class="empty" data-block="no-sessions"><b>{{ t('empty') }}</b></p>
    <div v-else class="table-wrap">
      <table class="list on-table" data-table="online-sessions">
        <thead>
          <tr>
            <th>{{ t('username') }}</th>
            <th>{{ t('homeIsp') }}</th>
            <th>{{ t('group') }}</th>
            <th>{{ t('nas') }}</th>
            <th>{{ t('protocol') }}</th>
            <th>{{ t('ip') }}</th>
            <th>{{ t('started') }}</th>
            <th v-if="mode !== 'online'">{{ t('ended') }}</th>
            <th>{{ t('duration') }}</th>
            <th>{{ t('upload') }}</th>
            <th>{{ t('download') }}</th>
            <th>{{ t('totalTraffic') }}</th>
            <th>{{ t('state') }}</th>
            <th v-if="mode !== 'online'">{{ t('reason') }}</th>
            <th>{{ t('sessionId') }}</th>
            <th v-if="mode === 'online' && can('sessions.disconnect')"></th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in visible" :key="item.id">
            <td>{{ item.username }}</td>
            <td>{{ item.reseller_name || "—" }}</td>
            <td>{{ item.group_name || "—" }}</td>
            <td>{{ item.nas_name || "—" }}</td>
            <td :title="item.access_protocol ? '' : t('ol_unknownWhy')"><bdi>{{ item.access_protocol ? engineLabel(item.access_protocol) : t('unknown') }}</bdi></td>
            <td :title="item.framed_ip ? '' : t('ol_noAddressYet')"><bdi>{{ item.framed_ip || "—" }}</bdi></td>
            <td><bdi>{{ formatStamp(item.started_at) }}</bdi></td>
            <td v-if="mode !== 'online'"><bdi>{{ formatStamp(item.stopped_at) }}</bdi></td>
            <td><bdi>{{ duration(item.started_at, item.stopped_at) }}</bdi></td>
            <td :title="item.counters_reported === false ? t('ol_noCounters') : String(item.billed_in)">{{ item.counters_reported === false ? "—" : bytes(item.billed_in) }}</td>
            <td :title="item.counters_reported === false ? t('ol_noCounters') : String(item.billed_out)">{{ item.counters_reported === false ? "—" : bytes(item.billed_out) }}</td>
            <td :title="String(total(item))">{{ bytes(total(item)) }}</td>
            <td v-if="item.state === 'closing' && item.disconnect_status === 'acked'" data-state="closing"><StatusPill state="syncing" :label="t('dc_state_closing')" /></td>
            <td v-else-if="item.state === 'closing'" data-state="unconfirmed"><StatusPill state="warning" :label="t('dc_state_unconfirmed')" /></td>
            <td v-else-if="item.state === 'open'" data-state="open"><StatusPill state="online" /><span v-if="item.disconnect_status && item.disconnect_status !== 'none'" class="muted"> · {{ item.disconnect_status }}</span></td>
            <td v-else>{{ item.state }}<span v-if="item.disconnect_status && item.disconnect_status !== 'none'"> · {{ item.disconnect_status }}</span></td>
            <td v-if="mode !== 'online'">{{ item.close_reason || "—" }}</td>
            <td><bdi>{{ item.acct_session_id || "—" }}</bdi></td>
            <td v-if="mode === 'online' && can('sessions.disconnect')" class="acts"><button v-if="item.state !== 'closed' && !(item.state === 'closing' && item.disconnect_status === 'acked')" class="danger sm" type="button" data-action="disconnect" @click="ask(item)">{{ t('disconnect') }}</button></td>
          </tr>
        </tbody>
      </table>
      <p class="notes" style="margin: 0; padding: 6px 12px"><span>{{ t('recentWindow') }} {{ count }}</span><span><bdi>{{ zone }}</bdi> · {{ t('trafficDirection') }}</span></p>
    </div>
    <section v-if="mode === 'online' && loaded" class="pending-leases" data-block="family-online">
      <h3 class="sec-title">{{ t('on_familyTitle') }} <span class="muted">({{ families.length }})</span></h3>
      <p class="hint">{{ t('on_familyHint') }}</p>
      <div v-if="families.length" class="table-wrap">
        <table class="list">
          <thead><tr><th>{{ t('username') }}</th><th>{{ t('on_familyKind') }}</th><th>{{ t('on_familyWhere') }}</th><th>{{ t('on_familyDetail') }}</th><th>{{ t('on_familySeen') }}</th></tr></thead>
          <tbody><tr v-for="row in families" :key="row.customer_id + row.family" :data-family="row.family">
            <td><RouterLink class="tech" :to="'/users/' + row.customer_id">{{ row.username }}</RouterLink></td>
            <td><StatusPill state="online" :label="row.family === 'wireguard' ? 'WireGuard' : t('on_familyProxy')" /></td>
            <td>{{ row.where.join('، ') }}</td><td class="tech">{{ row.detail.join(', ') }}</td><td><bdi>{{ formatStamp(row.seen_at) }}</bdi></td>
          </tr></tbody>
        </table>
      </div>
      <p v-else class="muted">{{ t('on_familyNone') }}</p>
    </section>
    <section v-if="mode === 'logs' && loaded" class="pending-leases" data-block="family-history">
      <h3 class="sec-title">{{ t('on_familyHistory') }} <span class="muted">({{ families.length }})</span></h3>
      <div v-if="families.length" class="table-wrap">
        <table class="list">
          <thead><tr><th>{{ t('username') }}</th><th>{{ t('on_familyKind') }}</th><th>{{ t('on_familyWhere') }}</th><th>{{ t('started') }}</th><th>{{ t('on_familyEnded') }}</th></tr></thead>
          <tbody><tr v-for="row in families" :key="row.id" :data-family="row.family">
            <td><RouterLink class="tech" :to="'/users/' + row.customer_id">{{ row.username }}</RouterLink></td>
            <td>{{ row.family === 'wireguard' ? 'WireGuard' : t('on_familyProxy') }}</td><td>{{ row.where }}</td>
            <td><bdi>{{ formatStamp(row.started_at) }}</bdi></td><td><bdi v-if="row.ended_at">{{ formatStamp(row.ended_at) }}</bdi><StatusPill v-else state="online" :label="t('on_familyOngoing')" /></td>
          </tr></tbody>
        </table>
      </div>
      <p v-else class="muted">{{ t('on_familyNone') }}</p>
    </section>
    <section v-if="mode === 'online' && pendingRows.length" class="pending-leases" data-block="pending-leases">
      <h3 class="sec-title">{{ t('pl_title') }} <span class="muted">({{ pendingTotal }})</span></h3>
      <p class="hint">{{ t('pl_hint') }}</p>
      <p v-if="pendingNotice" class="alert" role="status" data-block="pending-notice"><Icon name="info" :size="16" />{{ pendingNotice }}</p>
      <div class="table-wrap">
        <table class="list">
          <thead><tr><th>{{ t('username') }}</th><th>{{ t('nas') }}</th><th>{{ t('sessionId') }}</th><th>{{ t('pl_waiting') }}</th><th>{{ t('state') }}</th><th v-if="isOwner()"></th></tr></thead>
          <tbody>
            <tr v-for="item in pendingRows" :key="item.id" :data-verdict="item.pending && item.pending.verdict">
              <td>{{ item.username }}</td>
              <td>{{ item.nas_name || "—" }}</td>
              <td><bdi>{{ item.acct_session_id || "—" }}</bdi></td>
              <td><bdi>{{ waited(item) }}</bdi></td>
              <td>{{ pendingStatus(item) }}</td>
              <td v-if="isOwner()"><button class="quiet" type="button" data-action="review-lease" @click="review(item)">{{ t('pl_review') }}</button></td>
            </tr>
          </tbody>
        </table>
      </div>
      <div v-if="pendingPages > 1" class="pager">
        <button class="quiet" type="button" :disabled="pendingPage <= 1" @click="pendingPage -= 1">{{ t('previous') }}</button>
        <span>{{ pendingPage }} / {{ pendingPages }}</span>
        <button class="quiet" type="button" :disabled="pendingPage >= pendingPages" @click="pendingPage += 1">{{ t('next') }}</button>
      </div>
    </section>
    <div v-if="visible.length" class="pager">
      <button class="quiet" type="button" :disabled="page <= 1" @click="page -= 1">{{ t('previous') }}</button>
      <span>{{ page }} / {{ pages }}</span>
      <button class="quiet" type="button" :disabled="page >= pages" @click="page += 1">{{ t('next') }}</button>
    </div>

    <ConfirmDialog v-if="reviewing" :title="t('pl_dialog_title')" :confirm-label="reviewing.busy ? t('dc_working') : t('pl_clear')" :busy="reviewing.busy"
                   :confirm-disabled="!reviewing.report || !reviewing.report.can_clear" @cancel="reviewing = null" @confirm="clearLease">
      <p v-if="reviewing.failed" class="error" role="alert" data-block="lease-failed"><Icon name="alert" :size="16" />{{ reviewing.failed }}</p>
      <template v-if="reviewing.report">
        <dl data-block="lease-evidence">
          <dt>{{ t('username') }}</dt><dd><b>{{ reviewing.report.session.username }}</b></dd>
          <dt>{{ t('nas') }}</dt><dd>{{ reviewing.report.session.nas_name || "—" }}</dd>
          <dt>{{ t('sessionId') }}</dt><dd><bdi class="tech">{{ reviewing.report.session.acct_session_id || "—" }}</bdi></dd>
          <dt>{{ t('pl_waiting') }}</dt><dd><bdi>{{ reviewing.report.age_seconds != null ? duration(reviewing.report.leased_at, null) : t('pl_age_unknown') }}</bdi></dd>
          <dt>{{ t('pl_accounting') }}</dt><dd>{{ reviewing.report.accounting_seen ? t('pl_accounting_seen') : t('pl_accounting_none') }}</dd>
          <dt>{{ t('pl_router') }}</dt>
          <dd v-if="!reviewing.report.router.consulted">{{ t('pl_router_none') }}</dd>
          <dd v-else>{{ reviewing.report.router.lists_it ? t('pl_router_lists') : t('pl_router_absent') }}</dd>
          <template v-if="reviewing.report.kick_attempts.length"><dt>{{ t('pl_kicks') }}</dt><dd>{{ reviewing.report.kick_attempts.map((a) => a.result + (a.error_cause ? ' ' + a.error_cause : '')).join(', ') }}</dd></template>
        </dl>
        <p data-block="lease-verdict"><b>{{ t('pl_verdict_' + reviewing.report.verdict) }}</b></p>
        <p class="muted">{{ reviewing.report.can_clear ? t('pl_clear_body') : t('pl_cannot_clear') }}</p>
      </template>
      <p v-else-if="reviewing.busy" class="muted">{{ t('loading') }}</p>
    </ConfirmDialog>

    <ConfirmDialog v-if="asking" :title="t('dc_title')" :confirm-label="asking.busy ? t('dc_working') : t('dc_confirm')" :busy="asking.busy" @cancel="asking = null" @confirm="disconnect">
      <dl data-block="disconnect-target">
        <dt>{{ t('username') }}</dt><dd><b>{{ asking.item.username }}</b></dd>
        <dt>{{ t('nas') }}</dt><dd>{{ asking.item.nas_name || "—" }}</dd>
        <dt>{{ t('protocol') }}</dt><dd><bdi>{{ asking.item.access_protocol ? engineLabel(asking.item.access_protocol) : t('unknown') }}</bdi></dd>
        <dt>{{ t('ip') }}</dt><dd><bdi>{{ asking.item.framed_ip || "—" }}</bdi></dd>
        <dt>{{ t('sessionId') }}</dt><dd><bdi class="tech">{{ asking.item.acct_session_id || "—" }}</bdi></dd>
      </dl>
      <p>{{ t('dc_body') }}</p>
    </ConfirmDialog>
  </section>
</template>
