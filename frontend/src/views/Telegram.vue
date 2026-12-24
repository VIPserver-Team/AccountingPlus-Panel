<script setup>
// Telegram Bots: one bot per ISP login. Every control here calls the real /api/telegram endpoints; nothing is simulated, and the token is
// write-only (it is sent once and never read back). A bot is "connected" only when the worker has actually polled.
import { onDataChanged } from "../changes"
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue"
import { onBeforeRouteLeave, useRoute, useRouter } from "vue-router"
import { api } from "../api"
import { formatStamp } from "../format"
import StatusPill from "../components/StatusPill.vue"
import Modal from "../components/Modal.vue"
import TelegramEgress from "../components/TelegramEgress.vue"
import TelegramMenuBuilder from "../components/TelegramMenuBuilder.vue"
import TelegramAddWizard from "../components/TelegramAddWizard.vue"
import ActionMenu from "../components/ActionMenu.vue"
import { errorText, t } from "../i18n"
import { can, isOwner, loadMe, me, post } from "../manage"
import { notify } from "../notify"

const FEATURE_ORDER = ["customers.read", "customers.create", "customers.status", "customers.renew", "customers.expiry", "customers.quota", "customers.group",
  "customers.password.change", "customers.password.reveal", "customers.config.share", "groups.read", "sessions.read", "pricing.read", "wallet.read", "wallet.transfer", "wallet.adjust", "sessions.disconnect", "resellers.read", "ops.read", "ops.write"]
const OWNER_ONLY = ["ops.read", "ops.write"]
// the capabilities, grouped the way an administrator thinks about them (the backend's operation ids are unchanged)
const FEATURE_GROUPS = [
  { id: "customers", items: ["customers.read", "customers.create", "customers.status", "customers.renew", "customers.expiry", "customers.quota", "customers.group"] },
  { id: "access", items: ["customers.password.change", "customers.password.reveal", "customers.config.share"] },
  { id: "catalog", items: ["groups.read", "pricing.read", "resellers.read"] },
  { id: "sessions", items: ["sessions.read", "sessions.disconnect"] },
  { id: "wallet", items: ["wallet.read", "wallet.transfer", "wallet.adjust"] },
  { id: "owner", items: ["ops.read", "ops.write"] },
]
const TABS = ["bots", "egress", "menus", "health"]
const route = useRoute()
const router = useRouter()
const KINDS = ["alerts", "expiring", "expired"]
const FRESH_SECONDS = 120

const bots = ref([])
const isps = ref([])
const loaded = ref(false)
const failed = ref("")
const error = ref("")
const busy = ref("")
const openId = ref("")
const detail = ref(null)
const events = ref([])
const prefs = ref({})
const prefAdmin = ref("")
const pairAdmin = ref("")
const pairing = ref(null)
const left = ref(0)
const token = ref("")
const expected = ref("")
const origin = ref("")
// the reseller's shop in this bot: welcome text, card number, products and prices (ng.telegram.shop)
const shopForm = ref(null)
async function loadShop(id) { try { shopForm.value = await api(`/api/telegram/bots/${id}/shop`) } catch { shopForm.value = null } }
const addProduct = () => shopForm.value.products.push({ id: "", title: "", group_id: shopForm.value.groups[0]?.id || "", days: 30, price: 0 })
const saveShop = () => act("shop", async () => { const { welcome, card_number, card_holder, products } = shopForm.value; shopForm.value = await post(`/api/telegram/bots/${openId.value}/shop`, { welcome, card_number, card_holder, products: products.map((p) => ({ ...p, days: Number(p.days), price: Number(p.price) })) }) }, t("tg_changed"))
const botName = ref("")
const picked = ref([])
const query = ref("")                          // search: ISP, login, bot name or @username
const tab = ref("bots")                          // bots | egress (Owner) | health: deep-linkable with ?tab=
const families = ref([])                         // GET /api/telegram/features -> service_families (Classic VPN, Proxy, WireGuard)
const adding = ref(false)                        // the one-step Add bot dialog
const add = reactive({ owner_admin_id: "", name: "", token: "", enable: false, filter: "", progress: "", result: null, error: "" })
const focusSection = ref("")                     // which part of the Manage dialog a row action asked for
const egressNow = ref(null)                    // the shared outbound path (Owner only; null when the backend does not say)
const stateFilter = ref("")                    // "" = every state
let timer = null

const canWrite = computed(() => can("telegram.write"))
const featureKey = (name) => "tg_f_" + name.replaceAll(".", "_")

// ---- who a bot belongs to
const logins = computed(() => {
  const out = new Map()
  for (const row of isps.value) {
    for (const login of [row.login, ...(row.extra_logins || [])]) if (login) out.set(login.id, { id: login.id, username: login.username, isp: row.name, isp_login: row.login?.id === login.id })
  }
  if (me.value?.id && !out.has(me.value.id)) out.set(me.value.id, { id: me.value.id, username: me.value.username, isp: isOwner() ? t("tg_ownerBot") : "", isp_login: false })
  return out
})
const whose = (id) => {
  const entry = logins.value.get(id)
  if (!entry) return id ? id.slice(0, 8) : "—"
  return entry.isp && entry.isp !== t("tg_ownerBot") ? `${entry.isp} (${entry.username})` : isOwner() && entry.id === me.value?.id ? `${t("tg_ownerBot")} (${entry.username})` : entry.username
}
const candidates = computed(() => {
  const taken = new Set(bots.value.map((bot) => bot.owner_admin_id))
  const assigned = new Set(bots.value.map((bot) => bot.isp_id).filter(Boolean))
  const list = []
  for (const entry of logins.value.values()) {
    if (taken.has(entry.id) || isps.value.some(row => assigned.has(row.id) && [row.login, ...(row.extra_logins || [])].some(login => login?.id === entry.id))) continue
    if (entry.isp_login || entry.id === me.value?.id) list.push({ id: entry.id, label: whose(entry.id) })
  }
  return list
})
const operatorChoices = computed(() => {
  if (!detail.value) return []
  const row = isps.value.find((item) => [item.login, ...(item.extra_logins || [])].some((login) => login?.id === detail.value.owner_admin_id))
  const ids = row ? [row.login, ...(row.extra_logins || [])].filter(Boolean).map((login) => login.id) : [detail.value.owner_admin_id]
  return ids.map((id) => ({ id, label: logins.value.get(id)?.username || id.slice(0, 8) }))
})

// ---- state of one bot, from what the server really reports
function stateOf(bot) {
  if (bot.status === "revoked" && !bot.configured) return "revoked"
  if (!bot.configured) return "needs_token"
  if (!bot.verified) return "needs_verify"
  if (!bot.enabled) return "disabled"
  if (bot.status === "error" || bot.last_error) return "error"
  if (!bot.runtime_allowed) return "blocked"
  if (bot.last_poll_at && (Date.now() - new Date(bot.last_poll_at).getTime()) / 1000 < FRESH_SECONDS) return "polling"
  return "waiting"
}
const PILL = { needs_token: "not_configured", needs_verify: "unverified", disabled: "disabled", blocked: "blocked", waiting: "pending", polling: "online", error: "error", revoked: "disabled" }
const yesno = (value) => (value ? t("tg_yes") : t("tg_no"))
const gateText = (gates) => (gates.switch ? t("tg_on") : t("tg_off"))

// ---- the list scales to as many ISP bots as exist: search, state filter, per-state counts. Nothing here limits how many bots may be registered.
const STATES = ["needs_token", "needs_verify", "disabled", "blocked", "waiting", "polling", "error", "revoked"]
const rows = computed(() => bots.value.map((bot) => ({ bot, who: whose(bot.owner_admin_id), state: stateOf(bot) })).sort((a, b) => a.who.localeCompare(b.who)))
const shownRows = computed(() => {
  const q = query.value.trim().toLowerCase()
  return rows.value.filter((row) => (!stateFilter.value || row.state === stateFilter.value)
    && (!q || [row.who, row.bot.name, row.bot.username].some((text) => (text || "").toLowerCase().includes(q))))
})
const stateCounts = computed(() => {
  const counts = {}
  for (const row of rows.value) counts[row.state] = (counts[row.state] || 0) + 1
  return STATES.filter((id) => counts[id]).map((id) => ({ id, n: counts[id] }))
})
const errorLine = (bot) => (bot.last_error ? errorText(bot.last_error) : "")

// ---- loading
async function load() {
  error.value = ""
  try {
    bots.value = (await api("/api/telegram/bots")).items
  } catch (exc) { failed.value = exc.message; loaded.value = true; return }
  try { isps.value = (await api("/api/isps")).items } catch { isps.value = [] }
  if (isOwner()) { try { egressNow.value = await api("/api/telegram/egress") } catch { egressNow.value = null } }
  try { families.value = (await api("/api/telegram/features")).service_families || [] } catch { families.value = [] }
  loaded.value = true
  if (openId.value && bots.value.some((bot) => bot.id === openId.value)) await open(openId.value, true)
  else if (openId.value) { openId.value = ""; detail.value = null }
}
async function open(id, keep = false) {
  openId.value = id
  if (!keep) { pairing.value = null; token.value = "" }
  try {
    detail.value = await api(`/api/telegram/bots/${id}`)
    events.value = (await api(`/api/telegram/bots/${id}/events`)).items
  } catch (exc) { error.value = errorText(exc.message); return }
  expected.value = ""
  loadShop(id)
  origin.value = detail.value.public_origin || (location.protocol === "https:" ? location.origin : "")   // the panel's own address: one Save stores it
  botName.value = detail.value.name
  picked.value = [...detail.value.features]
  if (!pairAdmin.value || !operatorChoices.value.some((item) => item.id === pairAdmin.value)) pairAdmin.value = detail.value.owner_admin_id
  prefAdmin.value = pairAdmin.value
  await loadPrefs()
}
async function loadPrefs() {
  if (!openId.value) return
  try { prefs.value = await api(`/api/telegram/bots/${openId.value}/preferences?admin_id=${encodeURIComponent(prefAdmin.value || "")}`) } catch { prefs.value = {} }
}
async function act(kind, work, done) {
  if (busy.value) return
  busy.value = kind
  error.value = ""
  try {
    const out = await work()
    if (done) notify(done, "ok")
    await load()
    return out
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = "" }
}

// ---- Add bot in ONE step, as the earlier panel did: register -> store the token -> verify (-> enable). Each step is a real backend call; an invalid token leaves nothing behind.
function openAdd() { Object.assign(add, { owner_admin_id: "", name: "", token: "", enable: false, filter: "", progress: "", result: null, error: "" }); adding.value = true }
// row actions that do not need the whole Manage dialog
async function rowDo(kind, work, done) {
  if (busy.value) return
  busy.value = kind
  error.value = ""
  try { await work(); if (done) notify(done, "ok"); await load() } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = "" }
}
const rowVerify = (bot) => rowDo("verify", () => post(`/api/telegram/bots/${bot.id}/verify`, {}), t("tg_verifiedOk"))
const rowToggle = (bot, enabled) => rowDo("enable", () => post(`/api/telegram/bots/${bot.id}`, { enabled }), t("tg_changed"))
const rowRemove = (bot) => { if (window.confirm(t("tg_removeConfirm"))) return rowDo("remove", async () => { await api(`/api/telegram/bots/${bot.id}`, { method: "DELETE" }); if (openId.value === bot.id) { openId.value = ""; detail.value = null } }, t("tg_removed")) }
async function openAt(bot, section) {
  focusSection.value = section
  await open(bot.id)
  await nextTick()
  document.querySelector(`[data-section="${section}"]`)?.scrollIntoView({ block: "start" })
}

// ---- service health: derived only from what each bot's worker recorded (the panel cannot start or stop the OS service)
const health = computed(() => {
  const all = bots.value
  const enabled = all.filter((bot) => bot.enabled)
  const fresh = enabled.filter((bot) => bot.last_poll_at && (Date.now() - new Date(bot.last_poll_at).getTime()) / 1000 < FRESH_SECONDS)
  const latest = all.map((bot) => bot.last_poll_at).filter(Boolean).sort().pop() || null
  return { total: all.length, enabled: enabled.length, disabled: all.length - enabled.length, withError: all.filter((bot) => bot.last_error || bot.status === "error").length, fresh: fresh.length, latest,
    running: !enabled.length ? null : fresh.length > 0 }
})

// ---- actions (each one is a real backend call)
const saveName = () => act("name", () => post(`/api/telegram/bots/${openId.value}`, { name: botName.value }), t("tg_changed"))
const saveToken = async () => {
  if (detail.value.configured && !window.confirm(t("tg_tokenRotateConfirm"))) return
  const value = token.value
  token.value = ""                                                    // the field is emptied at once; the value is never kept
  await act("token", () => post(`/api/telegram/bots/${openId.value}/token`, { token: value }), t("tg_tokenSaved"))
}
const verify = () => act("verify", () => post(`/api/telegram/bots/${openId.value}/verify`, expected.value.trim() ? { expected_username: expected.value.trim() } : {}), t("tg_verifiedOk"))
const retry = () => act("retry", () => post(`/api/telegram/bots/${openId.value}/retry`), t("tg_retryQueued"))
const toggle = (enabled) => act("enable", () => post(`/api/telegram/bots/${openId.value}`, { enabled }), t("tg_changed"))
const saveFeatures = () => act("features", () => post(`/api/telegram/bots/${openId.value}`, { features: picked.value }), t("tg_changed"))
const saveOrigin = () => act("origin", () => post(`/api/telegram/bots/${openId.value}`, { public_origin: origin.value.trim() }), t("tg_changed"))
const revoke = () => {
  if (!window.confirm(t("tg_revokeConfirm"))) return
  return act("revoke", () => post(`/api/telegram/bots/${openId.value}/revoke`), t("tg_revoked"))
}
const removeBot = () => {
  if (!window.confirm(t("tg_removeConfirm"))) return
  const id = openId.value
  return act("remove", async () => { await api(`/api/telegram/bots/${id}`, { method: "DELETE" }); openId.value = ""; detail.value = null }, t("tg_removed"))
}
const dropOperator = (op) => {
  if (!window.confirm(t("tg_opRevokeConfirm"))) return
  return act("operator", () => post(`/api/telegram/bots/${openId.value}/operators/${op.id}/revoke`), t("tg_opRevoked"))
}
async function makePairing() {
  if (busy.value) return
  busy.value = "pair"
  error.value = ""
  try {
    const made = await post(`/api/telegram/bots/${openId.value}/pairing`, { admin_id: pairAdmin.value || null })
    pairing.value = made
    left.value = made.expires_in
    clearInterval(timer)
    timer = setInterval(() => { left.value -= 1; if (left.value <= 0) { clearInterval(timer); pairing.value = null } }, 1000)
    prefAdmin.value = pairAdmin.value
    await loadPrefs()
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = "" }
}
async function copyCode() {
  try { await navigator.clipboard.writeText("/start " + pairing.value.code); notify(t("tg_copied"), "ok") } catch { /* the code stays selectable on screen */ }
}
async function setPref(kind, enabled) {
  if (busy.value) return
  busy.value = "pref"
  error.value = ""
  try { prefs.value = await post(`/api/telegram/bots/${openId.value}/preferences`, { admin_id: prefAdmin.value || null, kind, enabled }) }
  catch (exc) { error.value = errorText(exc.message) } finally { busy.value = "" }
}
const allowed = (name) => {
  if (OWNER_ONLY.includes(name)) return isOwner() && detail.value?.owner_admin_id === me.value?.id
  if (isOwner()) return true
  return !!me.value?.permissions?.includes(name)
}
const eventText = (row) => {
  const label = t("tg_ev_" + row.action.replace(".", "_"))
  return label.startsWith("tg_ev_") ? row.action : label
}
onDataChanged(["/api/telegram"], load)
onMounted(async () => {
  await loadMe()
  const query = new URLSearchParams(location.search)
  if (TABS.includes(query.get("tab"))) tab.value = query.get("tab")
  await load()
  if ((tab.value === "egress" || tab.value === "menus") && !isOwner()) tab.value = "bots"
  if (tab.value === "menus") menusSeen.value = true
  if (query.get("bot") && bots.value.some((bot) => bot.id === query.get("bot"))) await open(query.get("bot"))
  if (query.get("register") && canWrite.value) { openAdd(); add.owner_admin_id = candidates.value.some((c) => c.id === query.get("register")) ? query.get("register") : "" }
})
const menusSeen = ref(false)                   // the menu editor is created on first use and then kept (hidden), so a draft survives a trip to another tab
const menuDirty = ref(false)
onBeforeRouteLeave(() => (menuDirty.value ? window.confirm(t("unsavedLeave")) : true))
function setTab(id) { if (id === "menus") menusSeen.value = true; tab.value = id; if ((route.query.tab || "bots") !== id) router.replace({ query: id === "bots" ? {} : { tab: id } }) }
watch(() => route.query.tab, (id) => { const next = TABS.includes(id) && (isOwner() || !["egress", "menus"].includes(id)) ? id : "bots"; if (loaded.value && next !== tab.value) setTab(next) })     // the sidebar's sub-entries
onBeforeUnmount(() => clearInterval(timer))
</script>

<template>
  <div class="row tg-head">
    <h1 class="sr-only">{{ t('tg_title') }}</h1><span class="spacer" />
    <button v-if="canWrite && loaded && tab === 'bots'" class="primary" type="button" data-action="add-bot" @click="openAdd">{{ t('tg_addBot') }}</button>
  </div>
  <p class="hint">{{ t('tg_lead') }}</p>
  <p v-if="failed" class="error" role="alert">{{ failed === 'permission' ? t('tg_forbidden') : errorText(failed) }}</p>
  <p v-else-if="!loaded">{{ t('loading') }}</p>
  <template v-else>
    <div class="pn-tabs" role="tablist" data-testid="telegram-tabs">
      <button type="button" role="tab" data-tab="bots" :class="{ on: tab === 'bots' }" :aria-selected="tab === 'bots'" @click="setTab('bots')">{{ t('tg_tabBots') }}</button>
      <button v-if="isOwner()" type="button" role="tab" data-tab="egress" :class="{ on: tab === 'egress' }" :aria-selected="tab === 'egress'" @click="setTab('egress')">{{ t('tg_tabEgress') }}</button>
      <button v-if="isOwner()" type="button" role="tab" data-tab="menus" :class="{ on: tab === 'menus' }" :aria-selected="tab === 'menus'" @click="setTab('menus')">{{ t('mb_tab') }}</button>
      <button type="button" role="tab" data-tab="health" :class="{ on: tab === 'health' }" :aria-selected="tab === 'health'" @click="setTab('health')">{{ t('tg_tabHealth') }}</button>
    </div>
    <p v-if="!bots.some((bot) => bot.last_connection_at)" class="notice">{{ t('tg_unreached') }}</p>
    <p v-if="egressNow" class="hint" data-testid="telegram-path">{{ t('tg_pathNow') }}: <b data-field="path-now">{{ t('tgv_p_' + egressNow.active_path) }}</b> · {{ t('tgx_lastOk') }}: <bdi>{{ egressNow.last_ok_at ? formatStamp(egressNow.last_ok_at) : t('tg_never') }}</bdi> · {{ t('tgv_s_' + egressNow.situation) }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>

    <!-- how the bots reach Telegram (Owner): the emergency VPN profiles, mode and priority -->
    <TelegramEgress v-if="tab === 'egress' && isOwner()" />

    <!-- the bot menus (Owner): the graphical Menu Builder -->
    <TelegramMenuBuilder v-if="menusSeen && isOwner()" v-show="tab === 'menus'" @dirty="menuDirty = $event" />

    <!-- service health: only what the workers recorded -->
    <section v-if="tab === 'health'" class="card" data-testid="telegram-health">
      <div class="card-head">{{ t('tg_healthTitle') }}</div>
      <p class="hint">{{ t('tg_healthLead') }}</p>
      <p v-if="!health.total" class="notice" data-field="health-verdict">{{ t('tg_healthNone') }}</p>
      <p v-else-if="health.running === null" class="notice" data-field="health-verdict">{{ t('tg_healthNoEnabled') }}</p>
      <p v-else-if="health.running === false" class="error" role="alert" data-field="health-verdict">{{ t('tg_healthStopped') }}</p>
      <p v-else class="ok" role="status" data-field="health-verdict">{{ t('tg_healthRunning') }}</p>
      <div class="stats-grid" data-field="health-counts">
        <div class="stat"><span>{{ t('tg_healthTotal') }}</span><b>{{ health.total }}</b></div>
        <div class="stat"><span>{{ t('tg_healthEnabled') }}</span><b>{{ health.enabled }}</b></div>
        <div class="stat"><span>{{ t('tg_healthDisabled') }}</span><b>{{ health.disabled }}</b></div>
        <div class="stat"><span>{{ t('tg_healthPolling') }}</span><b>{{ health.fresh }}</b></div>
        <div class="stat"><span>{{ t('tg_healthErrors') }}</span><b>{{ health.withError }}</b></div>
      </div>
      <p class="hint">{{ t('tg_healthLatest') }}: <bdi>{{ health.latest ? formatStamp(health.latest) : t('tg_never') }}</bdi></p>
      <div v-if="rows.length" class="table-wrap"><table class="list dense" data-testid="telegram-health-table">
        <thead><tr><th>{{ t('tg_colIsp') }}</th><th>{{ t('tg_colState') }}</th><th>{{ t('tg_colPoll') }}</th><th>{{ t('tg_lastConnection') }}</th><th>{{ t('tg_runtime') }}</th><th>{{ t('tg_lastError') }}</th></tr></thead>
        <tbody><tr v-for="row in rows" :key="row.bot.id">
          <td><b>{{ row.who }}</b></td>
          <td><StatusPill :state="PILL[row.state]" :label="t('tg_s_' + row.state)" /></td>
          <td><bdi>{{ row.bot.last_poll_at ? formatStamp(row.bot.last_poll_at) : t('tg_never') }}</bdi></td>
          <td><bdi>{{ row.bot.last_connection_at ? formatStamp(row.bot.last_connection_at) : t('tg_never') }}</bdi></td>
          <td>{{ yesno(row.bot.runtime_allowed) }}</td>
          <td><span v-if="row.bot.last_error" class="error">{{ errorLine(row.bot) }}</span><span v-else class="muted">—</span></td>
        </tr></tbody>
      </table></div>
    </section>

    <!-- nothing registered yet: how to set it up -->
    <section v-if="tab === 'bots' && !bots.length" class="card">
      <div class="card-head">{{ t('tg_emptyTitle') }}</div>
      <p v-if="!canWrite" class="hint" data-block="telegram-empty-readonly">{{ t('tg_emptyReadOnly') }}</p>
      <p v-else>{{ t('tg_emptyLead') }}</p>
      <p v-if="canWrite"><button class="primary" type="button" data-action="add-bot-empty" @click="openAdd">{{ t('tg_addBot') }}</button></p>
    </section>

    <!-- all bots the signed-in login may see -->
    <section v-if="tab === 'bots' && bots.length" class="card" data-testid="telegram-bots">
      <div class="card-head">{{ t('tg_bots') }}<span class="spacer" /><span class="muted" data-field="bot-count">{{ t('tg_countOf').replace('{n}', shownRows.length).replace('{total}', bots.length) }}</span></div>
      <div class="row tg-toolbar" data-testid="telegram-bot-filter">
        <input v-model="query" type="search" class="tg-search" :placeholder="t('tg_search')" :aria-label="t('tg_search')" autocomplete="off" data-field="bot-search" />
        <select v-model="stateFilter" :aria-label="t('tg_filterState')" data-field="bot-state">
          <option value="">{{ t('tg_allStates') }}</option>
          <option v-for="id in STATES" :key="id" :value="id">{{ t('tg_s_' + id) }}</option>
        </select>
        <button v-if="query || stateFilter" class="quiet" type="button" @click="query = ''; stateFilter = ''">{{ t('tg_clearFilter') }}</button>
      </div>
      <p v-if="stateCounts.length" class="hint tg-counts" data-field="bot-states"><span v-for="item in stateCounts" :key="item.id">{{ t('tg_s_' + item.id) }}: <b>{{ item.n }}</b></span></p>
      <p v-if="!shownRows.length" class="hint" data-testid="telegram-no-match">{{ t('tg_noMatch') }}</p>
      <div v-else class="table-wrap"><table class="list">
        <thead><tr><th>{{ t('tg_colIsp') }}</th><th>{{ t('tg_colBot') }}</th><th>{{ t('tg_colState') }}</th><th>{{ t('tg_colPoll') }}</th><th>{{ t('tg_pairedCount') }}</th><th>{{ t('tg_lastConnection') }}</th><th>{{ t('tg_lastError') }}</th><th></th></tr></thead>
        <tbody><tr v-for="row in shownRows" :key="row.bot.id" :class="{ on: row.bot.id === openId }" :data-bot="row.bot.name">
          <td><b>{{ row.who }}</b><span v-if="row.bot.name" class="cell-sub">{{ row.bot.name }}</span></td>
          <td><bdi v-if="row.bot.username">@{{ row.bot.username }}</bdi><span v-else class="muted">{{ t('tg_noUsername') }}</span></td>
          <td><StatusPill :state="PILL[row.state]" :label="t('tg_s_' + row.state)" /></td>
          <td><bdi>{{ row.bot.last_poll_at ? formatStamp(row.bot.last_poll_at) : t('tg_never') }}</bdi></td>
          <td>{{ row.bot.paired_admins }}</td><td><bdi>{{ row.bot.last_connection_at ? formatStamp(row.bot.last_connection_at) : t('tg_never') }}</bdi></td>
          <td class="tg-err"><span v-if="row.bot.last_error" class="error" :title="row.bot.last_error">{{ errorLine(row.bot) }}</span><span v-else class="muted">—</span></td>
          <td class="actions nowrap"><button class="quiet" type="button" @click="row.bot.id === openId ? (openId = '', detail = null) : open(row.bot.id)">{{ row.bot.id === openId ? t('tg_close') : t('tg_manage') }}</button>
            <ActionMenu v-if="canWrite" :label="t('tg_more')" :aria="t('tg_more') + ' ' + (row.bot.name || row.who)" data-testid="bot-row-menu">
                <button class="am-item" type="button" role="menuitem" data-action="row-pairing" @click="openAt(row.bot, 'operators')">{{ t('tg_rowPairing') }}</button>
                <button class="am-item" type="button" role="menuitem" data-action="row-notifications" @click="openAt(row.bot, 'prefs')">{{ t('tg_rowNotifications') }}</button>
                <button class="am-item" type="button" role="menuitem" data-action="row-token" @click="openAt(row.bot, 'token')">{{ t('tg_rowToken') }}</button>
                <button class="am-item" type="button" role="menuitem" data-action="row-verify" :disabled="!row.bot.configured || !!busy" @click="rowVerify(row.bot)">{{ t('tg_verify') }}</button>
                <button v-if="!row.bot.enabled" class="am-item" type="button" role="menuitem" data-action="row-enable" :disabled="!row.bot.verified || !!busy" @click="rowToggle(row.bot, true)">{{ t('tg_enable') }}</button>
                <button v-else class="am-item" type="button" role="menuitem" data-action="row-disable" :disabled="!!busy" @click="rowToggle(row.bot, false)">{{ t('tg_disable') }}</button>
                <div class="am-sep" role="separator"></div>
                <button class="am-item danger" type="button" role="menuitem" data-action="row-delete" :disabled="!!busy" @click="rowRemove(row.bot)">{{ t('tg_remove') }}</button>
            </ActionMenu></td>
        </tr></tbody>
      </table></div>
    </section>

    <TelegramAddWizard v-if="adding" :candidates="candidates" :preset="add.owner_admin_id" @close="adding = false; load()" @manage="(id) => { adding = false; load().then(() => id && open(id)) }" />

    <!-- one bot -->
    <div v-if="detail" class="tg-overlay" @click.self="detail = null; openId = ''">
    <div class="tg-dialog" role="dialog" aria-modal="true" :aria-label="t('tg_manage')" @keydown.esc="detail = null; openId = ''">
      <button class="quiet" type="button" @click="detail = null; openId = ''">{{ t('tg_close') }}</button>
      <section class="card">
        <div class="card-head">{{ whose(detail.owner_admin_id) }}<span v-if="detail.username" class="chip">@{{ detail.username }}</span>
          <span class="spacer" /><StatusPill :state="PILL[stateOf(detail)]" :label="t('tg_s_' + stateOf(detail))" /></div>
        <table class="view"><tbody>
          <tr><th>{{ t('tg_configured') }}</th><td>{{ yesno(detail.configured) }}</td></tr>
          <tr><th>{{ t('tg_verified') }}</th><td>{{ yesno(detail.verified) }}</td></tr>
          <tr><th>{{ t('tg_enabled') }}</th><td>{{ yesno(detail.enabled) }}</td></tr>
          <tr><th>{{ t('tg_runtime') }}</th><td>{{ yesno(detail.runtime_allowed) }}</td></tr>
          <tr><th>{{ t('tg_gateSwitch') }}</th><td>{{ gateText(detail.gates) }}</td></tr>
          <tr><th>{{ t('tg_gateKill') }}</th><td>{{ detail.gates.kill_switch ? t('tg_present') : t('tg_absent') }}</td></tr>
          <tr><th>{{ t('tg_lastPoll') }}</th><td><bdi>{{ detail.last_poll_at ? formatStamp(detail.last_poll_at) : t('tg_never') }}</bdi></td></tr>
          <tr v-if="egressNow"><th>{{ t('tg_pathNow') }}</th><td data-field="bot-path"><b>{{ t('tgv_p_' + egressNow.active_path) }}</b> <span class="muted">{{ t('tg_pathShared') }}</span></td></tr>
          <tr v-if="detail.last_error"><th>{{ t('tg_lastError') }}</th><td class="error"><bdi>{{ detail.last_error }}</bdi></td></tr>
        </tbody></table>
        <p v-if="!detail.gates.switch" class="hint">{{ t('tg_switchOff') }}</p>
        <p class="hint">{{ t('tg_workerNote') }}</p>
        <form v-if="canWrite" class="row" @submit.prevent="saveName">
          <input v-model="botName" maxlength="64" :placeholder="t('tg_botName')" :aria-label="t('tg_botName')" /><button class="quiet" type="submit" :disabled="!!busy">{{ t('save') }}</button>
        </form>
        <div v-if="canWrite" class="row">
          <button v-if="!detail.enabled" class="primary" type="button" :disabled="!!busy || !detail.verified" @click="toggle(true)">{{ t('tg_enable') }}</button>
          <button v-else class="danger" type="button" :disabled="!!busy" @click="toggle(false)">{{ t('tg_disable') }}</button>
          <button class="quiet" type="button" :disabled="!!busy || !detail.verified" @click="retry">{{ t('tg_retry') }}</button>
          <span v-if="!detail.enabled && !detail.verified" class="hint">{{ t('tg_enableNeeds') }}</span>
        </div>
        <p v-if="!canWrite" class="hint">{{ t('tg_readOnly') }}</p>
      </section>

      <section v-if="canWrite" class="card" data-section="token">
        <div class="card-head">{{ t('tg_tokenTitle') }}</div>
        <p class="hint">{{ t('tg_tokenLead') }}</p>
        <form class="row" autocomplete="off" @submit.prevent="saveToken">
          <input v-model="token" type="password" required minlength="20" maxlength="128" autocomplete="off" spellcheck="false" :placeholder="t('tg_tokenField') + ' 123456789:AA…'" :aria-label="t('tg_tokenField')" />
          <button class="primary" type="submit" :disabled="!!busy || !token">{{ t('tg_tokenSave') }}</button>
        </form>
        <form class="row" @submit.prevent="verify">
          <input v-model="expected" maxlength="64" :placeholder="t('tg_expected')" :aria-label="t('tg_expected')" autocomplete="off" />
          <button class="quiet" type="submit" :disabled="!!busy || !detail.configured">{{ busy === 'verify' ? t('loading') : t('tg_verify') }}</button>
          <button class="danger" type="button" :disabled="!!busy || !detail.configured" @click="revoke">{{ t('tg_revoke') }}</button>
        </form>
        <p class="hint">{{ t('tg_verifyNote') }}</p>
      </section>

      <section class="card" data-section="features">
        <div class="card-head">{{ t('tg_featuresTitle') }}</div>
        <p class="hint">{{ t('tg_featuresLead') }}</p>
        <p v-if="families.length" class="hint" data-field="families">{{ t('tg_familiesLead') }} <b>{{ families.map((f) => t('tg_family_' + f)).join(' · ') }}</b></p>
        <fieldset v-for="group in FEATURE_GROUPS" :key="group.id" class="tg-group" :data-group="group.id">
          <legend>{{ t('tg_group_' + group.id) }}</legend>
          <div class="checks"><label v-for="name in group.items" :key="name" class="check">
            <input v-model="picked" type="checkbox" :value="name" :disabled="!canWrite || !allowed(name)" :title="canWrite && !allowed(name) ? (OWNER_ONLY.includes(name) ? t('tg_ownerOnly') : t('tg_cannotAdd')) : ''" />
            {{ t(featureKey(name)) }}<span v-if="OWNER_ONLY.includes(name)" class="cell-sub">{{ t('tg_ownerOnly') }}</span>
          </label></div>
        </fieldset>
        <button v-if="canWrite" class="primary" type="button" :disabled="!!busy" @click="saveFeatures">{{ t('tg_featuresSave') }}</button>
      </section>

      <section v-if="shopForm" class="card stack" data-block="bot-shop">
        <div class="card-head">{{ t('tg_shopTitle') }}</div>
        <p class="hint">{{ t('tg_shopLead') }}</p>
        <label class="field"><span>{{ t('tg_shopWelcome') }}</span><textarea v-model="shopForm.welcome" rows="3" maxlength="1000" :disabled="!canWrite" /></label>
        <div class="row">
          <label class="field"><span>{{ t('tg_shopCard') }}</span><input v-model="shopForm.card_number" dir="ltr" inputmode="numeric" maxlength="32" placeholder="6037 9911 1234 5678" :disabled="!canWrite" /></label>
          <label class="field"><span>{{ t('tg_shopHolder') }}</span><input v-model="shopForm.card_holder" maxlength="64" :disabled="!canWrite" /></label>
        </div>
        <div class="table-wrap"><table class="list">
          <thead><tr><th>{{ t('tg_shopProduct') }}</th><th>{{ t('tg_shopGroup') }}</th><th>{{ t('tg_shopDays') }}</th><th>{{ t('tg_shopPrice') }}</th><th></th></tr></thead>
          <tbody>
            <tr v-for="(p, i) in shopForm.products" :key="i">
              <td><input v-model="p.title" maxlength="64" :disabled="!canWrite" /></td>
              <td><select v-model="p.group_id" :disabled="!canWrite"><option v-for="g in shopForm.groups" :key="g.id" :value="g.id">{{ g.name }}</option></select></td>
              <td><input v-model="p.days" type="number" min="1" max="3650" dir="ltr" :disabled="!canWrite" /></td>
              <td><input v-model="p.price" type="number" min="0" step="1000" dir="ltr" :disabled="!canWrite" /></td>
              <td><button v-if="canWrite" class="quiet danger" type="button" @click="shopForm.products.splice(i, 1)">{{ t('tg_shopRemove') }}</button></td>
            </tr>
            <tr v-if="!shopForm.products.length"><td colspan="5" class="muted">{{ t('tg_shopNone') }}</td></tr>
          </tbody>
        </table></div>
        <div v-if="canWrite" class="row"><button class="quiet" type="button" :disabled="!shopForm.groups.length" @click="addProduct">{{ t('tg_shopAdd') }}</button><span class="spacer" /><button class="primary" type="button" :disabled="!!busy" data-action="save-shop" @click="saveShop">{{ t('tg_shopSave') }}</button></div>
      </section>

      <section v-if="isOwner()" class="card">
        <div class="card-head">{{ t('tg_originTitle') }}</div>
        <p class="hint">{{ t('tg_originLead') }}</p>
        <form class="row" @submit.prevent="saveOrigin">
          <input v-model="origin" type="url" maxlength="255" placeholder="https://acc.example.com" dir="ltr" /><button class="quiet" type="submit" :disabled="!!busy">{{ t('tg_originSave') }}</button>
        </form>
      </section>

      <section class="card" data-section="operators">
        <div class="card-head">{{ t('tg_opsTitle') }}</div>
        <p class="hint">{{ t('tg_opsLead') }}</p>
        <div v-if="detail.operators.length" class="table-wrap"><table class="list">
          <thead><tr><th>{{ t('tg_opAdmin') }}</th><th>{{ t('tg_opTelegram') }}</th><th>{{ t('tg_opSince') }}</th><th>{{ t('tg_pairExpires') }}</th><th></th></tr></thead>
          <tbody><tr v-for="op in detail.operators" :key="op.id">
            <td>{{ op.username || op.admin_id.slice(0, 8) }}</td>
            <td><bdi>{{ op.telegram_username ? '@' + op.telegram_username : '' }} <span class="cell-sub tech">#{{ op.telegram_user_id }}</span></bdi></td>
            <td><bdi>{{ formatStamp(op.bound_at) }}</bdi></td>
            <td><bdi>{{ op.expires_at ? formatStamp(op.expires_at) : '—' }}</bdi></td>
            <td class="actions"><button v-if="canWrite" class="danger" type="button" :disabled="!!busy" @click="dropOperator(op)">{{ t('tg_opRevoke') }}</button></td>
          </tr></tbody>
        </table></div>
        <p v-else class="hint">{{ t('tg_noOps') }}</p>
        <form v-if="canWrite" class="row" @submit.prevent="makePairing">
          <label>{{ t('tg_pairFor') }}
            <select v-model="pairAdmin" @change="prefAdmin = pairAdmin; loadPrefs()"><option v-for="item in operatorChoices" :key="item.id" :value="item.id">{{ item.label }}</option></select></label>
          <button class="primary" type="submit" :disabled="!!busy || !detail.verified">{{ t('tg_pairGo') }}</button>
          <span v-if="!detail.verified" class="hint">{{ t('tg_pairNeedsVerify') }}</span>
        </form>
        <div v-if="pairing" class="panel stack" role="status">
          <p>{{ t('tg_pairShow') }}</p>
          <p><bdi class="tech big">/start {{ pairing.code }}</bdi> <button class="quiet" type="button" @click="copyCode">{{ t('tg_copy') }}</button></p>
          <p class="hint">{{ t('tg_pairTtl') }} <bdi>{{ left }}</bdi> {{ t('tg_seconds') }}</p>
        </div>
      </section>

      <section class="card" data-section="prefs">
        <div class="card-head">{{ t('tg_prefsTitle') }}<span class="spacer" />
          <select v-model="prefAdmin" :aria-label="t('tg_opAdmin')" @change="loadPrefs"><option v-for="item in operatorChoices" :key="item.id" :value="item.id">{{ item.label }}</option></select></div>
        <p class="hint">{{ t('tg_prefsLead') }}</p>
        <div class="checks"><label v-for="kind in KINDS" :key="kind" class="check">
          <input type="checkbox" :checked="!!prefs[kind]" :disabled="!canWrite || !!busy" @change="setPref(kind, $event.target.checked)" />{{ t('tg_k_' + kind) }}
        </label></div>
      </section>

      <section class="card">
        <div class="card-head">{{ t('tg_eventsTitle') }}</div>
        <div v-if="events.length" class="table-wrap"><table class="list dense"><tbody>
          <tr v-for="(row, index) in events" :key="index"><td><bdi>{{ formatStamp(row.at) }}</bdi></td><td>{{ eventText(row) }}</td></tr>
        </tbody></table></div>
        <p v-else class="hint">{{ t('tg_noEvents') }}</p>
      </section>

      <section v-if="canWrite" class="card">
        <div class="card-head">{{ t('tg_dangerTitle') }}</div>
        <p class="hint">{{ t('tg_dangerLead') }}</p>
        <button class="danger" type="button" :disabled="!!busy" @click="removeBot">{{ t('tg_remove') }}</button>
      </section>
    </div></div>
  </template>
</template>

<style scoped>
.tg-head { align-items: center; }
.tg-group { border: 0; padding: 0; margin: 4px 0 8px; }
.tg-group legend { font-weight: 650; padding: 0; }
.tg-toolbar { align-items: center; gap: 8px; flex-wrap: wrap; }
.tg-search { min-width: 220px; flex: 1 1 220px; }
.tg-counts { display: flex; flex-wrap: wrap; gap: 6px 16px; }
.tg-err { max-width: 260px; overflow-wrap: anywhere; font-size: 13.5px; }
.tg-overlay { position: fixed; inset: 0; z-index: 100; background: var(--scrim); -webkit-backdrop-filter: blur(3px); backdrop-filter: blur(3px); padding: 20px; overflow: auto; }
.tg-dialog { max-width: 950px; margin: auto; background: var(--surface); color: var(--ink); border: 1px solid var(--line-strong); box-shadow: var(--shadow-pop); padding: 18px 20px; border-radius: var(--radius-lg); }
@media (max-width: 600px) { .tg-overlay { padding: 6px; } .tg-dialog { padding: 8px; } }
.steps { margin: 6px 0 0; padding-inline-start: 22px; display: grid; gap: 6px; }
.checks { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 8px 16px; margin: 8px 0 12px; }
.check { display: flex; gap: 8px; align-items: baseline; flex-wrap: wrap; }
.big { font-size: 1.15rem; letter-spacing: 0.04em; user-select: all; }
tr.on { background: var(--surface-2); }
</style>
