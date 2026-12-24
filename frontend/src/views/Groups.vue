<script setup>
import { onDataChanged } from "../changes"
import { computed, nextTick, onMounted, ref, watch } from "vue"
import { useRoute, useRouter } from "vue-router"
import { api } from "../api"
import ConfirmDialog from "../components/ConfirmDialog.vue"
import Icon from "../components/Icon.vue"
import ProvisioningProgress from "../components/ProvisioningProgress.vue"
import ServiceChips from "../components/ServiceChips.vue"
import ServiceDetails from "../components/ServiceDetails.vue"
import StatusPill from "../components/StatusPill.vue"
import { bytes } from "../format"
import { errorText, t } from "../i18n"
import { formatToman } from "../money"
import { can, isOwner, loadMe, post, say } from "../manage"
import { notify } from "../notify"
import { SERVICES, ceilingOf, configuredOf, inOrder, partialOf } from "../services"
import { useDirty } from "../useDirty"

const route = useRoute()
const router = useRouter()
const GB = 1073741824
const MB = 1048576
// a fixed allowance is typed as an amount and a unit (GB or MB)
const quotaBytes = (f) => Math.round(Number(f.quota_gb) * (f.quota_unit === "MB" ? MB : GB))
const amountOf = (value) => (value ? (value >= GB ? { amount: +(value / GB).toFixed(2), unit: "GB" } : { amount: +(value / MB).toFixed(2), unit: "MB" }) : { amount: "", unit: "GB" })
const items = ref([])
const resellers = ref([])
const error = ref("")
const loaded = ref(false)
const view = ref(route.query.focus === "create" ? "create" : "list")
const editing = ref(null)
const tab = ref("main")                // the editor's tab: main | services | access | pricing | tunnels (IBSng's Group Info is a tabbed attribute page too)
const filterText = ref("")            // the live filter above the list (IBSng's ISP / admin lists have one)
const showMain = computed(() => !editing.value || tab.value === "main")
const showServices = computed(() => !editing.value || tab.value === "services")
const formTab = computed(() => showMain.value || showServices.value)
const members = ref(null)
const saving = ref(false)
const egress = ref(null)               // the group's ordered tunnels and where its inbounds are routed (Owner only)
const egressPick = ref(["", "", "", ""])
const tunnelChoices = ref([])
const egressNote = ref("")
const egressError = ref("")

const noAccess = () => ({ ras: null, proxy_endpoint_id: null, wireguard_group_id: null })
const blank = () => ({
  reseller_id: String(route.query.reseller_id || ""), name: "", description: "", services: String(route.query.services || "").split(",").filter(Boolean),
  quota: "unlimited", quota_gb: "", quota_unit: "GB", session_cap: 1, idle: "", session_timeout: "", time_quota: "", rel_exp: "", abs_exp: "", access: noAccess(),
  scope: "catalog",                  // the Owner defines catalog groups that any ISP may be given; an ISP administrator's group is private to its ISP
})
const gf = ref(blank())
// ONE group definition, MANY ISPs: which ISPs may use a group is edited here and on the ISP page, from the same mapping (Owner only)
const access = ref(null)               // GET /api/groups/{id}/access: every ISP, whether it may use the group, and how many of its customers are in it
const accessPick = ref(new Set())
const accessFilter = ref("")
const accessNote = ref("")
const accessBusy = ref(false)
const fold = ref(null)                 // the previewed folding of per-ISP copies an older import made (Owner only)
const foldBusy = ref(false)
const rules = ref([])                  // active price rules, read-only here; they are managed on the Pricing page
const NUMBER = new Intl.NumberFormat("en-US")
const { dirty, markClean } = useDirty(gf)
const resellerById = computed(() => new Map(resellers.value.map((row) => [row.id, row])))
const ownerRow = computed(() => resellers.value.find((row) => row.owner_root))
const asCatalog = computed(() => !editing.value && isOwner() && gf.value.scope === "catalog")
const ispOf = computed(() => (asCatalog.value ? ownerRow.value : resellerById.value.get(editing.value ? editing.value.reseller_id : gf.value.reseller_id)))
const ceiling = computed(() => ceilingOf(ispOf.value))
const sessionMax = computed(() => (ispOf.value?.max_session_cap > 0 ? ispOf.value.max_session_cap : undefined))       // -1 is "no limit", never a maximum
const shown = computed(() => {
  const id = String(route.query.reseller_id || "")
  return id && view.value === "list" ? items.value.filter((row) => (row.isp_ids || []).includes(id)) : items.value      // an ISP's groups are the ones it may use
})
const rowsShown = computed(() => {
  const needle = filterText.value.trim().toLowerCase()
  return needle ? shown.value.filter((row) => [row.name, row.description, row.reseller_name, ...(row.isp_names || [])].join(" ").toLowerCase().includes(needle)) : shown.value
})
const accessRows = computed(() => (access.value ? access.value.isps.filter((row) => !accessFilter.value || row.name.toLowerCase().includes(accessFilter.value.toLowerCase())) : []))
const parentName = (row) => (row.parent_id ? access.value?.isps.find((item) => item.id === row.parent_id)?.name || "" : "")
const keptCustomers = computed(() => (access.value ? access.value.isps.filter((row) => !accessPick.value.has(row.id) && row.customers > 0).reduce((sum, row) => sum + row.customers, 0) : 0))
function quotaLabel(item) {
  if (item.quota_mode === "unlimited") return t("unlimited")
  if (item.quota_mode === "limited" || item.quota_basis === "lifetime") return bytes(item.traffic_quota_bytes || item.allowance_bytes)
  if (item.quota_basis === "renewal") return bytes(item.allowance_bytes) + " · " + t("renewal")
  if (item.quota_basis === "mixed") return bytes(item.traffic_quota_bytes) + " · " + t("renewal")
  if (item.traffic_quota_bytes) return bytes(item.traffic_quota_bytes)
  return t("storedOpen")
}
// the stored relative expiry is a number of seconds; the form works in days and leaves any other stored format untouched
const toDays = (raw) => (/^\d+$/.test(raw || "") ? String(+(Number(raw) / 86400).toFixed(2)) : raw || "")
const toSeconds = (days) => (/^\d+(\.\d+)?$/.test(String(days)) ? String(Math.round(Number(days) * 86400)) : String(days))
const attr = (item, name) => (item.attributes || []).find((row) => row.name === name)?.value || ""
// the default validity: the group's own seconds, else the stored relative-expiry attribute of an imported group
const secondsOf = (item) => item.relative_seconds ?? (/^\d+$/.test(attr(item, "rel_exp_date")) ? Number(attr(item, "rel_exp_date")) : null)
const hours = (seconds) => (seconds ? Math.round(seconds / 3600) : "")

async function load() {
  try {
    items.value = (await api("/api/groups")).items
    resellers.value = (await api("/api/resellers")).items
    if (can("pricing.read")) rules.value = (await api("/api/pricing/rules?status=active")).items
    if (isOwner()) fold.value = await api("/api/groups/consolidation").catch(() => null)
    if (!gf.value.reseller_id && resellers.value.length === 1) gf.value.reseller_id = resellers.value[0].id
    markClean()
  } catch (exc) { error.value = errorText(exc.message) } finally { loaded.value = true }
}

// ---- the six services, with the ISP ceiling shown as a restriction ----
const isPartial = (service) => !!editing.value && partialOf(editing.value).includes(service.id)
function toggleService(id) {
  const next = new Set(gf.value.services)
  next.has(id) ? next.delete(id) : next.add(id)
  gf.value.services = inOrder([...next])
}
const blocked = (service) => !ceiling.value.has(service.id)
// the rows come from the server's service registry (an implemented family appears here by itself; SSH does once its backend exists)
const catalog = ref(null)
const svcRows = computed(() => (catalog.value?.items || SERVICES.filter((service) => !service.registry)).map((item) => ({ id: item.id, label: item.label || SERVICES.find((service) => service.id === item.id)?.label || item.id })))
async function loadCatalog() { try { catalog.value = await api("/api/business/services") } catch { catalog.value = null } }
function setService(id, on) {
  const next = new Set(gf.value.services)
  on ? next.add(id) : next.delete(id)
  gf.value.services = inOrder([...next])
  impact.value = null
}
// what saving would do to the members, read before anything is saved; and the separate, confirmed step that provisions them
const impact = ref(null)
const impactBusy = ref(false)
async function previewImpact() {
  impactBusy.value = true
  try { impact.value = await api(`/api/business/groups/${editing.value.id}/services/preview`, { method: "POST", body: JSON.stringify({ services: inOrder(gf.value.services) }) }) } catch (exc) { notify(errorText(exc.message), "error") } finally { impactBusy.value = false }
}
const impactOf = (id) => impact.value?.families.find((row) => row.family === id)
const provisionable = computed(() => BACKENDS.filter((id) => gf.value.services.includes(id)))        // the backend families this group offers (as saved or as being edited)
const provisionFor = ref(null)          // { id, name, families, scan, queued, backend, confirming, typed, busy }: the confirmed job that provisions the group's existing members
const BACKENDS = ["proxy", "wireguard"]
const BIG = 50                            // from this many members the confirmation asks for the number to be typed
async function openProvision(families) {
  provisionFor.value = { id: editing.value ? editing.value.id : "", name: editing.value ? editing.value.name : "", families, scan: null, queued: null, backend: null, confirming: false, typed: "", busy: false }
  await scanProvision()
}
async function scanProvision() {
  const pf = provisionFor.value
  pf.busy = true
  try {
    pf.scan = await api("/api/business/provisioning/repair", { method: "POST", body: JSON.stringify({ group_id: pf.id, families: pf.families }) })        // no limit: the whole group is looked at
    const read = await api(`/api/business/groups/${pf.id}/services/preview`, { method: "POST", body: JSON.stringify({ services: pf.families }) }).catch(() => null)
    pf.backend = read ? Object.fromEntries(read.families.map((row) => [row.family, row.backend])) : null
  } catch (exc) { notify(errorText(exc.message), "error") } finally { pf.busy = false }
}
const provConfirmReady = computed(() => !!provisionFor.value?.scan && (provisionFor.value.scan.matched < BIG || String(provisionFor.value.typed).trim() === String(provisionFor.value.scan.matched)))
async function queueProvision() {
  const pf = provisionFor.value
  pf.confirming = false
  pf.busy = true
  try {
    const done = await api("/api/business/provisioning/repair", { method: "POST", body: JSON.stringify({ group_id: pf.id, families: pf.families, confirm: true, confirm_count: pf.scan.matched }) })       // ONE confirmation: every matching member is queued
    pf.queued = done.queued
    pf.scan = null
  } catch (exc) { notify(errorText(exc.message), "error"); await scanProvision() } finally { pf.busy = false }
}
const backendProblems = computed(() => (provisionFor.value?.backend ? Object.entries(provisionFor.value.backend).filter(([family, row]) => provisionFor.value.families.includes(family) && row && !row.ready) : []))
const familyLabel = (id) => t(SERVICES.find((service) => service.id === id)?.label || "svc_classic")
loadCatalog()

const groupRules = computed(() => !editing.value ? [] : rules.value.filter((rule) => rule.group_id === editing.value.id || (!rule.group_id && (!rule.reseller_id || rule.reseller_id === editing.value.reseller_id))))
const ruleScope = (rule) => (rule.group_id ? t("group") : rule.reseller_id ? t("homeIsp") : t("prEveryone"))
const familyName = (rule) => (rule.service_family ? t(SERVICES.find((service) => service.id === rule.service_family)?.label || "svc_classic") : rule.protocol ? rule.protocol + " (" + t("pr_legacy") + ")" : "")
const ruleMatches = (rule) => [familyName(rule), rule.duration_days ? rule.duration_days + " " + t("prDays") : "", rule.quota_bytes === -1 ? t("unlimited") : rule.quota_bytes ? bytes(rule.quota_bytes) : ""].filter(Boolean).join(" · ") || t("prAny")

// ---- edit one group ----
function edit(item, to = "main") {
  editing.value = item
  tab.value = to
  access.value = null
  view.value = "list"
  const renewal = item.quota_basis === "renewal"
  gf.value = {
    reseller_id: item.reseller_id, name: item.name, description: item.description || "", services: inOrder(configuredOf(item)),
    quota: renewal ? "renewal" : (item.quota_mode === "limited" || item.traffic_quota_bytes ? "limited" : (item.quota_mode === "unlimited" ? "unlimited" : "stored")),
    quota_gb: amountOf(renewal ? item.allowance_bytes : item.traffic_quota_bytes).amount, quota_unit: amountOf(renewal ? item.allowance_bytes : item.traffic_quota_bytes).unit,
    session_cap: item.session_cap, idle: item.idle_timeout_seconds || "", session_timeout: item.session_timeout_seconds || "", time_quota: item.online_time_quota_seconds || "",
    rel_exp: toDays(secondsOf(item) === null ? attr(item, "rel_exp_date") : String(secondsOf(item))), abs_exp: attr(item, "abs_exp_date"),
    access: { ras: item.permitted_ras ?? null, proxy_endpoint_id: item.proxy_endpoint_id ?? null, wireguard_group_id: item.wireguard_group_id ?? null },
  }
  markClean()
  members.value = null
  loadEgress(item)
  if (to === "access") openAccess(item)
}
// a click on a row opens the editor for whoever may edit, else the member list
function openRow(item) { (can("groups.edit") || can("groups.policy")) ? edit(item) : showMembers(item) }
function cancelEdit() {
  if (dirty.value && !window.confirm(t("unsavedLeave"))) return
  editing.value = null
  access.value = null
  gf.value = blank()
  markClean()
}
// The form validates itself (novalidate): a required field that sits on the other tab cannot show the browser's message, so that tab is opened first, then the field says what is wrong.
async function submitForm(event) {
  const bad = event.target.querySelector(":invalid")
  if (bad) {
    const owner = bad.closest("[data-tab]")
    if (owner && editing.value && tab.value !== owner.dataset.tab) { tab.value = owner.dataset.tab; await nextTick() }
    bad.reportValidity()
    return
  }
  if (editing.value) await saveGroup()
  else await create()
}
async function saveGroup() {
  const f = gf.value
  saving.value = true
  const body = { clear_traffic_quota: false, clear_renewal: false }
  if (f.quota === "limited") { body.quota_mode = "limited"; body.traffic_quota_bytes = quotaBytes(f); body.clear_renewal = true }
  else if (f.quota === "unlimited") { body.quota_mode = "unlimited"; body.clear_renewal = true }
  else if (f.quota === "renewal") { body.renewal_bytes = quotaBytes(f); body.clear_traffic_quota = true }
  else body.clear_traffic_quota = true
  body.session_cap = Number(f.session_cap)
  if ((f.description || "").trim() !== (editing.value.description || "")) body.description = f.description.trim()       // a note is a plain edit; only sent when changed
  body.services = inOrder(f.services)
  const was = editing.value
  const before = { ras: was.permitted_ras ?? null, proxy_endpoint_id: was.proxy_endpoint_id ?? null, wireguard_group_id: was.wireguard_group_id ?? null }
  if (JSON.stringify(f.access.ras) !== JSON.stringify(before.ras)) body.permitted_ras = f.access.ras         // only what changed: each has its own permission
  if (f.access.proxy_endpoint_id !== before.proxy_endpoint_id) body.proxy_endpoint_id = f.access.proxy_endpoint_id
  if (f.access.wireguard_group_id !== before.wireguard_group_id) body.wireguard_group_id = f.access.wireguard_group_id
  if (f.idle) body.idle_timeout_seconds = Number(f.idle); else body.clear_idle_timeout = true
  if (f.time_quota) body.online_time_quota_seconds = Number(f.time_quota); else body.clear_time_quota = true
  if (f.session_timeout) body.session_timeout_seconds = Number(f.session_timeout); else body.clear_session_timeout = true
  body.rel_exp_date = f.rel_exp ? toSeconds(f.rel_exp) : ""
  body.abs_exp_date = f.abs_exp || ""
  try {
    await api("/api/groups/" + editing.value.id, { method: "POST", body: JSON.stringify(body) })
    notify(t("gr_saved"))
    const gained = inOrder(f.services).filter((id) => BACKENDS.includes(id) && !configuredOf(was).includes(id))
    editing.value = null
    impact.value = null
    gf.value = blank()
    markClean()
    await load()
    if (gained.length && isOwner()) { editing.value = null; provisionFor.value = { id: was.id, name: was.name, families: gained, scan: null, queued: null, backend: null, confirming: false, typed: "", busy: false }; await scanProvision() }          // never automatic: the preview is shown at once and ONE confirmation provisions everyone
  } catch (exc) { notify(errorText(exc.message), "error") } finally { saving.value = false }
}

// ---- create a group ----
async function create() {
  const f = gf.value
  if (!f.services.length) { notify(t("gr_pickServices"), "error"); return }
  saving.value = true
  try {
    const catalog = isOwner() && f.scope === "catalog"
    const made = await api("/api/groups", { method: "POST", body: JSON.stringify({
      ...(catalog ? { catalog: true } : { reseller_id: f.reseller_id }), name: f.name.trim(), session_cap: Number(f.session_cap),
      ...(f.description.trim() ? { description: f.description.trim() } : {}),
      services: inOrder(f.services),
      ...(f.access.ras !== null ? { permitted_ras: f.access.ras } : {}),
      ...(f.access.proxy_endpoint_id ? { proxy_endpoint_id: f.access.proxy_endpoint_id } : {}),
      ...(f.access.wireguard_group_id ? { wireguard_group_id: f.access.wireguard_group_id } : {}),
      traffic_quota_bytes: f.quota === "limited" ? quotaBytes(f) : null,
      online_time_quota_seconds: f.time_quota ? Number(f.time_quota) : null,
      idle_timeout_seconds: f.idle ? Number(f.idle) : null, session_timeout_seconds: f.session_timeout ? Number(f.session_timeout) : null,
    }) })
    const extra = {}
    if (f.quota === "unlimited") extra.quota_mode = "unlimited"
    if (f.rel_exp) extra.rel_exp_date = toSeconds(f.rel_exp)
    if (f.abs_exp) extra.abs_exp_date = f.abs_exp
    if (Object.keys(extra).length) await api("/api/groups/" + made.id, { method: "POST", body: JSON.stringify(extra) })
    notify(t("gr_created").replace("{name}", f.name.trim()))
    gf.value = { ...blank(), reseller_id: f.reseller_id, scope: f.scope, services: [] }
    markClean()
    view.value = "list"
    router.replace({ path: "/groups" })
    await load()
    const fresh = items.value.find((row) => row.id === made.id)
    if (catalog && fresh) edit(fresh, "access")          // a new catalog group is used by nobody until the Owner says who: its editor opens on ISP access
  } catch (exc) { notify(errorText(exc.message), "error") } finally { saving.value = false }
}

// ---- which ISPs may use a group (Owner) ----
async function openAccess(item) {
  accessNote.value = ""
  accessFilter.value = ""
  try {
    const view1 = await api("/api/groups/" + item.id + "/access")
    access.value = view1
    accessPick.value = new Set(view1.isps.filter((row) => row.allowed).map((row) => row.id))
  } catch (exc) { notify(errorText(exc.message), "error") }
}
function toggleIsp(id) {
  const next = new Set(accessPick.value)
  next.has(id) ? next.delete(id) : next.add(id)
  accessPick.value = next
}
const pickAll = (on) => { accessPick.value = new Set(on ? accessRows.value.map((row) => row.id).concat([...accessPick.value]) : [...accessPick.value].filter((id) => !accessRows.value.some((row) => row.id === id))) }
async function saveAccess() {
  accessBusy.value = true
  accessNote.value = ""
  try {
    const result = await api("/api/groups/" + access.value.group.id + "/access", { method: "PUT", body: JSON.stringify({ reseller_ids: [...accessPick.value] }) })
    access.value = result
    accessPick.value = new Set(result.isps.filter((row) => row.allowed).map((row) => row.id))
    const kept = (result.kept_customers || []).reduce((sum, row) => sum + row.customers, 0)
    accessNote.value = t("gr_accessSaved").replace("{n}", String(result.authorized)) + (kept ? " " + t("gr_accessKept").replace("{c}", String(kept)) : "")
    items.value = (await api("/api/groups")).items
    const again = items.value.find((row) => row.id === (editing.value && editing.value.id))
    if (again) editing.value = again          // the header's ISP count follows the saved mapping
  } catch (exc) { notify(errorText(exc.message), "error") } finally { accessBusy.value = false }
}

// ---- fold the per-ISP copies an older import made (Owner, previewed, verified customer by customer) ----
const foldPending = () => !!fold.value && (fold.value.sets.length > 0 || (fold.value.rehome || []).length > 0)
async function runFold() {
  if (!window.confirm(t("gr_foldConfirm").replace("{n}", String(fold.value.folded_copies)))) return
  foldBusy.value = true
  try {
    const result = await api("/api/groups/consolidate", { method: "POST", body: "{}" })
    notify(t("gr_foldDone").replace("{n}", String(result.folded)).replace("{g}", String(result.groups_after)))
    await load()
  } catch (exc) {
    // A slow proxy can answer "timed out" while the server finishes (it checks every customer first): look again before reporting a failure.
    await new Promise((resolve) => setTimeout(resolve, 4000))
    await load()
    if (!foldPending() && String(exc.message).match(/timed? ?out|504|<html|gateway/i)) notify(t("gr_foldLate"))
    else notify(errorText(exc.message), "error")
  } finally { foldBusy.value = false }
}

// ---- members ----
async function showMembers(item) {
  try { members.value = { name: item.name, id: item.id, ...(await api("/api/groups/" + item.id + "/members?page_size=12")) } } catch (exc) { notify(errorText(exc.message), "error") }
}

// ---- egress tunnels (Owner) ----
async function loadEgress(item) {
  egress.value = null
  egressNote.value = ""
  egressError.value = ""
  if (!isOwner()) return
  try {
    const [view1, tunnels] = await Promise.all([api("/api/groups/" + item.id + "/egress"), api("/api/tunnels")])
    egress.value = view1
    tunnelChoices.value = tunnels.items.filter((row) => row.state !== "removed")
    egressPick.value = [0, 1, 2, 3].map((index) => view1.tunnel_ids[index] || "")
  } catch (exc) { egressError.value = say(exc) }
}
async function saveEgress() {
  egressError.value = ""
  egressNote.value = ""
  try {
    egress.value = await post("/api/groups/" + editing.value.id + "/egress", { tunnel_ids: egressPick.value.filter(Boolean) })
    egressNote.value = t("m_egressSaved")
  } catch (exc) { egressError.value = say(exc) }
}

watch(tab, (value) => { if (value === "access" && isOwner() && editing.value && !access.value) openAccess(editing.value) })
watch(() => route.query.focus, (value) => { view.value = value === "create" ? "create" : "list" })
watch(view, (value) => {
  if (value === "create" && editing.value) { editing.value = null; gf.value = { ...blank(), reseller_id: gf.value.reseller_id }; markClean() }          // a new group never starts from the values of the group just edited
  if (value === "create") editing.value = null
  const wants = value === "create" ? "create" : undefined
  if (route.query.focus !== wants) router.replace({ path: "/groups", query: wants ? { focus: wants } : {} })
})
onMounted(async () => { await loadMe(); await load() })
onDataChanged(["/api/groups", "/api/business", "/api/pricing"], load)
</script>

<template>
  <h1>{{ t('groups') }}</h1>
  <p v-if="error" class="error" role="alert"><Icon name="alert" :size="16" />{{ error }}</p>
  <div v-else-if="!loaded" class="pn"><div class="pn-body"><div class="skeleton" style="width: 40%; margin-bottom: 10px" /><div class="skeleton" /></div></div>
  <template v-else>
    <div v-if="!editing" class="tabs" role="tablist">
      <button type="button" role="tab" :class="{ on: view === 'list' }" @click="view = 'list'">{{ t('groupList') }}</button>
      <button v-if="can('groups.create')" type="button" role="tab" :class="{ on: view === 'create' }" @click="view = 'create'">{{ t('addGroup') }}</button>
    </div>

    <!-- the confirmed step that provisions the existing members of a group (never automatic) -->
    <div v-if="provisionFor" class="pn" data-panel="group-provision">
      <div class="pn-head"><b>{{ t('gr_prov_title') }}</b><span class="sub">{{ provisionFor.name }}</span><span class="spacer" /><button class="ib" type="button" :aria-label="t('close')" @click="provisionFor = null"><Icon name="x" :size="15" /></button></div>
      <div class="pn-body">
        <p class="hint">{{ t('gr_impact_note') }}</p>
        <p v-for="[family, row] in backendProblems" :key="family" class="error" role="alert" data-field="prov-backend"><Icon name="alert" :size="14" /> {{ t('gr_prov_backend').replace('{family}', familyLabel(family)).replace('{reason}', errorText(row.reason)) }}</p>
        <template v-if="provisionFor.scan">
          <p v-if="provisionFor.scan.matched" data-field="prov-matched">{{ t('gr_prov_matched').replace('{n}', provisionFor.scan.matched) }}</p>
          <p v-else class="ok" data-field="prov-none">{{ t('gr_prov_none') }}</p>
        </template>
        <p v-if="provisionFor.queued !== null" class="ok" data-field="prov-queued">{{ t('gr_prov_done').replace('{n}', provisionFor.queued) }}</p>
        <div class="row">
          <button type="button" class="outline" :disabled="provisionFor.busy" data-action="group-prov-check" @click="scanProvision">{{ t('gr_prov_check') }}</button>
          <button v-if="provisionFor.scan && provisionFor.scan.matched" type="button" class="primary" :disabled="provisionFor.busy" data-action="group-prov-confirm" @click="provisionFor.confirming = true; provisionFor.typed = ''">{{ t('gr_prov_confirm').replace('{n}', provisionFor.scan.matched) }}</button>
        </div>
        <ProvisioningProgress v-if="provisionFor.queued !== null" :group-id="provisionFor.id" />
      </div>
      <ConfirmDialog v-if="provisionFor.confirming && provisionFor.scan" :title="t('gr_prov_title')" :confirm-label="t('gr_prov_confirm').replace('{n}', provisionFor.scan.matched)" :danger="false" :confirm-disabled="!provConfirmReady" @cancel="provisionFor.confirming = false" @confirm="queueProvision">
        <p>{{ t('gr_prov_matched').replace('{n}', provisionFor.scan.matched) }} {{ t('pv_note') }}</p>
        <label v-if="provisionFor.scan.matched >= BIG" class="field"><span>{{ t('pp_typeCount').replace('{n}', provisionFor.scan.matched) }}</span><input v-model="provisionFor.typed" inputmode="numeric" data-field="prov-confirm-count" /></label>
      </ConfirmDialog>
    </div>

    <!-- ONE editor for a new group and for an existing one: tabs (Main, Services, ISP access, Pricing, Tunnels) like IBSng's Group Info; the account defaults a customer inherits are on Main -->
    <div v-if="view === 'create' || editing" class="pn" data-panel="group-editor">
      <div v-if="editing" class="pn-head">
        <template v-if="editing">
          <button class="pn-back" type="button" data-action="group-back" @click="cancelEdit"><Icon name="chevron" :size="14" />{{ t('groupList') }}</button>
          <b>{{ editing.name }}</b><span class="tag">{{ editing.catalog ? t('gr_catalog') : t('gr_private') }}</span>
          <span class="sub">{{ editing.catalog ? '' : t('homeIsp') + ': ' + editing.reseller_name + ' · ' }}{{ t('members') }}: {{ editing.customers }} · {{ t('gr_isps') }}: {{ editing.isp_count }}</span>
          <span class="spacer" /><RouterLink class="btn" :to="{ path: '/users', query: { group_id: editing.id } }"><Icon name="users" :size="14" />{{ t('grp_openCustomers') }}</RouterLink>
        </template>
      </div>
      <div v-if="editing" class="pn-tabs" role="tablist">
        <button type="button" role="tab" data-tab-button="main" :aria-selected="tab === 'main'" :class="{ on: tab === 'main' }" @click="tab = 'main'">{{ t('grp_tab_main') }}</button>
        <button type="button" role="tab" data-tab-button="services" :aria-selected="tab === 'services'" :class="{ on: tab === 'services' }" @click="tab = 'services'">{{ t('services') }}</button>
        <button type="button" role="tab" data-tab-button="access" :aria-selected="tab === 'access'" :class="{ on: tab === 'access' }" @click="tab = 'access'">{{ t('grp_tab_access') }}</button>
        <button v-if="can('pricing.read')" type="button" role="tab" data-tab-button="pricing" :aria-selected="tab === 'pricing'" :class="{ on: tab === 'pricing' }" @click="tab = 'pricing'">{{ t('pricing') }}</button>
        <button v-if="isOwner() && egress" type="button" role="tab" data-tab-button="tunnels" :aria-selected="tab === 'tunnels'" :class="{ on: tab === 'tunnels' }" @click="tab = 'tunnels'">{{ t('m_egress') }}</button>
      </div>

      <form v-show="formTab" novalidate @submit.prevent="submitForm">
        <div v-if="!editing" class="fs">
          <div class="fg">
            <label v-if="isOwner()" class="field span2"><span>{{ t('gr_scope') }}</span><select v-model="gf.scope"><option value="catalog">{{ t('gr_scopeCatalog') }}</option><option value="isp">{{ t('gr_scopeIsp') }}</option></select>
              <span class="hint">{{ gf.scope === 'catalog' ? t('gr_scopeCatalogHint') : t('gr_scopeIspHint') }}</span></label>
            <label v-if="!asCatalog" class="field"><span>{{ t('homeIsp') }}</span><select v-model="gf.reseller_id" required><option value="">{{ t('resellers') }}</option><option v-for="row in resellers" :key="row.id" :value="row.id">{{ row.name }}</option></select></label>
            <label class="field"><span>{{ t('group') }}</span><input v-model="gf.name" required minlength="2" /></label>
            <label class="field wide"><span>{{ t('gr_description') }}</span><input v-model="gf.description" maxlength="240" :placeholder="t('gr_descriptionHint')" /></label>
          </div>
        </div>

        <div v-show="showMain" data-tab="main">
          <div v-if="editing" class="fs">
            <div class="fg"><label class="field wide"><span>{{ t('gr_description') }}</span><input v-model="gf.description" maxlength="240" :placeholder="t('gr_descriptionHint')" :disabled="!can('groups.edit')" /></label></div>
          </div>
          <div class="fs">
            <div class="fs-title">{{ t('gr_defaults') }}<span class="hint">{{ t('gr_defaultsHint') }}</span></div>
            <div class="fg">
              <label class="field"><span>{{ t('traffic') }}</span>
                <span class="pair">
                  <select v-model="gf.quota"><option value="unlimited">{{ t('unlimited') }}</option><option value="limited">{{ t('limited') }}</option><option v-if="editing" value="renewal">{{ t('renewal') }}</option><option v-if="editing && gf.quota === 'stored'" value="stored">{{ t('storedOpen') }}</option></select>
                  <template v-if="gf.quota === 'limited' || gf.quota === 'renewal'">
                    <input v-model="gf.quota_gb" type="number" min="0.01" step="any" required :aria-label="t('pl_amount')" data-field="group-traffic-amount" />
                    <select v-model="gf.quota_unit" :aria-label="t('pl_amount')" data-field="group-traffic-unit"><option value="GB">GB</option><option value="MB">MB</option></select>
                  </template>
                </span></label>
              <label class="field" :title="t('ml_group')"><span>{{ t('ml_label') }}</span><input v-model="gf.session_cap" type="number" min="1" :max="sessionMax" required data-field="group-multilogin" /></label>
              <label class="field"><span>{{ t('gr_validityDays') }}</span><input v-model="gf.rel_exp" class="tech" :placeholder="t('gr_validityHint')" /></label>
              <label class="field"><span>{{ t('absoluteExpiry') }}</span><input v-model="gf.abs_exp" class="tech" /></label>
            </div>
            <div class="notes">
              <span>{{ t('ml_groupHint') }}</span>
              <span v-if="sessionMax"><Icon name="lock" :size="12" /> {{ t('gr_ispLimit').replace('{n}', String(sessionMax)) }}</span>
              <span>{{ t('gr_validityNote') }}</span>
            </div>
            <div class="fs-title" style="margin-top: 12px">{{ t('limits') }}</div>
            <div class="fg">
              <label class="field"><span>{{ t('idleTimeout') }}</span><input v-model="gf.idle" type="number" min="1" /></label>
              <label class="field"><span>{{ t('sessionTimeout') }}</span><input v-model="gf.session_timeout" type="number" min="1" /></label>
              <label class="field"><span>{{ t('timeQuota') }}</span><input v-model="gf.time_quota" type="number" min="1" /></label>
            </div>
            <p v-if="can('pricing.read')" class="hint" style="margin-top: 8px"><Icon name="tag" :size="13" /> {{ t('gr_pricingNote') }} <RouterLink to="/pricing">{{ t('pricing') }}</RouterLink></p>
          </div>
        </div>

        <div v-show="showServices" data-tab="services">
          <div class="fs">
            <div class="fs-title">{{ t('sv_title') }}</div>
            <div class="table-wrap">
              <table class="svc-table" data-table="group-services">
                <thead><tr><th>{{ t('sv_th_service') }}</th><th>{{ t('sv_th_group') }}</th><th>{{ t('sv_th_isp') }}</th><th v-if="impact">{{ t('gr_th_affected') }}</th></tr></thead>
                <tbody>
                  <tr v-for="service in svcRows" :key="service.id" :data-group-service="service.id">
                    <td><b>{{ t(service.label) }}</b></td>
                    <td>
                      <select :value="gf.services.includes(service.id) ? 'on' : 'off'" :disabled="blocked(service) && !gf.services.includes(service.id)" :data-group-pick="service.id" :aria-label="t(service.label)" @change="setService(service.id, $event.target.value === 'on')">
                        <option value="on">{{ t('sv_on') }}</option><option value="off">{{ t('sv_off') }}</option>
                      </select>
                    </td>
                    <td><span :class="blocked(service) ? 'off' : 'on'">{{ blocked(service) ? t('cu_notInCeiling') : t('sv_eff_allowed') }}</span><small v-if="isPartial(service)"> · {{ t('gr_partial') }}</small></td>
                    <td v-if="impact" class="impact" :data-impact="service.id">
                      <template v-if="impactOf(service.id)">
                        <span v-if="impactOf(service.id).gain">{{ t('gr_impact_gain').replace('{n}', impactOf(service.id).gain) }}</span>
                        <span v-if="impactOf(service.id).lose">{{ t('gr_impact_lose').replace('{n}', impactOf(service.id).lose) }}</span>
                        <span v-if="impactOf(service.id).override_kept" class="muted">{{ t('gr_impact_kept').replace('{n}', impactOf(service.id).override_kept) }}</span>
                        <span v-if="impactOf(service.id).isp_blocked" class="muted">{{ t('gr_impact_blocked').replace('{n}', impactOf(service.id).isp_blocked) }}</span>
                        <span v-if="impactOf(service.id).needs_provisioning">{{ t('gr_impact_prov').replace('{n}', impactOf(service.id).needs_provisioning) }}</span>
                        <span v-if="impactOf(service.id).queue_size" data-field="impact-queue">{{ t('gr_impact_queue').replace('{n}', impactOf(service.id).queue_size) }}</span>
                        <span v-if="impactOf(service.id).already_provisioned" class="muted" data-field="impact-done">{{ t('gr_impact_done').replace('{n}', impactOf(service.id).already_provisioned) }}</span>
                        <span v-if="impactOf(service.id).wanted && impactOf(service.id).backend && !impactOf(service.id).backend.ready" class="error" data-field="impact-backend">{{ t('gr_impact_backend').replace('{reason}', errorText(impactOf(service.id).backend.reason)) }}</span>
                        <span v-if="!impactOf(service.id).gain && !impactOf(service.id).lose" class="muted">—</span>
                      </template>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div v-if="editing" class="row" style="margin-top: 8px">
              <button type="button" class="outline" :disabled="impactBusy" data-action="group-impact" @click="previewImpact">{{ t('gr_impact_btn') }}</button>
              <button v-if="isOwner() && provisionable.length" type="button" class="outline" :disabled="impactBusy" data-action="group-provision-open" @click="openProvision(provisionable)">{{ t('gr_prov_title') }}</button>
              <span v-if="impact" class="hint">{{ impact.members }} {{ t('members') }} · {{ t('gr_impact_note') }}</span>
            </div>
          </div>
          <div v-if="gf.services.length" class="fs">
            <div class="fs-title">{{ t('cu_assignment') }}</div>
            <ServiceDetails :services="gf.services" :engines="editing ? editing.effective_protocols : []" editable v-model:access="gf.access" />
          </div>
        </div>

        <div class="pn-foot">
          <button class="primary" type="submit" :disabled="saving || (editing && !dirty)">{{ editing ? t('save') : t('create') }}</button>
          <button v-if="editing" type="button" @click="cancelEdit">{{ t('cancel') }}</button>
          <span v-if="dirty" class="hint">{{ t('cu_unsaved') }}</span>
        </div>
      </form>

      <!-- which ISPs may use the group, and the ISP it belongs to -->
      <div v-if="editing && tab === 'access'" data-tab-panel="access">
        <div v-if="ispOf" class="fs">
          <dl class="kv">
            <div><dt>{{ t('homeIsp') }}</dt><dd><b>{{ ispOf.name }}</b><span class="tag">{{ editing.catalog ? t('gr_catalog') : t('gr_private') }}</span><RouterLink v-if="!editing.catalog" class="btn sm" :to="{ path: '/resellers', query: { id: ispOf.id } }">{{ t('openIsp') }}</RouterLink></dd></div>
            <div><dt>{{ t('gr_isps') }}</dt><dd><b class="num">{{ editing.isp_count }}</b><span v-if="editing.isp_names.length" class="muted">{{ editing.isp_names.join('، ') }}<template v-if="editing.isp_count > editing.isp_names.length"> …</template></span></dd></div>
            <div><dt>{{ t('is_servicesCeiling') }}</dt><dd><ServiceChips :item="ispOf" /></dd></div>
            <div><dt>{{ t('ml_label') }}</dt><dd><b class="num">{{ editing.session_cap }}</b><span v-if="ispOf.max_session_cap > 0" class="hint">/ {{ ispOf.max_session_cap }} <span class="tag">{{ t('gr_ispLimitShort') }}</span></span></dd></div>
            <div><dt>{{ t('members') }}</dt><dd><b class="num">{{ editing.customers }}</b><RouterLink class="btn sm" :to="{ path: '/users', query: { group_id: editing.id } }">{{ t('grp_openCustomers') }}</RouterLink></dd></div>
          </dl>
        </div>
        <!-- who may use this group (Owner): the same mapping the ISP page edits -->
        <div v-if="access" class="fs" data-form="group-access">
          <div class="fs-title">{{ t('gr_manageAccess') }}<span class="hint">{{ t('gr_accessHint') }}</span></div>
          <div class="pbar">
            <div class="grow"><input v-model="accessFilter" type="search" :placeholder="t('gr_findIsp')" :aria-label="t('gr_findIsp')" /></div>
            <button type="button" class="quiet" @click="pickAll(true)">{{ t('gr_selectAll') }}</button>
            <button type="button" class="quiet" @click="pickAll(false)">{{ t('gr_selectNone') }}</button>
            <span class="count">{{ t('gr_selected').replace('{n}', String(accessPick.size)) }} · {{ t('members') }}: {{ access.members_total }}</span>
          </div>
          <div v-if="access.isps.length" class="table-wrap" style="max-height: 300px; overflow: auto"><table class="list dense">
            <thead><tr><th class="chk" /><th>{{ t('resellers') }}</th><th>{{ t('gr_parentIsp') }}</th><th class="num">{{ t('gr_customersHere') }}</th><th /></tr></thead>
            <tbody><tr v-for="row in accessRows" :key="row.id">
              <td class="chk"><input type="checkbox" :checked="accessPick.has(row.id)" :aria-label="row.name" @change="toggleIsp(row.id)" /></td>
              <td><b>{{ row.name }}</b><span v-if="row.owner_root" class="tag">{{ t('gr_ownerRow') }}</span></td>
              <td class="muted">{{ parentName(row) || '—' }}</td>
              <td class="num">{{ row.customers }}</td>
              <td><span v-if="row.customers > 0 && !accessPick.has(row.id)" class="tag warn" :title="t('gr_keepHint')">{{ t('gr_keepsCustomers') }}</span></td>
            </tr></tbody></table></div>
          <p v-else class="empty">{{ t('empty') }}</p>
          <p v-if="keptCustomers" class="notice" role="note"><Icon name="info" :size="14" />{{ t('gr_keepNote').replace('{c}', String(keptCustomers)) }}</p>
          <div class="row" style="margin-top: 8px"><button class="primary" type="button" :disabled="accessBusy" @click="saveAccess">{{ t('save') }}</button></div>
          <p v-if="accessNote" class="ok" role="status"><Icon name="check" :size="15" />{{ accessNote }}</p>
        </div>
      </div>

      <!-- the group's prices (read-only here; they are managed on the Pricing page) -->
      <div v-if="editing && tab === 'pricing' && can('pricing.read')" class="fs" data-tab-panel="pricing">
        <div class="fs-title">{{ t('gr_pricing') }}<span class="spacer" /><RouterLink class="btn" to="/pricing">{{ t('pricing') }}</RouterLink></div>
        <div v-if="groupRules.length" class="table-wrap"><table class="list dense">
          <thead><tr><th>{{ t('prOperation') }}</th><th>{{ t('prMatches') }}</th><th>{{ t('gr_ruleScope') }}</th><th class="num">{{ t('wAmount') }}</th></tr></thead>
          <tbody><tr v-for="rule in groupRules" :key="rule.id"><td>{{ t(rule.operation === 'create' ? 'prCreate' : 'renewal') }}</td><td>{{ ruleMatches(rule) }}</td><td><span class="tag">{{ ruleScope(rule) }}</span></td>
            <td class="num"><bdi>{{ formatToman(rule.amount, rule.currency) }}</bdi> <span class="muted">{{ t('wToman') }}</span></td></tr></tbody>
        </table></div>
        <p v-else class="hint">{{ t('gr_noPricing') }}</p>
      </div>

      <!-- egress tunnels (Owner) -->
      <div v-if="editing && tab === 'tunnels' && isOwner() && egress" class="fs" data-form="egress" data-tab-panel="tunnels">
        <div class="fs-title">{{ t('m_egress') }}<span class="hint">{{ t('m_egressNote') }}</span></div>
        <form class="fg" @submit.prevent="saveEgress">
          <label v-for="(label, index) in ['m_egressPrimary', 'm_egressBackup', 'm_egressBackup', 'm_egressBackup']" :key="index" class="field"><span>{{ t(label) }}</span>
            <select v-model="egressPick[index]"><option value="">—</option>
              <option v-for="row in tunnelChoices" :key="row.id" :value="row.id" :disabled="egressPick.includes(row.id) && egressPick[index] !== row.id">{{ row.name }} · {{ row.source.name }} → {{ row.exit.name }}</option></select></label>
          <div class="field wide"><button class="primary" type="submit" data-action="save-egress" style="justify-self: start">{{ t('save') }}</button></div>
        </form>
        <p v-if="egressNote" class="ok"><Icon name="check" :size="15" />{{ egressNote }}</p>
        <p v-if="egressError" class="error" role="alert"><Icon name="alert" :size="15" />{{ errorText(egressError) }}</p>
        <div v-if="egress.tunnels.length" class="table-wrap" data-step="egress-state">
          <table class="list dense"><thead><tr><th>#</th><th>{{ t('m_tunnel') }}</th><th>{{ t('m_status') }}</th><th>{{ t('m_exitIp') }}</th></tr></thead>
            <tbody><tr v-for="row in egress.tunnels" :key="row.id"><td class="num">{{ row.position }}</td><td>{{ row.name }} <span class="cell-sub">{{ row.source }} → {{ row.exit }}</span></td>
              <td><StatusPill :state="row.ready ? 'ready' : row.state" :label="row.ready ? t('m_egressReady') : t('m_egressNotReady')" /></td><td class="tech">{{ row.observed_exit_ip || "—" }}</td></tr></tbody></table>
        </div>
        <p v-for="row in egress.serving" :key="row.endpoint + row.inbound_ref" :class="row.on_backup ? 'notice' : 'hint'" data-step="egress-serving">
          {{ row.endpoint }} #{{ row.inbound_ref }}: <b>{{ row.tunnel }}</b> {{ row.on_backup ? "(" + t('m_egressOnBackup') + ")" : "" }} · {{ row.state }}<span v-if="row.last_error"> · {{ errorText(row.last_error) }}</span>
        </p>
      </div>
    </div>

    <!-- the list: a live filter, one row per group, a click opens it -->
    <template v-if="view === 'list' && !editing">
      <!-- members of the chosen group (a read-only look for anyone who may see groups) -->
      <div v-if="members" class="pn">
        <div class="pn-head"><b>{{ t('membersTitle') }}</b><span class="sub">{{ members.name }} · {{ members.total }}</span><span class="spacer" />
          <RouterLink class="btn" :to="{ path: '/users', query: { group_id: members.id } }">{{ t('grp_openCustomers') }}</RouterLink>
          <button class="ib" type="button" :aria-label="t('close')" @click="members = null"><Icon name="x" :size="15" /></button></div>
        <div class="table-wrap"><table class="list dense"><thead><tr><th>{{ t('username') }}</th><th>{{ t('status') }}</th></tr></thead>
          <tbody><tr v-for="row in members.items" :key="row.id"><td><RouterLink class="tech" :to="'/users/' + row.id">{{ row.username }}</RouterLink></td><td><StatusPill :state="row.status" /></td></tr></tbody></table></div>
      </div>

      <!-- an older import made one copy of each group per ISP: the Owner can fold them into one, after a preview -->
      <div v-if="fold && (fold.sets.length || (fold.rehome || []).length) && isOwner()" class="pn" data-form="group-fold">
        <div class="pn-head"><b>{{ t('gr_foldTitle') }}</b></div>
        <div class="pn-body">
          <p v-if="fold.sets.length" class="hint">{{ t('gr_foldBody').replace('{n}', String(fold.folded_copies)).replace('{g}', String(fold.groups_after)).replace('{c}', String(fold.customers_affected)) }}</p>
          <p v-if="(fold.rehome || []).length" class="hint">{{ t('gr_foldRehome').replace('{r}', String(fold.rehome.length)).replace('{names}', fold.rehome.map((g) => g.name).join('، ')) }}</p>
          <p v-if="fold.exceptions.length" class="notice"><Icon name="info" :size="14" />{{ t('gr_foldExceptions').replace('{n}', String(fold.exceptions.length)).replace('{names}', fold.exceptions.map((e) => e.name).join('، ')) }}</p>
          <div class="row"><button class="primary" type="button" :disabled="foldBusy" @click="runFold">{{ t('gr_foldRun') }}</button></div>
        </div>
      </div>

      <div v-if="!items.length" class="empty"><b>{{ t('empty') }}</b></div>
      <template v-else>
        <div class="pbar">
          <div class="grow"><input v-model="filterText" type="search" data-field="group-filter" :placeholder="t('grp_filter')" :aria-label="t('grp_filter')" /></div>
          <span class="count">{{ t('grp_count').replace('{n}', String(rowsShown.length)).replace('{total}', String(shown.length)) }}</span>
        </div>
        <div class="table-wrap">
          <table class="list" data-table="group-list">
            <thead><tr><th class="rown">#</th><th>{{ t('group') }}</th><th>{{ t('services') }}</th><th class="num">{{ t('members') }}</th><th class="num hide-narrow">{{ t('gr_isps') }}</th><th class="num">{{ t('ml_label') }}</th><th>{{ t('pl_traffic') }}</th><th class="hide-narrow">{{ t('cu_validity') }}</th><th /></tr></thead>
            <tbody>
              <tr v-for="(item, index) in rowsShown" :key="item.id" class="go" :data-group="item.id" @click="openRow(item)">
                <td class="rown">{{ index + 1 }}</td>
                <td><span class="nm">{{ item.name }}</span> <span class="tag">{{ item.catalog ? t('gr_catalog') : t('gr_private') + ' · ' + item.reseller_name }}</span><span v-if="item.description" class="cell-sub">{{ item.description }}</span></td>
                <td><ServiceChips :item="item" /></td>
                <td class="num">{{ item.customers }}</td>
                <td class="num hide-narrow" :title="item.isp_names.join('، ')">{{ item.isp_count }}</td>
                <td class="num">{{ item.session_cap }}</td>
                <td :title="item.allowance_bytes || ''">{{ quotaLabel(item) }}</td>
                <td class="tech hide-narrow">{{ secondsOf(item) ? toDays(String(secondsOf(item))) + ' ' + t('cu_days') : (attr(item, 'abs_exp_date') || "—") }}</td>
                <td class="acts">
                  <button class="ib" type="button" :title="t('members')" :aria-label="t('members')" data-action="group-members" @click.stop="showMembers(item)"><Icon name="users" :size="15" /></button>
                  <button v-if="isOwner()" class="ib" type="button" :title="t('gr_manageAccess')" :aria-label="t('gr_manageAccess')" data-action="group-access" @click.stop="edit(item, 'access')"><Icon name="group" :size="15" /></button>
                  <button v-if="can('groups.edit') || can('groups.policy')" class="ib" type="button" :title="t('edit')" :aria-label="t('edit')" data-action="group-edit" @click.stop="edit(item)"><Icon name="edit" :size="15" /></button>
                </td>
              </tr>
              <tr v-if="!rowsShown.length"><td colspan="9" class="muted" style="text-align: center">{{ t('cu_none') }}</td></tr>
            </tbody>
          </table>
        </div>
      </template>
    </template>
  </template>
</template>
