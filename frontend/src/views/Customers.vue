<script setup>
import DateInput from "../components/DateInput.vue"
import { onDataChanged } from "../changes"
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from "vue"
import { useRoute, useRouter } from "vue-router"
import { api, forgetKey, keyFor } from "../api"
import Icon from "../components/Icon.vue"
import CustomerServices from "../components/CustomerServices.vue"
import MultiPick from "../components/MultiPick.vue"
import BatchHistory from "../components/BatchHistory.vue"
import FreshPasswordDialog from "../components/FreshPasswordDialog.vue"
import ProvisioningCheck from "../components/ProvisioningCheck.vue"
import { credentialBody, downloadFile, useFreshDownload } from "../credentialExport"
import ServiceDialog from "../components/ServiceDialog.vue"
import PersonalLinkDialog from "../components/PersonalLinkDialog.vue"
import ServiceChips from "../components/ServiceChips.vue"
import ServiceDetails from "../components/ServiceDetails.vue"
import StatusPill from "../components/StatusPill.vue"
import ProvisioningProgress from "../components/ProvisioningProgress.vue"
import { bytes as formatBytes, formatDate, formatStamp } from "../format"
import { errorText, t, useI18n } from "../i18n"
import { formatToman } from "../money"
import { can, isOwner, loadMe, me, usableBy } from "../manage"
import { notify } from "../notify"
import { SERVICES, configuredOf, effectiveOf, familyById, inOrder, loadRegistry, offered, partialOf } from "../services"
import { describePattern } from "../batchPattern"
import CustomerPopup from "../components/CustomerPopup.vue"
import { loadPhones, phones } from "../phones"
loadPhones()
import { useDirty } from "../useDirty"

const route = useRoute()
const router = useRouter()
const popupId = ref("")                      // the customer shown in CustomerPopup (after a single create, or a row opened from the list)
function openPopup(event, id) {
  if (event.ctrlKey || event.metaKey || event.shiftKey || event.button) return          // a new tab still opens the full page
  event.preventDefault()
  popupId.value = id
}
const GB = 1073741824
const MB = 1048576

const searched = ref(false)
const view = ref(route.query.tab === "history" ? "history" : ["create", "bulk"].includes(route.query.focus) ? route.query.focus : "list")        // list | create | bulk
const groups = ref([])
const resellers = ref([])
const money = ref(null)
const items = ref([])
const total = ref(0)
const page = ref(1)
const pageSize = ref(Number(localStorage.getItem("ng-page-size")) || 25)
const loading = ref(false)
const loaded = ref(false)
const error = ref("")
const selected = ref(null)
const form = ref({})
const passwords = ref({})
const showPasswords = ref(false)
const serviceDialog = ref(null)          // { customer, service } while a service popup is open
let hideTimer = null
const canSeePasswords = computed(() => can("customers.password.reveal"))
const canViewConfig = computed(() => can("customers.config.view"))
const canLink = computed(() => can("customers.config.share") || can("customers.config.revoke"))
const linkDialog = ref(null)             // the customer whose personal-link dialog is open
const sheet = ref(null)
const pilot = ref(null)
const pilotConfirm = ref(false)
const chosen = ref({})
const filtersOpen = ref(typeof window === "undefined" || window.innerWidth > 760)          // on a phone the filters fold behind one button (the active ones stay listed below)
const more = ref(!!(route.query.expires_from || route.query.expires_to))
const sort = ref({ key: "", dir: 1 })
const columnMenu = ref(false)
const COLUMNS = ["password", "isp", "group", "status", "services", "created", "quota", "expiry", "source"]
const columns = ref({ password: true, isp: true, group: true, status: true, services: true, created: false, quota: false, expiry: false, source: false, ...readColumns() })
// the server sorts the WHOLE result (not only the page on screen); these are the columns it can sort by
const SERVER_SORT = { username: "username", status: "status", isp: "isp", expiry: "expires", created: "created", usage: "usage" }
const blankFilters = () => ({
  q: String(route.query.q || ""), match: "partial", source_id: "", groups: route.query.group_id ? [String(route.query.group_id)] : [], isps: route.query.reseller_id ? [String(route.query.reseller_id)] : [],
  status: String(route.query.status || ""), presence: "",
  services: route.query.service ? [String(route.query.service)] : [], service_mode: "any", multi_service: false, created_month: "", expires_month: "", created_from: "", created_to: "", expires_from: String(route.query.expires_from || ""), expires_to: String(route.query.expires_to || ""), usage_min: "", remaining_max: "", quota_mode: "", include_children: route.query.include_children === "1", expiry: String(route.query.expiry || ""),
})
const filters = ref(blankFilters())

function readColumns() {
  try { return JSON.parse(localStorage.getItem("ng-columns") || "{}") } catch { return {} }
}
watch(columns, (value) => { try { localStorage.setItem("ng-columns", JSON.stringify(value)) } catch { /* private mode */ } }, { deep: true })

// ---- services: the six entitlements, read from the customer's group ----
const groupById = computed(() => new Map(groups.value.map((row) => [row.id, row])))
const resellerById = computed(() => new Map(resellers.value.map((row) => [row.id, row])))
// the families a group effectively gives its customers (after the ISP and ancestor ceilings)
const familiesOf = (group) => inOrder(effectiveOf(group))

function bytes(value) {
  return value === null || value === undefined ? t("unlimited") : formatBytes(value)
}
const ispName = (id) => resellerById.value.get(id)?.name || ""
function params(targetPage) {
  const query = new URLSearchParams({ page: String(targetPage), page_size: String(pageSize.value), match: filters.value.match || "partial" })
  if (sort.value.key && SERVER_SORT[sort.value.key]) query.set("order", (sort.value.dir < 0 ? "-" : "") + SERVER_SORT[sort.value.key])
  for (const [key, value] of Object.entries(filters.value)) {
    if (!value || key === "match" || (Array.isArray(value) && !value.length)) continue
    if (key === "services") query.set("protocol", value.join(","))                   // the search takes service family ids and honors per-customer narrowing
    else if (key === "service_mode") { if (filters.value.services.length > 1 && value === "all") query.set(key, "all") }
    else if (Array.isArray(value)) query.set(key, value.join(","))
    else if (key.endsWith("_from")) query.set(key, value + "T00:00:00")
    else if (key.endsWith("_to")) query.set(key, value + "T23:59:59")
    else query.set(key, value)
  }
  return query
}
let timer = null
function later() {
  clearTimeout(timer)
  timer = setTimeout(() => search(1), 300)
}
async function search(targetPage = 1) {
  error.value = ""
  loading.value = true
  page.value = targetPage
  try {
    const body = await api("/api/customers?" + params(targetPage).toString())
    items.value = body.items
    searched.value = true
    total.value = body.total
    passwords.value = {}
    chosen.value = {}
    if (showPasswords.value) await reveal(body.items.map((item) => item.id))
    else if (canSeePasswords.value && !passwordsDismissed) { showPasswords.value = true; await reveal(body.items.map((item) => item.id)) }          // the result shows the complete password straight away
  } catch (exc) { error.value = errorText(exc.message) } finally { loading.value = false }
}
function resetFilters() {
  filters.value = { ...blankFilters(), q: "", isps: [], groups: [] }
  search(1)
}
// what is filtering the list right now, as chips the operator can read and remove one by one
const chips = computed(() => {
  const f = filters.value
  const out = []
  if (f.q) out.push({ key: "q", text: t("username") + ": " + f.q })
  if (f.groups.length) out.push({ key: "groups", text: t("group") + ": " + f.groups.map((id) => groupById.value.get(id)?.name || id).join(", ") })
  if (f.isps.length) out.push({ key: "isps", text: t("homeIsp") + ": " + f.isps.map(ispName).join(", ") + (f.include_children ? " +" + t("cu_includeSub") : "") })
  if (f.status) out.push({ key: "status", text: t("status") + ": " + t("st_" + f.status) })
  if (f.presence) out.push({ key: "presence", text: t("presence") + ": " + t("st_" + f.presence) })
  if (f.services.length) out.push({ key: "services", text: t("services") + ": " + f.services.map((id) => t((SERVICES.find((x) => x.id === id) || {}).label || id)).join(f.service_mode === "all" ? " & " : " / ") })
  if (f.multi_service) out.push({ key: "multi_service", text: t("cu_multiService") })
  if (f.created_month) out.push({ key: "created_month", text: t("cu_createdIn") + ": " + f.created_month })
  if (f.expires_month) out.push({ key: "expires_month", text: t("cu_expiresIn") + ": " + f.expires_month })
  if (f.expiry) out.push({ key: "expiry", text: t("expiry") + ": " + t("cu_exp_" + f.expiry) })
  if (f.created_from || f.created_to) out.push({ key: "created", text: t("createdFrom") + ": " + (f.created_from || "…") + " → " + (f.created_to || "…") })
  if (f.expires_from || f.expires_to) out.push({ key: "expires", text: t("expiresFrom") + ": " + (f.expires_from || "…") + " → " + (f.expires_to || "…") })
  return out
})
function dropChip(key) {
  const f = filters.value
  if (key === "created") f.created_from = f.created_to = ""
  else if (key === "expires") f.expires_from = f.expires_to = ""
  else if (Array.isArray(f[key])) f[key] = []
  else if (typeof f[key] === "boolean") f[key] = false
  else f[key] = ""
  search(1)
}
const sorted = computed(() => items.value)             // already in the server's order
function sortBy(key) {
  if (!SERVER_SORT[key]) return
  sort.value = sort.value.key === key ? { key, dir: -sort.value.dir } : { key, dir: 1 }
  search(1)
}
const sortMark = (key) => (sort.value.key === key ? (sort.value.dir === 1 ? "▲" : "▼") : SERVER_SORT[key] ? "↕" : "")
const pages = () => Math.max(1, Math.ceil(total.value / pageSize.value))
watch(pageSize, (value) => { localStorage.setItem("ng-page-size", String(value)); search(1) })
const picked = computed(() => items.value.filter((item) => chosen.value[item.id]))
const allPicked = computed(() => items.value.length > 0 && picked.value.length === items.value.length)
function pickAll(on) {
  chosen.value = on ? Object.fromEntries(items.value.map((item) => [item.id, true])) : {}
}
const selectedIds = () => picked.value.map((item) => item.id)

// ---- credentials, printing, bulk state changes ----
let passwordsDismissed = false           // the operator hid them (or the time ran out): they come back only when asked for
async function reveal(ids) {
  if (!ids.length) return
  const body = await api("/api/customers/credentials", { method: "POST", body: JSON.stringify({ ids }) })
  const next = { ...passwords.value }
  for (const item of body.items) next[item.id] = item.available ? item.password : ""
  passwords.value = next
  clearTimeout(hideTimer)
  hideTimer = setTimeout(hidePasswords, (body.ttl_seconds || 120) * 1000)      // short-lived: the page forgets them again
}
function hidePasswords() {
  clearTimeout(hideTimer)
  passwords.value = {}
  showPasswords.value = false
  passwordsDismissed = true
}
async function togglePasswords() {
  if (showPasswords.value) { hidePasswords(); return }
  passwordsDismissed = false
  showPasswords.value = true
  if (showPasswords.value) {
    try { await reveal(items.value.map((item) => item.id)); columns.value.password = true } catch (exc) { notify(errorText(exc.message), "error"); showPasswords.value = false }
  } else passwords.value = {}
}
async function revealOne(item) {
  try { await reveal([item.id]); columns.value.password = true; showPasswords.value = true; passwordsDismissed = false } catch (exc) { notify(errorText(exc.message), "error") }
}
async function printSelected(ids = selectedIds()) {
  try {
    const body = await api("/api/customers/credentials", { method: "POST", body: JSON.stringify({ ids }) })
    sheet.value = { group_name: body.items[0] ? body.items[0].group_name : "", batch_id: "search", created_at: new Date().toISOString(), written: body.items.length, items: body.items }
  } catch (exc) { notify(errorText(exc.message), "error") }
}
async function bulkState(action) {
  const ids = selectedIds()
  if (!ids.length) return
  if (!window.confirm(t(action === "disable" ? "cu_confirmBulkDisable" : "cu_confirmBulkEnable").replace("{n}", String(ids.length)))) return
  try {
    await api("/api/customers/bulk", { method: "POST", headers: { "Idempotency-Key": keyFor("bulk:" + action, ids) }, body: JSON.stringify({ ids, action, confirm: true }) })
    forgetKey("bulk:" + action, ids)
    notify(t("cu_bulkDone").replace("{n}", String(ids.length)))
    await search(page.value)
  } catch (exc) { notify(errorText(exc.message), "error") }
}
// Delete (Owner only): one click. The server removes the customer's WireGuard peers and panel accounts first and the record last; the only things
// shown are "Deleting…", "Deleted successfully" and, when a router or panel did not answer, "Cleanup pending — Retry" with the exact targets.
const deletingIds = ref([])
const pendingText = (item) => item.username + " (" + item.failed.map((f) => t("cu_kind_" + f.kind) + (f.target && f.kind !== "customer" ? " · " + f.target : "") + ": " + errorText(f.detail)).join("; ") + ")"
async function deleteCustomers(ids) {
  ids = [...new Set(ids)]
  if (!ids.length || ids.some((id) => deletingIds.value.includes(id))) return
  deletingIds.value = [...deletingIds.value, ...ids]
  notify(t("cu_deleting"))
  try {
    const done = await api("/api/customers/delete", { method: "POST", body: JSON.stringify({ ids, confirm: true }) })
    if (done.pending.length) notify(t("cu_cleanupPending").replace("{names}", done.pending.map(pendingText).join(" — ")), "error")
    if (done.deleted) notify(t("cu_deletedOk"))
    selected.value = null
    await search(page.value)
  } catch (exc) { notify(errorText(exc.message), "error") }
  finally { deletingIds.value = deletingIds.value.filter((id) => !ids.includes(id)) }
}
// ---- bulk change and move: choose one change, look at what it would do, then apply; every customer is checked on its own ----
const bulk = ref(null)
const isOwnerNow = computed(() => isOwner())
const bulkWhat = computed(() => ["group", "expiry", "quota", "sessions", "services"].filter((key) => can({ group: "customers.group", expiry: "customers.expiry", quota: "customers.quota", sessions: "customers.sessions", services: "customers.services" }[key])))
const pickedIsps = computed(() => [...new Set(picked.value.map((item) => item.reseller_id))])
const bulkGroups = computed(() => groups.value.filter((row) => pickedIsps.value.length === 1 && usableBy(row, pickedIsps.value[0])))
const moveGroups = computed(() => groups.value.filter((row) => bulk.value && usableBy(row, bulk.value.reseller_id)))
function openBulk(kind) {
  bulk.value = { kind, what: bulkWhat.value[0] || "group", group_id: "", expiry_mode: "date", expires: "", quota_mode: "inherit", quota_gb: "", sessions: "", services: [], reseller_id: "", result: null, busy: false }
}
function bulkBody(preview) {
  const b = bulk.value
  const body = { ids: selectedIds(), preview, confirm: !preview }
  if (b.kind === "move") return { ...body, reseller_id: b.reseller_id, group_id: b.group_id }
  if (b.what === "group") body.group_id = b.group_id
  else if (b.what === "expiry") { if (b.expiry_mode === "clear") body.clear_expiry = true; else body.expires_at = new Date(b.expires + "T23:59:59").toISOString() }
  else if (b.what === "quota") { body.quota_mode = b.quota_mode; if (b.quota_mode === "limited") body.traffic_quota_bytes = Math.round(Number(b.quota_gb) * GB) }
  else if (b.what === "sessions") body.session_cap_override = b.sessions === "" ? null : Number(b.sessions)
  else if (b.what === "services") body.services = b.services.length ? inOrder(b.services) : null
  return body
}
const bulkReady = computed(() => {
  const b = bulk.value
  if (!b) return false
  if (b.kind === "move") return !!b.reseller_id && !!b.group_id
  return (b.what === "group" && !!b.group_id) || (b.what === "expiry" && (b.expiry_mode === "clear" || !!b.expires)) || (b.what === "quota" && (b.quota_mode !== "limited" || Number(b.quota_gb) > 0))
    || b.what === "sessions" || b.what === "services"
})
async function runBulk(preview) {
  const b = bulk.value
  if (!bulkReady.value || b.busy) return
  if (!preview && !window.confirm(t(b.kind === "move" ? "cu_confirmMove" : "cu_confirmBulkEdit").replace("{n}", String(selectedIds().length)))) return
  b.busy = true
  try {
    b.result = await api(b.kind === "move" ? "/api/customers/bulk/reassign" : "/api/customers/bulk/edit", { method: "POST", body: JSON.stringify(bulkBody(preview)) })
    if (!preview) { notify(t("cu_bulkEditDone").replace("{ok}", String(b.result.ok)).replace("{failed}", String(b.result.failed))); await search(page.value) }
  } catch (exc) { notify(errorText(exc.message), "error") } finally { b.busy = false }
}
const bulkError = (code) => { const key = "err_" + code; const word = t(key); return word !== key ? word : code }
async function disableUser(item) {
  if (!window.confirm(t("confirmDisable"))) return
  try {
    await api("/api/customers/" + item.id, { method: "POST", body: JSON.stringify({ status: "disabled", group_id: item.group_id, quota_mode: item.quota_mode || "inherit" }) })
    notify(t("cu_saved"))
    await search(page.value)
  } catch (exc) { notify(errorText(exc.message), "error") }
}
async function renewUser(item) {
  const days = window.prompt(t("renewDays"), "30")
  if (!days || !Number(days)) return
  const body = { renew_seconds: Number(days) * 86400 }
  try {
    await api("/api/customers/" + item.id, { method: "POST", headers: { "Idempotency-Key": keyFor("renew:" + item.id, body) }, body: JSON.stringify(body) })
    forgetKey("renew:" + item.id, body)
    notify(t("cu_saved"))
    await search(page.value)
  } catch (exc) { notify(errorText(exc.message), "error") }
}
async function previewPilot() {
  try { pilot.value = await api("/api/imports/pilot/preview", { method: "POST", body: JSON.stringify({ customer_ids: selectedIds() }) }); pilotConfirm.value = false } catch (exc) { notify(errorText(exc.message), "error") }
}
async function runPilot(path) {
  try {
    const body = await api(path, { method: "POST", body: JSON.stringify({ customer_ids: selectedIds(), confirm: pilotConfirm.value }) })
    pilot.value = null
    pilotConfirm.value = false
    notify(JSON.stringify(body))
    await search(page.value)
  } catch (exc) { notify(errorText(exc.message), "error") }
}

// ---- the open customer: details and the account policy ----
const editForm = ref({})
const { dirty: editDirty, markClean: editClean } = useDirty(editForm)
const policy = ref(null)                // GET /api/business/customers/{id}/policy: override and imported-limit state
const editServices = ref([])            // the families this customer is entitled to now (computed by the server), for the engine details
const servicesOverridden = computed(() => !!policy.value && Object.keys(policy.value.service_overrides || {}).length > 0)
async function loadPolicy(item) {
  policy.value = null
  try {
    const found = await api("/api/business/customers/" + item.id + "/policy")
    if (selected.value && selected.value.id === item.id) { policy.value = found; editServices.value = inOrder(found.services) }
  } catch { editServices.value = inOrder(item.services || []) }
}
let editOrig = {}                         // the form as it was opened: only what the administrator CHANGED is sent, so saving one policy never rewrites another
const amountOf = (value) => (value ? (value % GB === 0 || value >= GB ? { amount: +(value / GB).toFixed(2), unit: "GB" } : { amount: +(value / MB).toFixed(2), unit: "MB" }) : { amount: "", unit: "GB" })
const quotaBytes = (f) => Math.round(Number(f.quota_amount) * (f.quota_unit === "MB" ? MB : GB))
function open(item) {
  selected.value = item
  loadPolicy(item)
  const custom = amountOf(item.customer_quota_bytes)
  editForm.value = {
    status: item.status, group_id: item.group_id,
    relative_days: item.relative_seconds ? Math.round(item.relative_seconds / 86400) : "",
    expires_at: item.expires_at ? item.expires_at.slice(0, 16) : "",
    password: "", quota_mode: item.quota_mode || "inherit", quota_amount: custom.amount, quota_unit: custom.unit,
    cap_mode: item.session_cap_override === null || item.session_cap_override === undefined ? "inherit" : "custom",
    cap_value: item.session_cap_override ?? "", accept_defaults: false,
  }
  editOrig = JSON.parse(JSON.stringify(editForm.value))
  editClean()
}
function closeEdit() {
  if (editDirty.value && !window.confirm(t("unsavedLeave"))) return
  selected.value = null
  editForm.value = {}
  editClean()
}
async function saveEdit() {
  const f = editForm.value, o = editOrig
  const body = { status: f.status }
  if (f.group_id !== o.group_id) body.group_id = f.group_id
  // traffic: Inherit from group / Custom (Unlimited or a fixed amount); the amount may be in GB or MB
  if (f.quota_mode !== o.quota_mode || (f.quota_mode === "limited" && quotaBytes(f) !== quotaBytes(o))) {
    body.quota_mode = f.quota_mode
    if (f.quota_mode === "limited") body.traffic_quota_bytes = quotaBytes(f)
  }
  // Multi-Login: Inherit from group (clears the override) / Custom number
  if (f.cap_mode !== o.cap_mode || (f.cap_mode === "custom" && Number(f.cap_value) !== Number(o.cap_value))) body.session_cap_override = f.cap_mode === "custom" ? Number(f.cap_value) : null
  if (f.relative_days && f.relative_days !== o.relative_days) body.relative_seconds = Number(f.relative_days) * 86400
  if (f.expires_at && f.expires_at !== o.expires_at) body.expires_at = new Date(f.expires_at).toISOString()
  if (f.accept_defaults) body.accept_family_defaults = true
  try {
    await api("/api/customers/" + selected.value.id, { method: "POST", body: JSON.stringify(body) })
    if (f.password) await api("/api/customers/" + selected.value.id + "/password", { method: "POST", body: JSON.stringify({ password: f.password }) })
    notify(t("cu_saved"))
    editClean()
    selected.value = null
    await search(page.value)
  } catch (exc) { notify(errorText(exc.message), "error") }
}
// what the open customer's GROUP gives (it follows the group chosen in the form) and the ISP ceiling of a custom Multi-Login
const formGroup = computed(() => groupById.value.get(editForm.value.group_id))
const groupTrafficText = computed(() => {
  const g = formGroup.value
  if (!g) return "—"
  if (g.quota_mode === "unlimited" || (g.traffic_quota_bytes == null && g.allowance_bytes == null && g.quota_mode !== "limited")) return t("unlimited")
  return bytes(g.traffic_quota_bytes || g.allowance_bytes)
})
const capCeiling = computed(() => {
  const isp = resellers.value.find((row) => selected.value && row.id === selected.value.reseller_id)
  return isp && isp.max_session_cap > 0 ? isp.max_session_cap : undefined
})
const effective = computed(() => (selected.value && selected.value.admission && selected.value.admission.effective) || null)
const sourceText = (source) => (source === "customer" ? t("cu_override") : t("cu_inherited"))
const effectiveTraffic = computed(() => (effective.value ? (effective.value.traffic.bytes == null ? t("unlimited") : bytes(effective.value.traffic.bytes)) : "—"))
const editGroup = computed(() => groupById.value.get(editForm.value.group_id))
// the services editor saved (or retried): the list row and the policy line follow what the server now says
async function onServicesChanged() {
  const id = selected.value && selected.value.id
  await search(page.value)
  const fresh = items.value.find((row) => row.id === id)
  if (fresh) { selected.value = fresh; loadPolicy(fresh) }
}
const editGroups = computed(() => groups.value.filter((row) => selected.value && (row.id === selected.value.group_id || usableBy(row, selected.value.reseller_id))))      // the group it is in stays listed even if its ISP can no longer pick it

// ---- creating ONE customer: pick services (they select the group that offers exactly them), then save once ----
const draft = ref({
  reseller_id: "", group_id: "", username: "", password: "", status: "active", validity: "inherit", days: "", date: "",
  quota: "inherit", quota_gb: "", sessions: "inherit", sessions_n: "", wg_group_id: "",
})
const wanted = ref([])                  // families this customer receives: the group's, narrowed by the operator
const showPassword = ref(true)
const saving = ref(false)
const quoteLines = ref([])
const { dirty: draftDirty, markClean: draftClean } = useDirty(draft)
const ispGroups = computed(() => groups.value.filter((row) => usableBy(row, draft.value.reseller_id)))
const draftGroup = computed(() => groupById.value.get(draft.value.group_id))
const groupFamilies = computed(() => (draftGroup.value ? familiesOf(draftGroup.value) : []))
const creation = ref(null)               // the server's own answer for ONE new customer of this ISP in this group: policy, services, price, wallet (the batch preview uses the same resolver)
const entitlement = computed(() => (creation.value ? { reseller: creation.value.reseller, families: creation.value.policy.families, services: creation.value.policy.services } : null))
const ispBlocked = computed(() => (entitlement.value ? entitlement.value.families.filter((row) => row.group_offers && row.blocker === "isp_not_authorized").map((row) => row.id) : []))
// the group's validity default, in seconds: its own field, else the stored relative-expiry attribute of an imported group
const defaultSeconds = (group) => {
  if (group?.relative_seconds) return group.relative_seconds
  const raw = (group?.attributes || []).find((row) => row.name === "rel_exp_date")?.value || ""
  return /^\d+$/.test(raw) ? Number(raw) : 0
}
const defaultDays = (group) => Math.round(defaultSeconds(group) / 86400)
function pickGroup(id) {
  draft.value.group_id = id
}
function pickIsp() {
  draft.value.group_id = ""
  wanted.value = []
  if (ispGroups.value.length === 1) pickGroup(ispGroups.value[0].id)
}
function generate() {
  const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
  const bytesArr = new Uint8Array(8)
  crypto.getRandomValues(bytesArr)
  draft.value.password = [...bytesArr].map((byte) => alphabet[byte % alphabet.length]).join("")
  showPassword.value = true
}
const quote = ref(null)
const quoteBusy = ref(false)
// the policy, the services, the price of ONE new customer, the wallet and what is left after: asked from the server, never worked out here
async function loadPreview() {
  creation.value = null
  quote.value = null
  wanted.value = []
  const d = draft.value
  if (!d.reseller_id || !d.group_id) return
  const asked = d.reseller_id + "/" + d.group_id
  const current = () => asked === draft.value.reseller_id + "/" + draft.value.group_id
  quoteBusy.value = true
  try {
    const found = await api("/api/customers/create/preview?" + new URLSearchParams({ reseller_id: d.reseller_id, group_id: d.group_id }).toString())
    if (current()) { creation.value = found; quote.value = found.quote; wanted.value = inOrder(found.policy.services) }
  } catch (exc) { if (current()) quote.value = { problem: exc.message } } finally { quoteBusy.value = false }
}
const loadQuote = loadPreview
watch(() => [draft.value.reseller_id, draft.value.group_id], loadPreview)
const charging = computed(() => !!quote.value && quote.value.charging_enabled && quote.value.writes_enabled)
const unit = computed(() => t("wToman"))
const after = computed(() => (quote.value && quote.value.priced && quote.value.available !== null && quote.value.available !== undefined ? quote.value.available - quote.value.total : null))
// why Create is not offered yet, as one sentence (the server still refuses the same cases)
const blocker = computed(() => {
  const q = quote.value
  if (!draft.value.reseller_id || !draft.value.group_id) return ""
  if (!q) return ""
  if (q.blocking === false && ["price_not_configured", "currency_required"].includes(q.problem)) return ""        // never in the Administrator's or GOD's way (BUG-016)
  if (q.problem === "price_not_configured") return t("cu_noPriceFor").replace("{isp}", q.reseller || ispName(draft.value.reseller_id)).replace("{group}", q.group || groupById.value.get(draft.value.group_id)?.name || "")
  if (q.problem === "insufficient_funds") return t("cu_notEnough").replace("{need}", formatToman(q.total, q.currency)).replace("{have}", formatToman(q.available, q.currency))
  if (q.problem) return errorText(q.problem)
  return ""
})
// "vless:inbound_missing" reads as "VLESS — the shared inbound ... does not exist"
function serviceWhy(code) {
  const [head, rest] = String(code || "").split(":")
  return rest ? head.toUpperCase() + " — " + errorText(rest) : errorText(code || "failed")
}
const validityText = (v) => (!v || v.kind === "none" ? t("bk_validityNone") : v.kind === "absolute" ? t("bk_validityDate").replace("{d}", formatDate(v.expires_at)) : t("bk_validityDays").replace("{n}", String(v.days ?? Math.round(v.relative_seconds / 86400))))
const quotaText = (q) => (q && q.bytes ? formatBytes(q.bytes) : t("bk_quotaUnlimited"))
const creatingIspFixed = computed(() => !isOwner() && resellers.value.length <= 1)           // an ordinary ISP creates in its own ISP only

async function createOne() {
  const d = draft.value
  if (!d.group_id) { notify(t("cu_pickGroup"), "error"); return }
  saving.value = true
  // only the four things an operator decides: the group gives the services, validity, quota and sessions (nothing is copied into a customer override)
  const body = { reseller_id: d.reseller_id, group_id: d.group_id, username: d.username.trim(), password: d.password }
  let made = null
  try {
    made = await api("/api/customers", { method: "POST", headers: { "Idempotency-Key": keyFor("create", body) }, body: JSON.stringify(body) })
    forgetKey("create", body)
  } catch (exc) {
    notify(errorText(exc.message), "error")
    saving.value = false
    await loadQuote()
    return
  }
  // the customer exists and was charged once. The SERVER now provisions WireGuard and the panel account by itself (a durable queue, retried, never charged twice), so nothing
  // depends on this browser staying open; the customer's page and the Enabled Services editor show each service's real state and reason.
  saving.value = false
  const label = d.username.trim()
  notify(t("cu_created").replace("{name}", label) + (wanted.value.some((id) => id !== "classic_vpn") ? " " + t("cu_provisioningQueued") : ""))
  draft.value.username = ""
  draft.value.password = ""
  draftClean()
  await loadQuote()
  // the new customer opens at once in a popup over this page (items 15, BUG-017): details, password, services, personal link. Closing it leaves the administrator here;
  // the create request is never repeated: the popup only reads.
  if (made?.id) popupId.value = made.id
}

// ---- bulk creation: ISP + an existing group + a username pattern + a password. The count appears as you type (the same rule the server uses); the server's preview
//      (exact usernames, duplicates, the group's own policy, price, wallet) follows by itself and is what Create acts on. No policy field exists here: the group decides. ----
const PW_LENGTH = { mixed: 10, numeric: 4, letters: 8, alnum: 8 }           // the length each mode starts with (the Owner may type any 1 to 128)
const batch = ref({ expression: "", reseller_id: "", group_id: "", pw: { mode: "mixed", length: 10, case: "both", symbols: false, same: "", allowRepeats: false }, deliver_credentials: false, comment: "", mode: "atomic" })
// what the server is asked to generate from: the mode, the length, the letter case, symbols. The ONE shared password (mode "same") is typed here and travels separately, never inside a policy.
function pwPolicy() {
  const p = batch.value.pw
  return p.mode === "same" ? { mode: "same" } : { mode: p.mode, length: Number(p.length), case: p.case, symbols: p.mode === "mixed" && p.symbols, allow_repeats: p.allowRepeats }
}
const pwKey = computed(() => JSON.stringify(pwPolicy()))
const pwFormat = computed(() => {                                              // the FORMAT of what will be generated, never a sample password
  const p = batch.value.pw
  if (p.mode === "same") return t("bk_fmt_same")
  const caseWord = t("bk_case_" + p.case)
  return t("bk_fmt_" + p.mode + (p.mode === "mixed" && p.symbols ? "Sym" : "")).replace("{n}", String(p.length || "?")).replace("{case}", caseWord)
})
const batchGroups = computed(() => groups.value.filter((row) => usableBy(row, batch.value.reseller_id)))
const pattern = computed(() => describePattern(batch.value.expression))
const preview = ref(null)              // the server's answer for exactly `previewKey`
const previewKey = ref("")
const previewBusy = ref(false)
const previewProblem = ref("")
const unitView = ref(null)             // before there is a usable pattern: the group's policy and the price of one customer, from the same server resolver
const currentKey = computed(() => JSON.stringify([batch.value.expression.trim(), batch.value.reseller_id, batch.value.group_id, batch.value.mode, pwKey.value]))
const fresh = computed(() => !!preview.value && previewKey.value === currentKey.value)
const shown = computed(() => (fresh.value ? preview.value : unitView.value))
const batchPolicy = computed(() => shown.value?.policy || null)
const batchQuote = computed(() => shown.value?.quote || null)
const chargingBatch = computed(() => !!preview.value && preview.value.charging)
const batchBlocked = computed(() => (fresh.value && preview.value.problem ? errorText(preview.value.problem) : ""))
const batchIspBlocked = computed(() => (batchPolicy.value ? batchPolicy.value.families.filter((row) => row.group_offers && row.blocker === "isp_not_authorized").map((row) => row.id) : []))
const passwordReady = computed(() => {
  const p = batch.value.pw
  return p.mode === "same" ? !!p.same : Number.isInteger(Number(p.length)) && Number(p.length) >= 1 && Number(p.length) <= 128
})
const pwInfo = computed(() => (fresh.value ? preview.value.password || null : null))             // the server's own answer for these exact settings
const pwBlocked = computed(() => !!pwInfo.value && pwInfo.value.problem === "password_space_too_small")
const canCreateBatch = computed(() => fresh.value && preview.value.ready && !previewBusy.value && passwordReady.value && !pwBlocked.value)
let previewTimer = 0
let previewSeq = 0
function pickBatchIsp() {
  batch.value.group_id = ""
  if (batchGroups.value.length === 1) batch.value.group_id = batchGroups.value[0].id
}
async function loadUnit() {
  const b = batch.value
  const asked = b.reseller_id + "/" + b.group_id
  if (!b.reseller_id || !b.group_id) { unitView.value = null; return }
  try {
    const found = await api("/api/customers/create/preview?" + new URLSearchParams({ reseller_id: b.reseller_id, group_id: b.group_id }).toString())
    if (asked === batch.value.reseller_id + "/" + batch.value.group_id) unitView.value = found
  } catch (exc) { if (asked === batch.value.reseller_id + "/" + batch.value.group_id) { unitView.value = null; previewProblem.value = errorText(exc.message) } }
}
function schedulePreview() {
  clearTimeout(previewTimer)
  previewSeq++
  previewProblem.value = ""
  const b = batch.value
  if (!pattern.value.ok || !b.reseller_id || !b.group_id) { preview.value = null; previewBusy.value = false; loadUnit(); return }
  previewBusy.value = true
  previewTimer = setTimeout(runPreview, 300)
}
async function runPreview() {
  const seq = previewSeq
  const key = currentKey.value
  const b = batch.value
  try {
    const found = await api("/api/customers/batch/preview", { method: "POST", body: JSON.stringify({ expression: b.expression, reseller_id: b.reseller_id, group_id: b.group_id, mode: b.mode, password_policy: pwPolicy() }) })
    if (seq !== previewSeq) return
    preview.value = found
    previewKey.value = key
    unitView.value = found
  } catch (exc) {
    if (seq !== previewSeq) return
    preview.value = null
    previewProblem.value = errorText(exc.message)
  } finally { if (seq === previewSeq) previewBusy.value = false }
}
watch(() => [batch.value.expression, batch.value.reseller_id, batch.value.group_id, batch.value.mode, pwKey.value], schedulePreview)
watch(() => batch.value.pw.mode, (mode) => { if (PW_LENGTH[mode]) batch.value.pw.length = PW_LENGTH[mode]; batch.value.pw.allowRepeats = false })
watch(batchGroups, (rows) => { if (!batch.value.group_id && rows.length === 1) batch.value.group_id = rows[0].id })          // an ISP with exactly one usable group has nothing to choose
// the one-time result: the created customers (with their passwords) and, without a password, the names that already existed and were left alone
function resultSheet(created, resellerId) {
  const skipped = (created.duplicates || []).map((username) => ({ id: "x-" + username, username, password: "", isp_name: ispName(resellerId), group_name: created.group_name, status: "exists" }))
  return { ...created, rows: [...created.items, ...skipped] }
}
const lastBatchId = ref("")
async function runBatch() {
  const b = batch.value
  if (!canCreateBatch.value) return
  // what the operator decides, nothing more: everything else comes from the group
  const body = {
    expression: b.expression.trim(), reseller_id: b.reseller_id, group_id: b.group_id, mode: b.mode,
    password: b.pw.mode === "same" ? b.pw.same : null, password_policy: b.pw.mode === "same" ? null : pwPolicy(),
    deliver_credentials: b.deliver_credentials, comment: b.comment,
  }
  try {
    const created = await api("/api/customers/batch", { method: "POST", headers: { "Idempotency-Key": keyFor("batch", body) }, body: JSON.stringify(body) })
    forgetKey("batch", body)
    lastBatchId.value = created.batch_id || ""                 // the server already queued every eligible service: this panel only SHOWS the progress
    sheet.value = b.deliver_credentials && created.items.length ? resultSheet(created, b.reseller_id) : null
    armSheet()
    notify(t("cu_batchDone").replace("{n}", String(created.written ?? (created.items || []).length)))
    batch.value.expression = ""                 // the same pattern would now only list duplicates; the wallet shown below is the new balance
    await loadUnit()
  } catch (exc) { notify(errorText(exc.message), "error"); schedulePreview() }
}
function printSheet() {
  window.print()
}
// the credentials of a new batch are shown ONCE, here, and held in memory only: cleared by Close, after ten minutes, or when the page is left
let sheetTimer = 0
const sheetBox = ref(null)
function armSheet() {
  clearTimeout(sheetTimer)
  if (!sheet.value) return
  sheetTimer = setTimeout(() => { sheet.value = null }, 10 * 60 * 1000)
  nextTick(() => sheetBox.value && sheetBox.value.scrollIntoView({ block: "start" }))
}
function closeSheet() { clearTimeout(sheetTimer); sheet.value = null }
const { locale } = useI18n()
const dl = useFreshDownload()
const canCred = (format) => can("customers.password.reveal") && can(format === "pdf" ? "customers.export.credentials_pdf" : "customers.export.credentials_xlsx")
const sheetExport = (format) => dl.run(() => downloadFile("/api/customers/batches/" + sheet.value.batch_id + "/credentials-export", credentialBody(format, locale.value), "credentials." + format))
const sheetRows = computed(() => (sheet.value ? sheet.value.rows || sheet.value.items : []))
async function copySheet() {
  const lines = sheetRows.value.filter((row) => row.password).map((row) => row.username + "\t" + row.password)
  const text = [t("username") + "\t" + t("password"), ...lines].join("\n")
  try { await navigator.clipboard.writeText(text) } catch {
    const box = document.createElement("textarea")
    box.value = text
    document.body.appendChild(box)
    box.select()
    document.execCommand("copy")
    box.remove()
  }
  notify(t("bk_resCopied"))
}
async function exportCredentials() {
  const response = await fetch("/api/customers/credentials", {
    method: "POST", headers: { "content-type": "application/json", authorization: "Bearer " + localStorage.getItem("ng-token") },
    body: JSON.stringify(sheet.value.batch_id === "search" ? { ids: sheet.value.items.map((row) => row.id), format: "csv" } : { batch_id: sheet.value.batch_id, format: "csv" }),
  })
  const blob = await response.blob()
  const link = document.createElement("a")
  link.href = URL.createObjectURL(blob)
  link.download = "credentials.csv"
  link.click()
}

watch(() => [route.query.focus,route.query.tab], ([focus,tab]) => {
  if (["create","bulk"].includes(focus) && me.value && !can("customers.create")) { router.replace({ path: "/customer-search" }); return }          // the creation tools are not offered without customers.create, and an address does not offer them either (the server refuses the save regardless)
  view.value=tab === "history" ? "history" : ["create","bulk"].includes(focus) ? focus : "list"
})
watch(() => route.query.q, (value) => { filters.value.q = String(value || ""); if (view.value === "list") search(1) })
watch(view, (value) => {
  if (value === "list" && loaded.value && !searched.value) search(1)
  if (value !== "list") { clearTimeout(hideTimer); passwords.value = {}; showPasswords.value = false }
  const query = value === "history" ? { tab: "history" } : ["create","bulk"].includes(value) ? { focus: value } : {}
  if (route.query.focus || route.query.tab || value !== "list") router.replace({ path: "/users", query })
})
onBeforeUnmount(() => { clearTimeout(hideTimer); clearTimeout(previewTimer); clearTimeout(sheetTimer); passwords.value = {}; sheet.value = null })
onMounted(() => { loadRegistry() })
onDataChanged(["/api/customers", "/api/business/customers"], () => { if (view.value === "list" && !popupId.value) return search(page.value) })
onMounted(async () => {
  if (route.query.tab === "advanced") { router.replace({ path: "/customer-search" }); return }          // the old tab link: Customer Search is its own page now
  try {
    await loadMe()
    if (["create", "bulk"].includes(view.value) && !can("customers.create")) { router.replace({ path: "/customer-search" }); return }
    columns.value.password = can("customers.password.reveal")
    batch.value.deliver_credentials = can("customers.password.reveal")          // generated passwords are otherwise nobody's to know: handing them over is the default for who may see them
    const [g, r] = await Promise.all([api("/api/groups"), api("/api/resellers")])
    groups.value = g.items
    resellers.value = r.items
    if (resellers.value.length === 1) { draft.value.reseller_id = resellers.value[0].id; batch.value.reseller_id = resellers.value[0].id }
    else if (!isOwner() && me.value?.isp_id && resellers.value.some((row) => row.id === me.value.isp_id)) { draft.value.reseller_id = me.value.isp_id; batch.value.reseller_id = me.value.isp_id }
    if (can("pricing.read")) api("/api/money/settings").then((value) => { money.value = value }).catch(() => {})
    draftClean()
    if (view.value === "list") await search(1)
  } catch (exc) { error.value = errorText(exc.message) } finally { loaded.value = true }
})
</script>

<template>
  <p v-if="error" class="error" role="alert"><Icon name="alert" :size="16" />{{ error }}</p>

  <!-- the customer list is Customer Search now (`/users` without a creation tab is redirected there by the router): this strip keeps the creation tools together and points back to it -->
  <div class="tabs" role="tablist">
    <button type="button" role="tab" aria-selected="false" data-tab="search" @click="router.push('/customer-search')"><Icon name="search" :size="14" /> {{ t('customerSearch') }}</button>
    <button v-if="can('customers.create')" type="button" role="tab" :aria-selected="view === 'create'" :class="{ on: view === 'create' }" @click="view = 'create'">{{ t('addUser') }}</button>
    <button v-if="can('customers.create')" type="button" role="tab" :aria-selected="view === 'bulk'" :class="{ on: view === 'bulk' }" @click="view = 'bulk'">{{ t('batchCreate') }}</button>
    <button type="button" role="tab" :aria-selected="view === 'history'" :class="{ on: view === 'history' }" @click="view = 'history'">{{ t('cu_history') }}</button>
    <button v-if="isOwner()" type="button" role="tab" :aria-selected="view === 'provisioning'" :class="{ on: view === 'provisioning' }" data-tab="provisioning" @click="view = 'provisioning'">{{ t('pv_title') }}</button>
  </div>

  <!-- ================= list ================= -->
  <template v-if="view === 'list'">
    <form class="toolbar" role="search" @submit.prevent="search(1)">
      <div class="grow" style="position: relative">
        <input v-model="filters.q" class="tech" style="width: 100%" type="search" :placeholder="t('cu_searchPlaceholder')" :aria-label="t('searchUser')" @input="later" />
      </div>
      <button type="button" class="outline filter-toggle" :aria-expanded="filtersOpen" data-action="toggle-filters" @click="filtersOpen = !filtersOpen"><Icon name="sliders" :size="15" />{{ t('cu_filters') }}<span v-if="chips.length" class="badge">{{ chips.length }}</span></button>
      <div class="filter-set" :class="{ collapsed: !filtersOpen }">
      <select v-model="filters.status" :aria-label="t('status')" @change="search(1)">
        <option value="">{{ t('status') }}: {{ t('all') }}</option>
        <option value="active">{{ t('st_active') }}</option><option value="disabled">{{ t('st_disabled') }}</option>
        <option value="expired">{{ t('st_expired') }}</option><option value="archived">{{ t('st_archived') }}</option><option value="deleting">{{ t('st_deleting') }}</option>
      </select>
      <select v-model="filters.presence" :aria-label="t('presence')" @change="search(1)">
        <option value="">{{ t('presence') }}: {{ t('all') }}</option><option value="online">{{ t('st_online') }}</option><option value="offline">{{ t('st_offline') }}</option><option value="unknown">{{ t('st_unknown') }}</option>
      </select>
      <MultiPick v-model="filters.services" :options="SERVICES.filter(offered).map((service) => ({ value: service.id, label: t(service.label) }))" :label="t('services')" @change="search(1)" />
      <select v-if="filters.services.length > 1" v-model="filters.service_mode" :aria-label="t('cu_serviceMode')" @change="search(1)">
        <option value="any">{{ t('cu_modeAny') }}</option><option value="all">{{ t('cu_modeAll') }}</option>
      </select>
      <label class="check"><input v-model="filters.multi_service" type="checkbox" @change="search(1)" />{{ t('cu_multiService') }}</label>
      <MultiPick v-model="filters.groups" :options="groups.map((row) => ({ value: row.id, label: row.name }))" :label="t('group')" @change="search(1)" />
      <MultiPick v-model="filters.isps" :options="resellers.map((row) => ({ value: row.id, label: row.name }))" :label="t('homeIsp')" @change="filters.isps.length || (filters.include_children = false); search(1)" />
      <label class="check"><input v-model="filters.include_children" type="checkbox" :disabled="!filters.isps.length" @change="search(1)" />{{ t('cu_includeSub') }}</label>
      <label class="field inline"><span>{{ t('cu_createdIn') }}</span><input v-model="filters.created_month" type="month" @change="search(1)" /></label>
      <label class="field inline"><span>{{ t('cu_expiresIn') }}</span><input v-model="filters.expires_month" type="month" @change="search(1)" /></label>
      <select v-model="filters.expiry" :aria-label="t('expiry')" @change="search(1)">
        <option value="">{{ t('expiry') }}: {{ t('all') }}</option>
        <option value="expired">{{ t('cu_exp_expired') }}</option><option value="soon7">{{ t('cu_exp_soon7') }}</option><option value="soon30">{{ t('cu_exp_soon30') }}</option>
        <option value="dated">{{ t('cu_exp_dated') }}</option><option value="never">{{ t('cu_exp_never') }}</option>
      </select>
      <button type="button" class="outline" :aria-expanded="more" @click="more = !more"><Icon name="sliders" :size="15" />{{ t('cu_moreFilters') }}</button>
      <div class="colmenu">
        <button type="button" class="outline" :aria-expanded="columnMenu" @click.stop="columnMenu = !columnMenu"><Icon name="columns" :size="15" />{{ t('cu_columns') }}</button>
        <div v-if="columnMenu" class="menu" @click.stop>
          <label v-for="name in COLUMNS" :key="name" class="check"><input v-model="columns[name]" type="checkbox" />{{ t('col_' + name) }}</label>
        </div>
      </div>
      </div>
    </form>
    <p v-if="chips.length" class="chips" data-step="active-filters" role="status">
      <span class="muted">{{ t('cu_activeFilters') }}:</span>
      <button v-for="chip in chips" :key="chip.key" type="button" class="outline chip" :title="t('cu_removeFilter')" @click="dropChip(chip.key)">{{ chip.text }} ✕</button>
      <button type="button" class="quiet" data-action="clear-filters" @click="resetFilters">{{ t('cu_clearFilters') }}</button>
    </p>
    <div v-if="more" class="card">
      <div class="form-grid">
        <label class="field"><span>{{ t('sourceId') }}</span><input v-model="filters.source_id" class="tech" /></label>
        <label class="field"><span>{{ t('cu_match') }}</span><select v-model="filters.match"><option value="partial">{{ t('partial') }}</option><option value="exact">{{ t('exact') }}</option></select></label>
        <label class="field"><span>{{ t('quota') }}</span><select v-model="filters.quota_mode"><option value="">{{ t('all') }}</option><option value="inherit">{{ t('inherit') }}</option><option value="unlimited">{{ t('unlimited') }}</option><option value="limited">{{ t('limited') }}</option></select></label>
        <label class="field"><span>{{ t('createdFrom') }}</span><span class="row"><DateInput v-model="filters.created_from" /><DateInput v-model="filters.created_to" /></span></label>
        <label class="field"><span>{{ t('expiresFrom') }}</span><span class="row"><DateInput v-model="filters.expires_from" /><DateInput v-model="filters.expires_to" /></span></label>
        <label class="field"><span>{{ t('usageMin') }}</span><input v-model="filters.usage_min" type="number" min="0" /></label>
        <label class="field"><span>{{ t('remainingMax') }}</span><input v-model="filters.remaining_max" type="number" min="0" /></label>
      </div>
      <div class="row" style="margin-top: 10px"><button class="primary" type="button" @click="search(1)">{{ t('search') }}</button><button type="button" @click="resetFilters">{{ t('reset') }}</button></div>
    </div>

    <div v-if="picked.length" class="bulkbar" role="region" :aria-label="t('cu_selection')">
      <b>{{ t('cu_selected').replace('{n}', String(picked.length)) }}</b>
      <button v-if="can('customers.status')" type="button" @click="bulkState('enable')">{{ t('enable') }}</button>
      <button v-if="can('customers.status')" type="button" @click="bulkState('disable')">{{ t('disable') }}</button>
      <button v-if="isOwner()" class="danger" type="button" data-action="delete-selected" :disabled="deletingIds.length > 0" @click="deleteCustomers(selectedIds())"><Icon name="trash" :size="14" />{{ deletingIds.length ? t('cu_deleting') : t('cu_deleteSelected') }}</button>
      <button type="button" @click="printSelected()"><Icon name="download" :size="14" />{{ t('printSelected') }}</button>
      <button v-if="can('customers.password.reveal')" type="button" @click="reveal(selectedIds())"><Icon name="eye" :size="14" />{{ t('revealSelected') }}</button>
      <button v-if="bulkWhat.length" type="button" @click="openBulk('edit')"><Icon name="edit" :size="14" />{{ t('cu_bulkChange') }}</button>
      <button v-if="isOwnerNow" type="button" @click="openBulk('move')"><Icon name="swap" :size="14" />{{ t('cu_bulkMove') }}</button>
      <button type="button" @click="previewPilot">{{ t('pilot') }}</button>
      <button class="quiet" type="button" @click="pickAll(false)">{{ t('cu_clear') }}</button>
    </div>
    <div v-if="bulk && picked.length" class="card" role="region" :aria-label="t('cu_bulkChange')">
      <div class="card-head">{{ bulk.kind === 'move' ? t('cu_bulkMove') : t('cu_bulkChange') }} · {{ t('cu_selected').replace('{n}', String(picked.length)) }}<span class="spacer" /><button class="quiet icon" type="button" :aria-label="t('close')" @click="bulk = null"><Icon name="x" /></button></div>
      <div v-if="bulk.kind === 'edit'" class="form-grid">
        <label class="field"><span>{{ t('cu_bulkWhat') }}</span><select v-model="bulk.what" @change="bulk.result = null"><option v-for="key in bulkWhat" :key="key" :value="key">{{ t('cu_bw_' + key) }}</option></select></label>
        <label v-if="bulk.what === 'group'" class="field"><span>{{ t('group') }}</span>
          <select v-model="bulk.group_id"><option value="">—</option><option v-for="row in bulkGroups" :key="row.id" :value="row.id">{{ row.name }}</option></select>
          <span v-if="pickedIsps.length > 1" class="hint">{{ t('cu_bulkOneIsp') }}</span></label>
        <template v-if="bulk.what === 'expiry'">
          <label class="field"><span>{{ t('cu_bulkExpiry') }}</span><select v-model="bulk.expiry_mode"><option value="date">{{ t('cu_bulkSetDate') }}</option><option value="clear">{{ t('cu_bulkNoExpiry') }}</option></select></label>
          <label v-if="bulk.expiry_mode === 'date'" class="field"><span>{{ t('expiry') }}</span><DateInput v-model="bulk.expires" /></label>
        </template>
        <template v-if="bulk.what === 'quota'">
          <label class="field"><span>{{ t('quota') }}</span><select v-model="bulk.quota_mode"><option value="inherit">{{ t('inherit') }}</option><option value="unlimited">{{ t('unlimited') }}</option><option value="limited">{{ t('limited') }}</option></select></label>
          <label v-if="bulk.quota_mode === 'limited'" class="field"><span>GB</span><input v-model="bulk.quota_gb" type="number" min="1" step="1" /></label>
        </template>
        <label v-if="bulk.what === 'sessions'" class="field"><span>{{ t('sessionCap') }}</span><input v-model="bulk.sessions" type="number" min="0" :placeholder="t('inherit')" /><span class="hint">{{ t('cu_bulkSessionsHint') }}</span></label>
        <div v-if="bulk.what === 'services'" class="field"><span>{{ t('cu_bw_services') }}</span>
          <span class="chips"><label v-for="service in SERVICES.filter(offered)" :key="service.id" class="check"><input v-model="bulk.services" type="checkbox" :value="service.id" />{{ t(service.label) }}</label></span>
          <span class="hint">{{ t('cu_bulkServicesHint') }}</span></div>
      </div>
      <div v-else class="form-grid">
        <label class="field"><span>{{ t('homeIsp') }}</span><select v-model="bulk.reseller_id" @change="bulk.group_id = ''"><option value="">—</option><option v-for="row in resellers" :key="row.id" :value="row.id">{{ row.name }}</option></select></label>
        <label class="field"><span>{{ t('group') }}</span><select v-model="bulk.group_id"><option value="">—</option><option v-for="row in moveGroups" :key="row.id" :value="row.id">{{ row.name }}</option></select></label>
        <p class="hint" style="grid-column: 1 / -1"><Icon name="info" :size="12" /> {{ t('cu_bulkMoveHint') }}</p>
      </div>
      <div class="row" style="margin-top: 12px">
        <button type="button" :disabled="!bulkReady || bulk.busy" @click="runBulk(true)">{{ t('cu_bulkPreview') }}</button>
        <button class="primary" type="button" :disabled="!bulkReady || bulk.busy || !bulk.result || !bulk.result.preview || !bulk.result.ok" @click="runBulk(false)">{{ t('cu_bulkApply') }}</button>
      </div>
      <div v-if="bulk.result" style="margin-top: 10px">
        <p :class="bulk.result.failed ? 'notice' : 'ok'" role="status"><Icon name="info" :size="15" />{{ (bulk.result.preview ? t('cu_bulkWould') : t('cu_bulkDid')).replace('{ok}', String(bulk.result.ok)).replace('{failed}', String(bulk.result.failed)) }}</p>
        <div v-if="bulk.result.failed" class="table-wrap"><table class="list dense">
          <thead><tr><th>{{ t('username') }}</th><th>{{ t('cu_bulkWhy') }}</th></tr></thead>
          <tbody><tr v-for="row in bulk.result.results.filter((r) => !r.ok).slice(0, 20)" :key="row.id"><td class="tech">{{ row.username || row.id }}</td><td>{{ bulkError(row.error) }}</td></tr></tbody>
        </table></div>
      </div>
    </div>

    <div class="split" :class="{ single: !selected }" :style="selected ? '' : 'grid-template-columns: minmax(0, 1fr)'">
      <div>
        <div v-if="loading && !items.length" class="card"><div class="skeleton" style="width: 40%; margin-bottom: 10px" /><div class="skeleton" /><div class="skeleton" style="margin-top: 8px" /><div class="skeleton" style="margin-top: 8px; width: 70%" /></div>
        <div v-else-if="!items.length" class="empty"><b>{{ t('cu_none') }}</b>{{ t('cu_noneHint') }}</div>
        <div v-else class="table-wrap">
          <table class="list">
            <thead>
              <tr>
                <th style="width: 34px"><input type="checkbox" :checked="allPicked" :aria-label="t('cu_selectAll')" @change="pickAll($event.target.checked)" /></th>
                <th class="sortable" :class="{ sorted: sort.key === 'username' }" @click="sortBy('username')">{{ t('username') }}<span class="arrow">{{ sortMark('username') }}</span></th>
                <th v-if="isOwner()" data-col="phone">{{ t('agy_phone') }}</th>
                <th v-if="columns.password">{{ t('password') }}</th>
                <th v-if="columns.isp" class="sortable" :class="{ sorted: sort.key === 'isp' }" @click="sortBy('isp')">{{ t('homeIsp') }}<span class="arrow">{{ sortMark('isp') }}</span></th>
                <th v-if="columns.group">{{ t('group') }}</th>
                <th v-if="columns.status" class="sortable" :class="{ sorted: sort.key === 'status' }" @click="sortBy('status')">{{ t('status') }}<span class="arrow">{{ sortMark('status') }}</span></th>
                <th v-if="columns.services">{{ t('services') }}</th>
                <th v-if="columns.created" class="sortable" :class="{ sorted: sort.key === 'created' }" @click="sortBy('created')">{{ t('col_created') }}<span class="arrow">{{ sortMark('created') }}</span></th>
                <th v-if="columns.quota" class="num">{{ t('effectiveQuota') }}</th>
                <th v-if="columns.expiry" class="sortable" :class="{ sorted: sort.key === 'expiry' }" @click="sortBy('expiry')">{{ t('expiry') }}<span class="arrow">{{ sortMark('expiry') }}</span></th>
                <th v-if="columns.source">{{ t('sourceId') }}</th>
                <th />
              </tr>
            </thead>
            <tbody>
              <tr v-for="item in sorted" :key="item.id" :class="{ selected: selected && selected.id === item.id }">
                <td><input type="checkbox" :checked="!!chosen[item.id]" :aria-label="item.username" @change="chosen[item.id] = $event.target.checked" /></td>
                <td><a class="tech" :href="router.resolve('/users/' + item.id).href" style="white-space: nowrap; overflow-wrap: normal" data-field="username" @click="openPopup($event, item.id)">{{ item.username }}</a></td>
                <td v-if="isOwner()" class="tech" dir="ltr">{{ phones.customers[item.id] || '—' }}</td>
                <td v-if="columns.password" class="tech" data-field="password" style="white-space: nowrap"><template v-if="showPasswords && item.id in passwords"><bdi v-if="passwords[item.id]">{{ passwords[item.id] }}</bdi><span v-else class="muted">{{ t('cu_pwUnavailable') }}</span></template><button v-else-if="canSeePasswords" class="quiet" type="button" data-action="show-password" @click="revealOne(item)">{{ t('cu_showPasswordShort') }}</button><span v-else class="muted">—</span></td>
                <td v-if="columns.isp">{{ item.reseller_name }}</td>
                <td v-if="columns.group">{{ item.group_name }}</td>
                <td v-if="columns.status"><span class="chips"><StatusPill :state="item.status" /><StatusPill v-if="item.status === 'active'" :state="item.online_state || (item.online ? 'online' : 'offline')" :title="item.online_state === 'unknown' ? t('cu_onlineUnknown') : ''" />
                  <button v-if="item.status === 'deleting' && isOwner()" class="quiet" type="button" data-action="retry-delete" :disabled="deletingIds.includes(item.id)" @click="deleteCustomers([item.id])">{{ deletingIds.includes(item.id) ? t('cu_deleting') : t('cu_retry') }}</button></span></td>
                <td v-if="columns.services"><span class="chips"><template v-for="service in SERVICES.filter((x) => effectiveOf(item).includes(x.id))" :key="service.id">
                  <button v-if="canViewConfig" type="button" class="chip service-link" :data-service="service.id" :title="t('svcd_open')" @click="serviceDialog = { customer: item, service: service.id }">{{ t(service.label) }}</button>
                  <span v-else class="chip">{{ t(service.label) }}</span></template><span v-if="!effectiveOf(item).length" class="muted">—</span></span></td>
                <td v-if="columns.created"><bdi class="tech">{{ item.created_at ? formatStamp(item.created_at) : "—" }}</bdi></td>
                <td v-if="columns.quota" class="num">{{ bytes(item.effective_quota_bytes) }}</td>
                <td v-if="columns.expiry"><bdi class="tech">{{ item.expires_at ? formatStamp(item.expires_at) : (item.relative_seconds ? Math.round(item.relative_seconds / 86400) + ' ' + t('cu_days') : "—") }}</bdi></td>
                <td v-if="columns.source" class="tech">{{ item.source_id || "—" }}</td>
                <td class="actions labelled">
                  <span class="row-actions">
                    <a class="quiet" :href="router.resolve('/users/' + item.id).href" data-action="view" @click="openPopup($event, item.id)"><Icon name="eye" :size="14" />{{ t('act_view') }}</a>
                    <button class="quiet" type="button" data-action="edit" @click="open(item)"><Icon name="edit" :size="14" />{{ t('edit') }}</button>
                    <button v-if="isOwnerNow" class="quiet danger-text" type="button" data-action="delete" @click="deleteCustomers([item.id])"><Icon name="trash" :size="14" />{{ t('act_delete') }}</button>
                    <button v-if="canLink && item.status === 'active'" class="quiet" type="button" data-action="personal-link" @click="linkDialog = item"><Icon name="key" :size="14" />{{ t('pl_action') }}</button>
                    <button v-if="can('customers.password.reveal') && item.password_available" class="quiet" type="button" data-action="password" :title="t('revealRow')" @click="revealOne(item)"><Icon name="key" :size="14" />{{ t('cu_showPasswordShort') }}</button>
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <div class="pager">
          <button type="button" :disabled="page <= 1" @click="search(page - 1)">{{ t('previous') }}</button>
          <span class="num">{{ page }} / {{ pages() }} · {{ t('totalResults') }}: {{ total }}</span>
          <button type="button" :disabled="page >= pages()" @click="search(page + 1)">{{ t('next') }}</button>
          <span class="spacer" />
          <label class="check"><span class="muted">{{ t('cu_perPage') }}</span>
            <select v-model.number="pageSize"><option :value="25">25</option><option :value="50">50</option><option :value="100">100</option></select></label>
          <button type="button" class="outline" @click="togglePasswords" v-if="can('customers.password.reveal')">{{ showPasswords ? t('hidePasswords') : t('showPasswords') }}</button>
        </div>
      </div>

      <!-- open customer -->
      <section v-if="selected" class="card" aria-live="polite">
        <div class="card-head"><b class="tech">{{ selected.username }}</b><StatusPill :state="selected.status" /><span class="spacer" />
          <RouterLink class="btn" :to="'/users/' + selected.id">{{ t('info') }}</RouterLink>
          <button class="quiet icon" type="button" :aria-label="t('close')" @click="closeEdit"><Icon name="x" /></button></div>
        <p class="hint">{{ t('homeIsp') }}: <b>{{ selected.reseller_name }}</b> · {{ t('sourceId') }}: <span class="tech">{{ selected.source_id || "—" }}</span></p>
        <form @submit.prevent="saveEdit">
          <div class="section-title">{{ t('cu_account') }}</div>
          <div class="form-grid">
            <label class="field"><span>{{ t('status') }}</span><select v-model="editForm.status"><option value="active">{{ t('st_active') }}</option><option value="disabled">{{ t('st_disabled') }}</option></select></label>
            <label class="field"><span>{{ t('group') }}</span><select v-model="editForm.group_id"><option v-for="row in editGroups" :key="row.id" :value="row.id">{{ row.name }}</option></select></label>
            <label class="field wide"><span>{{ t('password') }}</span><input v-model="editForm.password" class="tech" autocomplete="off" :placeholder="t('cu_passwordKeep')" /><span class="hint">{{ t('cu_passwordHint') }}</span></label>
          </div>
          <div class="section-title">{{ t('pl_policy') }}</div>
          <div class="form-grid" data-section="customer-policy">
            <label class="field"><span>{{ t('pl_traffic') }}</span>
              <select v-model="editForm.quota_mode" data-field="traffic-mode">
                <option value="inherit">{{ t('pl_inheritGroup') }} ({{ groupTrafficText }})</option>
                <option value="unlimited">{{ t('pl_customUnlimited') }}</option>
                <option value="limited">{{ t('pl_customFixed') }}</option>
              </select></label>
            <label v-if="editForm.quota_mode === 'limited'" class="field"><span>{{ t('pl_amount') }}</span>
              <span class="row"><input v-model="editForm.quota_amount" type="number" min="0.01" step="any" required data-field="traffic-amount" /><select v-model="editForm.quota_unit" data-field="traffic-unit"><option value="GB">GB</option><option value="MB">MB</option></select></span></label>
            <label class="field"><span>{{ t('ml_label') }}</span>
              <select v-model="editForm.cap_mode" data-field="multilogin-mode">
                <option value="inherit">{{ t('pl_inheritGroup') }} ({{ formGroup ? formGroup.session_cap : '—' }})</option>
                <option value="custom">{{ t('pl_custom') }}</option>
              </select></label>
            <label v-if="editForm.cap_mode === 'custom'" class="field"><span>{{ t('ml_max') }}</span>
              <input v-model="editForm.cap_value" type="number" min="1" :max="capCeiling" required data-field="multilogin-value" />
              <span v-if="capCeiling" class="hint">{{ t('pl_ispCeiling').replace('{n}', String(capCeiling)) }}</span></label>
          </div>
          <p v-if="effective" class="hint" data-step="effective-policy">{{ t('cu_effectivePolicy') }}:
            {{ t('pl_traffic') }} <b data-field="effective-traffic">{{ effectiveTraffic }}</b> <span class="badge" data-field="traffic-source">{{ sourceText(effective.traffic.source) }}</span> ·
            {{ t('ml_label') }} <b data-field="effective-multilogin">{{ effective.multi_login.value }}</b> <span class="badge" data-field="multilogin-source">{{ sourceText(effective.multi_login.source) }}</span><span v-if="effective.multi_login.limited_by_isp" class="hint"> ({{ t('pl_limitedByIsp') }})</span> ·
            {{ t('services') }} <span class="badge">{{ servicesOverridden ? t('cu_override') : t('cu_fromGroupBadge') }}</span></p>
          <CustomerServices :key="selected.id" :customer-id="selected.id" @changed="onServicesChanged" />
          <details class="advanced" data-section="advanced">
          <summary>{{ t('cu_advanced') }}</summary>
          <label v-if="policy && policy.legacy_service_exception" class="check" style="margin-top: 6px"><input v-model="editForm.accept_defaults" type="checkbox" />{{ t('cu_acceptDefaults') }}</label>
          <ServiceDetails v-if="editGroup" :services="editServices" :engines="editGroup.effective_protocols" />
          <div class="section-title">{{ t('cu_policy') }}</div>
          <div class="form-grid">
            <label class="field"><span>{{ t('cu_validityDays') }}</span><input v-model="editForm.relative_days" type="number" min="1" /></label>
            <label class="field"><span>{{ t('cu_validityDate') }}</span><DateInput v-model="editForm.expires_at" time /></label>
          </div>
          <p class="hint">{{ t('quotaBasis') }}: {{ selected.quota_basis || "—" }}</p>
          </details>
          <div class="row" style="margin-top: 10px">
            <button class="primary" type="submit" :disabled="!editDirty">{{ t('save') }}</button>
            <button v-if="selected.status === 'active'" class="danger" type="button" @click="disableUser(selected)">{{ t('disable') }}</button>
            <button type="button" @click="renewUser(selected)">{{ t('renewal') }}</button>
            <button v-if="isOwner()" class="danger" type="button" data-action="delete-customer" :disabled="deletingIds.includes(selected.id)" @click="deleteCustomers([selected.id])"><Icon name="x" :size="14" />{{ deletingIds.includes(selected.id) ? t('cu_deleting') : t('cu_delete') }}</button>
            <span class="spacer" /><span v-if="editDirty" class="hint">{{ t('cu_unsaved') }}</span>
          </div>
        </form>
      </section>
    </div>
  </template>

  <!-- ================= create one customer ================= -->
  <form v-else-if="view === 'create'" class="card compact-create" data-form="create-customer" @submit.prevent="createOne">
    <div class="form-grid">
      <label class="field"><span>{{ t('username') }}</span><input v-model="draft.username" class="tech" required autocomplete="off" autocapitalize="off" spellcheck="false" /></label>
      <label class="field"><span>{{ t('password') }}</span>
        <span class="row" style="flex-wrap: nowrap"><input v-model="draft.password" class="tech" required autocomplete="new-password" :type="showPassword ? 'text' : 'password'" style="flex: 1; min-width: 0" />
          <button type="button" class="icon" :title="showPassword ? t('hidePasswords') : t('showPasswords')" @click="showPassword = !showPassword"><Icon name="eye" :size="15" /></button>
          <button type="button" class="icon" :title="t('cu_generate')" :aria-label="t('cu_generate')" @click="generate"><Icon name="refresh" :size="15" /></button></span></label>
      <label class="field"><span>{{ t('cu_creatingIsp') }}</span>
        <b v-if="creatingIspFixed && draft.reseller_id" data-step="isp-fixed">{{ ispName(draft.reseller_id) }}</b>
        <select v-else v-model="draft.reseller_id" required data-field="isp" @change="pickIsp"><option value="">{{ t('resellers') }}</option><option v-for="row in resellers" :key="row.id" :value="row.id">{{ row.name }}</option></select></label>
      <label class="field"><span>{{ t('group') }}</span>
        <select :value="draft.group_id" required data-field="group" @change="pickGroup($event.target.value)">
          <option value="">{{ t('cu_pickGroup') }}</option>
          <option v-for="row in ispGroups" :key="row.id" :value="row.id">{{ row.name }}</option>
        </select>
        <span v-if="draft.reseller_id && !ispGroups.length" class="hint"><Icon name="alert" :size="13" /> {{ t('cu_noGroups') }}</span></label>
    </div>
    <div v-if="creation" class="summary" data-step="group-summary">
      <span class="muted">{{ t('cu_fromGroup') }}:</span> <ServiceChips :services="wanted" /> · <span data-field="validity">{{ validityText(creation.policy.validity) }}</span> · <bdi data-field="quota">{{ quotaText(creation.policy.quota) }}</bdi> · {{ t('ml_label') }} <span data-field="sessions">{{ creation.policy.session_cap }}</span>
    </div>
    <p v-if="ispBlocked.length && !isOwner()" class="hint" data-step="isp-limits"><Icon name="alert" :size="13" /> {{ t('cu_ispLimits').replace('{services}', ispBlocked.map((id) => t(familyById(id).label)).join(', ')).replace('{isp}', entitlement.reseller) }}</p>
    <div v-if="draft.reseller_id && draft.group_id" class="price" data-step="price" aria-live="polite">
      <p v-if="quoteBusy" class="muted">…</p>
      <template v-else-if="quote && quote.priced">
        <table class="view plain"><tbody>
          <tr><th>{{ t('cu_price') }}</th><td class="num"><b data-field="price"><bdi>{{ formatToman(quote.total, quote.currency || money?.currency) }}</bdi></b> {{ unit }}</td></tr>
          <tr v-if="quote.available !== null && quote.available !== undefined"><th>{{ t('wBalance') }}</th><td class="num"><bdi>{{ formatToman(quote.balance, quote.currency || money?.currency) }}</bdi> {{ unit }}</td></tr>
          <tr v-if="after !== null"><th>{{ t('cu_after') }}</th><td class="num"><bdi :class="after < 0 ? 'neg' : ''">{{ formatToman(after, quote.currency || money?.currency) }}</bdi> {{ unit }}</td></tr>
        </tbody></table>
        <p class="hint">{{ charging ? t('cu_willCharge').replace('{amount}', formatToman(quote.total, quote.currency || money?.currency)) : t('cu_chargingOffNote') }}</p>
      </template>
      <p v-if="blocker" class="error" role="alert" data-step="price-problem"><Icon name="alert" :size="14" /> {{ blocker }}</p>
    </div>
    <div class="row"><button type="submit" class="primary" :disabled="saving || quoteBusy || (!!blocker && charging)" data-action="create">{{ saving ? t('cu_saving') : (quote && quote.priced && charging ? t('cu_createFor').replace('{amount}', formatToman(quote.total, quote.currency || money?.currency)) : t('cu_save')) }}</button></div>
    <p class="hint">{{ t('cu_advancedLater') }}</p>
  </form>

  <BatchHistory v-else-if="view === 'history'" :resellers="resellers" :groups="groups" />
  <ProvisioningCheck v-else-if="view === 'provisioning'" :groups="groups" />
  <!-- ================= bulk create ================= -->
  <section v-else class="card bk" data-form="bulk-create">
    <div class="card-head">{{ t('bk_title') }}</div>
    <p class="hint">{{ t('bk_lead') }}</p>
    <form @submit.prevent="runBatch">
      <div class="form-grid">
        <label class="field wide"><span>{{ t('bk_pattern') }}</span>
          <input v-model="batch.expression" class="tech" dir="ltr" required autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="ram{001-100}" data-field="pattern" />
          <span class="hint">{{ t('bk_patternHint') }}</span></label>
        <label class="field"><span>{{ t('cu_creatingIsp') }}</span>
          <b v-if="creatingIspFixed && batch.reseller_id" data-step="isp-fixed">{{ ispName(batch.reseller_id) }}</b>
          <select v-else v-model="batch.reseller_id" required data-field="isp" @change="pickBatchIsp"><option value="">{{ t('resellers') }}</option><option v-for="row in resellers" :key="row.id" :value="row.id">{{ row.name }}</option></select></label>
        <label class="field"><span>{{ t('group') }}</span>
          <select v-model="batch.group_id" required data-field="group"><option value="">{{ t('cu_pickGroup') }}</option><option v-for="row in batchGroups" :key="row.id" :value="row.id">{{ row.name }}</option></select>
          <span v-if="batch.reseller_id && !batchGroups.length" class="hint"><Icon name="alert" :size="13" /> {{ t('cu_noGroups') }}</span></label>
      </div>

      <!-- password settings: how each new customer's password is made (generated on the server with secure randomness) -->
      <fieldset class="group bk-pw" data-section="password-settings">
        <legend>{{ t('bk_pwSettings') }}</legend>
        <div class="form-grid">
          <label class="field"><span>{{ t('bk_passwordMode') }}</span>
            <select v-model="batch.pw.mode" data-field="password-mode">
              <option value="mixed">{{ t('bk_pwModeMixed') }}</option><option value="numeric">{{ t('bk_pwModeNumeric') }}</option><option value="letters">{{ t('bk_pwModeLetters') }}</option>
              <option value="alnum">{{ t('bk_pwModeAlnum') }}</option><option value="same">{{ t('bk_pwModeSame') }}</option></select></label>
          <label v-if="batch.pw.mode !== 'same'" class="field"><span>{{ batch.pw.mode === 'numeric' ? t('bk_pwDigits') : t('bk_pwLength') }}</span>
            <input v-model.number="batch.pw.length" type="number" inputmode="numeric" min="1" max="128" step="1" data-field="password-length" /></label>
          <label v-if="batch.pw.mode === 'letters' || batch.pw.mode === 'alnum'" class="field"><span>{{ t('bk_pwCase') }}</span>
            <select v-model="batch.pw.case" data-field="password-case"><option value="both">{{ t('bk_case_both') }}</option><option value="upper">{{ t('bk_case_upper') }}</option><option value="lower">{{ t('bk_case_lower') }}</option></select></label>
          <label v-if="batch.pw.mode === 'same'" class="field wide"><span>{{ t('bk_pwValue') }}</span><input v-model="batch.pw.same" class="tech" dir="ltr" required autocomplete="new-password" data-field="password" /></label>
        </div>
        <label v-if="batch.pw.mode === 'mixed'" class="check"><input v-model="batch.pw.symbols" type="checkbox" data-field="password-symbols" />{{ t('bk_pwSymbols') }}</label>
        <p v-if="batch.pw.mode === 'same'" class="notice" role="note" data-step="same-warning"><Icon name="alert" :size="14" /> {{ t('bk_pwSameWarn') }}</p>
        <p class="hint" data-field="password-format" aria-live="polite">
          <b>{{ pwFormat }}</b>
          <template v-if="pattern.ok && pattern.count"> · {{ batch.pw.mode === 'same' ? t('bk_pwResultSame').replace('{users}', String(pattern.count)) : t('bk_pwResult').replace('{users}', String(pattern.count)) }}<template v-if="pwInfo && pwInfo.space"> · {{ t('bk_pwSpace').replace('{space}', Number(pwInfo.space).toLocaleString('en-US')) }}</template><template v-else-if="pwInfo && pwInfo.space_huge"> · {{ t('bk_pwHuge') }}</template></template>
        </p>
        <p v-if="pwInfo && pwInfo.problem === 'password_space_too_small'" class="error" role="alert" data-step="password-impossible"><Icon name="alert" :size="14" /> {{ t('bk_pwImpossible').replace('{space}', Number(pwInfo.space).toLocaleString('en-US')).replace('{users}', String(pwInfo.count)) }}
          <label class="check"><input v-model="batch.pw.allowRepeats" type="checkbox" data-field="allow-repeats" />{{ t('bk_pwAllowRepeats') }}</label></p>
        <p v-else-if="pwInfo && pwInfo.problem === 'password_repeats_allowed'" class="notice" role="status" data-step="password-repeats"><Icon name="alert" :size="14" /> {{ t('bk_pwRepeats') }}
          <label class="check"><input v-model="batch.pw.allowRepeats" type="checkbox" data-field="allow-repeats" />{{ t('bk_pwAllowRepeats') }}</label></p>
      </fieldset>

      <!-- the count, as you type: the same rule the server expands with -->
      <div v-if="batch.expression.trim()" class="bk-live" data-step="count" aria-live="polite">
        <template v-if="pattern.ok"><b class="bk-count" data-field="count">{{ pattern.count }}</b> <span>{{ t('bk_users') }}</span> <span class="muted">·</span> {{ t('bk_first') }} <bdi class="tech" data-field="first">{{ pattern.first }}</bdi> <span class="muted">·</span> {{ t('bk_last') }} <bdi class="tech" data-field="last">{{ pattern.last }}</bdi></template>
        <p v-else class="error" role="alert" data-field="pattern-error"><Icon name="alert" :size="14" /> {{ errorText(pattern.error) }}</p>
      </div>

      <!-- what the group gives (the server's own resolution; nothing is editable here) -->
      <div v-if="batchPolicy" class="summary" data-step="group-summary">
        <span class="muted">{{ t('bk_groupPolicy') }}:</span> <ServiceChips :services="batchPolicy.services" /><template v-if="!batchPolicy.services.length"> {{ t('bk_servicesNone') }}</template> · <span data-field="validity">{{ validityText(batchPolicy.validity) }}</span> · <bdi data-field="quota">{{ quotaText(batchPolicy.quota) }}</bdi> · {{ t('bk_sessionsN').replace('{n}', String(batchPolicy.session_cap)) }}
      </div>
      <p v-if="batchIspBlocked.length && !isOwner()" class="hint" data-step="isp-limits"><Icon name="alert" :size="13" /> {{ t('bk_ispLimits').replace('{services}', batchIspBlocked.map((id) => t(familyById(id).label)).join(', ')).replace('{isp}', shown.reseller) }}</p>
      <p v-if="previewProblem" class="error" role="alert" data-step="preview-problem"><Icon name="alert" :size="14" /> {{ previewProblem }}</p>

      <!-- the server's preview: exact numbers before any customer or wallet operation -->
      <div v-if="batch.reseller_id && batch.group_id && pattern.ok" class="bk-preview" data-step="preview" aria-live="polite">
        <p v-if="previewBusy || !fresh" class="muted" role="status">{{ t('bk_checking') }}</p>
        <template v-else>
          <table class="view plain"><tbody>
            <tr><th>{{ t('bk_generated') }}</th><td class="num"><b data-field="generated">{{ preview.count }}</b></td></tr>
            <tr><th>{{ t('bk_first') }} / {{ t('bk_last') }}</th><td><bdi class="tech">{{ preview.first }}</bdi> … <bdi class="tech">{{ preview.last }}</bdi></td></tr>
            <tr><th>{{ t('bk_duplicates') }}</th><td class="num" :class="preview.duplicate_count ? 'neg' : ''"><b data-field="duplicates">{{ preview.duplicate_count }}</b></td></tr>
            <tr><th>{{ t('bk_eligible') }}</th><td class="num"><b data-field="eligible">{{ preview.will_write }}</b></td></tr>
            <tr v-if="preview.unit_amount !== null"><th>{{ t('bk_unit') }}</th><td class="num"><bdi data-field="unit">{{ formatToman(preview.unit_amount, preview.currency) }}</bdi> {{ t('wToman') }}</td></tr>
            <tr v-if="preview.charge_total !== null"><th>{{ t('bk_total') }}</th><td class="num"><b data-field="total"><bdi>{{ formatToman(preview.charge_total, preview.currency) }}</bdi></b> {{ t('wToman') }}</td></tr>
            <tr v-if="preview.balance !== null"><th>{{ t('bk_wallet') }}</th><td class="num"><bdi data-field="wallet">{{ formatToman(preview.balance, preview.currency) }}</bdi> {{ t('wToman') }}</td></tr>
            <tr v-if="preview.after !== null"><th>{{ t('bk_after') }}</th><td class="num"><bdi data-field="after" :class="preview.after < 0 ? 'neg' : ''">{{ formatToman(preview.after, preview.currency) }}</bdi> {{ t('wToman') }}</td></tr>
          </tbody></table>
          <p v-if="preview.quote && preview.quote.problem === 'price_not_configured' && preview.quote.blocking !== false" class="error" role="alert" data-step="price-problem"><Icon name="alert" :size="14" /> {{ t('cu_noPriceFor').replace('{isp}', preview.reseller).replace('{group}', preview.group) }}</p>
          <p v-else-if="batchBlocked" class="error" role="alert" data-step="price-problem"><Icon name="alert" :size="14" /> {{ batchBlocked }}</p>
          <p v-else-if="!chargingBatch && preview.unit_amount !== null" class="hint">{{ t('bk_chargingOff') }}</p>
          <label v-if="preview.duplicate_count" class="field" data-step="duplicates"><span>{{ t('bk_ifExists') }}</span>
            <select v-model="batch.mode" data-field="mode"><option value="atomic">{{ t('bk_createNone') }}</option><option value="partial">{{ t('bk_skipExisting') }}</option></select></label>
          <p v-if="preview.duplicate_count" class="error" data-field="duplicate-names"><Icon name="alert" :size="14" /> <span class="tech">{{ preview.duplicates.slice(0, 12).join(', ') }}</span>{{ preview.duplicates.length > 12 ? ' …' : '' }}</p>
          <details class="bk-names"><summary>{{ t('bk_users') }}: {{ preview.count }}</summary><p class="tech" dir="ltr" data-field="names">{{ preview.usernames.join('  ') }}</p></details>
        </template>
      </div>
      <p v-else-if="!batch.reseller_id || !batch.group_id" class="hint" data-step="pick">{{ t('bk_pickFirst') }}</p>

      <label v-if="can('customers.password.reveal')" class="check"><input v-model="batch.deliver_credentials" type="checkbox">{{ t('overview') === 'نمای کلی' ? 'دریافت صریح و یک‌باره اطلاعات ورود پس از ساخت' : 'Explicit one-time credential delivery after creation' }}</label>
      <label class="field"><span>{{ t('bh_comment') }}</span><input v-model="batch.comment" maxlength="500"></label>
      <div class="row"><button type="submit" class="primary" :disabled="!canCreateBatch" data-action="create-batch">{{ !fresh ? t('bk_nothing') : preview.charge_total !== null && chargingBatch ? t('bk_createNFor').replace('{n}', String(preview.will_write)).replace('{amount}', formatToman(preview.charge_total, preview.currency)) : t('bk_createN').replace('{n}', String(preview.will_write)) }}</button></div>
    </form>
    <ProvisioningProgress v-if="lastBatchId" :key="lastBatchId" :batch-id="lastBatchId" :title="t('pp_created')" quiet />
  </section>

  <!-- imported pilot activation -->
  <section v-if="pilot" class="card">
    <div class="card-head">{{ t('pilot') }}</div>
    <p v-for="item in pilot.items" :key="item.id" class="hint">
      <b class="tech">{{ item.username || item.id }}</b> · {{ t('sourceId') }} <span class="tech">{{ item.source_id || "—" }}</span> · {{ item.credential_state }}
      · {{ t('sourceStatus') }} {{ item.source_status || "—" }} · {{ t('quotaBasis') }} {{ item.admission ? item.admission.quota_basis : "—" }}
      · {{ t('admission') }} {{ item.admission ? (item.admission.deny_reason || item.admission.quota_mode) : item.reason }} · NAS {{ item.nas ? item.nas.active.length : 0 }}
      <span v-if="item.rollback_ready"> · {{ t('rollbackReady') }}</span><span v-if="item.blockers && item.blockers.length"> · {{ item.blockers.join(", ") }}</span>
    </p>
    <label class="check"><input v-model="pilotConfirm" type="checkbox" />{{ t('pilotConfirm') }}</label>
    <div class="row" style="margin-top: 8px">
      <button class="primary" type="button" :disabled="!pilotConfirm" @click="runPilot('/api/imports/pilot/activate')">{{ t('enable') }}</button>
      <button type="button" :disabled="!pilotConfirm" @click="runPilot('/api/imports/pilot/rollback')">{{ t('pilotRollback') }}</button>
      <button class="quiet" type="button" @click="pilot = null">{{ t('close') }}</button>
    </div>
  </section>

  <!-- credentials sheet (print / CSV): the new customers' usernames and passwords, shown once and held in memory only -->
  <section v-if="sheet" ref="sheetBox" class="card print-sheet" data-section="credentials-result">
    <div class="card-head">{{ sheet.batch_id === 'search' ? t('printCredentials') : t('bk_resTitle') }}</div>
    <p class="hint">{{ sheet.group_name }} · <span class="tech">{{ sheet.batch_id === 'search' ? '' : sheet.batch_id }}</span> · {{ t('written') }} {{ sheet.written }}</p>
    <p v-if="sheet.batch_id !== 'search'" class="notice" role="note" data-step="shown-once"><Icon name="info" :size="14" /> {{ t('bk_resNote') }}</p>
    <div class="table-wrap tall">
      <table class="list dense">
        <thead><tr><th>{{ t('username') }}</th><th>{{ t('password') }}</th><th v-if="sheetRows.some((r) => r.isp_name)">{{ t('bk_colIsp') }}</th><th>{{ t('group') }}</th><th v-if="sheetRows.some((r) => r.status)">{{ t('bk_colStatus') }}</th></tr></thead>
        <tbody><tr v-for="item in sheetRows" :key="item.id" :data-status="item.status || ''"><td class="tech"><bdi>{{ item.username }}</bdi></td><td class="tech"><bdi data-field="result-password">{{ item.password || '—' }}</bdi></td><td v-if="sheetRows.some((r) => r.isp_name)">{{ item.isp_name }}</td><td>{{ item.group_name }}</td><td v-if="sheetRows.some((r) => r.status)">{{ t('bk_st_' + (item.status || 'created')) }}</td></tr></tbody>
      </table>
    </div>
    <div class="row wrap-btns"><button class="primary" type="button" data-action="copy-credentials" @click="copySheet">{{ t('bk_resCopy') }}</button><button type="button" data-action="export-credentials" @click="exportCredentials">{{ t('bk_resCsv') }}</button><template v-if="sheet.batch_id !== 'search'"><button v-if="canCred('xlsx')" type="button" data-action="sheet-xlsx" @click="sheetExport('xlsx')">{{ t('dx_xlsxBatch') }}</button><button v-if="canCred('pdf')" type="button" data-action="sheet-pdf" @click="sheetExport('pdf')">{{ t('dx_pdfBatch') }}</button></template><button type="button" @click="printSheet">{{ t('printCredentials') }}</button><button class="quiet" type="button" data-action="close-credentials" @click="closeSheet">{{ t('bk_resClose') }}</button></div>
  </section>
  <FreshPasswordDialog v-if="dl.state.pending" @done="dl.confirmed()" @cancel="dl.cancel()" />
  <PersonalLinkDialog v-if="linkDialog" :customer="linkDialog" @close="linkDialog = null" />
  <ServiceDialog v-if="serviceDialog" :customer="serviceDialog.customer" :service="serviceDialog.service" @close="serviceDialog = null" />
  <CustomerPopup v-if="popupId" :customer-id="popupId" @close="popupId = ''; if (view === 'list') search(page)" />
</template>
