<script setup>
// Customer Search (IBSng's Search User, modernised): ONE form, tabs in IBSng's order (Main, Group, ISP, Exp Dates, Online, Traffic, Services, Attributes), one fixed row per field (operator +
// value; a blank row is not used), groups and ISPs as checkbox grids, and ONE foot (Search, Clear, order, rows per page). "Attributes" is IBSng's name for the result columns. NOTHING is loaded until the
// administrator presses Search (a link from another page that carries `run=1` is that person's explicit request, and the form shows exactly what ran). Every filter is answered by the server for ALL matching customers; the result table has columns each administrator keeps, sorting, paging, a selection that can span
// pages and bulk actions. Nothing here filters rows in the browser.
import DateInput from "./DateInput.vue"
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from "vue"
import { RouterLink, useRouter } from "vue-router"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { bytes as formatBytes, formatStamp } from "../format"
import { notify } from "../notify"
import { can, canEditCustomer, isOwner, me } from "../manage"
import { SERVICES } from "../services"
import { ALL_FIELDS, CATEGORIES, CONTROL, DESCENDANTS, SORT_OF, SOURCE, filtersOf, needsValue, newCondition, toFilter } from "../advancedSearch"
import BulkDialog from "./BulkDialog.vue"
import CheckGrid from "./CheckGrid.vue"
import CustomerEditPanel from "./CustomerEditPanel.vue"
import FamilyDialog from "./FamilyDialog.vue"
import Icon from "./Icon.vue"
import Modal from "./Modal.vue"
import MultiPick from "./MultiPick.vue"
import RenewDialog from "./RenewDialog.vue"
import StatusPill from "./StatusPill.vue"
import CustomerPopup from "./CustomerPopup.vue"
import { loadPhones, phones } from "../phones"
loadPhones()
import ActionMenu from "./ActionMenu.vue"
import { onDataChanged } from "../changes"

const props = defineProps({ groups: { type: Array, default: () => [] }, resellers: { type: Array, default: () => [] }, fresh: { type: Boolean, default: false } })
const router = useRouter()
const popupId = ref("")                      // the customer shown in CustomerPopup (items 16): the search and its results stay underneath
function openPopup(event, id) {
  if (event.ctrlKey || event.metaKey || event.shiftKey || event.button) return          // a new tab still opens the full page
  event.preventDefault()
  popupId.value = id
}

const meta = ref(null)
const lists = ref({ nas: [], creator: [], panel: [] })
const rows = reactive({})                     // the form: one condition per field
const applied = ref([])                       // what the last search sent (paging, sorting and bulk actions use THIS, not later edits of the form)
const dirty = ref(false)
const openTab = ref("main")
const askAll = ref(false)                     // "no criteria" needs an explicit yes
const result = ref({ items: [], total: 0, page: 1, page_size: 50 })
const pattern = ref(null)                     // the server's report on a username range after a search
const patternInfo = ref({})                   // live description per field, while typing
const sort = ref("username")
const page = ref(1)
const pageSize = ref(50)
const loading = ref(false)
const searched = ref(false)
const error = ref("")
const notice = ref("")
const columns = ref([])
const draftColumns = ref([])
const advancedOpen = ref(false)               // the rarely used conditions (IBSng's other tabs) stay folded until asked for
const columnsOpen = ref(false)                // the display-columns picker
const quickEdit = ref(null)                   // the customer whose compact edit dialog is open
const dragFrom = ref("")
// the fields the always-visible form carries; the folded Advanced section holds everything else
const QUICK_FIELDS = ["username", "isp", "group", "status", "expires_at", "used_bytes"]
// the compact default a new administrator sees (and "Restore defaults" returns to): username, [password, a column of this page only], ISP, group, expiry, traffic usage, service families, status
const COMPACT_DEFAULT = ["username", "isp", "group", "expires_at", "used_bytes", "protocols", "status"]
const picked = ref(new Set())                 // ids ticked on any page
const allMatching = ref(null)                 // { conditions, total } after "select all matching"
const bulk = ref(null)                        // the action whose dialog is open
const bulkMenu = ref(false)
const rowMenu = ref(null)                     // the customer whose row menu is open
const familyOpen = ref(null)                  // the service family whose compact popup is open: { customer: { id, username }, family }

// Keep password values out of the result rows, filters, persisted preferences and export.
const canReveal = computed(() => can("customers.password.reveal") && meta.value?.columns?.includes("password"))
const pwStore = () => "ng-adv-pw:" + (me.value?.username || "")
const showPw = ref(true)
const pw = ref({})
const pwState = ref("idle")
const hiddenByUser = ref(false)
const pwNote = ref("")
let pwTimer, searchRequest, pwEpoch = 0
function forgetPasswords(next = "idle") {
  clearTimeout(pwTimer)
  pwEpoch++
  pw.value = {}
  pwState.value = next
  pwNote.value = ""
}
function takePasswords(found, wanted) {
  const entries = {}
  for (const row of found.items || []) {
    if (wanted && ["available", "unavailable", "restricted"].includes(row.password_state)) {
      entries[row.id] = { state: row.password_state, value: row.password_state === "available" ? row.password : null }
    }
    delete row.password
    delete row.password_state
  }
  if (!wanted) return
  if (found.columns_denied?.includes("password")) {
    pwState.value = "refused"
    pwNote.value = t("adv_pwRefused").replace("{why}", t("e_permission"))
    return
  }
  const seconds = Number(found.password_ttl_seconds)
  if (!Number.isFinite(seconds) || seconds <= 0) return
  pw.value = entries
  pwState.value = "ready"
  pwTimer = setTimeout(() => {
    forgetPasswords("expired")
    pwNote.value = t("adv_pwExpired").replace("{n}", String(seconds))
  }, seconds * 1000)
}
function revealPasswords() {
  hiddenByUser.value = false
  if (searched.value && canReveal.value) run(applied.value, page.value, true)
}
function hidePasswords() {
  hiddenByUser.value = true
  forgetPasswords("hidden")
}
function setPwColumn(on) {
  showPw.value = on
  try { localStorage.setItem(pwStore(), on ? "on" : "off") } catch { /* keep the in-memory choice */ }
  if (on) revealPasswords()
  else forgetPasswords()
}
async function copyPw(text) {
  try { await navigator.clipboard.writeText(text); notify(t("adv_pwCopied")) } catch { /* the value stays selectable on screen */ }
}
const passwordFor = (id) => canReveal.value && showPw.value ? pw.value[id] : undefined
// the service families of a customer, from the effective protocols the server lists: three labels at most, only the ones this customer has
const FAMILY_COLUMN = SERVICES.filter((s) => ["classic_vpn", "proxy", "wireguard"].includes(s.id))
const familiesOf = (row) => FAMILY_COLUMN.filter((f) => f.engines.some((e) => (row.protocols || []).includes(e)))
function selectFamily(row, event) {
  const family = event.target.value
  if (family) familyOpen.value = { customer: { id: row.id, username: row.username }, family }
  event.target.value = ""
}
// the displayed columns: the server's own, with the password column right after the username
const shownColumns = computed(() => {
  if (!showPw.value) return columns.value
  const list = [...columns.value], at = list.indexOf("username")
  list.splice(at + 1, 0, "password")
  return list
})
let timers = {}

const ISPS = computed(() => props.resellers.map((r) => ({ id: r.id, name: r.name })))
const optionsFor = (field) => {
  const source = SOURCE[field]
  const list = source === "isp" ? ISPS.value : source === "group" ? props.groups : lists.value[source] || []
  return list.map((r) => ({ value: r.id, label: r.name || r.username || r.id }))
}
const enumOptions = (field) => (meta.value?.fields?.[field]?.values || []).map((v) => ({ value: v, label: t("adv_v_" + v) }))
const opsOf = (field) => meta.value?.fields?.[field]?.ops || []
const label = (field) => t("adv_f_" + field)
const selectedCount = computed(() => (allMatching.value ? allMatching.value.total : picked.value.size))
const pageIds = computed(() => result.value.items.map((r) => r.id))
const pageAllPicked = computed(() => !!allMatching.value || (pageIds.value.length > 0 && pageIds.value.every((id) => picked.value.has(id))))
const pages = computed(() => Math.max(1, Math.ceil(result.value.total / result.value.page_size)))
const allColumns = computed(() => (meta.value?.columns || []).filter((c) => c !== "password"))          // the page owns the password column: it is not one of the ordinary choices
const selection = computed(() => allMatching.value ? { mode: "all", conditions: allMatching.value.conditions, total: allMatching.value.total } : { mode: "ids", ids: [...picked.value] })
const advancedCategories = computed(() => CATEGORIES.map((c) => ({ ...c, fields: c.fields.filter((f) => !QUICK_FIELDS.includes(f)) })).filter((c) => c.fields.length))
const tab = computed(() => advancedCategories.value.find((c) => c.id === openTab.value) || advancedCategories.value[0] || CATEGORIES[0])
const statusPick = computed({ get: () => rows.status?.value?.[0] || "", set: (v) => { if (rows.status) { rows.status.value = v ? [v] : []; dirty.value = true } } })
const advancedUsed = computed(() => advancedCategories.value.reduce((n, c) => n + usedIn(c), 0))
const GRID_PICKS = new Set(["group", "isp", "parent_isp"])             // a handful of names shown all at once; the longer, rarer lists (NAS, panels, administrators) stay a picker
const isGrid = (field) => (CONTROL[field] === "pick" && GRID_PICKS.has(field)) || CONTROL[field] === "enum"
const isChips = (field) => CONTROL[field] === "enum"
const sortKey = computed({ get: () => sort.value.replace(/^-/, ""), set: (key) => { sort.value = (sort.value.startsWith("-") ? "-" : "") + key } })
const sortDesc = computed({ get: () => sort.value.startsWith("-"), set: (down) => { sort.value = (down ? "-" : "") + sort.value.replace(/^-/, "") } })
const sortChoices = Object.entries(SORT_OF)
const conditionList = computed(() => ALL_FIELDS.map((f) => rows[f]).filter(Boolean))
const usedIn = (cat) => cat.fields.filter((f) => rows[f] && toFilter(rows[f])).length
const bulkActions = computed(() => [
  ["change_group", can("customers.group")], ["transfer_isp", can("customers.transfer")], ["enable", can("customers.status")], ["disable", can("customers.status")],
  ["renew", can("customers.renew")],                                                                       // a client-side action: the backend's explicit-id renew (POST /api/customers/bulk), not a bulk job
  ["archive", can("customers.archive") || can("customers.write")], ["delete", isOwner()], ["retry_provisioning", can("customers.write")], ["export", true],     // delete: the Owner or a GOD administrator
].filter(([, allowed]) => allowed).map(([name]) => name))
const PRIMARY = ["change_group", "transfer_isp", "enable", "disable", "renew"]
const ACTION_ICON = { change_group: "group", transfer_isp: "swap", enable: "check", disable: "ban", renew: "refresh" }
const mainActions = computed(() => bulkActions.value.filter((a) => PRIMARY.includes(a)))
const moreActions = computed(() => bulkActions.value.filter((a) => !PRIMARY.includes(a)))

function say(exc) { return errorText(exc?.message || String(exc)) }

// ---- the form
function buildRows() {
  for (const field of ALL_FIELDS) if (meta.value?.fields?.[field] && CONTROL[field]) rows[field] = newCondition(field, meta.value)
  for (const field of ["expires_at", "used_bytes"]) if (rows[field] && opsOf(field).includes("between")) rows[field].op = "between"          // the quick form shows a from - to pair for both
  if (rows.username && opsOf("username").includes("contains")) rows.username.op = "contains"
}
function resetRows() { for (const field of Object.keys(rows)) delete rows[field]; buildRows() }
function changeOp(c) {
  if (!needsValue(c)) { c.value = CONTROL[c.field] === "enum" || CONTROL[c.field] === "pick" ? [] : ""; c.value2 = "" }
  dirty.value = true
  describe(c)
}
function onText(c) {
  dirty.value = true
  if (c.field === "username" && c.op !== "pattern" && /\{\s*\d+\s*-\s*\d+\s*\}/.test(c.value || "")) c.op = "pattern"          // ram{001-100} is a range, whatever operator was chosen
  describe(c)
}
function describe(c) {
  clearTimeout(timers[c.id])
  if (c.field !== "username" || c.op !== "pattern" || !String(c.value || "").trim()) { delete patternInfo.value[c.field]; return }
  timers[c.id] = setTimeout(async () => {
    try { patternInfo.value = { ...patternInfo.value, [c.field]: await api("/api/customers/advanced/pattern", { method: "POST", body: JSON.stringify({ expression: c.value }) }) } } catch { /* the form simply shows nothing */ }
  }, 250)
}
function clearFilters() {
  searchRequest?.abort()
  searchRequest = null
  loading.value = false
  resetRows()
  applied.value = []
  dirty.value = false
  askAll.value = false
  searched.value = false
  result.value = { items: [], total: 0, page: 1, page_size: pageSize.value }
  pattern.value = null
  patternInfo.value = {}
  error.value = ""
  notice.value = ""
  forgetPasswords()
  clearAll()
  writeUrl([])
  remember([])                // Clear means a clean form next time too, not the last criteria coming back on the next visit
}

function chipText(f) {
  const control = CONTROL[f.field]
  const name = label(f.field), op = t("adv_op_" + f.op)
  if (f.op === "empty" || f.op === "not_empty") return `${name} ${op}`
  let value
  if (control === "pick") { const options = optionsFor(f.field); value = (f.value || []).map((v) => options.find((o) => o.value === v)?.label || v).join("، ") }
  else if (control === "enum") value = (f.value || []).map((v) => t("adv_v_" + v)).join("، ")
  else if (control === "bool") value = f.value ? t("adv_yes") : t("adv_no")
  else if (control === "gb") value = [f.value, f.value2].filter((v) => v !== null && v !== undefined).map((v) => (v / 1024 ** 3).toFixed(2).replace(/\.?0+$/, "") + " GB").join(" – ")
  else if (control === "date" && f.op === "period") value = t("adv_p_" + f.value)
  else if (Array.isArray(f.value)) value = f.value.join("، ")
  else value = [f.value, f.value2].filter((v) => v !== null && v !== undefined && v !== "").join(" – ")
  return `${name} ${op} ${value}${f.descendants ? " + " + t("adv_descendants") : ""}`.trim()
}

// ---- search: the Search button reads the form; paging, sorting and page size repeat the last search
function submit() {
  const { filters } = filtersOf(conditionList.value)
  if (!filters.length) { askAll.value = true; return }                // no criteria: ask first (the whole authorized list, paged)
  askAll.value = false
  run(filters, 1, false, true)
}
function showAll() { askAll.value = false; run([], 1) }
async function run(filters, p = 1, keepSelection = false, openSingle = false) {
  searchRequest?.abort()
  const request = new AbortController()
  searchRequest = request
  const wantPw = !!(canReveal.value && showPw.value && !hiddenByUser.value)
  forgetPasswords(wantPw ? "loading" : hiddenByUser.value ? "hidden" : "idle")
  const passwordEpoch = pwEpoch
  error.value = ""
  notice.value = ""
  loading.value = true
  try {
    const found = await api("/api/customers/advanced/search", {
      method: "POST", signal: request.signal, ...(wantPw ? { cache: "no-store" } : {}),
      body: JSON.stringify({ conditions: filters, sort: sort.value, page: p, page_size: pageSize.value, columns: wantPw ? [...columns.value, "password"] : columns.value }),
    })
    if (request !== searchRequest) return
    takePasswords(found, wantPw && passwordEpoch === pwEpoch && canReveal.value && showPw.value)
    result.value = found
    pattern.value = found.pattern
    page.value = found.page
    applied.value = filters
    dirty.value = false
    searched.value = true
    if (p === 1 && !keepSelection) { picked.value = new Set(); allMatching.value = null }
    writeUrl(filters)
    remember(filters)
    // a search the administrator pressed that names a username and finds exactly one customer opens that customer (BUG-018); never on a Back return
    if (openSingle && p === 1 && found.total === 1 && found.items?.[0]?.id && filters.some((f) => f.field === "username")) popupId.value = found.items[0].id      // one match: its popup, the search stays (item 16)
  } catch (exc) {
    if (request === searchRequest) {
      if (passwordEpoch === pwEpoch) forgetPasswords()
      error.value = say(exc)
    }
  } finally {
    if (request === searchRequest) { searchRequest = null; loading.value = false }
  }
}
const again = (p = 1) => run(applied.value, p)
onDataChanged(["/api/customers", "/api/business/customers"], () => { if (searched.value && !popupId.value) return again(page.value) })

function sortBy(column) {
  const key = SORT_OF[column]
  if (!key || !searched.value) return
  sort.value = sort.value === key ? "-" + key : key          // the watcher below repeats the search
}
const sortMark = (column) => (SORT_OF[column] && sort.value === SORT_OF[column] ? "▲" : SORT_OF[column] && sort.value === "-" + SORT_OF[column] ? "▼" : "")

function writeUrl(filters) {
  try {
    const url = new URL(location.href)
    if (filters.length) url.searchParams.set("adv", JSON.stringify(filters)); else url.searchParams.delete("adv")
    url.searchParams.delete("run")
    history.replaceState(history.state, "", url)
  } catch { /* the URL is a convenience only */ }
}
// the last search of this administrator in this browser, so the form comes back as it was (IBSng restores its form state): it fills the form and never searches
const formStore = () => "ng-adv-last:" + (me.value?.username || "")          // one per administrator: a shared browser never shows the previous person's criteria
function remember(filters) {
  try { localStorage.setItem(formStore(), JSON.stringify(filters)) } catch { /* private mode */ }
}
function fill(filters) {
  let first = "", any = false
  for (const f of Array.isArray(filters) ? filters : []) {
    const c = rows[f.field]
    if (!c || !opsOf(f.field).includes(f.op)) continue
    c.op = f.op
    any = true
    const control = CONTROL[f.field]
    c.value = control === "gb" ? (f.value === null || f.value === undefined ? "" : f.value / 1024 ** 3) : control === "bool" ? String(f.value) : Array.isArray(f.value) && (control === "text" || control === "list") ? f.value.join(" ") : f.value ?? (control === "enum" || control === "pick" ? [] : "")
    c.value2 = f.value2 === null || f.value2 === undefined ? "" : control === "gb" ? f.value2 / 1024 ** 3 : f.value2
    c.descendants = !!f.descendants
    if (!QUICK_FIELDS.includes(f.field)) first = first || CATEGORIES.find((cat) => cat.fields.includes(f.field))?.id || ""
    describe(c)
  }
  if (first) { openTab.value = first; advancedOpen.value = true }
  dirty.value = any
  return any
}
// a shared link fills the FORM only; so does the last search. Only a link that says `run=1` (an old customer-list link, the top search box) also presses Search, once: the person asked for it by clicking.
function restoreUrl() {
  let filled = false
  if (props.fresh) return                                            // opened from the sidebar: an empty form (BUG-003)
  try {
    const params = new URL(location.href).searchParams
    const raw = params.get("adv")
    if (raw) filled = fill(JSON.parse(raw))
    else filled = fill(JSON.parse(localStorage.getItem(formStore()) || "[]"))
    if (filled && raw && params.get("run") === "1") submit()
    else if (filled && raw && history.state?.forward) run(filtersOf(conditionList.value).filters, 1)      // Back from a customer: the previous results again
  } catch { /* a bad link starts empty */ }
}

// ---- columns: the administrator's own choice of what the result table shows, saved for THEM on the server (GET/PUT /api/customers/advanced/columns), so it is there after a refresh,
// another sign-in and another browser. The server only offers (meta.columns) what this administrator may see, so a restricted field is simply not in the list.
const allowedDefault = () => COMPACT_DEFAULT.filter((c) => allColumns.value.includes(c))
async function loadColumns() {
  const saved = await api("/api/customers/advanced/columns")
  columns.value = saved.default ? allowedDefault() : saved.columns.filter((c) => c !== "password")          // nothing chosen yet: the compact default, not the server's long one
  draftColumns.value = [...columns.value]
  pageSize.value = saved.page_size || 50
}
function openColumns() { draftColumns.value = [...columns.value]; columnsOpen.value = !columnsOpen.value }
const orderedChoices = computed(() => [...draftColumns.value, ...allColumns.value.filter((c) => !draftColumns.value.includes(c))])
let columnTimer = null
// every change applies at once and is saved a moment later (one request for a burst of clicks); the result table is refreshed so the new columns carry their data
function columnsChanged() {
  columns.value = [...draftColumns.value]
  clearTimeout(columnTimer)
  columnTimer = setTimeout(saveColumns, 500)
}
function toggleColumn(c) {
  if (c === "username") return
  draftColumns.value = draftColumns.value.includes(c) ? draftColumns.value.filter((x) => x !== c) : [...draftColumns.value, c]
  columnsChanged()
}
function move(c, step) {
  const list = [...draftColumns.value]
  const i = list.indexOf(c), j = i + step
  if (i < 0 || j < 0 || j >= list.length) return
  ;[list[i], list[j]] = [list[j], list[i]]
  draftColumns.value = list
  columnsChanged()
}
function dropOn(target) {
  const from = dragFrom.value
  dragFrom.value = ""
  if (!from || from === target || !draftColumns.value.includes(from) || !draftColumns.value.includes(target)) return
  const list = draftColumns.value.filter((x) => x !== from)
  list.splice(list.indexOf(target), 0, from)
  draftColumns.value = list
  columnsChanged()
}
async function saveColumns() {
  try {
    const saved = await api("/api/customers/advanced/columns", { method: "PUT", body: JSON.stringify({ columns: draftColumns.value, page_size: pageSize.value }) })
    columns.value = saved.columns
    draftColumns.value = [...saved.columns]
    notice.value = t("adv_columnsSaved")
    if (searched.value) again(page.value)
  } catch (exc) { error.value = say(exc) }
}
function resetColumns() { draftColumns.value = allowedDefault(); columnsChanged(); setPwColumn(true) }

// ---- selection
function toggleRow(id) {
  if (allMatching.value) return
  const next = new Set(picked.value)
  next.has(id) ? next.delete(id) : next.add(id)
  picked.value = next
}
function togglePage() {
  if (allMatching.value) return
  const next = new Set(picked.value)
  if (pageAllPicked.value) pageIds.value.forEach((id) => next.delete(id)); else pageIds.value.forEach((id) => next.add(id))
  picked.value = next
}
function selectAllMatching() { allMatching.value = { conditions: applied.value, total: result.value.total } }
function clearAll() { picked.value = new Set(); allMatching.value = null }

// ---- renewing: the customers ticked on any page (their rows are remembered as pages are shown, so the dialog can name them and see their fixed expiry dates)
const rowCache = new Map()
watch(() => result.value.items, (items) => { for (const row of items || []) rowCache.set(row.id, row) }, { immediate: true })
const RENEW_LIMIT = 500                      // what one explicit-id bulk request may touch (BULK_LIMIT in the backend)
const renewing = ref(null)                   // the rows the renew dialog is for
const renewBlock = ref("")                   // why a renewal cannot start from this selection
function startRenew() {
  renewBlock.value = ""
  if (allMatching.value) { renewBlock.value = t("rn_needIds"); return }
  const ids = [...picked.value]
  if (ids.length > RENEW_LIMIT) { renewBlock.value = t("rn_tooMany").replace("{max}", String(RENEW_LIMIT)); return }
  renewing.value = ids.map((id) => rowCache.get(id) || { id, username: id.slice(0, 8), expires_at: null })
}
function renewDone(info) {
  renewing.value = null
  notify(t("rn_done").replace("{n}", String(info.updated)).replace("{days}", String(info.days)))
  again(page.value)
}
function openBulk(action) { bulkMenu.value = false; if (action === "renew") return startRenew(); bulk.value = action }
function bulkDone() { again(page.value) }
// a row action on ONE customer: select just that row and open the same bulk dialog (same preview, same permissions) for it
function rowAction(row, action) { rowMenu.value = null; allMatching.value = null; picked.value = new Set([row.id]); if (action === "renew") return startRenew(); bulk.value = action }
function outside(event) { if (!event.target.closest?.(".adv-rowmenu")) rowMenu.value = null; if (!event.target.closest?.(".adv-colpick")) columnsOpen.value = false }

// ---- cells
const statusOf = (row) => row.status
const stateOf = (value) => value
function cell(row, key) {
  switch (key) {
    case "row": return row.row
    case "created_at": case "expires_at": case "first_login": case "last_login": case "last_activity": case "last_renewal":
      return key === "expires_at" && !row.expires_at && row.relative_seconds ? t("adv_f_relative_expiry") : formatStamp(row[key])
    case "traffic_allowance": return row.quota_type === "unlimited" ? t("adv_unlimited") : formatBytes(row.traffic_allowance)
    case "remaining_bytes": return row.remaining_bytes === null || row.remaining_bytes === undefined ? t("adv_unlimited") : formatBytes(row.remaining_bytes)
    case "used_bytes": case "uploaded_bytes": case "downloaded_bytes": return formatBytes(row[key])
    case "quota_type": return t("adv_v_" + row.quota_type)
    case "policy_source": return (row.policy_source || []).map((v) => t("adv_v_" + v)).join("، ")
    case "locked": return row.locked ? t("adv_yes") : t("adv_no")
    case "protocols": return (row.protocols || []).join("، ") || "—"
    case "multi_login": return row.multi_login ?? "—"
    default: return row[key] === null || row[key] === undefined || row[key] === "" ? "—" : row[key]
  }
}
const isPill = (key) => ["status", "online", "classic", "wireguard", "proxy", "provisioning"].includes(key)

watch(canReveal, (allowed) => { if (!allowed) forgetPasswords() })
watch(pageSize, () => { if (searched.value) again(1) })
watch(sort, () => { if (searched.value) again(1) })
onBeforeUnmount(() => { Object.values(timers).forEach(clearTimeout); searchRequest?.abort(); searchRequest = null; forgetPasswords(); clearTimeout(columnTimer); document.removeEventListener("click", outside) })
onMounted(async () => {
  document.addEventListener("click", outside)
  try { showPw.value = localStorage.getItem(pwStore()) !== "off" } catch { showPw.value = true }
  try {
    meta.value = await api("/api/customers/advanced/meta")
    buildRows()
    await loadColumns()
    const extra = await Promise.allSettled([api("/api/nas"), isOwner() || can("admins.read") ? api("/api/admins") : Promise.resolve({ items: [] }), can("ras.read") ? api("/api/ras") : Promise.resolve({ items: [] })])
    const list = (r) => (r.status === "fulfilled" ? r.value.items || r.value.endpoints || [] : [])
    lists.value = { nas: list(extra[0]), creator: list(extra[1]), panel: list(extra[2]) }
    restoreUrl()                                                         // fills the form from a shared link; nothing is searched until Search is pressed
  } catch (exc) { error.value = say(exc) }
})
</script>

<template>
  <section class="adv" data-view="advanced-search">
    <p v-if="error" class="error" role="alert" data-field="adv-error"><Icon name="alert" :size="16" />{{ error }}</p>
    <p v-if="notice" class="ok" role="status">{{ notice }}</p>

    <!-- the search form: the everyday conditions are always visible, the rest is folded under Advanced search -->
    <form v-if="meta" class="adv-form" data-form="customer-search" @submit.prevent="submit">
      <div class="qs-grid" data-fields="quick">
        <div v-if="rows.username" class="qs-f qs-user" data-condition="username"><span class="qs-l">{{ label('username') }}</span>
          <div class="qs-pair">
            <select v-model="rows.username.op" class="qs-op" :aria-label="t('adv_operator')" data-field="op" @change="changeOp(rows.username)"><option v-for="op in opsOf('username')" :key="op" :value="op">{{ t('adv_op_' + op) }}</option></select>
            <input v-model="rows.username.value" dir="ltr" class="tech" data-field="value" data-quick="username" :aria-label="label('username')" :placeholder="rows.username.op === 'pattern' ? 'ram{001-100}' : ''" @input="onText(rows.username)" />
          </div>
          <p v-if="patternInfo.username" class="hint adv-note" :class="{ bad: !patternInfo.username.ok }" data-field="pattern-info">
            <template v-if="patternInfo.username.ok">{{ t('adv_patternCount').replace('{n}', patternInfo.username.count).replace('{first}', patternInfo.username.expressions[0].first).replace('{last}', patternInfo.username.expressions.at(-1).last) }}</template>
            <template v-else>{{ errorText(patternInfo.username.error) }}</template>
          </p>
          <p v-else-if="rows.username.op === 'pattern'" class="hint adv-note">{{ t('adv_patternHint') }}</p>
        </div>
        <div v-if="rows.isp" class="qs-f" data-condition="isp"><span class="qs-l">{{ label('isp') }}</span>
          <div class="qs-pair"><MultiPick v-model="rows.isp.value" bare :options="optionsFor('isp')" :label="label('isp')" data-quick="isp" @change="dirty = true" />
            <label class="check adv-desc"><input v-model="rows.isp.descendants" type="checkbox" @change="dirty = true" />{{ t('adv_descendants') }}</label></div></div>
        <div v-if="rows.group" class="qs-f" data-condition="group"><span class="qs-l">{{ label('group') }}</span>
          <MultiPick v-model="rows.group.value" bare :options="optionsFor('group')" :label="label('group')" data-quick="group" @change="dirty = true" /></div>
        <label v-if="rows.status" class="qs-f" data-condition="status"><span class="qs-l">{{ label('status') }}</span>
          <select v-model="statusPick" data-field="value" data-quick="status" :aria-label="label('status')"><option value="">{{ t('adv_anyStatus') }}</option><option v-for="o in enumOptions('status')" :key="o.value" :value="o.value">{{ o.label }}</option></select></label>
        <div v-if="rows.expires_at" class="qs-f" data-condition="expires_at"><span class="qs-l">{{ t('adv_quickExpiry') }}</span>
          <div class="qs-pair"><DateInput v-model="rows.expires_at.value"  dir="ltr" data-field="value" data-quick="expires_from" :aria-label="t('adv_quickExpiry') + ' · ' + t('adv_from')" @input="dirty = true" /><span class="hint">–</span><DateInput v-model="rows.expires_at.value2"  dir="ltr" data-field="value2" data-quick="expires_to" :aria-label="t('adv_quickExpiry') + ' · ' + t('adv_to')" @input="dirty = true" /></div></div>
        <div v-if="rows.used_bytes" class="qs-f" data-condition="used_bytes"><span class="qs-l">{{ t('adv_usedGb') }}</span>
          <div class="qs-pair"><input v-model="rows.used_bytes.value" type="number" step="any" min="0" dir="ltr" data-field="value" data-quick="used_from" :aria-label="t('adv_usedGb') + ' · ' + t('adv_from')" @input="dirty = true" /><span class="hint">–</span><input v-model="rows.used_bytes.value2" type="number" step="any" min="0" dir="ltr" data-field="value2" data-quick="used_to" :aria-label="t('adv_usedGb') + ' · ' + t('adv_to')" @input="dirty = true" /></div></div>
      </div>

      <div class="adv-foot">
        <button type="submit" class="primary" :disabled="loading" data-action="adv-search"><Icon name="search" :size="15" />{{ t('adv_search') }}</button>
        <button type="button" class="outline" data-action="adv-clear" @click="clearFilters">{{ t('adv_clear') }}</button>
        <button type="button" class="quiet" :aria-expanded="advancedOpen" data-action="adv-advanced" @click="advancedOpen = !advancedOpen">{{ t('adv_advanced') }} {{ advancedOpen ? '▴' : '▾' }}<span v-if="advancedUsed" class="adv-used" data-used="advanced">{{ advancedUsed }}</span></button>
        <span v-if="dirty && searched" class="hint" data-field="adv-dirty">{{ t('adv_pending') }}</span>
        <span class="grow" />
        <span class="adv-colpick">
          <button type="button" class="outline" :aria-expanded="columnsOpen" data-action="adv-columns" @click.stop="openColumns"><Icon name="columns" :size="15" />{{ t('adv_columns') }}<span class="adv-used adv-used-cols">{{ shownColumns.length }}</span></button>
          <div v-if="columnsOpen" class="adv-colmenu" role="dialog" :aria-label="t('adv_columnsTitle')" data-field="adv-columns-panel" @click.stop>
            <b>{{ t('adv_columnsTitle') }}</b>
            <p class="hint">{{ t('adv_columnsDrag') }}</p>
            <ul>
              <li class="adv-pwrow" data-col-item="password">
                <label class="check"><input type="checkbox" :checked="showPw" data-column="password" @change="setPwColumn($event.target.checked)" />{{ t('password') }}</label>
                <span class="hint">{{ canReveal ? '' : t('adv_pwColumnHint') }}</span>
              </li>
              <li v-for="c in orderedChoices" :key="c" :draggable="draftColumns.includes(c)" :class="{ off: !draftColumns.includes(c) }" :data-col-item="c" @dragstart="dragFrom = c" @dragover.prevent @drop.prevent="dropOn(c)">
                <label class="check"><input type="checkbox" :checked="draftColumns.includes(c)" :disabled="c === 'username'" :data-column="c" @change="toggleColumn(c)" />{{ t('adv_c_' + c) }}</label>
                <span v-if="draftColumns.includes(c)" class="adv-order"><button type="button" class="quiet" aria-label="up" @click="move(c, -1)">↑</button><button type="button" class="quiet" aria-label="down" @click="move(c, 1)">↓</button></span>
              </li>
            </ul>
            <div class="row"><button type="button" class="outline" data-action="columns-reset" @click="resetColumns">{{ t('adv_columnsDefaults') }}</button><span class="hint">{{ t('adv_columnsAuto') }}</span></div>
          </div>
        </span>
      </div>
      <div v-if="askAll" class="notice adv-askall" role="alertdialog" data-field="adv-show-all">
        <span>{{ t('adv_showAllAsk') }}</span>
        <button type="button" class="primary" data-action="adv-show-all-yes" @click="showAll">{{ t('adv_showAllYes') }}</button>
        <button type="button" class="outline" data-action="adv-show-all-no" @click="askAll = false">{{ t('adv_showAllNo') }}</button>
      </div>

      <div v-show="advancedOpen" class="adv-advanced" data-section="advanced-search">
        <div class="adv-tabs" role="tablist" :aria-label="t('adv_tabs')">
          <button v-for="cat in advancedCategories" :key="cat.id" type="button" role="tab" class="adv-tab" :class="{ on: tab.id === cat.id }" :aria-selected="tab.id === cat.id" :data-category="cat.id" @click="openTab = cat.id">
            {{ t(cat.label) }}<span v-if="usedIn(cat)" class="adv-used" :data-used="cat.id">{{ usedIn(cat) }}</span>
          </button>
        </div>
      <div class="adv-grid" role="tabpanel" :data-fields="tab.id">
        <div v-for="field in tab.fields" v-show="rows[field]" :key="field" class="adv-field" :class="{ wide: isGrid(field) }" :data-condition="field">
          <template v-if="rows[field]">
            <label class="adv-name">{{ label(field) }}</label>
            <select v-if="CONTROL[field] !== 'bool' && opsOf(field).length > 1" v-model="rows[field].op" class="adv-op" :aria-label="t('adv_operator')" data-field="op" @change="changeOp(rows[field])">
              <option v-for="op in opsOf(field)" :key="op" :value="op">{{ t('adv_op_' + op) }}</option>
            </select>
            <span v-else class="adv-op adv-op-fixed" />
            <div class="adv-val">
              <template v-if="needsValue(rows[field])">
                <template v-if="CONTROL[field] === 'text' || CONTROL[field] === 'list'">
                  <input v-model="rows[field].value" dir="ltr" class="tech" data-field="value" :aria-label="label(field)" :placeholder="rows[field].op === 'pattern' ? 'ram{001-100}' : CONTROL[field] === 'list' || rows[field].op === 'in' || rows[field].op === 'not_in' ? t('adv_listPlaceholder') : ''" @input="onText(rows[field])" />
                </template>
                <CheckGrid v-else-if="isGrid(field)" v-model="rows[field].value" :options="isChips(field) ? enumOptions(field) : optionsFor(field)" :compact="isChips(field)" :label="label(field)" :data-grid="field" @change="dirty = true" />
                <MultiPick v-else-if="CONTROL[field] === 'pick'" v-model="rows[field].value" bare :options="optionsFor(field)" :label="label(field)" @change="dirty = true" />
                <select v-else-if="CONTROL[field] === 'bool'" v-model="rows[field].value" data-field="value" :aria-label="label(field)" @change="dirty = true"><option value="">—</option><option value="true">{{ t('adv_yes') }}</option><option value="false">{{ t('adv_no') }}</option></select>
                <template v-else-if="CONTROL[field] === 'number' || CONTROL[field] === 'gb'">
                  <input v-model="rows[field].value" type="number" step="any" min="0" dir="ltr" data-field="value" :aria-label="label(field) + ' · ' + t('adv_from')" @input="dirty = true" />
                  <template v-if="rows[field].op === 'between'"><span class="hint">–</span><input v-model="rows[field].value2" type="number" step="any" min="0" dir="ltr" data-field="value2" :aria-label="label(field) + ' · ' + t('adv_to')" @input="dirty = true" /></template>
                </template>
                <template v-else-if="CONTROL[field] === 'date'">
                  <select v-if="rows[field].op === 'period'" v-model="rows[field].value" data-field="value" :aria-label="label(field)" @change="dirty = true"><option value="">—</option><option v-for="p in meta.periods" :key="p" :value="p">{{ t('adv_p_' + p) }}</option></select>
                  <template v-else>
                    <DateInput v-model="rows[field].value"  dir="ltr" data-field="value" :aria-label="label(field) + ' · ' + t('adv_from')" @input="dirty = true" />
                    <template v-if="rows[field].op === 'between'"><span class="hint">–</span><DateInput v-model="rows[field].value2"  dir="ltr" data-field="value2" :aria-label="label(field) + ' · ' + t('adv_to')" @input="dirty = true" /></template>
                  </template>
                </template>
                <label v-if="DESCENDANTS.has(field)" class="check adv-desc"><input v-model="rows[field].descendants" type="checkbox" @change="dirty = true" />{{ t('adv_descendants') }}</label>
              </template>
            </div>
            <p v-if="field === 'username' && patternInfo[field]" class="hint adv-note" :class="{ bad: !patternInfo[field].ok }" data-field="pattern-info">
              <template v-if="patternInfo[field].ok">{{ t('adv_patternCount').replace('{n}', patternInfo[field].count).replace('{first}', patternInfo[field].expressions[0].first).replace('{last}', patternInfo[field].expressions.at(-1).last) }}</template>
              <template v-else>{{ errorText(patternInfo[field].error) }}</template>
            </p>
            <p v-else-if="field === 'username' && rows[field].op === 'pattern'" class="hint adv-note">{{ t('adv_patternHint') }}</p>
          </template>
        </div>
      </div>

        <div class="adv-foot adv-foot-order">
          <label class="inline adv-opt">{{ t('adv_orderBy') }}
            <select v-model="sortKey" data-field="adv-order"><option v-for="[column, key] in sortChoices" :key="key" :value="key">{{ t('adv_c_' + column) }}</option></select></label>
          <label class="check adv-opt"><input v-model="sortDesc" type="checkbox" data-field="adv-desc" />{{ t('adv_desc') }}</label>
        </div>
      </div>
    </form>
    <p v-else-if="!error" class="hint">{{ t('loading') }}</p>

    <!-- nothing is listed until a search is submitted -->
    <p v-if="meta && !searched && !loading" class="adv-prompt" data-field="adv-prompt"><Icon name="search" :size="15" />{{ t('adv_prompt') }}</p>
    <p v-if="meta && !searched && loading" class="adv-prompt">{{ t('loading') }}</p>

    <template v-if="searched">
      <p v-if="applied.length" class="adv-chips" data-field="adv-chips"><span v-for="(f, i) in applied" :key="i" class="badge" data-chip>{{ chipText(f) }}</span></p>
      <p v-if="pattern" class="notice adv-range" data-field="pattern-report">
        {{ t('adv_patternCount').replace('{n}', pattern.expanded).replace('{first}', pattern.first).replace('{last}', pattern.last) }}
        {{ t('adv_patternFound').replace('{existing}', pattern.existing).replace('{expanded}', pattern.expanded).replace('{missing}', pattern.missing) }}
        <span v-if="pattern.missing_sample.length" class="tech" dir="ltr">{{ t('adv_patternMissing') }} {{ pattern.missing_sample.slice(0, 8).join(', ') }}</span>
      </p>

      <!-- result bar -->
      <div class="toolbar adv-bar">
        <strong data-field="adv-count">{{ t('adv_matching').replace('{n}', result.total) }}</strong>
        <span class="grow" />
        <span v-if="pwNote" class="hint" role="status" data-field="adv-pw-note">{{ pwNote }}</span>
        <button v-if="canReveal && showPw && ['loading', 'ready'].includes(pwState)" type="button" class="outline" data-action="adv-hide-passwords" @click="hidePasswords"><Icon name="lock" :size="15" />{{ t('adv_hidePasswords') }}</button>
        <button v-else-if="canReveal && showPw && ['hidden', 'expired', 'refused'].includes(pwState)" type="button" class="outline" data-action="adv-show-passwords" :disabled="!result.items.length" @click="revealPasswords"><Icon name="eye" :size="15" />{{ t('adv_showPasswords') }}</button>
      </div>

      <!-- the action bar: always there once a search ran; its buttons wake up when something is selected (IBSng's action icons under the list) -->
      <p v-if="!selectedCount && result.items.length" class="hint adv-selecthint" data-field="adv-select-hint">{{ t('adv_selectHint') }}</p>
      <div v-if="selectedCount" class="adv-actions" data-field="adv-actionbar" role="toolbar" :aria-label="t('adv_bulk')">
        <div class="adv-sel" data-field="adv-selection">
          <strong data-field="adv-selected">{{ !selectedCount ? t('adv_noneSelected') : allMatching ? t('adv_allMatchingSelected').replace('{n}', selectedCount) : t('adv_selectedN').replace('{n}', selectedCount) }}</strong>
          <button v-if="!allMatching && pageAllPicked && result.total > selectedCount" type="button" class="quiet" data-action="select-all-matching" @click="selectAllMatching">{{ t('adv_selectAllMatching').replace('{n}', result.total) }}</button>
          <button v-if="selectedCount" type="button" class="quiet" data-action="clear-selection" @click="clearAll">{{ t('adv_clearSelection') }}</button>
        </div>
        <span class="grow" />
        <button v-for="a in mainActions" :key="a" type="button" class="outline adv-act-btn" :disabled="!selectedCount" :title="selectedCount ? '' : t('adv_pickFirst')" :data-bulk="a" @click="openBulk(a)"><Icon :name="ACTION_ICON[a]" :size="14" />{{ t('adv_a_' + a) }}</button>
        <div v-if="moreActions.length" class="adv-menu">
          <button type="button" class="outline adv-act-btn" :disabled="!selectedCount" :title="selectedCount ? '' : t('adv_pickFirst')" :aria-expanded="bulkMenu" data-action="bulk-menu" @click="bulkMenu = !bulkMenu">{{ t('adv_more') }} ▾</button>
          <div v-if="bulkMenu" class="menu" role="menu">
            <button v-for="a in moreActions" :key="a" type="button" class="quiet" role="menuitem" :class="{ danger: a === 'delete' }" :data-bulk="a" @click="openBulk(a)">{{ t('adv_a_' + a) }}</button>
          </div>
        </div>
      </div>

      <p v-if="renewBlock" class="notice" role="status" data-field="renew-block">{{ renewBlock }}</p>

      <!-- results -->
      <div class="table-wrap adv-table">
        <table class="zebra" data-table="advanced-results">
          <thead><tr>
            <th class="adv-check"><input type="checkbox" :checked="pageAllPicked" :disabled="!result.items.length || !!allMatching" :aria-label="t('adv_selectPage')" data-action="select-page" @change="togglePage" /></th>
            <th v-for="c in shownColumns" :key="c" :class="{ sortable: SORT_OF[c] }" :data-col="c" :aria-sort="sortMark(c) === '▲' ? 'ascending' : sortMark(c) === '▼' ? 'descending' : 'none'" @click="sortBy(c)">{{ c === 'password' ? t('password') : t('adv_c_' + c) }} {{ sortMark(c) }}</th>
            <th v-if="isOwner()" data-col="phone">{{ t('agy_phone') }}</th>
            <th class="adv-check" />
          </tr></thead>
          <tbody>
            <tr v-if="loading && !result.items.length"><td :colspan="shownColumns.length + 3">{{ t('loading') }}</td></tr>
            <tr v-else-if="!result.items.length"><td :colspan="shownColumns.length + 3" class="hint" data-field="adv-empty">
              <template v-if="applied.length">{{ t('adv_empty') }}</template>
              <template v-else>{{ t('adv_emptySystem') }} <RouterLink to="/users?focus=create" data-action="empty-create">{{ t('adv_emptyCreate') }}</RouterLink> · <RouterLink to="/import" data-action="empty-import">{{ t('adv_emptyImport') }}</RouterLink></template></td></tr>
            <tr v-for="row in result.items" :key="row.id" :class="{ picked: allMatching || picked.has(row.id) }" :data-row="row.username">
              <td class="adv-check"><input type="checkbox" :checked="!!allMatching || picked.has(row.id)" :disabled="!!allMatching" :aria-label="t('adv_selectRow')" :data-pick="row.username" @change="toggleRow(row.id)" /></td>
              <td v-for="c in shownColumns" :key="c" :data-col="c">
                <a v-if="c === 'username'" class="tech" :href="router.resolve('/users/' + row.id).href" data-row-open @click="openPopup($event, row.id)">{{ row.username }}</a>
                <template v-else-if="c === 'password'">
                  <span v-if="!canReveal" class="pw-mask" data-pw="masked" :title="t('adv_pwMaskedHint')">••••••</span>
                  <template v-else-if="pwState === 'ready'">
                    <button v-if="passwordFor(row.id)?.state === 'available'" type="button" class="pw-val tech" dir="ltr" data-pw="shown" :title="t('adv_pwCopy')" @click.stop="copyPw(passwordFor(row.id).value)">{{ passwordFor(row.id).value }}</button>
                    <span v-else-if="passwordFor(row.id)?.state === 'restricted'" class="pw-mask" data-pw="restricted" :title="t('adv_pwRestrictedHint')">{{ t('adv_pwRestricted') }}</span>
                    <span v-else-if="!passwordFor(row.id)" class="pw-mask" data-pw="masked" :title="t('adv_pwMaskedHint')">••••••</span>
                    <span v-else class="muted" data-pw="unavailable" :title="t('adv_pwUnavailableHint')">{{ t('adv_pwUnavailable') }}</span>
                  </template>
                  <span v-else-if="pwState === 'loading'" class="muted" data-pw="loading">…</span>
                  <span v-else class="pw-mask" data-pw="hidden">••••••</span>
                </template>
                <span v-else-if="c === 'protocols'" class="fam-list">
                  <button v-for="f in familiesOf(row)" :key="f.id" type="button" class="fam-chip" :data-family="f.id" :aria-label="t('adv_famOpen').replace('{family}', t(f.label))" @click.stop="familyOpen = { customer: { id: row.id, username: row.username }, family: f.id }">{{ t(f.label) }}</button>
                  <select v-if="familiesOf(row).length" class="fam-select" data-field="family-select" :aria-label="t('ce2_protocols')" @change="selectFamily(row, $event)">
                    <option value="" disabled selected>{{ t('ce2_protocols') }}</option>
                    <option v-for="f in familiesOf(row)" :key="f.id" :value="f.id">{{ t(f.label) }}</option>
                  </select>
                  <span v-if="!familiesOf(row).length" class="muted" data-field="fam-none">—</span>
                </span>
                <StatusPill v-else-if="isPill(c)" :state="c === 'status' ? statusOf(row) : stateOf(row[c])" />
                <template v-else>{{ cell(row, c) }}</template>
              </td>
              <td v-if="isOwner()" class="tech" dir="ltr">{{ phones.customers[row.id] || '—' }}</td>
              <td class="adv-check adv-act">
                <button v-if="canEditCustomer()" type="button" class="quiet" :aria-label="t('adv_quickEdit')" :title="t('adv_quickEdit')" :data-quick-edit="row.username" @click.stop="quickEdit = row"><Icon name="edit" :size="15" /></button>
                <ActionMenu :label="t('adv_rowActions')" :data-row-menu="row.username">
                  <a class="am-item" role="menuitem" :href="router.resolve('/users/' + row.id).href" data-row-action="open" @click="rowMenu = null; openPopup($event, row.id)"><Icon name="user" :size="14" />{{ t('adv_openCustomer') }}</a>
                  <RouterLink v-if="canEditCustomer()" class="am-item" role="menuitem" :to="{ path: '/users/' + row.id, query: { tab: 'edit' } }" data-row-action="edit" @click="rowMenu = null"><Icon name="edit" :size="14" />{{ t('edit') }}</RouterLink>
                  <button v-if="bulkActions.includes('change_group')" type="button" class="am-item" role="menuitem" data-row-action="change_group" @click="rowAction(row, 'change_group')"><Icon name="group" :size="14" />{{ t('adv_a_change_group') }}</button>
                  <button v-if="bulkActions.includes('transfer_isp')" type="button" class="am-item" role="menuitem" data-row-action="transfer_isp" @click="rowAction(row, 'transfer_isp')"><Icon name="swap" :size="14" />{{ t('adv_a_transfer_isp') }}</button>
                  <button v-if="bulkActions.includes('renew')" type="button" class="am-item" role="menuitem" data-row-action="renew" @click="rowAction(row, 'renew')"><Icon name="refresh" :size="14" />{{ t('adv_a_renew') }}</button>
                </ActionMenu>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="row adv-pager">
        <button type="button" class="outline" :disabled="page <= 1 || loading" data-action="adv-prev" @click="again(page - 1)">{{ t('adv_prev') }}</button>
        <span class="hint">{{ t('adv_page').replace('{p}', page).replace('{n}', pages) }}</span>
        <button type="button" class="outline" :disabled="page >= pages || loading" data-action="adv-next" @click="again(page + 1)">{{ t('adv_next') }}</button>
        <label class="inline adv-opt">{{ t('adv_perPage') }}
          <select v-model.number="pageSize" data-field="adv-page-size"><option v-for="n in [10, 25, 50, 100, 200]" :key="n" :value="n">{{ n }}</option></select></label>
      </div>
    </template>

    <Modal v-if="quickEdit" :title="quickEdit.username" wide @close="quickEdit = null">
      <CustomerEditPanel :customer-id="quickEdit.id" @saved="again(page)" @close="quickEdit = null" />
    </Modal>
    <FamilyDialog v-if="familyOpen" :customer="familyOpen.customer" :family="familyOpen.family" :can-reveal="canReveal" :password-entry="passwordFor(familyOpen.customer.id)" @close="familyOpen = null" />
    <RenewDialog v-if="renewing" :customers="renewing" @close="renewing = null" @done="renewDone" />
    <BulkDialog v-if="bulk" :action="bulk" :selection="selection" :groups="groups" :isps="ISPS" :columns="columns" @close="bulk = null" @done="bulkDone" />
  </section>
  <CustomerPopup v-if="popupId" :customer-id="popupId" @close="popupId = ''; if (searched) again(page)" />
</template>

<style scoped>
.adv { display: grid; grid-template-columns: minmax(0, 1fr); gap: 10px; }
.adv > * { min-width: 0; }                                   /* the tab row scrolls sideways by itself: it must never widen the page */
.adv-form { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); overflow: visible; }
.adv-tabs { display: flex; gap: 2px; padding: 6px 8px 0; border-block-end: 1px solid var(--line); overflow-x: auto; scrollbar-width: thin; }
.adv-tab { flex: none; display: inline-flex; align-items: center; gap: 6px; padding: 0 11px; min-height: 30px; background: none; border: 0; border-block-end: 2px solid transparent; border-radius: var(--radius-sm) var(--radius-sm) 0 0; color: var(--muted, inherit); font-weight: 600; cursor: pointer; }
.adv-tab:hover { background: var(--surface-2); }
.adv-tab.on { color: var(--ink, inherit); border-block-end-color: var(--accent); background: var(--surface-2); }
.adv-used { min-width: 18px; padding: 0 5px; border-radius: 9px; background: var(--accent); color: var(--accent-ink, #fff); font-size: 12px; line-height: 18px; text-align: center; }
.adv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 440px), 1fr)); gap: 8px 22px; padding: 12px 14px 4px; }
.adv-field { display: grid; grid-template-columns: 150px 130px minmax(0, 1fr); align-items: center; gap: 8px; }
.adv-field.wide { grid-column: 1 / -1; align-items: start; }
.adv-field.wide .adv-name, .adv-field.wide .adv-op { padding-block-start: 6px; }
.adv-used-cols { background: var(--surface-3, var(--line)); color: inherit; margin-inline-start: 4px; }
.qs-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 190px), 1fr)); gap: 10px 14px; padding: 12px 14px 0; align-items: start; }
.qs-f { display: grid; gap: 4px; min-width: 0; align-content: start; }
.qs-f.qs-user, .qs-f[data-condition="expires_at"], .qs-f[data-condition="used_bytes"] { grid-column: span 2; }
.qs-l { font-size: 13px; font-weight: 600; color: var(--ink-2, inherit); }
.qs-pair { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; min-width: 0; }
.qs-pair > input, .qs-pair > select { flex: 1 1 80px; min-width: 0; }
.qs-op { flex: 0 0 104px !important; }
.qs-pair > input[type="date"] { flex: 1 1 128px; }
/* a from-to pair is one control: its two inputs and the dash stay on one line, at any width */
.qs-f[data-condition="expires_at"] .qs-pair, .qs-f[data-condition="used_bytes"] .qs-pair { flex-wrap: nowrap; }
.qs-f[data-condition="expires_at"] .qs-pair > input, .qs-f[data-condition="used_bytes"] .qs-pair > input { flex: 1 1 0; }
.qs-f .multipick { display: block; }
.qs-pair > .multipick { flex: 1 1 100%; }
/* the picker's own button lives inside the child component, which a scoped rule cannot reach without :deep (it used to stay a small chip beside an empty cell) */
.qs-f :deep(.multipick > button) { width: 100%; }
@media (max-width: 480px) { .qs-f.qs-user, .qs-f[data-condition="expires_at"], .qs-f[data-condition="used_bytes"] { grid-column: auto; } }
.adv-advanced { border-block-start: 1px dashed var(--line); margin-block-start: 6px; }
.adv-foot-order { padding-block-start: 4px; }
.adv-colpick { position: relative; display: inline-block; }
.adv-colmenu { position: absolute; inset-inline-end: 0; z-index: 40; display: grid; gap: 6px; width: min(340px, 90vw); max-height: 70vh; overflow: auto; padding: 10px; background: var(--surface); border: 1px solid var(--line-strong); border-radius: var(--radius); box-shadow: var(--shadow-lg, 0 8px 24px rgba(0, 0, 0, .35)); }
.adv-colmenu ul { list-style: none; margin: 0; padding: 0; display: grid; gap: 2px; }
.adv-colmenu li { display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 2px 6px; border-radius: var(--radius-sm); cursor: grab; }
.adv-colmenu li:hover { background: var(--surface-2); }
.adv-colmenu li.off { cursor: default; opacity: .8; }
.adv-order { display: inline-flex; }
.adv-selecthint { margin: 0; }
.adv-opt { white-space: nowrap; font-size: 14px; }
.adv-foot .grow { flex: 1; }
.adv-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 6px 10px; background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius); }
.adv-actions .grow { flex: 1; }
.adv-sel { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 14px; }
.adv-act-btn { display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px; font-size: 14px; }
.adv-act-btn:disabled { opacity: .5; cursor: not-allowed; }
.adv-name { font-weight: 600; font-size: 14px; }
.adv-op { min-width: 0; }
.adv-val { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; min-width: 0; }
.adv-val input[type="text"], .adv-val input:not([type]) { flex: 1 1 160px; min-width: 0; }
.adv-val input[type="number"], .adv-val input[type="date"] { flex: 1 1 110px; min-width: 0; }
.adv-val select { min-width: 0; }
.adv-desc { font-size: 13px; white-space: nowrap; }
.adv-note { grid-column: 1 / -1; margin: -2px 0 0; }
.adv-note.bad { color: var(--bad, #c0392b); }
.adv-foot { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 10px 14px 14px; }
.adv-askall { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin: 0 14px 14px; }
.adv-prompt { display: flex; align-items: center; justify-content: center; gap: 8px; padding: 18px 12px; text-align: center; color: var(--muted, inherit); background: var(--surface); border: 1px dashed var(--line); border-radius: var(--radius-lg); margin: 0; }
.adv-chips { display: flex; flex-wrap: wrap; gap: 6px; margin: 0; }
.adv-range { display: block; margin: 0; }
.adv-bar { margin: 0; }
.adv-selection { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin: 0; }
.adv-selection .grow { flex: 1; }
.adv-menu, .adv-rowmenu { position: relative; display: inline-block; }
.adv-menu .menu, .adv-rowmenu .menu { position: absolute; inset-inline-end: 0; z-index: 30; display: grid; min-width: 220px; padding: 6px; background: var(--surface); border: 1px solid var(--line-strong); border-radius: var(--radius); box-shadow: var(--shadow-pop); text-align: start; }
.adv-menu .menu button, .adv-rowmenu .menu button, .adv-rowmenu .menu .menu-item { display: flex; align-items: center; gap: 8px; justify-content: flex-start; text-align: start; padding: 7px 10px; background: none; border: 0; border-radius: var(--radius-sm); color: inherit; text-decoration: none; cursor: pointer; }
.adv-menu .menu button:hover, .adv-rowmenu .menu button:hover, .adv-rowmenu .menu .menu-item:hover { background: var(--surface-2); }
.adv-menu .menu .danger { color: var(--bad, #c0392b); }
.adv-table { overflow-x: auto; }
.adv-table table { min-width: 560px; font-size: 14px; }
.adv-table th, .adv-table td { padding: 6px 10px; white-space: nowrap; }
.adv-table th.sortable { cursor: pointer; user-select: none; }
.adv-table .fam-list { display: inline-flex; flex-wrap: wrap; gap: 4px; }
.fam-chip { padding: 1px 9px; min-height: 22px; font-size: 13px; line-height: 20px; border-radius: 999px; background: var(--accent-soft); color: var(--ink); border: 1px solid var(--accent-line); cursor: pointer; }
.fam-chip:hover, .fam-chip:focus-visible { background: color-mix(in srgb, var(--accent) 22%, var(--accent-soft)); }
.fam-select { display: none; }
.pw-val { padding: 0 4px; min-height: 0; background: none; border: 0; color: var(--ink); font: inherit; cursor: copy; letter-spacing: .02em; }
.pw-val:hover { text-decoration: underline dotted; }
.pw-mask { color: var(--ink-3); letter-spacing: .12em; }
.adv-pwrow { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.adv-check { width: 34px; text-align: center; padding-inline: 4px !important; }
.adv-table tr.picked { background: color-mix(in srgb, var(--accent, #3b82f6) 10%, transparent); }
.adv-pager { justify-content: center; }
@media (max-width: 640px) {
  .fam-chip { display: none; }
  .fam-select { display: inline-block; width: auto; min-height: 28px; padding-block: 2px; }
  .adv-rowmenu .menu { position: fixed; inset: auto 12px 12px; z-index: 40; max-height: 65dvh; overflow-y: auto; }
  .adv-field { grid-template-columns: minmax(0, 1fr); gap: 4px; padding-block-end: 6px; border-block-end: 1px solid var(--line); }
  .adv-op-fixed { display: none; }
  .adv-grid { padding: 10px 10px 4px; gap: 6px; }
  .adv-val > input, .adv-val > select { flex: 1 1 100%; }
}
</style>
