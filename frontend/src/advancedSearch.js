// Pure helpers of Customers -> Advanced Search: how a filter row is shown and turned into the server's filter, and the one authenticated CSV download.
// The server owns the vocabulary (`/api/customers/advanced/meta`): this file only says which control each field uses.
const GB = 1024 ** 3

// The tabs of the search form, in IBSng's order (Main / Group / ISP ("Owner") / ExpDates / Online / usage / Attributes): ONE tab is open at a time and shows one fixed row per field (operator + value).
// A row left blank is not used. "Attributes" is IBSng's name for the result columns: that last tab chooses what the table shows, it is not a condition.
export const CATEGORIES = [
  { id: "main", label: "adv_tab_main", fields: ["username", "customer_id", "source_id", "status", "locked"] },
  { id: "group", label: "adv_tab_group", fields: ["group", "multi_login", "policy_source"] },
  { id: "isp", label: "adv_tab_isp", fields: ["isp", "parent_isp", "creator"] },
  { id: "dates", label: "adv_tab_dates", fields: ["created_at", "expires_at", "relative_expiry", "first_login", "last_login", "last_activity", "last_renewal", "never_connected"] },
  { id: "online", label: "adv_tab_online", fields: ["online", "online_protocol", "active_sessions", "nas", "panel"] },
  { id: "usage", label: "adv_tab_usage", fields: ["quota_type", "traffic_allowance", "remaining_bytes", "used_bytes", "uploaded_bytes", "downloaded_bytes", "quota_exhausted"] },
  { id: "service", label: "adv_tab_service", fields: ["service", "provisioning", "multi_service"] },
]
export const COLUMNS_TAB = { id: "attributes", label: "adv_tab_attributes" }
export const ALL_FIELDS = CATEGORIES.flatMap((c) => c.fields)

// the control of each field: text | list (ids typed in) | pick (chosen from a list) | enum | bool | number | gb (number entered in GB, sent as bytes) | date
export const CONTROL = {
  username: "text", customer_id: "list", source_id: "list", status: "enum", locked: "bool",
  isp: "pick", parent_isp: "pick", creator: "pick", group: "pick", service: "enum", multi_service: "bool", provisioning: "enum", multi_login: "number", policy_source: "enum",
  quota_type: "enum", quota_exhausted: "bool", traffic_allowance: "gb", remaining_bytes: "gb", used_bytes: "gb", uploaded_bytes: "gb", downloaded_bytes: "gb",
  created_at: "date", expires_at: "date", relative_expiry: "bool", first_login: "date", last_login: "date", last_activity: "date", last_renewal: "date",
  online: "enum", online_protocol: "enum", nas: "pick", panel: "pick", active_sessions: "number", never_connected: "bool",
}
export const SOURCE = { isp: "isp", parent_isp: "isp", group: "group", creator: "creator", nas: "nas", panel: "panel" }
export const DESCENDANTS = new Set(["isp", "parent_isp"])
const NO_VALUE = new Set(["empty", "not_empty"])
const DEFAULT_OP = { text: "contains", list: "in", pick: "in", enum: "in", bool: "is", number: "eq", gb: "gte", date: "between" }

// a result column and the server sort that orders it (columns without one cannot be sorted)
export const SORT_OF = { username: "username", isp: "isp", group: "group", status: "status", created_at: "created_at", expires_at: "expires_at", first_login: "first_login", last_login: "last_login",
  last_activity: "last_activity", multi_login: "multi_login", active_sessions: "active_sessions", traffic_allowance: "traffic_allowance", used_bytes: "used_bytes", remaining_bytes: "remaining_bytes",
  uploaded_bytes: "uploaded_bytes", downloaded_bytes: "downloaded_bytes" }

let counter = 0
export function newCondition(field, meta) {
  const control = CONTROL[field]
  const ops = meta?.fields?.[field]?.ops || []
  const op = ops.includes(DEFAULT_OP[control]) ? DEFAULT_OP[control] : ops[0]
  return { id: ++counter, field, op, value: control === "enum" || control === "pick" ? [] : "", value2: "", descendants: false }          // a yes/no row starts as "not used"
}

const words = (text) => String(text || "").split(/[\s,;]+/).filter(Boolean)

// the condition as the server wants it; `null` while it is not complete yet (the form then says so instead of sending a filter that would match everything)
export function toFilter(c) {
  const control = CONTROL[c.field]
  const out = { field: c.field, op: c.op }
  if (NO_VALUE.has(c.op)) return out
  if (control === "text") {
    const text = String(c.value || "").trim()
    if (!text) return null
    out.value = c.op === "in" || c.op === "not_in" ? words(text) : text
  } else if (control === "list") {
    const list = words(c.value)
    if (!list.length) return null
    out.value = list
  } else if (control === "pick" || control === "enum") {
    if (!c.value?.length) return null
    out.value = c.value
    if (DESCENDANTS.has(c.field) && c.descendants) out.descendants = true
  } else if (control === "bool") {
    if (c.value !== "true" && c.value !== "false") return null
    out.value = c.value === "true"
  } else if (control === "number" || control === "gb") {
    const scale = control === "gb" ? GB : 1
    const one = (v) => (v === "" || v === null || v === undefined || Number.isNaN(Number(v)) ? null : Math.round(Number(v) * scale))
    const a = one(c.value), b = one(c.value2)
    if (c.op === "between") { if (a === null && b === null) return null; out.value = a; out.value2 = b } else { if (a === null) return null; out.value = a }
  } else if (control === "date") {
    if (c.op === "period") { if (!c.value) return null; out.value = c.value }
    else if (c.op === "between") { if (!c.value && !c.value2) return null; out.value = c.value || null; out.value2 = c.value2 || null }
    else { if (!c.value) return null; out.value = c.value }
  }
  return out
}

export const needsValue = (c) => !NO_VALUE.has(c.op)

// Where an old customer-list link (`/users?group_id=..&reseller_id=..&status=..&q=..`) lands now: the ONE search page, with the same conditions filled in. Only what the server's vocabulary
// knows is carried over; an unknown value is dropped rather than guessed.
const LEGACY_STATUS = new Set(["active", "disabled", "expired", "archived"])
export function legacyListFilters(query) {
  const one = (key) => String(Array.isArray(query[key]) ? query[key][0] : query[key] ?? "").trim()
  const filters = []
  if (one("q")) filters.push({ field: "username", op: "contains", value: one("q") })
  if (one("group_id")) filters.push({ field: "group", op: "in", value: [one("group_id")] })
  if (one("reseller_id")) filters.push({ field: "isp", op: "in", value: [one("reseller_id")], ...(["1", "true"].includes(one("include_children")) ? { descendants: true } : {}) })
  if (LEGACY_STATUS.has(one("status"))) filters.push({ field: "status", op: "in", value: [one("status")] })
  if (one("service")) filters.push({ field: "service", op: "in", value: [one("service")] })
  if (one("expires_from") || one("expires_to")) filters.push({ field: "expires_at", op: "between", value: one("expires_from") || null, value2: one("expires_to") || null })
  return filters
}
export const isLegacyListRoute = (to) => to.path === "/users" && !["create", "bulk"].includes(String(to.query.focus || "")) && !["history", "provisioning"].includes(String(to.query.tab || ""))
export function legacyListRedirect(to) {
  const filters = legacyListFilters(to.query)
  return { path: "/customer-search", query: filters.length ? { adv: JSON.stringify(filters), run: "1" } : {}, replace: true }
}

// every complete condition of the form, and how many rows are still incomplete
export function filtersOf(conditions) {
  const filters = [], incomplete = []
  for (const c of conditions) {
    const f = toFilter(c)
    if (f) filters.push(f); else incomplete.push(c)
  }
  return { filters, incomplete }
}

export async function downloadCsv(path, body, filename, method = "POST") {
  const headers = { authorization: `Bearer ${localStorage.getItem("ng-token")}` }
  if (body) headers["content-type"] = "application/json"
  const response = await fetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined })
  if (!response.ok) {
    let detail = "request_failed"
    try { detail = (await response.json()).detail || detail } catch { /* not JSON */ }
    throw new Error(detail)
  }
  const blob = await response.blob()
  const link = document.createElement("a")
  link.href = URL.createObjectURL(blob)
  link.download = filename
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 5000)
}
