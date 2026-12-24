export async function api(path, options = {}) {
  const headers = { "content-type": "application/json", ...(options.headers || {}) }
  const token = localStorage.getItem("ng-token")
  if (token) headers.authorization = `Bearer ${token}`
  const response = await fetch(path, { ...options, headers })
  const text = await response.text()
  let body = {}
  if (text) {
    try { body = JSON.parse(text) } catch { body = { detail: text } }
  }
  if (response.status === 401 && path !== "/api/login") {
    localStorage.removeItem("ng-token")
    location.assign("/login")
  }
  if (!response.ok) {
    const detail = body.detail
    const structured = detail && typeof detail === "object" && !Array.isArray(detail)       // e.g. a refused upload: { code, issues: [...] }
    const error = new Error(structured ? detail.code || "request_failed" : detail || "request_failed")
    if (structured) error.detail = detail
    error.status = response.status
    throw error
  }
  const method = String(options.method || "GET").toUpperCase()
  if (method !== "GET" && !READ_LIKE.test(path)) window.dispatchEvent(new CustomEvent("ng:changed", { detail: path }))
  return body
}

// Item 13: a successful change tells the open page, so a list under a popup or a header next to a form follows without a manual refresh (see onDataChanged).
// Reads sent as POST (search, preview, reveal, quote...) are not changes.
const READ_LIKE = /\/(search|selection|preview|quote|credentials|describe|check|test|dry|login|logout|export|readback|inspect|scan|probe|verify|pdf|xlsx)(\/|\?|$|-)/

// a fresh key per user action; reusing it on a retry makes a repeated money operation return the first result
export function newKey() {
  if (globalThis.crypto?.randomUUID) return crypto.randomUUID()
  return Date.now().toString(16) + "-" + Math.random().toString(16).slice(2) + "-" + Math.random().toString(16).slice(2)
}

// the same request again (a retry) keeps its key, a changed request gets a new one; call forgetKey once it succeeded
const remembered = new Map()
export function keyFor(scope, payload) {
  const signature = scope + ":" + JSON.stringify(payload)
  if (!remembered.has(signature)) remembered.set(signature, newKey())
  return remembered.get(signature)
}
export function forgetKey(scope, payload) {
  remembered.delete(scope + ":" + JSON.stringify(payload))
}
