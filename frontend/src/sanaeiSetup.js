// The pure part of the Sanaei One-Click Setup form: how the Owner's input becomes the request, and what is wrong with it before anything is sent.
// No Vue, no network: the same functions are run by the tests under Node, so "the domain entered is the domain sent" is proven, not assumed.

export const PROTOCOLS = ["vless", "vmess", "trojan", "shadowsocks"]
export const TLS_PROTOCOLS = ["trojan"]                      // Xray's Trojan inbound is only served over TLS, so it needs a domain and a certificate

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
const ADDRESS = /^\d{1,3}(\.\d{1,3}){3}$/

// "" when the text is a usable domain name; otherwise the backend's own code for what is wrong with it.
export function domainProblem(value) {
  const text = String(value || "").trim().toLowerCase().replace(/\.$/, "")
  if (!text) return ""
  if (ADDRESS.test(text) || text.includes(":")) return "domain_is_an_address"
  if (text.length > 253 || !text.includes(".") || !text.split(".").every((label) => LABEL.test(label))) return "domain_invalid"
  return ""
}

// The request, built from the form and nothing else. An entered domain is always in it (trimmed, lower case); an empty one is simply left out.
export function setupBody(form) {
  const body = { protocols: [...form.protocols], tunnel_id: form.tunnel_id || "" }
  const domain = String(form.domain || "").trim().toLowerCase()
  const email = String(form.email || "").trim()
  if (domain) body.domain = domain
  if (email) body.email = email
  return body
}

// What the Owner must fix before a preview or a run makes sense. Same codes as the backend's blockers.
export function localProblems(form) {
  const problems = []
  if (!form.protocols.length) problems.push({ code: "no_protocol_selected", detail: {} })
  const domain = String(form.domain || "").trim()
  const wrong = domainProblem(domain)
  if (wrong) problems.push({ code: wrong, detail: {} })
  const tls = form.protocols.filter((name) => TLS_PROTOCOLS.includes(name))
  if (tls.length && !domain) problems.push({ code: "domain_required_for_tls", detail: { protocols: tls.join(", ") } })
  return problems
}

// A preview belongs to exactly one request: change anything and it no longer counts.
export const planKey = (form) => JSON.stringify(setupBody(form))

// The states a protocol can be in, in the order they are reached. `installing` exists only while a run is in progress.
export const PROTOCOL_STATES = ["not_configured", "pending", "installing", "configured", "verified", "failed"]
export const protocolState = (entry, running) => (running && (!entry || entry.state !== "verified") ? "installing" : entry ? entry.state : "not_configured")

// "{name}" placeholders, filled from a plain object.
export const fill = (text, vars = {}) => String(text).replace(/\{(\w+)\}/g, (_, key) => (vars[key] === undefined ? "{" + key + "}" : vars[key]))

// ---- the one-page request: tunnel rows (destination, type, Distance) join the Sanaei fields
export const rowComplete = (row) => !!row.exit_id && !!row.engine
export function rowProblem(row, index, rows) {
  if (!rowComplete(row)) return "m_entryIncomplete"
  const distance = Number(row.distance)
  if (!Number.isInteger(distance) || distance < 1 || distance > 1000) return "invalid_distance"
  if (rows.findIndex((o) => o.exit_id === row.exit_id && o.engine === row.engine) !== index) return "entry_duplicate"
  return ""
}
// Only complete rows are sent; an unfinished row is ignored, never guessed. `confirm` is the list of server names the Owner allowed.
export function oneClickBody(form, rows, confirm = []) {
  const base = setupBody(form)
  const body = { protocols: base.protocols, tunnels: rows.filter(rowComplete).map((r) => ({ exit_id: r.exit_id, engine: r.engine, distance: Number(r.distance) })) }
  if (base.domain) body.domain = base.domain
  if (base.email) body.email = base.email
  if (confirm.length) body.confirm_servers = [...confirm]
  if (form.install_source) body.install_source = form.install_source
  return body
}
export const oneClickKey = (form, rows) => JSON.stringify(oneClickBody(form, rows))
