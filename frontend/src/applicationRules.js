// The rules of the unified Application page, with no framework in them so the same cases run under node (tests/test_application_rules.py).
// The page works on a COPY of the customer app's service list; nothing reaches customers until the Owner publishes. SSTP and IKEv2 are lists of plain subdomains (the server
// fixes their ports, certificate authority and identity checks); OpenVPN's servers come from the uploaded .ovpn; any other service is carried through untouched.
import { hostProblem, normalizeHost } from "./appServers.js"

export const EDITABLE = ["l2tp", "sstp", "ikev2"]
export const clone = (value) => JSON.parse(JSON.stringify(value))
export const entryOf = (rows, protocol) => (rows || []).find((s) => s.protocol === protocol)
export const serversOf = (rows, protocol) => entryOf(rows, protocol)?.servers || []
const isOn = (server) => server.enabled !== false

/** Add a subdomain to the working copy. Returns null, or why it was refused ("empty", "invalid", "ip", "duplicate", "too_many", "missing"). */
export function stageAdd(rows, protocol, typed) {
  let entry = entryOf(rows, protocol)
  if (!entry && !EDITABLE.includes(protocol)) return "missing"
  if (!entry) {                                                    // the first subdomain creates the service (no certificate needed first: Owner 2026-12-14)
    const problem = hostProblem(typed, [], protocol)
    if (problem) return problem
    entry = { id: protocol, protocol, label: protocol.toUpperCase(), enabled: true, auth: protocol === "ikev2" ? "eap-mschapv2" : "mschapv2", ...(protocol === "l2tp" ? { port: 1701 } : {}), servers: [] }
    rows.push(entry)
  }
  entry.servers ||= []
  const problem = hostProblem(typed, entry.servers.map((s) => s.hostname), protocol)
  if (problem) return problem
  entry.servers.push({ hostname: normalizeHost(typed), enabled: true })
  return null
}

/** Change the subdomain of one server. Its on/off switch stays; an identity override of the old name is dropped, because a subdomain proves its own identity. */
export function stageEdit(rows, protocol, index, typed) {
  const list = serversOf(rows, protocol)
  const current = list[index]
  if (!current) return "missing"
  const host = normalizeHost(typed)
  if (host === normalizeHost(current.hostname)) return null
  const problem = hostProblem(typed, list.filter((_, i) => i !== index).map((s) => s.hostname), protocol)
  if (problem) return problem
  const next = { hostname: host, enabled: isOn(current) }                     // the label and the weight stay with the server entry; its health belonged to the old name
  if (current.label) next.label = current.label
  if (current.weight) next.weight = current.weight
  list.splice(index, 1, next)
  return null
}

/** Set a server's display label (up to 64 characters) and weight (a whole number 1..100). Returns null or "label" / "weight". */
export function stageMeta(rows, protocol, index, { label = "", weight = 1 } = {}) {
  const server = serversOf(rows, protocol)[index]
  if (!server) return "missing"
  const text = String(label ?? "").trim()
  const number = Number(weight === "" || weight == null ? 1 : weight)
  if (text.length > 64 || /[\u0000-\u001f]/.test(text)) return "label"
  if (!Number.isInteger(number) || number < 1 || number > 100) return "weight"
  if (text) server.label = text
  else delete server.label
  if (number !== 1) server.weight = number
  else delete server.weight
  return null
}

export function stageToggle(rows, protocol, index) {
  const server = serversOf(rows, protocol)[index]
  if (server) server.enabled = !isOn(server)
}

export function stageRemove(rows, protocol, index) {
  serversOf(rows, protocol).splice(index, 1)
}

/** What differs between the published list and the working copy, as [{ protocol, host, kind }] with kind added | removed | enabled | disabled | changed (label or weight). */
export function describeChanges(published, draft) {
  const out = []
  for (const protocol of EDITABLE) {
    const was = new Map(serversOf(published, protocol).map((s) => [s.hostname, isOn(s)]))
    const meta = (s) => (s.label || "") + "|" + (s.weight || 1)
    const wasMeta = new Map(serversOf(published, protocol).map((s) => [s.hostname, meta(s)]))
    const now = new Map(serversOf(draft, protocol).map((s) => [s.hostname, isOn(s)]))
    const nowMeta = new Map(serversOf(draft, protocol).map((s) => [s.hostname, meta(s)]))
    for (const [host, on] of now) {
      if (!was.has(host)) out.push({ protocol, host, kind: "added" })
      else if (was.get(host) !== on) out.push({ protocol, host, kind: on ? "enabled" : "disabled" })
      else if (wasMeta.get(host) !== nowMeta.get(host)) out.push({ protocol, host, kind: "changed" })
    }
    for (const host of was.keys()) if (!now.has(host)) out.push({ protocol, host, kind: "removed" })
  }
  return out
}

/** How one working-copy server relates to what customers have now: "published", "new" (not published yet) or "changed" (its switch differs). */
export function stateAgainst(published, protocol, server) {
  const was = serversOf(published, protocol).find((s) => s.hostname === server.hostname)
  if (!was) return "new"
  return isOn(was) === isOn(server) && (was.label || "") === (server.label || "") && (was.weight || 1) === (server.weight || 1) ? "published" : "changed"
}

export const counts = (rows, protocol) => {
  const list = serversOf(rows, protocol)
  return { total: list.length, enabled: list.filter(isOn).length }
}

/** The distinct server names of an OpenVPN profile's remotes (the read-only list on the Servers tab), in file order. */
export function remoteHosts(profile) {
  const rows = profile?.managed ? profile.remotes || [] : profile?.service?.endpoints || []
  return [...new Set(rows.map((r) => r.hostname))]
}

/** Services the page does not edit (anything that is not an L2TP / SSTP / IKEv2 list or OpenVPN): their hostnames, read-only, only where the entry carries one. */
export function otherServices(rows) {
  return (rows || []).filter((s) => !EDITABLE.includes(s.protocol) && s.protocol !== "openvpn").map((s) => ({ id: s.id, protocol: s.protocol, label: s.label, hostname: s.hostname || "", enabled: s.enabled !== false }))
}
