import { formatStamp } from "./format"
import { ref } from "vue"
import { api } from "./api"
import { errorText } from "./i18n"

export const me = ref(null)
export async function loadMe() {
  try { me.value = await api("/api/me") } catch { me.value = null }
  return me.value
}
// a group is defined once; this ISP may put customers in it only when it is on the group's access list (`isp_ids`)
export const usableBy = (group, ispId) => !!ispId && (group.isp_ids || []).includes(ispId)
// the Owner, or an administrator the Owner made GOD (the backend decides; this only shows or hides controls)
export const isOwner = () => me.value?.role === "owner" || !!me.value?.god
export const isRealOwner = () => me.value?.role === "owner"
// a convenience for hiding controls; the backend still enforces every permission
export const can = (name) => me.value?.role === "owner" || !!me.value?.god || !!me.value?.permissions?.includes(name)

// ---- delegated administration of servers, panels and tunnels (B31/B32). The Admin gives an ISP administrator precise `servers.*` permissions and assigns each server or panel to the ISPs that
// may use it; the BACKEND enforces both on every request. This only decides which controls to show, so nobody is offered a button that will be refused.
export const serverAccess = ref(null)
export async function loadServerAccess() {
  if (isOwner()) { serverAccess.value = { owner: true, scope: "all", read_all: true, permissions: [], servers: [], panels: [] }; return serverAccess.value }
  try { serverAccess.value = await api("/api/servers/access") }
  catch { serverAccess.value = { owner: false, scope: "assigned", read_all: false, permissions: [], servers: [], panels: [], older_backend: true } }          // an older backend has no delegation: the Admin only
  return serverAccess.value
}
// May this administrator do `permission` (servers.read|create|edit|operate|delete) on `target`: { kind: "server", id } | { kind: "panel", id, ssh_server_id } | { kind: "tunnel", source_id, exit_id }?
// Without a target: may they do it anywhere at all (to show a button such as "Add").
export function mayServer(permission, target = null) {
  if (isOwner()) return true
  const access = serverAccess.value
  if (!access || access.older_backend || !can(permission)) return false
  if (access.scope === "all" || !target) return true
  const servers = new Set(access.servers || []), panels = new Set(access.panels || [])
  if (target.kind === "server") return servers.has(target.id)
  if (target.kind === "panel") return panels.has(target.id) && (permission === "servers.read" || !target.ssh_server_id || servers.has(target.ssh_server_id))          // a panel reached through an SSH server needs that server too
  if (target.kind === "tunnel") return servers.has(target.source_id) && servers.has(target.exit_id)                                                          // a tunnel needs both of its ends
  return false
}
// the Admin's view of who may use what: key "server:<id>" / "panel:<id>" -> [{ id, name }]
export async function loadAssignments() {
  if (!isOwner()) return {}
  try { return Object.fromEntries((await api("/api/servers/assignments")).map((row) => [row.kind + ":" + row.id, row.isps])) } catch { return {} }
}
export const canEditCustomer = () => [
  "customers.group", "customers.expiry", "customers.quota", "customers.sessions", "customers.services",
  "customers.status", "customers.renew", "customers.password.change",
].some(can)

// the message of a failed request as a sentence in the current language
export const say = (exc) => errorText(exc?.message || String(exc))
export const post = (path, body = {}) => api(path, { method: "POST", body: JSON.stringify(body) })

export const TERMINAL = ["succeeded", "failed", "interrupted"]
// Poll a background job until it ends, reporting every state change. `stop()` lets a page that was left end the loop.
export async function watchJob(id, onUpdate, stop = () => false, every = 1500) {
  for (;;) {
    const job = await api("/api/jobs/" + id)
    onUpdate(job)
    if (TERMINAL.includes(job.state) || stop()) return job
    await new Promise((resolve) => setTimeout(resolve, every))
  }
}

// Remove tunnels and servers in one background job (the server decides what may go) and wait for it; returns the finished job.
export async function runCleanup(body, onUpdate = () => {}, stop = () => false) {
  const started = await post("/api/tunnels/cleanup", { confirm: true, ...body })
  return watchJob(started.id, onUpdate, stop)
}

export const stamp = (iso) => formatStamp(iso)          // the administrator's calendar (BUG-007)
export const gigabytes = (bytes) => (bytes ? (bytes / 1024 ** 3).toFixed(2) : "0")
export const toBytes = (gb) => Math.round(Number(gb || 0) * 1024 ** 3)
