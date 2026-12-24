// Helpers for Telegram -> Emergency VPN (Owner only). Pure functions: no Vue, no network, so they can be unit-tested directly in Node (frontend/e2e/unit.mjs).
// The contract is the backend's `docs/telegram/BOTS.md#named-emergency-vpn-profiles`; nothing here invents a field the backend does not take.

export const METHODS = ["direct", "wireguard"]
export const VPN_METHODS = ["wireguard"]
// L2TP was cancelled by the Owner as a Telegram emergency transport (2026-11-25: a kernel failure of the host; WireGuard is the only one). The backend may still list the method until
// it is removed there: such a method is never shown or offered, its stored profiles are hidden, and it is always saved switched off, so nothing here can start it.
export const RETIRED_METHODS = ["l2tp"]
export const isRetired = (method) => RETIRED_METHODS.includes(method)
export const withoutRetired = (list, key = "id") => (list || []).filter((entry) => !isRetired(entry[key]))
// the policy as the backend wants it back: the shown order, then every retired method it listed, switched off
export const joinRetired = (shown, full) => [...shown, ...(full || []).filter((entry) => isRetired(entry.id)).map((entry) => ({ id: entry.id, enabled: false }))]
// "Test all": an unqualified test on a server that still lists the retired method would probe its retired profile too, so against such a server Direct and the configured WireGuard
// are tested one by one by name. A server without the retired method gets the plain unqualified test.
export const testBodies = (order, configured) => (order || []).some((item) => isRetired(item.id))
  ? withoutRetired(order).filter((item) => configured(item.id)).map((item) => ({ method: item.id }))
  : [{}]

// A backend that predates the named-profile catalog answers 404 or 405 on GET /api/telegram/egress/profiles (405: the path matches the legacy DELETE /{method}).
export const catalogMissing = (exc) => exc?.status === 404 || exc?.status === 405

// What the policy and the helper's own report say about one method. The helper's tunnel states are: disabled, starting, up, error, helper_not_running.
//   off       the method is not switched on in the policy
//   waiting   switched on, but the helper has not brought it up (starting, or no helper running)
//   up        the helper reports the tunnel up
//   problem   the helper reports an error for it
export function methodState(method, view) {
  const row = view?.methods?.[method]
  if (!row || !row.enabled) return "off"
  if (method === "direct") return "up"
  const state = row.tunnel?.state
  if (state === "up") return "up"
  if (state === "error") return "problem"
  return "waiting"
}

// The one profile of a method that is currently copied into the method's active slot (`selected: true` in the catalog).
export const selectedOf = (items, method) => (items || []).find((item) => item.method === method && item.selected) || null

// A one-line, secret-free description of a profile.
export function summary(item) {
  const p = item?.profile || {}
  if (item?.method === "wireguard") return [p.endpoint_host ? p.endpoint_host + (p.endpoint_port ? ":" + p.endpoint_port : "") : "", p.tunnel_address].filter(Boolean).join(" · ")
  return ""
}

// ---- failures the form cannot fix ------------------------------------------------------------------------------------------------
// Codes where the saved profile is not the problem: the server's own VPN helper, or a server-side permission, stands in the way. The panel says so (and who must act)
// instead of leaving the Owner to think the form is wrong.
export const HOST_REQUIREMENTS = ["helper_not_running", "helper_permission", "kill_switch"]
export const hostRequirement = (code) => (HOST_REQUIREMENTS.includes(code) ? code : "")

// What the panel last learned about one method, newest first: a test result, a background check, the tunnel's own error.
export function latestResult(view, probes, method) {
  const m = view?.methods?.[method]
  const candidates = [probes?.[method], m?.test, m?.check].filter(Boolean)
  const newest = candidates.sort((a, b) => String(b.at || "").localeCompare(String(a.at || "")))[0] || null
  if (newest) return { ok: !!newest.ok, error: newest.ok ? "" : newest.error || "failed", at: newest.at || "", detail: newest }
  if (m?.enabled && m?.tunnel?.state === "error") return { ok: false, error: m.tunnel.error || "setup_failed", at: m.tunnel.since || "", detail: null }
  return null
}

// ---- Connect and Disconnect: wait for the helper's own answer ------------------------------------------------------------------------
// The backend answers `select` at once with the tunnel still "disabled"; the helper reports "starting", then "up" or "error", a few seconds later. These helpers wait for that
// answer to THIS attempt (a record identical to the one seen before the request belongs to the previous attempt) instead of announcing success on the first reply.
export const connectWaitMs = () => 45000
const realSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// A record identical to the one seen before the request may be the previous attempt's, so it is not taken as the answer at once. But the helper looks at what the application wants every
// ~2 s: if the record is STILL the same after STALE_GRACE_MS, nothing newer is coming and it is the helper's current answer (for example when a test lease ended and Connect followed
// within one helper cycle, so the helper never saw the method switched off in between).
export const STALE_GRACE_MS = 6000
export function attemptOutcome(view, method, before, elapsedMs = 0) {
  const row = view?.methods?.[method] || {}
  const tunnel = row.tunnel || {}
  if (!row.enabled) return { state: "off", error: "" }
  if (view?.helper && view.helper.running === false) return { state: "error", error: "helper_not_running" }          // nothing is there to bring a tunnel up: no point waiting
  const previous = !!before && before.state === tunnel.state && !!before.since && before.since === tunnel.since && before.attempts === tunnel.attempts
  if ((tunnel.state === "up" || tunnel.state === "error") && (!previous || elapsedMs >= STALE_GRACE_MS)) return { state: tunnel.state, error: tunnel.error || "" }
  return { state: "waiting", error: "" }
}

// -> { state: "up" | "error" | "off" | "timeout" | "cancelled", error, view }
export async function waitForTunnel({ read, method, before = null, timeoutMs = 45000, intervalMs = 2000, sleep = realSleep, now = Date.now, isCancelled = () => false, onTick = () => {} }) {
  const began = now()
  const deadline = began + timeoutMs
  let view = null
  for (;;) {
    if (isCancelled()) return { state: "cancelled", error: "", view }
    try { view = await read(); onTick(view) } catch { if (now() >= deadline) return { state: "timeout", error: "", view } }       // one failed poll is not an outcome
    if (view) {
      const out = attemptOutcome(view, method, before, now() - began)
      if (out.state !== "waiting") return { ...out, view }
    }
    if (now() >= deadline) return { state: "timeout", error: "", view }
    await sleep(intervalMs)
  }
}

// After Disconnect: how long until the helper reports the tunnel gone? -> { gone: bool, state, view }
export async function waitForTunnelGone({ read, method, timeoutMs = 15000, intervalMs = 1500, sleep = realSleep, now = Date.now, onTick = () => {} }) {
  const deadline = now() + timeoutMs
  let view = null
  for (;;) {
    try { view = await read(); onTick(view) } catch { /* try again */ }
    const state = view?.methods?.[method]?.tunnel?.state || "disabled"
    if (view && (state === "disabled" || state === "helper_not_running")) return { gone: true, state, view }
    if (now() >= deadline) return { gone: false, state, view }
    await sleep(intervalMs)
  }
}

// The web server in front of the API gives up on a request after about a minute, but a test may legitimately wait longer for a tunnel (the backend waits up to 75 s); the backend then
// finishes and records its result. A 502/503/504 or a dropped connection on Test is therefore not "the test failed": read the recorded result instead.
export const gatewayGaveUp = (exc) => exc?.status === 502 || exc?.status === 503 || exc?.status === 504 || exc?.name === "TypeError"

// run: () => the backend's test reply { results, status }. -> that reply, or one rebuilt from the recorded result ({ ..., recovered: true }); null when nothing newer appeared.
export async function testRecovering({ run, read, method, previousAt = "", timeoutMs = 130000, intervalMs = 3000, sleep = realSleep, now = Date.now }) {
  try { return await run() } catch (exc) {
    if (!gatewayGaveUp(exc)) throw exc
  }
  const deadline = now() + timeoutMs
  for (;;) {
    try {
      const view = await read()
      const result = view?.methods?.[method]?.test
      if (result && String(result.at || "") > String(previousAt || "")) return { results: { [method]: result }, status: view, recovered: true }
    } catch { /* the server may be busy; try again */ }
    if (now() >= deadline) return null
    await sleep(intervalMs)
  }
}

// ---- request bodies -------------------------------------------------------------------------------------------------------------
// Blank text fields that the backend treats as "not given" are sent as null; blank secrets are sent as null too (on an update the backend keeps the stored value).
const orNull = (value) => (value === "" || value === undefined ? null : value)
const num = (value) => (value === "" || value === null || value === undefined ? null : Number(value))

export function wireguardBody(form, id) {
  const body = {
    name: form.name.trim(), endpoint_host: form.endpoint_host.trim(), endpoint_port: Number(form.endpoint_port), private_key: orNull(form.private_key), server_public_key: form.server_public_key.trim(),
    preshared_key: orNull(form.preshared_key), clear_preshared_key: !!form.clear_preshared_key, tunnel_address: form.tunnel_address.trim(), allowed_ips: form.allowed_ips.trim(), dns: form.dns.trim(),
    mtu: num(form.mtu), persistent_keepalive: num(form.persistent_keepalive),
  }
  if (id) body.id = id
  return body
}

export function importBody(form, id) {
  const body = { name: form.name.trim(), configuration: form.configuration }
  if (id) body.id = id
  return body
}

export function managedBody(form, id) {
  const body = { name: form.name.trim(), peer_id: form.peer_id }
  if (form.target_id) body.target_id = form.target_id
  if (id) body.id = id
  return body
}

export const blankWireguard = () => ({ name: "", endpoint_host: "", endpoint_port: 51820, private_key: "", server_public_key: "", preshared_key: "", clear_preshared_key: false, tunnel_address: "", allowed_ips: "0.0.0.0/0", dns: "", mtu: 1280, persistent_keepalive: 25 })
export const blankImport = () => ({ name: "", configuration: "" })
export const blankManaged = () => ({ name: "", peer_id: "", target_id: "" })

// Editing fills the form from what the backend returns (public fields only). Secrets are never filled in: blank keeps the stored one.
export function formFromItem(item) {
  const p = item.profile || {}
  return { ...blankWireguard(), name: item.name, endpoint_host: p.endpoint_host || "", endpoint_port: p.endpoint_port ?? 51820, server_public_key: p.server_public_key || "", tunnel_address: p.tunnel_address || "", allowed_ips: p.allowed_ips || "0.0.0.0/0", dns: p.dns || "", mtu: p.mtu ?? 1280, persistent_keepalive: p.persistent_keepalive ?? 25 }
}

// Does an edit change anything the Advanced settings hold? (Used to open the Advanced section by itself when a stored profile uses non-default values.)
export function advancedInUse(form) {
  return !!(form.preshared_key || form.clear_preshared_key || (form.allowed_ips && form.allowed_ips !== "0.0.0.0/0") || String(form.mtu) !== "1280" || String(form.persistent_keepalive) !== "25")
}

// A WireGuard configuration pasted into the import box must look like one before it is sent (the backend validates it again and is the authority).
export function looksLikeWireguardConfig(text) {
  const t = String(text || "")
  return t.length > 0 && t.length <= 8192 && /\[Interface\]/i.test(t) && /\[Peer\]/i.test(t) && /PrivateKey\s*=/i.test(t)
}

// Policy edits. `order` is the array the backend returns (highest priority first).
export const moved = (order, index, step) => {
  const to = index + step
  if (to < 0 || to >= order.length) return order
  const copy = order.map((item) => ({ ...item }))
  ;[copy[index], copy[to]] = [copy[to], copy[index]]
  return copy
}
export const withEnabled = (order, method, enabled) => order.map((item) => ({ id: item.id, enabled: item.id === method ? !!enabled : !!item.enabled }))
export const policyBody = (order) => ({ items: order.map((item) => ({ id: item.id, enabled: isRetired(item.id) ? false : !!item.enabled })) })

// Peers a managed profile may be made from: enabled WireGuard peers that have an enabled placement (the backend answers `config_not_ready` for the rest).
export function eligiblePeers(peers) {
  return (peers || []).filter((peer) => peer.status === "enabled" && (peer.placements || []).some((place) => place.actual_state === "enabled"))
}
// Specific targets (servers) of a peer: only offered when the peer's group has no domain (with a domain the backend picks the group's single target).
export function peerTargets(peer, group) {
  if (!peer || group?.endpoint_domain) return []
  return (peer.placements || []).filter((place) => place.actual_state === "enabled").map((place) => place.server_id)
}
