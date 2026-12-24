// Helpers for the Shahan and Sanaei panel pages. Pure functions with injected request callbacks, so they are unit-tested directly in Node (frontend/e2e/unit.mjs).
// Nothing here talks to a panel: every call goes to the AccountingPlus API (`/api/ras/endpoint/...`), which is the only thing that reaches a provider.

// SSH (Shahan's protocol) is a registered but not yet implemented service family: /api/business/services lists it under `planned`, and no group, ISP or customer can enable it, so the
// backend refuses every Shahan placement with `protocol_excluded`. `null` when the catalog could not be read (then nothing is assumed and the placement is simply tried).
export function sshOffered(catalog) {
  if (!catalog || !Array.isArray(catalog.items)) return null
  return catalog.items.some((item) => item.id === "ssh")
}

// Customers that can still be moved: placed on the panel and not removed.
export const movable = (assignments) => (assignments || []).filter((row) => !row.removed && row.sync_state !== "removed")

// Panels a customer can be moved to: the same kind (the protocols differ between Shahan and Sanaei), another panel, switched on.
// A Shahan panel registered with an API token is only connected and proven (serverinfo): it takes no customers.
export const targetsFor = (panels, source) => (panels || []).filter((panel) => source && panel.id !== source.id && panel.kind === source.kind && panel.status !== "disabled" && panel.auth !== "api_token")

// One line per customer: moved (new panel ready and removed from the old), copied (new panel ready, old one still holds the account) or failed (nothing changed on the old panel).
export function summarize(results) {
  const count = (outcome) => results.filter((row) => row.outcome === outcome).length
  return { moved: count("moved"), copied: count("copied"), failed: count("failed"), skipped: count("skipped"), total: results.length }
}

// Move customers from `source` to `target`, one at a time, with the endpoints the panels already have:
//   1. place the customer on the target (same protocol; the Owner's traffic limit travels with them),
//   2. synchronise just that customer (this is what creates the account on the target panel),
//   3. read the target back: the account must be "ready",
//   4. only then, and only if asked, remove the account from the source.
// A failure at step 1-3 leaves the source untouched. A failure at step 4 (the old panel is down, which is why people move) leaves the account on both, said plainly.
// `post(path, body)` and `get(path)` are the panel's request helpers; `onProgress({ index, total, username, step })` is told what is happening.
export async function moveCustomers({ items, source, target, removeFromSource, post, get, onProgress = () => {}, stopAfter = 3 }) {
  const results = []
  let streak = 0
  for (let index = 0; index < items.length; index += 1) {
    const item = items[index]
    const base = { id: item.id, customer_id: item.customer_id, username: item.username, protocol: item.protocol }
    if (streak >= stopAfter) { results.push({ ...base, outcome: "skipped", code: "stopped_after_failures" }); continue }
    try {
      onProgress({ index, total: items.length, username: item.username, step: "place" })
      const body = { customer_id: item.customer_id, protocol: item.protocol }
      if (Number(item.traffic_limit_bytes) > 0) body.traffic_limit_bytes = item.traffic_limit_bytes
      const made = await post(`/api/ras/endpoint/${target.id}/assignments`, body)
      onProgress({ index, total: items.length, username: item.username, step: "sync" })
      const synced = await post(`/api/ras/endpoint/${target.id}/sync?customer_id=${encodeURIComponent(item.customer_id)}`)
      const bad = (synced.results || []).find((row) => row.ok === false)
      if (synced.ok === false) throw new Error(bad?.detail || synced.detail || "sync_failed")
      onProgress({ index, total: items.length, username: item.username, step: "check" })
      const row = ((await get(`/api/ras/endpoint/${target.id}/assignments`)).items || []).find((entry) => entry.id === made.id)
      if (!row || row.provisioning_state !== "ready") throw new Error(row?.last_error || "provision_not_ready")
      if (!removeFromSource) { results.push({ ...base, outcome: "copied", code: "" }); streak = 0; continue }
      onProgress({ index, total: items.length, username: item.username, step: "remove" })
      try {
        const out = await post(`/api/ras/endpoint/${source.id}/assignments/${item.id}/remove`)
        if (out.ok === false) throw new Error(out.detail || "panel_remove_failed")
        results.push({ ...base, outcome: "moved", code: "" })
      } catch (exc) { results.push({ ...base, outcome: "copied", code: exc.message || "panel_remove_failed" }) }
      streak = 0
    } catch (exc) {
      results.push({ ...base, outcome: "failed", code: exc.message || "failed" })
      streak += 1
    }
  }
  return results
}
