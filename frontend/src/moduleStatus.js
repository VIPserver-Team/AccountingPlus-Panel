// Module status for Settings: what each module has actually been SHOWN to do on this platform, then what this installation holds right now.
//
// `level` is the strongest thing that has been proven, with the evidence named in i18nStatus.js (ms_<id>_proof / _gap):
//   verified   Implemented and functionally verified: automated backend tests, the browser suite and use on the development installation
//   live       Verified against a live test integration: it worked against a real router, panel, phone or IBSng file, not only fixtures
//   partial    Partially verified: some of it passed against a real provider; the rest did not or was not tried
//   lab        Verified in a synthetic laboratory only: no real provider was involved
// The live probe (a read-only GET through the normal permission checks) can only LOWER that to:
//   not_configured  nothing of this kind is registered on this installation yet (the next action says what to add)
//   failed          the API or a registered provider reports an error (the diagnostic is shown)
//   unavailable     this login may not read it
// A successful probe never raises a level: an answering API is not evidence that an integration works.
export const ASOF = "2026-12-10"
export const STATES = ["verified", "live", "partial", "lab", "not_configured", "failed", "unavailable"]

const length = (out) => (out.items || []).length
const total = (out) => (typeof out.total === "number" ? out.total : length(out))

// `setup`: an empty list means the module is not configured yet. `panels`: provider kind summarised from /api/ras's own flags.
export const MODULES = [
  { id: "customers", group: "business", level: "verified", probe: "/api/customers?page_size=1", route: "/users", count: total },
  { id: "groups", group: "business", level: "verified", probe: "/api/groups", route: "/groups", count: length },
  { id: "resellers", group: "business", level: "verified", probe: "/api/resellers", route: "/resellers", count: length },
  { id: "sessions", group: "network", level: "live", probe: "/api/sessions?open_only=true&page_size=1", route: "/online", count: total },
  { id: "nas", group: "network", level: "live", probe: "/api/nas", route: "/nas", count: length, setup: true, active: (out) => (out.items || []).filter((row) => row.status === "active").length },
  { id: "ras", group: "network", level: "partial", probe: "/api/ras", route: "/ras", count: length, setup: true },
  { id: "wireguard", group: "network", level: "partial", probe: "/api/wireguard/servers", route: "/wireguard", count: length, setup: true },
  { id: "sanaei", group: "panels", level: "partial", probe: "/api/ras", route: "/sanaei", panels: "sanaei", setup: true },
  { id: "shahan", group: "panels", level: "partial", probe: "/api/ras", route: "/shahan", panels: "shahan", setup: true },
  { id: "backup", group: "data", level: "verified", probe: "/api/backups", route: "/backups", count: length, setup: true, latest: true },
  { id: "restore", group: "data", level: "verified", probe: "/api/backups", route: "/backups", count: length, setup: true },
  { id: "ibsng-import", group: "data", level: "live", probe: "/api/imports", route: "/import", count: length },
  { id: "audit", group: "data", level: "verified", probe: "/api/audit?limit=1", route: "/audit", count: length, latest: true },
  { id: "telegram", group: "data", level: "lab", probe: "/api/telegram/bots", route: "/telegram", count: length, setup: true },
]
export const GROUPS = ["business", "network", "panels", "data"]

// What a failed probe means: 401/403 the login may not see it; anything else is a real error from the module.
export const failureLevel = (exc) => (exc?.status === 403 || ["permission", "forbidden", "out_of_scope"].includes(exc?.message) ? "unavailable" : "failed")

// Summarise provider panels from the backend's own fields (no guessing): how many exist, how many the backend itself calls live-qualified or operational, and the first error.
export function panelFacts(items, kind) {
  const rows = (items || []).filter((row) => row.kind === kind)
  const broken = rows.find((row) => row.last_error)
  return { total: rows.length, live: rows.filter((row) => row.live_qualified).length, operational: rows.filter((row) => row.operational).length,
    withError: rows.filter((row) => row.last_error).length, error: broken ? String(broken.last_error) : "" }
}

// The facts a probe answer gives, per module (counts only; never a secret, never a raw row).
export function facts(module, out) {
  if (module.panels) return panelFacts(out.items, module.panels)
  const result = { count: module.count(out) }
  if (module.active) result.active = module.active(out)
  if (module.id === "telegram") result.verified = (out.items || []).filter((bot) => bot.verified).length
  if (module.latest) {
    const stamps = (out.items || []).map((row) => row.created_at).filter(Boolean).sort()
    result.latest = stamps.length ? stamps[stamps.length - 1] : ""
  }
  return result
}

// The one state shown for a module ("" while its probe is running).
export function effectiveState(module, probe) {
  if (!probe) return ""
  if (probe.failed) return probe.failed
  const known = probe.facts || {}
  if (module.panels && known.withError > 0) return "failed"
  if (module.setup && (module.panels ? known.total : known.count) === 0) return "not_configured"
  return module.level
}
