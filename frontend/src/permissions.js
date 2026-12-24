// The permission catalog the management screens share: precise permission names grouped by feature, the broad names that stand for several,
// and the quick-set templates. The backend enforces every one of these on every request; this is only how they are listed and set.
// Permissions are the backend's precise ones. A broad `.write` grant still exists for compatibility and stands for the precise ones below;
// the editor shows the precise ones and sends a broad name only when every precise member of it is on.
// IMPORTANT: saving replaces the admin's whole permission list (the admin becomes "explicit", the role's own operations stop applying), so the
// editor always starts from what the admin effectively holds and sends the complete set.
const BUNDLES = {
  "customers.write": ["customers.create", "customers.group", "customers.expiry", "customers.quota", "customers.sessions", "customers.services", "customers.status", "customers.renew", "customers.password.change"],
  "customers.edit": ["customers.group", "customers.expiry", "customers.quota", "customers.sessions", "customers.services"],
  "groups.write": ["groups.create", "groups.edit", "groups.delete", "groups.policy"],
  "resellers.write": ["resellers.create", "resellers.edit", "resellers.services"],
  "admins.write": ["admins.create", "admins.edit", "admins.delete", "admins.permissions", "admins.password.change"],
  "pricing.write": ["pricing.create", "pricing.activate", "pricing.retire"],
  "nas.write": ["nas.create", "nas.edit", "nas.status", "nas.delete"],
  "wireguard.write": ["wireguard.create", "wireguard.edit", "wireguard.delete", "wireguard.peers", "wireguard.sync"],
}
// One row per feature, one column per kind of action. A cell exists only where the backend has that permission; the kind comes from the
// permission's own name. Where a feature has only a broad change permission, Create and Delete say "in Edit".
const KINDS = ["read", "create", "edit", "delete", "special"]
const kindOf = (name) => (/\.read$/.test(name) ? "read" : /\.create$/.test(name) ? "create" : /\.(write|edit)$/.test(name) || /^customers\.(group|expiry|quota|sessions|services)$/.test(name) ? "edit" : /\.(delete|archive)$/.test(name) ? "delete" : "special")
const LABEL = {
  "customers.group": "pm_cGroup", "customers.expiry": "pm_cExpiry", "customers.quota": "pm_cQuota", "customers.sessions": "pm_cSessions", "customers.services": "pm_cServices",
  "customers.status": "pm_status", "customers.transfer": "pm_customers_transfer", "customers.config.manage": "pm_customers_config_manage", "customers.renew": "pm_renew", "customers.password.change": "pm_pwChange", "customers.password.reveal": "pm_reveal", "customers.config.view": "pm_cfgView", "customers.config.download": "pm_cfgDownload", "customers.config.share": "pm_cfgShare", "customers.config.revoke": "pm_cfgRevoke", "customers.export.credentials_pdf": "pm_exportPdf", "customers.export.credentials_xlsx": "pm_exportXlsx", "clientapp.servers": "pm_appServers", "clientapp.guides": "pm_appGuides",
  "groups.policy": "pm_policy", "resellers.services": "pm_ispServices", "admins.permissions": "pm_grant", "admins.password.change": "pm_pwChange",
  "pricing.activate": "pm_activate", "pricing.retire": "pm_retire", "sessions.disconnect": "pm_disconnect", "wallet.adjust": "pm_adjust", "wallet.transfer": "pm_transfer",
  "nas.status": "pm_nasStatus", "wireguard.peers": "pm_wgPeers", "wireguard.sync": "pm_wgSync", "servers.operate": "pm_serverOperate",
  "backups.write": "pm_backupWrite", "backups.restore": "pm_backupRestore", "audit.read": "pm_audit", "telegram.use": "pm_tgUse",
}
const FEATURES = [
  { id: "customers", label: "pm_customers", names: ["customers.read", "customers.create", "customers.group", "customers.expiry", "customers.quota", "customers.sessions", "customers.services", "customers.archive", "customers.status", "customers.renew", "customers.password.change", "customers.password.reveal", "customers.config.view", "customers.config.download", "customers.config.share", "customers.config.revoke", "customers.export.credentials_pdf", "customers.export.credentials_xlsx", "customers.transfer", "customers.config.manage"] },
  { id: "groups", label: "pm_groups", names: ["groups.read", "groups.create", "groups.edit", "groups.delete", "groups.policy"] },
  { id: "classic", label: "pm_classic", note: "pm_classicNote", names: ["nas.read", "nas.create", "nas.edit", "nas.status", "nas.delete"] },
  { id: "wireguard", label: "pm_wireguard", names: ["wireguard.read", "wireguard.create", "wireguard.edit", "wireguard.delete", "wireguard.peers", "wireguard.sync"] },
  { id: "proxy", label: "pm_proxy", note: "pm_proxyNote", names: ["ras.read"] },
  { id: "servers", label: "pm_servers", note: "pm_serversNote", names: ["servers.read", "servers.create", "servers.edit", "servers.operate", "servers.delete"] },
  { id: "sessions", label: "pm_sessions", names: ["sessions.read", "sessions.disconnect"] },
  { id: "audit", label: "pm_auditRow", note: "pm_reportingNote", names: ["audit.read", "reports.read"] },
  { id: "wallet", label: "pm_wallet", names: ["wallet.read", "wallet.adjust", "wallet.transfer"] },
  { id: "pricing", label: "pm_pricing", names: ["pricing.read", "pricing.create", "pricing.activate", "pricing.retire"] },
  { id: "isps", label: "pm_isps", names: ["resellers.read", "resellers.create", "resellers.edit", "resellers.services"] },
  { id: "admins", label: "pm_admins", names: ["admins.read", "admins.create", "admins.edit", "admins.delete", "admins.permissions", "admins.password.change"] },
]
const INFRA = [
  { id: "backups", label: "pm_backups", names: ["backups.read", "backups.write", "backups.restore"] },
  { id: "ops", label: "pm_ops", names: ["ops.read", "ops.write"] },
  { id: "telegram", label: "pm_telegram", names: ["telegram.read", "telegram.write", "telegram.use"] },
  { id: "clientapp", label: "pm_clientapp", names: ["clientapp.read", "clientapp.write", "clientapp.servers", "clientapp.guides"] },
]
const catalog = new Set([...FEATURES, ...INFRA].flatMap((row) => row.names).concat(Object.keys(BUNDLES)))

// Permission templates: sets of the precise permissions above, applied only as far as the signed-in administrator holds them (the Owner holds all).
// "Everything" leaves out the three that move money or reveal saved passwords; tick those by hand.
const SENSITIVE = ["servers.read", "servers.create", "servers.edit", "servers.operate", "servers.delete", "wallet.adjust", "wallet.transfer", "customers.password.reveal", "customers.config.share", "customers.config.revoke", "customers.export.credentials_pdf", "customers.export.credentials_xlsx"]
const READ_ALL = FEATURES.flatMap((row) => row.names).filter((name) => kindOf(name) === "read")
const CREATE_ONLY = ["customers.read", "customers.create", "groups.read", "resellers.read"]
const CUSTOMERS = [...CREATE_ONLY, "customers.group", "customers.expiry", "customers.quota", "customers.sessions", "customers.services", "customers.status", "customers.renew", "customers.password.change", "sessions.read", "sessions.disconnect"]
const WITH_GROUPS = [...CUSTOMERS, "groups.create", "groups.edit", "groups.delete", "groups.policy"]
const WITH_RAS = [...WITH_GROUPS, "nas.read", "ras.read", "nas.create", "nas.edit", "nas.status"]
const TEMPLATES = [
  { id: "role", label: "tpl_role", names: null },
  { id: "none", label: "tpl_none", names: [] },
  { id: "read", label: "tpl_read", names: READ_ALL },
  { id: "create", label: "tpl_create", names: CREATE_ONLY },
  { id: "customers", label: "tpl_customers", names: CUSTOMERS },
  { id: "groups", label: "tpl_groups", names: WITH_GROUPS },
  { id: "ras", label: "tpl_ras", names: WITH_RAS },
  { id: "all", label: "tpl_all", names: FEATURES.flatMap((row) => row.names).filter((name) => !SENSITIVE.includes(name)) },
]
// the precise permissions a detail record holds: its effective operations plus its stored grants, broad names spelled out
export function heldOf(detail) {
  const held = new Set([...(detail.operations || []), ...(detail.permissions || []).map((item) => item.name)])
  for (const [broad, precise] of Object.entries(BUNDLES)) if (held.has(broad)) precise.forEach((name) => held.add(name))
  return [...held].filter((name) => catalog.has(name) && !BUNDLES[name])
}

export { BUNDLES, KINDS, kindOf, LABEL, FEATURES, INFRA, catalog, SENSITIVE, TEMPLATES }
