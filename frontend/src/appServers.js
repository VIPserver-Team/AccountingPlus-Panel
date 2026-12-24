// Customer app servers: the SSTP and IKEv2 server lists are plain SUBDOMAINS. The rules below mirror backend/ng/clientapi/app_servers.py (the server answers only
// "client_service_invalid" without saying which field); tests/test_app_servers_rules.py runs both on the same cases and fails when they disagree.

export const MAX_SERVERS = 20
const HOST = /^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$/
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/

/** What the Owner typed, as the server stores it: trimmed and lower-case. */
export const normalizeHost = (value) => String(value ?? "").trim().toLowerCase()

// Addresses that are the Owner's own infrastructure: never published to customers (mirrors app_servers.is_internal_address on the server).
const INTERNAL = [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.168.0.0", 16], ["224.0.0.0", 4], ["240.0.0.0", 4]]
const toNumber = (host) => host.split(".").reduce((n, octet) => n * 256 + Number(octet), 0)
export function isInternalAddress(host) {
  const ip = toNumber(host)
  return INTERNAL.some(([net, bits]) => Math.floor(ip / 2 ** (32 - bits)) === Math.floor(toNumber(net) / 2 ** (32 - bits)))
}
const INTERNAL_NAME = /^localhost$|\.(local|internal|lan|localdomain)$/

/**
 * Why [value] cannot be added to a list that already holds [existing] hostnames, or null when it can.
 * "empty", "invalid" (not a host name), "ip" (SSTP and IKEv2 need a subdomain: an address proves no identity; L2TP may use a public address), "private" (an internal address or name),
 * "duplicate", "too_many".
 */
export function hostProblem(value, existing = [], protocol = "sstp") {
  const host = normalizeHost(value)
  if (!host) return "empty"
  if (!HOST.test(host)) return "invalid"
  if (IPV4.test(host)) {
    if (protocol !== "l2tp") return "ip"
    if (host.split(".").some((n) => Number(n) > 255)) return "invalid"
    if (isInternalAddress(host)) return "private"
  } else if (INTERNAL_NAME.test(host)) return "private"
  if (existing.map(normalizeHost).includes(host)) return "duplicate"
  if (existing.length >= MAX_SERVERS) return "too_many"
  return null
}

/** The index of the service of [protocol] in the whole list (the entry whose server list is edited), or -1. */
export const indexOfProtocol = (services, protocol) => services.findIndex((s) => s.protocol === protocol)
