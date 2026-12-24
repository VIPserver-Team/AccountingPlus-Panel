import { ref } from "vue"
import { api } from "./api"

// The service families an account can have, with the IDs the backend uses (`classic_vpn`, `proxy`, `wireguard`). The backend
// compiles a family into its engines (Classic VPN: SSTP, L2TP, OpenVPN, IKEv2; Proxy: VLESS, VMess, Trojan, Shadowsocks), caps it by the
// ISP and its ancestors, and may narrow it per customer. The engines are technical connection choices inside the customer app, never
// entitlements. Every list the API returns carries `services` (what is configured), `effective_services` (after the ceilings) and
// `legacy_partial_services` (a family an imported record only partly allows); writes send `services`, never the engine masks.
export const SERVICES = [
  { id: "classic_vpn", label: "svc_classic", note: "svc_classic_note", engines: ["sstp", "l2tp", "openvpn", "ikev2"] },
  { id: "proxy", label: "svc_proxy", note: "svc_proxy_note", engines: ["vless", "vmess", "trojan", "shadowsocks"] },
  { id: "wireguard", label: "svc_wireguard", note: "svc_wireguard_note", engines: ["wireguard"] },
  // SSH (the Shahan panel's accounts) is a registered family that the backend marks `implemented` only once its provisioning exists (B17): it is OFFERED for choosing only while the
  // server's own registry says so (`offered`), but it is always KNOWN, so a list that holds it is never cut back to three families by a save.
  { id: "ssh", label: "svc_ssh", note: "svc_ssh_note", engines: ["ssh"], registry: true },
]
export const FAMILY_IDS = SERVICES.map((service) => service.id)
export const familyById = (id) => SERVICES.find((service) => service.id === id)
export const familyOfEngine = (name) => SERVICES.find((service) => service.engines.includes(name))

// the way an engine is written for people (technical names, never translated)
const ENGINE_NAMES = { sstp: "SSTP", l2tp: "L2TP", openvpn: "OpenVPN", ikev2: "IKEv2", vless: "VLESS", vmess: "VMess", trojan: "Trojan", shadowsocks: "Shadowsocks", wireguard: "WireGuard" }
export const engineLabel = (name) => ENGINE_NAMES[name] || name

// the host of a device address. A panel address carries its secret web path, so lists show only the host; the full address stays in the edit field
export function hostOf(address) {
  const text = String(address || "").trim()
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) return text
  try { return new URL(text).host } catch { return text.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "").split(/[/?#]/)[0] }
}

export function parseProtocols(raw) {
  if (Array.isArray(raw)) return [...raw]
  try {
    const parsed = JSON.parse(raw || "[]")
    return Array.isArray(parsed) ? parsed : []
  } catch { return [] }
}

// The server's own registry of service families (GET /api/business/services): a family flagged `registry` is offered for choosing only when it is listed there as implemented.
export const registry = ref(null)
let registryLoad = null
export function loadRegistry() {
  if (!registryLoad) registryLoad = api("/api/business/services").then((out) => { registry.value = out }).catch(() => { registryLoad = null })
  return registryLoad
}
export const offered = (service) => !service.registry || !!registry.value?.items?.some((item) => item.id === service.id)
export const offeredServices = () => SERVICES.filter(offered)

// the families an engine list stands for (only used when a record carries no `services`)
const fromEngines = (raw) => SERVICES.filter((service) => parseProtocols(raw).some((name) => service.engines.includes(name))).map((service) => service.id)

// what the record is configured with, what it effectively gets, and which families are only partly allowed
export const configuredOf = (item) => (Array.isArray(item?.services) ? item.services : fromEngines(item?.protocols ?? item?.allowed_protocols))
export const effectiveOf = (item) => (Array.isArray(item?.effective_services) ? item.effective_services : configuredOf(item))
export const partialOf = (item) => item?.effective_legacy_partial_services || item?.legacy_partial_services || []

// the families an ISP can offer: its effective set (its own choice capped by every ancestor); with no ISP chosen yet, every family
export const ceilingOf = (reseller) => new Set(reseller ? effectiveOf(reseller) : FAMILY_IDS)

// order by the catalog (Classic VPN, Proxy, WireGuard, SSH); a family the panel has no entry for yet follows them
export const inOrder = (ids) => [...FAMILY_IDS.filter((id) => ids.includes(id)), ...ids.filter((id) => !FAMILY_IDS.includes(id))]      // a family this panel does not know yet is kept, last, never dropped
export const sameFamilies = (a, b) => inOrder(a).join(",") === inOrder(b).join(",")

// The three service families a RAS is managed under: Classic VPN (L2TP, SSTP, OpenVPN, IKEv2 are its subprotocols), WireGuard, and Proxy (Sanaei and Shahan panels).
// The record kinds the backend uses are unchanged ("classic", "wireguard", "sanaei", "shahan"); this only groups them for the RAS page.
export const RAS_FAMILIES = ["classic", "wireguard", "proxy"]
export const rasFamily = (kind) => (kind === "classic" ? "classic" : kind === "wireguard" ? "wireguard" : "proxy")
export const RAS_FAMILY_LABEL = { classic: "svc_classic", wireguard: "svc_wireguard", proxy: "svc_proxy" }
