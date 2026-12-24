// What the WireGuard page shows about one customer's peer: its key and address, when it last shook hands with a router, how much it carried, and what each router holds.
// Pure helpers (unit-tested in Node, frontend/e2e/unit.mjs) plus their own [English, Persian] words, so the page does not grow another table inside wgSimple.js.
// The data is what GET /api/wireguard/peers returns: `public_key`, `tunnel_address`, `expires_at`, and per router `placements[]` with `actual_state`, `drift`,
// `handshake_seconds` (null: the router has not reported one), `rx_bytes`, `tx_bytes`, `last_error`, `observed_at`. Nothing here is invented: a missing value is shown as "not reported".
import { useI18n } from "./i18n"

const { locale } = useI18n()

const words = {
  detailsShow: ["Details", "جزئیات"], detailsHide: ["Hide details", "پنهان کردن جزئیات"],
  address: ["Address", "نشانی"], handshake: ["Last handshake", "آخرین handshake"], usage: ["Traffic", "ترافیک"], expires: ["Expires", "انقضا"],
  publicKey: ["Public key", "کلید عمومی"], copyKey: ["Copy key", "کپی کلید"], copiedKey: ["Copied", "کپی شد"],
  router: ["Router", "روتر"], state: ["State", "وضعیت"], drift: ["Differs from AccountingPlus", "با AccountingPlus تفاوت دارد"], observed: ["Read at", "زمان خواندن"],
  never: ["not reported", "گزارش نشده"], none: ["—", "—"], noExpiry: ["no expiry", "بدون انقضا"], customer: ["Customer page", "صفحهٔ مشتری"],
  ago_s: ["{n} s ago", "{n} ثانیه پیش"], ago_m: ["{n} min ago", "{n} دقیقه پیش"], ago_h: ["{n} h ago", "{n} ساعت پیش"], ago_d: ["{n} days ago", "{n} روز پیش"],
  in: ["in {n}", "{n} دریافت"], out: ["out {n}", "{n} ارسال"],
  s_enabled: ["on the router", "روی روتر فعال"], s_disabled: ["on the router, switched off", "روی روتر، خاموش"], s_missing: ["not on the router", "روی روتر نیست"],
  s_pending: ["waiting to be created", "در انتظار ساخته شدن"], s_error: ["error", "خطا"], s_unknown: ["not read yet", "هنوز خوانده نشده"],
  yes: ["yes", "بله"], no: ["no", "خیر"],
  usageNote: ["Traffic is what the routers report for this peer, added up across routers; a router that has not been read yet adds nothing.", "ترافیک همان است که روترها برای این peer گزارش می‌کنند و بین روترها جمع شده؛ روتری که هنوز خوانده نشده چیزی اضافه نمی‌کند."],
}
const fa = () => locale.value === "fa"
export const wp = (key, values = {}) => {
  let text = words[key]?.[fa() ? 1 : 0] || key
  for (const [name, value] of Object.entries(values)) text = text.replaceAll("{" + name + "}", String(value))
  return text
}

// "12 s ago", "5 min ago", ... ; null/undefined/negative: the router has not reported a handshake
export function handshakeText(seconds, say = wp) {
  if (seconds === null || seconds === undefined || !(Number(seconds) >= 0)) return say("never")
  const s = Math.floor(Number(seconds))
  if (s < 60) return say("ago_s", { n: s })
  if (s < 3600) return say("ago_m", { n: Math.floor(s / 60) })
  if (s < 86400) return say("ago_h", { n: Math.floor(s / 3600) })
  return say("ago_d", { n: Math.floor(s / 86400) })
}

// the freshest handshake any router reports (smallest age); null when none has one
export function bestHandshake(peer) {
  const ages = (peer?.placements || []).map((p) => p.handshake_seconds).filter((value) => value !== null && value !== undefined && Number(value) >= 0)
  return ages.length ? Math.min(...ages.map(Number)) : null
}

export function bytesText(n) {
  const value = Number(n || 0)
  if (!(value > 0)) return "0 B"
  const units = ["B", "KB", "MB", "GB", "TB"]
  const index = Math.min(units.length - 1, Math.floor(Math.log(value) / Math.log(1024)))
  const scaled = value / 1024 ** index
  return (index === 0 ? String(Math.round(scaled)) : scaled.toFixed(scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2)) + " " + units[index]
}

// total traffic across the routers that report it
export const usageOf = (peer) => (peer?.placements || []).reduce((sum, p) => ({ rx: sum.rx + Number(p.rx_bytes || 0), tx: sum.tx + Number(p.tx_bytes || 0) }), { rx: 0, tx: 0 })

// a key is long: first 8, last 4 (the full key is copied, never displayed whole in a table cell)
export const shortKey = (key) => (key && key.length > 16 ? key.slice(0, 8) + "…" + key.slice(-4) : key || "—")

// state of one router's copy of the peer, as a pill state + word key
export function placementState(placement) {
  const state = placement?.actual_state || "unknown"
  const pill = { enabled: "ok", disabled: "disabled", missing: "warning", pending: "pending", error: "error", unknown: "unknown" }[state] || "unknown"
  return { pill, word: "s_" + (["enabled", "disabled", "missing", "pending", "error"].includes(state) ? state : "unknown") }
}

// how many routers hold the peer in the state it should be in: the number the table already showed, kept here so it is tested
export const holding = (peer) => `${(peer?.placements || []).filter((p) => p.actual_state === "enabled" || p.actual_state === "disabled").length}/${(peer?.placements || []).length}`
