// The theme system's runtime: which presets exist, which one is shown, and where the choice is remembered. The colours themselves live in themes.css (one token set per
// preset); nothing here knows a colour except the three preview swatches the Settings cards draw. The choice is kept in this browser (so the page never flashes) and on the
// administrator's account (so it follows them to the next login and to another device); a missing or failed account call never blocks the panel.
import { ref } from "vue"
import { api } from "./api"
import { setCalendar } from "./format"
import { setScale } from "./uiScale"
// one display preference saved on the account; the others are kept (best effort: the local choice stands when offline)
export async function savePreference(key, value) {
  try { await api("/api/me/appearance", { method: "PUT", body: JSON.stringify({ [key]: value }) }) } catch { /* the local choice stands */ }
}

export const THEMES = [
  { id: "midnight", dark: true, name: "th_midnight", note: "th_midnight_note" },
  { id: "graphite", dark: true, name: "th_graphite", note: "th_graphite_note" },
  { id: "ocean", dark: true, name: "th_ocean", note: "th_ocean_note" },
  { id: "pearl", dark: false, name: "th_pearl", note: "th_pearl_note" },
  { id: "sand", dark: false, name: "th_sand", note: "th_sand_note" },
]
export const THEME_IDS = ["system", ...THEMES.map((theme) => theme.id)]
const KEY = "ng-theme"
const LEGACY = { light: "pearl", dark: "midnight" }       // the two names the panel used before the presets
export const choice = ref("system")                          // what the administrator picked (a preset or "system")

const read = () => { try { return localStorage.getItem(KEY) } catch { return null } }
const write = (value) => { try { localStorage.setItem(KEY, value) } catch { /* private mode: the choice lasts for this page only */ } }
const normal = (value) => { const id = LEGACY[value] || value; return THEME_IDS.includes(id) ? id : "system" }
const prefersDark = () => !!(window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches)

// System follows the operating system: dark is Midnight Navy, light is Pearl Light
export const resolve = (id) => (id === "system" ? (prefersDark() ? "midnight" : "pearl") : id)

export function show(id) {
  choice.value = normal(id)
  const root = document.documentElement
  root.dataset.theme = resolve(choice.value)
  root.dataset.themeChoice = choice.value
}
export function start() {
  show(read())
  if (window.matchMedia) {
    const query = window.matchMedia("(prefers-color-scheme: dark)")
    const follow = () => { if (choice.value === "system") show("system") }
    query.addEventListener ? query.addEventListener("change", follow) : query.addListener && query.addListener(follow)
  }
}
// Picking a theme: it shows at once, is remembered here and is saved on the account (best effort)
export async function pick(id) {
  show(id)
  write(choice.value)
  try { await api("/api/me/appearance", { method: "PUT", body: JSON.stringify({ theme: choice.value }) }) } catch { /* offline or signed out: the local choice stands */ }
}
// After sign-in: the account's saved theme wins; an account with none takes over this browser's choice so the next device finds it
export async function restore() {
  try {
    const saved = await api("/api/me/appearance")
    if (saved.calendar) setCalendar(saved.calendar)                    // the administrator's calendar (BUG-007) and UI scale (BUG-006) follow them too
    if (saved.ui_scale) setScale(saved.ui_scale)
    if (saved.theme && THEME_IDS.includes(saved.theme)) { show(saved.theme); write(saved.theme) }
    else if (read()) await api("/api/me/appearance", { method: "PUT", body: JSON.stringify({ theme: normal(read()) }) })
  } catch { /* the local choice stands */ }
}
