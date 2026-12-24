// UI scale (BUG-006): a manual size or Auto, which follows the window. Saved for each administrator (with the theme, /api/me/appearance) and in this browser.
// The panel's layout is responsive on its own; the scale only gives a small desktop window more room. Below 900 px the tablet/phone layout takes over at 100%.
import { ref } from "vue"

const KEY = "ng-ui-scale"
export const SCALES = ["auto", "75", "85", "90", "100", "110", "125"]
const read = () => { try { return localStorage.getItem(KEY) } catch { return null } }
export const scaleChoice = ref(SCALES.includes(read()) ? read() : "auto")

export function autoScale(width = window.innerWidth) {
  if (width >= 1280 || width < 900) return 100
  return width >= 1100 ? 90 : 85
}
export function applyScale() {
  const value = scaleChoice.value === "auto" ? autoScale() : Number(scaleChoice.value)
  document.documentElement.style.zoom = value === 100 ? "" : String(value / 100)
}
export function setScale(value) {
  if (!SCALES.includes(value)) return
  scaleChoice.value = value
  try { localStorage.setItem(KEY, value) } catch { /* private mode: this page only */ }
  applyScale()
}
let pending = 0
window.addEventListener("resize", () => {
  if (scaleChoice.value !== "auto") return
  cancelAnimationFrame(pending)
  pending = requestAnimationFrame(applyScale)
})
applyScale()
