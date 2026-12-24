import { ref } from "vue"

export const calendarMode = ref(localStorage.getItem("ng-calendar") || "gregorian")

export function setCalendar(value) {
  calendarMode.value = value
  localStorage.setItem("ng-calendar", value)
}

export function bytes(value) {
  if (value === null || value === undefined || value === "") return "—"
  const n = Number(value)
  if (!Number.isFinite(n)) return "—"
  const sign = n < 0 ? "-" : ""
  const abs = Math.abs(n)
  if (abs < 1024) return `${sign}${abs} B`
  if (abs < 1048576) return `${sign}${(abs / 1024).toFixed(1)} KB`
  if (abs < 1073741824) return `${sign}${(abs / 1048576).toFixed(1)} MB`
  return `${sign}${(abs / 1073741824).toFixed(2)} GB`
}

export function timeZone() {
  return localStorage.getItem("ng-timezone") || "Asia/Tehran"
}

export function calendar() {
  return calendarMode.value
}

// the date alone, in the administrator's calendar (BUG-007); the stored value is untouched
export function formatDate(iso) {
  if (!iso) return "—"
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return "—"
  return new Intl.DateTimeFormat(document.documentElement.lang === "fa" ? "fa-IR" : "en-GB", {
    calendar: calendar() === "jalali" ? "persian" : "gregory", numberingSystem: "latn", timeZone: timeZone(), year: "numeric", month: "2-digit", day: "2-digit",
  }).format(date)
}

export function formatStamp(iso) {
  if (!iso) return "—"
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return "—"
  const zone = timeZone()
  const useJalali = calendar() === "jalali"
  const locale = document.documentElement.lang === "fa" ? "fa-IR" : "en-GB"
  return new Intl.DateTimeFormat(locale, {
    calendar: useJalali ? "persian" : "gregory",
    numberingSystem: "latn",
    timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
  }).format(date)
}

export function duration(start, end) {
  if (!start) return "—"
  const from = new Date(start).getTime()
  const to = end ? new Date(end).getTime() : Date.now()
  if (!Number.isFinite(from) || !Number.isFinite(to)) return "—"
  const total = Math.max(0, Math.floor((to - from) / 1000))
  const hours = Math.floor(total / 3600)
  const minutes = Math.floor((total % 3600) / 60)
  const seconds = total % 60
  return `${hours}:${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`
}
