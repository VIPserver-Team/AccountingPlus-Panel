// Jalali (Solar Hijri) <-> Gregorian conversion for the date picker (item 5), with no framework so tests run it under node
// (tests/test_jalali_picker.py compares it with the platform's own Persian calendar). The stored value is always the Gregorian "YYYY-MM-DD".
const BREAKS = [-61, 9, 38, 199, 426, 686, 756, 818, 1111, 1181, 1210, 1635, 2060, 2097, 2192, 2262, 2324, 2394, 2456, 3178]
const div = (a, b) => ~~(a / b)
const mod = (a, b) => a - ~~(a / b) * b

function jalCal(jy) {
  const gy = jy + 621
  let leapJ = -14
  let jp = BREAKS[0]
  let jump = 0
  if (jy < jp || jy >= BREAKS[BREAKS.length - 1]) throw new Error("jalali_year")
  for (let i = 1; i < BREAKS.length; i += 1) {
    const jm = BREAKS[i]
    jump = jm - jp
    if (jy < jm) break
    leapJ += div(jump, 33) * 8 + div(mod(jump, 33), 4)
    jp = jm
  }
  let n = jy - jp
  leapJ += div(n, 33) * 8 + div(mod(n, 33) + 3, 4)
  if (mod(jump, 33) === 4 && jump - n === 4) leapJ += 1
  const leapG = div(gy, 4) - div((div(gy, 100) + 1) * 3, 4) - 150
  const march = 20 + leapJ - leapG
  if (jump - n < 6) n = n - jump + div(jump + 4, 33) * 33
  let leap = mod(mod(n + 1, 33) - 1, 4)
  if (leap === -1) leap = 4
  return { leap, gy, march }
}

function g2d(gy, gm, gd) {
  const d = div((gy + div(gm - 8, 6) + 100100) * 1461, 4) + div(153 * mod(gm + 9, 12) + 2, 5) + gd - 34840408
  return d - div(div(gy + 100100 + div(gm - 8, 6), 100) * 3, 4) + 752
}

function d2g(jdn) {
  let j = 4 * jdn + 139361631
  j = j + div(div(4 * jdn + 183187720, 146097) * 3, 4) * 4 - 3908
  const i = div(mod(j, 1461), 4) * 5 + 308
  const gd = div(mod(i, 153), 5) + 1
  const gm = mod(div(i, 153), 12) + 1
  const gy = div(j, 1461) - 100100 + div(8 - gm, 6)
  return { gy, gm, gd }
}

export function toJalali(gy, gm, gd) {
  const jdn = g2d(gy, gm, gd)
  let jy = d2g(jdn).gy - 621
  const r = jalCal(jy)
  let k = jdn - g2d(r.gy, 3, r.march)
  if (k >= 0) {
    if (k <= 185) return { jy, jm: 1 + div(k, 31), jd: mod(k, 31) + 1 }
    k -= 186
  } else {
    jy -= 1
    k += 179
    if (r.leap === 1) k += 1
  }
  return { jy, jm: 7 + div(k, 30), jd: mod(k, 30) + 1 }
}

export function toGregorian(jy, jm, jd) {
  const r = jalCal(jy)
  return d2g(g2d(r.gy, 3, r.march) + (jm - 1) * 31 - div(jm, 7) * (jm - 7) + jd - 1)
}

export const isLeapJalali = (jy) => jalCal(jy).leap === 0
export const monthLength = (jy, jm) => (jm <= 6 ? 31 : jm <= 11 ? 30 : isLeapJalali(jy) ? 30 : 29)

const pad = (n) => String(n).padStart(2, "0")

/** "YYYY-MM-DD" (Gregorian) -> { jy, jm, jd } or null */
export function isoToJalali(iso) {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(String(iso || ""))
  return m ? toJalali(+m[1], +m[2], +m[3]) : null
}

/** Jalali parts -> "YYYY-MM-DD" (Gregorian) */
export function jalaliToIso(jy, jm, jd) {
  const g = toGregorian(jy, jm, jd)
  return `${g.gy}-${pad(g.gm)}-${pad(g.gd)}`
}

/** What an administrator types ("1404/1/5", "1404-01-05", Persian digits too) -> Gregorian "YYYY-MM-DD", or "" when it is not a real Jalali date */
export function parseJalali(text) {
  const latin = String(text || "").replace(/[۰-۹]/g, (c) => String("۰۱۲۳۴۵۶۷۸۹".indexOf(c))).replace(/[٠-٩]/g, (c) => String("٠١٢٣٤٥٦٧٨٩".indexOf(c))).trim()
  const m = /^(\d{4})\s*[/.-]\s*(\d{1,2})\s*[/.-]\s*(\d{1,2})$/.exec(latin)
  if (!m) return ""
  const [jy, jm, jd] = [+m[1], +m[2], +m[3]]
  if (jy < 1300 || jy > 1500 || jm < 1 || jm > 12 || jd < 1 || jd > monthLength(jy, jm)) return ""
  return jalaliToIso(jy, jm, jd)
}

export const formatJalali = (parts) => (parts ? `${parts.jy}/${pad(parts.jm)}/${pad(parts.jd)}` : "")

/** Day of the week of a Jalali date, Saturday = 0 (the first column of a Persian calendar) */
export function weekdayOf(jy, jm, jd) {
  const g = toGregorian(jy, jm, jd)
  return (new Date(Date.UTC(g.gy, g.gm - 1, g.gd)).getUTCDay() + 1) % 7
}
