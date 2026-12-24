<script setup>
// A date field that follows the administrator's calendar (item 5). Gregorian: the browser's own date input, exactly as before. Jalali: the date typed or picked
// on a Persian month grid. Either way the value is the same Gregorian "YYYY-MM-DD" (or "YYYY-MM-DDTHH:MM" with `time`), so what is stored and every
// expiry calculation never change. Attributes (aria-label, data-field, required...) go to the visible field.
import { computed, onBeforeUnmount, ref, watch } from "vue"
import { calendarMode } from "../format"
import { useI18n } from "../i18n"
import { formatJalali, isoToJalali, jalaliToIso, monthLength, parseJalali, weekdayOf } from "../jalali"

defineOptions({ inheritAttrs: false })
const props = defineProps({ modelValue: { type: String, default: "" }, time: { type: Boolean, default: false }, disabled: { type: Boolean, default: false },
  min: { type: String, default: "" }, max: { type: String, default: "" } })
const emit = defineEmits(["update:modelValue", "input", "change"])
const { locale } = useI18n()
const jalali = computed(() => calendarMode.value === "jalali")
const datePart = computed(() => String(props.modelValue || "").slice(0, 10))
const timePart = computed(() => String(props.modelValue || "").slice(11, 16))
const shown = computed(() => formatJalali(isoToJalali(datePart.value)))
const typed = ref("")
const open = ref(false)
const root = ref(null)
const view = ref({ jy: 1404, jm: 1 })

const MONTHS_FA = ["فروردین", "اردیبهشت", "خرداد", "تیر", "مرداد", "شهریور", "مهر", "آبان", "آذر", "دی", "بهمن", "اسفند"]
const MONTHS_EN = ["Farvardin", "Ordibehesht", "Khordad", "Tir", "Mordad", "Shahrivar", "Mehr", "Aban", "Azar", "Dey", "Bahman", "Esfand"]
const DAYS_FA = ["ش", "ی", "د", "س", "چ", "پ", "ج"]
const DAYS_EN = ["Sa", "Su", "Mo", "Tu", "We", "Th", "Fr"]
const fa = computed(() => locale.value === "fa")
const monthName = computed(() => (fa.value ? MONTHS_FA : MONTHS_EN)[view.value.jm - 1])
const dayNames = computed(() => (fa.value ? DAYS_FA : DAYS_EN))

function send(date) {
  const value = date && props.time ? date + "T" + (timePart.value || "00:00") : date
  emit("update:modelValue", value)
  emit("input", value)
  emit("change", value)
}
function sendTime(event) {
  if (!datePart.value) return
  const value = datePart.value + "T" + (event.target.value || "00:00")
  emit("update:modelValue", value)
  emit("input", value)
}
function commitTyped() {
  const text = typed.value.trim()
  if (!text) { send(""); return }
  const iso = parseJalali(text)
  if (iso) send(iso)
  typed.value = ""
}
const today = () => isoToJalali(new Date().toISOString())
function toggle() {
  if (props.disabled) return
  const at = isoToJalali(datePart.value) || today()
  view.value = { jy: at.jy, jm: at.jm }
  open.value = !open.value
}
function step(delta) {
  let { jy, jm } = view.value
  jm += delta
  if (jm < 1) { jm = 12; jy -= 1 }
  if (jm > 12) { jm = 1; jy += 1 }
  view.value = { jy, jm }
}
const cells = computed(() => {
  const { jy, jm } = view.value
  const first = weekdayOf(jy, jm, 1)
  const out = Array.from({ length: first }, () => null)
  for (let d = 1; d <= monthLength(jy, jm); d += 1) {
    const iso = jalaliToIso(jy, jm, d)
    out.push({ d, iso, off: !!((props.min && iso < props.min) || (props.max && iso > props.max)) })
  }
  return out
})
function pick(cell) {
  if (!cell || cell.off) return
  send(cell.iso)
  open.value = false
}
function outside(event) { if (open.value && root.value && !root.value.contains(event.target)) open.value = false }
watch(open, (value) => (value ? document.addEventListener("mousedown", outside) : document.removeEventListener("mousedown", outside)))
onBeforeUnmount(() => document.removeEventListener("mousedown", outside))
</script>

<template>
  <input v-if="!jalali" v-bind="$attrs" :type="props.time ? 'datetime-local' : 'date'" :value="props.modelValue" :disabled="props.disabled" :min="props.min || undefined" :max="props.max || undefined"
         @input="emit('update:modelValue', $event.target.value); emit('input', $event.target.value)" @change="emit('change', $event.target.value)" />
  <span v-else ref="root" class="jdate" data-calendar="jalali" @keydown.esc="open = false">
    <input v-bind="$attrs" class="jdate-text" type="text" dir="ltr" inputmode="numeric" placeholder="1404/01/01" autocomplete="off" :disabled="props.disabled"
           :value="typed || shown" @input="typed = $event.target.value" @change="commitTyped" @keydown.enter.prevent="commitTyped" />
    <button type="button" class="quiet jdate-btn" :disabled="props.disabled" :aria-expanded="open" :aria-label="fa ? 'تقویم' : 'Calendar'" data-action="jdate-open" @click="toggle">▦</button>
    <input v-if="props.time" class="jdate-time" type="time" dir="ltr" :value="timePart" :disabled="props.disabled || !datePart" @input="sendTime" />
    <div v-if="open" class="jdate-pop" role="dialog" :aria-label="monthName + ' ' + view.jy">
      <div class="jdate-head">
        <button type="button" class="quiet" :aria-label="fa ? 'ماه قبل' : 'Previous month'" @click="step(-1)">‹</button>
        <b>{{ monthName }} {{ view.jy }}</b>
        <button type="button" class="quiet" :aria-label="fa ? 'ماه بعد' : 'Next month'" @click="step(1)">›</button>
      </div>
      <div class="jdate-grid" dir="rtl">
        <span v-for="name in dayNames" :key="name" class="jdate-dow">{{ name }}</span>
        <template v-for="(cell, index) in cells" :key="index">
          <span v-if="!cell" />
          <button v-else type="button" class="jdate-day" :class="{ on: cell.iso === datePart }" :disabled="cell.off" :data-day="cell.iso" @click="pick(cell)">{{ cell.d }}</button>
        </template>
      </div>
      <div class="jdate-foot">
        <button type="button" class="quiet" data-action="jdate-today" @click="pick({ iso: jalaliToIso(today().jy, today().jm, today().jd) }); open = false">{{ fa ? 'امروز' : 'Today' }}</button>
        <button type="button" class="quiet" data-action="jdate-clear" @click="send(''); open = false">{{ fa ? 'پاک کردن' : 'Clear' }}</button>
      </div>
    </div>
  </span>
</template>

<style>
.jdate { position: relative; display: inline-flex; align-items: center; gap: 4px; min-width: 0; flex: 1 1 140px; }
.jdate .jdate-text { flex: 1 1 110px; min-width: 0; }
.jdate .jdate-btn { padding: 4px 8px; flex: 0 0 auto; }
.jdate .jdate-time { flex: 0 1 110px; min-width: 0; }
.jdate-pop { position: absolute; z-index: 60; inset-block-start: calc(100% + 4px); inset-inline-start: 0; width: 252px; padding: 10px; background: var(--surface); border: 1px solid var(--line-strong); border-radius: var(--radius-lg, 10px); box-shadow: var(--shadow-pop); }
.jdate-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; margin-block-end: 6px; }
.jdate-grid { display: grid; grid-template-columns: repeat(7, 1fr); gap: 2px; text-align: center; }
.jdate-dow { font-size: 12px; color: var(--muted, inherit); padding: 2px 0; }
.jdate-day { padding: 5px 0; min-width: 0; border-radius: 6px; }
.jdate-day.on { background: var(--accent, #6d5dfc); color: #fff; }
.jdate-foot { display: flex; justify-content: space-between; margin-block-start: 6px; }
</style>
