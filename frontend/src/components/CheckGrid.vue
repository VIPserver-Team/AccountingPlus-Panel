<script setup>
// A set of checkboxes shown all at once (IBSng's group and ISP grids): tick several at a glance, no dropdown to open. A long list gets a live filter and All / None; a short one (a status,
// an online state) is just a row of chips. It only edits the list it is given: the form decides what the ticks mean.
import { computed, ref } from "vue"
import { t } from "../i18n"

const props = defineProps({
  modelValue: { type: Array, default: () => [] },
  options: { type: Array, default: () => [] },          // [{ value, label }]
  label: { type: String, default: "" },
  compact: { type: Boolean, default: false },            // chips in one wrapping row instead of a column grid
})
const emit = defineEmits(["update:modelValue", "change"])

const filter = ref("")
const filterable = computed(() => !props.compact && props.options.length > 8)          // chips are few and short: no filter box over them
const shown = computed(() => {
  const needle = filter.value.trim().toLowerCase()
  return needle ? props.options.filter((option) => String(option.label).toLowerCase().includes(needle)) : props.options
})
const picked = computed(() => new Set(props.modelValue))
function set(values) {
  emit("update:modelValue", values)
  emit("change")
}
function toggle(value) {
  const next = new Set(picked.value)
  next.has(value) ? next.delete(value) : next.add(value)
  set(props.options.map((option) => option.value).filter((v) => next.has(v)))          // the order of the list, whatever order they were ticked in
}
const all = () => set([...new Set([...props.modelValue, ...shown.value.map((option) => option.value)])])
const none = () => set(props.modelValue.filter((value) => !shown.value.some((option) => option.value === value)))
</script>

<template>
  <div class="cg" :class="{ compact }" data-check-grid>
    <div v-if="filterable" class="cg-bar">
      <input v-model="filter" type="search" class="cg-filter" :placeholder="t('adv_gridFilter')" :aria-label="label || t('adv_gridFilter')" />
      <button type="button" class="quiet" data-grid-all @click="all">{{ t('adv_gridAll') }}</button>
      <button type="button" class="quiet" data-grid-none @click="none">{{ t('adv_gridNone') }}</button>
      <span class="hint cg-count">{{ t('adv_gridPicked').replace('{n}', String(modelValue.length)).replace('{total}', String(options.length)) }}</span>
    </div>
    <div class="cg-items" role="group" :aria-label="label">
      <label v-for="option in shown" :key="option.value" class="cg-item" :class="{ on: picked.has(option.value) }">
        <input type="checkbox" :checked="picked.has(option.value)" :data-grid-value="option.value" @change="toggle(option.value)" />
        <span>{{ option.label }}</span>
      </label>
      <span v-if="!shown.length" class="hint">{{ t('adv_gridNone2') }}</span>
    </div>
  </div>
</template>

<style scoped>
.cg { display: grid; gap: 6px; min-width: 0; flex: 1 1 100%; width: 100%; }          /* inside the flex value cell it takes the whole row, so the grid can lay out in columns */
.cg-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.cg-filter { flex: 1 1 180px; min-width: 0; max-width: 280px; }
.cg-count { margin-inline-start: auto; }
.cg-items { display: grid; grid-template-columns: repeat(auto-fill, minmax(168px, 1fr)); gap: 2px 10px; max-height: 188px; overflow: auto; padding: 2px; }
.cg.compact .cg-items { display: flex; flex-wrap: wrap; gap: 6px; max-height: none; overflow: visible; }
.cg-item { display: flex; align-items: center; gap: 7px; min-width: 0; padding: 4px 8px; border: 1px solid transparent; border-radius: var(--radius-sm); font-size: 14px; cursor: pointer; }
.cg-item span { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.cg-item:hover { background: var(--surface-2); }
.cg-item.on { background: color-mix(in srgb, var(--accent, #3b82f6) 12%, transparent); border-color: color-mix(in srgb, var(--accent, #3b82f6) 45%, transparent); }
.cg.compact .cg-item { border-color: var(--line); background: var(--surface); }
.cg.compact .cg-item.on { border-color: color-mix(in srgb, var(--accent, #3b82f6) 55%, transparent); }
</style>
