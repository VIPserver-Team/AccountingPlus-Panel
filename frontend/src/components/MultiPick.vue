<script setup>
// A compact multi-select: a button that shows what is chosen and opens a list of checkboxes. v-model is the array of chosen values.
import { computed, ref } from "vue"
import { t } from "../i18n"

const props = defineProps({ modelValue: { type: Array, default: () => [] }, options: { type: Array, default: () => [] }, label: { type: String, default: "" }, bare: { type: Boolean, default: false } })   // options: [{ value, label }]; bare: show only what is chosen (the label sits beside it)
const emit = defineEmits(["update:modelValue", "change"])
const open = ref(false)
const summary = computed(() => {
  const names = props.options.filter((o) => props.modelValue.includes(o.value)).map((o) => o.label)
  return !names.length ? t("all") : names.length <= 2 ? names.join(", ") : names.length + " ✓"
})
function toggle(value) {
  const next = props.modelValue.includes(value) ? props.modelValue.filter((v) => v !== value) : [...props.modelValue, value]
  emit("update:modelValue", next)
  emit("change", next)
}
function clear() { emit("update:modelValue", []); emit("change", []) }
</script>

<template>
  <div class="multipick" @keydown.esc="open = false">
    <button type="button" class="outline" :aria-expanded="open" :aria-label="label" @click.stop="open = !open">{{ bare ? summary : label + ': ' + summary }}</button>
    <div v-if="open" class="menu" role="listbox" aria-multiselectable="true" @click.stop>
      <label v-for="o in options" :key="o.value" class="check"><input type="checkbox" :checked="modelValue.includes(o.value)" @change="toggle(o.value)" />{{ o.label }}</label>
      <button v-if="modelValue.length" type="button" class="quiet" @click="clear">{{ t('cu_clear') }}</button>
      <button type="button" class="quiet" @click="open = false">{{ t('close') }}</button>
    </div>
  </div>
</template>

<style scoped>
.multipick { position: relative; display: inline-block; }
.menu { position: absolute; z-index: 20; inset-inline-start: 0; top: 100%; min-width: 220px; max-height: 280px; overflow: auto; display: flex; flex-direction: column; gap: 4px; padding: 8px; background: var(--panel, #161b22); border: 1px solid var(--line, #30363d); border-radius: 8px; }
@media (max-width: 640px) { .multipick { display: block; } .menu { position: static; min-width: 0; width: 100%; margin-block-start: 4px; } }
</style>
