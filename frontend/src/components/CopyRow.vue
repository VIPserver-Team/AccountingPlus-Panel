<script setup>
// One value a customer needs to type somewhere (a server, a username, a key) with its own Copy button. The value is shown in LTR so a mixed-direction page never reorders it.
import { ref } from "vue"
import { t } from "../i18n"
import Icon from "./Icon.vue"

const props = defineProps({ label: { type: String, required: true }, value: { type: String, default: "" }, hint: { type: String, default: "" }, field: { type: String, default: "" } })
const done = ref(false)

async function copy() {
  try { await navigator.clipboard.writeText(props.value) } catch {
    const box = document.createElement("textarea")
    box.value = props.value
    box.setAttribute("readonly", "")
    box.style.position = "fixed"
    box.style.opacity = "0"
    document.body.appendChild(box)
    box.select()
    document.execCommand("copy")
    box.remove()
  }
  done.value = true
  setTimeout(() => { done.value = false }, 1800)
}
</script>

<template>
  <div class="copy-row" :data-copy-row="field || label">
    <span class="copy-label">{{ label }}</span>
    <bdi class="tech copy-value" dir="ltr" :data-field="field">{{ value }}</bdi>
    <button class="quiet copy-btn" type="button" :data-action="'copy-' + (field || 'value')" :aria-label="t('p2_copy') + ': ' + label" @click="copy"><Icon :name="done ? 'check' : 'copy'" :size="14" /> {{ done ? t('p2_copied') : t('p2_copy') }}</button>
    <small v-if="hint" class="hint copy-hint">{{ hint }}</small>
  </div>
</template>

<style scoped>
.copy-row { display: grid; grid-template-columns: minmax(0, 8rem) minmax(0, 1fr) auto; align-items: center; gap: 4px 10px; padding-block: 5px; border-block-end: 1px solid var(--line); }
.copy-row:last-child { border-block-end: 0; }
.copy-label { color: var(--ink-3); font-size: 14px; }
.copy-value { overflow-wrap: anywhere; min-width: 0; text-align: start; }
.copy-hint { grid-column: 1 / -1; margin: 0; }
@media (max-width: 480px) {
  .copy-row { grid-template-columns: minmax(0, 1fr) auto; }
  .copy-label { grid-column: 1 / -1; }
}
</style>
