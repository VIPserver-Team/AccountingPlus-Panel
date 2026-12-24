<script setup>
// A confirmation the user has to answer: it names what will happen, can offer a gentler second action, and puts the keyboard on Cancel so a stray Enter
// never confirms. Escape and a click outside cancel. Tab stays inside the dialog.
import { nextTick, onBeforeUnmount, onMounted, ref } from "vue"
import { t } from "../i18n"

const props = defineProps({
  title: { type: String, required: true },
  confirmLabel: { type: String, required: true },
  extraLabel: { type: String, default: "" },
  danger: { type: Boolean, default: true },
  busy: { type: Boolean, default: false },
  confirmDisabled: { type: Boolean, default: false },
})
const emit = defineEmits(["confirm", "cancel", "extra"])
const box = ref(null)
const cancelButton = ref(null)
let returnTo = null
const id = "dlg" + Math.random().toString(36).slice(2, 8)

function trap(event) {
  if (event.key === "Escape") { event.stopPropagation(); emit("cancel"); return }
  if (event.key !== "Tab" || !box.value) return
  const items = [...box.value.querySelectorAll("button:not([disabled]), input:not([disabled]), select, a[href], [tabindex]:not([tabindex='-1'])")]
  if (!items.length) return
  const first = items[0], last = items[items.length - 1]
  if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus() }
  else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus() }
}
onMounted(async () => {
  returnTo = document.activeElement
  await nextTick()
  if (cancelButton.value) cancelButton.value.focus()
})
onBeforeUnmount(() => { if (returnTo && returnTo.focus) returnTo.focus() })
</script>

<template>
  <Teleport to="body">
    <div class="dialog-backdrop" @mousedown.self="emit('cancel')">
      <div ref="box" class="dialog" role="alertdialog" aria-modal="true" :aria-labelledby="id + '-title'" :aria-describedby="id + '-body'" @keydown="trap">
        <h2 :id="id + '-title'" class="dialog-title">{{ props.title }}</h2>
        <div :id="id + '-body'" class="dialog-body"><slot /></div>
        <div class="dialog-actions">
          <button ref="cancelButton" type="button" data-action="cancel" @click="emit('cancel')">{{ t('cancel') }}</button>
          <span class="spacer" />
          <button v-if="props.extraLabel" type="button" data-action="extra" :disabled="props.busy" @click="emit('extra')">{{ props.extraLabel }}</button>
          <button type="button" data-action="confirm" :class="props.danger ? 'danger' : 'primary'" :disabled="props.busy || props.confirmDisabled" @click="emit('confirm')">{{ props.confirmLabel }}</button>
        </div>
      </div>
    </div>
  </Teleport>
</template>
