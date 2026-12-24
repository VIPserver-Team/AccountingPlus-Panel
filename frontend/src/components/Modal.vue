<script setup>
// One compact dialog for every "add / edit / install / delete" action: a title, a close button, Escape and a click outside to close, Tab kept inside, focus returned
// to what opened it. `wide` is for the install wizard; on a phone the dialog is the full width. Direction (LTR/RTL) comes from the page.
import { nextTick, onBeforeUnmount, onMounted, ref } from "vue"
import { t } from "../i18n"

const props = defineProps({ title: { type: String, required: true }, wide: { type: Boolean, default: false }, dismissible: { type: Boolean, default: true } })
const emit = defineEmits(["close"])
const box = ref(null)
let returnTo = null
const id = "mdl" + Math.random().toString(36).slice(2, 8)

function key(event) {
  if (event.key === "Escape" && props.dismissible) { event.stopPropagation(); emit("close"); return }
  if (event.key !== "Tab" || !box.value) return
  const items = [...box.value.querySelectorAll("button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], summary, [tabindex]:not([tabindex='-1'])")]
  if (!items.length) return
  const first = items[0], last = items[items.length - 1]
  if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus() }
  else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus() }
}
onMounted(async () => {
  returnTo = document.activeElement
  await nextTick()
  const target = box.value && box.value.querySelector("input:not([disabled]):not([type=checkbox]), select:not([disabled])")
  ;(target || box.value)?.focus()                    // a dialog with no enabled field (the personal link: expiry off) still takes the focus, or Escape and Tab would act on the page behind it
})
onBeforeUnmount(() => { if (returnTo && returnTo.focus) returnTo.focus() })
</script>

<template>
  <Teleport to="body">
    <div class="dialog-backdrop" @mousedown.self="props.dismissible && emit('close')">
      <div ref="box" class="dialog modal" :class="{ wide: props.wide }" role="dialog" aria-modal="true" :aria-labelledby="id + '-title'" tabindex="-1" @keydown="key">
        <header class="modal-head">
          <h2 :id="id + '-title'" class="dialog-title">{{ props.title }}</h2>
          <button class="quiet modal-x" type="button" :aria-label="t('m_close')" data-action="modal-close" @click="emit('close')">×</button>
        </header>
        <div class="modal-body stack"><slot /></div>
        <footer v-if="$slots.footer" class="dialog-actions modal-foot"><slot name="footer" /></footer>
      </div>
    </div>
  </Teleport>
</template>

<style>
.dialog.modal { width: min(520px, 100%); padding: 16px 18px; display: flex; flex-direction: column; overflow: hidden; }
.dialog.modal .modal-body { overflow: auto; min-height: 0; flex: 1 1 auto; align-content: start; padding-inline-end: 2px; }
.dialog.modal .modal-head, .dialog.modal .modal-foot { flex: 0 0 auto; }
.dialog.modal.wide { width: min(760px, 100%); }
.dialog.modal:focus { outline: none; }
.modal-head { display: flex; align-items: center; gap: 8px; margin-block-end: 10px; }
.modal-head .dialog-title { margin: 0; flex: 1; }
.modal-x { font-size: 20px; line-height: 1; padding: 2px 8px; }
.modal-body { gap: 12px; }
.modal-body label { display: grid; gap: 4px; font-size: 14px; }
.modal-foot { margin-top: 14px; }
.modal-foot .spacer { flex: 1; }
@media (max-width: 640px) { .dialog.modal, .dialog.modal.wide { width: 100%; padding: 14px; } }
</style>
