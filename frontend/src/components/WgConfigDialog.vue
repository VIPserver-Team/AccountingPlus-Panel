<script setup>
// One customer's WireGuard configuration: the QR code (generated on the server, nothing leaves it), the text, copy and download. Owner only; it contains the customer's private key.
import { onMounted, ref } from "vue"
import { api } from "../api"
import { wgProblem, ws } from "../wgSimple"
import Icon from "./Icon.vue"

const props = defineProps({ peer: { type: Object, required: true } })
const emit = defineEmits(["close"])
const data = ref(null)
const error = ref("")
const copied = ref(false)

onMounted(async () => {
  try { data.value = await api("/api/wireguard/peers/" + props.peer.id + "/config") } catch (exc) { error.value = wgProblem(exc.message) }
})
async function copy() {
  try { await navigator.clipboard.writeText(data.value.config); copied.value = true; setTimeout(() => { copied.value = false }, 1500) } catch { /* the text is selectable */ }
}
function download() {
  const blob = new Blob([data.value.config], { type: "text/plain" })
  const link = document.createElement("a")
  link.href = URL.createObjectURL(blob)
  link.download = (props.peer.username || "wireguard").replace(/[^A-Za-z0-9._-]/g, "_") + ".conf"
  link.click()
  URL.revokeObjectURL(link.href)
}
</script>

<template>
  <Teleport to="body">
    <div class="dialog-backdrop" @mousedown.self="emit('close')">
      <div class="dialog" role="dialog" aria-modal="true" data-dialog="wg-config" @keydown.esc="emit('close')">
        <h2 class="dialog-title">{{ ws('configTitle') }} — {{ peer.username }}</h2>
        <div class="dialog-body">
          <p v-if="error" class="error" role="alert" data-block="wg-config-error"><Icon name="alert" :size="16" />{{ error }}</p>
          <template v-if="data">
            <img v-if="data.qr_png_base64" class="wg-qr" :src="'data:image/png;base64,' + data.qr_png_base64" alt="QR" data-block="wg-qr" />
            <pre class="tech wg-conf" dir="ltr" data-block="wg-config-text">{{ data.config }}</pre>
            <p class="hint">{{ ws('configNote') }}</p>
          </template>
        </div>
        <div class="dialog-actions">
          <button v-if="data" type="button" data-action="wg-copy" @click="copy"><Icon name="copy" :size="14" />{{ copied ? ws('copied') : ws('copy') }}</button>
          <button v-if="data" type="button" data-action="wg-download" @click="download"><Icon name="download" :size="14" />{{ ws('download') }}</button>
          <span class="spacer" />
          <button type="button" class="primary" data-action="wg-config-close" @click="emit('close')">{{ ws('close') }}</button>
        </div>
      </div>
    </div>
  </Teleport>
</template>

<style scoped>
.wg-qr { width: min(220px, 100%); height: auto; justify-self: center; background: #fff; padding: 8px; border-radius: var(--radius-sm); image-rendering: pixelated; }
.wg-conf { margin: 0; padding: 8px 10px; background: var(--surface-2); border: 1px solid var(--line); border-radius: var(--radius-sm); overflow: auto; white-space: pre-wrap; word-break: break-all; }
</style>
