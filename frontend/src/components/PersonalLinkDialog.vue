<script setup>
// The customer's ONE personal configuration link: its state, create / copy / open, and take it back (revoke) or replace it (regenerate). Everything shown is what the server says
// the signed-in administrator may do (`can.share`, `can.revoke`, `can.password`); the server enforces every action again. The link is `/c#<token>`: the token is in the URL fragment,
// so no server, log or Referer ever receives it. A code (when asked for) is shown once, here, and never stored by the page.
import { computed, onMounted, reactive, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { formatStamp } from "../format"
import { qrSvg } from "../qr"
import { notify } from "../notify"
import Modal from "./Modal.vue"
import StatusPill from "./StatusPill.vue"

const props = defineProps({ customer: { type: Object, required: true } })
const emit = defineEmits(["close"])
const state = ref(null)
const failed = ref("")
const busy = ref(false)
const shownCode = ref("")
const showQr = ref(false)
const form = reactive({ days: 30, noExpiry: true, showPassword: false, requireCode: false })
const base = "/api/customers/" + props.customer.id + "/portal-link"

const url = computed(() => (state.value?.path ? location.origin + state.value.path : ""))
const qr = computed(() => showQr.value && url.value ? qrSvg(url.value) : "")
const can = computed(() => state.value?.can || {})

async function load() {
  failed.value = ""
  try { state.value = await api(base) } catch (exc) { failed.value = errorText(exc.message) }
}
async function issue(regenerate) {
  if (regenerate && !window.confirm(t("pl_confirmRegenerate"))) return
  busy.value = true
  try {
    const body = { expires_days: form.noExpiry ? null : Number(form.days), show_password: form.showPassword, require_code: form.requireCode, regenerate }
    const made = await api(base, { method: "POST", body: JSON.stringify(body) })
    shownCode.value = made.code || ""
    state.value = made
  } catch (exc) { notify(errorText(exc.message), "error") } finally { busy.value = false }
}
async function revoke() {
  if (!window.confirm(t("pl_confirmRevoke"))) return
  busy.value = true
  try {
    state.value = await api(base + "/revoke", { method: "POST", body: "{}" })
    shownCode.value = ""
    notify(t("pl_revoked"))
  } catch (exc) { notify(errorText(exc.message), "error") } finally { busy.value = false }
}
async function copy() {
  try { await navigator.clipboard.writeText(url.value) } catch {
    const box = document.createElement("textarea")
    box.value = url.value
    document.body.appendChild(box)
    box.select()
    document.execCommand("copy")
    box.remove()
  }
  notify(t("pl_copied"))
}
onMounted(load)
</script>

<template>
  <Modal :title="props.customer.username + ' · ' + t('pl_title')" @close="emit('close')">
    <p v-if="failed" class="error" role="alert" data-step="link-error">{{ failed }}</p>
    <p v-else-if="!state" class="muted">{{ t('loading') }}</p>
    <template v-else>
      <p class="hint">{{ t('pl_lead') }}</p>

      <!-- an active link -->
      <section v-if="state.exists" class="stack" data-section="link-active">
        <div class="row"><StatusPill state="active" :label="t('pl_active')" />
          <span class="muted">{{ t('pl_expiresOn') }}: <bdi data-field="expires">{{ state.expires_at ? formatStamp(state.expires_at) : t('pl_noExpiry') }}</bdi></span></div>
        <div class="row">
          <span v-if="state.code_required" class="badge" data-field="code-flag">{{ t('pl_codeOn') }}</span>
          <span v-if="state.show_password" class="badge" data-field="password-flag">{{ t('pl_pwOn') }}</span>
          <span class="muted">{{ t('pl_created') }}: <bdi>{{ formatStamp(state.created_at) }}</bdi></span>
          <span class="muted">{{ t('pl_lastAccess') }}: <bdi>{{ state.last_access_at ? formatStamp(state.last_access_at) : t('pl_never') }}</bdi> · {{ t('pl_opens').replace('{n}', String(state.access_count)) }}</span>
        </div>
        <template v-if="can.share && url">
          <input readonly class="tech" dir="ltr" data-field="link" :value="url" style="width: 100%" />
          <div class="row">
            <button class="primary" type="button" data-action="copy-link" @click="copy">{{ t('pl_copy') }}</button>
            <a class="btn" :href="url" target="_blank" rel="noopener noreferrer" data-action="open-page">{{ t('pl_open') }}</a>
            <button type="button" data-action="qr-link" :aria-expanded="showQr" @click="showQr = !showQr">{{ t('pl_qr') }}</button>
          </div>
          <div v-if="qr" class="portal-link-qr" data-field="link-qr" role="img" :aria-label="t('pl_qr')" v-html="qr" />
        </template>
        <p v-else-if="can.share" class="hint">{{ t('e_link_token_unavailable') }}</p>
        <p v-else class="hint" data-step="no-share">{{ t('pl_readOnlyNote') }}</p>
        <p v-if="shownCode" class="notice" role="status" data-step="code-once"><b>{{ t('pl_codeIs') }}:</b> <bdi class="tech" data-field="code">{{ shownCode }}</bdi><br><span class="muted">{{ t('pl_codeNote') }}</span></p>
      </section>
      <p v-else class="muted" data-step="no-link">{{ t('pl_none') }}</p>

      <!-- options for a NEW link (create, or replace the current one) -->
      <section v-if="can.share && (!state.exists || can.revoke)" class="stack" data-section="link-options">
        <div class="row">
          <label class="field"><span>{{ t('pl_days') }}</span><input v-model.number="form.days" type="number" min="1" max="3650" :disabled="form.noExpiry" data-field="days" /></label>
          <label class="check"><input v-model="form.noExpiry" type="checkbox" data-field="no-expiry" />{{ t('pl_noLimit') }}</label>
        </div>
        <label class="check"><input v-model="form.showPassword" type="checkbox" :disabled="!can.password" data-field="show-password" />{{ t('pl_showPassword') }}</label>
        <p v-if="!can.password" class="hint">{{ t('pl_showPasswordNote') }}</p>
        <label class="check"><input v-model="form.requireCode" type="checkbox" data-field="require-code" />{{ t('pl_requireCode') }}</label>
      </section>

      <div class="row">
        <button v-if="!state.exists && can.share" class="primary" type="button" :disabled="busy" data-action="generate" @click="issue(false)">{{ t('pl_generate') }}</button>
        <button v-if="state.exists && can.share && can.revoke" type="button" :disabled="busy" data-action="regenerate" @click="issue(true)">{{ t('pl_regenerate') }}</button>
        <button v-if="state.exists && can.revoke" class="danger-text" type="button" :disabled="busy" data-action="revoke" @click="revoke">{{ t('pl_revoke') }}</button>
      </div>
    </template>
  </Modal>
</template>

<style scoped>
.portal-link-qr { width: min(240px, 100%); padding: 8px; background: white; color: black; }
.portal-link-qr :deep(svg) { display: block; width: 100%; height: auto; }
</style>
