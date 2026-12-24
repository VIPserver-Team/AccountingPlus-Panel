<script setup>
// "Restart FreeRADIUS - All RAS": the Owner's manual restart of the ONE central FreeRADIUS service, which serves every RAS (it is not a per-router action, and it is not a
// way to correct session records). The dialog shows the live service state and the open sessions first, warns, and needs an explicit confirmation. The panel only asks:
// the server's root helper checks the configuration, restarts that one service and verifies UDP 1812 and 1813; this dialog reports exactly what the helper reported.
import { computed, onBeforeUnmount, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { post } from "../manage"
import ConfirmDialog from "./ConfirmDialog.vue"
import Icon from "./Icon.vue"

const dialog = ref(null)         // { stage: loading | review | working | done | failed | error, info, understood, requestId, result, message }
let timer = 0
const POLL_MS = 1500
const GIVE_UP_MS = 90000

const info = computed(() => (dialog.value ? dialog.value.info : null))
const ready = computed(() => {
  const data = info.value
  if (!data) return false
  return data.helper.installed && data.helper.restart_capable && !data.restart.pending && data.restart.wait_seconds <= 0
})
const blocker = computed(() => {
  const data = info.value
  if (!data) return ""
  if (!data.helper.installed) return t("fr_helper_missing")
  if (!data.helper.restart_capable) return t("fr_helper_old")
  if (data.restart.pending) return t(data.restart.pending.stale ? "fr_pending_stale" : "fr_pending")
  if (data.restart.wait_seconds > 0) return t("fr_wait").replace("{n}", String(data.restart.wait_seconds))
  return ""
})
const serviceText = (data) => (data.service.active === null ? t("fr_unknown") : data.service.active ? t("fr_active") : t("fr_inactive"))
const portText = (data, port) => (data.service.listening[port] ? t("fr_listening") : t("fr_not_listening"))

async function open() {
  window.clearTimeout(timer)
  dialog.value = { stage: "loading", info: null, understood: false, requestId: "", result: null, message: "" }
  try {
    const data = await api("/api/radius-service")
    dialog.value = { ...dialog.value, stage: "review", info: data }
  } catch (exc) { dialog.value = { ...dialog.value, stage: "error", message: errorText(exc.message) } }
}
function close() {
  window.clearTimeout(timer)
  dialog.value = null
}
async function confirm() {
  const started = Date.now()
  dialog.value.stage = "working"
  try {
    const answer = await post("/api/radius-service/restart", { confirm: true })
    dialog.value.requestId = answer.request_id
  } catch (exc) {
    dialog.value = { ...dialog.value, stage: "error", message: errorText(exc.message) }
    return
  }
  const poll = async () => {
    if (!dialog.value || dialog.value.stage !== "working") return
    try {
      const data = await api("/api/radius-service")
      const last = data.restart.last
      if (last && last.request_id === dialog.value.requestId) {
        dialog.value = { ...dialog.value, stage: last.status === "ok" ? "done" : "failed", result: last, info: data }
        return
      }
    } catch (exc) { /* keep waiting: a restart of FreeRADIUS never takes the panel down */ }
    if (Date.now() - started > GIVE_UP_MS) { dialog.value = { ...dialog.value, stage: "failed", result: { status: "no_report", message: "" } }; return }
    timer = window.setTimeout(poll, POLL_MS)
  }
  timer = window.setTimeout(poll, POLL_MS)
}
const statusText = (result) => { const word = t("fr_status_" + result.status); return word !== "fr_status_" + result.status ? word : result.status }
onBeforeUnmount(() => window.clearTimeout(timer))
</script>

<template>
  <button class="quiet" type="button" data-action="restart-freeradius" @click="open"><Icon name="refresh" :size="14" />{{ t('fr_button') }}</button>

  <ConfirmDialog v-if="dialog && (dialog.stage === 'loading' || dialog.stage === 'review' || dialog.stage === 'working')" :title="t('fr_title')"
                 :confirm-label="dialog.stage === 'working' ? t('fr_working') : t('fr_confirm')" :busy="dialog.stage !== 'review'"
                 :confirm-disabled="dialog.stage !== 'review' || !ready || !dialog.understood" @cancel="close" @confirm="confirm">
    <p v-if="dialog.stage === 'loading'" class="muted">{{ t('loading') }}</p>
    <template v-else>
      <dl data-block="restart-state">
        <dt>{{ t('fr_service') }}</dt><dd data-field="service-state"><b>{{ serviceText(info) }}</b></dd>
        <dt>UDP 1812</dt><dd>{{ portText(info, '1812') }}</dd>
        <dt>UDP 1813</dt><dd>{{ portText(info, '1813') }}</dd>
        <dt>{{ t('fr_open') }}</dt><dd data-field="open-sessions"><b>{{ info.sessions.open }}</b><span v-if="info.sessions.pending" class="muted"> · {{ t('fr_pending_logins').replace('{n}', String(info.sessions.pending)) }}</span></dd>
      </dl>
      <p class="notice" data-block="restart-warning"><Icon name="alert" :size="16" />{{ t('fr_warning') }}</p>
      <p class="muted">{{ t('fr_scope') }}</p>
      <p v-if="blocker" class="error" role="alert" data-block="restart-blocker"><Icon name="alert" :size="16" />{{ blocker }}</p>
      <label v-if="dialog.stage === 'review'" class="inline"><input v-model="dialog.understood" type="checkbox" data-field="understood" /> {{ t('fr_understood') }}</label>
      <p v-if="dialog.stage === 'working'" class="muted" role="status" data-block="restart-working"><Icon name="refresh" :size="12" /> {{ t('fr_waiting') }}</p>
    </template>
  </ConfirmDialog>

  <Teleport to="body">
    <div v-if="dialog && ['done', 'failed', 'error'].includes(dialog.stage)" class="dialog-backdrop" @mousedown.self="close">
      <div class="dialog" role="dialog" aria-modal="true" :data-stage="dialog.stage" @keydown.esc="close">
        <h2 class="dialog-title"><Icon :name="dialog.stage === 'done' ? 'check' : 'alert'" :size="16" /> {{ dialog.stage === 'done' ? t('fr_done_title') : t('fr_failed_title') }}</h2>
        <div class="dialog-body">
          <template v-if="dialog.stage === 'done'">
            <p data-block="restart-result">{{ t('fr_done_body') }}</p>
            <p class="muted">{{ t('fr_done_note') }}</p>
          </template>
          <template v-else-if="dialog.stage === 'failed'">
            <p data-block="restart-result"><b>{{ statusText(dialog.result) }}</b></p>
            <pre v-if="dialog.result.message" class="tech" dir="ltr" data-field="failure-detail">{{ dialog.result.message }}</pre>
            <p v-if="dialog.result.listening" class="muted">UDP 1812: {{ dialog.result.listening['1812'] ? t('fr_listening') : t('fr_not_listening') }} · UDP 1813: {{ dialog.result.listening['1813'] ? t('fr_listening') : t('fr_not_listening') }}</p>
            <p class="muted">{{ t('fr_failed_note') }}</p>
          </template>
          <p v-else class="error" role="alert" data-block="restart-error">{{ dialog.message }}</p>
        </div>
        <div class="dialog-actions"><span class="spacer" /><button type="button" class="primary" data-action="close" @click="close">{{ t('close') }}</button></div>
      </div>
    </div>
  </Teleport>
</template>
