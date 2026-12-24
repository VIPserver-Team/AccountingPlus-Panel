<script setup>
// The Owner's switch for bulk changes that write to real panels (delete from the panel, move, restore). It starts Off: previews, backups and "Forget locally only" always work.
import { onMounted, ref } from "vue"
import { api } from "../api"
import { t } from "../i18n"
import { say } from "../manage"
import ConfirmDialog from "./ConfirmDialog.vue"

const live = ref(null)
const asking = ref(false)
const error = ref("")
const load = async () => { try { live.value = await api("/api/sanaei/live-operations") } catch (exc) { error.value = say(exc) } }
const set = async (enabled) => {
  asking.value = false
  try { live.value = await api("/api/sanaei/live-operations", { method: "PUT", body: JSON.stringify({ enabled }) }) } catch (exc) { error.value = say(exc) }
}
onMounted(load)
defineExpose({ load })
</script>

<template>
  <div v-if="live" class="sx-live" data-block="live-switch" :data-live="live.enabled ? 'on' : 'off'">
    <b>{{ t('sx_live_title') }}:</b> <b :class="live.enabled ? 'sx-on' : 'sx-off'" data-testid="live-state">{{ live.enabled ? t('sx_live_on') : t('sx_live_off') }}</b>
    <button v-if="live.enabled" class="quiet" type="button" data-action="live-off" @click="set(false)">{{ t('sx_live_disable') }}</button>
    <button v-else class="quiet" type="button" data-action="live-on" @click="asking = true">{{ t('sx_live_enable') }}</button>
    <p class="muted">{{ live.enabled ? t('sx_live_onNote') : t('sx_live_offNote') }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <ConfirmDialog v-if="asking" :title="t('sx_live_confirmTitle')" :confirm-label="t('sx_live_confirm')" @cancel="asking = false" @confirm="set(true)">
      <p>{{ t('sx_live_confirmBody') }}</p>
    </ConfirmDialog>
  </div>
</template>
