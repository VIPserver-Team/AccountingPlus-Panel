<script setup>
// The financial state at a glance, shown above the wallet and pricing pages: which unit every amount is in, and whether anything
// can be charged. Every amount is shown in Toman; a value stored in Rial is divided by ten for display only.
import { computed } from "vue"
import { t } from "../i18n"
import StatusPill from "./StatusPill.vue"

const props = defineProps({ settings: { type: Object, default: null } })
const unit = computed(() => (props.settings?.currency ? t("wToman") : ""))
const code = computed(() => props.settings?.currency || "")
const writes = computed(() => !!props.settings?.writes_enabled)
const charging = computed(() => writes.value && !!props.settings?.charging_enabled)
</script>

<template>
  <div v-if="settings" class="remote-bar" role="status">
    <span class="muted">{{ t('mb_currency') }}</span>
    <b v-if="code">{{ unit }}</b>
    <StatusPill v-else state="warning" :label="t('mb_notChosen')" />
    <span class="muted">{{ t('mb_writes') }}</span>
    <StatusPill :state="writes ? 'ok' : 'off'" :label="writes ? t('mb_on') : t('mb_off')" />
    <span class="muted">{{ t('mb_charging') }}</span>
    <StatusPill :state="charging ? 'warning' : 'off'" :label="charging ? t('mb_on') : t('mb_off')" />
    <span class="hint" style="margin: 0; flex-basis: 100%">{{ unit ? t('mb_note').replace('{unit}', unit) + (code === 'IRR' ? ' ' + t('wStoredInRial') : '') : t('wNoCurrency') }}</span>
  </div>
</template>
