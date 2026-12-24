<script setup>
// A state is never color alone: every pill carries an icon and a word. The tone set is fixed (good, warn, bad, info, off, sync).
import { computed } from "vue"
import { t } from "../i18n"
import Icon from "./Icon.vue"

const props = defineProps({ state: { type: String, default: "" }, label: { type: String, default: "" } })
const MAP = {
  online: ["good", "dot"], active: ["good", "check"], ready: ["good", "check"], ok: ["good", "check"], applied: ["good", "check"], enabled: ["good", "check"], connected: ["good", "dot"],
  offline: ["off", "ring"], disabled: ["off", "ban"], archived: ["off", "archive"], stopped: ["off", "ban"], removed: ["off", "ban"], unknown: ["off", "ring"],
  pending: ["info", "clock"], deleting: ["warn", "clock"], planned: ["info", "clock"], expired: ["warn", "clock"], degraded: ["warn", "alert"], warning: ["warn", "alert"], needs_sync: ["warn", "alert"],
  error: ["bad", "alert"], failed: ["bad", "alert"], unreachable: ["bad", "alert"], blocked: ["bad", "alert"], critical: ["bad", "alert"],
  syncing: ["sync", "refresh"], running: ["sync", "refresh"],
  entitled: ["info", "check"], provisioned: ["info", "check"], partial: ["warn", "alert"], not_authorized: ["bad", "ban"], provisioning: ["sync", "refresh"],
  waiting: ["info", "clock"], backend_unavailable: ["warn", "alert"], not_started: ["off", "ring"], missing: ["warn", "alert"], duplicate: ["warn", "alert"],
  registered: ["good", "check"], verified: ["good", "check"], unverified: ["info", "clock"], not_configured: ["off", "ring"], not_live_qualified: ["warn", "alert"], fixture: ["info", "clock"], mock_checked: ["info", "clock"],
}
const entry = computed(() => MAP[props.state] || ["off", "ring"])
const text = computed(() => {
  const key = "st_" + props.state
  const word = t(key)
  return props.label || (word !== key ? word : props.state)      // an unknown state shows its own name, never a missing-key marker
})
</script>

<template>
  <span class="pill" :class="entry[0]" :data-state="state"><Icon :name="entry[1]" :size="12" />{{ text }}</span>
</template>
