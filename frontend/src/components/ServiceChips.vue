<script setup>
// The service families of a record as chips (Classic VPN, Proxy, WireGuard), always in catalog order. The engines of a family are in the
// tooltip. A dashed chip means the family is only partly allowed (an imported record can hold two of the four Classic engines).
import { computed } from "vue"
import { t } from "../i18n"
import { SERVICES, effectiveOf, partialOf } from "../services"

const props = defineProps({ item: { type: Object, default: null }, services: { type: Array, default: null }, partial: { type: Array, default: () => [] } })
const ids = computed(() => props.services ?? effectiveOf(props.item))
const partial = computed(() => (props.services ? props.partial : partialOf(props.item)))
const chips = computed(() => SERVICES.filter((service) => ids.value.includes(service.id)))
</script>

<template>
  <span class="chips">
    <span v-for="service in chips" :key="service.id" class="chip" :class="[service.engines.length > 1 ? 'classic' : '', partial.includes(service.id) ? 'partial' : '']"
          :title="service.engines.length > 1 ? service.engines.join(' / ').toUpperCase() : ''">{{ t(service.label) }}</span>
    <span v-if="!chips.length" class="muted">—</span>
  </span>
</template>
