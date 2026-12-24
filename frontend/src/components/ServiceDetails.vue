<script setup>
// What stands behind each service family, read from the live backend and shown only for the families on offer:
//   Classic VPN -> RAS devices (`/api/ras`, already limited per administrator by the backend)
//   Proxy       -> the connection choices (engines) and the Sanaei panels
//   WireGuard   -> the logical WireGuard groups
// Read-only by default. On the group editor (`editable`) the same block edits `permitted_ras` (null = every RAS and panel, a list of
// `nas:<id>` / `endpoint:<id>` = only those, [] = none), `proxy_endpoint_id` and `wireguard_group_id` (the last two are the Owner's).
// On the customer form (`selectable`) it only picks the WireGuard group a new peer is created in.
import { computed, onMounted, ref } from "vue"
import { api } from "../api"
import { t } from "../i18n"
import { can, isOwner } from "../manage"
import { engineLabel, familyById, hostOf } from "../services"
import StatusPill from "./StatusPill.vue"

const props = defineProps({
  services: { type: Array, default: () => [] },            // family ids on offer
  engines: { type: Array, default: () => [] },             // engines actually allowed, when known
  wgGroup: { type: String, default: "" },
  selectable: { type: Boolean, default: false },
  editable: { type: Boolean, default: false },
  access: { type: Object, default: () => ({ ras: null, proxy_endpoint_id: null, wireguard_group_id: null }) },
})
const emit = defineEmits(["update:wgGroup", "update:access"])

const offers = (id) => props.services.includes(id)
const ras = ref([])
const wireguard = ref([])
const failed = ref("")
const ready = ref(false)                  // until the lists have arrived nothing is claimed (an empty list is a fact only after loading)
const classicRas = computed(() => ras.value.filter((row) => row.kind === "classic"))
const panels = computed(() => ras.value.filter((row) => row.kind === "sanaei" || row.kind === "shahan"))
const chosen = computed(() => wireguard.value.find((row) => row.id === props.wgGroup))
const proxyEngines = familyById("proxy").engines
const have = (name) => !props.engines.length || props.engines.includes(name)

const restricted = computed(() => props.access.ras !== null && props.access.ras !== undefined)
const set = (patch) => emit("update:access", { ...props.access, ...patch })
const picked = (key) => restricted.value && props.access.ras.includes(key)
function restrict(on) {
  if (!on) return set({ ras: null })
  set({ ras: [...classicRas.value.map((row) => "nas:" + row.id), ...panels.value.map((row) => "endpoint:" + row.id)] })     // start from "all of them", so nothing changes until one is cleared
}
function flip(key) {
  const next = new Set(props.access.ras)
  next.has(key) ? next.delete(key) : next.add(key)
  set({ ras: [...next] })
}
function pickPanel(id) {
  const next = { proxy_endpoint_id: id || null }
  if (id && restricted.value && !props.access.ras.includes("endpoint:" + id)) next.ras = [...props.access.ras, "endpoint:" + id]      // a primary panel must be allowed too
  set(next)
}

onMounted(async () => {
  try {
    if (can("ras.read")) ras.value = (await api("/api/ras")).items || []
    if (can("wireguard.read")) wireguard.value = ((await api("/api/wireguard/groups")).items || []).filter((row) => row.enabled)
  } catch (exc) { failed.value = exc.message } finally { ready.value = true }
})
</script>

<template>
  <div class="sd">
    <label v-if="editable && (offers('classic_vpn') || offers('proxy')) && can('ras.read')" class="sd-scope">
      <span class="muted">{{ t('sd_scope') }}</span>
      <select :value="restricted ? 'selected' : 'all'" @change="restrict($event.target.value === 'selected')">
        <option value="all">{{ t('sd_scopeAll') }}</option><option value="selected">{{ t('sd_scopeSelected') }}</option>
      </select>
      <span class="hint">{{ restricted ? t('sd_scopeSelectedHint') : t('sd_scopeAllHint') }}</span>
    </label>

    <div v-if="offers('classic_vpn')" class="sd-row">
      <div class="sd-title">{{ t('svc_classic') }} <span class="hint">{{ t('sd_classicRas') }}</span></div>
      <div v-if="can('ras.read') && !ready" class="sd-list" aria-busy="true"><span class="skeleton" style="width: 60%" /></div>
      <div v-else-if="can('ras.read')" class="sd-list">
        <component :is="editable && restricted ? 'label' : 'span'" v-for="row in classicRas" :key="row.id" class="sd-item">
          <input v-if="editable && restricted" type="checkbox" :checked="picked('nas:' + row.id)" @change="flip('nas:' + row.id)" />
          <b>{{ row.name }}</b><bdi class="tech muted">{{ hostOf(row.endpoint) }}</bdi><StatusPill :state="row.status" />
        </component>
        <span v-if="!classicRas.length" class="hint">{{ t('sd_rasNone') }}</span>
      </div>
      <p class="hint">{{ t('cu_classicAssign') }}</p>
    </div>

    <div v-if="offers('proxy')" class="sd-row">
      <div class="sd-title">{{ t('svc_proxy') }} <span class="hint">{{ t('sd_proxyChoices') }}</span></div>
      <div class="chips">
        <span v-for="name in proxyEngines" :key="name" class="chip" :class="{ off: !have(name) }">{{ engineLabel(name) }}</span>
      </div>
      <div v-if="panels.length" class="sd-list">
        <component :is="editable && restricted ? 'label' : 'span'" v-for="row in panels" :key="row.id" class="sd-item">
          <input v-if="editable && restricted" type="checkbox" :checked="picked('endpoint:' + row.id)" @change="flip('endpoint:' + row.id)" />
          <b>{{ row.name }}</b><bdi class="tech muted">{{ hostOf(row.endpoint) }}</bdi><StatusPill :state="row.status" />
        </component>
      </div>
      <label v-if="editable && panels.length" class="field" style="max-width: 380px"><span>{{ t('sd_primaryPanel') }}</span>
        <select :value="access.proxy_endpoint_id || ''" :disabled="!isOwner()" @change="pickPanel($event.target.value)">
          <option value="">{{ t('sd_noPrimary') }}</option><option v-for="row in panels" :key="row.id" :value="row.id">{{ row.name }}</option>
        </select>
        <span v-if="!isOwner()" class="hint">{{ t('sd_ownerOnly') }}</span></label>
      <p class="hint">{{ t('sd_proxyNote') }} {{ t('cu_proxyAssign') }}</p>
    </div>

    <div v-if="offers('wireguard')" class="sd-row">
      <div class="sd-title">{{ t('svc_wireguard') }} <span class="hint">{{ t('sd_wgGroups') }}</span></div>
      <template v-if="editable">
        <label class="field" style="max-width: 380px"><span>{{ t('sd_wgFixed') }}</span>
          <select :value="access.wireguard_group_id || ''" :disabled="!isOwner()" @change="set({ wireguard_group_id: $event.target.value || null })">
            <option value="">{{ t('sd_wgAny') }}</option>
            <option v-for="row in wireguard" :key="row.id" :value="row.id">{{ row.name }} · {{ row.endpoint_domain || row.subnet }}</option>
          </select>
          <span v-if="!isOwner()" class="hint">{{ t('sd_ownerOnly') }}</span></label>
      </template>
      <template v-else-if="selectable && can('wireguard.write')">
        <label class="field" style="max-width: 380px"><span>{{ t('cu_wgGroup') }}</span>
          <select :value="wgGroup" @change="emit('update:wgGroup', $event.target.value)">
            <option value="">{{ t('cu_wgNone') }}</option>
            <option v-for="row in wireguard" :key="row.id" :value="row.id">{{ row.name }} · {{ row.endpoint_domain || row.subnet }}</option>
          </select>
        </label>
        <p v-if="chosen" class="hint"><StatusPill :state="chosen.status" /> {{ t('sd_free').replace('{n}', String(chosen.pool?.available_ips ?? '—')) }} · {{ t('cu_wgWill') }}</p>
        <p v-else class="hint">{{ t('cu_wgLater') }}</p>
      </template>
      <p v-else-if="selectable" class="hint">{{ t('cu_wgNoPermission') }}</p>
      <div v-else-if="can('wireguard.read') && !ready" class="sd-list" aria-busy="true"><span class="skeleton" style="width: 60%" /></div>
      <div v-else-if="can('wireguard.read')" class="sd-list">
        <span v-for="row in wireguard" :key="row.id" class="sd-item"><b>{{ row.name }}</b><bdi class="tech muted">{{ row.endpoint_domain || row.subnet }}</bdi><StatusPill :state="row.status" /></span>
        <span v-if="!wireguard.length" class="hint">{{ t('sd_wgNone') }}</span>
      </div>
    </div>

    <p v-if="!services.length" class="hint">{{ t('sd_nothing') }}</p>
    <p v-if="failed" class="error">{{ t('failed') }}</p>
  </div>
</template>
