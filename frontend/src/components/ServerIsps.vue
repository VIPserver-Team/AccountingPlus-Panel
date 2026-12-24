<script setup>
// Which ISPs may use one server or panel (B31): one line with the current ISPs and a button, for the Admin only. The dialog lists the ISPs; when the change would leave something unusable
// (a panel reached through this server, a tunnel with this end, a panel whose SSH server the ISP cannot use) the backend answers with the list WITHOUT changing anything and the dialog shows it
// and asks once more. An ISP administrator never sees this: they only see what is assigned to them. The backend enforces every rule; this only edits the assignment.
import { computed, onMounted, ref } from "vue"
import { api } from "../api"
import { t } from "../i18n"
import { say } from "../manage"
import { fill } from "../sanaeiSetup"
import Modal from "./Modal.vue"

const props = defineProps({ autoOpen: { type: Boolean, default: false }, kind: { type: String, required: true }, targetId: { type: String, required: true }, name: { type: String, default: "" }, isps: { type: Array, default: () => [] } })
const emit = defineEmits(["changed", "closed"])

const open = ref(false)
const options = ref([])
const chosen = ref([])
const conflicts = ref([])
const error = ref("")
const busy = ref(false)
const names = computed(() => props.isps.map((isp) => isp.name))
const nameOf = (id) => (options.value.find((isp) => isp.id === id) || props.isps.find((isp) => isp.id === id) || { name: id }).name

async function show() {
  error.value = ""
  conflicts.value = []
  chosen.value = props.isps.map((isp) => isp.id)
  open.value = true
  try { options.value = (await api("/api/resellers")).items.map((isp) => ({ id: isp.id, name: isp.name })).sort((a, b) => a.name.localeCompare(b.name)) } catch (exc) { error.value = say(exc) }
}
async function save(confirm) {
  error.value = ""
  busy.value = true
  try {
    const done = await api("/api/servers/" + props.kind + "/" + props.targetId + "/isps", { method: "PUT", body: JSON.stringify({ reseller_ids: chosen.value, confirm }) })
    if (!done.applied) { conflicts.value = done.conflicts; return }
    open.value = false
    emit("changed")
  } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
const conflictText = (c) => fill(t("si_c_" + c.code), { name: c.name, isps: c.reseller_ids.map(nameOf).join(", ") })
const hint = computed(() => fill(t("si_hint"), { kind: t("si_kind_" + props.kind) }))
onMounted(() => { if (props.autoOpen) show() })
</script>

<template>
  <span v-if="!autoOpen" class="si" :data-isps="kind + ':' + targetId">
    <span class="muted">{{ t('si_label') }}:</span>
    <span data-field="isps-list">{{ names.length ? names.join(", ") : t("si_none") }}</span>
    <button class="quiet" type="button" data-action="isps-edit" @click="show">{{ t("si_edit") }}</button>
  </span>
  <Modal v-if="open" :title="fill(t('si_title'), { name })" @close="open = false; emit('closed')">
    <p class="muted">{{ hint }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <div class="si-list" role="group" :aria-label="t('si_label')" data-block="isp-list">
      <label v-for="isp in options" :key="isp.id" class="check"><input v-model="chosen" type="checkbox" :value="isp.id" :data-isp="isp.name" :disabled="busy || conflicts.length > 0" />{{ isp.name }}</label>
      <p v-if="!options.length && !error" class="muted">{{ t('loading') }}</p>
    </div>
    <div v-if="conflicts.length" class="notice stack" role="alert" data-block="isp-conflicts">
      <b>{{ t("si_conflictTitle") }}</b>
      <ul class="si-conflicts"><li v-for="c in conflicts" :key="c.code + c.id" :data-conflict="c.code">{{ conflictText(c) }}</li></ul>
    </div>
    <template #footer>
      <button class="quiet" type="button" data-action="isps-cancel" @click="open = false; emit('closed')">{{ t("cancel") }}</button>
      <button v-if="conflicts.length" class="quiet" type="button" data-action="isps-back" :disabled="busy" @click="conflicts = []">{{ t("si_change") }}</button>
      <button v-if="!conflicts.length" class="primary" type="button" data-action="isps-save" :disabled="busy" @click="save(false)">{{ t("si_save") }}</button>
      <button v-else class="danger" type="button" data-action="isps-apply" :disabled="busy" @click="save(true)">{{ t("si_apply") }}</button>
    </template>
  </Modal>
</template>

<style scoped>
.si { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px; font-size: 14px; }
.si-list { display: grid; gap: 4px; max-height: 260px; overflow: auto; padding: 8px; border: 1px solid var(--line); border-radius: var(--radius-sm); }
.si-conflicts { margin: 4px 0 0; padding-inline-start: 18px; }
</style>
