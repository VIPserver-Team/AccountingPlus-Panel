<script setup>
// Add or edit one tunnel in a compact dialog. Adding installs the tunnel on both servers and proves real traffic through it (the same pool install the Install Sanaei dialog
// uses); editing changes the name, Distance and Check Ping. Engine ports, tokens and timing details stay inside; the timing and a diagnostic run are folded under Advanced.
import { computed, onBeforeUnmount, reactive, ref } from "vue"
import { errorText, t } from "../i18n"
import { isOwner, post, say, watchJob } from "../manage"
import JobPanel from "./JobPanel.vue"
import Modal from "./Modal.vue"

const props = defineProps({ tunnel: { type: Object, default: null }, servers: { type: Array, required: true }, engines: { type: Array, required: true }, tunnels: { type: Array, default: () => [] } })
const emit = defineEmits(["close", "saved"])
const editing = computed(() => !!props.tunnel)
const sources = computed(() => props.servers.filter((s) => s.role !== "exit"))
const exits = computed(() => props.servers.filter((s) => s.role !== "source" && s.id !== form.source_id))
const nextDistance = props.tunnels.reduce((high, x) => Math.max(high, Number(x.distance) || 0), 0) + 1
const form = reactive(props.tunnel
  ? { name: props.tunnel.name, distance: props.tunnel.distance, ping_check: !!props.tunnel.ping_check, check_interval: props.tunnel.check_interval, fail_threshold: props.tunnel.fail_threshold,
      recover_threshold: props.tunnel.recover_threshold }
  : { source_id: sources.value.length === 1 ? sources.value[0].id : "", exit_id: "", engine: props.engines[0] ? props.engines[0].id : "", distance: nextDistance, ping_check: true, name: "" })
const busy = ref(false)
const error = ref("")
const job = ref(null)
const diag = ref(null)
let gone = false
onBeforeUnmount(() => { gone = true })

const valid = computed(() => editing.value ? form.name.trim().length >= 2 && Number(form.distance) >= 1 : !!form.source_id && !!form.exit_id && !!form.engine && Number(form.distance) >= 1)
const typeName = (id) => (props.engines.find((e) => e.id === id) || {}).name || id

async function add() {
  error.value = ""
  busy.value = true
  try {
    const started = await post("/api/tunnels/pool", { source_id: form.source_id, exit_id: form.exit_id, engines: [{ engine: form.engine, distance: Number(form.distance), ping_check: form.ping_check }] })
    job.value = started
    const final = await watchJob(started.id, (update) => { job.value = update }, () => gone)
    const row = final.result && final.result.results ? final.result.results[0] : null
    if (final.state === "succeeded" && row && row.ok) emit("saved")
    else error.value = errorText((row && row.reason) || final.error || "failed")
  } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
async function save() {
  error.value = ""
  busy.value = true
  try {
    if (form.name.trim() !== props.tunnel.name) await post("/api/tunnels/" + props.tunnel.id + "/rename", { name: form.name.trim() })
    await post("/api/tunnels/" + props.tunnel.id + "/preference", { distance: Number(form.distance), ping_check: !!form.ping_check, check_interval: Number(form.check_interval),
                                                                      fail_threshold: Number(form.fail_threshold), recover_threshold: Number(form.recover_threshold) })
    emit("saved")
  } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
async function diagnose() {
  error.value = ""
  busy.value = true
  try {
    const started = await post("/api/tunnels/" + props.tunnel.id + "/jobs/diagnose", {})
    const final = await watchJob(started.id, () => {}, () => gone)
    diag.value = final.result && final.result.downloads ? final.result : null
    if (final.state !== "succeeded") error.value = errorText(final.error || "failed")
  } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
const raw = (side) => Object.entries((diag.value && diag.value[side]) || {}).map(([name, item]) => "# " + name + "\n" + item.text).join("\n\n")
</script>

<template>
  <Modal :title="editing ? t('v_tunEdit') + ': ' + props.tunnel.name : t('v_tunAdd')" @close="emit('close')">
    <form class="stack" data-form="tunnel" @submit.prevent="editing ? save() : add()">
      <p v-if="error" class="error" role="alert">{{ error }}<template v-if="error === errorText('write_not_approved')"> {{ t('v_tunApproveFirst') }}</template></p>
      <template v-if="!editing">
        <p v-if="!sources.length || !exits.length && !form.exit_id" class="muted">{{ t('v_tunNeedServers') }}</p>
        <label>{{ t('v_tunSource') }}<select v-model="form.source_id" required data-field="tunnel-source"><option value="" disabled>—</option><option v-for="s in sources" :key="s.id" :value="s.id">{{ s.name }} ({{ s.host }})</option></select></label>
        <label>{{ t('v_tunDest') }}<select v-model="form.exit_id" required data-field="tunnel-exit"><option value="" disabled>—</option><option v-for="s in exits" :key="s.id" :value="s.id">{{ s.name }} ({{ s.host }})</option></select></label>
        <label>{{ t('v_tunEngine') }}<select v-model="form.engine" required data-field="tunnel-engine"><option v-for="e in engines" :key="e.id" :value="e.id">{{ e.name }}</option></select></label>
      </template>
      <label v-else>{{ t('m_name') }}<input v-model.trim="form.name" required minlength="2" maxlength="64" data-field="tunnel-name" /></label>
      <label>{{ t('v_colDistance') }}<input v-model.number="form.distance" type="number" min="1" max="1000" required data-field="tunnel-distance" /><small class="muted">{{ t('v_tunDistanceHint') }}</small></label>
      <label class="inline"><input v-model="form.ping_check" type="checkbox" data-field="tunnel-ping" /> {{ t('v_tunPing') }}</label>
      <details v-if="editing" class="tf-adv"><summary>{{ t('v_tunAdvanced') }}</summary>
        <div class="stack">
          <label>{{ t('s_checkEvery') }}<input v-model.number="form.check_interval" type="number" min="10" max="3600" data-field="check-interval" /></label>
          <label>{{ t('s_failAfter') }}<input v-model.number="form.fail_threshold" type="number" min="1" max="20" data-field="fail-threshold" /></label>
          <label>{{ t('s_recoverAfter') }}<input v-model.number="form.recover_threshold" type="number" min="1" max="100" data-field="recover-threshold" /></label>
          <p class="muted">{{ typeName(props.tunnel.engine) }} · <bdi>{{ props.tunnel.control_port }} / {{ props.tunnel.proxy_port }}</bdi></p>
          <button v-if="isOwner()" class="quiet" type="button" :disabled="busy || !['ready', 'degraded', 'stopped'].includes(props.tunnel.state)" data-action="diagnose" @click="diagnose">{{ t('m_diagnose') }}</button>
          <div v-if="diag && isOwner()" class="stack" data-step="diagnose">
            <p class="muted">{{ t('m_diagnoseNote') }}</p>
            <p v-for="hint in diag.hints" :key="hint" class="error">{{ hint }}</p>
            <p v-if="!diag.hints.length" class="muted">{{ t('m_diagNone') }}</p>
            <details v-for="side in ['source', 'exit']" :key="side"><summary>{{ side === 'source' ? t('m_iranServer') : t('m_foreignServer') }}</summary><pre dir="ltr">{{ raw(side) }}</pre></details>
          </div>
        </div>
      </details>
      <p v-if="busy && !editing" class="muted" role="status">{{ t('v_tunWorking') }}</p>
      <JobPanel v-if="!editing" :job="job" />
    </form>
    <template #footer>
      <button class="quiet" type="button" @click="emit('close')">{{ t('m_close') }}</button>
      <span class="spacer" />
      <button class="primary" type="button" :disabled="busy || !valid" data-action="save-tunnel" @click="editing ? save() : add()">{{ editing ? t('v_save') : t('v_tunCreate') }}</button>
    </template>
  </Modal>
</template>

<style scoped>
.tf-adv { font-size: 14px; }
.tf-adv .stack { margin-top: 8px; }
</style>
