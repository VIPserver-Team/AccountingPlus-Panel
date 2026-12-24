<script setup>
// Remove a server from AccountingPlus. One screen, one confirmation: the server's name typed exactly. The dialog states the scope before anything happens: what AccountingPlus
// forgets (the server and panel records, customer placements, tunnel records, routes; the customers stay), what is never touched, and the one optional thing that does reach the
// server (removing what AccountingPlus installed there), which is off unless the Owner ticks it. The server is not contacted otherwise, so an unreachable or switched-off server
// can always be removed. Nothing is blocked by customers or tunnels: the backend archives them first and detaches them (POST .../detach).
import { computed, onBeforeUnmount, onMounted, ref } from "vue"
import { errorText, t } from "../i18n"
import { post, say, watchJob } from "../manage"
import { fill } from "../sanaeiSetup"
import Modal from "./Modal.vue"

const props = defineProps({ server: { type: Object, required: true } })
const emit = defineEmits(["close", "changed"])

const plan = ref(null)
const loading = ref(true)
const error = ref("")
const typed = ref("")
const job = ref(null)
const busy = ref(false)
const destroyRemote = ref(false)
let gone = false
onBeforeUnmount(() => { gone = true })

async function load() {
  loading.value = true
  error.value = ""
  try { plan.value = await post("/api/tunnels/servers/" + props.server.id + "/detach/preview") } catch (exc) { error.value = say(exc); plan.value = null } finally { loading.value = false }
}
onMounted(load)

const local = computed(() => (plan.value ? plan.value.local : null))
const result = computed(() => (job.value && job.value.result && job.value.result.steps ? job.value.result : null))
const finished = computed(() => !!job.value && ["succeeded", "failed", "interrupted"].includes(job.value.state))
const succeeded = computed(() => !!result.value && result.value.ok === true)
const canGo = computed(() => !busy.value && !job.value && !!plan.value && typed.value === props.server.name)
const stepWord = (step) => t("d_st_" + step)
const reasonOf = () => errorText((result.value && result.value.reason) || (job.value && job.value.error) || "failed")
const remoteLine = computed(() => {
  const remote = result.value && result.value.remote
  if (!remote) return ""
  if (!remote.requested) return t("d_remoteSkipped")
  return remote.done ? t("d_remoteDone") : fill(t("d_remoteFailed"), { reason: errorText(remote.reason || "failed") })
})

async function go() {
  if (!canGo.value) return
  error.value = ""
  busy.value = true
  try {
    const started = await post("/api/tunnels/servers/" + props.server.id + "/detach", { confirm_name: typed.value, destroy_remote: destroyRemote.value })
    job.value = started
    await watchJob(started.id, (update) => { job.value = update }, () => gone)
    emit("changed")
  } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
</script>

<template>
  <Modal :title="fill(t('d_title'), { name: props.server.name })" @close="emit('close')">
    <div class="stack" data-form="delete-server">
      <p class="muted dl-lead">{{ t('d_lead') }}</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <p v-if="loading" class="muted">{{ t('d_reading') }}</p>

      <template v-if="plan && !job">
        <div v-if="local" class="dl-cols">
          <section data-block="removes">
            <b>{{ t('d_removes') }}</b>
            <ul class="dl-list">
              <li>{{ t('d_rServer') }}</li>
              <li v-if="local.panels.length">{{ fill(t('d_rPanels'), { n: local.panels.length }) }}</li>
              <li v-if="local.customer_placements">{{ fill(t('d_rPlacements'), { n: local.customer_placements, c: local.customers_affected }) }}</li>
              <li v-if="local.tunnels.length">{{ fill(t('d_rTunnels'), { n: local.tunnels.length }) }}</li>
              <li v-if="local.routes_cleared">{{ fill(t('d_rRoutes'), { n: local.routes_cleared }) }}</li>
              <li v-if="local.pinned_groups">{{ fill(t('d_rGroups'), { n: local.pinned_groups }) }}</li>
              <li class="muted">{{ t('d_rArchive') }}</li>
            </ul>
          </section>
          <section data-block="keeps">
            <b>{{ t('d_keeps') }}</b>
            <ul class="dl-list"><li v-for="k in plan.keeps" :key="k">{{ t('d_k_' + k) }}</li></ul>
          </section>
        </div>
        <ul v-if="plan.warnings && plan.warnings.length" class="dl-list" data-block="warnings"><li v-for="w in plan.warnings" :key="w.code" class="oc-warn">{{ errorText(w.code) }}</li></ul>
        <label class="inline dl-remote"><input v-model="destroyRemote" type="checkbox" data-field="destroy-remote" /> {{ t('d_remoteOpt') }}</label>
        <p v-if="destroyRemote" class="oc-warn" role="note" data-block="remote-scope">{{ t('d_remoteScope') }}</p>
        <label>{{ t('d_type') }}<input v-model="typed" dir="auto" :placeholder="props.server.name" autocomplete="off" data-field="confirm-name" /></label>
      </template>

      <div v-if="job" class="stack" data-step="delete-progress">
        <p v-if="!finished" class="muted">{{ t('d_running') }}</p>
        <ol v-if="result" class="job-steps dl-steps">
          <li v-for="s in result.steps" :key="s.step"><b>{{ stepWord(s.step) }}</b> <span :class="s.status === 'ok' || s.status === 'skipped' ? 'muted' : 'error'">{{ s.status }}</span>
            <small v-if="s.detail" class="muted"> · <bdi>{{ s.detail }}</bdi></small></li>
        </ol>
        <p v-if="remoteLine" class="muted" data-block="remote-result">{{ remoteLine }}</p>
        <p v-if="finished && succeeded" class="ok" role="status" data-block="done">{{ t('d_done') }}</p>
        <p v-else-if="finished" class="error" role="alert" data-block="stopped">{{ t('d_failed') }} {{ reasonOf() }}</p>
      </div>
    </div>

    <template #footer>
      <button class="quiet" type="button" @click="emit('close')">{{ t('m_close') }}</button>
      <span class="spacer" />
      <button v-if="!job" class="danger" type="button" :disabled="!canGo" data-action="delete-server" @click="go">{{ t('d_go') }}</button>
    </template>
  </Modal>
</template>

<style scoped>
.dl-lead { margin: 0; font-size: 14px; overflow-wrap: anywhere; }
.dl-cols { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.dl-cols section { border: 1px solid var(--line); border-radius: var(--radius-sm); padding: 8px 10px; display: grid; gap: 6px; align-content: start; min-width: 0; }
.dl-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 4px; font-size: 14px; overflow-wrap: anywhere; }
.dl-steps li { margin-block: 3px; overflow-wrap: anywhere; }
.dl-remote { align-items: flex-start; }
@media (max-width: 560px) { .dl-cols { grid-template-columns: minmax(0, 1fr); } }
</style>
