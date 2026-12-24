<script setup>
// One dialog for every bulk action on Sanaei placements (delete, move to another panel, restore from a backup): the PREVIEW first (counts and every conflict named), then Run, live
// progress, per-user results (filterable), and Retry for what failed or conflicted. The job is durable on the server: closing this dialog does not stop it.
import { computed, onBeforeUnmount, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { post, say } from "../manage"
import { fill } from "../sanaeiSetup"
import Modal from "./Modal.vue"

const props = defineProps({ job: { type: Object, required: true }, titleKey: { type: String, default: "b_title" }, targetName: { type: String, default: "" } })
const emit = defineEmits(["close", "done"])

const view = ref(props.job)
const error = ref("")
const running = ref(false)
const shown = ref("")
const rows = ref(props.job.items || [])
let gone = false
onBeforeUnmount(() => { gone = true })

const counts = computed(() => view.value.counts || {})
const finished = computed(() => ["done", "partial", "cancelled"].includes(view.value.state))
const canRun = computed(() => !running.value && ["preview", "partial"].includes(view.value.state) && ((counts.value.pending || 0) > 0 || view.value.state === "partial"))
const live = ref(true)                                                // the Owner's switch for bulk changes that write to real panels
const needsLive = computed(() => ["migrate", "restore"].includes(view.value.kind) || (view.value.kind === "delete" && !(view.value.options || {}).local_only))
const blocked = computed(() => needsLive.value && !live.value)
api("/api/sanaei/live-operations").then((answer) => { live.value = !!answer.enabled }).catch(() => {})
const wording = (key) => t("b_s_" + key)

async function refresh(state = shown.value) {
  view.value = await api("/api/sanaei/jobs/" + view.value.id + "?page_size=200" + (state ? "&state=" + state : ""))
  rows.value = view.value.items
}
async function start(retry) {
  error.value = ""
  running.value = true
  try {
    const started = await post("/api/sanaei/jobs/" + view.value.id + (retry ? "/retry" : "/run"))
    for (;;) {                                                       // the job runs on the server; this only watches it
      const update = await api("/api/jobs/" + started.id)
      await refresh()
      if (["succeeded", "failed", "interrupted"].includes(update.state) || gone) break
      await new Promise((resolve) => setTimeout(resolve, 1200))
    }
    await refresh()
    emit("done")
  } catch (exc) { error.value = say(exc) } finally { running.value = false }
}
const cancel = async () => { try { view.value = await post("/api/sanaei/jobs/" + view.value.id + "/cancel") } catch (exc) { error.value = say(exc) } }
const filter = async (state) => { shown.value = state; try { await refresh(state) } catch (exc) { error.value = say(exc) } }
const pill = (state) => (state === "ok" ? "ok" : state === "pending" ? "muted" : "error")
</script>

<template>
  <Modal :title="t(titleKey)" wide @close="emit('close')">
    <div class="stack" data-form="bulk-job">
      <p v-if="targetName" class="muted">{{ fill(t('b_target'), { name: targetName }) }}</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <ul class="bj-counts" data-block="counts">
        <li v-for="state in ['pending', 'ok', 'failed', 'conflict', 'skipped']" :key="state" v-show="counts[state]">
          <button class="quiet" type="button" :class="{ chosen: shown === state }" :data-count="state" @click="filter(shown === state ? '' : state)"><b>{{ counts[state] }}</b> {{ wording(state) }}</button>
        </li>
        <li class="muted">{{ fill(t('b_total'), { n: view.total }) }} · {{ t('b_state_' + view.state) }}</li>
      </ul>
      <p v-if="blocked" class="error" role="alert" data-block="live-off">{{ errorText('live_operations_not_enabled') }}</p>
      <p v-if="view.state === 'preview'" class="notice" data-block="preview-note">{{ t('b_previewNote') }}</p>
      <div class="table-wrap bj-wrap" data-block="items">
        <table class="list sx-dialog-table">
          <thead><tr><th>{{ t('m_username') }}</th><th>{{ t('m_protocol') }}</th><th>{{ t('b_result') }}</th></tr></thead>
          <tbody>
            <tr v-for="item in rows" :key="item.id" :data-state="item.state">
              <td><bdi>{{ item.username }}</bdi></td><td>{{ item.protocol }}</td>
              <td class="sx-wrap"><span :class="pill(item.state)">{{ wording(item.state) }}</span><details v-if="item.code || item.detail" class="sx-why"><summary>{{ t('sx_why') }}</summary><p class="muted"><bdi>{{ item.code ? errorText(item.code) : '' }}{{ item.detail && !item.code ? item.detail : '' }}</bdi></p></details></td>
            </tr>
            <tr v-if="!rows.length"><td colspan="3" class="muted">{{ t('empty') }}</td></tr>
          </tbody>
        </table>
      </div>
      <p v-if="view.total > rows.length" class="muted">{{ fill(t('b_more'), { n: rows.length, t: view.total }) }}</p>
    </div>
    <template #footer>
      <button class="quiet" type="button" @click="emit('close')">{{ t('m_close') }}</button>
      <span class="spacer" />
      <button v-if="running" class="quiet" type="button" data-action="cancel-job" @click="cancel">{{ t('b_cancel') }}</button>
      <button v-if="finished && ((counts.failed || 0) + (counts.conflict || 0)) > 0" class="quiet" type="button" :disabled="running || blocked" data-action="retry-job" @click="start(true)">{{ t('b_retry') }}</button>
      <button v-if="view.state === 'preview'" class="danger" type="button" :disabled="running || blocked || !(counts.pending > 0)" data-action="run-job" @click="start(false)">{{ running ? t('b_running') : t('b_run') }}</button>
    </template>
  </Modal>
</template>

<style scoped>
.bj-counts { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 6px 14px; align-items: center; }
.bj-wrap { max-height: 46vh; overflow: auto; }
.bj-counts .chosen { outline: 2px solid var(--accent, currentColor); }
</style>
