<script setup>
// Move customers from one Shahan/Sanaei panel to another (a panel that is filtered, being replaced or retired). It is built from the endpoints the panels already have:
// place on the new panel, synchronise that customer, read it back, and only then remove it from the old one. Nothing here is a new backend feature and nothing is simulated;
// every outcome shown is what the API answered (frontend/src/panelOps.js holds the logic and its unit tests).
import { computed, reactive, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { post } from "../manage"
import { moveCustomers, movable, summarize, targetsFor } from "../panelOps"
import Modal from "./Modal.vue"
import StatusPill from "./StatusPill.vue"

const props = defineProps({
  source: { type: Object, required: true },
  panels: { type: Array, default: () => [] },
  assignments: { type: Array, default: () => [] },
})
const emit = defineEmits(["close", "done"])

const targets = computed(() => targetsFor(props.panels, props.source))
const candidates = ref(movable(props.assignments))          // frozen when the dialog opens: the page reloads the source's customers after a move, and the result must stay on screen
const targetId = ref(targets.value[0]?.id || "")
const picked = reactive(Object.fromEntries(candidates.value.map((row) => [row.id, true])))
const removeOld = ref(true)
const running = ref(false)
const progress = ref(null)
const results = ref(null)
const target = computed(() => targets.value.find((panel) => panel.id === targetId.value) || null)
const chosen = computed(() => candidates.value.filter((row) => picked[row.id]))
const allPicked = computed(() => candidates.value.length > 0 && chosen.value.length === candidates.value.length)
const oldPanelDoubtful = computed(() => props.source.status === "disabled" || !!props.source.last_error)
const summary = computed(() => (results.value ? summarize(results.value) : null))
const pill = { moved: "ok", copied: "warning", failed: "failed", skipped: "unknown" }
const why = (code) => (code ? errorText(code) : "")
const toggleAll = (event) => { for (const row of candidates.value) picked[row.id] = event.target.checked }

async function run() {
  if (running.value || !target.value || !chosen.value.length) return
  running.value = true
  results.value = null
  try {
    results.value = await moveCustomers({
      items: chosen.value, source: props.source, target: target.value, removeFromSource: removeOld.value, post, get: api,
      onProgress: (state) => { progress.value = state },
    })
  } finally { running.value = false; progress.value = null }
  emit("done")
}
</script>

<template>
  <Modal :title="t('pm_title').replace('{name}', source.name)" wide @close="emit('close')">
    <div class="stack" data-testid="panel-move">
      <p class="hint">{{ t('pm_lead') }}</p>
      <p v-if="!targets.length" class="notice" data-testid="panel-move-no-target">{{ t('pm_noTarget').replace('{kind}', source.kind === 'sanaei' ? 'Sanaei' : 'Shahan') }}</p>
      <p v-else-if="!candidates.length" class="hint" data-testid="panel-move-none">{{ t('pm_none') }}</p>
      <template v-else>
        <label>{{ t('pm_target') }}
          <select v-model="targetId" :disabled="running" data-field="move-target"><option v-for="panel in targets" :key="panel.id" :value="panel.id">{{ panel.name }}</option></select>
        </label>
        <div class="table-wrap"><table class="list dense" data-testid="panel-move-list">
          <thead><tr><th><label class="check"><input type="checkbox" :checked="allPicked" :disabled="running" :aria-label="t('pm_all')" data-field="move-all" @change="toggleAll" />{{ t('pm_customers') }}</label></th><th>{{ t('m_protocol') }}</th><th>{{ t('sh_colState') }}</th><th v-if="results">{{ t('pm_result') }}</th></tr></thead>
          <tbody><tr v-for="row in candidates" :key="row.id" :data-customer="row.username">
            <td><label class="check"><input v-model="picked[row.id]" type="checkbox" :disabled="running" data-field="move-pick" /><b>{{ row.username }}</b></label></td>
            <td>{{ row.protocol }}</td>
            <td>{{ row.provisioning_state || '—' }}</td>
            <td v-if="results">
              <template v-for="done in results.filter((entry) => entry.id === row.id)" :key="done.id">
                <StatusPill :state="pill[done.outcome]" :label="t('pm_o_' + done.outcome)" />
                <small v-if="done.code" class="muted pm-why" data-field="move-why">{{ done.outcome === 'copied' ? t('pm_o_copiedWhy').replace('{why}', why(done.code)) : why(done.code) }}</small>
              </template>
            </td>
          </tr></tbody>
        </table></div>
        <label class="check"><input v-model="removeOld" type="checkbox" :disabled="running" data-field="move-remove-old" />{{ t('pm_removeOld') }}</label>
        <p v-if="oldPanelDoubtful" class="notice" data-testid="panel-move-old-warning">{{ t('pm_oldWarn') }}</p>
      </template>
      <p v-if="progress" class="hint" role="status" aria-live="polite" data-testid="panel-move-progress">{{ t('pm_running').replace('{user}', progress.username).replace('{i}', progress.index + 1).replace('{n}', progress.total).replace('{step}', t('pm_step_' + progress.step)) }}</p>
      <p v-if="summary" :class="summary.failed || summary.skipped ? 'error' : 'notice'" role="status" data-testid="panel-move-summary">{{ t('pm_done').replace('{moved}', summary.moved).replace('{copied}', summary.copied).replace('{failed}', summary.failed).replace('{skipped}', summary.skipped) }}</p>
    </div>
    <template #footer>
      <button v-if="targets.length && candidates.length" class="primary" type="button" :disabled="running || !target || !chosen.length" data-action="panel-move-run" @click="run">{{ running ? t('tgx_testing') : t('pm_run').replace('{n}', chosen.length) }}</button>
      <span class="spacer" />
      <button class="quiet" type="button" :disabled="running" data-action="panel-move-close" @click="emit('close')">{{ t('m_close') }}</button>
    </template>
  </Modal>
</template>

<style>
.pm-why { display: block; margin-top: 4px; max-width: 36ch; }
</style>
