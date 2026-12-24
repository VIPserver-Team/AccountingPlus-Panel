<script setup>
// Owner / GOD: the reconciliation preview and the scoped provisioning job. "Check now" is read-only (it queues nothing). A job needs a scope (a group or a batch), is previewed first and is
// queued by ONE confirmation that repeats the previewed number: EVERY matching customer is queued (there is no per-run limit and no manual batch); the durable worker processes them in
// small internal chunks. What is queued is the same retry a person's Retry makes, for the missing or failed services only.
import { computed, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { notify } from "../notify"
import { engineLabel } from "../services"
import ConfirmDialog from "./ConfirmDialog.vue"
import StatusPill from "./StatusPill.vue"

const props = defineProps({ groups: { type: Array, default: () => [] } })
const report = ref(null)
const busy = ref(false)
const error = ref("")
const scope = ref({ group_id: "", batch_id: "" })
const preview = ref(null)
const confirming = ref(false)
const familyName = (f) => t({ wireguard: "pt_wireguard", proxy: "pt_proxy" }[f])
const why = (code) => (code ? errorText(code) : "")
const hasScope = computed(() => !!(scope.value.group_id || scope.value.batch_id.trim()))
const body = (confirm) => ({ group_id: scope.value.group_id || null, batch_id: scope.value.batch_id.trim() || null, confirm, confirm_count: confirm && preview.value ? preview.value.matched : null })

async function check() {
  busy.value = true; error.value = ""; preview.value = null
  try { report.value = await api("/api/business/provisioning/report") } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = false }
}
async function dry() {
  busy.value = true; error.value = ""
  try { preview.value = await api("/api/business/provisioning/repair", { method: "POST", body: JSON.stringify(body(false)) }) } catch (exc) { error.value = errorText(exc.message); preview.value = null } finally { busy.value = false }
}
async function go() {
  confirming.value = false
  busy.value = true; error.value = ""
  try {
    const done = await api("/api/business/provisioning/repair", { method: "POST", body: JSON.stringify(body(true)) })
    notify(t("pv_queued").replace("{n}", String(done.queued)))
    preview.value = null
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = false }
}
</script>

<template>
  <section class="card" data-module="provisioning-check">
    <div class="card-head">{{ t('pv_title') }}</div>
    <p class="hint">{{ t('pv_lead') }}</p>
    <div class="row"><button type="button" class="primary" data-action="provisioning-check" :disabled="busy" @click="check">{{ t('pv_run') }}</button></div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <template v-if="report">
      <p data-field="pv-summary"><b>{{ t('pv_scanned') }}:</b> {{ report.scanned }} · <b>{{ t('pv_affected') }}:</b> <span data-field="pv-affected">{{ report.affected_customers }}</span></p>
      <p v-if="!report.causes.length" class="notice" role="status">{{ t('pv_none') }}</p>
      <div v-else class="table-wrap">
        <table class="list dense" data-table="pv-causes">
          <thead><tr><th>{{ t('services') }}</th><th>{{ t('status') }}</th><th>{{ t('pv_cause') }}</th><th>{{ t('pv_count') }}</th><th>{{ t('pv_sample') }}</th></tr></thead>
          <tbody><tr v-for="(c, i) in report.causes" :key="i"><td>{{ familyName(c.family) }}</td><td><StatusPill :state="c.state" /></td><td>{{ why(c.code || (c.state === 'not_started' ? 'not_queued' : '')) }}</td><td>{{ c.count }}</td><td class="tech"><bdi>{{ c.sample.join(', ') }}</bdi></td></tr></tbody>
        </table>
      </div>
      <details v-if="report.groups.length"><summary>{{ t('pv_byGroup') }}</summary>
        <div class="table-wrap"><table class="list dense"><tbody><tr v-for="g in report.groups" :key="g.group_id + g.family"><td>{{ g.group }}</td><td>{{ familyName(g.family) }}</td><td>{{ g.affected }}</td></tr></tbody></table></div>
      </details>
      <fieldset class="group stack" data-form="provisioning-repair">
        <legend>{{ t('pv_scope') }}</legend>
        <div class="row">
          <label class="field"><span>{{ t('pv_scopeGroup') }}</span><select v-model="scope.group_id" data-field="repair-group"><option value="">{{ t('pv_any') }}</option><option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option></select></label>
          <label class="field"><span>{{ t('pv_scopeBatch') }}</span><input v-model="scope.batch_id" class="tech" dir="ltr" data-field="repair-batch" /></label>
        </div>
        <p class="hint">{{ t('pv_note') }}</p>
        <div class="row">
          <button type="button" data-action="repair-preview" :disabled="busy || !hasScope" @click="dry">{{ t('pv_dry') }}</button>
          <button v-if="preview && preview.matched" type="button" class="primary" data-action="repair-queue" :disabled="busy" @click="confirming = true">{{ t('pv_go') }}</button>
        </div>
        <p v-if="preview" class="notice" role="status" data-field="pv-matched">{{ t('pv_matched').replace('{n}', String(preview.matched)) }}<template v-if="preview.sample.length"> — <bdi class="tech">{{ preview.sample.map((s) => s.username).join(', ') }}</bdi></template></p>
      </fieldset>
    </template>
    <ConfirmDialog v-if="confirming" :title="t('pv_go')" :confirm-label="t('pv_go')" :danger="false" @cancel="confirming = false" @confirm="go">
      {{ t('pv_matched').replace('{n}', String(preview ? preview.matched : 0)) }}. {{ t('pv_note') }}
    </ConfirmDialog>
  </section>
</template>
