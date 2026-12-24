<script setup>
import { ref } from "vue"
import { api } from "../api"
import { formatStamp } from "../format"
import { errorText, t } from "../i18n"

const jobs = ref([])
const selected = ref(null)
const fields = ref({})
const preview = ref(null)
const busy = ref(false)
const error = ref("")
const loaded = ref(false)

async function load() {
  const result = await api("/api/ops/status", { cache: "no-store" })
  jobs.value = result.jobs.filter(job => job.scope_fields?.length)
  loaded.value = true
}

function edit(job) {
  selected.value = job.name
  fields.value = Object.fromEntries(job.scope_fields.map(key => [key, (job.scope[key] || []).join(", ")]))
  preview.value = null
  error.value = ""
}

async function action(callback) {
  busy.value = true
  error.value = ""
  try { await callback() } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = false }
}

function inspect(job) {
  preview.value = null
  const scope = Object.fromEntries(Object.entries(fields.value).map(([key, value]) => [key, value.split(/[\s,،]+/).filter(Boolean)]))
  return action(async () => {
    preview.value = await api(`/api/ops/jobs/${job.name}/preview`, { method: "POST", body: JSON.stringify({ scope }) })
  })
}

function configure(job, enabled, saveScope = true) {
  const scope = saveScope ? preview.value?.scope : undefined
  return action(async () => {
    await api(`/api/ops/jobs/${job.name}`, { method: "POST", body: JSON.stringify({ enabled, scope }) })
    selected.value = null
    preview.value = null
    await load()
  })
}

function errors(job) {
  const result = job.last_detail || {}
  if (result.failures?.length) return result.failures.map(item => `${item.endpoint_id} · ${errorText(item.error)}`)
  return result.error || result.detail ? [errorText(result.error || result.detail)] : []
}
</script>

<template>
  <details id="enforcement-jobs" class="panel stack" data-section="scoped-enforcement" @toggle="$event.currentTarget.open && !loaded && action(load)">
    <summary>{{ t('ops_scopeTitle') }}</summary>
    <p class="hint">{{ t('ops_scopeHelp') }}</p>
    <button type="button" :disabled="busy" @click="action(load)">{{ t('db_refresh') }}</button>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <section v-for="job in jobs" :key="job.name" class="stack" :data-scoped-job="job.name">
      <h3>{{ t('ep_job_' + job.name) }} · {{ t(job.enabled ? 'ep_enabled' : 'ep_disabled') }}</h3>
      <dl>
        <template v-for="key in job.scope_fields" :key="key">
          <dt>{{ t('ops_scope_' + key) }}</dt>
          <dd><bdi dir="ltr">{{ job.scope[key]?.join(', ') || '—' }}</bdi></dd>
        </template>
        <dt>{{ t('ops_lastResult') }}</dt>
        <dd><bdi>{{ job.last_finished_at ? formatStamp(job.last_finished_at) : '—' }}</bdi>
          · {{ t('ops_result_' + (job.last_status || 'never')) }}</dd>
      </dl>
      <ul v-if="errors(job).length"><li v-for="(message, index) in errors(job)" :key="index">{{ message }}</li></ul>
      <div class="row">
        <button type="button" :disabled="busy" data-action="edit-job-scope" @click="edit(job)">{{ t('ops_editScope') }}</button>
        <button v-if="job.enabled" type="button" :disabled="busy" @click="configure(job, false, false)">{{ t('disable') }}</button>
      </div>
      <form v-if="selected === job.name" class="stack" @submit.prevent="inspect(job)">
        <label v-for="key in job.scope_fields" :key="key" class="field">
          <span>{{ t('ops_scope_' + key) }}</span>
          <input v-model="fields[key]" :data-scope-field="key" dir="ltr" required maxlength="500" :disabled="busy" @input="preview = null" />
        </label>
        <button type="submit" :disabled="busy" data-action="preview-job-scope">{{ t('ops_previewScope') }}</button>
        <div v-if="preview" data-scope-preview>
          <p>{{ t(preview.writes_remote ? 'ops_previewWrites' : 'ops_previewReads') }}</p>
          <p v-if="preview.connections">
            {{ t('ops_connectionPreview') }}
            <bdi>{{ preview.connections.count }} / {{ preview.connections.maximum === -1 ? '∞' : preview.connections.maximum }}</bdi>
            <span v-if="!preview.connections.complete"> · {{ t('ops_staleConnectionPreview') }}</span>
          </p>
          <ul v-if="preview.effects.length">
            <li v-for="effect in preview.effects" :key="effect.assignment_id || effect.endpoint_id + effect.subject_id">
              <bdi dir="ltr">{{ effect.endpoint_id }} · {{ effect.subject_id }}</bdi>
              · {{ t(effect.wanted_enabled ? 'ep_enabled' : 'ep_disabled') }}
              <span v-if="effect.reason"> · {{ t('ep_reason_' + effect.reason) }}</span>
            </li>
          </ul>
          <button type="button" :disabled="busy" data-action="save-disabled-scope" @click="configure(job, false)">{{ t('ops_saveDisabled') }}</button>
          <button type="button" :disabled="busy" @click="configure(job, true)">{{ t('ops_enableScope') }}</button>
        </div>
      </form>
    </section>
  </details>
</template>
