<script setup>
import { onBeforeUnmount, ref } from "vue"
import { api } from "../api"
import { formatStamp } from "../format"
import { errorText, t } from "../i18n"
import Icon from "./Icon.vue"

const preview = ref(null)
const loading = ref(false)
const error = ref("")
const families = ["proxy", "wireguard"]
const limit = 200
let request

function label(key, fallback) {
  const text = t(key)
  return text === key ? fallback : text
}

async function load() {
  if (loading.value) return
  const current = new AbortController()
  request = current
  loading.value = true
  error.value = ""
  preview.value = null
  try {
    const result = await api("/api/ops/enforcement-preview?limit=" + limit, { cache: "no-store", signal: current.signal })
    if (!current.signal.aborted) preview.value = result
  } catch (exc) {
    if (!current.signal.aborted) error.value = errorText(exc.message)
  } finally {
    if (!current.signal.aborted) loading.value = false
  }
}

function toggle(event) {
  if (event.currentTarget.open && !preview.value) load()
}

onBeforeUnmount(() => request?.abort())
</script>

<template>
  <details class="panel stack" data-section="enforcement-preview" @toggle="toggle">
    <summary>{{ t('ep_title') }}</summary>
    <p class="hint">{{ t('ep_readOnly') }}</p>
    <div class="row">
      <button type="button" :disabled="loading" data-action="refresh-enforcement-preview" @click="load">
        <Icon name="refresh" :size="14" /> {{ t('db_refresh') }}
      </button>
      <small v-if="preview">{{ t('ep_generated') }} {{ formatStamp(preview.generated_at) }}</small>
    </div>
    <p v-if="loading" role="status">{{ t('loading') }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <template v-if="preview">
      <h3>{{ t('ep_jobs') }}</h3>
      <ul class="ep-jobs">
        <li v-for="job in preview.jobs" :key="job.name" :data-job="job.name">
          <span>{{ label('ep_job_' + job.name, job.name) }}</span>
          <strong :data-enabled="job.enabled">{{ t(job.enabled ? 'ep_enabled' : 'ep_disabled') }}</strong>
        </li>
      </ul>
      <p v-if="!preview.jobs.length" class="hint">{{ t('ep_noJobs') }}</p>
      <ul v-if="preview.warnings.length" class="ep-warnings">
        <li v-for="warning in preview.warnings" :key="warning.code + (warning.family || '')" :data-warning="warning.code">
          <Icon name="alert" :size="14" />
          <b v-if="warning.family">{{ t('svc_' + warning.family) }} · </b>{{ label('ep_warning_' + warning.code, warning.detail) }}
        </li>
      </ul>
      <section v-for="family in families" :key="family" :data-preview-family="family">
        <h3>{{ t('svc_' + family) }}</h3>
        <p class="hint">{{ t('ep_' + family + 'Note') }}</p>
        <p>{{ t('ep_counts').replace('{off}', preview[family].summary.wanted_off).replace('{total}', preview[family].summary.total) }}</p>
        <ul v-if="Object.keys(preview[family].summary.reasons).length" class="ep-reasons">
          <li v-for="(count, reason) in preview[family].summary.reasons" :key="reason">{{ label('ep_reason_' + reason, reason) }} · {{ count }}</li>
        </ul>
        <p v-if="!preview[family].items.length" class="hint">{{ t('ep_noItems') }}</p>
        <div v-else class="table-wrap" tabindex="0" role="region" :aria-label="t('svc_' + family)">
          <table class="list">
            <thead><tr><th>{{ t('ep_customer') }}</th><th>{{ t('ep_service') }}</th><th>{{ t('ep_result') }}</th><th>{{ t('ep_reason') }}</th><th>{{ t('ep_evidence') }}</th></tr></thead>
            <tbody>
              <tr v-for="item in preview[family].items" :key="[item.customer_id, item.panel_id, item.protocol, item.peer].join(':')" :data-reason="item.reason || 'none'">
                <td><bdi>{{ item.customer }}</bdi></td>
                <td><bdi>{{ family === 'proxy' ? [item.kind, item.panel, item.protocol].join(' · ') : [item.peer, ...item.servers].filter(Boolean).join(' · ') }}</bdi></td>
                <td>{{ t(family === 'proxy' ? 'ep_wantedOff' : 'ep_result_' + item.change) }}</td>
                <td>{{ item.reason ? label('ep_reason_' + item.reason, item.reason) : '—' }}</td>
                <td>{{ item.last_readback || item.observed_at ? formatStamp(item.last_readback || item.observed_at) : t('db_presenceNever') }}
                  <small v-if="item.stale"> · {{ t('db_presenceStale') }}</small>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-if="preview[family].summary.shown >= limit" class="hint">
          {{ t('ep_limited').replace('{n}', preview[family].summary.shown) }}
        </p>
      </section>
      <p class="hint">{{ t('ep_classic') }}</p>
    </template>
  </details>
</template>

<style scoped>
.ep-jobs, .ep-warnings, .ep-reasons { display: flex; flex-wrap: wrap; gap: 8px 16px; list-style: none; padding: 0; margin: 0; }
.ep-jobs li { display: flex; flex-wrap: wrap; align-items: baseline; gap: 6px; padding: 4px 8px; border: 1px solid var(--line); border-radius: 6px; }
.ep-warnings { display: grid; }
.ep-warnings li { color: var(--warn); }
.table-wrap { max-inline-size: 100%; overflow: auto; }
</style>
