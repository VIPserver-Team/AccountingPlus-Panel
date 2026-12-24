<script setup>
import { formatStamp } from "../format"
import { onMounted, onUnmounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"

const status = ref(null)
const error = ref("")
const requesting = ref(false)
let timer
let refreshing = false

async function refresh() {
  if (refreshing) return
  refreshing = true
  try {
    status.value = await api("/api/system-update")
    error.value = ""
  } catch (exc) {
    error.value = status.value?.busy ? t("su_reconnecting") : errorText(exc.message)
  } finally {
    refreshing = false
  }
}

async function request(action) {
  if (requesting.value) return
  if (action === "install" && !window.confirm(t("su_confirm"))) return
  requesting.value = true
  try {
    await api("/api/system-update/" + action, { method: "POST" })
    await refresh()
  } catch (exc) {
    error.value = errorText(exc.message)
  } finally {
    requesting.value = false
  }
}

function stamp(value) {
  return value ? formatStamp(new Date(typeof value === "number" ? value * 1000 : value).toISOString()) : "—"
}

onMounted(() => {
  refresh()
  timer = window.setInterval(refresh, 5000)
})
onUnmounted(() => window.clearInterval(timer))
</script>

<template>
  <section class="panel stack" data-section="system-update">
    <h2>{{ t("su_title") }}</h2>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <template v-if="status">
      <table class="view"><tbody>
        <tr><th>{{ t("su_version") }}</th><td>{{ status.installed.version || t("su_untagged") }}</td></tr>
        <tr><th>{{ t("su_revision") }}</th><td><bdi>{{ status.installed.revision || "—" }}</bdi></td></tr>
        <tr><th>{{ t("su_schema") }}</th><td>{{ status.installed.schema || "—" }}</td></tr>
        <tr><th>{{ t("su_source") }}</th><td><bdi>{{ status.source || "—" }}</bdi></td></tr>
        <tr><th>{{ t("su_latest") }}</th><td><bdi>{{ status.release?.tag || "—" }}</bdi></td></tr>
        <tr v-if="status.checked_at"><th>{{ t("su_last_checked") }}</th><td>{{ stamp(status.checked_at) }}</td></tr>
      </tbody></table>
      <p v-if="!status.configured" class="notice">{{ t("e_update_source_unconfigured") }}</p>
      <p v-else-if="status.reason" class="notice">{{ errorText(status.reason) }}</p>
      <div class="row">
        <button type="button" :disabled="!status.configured || status.busy || requesting" @click="request('check')">{{ t("su_check") }}</button>
        <button type="button" :disabled="!status.available || status.busy || requesting" @click="request('preview')">{{ t("su_preview") }}</button>
        <button type="button" class="primary" :disabled="!status.can_install || requesting" @click="request('install')">{{ t("su_install") }}</button>
      </div>
      <details v-if="status.release" class="stack">
        <summary>{{ t("su_notes") }} · <bdi>{{ status.release.tag }}</bdi></summary>
        <p style="white-space: pre-wrap; overflow-wrap: anywhere">{{ status.release.notes || "—" }}</p>
      </details>
      <details v-if="status.installed.rollback_dir" class="stack">
        <summary>{{ t("su_rollback") }}</summary>
        <dl>
          <dt>{{ t("su_previous") }}</dt><dd><bdi>{{ status.installed.previous_revision }}</bdi></dd>
          <dt>{{ t("su_backup") }}</dt><dd><bdi>{{ status.installed.backup_id }}</bdi></dd>
          <dt>{{ t("su_rollback") }}</dt><dd><bdi>{{ status.installed.rollback_dir }}</bdi></dd>
        </dl>
      </details>
      <div v-if="status.jobs.length" class="stack">
        <h3>{{ t("su_history") }}</h3>
        <details v-for="job in status.jobs.slice(0, 20)" :key="job.id" :open="job.state === 'running' || job.state === 'queued'">
          <summary>{{ t("su_" + job.action) }} · {{ t("su_" + job.state) }} · {{ stamp(job.created_at) }}</summary>
          <p v-if="job.revision"><bdi>{{ job.revision }}</bdi></p>
          <p v-if="job.plan">{{ t("su_schema") }} <bdi>{{ job.plan.from_schema }} → {{ job.plan.to_schema }}</bdi> · {{ t("su_changes") }} {{ job.plan.runtime_files + job.plan.panel_files }}</p>
          <ul v-if="job.logs.length">
            <li v-for="(entry, index) in job.logs" :key="index">{{ stamp(entry.at) }} · {{ t("su_" + entry.phase) }}</li>
          </ul>
          <p v-if="job.recovery?.rollback_dir"><bdi>{{ job.recovery.rollback_dir }}</bdi></p>
        </details>
      </div>
    </template>
  </section>
</template>
