<script setup>
import { t, errorText } from "../i18n"

defineProps({ job: { type: Object, default: null } })
</script>

<template>
  <section v-if="job" class="panel stack job-panel" :data-job-state="job.state">
    <h2>{{ t('m_job') }}: {{ job.kind }} — <b>{{ job.state }}</b></h2>
    <ol class="job-steps">
      <li v-for="(item, index) in job.steps" :key="index">
        <b>{{ item.step }}</b> <span class="muted"><bdi>{{ item.detail }}</bdi></span>
      </li>
    </ol>
    <p v-if="job.state === 'queued' || job.state === 'running'" class="muted">{{ t('m_working') }}</p>
    <p v-if="job.error" class="error">{{ errorText(job.error) }}</p>
    <p v-else-if="job.state === 'succeeded'" class="muted">{{ t('m_done') }}</p>
  </section>
</template>
