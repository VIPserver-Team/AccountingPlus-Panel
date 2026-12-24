<script setup>
import { computed, onMounted, ref } from "vue"
import { api } from "../api"
import { t } from "../i18n"

const overview = ref(null)
const customers = ref([])
const error = ref("")
const loaded = ref(false)
function bytes(value) {
  const n = Number(value || 0)
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`
  if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`
  return `${(n / 1073741824).toFixed(2)} GB`
}
const ranked = computed(() => [...customers.value].sort((a, b) => (b.bytes_in + b.bytes_out) - (a.bytes_in + a.bytes_out)).slice(0, 20))
onMounted(async () => {
  try {
    overview.value = await api("/api/overview")
    customers.value = (await api("/api/reports/usage?limit=20")).items
  } catch (exc) { error.value = exc.message } finally { loaded.value = true }
})
</script>

<template>
  <h1>{{ t('reports') }}</h1>
  <p v-if="error" class="error" role="alert">{{ t('failed') }}</p>
  <div v-else-if="!loaded" class="pn" aria-busy="true"><div class="pn-body"><div class="skeleton" style="width: 40%; margin-bottom: 10px" /><div class="skeleton" /></div></div>
  <section v-else-if="overview" class="stats">
    <article class="stat"><b>{{ overview.customers }}</b><span>{{ t('customersCount') }}</span></article>
    <article class="stat"><b>{{ overview.online_sessions }}</b><span>{{ t('sessionCount') }}</span></article>
    <article class="stat"><b>{{ bytes(overview.bytes_in) }}</b><span>{{ t('trafficIn') }}</span></article>
    <article class="stat"><b>{{ bytes(overview.bytes_out) }}</b><span>{{ t('trafficOut') }}</span></article>
  </section>
  <div v-if="ranked.length" class="panel stack">
    <h2>{{ t('usage') }}</h2>
    <div class="table-wrap">
      <table class="dense">
        <thead><tr><th>{{ t('username') }}</th><th>{{ t('group') }}</th><th>{{ t('usage') }}</th><th>{{ t('effectiveQuota') }}</th></tr></thead>
        <tbody>
          <tr v-for="item in ranked" :key="item.id">
            <td>{{ item.username }}</td>
            <td>{{ item.group_name }}</td>
            <td>{{ bytes(item.bytes_in) }} / {{ bytes(item.bytes_out) }}</td>
            <td>{{ item.effective_quota_bytes == null ? t('unlimited') : bytes(item.effective_quota_bytes) }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
