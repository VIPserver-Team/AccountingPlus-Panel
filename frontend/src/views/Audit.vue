<script setup>
// Audit: administrative events only (sign-in decisions live on each customer's "Connection attempts"). An event about a customer names that customer, linked to
// their page, with their ISP; other events say "System". Only plain, secret-free fields of the detail are shown (BUG-011).
import { onMounted, ref } from "vue"
import { RouterLink } from "vue-router"
import { api } from "../api"
import { formatStamp } from "../format"
import { t } from "../i18n"
const items = ref([])
const error = ref("")
const loaded = ref(false)
const SKIP = new Set(["username"])
const summary = (item) => Object.entries(item.summary || {}).filter(([key]) => !(SKIP.has(key) && item.customer))
  .map(([key, value]) => key + ": " + (Array.isArray(value) ? value.join(", ") : String(value))).join(" · ")
onMounted(async () => {
  try { items.value = (await api("/api/audit")).items } catch (exc) { error.value = exc.message } finally { loaded.value = true }
})
</script>
<template>
  <h1>{{ t('audit') }}</h1>
  <p v-if="error" class="error">{{ t('failed') }}</p>
  <p v-else-if="!loaded">{{ t('loading') }}</p>
  <p v-else-if="!items.length" class="muted">{{ t('empty') }}</p>
  <div v-else class="table-wrap">
    <table class="list" data-table="audit">
      <thead><tr><th>{{ t('when') }}</th><th>{{ t('au_actor') }}</th><th>{{ t('action') }}</th><th>{{ t('au_subject') }}</th><th>{{ t('au_isp') }}</th><th>{{ t('au_result') }}</th></tr></thead>
      <tbody>
        <tr v-for="item in items" :key="item.id">
          <td class="tech" :title="item.created_at"><bdi>{{ formatStamp(item.created_at) }}</bdi></td>
          <td><bdi>{{ item.actor || t('au_system') }}</bdi></td>
          <td><bdi class="tech">{{ item.action }}</bdi></td>
          <td><RouterLink v-if="item.customer" :to="'/users/' + item.customer.id" data-link="audit-customer"><bdi>{{ item.customer.username }}</bdi></RouterLink>
            <bdi v-else-if="item.summary?.username" class="muted">{{ item.summary.username }}</bdi><span v-else class="muted">{{ item.target_type === 'customer' ? '—' : t('au_system') }}</span></td>
          <td><bdi>{{ item.customer?.isp || '' }}</bdi></td>
          <td class="au-detail"><bdi>{{ summary(item) }}</bdi></td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
<style scoped>
.au-detail { max-width: 36ch; overflow-wrap: anywhere; font-size: 12px; }
</style>
