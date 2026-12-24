<script setup>
import { onMounted, ref } from "vue"
import { api } from "../api"
import { t } from "../i18n"
const items = ref([])
const error = ref("")
const loaded = ref(false)
onMounted(async () => {
  try { items.value = (await api("/api/nas")).items } catch (exc) { error.value = exc.message } finally { loaded.value = true }
})
</script>
<template>
  <h1>{{ t('nas') }}</h1>
  <p v-if="error" class="error">{{ t('failed') }}</p>
  <p v-else-if="!loaded">{{ t('loading') }}</p>
  <p v-else-if="!items.length" class="muted">{{ t('empty') }}</p>
  <div v-else class="panel">
    <div class="table-wrap">
      <table>
        <thead><tr><th>{{ t('nas') }}</th><th>{{ t('source') }}</th><th>{{ t('status') }}</th></tr></thead>
        <tbody>
          <tr v-for="item in items" :key="item.id"><td>{{ item.name }}</td><td>{{ item.radius_source_address }}</td><td><span class="badge ok">{{ item.status }}</span></td></tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
