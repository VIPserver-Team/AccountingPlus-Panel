<script setup>
// Customers -> Customer Search: its own page in the sidebar (not a tab of the customer list, not the service readiness check). The shell already shows the page title: this page adds
// nothing above the search form, and nothing is listed until Search is pressed.
import { onMounted, ref, watch } from "vue"
import { useRoute, useRouter } from "vue-router"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { can, loadMe } from "../manage"
import AdvancedSearch from "../components/AdvancedSearch.vue"
import Icon from "../components/Icon.vue"

const groups = ref([])
const resellers = ref([])
const error = ref("")
const ready = ref(false)
// Opened from the sidebar (?fresh=1): an empty form and no results (BUG-003). The marker is removed through the router so a second click works too; the Back button
// (no marker) still restores the previous search.
const route = useRoute(), router = useRouter()
const fresh = ref(false), generation = ref(0)
function startFresh() { fresh.value = true; generation.value++; router.replace({ path: route.path, query: {} }) }
if (route.query.fresh) startFresh()
watch(() => route.query.fresh, (value) => { if (value) startFresh() })

onMounted(async () => {
  try {
    await loadMe()
    const [g, r] = await Promise.all([
      can("groups.read") ? api("/api/groups") : { items: [] },
      can("resellers.read") ? api("/api/resellers") : { items: [] },
    ])
    groups.value = g.items
    resellers.value = r.items
  } catch (exc) { error.value = errorText(exc.message) } finally { ready.value = true }
})
</script>

<template>
  <section data-view="customer-search">
    <p v-if="error" class="error" role="alert"><Icon name="alert" :size="16" />{{ error }}</p>
    <AdvancedSearch v-if="ready" :key="generation" :fresh="fresh" :groups="groups" :resellers="resellers" />
    <p v-else class="hint">{{ t('loading') }}</p>
  </section>
</template>
