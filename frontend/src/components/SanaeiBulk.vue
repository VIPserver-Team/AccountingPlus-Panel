<script setup>
// Manage the customers of ONE Sanaei panel in bulk (Owner): a server-side paged, filtered list with a checkbox per row, "select all on this page", "select all N matching the filter"
// (across every page, by filter and the count shown, never by ticking hundreds of rows) and "clear". The selection is turned into a preview first; nothing happens until Run.
import { computed, reactive, ref, watch } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { post, say } from "../manage"
import { fill } from "../sanaeiSetup"
import SanaeiJobDialog from "./SanaeiJobDialog.vue"
import SanaeiLiveSwitch from "./SanaeiLiveSwitch.vue"

const props = defineProps({ panel: { type: Object, required: true }, panels: { type: Array, default: () => [] } })
const emit = defineEmits(["changed"])

const filters = reactive({ q: "", protocol: "", state: "" })
const page = ref(1)
const size = ref(50)
const data = ref({ items: [], total: 0 })
const error = ref("")
const loading = ref(false)
const picked = reactive({})                      // id -> true, on top of "all matching"
const allMatching = ref(false)                   // every row that matches the filter, on every page
const excluded = reactive({})                    // rows unticked while "all matching" is on
const target = ref("")
const removeSource = ref(true)
const localOnly = ref(false)
const job = ref(null)
const jobTitle = ref("b_title")

const targets = computed(() => props.panels.filter((p) => p.id !== props.panel.id && p.kind === "sanaei" && p.status !== "disabled"))
const pages = computed(() => Math.max(1, Math.ceil(data.value.total / size.value)))
const selectedCount = computed(() => (allMatching.value ? data.value.total - Object.values(excluded).filter(Boolean).length : Object.values(picked).filter(Boolean).length))
const onPageAll = computed(() => data.value.items.length > 0 && data.value.items.every((row) => isOn(row.id)))
const stateWord = (state) => (state === "ready" ? t("b_s_ready") : state === "error" ? t("b_s_error") : state === "pending" ? t("sx_pending") : state)
const isOn = (id) => (allMatching.value ? !excluded[id] : !!picked[id])

async function load() {
  loading.value = true
  error.value = ""
  try {
    const params = new URLSearchParams({ page: page.value, page_size: size.value, ...Object.fromEntries(Object.entries(filters).filter(([, v]) => v)) })
    data.value = await api("/api/ras/endpoint/" + props.panel.id + "/placements?" + params)
  } catch (exc) { error.value = say(exc) } finally { loading.value = false }
}
const clear = () => { allMatching.value = false; for (const k of Object.keys(picked)) delete picked[k]; for (const k of Object.keys(excluded)) delete excluded[k] }
function toggle(row, on) { if (allMatching.value) excluded[row.id] = !on; else picked[row.id] = on }
function togglePage(event) { for (const row of data.value.items) toggle(row, event.target.checked) }
const selectMatching = () => { for (const k of Object.keys(picked)) delete picked[k]; allMatching.value = true }
watch(filters, () => { page.value = 1; clear(); load() }, { deep: true })
watch(() => props.panel.id, () => { page.value = 1; clear(); load() }, { immediate: true })

const selection = () => (allMatching.value
  ? { filter: { ...Object.fromEntries(Object.entries(filters).filter(([, v]) => v)) }, expected_count: data.value.total, exclude_ids: Object.keys(excluded).filter((k) => excluded[k]) }
  : { ids: Object.keys(picked).filter((k) => picked[k]) })
async function preview(action) {
  error.value = ""
  try {
    const body = { action, selection: selection() }
    if (action === "migrate") Object.assign(body, { target_id: target.value, remove_source: removeSource.value })
    if (action === "delete") body.local_only = localOnly.value
    job.value = await post("/api/ras/endpoint/" + props.panel.id + "/bulk/preview", body)
    jobTitle.value = action === "delete" ? "b_titleDelete" : "b_titleMove"
  } catch (exc) { error.value = say(exc) }
}
const done = () => { clear(); load(); emit("changed") }
defineExpose({ load })
</script>

<template>
  <section class="panel stack" data-section="bulk">
    <h2>{{ t('b_heading') }}</h2>
    <p class="muted">{{ t('b_lead') }}</p>
    <SanaeiLiveSwitch />
    <div class="sx-controls sb-filters" data-block="filters">
      <label>{{ t('m_username') }}<input v-model.trim="filters.q" dir="auto" autocomplete="off" data-field="bulk-q" /></label>
      <label>{{ t('m_protocol') }}<select v-model="filters.protocol" data-field="bulk-protocol"><option value="">—</option><option>vless</option><option>vmess</option><option>trojan</option><option>shadowsocks</option></select></label>
      <label>{{ t('m_provisioning') }}<select v-model="filters.state" data-field="bulk-state"><option value="">—</option><option value="ready">{{ t('b_s_ready') }}</option><option value="error">{{ t('b_s_error') }}</option><option value="pending">{{ t('b_s_pendingState') }}</option><option value="disabled">{{ t('disabled') }}</option></select></label>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <div class="sx-controls sb-bar" data-block="selection" role="status" aria-live="polite">
      <b data-testid="selected-count">{{ fill(t('b_selected'), { n: selectedCount }) }}</b>
      <button v-if="onPageAll && !allMatching && data.total > data.items.length" class="quiet" type="button" data-action="select-matching" @click="selectMatching">{{ fill(t('b_selectMatching'), { n: data.total }) }}</button>
      <button v-if="selectedCount" class="quiet" type="button" data-action="clear-selection" @click="clear">{{ t('b_clear') }}</button>
      <span class="spacer" />
      <template v-if="selectedCount">
        <label class="inline"><input v-model="localOnly" type="checkbox" data-field="local-only" /> {{ t('b_localOnly') }}</label>
        <button class="danger" type="button" data-action="bulk-delete" @click="preview('delete')">{{ t('b_delete') }}</button>
        <select v-model="target" data-field="bulk-target" :aria-label="t('b_pickTarget')"><option value="">{{ t('b_pickTarget') }}</option><option v-for="p in targets" :key="p.id" :value="p.id">{{ p.name }}</option></select>
        <label class="inline"><input v-model="removeSource" type="checkbox" data-field="remove-source" /> {{ t('b_removeSource') }}</label>
        <button class="primary" type="button" :disabled="!target" data-action="bulk-migrate" @click="preview('migrate')">{{ t('b_migrate') }}</button>
      </template>
    </div>
    <div class="table-wrap">
      <table class="list">
        <thead><tr><th class="sb-check"><input type="checkbox" :checked="onPageAll" :aria-label="t('b_selectPage')" data-field="select-page" @change="togglePage" /></th>
          <th>{{ t('m_username') }}</th><th>{{ t('m_protocol') }}</th><th>{{ t('m_provisioning') }}</th><th>{{ t('m_usage') }}</th></tr></thead>
        <tbody>
          <tr v-for="row in data.items" :key="row.id" :class="{ chosen: isOn(row.id) }">
            <td class="sb-check"><input type="checkbox" :checked="isOn(row.id)" :aria-label="row.username" :data-row="row.username" @change="toggle(row, $event.target.checked)" /></td>
            <td><bdi>{{ row.username }}</bdi></td><td>{{ row.protocol }}</td>
            <td class="sx-wrap">{{ stateWord(row.state) }} <details v-if="row.last_error" class="sx-why"><summary>{{ t('sx_why') }}</summary><p class="error"><bdi>{{ errorText(row.last_error) }}</bdi></p></details></td>
            <td><bdi>{{ ((row.bytes_in + row.bytes_out) / 1024 ** 3).toFixed(2) }} GB</bdi></td>
          </tr>
          <tr v-if="!data.items.length"><td colspan="5" class="muted">{{ loading ? t('loading') : t('empty') }}</td></tr>
        </tbody>
      </table>
    </div>
    <div class="sx-controls sb-pages" data-block="pager">
      <button class="quiet" type="button" :disabled="page <= 1" data-action="prev-page" @click="page -= 1; load()">‹</button>
      <span>{{ fill(t('b_page'), { p: page, n: pages, t: data.total }) }}</span>
      <button class="quiet" type="button" :disabled="page >= pages" data-action="next-page" @click="page += 1; load()">›</button>
      <label>{{ t('b_perPage') }}<select v-model.number="size" data-field="page-size" @change="page = 1; load()"><option :value="25">25</option><option :value="50">50</option><option :value="100">100</option><option :value="200">200</option></select></label>
    </div>
    <SanaeiJobDialog v-if="job" :job="job" :title-key="jobTitle" :target-name="(targets.find((p) => p.id === target) || {}).name || ''" @close="job = null; load()" @done="done" />
  </section>
</template>

<style scoped>
.sb-filters { flex-wrap: wrap; align-items: flex-end; gap: 8px 12px; }
.sb-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; }
.sb-bar select { max-width: 100%; }
.sb-check { width: 2.5rem; text-align: center; }
.sb-pages { flex-wrap: wrap; align-items: center; gap: 8px 12px; }
tr.chosen td { background: var(--accent-soft, rgba(80, 120, 255, 0.08)); }
</style>
