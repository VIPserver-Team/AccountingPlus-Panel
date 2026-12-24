<script setup>
// The ISP hierarchy as an org chart: the Owner at the top, ISPs below it, each with its own children. A click selects an ISP (the page opens its
// customers, login and permissions). Search matches ISP names here and customer usernames on the server; both open the path to what they find.
import { computed, onBeforeUnmount, ref, watch } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import IspTreeNode from "./IspTreeNode.vue"

const props = defineProps({
  items: { type: Array, required: true },
  root: { type: Object, default: null },            // { name: "Owner", holder_id, customers, subtree_customers, child_ids } for a global administrator, else null
  selectedId: { type: String, default: "" },
  lookup: { type: Boolean, default: true },           // false: names only (the import preview has no customers in the database yet)
})
const emit = defineEmits(["select"])

const collapsed = ref({})
const query = ref("")
const found = ref({ customers: [], truncated: false, total: 0 })
const lookupError = ref("")
let timer = null

const byId = computed(() => new Map(props.items.map((row) => [row.id, row])))
const kidsOf = (id) => props.items.filter((row) => row.parent_id === id).sort((a, b) => a.name.localeCompare(b.name))
const tops = computed(() => props.items.filter((row) => !row.parent_id || !byId.value.has(row.parent_id)).sort((a, b) => a.name.localeCompare(b.name)))
const kids = (id) => (id === "__owner__" ? tops.value : kidsOf(id))
const ownerNode = computed(() => props.root && ({ id: "__owner__", name: t("is_ownerRoot"), customers: props.root.customers, subtree_customers: props.root.subtree_customers, status: "active", root: true }))

const needle = computed(() => query.value.trim().toLowerCase())
const filtering = computed(() => needle.value.length > 0)
// every ISP whose name matches, the ISPs that hold a customer found by username, and the path to each of them
const hits = computed(() => {
  const out = new Set()
  if (!filtering.value) return out
  const mark = (id) => { for (let cursor = byId.value.get(id), guard = 0; cursor && guard < 64; cursor = byId.value.get(cursor.parent_id), guard++) out.add(cursor.id) }
  for (const row of props.items) if (row.name.toLowerCase().includes(needle.value)) mark(row.id)
  for (const customer of found.value.customers) mark(customer.reseller_id)
  if (out.size && props.root) out.add("__owner__")
  return out
})
const matches = computed(() => props.items.filter((row) => filtering.value && row.name.toLowerCase().includes(needle.value)).sort((a, b) => a.name.localeCompare(b.name)).slice(0, 12))
const empty = computed(() => filtering.value && !matches.value.length && !found.value.customers.length)

watch(query, (value) => {
  clearTimeout(timer)
  found.value = { customers: [], truncated: false, total: 0 }
  lookupError.value = ""
  const text = value.trim()
  if (text.length < 2 || !props.lookup) return
  timer = setTimeout(async () => {
    try {
      const body = await api("/api/business/tree?q=" + encodeURIComponent(text))
      if (query.value.trim() === text) found.value = { ...body.matches, total: body.matches.total || body.matches.customers.length }
    } catch (exc) { lookupError.value = errorText(exc.message) }
  }, 250)
})
onBeforeUnmount(() => clearTimeout(timer))

function select(node) {
  if (node.id === "__owner__") emit("select", { ...node, root: true, holder_id: props.root.holder_id })
  else emit("select", byId.value.get(node.id) || node)
}
function toggle(id) { collapsed.value = { ...collapsed.value, [id]: !collapsed.value[id] } }
function collapseAll() { collapsed.value = Object.fromEntries(props.items.filter((row) => kidsOf(row.id).length).map((row) => [row.id, true])) }
function open(id) {
  const row = byId.value.get(id)
  if (row) emit("select", row)
}
defineExpose({ collapseAll, expandAll: () => { collapsed.value = {} } })
</script>

<template>
  <section class="org-wrap" :aria-label="t('is_treeLabel')">
    <div class="pbar">
      <slot name="lead" />
      <div class="grow" style="position: relative">
        <input v-model="query" type="search" style="width: 100%" :placeholder="lookup ? t('is_searchBoth') : t('is_search')" :aria-label="lookup ? t('is_searchBoth') : t('is_search')" />
      </div>
      <button type="button" @click="collapsed = {}">{{ t('is_expandAll') }}</button>
      <button type="button" @click="collapseAll">{{ t('is_collapseAll') }}</button>
      <span class="count" />
      <slot name="actions" />
    </div>
    <div v-if="filtering" class="org-found" role="status">
      <template v-if="matches.length"><span class="muted">{{ t('is_matchingIsps') }}</span>
        <button v-for="row in matches" :key="row.id" type="button" class="chip" @click="open(row.id)">{{ row.name }}</button></template>
      <template v-if="found.customers.length"><span class="muted">{{ t('is_matchingCustomers') }}</span>
        <button v-for="customer in found.customers" :key="customer.id" type="button" class="chip classic" :title="customer.reseller_name" @click="open(customer.reseller_id)">
          <bdi>{{ customer.username }}</bdi> → {{ customer.reseller_name }}</button>
        <span v-if="found.truncated" class="muted">… {{ found.total }}</span></template>
      <span v-if="lookupError" class="error">{{ lookupError }}</span>
      <span v-if="empty" class="muted">{{ t('cu_none') }}</span>
    </div>
    <div class="org">
      <ul class="org-root">
        <IspTreeNode
          v-if="ownerNode" :node="ownerNode" :kids="kids" :collapsed="collapsed" :selected-id="selectedId" :hits="hits" :filtering="filtering"
          @select="select" @toggle="toggle"
        />
        <template v-else>
          <IspTreeNode
            v-for="row in tops" :key="row.id" :node="row" :kids="kids" :collapsed="collapsed" :selected-id="selectedId" :hits="hits" :filtering="filtering"
            @select="select" @toggle="toggle"
          />
        </template>
      </ul>
    </div>
    <p class="hint org-legend"><span class="org-count-demo">12 · 87</span> {{ lookup ? t('is_legend') : t('is_legendShort') }}</p>
  </section>
</template>
