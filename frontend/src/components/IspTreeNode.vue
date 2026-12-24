<script setup>
// One box of the ISP org chart and, below it, the boxes of its children. The connectors are drawn by CSS (see .org in style.css).
import { computed } from "vue"
import { t } from "../i18n"
import { phones } from "../phones"

defineOptions({ name: "IspTreeNode" })
const props = defineProps({
  node: { type: Object, required: true },
  kids: { type: Function, required: true },
  collapsed: { type: Object, required: true },
  selectedId: { type: String, default: "" },
  hits: { type: Object, default: () => new Set() },
  filtering: { type: Boolean, default: false },
})
const emit = defineEmits(["select", "toggle"])
const children = computed(() => props.kids(props.node.id))
const folded = computed(() => !!props.collapsed[props.node.id] && !props.filtering)
const dim = computed(() => props.filtering && !props.hits.has(props.node.id))
const label = computed(() => props.node.name + " — " + t("is_direct") + " " + props.node.customers + ", " + t("is_total") + " " + props.node.subtree_customers)
</script>

<template>
  <li>
    <button
      type="button" class="org-node"
      :class="{ selected: selectedId === node.id, hit: filtering && hits.has(node.id), dim, off: node.status === 'disabled', root: node.root }"
      :aria-current="selectedId === node.id" :aria-label="label" :title="label" @click="emit('select', node)"
    >
      <span class="org-name">{{ node.name }}</span>
      <span v-if="phones.resellers[node.id]" class="org-count" dir="ltr">{{ phones.resellers[node.id] }}</span>
      <span class="org-count">{{ node.customers }}<template v-if="node.subtree_customers !== node.customers"> · {{ node.subtree_customers }}</template></span>
    </button>
    <button
      v-if="children.length" type="button" class="org-fold" :aria-expanded="!folded" :aria-label="(folded ? t('is_expand') : t('is_collapse')) + ' ' + node.name"
      @click="emit('toggle', node.id)"
    >{{ folded ? "+" + children.length : "−" }}</button>
    <ul v-if="children.length && !folded">
      <IspTreeNode
        v-for="child in children" :key="child.id" :node="child" :kids="kids" :collapsed="collapsed" :selected-id="selectedId"
        :hits="hits" :filtering="filtering" @select="emit('select', $event)" @toggle="emit('toggle', $event)"
      />
    </ul>
  </li>
</template>
