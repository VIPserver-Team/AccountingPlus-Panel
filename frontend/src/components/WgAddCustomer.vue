<script setup>
// Give one existing customer a WireGuard identity in a group: the customer is found by username, the group chosen, the rest (keys, address, every router) is automatic.
import { onMounted, ref } from "vue"
import { api } from "../api"
import { post } from "../manage"
import { wgProblem, ws } from "../wgSimple"
import Icon from "./Icon.vue"

const props = defineProps({ groups: { type: Array, required: true } })
const emit = defineEmits(["done", "cancel"])
const groupId = ref(props.groups[0]?.id || "")
const query = ref("")
const found = ref([])
const customer = ref(null)
const busy = ref(false)
const error = ref("")
const queryField = ref(null)
onMounted(() => queryField.value?.focus())

async function search() {
  error.value = ""
  customer.value = null
  if (!query.value.trim()) { found.value = []; return }
  try { found.value = (await api("/api/customers?match=partial&page_size=10&q=" + encodeURIComponent(query.value.trim()))).items } catch (exc) { error.value = wgProblem(exc.message) }
}
async function add() {
  busy.value = true
  error.value = ""
  try {
    const made = await post("/api/wireguard/peers", { group_id: groupId.value, name: customer.value.username, customer_id: customer.value.id })
    const failed = (made.sync?.servers || []).filter((s) => s.ok === false)
    emit("done", failed.length ? wgProblem(failed[0].error) : "")
  } catch (exc) { error.value = wgProblem(exc.message) } finally { busy.value = false }
}
</script>

<template>
  <Teleport to="body">
    <div class="dialog-backdrop" @mousedown.self="emit('cancel')">
      <form class="dialog" role="dialog" aria-modal="true" data-dialog="wg-add-customer" @submit.prevent="customer ? add() : search()" @keydown.esc="emit('cancel')">
        <h2 class="dialog-title">{{ ws('addCustomer') }}</h2>
        <div class="dialog-body">
          <label class="field"><span>{{ ws('group') }}</span>
            <select v-model="groupId" data-field="wg-peer-group"><option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option></select></label>
          <label class="field"><span>{{ ws('findCustomer') }}</span>
            <input ref="queryField" v-model="query" class="tech" dir="ltr" autocomplete="off" data-field="wg-peer-query" @input="search" /></label>
          <ul v-if="found.length" class="wg-found" data-block="wg-found">
            <li v-for="c in found" :key="c.id"><button type="button" :class="{ primary: customer && customer.id === c.id }" :data-customer="c.username" @click="customer = c">{{ c.username }}</button></li>
          </ul>
          <p v-if="error" class="error" role="alert" data-block="wg-peer-error"><Icon name="alert" :size="16" />{{ error }}</p>
        </div>
        <div class="dialog-actions">
          <button type="button" data-action="cancel" @click="emit('cancel')">{{ ws('cancel') }}</button>
          <span class="spacer" />
          <button type="submit" class="primary" :disabled="busy || !customer || !groupId" data-action="wg-peer-add">{{ ws('addCustomer') }}</button>
        </div>
      </form>
    </div>
  </Teleport>
</template>

<style scoped>
.wg-found { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 6px; }
</style>
