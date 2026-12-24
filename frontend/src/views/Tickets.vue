<script setup>
// Support tickets from the sales bots: the agent sees his own branch, GOD sees all. A reply is delivered to the customer by the bot worker within a minute.
import { onMounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { formatStamp } from "../format"

const items = ref([])
const open = ref(null)
const text = ref("")
const status = ref("open")
const failed = ref("")
const busy = ref(false)
const STATES = { open: "tk_open", answered: "tk_answered", need_info: "tk_needInfo", composing: "tk_open", closed: "tk_closed" }

async function load() {
  failed.value = ""
  try { items.value = (await api("/api/support/tickets?status=" + status.value)).items } catch (exc) { failed.value = errorText(exc.message) }
}
async function show(id) {
  try { open.value = await api("/api/support/tickets/" + id) } catch (exc) { failed.value = errorText(exc.message) }
}
async function send(needInfo = false) {
  if (!text.value.trim()) return
  busy.value = true
  try {
    await api(`/api/support/tickets/${open.value.id}/reply`, { method: "POST", body: JSON.stringify({ text: text.value, need_info: needInfo }) })
    text.value = ""
    await show(open.value.id); await load()
  } catch (exc) { failed.value = errorText(exc.message) } finally { busy.value = false }
}
async function close() {
  try { await api(`/api/support/tickets/${open.value.id}/close`, { method: "POST", body: "{}" }); open.value = null; await load() } catch (exc) { failed.value = errorText(exc.message) }
}
onMounted(load)
</script>

<template>
  <h1>{{ t('tk_title') }}</h1>
  <p class="muted">{{ t('tk_lead') }}</p>
  <p v-if="failed" class="error" role="alert">{{ failed }}</p>
  <label>{{ t('status') }} <select v-model="status" @change="load"><option value="open">{{ t('tk_open') }}</option><option value="all">{{ t('tk_all') }}</option></select></label>
  <div class="table-wrap">
    <table class="list">
      <thead><tr><th>{{ t('username') }}</th><th>{{ t('tk_subject') }}</th><th>{{ t('status') }}</th><th>{{ t('tk_updated') }}</th></tr></thead>
      <tbody>
        <tr v-for="row in items" :key="row.id" class="go" @click="show(row.id)"><td><RouterLink :to="'/users/' + row.customer_id" @click.stop>{{ row.username }}</RouterLink></td>
          <td>{{ row.subject }}</td><td>{{ t(STATES[row.status] || 'tk_open') }}</td><td><bdi>{{ formatStamp(row.updated_at) }}</bdi></td></tr>
        <tr v-if="!items.length"><td colspan="4" class="muted">{{ t('empty') }}</td></tr>
      </tbody>
    </table>
  </div>
  <section v-if="open" data-section="ticket">
    <h2>{{ open.subject }} — {{ t(STATES[open.status] || 'tk_open') }}</h2>
    <div v-for="(m, i) in open.messages" :key="i" class="notice" :style="{ textAlign: m.from_customer ? 'start' : 'end' }">
      <b>{{ m.from_customer ? t('tk_customer') : t('tk_support') }}</b> · <bdi class="muted">{{ formatStamp(m.at) }}</bdi><br>{{ m.text || (m.has_image ? t('tk_image') : '') }}
    </div>
    <textarea v-model="text" rows="3" style="width: 100%" :placeholder="t('tk_reply')" />
    <div class="actions">
      <button class="primary" type="button" :disabled="busy" @click="send(false)">{{ t('tk_send') }}</button>
      <button type="button" :disabled="busy" @click="send(true)">{{ t('tk_askInfo') }}</button>
      <button class="danger" type="button" @click="close">{{ t('tk_close') }}</button>
    </div>
  </section>
</template>
