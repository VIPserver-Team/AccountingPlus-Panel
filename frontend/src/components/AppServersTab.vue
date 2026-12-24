<script setup>
// Servers and subdomains. SSTP and IKEv2: type only the SUBDOMAIN (ports, certificate authority and identity checks come from the protocol and the existing approved settings).
// Add, edit, turn on or off, remove: each one changes the page's working copy only; "Publish to customers" sends it. The app keeps pinging the available servers and choosing at random.
// OpenVPN's servers come from the uploaded profile (read-only here); other services are listed for reference.
import { computed, reactive, ref } from "vue"
import { t } from "../i18n"
import { MAX_SERVERS } from "../appServers"
import { counts, otherServices, serversOf, entryOf, stateAgainst } from "../applicationRules.js"
import { errorText } from "../i18n"
import { notify } from "../notify"
import ConfirmDialog from "./ConfirmDialog.vue"
import { api } from "../api"

const props = defineProps({ app: { type: Object, required: true } })
const emit = defineEmits(["open-tab"])

const groups = computed(() => [
  { key: "l2tp", title: t("as_l2tp"), hint: t("as_hintL2tp"), placeholder: "l2tp1.example.com" },
  { key: "sstp", title: t("as_sstp"), hint: t("as_hintSstp"), placeholder: "s1.example.com" },
  { key: "ikev2", title: t("as_ikev2"), hint: t("as_hintIkev2"), placeholder: "ike1.example.com" },
])
const typed = reactive({ l2tp: "", sstp: "", ikev2: "" })
const problem = reactive({ l2tp: "", sstp: "", ikev2: "" })
const editing = ref(null)              // { protocol, index, value, problem }
const removing = ref(null)             // { protocol, index, host }
const rows = computed(() => props.app.s.rows)
const published = computed(() => props.app.s.config?.services || [])
const others = computed(() => otherServices(rows.value))
const openvpnEntry = computed(() => entryOf(rows.value, "openvpn"))
const profile = computed(() => props.app.s.profile)
const remotes = computed(() => (profile.value?.managed ? profile.value.remotes : profile.value?.service?.endpoints) || [])

// one IPsec pre-shared key per L2TP subdomain: saved at once (not part of Publish), never shown unless Show is pressed
const pskHosts = computed(() => new Set(props.app.s.config?.l2tp_psk_hosts || []))
const isPublished = (host) => published.value.some((item) => item.protocol === "l2tp" && (item.servers || []).some((s) => s.hostname === host))
const pskKind = (host) => (pskHosts.value.has(host) ? "own" : props.app.s.config?.l2tp_psk_set ? "shared" : "missing")
const pskEdit = ref(null)                 // { host, value, shown, busy, problem }
async function pskCall(path, body, method = "PUT") { return api(path, { method, body: JSON.stringify(body) }) }
async function savePsk(clear = false) {
  const edit = pskEdit.value
  edit.busy = true; edit.problem = ""
  try { props.app.s.config = await pskCall("/api/client-app/l2tp-psk", { hostname: edit.host, psk: clear ? "" : edit.value }); notify(t("as_pskSaved"), "ok"); pskEdit.value = null }
  catch (exc) { edit.problem = errorText(exc.message) } finally { if (pskEdit.value) pskEdit.value.busy = false }
}
async function showPsk() {
  const edit = pskEdit.value
  if (edit.shown) { edit.shown = false; return }
  try { if (!edit.value && pskHosts.value.has(edit.host)) edit.value = (await pskCall("/api/client-app/l2tp-psk/reveal", { hostname: edit.host }, "POST")).psk; edit.shown = true }
  catch (exc) { edit.problem = errorText(exc.message) }
}
async function copyPsk() { try { await navigator.clipboard.writeText(pskEdit.value.value); notify(t("tg_copied"), "ok") } catch { /* the field stays selectable */ } }

function add(protocol) {
  const found = props.app.add(protocol, typed[protocol])
  problem[protocol] = found || ""
  if (!found) typed[protocol] = ""
}
function startEdit(protocol, index) {
  const server = serversOf(rows.value, protocol)[index]
  editing.value = { protocol, index, value: server.hostname, label: server.label || "", weight: server.weight || 1, problem: "" }
}
function saveEdit() {
  const e = editing.value
  const found = props.app.edit(e.protocol, e.index, e.value) || props.app.meta(e.protocol, e.index, { label: e.label, weight: e.weight })
  if (found) { e.problem = found; return }
  editing.value = null
}
const releasing = ref(null)             // { protocol, host }
async function check() {
  const n = await props.app.checkServers()
  if (n) notify(t("as_checked").replace("{n}", String(n)))
}
async function confirmRelease() {
  const { protocol, host } = releasing.value
  releasing.value = null
  const n = await props.app.releaseServer(protocol, host)
  if (n !== undefined) notify(t("as_released").replace("{n}", String(n)))
}
const healthOf = (server) => server.health || null
const healthKey = (server) => "as_h_" + (healthOf(server)?.state || "unknown")
const healthDetail = (server) => (healthOf(server)?.detail ? t("as_h_" + healthOf(server).detail) : "")
function confirmRemove() {
  props.app.remove(removing.value.protocol, removing.value.index)
  removing.value = null
}
const stateLabel = (protocol, server) => t({ published: "app_stPublished", new: "app_stNew", changed: "app_stChanged" }[stateAgainst(published.value, protocol, server)])
const stateKind = (protocol, server) => stateAgainst(published.value, protocol, server)
</script>

<template>
  <div class="stack tab-root" data-tab-panel="servers">
    <section v-for="group in groups" :key="group.key" class="panel stack" :data-form="'app-servers-' + group.key">
      <h2>{{ group.title }}<span class="hint"> · {{ t('app_serversCount').replace('{on}', counts(rows, group.key).enabled).replace('{total}', counts(rows, group.key).total) }}</span></h2>
      <p class="hint">{{ group.hint }}</p>
      <p v-if="group.key === 'l2tp' && app.serversAllowed && entryOf(rows, 'l2tp')" class="row">
        <button type="button" data-action="app-check-servers" :disabled="app.s.busy === 'check-servers'" @click="check">{{ t('as_check') }}</button>
        <span class="hint">{{ t('as_weightHint') }}</span>
      </p>
        <ul v-if="serversOf(rows, group.key).length" class="srv-list" :data-list="group.key">
          <li v-for="(server, index) in serversOf(rows, group.key)" :key="server.hostname + index" class="srv-row" :data-host="server.hostname">
            <template v-if="editing && editing.protocol === group.key && editing.index === index">
              <form class="row grow" novalidate @submit.prevent="saveEdit">
                <input v-model="editing.value" class="tech grow" dir="ltr" :aria-label="t('app_editHost')" autocomplete="off" data-field="app-edit-host" />
                <input v-if="group.key !== 'ikev2'" v-model="editing.label" maxlength="64" :placeholder="t('as_label')" :aria-label="t('as_label')" autocomplete="off" data-field="app-edit-label" />
                <input v-if="group.key !== 'ikev2'" v-model.number="editing.weight" type="number" min="1" max="100" class="weight" :aria-label="t('as_weight')" data-field="app-edit-weight" />
                <button class="primary" type="submit" data-action="app-edit-save">{{ t('app_save') }}</button>
                <button type="button" data-action="app-edit-cancel" @click="editing = null">{{ t('cancel') }}</button>
              </form>
              <p v-if="editing.problem" class="error srv-problem" role="alert">{{ t('as_err_' + editing.problem) }}</p>
            </template>
            <template v-else>
              <span class="tech srv-host">{{ server.hostname }}<span v-if="server.label" class="hint"> · {{ server.label }}</span><span v-if="server.weight" class="hint"> · {{ t('as_weight') }} {{ server.weight }}</span><span v-if="server.server_name || server.remote_id" class="hint"> ({{ t('as_identity') }} {{ server.server_name || server.remote_id }})</span></span>
              <span v-if="group.key !== 'ikev2'" class="badge" :class="healthOf(server)?.state === 'up' ? 'ok' : healthOf(server)?.state === 'down' ? 'bad' : ''" :data-health="healthOf(server)?.state || 'unknown'" :title="healthDetail(server)">{{ t(healthKey(server)) }}</span>
              <span class="badge" :class="server.enabled !== false ? 'ok' : 'bad'">{{ server.enabled !== false ? t('as_on') : t('as_off') }}</span>
              <span class="badge" :class="'st-' + stateKind(group.key, server)" :data-state="stateKind(group.key, server)">{{ stateLabel(group.key, server) }}</span>
              <span v-if="app.writable" class="srv-actions">
                <button type="button" data-action="app-edit" @click="startEdit(group.key, index)">{{ t('app_edit') }}</button>
                <button type="button" data-action="app-toggle" @click="app.toggle(group.key, index)">{{ server.enabled !== false ? t('as_disable') : t('as_enable') }}</button>
                <button v-if="group.key !== 'ikev2' && app.serversAllowed" type="button" data-action="app-release" @click="releasing = { protocol: group.key, host: server.hostname }">{{ t('as_release') }}</button>
                <button type="button" data-action="app-remove" @click="removing = { protocol: group.key, index, host: server.hostname }">{{ t('as_remove') }}</button>
                <button v-if="group.key === 'l2tp'" type="button" data-action="app-psk" :disabled="!isPublished(server.hostname)" :title="isPublished(server.hostname) ? '' : t('as_pskPublishFirst')"
                        @click="pskEdit = { host: server.hostname, value: '', shown: false, busy: false, problem: '' }">🔑 {{ t('as_psk') }}</button>
              </span>
              <span v-if="group.key === 'l2tp'" class="badge" :class="{ ok: pskKind(server.hostname) !== 'missing', bad: pskKind(server.hostname) === 'missing' }" :data-psk="pskKind(server.hostname)">{{ t('as_psk_' + pskKind(server.hostname)) }}</span>
              <form v-if="pskEdit && pskEdit.host === server.hostname" class="row grow" novalidate data-form="app-psk" @submit.prevent="savePsk(false)">
                <input v-model="pskEdit.value" :type="pskEdit.shown ? 'text' : 'password'" class="tech grow" dir="ltr" maxlength="128" autocomplete="new-password"
                       :placeholder="pskHosts.has(server.hostname) ? t('as_pskKeep') : t('as_pskNew')" :aria-label="t('as_psk')" data-field="app-psk" />
                <button type="button" @click="showPsk">{{ pskEdit.shown ? t('as_pskHide') : t('as_pskShow') }}</button>
                <button v-if="pskEdit.shown && pskEdit.value" type="button" @click="copyPsk">{{ t('tg_copy') }}</button>
                <button class="primary" type="submit" :disabled="pskEdit.busy || !pskEdit.value">{{ t('app_save') }}</button>
                <button v-if="pskHosts.has(server.hostname)" class="danger" type="button" :disabled="pskEdit.busy" @click="savePsk(true)">{{ t('as_pskClear') }}</button>
                <button type="button" @click="pskEdit = null">{{ t('cancel') }}</button>
              </form>
              <p v-if="pskEdit && pskEdit.host === server.hostname && pskEdit.problem" class="error srv-problem" role="alert">{{ pskEdit.problem }}</p>
            </template>
          </li>
        </ul>
        <p v-else class="muted">{{ t('as_none') }}</p>
        <form v-if="app.writable" class="row" novalidate @submit.prevent="add(group.key)">
          <input v-model="typed[group.key]" class="tech grow" dir="ltr" :placeholder="group.placeholder" :aria-label="t('as_subdomain')" autocomplete="off" :data-field="'app-add-' + group.key"
                 :disabled="serversOf(rows, group.key).length >= MAX_SERVERS" />
          <button class="primary" type="submit" :data-action="'app-add-' + group.key">{{ t('as_add') }}</button>
        </form>
        <p v-if="problem[group.key]" class="error" role="alert">{{ t('as_err_' + problem[group.key]) }}</p>
    </section>

    <section class="panel stack" data-form="app-servers-openvpn">
      <h2>OpenVPN<span v-if="openvpnEntry" class="hint"> · {{ remotes.length }}</span></h2>
      <p class="hint">{{ t('app_ovReadOnly') }}</p>
      <ul v-if="remotes.length" class="srv-list">
        <li v-for="(row, index) in remotes" :key="row.id || row.hostname + row.port + row.transport + index" class="srv-row">
          <span class="tech srv-host">{{ row.hostname }}</span><span class="hint tech">{{ row.port }} · {{ String(row.transport).toUpperCase() }}</span>
        </li>
      </ul>
      <p v-else class="muted">{{ t('app_ovNoProfile') }}</p>
      <div class="row"><button type="button" data-action="app-open-openvpn" @click="emit('open-tab', 'openvpn')">{{ t('app_manageProfile') }}</button></div>
    </section>

    <section v-if="others.length" class="panel stack" data-form="app-servers-other">
      <h2>{{ t('app_otherTitle') }}</h2>
      <p class="hint">{{ t('app_otherHint') }}</p>
      <ul class="srv-list">
        <li v-for="item in others" :key="item.id" class="srv-row">
          <span class="srv-host">{{ item.label || item.protocol.toUpperCase() }}</span><span v-if="item.hostname" class="tech hint">{{ item.hostname }}</span>
          <span class="badge" :class="item.enabled ? 'ok' : 'bad'">{{ item.enabled ? t('as_on') : t('as_off') }}</span>
        </li>
      </ul>
    </section>

    <ConfirmDialog v-if="releasing" :title="t('as_release')" :confirm-label="t('as_release')" :danger="false" @cancel="releasing = null" @confirm="confirmRelease">
      {{ t('as_release') }}: {{ releasing.host }}
    </ConfirmDialog>
    <ConfirmDialog v-if="removing" :title="t('as_remove')" :confirm-label="t('as_remove')" @cancel="removing = null" @confirm="confirmRemove">
      {{ t('as_confirmRemove').replace('{name}', removing.host) }}
    </ConfirmDialog>
  </div>
</template>

<style scoped>
.srv-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 0; border: 1px solid var(--line); border-radius: var(--radius-sm); }
.srv-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; padding: 8px 12px; border-block-end: 1px solid var(--line); }
.srv-row:last-child { border-block-end: 0; }
.srv-host { flex: 1 1 200px; min-width: 0; overflow-wrap: anywhere; }
.srv-actions { display: inline-flex; flex-wrap: wrap; gap: 6px; margin-inline-start: auto; }
.srv-problem { flex-basis: 100%; margin: 0; }
.st-new, .st-changed { background: var(--warn-bg); color: var(--warn); }
.st-published { background: var(--surface-3); color: var(--ink-2); }
.weight { width: 5.5rem; }
@media (max-width: 640px) { .srv-actions { margin-inline-start: 0; width: 100%; } }

.tab-root { grid-template-columns: minmax(0, 1fr); }
</style>
