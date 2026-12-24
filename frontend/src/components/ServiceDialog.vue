<script setup>
// The customer's own details for one service family, in a compact popup that opens from the Customers page (nothing leaves that page): Classic VPN (account and servers),
// WireGuard (the existing configuration and QR for each server) and Sanaei / Proxy (the existing links, QR and subscription). It only READS what already exists: opening
// it never creates a peer, key, UUID, password or subscription. The data is kept in memory for this dialog only and dropped when it closes.
import { computed, onBeforeUnmount, onMounted, reactive, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { notify } from "../notify"
import { engineLabel } from "../services"
import Modal from "./Modal.vue"
import StatusPill from "./StatusPill.vue"

const props = defineProps({ customer: { type: Object, required: true }, service: { type: String, required: true }, compact: { type: Boolean, default: false } })       // compact: the title already names the customer
const emit = defineEmits(["close"])
const data = ref(null)
const failed = ref("")
const loading = ref(true)
const chosen = reactive({})            // peer id -> index of the server profile shown
const qrOpen = reactive({})            // assignment id -> QR shown

const title = computed(() => props.customer.username + " · " + t({ classic_vpn: "svc_classic", wireguard: "svc_wireguard", proxy: "svcd_proxyTitle" }[props.service]))
const subscriptionUrl = computed(() => (data.value?.subscription_path ? location.origin + data.value.subscription_path : ""))
const panels = computed(() => {
  const by = new Map()
  for (const item of data.value?.items || []) {
    if (!by.has(item.panel)) by.set(item.panel, [])
    by.get(item.panel).push(item)
  }
  return [...by.entries()].map(([name, items]) => ({ name, items }))
})
const profileOf = (peer) => peer.profiles[chosen[peer.peer_id] ?? 0] || null
const why = (code) => (code ? errorText(code) : "")

async function copy(text, done) {
  try {
    await navigator.clipboard.writeText(text)
  } catch {
    const box = document.createElement("textarea")
    box.value = text
    document.body.appendChild(box)
    box.select()
    document.execCommand("copy")
    box.remove()
  }
  notify(done)
}
// A file comes from the server through its own permission (`customers.config.download`), not from the text already on screen: viewing a configuration is not the same as being given the file.
async function download(kind, ref = "", index = 0) {
  const query = new URLSearchParams({ kind, ref, index: String(index) })
  const response = await fetch("/api/customers/" + props.customer.id + "/config-file?" + query, { headers: { authorization: "Bearer " + localStorage.getItem("ng-token") } })
  if (!response.ok) {
    const body = await response.json().catch(() => ({}))
    return notify(errorText(body.detail || "request_failed"), "error")
  }
  const disposition = response.headers.get("content-disposition") || ""
  const name = (/filename="([^"]+)"/.exec(disposition) || [])[1] || props.customer.username + (kind === "wireguard" ? ".conf" : ".ovpn")
  const link = document.createElement("a")
  link.href = URL.createObjectURL(await response.blob())
  link.download = name
  link.click()
  URL.revokeObjectURL(link.href)
}

onMounted(async () => {
  try {
    data.value = await api("/api/customers/" + props.customer.id + "/service-details/" + props.service)
    for (const peer of data.value.items || []) if (peer.peer_id) chosen[peer.peer_id] = 0         // the first server is shown until another is picked
  } catch (exc) { failed.value = errorText(exc.message) } finally { loading.value = false }
})
onBeforeUnmount(() => { data.value = null })            // the secrets never outlive the dialog
// L2TP and SSTP: the two servers THIS customer was given (what their own page shows); every other protocol lists what is published
const rowsOf = (item) => (item.assigned && item.assigned.length ? item.assigned.map((s) => ({ host: s.host, port: item.port, transport: "" })) : item.addresses)
</script>

<template>
  <Modal :title="title" @close="emit('close')">
    <p v-if="loading" class="muted">{{ t('loading') }}</p>
    <p v-else-if="failed" class="error" role="alert" data-step="popup-error">{{ failed }}</p>
    <template v-else-if="data">
      <dl v-if="!compact" class="facts" data-step="popup-customer">
        <dt>{{ t('username') }}</dt><dd><b class="tech" data-field="username">{{ data.customer.username }}</b></dd>
        <dt>{{ t('homeIsp') }}</dt><dd>{{ data.customer.isp }}</dd>
        <dt>{{ t('group') }}</dt><dd>{{ data.customer.group }}</dd>
      </dl>

      <!-- Classic VPN -->
      <template v-if="service === 'classic_vpn'">
        <dl class="facts">
          <dt>{{ t('password') }}</dt>
          <dd><template v-if="data.password_hidden"><span class="muted" data-field="password-hidden">{{ t('svcd_passwordHidden') }}</span></template>
            <template v-else-if="data.password_available"><b class="tech" data-field="password">{{ data.password }}</b> <button class="quiet" type="button" data-action="copy-password" @click="copy(data.password, t('svcd_copied'))">{{ t('svcd_copy') }}</button></template>
            <span v-else class="muted" data-field="password">{{ t('cu_pwUnavailable') }}</span></dd>
          <dt>{{ t('svcd_protocols') }}</dt><dd><span class="chips"><span v-for="p in data.protocols" :key="p" class="chip">{{ engineLabel(p) }}</span><span v-if="!data.protocols.length" class="muted">{{ t('svcd_notEnabled') }}</span></span></dd>
        </dl>
        <table v-if="data.items.length" class="list dense" data-table="classic-servers">
          <thead><tr><th>{{ t('svcd_service') }}</th><th>{{ t('svcd_server') }}</th><th>{{ t('svcd_port') }}</th></tr></thead>
          <tbody>
            <template v-for="item in data.items" :key="item.id">
              <tr v-for="(a, i) in rowsOf(item)" :key="item.id + i">
                <td>{{ item.label || engineLabel(item.protocol) }} <span class="muted">{{ engineLabel(item.protocol) }}</span></td>
                <td><bdi class="tech">{{ a.host }}</bdi></td><td><bdi>{{ a.port || "—" }}<span v-if="a.transport" class="muted"> / {{ a.transport }}</span></bdi></td>
              </tr>
            </template>
          </tbody>
        </table>
        <p v-else-if="data.protocols.length" class="muted">{{ t('svcd_noServers') }}</p>
        <section v-for="item in data.items" :key="'how-' + item.id" class="stack" :data-how="item.protocol">
          <b>{{ t('svcd_manual') }} · {{ engineLabel(item.protocol) }}</b>
          <p class="hint">{{ t('svcd_' + item.steps) }}</p>
          <div v-if="item.profile" class="row">
            <button v-if="data.can.download" type="button" data-action="download-ovpn" @click="download('openvpn')">{{ t('svcd_downloadOvpn') }}</button>
            <span v-else class="muted" data-step="no-download">{{ t('svcd_noDownload') }}</span>
          </div>
        </section>
        <p v-if="data.items.length" class="hint" data-step="no-qr">{{ t('svcd_noQr') }}</p>
      </template>

      <!-- WireGuard -->
      <template v-else-if="service === 'wireguard'">
        <p v-if="!data.items.length" class="muted" data-step="popup-empty">{{ t('svcd_wgNone') }}</p>
        <section v-for="peer in data.items" :key="peer.peer_id" class="stack" data-section="wg-peer">
          <p v-if="peer.status !== 'ok'" class="error" role="alert"><b>{{ t('svcd_unavailable') }}</b> · {{ why(peer.reason) }}</p>
          <template v-else>
            <label v-if="peer.profiles.length > 1" class="field"><span>{{ t('svcd_chooseServer') }}</span>
              <select v-model.number="chosen[peer.peer_id]" data-field="server"><option v-for="(p, i) in peer.profiles" :key="p.name" :value="i">{{ p.name }}</option></select></label>
            <dl v-if="profileOf(peer)" class="facts">
              <dt>{{ t('svcd_wgGroup') }}</dt><dd>{{ peer.group }}</dd>
              <dt>{{ t('svcd_server') }}</dt><dd>{{ profileOf(peer).name }} <StatusPill :state="profileOf(peer).state === 'enabled' ? 'ok' : 'pending'" :label="profileOf(peer).state" /></dd>
              <dt>{{ t('svcd_endpoint') }}</dt><dd><bdi class="tech" data-field="endpoint">{{ profileOf(peer).endpoint }}</bdi></dd>
              <dt>{{ t('svcd_ip') }}</dt><dd><bdi class="tech" data-field="address">{{ peer.address }}</bdi></dd>
            </dl>
            <div v-if="profileOf(peer)" class="wg-popup">
              <textarea readonly rows="9" class="tech" dir="ltr" data-field="config" :value="profileOf(peer).config" :aria-label="t('svcd_config')" style="width: 100%" />
              <img v-if="profileOf(peer).qr_png_base64" class="qr" data-field="qr" :alt="t('svcd_qr')" :src="'data:image/png;base64,' + profileOf(peer).qr_png_base64" width="200" height="200" />
              <div class="row">
                <button class="primary" type="button" data-action="copy-config" @click="copy(profileOf(peer).config, t('svcd_copied'))">{{ t('svcd_copyConfig') }}</button>
                <button v-if="data.can.download" type="button" data-action="download-conf" @click="download('wireguard', peer.peer_id, chosen[peer.peer_id] ?? 0)">{{ t('svcd_download') }}</button>
                <span v-else class="muted" data-step="no-download">{{ t('svcd_noDownload') }}</span>
              </div>
            </div>
          </template>
        </section>
      </template>

      <!-- Sanaei / Proxy -->
      <template v-else>
        <p v-if="!data.items.length" class="muted" data-step="popup-empty">{{ t('svcd_proxyNone') }}</p>
        <section v-if="data.items.length" class="stack" data-section="subscription">
          <h3>{{ t('svcd_subscription') }}</h3>
          <template v-if="subscriptionUrl">
            <input readonly class="tech" data-field="subscription" :value="subscriptionUrl" style="width: 100%" />
            <div class="row"><button type="button" data-action="copy-subscription" @click="copy(subscriptionUrl, t('svcd_copied'))">{{ t('svcd_copySub') }}</button></div>
          </template>
          <p v-else class="muted" data-step="no-subscription">{{ t('svcd_noSub') }}</p>
        </section>
        <section v-for="panel in panels" :key="panel.name" class="stack" data-section="proxy-panel">
          <h3>{{ t('svcd_panel') }}: {{ panel.name }}</h3>
          <div v-for="item in panel.items" :key="item.assignment_id" class="proxy-row" :data-protocol="item.protocol">
            <div class="row"><b>{{ engineLabel(item.protocol) }}</b>
              <StatusPill :state="item.link ? 'ok' : 'failed'" :label="item.link ? t('svcd_ready') : t('svcd_unavailable')" />
              <span v-if="!item.link" class="muted">{{ item.state }} · {{ why(item.reason) || item.sync }}</span></div>
            <template v-if="item.link">
              <input readonly class="tech" data-field="link" :value="item.link" style="width: 100%" />
              <div class="row">
                <button type="button" data-action="copy-link" @click="copy(item.link, t('svcd_copied'))">{{ t('svcd_copyLink') }}</button>
                <button v-if="item.qr_png_base64" type="button" class="quiet" data-action="toggle-qr" @click="qrOpen[item.assignment_id] = !qrOpen[item.assignment_id]">{{ t('svcd_qr') }}</button>
              </div>
              <img v-if="qrOpen[item.assignment_id] && item.qr_png_base64" class="qr" data-field="qr" :alt="t('svcd_qr')" :src="'data:image/png;base64,' + item.qr_png_base64" width="200" height="200" />
            </template>
          </div>
        </section>
      </template>
    </template>
  </Modal>
</template>

<style scoped>
.facts { display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; margin: 0; }
.facts dt { color: var(--ink-3, #8b93a1); }
.facts dd { margin: 0; overflow-wrap: anywhere; }
.qr { background: #fff; padding: 6px; border-radius: 6px; align-self: flex-start; }
.proxy-row { display: flex; flex-direction: column; gap: 6px; padding: 8px 0; border-block-end: 1px solid var(--line, #30363d); }
.wg-popup { display: flex; flex-direction: column; gap: 8px; }
@media (max-width: 640px) { .facts { grid-template-columns: 1fr; } }
</style>
