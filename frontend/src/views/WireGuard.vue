<script setup>
import { onDataChanged } from "../changes"
import { formatStamp } from "../format"
// WireGuard, the simple way. Three parts: the MikroTik servers (Add -> Test -> Prepare -> Ready), the groups they belong to, and the customers' configurations.
// A router is added with four values; AccountingPlus detects, generates and reuses everything else. Technical detail lives in the collapsed "Advanced and diagnostics" part.
import { computed, onMounted, reactive, ref } from "vue"
import { RouterLink } from "vue-router"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { wgProblem, ws } from "../wgSimple"
import { can, isOwner, loadMe, post } from "../manage"
import Modal from "../components/Modal.vue"
import ConfirmDialog from "../components/ConfirmDialog.vue"
import Icon from "../components/Icon.vue"
import StatusPill from "../components/StatusPill.vue"
import WgAddCustomer from "../components/WgAddCustomer.vue"
import WgConfigDialog from "../components/WgConfigDialog.vue"
import WgPrepareDialog from "../components/WgPrepareDialog.vue"
import WgBootstrap from "../components/WgBootstrap.vue"
import WgServerDialog from "../components/WgServerDialog.vue"
import { bestHandshake, bytesText, handshakeText, holding, placementState, shortKey, usageOf, wp } from "../wgPeers"

const servers = ref([])
const groups = ref([])
const peers = ref([])
const loaded = ref(false)
const error = ref("")
const notice = ref("")
const busy = ref(false)
const dialog = ref(null)            // { kind: server | bootstrap | prepare | customer | config | group | confirm, ... }
const groupEdit = ref(null)
const dnsReport = reactive({})
const split = (value) => value.split(",").map((v) => v.trim()).filter(Boolean)
const owner = computed(() => isOwner())
const canAdd = computed(() => owner.value)                                  // routers are the Owner's (the server refuses anyone else)
const canGroup = computed(() => owner.value || can("wireguard.create"))
const canEditGroup = computed(() => owner.value || can("wireguard.edit"))
const canDeleteGroup = computed(() => owner.value || can("wireguard.delete"))
const canPeers = computed(() => owner.value || can("wireguard.peers"))
const groupName = (id) => groups.value.find((g) => g.id === id)?.name || ""

async function load() {
  error.value = ""
  try {
    servers.value = (await api("/api/wireguard/mikrotiks")).items
    groups.value = (await api("/api/wireguard/groups")).items
    peers.value = (await api("/api/wireguard/peers")).items
  } catch (exc) { error.value = wgProblem(exc.message) || errorText(exc.message) } finally { loaded.value = true }
}
onMounted(async () => { await loadMe(); await load() })
onDataChanged(["/api/wireguard"], load)

async function run(work) {
  if (busy.value) return
  busy.value = true
  error.value = ""
  notice.value = ""
  try { await work() } catch (exc) { error.value = wgProblem(exc.message) || errorText(exc.message) } finally { busy.value = false; await load() }
}

// ---- servers
const connectionState = (s) => (s.connection === "connected" ? "connected" : s.connection === "unreachable" ? "unreachable" : s.connection === "needs_setup" ? "warning" : "unknown")
const readyState = (s) => ({ ready: "ready", blocked: "blocked", needs_sync: "needs_sync", unsupported: "failed", disabled: "disabled" }[s.readiness] || "unknown")
const canPrepare = (s) => s.connection === "connected" && s.member && !["unsupported", "disabled"].includes(s.readiness)
const problem = (s) => {
  if (s.connection === "not_configured" || s.connection === "needs_setup") return wgProblem(s.explain)
  if (s.connection === "unreachable" || s.last_error) return wgProblem(s.last_error || s.explain)
  if (s.readiness === "unsupported") return wgProblem("routeros_unsupported")
  if (s.readiness === "blocked" && s.blocked) return wgProblem(s.blocked.code)
  if (s.readiness === "needs_sync") return ws("needsSync")
  return ""
}
// Add & Configure is one continuous flow: the router is saved and tested, then (if api-ssl has no certificate yet) the Owner's explicit one-time certificate setup, then the WireGuard plan with its
// single confirmation. Each step opens the next by itself; any of them can be cancelled and resumed later from the row's buttons.
function openFor(kind, id, extra = {}) {
  const server = servers.value.find((s) => s.id === id)
  if (server) dialog.value = { kind, server, ...extra }
}
function serverDone(info) {
  dialog.value = null
  notice.value = info?.message || ""
  load().then(() => {
    if (info?.bootstrapFor) openFor("bootstrap", info.bootstrapFor, { thenPrepare: !!info.thenPrepare })
    else if (info?.prepareFor) openFor("prepare", info.prepareFor)
  })
}
function bootstrapDone() {
  const next = dialog.value?.thenPrepare ? dialog.value.server?.id : ""
  dialog.value = null
  load().then(() => { if (next) openFor("prepare", next) })
}
const testServer = (s) => run(async () => {
  const r = await post(`/api/wireguard/mikrotiks/${s.id}/test`)
  if (r.status === "CONNECTED") notice.value = ws("connectedOk", { version: r.routeros_version, identity: r.identity })
  else if (r.status === "UNSUPPORTED") notice.value = ws("notRouterOs7", { version: r.routeros_version })
  else if (r.status === "NEEDS_BOOTSTRAP") dialog.value = { kind: "bootstrap", server: s }
  else error.value = wgProblem(r.error)
})
const assignGroup = (s, event) => run(async () => { if (event.target.value) await post(`/api/wireguard/mikrotiks/${s.id}/group`, { group_id: event.target.value }) })

// ---- groups
const syncState = (g) => ({ ready: "ready", needs_sync: "needs_sync", needs_endpoint: "warning", disabled: "disabled" }[g.status] || "unknown")
const syncLabel = (g) => ({ ready: ws("syncReady"), needs_sync: ws("syncNeeds"), needs_endpoint: ws("syncEndpoint"), disabled: ws("syncDisabled") }[g.status] || g.status)
const syncGroup = (g) => run(async () => {
  const r = await post(`/api/wireguard/groups/${g.id}/sync`)
  const failed = (r.servers || []).filter((x) => x.ok === false)
  if (failed.length) error.value = wgProblem(failed[0].error)
  else notice.value = ws("synced")
})
const newGroup = reactive({ name: "", endpoint_domain: "" })
const createGroup = () => run(async () => {
  await post("/api/wireguard/groups", { name: newGroup.name.trim(), subnet: null, listen_port: 51820, server_ids: [], endpoint_domain: newGroup.endpoint_domain.trim() })
  dialog.value = null
  Object.assign(newGroup, { name: "", endpoint_domain: "" })
})
function editGroup(group) {
  groupEdit.value = { id: group.id, name: group.name, endpoint_domain: group.endpoint_domain,
    dnsText: group.dns.join(", "), allowedText: group.allowed_ips.join(", "), enabled: group.enabled }
  dialog.value = { kind: "group-edit" }
}
const saveGroup = () => run(async () => {
  const edit = groupEdit.value
  await post(`/api/wireguard/groups/${edit.id}`, { name: edit.name.trim(), endpoint_domain: edit.endpoint_domain,
    dns: split(edit.dnsText), allowed_ips: split(edit.allowedText), enabled: edit.enabled })
  dialog.value = null
  notice.value = ws("saved")
})
const inspectGroup = (group) => run(async () => {
  const plan = await api(`/api/wireguard/groups/${group.id}/delete-plan`)
  dialog.value = { kind: "group-delete", group, plan }
})
const deleteGroup = () => run(async () => {
  const { group } = dialog.value
  await post(`/api/wireguard/groups/${group.id}/delete`, { confirm: true })
  dialog.value = null
  notice.value = ws("groupDeleted")
})
const dnsCheck = (g) => run(async () => { dnsReport[g.id] = await post(`/api/wireguard/groups/${g.id}/dns-check`) })

// ---- customers
const peerState = (p) => ({ enabled: "enabled", disabled: "disabled", expired: "expired", suspended: "warning" }[p.status] || "unknown")
const peerLabel = (p) => ws("p_" + p.status)
const routersHold = holding
const open = reactive({})                                   // peer id -> the details row is shown
const copiedKey = ref("")
const routerName = (id) => servers.value.find((s) => s.id === id)?.name || id.slice(0, 8)
async function copyKey(p) {
  try { await navigator.clipboard.writeText(p.public_key); copiedKey.value = p.id; setTimeout(() => { if (copiedKey.value === p.id) copiedKey.value = "" }, 1500) } catch { /* the key is selectable in the row */ }
}
const setEnabled = (p, enabled) => run(async () => {
  const r = await post(`/api/wireguard/peers/${p.id}`, { enabled })
  const failed = (r.sync?.servers || []).filter((x) => x.ok === false)
  if (failed.length) error.value = wgProblem(failed[0].error)
})
const removePeer = (p) => run(async () => { await post(`/api/wireguard/peers/${p.id}/remove`); dialog.value = null })

// ---- advanced
const undoServer = (s) => run(async () => {
  const r = await post(`/api/wireguard/mikrotiks/${s.id}/prepare/undo`, { confirm: true })
  if (r.status === "UNDONE") notice.value = ws("undone")
  else error.value = wgProblem(r.error || "owned_object_changed")
  dialog.value = null
})
const deleteEntry = (s) => run(async () => { await post(`/api/wireguard/mikrotiks/${s.id}/delete`, { confirm: true }); dialog.value = null })
const retire = (s) => run(async () => { await post(`/api/wireguard/groups/${s.group_id}/members/${s.id}/detach`); dialog.value = null })
const when = (iso) => formatStamp(iso)
</script>

<template>
  <div class="page" data-page="wireguard">
    <div class="toolbar">
      <span class="spacer" />
      <button v-if="canAdd" type="button" class="primary" data-action="wg-add-server" @click="dialog = { kind: 'server' }"><Icon name="plus" :size="14" />{{ ws('addServer') }}</button>
    </div>
    <p v-if="error" class="error" role="alert" data-block="wg-page-error"><Icon name="alert" :size="16" />{{ error }}</p>
    <p v-if="notice" class="ok" role="status" data-block="wg-page-notice"><Icon name="check" :size="16" />{{ notice }}</p>

    <!-- A. servers -->
    <section class="card" data-section="wg-servers">
      <h2 class="card-head"><Icon name="router" :size="16" />{{ ws('servers') }}</h2>
      <p v-if="loaded && !servers.length" class="hint" data-block="wg-no-servers">{{ ws('none') }}</p>
      <div v-else class="table-wrap sx-cq">
        <table class="list wg-stack" data-table="wg-servers">
          <thead><tr><th>{{ ws('name') }}</th><th>{{ ws('address') }}</th><th>{{ ws('group') }}</th><th>{{ ws('connection') }}</th><th>{{ ws('wireguard') }}</th><th>{{ ws('managed') }}</th><th>{{ ws('actions') }}</th></tr></thead>
          <tbody>
            <template v-for="s in servers" :key="s.id">
              <tr :data-server="s.name">
                <td class="fold" :data-label="ws('name')">{{ s.name }}</td>
                <td class="tech" :data-label="ws('address')"><bdi>{{ s.host ? s.host + ':' + s.port : '—' }}</bdi></td>
                <td class="fold" :data-label="ws('group')">
                  <select v-if="!s.member && groups.length && canAdd" :disabled="busy" data-field="wg-row-group" @change="assignGroup(s, $event)"><option value="">{{ ws('assignGroup') }}</option><option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option></select>
                  <span v-else>{{ s.group_name || ws('noGroup') }}</span>
                </td>
                <td :data-label="ws('connection')"><StatusPill :state="connectionState(s)" :label="ws('c_' + s.connection)" /></td>
                <td :data-label="ws('wireguard')"><StatusPill :state="readyState(s)" :label="ws('r_' + s.readiness)" /></td>
                <td :data-label="ws('managed')">{{ s.peers_synced }}/{{ s.peers }}</td>
                <td class="actions"><div class="wg-actions">
                  <button v-if="canAdd && s.connection === 'needs_setup'" type="button" class="primary" data-action="wg-bootstrap" @click="dialog = { kind: 'bootstrap', server: s }">{{ ws('bootstrapButton') }}</button>
                  <button v-if="s.connection !== 'not_configured' && s.connection !== 'needs_setup'" type="button" :disabled="busy" data-action="wg-test" @click="testServer(s)">{{ ws('test') }}</button>
                  <button v-if="canAdd && canPrepare(s)" type="button" :class="{ primary: s.readiness !== 'ready' }" data-action="wg-prepare" @click="dialog = { kind: 'prepare', server: s }">{{ s.readiness === 'ready' ? ws('prepareAgain') : ws('prepare') }}</button>
                  <button v-if="canAdd" type="button" :class="{ primary: s.connection === 'not_configured' }" data-action="wg-edit" @click="dialog = { kind: 'server', server: s }">{{ ws('edit') }}</button>
                </div></td>
              </tr>
              <tr v-if="problem(s)" class="wg-explain"><td colspan="7" :data-explain="s.name"><Icon name="info" :size="14" /> {{ problem(s) }}</td></tr>
            </template>
          </tbody>
        </table>
      </div>
    </section>

    <!-- B. groups -->
    <section class="card" data-section="wg-groups">
      <h2 class="card-head"><Icon name="group" :size="16" />{{ ws('groups') }}<span class="spacer" /><button v-if="canGroup" type="button" data-action="wg-new-group" @click="dialog = { kind: 'group' }"><Icon name="plus" :size="14" />{{ ws('newGroup') }}</button></h2>
      <p v-if="loaded && !groups.length" class="hint" data-block="wg-no-groups">{{ ws('groupAuto') }}</p>
      <div v-else class="table-wrap sx-cq">
        <table class="list wg-stack" data-table="wg-groups">
          <thead><tr><th>{{ ws('groupName') }}</th><th>{{ ws('groupServers') }}</th><th>{{ ws('groupCustomers') }}</th><th>{{ ws('groupSync') }}</th><th>{{ ws('actions') }}</th></tr></thead>
          <tbody>
            <tr v-for="g in groups" :key="g.id" :data-group="g.name">
              <td class="fold" :data-label="ws('groupName')">{{ g.name }}</td>
              <td :data-label="ws('groupServers')"><span v-if="!g.members.length" class="hint">{{ ws('noRouters') }}</span><span v-else class="chips"><span v-for="m in g.members.filter((x) => x.active)" :key="m.server_id" class="chip">{{ m.name }}</span></span></td>
              <td :data-label="ws('groupCustomers')">{{ g.peer_count }}</td>
              <td :data-label="ws('groupSync')"><StatusPill :state="syncState(g)" :label="syncLabel(g)" /> <span v-if="g.servers_total" class="hint">{{ g.servers_ready }}/{{ g.servers_total }}</span></td>
              <td class="actions"><div class="wg-actions">
                <button v-if="canEditGroup" type="button" :disabled="busy" data-action="wg-group-edit" @click="editGroup(g)">{{ ws('edit') }}</button>
                <button v-if="canDeleteGroup" type="button" :disabled="busy" data-action="wg-group-delete" @click="inspectGroup(g)">{{ ws('deleteGroup') }}</button>
                <button v-if="g.servers_total" type="button" :disabled="busy" data-action="wg-sync" @click="syncGroup(g)"><Icon name="refresh" :size="14" />{{ ws('syncNow') }}</button>
              </div></td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- C. customers -->
    <section class="card" data-section="wg-peers">
      <h2 class="card-head"><Icon name="users" :size="16" />{{ ws('peers') }}<span class="spacer" /><button v-if="canPeers && groups.length" type="button" data-action="wg-add-customer" @click="dialog = { kind: 'customer' }"><Icon name="plus" :size="14" />{{ ws('addCustomer') }}</button></h2>
      <p v-if="loaded && !peers.length" class="hint" data-block="wg-no-peers">{{ ws('noCustomers') }}</p>
      <p v-else class="hint" data-block="wg-peers-summary">{{ peers.length }} · <RouterLink :to="{ path: '/users', query: { service: 'wireguard' } }" data-action="wg-customers-link">{{ ws('seeCustomers') }}</RouterLink></p>
      <details v-if="peers.length" class="wg-peer-list" data-section="wg-peer-list">
        <summary>{{ ws('peerList') }}</summary>
        <div class="table-wrap sx-cq">
        <table class="list wg-stack" data-table="wg-peers">
          <thead><tr><th>{{ ws('username') }}</th><th>{{ ws('group') }}</th><th>{{ ws('status') }}</th><th>{{ wp('address') }}</th><th>{{ wp('handshake') }}</th><th>{{ wp('usage') }}</th><th>{{ ws('routersHold') }}</th><th>{{ ws('actions') }}</th></tr></thead>
          <tbody>
            <template v-for="p in peers" :key="p.id">
            <tr :data-peer="p.username">
              <td class="fold" :data-label="ws('username')">{{ p.username }}</td><td class="fold" :data-label="ws('group')">{{ p.group_name }}</td>
              <td :data-label="ws('status')"><StatusPill :state="peerState(p)" :label="peerLabel(p)" /></td>
              <td class="tech" :data-label="wp('address')" data-field="peer-address"><bdi>{{ p.tunnel_address || '—' }}</bdi></td>
              <td :data-label="wp('handshake')" data-field="peer-handshake">{{ handshakeText(bestHandshake(p)) }}</td>
              <td :data-label="wp('usage')" data-field="peer-usage"><bdi>{{ bytesText(usageOf(p).rx + usageOf(p).tx) }}</bdi></td>
              <td :data-label="ws('routersHold')">{{ routersHold(p) }}</td>
              <td class="actions"><div class="wg-actions">
                <button type="button" data-action="wg-peer-details" :aria-expanded="!!open[p.id]" @click="open[p.id] = !open[p.id]">{{ open[p.id] ? wp('detailsHide') : wp('detailsShow') }}</button>
                <button v-if="owner" type="button" data-action="wg-config" :disabled="p.status !== 'enabled'" @click="dialog = { kind: 'config', peer: p }">{{ ws('config') }}</button>
                <button v-if="canPeers && p.enabled" type="button" :disabled="busy" data-action="wg-disable" @click="setEnabled(p, false)">{{ ws('disable') }}</button>
                <button v-if="canPeers && !p.enabled" type="button" :disabled="busy" data-action="wg-enable" @click="setEnabled(p, true)">{{ ws('enable') }}</button>
                <button v-if="canPeers" type="button" class="danger" :disabled="busy" data-action="wg-remove" @click="dialog = { kind: 'confirm', text: ws('removeConfirm'), label: ws('remove'), run: () => removePeer(p) }">{{ ws('remove') }}</button>
              </div></td>
            </tr>
            <tr v-if="open[p.id]" class="wg-peer-detail" :data-peer-detail="p.username"><td colspan="8">
              <div class="wg-peer-facts">
                <div><span class="hint">{{ wp('publicKey') }}</span> <code class="tech" dir="ltr" data-field="peer-key" :title="p.public_key">{{ shortKey(p.public_key) }}</code> <button type="button" class="quiet" data-action="wg-copy-key" @click="copyKey(p)">{{ copiedKey === p.id ? wp('copiedKey') : wp('copyKey') }}</button></div>
                <div><span class="hint">{{ wp('expires') }}</span> <bdi data-field="peer-expires">{{ p.expires_at ? when(p.expires_at) : wp('noExpiry') }}</bdi></div>
                <div v-if="p.customer_id"><RouterLink :to="'/users/' + p.customer_id" data-action="wg-customer-page">{{ wp('customer') }}</RouterLink></div>
              </div>
              <div class="table-wrap"><table class="list dense" data-table="wg-peer-routers">
                <thead><tr><th>{{ wp('router') }}</th><th>{{ wp('state') }}</th><th>{{ wp('handshake') }}</th><th>{{ wp('usage') }}</th><th>{{ wp('drift') }}</th><th>{{ wp('observed') }}</th></tr></thead>
                <tbody><tr v-for="pl in p.placements" :key="pl.server_id" :data-placement="routerName(pl.server_id)">
                  <td>{{ routerName(pl.server_id) }}</td>
                  <td><StatusPill :state="placementState(pl).pill" :label="wp(placementState(pl).word)" /><div v-if="pl.last_error" class="error" data-field="placement-error">{{ wgProblem(pl.last_error) }}</div></td>
                  <td data-field="placement-handshake">{{ handshakeText(pl.handshake_seconds) }}</td>
                  <td><bdi>{{ wp('in', { n: bytesText(pl.rx_bytes) }) }} · {{ wp('out', { n: bytesText(pl.tx_bytes) }) }}</bdi></td>
                  <td>{{ pl.drift ? wp('yes') : wp('no') }}</td>
                  <td><bdi>{{ pl.observed_at ? when(pl.observed_at) : wp('never') }}</bdi></td>
                </tr></tbody>
              </table></div>
              <p class="hint">{{ wp('usageNote') }}</p>
            </td></tr>
            </template>
          </tbody>
        </table>
      </div>
      </details>
    </section>

    <!-- D. advanced and diagnostics (optional, collapsed) -->
    <details class="card wg-advanced" data-section="wg-advanced">
      <summary>{{ ws('advanced') }}</summary>
      <p class="hint">{{ ws('advancedHint') }}</p>
      <div v-for="s in servers" :key="s.id" class="wg-adv-block" :data-advanced="s.name">
        <h3>{{ s.name }}</h3>
        <table class="view">
          <tbody>
            <tr><th>{{ ws('identity') }}</th><td>{{ s.identity || '—' }}</td></tr>
            <tr><th>{{ ws('version') }}</th><td class="tech">{{ s.routeros_version || '—' }}</td></tr>
            <tr><th>{{ ws('lastCheck') }}</th><td>{{ when(s.last_check?.at) }}</td></tr>
            <tr v-if="s.egress_summary"><th>{{ ws('egressDetails') }}</th>
              <td><div>{{ ws('pattern') }}: <bdi class="tech">{{ s.egress_summary.pattern }}</bdi></div>
                <div v-if="s.egress_summary.tables?.length">{{ ws('tables') }}: <bdi class="tech">{{ s.egress_summary.tables.join(', ') }}</bdi></div>
                <div v-if="s.egress_summary.interfaces?.length">{{ ws('interfaces') }}: <bdi class="tech">{{ s.egress_summary.interfaces.join(', ') }}</bdi></div>
                <div>{{ ws('trafficVerified') }}: {{ s.egress_summary.traffic_verified ? ws('yes') : ws('no') }}</div></td></tr>
            <tr v-if="s.created.length"><th>{{ ws('tagged') }}</th><td><div v-for="c in s.created" :key="c" class="tech">{{ c }}</div></td></tr>
          </tbody>
        </table>
        <div class="row">
          <button v-if="owner && s.prepared_at" type="button" class="danger" data-action="wg-undo" @click="dialog = { kind: 'confirm', text: ws('undoConfirm') + ' ' + ws('undoNote'), label: ws('undo'), run: () => undoServer(s) }">{{ ws('undo') }}</button>
          <button v-if="owner && !s.prepared_at" type="button" class="danger" data-action="wg-delete" @click="dialog = { kind: 'confirm', text: ws('deleteConfirm'), label: ws('deleteEntry'), run: () => deleteEntry(s) }">{{ ws('deleteEntry') }}</button>
          <button v-if="owner && s.member && s.group_id" type="button" data-action="wg-retire" @click="dialog = { kind: 'confirm', text: ws('retireConfirm'), label: ws('retire'), run: () => retire(s) }">{{ ws('retire') }}</button>
        </div>
      </div>
      <div v-for="g in groups" :key="g.id" class="wg-adv-block" :data-advanced-group="g.name">
        <h3>{{ g.name }} — {{ ws('groupSettings') }}</h3>
        <div class="row">
          <button type="button" :disabled="busy" data-action="wg-dns" @click="dnsCheck(g)">{{ ws('dnsCheck') }}</button>
          <span class="hint tech" dir="ltr">{{ g.subnet }} · UDP {{ g.listen_port }}</span>
        </div>
        <p v-if="dnsReport[g.id]" class="hint tech" dir="ltr" data-block="wg-dns">{{ dnsReport[g.id].status }} — {{ (dnsReport[g.id].current_ips || []).join(', ') || '—' }}</p>
      </div>
      <RouterLink v-if="owner" class="btn" to="/settings#enforcement-jobs">{{ t('ops_scopeTitle') }}</RouterLink>
    </details>

    <WgServerDialog v-if="dialog?.kind === 'server'" :server="dialog.server || null" :groups="groups" @cancel="dialog = null" @done="serverDone" />
    <WgBootstrap v-if="dialog?.kind === 'bootstrap'" :server="dialog.server" :then-prepare="!!dialog.thenPrepare" @cancel="dialog = null; load()" @done="bootstrapDone" />
    <WgPrepareDialog v-if="dialog?.kind === 'prepare'" :server="dialog.server" @cancel="dialog = null; load()" @done="dialog = null; load()" />
    <WgAddCustomer v-if="dialog?.kind === 'customer'" :groups="groups" @cancel="dialog = null" @done="(m) => { dialog = null; if (m) error = m; load() }" />
    <WgConfigDialog v-if="dialog?.kind === 'config'" :peer="dialog.peer" @close="dialog = null" />
    <ConfirmDialog v-if="dialog?.kind === 'confirm'" :title="dialog.label" :confirm-label="dialog.label" :busy="busy" @cancel="dialog = null" @confirm="dialog.run()">{{ dialog.text }}</ConfirmDialog>
    <Modal v-if="dialog?.kind === 'group-edit'" :title="ws('groupSettings')" @close="dialog = null">
      <form class="stack" data-dialog="wg-group-edit" @submit.prevent="saveGroup">
        <div class="wg-grid">
          <label class="field"><span>{{ ws('groupName') }}</span><input v-model="groupEdit.name" required maxlength="64" data-field="wg-group-name" /></label>
          <label class="field"><span>{{ ws('endpointDomain') }}</span><input v-model="groupEdit.endpoint_domain" class="tech" dir="ltr" /></label>
          <label class="field"><span>{{ ws('dns') }}</span><input v-model="groupEdit.dnsText" class="tech" dir="ltr" /></label>
          <label class="field"><span>{{ ws('allowed') }}</span><input v-model="groupEdit.allowedText" class="tech" dir="ltr" /></label>
        </div>
        <p class="hint">{{ ws('endpointHint') }}</p>
        <label class="row"><input v-model="groupEdit.enabled" type="checkbox" /> {{ ws('enabledGroup') }}</label>
        <p v-if="error" role="alert" class="error">{{ error }}</p>
        <div class="row"><button type="submit" class="primary" :disabled="busy || !groupEdit.name.trim()" data-action="wg-save-group">{{ ws('save') }}</button></div>
      </form>
    </Modal>
    <ConfirmDialog v-if="dialog?.kind === 'group-delete'" :title="ws('deleteGroup') + ' · ' + dialog.group.name"
      :confirm-label="ws('deleteGroup')" :confirm-disabled="!dialog.plan.can_delete" :busy="busy" @cancel="dialog = null" @confirm="deleteGroup">
      <p data-field="wg-group-dependencies">{{ ws('groupDependencies', dialog.plan) }}</p>
      <p v-if="dialog.plan.default_in_use" class="hint">{{ ws('groupDefaultInUse') }}</p>
      <p v-if="!dialog.plan.can_delete" class="hint">{{ ws('groupDeleteBlocked') }}</p>
      <p v-else>{{ ws('groupDeleteConfirm') }}</p>
      <p v-if="error" role="alert" class="error">{{ error }}</p>
    </ConfirmDialog>
    <Teleport v-if="dialog?.kind === 'group'" to="body">
      <div class="dialog-backdrop" @mousedown.self="dialog = null">
        <form class="dialog" role="dialog" aria-modal="true" data-dialog="wg-group" @submit.prevent="createGroup" @keydown.esc="dialog = null">
          <h2 class="dialog-title">{{ ws('newGroup') }}</h2>
          <div class="dialog-body">
            <label class="field"><span>{{ ws('groupName') }}</span><input v-model="newGroup.name" required maxlength="64" data-field="wg-group-name" /></label>
            <label class="field"><span>{{ ws('endpointDomain') }}</span><input v-model="newGroup.endpoint_domain" class="tech" dir="ltr" data-field="wg-group-domain" /></label>
            <p class="hint">{{ ws('endpointHint') }}</p>
            <p class="hint">{{ ws('groupAuto') }}</p>
          </div>
          <div class="dialog-actions"><button type="button" @click="dialog = null">{{ ws('cancel') }}</button><span class="spacer" /><button type="submit" class="primary" :disabled="busy" data-action="wg-group-create">{{ ws('save') }}</button></div>
        </form>
      </div>
    </Teleport>
  </div>
</template>

<style scoped>
.wg-explain td { background: var(--info-bg); color: var(--ink-2); font-size: 13.5px; height: auto; padding: 8px 12px; white-space: normal; line-height: 1.5; }
.wg-advanced > summary { cursor: pointer; font-weight: 600; }
.wg-adv-block { margin-block: 12px; padding-block-start: 10px; border-block-start: 1px solid var(--line); }
.wg-adv-block h3 { font-size: 14px; margin: 0 0 8px; }
.wg-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
.row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; margin-block: 8px; }
td.actions { white-space: normal; }
table.wg-stack td.fold { white-space: normal !important; overflow-wrap: anywhere; min-inline-size: 7rem; }          /* a long name folds instead of pushing the action buttons out of the table */
@container (max-width: 1200px) {
  table.wg-stack { display: block; }
  table.wg-stack thead { display: none; }
  table.wg-stack tbody, table.wg-stack tr { display: block; width: 100%; }
  table.wg-stack tr { padding: 8px 12px; border-block-end: 1px solid var(--line); }
  table.wg-stack td { display: flex !important; justify-content: space-between; align-items: center; gap: 12px; height: auto !important; padding: 4px 0 !important; border: 0 !important; text-align: end; }
  table.wg-stack td::before { content: attr(data-label); color: var(--ink-3); font-size: 12.5px; font-weight: 700; text-transform: uppercase; text-align: start; }
  table.wg-stack td.tech { direction: inherit; }                  /* the shared td.tech is left-to-right, which put this label on the wrong side of the card in Persian; the value keeps its own <bdi> */
  table.wg-stack td.actions { display: block !important; text-align: start; }
  table.wg-stack td.actions::before { content: none; }
  table.wg-stack tr.wg-explain { padding: 0; }
  table.wg-stack tr.wg-explain td { display: block !important; text-align: start; padding: 8px 12px !important; }
  table.wg-stack tr.wg-explain td::before { content: none; }
}
.wg-peer-detail td { background: var(--surface-2); white-space: normal; }
.wg-peer-facts { display: flex; flex-wrap: wrap; gap: 6px 22px; align-items: center; margin-block-end: 8px; }
.wg-actions { display: flex; gap: 6px; flex-wrap: wrap; align-items: center; padding-block: 4px; }
.wg-actions button { margin: 0; }
</style>
