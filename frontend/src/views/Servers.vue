<script setup>
// Servers: a clean list and two normal actions. Add Server (a compact dialog: name, IP, port, user, password, Iran or Foreign; Test Connection, then Save) and Install Sanaei
// (a compact dialog: foreign server, subdomain, tunnel type and Distance; Preview; Confirm & Install Everything). Edit, Delete and the rarely needed Domain & SSL open their own dialogs.
import { computed, onBeforeUnmount, onMounted, ref } from "vue"
import { RouterLink } from "vue-router"
import { api } from "../api"
import { t } from "../i18n"
import { isOwner, loadAssignments, loadMe, loadServerAccess, mayServer, post, say, stamp } from "../manage"
import ActionMenu from "../components/ActionMenu.vue"
import ConfirmDialog from "../components/ConfirmDialog.vue"
import Icon from "../components/Icon.vue"
import OneClickSetup from "../components/OneClickSetup.vue"
import ServerDeleteModal from "../components/ServerDeleteModal.vue"
import ServerDomainModal from "../components/ServerDomainModal.vue"
import ServerFormModal from "../components/ServerFormModal.vue"
import ServerIsps from "../components/ServerIsps.vue"

const servers = ref([])
const panels = ref([])
const setups = ref({})                    // the Sanaei setup state of the servers that have a panel
const error = ref("")
const notice = ref("")
const loaded = ref(false)
const busy = ref("")                      // id of the server being tested
let gone = false
onBeforeUnmount(() => { gone = true })

const form = ref(null)                    // { server } while the Add / Edit dialog is open (server null = add)
const installing = ref("")                // server id whose Install Sanaei dialog is open
const deleting = ref(null)                // the server whose Delete dialog is open (kept as it was, so the dialog still shows its result after the server is gone)
const domaining = ref("")                 // server id whose Domain & SSL dialog is open
const serverOf = (id) => servers.value.find((item) => item.id === id)
const assignments = ref({})               // the Admin's view: "server:<id>" -> the ISPs the server is assigned to
const removing = ref(null)                // the server whose record an ISP administrator is removing (servers.delete): only the record, never the server itself
const asServer = (server) => ({ kind: "server", id: server.id })
const delegated = computed(() => !isOwner() && mayServer("servers.read"))
async function removeRecord() {
  const server = removing.value
  error.value = ""
  try { await post("/api/tunnels/servers/" + server.id + "/remove"); notice.value = t("m_saved"); removing.value = null; await load() } catch (exc) { error.value = say(exc); removing.value = null }
}

async function load() {
  try {
    servers.value = (await api("/api/tunnels/servers")).items
    panels.value = (await api("/api/ras")).items.filter((item) => item.kind === "sanaei")
    const next = {}
    await Promise.all(panels.value.filter((p) => p.ssh_server_id).map(async (p) => {
      try { next[p.ssh_server_id] = await api("/api/tunnels/servers/" + p.ssh_server_id + "/setup") } catch { /* the list still shows the panel from the server's own facts */ }
    }))
    if (!gone) setups.value = next
    loadAssignments().then((map) => { assignments.value = map })          // beside the list: never in its way
  } catch (exc) { error.value = say(exc) } finally { loaded.value = true }
}
const unfinished = (server) => !!setups.value[server.id] && ["partial", "failed", "interrupted"].includes(setups.value[server.id].state)
const roleWord = (server) => (server.role === "source" ? t("v_iran") : server.role === "exit" ? t("v_foreign") : t("v_anyRole"))
function connection(server) {
  const test = server.last_test
  if (!test.at) return { word: t("v_connNever"), tone: "muted" }
  return test.ok ? { word: t("v_connOk"), tone: "ok", when: stamp(test.at) } : { word: t("v_connFail"), tone: "error", when: stamp(test.at) }
}
const PILL = { ok: ["good", "check"], error: ["bad", "alert"], muted: ["off", "ring"] }          // a state is a word, an icon and a colour: never colour alone
const pill = (status, icon) => ({ cls: PILL[status.tone][0], icon: icon && status.tone === "ok" ? icon : PILL[status.tone][1] })
const openId = ref("")                    // the server whose More menu is open: its row stays highlighted
const mayTest = (server) => mayServer("servers.operate", asServer(server))
const mayEdit = (server) => mayServer("servers.edit", asServer(server))
const mayDelete = (server) => mayServer("servers.delete", asServer(server))
const hasMenu = (server) => owner.value ? true : mayEdit(server) || mayDelete(server)          // an ISP administrator's menu holds only what their permissions allow; with none there is no menu at all
const hasPanel = (server) => panels.value.some((p) => p.ssh_server_id === server.id)
function sanaei(server) {
  if (server.role === "exit") return { word: t("v_sanNA"), tone: "muted" }
  const facts = server.facts || {}
  const state = String(facts.sanaei || "")
  const known = setups.value[server.id]
  if (state.startsWith("marker_only:")) return { word: t("v_sanOrphan"), tone: "error" }          // our marker, but x-ui is gone: removed outside AccountingPlus
  if (state.startsWith("ready:")) {
    if (!facts.xui_active) return { word: t("v_sanStopped"), tone: "error" }
    if (known && ["partial", "failed", "interrupted"].includes(known.state)) return { word: t("v_sanPartial"), tone: "error" }
    if (!hasPanel(server)) return { word: t("v_sanNoPanel"), tone: "muted" }
    return known && known.state === "ready" ? { word: t("v_sanReady"), tone: "ok" } : { word: t("v_sanInstalled"), tone: "ok" }
  }
  if (state.startsWith("installing:")) return { word: t("v_sanInstalling"), tone: "error" }
  if (state === "unowned") return { word: t("v_sanUnowned"), tone: "muted" }
  if (state === "none" || !state) return { word: t("v_sanNone"), tone: "muted" }
  return { word: t("v_sanAttention"), tone: "error" }
}
const stepLabel = (step) => t(step === 'resume' ? 'v_actResume' : step === 'install' ? 'v_actInstall' : 'v_step_' + step)
// the ONE next step a server offers; everything else lives in the More menu
function nextStep(server) {
  if (server.role === "exit") return ""
  const state = String((server.facts || {}).sanaei || "")
  if (unfinished(server)) return "resume"
  if (state.startsWith("ready:") && (server.facts || {}).xui_active) return hasPanel(server) ? "manage" : "connect"
  return "install"
}
async function testSaved(server) {
  error.value = ""
  notice.value = ""
  busy.value = server.id
  try {
    const result = await post("/api/tunnels/servers/" + server.id + "/test")
    notice.value = server.name + ": " + (result.status === "CONNECTED" ? t("v_connOk") : t("m_" + ({ AUTH_FAILED: "authFailed", HOST_KEY_CHANGED: "hostKeyChanged" }[result.status] || "unreachable")))
    await load()
  } catch (exc) { error.value = say(exc) } finally { busy.value = "" }
}
async function saved() { form.value = null; notice.value = t("m_saved"); await load() }
const owner = computed(() => isOwner())
onMounted(async () => { await loadMe(); await loadServerAccess(); await load() })
</script>

<template>
  <div class="page-head">
    <button v-if="loaded && mayServer('servers.create')" class="primary" type="button" data-action="add-server" @click="form = { server: null }">{{ t('v_add') }}</button>
  </div>
  <p class="muted">{{ t('v_lead') }}</p>
  <p v-if="loaded && delegated" class="muted" data-note="delegated">{{ t('v_delegatedNote') }}</p>
  <p v-if="error" class="error" role="alert">{{ error }}</p>
  <p v-else-if="notice" class="muted" role="status">{{ notice }}</p>
  <p v-if="!loaded">{{ t('loading') }}</p>

  <div v-if="loaded" class="table-wrap sx-cq">
    <table class="list servers" data-list="servers">
      <thead>
        <tr><th>{{ t('v_colName') }}</th><th>{{ t('v_colIp') }}</th><th>{{ t('v_colLoc') }}</th><th>{{ t('v_colSsh') }}</th><th>{{ t('v_colSanaei') }}</th><th class="sv-actions-h"><span class="sr-only">{{ t('v_colActions') }}</span></th></tr>
      </thead>
      <tbody>
        <tr v-for="server in servers" :key="server.id" :data-server="server.name" :class="{ chosen: openId === server.id }">
          <td class="lead sv-name"><div class="sv-namebox"><span class="sv-tile" aria-hidden="true"><Icon name="server" :size="18" /></span><span class="sv-title"><b>{{ server.name }}</b><span v-if="owner" class="sv-isps"><ServerIsps kind="server" :target-id="server.id" :name="server.name" :isps="assignments['server:' + server.id] || []" @changed="load" /></span></span></div></td>
          <td class="sv-ip"><bdi dir="ltr">{{ server.host }}</bdi></td>
          <td class="sv-loc" :data-role="server.role"><span>{{ server.location || roleWord(server) }}</span><small v-if="server.location" class="muted">{{ roleWord(server) }}</small></td>
          <td class="sv-ssh" :data-label="t('v_colSsh')">
            <span class="pill" :class="pill(connection(server), 'dot').cls" data-col="connection" :title="connection(server).when || ''"><Icon :name="pill(connection(server), 'dot').icon" :size="12" />{{ connection(server).word }}</span>
          </td>
          <td class="sv-sanaei" :data-label="t('v_colSanaei')">
            <span class="pill" :class="pill(sanaei(server)).cls" data-col="sanaei"><Icon :name="pill(sanaei(server)).icon" :size="12" />{{ sanaei(server).word }}</span>
          </td>
          <td class="actions sv-actions">
            <div class="row-actions">
              <!-- the ONE primary action; an administrator who may not install anything keeps Test as theirs -->
              <template v-if="owner">
                <RouterLink v-if="nextStep(server) === 'connect'" class="primary button" :to="'/sanaei?connect=' + server.id" data-action="connect-panel">{{ t('m_connectPanel') }}</RouterLink>
                <button v-else-if="nextStep(server)" :class="nextStep(server) === 'manage' ? 'outline' : 'primary'" type="button" data-action="install-sanaei" @click="installing = server.id">{{ stepLabel(nextStep(server)) }}</button>
              </template>
              <button v-else-if="mayTest(server)" class="outline" type="button" :disabled="busy === server.id" data-action="test" @click="testSaved(server)">{{ t('v_actTest') }}</button>
              <ActionMenu v-if="hasMenu(server)" :label="t('v_more')" :aria="t('v_moreFor').replace('{name}', server.name)" :name="server.name" @toggle="(on) => (openId = on ? server.id : openId === server.id ? '' : openId)">
                <button v-if="owner && mayTest(server)" class="am-item" role="menuitem" type="button" :disabled="busy === server.id" data-action="test" @click="testSaved(server)"><Icon name="refresh" :size="16" />{{ t('v_actTestConn') }}</button>
                <button v-if="owner || mayEdit(server)" class="am-item" role="menuitem" type="button" data-action="edit" @click="form = { server }"><Icon name="edit" :size="16" />{{ t('v_actEdit') }}</button>
                <template v-if="owner">
                  <button class="am-item" role="menuitem" type="button" data-action="domain-ssl" @click="domaining = server.id"><Icon name="shield" :size="16" />{{ t('m_domainSsl') }}</button>
                  <RouterLink v-if="nextStep(server) !== 'connect'" class="am-item" role="menuitem" :to="'/sanaei?connect=' + server.id" data-action="connect-panel-menu"><Icon name="plus" :size="16" />{{ t('m_connectPanel') }}</RouterLink>
                  <button v-if="nextStep(server) === 'connect'" class="am-item" role="menuitem" type="button" data-action="install-sanaei" @click="installing = server.id"><Icon name="sliders" :size="16" />{{ t('v_step_again') }}</button>
                </template>
                <div v-if="owner || mayDelete(server)" class="am-sep" role="separator"></div>
                <button v-if="owner" class="am-item danger" role="menuitem" type="button" data-action="delete" @click="deleting = server"><Icon name="trash" :size="16" />{{ t('v_actDelete') }}</button>
                <button v-else-if="mayDelete(server)" class="am-item danger" role="menuitem" type="button" data-action="remove-record" @click="removing = server"><Icon name="trash" :size="16" />{{ t('v_removeRecord') }}</button>
            </ActionMenu>
            </div>
          </td>
        </tr>
        <tr v-if="!servers.length"><td colspan="6" class="muted">{{ t('v_noServers') }}</td></tr>
      </tbody>
    </table>
  </div>

  <ServerFormModal v-if="form" :key="form.server ? form.server.id : 'new'" :server="form.server" @close="form = null" @saved="saved" />
  <OneClickSetup v-if="installing && serverOf(installing)" :key="installing" :server="serverOf(installing)" :servers="servers" @close="installing = ''" @changed="load" />
  <ConfirmDialog v-if="removing" :title="t('v_removeRecordTitle').replace('{name}', removing.name)" :confirm-label="t('v_removeRecord')" @confirm="removeRecord" @cancel="removing = null"><p>{{ t('v_removeRecordBody') }}</p></ConfirmDialog>
  <ServerDeleteModal v-if="deleting" :key="deleting.id" :server="deleting" @close="deleting = null" @changed="load" />
  <ServerDomainModal v-if="domaining && serverOf(domaining)" :key="domaining" :server="serverOf(domaining)" @close="domaining = ''" @changed="load" />
</template>

<style scoped>
.page-head { display: flex; align-items: center; justify-content: flex-end; gap: 12px; flex-wrap: wrap; }
.servers td { vertical-align: middle; }
.page table.servers:not(.view):not(.plain) :is(td, th) { padding-inline: 10px; }          /* outranks the shared 14px cell padding (and its sticky-header variant) so six columns fit beside the side menu */
.sv-name { white-space: normal; min-inline-size: 13rem; }
.sv-namebox { display: flex; align-items: center; gap: 12px; }
.sv-tile { flex: none; display: inline-grid; place-items: center; inline-size: 36px; block-size: 36px; border-radius: 10px; background: var(--accent-soft); color: var(--accent); }
.sv-title { display: grid; gap: 2px; min-inline-size: 0; overflow-wrap: anywhere; }
.sv-isps { font-size: 12px; }
.sv-isps :deep(.si) { gap: 0 4px; font-size: 12px; }
.sv-isps :deep(.si > .quiet) { min-height: 0; padding: 0 2px; font-size: 12px; }
.sv-ip bdi { font-variant-numeric: tabular-nums; unicode-bidi: isolate; direction: ltr; }
.sv-loc { white-space: normal; }
.sv-loc > span, .sv-loc > small { display: block; }
.sv-sanaei .pill { white-space: normal; height: auto; min-height: 23px; padding-block: 2px; line-height: 1.3; }
.sv-actions { text-align: end; }
.row-actions { display: flex; flex-wrap: nowrap; gap: 8px; align-items: center; justify-content: flex-end; }
.row-actions > :is(button, a) { white-space: nowrap; }
.servers tbody tr.chosen { box-shadow: inset 3px 0 0 var(--accent); }          /* the row that owns the open menu (the shared tr.chosen colours its cells) */
html[dir="rtl"] .servers tbody tr.chosen { box-shadow: inset -3px 0 0 var(--accent); }
/* narrower than its six columns: a two-line row (name; then address, location and the two statuses) with the action and More at the end ... */
@container (max-width: 1100px) {
  .servers thead { display: none; }
  .servers, .servers tbody { display: block; width: 100%; }
  .servers tr { display: grid; grid-template-columns: auto auto auto minmax(0, 1fr) auto; grid-template-areas: "name name name name act" "ip loc ssh sanaei act"; column-gap: 22px; row-gap: 6px; align-items: center; padding: 12px 14px; border-block-end: 1px solid var(--line); }
  .servers td { display: block; width: auto; padding: 0 !important; border: 0 !important; height: auto !important; white-space: normal; overflow-wrap: anywhere; min-inline-size: 0; }
  .servers td.sv-name { grid-area: name; min-inline-size: 0; font-size: 15px; }
  .servers td.sv-ip { grid-area: ip; }
  .servers td.sv-loc { grid-area: loc; }
  .servers td.sv-ssh { grid-area: ssh; }
  .servers td.sv-sanaei { grid-area: sanaei; }
  .servers td.sv-actions { grid-area: act; align-self: center; }
  .servers td[colspan] { grid-column: 1 / -1; }
  .page table.servers:not(.view):not(.plain) tbody tr td { background: transparent !important; }          /* the row is a grid here: hover and the open menu colour the row, not each cell (cells would show as separate blocks) */
  .servers tbody tr:hover { background: var(--row-hover); }
  .servers tbody tr.chosen { background: var(--accent-soft); }
  .sv-loc > span, .sv-loc > small { display: inline; }
  .sv-loc > small::before { content: " · "; }
}
/* ... and, narrower still (a tablet, a phone), one card per server: name, address and location, the two statuses, then the one action and More on a row of their own */
@container (max-width: 940px) {
  .servers tr { grid-template-columns: auto 1fr; grid-template-areas: "name name" "ip loc" "ssh sanaei" "act act"; column-gap: 14px; padding: 14px; }
  .servers td.sv-actions { margin-block-start: 4px; text-align: start; }
  .servers td[data-label]::before { content: attr(data-label); display: block; margin-block-end: 3px; color: var(--ink-3); font-size: 12px; }
  .sv-loc > span, .sv-loc > small { display: block; }
  .sv-loc > small::before { content: none; }
  .row-actions { justify-content: stretch; }
  .row-actions > :is(button, a):not(.am-trigger) { flex: 1 1 0; min-inline-size: 0; white-space: normal; }          /* a long label wraps instead of pushing More off a 320px phone */
}
</style>
