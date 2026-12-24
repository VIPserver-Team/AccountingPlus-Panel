<script setup>
// Tunnel Manager: a plain list of the tunnels, nothing more. Name, source, destination, engine, Distance, health and whether it is Active, on Standby or Failed; Edit, Test and
// Delete per tunnel, each in a compact dialog; Enable / Disable and Move Up / Down change a tunnel's place in the failover order without removing or restarting it. Installing Sanaei with its tunnels is the Servers page's Install Sanaei; it is not repeated here.
import { computed, onBeforeUnmount, onMounted, reactive, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { isOwner, loadMe, loadServerAccess, mayServer, post, runCleanup, say, stamp, watchJob } from "../manage"
import { fill } from "../sanaeiSetup"
import ConfirmDialog from "../components/ConfirmDialog.vue"
import TunnelFormModal from "../components/TunnelFormModal.vue"

const tunnels = ref([])
const engines = ref([])
const servers = ref([])
const traffic = ref({})                 // source server id -> its traffic view (which tunnel carries, which wait)
const form = ref(null)                  // { tunnel } while the Add / Edit dialog is open
const removing = ref(null)
const warning = ref(null)               // the tunnel whose Disable was refused because nothing healthy can take over (the Owner may still force it)
const working = reactive({})            // tunnel id -> true while its Enable / Disable / Move is running
const testing = reactive({})            // tunnel id -> { busy, ok, text }
const error = ref("")
const notice = ref("")
const loaded = ref(false)
let gone = false
onBeforeUnmount(() => { gone = true })
const owner = computed(() => isOwner())
// delegated administration (B31): an ISP administrator with servers.edit may rename a tunnel whose two ends are assigned to their ISP and change its preferences; bringing it up or down, ordering,
// testing and deleting stay the Admin's (shared infrastructure). The backend enforces the same.
const tunnelTarget = (x) => ({ kind: "tunnel", source_id: x.source.id, exit_id: x.exit.id })
const mayEdit = (x) => mayServer("servers.edit", tunnelTarget(x))

async function load() {
  try {
    tunnels.value = (await api("/api/tunnels")).items.filter((x) => x.state !== "removed")
    engines.value = (await api("/api/tunnels/engines")).items.filter((x) => x.state === "available")
    if (isOwner()) {
      servers.value = (await api("/api/tunnels/servers")).items
      const next = {}
      await Promise.all([...new Set(tunnels.value.map((x) => x.source.id))].map(async (id) => {
        try { next[id] = (await api("/api/tunnels/servers/" + id + "/setup")).traffic } catch { /* the list falls back to each tunnel's own state */ }
      }))
      if (!gone) traffic.value = next
    }
  } catch (exc) { error.value = say(exc) } finally { loaded.value = true }
}
const ordered = computed(() => [...tunnels.value].sort((a, b) => a.source.name.localeCompare(b.source.name) || a.exit.name.localeCompare(b.exit.name) || a.distance - b.distance || a.name.localeCompare(b.name)))
const sameGroup = (x) => ordered.value.filter((y) => y.source.id === x.source.id && y.exit.id === x.exit.id)         // the failover group: one server pair
const isFirst = (x) => sameGroup(x)[0].id === x.id
const isLast = (x) => sameGroup(x).slice(-1)[0].id === x.id
function role(x) {
  if (x.enabled === false) return "disabled"
  if (x.state === "planned") return "new"
  if (x.state === "failed") return "failed"
  if (x.state === "stopped") return "off"
  const view = ((traffic.value[x.source.id] || {}).tunnels || []).find((item) => item.id === x.id)
  const word = view ? view.role : (x.path === "up" ? "standby" : "down")
  return word === "active" ? "active" : word === "idle" ? "off" : word === "down" ? "failed" : "standby"
}
const roleWord = (x) => t({ active: "v_roleActive", standby: "v_roleStandby", failed: "v_roleFailed", off: "v_roleOff", new: "v_roleNew", disabled: "v_roleDisabled" }[role(x)])
const health = (x) => (x.state === "planned" ? "unknown" : x.state === "stopped" ? "unknown" : x.path === "up" && x.state === "ready" ? "up" : "down")
const healthWord = (x) => t({ up: "v_healthUp", down: "v_healthDown", unknown: "v_healthUnknown" }[health(x)])
const typeName = (id) => (engines.value.find((e) => e.id === id) || {}).name || id

async function test(x) {
  testing[x.id] = { busy: true, ok: null, text: "" }
  try {
    const started = await post("/api/tunnels/" + x.id + "/jobs/health", {})
    const final = await watchJob(started.id, () => {}, () => gone)
    const result = final.result || {}
    const ok = final.state === "succeeded" && result.ok !== false
    testing[x.id] = { busy: false, ok, text: ok ? fill(t("v_tunTestOk"), { ip: (result.checks && result.checks.observed_exit_ip) || "—" }) : fill(t("v_tunTestFail"), { reason: errorText(result.reason || final.error || "failed") }) }
  } catch (exc) { testing[x.id] = { busy: false, ok: false, text: fill(t("v_tunTestFail"), { reason: say(exc) }) } }
  await load()
}
// Disable / Enable and Move Up / Down act on the server and then show what really happened; nothing is removed, stopped or restarted
async function setEnabled(x, enabled, force = false) {
  working[x.id] = true
  error.value = ""
  notice.value = ""
  warning.value = null
  try {
    const out = await post("/api/tunnels/" + x.id + "/enabled", { enabled, force })
    if (out.ok === false && out.reason === "no_healthy_alternative") warning.value = x
    else if (out.ok === false) error.value = errorText(out.reason)
    else if (out.changed === false) notice.value = ""
    else notice.value = !enabled ? fill(t(out.closed ? "v_tunDisabledClosed" : "v_tunDisabledOk"), { name: x.name }) : fill(t(out.healthy === false ? "v_tunEnabledDown" : "v_tunEnabledOk"), { name: x.name })
  } catch (exc) { error.value = say(exc) } finally { delete working[x.id]; await load() }
}
async function forceDisable() { const x = warning.value; warning.value = null; await setEnabled(x, false, true) }
async function move(x, direction) {
  working[x.id] = true
  error.value = ""
  notice.value = ""
  try {
    const out = await post("/api/tunnels/" + x.id + "/move", { direction })
    if (out.moved) notice.value = fill(t("v_tunMoved"), { name: x.name, distance: String((out.order.find((item) => item.id === x.id) || {}).distance || "") })
  } catch (exc) { error.value = say(exc) } finally { delete working[x.id]; await load() }
}
async function removeConfirmed() {
  const x = removing.value
  removing.value = null
  error.value = ""
  try {
    const done = await runCleanup({ tunnel_ids: [x.id] }, () => {}, () => gone)
    if (done.state !== "succeeded") error.value = errorText(done.error || (done.result && done.result.reason) || "cleanup_incomplete")
  } catch (exc) { error.value = say(exc) }
  await load()
}
async function saved() { form.value = null; notice.value = t("v_tunSaved"); await load() }
onMounted(async () => { await loadMe(); await loadServerAccess(); await load() })
</script>

<template>
  <div class="page-head">
    <button v-if="owner && loaded" class="primary" type="button" data-action="add-tunnel" @click="form = { tunnel: null }">{{ t('v_tunAdd') }}</button>
  </div>
  <p class="muted">{{ t('v_tunLead') }}</p>
  <p v-if="error" class="error" role="alert">{{ error }}</p>
  <p v-else-if="notice" class="muted" role="status">{{ notice }}</p>
  <p v-if="!loaded">{{ t('loading') }}</p>

  <div v-if="loaded" class="table-wrap">
    <table class="list tunnels" data-list="tunnels">
      <thead><tr><th>{{ t('v_colTunnel') }}</th><th>{{ t('v_colSource') }}</th><th>{{ t('v_colDest') }}</th><th>{{ t('v_colEngine') }}</th><th>{{ t('v_colDistance') }}</th><th>{{ t('v_colHealth') }}</th><th>{{ t('v_colStatus') }}</th><th></th></tr></thead>
      <tbody>
        <template v-for="x in ordered" :key="x.id">
          <tr :data-tunnel="x.name" :data-role="role(x)">
            <td class="lead"><b>{{ x.name }}</b></td>
            <td :data-label="t('v_colSource')">{{ x.source.name }}</td>
            <td :data-label="t('v_colDest')">{{ x.exit.name }}</td>
            <td :data-label="t('v_colEngine')">{{ typeName(x.engine) }}</td>
            <td :data-label="t('v_colDistance')">{{ x.distance }}</td>
            <td :data-label="t('v_colHealth')"><span :data-health="health(x)" :class="health(x) === 'up' ? 'ok' : health(x) === 'down' ? 'error' : 'muted'">{{ healthWord(x) }}</span><small v-if="x.last_error && health(x) === 'down'" class="error tn-why"> {{ errorText(x.last_error) }}</small></td>
            <td :data-label="t('v_colStatus')"><b :data-role-badge="role(x)">{{ roleWord(x) }}</b></td>
            <td class="actions">
              <div v-if="owner || mayEdit(x)" class="row-actions">
                <template v-if="owner">
                <button class="quiet" type="button" data-action="move-up" :disabled="working[x.id] || isFirst(x)" :aria-label="t('v_actUp')" :title="t('v_actUp')" @click="move(x, 'up')">↑</button>
                <button class="quiet" type="button" data-action="move-down" :disabled="working[x.id] || isLast(x)" :aria-label="t('v_actDown')" :title="t('v_actDown')" @click="move(x, 'down')">↓</button>
                <button class="quiet" type="button" :data-action="x.enabled === false ? 'enable' : 'disable'" :disabled="working[x.id] || x.state === 'planned'" @click="setEnabled(x, x.enabled === false)">{{ working[x.id] ? t('v_tunWorking') : x.enabled === false ? t('v_actEnable') : t('v_actDisable') }}</button>
                </template>
                <button class="quiet" type="button" data-action="edit" @click="form = { tunnel: x }">{{ t('v_actEdit') }}</button>
                <template v-if="owner">
                <button class="quiet" type="button" :disabled="!!(testing[x.id] && testing[x.id].busy) || x.state === 'planned'" data-action="test" @click="test(x)">{{ testing[x.id] && testing[x.id].busy ? t('v_tunTesting') : t('v_tunTest') }}</button>
                <button class="danger" type="button" data-action="delete" @click="removing = x">{{ t('v_actDelete') }}</button>
                </template>
              </div>
            </td>
          </tr>
          <tr v-if="testing[x.id] && !testing[x.id].busy" class="tn-test"><td colspan="8"><span :class="testing[x.id].ok ? 'ok' : 'error'" role="status">{{ testing[x.id].text }}</span></td></tr>
        </template>
        <tr v-if="!ordered.length"><td colspan="8" class="muted">{{ t('v_tunEmpty') }}</td></tr>
      </tbody>
    </table>
  </div>

  <TunnelFormModal v-if="form" :key="form.tunnel ? form.tunnel.id : 'new'" :tunnel="form.tunnel" :servers="servers" :engines="engines" :tunnels="tunnels" @close="form = null" @saved="saved" />
  <ConfirmDialog v-if="warning" :title="t('v_tunDisable')" :confirm-label="t('v_tunDisableAnyway')" @cancel="warning = null" @confirm="forceDisable">
    {{ fill(t('v_tunNoAlt'), { name: warning.name }) }}
  </ConfirmDialog>
  <ConfirmDialog v-if="removing" :title="t('v_tunDelete')" :confirm-label="t('v_tunDelete')" @cancel="removing = null" @confirm="removeConfirmed">
    {{ fill(t('v_tunDelAsk'), { name: removing.name }) }}
  </ConfirmDialog>
</template>

<style scoped>
.page-head { display: flex; align-items: center; justify-content: flex-end; gap: 12px; flex-wrap: wrap; }
.row-actions { display: flex; flex-wrap: wrap; gap: 6px; }
.tn-why { display: block; max-width: 28ch; }
[data-role-badge=active] { color: var(--ok, #3fb68b); }
[data-role-badge=failed] { color: var(--danger, #e5736d); }
[data-role-badge=standby] { color: var(--warn, #d8a94a); }
[data-role-badge=disabled] { color: var(--ink-3, #8b93a1); text-decoration: line-through; }
@media (max-width: 640px) {
  .tunnels thead { display: none; }
  .tunnels, .tunnels tbody, .tunnels tr, .tunnels td { display: block; width: 100%; }
  .tunnels tr { padding: 10px 12px; border-block-end: 1px solid var(--line); }
  .tunnels td { padding: 2px 0; border: 0 !important; height: auto !important; white-space: normal; overflow-wrap: anywhere; }          /* the shared row height and nowrap made the cards overlap */
  .tunnels td[data-label]::before { content: attr(data-label) ": "; color: var(--ink-3); font-size: 13px; }
  .tunnels td.lead { font-size: 15px; }
  .tunnels td.actions { display: block; margin-top: 6px; white-space: normal; }
  .tn-why { max-width: none; }
}
</style>
