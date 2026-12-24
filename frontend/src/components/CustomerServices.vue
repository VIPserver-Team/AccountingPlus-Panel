<script setup>
// "VPN Services" in Customer Edit: ONE compact table, a row per service family the server's registry offers (Classic VPN, Proxy / Sanaei, WireGuard, and any family the day its backend exists):
// Service | Group default | Customer override | Effective | Provisioning | Availability. Everything comes from the server (`/api/business/customers/{id}/entitlements`). Permission, provisioning
// and availability are three different answers and are shown in three columns, never as one "Active". Save writes the customer's explicit states and the server then brings each backend in
// line (a real peer / panel account, or a truthful waiting / failed state). When the customer's ISP does not offer a service, the Owner or a GOD administrator can lift that for THIS customer
// (an explicit, audited exception) or, as a separate decision with a preview, for the whole ISP. Nothing here pastes a link or uploads a configuration.
import { computed, onMounted, ref, watch } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { notify } from "../notify"
import { familyById } from "../services"
import { formatDate, formatStamp } from "../format"
import Icon from "./Icon.vue"
import StatusPill from "./StatusPill.vue"

const props = defineProps({ customerId: { type: String, required: true } })
const emit = defineEmits(["changed"])
const data = ref(null)
const failed = ref("")
const busy = ref(false)
const draft = ref({})              // family -> inherit | enabled | disabled, as picked
const exceptionFor = ref({})       // family -> true: the administrator ticked "allow it for this customer only"
const note = ref("")
const results = ref([])
const wgChoice = ref("")
const ispPanel = ref(null)         // { family, preview } while the whole-ISP decision is open
const open = ref({})               // details rows

const rows = computed(() => data.value?.services || [])
const changes = computed(() => Object.fromEntries(rows.value.filter((row) => draft.value[row.id] && draft.value[row.id] !== row.override).map((row) => [row.id, draft.value[row.id]])))
const label = (id) => t(familyById(id)?.label || id)
const needsChoice = computed(() => results.value.some((r) => r.code === "wireguard_group_choice"))
// a family the customer is being switched ON for although its ISP does not offer it and no exception is held yet
const needsException = (row) => draft.value[row.id] === "enabled" && !row.isp_allows && !row.exception
const blockedRows = computed(() => rows.value.filter((row) => needsException(row) && row.can_grant_exception))
const missingExceptions = computed(() => blockedRows.value.filter((row) => !exceptionFor.value[row.id]))
const dirty = computed(() => Object.keys(changes.value).length > 0)
const canSave = computed(() => dirty.value && !busy.value && !missingExceptions.value.length && !rows.value.some((row) => needsException(row) && !row.can_grant_exception))

function sync(found) {
  data.value = found
  draft.value = Object.fromEntries(found.services.map((row) => [row.id, row.override]))
  exceptionFor.value = {}
}
async function load() {
  failed.value = ""
  try { sync(await api("/api/business/customers/" + props.customerId + "/entitlements")) } catch (exc) { failed.value = exc.message }
}
// "vless:inbound_missing" reads as "VLESS — the shared inbound ... does not exist"
function why(code) {
  if (!code) return ""
  const [head, rest] = String(code).split(":")
  return rest ? head.toUpperCase() + " — " + errorText(rest) : errorText(code)
}
function report(answer, doneKey) {
  results.value = answer.results || []
  sync(answer)
  const bad = results.value.filter((r) => !r.ok && r.state !== "disabled")
  if (bad.length) notify(t("sv_partial") + " " + bad.map((r) => label(r.family) + ": " + why(r.code)).join(" · "), "error")
  else notify(t(doneKey))
  emit("changed")
}
async function save() {
  if (!canSave.value) return
  busy.value = true
  try {
    const excepted = blockedRows.value.map((row) => row.id)
    report(await api("/api/business/customers/" + props.customerId + "/entitlements", { method: "POST", body: JSON.stringify({ changes: changes.value, wireguard_group_id: wgChoice.value || null, exceptions: excepted, note: note.value }) }), "sv_saved")
    note.value = ""
  } catch (exc) { notify(errorText(exc.message), "error") } finally { busy.value = false }
}
async function retry(family) {
  busy.value = true
  try {
    report(await api("/api/business/customers/" + props.customerId + "/entitlements/retry", { method: "POST", body: JSON.stringify({ family: family || null, wireguard_group_id: wgChoice.value || null }) }), "sv_retried")
  } catch (exc) { notify(errorText(exc.message), "error") } finally { busy.value = false }
}
async function revoke(row) {
  busy.value = true
  try { report(await api("/api/business/customers/" + props.customerId + "/entitlements", { method: "POST", body: JSON.stringify({ changes: {}, revoke_exceptions: [row.id] }) }), "sv_saved") } catch (exc) { notify(errorText(exc.message), "error") } finally { busy.value = false }
}
async function openIsp(row) {
  busy.value = true
  try { ispPanel.value = { family: row.id, preview: await api(`/api/business/isps/${data.value.isp.id}/services/preview?family=${row.id}`), confirm: false } } catch (exc) { notify(errorText(exc.message), "error") } finally { busy.value = false }
}
async function grantIsp() {
  busy.value = true
  try {
    await api(`/api/business/isps/${data.value.isp.id}/services/grant`, { method: "POST", body: JSON.stringify({ family: ispPanel.value.family, confirm: true }) })
    ispPanel.value = null
    notify(t("sv_isp_done"))
    await load()
    emit("changed")
  } catch (exc) { notify(errorText(exc.message), "error") } finally { busy.value = false }
}
const groupOn = (row) => (row.group_offers ? "on" : "off")
const effectiveWord = (row) => (row.entitled ? t("sv_eff_allowed") : t("sv_eff_" + row.blocker))
const availabilityState = (row) => ({ ok: "ok", unavailable: "backend_unavailable", unknown: "unknown" }[row.availability] || "")
const needsAttention = (row) => ["failed", "pending", "provisioned", "partial", "waiting", "backend_unavailable"].includes(row.state) && row.entitled
const hasDetails = (row) => (row.targets && row.targets.length) || row.detail || row.exception

watch(() => props.customerId, load)
onMounted(load)
</script>

<template>
  <section class="svc-block" data-section="vpn-services" aria-live="polite">
    <div class="section-title">{{ t('sv_title') }}</div>
    <p v-if="failed" class="error" role="alert">{{ errorText(failed) }}</p>
    <p v-else-if="!data" class="muted">{{ t('loading') }}</p>
    <template v-else>
      <p v-if="!data.can_edit" class="hint" data-step="read-only"><Icon name="info" :size="13" /> {{ t('sv_readOnly') }}</p>
      <div class="table-wrap">
        <table class="svc-table" data-table="vpn-services">
          <thead><tr>
            <th>{{ t('sv_th_service') }}</th><th>{{ t('sv_th_group') }}</th><th>{{ t('sv_th_override') }}</th><th>{{ t('sv_th_effective') }}</th><th>{{ t('sv_th_prov') }}</th><th>{{ t('sv_th_avail') }}</th>
          </tr></thead>
          <tbody>
            <template v-for="row in rows" :key="row.id">
              <tr :data-svc="row.id" :data-svc-state="row.state">
                <td :data-label="t('sv_th_service')"><b>{{ label(row.id) }}</b>
                  <button v-if="hasDetails(row)" type="button" class="quiet svc-toggle" :aria-expanded="!!open[row.id]" :aria-label="t('sv_details')" :title="t('sv_details')" :data-details="row.id" @click="open[row.id] = !open[row.id]"><Icon name="down" :size="13" /></button></td>
                <td :data-label="t('sv_th_group')" :data-group-default="groupOn(row)"><span :class="row.group_offers ? 'on' : 'off'">{{ row.group_offers ? t('sv_on') : t('sv_off') }}</span></td>
                <td :data-label="t('sv_th_override')">
                  <select v-model="draft[row.id]" :disabled="!data.can_edit || busy" :data-pick="row.id" :aria-label="label(row.id)">
                    <option value="inherit">{{ t('sv_inherit') }}</option>
                    <option value="enabled" :disabled="!row.can_enable && !row.can_grant_exception && !row.exception">{{ t('sv_on') }}</option>
                    <option value="disabled">{{ t('sv_off') }}</option>
                  </select>
                </td>
                <td :data-label="t('sv_th_effective')" data-field="effective">
                  <span :class="row.entitled ? 'on' : 'off'">{{ effectiveWord(row) }}</span>
                  <span v-if="row.exception_in_use" class="badge" :title="t('sv_exceptionBy').replace('{name}', row.exception.by_name)" data-badge="exception">{{ t('sv_exception') }}</span>
                </td>
                <td :data-label="t('sv_th_prov')" data-field="provisioning">
                  <template v-if="row.provisioning && row.provisioning !== 'none'"><StatusPill :state="row.provisioning" :label="t('sv_p_' + row.provisioning)" /></template>
                  <span v-else class="muted">—</span>
                  <button v-if="needsAttention(row) && data.can_edit" type="button" class="quiet" :disabled="busy" :data-retry="row.id" :aria-label="t('sv_retry')" @click="retry(row.id)"><Icon name="refresh" :size="14" /></button>
                </td>
                <td :data-label="t('sv_th_avail')" data-field="availability">
                  <StatusPill v-if="availabilityState(row)" :state="availabilityState(row)" :label="t('sv_a_' + row.availability)" />
                  <span v-else class="muted">—</span>
                </td>
              </tr>
              <tr v-if="hasDetails(row) && open[row.id]" class="svc-more">
                <td colspan="6">
                  <div class="svc-detail">
                    <p v-if="row.targets && row.targets.length" class="svc-targets">
                      <span v-for="(target, index) in row.targets" :key="index" class="svc-target">
                        <bdi class="tech">{{ target.name || target.group }}<template v-if="target.protocol"> · {{ target.protocol }}</template></bdi>
                        <StatusPill :state="target.state" />
                        <span v-if="target.last_sync" class="muted small" data-field="last-sync">{{ t('sv_last_sync') }}: {{ formatStamp(target.last_sync) }}</span>
                        <span v-if="target.error" class="error small">{{ why(target.error) }}</span>
                      </span>
                    </p>
                    <p v-if="row.detail && needsAttention(row)" class="small" :class="row.state === 'waiting' ? 'hint' : 'error'" data-field="reason"><Icon name="alert" :size="13" /> {{ why(row.detail) }}</p>
                    <p v-if="row.exception" class="small" data-field="exception-info">
                      {{ t('sv_exceptionBy').replace('{name}', row.exception.by_name) }} · <bdi class="tech">{{ formatDate(row.exception.at) }}</bdi><template v-if="row.exception.note"> · {{ row.exception.note }}</template>
                      <button v-if="row.can_grant_exception" type="button" class="quiet" :disabled="busy" :data-revoke="row.id" @click="revoke(row)">{{ t('sv_exc_revoke') }}</button>
                    </p>
                    <p v-if="row.id === 'classic_vpn' && row.entitled" class="hint small">{{ t('sv_classicNote') }}</p>
                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>

      <!-- an ISP restriction the administrator is lifting right now: scoped, explicit and audited; the whole-ISP decision is separate and previewed -->
      <div v-for="row in blockedRows" :key="'x' + row.id" class="notice svc-exception" :data-exception="row.id">
        <p><Icon name="alert" :size="14" /> {{ t('sv_isp_title').replace('{service}', label(row.id)).replace('{isp}', data.isp ? data.isp.name : '') }}</p>
        <label class="check"><input v-model="exceptionFor[row.id]" type="checkbox" :data-exception-check="row.id" /> {{ t('sv_exc_check') }}</label>
        <div class="row">
          <input v-model="note" class="grow" maxlength="200" :placeholder="t('sv_exc_note')" :aria-label="t('sv_exc_note')" />
          <button v-if="row.can_grant_isp" type="button" class="outline" :disabled="busy" :data-isp-open="row.id" @click="openIsp(row)">{{ t('sv_isp_whole') }}</button>
        </div>
      </div>
      <div v-if="ispPanel" class="notice svc-isp" data-panel="isp-grant">
        <p>{{ t('sv_isp_preview').replace('{isp}', ispPanel.preview.isp.name).replace('{n}', ispPanel.preview.would_become_entitled) }}</p>
        <p v-if="Object.keys(ispPanel.preview.by_group).length" class="small hint">{{ t('sv_isp_by') }}: <bdi v-for="(n, name) in ispPanel.preview.by_group" :key="name" class="badge">{{ name }} · {{ n }}</bdi></p>
        <p v-if="ispPanel.preview.blocked_by_ancestor" class="error small">{{ t('sv_isp_blocked').replace('{name}', ispPanel.preview.blocked_by_ancestor.name) }}</p>
        <label v-else class="check"><input v-model="ispPanel.confirm" type="checkbox" data-isp-confirm /> {{ t('sv_isp_confirm') }}</label>
        <div class="row">
          <button type="button" class="primary" :disabled="busy || !ispPanel.confirm || !!ispPanel.preview.blocked_by_ancestor" data-action="isp-grant" @click="grantIsp">{{ t('sv_isp_confirm') }}</button>
          <button type="button" @click="ispPanel = null">{{ t('cancel') }}</button>
        </div>
      </div>
      <p v-if="needsChoice" class="hint">{{ t('sv_chooseWg') }} <input v-model="wgChoice" class="tech" :placeholder="t('sv_wgGroupId')" /></p>
      <div v-if="data.can_edit" class="row" style="margin-top: 8px">
        <button type="button" class="primary" :disabled="!canSave" data-action="apply-services" @click="save">{{ busy ? t('sv_applying') : t('sv_save') }}</button>
        <span v-if="dirty" class="hint">{{ t('cu_unsaved') }}</span>
      </div>
    </template>
  </section>
</template>

<style scoped>
.svc-block { display: grid; gap: 8px; }
.svc-table { width: 100%; border-collapse: collapse; font-size: 14px; }
.svc-table th, .svc-table td { padding: 7px 8px; text-align: start; vertical-align: middle; border-block-end: 1px solid var(--line); }
.svc-table th { font-weight: 600; color: var(--muted, inherit); white-space: nowrap; }
.svc-table select { min-width: 0; max-width: 150px; }
.svc-table .on { color: var(--good, #1f9d55); font-weight: 600; }
.svc-table .off { color: var(--muted, inherit); }
.svc-more td { padding-block: 0 6px; border-block-end: 1px solid var(--line); }
.svc-more summary { cursor: pointer; font-size: 13px; color: var(--muted, inherit); }
.svc-targets { display: flex; flex-wrap: wrap; gap: 6px 14px; margin: 6px 0 0; }
.svc-target { display: inline-flex; align-items: center; gap: 6px; }
.svc-exception, .svc-isp { display: grid; gap: 8px; }
.svc-exception p, .svc-isp p { margin: 0; }
.small { font-size: 13px; }
@media (max-width: 720px) {
  .svc-table thead { display: none; }
  .svc-table, .svc-table tbody, .svc-table tr, .svc-table td { display: block; width: 100%; }
  .svc-table tr:not(.svc-more) { padding: 8px 0; border-block-end: 1px solid var(--line-strong); }
  .svc-table td { display: flex; justify-content: space-between; align-items: center; gap: 10px; border: 0; padding: 4px 2px; }
  .svc-table td::before { content: attr(data-label); color: var(--muted, inherit); font-size: 13px; }
  .svc-more td { display: block; }
  .svc-more td::before { content: none; }
}
</style>
