<script setup>
import { formatStamp } from "../format"
// Router API access for one classic RAS, always open in Add/Edit. RADIUS already gives Online Users and the Disconnect button; this only lets AccountingPlus read the router's
// own PPP list to show the exact VPN protocol (L2TP, SSTP, OpenVPN) instead of "Unknown". The connection is TLS and the router's certificate must be one the Owner has
// trusted: the first test asks once (one button), a later change asks again; nothing is skipped silently. Owner only.
// When the router's api-ssl has no certificate the test offers a guided one-time setup over SSH with the same username and password: the Owner confirms the router's SSH
// identity once, reviews the exact changes, and only then are they applied (see ng/ras/api_setup.py). Nothing is applied without that confirmation.
import { computed, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import ConfirmDialog from "./ConfirmDialog.vue"
import Icon from "./Icon.vue"
import StatusPill from "./StatusPill.vue"

const props = defineProps({
  form: { type: Object, required: true },           // { api_port, username, password, tls_mode, tls_fingerprint, monitor_enabled }
  address: { type: String, default: "" },           // the router's management IP, edited here
  view: { type: Object, default: null },            // what the server holds for a saved RAS; null while adding one
  host: { type: String, default: "" },              // the address a test uses: the management IP, or the RADIUS source address when that is empty
  nasId: { type: String, default: "" },
  readonly: { type: Boolean, default: false },
  collapsible: { type: Boolean, default: true },    // collapsed under a summary (optional protocol detection) or shown in place (the MikroTik API method)
})
const emit = defineEmits(["update:address", "removed"])

const result = ref(null)                            // the last test of the values on screen
const trust = ref(null)                             // { cert, changed }: the certificate waiting for the Owner's one decision
const testing = ref(false)
const error = ref("")
const removing = ref(null)
const setup = ref(null)                             // the guided setup: { step: offer | host_key | plan | working | done | failed | blocked | nothing, ... }
const sshPort = ref(22)
const GOOD = new Set(["ok", "accepted"])
const STEPS = ["tcp", "tls", "login", "version", "ppp_active"]

const edited = computed(() => {
  const v = props.view, f = props.form
  if (!v) return true
  return !!f.password || Number(f.api_port) !== v.api_port || (f.username || "").trim() !== v.username || (f.tls_fingerprint || "") !== (v.tls_fingerprint || "")
})
const shown = computed(() => {
  if (result.value) return { status: result.value.status, monitoring: result.value.monitoring, version: result.value.version, identity: result.value.identity, seen: result.value.sessions_seen, last: "" }
  const v = props.view
  if (v && !edited.value) return { status: v.configured ? v.status : "not_configured", monitoring: v.monitoring, version: v.routeros_version, identity: v.identity, seen: v.router_sessions, last: v.last_ok_at }
  return { status: props.view ? "unknown" : "not_configured", monitoring: "unknown", version: "", identity: "", seen: null, last: "" }
})
const passed = computed(() => shown.value.status === "connected" && shown.value.monitoring === "available")
const statusLabel = (status) => { const key = "mg_s_" + status; const word = t(key); return word !== key ? word : status }
const pillState = computed(() => (shown.value.status === "connected" ? "connected" : ["unknown", "not_configured"].includes(shown.value.status) ? shown.value.status : shown.value.status === "certificate_unpinned" ? "warning" : "failed"))
const stepLines = computed(() => STEPS.map((key) => {
  const raw = result.value && result.value.steps ? result.value.steps[key] : undefined
  return raw === undefined ? null : { key, ok: GOOD.has(raw), text: t("mg_r_" + raw) }
}).filter(Boolean))
const open = computed(() => true)                    // always shown: the router API settings are a normal part of Add/Edit RAS, not something to hunt for
const rootTag = computed(() => (props.collapsible ? "details" : "div"))
const hex = (value) => (value || "").replace(/(.{2})(?=.)/g, "$1:").toUpperCase()
const when = (stamp) => (stamp ? formatStamp(stamp) : "")

function body() {
  const f = props.form
  const out = { host: (props.host || "").trim(), api_port: Number(f.api_port) || 8729, username: (f.username || "").trim(), tls_mode: f.tls_mode || "pin", tls_fingerprint: f.tls_fingerprint || "" }
  if (f.password) out.password = f.password
  if (props.nasId) out.nas_id = props.nasId
  return out
}
async function runTest() {
  testing.value = true
  error.value = ""
  trust.value = null
  setup.value = null
  try {
    const answer = await api("/api/management/ras/test", { method: "POST", body: JSON.stringify(body()) })
    result.value = answer
    if (!props.readonly && ["tls_unavailable", "port_unreachable"].includes(answer.status)) setup.value = { step: "offer", reason: answer.status }
    if (answer.status === "certificate_unpinned" && answer.certificate) trust.value = { cert: answer.certificate, changed: false }
    else if (answer.status === "certificate_failed" && props.form.tls_fingerprint) {
      // the router answers with a different certificate than the trusted one: show it, and let the Owner decide
      try { trust.value = { cert: await api("/api/management/ras/certificate", { method: "POST", body: JSON.stringify({ host: body().host, api_port: body().api_port }) }), changed: true } }
      catch { /* the status line already says the certificate failed */ }
    }
  } catch (exc) { result.value = null; error.value = errorText(exc.message) } finally { testing.value = false }
}
// ---- the guided one-time setup. Every call names the router and the account; the server never applies anything the Owner has not confirmed.
function setupBody(extra = {}) {
  const f = props.form
  const out = { host: (props.host || "").trim(), api_port: Number(f.api_port) || 8729, ssh_port: Number(sshPort.value) || 22, username: (f.username || "").trim(), ...extra }
  if (f.password) out.password = f.password
  if (props.nasId) out.nas_id = props.nasId
  return out
}
async function setupCall(step, extra = {}) {
  setup.value = { ...setup.value, busy: true }
  try { return await api("/api/management/ras/setup/" + step, { method: "POST", body: JSON.stringify(setupBody(extra)) }) }
  catch (exc) { setup.value = { step: "blocked", blocker: "", detail: errorText(exc.message) }; return null }
}
function setupAnswer(answer, keep = {}) {
  if (!answer) return
  if (answer.step === "host_key") setup.value = { step: "host_key", hostKey: answer.host_key }
  else if (answer.step === "plan") setup.value = { step: "plan", plan: answer.plan, ...keep }
  else if (answer.step === "nothing_to_do") setup.value = { step: "nothing" }
  else setup.value = { step: "blocked", blocker: answer.blocker, detail: answer.detail || "", keep }
}
async function setupContinue() { setupAnswer(await setupCall("plan")) }
async function setupTrustIdentity() {
  const identity = setup.value.hostKey.fingerprint
  setupAnswer(await setupCall("plan", { ssh_fingerprint: identity }), { identity })
}
async function setupApply() {
  const { plan } = setup.value
  setup.value = { step: "working", plan }
  const answer = await setupCall("apply", { ssh_fingerprint: plan.ssh_fingerprint, plan_hash: plan.hash, confirm: true })
  if (!answer) return
  if (answer.step === "done") {
    props.form.tls_mode = "pin"
    props.form.tls_fingerprint = answer.fingerprint                      // the certificate the router really presents, checked against the one it created
    result.value = answer.test
    setup.value = { step: "done", info: answer }
  } else if (answer.step === "failed") setup.value = { step: "failed", failure: answer.failure, detail: answer.detail || "", restored: answer.restored }
  else setupAnswer(answer)
}
const blockerText = (code, detail) => {
  const known = t("su_b_" + code)
  return (known !== "su_b_" + code ? known : code || "") + (detail && !["ssh_host_key_changed", "setup_plan_changed", "api_ssl_missing"].includes(code) ? " (" + detail + ")" : "")
}
const actionText = (a) => {
  if (a.kind === "create_ca") return t("su_plan_create_ca").replace("{name}", a.name).replace("{days}", String(a.days_valid))
  if (a.kind === "sign_ca") return t("su_plan_sign_ca").replace("{name}", a.name)
  if (a.kind === "create_certificate") return t("su_plan_create").replace("{name}", a.name).replaceAll("{cn}", a.common_name).replace("{days}", String(a.days_valid))
  if (a.kind === "sign_certificate") return t("su_plan_sign").replace("{name}", a.name).replace("{ca}", a.ca)
  if (a.kind === "bind_certificate") return t(a.reuse ? "su_plan_bind_reuse" : "su_plan_bind").replace("{to}", a.to).replace("{from}", a.from)
  return t("su_plan_enable")
}
async function trustAndRetest() {
  props.form.tls_mode = "pin"
  props.form.tls_fingerprint = trust.value.cert.fingerprint
  trust.value = null
  await runTest()
}
async function removeAccess() {
  removing.value.busy = true
  try {
    const fresh = await api("/api/ras/nas/" + props.nasId + "/management", { method: "DELETE" })
    removing.value = null
    result.value = null
    emit("removed", fresh)
  } catch (exc) { removing.value = null; error.value = errorText(exc.message) }
}
</script>

<template>
  <component :is="rootTag" class="av" :class="{ inline: !collapsible }" data-section="router-access" :open="collapsible ? open : undefined">
    <summary v-if="collapsible">{{ t('av_title') }}</summary>
    <p v-if="collapsible" class="hint"><Icon name="info" :size="12" /> {{ t('av_lead') }}</p>
    <!-- the related fields together: management IP, API port, account -->
    <div class="av-grid">
      <label class="field"><span>{{ t('av_ip') }}</span>
        <input :value="address" class="tech" dir="ltr" autocomplete="off" :placeholder="host" :disabled="readonly" data-field="av-ip" @input="emit('update:address', $event.target.value)" /></label>
      <label class="field"><span>{{ t('mg_port') }}</span><input v-model.number="form.api_port" type="number" min="1" max="65535" class="tech" dir="ltr" :disabled="readonly" data-field="av-port" /></label>
      <label class="field"><span>{{ t('mg_user') }}</span><input v-model="form.username" class="tech" dir="ltr" autocomplete="off" maxlength="64" :disabled="readonly" data-field="av-user" /></label>
      <label class="field"><span>{{ t('mg_password') }}</span>
        <input v-model="form.password" type="password" dir="ltr" autocomplete="new-password" maxlength="256" :placeholder="view && view.password_set ? '••••••••••••' : ''" :disabled="readonly" data-field="av-password" /></label>
    </div>
    <p class="hint av-keep">{{ t('mg_passwordKeep') }}</p>

    <div class="row av-actions">
      <button type="button" data-action="av-test" :disabled="testing" @click="runTest"><Icon name="refresh" :size="14" />{{ testing ? t('mg_testing') : t('av_test') }}</button>
      <span class="spacer" />
      <button v-if="!readonly && view && view.password_set" type="button" class="quiet danger-text" data-action="av-remove" @click="removing = { busy: false }">{{ t('av_remove') }}</button>
    </div>
    <p v-if="error" class="error" role="alert" data-block="av-error"><Icon name="alert" :size="16" />{{ error }}</p>

    <div v-if="trust" class="av-trust" data-block="trust">
      <b>{{ trust.changed ? t('av_trustChangedTitle') : t('av_trustTitle') }}</b>
      <p>{{ trust.changed ? t('av_trustChanged') : t('av_trustFirst') }}</p>
      <p class="hint"><bdi class="tech" dir="ltr" data-field="av-fingerprint">{{ hex(trust.cert.fingerprint) }}</bdi></p>
      <p v-if="trust.cert.subject" class="hint">{{ t('mg_certSubject') }}: <bdi class="tech">{{ trust.cert.subject }}</bdi>
        <span v-if="trust.cert.self_signed" class="chip">{{ t('mg_certSelf') }}</span><span v-if="trust.cert.expired" class="chip off">{{ t('mg_certExpired') }}</span>
        <span v-if="trust.cert.not_after"> · {{ t('mg_certUntil') }} <bdi>{{ when(trust.cert.not_after) }}</bdi></span></p>
      <div class="row">
        <button v-if="!readonly" type="button" class="primary" data-action="av-trust" @click="trustAndRetest">{{ t('av_trustButton') }}</button>
        <button type="button" class="quiet" data-action="av-trust-cancel" @click="trust = null">{{ t('cancel') }}</button>
      </div>
    </div>

    <div v-if="setup && setup.step === 'offer'" class="av-trust" data-block="setup-offer">
      <b>{{ t('su_offerTitle') }}</b>
      <p>{{ setup.reason === 'port_unreachable' ? t('su_offerClosed') : t('su_offerNoCert') }} {{ t('su_offerBody') }}</p>
      <div class="row">
        <label class="field su-port"><span>{{ t('su_sshPort') }}</span><input v-model.number="sshPort" type="number" min="1" max="65535" class="tech" dir="ltr" data-field="su-ssh-port" /></label>
      </div>
      <div class="row">
        <button type="button" class="primary" data-action="su-continue" :disabled="setup.busy" @click="setupContinue">{{ t('su_continue') }}</button>
        <button type="button" class="quiet" data-action="su-cancel" @click="setup = null">{{ t('cancel') }}</button>
      </div>
    </div>

    <div v-else-if="setup && setup.step === 'host_key'" class="av-trust" data-block="setup-host-key">
      <b>{{ t('su_hostKeyTitle') }}</b>
      <p>{{ t('su_hostKeyBody') }}</p>
      <p class="hint">{{ t('su_algorithm') }}: <bdi class="tech">{{ setup.hostKey.algorithm }}</bdi></p>
      <p class="hint"><bdi class="tech" dir="ltr" data-field="su-ssh-fingerprint">{{ setup.hostKey.fingerprint }}</bdi></p>
      <p v-if="setup.hostKey.legacy" class="notice" data-hint="legacy"><Icon name="alert" :size="16" />{{ t('su_hostKeyLegacy') }}</p>
      <div class="row">
        <button type="button" class="primary" data-action="su-trust-identity" :disabled="setup.busy" @click="setupTrustIdentity">{{ t('su_trustContinue') }}</button>
        <button type="button" class="quiet" data-action="su-cancel" @click="setup = null">{{ t('cancel') }}</button>
      </div>
    </div>

    <div v-else-if="setup && (setup.step === 'plan' || setup.step === 'working')" class="av-trust" data-block="setup-plan">
      <b>{{ t('su_planTitle') }}</b>
      <p class="hint">{{ t('su_planRouter').replace('{name}', setup.plan.router.identity).replace('{version}', setup.plan.router.version) }}</p>
      <ol class="su-actions" data-block="setup-actions"><li v-for="(action, index) in setup.plan.actions" :key="index" :data-action-kind="action.kind">{{ actionText(action) }}</li></ol>
      <p class="hint"><Icon name="lock" :size="12" /> {{ t('su_plan_untouched') }}</p>
      <details><summary>{{ t('su_plan_commands') }}</summary><pre class="tech su-commands" dir="ltr" data-block="setup-commands">{{ setup.plan.commands.join('\n') }}</pre></details>
      <p v-if="setup.step === 'working'" class="hint" role="status"><Icon name="refresh" :size="12" /> {{ t('su_working') }}</p>
      <div class="row">
        <button type="button" class="primary" data-action="su-apply" :disabled="setup.step === 'working'" @click="setupApply">{{ t('su_apply') }}</button>
        <button type="button" class="quiet" data-action="su-cancel" :disabled="setup.step === 'working'" @click="setup = null">{{ t('cancel') }}</button>
      </div>
    </div>

    <div v-else-if="setup && setup.step === 'done'" class="av-trust su-done" data-block="setup-done">
      <b><Icon name="check" :size="14" /> {{ t('su_doneTitle') }}</b>
      <p>{{ t(setup.info.certificate.created ? 'su_done_created' : 'su_done_reused').replace('{name}', setup.info.certificate.name).replace('{ca}', setup.info.certificate.ca || '') }} {{ t(setup.info.cross_checked ? 'su_crossChecked' : 'su_notCrossChecked') }}</p>
      <p class="hint"><bdi class="tech" dir="ltr">{{ hex(setup.info.fingerprint) }}</bdi></p>
      <p class="hint">{{ t('su_saveHint') }}</p>
    </div>

    <div v-else-if="setup && setup.step === 'failed'" class="av-trust" data-block="setup-failed">
      <b><Icon name="alert" :size="14" /> {{ t('su_failedTitle') }}</b>
      <p>{{ blockerText(setup.failure, setup.detail) }}</p>
      <p class="hint">{{ setup.restored && !setup.restored.errors.length ? t('su_rolledBack') : t('su_notRolledBack').replace('{errors}', setup.restored ? setup.restored.errors.join(', ') : '') }}</p>
      <div class="row"><button type="button" class="quiet" data-action="su-cancel" @click="setup = null">{{ t('close') }}</button></div>
    </div>

    <div v-else-if="setup && (setup.step === 'blocked' || setup.step === 'nothing')" class="av-trust" data-block="setup-blocked">
      <b>{{ setup.step === 'nothing' ? t('su_nothing') : t('su_blockedTitle') }}</b>
      <p v-if="setup.step === 'blocked'">{{ blockerText(setup.blocker, setup.detail) }}</p>
      <div class="row"><button type="button" class="quiet" data-action="su-cancel" @click="setup = null">{{ t('close') }}</button></div>
    </div>

    <div class="av-status" data-block="av-status">
      <div class="row">
        <StatusPill :state="pillState" :label="statusLabel(shown.status)" />
        <span v-if="shown.version" class="hint"><bdi dir="ltr">{{ t('mg_version').replace('{v}', shown.version) }}</bdi></span>
        <span v-if="shown.identity" class="hint"><bdi dir="ltr">{{ t('mg_identity').replace('{n}', shown.identity) }}</bdi></span>
        <span v-if="shown.seen != null" class="hint">{{ t('mg_seen').replace('{n}', String(shown.seen)) }}</span>
        <span v-if="shown.last" class="hint">{{ t('mg_lastOk').replace('{when}', when(shown.last)) }}</span>
      </div>
      <ul v-if="stepLines.length && shown.status !== 'connected'" class="plain-list av-steps" data-block="av-steps">
        <li v-for="line in stepLines" :key="line.key" :data-step="line.key"><Icon :name="line.ok ? 'check' : 'alert'" :size="12" /> {{ t('mg_step_' + line.key) }} — {{ line.text }}</li>
      </ul>
    </div>

    <label class="check" :class="{ locked: !passed && !form.monitor_enabled }" :title="t('av_detectHint')">
      <input v-model="form.monitor_enabled" type="checkbox" :disabled="readonly || (!passed && !form.monitor_enabled)" data-field="av-detect" /> {{ t('av_detect') }}</label>
    <p v-if="!readonly && !passed && !form.monitor_enabled" class="hint" data-hint="need-test"><Icon name="lock" :size="12" /> {{ t('av_needTest') }}</p>

    <ConfirmDialog v-if="removing" :title="t('av_removeTitle')" :confirm-label="t('av_remove')" :busy="removing.busy" @cancel="removing = null" @confirm="removeAccess">
      <p>{{ t('av_removeBody') }}</p>
    </ConfirmDialog>
  </component>
</template>

<style scoped>
.av { min-width: 0; display: grid; gap: 8px; }
details.av { border: 1px solid var(--line); border-radius: var(--radius); padding: 8px 12px; }
details.av > summary { cursor: pointer; font-weight: 600; font-size: 13.5px; }
details.av > .hint { margin-block-end: 6px; }
details.av[open] > summary { margin-block-end: 2px; }
.av-grid { display: grid; grid-template-columns: minmax(140px, 1.3fr) minmax(90px, 0.6fr) minmax(120px, 1fr) minmax(130px, 1fr); gap: 8px 10px; align-items: start; min-width: 0; }
.av select, .av input:not([type="checkbox"]) { width: 100%; max-width: 100%; min-width: 0; box-sizing: border-box; text-overflow: ellipsis; }
.av .field, .av .row { min-width: 0; }
.av-keep { margin: -4px 0 0; }
.av-actions { align-items: center; flex-wrap: wrap; }
.av-status { display: grid; gap: 6px; }
.av-status .row { align-items: center; flex-wrap: wrap; gap: 6px 14px; }
.av-steps { margin: 0; padding: 0; list-style: none; display: grid; gap: 3px; font-size: 13.5px; }
.av-trust { border: 1px dashed var(--accent-line); border-radius: var(--radius); padding: 10px 12px; display: grid; gap: 6px; min-width: 0; overflow-wrap: anywhere; }
.av-trust p { margin: 0; }
.av .check.locked { opacity: 0.6; }
.su-port { max-width: 120px; }
.su-actions { margin: 0; padding-inline-start: 20px; display: grid; gap: 3px; font-size: 14px; }
.su-commands { margin: 6px 0 0; padding: 8px 10px; background: var(--surface-2); border-radius: var(--radius); font-size: 12.5px; white-space: pre-wrap; overflow-wrap: anywhere; }
.su-done { border-style: solid; }
@media (max-width: 760px) { .av-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
@media (max-width: 460px) { .av-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
