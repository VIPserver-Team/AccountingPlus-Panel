<script setup>
// One compact panel that changes what an administrator normally changes on a customer, in place (IBSng's "Edit User"): username (shown), new password, ISP, group, expiry date, traffic quota,
// Multi-Login limit, the three service families and enabled / disabled, with ONE Save. Renewal, the per-protocol editor and the other technical controls are folded under Advanced.
// Save sends only what was CHANGED, to the same backend routes as before, one after the other: the ISP transfer (/api/customers/bulk/reassign), the account fields (POST /api/customers/{id}),
// the service families (/api/business/customers/{id}/entitlements) and the password (/api/customers/{id}/password). That is NOT one atomic operation and the panel never claims it is: each part
// reports its own result, a part that failed keeps the administrator's input in the form, and the parts that succeeded are shown from the server's own answer.
// The backend validates, audits and enforces scope and permissions on every one of them.
import DateInput from "./DateInput.vue"
import { computed, onMounted, ref, watch } from "vue"
import { api, forgetKey, keyFor } from "../api"
import { errorText, t } from "../i18n"
import { formatToman } from "../money"
import { can, isOwner, usableBy } from "../manage"
import { notify } from "../notify"
import { familyById } from "../services"
import CustomerServices from "./CustomerServices.vue"

const props = defineProps({ customerId: { type: String, required: true } })
const emit = defineEmits(["saved", "close"])

const GB = 1024 ** 3, MB = 1024 ** 2
const record = ref(null)
const groups = ref([])
const isps = ref([])
const ispCeiling = ref(0)
const busy = ref(false)
const error = ref("")
const done = ref("")
const form = ref(null)
let opened = null
const password = ref("")
const username = ref("")
const showPassword = ref(false)
const renewDays = ref("")
const ent = ref(null)                  // the customer's service entitlements (the server's own answer), for the three family switches
const famOn = ref({})                  // family id -> the switch as the administrator left it
const advOpen = ref(false)
const advanced = ref(null)

const mayStatus = computed(() => can("customers.status"))
const mayGroup = computed(() => can("customers.group") && groups.value.length > 0)
const mayExpiry = computed(() => can("customers.expiry"))
const mayQuota = computed(() => can("customers.quota"))
const maySessions = computed(() => can("customers.sessions"))
const mayTransfer = computed(() => isOwner() && isps.value.length > 1)
const mayPassword = computed(() => can("customers.password.change"))
const mayRename = computed(() => can("customers.edit"))
const mayRenew = computed(() => can("customers.renew"))
const mayServices = computed(() => can("customers.services"))
const FAMILIES = ["classic_vpn", "proxy", "wireguard"]
const famRows = computed(() => (ent.value?.services || []).filter((row) => FAMILIES.includes(row.id)))
const famLabel = (id) => t(familyById(id)?.label || id)
// a switch can be turned on only when the server says the customer may have the family (the ISP offers it); an exception for the customer is an Advanced decision
const famLocked = (row) => !mayServices.value || !ent.value?.can_edit || (!famOn.value[row.id] && !row.entitled && !row.can_enable)
// what each switch stands for, in words: where the current state comes from
function famCaption(row) {
  if (row.entitled) return row.override === "enabled" ? t("ce3_famCustomerOn") : t("ce3_famFromGroup")
  if (row.override === "disabled") return t("ce3_famCustomerOff")
  return !row.isp_allows ? t("ce3_famNotOffered") : ""
}
// the override each changed switch asks for: OFF is an explicit "off for this customer"; ON goes back to the group's own setting when the group offers the family, else it is an explicit "on"
const famChanges = computed(() => Object.fromEntries(famRows.value.filter((row) => !!famOn.value[row.id] !== !!row.entitled).map((row) => [row.id, famOn.value[row.id] ? (row.group_offers ? "inherit" : "enabled") : "disabled"])))

const quotaBytes = (f) => Math.round(Number(f.quota_amount) * (f.quota_unit === "MB" ? MB : GB))
const dateOf = (iso) => (iso ? String(iso).slice(0, 10) : "")
const groupChoices = computed(() => {
  const r = record.value, isp = form.value?.reseller_id
  const choices = groups.value.filter((g) => usableBy(g, isp) || (isp === r?.reseller_id && g.id === r.group_id))
  if (r && isp === r.reseller_id && !choices.some((g) => g.id === r.group_id)) {
    choices.unshift({ id: r.group_id, name: r.group_name })
  }
  return choices
})
const groupQuotaText = computed(() => {
  const r = record.value
  if (!r) return ""
  if (r.group_quota_mode === "unlimited") return t("unlimited")
  if (r.group_quota_bytes) return (r.group_quota_bytes / GB).toFixed(1).replace(/\.0$/, "") + " GB"
  return t("storedOpen")
})
const groupCapText = computed(() => (record.value && record.value.group_session_cap != null ? String(record.value.group_session_cap) : "—"))

async function load(keep = null) {
  error.value = ""
  try {
    record.value = await api("/api/customers/" + props.customerId)
    groups.value = can("groups.read") ? (await api("/api/groups")).items || [] : []
    try { isps.value = can("resellers.read") ? (await api("/api/resellers")).items || [] : [] } catch { isps.value = [] }
    try { ent.value = await api("/api/business/customers/" + props.customerId + "/entitlements") } catch { ent.value = null }     // no switches when the server will not say
    famOn.value = Object.fromEntries((ent.value?.services || []).filter((row) => FAMILIES.includes(row.id)).map((row) => [row.id, !!row.entitled]))
    ispCeiling.value = Number(isps.value.find((row) => row.id === record.value.reseller_id)?.max_session_cap) || 0
    const stored = record.value.customer_quota_bytes
    const custom = stored ? (stored >= GB || stored % GB === 0 ? { quota_amount: +(stored / GB).toFixed(2), quota_unit: "GB" } : { quota_amount: +(stored / MB).toFixed(2), quota_unit: "MB" }) : { quota_amount: "", quota_unit: "GB" }
    const cap = record.value.session_cap_override
    form.value = {
      status: record.value.status === "disabled" ? "disabled" : "active", group_id: record.value.group_id, reseller_id: record.value.reseller_id,
      expires_on: dateOf(record.value.expires_at), no_expiry: false,
      quota_mode: record.value.quota_mode || "inherit", ...custom,
      cap_mode: cap === null || cap === undefined ? "inherit" : "custom", cap_value: cap ?? "",
    }
    opened = { ...form.value }
    password.value = ""
    username.value = record.value.username
    if (keep) {                                           // a part that failed to save keeps what the administrator typed
      if (keep.isp) Object.assign(form.value, { reseller_id: keep.form.reseller_id, group_id: keep.form.group_id })
      if (keep.account) Object.assign(form.value, { status: keep.form.status, expires_on: keep.form.expires_on, no_expiry: keep.form.no_expiry, quota_mode: keep.form.quota_mode, quota_amount: keep.form.quota_amount, quota_unit: keep.form.quota_unit, cap_mode: keep.form.cap_mode, cap_value: keep.form.cap_value, ...(keep.isp ? {} : { group_id: keep.form.group_id }) })
      if (keep.services) famOn.value = { ...famOn.value, ...keep.fam }
      if (keep.password) password.value = keep.password
      if (keep.username) username.value = keep.username
    }
  } catch (exc) { error.value = errorText(exc.message) }
}
onMounted(load)

// what the administrator changed, in the shape the server takes
function changes() {
  const f = form.value, o = opened, body = {}
  if (!f) return body
  if (f.status !== o.status) body.status = f.status
  if (f.group_id !== o.group_id && f.reseller_id === o.reseller_id) body.group_id = f.group_id
  if (f.no_expiry) body.clear_expiry = true
  else if (f.expires_on && f.expires_on !== o.expires_on) body.expires_at = new Date(f.expires_on + "T23:59:59").toISOString()
  if (f.quota_mode !== o.quota_mode || (f.quota_mode === "limited" && quotaBytes(f) !== quotaBytes(o))) {
    body.quota_mode = f.quota_mode
    if (f.quota_mode === "limited") body.traffic_quota_bytes = quotaBytes(f)
  }
  if (f.cap_mode !== o.cap_mode || (f.cap_mode === "custom" && Number(f.cap_value) !== Number(o.cap_value))) body.session_cap_override = f.cap_mode === "custom" ? Number(f.cap_value) : null
  return body
}
const ispChanged = computed(() => !!form.value && form.value.reseller_id !== record.value?.reseller_id)
const famChanged = computed(() => Object.keys(famChanges.value).length > 0)
const usernameChanged = computed(() => mayRename.value && username.value !== record.value?.username)
const dirty = computed(() => !!form.value && (Object.keys(changes()).length > 0 || ispChanged.value || famChanged.value || usernameChanged.value || (mayPassword.value && !!password.value)))

async function save() {
  if (!dirty.value || busy.value || (ispChanged.value && !form.value.group_id)) return
  error.value = ""; done.value = ""
  busy.value = true
  const body = changes()
  const snapshot = { form: JSON.parse(JSON.stringify(form.value)), fam: { ...famOn.value }, password: password.value, username: username.value }
  const ok = [], bad = [], failed = { isp: false, account: false, services: false, password: false, username: false }
  let stop = false
  try {
    // 1. the ISP transfer (it moves the customer's scope, so nothing else is tried when the server refuses it)
    if (ispChanged.value) {
      try {
        const base = { ids: [props.customerId], reseller_id: form.value.reseller_id, group_id: form.value.group_id }
        const preview = await api("/api/customers/bulk/reassign", { method: "POST", body: JSON.stringify({ ...base, preview: true }) })
        const first = (preview.results || [])[0]
        if (!first?.ok) throw new Error(first?.error || "reassign_refused")
        const result = await api("/api/customers/bulk/reassign", { method: "POST", body: JSON.stringify({ ...base, confirm: true }) })
        const moved = result.results?.[0]
        if (!moved?.ok) throw new Error(moved?.error || "reassign_refused")
        Object.assign(opened, { reseller_id: base.reseller_id, group_id: base.group_id })
        Object.assign(record.value, { reseller_id: base.reseller_id, group_id: base.group_id })
        ok.push(t("ce3_stepIsp"))
      } catch (exc) { failed.isp = true; stop = true; bad.push(t("ce3_stepIsp") + " (" + errorText(exc.message) + ")") }
    }
    // 2. the account fields
    if (!stop && Object.keys(body).length) {
      try { await api("/api/customers/" + props.customerId, { method: "POST", body: JSON.stringify(body) }); ok.push(t("ce3_stepAccount")) }
      catch (exc) { failed.account = true; bad.push(t("ce3_stepAccount") + " (" + errorText(exc.message) + ")") }
    }
    if (!stop && usernameChanged.value) {
      try {
        await api("/api/customers/" + props.customerId + "/username", { method: "POST", body: JSON.stringify({ username: snapshot.username }) })
        ok.push(t("username"))
      } catch (exc) { failed.username = true; bad.push(t("username") + " (" + errorText(exc.message) + ")") }
    }
    // Apply entitlements after the rename so new provisioning uses the saved username.
    if (!stop && famChanged.value) {
      try {
        const answer = await api("/api/business/customers/" + props.customerId + "/entitlements", { method: "POST", body: JSON.stringify({ changes: famChanges.value, wireguard_group_id: null, exceptions: [], note: "" }) })
        ok.push(t("ce3_stepServices"))
        for (const r of (answer.results || []).filter((x) => !x.ok && x.state !== "disabled")) {
          bad.push(famLabel(r.family) + " (" + errorText(String(r.code || "").split(":").pop()) + ")")
          if (r.code === "wireguard_group_choice" && advanced.value) { advanced.value.open = true; advOpen.value = true }
        }
      } catch (exc) { failed.services = true; bad.push(t("ce3_stepServices") + " (" + errorText(exc.message) + ")") }
    }
    // 4. the new password
    if (!stop && mayPassword.value && password.value) {
      try { await api("/api/customers/" + props.customerId + "/password", { method: "POST", body: JSON.stringify({ password: password.value }) }); ok.push(t("ce3_stepPassword")) }
      catch (exc) { failed.password = true; bad.push(t("ce3_stepPassword") + " (" + errorText(exc.message) + ")") }
    }
    if (stop) {                                                         // what was not even tried stays in the form too
      failed.account = failed.account || Object.keys(body).length > 0
      failed.services = failed.services || famChanged.value
      failed.password = failed.password || (mayPassword.value && !!password.value)
      failed.username = failed.username || usernameChanged.value
    }
    await load(bad.length ? {
      ...failed, form: snapshot.form, fam: snapshot.fam,
      password: failed.password ? snapshot.password : "",
      username: failed.username ? snapshot.username : "",
    } : null)
    if (!bad.length) { done.value = t("ce2_saved"); notify(done.value) }
    else {
      error.value = (ok.length ? t("ce3_saved").replace("{parts}", ok.join("، ")) + " " : "") + t("ce3_failed").replace("{parts}", bad.join("، ")) + (stop ? " " + t("ce3_skipped") : ok.length ? " " + t("ce3_notAtomic") : "")
      showPassword.value = false
    }
    if (ok.length) emit("saved")
  } finally { busy.value = false }
}

// A customer expires at the EARLIEST of the fixed date, the relative validity and the renewal (the backend's rule), so a fixed expiry date that is already past keeps an expired customer
// out after a renewal. The panel says so and offers to move the fixed date with the renewal; afterwards it reports what the backend now says about admission.
const renewMoveFixed = ref(true)
const renewNote = ref("")
const renewNoteBad = ref(false)
const canMoveFixed = computed(() => can("customers.expiry"))
const renewQuote = ref(null)
let quoteTimer = null
watch(renewDays, (value) => {
  clearTimeout(quoteTimer)
  renewQuote.value = null
  const days = Number(value)
  if (!days || !record.value) return
  quoteTimer = setTimeout(async () => {
    const q = new URLSearchParams({ reseller_id: record.value.reseller_id, operation: "renew", group_id: record.value.group_id, duration_days: String(days) })
    try { renewQuote.value = await api("/api/pricing/quote?" + q) } catch { renewQuote.value = null }       // no pricing permission: no price shown
  }, 300)
})
const denyText = (reason) => { const key = "rn_deny_" + reason; const word = t(key); return word !== key ? word : String(reason || "") }
async function renew() {
  error.value = ""; done.value = ""; renewNote.value = ""
  const days = Number(renewDays.value)
  if (!days) return
  busy.value = true
  const alsoDate = !!record.value?.expires_at && renewMoveFixed.value && canMoveFixed.value
  const body = { renew_seconds: days * 86400, ...(alsoDate ? { expires_at: new Date(Date.now() + days * 86400_000).toISOString() } : {}) }
  try {
    await api("/api/customers/" + props.customerId, { method: "POST", headers: { "Idempotency-Key": keyFor("renew:" + props.customerId, body) }, body: JSON.stringify(body) })
    forgetKey("renew:" + props.customerId, body)
    renewDays.value = ""
    renewMoveFixed.value = true                       // every renewal starts from the default choice again
    await load()
    const admission = record.value?.admission
    renewNoteBad.value = admission?.allowed === false
    renewNote.value = admission?.allowed === false ? t("rn_stillDenied").replace("{why}", denyText(admission.deny_reason)) : t("rn_doneOne").replace("{days}", String(days))
    emit("saved")
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = false }
}
</script>

<template>
  <section v-if="form" class="cep" data-view="customer-edit" data-testid="customer-edit">
    <form class="cep-form" @submit.prevent="save">
      <div class="cep-grid">
        <label v-if="mayRename" class="field"><span>{{ t('username') }}</span><input v-model="username" class="tech" dir="ltr" required maxlength="64" :disabled="busy" data-field="edit-username" /></label>
        <div v-else class="field"><span>{{ t('username') }}</span><b class="tech cep-user" dir="ltr" data-field="edit-username">{{ record.username }}</b></div>
        <label v-if="mayPassword" class="field" data-section="password"><span>{{ t('ce3_passwordChange') }}</span>
          <span class="cep-pair">
            <input v-model="password" :type="showPassword ? 'text' : 'password'" dir="ltr" autocomplete="new-password" :placeholder="t('ce3_passwordHint')" data-field="edit-password" :aria-label="t('ce3_passwordChange')" />
            <button class="quiet" type="button" data-action="edit-password-show" @click="showPassword = !showPassword">{{ showPassword ? t('ce2_hide') : t('ce2_show') }}</button>
          </span></label>
        <label class="field"><span>{{ t('homeIsp') }}</span>
          <select v-model="form.reseller_id" :disabled="!mayTransfer" data-field="edit-isp" @change="form.group_id = groupChoices.some((g) => g.id === form.group_id) ? form.group_id : (groupChoices[0]?.id || '')">
            <option v-for="row in (isps.length ? isps : [{ id: record.reseller_id, name: record.reseller_name }])" :key="row.id" :value="row.id">{{ row.name }}</option>
          </select></label>
        <label class="field"><span>{{ t('group') }}</span>
          <select v-model="form.group_id" :disabled="!mayGroup && !ispChanged" data-field="edit-group"><option v-for="row in groupChoices" :key="row.id" :value="row.id">{{ row.name }}</option></select></label>
        <div class="field"><span>{{ t('expiry') }}</span>
          <div class="cep-pair">
            <DateInput v-model="form.expires_on"  dir="ltr" :disabled="!mayExpiry || form.no_expiry" data-field="edit-expiry" :aria-label="t('expiry')" />
            <label class="check"><input v-model="form.no_expiry" type="checkbox" :disabled="!mayExpiry || !record.expires_at" data-field="edit-no-expiry" />{{ t('ce2_noExpiry') }}</label>
          </div>
          <span v-if="!record.expires_at && record.relative_seconds" class="hint">{{ t('ce2_relative').replace('{n}', String(Math.round(record.relative_seconds / 86400))) }}</span></div>
        <div class="field"><span>{{ t('quota') }}</span>
          <div class="cep-pair">
            <select v-model="form.quota_mode" :disabled="!mayQuota" data-field="traffic-mode" :aria-label="t('quota')">
              <option value="inherit">{{ t('pl_inheritGroup') }} ({{ groupQuotaText }})</option>
              <option value="unlimited">{{ t('pl_customUnlimited') }}</option>
              <option value="limited">{{ t('pl_customFixed') }}</option>
            </select>
            <template v-if="form.quota_mode === 'limited'">
              <input v-model="form.quota_amount" type="number" min="0.01" step="any" required dir="ltr" :disabled="!mayQuota" data-field="traffic-amount" :aria-label="t('pl_amount')" />
              <select v-model="form.quota_unit" :disabled="!mayQuota" data-field="traffic-unit" :aria-label="t('pl_amount')"><option value="GB">GB</option><option value="MB">MB</option></select>
            </template>
          </div></div>
        <div class="field"><span>{{ t('ml_label') }}</span>
          <div class="cep-pair">
            <select v-model="form.cap_mode" :disabled="!maySessions" data-field="multilogin-mode" :aria-label="t('ml_label')">
              <option value="inherit">{{ t('pl_inheritGroup') }} ({{ groupCapText }})</option>
              <option value="custom">{{ t('pl_custom') }}</option>
            </select>
            <input v-if="form.cap_mode === 'custom'" v-model="form.cap_value" type="number" min="1" :max="ispCeiling || undefined" step="1" required dir="ltr" :disabled="!maySessions" data-field="multilogin-value" :aria-label="t('ml_max')" />
          </div>
          <span v-if="form.cap_mode === 'custom' && ispCeiling" class="hint">{{ t('pl_ispCeiling').replace('{n}', String(ispCeiling)) }}</span></div>
        <div class="field"><span>{{ t('status') }}</span>
          <label class="check cep-switch"><input type="checkbox" :checked="form.status === 'active'" :disabled="!mayStatus" data-field="edit-status" @change="form.status = $event.target.checked ? 'active' : 'disabled'" />{{ form.status === 'active' ? t('ce3_enabled') : t('disabled') }}</label></div>
        <div v-if="famRows.length" class="field cep-wide" data-section="families"><span>{{ t('ce3_families') }}</span>
          <div class="cep-fams">
            <div v-for="row in famRows" :key="row.id" class="cep-fam" :data-family-row="row.id">
              <label class="check cep-switch"><input v-model="famOn[row.id]" type="checkbox" :disabled="famLocked(row)" :data-family-toggle="row.id" />{{ famLabel(row.id) }}</label>
              <span class="hint" :data-family-caption="row.id">{{ famCaption(row) }}</span>
            </div>
          </div>
          <span v-if="famChanged" class="hint" data-testid="family-note">{{ t('ce3_famNote') }}</span></div>
      </div>
      <p v-if="ispChanged" class="notice" role="note" data-testid="edit-isp-note">{{ t('ce2_ispNote') }}</p>
      <div class="cep-save">
        <span v-if="dirty" class="hint">{{ t('cu_unsaved') }}</span>
        <button class="primary" type="submit" :disabled="!dirty || busy || (ispChanged && !form.group_id)" data-action="save-account">{{ t('save') }}</button>
        <button class="quiet" type="button" data-action="edit-close" @click="emit('close')">{{ t('ce2_close') }}</button>
      </div>
    </form>

    <p v-if="error" class="error" role="alert" data-testid="edit-error">{{ error }}</p>
    <p v-else-if="done" class="ok" role="status" data-testid="edit-done">{{ done }}</p>

    <details ref="advanced" class="cep-advanced" data-section="advanced" @toggle="advOpen = $event.target.open">
      <summary>{{ t('ce3_advanced') }}</summary>
      <form v-if="mayRenew" class="cep-line" data-section="renew" @submit.prevent="renew">
        <b>{{ t('renewUser') }}</b>
        <label class="inline">{{ t('renewDays') }} <input v-model="renewDays" type="number" min="1" dir="ltr" data-field="edit-renew-days" /></label>
        <span v-if="renewQuote" class="ce-quote">
          <template v-if="renewQuote.priced"><b><bdi>{{ formatToman(renewQuote.total, renewQuote.currency) }}</bdi></b> {{ t('wToman') }}</template>
          <span v-else class="muted">{{ t('pr_noRenewTariff') }}</span>
        </span>
        <button class="outline" type="submit" :disabled="!renewDays || busy" data-action="renew-submit">{{ t('renewUser') }}</button>
      </form>
      <div v-if="record.expires_at && renewDays" class="notice" role="note" data-testid="renew-fixed"><div>
        {{ t('rn_fixedNotice').replace('{n}', '1') }}
        <label class="check"><input v-model="renewMoveFixed" type="checkbox" :disabled="!canMoveFixed" data-field="renew-move-fixed" />{{ canMoveFixed ? t('rn_moveFixed').replace('{days}', renewDays) : t('rn_noMoveRight') }}</label>
      </div></div>
      <p v-if="renewNote" :class="renewNoteBad ? 'error' : 'notice'" role="status" data-testid="renew-result">{{ renewNote }}</p>
      <div class="cep-services" data-section="protocols">
        <CustomerServices v-if="advOpen" :key="record.id" :customer-id="record.id" @changed="load(); emit('saved')" />
      </div>
    </details>
  </section>
  <p v-else-if="error" class="error" role="alert">{{ error }}</p>
  <p v-else class="hint">{{ t('loading') }}</p>
</template>

<style scoped>
.cep { display: grid; gap: 10px; }
.cep-form { display: grid; gap: 8px; }
.cep-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 260px), 1fr)); gap: 8px 16px; }
.cep-grid .field { display: grid; gap: 4px; align-content: start; }
.cep-wide { grid-column: 1 / -1; }
.cep-user { padding: 6px 0; }
.cep-pair { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.cep-pair select, .cep-pair input[type="number"], .cep-pair input[type="date"], .cep-pair input[type="password"], .cep-pair input[type="text"] { flex: 1 1 120px; min-width: 0; }
.cep-fams { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 200px), 1fr)); gap: 6px 18px; }
.cep-fam { display: grid; gap: 1px; align-content: start; }
.cep-switch { min-height: 30px; }
.cep-save { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.cep-line { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding-block: 8px; }
.cep-line input { flex: 1 1 180px; min-width: 0; max-width: 320px; }
.cep-advanced { border-top: 1px solid var(--line); padding-top: 6px; }
.cep-advanced summary { cursor: pointer; font-weight: 600; padding: 4px 0; color: var(--ink-2); }
.cep-advanced[open] summary { margin-block-end: 6px; }
</style>
