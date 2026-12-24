<script setup>
// Customer details, the IBSng way: what an administrator needs at a glance (ISP, group, status, expiry, traffic, concurrent connections, allowed protocols, servers, password) in ONE
// compact card with a direct Edit, and everything rarely needed (usage details, online sessions, connection log, administrator history, technical identifiers, credential files)
// behind collapsed sections. A protocol chip opens that service's existing configuration, QR and subscription (read only: nothing is created by looking).
import { computed, onMounted, ref, watch } from "vue"
import { useRoute } from "vue-router"
import { api } from "../api"
import { bytes, duration, formatStamp } from "../format"
import CustomerEditPanel from "../components/CustomerEditPanel.vue"
import PersonalLinkDialog from "../components/PersonalLinkDialog.vue"
import Icon from "../components/Icon.vue"
import ServiceDialog from "../components/ServiceDialog.vue"
import StatusPill from "../components/StatusPill.vue"
import { errorText, t, useI18n } from "../i18n"
import { notify } from "../notify"
import { onDataChanged } from "../changes"
import { SERVICES, effectiveOf, engineLabel, partialOf } from "../services"
import { can, canEditCustomer, isOwner, loadMe, me } from "../manage"
import { credentialBody, downloadFile, useFreshDownload } from "../credentialExport"
import FreshPasswordDialog from "../components/FreshPasswordDialog.vue"

const props = defineProps({ customerId: { type: String, default: "" } })      // set: shown inside CustomerPopup (items 15, 16) instead of its own page
const route = useRoute()
const currentId = computed(() => props.customerId || String(route.params.id || ""))
const record = ref(null)
const phones = ref(null)          // GOD only: the backend answers 403 to everyone else, so for them this stays null and the row is never drawn
const families = ref([])
const familyLog = ref([])                                       // WireGuard / proxy connections (/api/presence/history)                                        // proxy / WireGuard presence (read-only evidence, /api/presence/online)
const error = ref("")
const password = ref("")
const services = ref([])
const activity = ref(null)               // { count, maximum, complete, active: [...] }
const editing = ref(String(route.query.tab || "") === "edit")
const personalLink = ref(false)
const linkUrl = ref("")
async function copyLink() {
  try { await navigator.clipboard.writeText(linkUrl.value); notify(t("pl_copied")) } catch { /* the address stays selectable */ }
}
const canLink = computed(() => can("customers.config.share") || can("customers.config.revoke"))
const dialog = ref(null)                 // the service whose configuration popup is open
const open = ref(new Set(["dates", "quota"].includes(String(route.query.tab || "")) ? ["usage"] : ["online", "attempts", "logs", "history"].includes(String(route.query.tab || "")) ? [String(route.query.tab)] : []))
const { locale } = useI18n()
const GB = 1024 ** 3

async function load() {
  const id = currentId.value
  error.value = ""
  password.value = ""
  if (record.value?.id !== id) record.value = null
  try {
    const customer = await api("/api/customers/" + id)
    if (currentId.value !== id) return
    record.value = customer
    phones.value = isOwner() ? (await api("/api/agency/phone/customer/" + id).catch(() => null))?.items ?? null : null
    const [assigned, concurrency, link, present] = await Promise.all([
      api("/api/customers/" + id + "/services").catch(() => null),
      api("/api/customers/" + id + "/concurrency").catch(() => null),
      canLink.value ? api("/api/customers/" + id + "/portal-link").catch(() => null) : null,
      api("/api/presence/online?customer_id=" + encodeURIComponent(id)).catch(() => null),
    ])
    familyLog.value = (await api("/api/presence/history?customer_id=" + encodeURIComponent(id)).catch(() => null))?.items || []
    if (currentId.value === id) {
      services.value = assigned?.items || []
      activity.value = concurrency
      families.value = present?.items || []
      linkUrl.value = link?.path ? location.origin + link.path : ""
      if (props.customerId && canReveal.value && customer.password_available) reveal()        // the popup shows the password at once (items 15, 16)
    }
  } catch (exc) {
    if (currentId.value === id) error.value = errorText(exc.message)
  }
}

const mayEdit = computed(canEditCustomer)
const canReveal = computed(() => can("customers.password.reveal"))
const canView = computed(() => can("customers.config.view"))
async function reveal() {
  error.value = ""
  try {
    const body = await api("/api/customers/credentials", { method: "POST", body: JSON.stringify({ ids: [currentId.value] }) })
    const item = (body.items || [])[0]
    password.value = item && item.available ? item.password : ""
    if (!password.value) error.value = t("cd_noPasswordShown")
  } catch (exc) { error.value = errorText(exc.message) }
}

// ---- the essentials
const protocols = computed(() => SERVICES.filter((s) => effectiveOf(record.value).includes(s.id)))
const partial = computed(() => partialOf(record.value))
const opensDialog = (id) => ["classic_vpn", "wireguard", "proxy"].includes(id) && canView.value
const used = computed(() => {
  const r = record.value
  const fromAdmission = r?.admission?.used_bytes
  return fromAdmission ?? ((r?.bytes_in || 0) + (r?.bytes_out || 0))
})
const quota = computed(() => {
  const r = record.value
  if (!r) return { unlimited: true }
  const unlimited = r.user_quota_mode === "unlimited" || (r.group_quota_mode === "unlimited" && (r.user_quota_mode || "inherit") === "inherit") || r.effective_quota_bytes == null
  return unlimited ? { unlimited: true } : { unlimited: false, total: r.effective_quota_bytes, left: Math.max(0, r.effective_quota_bytes - used.value), percent: Math.min(100, Math.round((used.value / r.effective_quota_bytes) * 100)) }
})
const expiryText = computed(() => {
  const r = record.value
  if (r?.expires_at) return formatStamp(r.expires_at)
  if (r?.relative_seconds) return t("cd_relativeDays").replace("{n}", String(Math.round(r.relative_seconds / 86400)))
  return t("cd_neverExpires")
})
const multiLogin = computed(() => record.value?.admission?.session_cap ?? "—")
// connection attempts: what RADIUS decided for each login; a reason code the page does not know is shown as it is
const attempts = computed(() => record.value?.attempts || [])
const rejectedAttempts = computed(() => attempts.value.filter((item) => item.outcome === "rejected").length)
const METHOD = { pap: "PAP", mschapv2: "MS-CHAPv2", "eap-mschapv2": "EAP-MSCHAPv2", chap: "CHAP", mschap: "MS-CHAPv1" }
const wordOr = (key, fallback) => { const word = t(key); return word === key ? fallback : word }
const attemptReason = (item) => (item.reason ? wordOr("ca_r_" + item.reason, item.reason) : "—")
const attemptMethod = (item) => (item.auth_type ? METHOD[item.auth_type] || item.auth_type : "—")
const OUTCOME_TONE = { accepted: "active", rejected: "error", not_started: "warning", warning: "warning" }
const serverLines = computed(() => services.value.filter((item) => item.policy_state !== "excluded").slice(0, 8).map((item) => `${item.kind} · ${item.protocol} · ${item.provisioning_state || item.state}`))
const openSection = (id) => open.value.has(id)
function toggle(id, event) {
  const next = new Set(open.value)
  event.target.open ? next.add(id) : next.delete(id)
  open.value = next
}

// ---- credential files (kept out of the main view)
const dl = useFreshDownload()
const canCred = (format) => canReveal.value && can(format === "pdf" ? "customers.export.credentials_pdf" : "customers.export.credentials_xlsx")
const credExport = (format) => dl.run(() => downloadFile("/api/customers/" + currentId.value + "/credentials-export", credentialBody(format, locale.value, { include_links: can("customers.config.share") }), "credentials." + format))

function groupQuotaText(row) {
  if (row.group_quota_mode === "unlimited") return t("unlimited")
  if (row.group_quota_mode === "limited" || row.group_quota_mode === "stored_limit") return bytes(row.group_quota_bytes)
  if (row.group_quota_mode === "renewal") return bytes(row.admission && row.admission.renewal_bytes) + " · " + t("renewal")
  return t("storedOpen")
}
function overrideText(row) {
  const mode = row.user_quota_mode || row.quota_mode || "inherit"
  if (mode === "inherit") return t("inherit")
  if (mode === "unlimited") return t("unlimited")
  return bytes(row.customer_quota_bytes)
}
// IBSng leaves a customer page with the browser's Back button; here a link goes back to the SAME search (its last conditions, run again), so editing from the results is a loop, not a detour
const backTarget = computed(() => {
  try {
    const filters = JSON.parse(localStorage.getItem("ng-adv-last:" + (me.value?.username || "")) || "[]")
    if (Array.isArray(filters) && filters.length) return { path: "/customer-search", query: { adv: JSON.stringify(filters), run: "1" } }
  } catch { /* nothing remembered */ }
  return { path: "/customer-search" }
})
onMounted(async () => { if (!me.value) await loadMe(); await load() })
onDataChanged(() => ["/api/customers/" + currentId.value, "/api/business/customers/" + currentId.value, "/api/customers/bulk", "/api/customers/advanced/bulk"], load)
watch(currentId, () => { personalLink.value = false; dialog.value = null; services.value = []; activity.value = null; load() })
</script>

<template>
  <p v-if="error && !record" class="error" role="alert">{{ error }}</p>
  <p v-else-if="!record">{{ t('loading') }}</p>
  <section v-else class="cd" data-view="customer-details">
    <div class="user-head">
      <span class="cd-avatar" aria-hidden="true">{{ record.username.slice(0, 2) }}</span>
      <b class="tech cd-name" data-field="cd-username">{{ record.username }}</b><StatusPill :state="record.status" /><StatusPill v-if="record.status === 'active'" :state="record.online ? 'online' : 'offline'" /><span class="grow" />
      <RouterLink v-if="!props.customerId" class="quiet btn cd-back" :to="backTarget" data-action="back-to-search"><Icon name="chevron" :size="14" class="user-back" />{{ t('adv_backToSearch') }}</RouterLink>
      <button v-if="mayEdit" type="button" :class="editing ? 'outline' : 'primary'" data-action="user-edit" @click="editing = !editing"><Icon name="edit" :size="14" />{{ editing ? t('ce2_close') : t('edit') }}</button>
    </div>
    <p v-if="error" class="error" role="alert">{{ error }}</p>

    <div class="cd-card" data-section="essentials">
      <dl class="cd-grid">
        <div><dt>{{ t('homeIsp') }}</dt><dd data-field="cd-isp">{{ record.reseller_name || "—" }}</dd></div>
        <div><dt>{{ t('group') }}</dt><dd data-field="cd-group">{{ record.group_name || "—" }}</dd></div>
        <div><dt>{{ t('status') }}</dt><dd data-field="cd-status"><StatusPill :state="record.status" /></dd></div>
        <div><dt>{{ t('expiry') }}</dt><dd data-field="cd-expiry"><bdi>{{ expiryText }}</bdi></dd></div>
        <div class="cd-wide"><dt>{{ t('traffic') }}</dt>
          <dd data-field="cd-traffic">
            <bdi>{{ bytes(used) }}</bdi> <template v-if="quota.unlimited">· {{ t('unlimited') }}</template>
            <template v-else>/ <bdi>{{ bytes(quota.total) }}</bdi> · {{ t('cd_left').replace('{n}', bytes(quota.left)) }}
              <span class="cd-bar" role="img" :aria-label="quota.percent + '%'"><span :style="{ width: quota.percent + '%' }" /></span></template>
          </dd></div>
        <div><dt>{{ t('cd_concurrent') }}</dt><dd data-field="cd-concurrent"><bdi>{{ activity ? activity.count : 0 }} / <b data-field="multilogin">{{ multiLogin }}</b></bdi>
          <span v-if="record.admission && record.admission.effective" class="badge" data-field="multilogin-source">{{ record.admission.effective.multi_login.source === 'customer' ? t('cu_override') : t('cu_inherited') }}</span>
          <span v-if="record.admission && record.admission.effective && record.admission.effective.multi_login.limited_by_isp" class="hint">({{ t('pl_limitedByIsp') }})</span></dd></div>
        <div class="cd-wide"><dt>{{ t('cd_protocols') }}</dt>
          <dd data-field="cd-protocols"><span class="chips">
            <button v-for="s in protocols" :key="s.id" type="button" class="chip cd-chip" :class="{ partial: partial.includes(s.id), link: opensDialog(s.id) }" :disabled="!opensDialog(s.id)" :data-service="s.id" :title="opensDialog(s.id) ? t('cd_openConfig') : ''" @click="dialog = s.id">{{ t(s.label) }}</button>
            <span v-if="!protocols.length" class="muted">—</span></span>
            <button v-if="canLink && !['archived', 'deleting'].includes(record.status)" class="cd-link-btn" type="button" data-action="personal-link" @click="personalLink = true">
              <Icon name="key" :size="14" />{{ t('pl_action') }}
            </button></dd></div>
        <div class="cd-wide"><dt>{{ t('cd_servers') }}</dt>
          <dd data-field="cd-servers"><template v-if="serverLines.length"><span v-for="line in serverLines" :key="line" class="cd-line"><bdi>{{ line }}</bdi></span></template><span v-else class="muted">{{ t('cd_noServers') }}</span></dd></div>
        <div v-if="linkUrl" class="cd-wide cd-full"><dt>{{ t('pl_title') }}</dt>
          <dd data-field="cd-link"><bdi class="tech cd-link-url" dir="ltr">{{ linkUrl }}</bdi>
            <button class="quiet" type="button" data-action="cd-copy-link" @click="copyLink">{{ t('pl_copy') }}</button></dd></div>
        <div class="cd-wide"><dt>{{ t('password') }}</dt>
          <dd data-field="cd-password">
            <template v-if="password"><bdi class="tech" data-field="cd-password-value">{{ password }}</bdi></template>
            <template v-else-if="record.password_available">••••••</template>
            <span v-else class="muted">{{ t('cd_passwordHash') }}</span>
            <button v-if="canReveal && record.password_available && !password" class="quiet" type="button" data-action="cd-reveal" @click="reveal">{{ t('revealRow') }}</button>
            <button v-if="password" class="quiet" type="button" @click="password = ''">{{ t('ce2_hide') }}</button>
            <button v-if="can('customers.password.change') && !editing" class="quiet" type="button" data-action="cd-set-password" @click="editing = true">{{ t('cd_setPassword') }}</button>
          </dd></div>
      </dl>
    </div>

    <div v-if="editing && mayEdit" class="cd-card" data-section="edit">
      <CustomerEditPanel :key="record.id" :customer-id="record.id" @saved="load" @close="editing = false" />
    </div>

    <details class="cd-fold" data-section="usage" :open="openSection('usage')" @toggle="toggle('usage', $event)">
      <summary>{{ t('cd_usage') }}</summary>
      <table class="view"><tbody>
        <tr v-if="phones"><th>{{ t('agy_phone') }}</th><td dir="ltr">{{ phones.join(', ') || '—' }}</td></tr>
        <tr><th>{{ t('groupQuota') }}</th><td>{{ groupQuotaText(record) }}</td></tr>
        <tr><th>{{ t('userOverride') }}</th><td>{{ overrideText(record) }}</td></tr>
        <tr><th>{{ t('upload') }}</th><td>{{ bytes(record.bytes_in) }}</td></tr>
        <tr><th>{{ t('download') }}</th><td>{{ bytes(record.bytes_out) }}</td></tr>
        <tr><th>{{ t('renewal') }}</th><td><bdi>{{ record.renewed_at ? formatStamp(record.renewed_at) : "—" }}</bdi> · {{ bytes(record.renewal_used) }}</td></tr>
      </tbody></table>
    </details>

    <details class="cd-fold" data-section="online" :open="openSection('online')" @toggle="toggle('online', $event)">
      <summary>{{ t('onlineUsers') }}<span v-if="(record.online_sessions || []).length + families.length" class="adv-used">{{ (record.online_sessions || []).length + families.length }}</span></summary>
      <div v-if="families.length" class="table-wrap" data-block="family-online"><table class="list dense">
        <thead><tr><th>{{ t('on_familyKind') }}</th><th>{{ t('on_familyWhere') }}</th><th>{{ t('on_familyDetail') }}</th><th>{{ t('on_familySeen') }}</th></tr></thead>
        <tbody><tr v-for="row in families" :key="row.family"><td>{{ row.family === 'wireguard' ? 'WireGuard' : t('on_familyProxy') }}</td><td>{{ row.where.join('، ') }}</td>
          <td><bdi>{{ row.detail.join(', ') }}</bdi></td><td><bdi>{{ formatStamp(row.seen_at) }}</bdi></td></tr></tbody></table></div>
      <p v-if="!(record.online_sessions || []).length && !families.length" class="muted">{{ t('empty') }}</p>
      <div v-if="(record.online_sessions || []).length" class="table-wrap"><table class="list dense">
        <thead><tr><th>{{ t('protocol') }}</th><th>{{ t('nas') }}</th><th>{{ t('ip') }}</th><th>{{ t('started') }}</th><th>{{ t('duration') }}</th><th>{{ t('upload') }}</th><th>{{ t('download') }}</th></tr></thead>
        <tbody><tr v-for="item in record.online_sessions" :key="item.id">
          <td><bdi>{{ item.access_protocol ? engineLabel(item.access_protocol) : t('unknown') }}</bdi></td><td>{{ item.nas_name || "—" }}</td><td><bdi>{{ item.framed_ip || "—" }}</bdi></td>
          <td><bdi>{{ formatStamp(item.started_at) }}</bdi></td><td><bdi>{{ duration(item.started_at, item.stopped_at) }}</bdi></td><td>{{ bytes(item.billed_in) }}</td><td>{{ bytes(item.billed_out) }}</td>
        </tr></tbody></table></div>
    </details>

    <details class="cd-fold" data-section="attempts" :open="openSection('attempts')" @toggle="toggle('attempts', $event)">
      <summary>{{ t('ca_title') }}<span v-if="rejectedAttempts" class="adv-used" data-count="rejected">{{ t('ca_rejectedCount').replace('{n}', String(rejectedAttempts)) }}</span></summary>
      <p class="hint">{{ t('ca_hint') }}</p>
      <p v-if="!attempts.length" class="muted">{{ t('empty') }}</p>
      <div v-else class="table-wrap"><table class="list dense" data-block="attempts">
        <thead><tr><th>{{ t('ca_time') }}</th><th>{{ t('ca_outcome') }}</th><th>{{ t('ca_reason') }}</th><th>{{ t('ca_method') }}</th><th>{{ t('ca_router') }}</th></tr></thead>
        <tbody><tr v-for="item in attempts" :key="item.id" :data-outcome="item.outcome">
          <td><bdi>{{ formatStamp(item.created_at) }}</bdi></td>
          <td><StatusPill :state="OUTCOME_TONE[item.outcome] || 'unknown'" :label="t('ca_o_' + item.outcome)" /></td>
          <td :data-reason="item.reason">{{ attemptReason(item) }}</td>
          <td><bdi>{{ attemptMethod(item) }}</bdi></td>
          <td><bdi>{{ item.nas || "—" }}</bdi></td>
        </tr></tbody></table></div>
    </details>

    <details class="cd-fold" data-section="logs" :open="openSection('logs')" @toggle="toggle('logs', $event)">
      <summary>{{ t('connectionLogs') }}</summary>
      <p v-if="!(record.sessions || []).length && !familyLog.length" class="muted">{{ t('empty') }}</p>
      <div v-if="familyLog.length" class="table-wrap"><table class="list dense" data-block="family-log">
        <thead><tr><th>{{ t('protocol') }}</th><th>{{ t('on_familyWhere') }}</th><th>{{ t('started') }}</th><th>{{ t('ended') }}</th></tr></thead>
        <tbody><tr v-for="row in familyLog" :key="row.id"><td>{{ row.family === 'wireguard' ? 'WireGuard' : t('on_familyProxy') }}</td><td>{{ row.where }}</td>
          <td><bdi>{{ formatStamp(row.started_at) }}</bdi></td><td><bdi>{{ row.ended_at ? formatStamp(row.ended_at) : t('on_familyOngoing') }}</bdi></td></tr></tbody></table></div>
      <div v-if="(record.sessions || []).length" class="table-wrap"><table class="list dense">
        <thead><tr><th>{{ t('protocol') }}</th><th>{{ t('nas') }}</th><th>{{ t('ip') }}</th><th>{{ t('started') }}</th><th>{{ t('ended') }}</th><th>{{ t('upload') }}</th><th>{{ t('download') }}</th><th>{{ t('state') }}</th></tr></thead>
        <tbody><tr v-for="item in record.sessions" :key="item.id">
          <td><bdi>{{ item.access_protocol ? engineLabel(item.access_protocol) : t('unknown') }}</bdi></td><td>{{ item.nas_name || "—" }}</td><td><bdi>{{ item.framed_ip || "—" }}</bdi></td>
          <td><bdi>{{ formatStamp(item.started_at) }}</bdi></td><td><bdi>{{ formatStamp(item.stopped_at) }}</bdi></td><td>{{ bytes(item.billed_in) }}</td><td>{{ bytes(item.billed_out) }}</td><td>{{ item.state }}</td>
        </tr></tbody></table></div>
    </details>

    <details class="cd-fold" data-section="history" :open="openSection('history')" @toggle="toggle('history', $event)">
      <summary>{{ t('adminHistory') }}</summary>
      <p v-if="!(record.history || []).length" class="muted">{{ t('empty') }}</p>
      <div v-else class="table-wrap"><table class="list dense">
        <thead><tr><th>{{ t('created') }}</th><th>{{ t('username') }}</th><th>{{ t('action') }}</th><th /></tr></thead>
        <tbody><tr v-for="item in record.history" :key="item.id"><td><bdi>{{ formatStamp(item.created_at) }}</bdi></td><td>{{ item.actor || "—" }}</td><td><bdi>{{ item.action }}</bdi></td><td class="muted">{{ item.detail }}</td></tr></tbody></table></div>
    </details>

    <details class="cd-fold" data-section="technical" :open="openSection('technical')" @toggle="toggle('technical', $event)">
      <summary>{{ t('cd_technical') }}</summary>
      <table class="view"><tbody>
        <tr><th>{{ t('userId') }}</th><td><bdi>{{ record.id }}</bdi></td></tr>
        <tr><th>{{ t('sourceId') }}</th><td><bdi>{{ record.source_id || "—" }}</bdi></td></tr>
        <tr><th>{{ t('created') }}</th><td><bdi>{{ formatStamp(record.created_at) }}</bdi></td></tr>
        <tr v-if="record.admission && record.admission.effective"><th>{{ t('cd_policySource') }}</th><td><span class="badge">{{ record.admission.effective.multi_login.source === 'customer' ? t('cu_override') : t('cu_inherited') }}</span> <span class="badge">{{ record.admission.effective.traffic.source }}</span></td></tr>
        <tr><th>{{ t('ras') }}</th><td><bdi class="cd-raw">{{ services.length ? services.map((item) => item.kind + " " + item.protocol + " " + (item.policy_state === "excluded" ? t("protocolExcluded") : (item.provisioning_state || item.state)) + " " + bytes(item.bytes_in) + "/" + bytes(item.bytes_out)).join(" · ") : "—" }}</bdi></td></tr>
        <tr v-if="canCred('pdf') || canCred('xlsx')" data-section="credential-exports"><th>{{ t('dx_title') }}</th><td>
          <span class="wrap-btns"><button v-if="canCred('pdf')" type="button" data-action="customer-pdf" :disabled="dl.state.busy" @click="credExport('pdf')">{{ t('dx_pdfOne') }}</button>
            <button v-if="canCred('xlsx')" type="button" data-action="customer-xlsx" :disabled="dl.state.busy" @click="credExport('xlsx')">{{ t('dx_xlsxOne') }}</button></span>
          <div class="cell-sub">{{ t('dx_warn') }}</div>
          <div v-if="dl.state.error" class="error" role="alert">{{ dl.state.error }}</div><div v-else-if="dl.state.done" class="cell-sub" role="status">{{ t(dl.state.done) }}</div></td></tr>
      </tbody></table>
    </details>

    <FreshPasswordDialog v-if="dl.state.pending" @done="dl.confirmed()" @cancel="dl.cancel()" />
    <PersonalLinkDialog v-if="personalLink" :key="record.id" :customer="record" @close="personalLink = false" />
    <ServiceDialog v-if="dialog" :customer="{ id: record.id, username: record.username }" :service="dialog" @close="dialog = null" />
  </section>
</template>

<style scoped>
.cd-link-btn { display: inline-flex; align-items: center; gap: 6px; margin-inline-start: 6px; min-height: 30px; padding: 0 12px; font-weight: 600; }
.cd { display: grid; gap: 12px; }
.user-head { gap: 12px; margin: 0; }
.cd-avatar { width: 44px; height: 44px; border-radius: 12px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); border: 1px solid var(--accent-line); font-weight: 700; font-size: 15px; text-transform: uppercase; }
.cd-name { font-size: 20px; font-weight: 700; letter-spacing: -.01em; }
.cd-back { order: 5; }
.user-head > button[data-action="user-edit"] { order: 6; }
/* the essentials are one connected grid of facts: label above, value below, hairlines between (the wide ones span two cells, the password row the whole width) */
.cd-card { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); padding: 0; overflow: hidden; }
.cd-card[data-section="edit"] { overflow: visible; padding: 14px 16px; }
.cd-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 1px; background: var(--line); margin: 0; }
.cd-grid > div { display: grid; gap: 5px; align-content: start; min-width: 0; padding: 12px 16px 14px; background: var(--surface); }
.cd-grid > div:nth-child(5), .cd-grid > div:nth-child(6), .cd-grid > div:nth-child(7), .cd-grid > div:nth-child(8) { grid-column: span 2; }
.cd-grid > div:last-child { grid-column: 1 / -1; }
.cd-grid > div.cd-full { grid-column: 1 / -1; }
.cd-link-url { flex: 1 1 100%; min-width: 0; overflow-wrap: anywhere; word-break: break-all; font-size: 13px; }
.cd-grid dt { font-size: 12.5px; font-weight: 600; color: var(--ink-3); }
.cd-grid dd { margin: 0; display: flex; flex-wrap: wrap; align-items: center; gap: 6px 8px; min-width: 0; font-size: 14px; font-weight: 600; }
@media (max-width: 900px) { .cd-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } .cd-grid > div:nth-child(n+5) { grid-column: 1 / -1; } }
.cd-line { display: inline-block; padding: 2px 9px; border-radius: 7px; background: var(--surface-3); font-size: 13.5px; font-weight: 500; }
.cd-chip { cursor: default; }
.cd-chip.link { cursor: pointer; border-color: var(--accent-line); }
.cd-bar { display: block; flex: 1 1 100%; min-width: 140px; height: 8px; border-radius: 999px; background: var(--surface-3); overflow: hidden; }
.cd-bar > span { display: block; height: 100%; border-radius: inherit; background: var(--accent); }
.cd-fold { background: var(--surface); border: 1px solid var(--line); border-radius: var(--radius-lg); padding: 0; overflow: hidden; }
.cd-fold > summary { cursor: pointer; font-weight: 700; padding: 11px 16px; display: flex; align-items: center; gap: 8px; list-style: none; }
.cd-fold > summary::-webkit-details-marker { display: none; }
.cd-fold > summary::after { content: ""; margin-inline-start: auto; width: 6px; height: 6px; border-inline-end: 2px solid var(--ink-3); border-block-end: 2px solid var(--ink-3); transform: rotate(45deg); transition: transform .15s var(--ease); }
.cd-fold[open] > summary { background: var(--surface-2); border-block-end: 1px solid var(--line); }
.cd-fold[open] > summary::after { transform: rotate(-135deg); }
.cd-fold > :not(summary) { margin: 12px 16px; }
.cd-fold > .table-wrap { margin: 0; border: 0; border-radius: 0; }
.cd-raw { word-break: break-word; font-size: 13px; }
</style>
