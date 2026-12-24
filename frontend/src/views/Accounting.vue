<script setup>
// ISP financial reporting (not the RADIUS accounting of online sessions): sales, renewals, funding, transfers, corrections and the wallet balance of each ISP over a period,
// read from the append-only wallet ledger in Asia/Tehran time. Transfers are not sales and there is no profit figure: there is no cost basis.
import DateInput from "../components/DateInput.vue"
import { computed, onMounted, reactive, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { formatToman } from "../money"
import { can, isOwner, me, loadMe } from "../manage"

const PERIODS = ["today", "yesterday", "this_week", "this_month", "last_month", "custom"]
const filter = reactive({ period: "this_month", date_from: "", date_to: "", reseller_id: "", scope: "isp", group_id: "", operation: "" })
const isps = ref([])
const groups = ref([])
const report = ref(null)
const drill = ref(null)                 // { reseller, page, items, total }
const failed = ref("")
const busy = ref(false)
const loaded = ref(false)

const currency = computed(() => report.value?.currency || "IRT")
const money = (value) => formatToman(value, currency.value)
const allAllowed = computed(() => isOwner())            // all ISPs at once is for the Owner and GOD; the server refuses it for anyone else
const query = (extra = {}) => {
  const p = new URLSearchParams()
  for (const [key, value] of Object.entries({ ...filter, ...extra })) if (value !== "" && value !== null && value !== undefined) p.set(key, String(value))
  if (filter.period !== "custom") { p.delete("date_from"); p.delete("date_to") }
  return p.toString()
}
const rangeProblem = computed(() => filter.period === "custom" && (!filter.date_from || !filter.date_to || filter.date_from > filter.date_to))      // ISO dates compare as text
async function run() {
  if (rangeProblem.value) { failed.value = errorText("date_invalid"); report.value = null; return }
  busy.value = true
  failed.value = ""
  drill.value = null
  try { report.value = await api("/api/accounting/report?" + query()) } catch (exc) { failed.value = errorText(exc.message); report.value = null } finally { busy.value = false }
}
async function open(row, page = 1) {
  try {
    const out = await api("/api/accounting/activity?" + query({ reseller_id: row.reseller_id, scope: "isp", page, page_size: 25 }))
    drill.value = { reseller: row.reseller, reseller_id: row.reseller_id, ...out }
  } catch (exc) { failed.value = errorText(exc.message) }
}
async function exportCsv() {
  try {
    const response = await fetch("/api/accounting/activity.csv?" + query(), { headers: { authorization: "Bearer " + localStorage.getItem("ng-token") } })
    if (!response.ok) throw new Error((await response.json()).detail || "request_failed")
    const link = document.createElement("a")
    link.href = URL.createObjectURL(await response.blob())
    link.download = "accounting-activity.csv"
    link.click()
  } catch (exc) { failed.value = errorText(exc.message) }
}
const kind = (value) => t("wKind_" + value)
const stamp = (value) => (value ? value.slice(0, 16).replace("T", " ") : "—")
const pages = computed(() => (drill.value ? Math.max(1, Math.ceil(drill.value.total / drill.value.page_size)) : 1))
onMounted(async () => {
  await loadMe()
  try {
    isps.value = (await api("/api/accounting/isps")).items
    if (!filter.reseller_id) filter.reseller_id = me.value?.isp_id && isps.value.some((x) => x.id === me.value.isp_id) ? me.value.isp_id : (isps.value[0] || {}).id || ""
    if (can("groups.read")) groups.value = ((await api("/api/groups?page_size=500")).items || [])
  } catch (exc) { failed.value = errorText(exc.message) }
  loaded.value = true
  if (filter.reseller_id || allAllowed.value) await run()
})
</script>

<template>
  <h1>{{ t('ac_title') }}</h1>
  <p class="muted">{{ t('ac_lead') }}</p>
  <form v-if="loaded" class="filters" data-form="accounting-filters" @submit.prevent="run">
    <label class="field"><span>{{ t('ac_period') }}</span>
      <select v-model="filter.period"><option v-for="p in PERIODS" :key="p" :value="p">{{ t('ac_p_' + p) }}</option></select></label>
    <template v-if="filter.period === 'custom'">
      <label class="field"><span>{{ t('ac_from') }}</span><DateInput v-model="filter.date_from"  required :max="filter.date_to || undefined" data-field="date-from" /></label>
      <label class="field"><span>{{ t('ac_to') }}</span><DateInput v-model="filter.date_to"  required :min="filter.date_from || undefined" data-field="date-to" /></label>
    </template>
    <label class="field"><span>{{ t('ac_scope') }}</span>
      <select v-model="filter.scope"><option value="isp">{{ t('ac_scopeIsp') }}</option><option value="subtree">{{ t('ac_scopeTree') }}</option><option v-if="allAllowed" value="all">{{ t('ac_scopeAll') }}</option></select></label>
    <label v-if="filter.scope !== 'all'" class="field"><span>{{ t('ac_isp') }}</span>
      <select v-model="filter.reseller_id" required><option v-for="x in isps" :key="x.id" :value="x.id">{{ x.name }}</option></select></label>
    <label v-if="groups.length" class="field"><span>{{ t('group') }}</span>
      <select v-model="filter.group_id"><option value="">{{ t('ac_any') }}</option><option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option></select></label>
    <label class="field"><span>{{ t('ac_type') }}</span>
      <select v-model="filter.operation"><option value="">{{ t('ac_any') }}</option><option value="create">{{ t('ac_create') }}</option><option value="renew">{{ t('ac_renew') }}</option></select></label>
    <button class="primary" type="submit" :disabled="busy || rangeProblem" data-action="search">{{ t('search') }}</button>
    <button class="quiet" type="button" @click="exportCsv">{{ t('wExport') }}</button>
  </form>
  <p v-if="failed" class="error" role="alert">{{ failed }}</p>
  <p v-if="!loaded || busy">{{ t('loading') }}</p>

  <template v-if="report && !busy">
    <p class="muted" data-step="period">{{ report.from.slice(0, 16).replace('T', ' ') }} → {{ report.to.slice(0, 16).replace('T', ' ') }} · {{ report.timezone }} · {{ t('wToman') }}</p>
    <p v-if="report.filtered" class="notice">{{ t('ac_filtered') }}</p>
    <div class="table-wrap">
      <table class="list" data-list="isp-accounting">
        <thead><tr><th>ISP</th><th>{{ t('ac_newUsers') }}</th><th>{{ t('ac_renewals') }}</th><th>{{ t('ac_newSales') }}</th><th>{{ t('ac_renewalCharges') }}</th><th>{{ t('ac_topups') }}</th>
          <th>{{ t('ac_transfersOut') }}</th><th>{{ t('ac_corrections') }}</th><th>{{ t('ac_opening') }}</th><th>{{ t('ac_closing') }}</th><th>{{ t('ac_active') }}</th><th>{{ t('ac_expired') }}</th></tr></thead>
        <tbody>
          <tr v-for="row in report.rows" :key="row.reseller_id" :data-isp="row.reseller">
            <td><button class="quiet" type="button" data-action="drill" @click="open(row)">{{ row.reseller }}</button><span v-if="row.unexplained" class="error" :title="t('ac_unexplained')"> ⚠</span></td>
            <td class="num">{{ row.new_customers }}</td><td class="num">{{ row.renewals }}</td>
            <td class="num"><bdi>{{ money(row.new_sales) }}</bdi></td><td class="num"><bdi>{{ money(row.renewal_charges) }}</bdi></td>
            <td class="num"><bdi>{{ money(row.funding_received) }}</bdi></td><td class="num"><bdi>{{ money(row.transfers_to_descendants) }}</bdi></td>
            <td class="num"><bdi>{{ money(row.refunds_corrections) }}</bdi></td>
            <td class="num"><bdi>{{ money(row.opening_balance) }}</bdi></td><td class="num"><b><bdi>{{ money(row.closing_balance) }}</bdi></b></td>
            <td class="num">{{ row.active_customers }}</td><td class="num">{{ row.expired_customers }}</td>
          </tr>
          <tr v-if="report.rows.length > 1" class="total">
            <td><b>{{ t('ac_total') }}</b></td>
            <td class="num">{{ report.total.new_customers }}</td><td class="num">{{ report.total.renewals }}</td>
            <td class="num"><bdi>{{ money(report.total.new_sales) }}</bdi></td><td class="num"><bdi>{{ money(report.total.renewal_charges) }}</bdi></td>
            <td class="num"><bdi>{{ money(report.total.funding_received) }}</bdi></td><td class="num"><bdi>{{ money(report.total.transfers_to_descendants) }}</bdi></td>
            <td class="num"><bdi>{{ money(report.total.refunds_corrections) }}</bdi></td>
            <td class="num"><bdi>{{ money(report.total.opening_balance) }}</bdi></td><td class="num"><b><bdi>{{ money(report.total.closing_balance) }}</bdi></b></td>
            <td class="num">{{ report.total.active_customers }}</td><td class="num">{{ report.total.expired_customers }}</td>
          </tr>
          <tr v-if="!report.rows.length"><td colspan="12" class="muted">{{ t('empty') }}</td></tr>
        </tbody>
      </table>
    </div>
    <p class="muted">{{ t('ac_note') }}</p>

    <section v-if="report.by_group.length" class="panel stack" data-section="by-group">
      <h2>{{ t('ac_byGroup') }}</h2>
      <div class="table-wrap">
        <table class="list"><thead><tr><th>{{ t('group') }}</th><th>{{ t('ac_newSales') }}</th><th>{{ t('ac_newUsers') }}</th><th>{{ t('ac_renewalCharges') }}</th><th>{{ t('ac_renewals') }}</th></tr></thead>
        <tbody><tr v-for="g in report.by_group" :key="g.group_id || 'none'"><td>{{ g.group || t('ac_noGroup') }}</td><td class="num"><bdi>{{ money(g.sales) }}</bdi></td><td class="num">{{ g.sales_count }}</td><td class="num"><bdi>{{ money(g.renewal_charges) }}</bdi></td><td class="num">{{ g.renewals }}</td></tr></tbody></table>
      </div>
    </section>

    <section v-if="drill" class="panel stack" data-section="drill">
      <h2>{{ drill.reseller }} · {{ t('ac_transactions') }}</h2>
      <div class="table-wrap">
        <table class="list">
          <thead><tr><th class="num" data-col="row">{{ t('ac_rowNo') }}</th><th>{{ t('when') }}</th><th>{{ t('wKind') }}</th><th>{{ t('group') }}</th><th>{{ t('wAmount') }}</th><th>{{ t('ac_before') }}</th><th>{{ t('wBalanceAfter') }}</th><th>{{ t('ac_user') }}</th><th>{{ t('wReason') }}</th><th>{{ t('ac_admin') }}</th><th>{{ t('status') }}</th></tr></thead>
          <tbody>
            <tr v-for="e in drill.items" :key="e.id">
              <td class="num" data-col="row"><bdi>{{ e.row }}</bdi></td>
              <td><bdi>{{ stamp(e.created_at_tehran) }}</bdi></td><td>{{ kind(e.kind) }}<span v-if="e.operation" class="muted"> · {{ e.operation }}</span></td><td>{{ e.group || "—" }}</td>
              <td class="num"><bdi>{{ money(e.delta) }}</bdi></td><td class="num"><bdi>{{ money(e.balance_before) }}</bdi></td><td class="num"><bdi>{{ money(e.balance_after) }}</bdi></td>
              <td>{{ e.customer || "—" }}</td><td>{{ e.reason }}</td><td>{{ e.admin || "—" }}</td><td>{{ e.status }}</td>
            </tr>
            <tr v-if="!drill.items.length"><td colspan="11" class="muted">{{ t('empty') }}</td></tr>
          </tbody>
        </table>
      </div>
      <div class="row" v-if="pages > 1">
        <button class="quiet" type="button" :disabled="drill.page <= 1" @click="open(drill, drill.page - 1)">‹</button>
        <span>{{ drill.page }} / {{ pages }}</span>
        <button class="quiet" type="button" :disabled="drill.page >= pages" @click="open(drill, drill.page + 1)">›</button>
      </div>
    </section>
  </template>
</template>
