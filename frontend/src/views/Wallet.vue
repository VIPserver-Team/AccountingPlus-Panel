<script setup>
import DateInput from "../components/DateInput.vue"
import { computed, onMounted, ref, watch } from "vue"
import { api, newKey } from "../api"
import { formatStamp } from "../format"
import MoneyBar from "../components/MoneyBar.vue"
import { errorText, t } from "../i18n"
import { formatToman, formatTyped, fromToman } from "../money"

const KINDS = ["adjustment", "admin_credit", "charge", "refund", "transfer_out", "transfer_in", "reversal"]
const REVERSIBLE = ["adjustment", "admin_credit", "charge", "refund"]
const GROUPS = new Intl.NumberFormat("en-US")

const profile = ref(null)
const settings = ref(null)
const accounts = ref([])
const summary = ref(null)
const ledger = ref({ items: [], total: 0, page: 1, page_size: 25 })
const verdict = ref(null)
const loaded = ref(false)
const failed = ref("")
const busy = ref(false)
const message = ref("")
const done = ref("")
const filters = ref({ reseller_id: "", include_children: true, kind: "", q: "", date_from: "", date_to: "" })
const adjust = ref({ reseller_id: "", direction: "credit", amount: "", reason: "deposit", reference: "", memo: "" })
const transfer = ref({ from_id: "", to_id: "", amount: "", reference: "", memo: "" })
const limit = ref({ reseller_id: "", credit_limit: "" })
const config = ref({ currency: "", writes_enabled: false, charging_enabled: false, block_unpriced: true })
const credit = ref({ reseller_id: "", amount: "", reason: "", reference: "" })
const keys = { adjust: newKey(), transfer: newKey(), credit: newKey() }
const reverseKeys = {}

const can = (name) => !!profile.value && (profile.value.role === "owner" || (profile.value.permissions || []).includes(name))
const isOwner = computed(() => profile.value?.role === "owner" || !!profile.value?.god)   // a GOD manages money like the Administrator (Owner 2026-12-14)
const canCredit = computed(() => isOwner.value || !!profile.value?.god)          // Owner or GOD: an administrative credit to any ISP
// an ordinary ISP funds a descendant from its own wallet only (the server checks it too); the Owner and GOD pick any pair the tree allows
const fromAccounts = computed(() => (canCredit.value || !profile.value?.isp_id ? accounts.value : accounts.value.filter((row) => row.reseller_id === profile.value.isp_id)))
const toAccounts = computed(() => (canCredit.value ? accounts.value : accounts.value.filter((row) => row.reseller_id !== profile.value?.isp_id)))
const unit = computed(() => t("wToman"))
const writable = computed(() => !!settings.value?.writes_enabled)
const pages = computed(() => Math.max(1, Math.ceil(ledger.value.total / ledger.value.page_size)))
const names = computed(() => new Map(accounts.value.map((row) => [row.reseller_id, row.name])))

function money(value) {
  return formatToman(value, settings.value?.currency)
}
function endpoint(base, extra = {}) {
  const f = filters.value
  const p = new URLSearchParams()
  if (f.reseller_id) {
    p.set("reseller_id", f.reseller_id)
    p.set("include_children", f.include_children ? "true" : "false")
  }
  if (f.date_from) p.set("date_from", new Date(f.date_from + "T00:00:00+03:30").toISOString())
  if (f.date_to) p.set("date_to", new Date(Date.parse(f.date_to + "T00:00:00+03:30") + 86400000).toISOString())
  if (base !== "summary") {
    if (f.kind) p.set("kind", f.kind)
    if (f.q.trim()) p.set("q", f.q.trim())
  }
  for (const [k, v] of Object.entries(extra)) p.set(k, String(v))
  return `/api/wallet/${base}?${p}`
}
function fail(exc) {
  message.value = errorText(exc.message)
  done.value = ""
}
async function loadLedger(page = 1) {
  try {
    ledger.value = await api(endpoint("ledger", { page, page_size: 25 }))
    summary.value = await api(endpoint("summary"))
  } catch (exc) { fail(exc) }
}
async function loadAccounts() {
  accounts.value = (await api("/api/wallet/accounts")).items
}
async function loadAll() {
  try {
    profile.value = await api("/api/me")
    settings.value = await api("/api/money/settings")
    Object.assign(config.value, {
      currency: settings.value.currency, writes_enabled: settings.value.writes_enabled,
      charging_enabled: settings.value.charging_enabled, block_unpriced: settings.value.block_unpriced,
    })
    await loadAccounts()
    await loadLedger(1)
  } catch (exc) { failed.value = exc.message } finally { loaded.value = true }
}
async function guarded(work, success) {
  if (busy.value) return false
  busy.value = true
  message.value = ""
  done.value = ""
  try {
    await work()
    done.value = success
    await loadAccounts()
    await loadLedger(ledger.value.page)
    return true
  } catch (exc) {
    fail(exc)
    return false
  } finally { busy.value = false }
}
async function saveSettings() {
  if (!window.confirm(t("wConfirmSettings"))) return
  await guarded(async () => {
    const body = { writes_enabled: config.value.writes_enabled, charging_enabled: config.value.charging_enabled, block_unpriced: config.value.block_unpriced }
    if (!settings.value.currency) body.currency = "IRT"          // Toman is the one unit; an unset currency becomes Toman, a chosen one is never changed here
    settings.value = await api("/api/money/settings", { method: "POST", body: JSON.stringify(body) })
  }, t("wSaved"))
}
async function postAdjust() {
  const sign = adjust.value.direction === "credit" ? 1 : -1
  const amount = sign * fromToman(adjust.value.amount, settings.value.currency)
  const text = `${t(sign > 0 ? "wCredit" : "wDebit")}: ${formatTyped(adjust.value.amount)} ${unit.value} · ${names.value.get(adjust.value.reseller_id) || ""}`
  if (!window.confirm(text)) return
  const ok = await guarded(() => api("/api/wallet/adjust", { method: "POST", body: JSON.stringify({
    reseller_id: adjust.value.reseller_id, amount, reason: adjust.value.reason.trim() || "adjustment",
    key: keys.adjust, reference: adjust.value.reference, memo: adjust.value.memo }) }), t("wPosted"))
  if (ok) {
    Object.assign(adjust.value, { amount: "", reference: "", memo: "" })
    keys.adjust = newKey()
  }
}
async function postTransfer() {
  const text = `${t("wTransfer")}: ${formatTyped(transfer.value.amount)} ${unit.value} · ${names.value.get(transfer.value.from_id) || ""} → ${names.value.get(transfer.value.to_id) || ""}`
  if (!window.confirm(text)) return
  const ok = await guarded(() => api("/api/wallet/transfer", { method: "POST", body: JSON.stringify({
    from_id: transfer.value.from_id, to_id: transfer.value.to_id, amount: fromToman(transfer.value.amount, settings.value.currency),
    key: keys.transfer, reference: transfer.value.reference, memo: transfer.value.memo }) }), t("wPosted"))
  if (ok) {
    Object.assign(transfer.value, { amount: "", reference: "", memo: "" })
    keys.transfer = newKey()
  }
}
async function postCredit() {
  const amount = fromToman(credit.value.amount, settings.value.currency)
  if (!window.confirm(`${t("wAdminCredit")}: ${formatTyped(credit.value.amount)} ${unit.value} · ${names.value.get(credit.value.reseller_id) || ""}`)) return
  const ok = await guarded(() => api("/api/wallet/admin-credit", { method: "POST", body: JSON.stringify({
    reseller_id: credit.value.reseller_id, amount, reason: credit.value.reason.trim(), key: keys.credit, reference: credit.value.reference }) }), t("wPosted"))
  if (ok) {
    Object.assign(credit.value, { amount: "", reason: "", reference: "" })
    keys.credit = newKey()
  }
}
async function saveLimit() {
  if (!window.confirm(`${t("wCreditLimit")}: ${formatTyped(limit.value.credit_limit)} ${unit.value} · ${names.value.get(limit.value.reseller_id) || ""}`)) return
  await guarded(() => api("/api/wallet/credit-limit", { method: "POST", body: JSON.stringify({
    reseller_id: limit.value.reseller_id, credit_limit: fromToman(limit.value.credit_limit, settings.value.currency) }) }), t("wSaved"))
}
async function reverse(entry) {
  const memo = window.prompt(t("wReverseWhy"), "")
  if (memo === null) return
  reverseKeys[entry.id] = reverseKeys[entry.id] || newKey()
  await guarded(() => api("/api/wallet/reverse", { method: "POST", body: JSON.stringify({
    ledger_id: entry.id, key: reverseKeys[entry.id], memo }) }), t("wPosted"))
}
async function runVerify() {
  message.value = ""
  try { verdict.value = await api("/api/wallet/verify") } catch (exc) { fail(exc) }
}
async function exportCsv() {
  try {
    const response = await fetch(endpoint("ledger.csv"), { headers: { authorization: "Bearer " + localStorage.getItem("ng-token") } })
    if (!response.ok) throw new Error((await response.json()).detail || "request_failed")
    const link = document.createElement("a")
    link.href = URL.createObjectURL(await response.blob())
    link.download = "wallet-ledger.csv"
    link.click()
  } catch (exc) { fail(exc) }
}
function pick(account) {
  filters.value.reseller_id = account.reseller_id
  adjust.value.reseller_id = account.reseller_id
  limit.value.reseller_id = account.reseller_id
  limit.value.credit_limit = String(account.credit_limit)
  loadLedger(1)
}
function resetFilters() {
  filters.value = { reseller_id: "", include_children: true, kind: "", q: "", date_from: "", date_to: "" }
  loadLedger(1)
}
const kindText = (kind) => t("wKind_" + kind)
const reversible = (entry) => can("wallet.adjust") && writable.value && REVERSIBLE.includes(entry.kind) && !entry.reversed_by && !entry.reverses_id
  && (entry.kind !== "admin_credit" || isOwner.value)          // only the Owner takes back an administrative credit
const tehranStamp = (value) => (value ? value.slice(0, 16).replace("T", " ") : "—")
// a changed form is a different request, so it gets its own key; an unchanged retry keeps the key and stays idempotent
watch(adjust, () => { keys.adjust = newKey() }, { deep: true })
watch(transfer, () => { keys.transfer = newKey() }, { deep: true })
watch(credit, () => { keys.credit = newKey() }, { deep: true })
onMounted(loadAll)
</script>

<template>
  <h1>{{ t('wallet') }}</h1>
  <p v-if="failed" class="error">{{ t('failed') }}</p>
  <p v-else-if="!loaded">{{ t('loading') }}</p>
  <template v-else>
    <p v-if="message" class="error" role="alert">{{ message }}</p>
    <p v-if="done" class="notice" role="status">{{ done }}</p>
    <MoneyBar :settings="settings" />
    <p v-if="settings.currency && !settings.writes_enabled" class="notice">{{ t('wWritesOff') }}</p>

    <section v-if="isOwner">
      <form @submit.prevent="saveSettings">
        <table class="view">
          <caption>{{ t('wSettings') }}</caption>
          <tbody>
            <tr><th>{{ t('wCurrency') }}</th><td>
              <b>{{ t('wToman') }}</b>
              <span v-if="!settings.currency" class="muted"> {{ t('wTomanOnSave') }}</span>
              <span v-else-if="settings.currency === 'IRR'" class="muted"> {{ t('wStoredInRial') }}</span>
            </td></tr>
            <tr><th>{{ t('wWritesEnabled') }}</th><td><input v-model="config.writes_enabled" type="checkbox" :disabled="!config.currency" /></td></tr>
            <tr><th>{{ t('wChargingEnabled') }}</th><td><input v-model="config.charging_enabled" type="checkbox" :disabled="!config.writes_enabled" /> <span class="muted">{{ t('wChargingNote') }}</span></td></tr>
            <tr><th>{{ t('wBlockUnpriced') }}</th><td><input v-model="config.block_unpriced" type="checkbox" /></td></tr>
          </tbody>
          <tfoot><tr><td colspan="2"><button class="primary" type="submit" :disabled="busy">{{ t('save') }}</button></td></tr></tfoot>
        </table>
      </form>
    </section>

    <div class="table-wrap">
      <table class="list">
        <caption>{{ t('wAccounts') }} <span v-if="unit" class="muted">({{ unit }})</span></caption>
        <thead><tr><th>{{ t('resellers') }}</th><th>{{ t('status') }}</th><th>{{ t('wBalance') }}</th><th>{{ t('wCreditLimit') }}</th><th>{{ t('wAvailable') }}</th><th>{{ t('wDebt') }}</th></tr></thead>
        <tbody>
          <tr v-for="row in accounts" :key="row.reseller_id">
            <td><button class="quiet" type="button" @click="pick(row)">{{ row.name }}</button></td>
            <td>{{ row.status === 'active' ? t('active') : t('disabled') }}</td>
            <td class="num"><bdi>{{ money(row.balance) }}</bdi></td><td class="num"><bdi>{{ money(row.credit_limit) }}</bdi></td>
            <td class="num"><bdi>{{ money(row.available) }}</bdi></td><td class="num"><bdi>{{ money(row.debt) }}</bdi></td>
          </tr>
          <tr v-if="!accounts.length"><td colspan="6" class="muted">{{ t('empty') }}</td></tr>
        </tbody>
      </table>
    </div>

    <section v-if="writable && (can('wallet.adjust') || can('wallet.transfer') || canCredit)" class="panel stack">
      <form v-if="canCredit" class="row" data-form="admin-credit" @submit.prevent="postCredit">
        <strong>{{ t('wAdminCredit') }}</strong>
        <select v-model="credit.reseller_id" required><option value="" disabled>{{ t('resellers') }}</option><option v-for="row in accounts" :key="row.reseller_id" :value="row.reseller_id">{{ row.name }}</option></select>
        <input v-model="credit.amount" required type="number" min="1" step="1" :placeholder="t('wAmount')" />
        <input v-model="credit.reason" required maxlength="64" :placeholder="t('wReason')" />
        <input v-model="credit.reference" maxlength="64" :placeholder="t('wReference')" />
        <button class="primary" type="submit" :disabled="busy">{{ t('wPost') }}</button>
        <span class="muted">{{ t('wAdminCreditNote') }}</span>
      </form>
      <form v-if="can('wallet.adjust')" class="row" @submit.prevent="postAdjust">
        <strong>{{ t('wAdjust') }}</strong>
        <select v-model="adjust.reseller_id" required><option value="" disabled>{{ t('resellers') }}</option><option v-for="row in accounts" :key="row.reseller_id" :value="row.reseller_id">{{ row.name }}</option></select>
        <select v-model="adjust.direction"><option value="credit">{{ t('wCredit') }}</option><option value="debit">{{ t('wDebit') }}</option></select>
        <input v-model="adjust.amount" required type="number" min="1" step="1" :placeholder="t('wAmount')" />
        <input v-model="adjust.reason" required maxlength="64" :placeholder="t('wReason')" />
        <input v-model="adjust.reference" maxlength="64" :placeholder="t('wReference')" />
        <input v-model="adjust.memo" maxlength="240" :placeholder="t('wMemo')" />
        <button class="primary" type="submit" :disabled="busy">{{ t('wPost') }}</button>
      </form>
      <form v-if="can('wallet.transfer')" class="row" @submit.prevent="postTransfer">
        <strong>{{ t('wTransfer') }}</strong>
        <select v-model="transfer.from_id" required><option value="" disabled>{{ t('wFrom') }}</option><option v-for="row in fromAccounts" :key="row.reseller_id" :value="row.reseller_id">{{ row.name }}</option></select>
        <select v-model="transfer.to_id" required><option value="" disabled>{{ t('wTo') }}</option><option v-for="row in toAccounts" :key="row.reseller_id" :value="row.reseller_id">{{ row.name }}</option></select>
        <input v-model="transfer.amount" required type="number" min="1" step="1" :placeholder="t('wAmount')" />
        <input v-model="transfer.reference" maxlength="64" :placeholder="t('wReference')" />
        <input v-model="transfer.memo" maxlength="240" :placeholder="t('wMemo')" />
        <button class="primary" type="submit" :disabled="busy">{{ t('wPost') }}</button>
      </form>
      <form v-if="can('wallet.adjust')" class="row" @submit.prevent="saveLimit">
        <strong>{{ t('wCreditLimit') }}</strong>
        <select v-model="limit.reseller_id" required><option value="" disabled>{{ t('resellers') }}</option><option v-for="row in accounts" :key="row.reseller_id" :value="row.reseller_id">{{ row.name }}</option></select>
        <input v-model="limit.credit_limit" required type="number" min="0" step="1" :placeholder="t('wAmount')" />
        <button class="primary" type="submit" :disabled="busy">{{ t('save') }}</button>
      </form>
    </section>

    <section>
      <form class="filters" @submit.prevent="loadLedger(1)">
        <select v-model="filters.reseller_id"><option value="">{{ t('resellers') }}</option><option v-for="row in accounts" :key="row.reseller_id" :value="row.reseller_id">{{ row.name }}</option></select>
        <label class="inline"><input v-model="filters.include_children" type="checkbox" /> {{ t('wChildren') }}</label>
        <select v-model="filters.kind"><option value="">{{ t('wKind') }}</option><option v-for="kind in KINDS" :key="kind" :value="kind">{{ kindText(kind) }}</option></select>
        <input v-model="filters.q" :placeholder="t('search')" />
        <DateInput v-model="filters.date_from"  :aria-label="t('wFromDate')" />
        <DateInput v-model="filters.date_to"  :aria-label="t('wToDate')" />
        <button class="primary" type="submit">{{ t('search') }}</button>
        <button class="quiet" type="button" @click="resetFilters">{{ t('reset') }}</button>
        <button class="quiet" type="button" @click="exportCsv">{{ t('wExport') }}</button>
        <button class="quiet" type="button" @click="runVerify">{{ t('wVerify') }}</button>
      </form>
      <p v-if="verdict" :class="verdict.ok ? 'notice' : 'error'" role="status">
        {{ verdict.ok ? t('wVerifyOk') : t('wVerifyBad') }} ({{ verdict.checked }})
        <span v-for="problem in verdict.problems" :key="problem.reseller_id"><br />{{ problem.name }}: <bdi>{{ money(problem.balance) }}</bdi> / <bdi>{{ money(problem.ledger_sum) }}</bdi><span v-if="problem.beyond_credit_limit"> · {{ t('wBeyondLimit') }}</span></span>
      </p>
      <p v-if="summary" class="muted">{{ t('wEntries') }}: {{ summary.entries }} · {{ t('wCredited') }}: <bdi>{{ money(summary.credited) }}</bdi> · {{ t('wDebited') }}: <bdi>{{ money(summary.debited) }}</bdi></p>
    </section>

    <div class="table-wrap">
      <table class="list">
        <caption>{{ t('wLedger') }}</caption>
        <thead><tr><th class="num" data-col="row">{{ t('ac_rowNo') }}</th><th>{{ t('when') }}</th><th>{{ t('resellers') }}</th><th>{{ t('wKind') }}</th><th>{{ t('wAmount') }}</th><th>{{ t('wBalanceAfter') }}</th><th>{{ t('wReason') }}</th><th>{{ t('wReference') }}</th><th>{{ t('customers') }}</th><th>{{ t('wBy') }}</th><th></th></tr></thead>
        <tbody>
          <tr v-for="entry in ledger.items" :key="entry.id">
            <td class="num" data-col="row"><bdi>{{ entry.row }}</bdi></td>
            <td><bdi>{{ tehranStamp(entry.created_at_tehran) }}</bdi></td>
            <td>{{ entry.reseller }}<span v-if="entry.counterparty" class="muted"> ⇄ {{ entry.counterparty }}</span></td>
            <td>{{ kindText(entry.kind) }}<span v-if="entry.reversed_by" class="muted"> · {{ t('wReversed') }}</span></td>
            <td class="num"><bdi>{{ money(entry.delta) }}</bdi></td><td class="num"><bdi>{{ money(entry.balance_after) }}</bdi></td>
            <td>{{ entry.reason }}<span v-if="entry.group" class="muted"> · {{ entry.group }}</span><span v-if="entry.memo" class="muted"> · {{ entry.memo }}</span></td>
            <td><bdi>{{ entry.reference || "—" }}</bdi></td>
            <td>{{ entry.customer || "—" }}</td><td>{{ entry.admin || "—" }}</td>
            <td><button v-if="reversible(entry)" class="quiet" type="button" :disabled="busy" @click="reverse(entry)">{{ t('wReverse') }}</button></td>
          </tr>
          <tr v-if="!ledger.items.length"><td colspan="11" class="muted">{{ t('empty') }}</td></tr>
        </tbody>
      </table>
    </div>
    <p class="pager">
      <button class="quiet" type="button" :disabled="ledger.page <= 1" @click="loadLedger(ledger.page - 1)">{{ t('previous') }}</button>
      <bdi>{{ ledger.page }} / {{ pages }}</bdi> · <bdi>{{ ledger.total }}</bdi>
      <button class="quiet" type="button" :disabled="ledger.page >= pages" @click="loadLedger(ledger.page + 1)">{{ t('next') }}</button>
    </p>
  </template>
</template>
