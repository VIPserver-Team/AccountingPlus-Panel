<script setup>
// Multi-level agency: the agent tree with each agent's rial wallet and account quota, money / quota / price actions, and (GOD only) the phone search.
// Every rule is enforced by the backend; this page only shows what the backend returned. No phone number exists in any response for a non-GOD administrator.
import { computed, onMounted, ref } from "vue"
import { api, newKey } from "../api"
import { errorText, t } from "../i18n"
import { formatToman } from "../money"
import { isOwner, loadMe } from "../manage"
import { loadPhones, phones } from "../phones"

const tree = ref({ me: "", items: [] })
const card = ref(null)
const ledger = ref([])
const ledgerKind = ref("wallet")
const groups = ref([])
const failed = ref("")
const done = ref("")
const busy = ref(false)
const loaded = ref(false)
const form = ref({ amount: "", reason: "", group_id: "", quantity: "", buyer_key: "customers", price: "" })
const report = ref(null)
const reportDays = ref(30)
const members = ref(null)
const perms = ref(null)
const changes = ref([])
const keys = {}
const key = (name) => (keys[name] ||= newKey())
const money = (value) => formatToman(value, "IRT")

const depth = (row, rows) => { let n = 0, cur = row; while (cur?.parent_id && n < 64) { cur = rows.find((r) => r.id === cur.parent_id); n += 1 } return n }
const rows = computed(() => {
  const items = tree.value.items
  const kids = (parent) => items.filter((r) => (r.parent_id || null) === parent).sort((a, b) => a.name.localeCompare(b.name))
  const out = []
  const walk = (parent, level) => { for (const row of kids(parent)) { out.push({ ...row, level }); walk(row.id, level + 1) } }
  walk(null, 0)
  for (const row of items) if (!out.some((r) => r.id === row.id)) out.push({ ...row, level: depth(row, items) })       // a branch whose parent is outside the viewer's scope
  return out
})
const mine = computed(() => card.value?.id === tree.value.me)
const buyerChoices = computed(() => tree.value.items.filter((r) => r.parent_id === tree.value.me && !r.is_god_row))

async function load() {
  failed.value = ""
  try {
    tree.value = await api("/api/agency/tree")
    groups.value = (await api("/api/groups")).items || []
    if (card.value) await open(card.value.id)
  } catch (exc) { failed.value = errorText(exc.message) } finally { loaded.value = true }
}
async function open(id) {
  done.value = ""
  try { card.value = await api("/api/agency/agents/" + id); await history() } catch (exc) { failed.value = errorText(exc.message) }
}
async function loadExtras() {
  report.value = members.value = perms.value = null
  const id = card.value.id
  report.value = await api(`/api/agency/agents/${id}/report?days=${reportDays.value}`).catch(() => null)
  members.value = await api(`/api/agency/agents/${id}/users`).catch(() => null)
  perms.value = id === tree.value.me ? null : await api(`/api/agency/agents/${id}/permissions`).catch(() => null)
}
async function togglePermission(name) {
  try {
    perms.value = await api(`/api/agency/agents/${card.value.id}/permissions`, { method: "PUT", body: JSON.stringify({ permission: name, on: !perms.value.assigned.includes(name) }) })
  } catch (exc) { failed.value = errorText(exc.message) }
}
async function loadChanges() { changes.value = isOwner() ? (await api("/api/agency/phone/changes").catch(() => ({ items: [] }))).items : [] }
async function decide(id, approve) {
  try { await api("/api/agency/phone/changes/" + id, { method: "POST", body: JSON.stringify({ approve }) }); await loadChanges() } catch (exc) { failed.value = errorText(exc.message) }
}
async function history() {
  if (!card.value) return
  loadExtras()
  ledger.value = (await api(`/api/agency/agents/${card.value.id}/ledger?kind=${ledgerKind.value}`)).items
}
async function act(name, method, path, body) {
  busy.value = true; failed.value = ""; done.value = ""
  try {
    await api(path, { method, body: JSON.stringify({ ...body, key: key(name + JSON.stringify(body)) }) })
    delete keys[name + JSON.stringify(body)]
    done.value = t("agy_done")
    form.value = { ...form.value, amount: "", quantity: "", price: "" }
    await load()
  } catch (exc) { failed.value = errorText(exc.message) } finally { busy.value = false }
}
const num = (value) => Number(String(value).replace(/[^\d]/g, "")) || 0
const charge = () => act("charge", "POST", "/api/agency/wallet/credit", { reseller_id: card.value.id, amount: num(form.value.amount), reason: form.value.reason || "wallet charge" })
const recall = () => act("recall", "POST", "/api/agency/wallet/recall", { reseller_id: card.value.id, amount: num(form.value.amount), reason: form.value.reason })
const supply = () => act("supply", "POST", "/api/agency/quota/supply", { reseller_id: card.value.id, group_id: form.value.group_id, quantity: num(form.value.quantity) })
const trade = (buyer) => act("trade", "POST", "/api/agency/quota/trade", { buyer_id: buyer, group_id: form.value.group_id, quantity: num(form.value.quantity) })
async function setPrice() {
  busy.value = true; failed.value = ""; done.value = ""
  try {
    await api("/api/agency/prices", { method: "PUT", body: JSON.stringify({ buyer_key: form.value.buyer_key, group_id: form.value.group_id, price: form.value.price === "" ? null : num(form.value.price) }) })
    done.value = t("agy_done"); await open(card.value.id)
  } catch (exc) { failed.value = errorText(exc.message) } finally { busy.value = false }
}
onMounted(async () => { await loadMe(); await load(); await loadChanges(); await loadPhones() })
</script>

<template>
  <h1>{{ t('agy_title') }}</h1>
  <p class="muted">{{ t('agy_lead') }}</p>
  <p v-if="failed" class="error" role="alert">{{ failed }}</p>
  <p v-if="done" class="notice" role="status">{{ done }}</p>
  <p v-if="!loaded">{{ t('loading') }}</p>
  <template v-else>
    <section v-if="isOwner()" data-section="phone-directory">
      <details>
        <summary>{{ t('agy_phoneList') }} ({{ phones.items.length }})</summary>
        <div class="table-wrap"><table class="list">
          <thead><tr><th>{{ t('username') }}</th><th>{{ t('agy_type') }}</th><th>{{ t('agy_owner') }}</th><th>{{ t('agy_phone') }}</th></tr></thead>
          <tbody>
            <tr v-for="(row, i) in phones.items" :key="i"><td>{{ row.name || '—' }}</td><td>{{ t('agy_kind_' + row.kind) }}</td><td>{{ row.owner || '—' }}</td><td dir="ltr">{{ row.phone }}</td></tr>
            <tr v-if="!phones.items.length"><td colspan="4" class="muted">{{ t('empty') }}</td></tr>
          </tbody>
        </table></div>
      </details>
    </section>

    <div class="table-wrap">
      <table class="list">
        <caption>{{ t('agy_agents') }}</caption>
        <thead><tr><th>{{ t('resellers') }}</th><th>{{ t('status') }}</th><th>{{ t('agy_wallet') }}</th><th>{{ t('agy_users') }}</th></tr></thead>
        <tbody>
          <tr v-for="row in rows" :key="row.id" :class="{ current: card?.id === row.id }">
            <td><span class="indent" :style="{ marginInlineStart: (row.level * 22) + 'px' }"><span v-if="row.level" aria-hidden="true">└ </span><button class="quiet" type="button" @click="open(row.id)">{{ row.name }}</button></span></td>
            <td>{{ row.status === 'active' ? t('active') : t('disabled') }}</td>
            <td class="num"><bdi>{{ money(row.wallet) }}</bdi></td><td class="num">{{ row.users }}</td>
          </tr>
          <tr v-if="!rows.length"><td colspan="4" class="muted">{{ t('empty') }}</td></tr>
        </tbody>
      </table>
    </div>

    <section v-if="isOwner() && changes.length" data-section="phone-changes">
      <div class="table-wrap"><table class="list">
        <caption>{{ t('agy_phoneChanges') }}</caption>
        <thead><tr><th>{{ t('username') }}</th><th>{{ t('agy_current') }}</th><th>{{ t('agy_requested') }}</th><th /></tr></thead>
        <tbody><tr v-for="c in changes" :key="c.id"><td>{{ c.who || '—' }}</td><td dir="ltr">{{ c.current }}</td><td dir="ltr">{{ c.requested }}</td>
          <td><button class="primary" type="button" @click="decide(c.id, true)">{{ t('agy_approve') }}</button> <button type="button" @click="decide(c.id, false)">{{ t('agy_reject') }}</button></td></tr></tbody>
      </table></div>
    </section>

    <p v-if="!card" class="muted">{{ t('agy_pickAgent') }}</p>
    <section v-else data-section="agent-card">
      <table class="view">
        <caption>{{ card.name }}</caption>
        <tbody>
          <tr><th>{{ t('agy_upstream') }}</th><td>{{ card.upstream_name || '—' }}</td></tr>
          <tr><th>{{ t('agy_wallet') }}</th><td><bdi>{{ money(card.wallet) }}</bdi></td></tr>
          <tr><th>{{ t('agy_quota') }}</th><td><span v-for="q in card.quota" :key="q.group_id" class="chip">{{ q.group }}: {{ q.quantity }}</span><span v-if="!card.quota.length">—</span></td></tr>
          <tr><th>{{ t('agy_users') }}</th><td>{{ card.users }} · {{ t('agy_direct') }}: {{ card.direct_agents }} · {{ t('agy_all') }}: {{ card.all_agents }}</td></tr>
          <tr><th>{{ t('agy_buyPrices') }}</th><td><span v-for="p in card.buy_prices" :key="p.group_id" class="chip">{{ p.group }}: {{ money(p.price) }}</span><span v-if="!card.buy_prices.length">—</span></td></tr>
          <tr><th>{{ t('agy_sellPrices') }}</th><td><span v-for="p in card.sell_prices" :key="p.group_id + p.buyer_key" class="chip">{{ p.group }}: {{ money(p.price) }} ({{ p.buyer_key === 'customers' ? t('agy_forCustomers') : p.buyer_key === '*' ? t('agy_forAnyAgent') : (tree.items.find((r) => r.id === p.buyer_key)?.name || '') }})</span><span v-if="!card.sell_prices.length">—</span></td></tr>
          <tr><th>{{ t('agy_bots') }}</th><td><span v-for="b in card.bots" :key="b.id" class="chip" dir="ltr">@{{ b.username || b.name }}</span><span v-if="!card.bots.length">—</span></td></tr>
          <tr v-if="'phone' in card"><th>{{ t('agy_phone') }}</th><td dir="ltr">{{ (card.phone || []).join(', ') || '—' }}</td></tr>
        </tbody>
      </table>

      <form class="stack" @submit.prevent>
        <label>{{ t('agy_group') }}
          <select v-model="form.group_id"><option value="">—</option><option v-for="g in groups" :key="g.id" :value="g.id">{{ g.name }}</option></select>
        </label>
        <label>{{ t('agy_amount') }} <input v-model="form.amount" inputmode="numeric" dir="ltr" /></label>
        <label>{{ t('agy_reason') }} <input v-model="form.reason" /></label>
        <label>{{ t('agy_qty') }} <input v-model="form.quantity" inputmode="numeric" dir="ltr" /></label>
        <div class="actions">
          <template v-if="!mine">
            <button class="primary" type="button" :disabled="busy" @click="charge">{{ t('agy_charge') }}</button>
            <button type="button" :disabled="busy" @click="recall">{{ t('agy_recall') }}</button>
            <button type="button" :disabled="busy || !form.group_id" @click="trade(card.id)">{{ t('agy_trade') }}</button>
            <button v-if="isOwner()" type="button" :disabled="busy || !form.group_id" @click="supply">{{ t('agy_supply') }}</button>
          </template>
          <button v-else type="button" :disabled="busy || !form.group_id" @click="trade(card.id)">{{ t('agy_buy') }}</button>
        </div>
      </form>

      <form v-if="mine || isOwner()" class="stack" @submit.prevent="setPrice">
        <label>{{ t('agy_priceFor') }}
          <select v-model="form.buyer_key">
            <option value="customers">{{ t('agy_forCustomers') }}</option><option value="*">{{ t('agy_forAnyAgent') }}</option>
            <option v-for="r in buyerChoices" :key="r.id" :value="r.id">{{ r.name }}</option>
          </select>
        </label>
        <label>{{ t('agy_price') }} <input v-model="form.price" inputmode="numeric" dir="ltr" :placeholder="t('agy_priceHint')" /></label>
        <button type="submit" :disabled="busy || !form.group_id">{{ t('agy_apply') }}</button>
      </form>

      <section v-if="report" data-section="agent-report">
        <table class="view">
          <caption>{{ t('agy_report') }} <select v-model="reportDays" @change="loadExtras"><option :value="7">7 {{ t('agy_days') }}</option><option :value="30">30 {{ t('agy_days') }}</option><option :value="90">90 {{ t('agy_days') }}</option></select></caption>
          <tbody>
            <tr><th>{{ t('agy_boughtQuota') }}</th><td>{{ report.wallet.quota_buy?.count || 0 }} {{ t('agy_times') }} · <bdi>{{ money(-(report.wallet.quota_buy?.sum || 0)) }}</bdi></td></tr>
            <tr><th>{{ t('agy_soldQuota') }}</th><td>{{ report.wallet.quota_sale?.count || 0 }} {{ t('agy_times') }} · <bdi>{{ money(report.wallet.quota_sale?.sum || 0) }}</bdi></td></tr>
            <tr><th>{{ t('agy_customerSales') }}</th><td><span v-for="r in report.quota.customer || []" :key="r.group_id" class="chip">{{ r.group }}: {{ Math.abs(r.quantity) }}</span><span v-if="!(report.quota.customer || []).length">—</span></td></tr>
            <tr><th>{{ t('agy_botOrders') }}</th><td>{{ report.bot_orders.count }} · <bdi>{{ money(report.bot_orders.amount) }}</bdi></td></tr>
            <tr><th>{{ t('agy_activity') }}</th><td><span v-for="(n, a) in report.activity" :key="a" class="chip">{{ a }} ×{{ n }}</span><span v-if="!Object.keys(report.activity).length">—</span></td></tr>
          </tbody>
        </table>
      </section>
      <table v-if="perms && perms.admin_id" class="view" data-section="agent-permissions">
        <caption>{{ t('agy_perms') }} — {{ perms.username }}</caption>
        <tbody><tr><td><p class="muted">{{ t('agy_permsLead') }}</p>
          <label v-for="p in perms.delegable" :key="p" class="check"><input type="checkbox" :checked="perms.assigned.includes(p)" @change="togglePermission(p)" /> {{ p }}</label></td></tr></tbody>
      </table>
      <div class="table-wrap"><table v-if="members" class="list" data-section="agent-users">
        <caption>{{ t('agy_usersBelow') }} ({{ members.total }})</caption>
        <tbody><tr v-for="u in members.items" :key="u.id"><td><RouterLink :to="'/users/' + u.id">{{ u.username }}</RouterLink></td><td>{{ u.agent }}</td><td>{{ u.status }}</td></tr></tbody>
      </table></div>
      <div class="table-wrap">
        <table class="list">
          <caption>{{ t('agy_history') }}
            <select v-model="ledgerKind" @change="history"><option value="wallet">{{ t('agy_walletHistory') }}</option><option value="quota">{{ t('agy_quotaHistory') }}</option></select>
          </caption>
          <thead><tr><th>{{ t('agy_date') }}</th><th>{{ t('agy_type') }}</th><th>Δ</th><th>{{ t('agy_balance') }}</th></tr></thead>
          <tbody>
            <tr v-for="r in ledger" :key="r.id"><td dir="ltr">{{ r.at.slice(0, 16).replace('T', ' ') }}</td><td>{{ r.kind }}</td><td class="num">{{ r.delta }}</td><td class="num">{{ r.balance_after }}</td></tr>
            <tr v-if="!ledger.length"><td colspan="4" class="muted">{{ t('empty') }}</td></tr>
          </tbody>
        </table>
      </div>
    </section>
  </template>
</template>

<style scoped>
.indent { display: inline-block; }
</style>
