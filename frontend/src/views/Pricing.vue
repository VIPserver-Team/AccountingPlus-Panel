<script setup>
// Group prices: ONE default price per group (Toman) and, optionally, a different price for one ISP + group. Each ISP pays the group default unless it has its own price; the
// effective price below is exactly what a new customer is charged. Saving makes the new price active at once (older prices stay in the history; nothing already charged changes).
import { computed, onMounted, ref, watch } from "vue"
import { api, newKey } from "../api"
import MoneyBar from "../components/MoneyBar.vue"
import { errorText, t } from "../i18n"
import { formatToman, fromToman, toToman } from "../money"

const settings = ref(null)
const groups = ref({ items: [], can_edit: false, currency: "" })
const overview = ref({ groups: [], rows: [] })
const isp = ref("")
const isps = ref({ items: [], can_edit: false })
const typed = ref({})              // key -> text typed in a price box
const loaded = ref(false)
const failed = ref("")
const busy = ref(false)
const done = ref("")
const message = ref("")

const currency = computed(() => groups.value.currency || settings.value?.currency || "")
const money = (value) => formatToman(value, currency.value)
const shown = (value) => (value === null || value === undefined ? "" : String(toToman(value, currency.value)))
const unit = computed(() => t("wToman"))
const validity = (days) => (days ? days + " " + t("pg_days") : t("pg_noValidity"))

function fail(exc) { message.value = errorText(exc.message); done.value = "" }
async function load() {
  try {
    settings.value = await api("/api/money/settings")
    groups.value = await api("/api/pricing/groups")
    overview.value = await api("/api/pricing/overview")
    typed.value = Object.fromEntries(groups.value.items.map((row) => ["g:" + row.group_id, shown(row.default_price)]))
    if (!isp.value && overview.value.rows.length) isp.value = overview.value.rows[0].reseller_id
    await loadIsp()
  } catch (exc) { failed.value = exc.message } finally { loaded.value = true }
}
async function loadIsp() {
  if (!isp.value) return
  isps.value = await api("/api/pricing/isp/" + isp.value)
  for (const row of isps.value.items) typed.value["i:" + row.group_id] = shown(row.custom_price)
}
async function save(groupId, resellerId, key) {
  const text = String(typed.value[key] ?? "").trim()
  if (text === "" || Number.isNaN(Number(text)) || Number(text) < 0) { message.value = errorText("amount_invalid"); return }
  busy.value = true
  message.value = ""
  try {
    await api("/api/pricing/group-price", { method: "POST", body: JSON.stringify({ group_id: groupId, reseller_id: resellerId, amount: fromToman(text, currency.value) }) })
    done.value = t("pg_saved")
    await load()
  } catch (exc) { fail(exc) } finally { busy.value = false }
}
async function reset(groupId) {
  busy.value = true
  message.value = ""
  try {
    await api("/api/pricing/group-price/reset", { method: "POST", body: JSON.stringify({ group_id: groupId, reseller_id: isp.value }) })
    done.value = t("pg_resetDone")
    await load()
  } catch (exc) { fail(exc) } finally { busy.value = false }
}
watch(isp, loadIsp)
onMounted(load)
void newKey
</script>

<template>
  <h1>{{ t('pg_title') }}</h1>
  <MoneyBar v-if="settings" :settings="settings" />
  <p v-if="failed" class="error" role="alert">{{ errorText(failed) }}</p>
  <p v-if="!loaded">{{ t('loading') }}</p>
  <template v-else-if="!failed">
    <p v-if="message" class="error" role="alert">{{ message }}</p>
    <p v-else-if="done" class="notice" role="status">{{ done }}</p>
    <p v-if="!currency" class="notice">{{ t('pg_noCurrency') }}</p>

    <section class="panel stack" data-section="group-prices">
      <h2>{{ t('pg_groupList') }}</h2>
      <p class="muted">{{ t('pg_lead') }}</p>
      <div class="table-wrap">
        <table class="list">
          <thead><tr><th>{{ t('pg_group') }}</th><th>{{ t('pg_default') }} ({{ unit }})</th><th>{{ t('pg_validity') }}</th><th>{{ t('pg_overridesCol') }}</th><th></th></tr></thead>
          <tbody>
            <tr v-for="row in groups.items" :key="row.group_id" :data-group="row.group">
              <td><b>{{ row.group }}</b><span v-if="row.conflict" class="error"> · {{ t('pg_conflict') }}</span></td>
              <td>
                <input v-if="groups.can_edit" v-model="typed['g:' + row.group_id]" type="number" min="0" step="1" style="width: 13ch" :placeholder="t('pg_notSet')" :aria-label="row.group" />
                <bdi v-else>{{ row.default_price === null ? t('pg_notSet') : money(row.default_price) }}</bdi>
              </td>
              <td>{{ validity(row.validity_days) }}</td>
              <td>{{ row.overrides || "—" }}</td>
              <td><button v-if="groups.can_edit" class="primary" type="button" :disabled="busy || !currency" data-action="save-default" @click="save(row.group_id, null, 'g:' + row.group_id)">{{ t('pg_save') }}</button></td>
            </tr>
            <tr v-if="!groups.items.length"><td colspan="5" class="muted">{{ t('empty') }}</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="panel stack" data-section="isp-overrides">
      <h2>{{ t('pg_overrides') }}</h2>
      <label class="field"><span>{{ t('pg_isp') }}</span>
        <select v-model="isp"><option v-for="row in overview.rows" :key="row.reseller_id" :value="row.reseller_id">{{ row.reseller }}</option></select>
      </label>
      <div class="table-wrap">
        <table class="list">
          <thead><tr><th>{{ t('pg_group') }}</th><th>{{ t('pg_inherited') }}</th><th>{{ t('pg_custom') }} ({{ unit }})</th><th>{{ t('pg_effective') }}</th><th></th></tr></thead>
          <tbody>
            <tr v-for="row in isps.items" :key="row.group_id" :data-group="row.group">
              <td><b>{{ row.group }}</b> <span class="muted">{{ validity(row.validity_days) }}</span></td>
              <td><bdi>{{ row.default_price === null ? t('pg_notSet') : money(row.default_price) }}</bdi></td>
              <td>
                <input v-if="isps.can_edit" v-model="typed['i:' + row.group_id]" type="number" min="0" step="1" style="width: 13ch" :placeholder="t('pg_inheritPlaceholder')" :aria-label="row.group" />
                <bdi v-else>{{ row.custom_price === null ? "—" : money(row.custom_price) }}</bdi>
              </td>
              <td><b><bdi>{{ row.effective_price === null ? t('pg_noPrice') : money(row.effective_price) }}</bdi></b><span v-if="row.source === 'override'" class="badge"> {{ t('pg_overrideBadge') }}</span></td>
              <td>
                <template v-if="isps.can_edit">
                  <button class="primary" type="button" :disabled="busy || !currency" data-action="save-override" @click="save(row.group_id, isp, 'i:' + row.group_id)">{{ t('pg_save') }}</button>
                  <button v-if="row.custom_price !== null" class="quiet" type="button" :disabled="busy" data-action="reset-override" @click="reset(row.group_id)">{{ t('pg_reset') }}</button>
                </template>
              </td>
            </tr>
            <tr v-if="!isps.items.length"><td colspan="5" class="muted">{{ t('pg_noGroups') }}</td></tr>
          </tbody>
        </table>
      </div>
    </section>

    <details class="panel stack" data-section="overview">
      <summary>{{ t('pg_overview') }}</summary>
      <div class="table-wrap">
        <table class="list">
          <thead><tr><th>{{ t('pg_isp') }}</th><th v-for="g in overview.groups" :key="g.id">{{ g.name }}</th></tr></thead>
          <tbody>
            <tr v-for="row in overview.rows" :key="row.reseller_id">
              <td>{{ row.reseller }}</td>
              <td v-for="g in overview.groups" :key="g.id">
                <template v-if="row.cells[g.id]"><bdi :class="{ muted: row.cells[g.id].source === 'none' }">{{ row.cells[g.id].amount === null ? "—" : money(row.cells[g.id].amount) }}</bdi><span v-if="row.cells[g.id].source === 'override'" class="badge">*</span></template>
                <span v-else class="muted">·</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="muted">{{ t('pg_overviewNote') }}</p>
    </details>
  </template>
</template>
