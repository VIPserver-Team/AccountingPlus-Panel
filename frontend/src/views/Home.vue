<script setup>
// The operational dashboard. Every number comes from /api/dashboard/widgets/<name>; nothing is worked out here and nothing unavailable is shown as zero.
// Cards sit in three bands (key numbers / who is online where / details). Which cards show, and in which order, is each administrator's own saved choice;
// with no saved choice every card an administrator may see is on, so the page is never empty.
import { computed, onBeforeUnmount, onMounted, ref } from "vue"
import { RouterLink } from "vue-router"
import { api } from "../api"
import { loadMe } from "../manage"
import { errorText, t } from "../i18n"
import { bytes, formatStamp } from "../format"
import Icon from "../components/Icon.vue"
import StatusPill from "../components/StatusPill.vue"

// one icon per shortcut, so a row of shortcuts reads at a glance instead of as a wall of words
const SHORTCUT_ICON = { online: "online", create: "plus", bulk: "copy", search: "search", history: "list", isps: "tree", wallet: "wallet", accounting: "reports", wireguard: "lock", sanaei: "globe", tunnels: "swap", ras: "router", telegram: "phone" }
const layout = ref(null), editing = ref(false), error = ref(""), saving = ref(false), data = ref({}), busy = ref({})
let timer = 0

// which cards a widget contributes, and the band each one sits in
const CARDS = {
  online: [{ kind: "total", band: 1 }, { kind: "ras", band: 2 }, { kind: "isp", band: 2 }, { kind: "protocol", band: 2 }],
  administrators: [{ kind: "admins", band: 1 }], server: [{ kind: "server", band: 1 }],
  radius: [{ kind: "radius", band: 1 }, { kind: "stats", band: 3 }], infrastructure: [{ kind: "infra", band: 3 }], logins: [{ kind: "logins", band: 3 }],
}
const visible = computed(() => (layout.value?.widgets || []).filter((w) => w.show && w.enabled))
const bands = computed(() => [1, 2, 3].map((band) => visible.value.flatMap((w) => CARDS[w.id].filter((c) => c.band === band).map((c) => ({ ...c, widget: w.id, key: w.id + c.kind })))).filter((row) => row.length))
const shortcuts = computed(() => (layout.value?.shortcuts || []).filter((s) => s.show && s.enabled))

async function refresh(id, fresh = false) {
  busy.value[id] = true
  try { data.value[id] = await api("/api/dashboard/widgets/" + id + (fresh ? "?fresh=true" : "")) } catch (exc) { data.value[id] = { error: errorText(exc.message) } } finally { busy.value[id] = false }
}
const refreshAll = (fresh = false) => Promise.all(visible.value.map((w) => refresh(w.id, fresh)))
function move(kind, index, delta) {
  const rows = layout.value[kind]
  if (index + delta < 0 || index + delta >= rows.length) return
  const [row] = rows.splice(index, 1)
  rows.splice(index + delta, 0, row)
}
async function save(body) {
  saving.value = true
  error.value = ""
  try {
    layout.value = await api("/api/dashboard/preferences", { method: "PUT", body: JSON.stringify(body || { widgets: layout.value.widgets, shortcuts: layout.value.shortcuts.map(({ id, show, enabled }) => ({ id, show, enabled })) }) })
    editing.value = false
    await refreshAll()
  } catch (exc) { error.value = errorText(exc.message) } finally { saving.value = false }
}
const reset = () => save({ widgets: [], shortcuts: [] })

// ---- small presentation helpers (wording and layout only)
const fill = (key, values) => Object.entries(values).reduce((s, [k, v]) => s.replace("{" + k + "}", String(v)), t(key))
function ago(iso) {
  if (!iso) return ""
  const seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000)
  const [n, unit] = seconds < 90 ? [Math.round(seconds), "s"] : seconds < 5400 ? [Math.round(seconds / 60), "m"] : seconds < 129600 ? [Math.round(seconds / 3600), "h"] : [Math.round(seconds / 86400), "d"]
  return t("db_ago").replace("{n}", String(n)).replace("{u}", t("db_u_" + unit))
}
const tone = (percent) => (percent == null ? "off" : percent >= 90 ? "bad" : percent >= 75 ? "warn" : "good")
const duration = (seconds) => {
  if (seconds == null) return t("db_unavailable")
  const d = Math.floor(seconds / 86400), h = Math.floor((seconds % 86400) / 3600), m = Math.floor((seconds % 3600) / 60)
  const part = (n, key) => n + " " + t(key)
  return d ? part(d, "db_dayWord") + " " + part(h, "db_hoursShort") : h ? part(h, "db_hoursShort") + " " + part(m, "db_minutesShort") : part(m, "db_minutesShort")
}
const pct = (value) => (value == null ? t("db_unavailable") : value + "%")
const sample = (id) => data.value[id]
const ok = (id) => sample(id) && !sample(id).error
const share = (value, rows) => { const top = Math.max(1, ...rows.map((r) => r.customers)); return Math.round((100 * value) / top) }
const protocolRows = computed(() => (ok("online") ? sample("online").protocols : []))
const familyPresence = computed(() => ["wireguard", "proxy"].map((family) => ({
  family, evidence: sample("online")?.presence?.[family],
})))
const loginEvent = (e) => t("db_ev_" + e)
const kindName = (k) => t("db_kind_" + k)
const rasLink = (row) => ({ path: "/online", query: { ras: row.id } })
const ispLink = (row) => ({ path: "/online", query: { isp: row.id } })
const protocolLink = (row) => ({ path: "/online", query: { protocol: row.id } })

onMounted(async () => {
  try {
    await loadMe()
    layout.value = await api("/api/dashboard/preferences")
    await refreshAll()
    timer = window.setInterval(() => { if (!document.hidden && !editing.value) refreshAll() }, 30000)
  } catch (exc) { error.value = errorText(exc.message) }
})
onBeforeUnmount(() => window.clearInterval(timer))
</script>

<template>
  <section class="dash-head">
    <div><h2 class="sr-only">{{ t('db_title') }}</h2><p class="hint">{{ t('db_lead') }}</p></div>
  <nav v-if="shortcuts.length" class="dash-shortcuts" :aria-label="t('db_shortcuts')">
    <RouterLink v-for="row in shortcuts" :key="row.id" class="btn" :to="row.path"><Icon :name="SHORTCUT_ICON[row.id] || 'dot'" :size="17" />{{ t('db_s_' + row.id) }}</RouterLink>
  </nav>
    <div class="row">
      <button type="button" :disabled="!layout || Object.values(busy).some(Boolean)" @click="refreshAll(true)"><Icon name="refresh" :size="14" /> {{ t('db_refresh') }}</button>
      <button type="button" data-action="customize" :aria-expanded="editing" @click="editing = !editing"><Icon name="sliders" :size="14" /> {{ t('db_configure') }}</button>
    </div>
  </section>
  <p v-if="error" class="error" role="alert"><Icon name="alert" :size="14" /> {{ error }}</p>

  <section v-if="editing && layout" class="card dash-config" data-section="customize">
    <div v-for="kind in ['widgets', 'shortcuts']" :key="kind">
      <h3>{{ kind === 'widgets' ? t('db_widgets') : t('db_shortcuts') }}</h3>
      <div v-for="(row, index) in layout[kind]" :key="row.id" class="dash-config-row">
        <span>{{ kind === 'widgets' ? t('db_w_' + row.id) : t('db_s_' + row.id) }}</span>
        <label><input v-model="row.show" type="checkbox">{{ t('db_show') }}</label>
        <label><input v-model="row.enabled" type="checkbox">{{ t('db_enabled') }}</label>
        <button type="button" :disabled="index === 0" :aria-label="t('db_up')" @click="move(kind, index, -1)">↑</button>
        <button type="button" :disabled="index === layout[kind].length - 1" :aria-label="t('db_down')" @click="move(kind, index, 1)">↓</button>
      </div>
    </div>
    <div class="row"><button class="primary" type="button" :disabled="saving" @click="save()">{{ t('db_save') }}</button><button class="outline" type="button" :disabled="saving" @click="reset">{{ t('db_resetLayout') }}</button></div>
  </section>


  <p v-if="layout && !visible.length" class="hint" data-state="all-hidden">{{ t('db_allHidden') }}</p>

  <div v-for="(band, index) in bands" :key="index" class="dash-band" :data-band="index + 1" :data-count="band.length">
    <template v-for="card in band" :key="card.key">

      <!-- band 1: total online -->
      <section v-if="card.kind === 'total'" class="card dash-card" data-card="online-total">
        <header><h3><Icon name="online" :size="15" /> {{ t('db_totalOnline') }}</h3></header>
        <p v-if="busy.online && !ok('online')" role="status">{{ t('db_loading') }}</p>
        <p v-else-if="sample('online')?.error" class="error" role="alert">{{ sample('online').error }}</p>
        <template v-else-if="ok('online')">
          <RouterLink class="dash-big" to="/online" data-field="total">{{ sample('online').customers ?? t('db_unavailable') }}<small>{{ t('db_customersWord') }}</small></RouterLink>
          <p class="dash-sub" data-field="sessions">{{ fill('db_uniqueNote', { c: sample('online').customers ?? '—', s: sample('online').sessions ?? '—' }) }}</p>
          <p v-if="sample('online').by_state.uncertain || sample('online').by_state.closing" class="dash-sub warn"><Icon name="alert" :size="12" /> {{ fill('db_unconfirmed', { n: (sample('online').by_state.uncertain || 0) + (sample('online').by_state.closing || 0) }) }}</p>
          <p class="dash-source" data-field="source"><Icon name="check" :size="12" /> {{ t('db_sourceRadius') }}</p>
          <p class="dash-source off" data-field="legacy"><Icon name="info" :size="12" /> {{ t('db_legacyOff') }}</p>
          <p v-if="sample('online').stale" class="dash-sub warn" role="alert"><Icon name="alert" :size="12" /> {{ t('db_staleNote') }}</p>
          <small class="hint">{{ t('db_observed') }} {{ ago(sample('online').observed_at) }}</small>
        </template>
      </section>

      <!-- band 1: administrators -->
      <section v-else-if="card.kind === 'admins'" class="card dash-card" data-card="administrators">
        <header><h3><Icon name="user" :size="15" /> {{ t('db_w_administrators') }}</h3></header>
        <p v-if="busy.administrators && !ok('administrators')" role="status">{{ t('db_loading') }}</p>
        <p v-else-if="sample('administrators')?.error" class="error" role="alert">{{ sample('administrators').error }}</p>
        <template v-else-if="ok('administrators')">
          <p class="dash-big" data-field="active">{{ sample('administrators').active }}<small>{{ t('db_adminsActive') }}</small></p>
          <p v-if="sample('administrators').recent" class="dash-sub">+ {{ sample('administrators').recent }} {{ t('db_adminsRecent') }}</p>
          <ul v-if="sample('administrators').items.length" class="dash-list">
            <li v-for="row in sample('administrators').items.slice(0, 6)" :key="row.id">
              <StatusPill :state="row.state === 'online' ? 'online' : 'offline'" :label="row.state === 'online' ? t('st_online') : t('db_recent')" />
              <b>{{ row.username }}</b><small v-if="row.isp">{{ row.isp }}</small><span class="spacer" /><small :title="formatStamp(row.last_activity_at)">{{ ago(row.last_activity_at) }}<template v-if="row.sessions > 1"> · {{ fill('db_adminSessions', { n: row.sessions }) }}</template></small>
            </li>
          </ul>
          <p v-else class="muted">{{ t('db_noAdmins') }}</p>
        </template>
      </section>

      <!-- band 1: server health -->
      <section v-else-if="card.kind === 'server'" class="card dash-card" data-card="server">
        <header><h3><Icon name="server" :size="15" /> {{ t('db_w_server') }}</h3></header>
        <p v-if="busy.server && !ok('server')" role="status">{{ t('db_loading') }}</p>
        <p v-else-if="sample('server')?.error" class="error" role="alert">{{ sample('server').error }}</p>
        <template v-else-if="ok('server')">
          <div class="meter-row" data-field="cpu"><span>{{ t('db_cpu') }}</span><div class="meter" :data-tone="tone(sample('server').cpu_percent)"><i :style="{ width: (sample('server').cpu_percent ?? 0) + '%' }" /></div><b>{{ pct(sample('server').cpu_percent) }}</b></div>
          <div class="meter-row" data-field="ram"><span>{{ t('db_ram') }}</span><div class="meter" :data-tone="tone(sample('server').memory_percent)"><i :style="{ width: (sample('server').memory_percent ?? 0) + '%' }" /></div><b>{{ pct(sample('server').memory_percent) }}</b></div>
          <p v-if="sample('server').memory_free != null" class="dash-sub"><span>{{ t('db_freeWord') }} <bdi>{{ bytes(sample('server').memory_free) }}</bdi></span><span class="muted">{{ fill('db_of', { x: '' }).trim() }} <bdi>{{ bytes(sample('server').memory_total) }}</bdi></span></p>
          <div class="meter-row" data-field="disk"><span>{{ t('db_disk') }}</span><div class="meter" :data-tone="tone(sample('server').disk_percent)"><i :style="{ width: sample('server').disk_percent + '%' }" /></div><b>{{ pct(sample('server').disk_percent) }}</b></div>
          <p class="dash-sub"><span>{{ t('db_freeWord') }} <bdi>{{ bytes(sample('server').disk_free) }}</bdi></span><span class="muted">{{ fill('db_of', { x: '' }).trim() }} <bdi>{{ bytes(sample('server').disk_total) }}</bdi></span></p>
          <dl class="dash-kv">
            <dt>{{ t('db_load') }}</dt><dd data-field="load"><bdi dir="ltr">{{ sample('server').load_average.map((n) => n.toFixed(2)).join(' · ') }}</bdi></dd>
            <dt>{{ t('db_uptime') }}</dt><dd data-field="uptime"><bdi>{{ duration(sample('server').uptime_seconds) }}</bdi></dd>
            <dt>{{ t('db_lastOk') }}</dt><dd :title="formatStamp(sample('server').observed_at)">{{ ago(sample('server').observed_at) }}</dd>
          </dl>
        </template>
      </section>

      <!-- band 1: FreeRADIUS status -->
      <section v-else-if="card.kind === 'radius'" class="card dash-card" data-card="radius">
        <header><h3><Icon name="shield" :size="15" /> FreeRADIUS</h3></header>
        <p v-if="busy.radius && !ok('radius')" role="status">{{ t('db_loading') }}</p>
        <p v-else-if="sample('radius')?.error" class="error" role="alert">{{ sample('radius').error }}</p>
        <template v-else-if="ok('radius')">
          <dl class="dash-kv">
            <dt>{{ t('db_radiusService') }}</dt><dd data-field="service"><StatusPill :state="sample('radius').active === null ? 'unknown' : sample('radius').active ? 'active' : 'failed'" :label="sample('radius').active === null ? t('db_unavailable') : sample('radius').active ? t('db_active') : t('db_inactive')" /></dd>
            <dt>{{ t('db_authPort') }}</dt><dd data-field="auth"><StatusPill :state="sample('radius').auth_listener === null ? 'unknown' : sample('radius').auth_listener ? 'ok' : 'failed'" :label="sample('radius').auth_listener === null ? t('db_unavailable') : sample('radius').auth_listener ? t('db_listening') : t('db_notListening')" /></dd>
            <dt>{{ t('db_acctPort') }}</dt><dd data-field="accounting"><StatusPill :state="sample('radius').accounting_listener === null ? 'unknown' : sample('radius').accounting_listener ? 'ok' : 'failed'" :label="sample('radius').accounting_listener === null ? t('db_unavailable') : sample('radius').accounting_listener ? t('db_listening') : t('db_notListening')" /></dd>
          </dl>
          <p v-for="code in sample('radius').warnings" :key="code" class="dash-sub bad" role="alert" :data-warning="code"><Icon name="alert" :size="12" /> {{ t('db_w_' + code) }}</p>
          <small class="hint">{{ t('db_observed') }} {{ ago(sample('radius').observed_at) }}</small>
        </template>
      </section>

      <!-- band 2: distributions -->
      <section v-else-if="card.kind === 'ras'" class="card dash-card" data-card="by-ras">
        <header><h3><Icon name="router" :size="15" /> {{ t('db_byRas') }}</h3></header>
        <p v-if="busy.online && !ok('online')" role="status">{{ t('db_loading') }}</p>
        <p v-else-if="ok('online')" class="dash-sub" data-field="coverage">{{ fill('db_coverage', { r: sample('online').coverage.ras_reporting, t: sample('online').coverage.ras_total }) }}</p>
        <div v-if="ok('online')" class="table-wrap dash-scroll"><table class="list dense"><thead><tr><th>{{ t('db_colName') }}</th><th class="num">{{ t('db_colCustomers') }}</th><th class="num">{{ t('db_colSessions') }}</th></tr></thead><tbody>
          <tr v-for="row in sample('online').ras" :key="row.id" :data-ras="row.id">
            <td><RouterLink :to="rasLink(row)">{{ row.name }}</RouterLink><div class="dash-bar"><i :style="{ width: share(row.customers, sample('online').ras) + '%' }" /></div></td>
            <td class="num"><RouterLink v-if="row.customers" :to="rasLink(row)">{{ row.customers }}</RouterLink><template v-else-if="row.observed">0</template><small v-else class="muted" :title="t('db_neverSeen')">—</small></td>
            <td class="num">{{ row.observed || row.sessions ? row.sessions : '—' }}</td>
          </tr>
          <tr v-if="!sample('online').ras.length"><td colspan="3" class="muted">{{ t('db_noRows') }}</td></tr>
        </tbody></table></div>
      </section>

      <section v-else-if="card.kind === 'isp'" class="card dash-card" data-card="by-isp">
        <header><h3><Icon name="tree" :size="15" /> {{ t('db_byIsp') }}</h3></header>
        <p v-if="busy.online && !ok('online')" role="status">{{ t('db_loading') }}</p>
        <div v-else-if="ok('online')" class="table-wrap dash-scroll"><table class="list dense"><thead><tr><th>{{ t('db_colName') }}</th><th class="num">{{ t('db_colCustomers') }}</th><th class="num">{{ t('db_colSessions') }}</th></tr></thead><tbody>
          <tr v-for="row in sample('online').isps" :key="row.id" :data-isp="row.id">
            <td><RouterLink :to="ispLink(row)">{{ row.name }}</RouterLink><div class="dash-bar"><i :style="{ width: share(row.customers, sample('online').isps) + '%' }" /></div></td>
            <td class="num"><RouterLink :to="ispLink(row)">{{ row.customers }}</RouterLink></td><td class="num">{{ row.sessions }}</td>
          </tr>
          <tr v-if="!sample('online').isps.length"><td colspan="3" class="muted">{{ t('db_noRows') }}</td></tr>
        </tbody></table></div>
      </section>

      <section v-else-if="card.kind === 'protocol'" class="card dash-card" data-card="by-protocol">
        <header><h3><Icon name="swap" :size="15" /> {{ t('db_byProtocol') }}</h3></header>
        <p v-if="busy.online && !ok('online')" role="status">{{ t('db_loading') }}</p>
        <div v-else-if="ok('online')" class="table-wrap dash-scroll"><table class="list dense"><thead><tr><th>{{ t('db_colName') }}</th><th class="num">{{ t('db_colCustomers') }}</th><th class="num">{{ t('db_colSessions') }}</th></tr></thead><tbody>
          <tr v-for="row in protocolRows" :key="row.id" :data-protocol="row.id">
            <td><RouterLink :to="protocolLink(row)">{{ row.id === 'unknown' ? t('db_unknownState') : row.name }}</RouterLink><div class="dash-bar"><i :style="{ width: share(row.customers, protocolRows) + '%' }" /></div></td>
            <td class="num"><RouterLink :to="protocolLink(row)">{{ row.customers }}</RouterLink></td><td class="num">{{ row.sessions }}</td>
          </tr>
          <tr v-if="!protocolRows.length"><td colspan="3" class="muted">{{ t('db_noRows') }}</td></tr>
          <tr v-for="{ family, evidence } in familyPresence" :key="family" :data-family="family" :data-evidence="evidence?.status || 'no_observation'">
            <th scope="row">{{ t('svc_' + family) }}</th>
            <td colspan="2">
              <div class="dash-presence">
                <span v-if="evidence?.status === 'available'" data-presence="online">{{ fill('db_presenceOnline', { n: evidence.online }) }}</span>
                <span v-if="evidence?.offline" data-presence="offline">{{ fill('db_presenceOffline', { n: evidence.offline }) }}</span>
                <span v-if="evidence?.stale" class="warn" data-presence="stale">{{ fill('db_presenceStaleCount', { n: evidence.stale }) }}</span>
                <span v-if="evidence?.never_observed" class="muted" data-presence="never">{{ fill('db_presenceNeverCount', { n: evidence.never_observed }) }}</span>
                <span v-if="!evidence || evidence.customers === 0" class="muted" data-presence="none">{{ t('db_presenceNone') }}</span>
              </div>
              <small v-if="evidence?.newest_observation" class="hint" data-presence="age">
                {{ fill('db_presenceNewest', { age: ago(evidence.newest_observation) }) }}
                <template v-if="evidence.oldest_observation && evidence.oldest_observation !== evidence.newest_observation"> · {{ fill('db_presenceOldest', { age: ago(evidence.oldest_observation) }) }}</template>
              </small>
            </td>
          </tr>
        </tbody></table></div>
      </section>

      <!-- band 3: details -->
      <section v-else-if="card.kind === 'infra'" class="card dash-card" data-card="infrastructure">
        <header><h3><Icon name="server" :size="15" /> {{ t('db_w_infrastructure') }}</h3><RouterLink class="quiet" to="/servers">{{ t('db_open') }}</RouterLink></header>
        <p v-if="busy.infrastructure && !ok('infrastructure')" role="status">{{ t('db_loading') }}</p>
        <p v-else-if="sample('infrastructure')?.error" class="error" role="alert">{{ sample('infrastructure').error }}</p>
        <template v-else-if="ok('infrastructure')">
          <p class="dash-chips" data-field="summary"><span class="pill info">{{ fill('db_infraTotal', { n: sample('infrastructure').summary.total }) }}</span><span class="pill good"><Icon name="check" :size="11" />{{ t('db_reachable') }} {{ sample('infrastructure').summary.up }}</span><span class="pill bad" :class="{ off: !sample('infrastructure').summary.down }"><Icon name="alert" :size="11" />{{ t('db_unreachable') }} {{ sample('infrastructure').summary.down }}</span><span class="pill off"><Icon name="ring" :size="11" />{{ t('db_unknownState') }} {{ sample('infrastructure').summary.unknown }}</span></p>
          <ul class="dash-list dash-scroll">
            <li v-for="row in sample('infrastructure').items" :key="row.kind + row.id" :data-kind="row.kind">
              <RouterLink :to="row.path">{{ row.name }}</RouterLink><small>{{ kindName(row.kind) }}</small><span class="spacer" />
              <small class="muted">{{ row.observed_at ? fill('db_checked', { t: ago(row.observed_at) }) : t('db_neverChecked') }}<template v-if="row.last_accounting_at"> · {{ fill('db_lastAcct', { t: ago(row.last_accounting_at) }) }}</template></small>
              <StatusPill :state="row.status" />
            </li>
          </ul>
          <p v-if="!sample('infrastructure').items.length" class="muted">{{ t('db_noInfra') }}</p>
          <small class="hint">{{ t('db_observed') }} {{ ago(sample('infrastructure').observed_at) }}</small>
        </template>
      </section>

      <section v-else-if="card.kind === 'stats'" class="card dash-card" data-card="radius-stats">
        <header><h3><Icon name="reports" :size="15" /> {{ t('db_radiusStats') }}</h3></header>
        <p v-if="busy.radius && !ok('radius')" role="status">{{ t('db_loading') }}</p>
        <template v-else-if="ok('radius')">
          <div v-if="sample('radius').stats" class="table-wrap"><table class="list dense"><thead><tr><th /><th class="num">{{ t('db_accepts') }}</th><th class="num">{{ t('db_rejects') }}</th><th class="num">{{ t('db_acctPackets') }}</th></tr></thead><tbody>
            <tr v-for="(name, span) in { '5m': t('db_win5'), '1h': t('db_win1h'), '24h': t('db_win24') }" :key="span" :data-window="span"><th>{{ name }}</th><td class="num">{{ sample('radius').stats[span].accepts }}</td><td class="num">{{ sample('radius').stats[span].rejects }}</td><td class="num">{{ sample('radius').stats[span].accounting_packets }}</td></tr>
          </tbody></table></div>
          <p v-else class="muted">{{ t('db_unavailable') }}</p>
          <template v-if="sample('radius').rejects_by_reason.length"><h4 class="dash-h4">{{ t('db_rejectReasons') }}</h4><p v-for="row in sample('radius').rejects_by_reason" :key="row.reason" class="dash-sub"><span class="tech">{{ row.reason }}</span>: {{ row.count }}</p></template>
          <small class="hint">{{ t('db_statsNote') }}</small>
        </template>
      </section>

      <section v-else-if="card.kind === 'logins'" class="card dash-card" data-card="logins">
        <header><h3><Icon name="audit" :size="15" /> {{ t('db_w_logins') }}</h3></header>
        <p v-if="busy.logins && !ok('logins')" role="status">{{ t('db_loading') }}</p>
        <p v-else-if="sample('logins')?.error" class="error" role="alert">{{ sample('logins').error }}</p>
        <div v-else-if="ok('logins')" class="table-wrap dash-scroll"><table class="list dense"><thead><tr><th>{{ t('db_colAdmin') }}</th><th>{{ t('db_colWhen') }}</th></tr></thead><tbody>
          <tr v-for="row in sample('logins').items" :key="row.id" :data-event="row.event">
            <td><b>{{ row.username || '—' }}</b><small v-if="row.isp" class="cell-sub">{{ row.isp }}</small><small v-if="row.event !== 'login'" class="cell-sub neg">{{ loginEvent(row.event) }}</small><small v-if="row.ip" class="cell-sub tech"><bdi dir="ltr">{{ row.ip }}</bdi></small></td>
            <td><span :title="formatStamp(row.at)">{{ ago(row.at) }}</span><small v-if="row.last_activity_at" class="cell-sub">{{ t('db_activeWord') }} {{ ago(row.last_activity_at) }}</small></td>
          </tr>
          <tr v-if="!sample('logins').items.length"><td colspan="2" class="muted">{{ t('db_noLogins') }}</td></tr>
        </tbody></table></div>
        <small class="hint">{{ t('db_loginNote') }}</small>
      </section>
    </template>
  </div>
</template>
