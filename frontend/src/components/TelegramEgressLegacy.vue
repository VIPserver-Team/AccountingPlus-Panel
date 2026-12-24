<script setup>
// Connectivity to Telegram (Owner only): an ORDERED policy over Direct / WireGuard (L2TP is no longer offered: cancelled by the Owner). Every control here calls the real
// /api/telegram/egress endpoints. Secrets are write-only: they are sent once, sealed on the server and never returned.
import { computed, onMounted, ref } from "vue"
import { api } from "../api"
import { formatStamp } from "../format"
import { errorText, t } from "../i18n"
import { post } from "../manage"
import { notify } from "../notify"
import { isRetired, joinRetired, testBodies, withoutRetired } from "../telegramEgress"
import StatusPill from "./StatusPill.vue"

const egress = ref(null)
const order = ref([])
const probes = ref({})
const busy = ref("")
const error = ref("")
const wg = ref(blankWg())

function blankWg() {
  return { endpoint_host: "", endpoint_port: 51820, private_key: "", server_public_key: "", preshared_key: "", clear_preshared_key: false, tunnel_address: "", allowed_ips: "0.0.0.0/0", dns: "", mtu: 1280, persistent_keepalive: 25 }
}

const methods = computed(() => egress.value?.methods || {})
const dirty = computed(() => egress.value && JSON.stringify(order.value) !== JSON.stringify(egress.value.policy))
const pathText = (id) => t("tgv_p_" + id)
const codeText = (code) => { const text = t("tgv_e_" + code); return text.startsWith("tgv_e_") ? code : text }
const whyText = (reason) => { const text = t("tgv_why_" + reason); return text.startsWith("tgv_why_") ? reason : text }
const detailOf = (check) => [check.http_status ? "HTTP " + check.http_status : "", check.tls || "", check.connect_ms != null ? check.connect_ms + " ms" : "", check.addresses?.length ? check.addresses.join(", ") : ""].filter(Boolean).join(" · ")
const shown = (id) => probes.value[id] || methods.value[id]?.test || methods.value[id]?.check
const tunnelText = (row) => (row.tunnel ? t("tgv_t_" + row.tunnel.state) + (row.tunnel.error ? " · " + codeText(row.tunnel.error) : "") : "—")

function fill(view) {
  egress.value = view
  order.value = view.policy.map((item) => ({ ...item }))
  const w = view.methods.wireguard?.profile
  if (w) wg.value = { ...blankWg(), endpoint_host: w.endpoint_host, endpoint_port: w.endpoint_port, server_public_key: w.server_public_key, tunnel_address: w.tunnel_address, allowed_ips: w.allowed_ips, dns: w.dns, mtu: w.mtu, persistent_keepalive: w.persistent_keepalive }
}

async function load() {
  try { fill(await api("/api/telegram/egress")) } catch { egress.value = null }
}

async function act(kind, work, done) {
  if (busy.value) return
  busy.value = kind
  error.value = ""
  try {
    const out = await work()
    if (done) notify(done, "ok")
    return out
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = "" }
}

const shownOrder = computed(() => withoutRetired(order.value))
function move(index, step) {                                                  // an index of the SHOWN order; a retired method stays out of sight, switched off
  const to = index + step
  if (to < 0 || to >= shownOrder.value.length) return
  const copy = shownOrder.value.slice()
  ;[copy[index], copy[to]] = [copy[to], copy[index]]
  order.value = joinRetired(copy, order.value)
}
const configured = (id) => id === "direct" || !!methods.value[id]?.profile
const savePolicy = () => act("policy", async () => { fill(await post("/api/telegram/egress/policy", { items: order.value.map((i) => ({ id: i.id, enabled: isRetired(i.id) ? false : !!i.enabled })) })) }, t("tg_changed"))
const testOne = (id) => act("test:" + id, async () => {
  const out = await post("/api/telegram/egress/test", { method: id })
  probes.value = { ...probes.value, ...out.results }
  fill(out.status)
})
const testAll = () => act("test", async () => {
  probes.value = {}
  for (const body of testBodies(order.value, configured)) {
    const out = await post("/api/telegram/egress/test", body)
    probes.value = { ...probes.value, ...out.results }
    fill(out.status)
  }
})
function clean(form, secrets) {
  const body = { ...form }
  for (const key of Object.keys(body)) if (body[key] === "" && (secrets.includes(key) || ["ike", "esp", "local_id", "remote_id"].includes(key))) body[key] = null
  return body
}
const saveWireguard = () => act("wg", async () => {
  fill(await post("/api/telegram/egress/wireguard", clean({ ...wg.value, endpoint_port: Number(wg.value.endpoint_port), mtu: Number(wg.value.mtu), persistent_keepalive: Number(wg.value.persistent_keepalive) }, ["private_key", "preshared_key"])))
  wg.value.private_key = wg.value.preshared_key = ""
  wg.value.clear_preshared_key = false
}, t("tg_changed"))
const remove = (id) => act("delete:" + id, async () => {
  if (!window.confirm(t("tgv_confirmDelete"))) return
  fill(await api("/api/telegram/egress/" + id, { method: "DELETE" }))
  if (id === "wireguard") wg.value = blankWg()
}, t("tg_changed"))

onMounted(load)
</script>

<template>
  <section v-if="egress" class="card" data-testid="telegram-egress">
    <div class="card-head">{{ t('tgv_title') }}<span class="spacer" />
      <StatusPill :state="egress.active_path === 'none' ? 'error' : egress.active_path === egress.policy.find((p) => p.enabled)?.id ? 'ok' : 'warning'" :label="t('tgv_active') + ': ' + pathText(egress.active_path)" /></div>
    <p class="hint">{{ t('tgv_lead') }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <p v-if="!egress.helper.running" class="notice">{{ t('tgv_helperDown') }}</p>
    <p v-if="egress.kill_switch" class="error">{{ t('tgv_killOn') }}</p>

    <h3>{{ t('tgv_policy') }}</h3>
    <p class="hint">{{ t('tgv_policyLead') }}</p>
    <div class="table-wrap"><table class="list dense">
      <thead><tr><th>#</th><th>{{ t('tgx_colPath') }}</th><th>{{ t('tgv_use') }}</th><th>{{ t('tgv_tunnel') }}</th><th>{{ t('tgx_colResult') }}</th><th>{{ t('tgx_colDetail') }}</th><th /></tr></thead>
      <tbody>
        <tr v-for="(item, index) in shownOrder" :key="item.id">
          <td class="nowrap"><button class="quiet" type="button" :aria-label="t('tgv_up')" :disabled="index === 0" @click="move(index, -1)">↑</button>
            <button class="quiet" type="button" :aria-label="t('tgv_down')" :disabled="index === shownOrder.length - 1" @click="move(index, 1)">↓</button> {{ index + 1 }}</td>
          <td>{{ pathText(item.id) }}<span v-if="egress.active_path === item.id"> ●</span></td>
          <td><label class="check"><input v-model="item.enabled" type="checkbox" :disabled="!configured(item.id)" :aria-label="t('tgv_use') + ' ' + pathText(item.id)" /><span v-if="!configured(item.id)" class="muted">{{ t('tgv_notConfigured') }}</span></label></td>
          <td>{{ item.id === 'direct' ? '—' : tunnelText(methods[item.id]) }}</td>
          <template v-if="shown(item.id)">
            <td><StatusPill :state="shown(item.id).ok ? 'ok' : 'failed'" :label="shown(item.id).ok ? t('tgx_ok') : t('tgx_bad')" /></td>
            <td>{{ shown(item.id).ok ? detailOf(shown(item.id)) : codeText(shown(item.id).error) }} <bdi class="muted">{{ formatStamp(shown(item.id).at) }}</bdi></td>
          </template>
          <template v-else><td colspan="2" class="muted">{{ t('tgx_unchecked') }}</td></template>
          <td><button class="quiet" type="button" :disabled="!!busy || !configured(item.id)" @click="testOne(item.id)">{{ busy === 'test:' + item.id ? t('tgx_testing') : t('tgv_test') }}</button></td>
        </tr>
      </tbody>
    </table></div>
    <div class="row">
      <button class="primary" type="button" :disabled="!!busy || !dirty" @click="savePolicy">{{ t('tgv_savePolicy') }}</button>
      <button class="quiet" type="button" :disabled="!!busy" @click="testAll">{{ busy === 'test' ? t('tgx_testing') : t('tgv_testAll') }}</button>
    </div>
    <p v-if="!shownOrder.some((i) => i.enabled && i.id === 'direct') && shownOrder.some((i) => i.enabled)" class="hint">{{ t('tgv_emergencyOnly') }}</p>
    <p class="hint">{{ t('tgv_rules') }}</p>

    <table class="view"><tbody>
      <tr><th>{{ t('tg_state') }}</th><td>{{ t('tgv_s_' + egress.situation) }}</td></tr>
      <tr><th>{{ t('tgx_lastOk') }}</th><td><bdi>{{ egress.last_ok_at ? formatStamp(egress.last_ok_at) + ' · ' + pathText(egress.last_ok_path) : t('tg_never') }}</bdi></td></tr>
      <tr v-if="egress.last_switch"><th>{{ t('tgx_lastSwitch') }}</th><td><bdi>{{ formatStamp(egress.last_switch.at) }}</bdi> · {{ pathText(egress.last_switch.from) }} → {{ pathText(egress.last_switch.to) }} ({{ whyText(egress.last_switch.reason) }})</td></tr>
    </tbody></table>

    <details class="card inner">
      <summary>{{ t('tgv_wgTitle') }} <StatusPill :state="methods.wireguard.profile ? 'ok' : 'not_configured'" :label="methods.wireguard.profile ? t('tgv_stored') : t('tgv_notConfigured')" /></summary>
      <form class="stack" @submit.prevent="saveWireguard">
        <div class="grid2">
          <label>{{ t('tgv_endpoint') }}<input v-model="wg.endpoint_host" required dir="ltr" autocomplete="off" /></label>
          <label>{{ t('tgv_port') }}<input v-model="wg.endpoint_port" type="number" min="1" max="65535" required dir="ltr" /></label>
          <label>{{ t('tgv_privateKey') }}<input v-model="wg.private_key" type="password" dir="ltr" autocomplete="new-password" :placeholder="methods.wireguard.profile?.has_private_key ? t('tgv_keepStored') : ''" /></label>
          <label>{{ t('tgv_serverKey') }}<input v-model="wg.server_public_key" required dir="ltr" autocomplete="off" /></label>
          <label>{{ t('tgv_psk') }}<input v-model="wg.preshared_key" type="password" dir="ltr" autocomplete="new-password" :placeholder="methods.wireguard.profile?.has_preshared_key ? t('tgv_keepStored') : t('tgv_optional')" /></label>
          <label v-if="methods.wireguard.profile?.has_preshared_key" class="check"><input v-model="wg.clear_preshared_key" type="checkbox" />{{ t('tgv_clearPsk') }}</label>
          <label>{{ t('tgv_tunnelAddress') }}<input v-model="wg.tunnel_address" required dir="ltr" placeholder="10.66.0.2/32" /></label>
          <label>{{ t('tgv_allowed') }}<input v-model="wg.allowed_ips" required dir="ltr" /></label>
          <label>{{ t('tgv_dns') }}<input v-model="wg.dns" required dir="ltr" placeholder="10.66.0.1" /></label>
          <label>MTU<input v-model="wg.mtu" type="number" min="1200" max="1500" dir="ltr" /></label>
          <label>{{ t('tgv_keepalive') }}<input v-model="wg.persistent_keepalive" type="number" min="0" max="600" dir="ltr" /></label>
        </div>
        <p class="hint">{{ t('tgv_secretNote') }}</p>
        <div class="row">
          <button class="primary" type="submit" :disabled="!!busy">{{ t('tgv_saveProfile') }}</button>
          <button v-if="methods.wireguard.profile" class="danger" type="button" :disabled="!!busy" @click="remove('wireguard')">{{ t('tgv_delete') }}</button>
        </div>
      </form>
    </details>


    <h3>{{ t('tgx_failures') }}</h3>
    <div v-if="egress.failures.length" class="table-wrap"><table class="list dense"><tbody>
      <tr v-for="(row, index) in egress.failures" :key="index"><td><bdi>{{ formatStamp(row.at) }}</bdi></td><td>{{ pathText(row.path) }}</td><td>{{ codeText(row.error) }}</td></tr>
    </tbody></table></div>
    <p v-else class="hint">{{ t('tgx_noFailures') }}</p>
  </section>
</template>
