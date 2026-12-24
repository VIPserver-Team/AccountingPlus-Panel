<script setup>
// A customer's own page: opened from the personal link (`/c#<token>`), with no administrator login. Written for ordinary customers: the account first, then ONE card for every
// protocol the customer really has, each with the exact values to type (every one with its own Copy button), the downloads, the apps and the VIPServer tutorials.
// Everything is read live from the service engines on every open and every Refresh: a service added later appears by itself, a removed one disappears, a changed password or key
// shows as it is now, and a service that is not provisioned is never presented as ready (it is said to be "being prepared", or to need the provider).
// The token is read from the URL fragment, posted in a request body, and kept in memory only: never in storage, never in a URL the server could log. Nothing here is an
// administrator action: no wallet, no internal id, no router credential, no provisioning internals, and no list of the provider's servers beyond the two given to this customer.
import { computed, onMounted, reactive, ref } from "vue"
import { bytes, formatStamp } from "../format"
import { t, useI18n } from "../i18n"
import { engineLabel } from "../services"
import { qrSvg } from "../qr"
import BrandLogo from "../components/BrandLogo.vue"
import CopyRow from "../components/CopyRow.vue"
import CreatorCredit from "../components/CreatorCredit.vue"
import Icon from "../components/Icon.vue"
import PortalGuides from "../components/PortalGuides.vue"
import StatusPill from "../components/StatusPill.vue"

const { locale, toggle } = useI18n()
const token = ref("")
const code = ref("")
const typed = ref("")
const page = ref(null)
const failure = ref("")             // invalid | limited | code | wrong-code | error
const loading = ref(true)
const copied = ref("")
const pickedServer = ref(0)
const qrOpen = reactive({})

const days = (seconds) => (seconds >= 86400 ? t("pt_days").replace("{n}", String(Math.floor(seconds / 86400))) : t("pt_hours").replace("{n}", String(Math.max(1, Math.round(seconds / 3600)))))
const statusWord = (status) => (["active", "disabled", "expired"].includes(status) ? t("pt_st_" + status) : status === "quota_exhausted" ? t("pt_st_quota") : status)
const server = computed(() => page.value?.wireguard?.servers[pickedServer.value] || null)
const usage = computed(() => {
  const a = page.value?.account
  if (!a || !a.allowance_bytes) return null
  return { used: a.used_bytes || 0, total: a.allowance_bytes, percent: Math.min(100, Math.round(100 * (a.used_bytes || 0) / a.allowance_bytes)) }
})
const subscriptionUrl = computed(() => (page.value?.proxy?.subscription_path ? location.origin + page.value.proxy.subscription_path : ""))
const guides = (protocol) => page.value?.guides?.[protocol] || null
// the proxy links grouped by protocol, in a fixed order
const proxyGroups = computed(() => {
  const items = page.value?.proxy?.items || []
  return ["vless", "vmess", "trojan", "shadowsocks"].map((protocol) => ({ protocol, items: items.filter((i) => i.protocol === protocol) })).filter((g) => g.items.length)
})
const preparing = computed(() => (page.value?.preparing || []).map((row) => ({ ...row, text: t(row.state === "preparing" ? "p2_preparing" : "p2_unavailable").replace("{svc}", t({ wireguard: "pt_wireguard", proxy: "pt_proxy" }[row.family])) })))
const hasAnything = computed(() => !!(page.value?.classic || page.value?.wireguard || page.value?.proxy || page.value?.ssh?.length || page.value?.attached?.length))
const qrOf = (a) => (a.qr === false || a.protocol === "openvpn" ? "" : qrSvg(a.text))          // a QR only where a client app can import it (a link, a WireGuard file, a subscription address)
const downloadAttached = (a) => saveBlob(new Blob([a.text], { type: "application/x-openvpn-profile" }), fileName(a.name) + ".ovpn")

async function call(path) {
  return fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ token: token.value, code: code.value || null }), credentials: "omit", referrerPolicy: "no-referrer" })
}
async function load() {
  failure.value = ""
  loading.value = true
  try {
    const response = await call("/api/portal/open")
    if (response.ok) {
      page.value = await response.json()
      return
    }
    const body = await response.json().catch(() => ({}))
    page.value = null
    failure.value = response.status === 429 ? "limited" : body.detail === "code_required" ? "code" : body.detail === "code_invalid" ? "wrong-code" : response.status === 404 ? "invalid" : "error"
    if (failure.value === "wrong-code") code.value = ""
  } catch { failure.value = "error" } finally { loading.value = false }
}
async function openWithCode() {
  code.value = typed.value.trim()
  await load()
}
async function copy(text, key) {
  try { await navigator.clipboard.writeText(text) } catch {
    const box = document.createElement("textarea")
    box.value = text
    document.body.appendChild(box)
    box.select()
    document.execCommand("copy")
    box.remove()
  }
  copied.value = key
  setTimeout(() => { if (copied.value === key) copied.value = "" }, 1800)
}
function saveBlob(blob, name) {
  const link = document.createElement("a")
  link.href = URL.createObjectURL(blob)
  link.download = name
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(link.href), 4000)
}
const fileName = (name) => (page.value.account.username + "-" + name).replace(/[^A-Za-z0-9._-]+/g, "_")
const downloadConf = (s) => saveBlob(new Blob([s.config], { type: "text/plain" }), fileName(s.name) + ".conf")
const downloadCa = (item) => saveBlob(new Blob([item.ca_pem + "\n"], { type: "application/x-x509-ca-cert" }), fileName(item.protocol + "-ca") + ".crt")
async function downloadOvpn(item) {
  const response = await call("/api/portal/openvpn")
  if (response.ok) saveBlob(await response.blob(), item.filename || page.value.account.username + ".ovpn")
}

onMounted(() => {
  token.value = decodeURIComponent((location.hash || "").replace(/^#/, "")).slice(0, 120)
  if (!token.value) { failure.value = "invalid"; loading.value = false; return }
  load()
})
</script>

<template>
  <main class="portal" :aria-busy="loading">
    <header class="portal-top">
      <BrandLogo size="md" /><span class="spacer" />
      <button class="quiet" type="button" data-action="language" @click="toggle">{{ locale === 'fa' ? 'English' : 'فارسی' }}</button>
    </header>

    <p v-if="loading && !page" class="muted" role="status">{{ t('pt_loading') }}</p>

    <section v-else-if="failure === 'invalid'" class="card" data-step="invalid"><Icon name="alert" :size="18" /> <p>{{ t('pt_invalid') }}</p></section>
    <section v-else-if="failure === 'limited'" class="card" data-step="limited"><Icon name="clock" :size="18" /> <p>{{ t('pt_limited') }}</p></section>
    <section v-else-if="failure === 'code' || failure === 'wrong-code'" class="card" data-step="code">
      <h1>{{ t('pt_codeTitle') }}</h1>
      <form class="stack" @submit.prevent="openWithCode">
        <label class="field"><span>{{ t('pt_codeLabel') }}</span><input v-model="typed" inputmode="numeric" autocomplete="one-time-code" maxlength="12" dir="ltr" data-field="code" required /></label>
        <p v-if="failure === 'wrong-code'" class="error" role="alert">{{ t('pt_codeWrong') }}</p>
        <button class="primary" type="submit">{{ t('pt_codeOpen') }}</button>
      </form>
    </section>
    <section v-else-if="failure" class="card" data-step="error"><p>{{ t('pt_invalid') }}</p></section>

    <template v-else-if="page">
      <h1>{{ t('pt_title') }}</h1>

      <!-- account -->
      <section class="card" data-section="account">
        <div class="card-head">{{ t('p2_account') }}<span class="spacer" /><StatusPill :state="page.account.status === 'active' ? 'active' : 'disabled'" :label="statusWord(page.account.status)" /></div>
        <CopyRow :label="t('p2_username')" :value="page.account.username" field="username" />
        <template v-if="page.classic">
          <CopyRow v-if="page.account.password_shown" :label="t('p2_password')" :value="page.account.password" field="password" />
          <div v-else class="copy-row-plain"><span class="muted">{{ t('p2_password') }}</span> <span class="muted" data-field="password">{{ t('p2_ask') }}</span></div>
        </template>
        <dl class="portal-facts">
          <dt>{{ t('p2_expires') }}</dt><dd data-field="expires">{{ page.account.expires_at ? formatStamp(page.account.expires_at) : t('pt_noExpiry') }}</dd>
          <template v-if="page.account.remaining_seconds !== null"><dt>{{ t('p2_left') }}</dt><dd data-field="remaining">{{ days(page.account.remaining_seconds) }}</dd></template>
          <dt v-if="page.account.group">{{ t('pt_group') }}</dt><dd v-if="page.account.group">{{ page.account.group }}</dd>
          <dt v-if="page.account.isp">{{ t('pt_provider') }}</dt><dd v-if="page.account.isp">{{ page.account.isp }}</dd>
          <dt>{{ t('pt_traffic') }}</dt>
          <dd data-field="traffic"><template v-if="usage"><bdi>{{ bytes(usage.used) }}</bdi> {{ t('pt_of') }} <bdi>{{ bytes(usage.total) }}</bdi><span class="meter" role="img" :aria-label="usage.percent + '%'"><i :style="{ width: usage.percent + '%' }" /></span></template><template v-else>{{ t('pt_unlimited') }}</template></dd>
          <template v-if="page.usable"><dt>{{ t('p2_available') }}</dt>
          <dd><span class="chips"><span v-for="item in (page.classic ? page.classic.items : [])" :key="item.id" class="chip" data-chip="protocol">{{ engineLabel(item.protocol) }}</span><span v-if="page.wireguard" class="chip" data-chip="protocol">WireGuard</span><span v-for="g in proxyGroups" :key="g.protocol" class="chip" data-chip="protocol">{{ engineLabel(g.protocol) }}</span></span></dd></template>
        </dl>
        <p v-if="!page.usable" class="notice" role="status" data-step="not-usable">{{ t('pt_disabledMsg') }}</p>
        <div v-if="page.usable" class="row portal-app" data-section="app">
          <a v-if="page.app && page.app.android" class="btn" :href="page.app.android" data-action="app-download"><Icon name="download" :size="14" /> {{ t('p3_appDownload') }}</a>
          <a class="btn primary" :href="'vipserver://add-account#' + token" data-action="add-to-app"><Icon name="plus" :size="14" /> {{ t('p3_addToApp') }}</a>
          <span class="hint">{{ t('p3_addToAppHint') }}</span>
        </div>
      </section>

      <p v-for="row in preparing" :key="row.family" class="notice" :data-preparing="row.family" :data-state="row.state" role="status"><Icon :name="row.state === 'preparing' ? 'clock' : 'alert'" :size="14" /> {{ row.text }}</p>
      <p v-if="page.usable && !hasAnything && !preparing.length" class="muted" data-step="nothing">{{ t('pt_none') }}</p>

      <!-- Classic VPN: one card per protocol -->
      <template v-if="page.classic">
        <section v-for="item in page.classic.items" :key="item.id" class="card" data-section="classic" :data-protocol="item.protocol">
          <div class="card-head">{{ item.label || engineLabel(item.protocol) }}<template v-if="(item.label || '').toLowerCase() !== engineLabel(item.protocol).toLowerCase()"><span class="spacer" /><span class="muted">{{ engineLabel(item.protocol) }}</span></template></div>

          <p v-if="item.ready === false" class="notice" data-field="no-servers"><Icon name="alert" :size="14" /> {{ t('p2_noServers') }}</p>
          <template v-else-if="item.protocol === 'openvpn'">
            <button class="primary big" type="button" data-action="download-ovpn" @click="downloadOvpn(item)"><Icon name="download" :size="16" /> {{ t('p2_ovpn') }}</button>
            <p class="hint">{{ t('p2_ovpnHint') }}</p>
            <CopyRow :label="t('p2_username')" :value="page.account.username" field="ovpn-username" />
            <CopyRow v-if="page.account.password_shown" :label="t('p2_password')" :value="page.account.password" field="ovpn-password" />
            <p v-else class="hint">{{ t('p2_ask') }}</p>
          </template>

          <template v-else>
            <template v-if="item.servers && item.servers.length">
              <template v-for="(s, i) in item.servers" :key="s.host">
                <CopyRow :label="item.protocol === 'ikev2' ? t('p2_servers') : t('p2_server' + (i + 1))" :value="s.host" :field="'server-' + (i + 1)" />
                <CopyRow v-if="item.protocol === 'l2tp' && s.psk" :label="t('p2_psk') + ' — ' + t('p2_server' + (i + 1))" :value="s.psk" :field="'psk-' + (i + 1)" />
              </template>
              <template v-if="item.protocol === 'ikev2'"><CopyRow v-for="s in item.servers" :key="'id' + s.host" :label="t('p2_remoteId')" :value="s.remote_id" field="remote-id" /></template>
            </template>
            <p v-else class="notice" data-field="no-servers"><Icon name="alert" :size="14" /> {{ t('p2_noServers') }}</p>
            <p v-if="item.shortage && item.servers && item.servers.length" class="hint" data-field="shortage">{{ t('p2_shortage').replace('{n}', String(item.servers.length)) }}</p>
            <details v-if="item.more && item.more.length" class="portal-more" data-field="more-servers"><summary>{{ t('p3_moreServers').replace('{n}', String(item.more.length)) }}</summary>
              <CopyRow v-for="(s, i) in item.more" :key="s.host" :label="t('p3_serverN').replace('{n}', String(i + 3))" :value="s.host" :field="'more-' + (i + 1)" /></details>
            <CopyRow v-if="item.port" :label="t('p2_port')" :value="String(item.port)" field="port" />
            <CopyRow :label="t('p2_username')" :value="page.account.username" :field="item.protocol + '-username'" />
            <CopyRow v-if="page.account.password_shown" :label="t('p2_password')" :value="page.account.password" :field="item.protocol + '-password'" />
            <p v-else class="hint">{{ t('p2_ask') }}</p>
            <template v-if="item.protocol === 'l2tp'">
              <CopyRow v-if="item.psk && !(item.servers || []).some((s) => s.psk)" :label="t('p2_psk')" :value="item.psk" field="psk" />
              <p v-else-if="!item.psk && !(item.servers || []).some((s) => s.psk)" class="hint">{{ t('p2_pskAsk') }}</p>
            </template>
            <div v-if="item.ca_pem" class="row"><button type="button" data-action="download-ca" @click="downloadCa(item)"><Icon name="download" :size="14" /> {{ t('p2_ca') }}</button><span class="hint">{{ t('p2_caHint') }}</span></div>
          </template>

          <PortalGuides :guides="guides(item.protocol)" :protocol="item.protocol" />
        </section>
      </template>

      <!-- WireGuard -->
      <section v-if="page.ssh?.length" class="card stack" data-section="ssh" data-protocol="ssh">
        <h2>SSH</h2>
        <div v-for="service in page.ssh" :key="service.label + service.username" class="stack">
          <h3>{{ service.label }}</h3>
          <CopyRow :label="t('pt_sshHost')" :value="service.host" />
          <CopyRow :label="t('pt_sshPort')" :value="String(service.port)" />
          <CopyRow :label="t('username')" :value="service.username" />
          <CopyRow v-if="page.account.password_shown" :label="t('password')" :value="page.account.password" />
        </div>
      </section>

      <section v-if="page.wireguard" class="card" data-section="wireguard" data-protocol="wireguard">
        <div class="card-head">{{ t('pt_wireguard') }}</div>
        <label v-if="page.wireguard.servers.length > 1" class="field"><span>{{ t('pt_server') }}</span>
          <select v-model.number="pickedServer" data-field="server"><option v-for="(s, i) in page.wireguard.servers" :key="s.index" :value="i">{{ s.name }}</option></select></label>
        <div v-if="server" class="stack">
          <CopyRow :label="t('pt_server')" :value="server.name" field="wg-server" />
          <CopyRow label="Endpoint" :value="server.endpoint" field="endpoint" />
          <CopyRow label="IP" :value="server.address" field="wg-address" />
          <p class="hint">{{ t('p2_wgHint') }}</p>
          <textarea readonly rows="9" class="tech" dir="ltr" data-field="config" :value="server.config" :aria-label="t('pt_config')" />
          <img v-if="server.qr_png_base64" class="qr" data-field="qr" :alt="t('pt_qr')" :src="'data:image/png;base64,' + server.qr_png_base64" width="200" height="200" />
          <div class="row">
            <button class="primary" type="button" data-action="copy-config" @click="copy(server.config, 'wg')">{{ copied === 'wg' ? t('pt_copied') : t('pt_copyConfig') }}</button>
            <button type="button" data-action="download-conf" @click="downloadConf(server)"><Icon name="download" :size="14" /> {{ t('pt_download') }}</button>
          </div>
        </div>
        <PortalGuides :guides="guides('wireguard')" protocol="wireguard" />
      </section>

      <!-- Proxy (Sanaei): one card per protocol that has a real link -->
      <template v-if="page.proxy">
        <section v-for="g in proxyGroups" :key="g.protocol" class="card" data-section="proxy" :data-protocol="g.protocol">
          <div class="card-head">{{ engineLabel(g.protocol) }}<span class="spacer" /><span class="muted">{{ t('pt_proxy') }}</span></div>
          <p class="hint">{{ t('p2_proxyHint') }}</p>
          <div v-for="(item, i) in g.items" :key="i" class="stack proxy-item">
            <div v-if="g.items.length > 1" class="muted">{{ item.server }}</div>
            <input readonly class="tech" dir="ltr" data-field="link" :value="item.link" :aria-label="engineLabel(g.protocol)" />
            <div class="row">
              <button class="primary" type="button" data-action="copy-link" @click="copy(item.link, g.protocol + i)">{{ copied === g.protocol + i ? t('pt_copied') : t('pt_copyLink') }}</button>
              <button v-if="item.qr_png_base64" class="quiet" type="button" data-action="toggle-qr" @click="qrOpen[g.protocol + i] = !qrOpen[g.protocol + i]">{{ t('pt_showQr') }}</button>
            </div>
            <img v-if="qrOpen[g.protocol + i] && item.qr_png_base64" class="qr" data-field="qr" :alt="t('pt_qr')" :src="'data:image/png;base64,' + item.qr_png_base64" width="200" height="200" />
          </div>
          <div v-if="subscriptionUrl" class="stack" data-section="subscription">
            <b>{{ t('pt_subscription') }}</b>
            <p class="hint">{{ t('p2_viaSub') }}</p>
            <input readonly class="tech" dir="ltr" data-field="subscription" :value="subscriptionUrl" />
            <div class="row"><button type="button" data-action="copy-subscription" @click="copy(subscriptionUrl, 'sub' + g.protocol)">{{ copied === 'sub' + g.protocol ? t('pt_copied') : t('pt_copySub') }}</button></div>
          </div>
          <PortalGuides :guides="guides(g.protocol)" :protocol="g.protocol" steps="proxy" :open="g.protocol === proxyGroups[0].protocol" />
        </section>
      </template>

      <section v-if="page.attached && page.attached.length" class="card" data-section="attached">
        <h2>{{ t('pt_attached') }}</h2>
        <div v-for="a in page.attached" :key="a.id" class="proxy-item" :data-attached="a.name">
          <strong>{{ a.name }}</strong> <span class="badge">{{ a.protocol }}</span>
          <div v-if="qrOf(a)" class="qr attached-qr" v-html="qrOf(a)" />
          <textarea readonly rows="3" dir="ltr" :value="a.text" />
          <div class="row">
            <button type="button" @click="copy(a.text, 'att' + a.id)">{{ copied === 'att' + a.id ? t('pt_copied') : t('pt_copyConfig') }}</button>
            <button v-if="a.protocol === 'openvpn'" type="button" data-action="download-attached" @click="downloadAttached(a)">{{ t('cc_download') }}</button>
          </div>
        </div>
      </section>

      <div class="row portal-foot">
        <button type="button" data-action="refresh" :disabled="loading" @click="load"><Icon name="refresh" :size="14" /> {{ t('pt_refresh') }}</button>
        <span class="muted">{{ t('pt_updated') }}: <bdi>{{ formatStamp(page.generated_at) }}</bdi></span>
      </div>
      <p class="hint"><Icon name="lock" :size="12" /> {{ t('pt_private') }}</p>
    </template>
    <footer class="portal-credit"><CreatorCredit /></footer>
  </main>
</template>

<style scoped>
.portal { max-width: 680px; margin: 0 auto; padding: 14px 16px 40px; display: grid; gap: 12px; grid-template-columns: minmax(0, 1fr); }
.portal-top { display: flex; align-items: center; gap: 8px; padding-block: 6px; }
.portal h1 { font-size: 20px; margin: 4px 0; }
.portal .card { margin: 0; min-width: 0; }
.portal-facts { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 6px 14px; margin: 8px 0 0; }
.portal-facts dt { color: var(--ink-3); }
.portal-facts dd { margin: 0; overflow-wrap: anywhere; }
.copy-row-plain { display: flex; gap: 10px; padding-block: 5px; }
.portal textarea, .portal input[readonly] { width: 100%; }
.qr { background: #fff; padding: 6px; border-radius: 8px; align-self: flex-start; }
.proxy-item { padding-block: 8px; border-block-start: 1px solid var(--line); }
.proxy-item:first-of-type { border-block-start: 0; }
.meter { display: block; height: 6px; border-radius: 999px; background: var(--surface-3); overflow: hidden; margin-block-start: 5px; max-width: 260px; }
.meter > i { display: block; height: 100%; background: var(--accent); }
.big { width: 100%; max-width: 100%; justify-content: center; padding-block: 10px; font-size: 15px; white-space: normal; height: auto; min-height: 44px; line-height: 1.4; text-align: center; }
.portal-foot { margin-block-start: 4px; }
@media (max-width: 480px) { .portal-facts { grid-template-columns: 1fr; gap: 0 0; } .portal-facts dd { margin-block-end: 6px; } }
</style>
