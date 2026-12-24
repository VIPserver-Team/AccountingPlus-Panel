<script setup>
// Application -> the Android app by direct download: version, build, date, size, package, signing certificate, SHA-256, the download links
// customers can be sent, and a QR code for a phone. The facts come from the server's release listing (GET /api/client-app/android).
import { computed, onMounted, ref } from "vue"
import { api } from "../api"
import { t } from "../i18n"
import { qrSvg } from "../qr"
import { bytes as formatBytes } from "../format"

const info = ref(null)
const showQr = ref(false)
const copied = ref("")
const absolute = (path) => location.origin + path
const latest = computed(() => (info.value && info.value.available ? absolute(info.value.latest_url) : ""))
const qr = computed(() => (showQr.value && latest.value ? qrSvg(latest.value) : ""))
const label = (abi) => t(abi === "universal" ? "aa_universal" : "aa_abi").replace("{abi}", abi)
async function copy(text) {
  try { await navigator.clipboard.writeText(text); copied.value = text } catch { copied.value = "" }
}
onMounted(async () => { try { info.value = await api("/api/client-app/android") } catch { info.value = null } })
</script>

<template>
  <section v-if="info" class="panel stack aa-card" data-section="android-app">
    <div class="aa-head">
      <h2>{{ t('aa_title') }}</h2>
      <span v-if="info.available" class="badge" data-field="android-version" dir="ltr">v{{ info.version_name }} ({{ t('aa_build') }} {{ info.version_code }})</span>
    </div>
    <p v-if="!info.available" class="muted" data-block="no-android-release">{{ t('aa_none') }}</p>
    <template v-else>
      <dl class="aa-facts">
        <div><dt>{{ t('aa_released') }}</dt><dd dir="ltr" data-field="android-date">{{ info.released_at }}</dd></div>
        <div><dt>{{ t('aa_package') }}</dt><dd dir="ltr"><code>{{ info.package }}</code></dd></div>
      </dl>
      <ul class="aa-files">
        <li v-for="file in info.files.filter((f) => f.available)" :key="file.name" :data-file="file.abi">
          <a class="btn" :class="{ primary: file.abi === 'universal' }" :href="file.url" :download="file.name" data-action="download-apk">{{ label(file.abi) }} · <bdi>{{ formatBytes(file.size) }}</bdi></a>
          <details class="aa-sum"><summary>SHA-256</summary><code dir="ltr" data-field="apk-sha256">{{ file.sha256 }}</code></details>
        </li>
      </ul>
      <div class="row aa-share">
        <code class="aa-link" dir="ltr" data-field="android-link">{{ latest }}</code>
        <button type="button" data-action="copy-android-link" @click="copy(latest)">{{ copied === latest ? t('aa_copied') : t('aa_copy') }}</button>
        <button type="button" data-action="android-qr" :aria-expanded="showQr" @click="showQr = !showQr">{{ t('aa_qr') }}</button>
      </div>
      <div v-if="qr" class="aa-qr" data-field="android-qr" role="img" :aria-label="t('aa_qr')" v-html="qr" />
      <details class="aa-sign"><summary>{{ t('aa_signing') }}</summary>
        <p><code dir="ltr" data-field="android-signer">{{ info.signer_sha256 }}</code></p>
        <p class="muted">{{ info.signer_dn }}</p>
        <p class="muted">{{ t('aa_signingNote') }}</p>
      </details>
    </template>
  </section>
</template>

<style scoped>
.aa-head { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; justify-content: space-between; }
.aa-head h2 { margin: 0; }
.aa-facts { display: flex; flex-wrap: wrap; gap: 4px 24px; margin: 0; }
.aa-facts dt { font-size: 12px; color: var(--ink-2); }
.aa-facts dd { margin: 0; }
.aa-files { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; }
.aa-files li { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.aa-sum summary, .aa-sign summary { cursor: pointer; color: var(--ink-2); font-size: 13px; }
.aa-sum code, .aa-sign code, .aa-link { overflow-wrap: anywhere; font-size: 12px; }
.aa-share { align-items: center; flex-wrap: wrap; gap: 8px; }
.aa-link { flex: 1 1 260px; min-width: 0; }
.aa-qr { width: min(220px, 100%); padding: 8px; background: white; color: black; }
</style>
