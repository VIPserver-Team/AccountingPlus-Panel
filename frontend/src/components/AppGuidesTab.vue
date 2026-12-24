<script setup>
// The customer application and tutorial registry: for each protocol and platform, the app to install, its official download link, the Owner's VIPServer guide and an optional video.
// Edited on a working copy and saved with ONE button to /api/client-app/guides; every personal customer link reads the registry live, so a saved edit shows there at once.
import { computed, onMounted, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { can } from "../manage"
import { notify } from "../notify"
import { engineLabel } from "../services"
import Icon from "./Icon.vue"

const rows = ref([])
const saved = ref("")
const loaded = ref(false)
const error = ref("")
const busy = ref(false)
const protocols = ref([])
const writable = computed(() => can("clientapp.guides") || can("clientapp.write"))
const dirty = computed(() => JSON.stringify(rows.value) !== saved.value)

async function load() {
  error.value = ""
  try {
    const body = await api("/api/client-app/guides")
    protocols.value = body.protocols
    rows.value = body.items.map((row) => ({ ...row }))
    saved.value = JSON.stringify(rows.value)
  } catch (exc) { error.value = errorText(exc.message) } finally { loaded.value = true }
}
function add() { rows.value.push({ id: "", protocol: "openvpn", platform: "android", app_name: "", app_url: "", guide_url: "", video_url: "", note: "", enabled: true }) }
const remove = (i) => rows.value.splice(i, 1)
function move(i, by) {
  const j = i + by
  if (j < 0 || j >= rows.value.length) return
  const [row] = rows.value.splice(i, 1)
  rows.value.splice(j, 0, row)
}
async function save() {
  busy.value = true
  error.value = ""
  try {
    const body = await api("/api/client-app/guides", { method: "PUT", body: JSON.stringify({ items: rows.value }) })
    rows.value = body.items.map((row) => ({ ...row }))
    saved.value = JSON.stringify(rows.value)
    notify(t("ag_saved"))
  } catch (exc) { error.value = errorText(exc.message) } finally { busy.value = false }
}
const discard = () => { rows.value = JSON.parse(saved.value) }
onMounted(load)
</script>

<template>
  <div class="stack tab-root" data-tab-panel="guides">
    <section class="panel stack" data-form="app-guides">
      <h2>{{ t('ag_title') }}</h2>
      <p class="hint">{{ t('ag_lead') }}</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <p v-if="!loaded" class="muted">{{ t('loading') }}</p>
      <p v-else-if="!rows.length" class="muted">{{ t('ag_none') }}</p>
      <ol class="guide-list">
        <li v-for="(row, i) in rows" :key="i" class="guide-row" :data-guide="row.protocol + '-' + row.platform" :class="{ off: !row.enabled }">
          <div class="guide-head">
            <label class="check"><input v-model="row.enabled" type="checkbox" :disabled="!writable" data-field="guide-enabled" /> {{ t('ag_enabled') }}</label>
            <select v-model="row.protocol" :disabled="!writable" :aria-label="t('ag_protocol')" data-field="guide-protocol"><option v-for="p in protocols" :key="p" :value="p">{{ engineLabel(p) }}</option></select>
            <select v-model="row.platform" :disabled="!writable" :aria-label="t('ag_platform')" data-field="guide-platform"><option value="android">{{ t('ag_android') }}</option><option value="ios">{{ t('ag_ios') }}</option></select>
            <span class="spacer" />
            <span v-if="writable" class="guide-tools">
              <button type="button" class="quiet" :aria-label="t('ag_up')" :disabled="i === 0" @click="move(i, -1)">↑</button>
              <button type="button" class="quiet" :aria-label="t('ag_down')" :disabled="i === rows.length - 1" @click="move(i, 1)">↓</button>
              <button type="button" class="quiet" data-action="guide-remove" @click="remove(i)"><Icon name="trash" :size="14" /> {{ t('ag_remove') }}</button>
            </span>
          </div>
          <div class="guide-fields">
            <label class="field"><span>{{ t('ag_app') }}</span><input v-model="row.app_name" maxlength="64" :disabled="!writable" data-field="guide-app" /></label>
            <label class="field"><span>{{ t('ag_appUrl') }}</span><input v-model="row.app_url" class="tech" dir="ltr" maxlength="500" placeholder="https://" :disabled="!writable" data-field="guide-app-url" /></label>
            <label class="field"><span>{{ t('ag_guideUrl') }}</span><input v-model="row.guide_url" class="tech" dir="ltr" maxlength="500" placeholder="https://help.vipserver.net/" :disabled="!writable" data-field="guide-url" /></label>
            <label class="field"><span>{{ t('ag_videoUrl') }}</span><input v-model="row.video_url" class="tech" dir="ltr" maxlength="500" placeholder="https://" :disabled="!writable" data-field="guide-video-url" /></label>
            <label class="field wide"><span>{{ t('ag_note') }}</span><input v-model="row.note" maxlength="240" :disabled="!writable" data-field="guide-note" /></label>
          </div>
        </li>
      </ol>
      <p class="hint">{{ t('ag_httpsOnly') }}</p>
      <div v-if="writable" class="row">
        <button type="button" data-action="guide-add" @click="add"><Icon name="plus" :size="14" /> {{ t('ag_add') }}</button>
        <span class="spacer" />
        <span v-if="dirty" class="hint">{{ t('ag_unsaved') }}</span>
        <button v-if="dirty" type="button" class="quiet" @click="discard">{{ t('ag_discard') }}</button>
        <button type="button" class="primary" data-action="guides-save" :disabled="!dirty || busy" @click="save">{{ t('ag_save') }}</button>
      </div>
    </section>
  </div>
</template>

<style scoped>
.tab-root { grid-template-columns: minmax(0, 1fr); }
.guide-list { list-style: none; margin: 0; padding: 0; display: grid; gap: 10px; }
.guide-row { border: 1px solid var(--line-strong); border-radius: var(--radius); padding: 10px 12px; display: grid; gap: 8px; background: var(--surface); min-width: 0; }
.guide-row.off { opacity: .6; }
.guide-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 10px; }
.guide-tools { display: inline-flex; flex-wrap: wrap; gap: 4px; }
.guide-fields { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 220px), 1fr)); gap: 8px 12px; }
.guide-fields .wide { grid-column: 1 / -1; }
</style>
