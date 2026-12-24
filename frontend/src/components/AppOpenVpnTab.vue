<script setup>
// OpenVPN profile. The Owner uploads ONE complete, existing .ovpn (nothing is generated here). The server checks it the way the customer app reads it and the page shows the result
// (servers, certificate dates, warnings; never a key or certificate text). A checked file is only STAGED: it reaches customers when "Publish to customers" is pressed. Turning the
// active profile on or off, which the server already supports, asks first and takes effect at once.
import { ref } from "vue"
import { formatDate, formatStamp } from "../format"
import { errorText, t } from "../i18n"
import ConfirmDialog from "./ConfirmDialog.vue"
import Icon from "./Icon.vue"

const props = defineProps({ app: { type: Object, required: true } })
const emit = defineEmits(["open-tab"])
const switching = ref(null)             // true / false: the confirmation of turning the profile on or off

const stamp = (value) => (value ? formatStamp(value) : "")
function issueText(issue) {
  const where = issue.line ? `${t("ov_line")} ${issue.line}: ` : ""
  return where + errorText(issue.code) + (issue.detail ? ` — ${issue.detail}` : "")
}
function choose(event) {
  const file = event.target.files?.[0]
  event.target.value = ""
  props.app.chooseFile(file)
}
async function confirmSwitch() {
  const on = switching.value
  switching.value = null
  await props.app.setProfileEnabled(on)
}
</script>

<template>
  <div v-if="app.s.profile" class="stack tab-root" data-tab-panel="openvpn">
    <section class="panel stack" data-form="openvpn-current">
      <h2>{{ t('app_ovStatus') }}</h2>
      <template v-if="app.s.profile.managed">
        <p v-if="app.s.profile.enabled" class="ok" role="status">{{ t('ov_live') }}</p>
        <p v-else class="notice" role="note">{{ t('ov_off') }}</p>
        <table class="dense wrap-table">
          <tbody>
            <tr><th scope="row">{{ t('ov_revision') }}</th><td>{{ app.s.profile.revision }}</td></tr>
            <tr><th scope="row">{{ t('ov_file') }}</th><td class="tech">{{ app.s.profile.filename }}</td></tr>
            <tr><th scope="row">{{ t('ov_updated') }}</th><td>{{ stamp(app.s.profile.uploaded_at) }}<span v-if="app.s.profile.uploaded_by"> · {{ app.s.profile.uploaded_by }}</span></td></tr>
            <tr><th scope="row">{{ t('ov_fingerprint') }}</th><td class="tech">{{ app.s.profile.sha256.slice(0, 16) }}</td></tr>
            <tr v-for="ca in app.s.profile.facts.ca || []" :key="ca.sha256">
              <th scope="row">{{ t('ov_ca') }}</th><td><bdi class="tech">{{ ca.subject }}</bdi> · {{ t('ov_expires') }} {{ formatDate(ca.not_after) }} · <bdi class="tech">{{ ca.sha256.slice(0, 16) }}</bdi></td>
            </tr>
            <tr v-if="app.s.profile.facts.client_certificate">
              <th scope="row">{{ t('ov_clientCert') }}</th><td><bdi class="tech">{{ app.s.profile.facts.client_certificate.subject }}</bdi> · {{ t('ov_expires') }} {{ formatDate(app.s.profile.facts.client_certificate.not_after) }}</td>
            </tr>
          </tbody>
        </table>
        <p v-for="warning in app.s.profile.warnings" :key="warning.code" class="notice" role="note"><Icon name="alert" :size="15" />{{ errorText(warning.code) }}</p>
        <div v-if="app.writable" class="row">
          <button v-if="app.s.profile.enabled" type="button" :disabled="!!app.s.busy" data-action="app-ov-off" @click="switching = false">{{ t('app_ovHide') }}</button>
          <button v-else class="primary" type="button" :disabled="!!app.s.busy" data-action="app-ov-on" @click="switching = true">{{ t('app_ovShow') }}</button>
        </div>
      </template>
      <p v-else class="notice" role="note">{{ t('ov_none') }}</p>
      <h3>{{ t('ov_remotes') }} ({{ app.hosts.length }})</h3>
      <ul v-if="(app.s.profile.managed ? app.s.profile.remotes : app.s.profile.service?.endpoints || []).length" class="ov-list" data-list="openvpn-remotes">
        <li v-for="(row, index) in (app.s.profile.managed ? app.s.profile.remotes : app.s.profile.service.endpoints)" :key="row.id || row.hostname + row.port + row.transport + index">
          <span class="tech">{{ row.hostname }}</span><span class="hint tech">{{ row.port }} · {{ String(row.transport).toUpperCase() }}</span>
        </li>
      </ul>
      <p v-else class="muted">{{ t('ov_noRemotes') }}</p>
    </section>

    <section v-if="app.writable" class="panel stack" data-form="openvpn-upload">
      <h2>{{ t(app.s.profile.managed ? 'ov_replace' : 'ov_upload') }}</h2>
      <p class="hint">{{ t('ov_uploadHint') }}</p>
      <label class="btn"><Icon name="download" :size="15" />{{ t('ov_choose') }}<input type="file" accept=".ovpn,.conf,.txt,text/plain,application/x-openvpn-profile" style="display: none" :disabled="!!app.s.busy" data-field="app-ov-file" @change="choose" /></label>
      <span v-if="app.s.busy === 'check'" class="hint"> {{ t('loading') }}</span>
      <template v-if="app.s.report">
        <p v-if="app.s.pending" class="hint">{{ t('ov_checked') }} <bdi class="tech">{{ app.s.pending.name }}</bdi></p>
        <template v-if="app.s.report.ok">
          <p class="ok" role="status">{{ t('ov_valid') }}<span v-if="app.s.report.same_as_current"> {{ t('ov_sameAsCurrent') }}</span></p>
          <p v-for="warning in app.s.report.warnings" :key="warning.code" class="notice" role="note"><Icon name="alert" :size="15" />{{ errorText(warning.code) }}</p>
          <h3>{{ t('app_ovRemotesTitle') }}</h3>
          <ul class="ov-list" data-list="openvpn-file-remotes">
            <li v-for="(row, index) in app.s.report.remotes" :key="row.hostname + row.port + row.transport + index"><span class="tech">{{ row.hostname }}</span><span class="hint tech">{{ row.port }} · {{ String(row.transport).toUpperCase() }}</span></li>
          </ul>
          <p class="hint">{{ t('ov_keptNote') }}</p>
          <p v-if="!app.s.report.same_as_current" class="notice" role="status" data-block="app-ov-staged"><Icon name="info" :size="15" />{{ t('app_ovStaged') }}</p>
          <div class="row">
            <button v-if="!app.s.report.same_as_current" class="primary" type="button" data-action="app-ov-to-publish" @click="emit('open-tab', 'publish')">{{ t('app_goPublish') }}</button>
            <button type="button" data-action="app-ov-discard" @click="app.discardFile()">{{ t('app_ovRemoveFile') }}</button>
          </div>
        </template>
        <template v-else>
          <p class="error" role="alert">{{ t('ov_invalid') }}</p>
          <ul class="stack"><li v-for="(issue, index) in app.s.report.issues" :key="index">{{ issueText(issue) }}</li></ul>
          <div class="row"><button type="button" @click="app.discardFile()">{{ t('cancel') }}</button></div>
        </template>
      </template>
    </section>

    <section v-if="app.s.profile.managed && app.s.profile.history?.length > 1" class="panel stack">
      <h2>{{ t('ov_history') }}</h2>
      <table class="dense wrap-table">
        <thead><tr><th>{{ t('ov_revision') }}</th><th>{{ t('ov_file') }}</th><th>{{ t('ov_remotes') }}</th><th>{{ t('ov_updated') }}</th></tr></thead>
        <tbody><tr v-for="row in app.s.profile.history" :key="row.revision">
          <td>{{ row.revision }}</td><td class="tech">{{ row.filename }}</td><td>{{ row.remotes }}</td><td>{{ stamp(row.uploaded_at) }}<span v-if="row.uploaded_by"> · {{ row.uploaded_by }}</span></td>
        </tr></tbody>
      </table>
    </section>

    <ConfirmDialog v-if="switching !== null" :title="switching ? t('app_ovShow') : t('app_ovHide')" :confirm-label="switching ? t('app_ovShow') : t('app_ovHide')" :danger="!switching" @cancel="switching = null" @confirm="confirmSwitch">
      {{ t(switching ? 'app_confirmTurnOn' : 'app_confirmTurnOff') }}
    </ConfirmDialog>
  </div>
</template>

<style scoped>
.ov-list { list-style: none; margin: 0; padding: 0; display: grid; border: 1px solid var(--line); border-radius: var(--radius-sm); }
.ov-list li { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 6px 12px; padding: 7px 12px; border-block-end: 1px solid var(--line); overflow-wrap: anywhere; }
.ov-list li:last-child { border-block-end: 0; }

.wrap-table { width: 100%; }
.wrap-table td, .wrap-table th { white-space: normal; overflow-wrap: anywhere; height: auto; padding-block: 5px; }

.tab-root { grid-template-columns: minmax(0, 1fr); }
</style>
