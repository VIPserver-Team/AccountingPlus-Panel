<script setup>
// Publish to customers: what customers have now, what is waiting, and the ONE publish control. Before anything is written the server's settings revision and the OpenVPN profile
// revision are read again: if either moved since this page loaded (another admin, a script), nothing is published and the page reloads. The Android app picks the published
// settings up through its existing refresh (when it opens or connects); no new app build is needed.
import { computed, ref } from "vue"
import { formatStamp } from "../format"
import { t } from "../i18n"
import { counts } from "../applicationRules.js"
import { api } from "../api"
import { errorText } from "../i18n"
import { can } from "../manage"
import { notify } from "../notify"
import ConfirmDialog from "./ConfirmDialog.vue"
import ConcurrencyPanel from "./ConcurrencyPanel.vue"

const props = defineProps({ app: { type: Object, required: true } })
const confirming = ref(false)

const config = computed(() => props.app.s.config)
const profile = computed(() => props.app.s.profile)
const published = computed(() => config.value?.services || [])
const protocolName = (key) => t({ l2tp: "as_l2tp", sstp: "as_sstp", ikev2: "as_ikev2" }[key])
const describe = (change) => t("app_ch_" + change.kind).replace("{host}", change.host).replace("{protocol}", protocolName(change.protocol))
const fileChange = computed(() => (props.app.profileChange ? t("app_ch_openvpn").replace("{file}", props.app.profileChange.name).replace("{n}", props.app.profileChange.remotes.length) : ""))
const stamp = (value) => (value ? formatStamp(value) : "—")
const result = computed(() => props.app.s.result)

async function go() {
  confirming.value = false
  await props.app.publish()
}
</script>

<template>
  <div class="stack tab-root" data-tab-panel="publish">
    <section class="panel stack" data-form="app-published">
      <h2>{{ t('app_publishedNow') }}</h2>
      <table class="dense wrap-table">
        <tbody>
          <tr><th scope="row">{{ t('as_l2tp') }}</th><td>{{ t('app_serversCount').replace('{on}', counts(published, 'l2tp').enabled).replace('{total}', counts(published, 'l2tp').total) }}</td></tr>
          <tr><th scope="row">{{ t('as_sstp') }}</th><td>{{ t('app_serversCount').replace('{on}', counts(published, 'sstp').enabled).replace('{total}', counts(published, 'sstp').total) }}</td></tr>
          <tr><th scope="row">{{ t('as_ikev2') }}</th><td>{{ t('app_serversCount').replace('{on}', counts(published, 'ikev2').enabled).replace('{total}', counts(published, 'ikev2').total) }}</td></tr>
          <tr><th scope="row">OpenVPN</th><td>{{ profile?.managed ? `${app.hosts.length} · ${profile.filename}` : t('app_ovNoProfile') }}<span v-if="profile?.managed && !profile.enabled" class="hint"> · {{ t('as_off') }}</span></td></tr>
          <tr><th scope="row">{{ t('app_revision') }}</th><td data-field="app-config-revision">{{ config?.config_revision }}</td></tr>
          <tr><th scope="row">{{ t('app_lastPublished') }}</th><td>{{ stamp(config?.updated_at) }}</td></tr>
          <tr v-if="profile?.managed"><th scope="row">{{ t('app_profileRevision') }}</th><td>{{ profile.revision }} · {{ stamp(profile.uploaded_at) }}</td></tr>
          <tr><th scope="row">{{ t('app_customerApi') }}</th><td>{{ config?.enabled ? t('app_apiOn') : t('app_apiOff') }}</td></tr>
        </tbody>
      </table>
      <p v-if="config && !config.enabled" class="notice" role="note">{{ t('as_apiOff') }}</p>
    </section>

    <ConcurrencyPanel v-if="can('clientapp.read')" :writable="app.writable" />

    <section class="panel stack" data-form="app-draft">
      <h2>{{ t('app_draft') }}</h2>
      <p v-if="!app.dirty" class="muted" data-block="app-no-changes">{{ t('app_noChanges') }}</p>
      <ul v-else class="changes" data-list="app-changes">
        <li v-for="(change, index) in app.serverChanges" :key="index" :data-kind="change.kind">{{ describe(change) }}</li>
        <li v-if="fileChange" data-kind="openvpn">{{ fileChange }}</li>
      </ul>
      <div class="row">
        <button class="primary" type="button" :disabled="!app.dirty || !!app.s.busy || !app.writable" data-action="app-publish" @click="confirming = true">{{ t('app_publishButton') }}</button>
        <button v-if="app.dirty" type="button" :disabled="!!app.s.busy" data-action="app-discard" @click="app.discardAll()">{{ t('app_discardAll') }}</button>
      </div>
    </section>

    <section class="panel stack" data-form="app-status">
      <h2>{{ t('app_status') }}</h2>
      <p v-if="app.s.busy === 'publish'" class="hint">{{ t('loading') }}</p>
      <p v-else-if="!result" class="muted">{{ t('app_stNone') }}</p>
      <p v-else-if="result.conflict" class="error" role="alert" data-block="app-conflict">{{ t('app_stConflict') }}</p>
      <template v-else>
        <p v-if="result.parts.every((p) => p.ok)" class="ok" role="status" data-block="app-published-ok">{{ t('app_stOk') }}</p>
        <ul class="changes">
          <li v-for="part in result.parts" :key="part.key" :class="part.ok ? 'ok-line' : 'bad-line'" :data-part="part.key">
            <template v-if="part.key === 'servers'">{{ part.ok ? t('app_stServersOk') : t('app_stServersFail') + ' ' + part.error }}</template>
            <template v-else>{{ part.ok ? (part.unchanged ? t('app_stOvSame') : t('app_stOvOk')) : t('app_stOvFail') + ' ' + part.error }}</template>
          </li>
        </ul>
        <p class="hint">{{ stamp(result.at) }}</p>
      </template>
    </section>

    <ConfirmDialog v-if="confirming" :title="t('app_publishButton')" :confirm-label="t('app_publishButton')" :danger="false" :busy="!!app.s.busy" @cancel="confirming = false" @confirm="go">
      <p>{{ t('app_confirmBody') }}</p>
      <ul class="changes">
        <li v-for="(change, index) in app.serverChanges" :key="index">{{ describe(change) }}</li>
        <li v-if="fileChange">{{ fileChange }}</li>
      </ul>
    </ConfirmDialog>
  </div>
</template>

<style scoped>
.changes { margin: 0; padding-inline-start: 18px; display: grid; gap: 4px; overflow-wrap: anywhere; }
.ok-line::marker { color: var(--ok, #2e7d32); }
.bad-line { color: var(--danger, #b3261e); }

.wrap-table { width: 100%; }
.wrap-table td, .wrap-table th { white-space: normal; overflow-wrap: anywhere; height: auto; padding-block: 5px; }

.tab-root { grid-template-columns: minmax(0, 1fr); }
</style>
