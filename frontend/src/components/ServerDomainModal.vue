<script setup>
// Domain and certificate of one server, for the rare case of changing them by themselves (Install Sanaei already does this as part of its one run): check what DNS shows,
// then request or renew the certificate. Nothing here writes a DNS record.
import { onBeforeUnmount, onMounted, reactive, ref } from "vue"
import { api } from "../api"
import { errorText, t } from "../i18n"
import { post, say, stamp, watchJob } from "../manage"
import JobPanel from "./JobPanel.vue"
import Modal from "./Modal.vue"

const props = defineProps({ server: { type: Object, required: true } })
const emit = defineEmits(["close", "changed"])

const form = reactive({ domain: "", email: "" })
const info = ref(null)
const check = ref(null)
const job = ref(null)
const error = ref("")
const busy = ref(false)
let gone = false
onBeforeUnmount(() => { gone = true })
const stateWord = { active: "m_domainActive", expiring: "m_domainExpiring", dns_blocked: "m_domainDns", failed: "m_domainFailed", pending: "m_domainPending" }
const base = "/api/tunnels/servers/" + props.server.id

onMounted(async () => {
  try { info.value = await api(base + "/domain"); form.domain = info.value.domain || "" } catch (exc) { error.value = say(exc) }
})
async function checkDomain() {
  error.value = ""
  busy.value = true
  try { check.value = await post(base + "/domain/check", { domain: form.domain.trim() }) } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
async function setup() {
  error.value = ""
  busy.value = true
  try {
    const started = await post(base + "/domain/setup", { domain: form.domain.trim(), email: form.email.trim() })
    job.value = started
    await watchJob(started.id, (update) => { job.value = update }, () => gone)
    info.value = await api(base + "/domain")
    emit("changed")
  } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
async function refresh() {
  error.value = ""
  busy.value = true
  try { info.value = await post(base + "/domain/refresh") } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
</script>

<template>
  <Modal :title="t('m_domainSsl') + ': ' + props.server.name" @close="emit('close')">
    <div class="stack" data-form="domain">
      <p class="muted">{{ t('m_domainNote') }}</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <table v-if="info && info.configured" class="view" data-step="domain-state">
        <tbody>
          <tr><th>{{ t('m_domain') }}</th><td><bdi>{{ info.domain }}</bdi></td></tr>
          <tr><th>{{ t('m_status') }}</th><td><b :data-state="info.state">{{ t(stateWord[info.state] || 'm_domainPending') }}</b><span v-if="info.last_error" class="error"> · {{ errorText(info.last_error) }}</span></td></tr>
          <tr><th>{{ t('m_dnsSeen') }}</th><td><bdi>{{ (info.dns_addresses || []).join(", ") || "—" }}</bdi></td></tr>
          <tr><th>{{ t('m_expires') }}</th><td>{{ info.not_after ? stamp(info.not_after) + " · " + info.days_left + " " + t('m_days') : "—" }}</td></tr>
          <tr><th>{{ t('m_renewal') }}</th><td>{{ info.renewal === 'scheduled' ? t('m_renewScheduled') : info.renewal === 'unproven' ? t('m_renewUnproven') : info.renewal === 'failed' ? t('m_renewFailed') : "—" }}</td></tr>
        </tbody>
      </table>
      <p v-else-if="info" class="muted">{{ t('m_domainNone') }}</p>
      <label>{{ t('m_domain') }}<input v-model.trim="form.domain" dir="ltr" maxlength="253" :placeholder="t('s_domainExample')" data-field="domain" /></label>
      <label>{{ t('m_acmeEmail') }}<input v-model.trim="form.email" dir="ltr" type="email" maxlength="128" /></label>
      <div v-if="check" class="stack" data-step="domain-check">
        <p :class="check.dns.ok ? 'muted' : 'error'">{{ t('m_dnsSeen') }}: <bdi>{{ check.dns.addresses.join(", ") || "—" }}</bdi> → <bdi>{{ check.dns.expected }}</bdi> · {{ check.dns.ok ? t('m_yes') : errorText(check.dns.reason) }}</p>
        <p v-for="item in check.preflight.blocking" :key="item" class="error">{{ errorText(item) }}</p>
        <p v-for="item in check.preflight.warnings" :key="item" class="muted">{{ errorText(item) }}</p>
        <p v-if="check.ready" class="muted">{{ t('m_domainReady') }}</p>
      </div>
      <JobPanel :job="job" />
    </div>
    <template #footer>
      <button class="quiet" type="button" @click="emit('close')">{{ t('m_close') }}</button>
      <span class="spacer" />
      <button v-if="info && info.configured" class="quiet" type="button" :disabled="busy" @click="refresh">{{ t('m_refresh') }}</button>
      <button class="quiet" type="button" :disabled="busy || !form.domain" data-action="check-domain" @click="checkDomain">{{ t('m_checkDomain') }}</button>
      <button class="primary" type="button" :disabled="busy || !form.domain" data-action="setup-domain" @click="setup">{{ t('m_setupDomain') }}</button>
    </template>
  </Modal>
</template>
