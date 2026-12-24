<script setup>
// Add a server without leaving the One-Click page: the same three calls Server Management uses (probe, trust the host key, create), with only what is needed.
// The credential is stored encrypted by the backend and reused afterwards; nothing is installed on the server by adding it.
import { computed, reactive, ref } from "vue"
import { t } from "../i18n"
import { post, say } from "../manage"

const props = defineProps({ role: { type: String, default: "any" } })
const emit = defineEmits(["added", "cancel"])

const form = reactive({ name: "", host: "", ssh_port: 22, ssh_user: "root", auth_kind: "password", secret: "", host_fp: "" })
const probe = ref(null)
const busy = ref(false)
const error = ref("")

const reviewing = computed(() => !!probe.value && probe.value.status === "HOST_KEY_REVIEW")
const connected = computed(() => !!probe.value && probe.value.status === "CONNECTED")
const invalidate = () => { probe.value = null; form.host_fp = "" }
const connection = () => ({ host: form.host.trim(), ssh_port: Number(form.ssh_port), ssh_user: form.ssh_user.trim(), auth_kind: form.auth_kind, secret: form.secret, host_fp: form.host_fp })

async function test(fingerprint = "") {
  error.value = ""
  busy.value = true
  try {
    const result = await post("/api/tunnels/servers/probe", { ...connection(), host_fp: fingerprint || form.host_fp })
    probe.value = result
    if (fingerprint && result.status !== "HOST_KEY_CHANGED") form.host_fp = fingerprint
  } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
async function add() {
  error.value = ""
  busy.value = true
  try {
    const made = await post("/api/tunnels/servers", { name: (form.name.trim() || form.host.trim()).slice(0, 64), role: props.role, location: "", note: "", ...connection() })
    form.secret = ""
    emit("added", made)
  } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
</script>

<template>
  <div class="qa stack" data-form="quick-add-server">
    <b>{{ t('s_addServerTitle') }}</b>
    <p class="muted qa-hint">{{ t('s_addServerHint') }}</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <div class="row">
      <label>{{ t('s_serverHost') }}<input v-model.trim="form.host" dir="ltr" required placeholder="203.0.113.10" data-field="add-host" @input="invalidate" /></label>
      <label>{{ t('s_serverName') }}<input v-model.trim="form.name" maxlength="64" data-field="add-name" /></label>
    </div>
    <div class="row">
      <label>{{ t('m_sshUser') }}<input v-model.trim="form.ssh_user" dir="ltr" autocomplete="off" data-field="add-user" @input="invalidate" /></label>
      <label>{{ t('m_sshPort') }}<input v-model="form.ssh_port" type="number" min="1" max="65535" @input="invalidate" /></label>
      <label>{{ t('m_auth') }}
        <select v-model="form.auth_kind" @change="invalidate"><option value="password">{{ t('m_password') }}</option><option value="key">{{ t('m_key') }}</option></select>
      </label>
    </div>
    <label v-if="form.auth_kind === 'password'">{{ t('m_secretPassword') }}<input v-model="form.secret" type="password" autocomplete="new-password" maxlength="1024" data-field="add-secret" @input="invalidate" /></label>
    <label v-else>{{ t('m_secretKey') }}<textarea v-model="form.secret" dir="ltr" rows="4" maxlength="16384" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" @input="invalidate"></textarea></label>
    <div v-if="reviewing" class="notice" data-step="fingerprint">
      <p>{{ t('m_fingerprint') }}</p>
      <div v-for="item in probe.fingerprints" :key="item.fp" class="row">
        <bdi><code>{{ item.type }} {{ item.fp }}</code></bdi>
        <button class="primary" type="button" :disabled="busy" data-action="add-trust" @click="test(item.fp)">{{ t('s_serverTrust') }}</button>
      </div>
    </div>
    <p v-if="connected" class="ok" data-step="add-connected">{{ t('s_serverTested') }}: <bdi>{{ probe.facts && probe.facts.os }}</bdi></p>
    <div class="row">
      <button class="quiet" type="button" :disabled="busy || !form.host || !form.ssh_user || !form.secret" data-action="add-test" @click="test()">{{ busy ? t('m_testing') : t('m_testConnection') }}</button>
      <button class="primary" type="button" :disabled="busy || !connected" data-action="add-save" @click="add">{{ t('s_serverAdd') }}</button>
      <button class="quiet" type="button" @click="emit('cancel')">{{ t('s_cancel') }}</button>
    </div>
  </div>
</template>

<style scoped>
.qa { border: 1px dashed var(--line); border-radius: var(--radius-sm); padding: 10px 12px; min-width: 0; }
.qa-hint { margin: 0; font-size: 0.9em; }
</style>
