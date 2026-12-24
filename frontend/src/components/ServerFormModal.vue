<script setup>
// Add or edit one server in a compact dialog: name, IP, SSH port, username, password (or a private key), Iran or Foreign. Test Connection shows the server's identity
// (host key fingerprint) once; trusting it pins it, and only then can the server be saved. The same secure workflow as before (probe -> pin -> save), in one place.
// Editing also shows the server's permission to be changed (Allow needs the exact name and a reason; Install Sanaei asks for it itself in its one confirmation).
import { computed, reactive, ref } from "vue"
import { errorText, t } from "../i18n"
import { fill } from "../sanaeiSetup"
import { post, say, isOwner } from "../manage"
import Modal from "./Modal.vue"

const props = defineProps({ server: { type: Object, default: null } })
const emit = defineEmits(["close", "saved"])

const editing = computed(() => !!props.server)
const blank = () => ({ name: "", host: "", ssh_port: 22, ssh_user: "root", auth_kind: "password", secret: "", host_fp: "", where: "source" })
const form = reactive(blank())
if (props.server) Object.assign(form, { name: props.server.name, host: props.server.host, ssh_port: props.server.ssh_port, ssh_user: props.server.ssh_user,
                                        auth_kind: props.server.auth_kind === "agent" ? "password" : props.server.auth_kind, where: props.server.role })
const probe = ref(null)
const busy = ref(false)
const error = ref("")
const approving = ref(false)
const approval = reactive({ scope: "", confirm: "" })
const authorize = ref(true)                       // the Owner's one consent, given with the form that proves the connection (new servers only)

const reviewing = computed(() => !!probe.value && probe.value.status === "HOST_KEY_REVIEW")
const connected = computed(() => !!probe.value && probe.value.status === "CONNECTED")
const failed = computed(() => !!probe.value && !reviewing.value && !connected.value)
const statusWord = { AUTH_FAILED: "m_authFailed", UNREACHABLE: "m_unreachable", HOST_KEY_CHANGED: "m_hostKeyChanged", CREDENTIAL_REQUIRED: "m_authFailed" }
const invalidate = () => { probe.value = null; form.host_fp = "" }
const connection = () => ({ host: form.host.trim(), ssh_port: Number(form.ssh_port), ssh_user: form.ssh_user.trim(), auth_kind: form.auth_kind, secret: form.secret, host_fp: form.host_fp })
const role = () => (form.where === "any" ? "any" : form.where)
const canTest = computed(() => !!form.host.trim() && !!form.ssh_user.trim() && !!form.secret && !busy.value)
const needsTest = computed(() => !editing.value || !!form.secret)
const canSave = computed(() => !busy.value && form.name.trim().length >= 2 && (needsTest.value ? connected.value : true))

async function test(fingerprint = "") {
  error.value = ""
  busy.value = true
  try {
    const result = await post("/api/tunnels/servers/probe", { ...connection(), host_fp: fingerprint || form.host_fp })
    probe.value = result
    if (fingerprint && result.status !== "HOST_KEY_CHANGED") form.host_fp = fingerprint
  } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
async function save() {
  if (!canSave.value) return          // the button is disabled until the connection test passed; a form submitted any other way (a password manager, an extension) must not skip that gate
  error.value = ""
  busy.value = true
  try {
    const shared = { name: form.name.trim(), role: role(), location: form.where === "source" ? "IR" : (props.server ? props.server.location : ""), note: props.server ? props.server.note : "" }
    if (editing.value) await post("/api/tunnels/servers/" + props.server.id, form.secret ? { ...shared, ...connection() } : shared)
    else await post("/api/tunnels/servers", { ...shared, ...connection(), authorize_routine: authorize.value })
    form.secret = ""
    emit("saved")
  } catch (exc) { error.value = say(exc) } finally { busy.value = false }
}
async function allow() {
  error.value = ""
  try {
    await post("/api/tunnels/servers/" + props.server.id + "/approve-writes", { scope: approval.scope, confirm_name: approval.confirm })
    emit("saved")
  } catch (exc) { error.value = say(exc) }
}
async function revoke() {
  error.value = ""
  try { await post("/api/tunnels/servers/" + props.server.id + "/revoke-writes"); emit("saved") } catch (exc) { error.value = say(exc) }
}
</script>

<template>
  <Modal :title="editing ? t('v_editTitle') : t('v_addTitle')" @close="emit('close')">
    <form class="stack" data-form="server" @submit.prevent="save">
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <label>{{ t('v_fName') }}<input v-model.trim="form.name" required minlength="2" maxlength="64" data-field="server-name" /></label>
      <div class="sf-grid">
        <label>{{ t('v_fIp') }}<input v-model.trim="form.host" dir="ltr" required placeholder="203.0.113.10" data-field="server-ip" @input="invalidate" /></label>
        <label>{{ t('v_fPort') }}<input v-model="form.ssh_port" type="number" min="1" max="65535" required data-field="server-port" @input="invalidate" /></label>
      </div>
      <div class="sf-grid">
        <label>{{ t('v_fUser') }}<input v-model.trim="form.ssh_user" dir="ltr" required autocomplete="off" data-field="server-user" @input="invalidate" /></label>
        <label v-if="form.auth_kind === 'password'">{{ t('v_fPass') }}<input v-model="form.secret" type="password" autocomplete="new-password" maxlength="1024" data-field="server-secret" @input="invalidate" /></label>
      </div>
      <label v-if="form.auth_kind === 'key'">{{ t('v_fKey') }}<textarea v-model="form.secret" dir="ltr" rows="4" maxlength="16384" placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" data-field="server-secret" @input="invalidate"></textarea></label>
      <p class="sf-link"><button class="quiet" type="button" data-action="toggle-key" @click="form.auth_kind = form.auth_kind === 'password' ? 'key' : 'password'; form.secret = ''; invalidate()">{{ form.auth_kind === 'password' ? t('v_useKey') : t('v_usePass') }}</button></p>
      <p v-if="editing" class="muted sf-hint">{{ t('v_keepSecret') }} {{ t('v_changeEnds') }}</p>
      <fieldset class="sf-where" data-field="server-where">
        <legend>{{ t('v_fWhere') }}</legend>
        <label class="inline"><input v-model="form.where" type="radio" value="source" /> {{ t('v_iran') }}</label>
        <label class="inline"><input v-model="form.where" type="radio" value="exit" /> {{ t('v_foreign') }}</label>
        <label v-if="props.server && props.server.role === 'any'" class="inline"><input v-model="form.where" type="radio" value="any" /> {{ t('v_anyRole') }}</label>
      </fieldset>

      <div v-if="reviewing" class="notice stack" data-step="fingerprint">
        <p class="sf-hint">{{ t('v_identityHint') }}</p>
        <div v-for="item in probe.fingerprints" :key="item.fp" class="row">
          <bdi><code>{{ item.type }} {{ item.fp }}</code></bdi>
          <button class="primary" type="button" :disabled="busy" data-action="trust-key" @click="test(item.fp)">{{ t('v_trust') }}</button>
        </div>
      </div>
      <p v-if="connected" class="ok" data-step="connected">{{ t('v_connected') }}<template v-if="probe.facts && probe.facts.os">: <bdi>{{ probe.facts.os }}</bdi></template></p>
      <p v-if="connected && probe.facts && probe.facts.elevation === 'sudo'" class="ok sf-hint" data-step="privilege-sudo">{{ fill(t('k_privSudo'), { user: probe.facts.user || form.ssh_user }) }}</p>
      <p v-else-if="connected && probe.facts && probe.facts.elevation === 'none'" class="error" role="alert" data-step="privilege-missing">{{ errorText(probe.facts.reason || 'sudo_failed') }}</p>
      <p v-else-if="failed" class="error" data-step="probe-failed">{{ t(statusWord[probe.status] || 'm_unreachable') }}</p>
      <p v-else-if="!editing && !reviewing" class="muted sf-hint">{{ t('v_testFirst') }}</p>
      <label v-if="!editing && isOwner()" class="inline sf-authorize" data-block="authorize"><input v-model="authorize" type="checkbox" data-field="authorize-routine" /> {{ t('k_authorize') }}</label>
      <p v-if="!editing && isOwner() && authorize" class="muted sf-hint">{{ t('k_authorizeNote') }}</p>
    </form>

    <section v-if="editing && isOwner()" class="sf-perm stack" data-block="permission">
      <b>{{ t('v_permTitle') }}</b>
      <p v-if="props.server.write_approved" class="muted">{{ t('v_permOn') }}
        <span v-if="props.server.capabilities && props.server.capabilities.granted.length" class="sf-caps" data-block="capabilities"><span v-for="c in props.server.capabilities.granted" :key="c" class="badge">{{ t('k_cap_' + c) }}</span></span>
        <button class="quiet" type="button" data-action="revoke" @click="revoke">{{ t('v_permRevoke') }}</button></p>
      <template v-else>
        <p class="muted">{{ t('v_permOff') }}</p>
        <button v-if="!approving" class="quiet" type="button" data-action="allow" @click="approving = true">{{ t('v_permAllow') }}</button>
        <div v-else class="stack">
          <label>{{ t('v_permScope') }}<input v-model="approval.scope" minlength="8" required data-field="perm-scope" /></label>
          <label>{{ t('v_permType') }}<input v-model="approval.confirm" required data-field="perm-name" /></label>
          <button class="primary" type="button" :disabled="approval.scope.length < 8 || approval.confirm !== props.server.name" data-action="allow-grant" @click="allow">{{ t('v_permGrant') }}</button>
        </div>
      </template>
    </section>

    <template #footer>
      <button class="quiet" type="button" @click="emit('close')">{{ t('m_close') }}</button>
      <span class="spacer" />
      <button class="quiet" type="button" :disabled="!canTest" data-action="test-connection" @click="test()">{{ busy ? t('v_testing') : t('v_test') }}</button>
      <button class="primary" type="button" :disabled="!canSave" data-action="save-server" @click="save">{{ busy ? t('v_saving') : t('v_save') }}</button>
    </template>
  </Modal>
</template>

<style scoped>
.sf-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
.sf-where { border: 0; padding: 0; margin: 0; display: flex; flex-wrap: wrap; gap: 4px 16px; align-items: center; }
.sf-where legend { font-size: 14px; padding: 0; margin-block-end: 4px; }
.sf-hint { margin: 0; font-size: 13px; }
.sf-link { margin: 0; }

.sf-caps { display: inline-flex; flex-wrap: wrap; gap: 4px; }
.sf-authorize { align-items: flex-start; }
.sf-perm { border-top: 1px solid var(--line); padding-top: 10px; }
@media (max-width: 480px) { .sf-grid { grid-template-columns: minmax(0, 1fr); } }
</style>
